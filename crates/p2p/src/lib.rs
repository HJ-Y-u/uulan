//! 外网直连: a session between two computers behind different routers, straight from one to the other.
//! iroh finds the way through the routers; for that the two exchange their addresses over a server,
//! iroh's public ones or one's own (iroh-relay). Nothing of the session goes over that: without a
//! straight way there is no connection.
//!
//! Both ends are bridges to ports of their own computer, so uulan's protocol, encryption included, is
//! the same as on a LAN: the viewer connects to the `Way`'s ports, and the `Door` connects to the
//! host's. A TCP connection is a QUIC stream, a UDP packet a datagram with a byte before it: which of
//! the viewer's sockets it is from or for.

mod card;
mod names;
mod ports;
mod stun;

use anyhow::{anyhow, bail, Context, Result};
use iroh::endpoint::transports::{FourTuple, PathSelection, PathSelectionContext, PathSelector};
use iroh::endpoint::{presets, ConnectOptions, Connection, Controller, ControllerFactory, Incoming, QuicTransportConfig, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr, Watcher};
use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::runtime::Runtime;
use tokio::sync::{oneshot, OnceCell};

/// The control connection and the packets.
const SESSION: &[u8] = b"uulan/session/1";
/// File connections, apart: they are to leave room for the picture, which paces itself.
const FILES: &[u8] = b"uulan/files/1";

/// How long the two may take to find a straight way.
const FIND: Duration = Duration::from_secs(12);
/// After all was done for that where one end's ports change: a way that isn't found soon isn't found at
/// all, but with a new port here there is another chance.
const TRY: Duration = Duration::from_secs(3);
const TRIES: usize = 3;
/// How long a connection lasts without one (a computer changing networks).
const LOST: Duration = Duration::from_secs(3);
/// Connections a host has at a time; whoever makes them hasn't said the password yet.
const VIEWERS: usize = 8;
/// uulan's packets for tunnels, encrypted.
const LONGEST: usize = 1224;
/// Room for those, the byte before them and QUIC's own (at most 38), from the first one on.
const MTU: u16 = LONGEST as u16 + 1 + 38;
/// The viewer has two sockets, a new session two others.
const SOCKETS: usize = 32;

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("p2p").enable_all().build().expect("threads for p2p")
    })
}

/// No limit from QUIC: uulan sets the bitrate by what the line carries, and takes loss that isn't
/// congestion for what it is. (Cubic and BBR3 hold a 10 Mbit/s picture back for seconds at 2 % loss.)
#[derive(Clone, Debug)]
struct Unlimited;

impl Unlimited {
    /// In flight: 100 Mbit/s at 300 ms.
    const WINDOW: u64 = 4 << 20;
}

impl Controller for Unlimited {
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: bool, _: u64, _: u64) {}
    fn on_mtu_update(&mut self, _: u16) {}
    fn window(&self) -> u64 {
        Self::WINDOW
    }
    fn initial_window(&self) -> u64 {
        Self::WINDOW
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

impl ControllerFactory for Unlimited {
    fn build(self: Arc<Self>, _: Instant, _: u16) -> Box<dyn Controller> {
        Box::new(Unlimited)
    }
}

fn transport(alpn: &[u8]) -> QuicTransportConfig {
    let t = QuicTransportConfig::builder().initial_mtu(MTU).min_mtu(MTU);
    if alpn == FILES {
        return t.build();
    }
    // (`send_window` is for streams only: what is copied over the control connection mustn't flood
    // the line either.)
    t.congestion_controller_factory(Arc::new(Unlimited))
        .send_window(256 << 10)
        .datagram_send_buffer_size(4 << 20)
        .datagram_receive_buffer_size(Some(8 << 20))
        .build()
}

/// Why a computer isn't reached (in the error of `Way::find`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum NoWay {
    /// It isn't where one asks for it.
    NotThere,
    /// It is, but the networks let nothing straight through.
    NotStraight,
}

impl std::fmt::Display for NoWay {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            NoWay::NotThere => "not to be found",
            NoWay::NotStraight => "no straight way",
        })
    }
}

/// What the door is known by that `key` opens.
pub fn id_of(key: [u8; 32]) -> String {
    SecretKey::from_bytes(&key).public().to_string()
}

/// The server where two computers find each other.
#[derive(Clone, Debug, PartialEq)]
enum Meet {
    /// iroh's public ones, each computer at the nearest; which one that is, is looked up there too.
    Public,
    /// This one, and nothing of iroh's.
    At(RelayUrl),
    #[cfg(test)]
    Nowhere,
}

impl Meet {
    /// `server`: https://…; "": iroh's.
    fn new(server: &str) -> Result<Meet> {
        if server.is_empty() {
            return Ok(Meet::Public);
        }
        let url: RelayUrl = server.parse().map_err(|e| anyhow!("{server}: {e:#}"))?;
        let iroh = url.host_str().is_some_and(|h| h.trim_end_matches('.').ends_with(".iroh.link"));
        Ok(if iroh { Meet::Public } else { Meet::At(url) })
    }
}

/// Of the ways there are, the quickest straight one; never a relay.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Straight {
    Any,
    /// Only by addresses of the open internet: UULAN_P2P_FAR, to try at home what happens away from it.
    Far,
    /// As if none led there.
    #[cfg(test)]
    None,
}

impl Straight {
    fn wanted() -> Straight {
        if std::env::var_os("UULAN_P2P_FAR").is_some() { Straight::Far } else { Straight::Any }
    }

    fn takes(&self, p: &FourTuple) -> bool {
        let FourTuple::Ip { remote, .. } = p else { return false };
        match (self, remote.ip().to_canonical()) {
            (Straight::Any, _) => true,
            (Straight::Far, IpAddr::V4(a)) => !(a.is_private() || a.is_loopback() || a.is_link_local() || names::fake(&a)),
            (Straight::Far, IpAddr::V6(a)) => a.segments()[0] & 0xE000 == 0x2000,
            #[cfg(test)]
            (Straight::None, _) => false,
        }
    }
}

impl PathSelector for Straight {
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection {
        let rtt = |p: Option<Duration>| p.unwrap_or(Duration::MAX);
        let ways = || ctx.paths().filter(|p| self.takes(p.network_path()));
        let mut to = PathSelection::none();
        let Some(best) = ways().min_by_key(|p| rtt(p.stats().map(|s| s.rtt))) else { return to };
        // Not back and forth between two as good.
        let now = ways().find(|p| Some(p.network_path()) == ctx.current());
        let stay = now.filter(|n| rtt(n.stats().map(|s| s.rtt)) <= rtt(best.stats().map(|s| s.rtt)) + Duration::from_millis(5));
        to.set(stay.as_ref().unwrap_or(&best));
        to
    }
}

async fn endpoint(key: SecretKey, meet: &Meet, ways: Straight, host: bool) -> Result<Endpoint> {
    card::use_it();
    let mut b = match meet {
        Meet::Public => Endpoint::builder(presets::N0),
        Meet::At(url) => Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Custom(url.clone().into())),
        #[cfg(test)]
        Meet::Nowhere => Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled),
    };
    b = b.secret_key(key).dns_resolver(names::resolver()).path_selector(Arc::new(ways)).transport_config(transport(SESSION));
    if host {
        b = b.alpns(vec![SESSION.to_vec(), FILES.to_vec()]);
    }
    let ep = b.bind().await.map_err(|e| anyhow!("{e:#}"))?;
    #[cfg(test)]
    if *meet == Meet::Nowhere {
        return Ok(ep);
    }
    tokio::spawn(stun::keep(ep.clone()));
    Ok(ep)
}

/// Where the other end is, if the connection goes straight there.
fn straight(c: &Connection) -> Option<SocketAddr> {
    c.paths().iter().find(|p| p.is_selected()).and_then(|p| match p.remote_addr() {
        TransportAddr::Ip(a) => Some(SocketAddr::new(a.ip().to_canonical(), a.port())),
        _ => None,
    })
}

/// Whether two computers can find each other at `server` (https://…). Err: what is wrong with it, for
/// the user.
pub fn try_server(server: &str) -> Result<(), &'static str> {
    const NO_ANSWER: &str = "连不上这个服务器，请检查地址和证书";
    runtime().block_on(async {
        let url = server.parse().map_err(|_| NO_ANSWER)?;
        let ep = endpoint(SecretKey::generate(), &Meet::At(url), Straight::Any, false).await.map_err(|_| NO_ANSWER)?;
        let tried = async {
            if tokio::time::timeout(Duration::from_secs(8), ep.online()).await.is_err() {
                let denied = ep.home_relay_status().get().iter().any(|s| s.auth_denied_reason().is_some());
                return Err(if denied { "这个服务器不让 uulan 使用" } else { NO_ANSWER });
            }
            // The server tells a computer its public address too, if STUN can't.
            let mut report = ep.net_report();
            let end = Instant::now() + Duration::from_secs(6);
            while !(ep.addr().ip_addrs().any(stun::public) || report.get().is_some_and(|r| r.has_udp())) {
                if Instant::now() > end {
                    return Err("查不到本机的公网地址，没法直连。请在服务器的防火墙里放行 UDP 7842，或者换个网络");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        }
        .await;
        ep.close().await;
        tried
    })
}

async fn until_straight(c: &Connection, within: Duration) -> Option<SocketAddr> {
    let end = Instant::now() + within;
    while c.close_reason().is_none() && Instant::now() < end {
        if let Some(a) = straight(c) {
            return Some(a);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    None
}

/// Waits for a straight way, and helps where ports change (see `ports`): `here`, or at the other end
/// (`change` tells then). `again`: there is another try.
async fn look(ep: &Endpoint, c: &Connection, here: Option<&mut ports::Changing>, change: &AtomicBool, within: Duration, again: bool) -> Option<SocketAddr> {
    let help = async {
        match here {
            Some(here) => {
                if ports::tell(ep, c, here).await.is_err() && again {
                    return;
                }
            }
            None => {
                if ports::open(ep, c, change).await.is_err() {
                    std::future::pending().await
                }
            }
        }
        if !again {
            std::future::pending().await
        }
        tokio::time::sleep(TRY).await
    };
    let there = tokio::select! {
        there = until_straight(c, within) => there?,
        () = help => return None,
    };
    if change.load(Relaxed) {
        ports::through(there);
    }
    Some(there)
}

/// Whether the connection goes straight there, looked at all the time; closes it when that is over.
fn watch(c: Connection) -> Arc<AtomicBool> {
    let ok = Arc::new(AtomicBool::new(true));
    let now = ok.clone();
    tokio::spawn(async move {
        let mut last = Instant::now();
        while c.close_reason().is_none() {
            let there = straight(&c).is_some();
            now.store(there, Relaxed);
            if there {
                last = Instant::now();
            } else if last.elapsed() > LOST {
                c.close(1u32.into(), b"no straight way any more");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        now.store(false, Relaxed);
    });
    ok
}

async fn carry(mut tcp: TcpStream, tx: SendStream, rx: RecvStream) {
    let _ = tcp.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut tokio::io::join(rx, tx)).await;
}

fn local() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

/// A loopback socket with room for a burst of the picture.
fn udp() -> Result<UdpSocket> {
    let s = std::net::UdpSocket::bind(local())?;
    let r = socket2::SockRef::from(&s);
    let _ = [8, 6, 4, 2].iter().any(|mb| r.set_recv_buffer_size(mb << 20).is_ok());
    let _ = r.set_send_buffer_size(2 << 20);
    s.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(s)?)
}

/// What comes in on `s`, on over the connection, `from` telling which socket's it is (None: nobody's).
async fn send_on(s: &UdpSocket, c: &Connection, ok: &AtomicBool, mut from: impl FnMut(SocketAddr) -> Option<u8>) {
    let mut b = vec![0u8; 1 + 2048];
    loop {
        match s.recv_from(&mut b[1..]).await {
            Ok((n, a)) => {
                if let Some(k) = from(a).filter(|_| ok.load(Relaxed)) {
                    b[0] = k;
                    let _ = c.send_datagram(b[..=n].to_vec().into());
                }
            }
            // (Windows: an earlier packet found nobody at the other port.)
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(_) => return,
        }
    }
}

// ---- the host ----

/// The host behind a `Door`.
pub trait Inside: Send + Sync + 'static {
    /// Its TCP and its UDP port on this computer.
    fn ports(&self) -> (u16, u16);
    /// The connection from `local`, a port of this computer, that is about to be made is `viewer`'s,
    /// until the value returned is dropped.
    fn enters(&self, local: SocketAddr, viewer: SocketAddr) -> Box<dyn Any + Send>;
    fn log(&self, line: &str);
}

/// Lets viewers in that come straight from elsewhere, until it is dropped.
pub struct Door {
    ep: Endpoint,
    meet: Meet,
}

impl Door {
    /// `key`: this computer's; others find it by its `id_of`. `server`:
    /// where they find it (https://…; "": iroh's public ones).
    pub fn open(key: [u8; 32], server: &str, inside: Arc<dyn Inside>) -> Result<Door> {
        Door::with(key, inside, Meet::new(server)?, Straight::wanted())
    }

    fn with(key: [u8; 32], inside: Arc<dyn Inside>, meet: Meet, ways: Straight) -> Result<Door> {
        let ep = runtime().block_on(endpoint(SecretKey::from_bytes(&key), &meet, ways, true))?;
        let e = ep.clone();
        runtime().spawn(async move {
            let inside_now = Arc::new(AtomicUsize::new(0));
            while let Some(i) = e.accept().await {
                if inside_now.load(Relaxed) >= VIEWERS {
                    i.refuse();
                    continue;
                }
                inside_now.fetch_add(1, Relaxed);
                let (e, inside, count) = (e.clone(), inside.clone(), inside_now.clone());
                tokio::spawn(async move {
                    let from = i.remote_addr();
                    if let Err(why) = let_in(&e, i, &inside).await {
                        inside.log(&format!("p2p: {from:?}: {why:#}"));
                    }
                    count.fetch_sub(1, Relaxed);
                });
            }
        });
        Ok(Door { ep, meet })
    }

    /// What a viewer needs to get here: whose door it is, and the server it is met at (none so far: "").
    pub fn address(&self) -> (String, String) {
        let server = match &self.meet {
            Meet::At(url) => Some(url.to_string()),
            _ => self.ep.addr().relay_urls().next().map(|u| u.to_string()),
        };
        (self.ep.id().to_string(), server.unwrap_or_default())
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        let ep = self.ep.clone();
        runtime().spawn(async move { ep.close().await });
    }
}

/// For the log.
fn whose(here: bool, there: bool) -> &'static str {
    match (here, there) {
        (true, _) => " (ports change here)",
        (_, true) => " (ports change there)",
        _ => "",
    }
}

async fn let_in(ep: &Endpoint, i: Incoming, inside: &Arc<dyn Inside>) -> Result<()> {
    // (What iroh's servers answer too late looks like someone new.)
    let Some(first) = i.decrypt() else {
        i.ignore();
        return Ok(());
    };
    let files = first.alpns().is_some_and(|mut a| a.any(|a| a.is_ok_and(|a| a == FILES)));
    let alpn = if files { FILES } else { SESSION };
    let config = ep.create_server_config_builder(vec![alpn.to_vec()]).set_transport_config(transport(alpn)).build();
    // (For files there is a way already.)
    let here = async { if files { None } else { ports::here(ep).await } };
    let (mut here, c) = tokio::join!(here, tokio::time::timeout(FIND, i.accept_with(Arc::new(config))?));
    let (c, change) = (c.context("no handshake")??, AtomicBool::new(false));
    let Some(viewer) = look(ep, &c, here.as_mut(), &change, FIND, false).await else {
        c.close(1u32.into(), b"no straight way");
        bail!("no straight way to a viewer{}", whose(here.is_some(), change.into_inner()));
    };
    drop(here);
    let ok = watch(c.clone());
    let (tcp, media) = inside.ports();
    let packets = (!files).then(|| tokio::spawn(packets_in(c.clone(), ok, media)));
    while let Ok((tx, rx)) = c.accept_bi().await {
        let s = TcpSocket::new_v4()?;
        s.bind(local())?;
        let is_viewers = inside.enters(s.local_addr()?, viewer);
        tokio::spawn(async move {
            if let Ok(s) = s.connect((Ipv4Addr::LOCALHOST, tcp).into()).await {
                carry(s, tx, rx).await;
            }
            drop(is_viewers);
        });
    }
    if let Some(p) = packets {
        p.abort();
    }
    Ok(())
}

/// The viewer's packets, to the host's UDP port from a socket of their own for each of the viewer's.
async fn packets_in(c: Connection, ok: Arc<AtomicBool>, port: u16) -> Result<()> {
    let mut socks: HashMap<u8, Arc<UdpSocket>> = HashMap::new();
    let mut back = tokio::task::JoinSet::new();
    loop {
        let d = c.read_datagram().await?;
        let Some((&k, body)) = d.split_first() else { continue };
        if !socks.contains_key(&k) {
            if socks.len() >= SOCKETS {
                continue;
            }
            let s = Arc::new(udp()?);
            s.connect((Ipv4Addr::LOCALHOST, port)).await?;
            let (s2, c, ok) = (s.clone(), c.clone(), ok.clone());
            back.spawn(async move { send_on(&s2, &c, &ok, |_| Some(k)).await });
            socks.insert(k, s);
        }
        let _ = socks[&k].send(body).await;
    }
}

// ---- the viewer ----

/// A straight way to a computer, until it is dropped: ports of this computer that lead to its.
pub struct Way {
    pub tcp: SocketAddr,
    pub udp: SocketAddr,
    /// Where it is.
    pub there: SocketAddr,
    /// How long finding it took.
    pub took: Duration,
    c: Connection,
    _end: oneshot::Sender<()>,
}

impl Way {
    /// To the computer whose door is `id`, met at `server` (`Door::address`; "": looked up).
    pub fn find(id: &str, server: &str) -> Result<Way> {
        let mut to = EndpointAddr::new(id.parse::<EndpointId>().map_err(|e| anyhow!("{e:#}"))?);
        if let Ok(url) = server.parse::<RelayUrl>() {
            to = to.with_relay_url(url);
        }
        let meet = Meet::new(server)?;
        Way::to(to, viewer(meet.clone()), Some(meet))
    }

    /// `again`: where another endpoint may be made, for another try.
    fn to(to: EndpointAddr, from: impl Future<Output = Result<Own>>, again: Option<Meet>) -> Result<Way> {
        let t0 = Instant::now();
        let (end, ended) = oneshot::channel::<()>();
        runtime().block_on(async {
            let mut own = from.await?;
            let mut tries = 1;
            let (c, there) = loop {
                let (mut here, c) = tokio::join!(ports::here(&own.ep), tokio::time::timeout(FIND, own.ep.connect(to.clone(), SESSION)));
                // (It was there the first time.)
                let not = if tries == 1 { NoWay::NotThere } else { NoWay::NotStraight };
                let (c, change) = (c.context(not)?.context(not)?, AtomicBool::new(false));
                let more = again.as_ref().filter(|_| tries < TRIES);
                if let Some(there) = look(&own.ep, &c, here.as_mut(), &change, FIND, more.is_some()).await {
                    break (c, there);
                }
                let change = change.into_inner();
                c.close(1u32.into(), b"no straight way");
                match more {
                    Some(_) if here.as_ref().is_some_and(|h| h.stuck) => {}
                    Some(meet) if here.is_some() || change => own = another(meet, own).await?,
                    _ => {
                        let whose = whose(here.is_some(), change);
                        bail!(anyhow!("after {:.1?}, tries: {tries}{whose}", t0.elapsed()).context(NoWay::NotStraight))
                    }
                }
                tries += 1;
            };
            let Own { ep, used } = own;
            let ok = watch(c.clone());
            let l = TcpListener::bind(local()).await?;
            let s = udp()?;
            let way = Way { tcp: l.local_addr()?, udp: s.local_addr()?, there, took: t0.elapsed(), c: c.clone(), _end: end };
            tokio::spawn(async move {
                tokio::select! {
                    _ = ended => {}
                    _ = c.closed() => {}
                    _ = connections(l, &ep, &c, to) => {}
                    _ = packets(s, &c, ok) => {}
                }
                // (The session's last words are on their way.)
                tokio::time::sleep(Duration::from_millis(300)).await;
                c.close(0u32.into(), b"");
                drop(used);
            });
            Ok(way)
        })
    }

    /// Whether it still leads there.
    pub fn open(&self) -> bool {
        self.c.close_reason().is_none()
    }
}

/// An endpoint of a viewer.
#[derive(Clone)]
struct Own {
    ep: Endpoint,
    /// Held by whoever uses it.
    used: Arc<()>,
}

impl Own {
    async fn new(meet: &Meet, ways: Straight) -> Result<Own> {
        Ok(Own { ep: endpoint(SecretKey::generate(), meet, ways, false).await?, used: Arc::default() })
    }
}

/// This program's own, for looking for computers there: kept from the first time on.
static OWN: tokio::sync::Mutex<Vec<(Meet, Own)>> = tokio::sync::Mutex::const_new(Vec::new());

async fn viewer(meet: Meet) -> Result<Own> {
    let mut all = OWN.lock().await;
    if let Some((_, own)) = all.iter().find(|(m, _)| *m == meet) {
        return Ok(own.clone());
    }
    let own = Own::new(&meet, Straight::wanted()).await?;
    all.push((meet.clone(), own.clone()));
    if cfg!(target_os = "android") {
        tokio::spawn(put_away(meet));
    }
    Ok(own)
}

/// One with another port, in place of `old`.
async fn another(meet: &Meet, old: Own) -> Result<Own> {
    let own = Own::new(meet, Straight::wanted()).await?;
    if let Some((_, kept)) = OWN.lock().await.iter_mut().find(|(m, _)| m == meet) {
        *kept = own.clone();
    }
    if Arc::strong_count(&old.used) == 1 {
        tokio::spawn(async move { old.ep.close().await });
    }
    Ok(own)
}

/// Closes it once it wasn't used for a minute or two: it talks to its server all the time, which
/// costs a phone's battery.
async fn put_away(meet: Meet) {
    let mut idle = false;
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut all = OWN.lock().await;
        let Some(i) = all.iter().position(|(m, _)| *m == meet) else { return };
        let was = std::mem::replace(&mut idle, Arc::strong_count(&all[i].1.used) == 1);
        if was && idle {
            let (_, own) = all.remove(i);
            drop(all);
            return own.ep.close().await;
        }
    }
}

/// Once, before anything else here: `vm` is the JavaVM, `context` a global reference to the app's
/// Context, never let go of.
///
/// # Safety
/// Both have to be what they are said to be.
#[cfg(target_os = "android")]
pub unsafe fn on_android(vm: *mut std::ffi::c_void, context: *mut std::ffi::c_void) {
    unsafe { iroh::dns::install_android_jni_context(vm, context) };
}

/// The phone is on another network. `network`: its number (`Network.getNetworkHandle`) where it isn't
/// the one that the system would choose, because of a VPN; else 0.
#[cfg(target_os = "android")]
pub fn network_changed(network: u64) {
    card::NETWORK.store(network, Relaxed);
    runtime().spawn(async {
        let all: Vec<_> = OWN.lock().await.iter().map(|(_, own)| own.ep.clone()).collect();
        for ep in all {
            ep.network_change().await;
        }
    });
}

/// The first is the session's control connection, the others are for files.
async fn connections(l: TcpListener, ep: &Endpoint, c: &Connection, to: EndpointAddr) -> Result<()> {
    let files = Arc::new(OnceCell::<Connection>::new());
    let mut first = true;
    loop {
        let (tcp, _) = l.accept().await?;
        if std::mem::take(&mut first) {
            let (tx, rx) = c.open_bi().await?;
            tokio::spawn(carry(tcp, tx, rx));
            continue;
        }
        let (files, ep, to) = (files.clone(), ep.clone(), to.clone());
        tokio::spawn(async move {
            let c = files.get_or_try_init(|| for_files(&ep, to)).await?;
            let (tx, rx) = c.open_bi().await?;
            carry(tcp, tx, rx).await;
            anyhow::Ok(())
        });
    }
}

async fn for_files(ep: &Endpoint, to: EndpointAddr) -> Result<Connection> {
    let opts = ConnectOptions::new().with_transport_config(transport(FILES));
    let c = ep.connect_with_opts(to, FILES, opts).await.map_err(|e| anyhow!("{e:#}"))?.await?;
    until_straight(&c, FIND).await.context("no straight way")?;
    watch(c.clone());
    Ok(c)
}

/// The packets of the viewer's sockets, and the host's back to the one that each is for.
async fn packets(s: UdpSocket, c: &Connection, ok: Arc<AtomicBool>) {
    // By their number: the last ones, the newest in place of the oldest.
    let socks = Mutex::new((Vec::<SocketAddr>::new(), 0usize));
    let number = |a: SocketAddr| {
        let (v, next) = &mut *socks.lock().unwrap();
        if let Some(k) = v.iter().position(|x| *x == a) {
            return Some(k as u8);
        }
        let k = *next % SOCKETS;
        *next += 1;
        if k < v.len() {
            v[k] = a;
        } else {
            v.push(a);
        }
        Some(k as u8)
    };
    let back = async {
        while let Ok(d) = c.read_datagram().await {
            let Some((&k, body)) = d.split_first() else { continue };
            let to = socks.lock().unwrap().0.get(k as usize).copied();
            if let Some(to) = to {
                let _ = s.send_to(body, to).await;
            }
        }
    };
    tokio::select! {
        _ = send_on(&s, c, &ok, number) => {}
        _ = back => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// The two meet at iroh's servers, but no straight way is good enough: nothing gets through.
    #[test]
    #[ignore = "needs the internet"]
    fn a_relay_alone_is_no_way() {
        struct Nobody;
        impl Inside for Nobody {
            fn ports(&self) -> (u16, u16) {
                panic!("let in over a relay")
            }
            fn enters(&self, _: SocketAddr, _: SocketAddr) -> Box<dyn Any + Send> {
                panic!("let in over a relay")
            }
            fn log(&self, line: &str) {
                println!("host: {line}");
            }
        }
        let door = Door::with(SecretKey::generate().to_bytes(), Arc::new(Nobody), Meet::Public, Straight::None).unwrap();
        std::thread::sleep(Duration::from_secs(4));
        assert!(door.address().1.starts_with("https://"));
        let t0 = Instant::now();
        let way = Way::to(door.ep.addr(), Own::new(&Meet::Public, Straight::None), None);
        let why = way.err().unwrap();
        println!("viewer: {why:#} after {:.1?}", t0.elapsed());
        assert_eq!(why.downcast_ref(), Some(&NoWay::NotStraight));
        std::thread::sleep(Duration::from_secs(2));
    }

    /// (One of iroh's, as if it were someone's own: nothing but that server is used.)
    #[test]
    #[ignore = "needs the internet"]
    fn a_server_of_ones_own() {
        // (UDP to this one doesn't get through from China: the addresses are STUN's.)
        const SERVER: &str = "https://aps1-1.relay.n0.iroh.link";
        assert_eq!(Meet::new(SERVER).unwrap(), Meet::Public);
        assert_eq!(Meet::new("https://relay.example.com").unwrap(), Meet::At("https://relay.example.com".parse().unwrap()));
        let t0 = Instant::now();
        assert_eq!(try_server(SERVER), Ok(()));
        println!("tried in {:.1?}", t0.elapsed());
        println!("not there: {}", try_server("https://relay.invalid").unwrap_err());

        let host = Arc::new(Echo::new());
        let at = Meet::At(SERVER.parse().unwrap());
        let door = Door::with(SecretKey::generate().to_bytes(), host, at.clone(), Straight::wanted()).unwrap();
        let (id, server) = door.address();
        assert_eq!(server.parse::<RelayUrl>().unwrap(), SERVER.parse().unwrap());
        // (There at once for whoever has it, and found a moment later.)
        runtime().block_on(door.ep.online());
        let to = EndpointAddr::new(id.parse().unwrap()).with_relay_url(server.parse().unwrap());
        let way = Way::to(to, viewer(at), None).unwrap();
        println!("a straight way after {:.1?}", way.took);
        let nobody = Way::find(&id_of([9; 32]), "").err().unwrap();
        println!("nobody: {nobody:#}");
        assert_eq!(nobody.downcast_ref(), Some(&NoWay::NotThere));
    }

    /// A host that answers with what it gets, and from where it was told that comes.
    struct Echo {
        tcp: std::net::TcpListener,
        udp: std::net::UdpSocket,
        viewers: Mutex<HashMap<SocketAddr, SocketAddr>>,
    }

    impl Echo {
        fn new() -> Echo {
            Echo {
                tcp: std::net::TcpListener::bind(local()).unwrap(),
                udp: std::net::UdpSocket::bind(local()).unwrap(),
                viewers: Mutex::default(),
            }
        }
    }

    impl Inside for Echo {
        fn ports(&self) -> (u16, u16) {
            (self.tcp.local_addr().unwrap().port(), self.udp.local_addr().unwrap().port())
        }
        fn enters(&self, local: SocketAddr, viewer: SocketAddr) -> Box<dyn Any + Send> {
            self.viewers.lock().unwrap().insert(local, viewer);
            Box::new(())
        }
        fn log(&self, line: &str) {
            eprintln!("{line}");
        }
    }

    #[test]
    fn a_session_goes_through() {
        let host = Arc::new(Echo::new());
        let door = Door::with([7; 32], host.clone(), Meet::Nowhere, Straight::Any).unwrap();
        let to = door.ep.addr();
        assert_eq!(door.address().0, id_of([7; 32]));
        let way = Way::to(to, Own::new(&Meet::Nowhere, Straight::Any), None).unwrap();
        let mut b = [0u8; 2048];

        // The control connection, and one for files: the host knows whose they are.
        for _ in 0..2 {
            let mut c = std::net::TcpStream::connect(way.tcp).unwrap();
            c.write_all(b"hello").unwrap();
            let (mut s, from) = host.tcp.accept().unwrap();
            assert!(host.viewers.lock().unwrap().contains_key(&from));
            s.read_exact(&mut b[..5]).unwrap();
            s.write_all(b"welcome").unwrap();
            c.read_exact(&mut b[..7]).unwrap();
            assert_eq!(&b[..7], b"welcome");
            // Closed here, over there too.
            drop(c);
            assert_eq!(s.read(&mut b).unwrap(), 0);
        }

        // Packets as long as uulan's are, from two sockets: the host tells them apart.
        let socks = [(); 2].map(|_| std::net::UdpSocket::bind(local()).unwrap());
        host.udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for (i, s) in socks.iter().enumerate() {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.send_to(&[i as u8; LONGEST], way.udp).unwrap();
            let (n, from) = host.udp.recv_from(&mut b).unwrap();
            assert_eq!((n, b[0]), (LONGEST, i as u8));
            host.udp.send_to(&[i as u8 + 10; LONGEST], from).unwrap();
        }
        for (i, s) in socks.iter().enumerate() {
            assert_eq!((s.recv(&mut b).unwrap(), b[0]), (LONGEST, i as u8 + 10));
        }

        // The host closes its door: the viewer hears of it.
        drop(door);
        let t0 = Instant::now();
        while way.open() {
            assert!(t0.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
