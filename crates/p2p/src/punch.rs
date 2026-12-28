//! Ways through routers that iroh doesn't find by itself. iroh sends from its one port to the ports it
//! is told; that isn't enough where a network changes ports (see `ports`), nor where a router takes the
//! other end's first packet, coming before this end's, for something else and gives this end another
//! port (Linux does, if it doesn't drop what nobody asked for).
//!
//! So the two tell each other over the server how their networks are, and try with new sockets, as
//! frp, EasyTier and Tailscale do:
//!  - one end keeps its port: it opens its router for the ports that the other one's next sockets may
//!    have. That's a few blocks at most, or any: then 256 sockets against 2048 ports meet soon.
//!  - both count: each sends from many sockets to the one port that the other's count will come to.
//!  - both keep theirs: one opens its router first, with a packet that ends before the other's.
//!  - nothing of that will do: over TCP (see `tcp`).
//!
//! The pair of sockets that hear of each other is iroh's from then on (`Hole`), under a name: an
//! address that means something at this end only. (One that the other end gave might be somebody else's.)

use crate::ports::{self, Net, BLOCK};
use crate::tcp::{self, Stream};
use crate::{card, stun};
use anyhow::{Context as _, Result};
use iroh::endpoint::Connection;
use iroh::Endpoint;
use netwatch::Detour;
use std::collections::HashSet;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, Weak};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{interval, sleep, timeout};

/// (The last one over TCP.)
const ROUNDS: u8 = 5;
/// iroh by itself, where it can do it; and how long it may take to use the pair found.
const IROH: Duration = Duration::from_millis(2500);
/// How many ports are opened after a count and before it, and after the highest seen of a block; then
/// the whole blocks. (Others behind the same address use some, too.)
const AFTER: u16 = 160;
const BEFORE: u16 = 64;
const HIGHER: u16 = 32;
/// Sockets of an end with blocks, and of one whose ports may be any.
pub const COUNTED: usize = 16;
const ANY: usize = 256;
/// Ports opened for those: with so many, one is right 98 % of the times; and as many more meanwhile.
pub const FIRST: usize = 1024;
pub const OPENED: usize = 2 * FIRST;
/// Sockets where both count, and the one after the other's count that they send to.
pub const BOTH: usize = 64;
pub const AHEAD: u16 = 24;
/// Asked again after so long.
const AGAIN: Duration = Duration::from_millis(250);
/// Of the packet that only opens the router here: past the routers of this end, not to the other's.
pub const HOPS: [u32; 2] = [7, 4];
/// A pair is kept this long without a connection, for the next one.
const KEPT: Duration = Duration::from_secs(30);

// ---- what they tell each other ----

/// The first byte. (1: a version that was never released.)
const VERSION: u8 = 2;
pub type Token = [u8; 12];

#[derive(Clone, Debug, PartialEq)]
pub enum Theirs {
    Fixed(Vec<SocketAddr>),
    Counts(Vec<SocketAddr>),
    Any(Vec<SocketAddr>, RangeInclusive<u16>),
    Silent,
}

#[derive(Clone, Debug, PartialEq)]
struct Told {
    round: u8,
    net: Theirs,
    /// What this end's sockets are to be asked with.
    token: Token,
    /// What this end is going to know the other by: iroh there is to say that it is found here.
    name: SocketAddr,
}

impl Told {
    /// u8 version, u8 round, 12 bytes token, u8 kind (0 fixed, 1 counts, 2 any, 3 silent), u8 count, then
    /// addresses (IPv4, u16 port, big-endian): the name, and those of the kind (of any: the first and
    /// the last port, and after them u8 count and those seen). More may follow one day.
    fn message(&self) -> Vec<u8> {
        let (kind, addrs) = match &self.net {
            Theirs::Fixed(all) => (0, all.clone()),
            Theirs::Counts(all) => (1, all.clone()),
            Theirs::Any(seen, r) => (2, [*r.start(), *r.end()].map(|p| SocketAddr::new(seen[0].ip(), p)).to_vec()),
            Theirs::Silent => (3, vec![]),
        };
        let mut m = [&[VERSION, self.round], &self.token[..], &[kind, addrs.len() as u8]].concat();
        let put = |m: &mut Vec<u8>, a: SocketAddr| {
            let IpAddr::V4(ip) = a.ip() else { return };
            m.extend(ip.octets());
            m.extend(a.port().to_be_bytes());
        };
        std::iter::once(self.name).chain(addrs).for_each(|a| put(&mut m, a));
        if let Theirs::Any(seen, _) = &self.net {
            m.push(seen.len() as u8);
            seen.iter().for_each(|a| put(&mut m, *a));
        }
        m
    }

    fn read(m: &[u8]) -> Option<Told> {
        let (&[VERSION, round], rest) = m.split_first_chunk()? else { return None };
        let (&token, rest) = rest.split_first_chunk()?;
        let (&[kind, n], rest) = rest.split_first_chunk()?;
        let read = |b: &[u8]| b.chunks_exact(6).map(|a| SocketAddr::from(([a[0], a[1], a[2], a[3]], u16::from_be_bytes([a[4], a[5]])))).collect::<Vec<_>>();
        let (addrs, rest) = rest.split_at_checked(6 * (1 + n as usize))?;
        let mut addrs = read(addrs);
        let name = addrs.remove(0);
        if !addrs.iter().all(fine) || !is_name(&name) {
            return None;
        }
        // (Older versions don't say them.)
        let seen = || Some(read(rest.get(1..1 + 6 * *rest.first()? as usize)?)).filter(|s| !s.is_empty() && s.len() <= ports::SEEN && s.iter().all(fine));
        let net = match (kind, &addrs[..]) {
            (0, [_, ..]) => Theirs::Fixed(addrs),
            (1, [a, ..]) if addrs.len() <= ports::BLOCKS && addrs.iter().all(|b| a.ip() == b.ip()) => Theirs::Counts(addrs),
            (2, [a, b]) if a.port() <= b.port() => Theirs::Any(seen().unwrap_or(vec![*a]), a.port()..=b.port()),
            _ => Theirs::Silent,
        };
        Some(Told { round, net, token, name })
    }
}

/// Nobody is sent to somewhere at home, or to a service.
pub fn fine(a: &SocketAddr) -> bool {
    stun::public(a) && a.port() >= 1024
}

/// Any bytes.
pub fn some<const N: usize>() -> Result<[u8; N]> {
    let mut any = [0; N];
    getrandom::fill(&mut any)?;
    Ok(any)
}

/// The router there is open for this round.
pub fn opened(m: &[u8], round: u8) -> Option<()> {
    (m == [VERSION, round]).then_some(())
}

/// Names are addresses that nobody has (they are for examples), so none is taken for somebody else's.
const NAMES: [u8; 3] = [192, 0, 2];

fn new_name() -> Result<SocketAddr> {
    let any = some::<3>()?;
    let [a, b, c] = NAMES;
    Ok((Ipv4Addr::new(a, b, c, any[0]), u16::from_be_bytes([any[1], any[2]]) | 1024).into())
}

fn is_name(a: &SocketAddr) -> bool {
    matches!(a.ip(), IpAddr::V4(ip) if ip.octets()[..3] == NAMES) && a.port() >= 1024
}

pub async fn say(c: &Connection, message: &[u8]) -> Result<()> {
    let mut tx = c.open_uni().await?;
    tx.write_all(message).await?;
    Ok(tx.finish()?)
}

/// What the other end says, in whatever order it arrives.
pub struct Hears<'a> {
    c: &'a Connection,
    early: Vec<Vec<u8>>,
}

impl Hears<'_> {
    pub async fn that<T>(&mut self, is: impl Fn(&[u8]) -> Option<T>) -> Result<T> {
        if let Some((i, t)) = self.early.iter().enumerate().find_map(|(i, m)| Some((i, is(m)?))) {
            self.early.swap_remove(i);
            return Ok(t);
        }
        loop {
            let m = self.c.accept_uni().await?.read_to_end(256).await?;
            match is(&m) {
                Some(t) => return Ok(t),
                None if self.early.len() < 8 => self.early.push(m),
                None => {}
            }
        }
    }
}

// ---- the packets between the sockets, shaped like STUN ----

/// "Do you hear me?", from the end that chooses the pair; the answer; and that it is this pair.
const ASK: [u8; 2] = [0, 1];
const ANSWER: [u8; 2] = [1, 1];
pub const THIS: [u8; 2] = [0, 0x11];

/// `token`: what whoever gets it is to be asked with. (None: it only opens the router.)
pub fn packet(what: [u8; 2], token: Option<&Token>) -> [u8; 20] {
    let mut m = [0; 20];
    m[..2].copy_from_slice(&what);
    m[4..8].copy_from_slice(&stun::COOKIE);
    m[8..].copy_from_slice(token.unwrap_or(&[0; 12]));
    m
}

/// The next packet with `token` that one of them gets: which one, from where, and what it is.
async fn next(socks: &[UdpSocket], token: &Token) -> (usize, SocketAddr, [u8; 2]) {
    let one = std::future::poll_fn(|cx| {
        for (i, s) in socks.iter().enumerate() {
            let mut b = [0; 64];
            loop {
                let mut b = tokio::io::ReadBuf::new(&mut b);
                match s.poll_recv_from(cx, &mut b) {
                    Poll::Ready(Ok(from)) if b.filled().len() == 20 && b.filled()[8..] == token[..] => {
                        return Poll::Ready((i, from, [b.filled()[0], b.filled()[1]]));
                    }
                    // (Also that an earlier packet didn't arrive.)
                    Poll::Ready(_) => {}
                    Poll::Pending => break,
                }
            }
        }
        Poll::Pending
    });
    // (Or tokio would let it ask 128 of them at a time.)
    tokio::task::unconstrained(one).await
}

// ---- finding a pair ----

/// One end's part in a round.
struct Part {
    socks: Vec<UdpSocket>,
    /// This end chooses the pair: it sends from all its sockets to these.
    asks: Vec<SocketAddr>,
    /// The router here is opened for these.
    opens: Vec<SocketAddr>,
    /// How far the packets that open it get.
    hops: Option<u32>,
    /// The other end is told, or waits to hear, that so many are open: a router that knows its packets
    /// already may give this end another port for the answer.
    first: Option<usize>,
    within: Duration,
}

/// None: with networks like these there is nothing to try.
fn part(net: Net, theirs: &Theirs, viewer: bool, round: u8) -> Option<Part> {
    let within = Duration::from_millis(2500);
    // (Tried in vain: maybe it lets only packets on that get there, or somebody on the way minds many.)
    let hops = HOPS.get(round as usize / 2).copied().filter(|_| round % 2 == 0);
    let p = Part { socks: vec![], asks: vec![], opens: vec![], hops, first: None, within };
    let long = Duration::from_millis(4000);
    // (Where there are several addresses, it may well take another round: soon.)
    let any = |seen: &[SocketAddr]| if ips(seen).len() > 1 { Duration::from_millis(3000) } else { long };
    Some(match (net, theirs) {
        (Net::Fixed(s, _), Theirs::Fixed(to)) => {
            let asks = viewer == (round % 2 == 1);
            let (asks, opens) = if asks { (to.clone(), vec![]) } else { (vec![], to.clone()) };
            Part { socks: vec![s], asks, opens, hops: HOPS.get(round as usize).copied(), first: Some(to.len()), ..p }
        }
        (Net::Fixed(s, _), Theirs::Counts(seen)) => {
            let (opens, first) = likely(seen);
            Part { socks: vec![s], opens, first: Some(first), within: long, ..p }
        }
        (Net::Fixed(s, _), Theirs::Any(seen, ports)) => {
            let several = if ips(seen).len() > 1 { 2 } else { 1 };
            let opens = anywhere(seen, ports.clone(), OPENED * several);
            Part { socks: vec![s], first: Some(opens.len().min(FIRST * several)), opens, within: any(seen), ..p }
        }
        (Net::Counts(_), Theirs::Fixed(to)) => Part { socks: card::sockets(COUNTED), asks: to[..1].to_vec(), first: Some(0), within: long, ..p },
        (Net::Any(seen, _), Theirs::Fixed(to)) => Part { socks: card::sockets(ANY), asks: to[..1].to_vec(), first: Some(0), within: any(&seen), ..p },
        (Net::Counts(_), Theirs::Counts(seen)) => {
            let to = vec![SocketAddr::new(seen[0].ip(), seen[0].port().checked_add(AHEAD)?)];
            let (asks, opens) = if viewer { (to, vec![]) } else { (vec![], to) };
            Part { socks: card::sockets(BOTH), asks, opens, ..p }
        }
        _ => return None,
    })
}

/// Where the next ones of the end that saw those are, the likeliest first; and how many are in blocks
/// that were seen. (The others are next to them.)
pub fn likely(seen: &[SocketAddr]) -> (Vec<SocketAddr>, usize) {
    let last = seen[0].port();
    let mut ports: Vec<u16> = (last..=last.saturating_add(AFTER)).skip(1).collect();
    ports.extend(last.saturating_sub(BEFORE)..=last);
    for a in &seen[1..] {
        ports.extend(a.port()..=a.port().saturating_add(HIGHER));
    }
    let mut known = HashSet::new();
    ports.retain(|p| *p >= 1024 && known.insert(*p));
    let mut blocks = |to: i32| {
        for a in seen {
            let start = (a.port() / BLOCK) as i32 + to;
            let Ok(start) = u16::try_from(start * BLOCK as i32) else { continue };
            ports.extend((start..=start + (BLOCK - 1)).filter(|p| *p >= 1024 && known.insert(*p)));
        }
        ports.len()
    };
    let first = blocks(0);
    blocks(1);
    blocks(-1);
    (ports.into_iter().map(|p| SocketAddr::new(seen[0].ip(), p)).collect(), first)
}

/// The different addresses in there.
pub fn ips(seen: &[SocketAddr]) -> Vec<IpAddr> {
    let mut known = HashSet::new();
    seen.iter().map(|a| a.ip()).filter(|ip| known.insert(*ip)).collect()
}

/// `most` places where the next ones may be of an end whose ports may be any. First in the blocks that
/// it was seen in: a carrier with several addresses often has a few for each line on each of them. If
/// not, these are as good as any others.
pub fn anywhere(seen: &[SocketAddr], ports: RangeInclusive<u16>, most: usize) -> Vec<SocketAddr> {
    let mut known = HashSet::new();
    let blocks: Vec<_> = seen.iter().map(|a| (a.ip(), a.port() / BLOCK * BLOCK)).filter(|b| known.insert(*b)).collect();
    let near = (0..BLOCK).flat_map(|i| blocks.iter().map(move |(ip, start)| SocketAddr::new(*ip, start + i)));
    let each: Vec<_> = ips(seen).into_iter().map(|ip| (ip, some_of(ports.clone()))).collect();
    let any = (0..OPENED).flat_map(|i| each.iter().filter_map(move |(ip, ports)| Some(SocketAddr::new(*ip, *ports.get(i)?))));
    let mut known = HashSet::new();
    near.chain(any).filter(|a| a.port() >= 1024 && known.insert(*a)).take(most).collect()
}

/// `OPENED` of them, any.
pub fn some_of(ports: RangeInclusive<u16>) -> Vec<u16> {
    let mut ports: Vec<_> = ports.collect();
    let n = ports.len().min(OPENED);
    let mut any = vec![0; 4 * n];
    let _ = getrandom::fill(&mut any);
    for (i, r) in any.chunks_exact(4).enumerate() {
        let r = u32::from_le_bytes(r.try_into().unwrap()) as usize;
        let left = ports.len() - i;
        ports.swap(i, i + r % left);
    }
    ports.truncate(n);
    ports
}

/// The socket of this end that hears of one of the other end, and where that one is.
/// `opened`: the first ones are.
/// `came`: from where the first packet of the other end came, even if there is no pair after it.
async fn meet(part: Part, mine: &Token, theirs: &Token, opened: oneshot::Sender<()>, came: &Mutex<Option<SocketAddr>>) -> (UdpSocket, SocketAddr) {
    let Part { mut socks, asks, opens, hops, first, .. } = part;
    let mut opened = Some(opened);
    let chooses = !asks.is_empty();
    let heard = AtomicBool::new(false);
    let sending = async {
        let mut again = interval(AGAIN);
        loop {
            again.tick().await;
            let packet = packet(ASK, Some(theirs));
            for (n, s) in socks.iter().enumerate() {
                for to in &asks {
                    let _ = s.try_send_to(&packet, *to);
                }
                if n % 16 == 15 {
                    sleep(Duration::from_millis(1)).await;
                }
            }
            if !chooses {
                std::future::pending().await
            }
        }
    };
    let opening = async {
        let far = |hops: u32| socks.iter().for_each(|s| drop(s.set_ttl(hops)));
        if let Some(hops) = hops {
            far(hops);
        }
        // (Where there are several sockets, each is to have a port of its own for the place.)
        for n in 0..opens.len() * socks.len() {
            if heard.load(Relaxed) {
                break;
            }
            let _ = socks[n % socks.len()].try_send_to(&packet(THIS, None), opens[n / socks.len()]);
            if n % 8 == 7 {
                sleep(Duration::from_millis(2)).await;
            }
            if first == Some(n + 1) {
                let _ = opened.take().map(|o| o.send(()));
            }
        }
        if hops.is_some() {
            far(64);
        }
        std::future::pending().await
    };
    let hearing = async {
        loop {
            let (i, from, what) = next(&socks, mine).await;
            came.lock().unwrap().get_or_insert(from);
            match what {
                ASK => {
                    if !heard.swap(true, Relaxed) && hops.is_some() {
                        let _ = socks[i].set_ttl(64);
                    }
                    let _ = socks[i].try_send_to(&packet(ANSWER, Some(theirs)), from);
                }
                ANSWER if chooses => {
                    let _ = socks[i].try_send_to(&packet(THIS, Some(theirs)), from);
                    return (i, from);
                }
                THIS if !chooses => return (i, from),
                _ => {}
            }
        }
    };
    let (i, there) = tokio::select! {
        found = hearing => found,
        () = sending => unreachable!(),
        () = opening => unreachable!(),
    };
    (socks.swap_remove(i), there)
}

/// Whether an end whose network seems to keep ports is to do as if it didn't: where it has `several`
/// addresses, unless the other end's `changes` as well. Otherwise after that was in vain: nothing tells
/// then which of the two is wrong. So one does and the other doesn't, by turns.
fn doubts(round: u8, viewer: bool, several: bool, changes: bool) -> bool {
    match (several, changes) {
        // (Neither has heard of the other yet.)
        (true, _) if round == 0 => viewer,
        (true, false) => true,
        (true, true) => viewer == (round % 2 == 1),
        (false, true) => false,
        (false, false) => round >= 2 && viewer == (round == 2),
    }
}

/// Looks for a pair, round after round, and puts it in `hole` for iroh to use. `net`: how the network
/// here is. Returns when all was tried.
pub async fn through(ep: &Endpoint, c: &Connection, viewer: bool, net: JoinHandle<Net>, hole: &Mutex<Option<Arc<Hole>>>, how: &Mutex<String>) -> Result<()> {
    let main = ep.bound_sockets().into_iter().find(|a| a.is_ipv4()).and_then(netwatch::socket_on).context("no IPv4")?;
    let mut hears = Hears { c, early: Vec::new() };
    let mut first = Some(net.await?);
    let mut changes = false;
    for round in 0..ROUNDS {
        let net = match first.take() {
            Some(net) => net,
            None => ports::here(ep).await,
        };
        let net = match net {
            Net::Fixed(_, seen) if doubts(round, viewer, seen.len() > 1, changes) => ports::after_all(ep, &seen).await,
            net => net,
        };
        let name = new_name()?;
        let mine = Told { round, net: (&net).into(), token: some()?, name };
        let message = mine.message();
        let (_, theirs) = tokio::try_join!(say(c, &message), hears.that(|m| Told::read(m).filter(|t| t.round == round)))?;
        changes |= round < 2 && !matches!(&theirs.net, Theirs::Fixed(all) if all.len() == 1);
        let began = Instant::now();
        let note = |what: String| *how.lock().unwrap() += &what;
        let sep = if round == 0 { "" } else { "; " };
        note(format!("{sep}round {round}: {} here, {} there", mine.net.shown(), theirs.net.shown()));
        // (iroh, which the viewer's starts, tries where the other end says it is; and at once, when
        // there is something new.)
        let here = if viewer { None } else { Some(Here::new(ep, theirs.name).await) };
        let put = async |way: Arc<dyn Detour>, real| {
            let here = match here {
                Some(here) => here,
                None => Here::new(ep, theirs.name).await,
            };
            *hole.lock().unwrap() = Some(Hole::new(main.clone(), way, name, real, here));
        };
        // (Over UDP it didn't work, though it should have: perhaps somebody on the way minds.)
        let Some(part) = part(net, &theirs.net, viewer, round).filter(|_| round + 1 < ROUNDS) else {
            if let Some(s) = tcp::meet(ep, c, &mut hears, viewer, round, &note).await? {
                let real = s.peer_addr()?;
                note(format!(", met {real}"));
                put(Arc::new(Stream::new(s, name)), real).await;
            }
            sleep(IROH).await;
            continue;
        };
        if part.first.is_some() && !part.asks.is_empty() {
            let _ = timeout(part.within, hears.that(|m| opened(m, round))).await;
        }
        let (within, chooses) = (part.within, !part.asks.is_empty());
        let came = Mutex::new(None);
        let met = async {
            let (tell, told) = oneshot::channel();
            let opened = async {
                if told.await.is_ok() {
                    let _ = say(c, &[VERSION, round]).await;
                }
                std::future::pending().await
            };
            tokio::select! {
                pair = meet(part, &mine.token, &theirs.token, tell, &came) => pair,
                () = opened => unreachable!(),
            }
        };
        let met = timeout(within, met).await;
        let ms = began.elapsed().as_millis();
        // (Then iroh didn't take it, or not in time, if there is another round.)
        note(match (&met, *came.lock().unwrap()) {
            (Ok((_, real)), _) => format!(", met {real} after {ms} ms"),
            (_, Some(from)) => format!(", only heard {from}, {ms} ms"),
            _ => format!(", heard nothing, {ms} ms"),
        });
        let Ok((s, real)) = met else { continue };
        let pair = Arc::new(Pair { s: netwatch::UdpSocket::from_std(s.into_std()?)?, real, name });
        put(pair.clone(), real).await;
        let used = Instant::now() + IROH;
        while chooses && Instant::now() < used {
            sleep(Duration::from_millis(50)).await;
            pair.say(&packet(THIS, Some(&theirs.token)));
        }
        // (It stays there until another one is found: the other end may be on it already.)
        sleep(used.saturating_duration_since(Instant::now())).await;
    }
    Ok(())
}

impl From<&Net> for Theirs {
    fn from(n: &Net) -> Theirs {
        match n {
            Net::Fixed(_, all) => Theirs::Fixed(all.clone()),
            Net::Counts(all) => Theirs::Counts(all.clone()),
            Net::Any(seen, r) => Theirs::Any(seen.clone(), r.clone()),
            Net::Silent => Theirs::Silent,
        }
    }
}

impl Theirs {
    /// The same with the addresses.
    fn shown(&self) -> String {
        let (Theirs::Fixed(all) | Theirs::Counts(all) | Theirs::Any(all, _)) = self else { return self.name().into() };
        let some: Vec<_> = all.iter().take(12).map(|a| a.to_string()).collect();
        format!("{} ({})", self.name(), some.join(" "))
    }

    /// For the log.
    pub fn name(&self) -> &'static str {
        match self {
            Theirs::Fixed(_) => "fixed ports",
            Theirs::Counts(_) => "counted ports",
            Theirs::Any(..) => "any ports",
            Theirs::Silent => "no UDP",
        }
    }
}

// ---- iroh's from then on ----

/// iroh says that this end is found there, too, until it is dropped.
struct Here(Endpoint, SocketAddr);

impl Here {
    async fn new(ep: &Endpoint, name: SocketAddr) -> Here {
        ep.add_external_addr(name).await;
        Here(ep.clone(), name)
    }
}

impl Drop for Here {
    fn drop(&mut self) {
        let Here(ep, name) = self;
        let (ep, name) = (ep.clone(), *name);
        crate::runtime().spawn(async move { ep.remove_external_addr(&name).await });
    }
}

/// A way through the routers, until it is dropped: what iroh sends to `name` takes it.
pub struct Hole {
    main: Arc<netwatch::UdpSocket>,
    way: Arc<dyn Detour>,
    name: SocketAddr,
    real: SocketAddr,
    _here: Here,
}

/// Those there are.
static HOLES: Mutex<Vec<Weak<Hole>>> = Mutex::new(Vec::new());

impl Hole {
    fn new(main: Arc<netwatch::UdpSocket>, way: Arc<dyn Detour>, name: SocketAddr, real: SocketAddr, here: Here) -> Arc<Hole> {
        main.set_detour(name, way.clone());
        let hole = Arc::new(Hole { main, way, name, real, _here: here });
        let mut all = HOLES.lock().unwrap();
        all.retain(|h| h.strong_count() > 0);
        all.push(Arc::downgrade(&hole));
        hole
    }
}

impl Drop for Hole {
    fn drop(&mut self) {
        self.main.end_detour(&self.way);
    }
}

/// Keeps the way that a connection takes, if it is one of these, and a moment longer.
pub struct Keep(Option<Arc<Hole>>);

/// `there`: where iroh has the other end. With where it really is.
pub fn keep(there: SocketAddr) -> (SocketAddr, Keep) {
    let hole = HOLES.lock().unwrap().iter().filter_map(Weak::upgrade).find(|h| h.name == there);
    (hole.as_ref().map_or(there, |h| h.real), Keep(hole))
}

impl Drop for Keep {
    fn drop(&mut self) {
        if let Some(hole) = self.0.take() {
            crate::runtime().spawn(async move {
                sleep(KEPT).await;
                drop(hole);
            });
        }
    }
}

#[derive(Debug)]
struct Pair {
    s: netwatch::UdpSocket,
    real: SocketAddr,
    name: SocketAddr,
}

impl Pair {
    fn say(&self, packet: &[u8]) {
        let t = netwatch::noq_udp::Transmit { destination: self.real, ecn: None, contents: packet, segment_size: None, src_ip: None };
        let _ = self.s.try_send_noq(&t);
    }
}

impl Detour for Pair {
    fn poll_send(&self, cx: &mut Context, t: &netwatch::noq_udp::Transmit<'_>) -> Poll<io::Result<()>> {
        self.s.poll_send_noq(cx, &netwatch::noq_udp::Transmit { destination: self.real, src_ip: None, ..t.clone() })
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [netwatch::noq_udp::RecvMeta]) -> Poll<io::Result<usize>> {
        let n = ready!(self.s.poll_recv_noq(cx, bufs, meta))?;
        for m in meta[..n].iter_mut().filter(|m| m.addr == self.real) {
            m.addr = self.name;
        }
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_end_at_a_time_doubts_its_network() {
        for (viewers, hosts) in [(false, false), (true, false), (false, true), (true, true)] {
            let each: Vec<_> = (0..ROUNDS - 1).map(|r| (doubts(r, true, viewers, hosts), doubts(r, false, hosts, viewers))).collect();
            assert!(each[0] == (viewers, false) && each.iter().all(|(v, h)| !(*v && *h)), "{each:?}");
            // The one that has reason to, or both in turn.
            let ever = (each.iter().any(|b| b.0), each.iter().any(|b| b.1));
            assert_eq!(ever, if viewers == hosts { (true, true) } else { (viewers, hosts) });
        }
    }

    #[test]
    fn what_is_told() {
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let a = at("203.0.113.5:27248");
        let nets = [Theirs::Fixed(vec![a]), Theirs::Fixed(vec![a, at("198.51.100.7:2000")]), Theirs::Counts(vec![a, at("203.0.113.5:7000")]), Theirs::Any(vec![a, at("203.0.113.9:7000")], 1024..=u16::MAX), Theirs::Silent];
        for net in nets {
            let told = Told { round: 2, net, token: [7; 12], name: new_name().unwrap() };
            let m = told.message();
            assert_eq!(Told::read(&m), Some(told));
            assert_eq!(Told::read(&[&m[..], b"more"].concat()), Told::read(&m));
            // (What older versions say of any ports ends before the addresses.)
            let least = if m[14] == 2 { 16 + 3 * 6 } else { m.len() };
            assert!((0..least).all(|n| Told::read(&m[..n]).is_none()));
            assert!((least..m.len()).all(|n| matches!(Told::read(&m[..n]).unwrap().net, Theirs::Any(s, r) if s == [SocketAddr::new(a.ip(), 1024)] && r == (1024..=u16::MAX))));
        }
        // Nobody is sent to somewhere at home, or to a service.
        for no in ["192.168.0.1:27248", "127.0.0.1:27248", "203.0.113.5:53"] {
            let told = Told { round: 0, net: Theirs::Counts(vec![at(no)]), token: [7; 12], name: new_name().unwrap() };
            assert_eq!(Told::read(&told.message()), None, "{no}");
            let told = Told { round: 0, net: Theirs::Silent, token: [7; 12], name: at(no) };
            assert_eq!(Told::read(&told.message()), None, "{no}");
        }
    }

    #[test]
    fn ports_to_open() {
        let seen = [30206, 30206, 23463].map(|p| SocketAddr::from(([203, 0, 113, 5], p)));
        let (all, first) = likely(&seen);
        let all: Vec<_> = all.iter().map(|a| a.port()).collect();
        assert_eq!(all[..2], [30207, 30208]);
        // Both blocks and after the end of the first; then those beside them.
        assert!((29952..=30366).chain(23296..=23551).all(|p| all[..first].contains(&p)));
        assert_eq!(all.iter().collect::<HashSet<_>>(), (29696..=30463).chain(23040..=23807).collect::<Vec<_>>().iter().collect());
        assert_eq!(all.len(), 6 * 256);
        let last = [65000, 1030].map(|p| SocketAddr::from(([203, 0, 113, 5], p)));
        assert!(likely(&last).0.iter().all(|a| a.port() >= 1024));
        // On several addresses: the blocks seen first, and no place twice.
        let on = |n: u8, p: u16| SocketAddr::from(([203, 0, 113, n], p));
        let all = anywhere(&[on(1, 7000), on(2, 9001), on(1, 7001)], 1024..=u16::MAX, 4096);
        assert_eq!(all.iter().collect::<HashSet<_>>().len(), 4096);
        assert!((6912..7168).all(|p| all[..512].contains(&on(1, p))) && (8960..9216).all(|p| all[..512].contains(&on(2, p))));
        assert_eq!(anywhere(&[on(1, 7000)], 6912..=7167, 2048).len(), 256);
        let mut few = some_of(2000..=2100);
        few.sort();
        assert_eq!(few, (2000..=2100).collect::<Vec<_>>());
        let mut many = some_of(1024..=u16::MAX);
        many.sort();
        many.dedup();
        assert_eq!(many.len(), OPENED);
    }
}
