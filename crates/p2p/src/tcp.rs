//! A way over TCP, where none over UDP leads through: networks that let no UDP out, or change ports for
//! UDP only. Both ends connect to each other from the port that they listen on, at the same time.
//! iroh's packets go over it one after the other, so what gets lost holds the later ones up.

use crate::punch::{fine, opened, say, some, Hears, Token};
use crate::{card, stun};
use anyhow::Result;
use iroh::endpoint::Connection;
use iroh::Endpoint;
use netwatch::noq_udp::{RecvMeta, Transmit};
use netwatch::Detour;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

/// They say what address one has, over TCP too. (Those in China that do for UDP don't.)
const SERVERS: [(&str, u16); 5] = [
    ("turn.cloud-rtc.com", 80),
    ("turn.cloudflare.com", 3478),
    ("stun.nextcloud.com", 443),
    ("stun.freeswitch.org", 3478),
    ("stun.sonetel.com", 3478),
];
/// Until two of them have.
const ASKED: Duration = Duration::from_millis(1500);
/// Both have the other's address: until they are connected.
const WITHIN: Duration = Duration::from_millis(3500);
/// Where a network counts its ports: so many of the next ones.
const NEXT: u16 = 8;
/// Waiting to be sent, at most: what comes then is lost, as in a router.
pub const QUEUE: usize = 128;
/// Longer ones aren't iroh's, nor a browser's.
pub const LONGEST: usize = 2048;

/// This end's port, seen from outside as (one of) those. It is as long as the connections to the
/// servers are.
pub struct Port {
    listens: TcpSocket,
    pub port: u16,
    pub seen: Vec<SocketAddr>,
    _open: Vec<TcpStream>,
}

/// One of several with the same port.
pub fn socket(port: u16) -> io::Result<TcpSocket> {
    let s = TcpSocket::new_v4()?;
    s.set_reuseaddr(true)?;
    #[cfg(unix)]
    s.set_reuseport(true)?;
    // (More would only be waiting there.)
    let _ = s.set_send_buffer_size(512 << 10);
    card::keep_to(&socket2::SockRef::from(&s))?;
    s.bind((Ipv4Addr::UNSPECIFIED, port).into())?;
    Ok(s)
}

pub async fn port(ep: &Endpoint) -> Result<Port> {
    let listens = socket(0)?;
    let port = listens.local_addr()?.port();
    let names = ep.dns_resolver()?.clone();
    let mut all = JoinSet::new();
    for (host, at) in SERVERS {
        let names = names.clone();
        all.spawn(async move {
            let ip = names.lookup_ipv4(host, ASKED).await.ok()?.next()?;
            let mut s = socket(port).ok()?.connect((ip, at).into()).await.ok()?;
            Some((stun::over_tcp(&mut s).await?, s))
        });
    }
    let (mut seen, mut open) = (Vec::new(), Vec::new());
    let _ = timeout(ASKED, async {
        while let Some(one) = all.join_next().await {
            let Ok(Some((addr, s))) = one else { continue };
            seen.push(addr);
            open.push(s);
            if seen.len() == 2 {
                break;
            }
        }
    })
    .await;
    Ok(Port { listens, port, seen: next(seen), _open: open })
}

/// Where the next connection comes from, going by those.
fn next(mut seen: Vec<SocketAddr>) -> Vec<SocketAddr> {
    seen.sort();
    seen.dedup();
    match seen[..] {
        [a, b] if a.ip() == b.ip() && b.port() - a.port() <= NEXT => {
            (1..=NEXT).filter_map(|n| Some(SocketAddr::new(b.ip(), b.port().checked_add(n)?))).collect()
        }
        [a, b] if a.ip() == b.ip() => Vec::new(),
        _ => seen,
    }
}

/// u8 3, u8 round, 12 bytes token, u8 count, then the addresses (IPv4, u16 port, big-endian).
fn message(round: u8, token: &Token, seen: &[SocketAddr]) -> Vec<u8> {
    let mut m = [&[3, round], &token[..], &[seen.len() as u8]].concat();
    for a in seen {
        let SocketAddr::V4(a) = a else { continue };
        m.extend(a.ip().octets());
        m.extend(a.port().to_be_bytes());
    }
    m
}

fn read(m: &[u8], round: u8) -> Option<(Token, Vec<SocketAddr>)> {
    let (&[3, r], rest) = m.split_first_chunk()? else { return None };
    let (&token, rest) = rest.split_first_chunk()?;
    let (&n, rest) = rest.split_first()?;
    let addrs = rest.chunks_exact(6).take(n.min(NEXT as u8) as usize);
    let addrs = addrs.map(|a| SocketAddr::from(([a[0], a[1], a[2], a[3]], u16::from_be_bytes([a[4], a[5]]))));
    Some((token, addrs.filter(fine).collect())).filter(|_| r == round)
}

/// Is the other end there? Each says the token it was given; then the viewer takes this connection.
async fn is_it(mut s: TcpStream, mine: Token, theirs: Token, viewer: bool) -> io::Result<TcpStream> {
    s.set_nodelay(true)?;
    s.write_all(&theirs).await?;
    let mut b = Token::default();
    s.read_exact(&mut b).await?;
    if b != mine || (!viewer && s.read_u8().await? != 1) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(s)
}

/// A connection straight to the other end. None: there is no way. `note`: for the log.
pub async fn meet(ep: &Endpoint, c: &Connection, hears: &mut Hears<'_>, viewer: bool, round: u8, note: &impl Fn(String)) -> Result<Option<TcpStream>> {
    let Port { listens, port, seen, _open } = port(ep).await?;
    let mine: Token = some()?;
    let message = message(round, &mine, &seen);
    let (_, (theirs, to)) = tokio::try_join!(say(c, &message), hears.that(|m| read(m, round)))?;
    note(format!(", over TCP {seen:?} here, {to:?} there"));
    if seen.is_empty() && to.is_empty() {
        return Ok(None);
    }
    // One end's router first, as over UDP: the packet doesn't get to the other's, but the next one (a
    // second later) would.
    let opens = viewer == (round % 2 == 0);
    if !opens {
        let _ = timeout(Duration::from_secs(1), hears.that(|m| opened(m, round))).await;
    }
    let connect = move |to: SocketAddr, first: bool| async move {
        let s = socket(port)?;
        let sock = socket2::SockRef::from(&s).try_clone()?;
        if first {
            sock.set_ttl_v4(crate::punch::HOPS[0])?;
        }
        let far = async {
            sleep(Duration::from_millis(100)).await;
            let _ = sock.set_ttl_v4(64);
            std::future::pending().await
        };
        let s = tokio::select! { s = s.connect(to) => s?, () = far => unreachable!() };
        let _ = socket2::SockRef::from(&s).set_ttl_v4(64);
        is_it(s, mine, theirs, viewer).await
    };
    let mut all = JoinSet::new();
    for to in to {
        all.spawn(async move {
            let mut first = opens;
            loop {
                if let Ok(s) = connect(to, std::mem::take(&mut first)).await {
                    return s;
                }
                // (Refused, or too early.)
                sleep(Duration::from_millis(200)).await;
            }
        });
    }
    if opens {
        sleep(Duration::from_millis(20)).await;
        say(c, &[2, round]).await?;
    }
    let listens = listens.listen(16)?;
    let met = async {
        loop {
            tokio::select! {
                Some(Ok(s)) = all.join_next() => return s,
                Ok((s, _)) = listens.accept() => drop(all.spawn(async move {
                    match is_it(s, mine, theirs, viewer).await {
                        Ok(s) => s,
                        Err(_) => std::future::pending().await,
                    }
                })),
                else => sleep(Duration::from_millis(50)).await,
            }
        }
    };
    let Ok(mut s) = timeout(WITHIN, met).await else { return Ok(None) };
    if viewer && s.write_u8(1).await.is_err() {
        return Ok(None);
    }
    Ok(Some(s))
}

/// The packets, each after its length (u16, big-endian).
#[derive(Debug)]
pub struct Stream {
    /// What iroh takes the other end to be.
    name: SocketAddr,
    out: mpsc::Sender<Vec<u8>>,
    come: Mutex<mpsc::Receiver<Vec<u8>>>,
    _tasks: JoinSet<io::Result<()>>,
}

/// As they are sent over TCP.
pub fn framed(p: &[u8]) -> Vec<u8> {
    [&(p.len() as u16).to_be_bytes(), p].concat()
}

pub async fn send_all(mut going: mpsc::Receiver<Vec<u8>>, mut tx: OwnedWriteHalf) -> io::Result<()> {
    let mut b = Vec::new();
    while let Some(p) = going.recv().await {
        b.clear();
        b.extend(p);
        while let Some(p) = going.try_recv().ok().filter(|_| b.len() < 32 << 10) {
            b.extend(p);
        }
        tx.write_all(&b).await?;
    }
    Ok(())
}

impl Stream {
    pub fn new(s: TcpStream, name: SocketAddr) -> Stream {
        let (rx, tx) = s.into_split();
        let (out, going) = mpsc::channel(QUEUE);
        let (came, come) = mpsc::channel(QUEUE);
        let mut tasks = JoinSet::new();
        tasks.spawn(send_all(going, tx));
        tasks.spawn(async move {
            let mut rx = BufReader::with_capacity(64 << 10, rx);
            loop {
                let mut p = vec![0; rx.read_u16().await? as usize];
                rx.read_exact(&mut p).await?;
                if came.send(p).await.is_err() {
                    return Ok(());
                }
            }
        });
        Stream { name, out, come: Mutex::new(come), _tasks: tasks }
    }
}

impl Detour for Stream {
    fn poll_send(&self, _: &mut Context, t: &Transmit<'_>) -> Poll<io::Result<()>> {
        for p in t.contents.chunks(t.segment_size.unwrap_or(LONGEST).max(1)).filter(|p| p.len() <= LONGEST) {
            let _ = self.out.try_send(framed(p));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let mut come = self.come.lock().unwrap();
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            let Poll::Ready(Some(p)) = come.poll_recv(cx) else { break };
            let Some(b) = bufs[n].get_mut(..p.len()).filter(|b| !b.is_empty()) else { continue };
            b.copy_from_slice(&p);
            meta[n] = RecvMeta::default();
            (meta[n].addr, meta[n].len, meta[n].stride) = (self.name, p.len(), p.len());
            n += 1;
        }
        if n > 0 { Poll::Ready(Ok(n)) } else { Poll::Pending }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_the_next_comes_from() {
        let at = |port| SocketAddr::from(([203, 0, 113, 5], port));
        assert_eq!(next(vec![at(5000), at(5000)]), [at(5000)]);
        assert_eq!(next(vec![at(5002), at(5000)]), (5003..=5010).map(at).collect::<Vec<_>>());
        assert_eq!(next(vec![at(5000), at(25000)]), []);
        assert_eq!(next(vec![]), []);
        let m = message(1, &[7; 12], &[at(5000), at(5001)]);
        assert_eq!(read(&m, 1), Some(([7; 12], vec![at(5000), at(5001)])));
        assert_eq!(read(&m, 2), None);
        // Nobody is sent to a service, or to somewhere at home.
        let m = message(1, &[7; 12], &[at(22), "192.168.0.1:5000".parse().unwrap()]);
        assert_eq!(read(&m, 1), Some(([7; 12], vec![])));
    }

    #[tokio::test]
    async fn packets_stay_packets() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let name = SocketAddr::from(([192, 0, 2, 1], 5000));
        let (a, b) = (Stream::new(a.unwrap(), name), Stream::new(b.unwrap().0, name));
        // Two and a half in one go, as iroh sends them.
        let all: Vec<u8> = (0..3000).map(|n| n as u8).collect();
        let t = Transmit { destination: name, ecn: None, contents: &all, segment_size: Some(1200), src_ip: None };
        std::future::poll_fn(|cx| a.poll_send(cx, &t)).await.unwrap();
        let mut got = Vec::new();
        while got.iter().map(Vec::len).sum::<usize>() < all.len() {
            let (mut b0, mut b1) = ([0; 1500], [0; 1500]);
            let mut meta = [RecvMeta::default(); 2];
            let n = std::future::poll_fn(|cx| b.poll_recv(cx, &mut [IoSliceMut::new(&mut b0), IoSliceMut::new(&mut b1)], &mut meta)).await.unwrap();
            assert!(meta[..n].iter().all(|m| m.addr == name));
            got.extend([&b0, &b1].iter().zip(&meta[..n]).map(|(b, m)| b[..m.len].to_vec()));
        }
        assert_eq!(got.iter().map(Vec::len).collect::<Vec<_>>(), [1200, 1200, 600]);
        assert_eq!(got.concat(), all);
    }
}
