//! Networks that give a computer another public port for each place it sends to: what a server says of
//! it is of no use to the other end then, whose router only lets in what it has sent to itself. (Many
//! mobile carriers, and home lines that share an address.)
//!
//! Where that was measured the ports aren't random: a place that is new gets the next one of a count,
//! and one that was sent to before gets the ports from then again, in the same order, once they are
//! idle. So the end behind such a network tells the other one where its count is, before iroh sends
//! there and again right after, and that one opens its router for the ports around it and for those of
//! earlier times. iroh, trying all the while, gets through as soon as the right one is open.

use crate::{card, stun};
use anyhow::{bail, Context, Result};
use iroh::endpoint::Connection;
use iroh::Endpoint;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, Once};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{futures::Notified, Notify};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

/// Asked for the count, at most, and how long after one another.
const QUESTIONS: usize = 24;
const APART: Duration = Duration::from_millis(10);
/// As many more at most, sooner after one another, where ports of earlier times come first.
const OLD: usize = 200;
/// How many ports are opened before the count and after it. (Others behind the same address use some, too.)
const BEFORE: u16 = 64;
const AFTER: u16 = 160;
/// iroh sends to the other end much sooner than that, unless what they arrange got stuck at the server.
const STUCK: Duration = Duration::from_secs(5);
/// How many counts and ports of others are remembered.
const COUNTS: usize = 3;
const PORTS: usize = 32;
/// iroh's servers listen here.
const SERVER: u16 = 7842;

/// A STUN message that wants no answer: nobody takes notice of it.
const NOTHING: [u8; 20] = {
    let mut m = [0; 20];
    m[1] = 0x11;
    (m[4], m[5], m[6], m[7]) = (0x21, 0x12, 0xA4, 0x42);
    m
};

// ---- the end whose ports change ----

/// It, for one connection.
pub struct Changing {
    /// As before iroh's first packet to the other end; None: it couldn't be told.
    count: Option<SocketAddr>,
    /// That one is sent.
    sent: Pin<Box<Notified<'static>>>,
    /// It never was.
    pub stuck: bool,
    _watched: Watched,
}

/// None: this network leaves a computer its port.
pub async fn here(ep: &Endpoint) -> Option<Changing> {
    if !stun::ports_change().await {
        return None;
    }
    let (_watched, sent) = (Watched::new(), Box::pin(SENT.notified()));
    Some(Changing { count: count(ep).await, sent, stuck: false, _watched })
}

/// The STUN servers' answers so far, with who gave them.
static SEEN: Mutex<Vec<(SocketAddr, SocketAddr)>> = Mutex::new(Vec::new());

/// This computer's public address, with the last port that its network gave out.
async fn count(ep: &Endpoint) -> Option<SocketAddr> {
    let servers = stun::servers(ep).await;
    let seen = SEEN.lock().unwrap().clone();
    // The ports seen before come first again; what counts is behind them.
    let mut whom: Vec<_> = seen.iter().map(|(s, _)| *s).filter(|s| servers.contains(s)).take(OLD).collect();
    let old = whom.len();
    // (In no order: the ports from before this program started would look like counting, too.)
    let mut any = [0; QUESTIONS];
    getrandom::fill(&mut any).ok()?;
    whom.extend(any.iter().filter_map(|&n| servers.get(n as usize % servers.len().max(1))));

    let (mut all, mut new, mut asked) = (JoinSet::new(), BTreeMap::new(), 0);
    let mut whom = whom.into_iter();
    loop {
        if let Some(server) = whom.next() {
            let (s, i) = (UdpSocket::from_std(card::socket().ok()?).ok()?, asked);
            all.spawn(async move { (i, server, stun::asked_from(&s, server).await) });
            asked += 1;
        }
        let pause = sleep(if asked < old { APART / 5 } else { APART });
        tokio::pin!(pause);
        loop {
            // (They aren't waited for one by one: some servers don't answer.)
            let answer = tokio::select! {
                Some(a) = all.join_next() => a,
                () = &mut pause, if whom.len() > 0 => break,
                else => return None,
            };
            let Ok((i, server, Some(at))) = answer else { continue };
            if !seen.contains(&(server, at)) {
                remember(server, at);
                new.insert(i, at);
                if let Some(count) = counting(&new, asked) {
                    return Some(count);
                }
            }
        }
    }
}

fn remember(server: SocketAddr, at: SocketAddr) {
    let mut seen = SEEN.lock().unwrap();
    // (With another address, it is another network.)
    seen.retain(|(_, a)| a.ip() == at.ip());
    if seen.len() == 2 * OLD {
        seen.remove(0);
    }
    seen.push((server, at));
}

/// Whether the last three `new` answers (by when their questions were sent) count up; then, how far it
/// is after all that were `asked`.
fn counting(new: &BTreeMap<usize, SocketAddr>, asked: usize) -> Option<SocketAddr> {
    let last: Vec<_> = new.iter().rev().take(3).collect();
    let up = last.windows(2).all(|w| {
        let ((i, b), (j, a)) = (w[0], w[1]);
        // (Something else on the network may have taken one or two in between.)
        a.ip() == b.ip() && (1..=i - j + 2).contains(&(b.port().wrapping_sub(a.port()) as usize))
    });
    let (i, at) = last.first().filter(|_| up && last.len() == 3)?;
    Some(SocketAddr::new(at.ip(), at.port().checked_add((asked - 1 - *i) as u16)?))
}

/// While it lasts, `SENT` tells of iroh's packets.
struct Watched(());

/// How many there are, and where packets went meanwhile.
static NOW: Mutex<(usize, Vec<SocketAddr>)> = Mutex::new((0, Vec::new()));
/// One went to a new place.
static SENT: Notify = Notify::const_new();

impl Watched {
    fn new() -> Watched {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| netwatch::set_on_send(about_to_send));
        NOW.lock().unwrap().0 += 1;
        netwatch::WATCH_SENDS.store(true, Relaxed);
        Watched(())
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        let mut now = NOW.lock().unwrap();
        now.0 -= 1;
        if now.0 == 0 {
            netwatch::WATCH_SENDS.store(false, Relaxed);
            now.1.clear();
        }
    }
}

fn about_to_send(to: SocketAddr) {
    let to = SocketAddr::new(to.ip().to_canonical(), to.port());
    if !stun::public(&to) || to.port() == SERVER {
        return;
    }
    let been = &mut NOW.lock().unwrap().1;
    if !been.contains(&to) {
        been.push(to);
        SENT.notify_waiters();
    }
}

/// Tells the other end where the count is. (By way of the server: there is no other yet.)
pub async fn tell(ep: &Endpoint, c: &Connection, here: &mut Changing) -> Result<()> {
    say(c, here.count).await?;
    here.stuck = timeout(STUCK, here.sent.as_mut()).await.is_err();
    if here.stuck {
        bail!("nothing sent");
    }
    sleep(Duration::from_millis(10)).await;
    // The port that iroh's packet got is right before this one.
    say(c, count(ep).await).await
}

async fn say(c: &Connection, count: Option<SocketAddr>) -> Result<()> {
    let mut tx = c.open_uni().await?;
    tx.write_all(&message(count)).await?;
    Ok(tx.finish()?)
}

// ---- the other end ----

/// Where others' ports were, the latest last: the counts they told, and what they came through with.
static THEIRS: Mutex<Vec<(IpAddr, RangeInclusive<u16>)>> = Mutex::new(Vec::new());

/// Opens this end's router where the other end says that its count is. `change`: it says so.
pub async fn open(ep: &Endpoint, c: &Connection, change: &AtomicBool) -> Result<()> {
    let from = ep.bound_sockets().into_iter().find(|a| a.is_ipv4()).and_then(netwatch::socket_on).context("no IPv4")?;
    for _ in 0..2 {
        let told = read(&c.accept_uni().await?.read_to_end(64).await?);
        change.store(true, Relaxed);
        let Some(count) = told else { continue };
        let ports = {
            let all = &mut THEIRS.lock().unwrap();
            all.push((count.ip(), count.port().saturating_sub(BEFORE).max(1024)..=count.port().saturating_add(AFTER)));
            forget(all);
            all.iter().rev().filter(|(ip, _)| *ip == count.ip()).flat_map(|(_, p)| p.clone()).collect::<Vec<_>>()
        };
        // (Twice: some may get lost.)
        for (n, port) in ports.iter().chain(&ports).enumerate() {
            let _ = from.send_to(&NOTHING, (count.ip(), *port).into()).await;
            if n % 8 == 0 {
                sleep(Duration::from_millis(1)).await;
            }
        }
    }
    Ok(())
}

/// The other end, whose ports change, came through from there.
pub fn through(there: SocketAddr) {
    let all = &mut THEIRS.lock().unwrap();
    let one = (there.ip(), there.port()..=there.port());
    all.retain(|(ip, p)| *ip != one.0 || !p.contains(&there.port()));
    all.push(one);
    forget(all);
}

/// Keeps the latest ones.
fn forget(all: &mut Vec<(IpAddr, RangeInclusive<u16>)>) {
    let (mut counts, mut ports) = (0, 0);
    let mut keep = Vec::new();
    for (_, p) in all.iter().rev() {
        let (n, most) = if p.start() == p.end() { (&mut ports, PORTS) } else { (&mut counts, COUNTS) };
        *n += 1;
        keep.push(*n <= most);
    }
    all.retain(|_| keep.pop() == Some(true));
}

/// u8 1, then if the count is known the IPv4 address and u16 the port (big-endian); more may follow
/// one day.
fn message(count: Option<SocketAddr>) -> Vec<u8> {
    let mut m = vec![1];
    if let Some(SocketAddr::V4(a)) = count {
        m.extend(a.ip().octets());
        m.extend(a.port().to_be_bytes());
    }
    m
}

fn read(message: &[u8]) -> Option<SocketAddr> {
    let &[1, a, b, c, d, p0, p1, ..] = message else { return None };
    let count = SocketAddr::from((Ipv4Addr::new(a, b, c, d), u16::from_be_bytes([p0, p1])));
    (stun::public(&count) && count.port() >= 1024).then_some(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_count_told() {
        let count = at("203.0.113.5:27248");
        let m = message(Some(count));
        assert_eq!(read(&m), Some(count));
        assert_eq!(read(&[&m[..], b"more"].concat()), Some(count));
        assert!((0..m.len()).all(|n| read(&m[..n]).is_none()));
        assert_eq!(read(&message(None)), None);
        // Nobody is sent to somewhere at home, or to a service.
        for no in ["192.168.0.1:27248", "127.0.0.1:27248", "203.0.113.5:53"] {
            assert_eq!(read(&message(Some(at(no)))), None, "{no}");
        }
    }

    #[test]
    fn counting_up() {
        let count = |ports: &[(usize, u16)], asked| {
            let new = ports.iter().map(|&(i, p)| (i, SocketAddr::new(at("203.0.113.5:1").ip(), p))).collect();
            counting(&new, asked).map(|a| a.port())
        };
        // One server doesn't answer; two are still on their way.
        assert_eq!(count(&[(1, 23493), (2, 23301), (4, 23303), (5, 23304)], 8), Some(23306));
        assert_eq!(count(&[(0, 23296), (1, 23493), (2, 23297)], 5), None);
        assert_eq!(count(&[(0, 7404), (1, 7405), (2, 7268)], 3), None);
        assert_eq!(count(&[(0, 7404), (1, 7405), (2, 7405)], 3), None);
        assert_eq!(count(&[(0, 7404), (1, 7405)], 2), None);
    }

    #[test]
    fn the_latest_are_remembered() {
        let ip = at("203.0.113.5:1").ip();
        let mut all: Vec<_> = (0..40).map(|p| (ip, 2000 + p..=2000 + p)).chain((0..5).map(|n| (ip, 3000 + n..=3200))).collect();
        forget(&mut all);
        assert_eq!((all.len(), all[0].1.clone(), all[PORTS].1.clone()), (PORTS + COUNTS, 2008..=2008, 3002..=3200));
    }
}
