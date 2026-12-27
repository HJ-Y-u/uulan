//! How a page and this computer get through to each other: as two uulans do (see `punch`), except that
//! a browser can only ask from its connections, some 20 addresses a second each, and can't open its
//! router for others. So all is thought out here, and the page does as told:
//!  - this end keeps its port: its router is opened for the ports the page may have, and the page asks
//!    from as many connections as it takes.
//!  - the page keeps its ports, of which it has several: this end sends to them from many sockets, and
//!    the page asks at where those may be; not many places, but there are many sockets for each.
//!  - both count: as two uulans do.
//!  - nothing of that will do, or didn't: over TCP. A browser doesn't say what port it connects from, so
//!    that is as if its ports were any: this end's router is opened for many of them, all from one port
//!    here, and the page connects many times.

use super::hub::{Hub, Sock};
use crate::ports::{self, Net, BLOCK};
use crate::punch::{anywhere, fine, ips, likely, packet, some_of, Theirs, AHEAD, BOTH, COUNTED, FIRST, HOPS, OPENED, THIS};
use crate::{card, stun, tcp};
use iroh::Endpoint;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

/// After so many rounds the page gives up. (The last one is over TCP.)
const ROUNDS: u8 = 4;
/// The same where its ports may be any and it has several addresses: there each round is luck.
const ROUNDS_SEVERAL: u8 = 5;
/// Connections of a page whose ports may be any. With two sockets here, each open for 2048 ports, that
/// gets through 98 % of the times, a second round almost always.
const ANY: usize = 64;
const TWO: usize = 2;
/// The same of one that has several addresses, too: as many as a page can have, and half as many ports
/// more. With eight addresses that is right 2 of 3 times in a round, if its ports really are any.
const ANY_SEVERAL: usize = 96;
/// Sockets here for each of the page's ports, where this end counts, and those ports.
const EACH: usize = 48;
const PORTS: usize = 4;
/// The same where this end's ports may be any.
const EACH_ANY: usize = 256;
const PORTS_ANY: usize = 16;
/// Places that each of the page's connections asks at.
const PLACES: usize = 48;
const PLACES_ANY: usize = 80;

/// Over TCP: connections of the page, and ports opened for them.
const TCP: usize = 96;
const TCP_PORTS: usize = 1024;

/// What the page has found out about its network.
pub struct Page {
    /// Its connections, where each is seen as one address by everybody.
    pub own: Vec<SocketAddr>,
    /// Else what they were seen as, in that order, the last `now` of them just now.
    pub seen: Vec<SocketAddr>,
    pub now: usize,
    /// If nothing of that: its addresses, as websites see them.
    pub ip: Vec<IpAddr>,
    /// Where its system takes ports from.
    pub ports: RangeInclusive<u16>,
}

impl Page {
    fn net(&self) -> Theirs {
        let some = |all: &[SocketAddr]| all.iter().filter(|a| fine(a)).copied().collect::<Vec<_>>();
        match (some(&self.own), some(&self.seen)) {
            (own, _) if !own.is_empty() => Theirs::Fixed(own),
            (_, seen) => (&ports::judge(&seen, self.now)).into(),
        }
    }
}

/// Of an end whose ports may be any.
pub type Seen = (Vec<SocketAddr>, RangeInclusive<u16>);

/// What it is to do now.
#[derive(Default)]
pub struct Plan {
    /// Say again how it is, with so many connections of its own.
    pub more: usize,
    pub any: Option<Seen>,
    /// Where each of its own connections is to ask.
    pub own: Vec<Vec<SocketAddr>>,
    /// So many new ones, and where they ask.
    pub new: (usize, Vec<SocketAddr>),
    /// Those are for TCP.
    pub tcp: bool,
    /// There is no more to try after this.
    pub last: bool,
    /// How long it may take.
    pub within: Duration,
    /// To be held as long.
    pub _held: Vec<Arc<Sock>>,
    /// For the log.
    pub how: String,
}

/// Opens this end's router for the page, as far as that goes, and says what the page is to do.
/// `any`: what it said last time, if that was that ports here may be any and the page should come again.
pub async fn round(hub: &Arc<Hub>, ep: &Endpoint, page: &Page, round: u8, any: Option<Seen>) -> Plan {
    let theirs = page.net();
    let net = match any {
        // (Then it doesn't matter.)
        _ if theirs == Theirs::Silent => Net::Silent,
        Some((seen, range)) => Net::Any(seen, range),
        None => ports::here(ep).await,
    };
    let how = match theirs {
        Theirs::Silent => "no UDP there".into(),
        _ => {
            let all: Vec<_> = page.own.iter().chain(&page.seen).filter(|a| fine(a)).copied().collect();
            let last: Vec<_> = all.iter().rev().take(8).map(SocketAddr::to_string).collect();
            format!("{} here, {} there on {} addresses: {}", Theirs::from(&net).name(), theirs.name(), ips(&all).len(), last.join(" "))
        }
    };
    // (Every other time as far as they go: somebody on the way may mind the others, or the router that
    // counts is farther away.)
    let hops = HOPS.get(round as usize / 2).copied().filter(|_| round % 2 == 0);
    let within = Duration::from_millis(4000);
    let several = matches!(&theirs, Theirs::Any(seen, _) if ips(seen).len() > 1);
    let last = round + 1 >= if several { ROUNDS_SEVERAL } else { ROUNDS };
    let plan = Plan { within, how, last, ..Plan::default() };
    let listen = |all: Vec<_>| all.into_iter().map(|s| hub.listen(s)).collect::<Vec<_>>();
    if last {
        return over_tcp(hub, ep, page, &theirs, round, plan).await;
    }
    match (net, theirs) {
        (Net::Fixed(s, at), Theirs::Fixed(own)) => {
            let socks = listen(vec![s]);
            let opens = own.iter().map(|a| (0, *a)).collect();
            open(&socks, opens, hops, own.len()).await;
            Plan { own: vec![at; own.len()], within: Duration::from_millis(2500), _held: socks, ..plan }
        }
        (Net::Fixed(s, at), Theirs::Counts(seen)) => {
            let socks = listen(vec![s]);
            let (opens, first) = likely(&seen);
            open(&socks, opens.into_iter().map(|a| (0, a)).collect(), hops, first).await;
            Plan { new: (COUNTED, at), _held: socks, ..plan }
        }
        (Net::Fixed(s, mut at), Theirs::Any(seen, range)) => {
            let (n, most) = if several { (ANY_SEVERAL, OPENED * 3 / 2) } else { (ANY, OPENED) };
            // (It may well take another round then: soon.)
            let within = if several { Duration::from_millis(3000) } else { within };
            at.truncate(1);
            let mut socks = vec![s];
            if let (Some(s), servers) = (card::sockets(TWO - 1).pop(), stun::servers(ep).await) {
                if let Some(a) = stun::seen_as(&s, &servers, 1).await.pop() {
                    socks.push(s);
                    at.push(a);
                }
            }
            let socks = listen(socks);
            let one = |i| anywhere(&seen, range.clone(), most).into_iter().map(move |a| (i, a));
            // (By turns, so that the first ones are some of each.)
            let mut each: Vec<_> = (0..socks.len()).map(one).collect();
            let mut opens = Vec::new();
            while let Some(a) = each.first_mut().and_then(Iterator::next) {
                opens.push(a);
                opens.extend(each[1..].iter_mut().filter_map(Iterator::next));
            }
            let first = FIRST * socks.len();
            open(&socks, opens, hops, first).await;
            Plan { new: (n, at), within, _held: socks, ..plan }
        }
        (Net::Counts(before), Theirs::Fixed(mut own)) => {
            own.truncate(PORTS);
            let socks = listen(card::sockets(EACH));
            let opens: Vec<_> = own.iter().flat_map(|a| (0..socks.len()).map(move |i| (i, *a))).collect();
            let all = opens.len();
            open(&socks, opens, hops, all).await;
            // Where the count is now tells what came in between.
            let after = ports::more(&stun::servers(ep).await).await;
            let own = (0..own.len()).map(|k| guess(&before, &after, k)).collect();
            Plan { own, _held: socks, ..plan }
        }
        (Net::Any(seen, range), Theirs::Fixed(mut own)) => {
            if own.len() < PORTS_ANY {
                return Plan { more: PORTS_ANY - own.len(), any: Some((seen, range)), ..plan };
            }
            own.truncate(PORTS_ANY);
            let socks = listen(card::sockets(EACH_ANY));
            let opens: Vec<_> = own.iter().flat_map(|a| (0..socks.len()).map(move |i| (i, *a))).collect();
            let first = opens.len() / 2;
            open(&socks, opens, hops, first).await;
            let ips = ips(&seen);
            let some = |_| some_of(range.clone()).into_iter().take(PLACES_ANY).zip(ips.iter().cycle()).map(|(p, ip)| SocketAddr::new(*ip, p)).collect();
            Plan { own: (0..own.len()).map(some).collect(), within: Duration::from_millis(6000), _held: socks, ..plan }
        }
        (Net::Counts(here), Theirs::Counts(there)) => {
            let ahead = |a: &SocketAddr| Some(SocketAddr::new(a.ip(), a.port().checked_add(AHEAD)?));
            let (Some(here), Some(there)) = (ahead(&here[0]), ahead(&there[0])) else { return plan };
            let socks = listen(card::sockets(BOTH));
            let opens: Vec<_> = (0..socks.len()).map(|i| (i, there)).collect();
            let all = opens.len();
            open(&socks, opens, hops, all).await;
            Plan { new: (BOTH, vec![here]), _held: socks, ..plan }
        }
        (_, theirs) => over_tcp(hub, ep, page, &theirs, round, plan).await,
    }
}

async fn over_tcp(hub: &Arc<Hub>, ep: &Endpoint, page: &Page, theirs: &Theirs, round: u8, plan: Plan) -> Plan {
    let plan = Plan { within: Duration::from_millis(2500), how: plan.how + ", TCP", ..plan };
    let there = match theirs {
        Theirs::Fixed(all) | Theirs::Counts(all) => vec![all[0].ip()],
        Theirs::Any(seen, _) => ips(seen),
        Theirs::Silent => page.ip.clone(),
    };
    let ips: Vec<_> = there.into_iter().filter(|ip| stun::public(&SocketAddr::new(*ip, 1024))).take(2).collect();
    let Ok(here) = tcp::port(ep).await else { return plan };
    // (This end's port has to be one, whoever asks.)
    let (&[at], false) = (&here.seen[..], ips.is_empty()) else { return plan };
    // Many routers leave the ports as they are.
    let range = if round % 2 == 0 { page.ports.clone() } else { 1024..=u16::MAX };
    let ports = some_of(range).into_iter().take(TCP_PORTS);
    let to: Vec<_> = ports.enumerate().map(|(i, p)| SocketAddr::new(ips[i % ips.len()], p)).collect();
    let (tell, told) = oneshot::channel();
    let hub = hub.clone();
    tokio::spawn(async move {
        let (mut tell, half) = (Some(tell), to.len() / 2);
        let mut all = JoinSet::new();
        for (i, to) in to.into_iter().enumerate() {
            all.spawn(connect(here.port, to, HOPS[round as usize / 2 % 2]));
            if i % 16 == 15 {
                sleep(Duration::from_millis(4)).await;
            }
            if i + 1 == half {
                let _ = tell.take().map(|t| t.send(()));
            }
        }
        let _ = timeout(plan.within + Duration::from_secs(1), async {
            while let Some(one) = all.join_next().await {
                if let Ok(Some((s, from))) = one {
                    hub.stream(s, from);
                }
            }
        })
        .await;
        drop(here);
    });
    let _ = told.await;
    Plan { new: (TCP, vec![at]), tcp: true, ..plan }
}

/// Both connect at the same time. This end's first packet only opens the router here.
async fn connect(port: u16, to: SocketAddr, hops: u32) -> Option<(tokio::net::TcpStream, SocketAddr)> {
    let s = tcp::socket(port).ok()?;
    let sock = socket2::SockRef::from(&s).try_clone().ok()?;
    sock.set_ttl_v4(hops).ok()?;
    let far = async {
        sleep(Duration::from_millis(100)).await;
        let _ = sock.set_ttl_v4(64);
        drop(sock);
        std::future::pending().await
    };
    let s = tokio::select! { s = s.connect(to) => s.ok()?, () = far => unreachable!() };
    let _ = socket2::SockRef::from(&s).set_ttl_v4(64);
    Some((s, to))
}

/// Sends from those sockets to those places, for the router here to let answers in: with packets that
/// end after `hops`. Returns when the `first` are on their way; the others follow.
pub async fn open(socks: &[Arc<Sock>], opens: Vec<(usize, SocketAddr)>, hops: Option<u32>, first: usize) {
    let (tell, told) = oneshot::channel();
    let socks = socks.to_vec();
    tokio::spawn(async move {
        let mut tell = Some(tell);
        let far = |hops: u32| socks.iter().for_each(|s| s.hops(hops));
        if let Some(hops) = hops {
            far(hops);
        }
        // (Few of them can be sent again, should one get lost.)
        let times = if opens.len() <= 2 * BOTH { 3 } else { 1 };
        for time in 0..times {
            for (n, (i, to)) in opens.iter().enumerate() {
                socks[*i].opens(&packet(THIS, None), *to);
                if n % 8 == 7 {
                    sleep(Duration::from_millis(2)).await;
                }
                if n + 1 == first {
                    let _ = tell.take().map(|t| t.send(()));
                }
            }
            if time + 1 < times {
                sleep(Duration::from_millis(100)).await;
            }
        }
        if hops.is_some() {
            far(64);
        }
    });
    let _ = told.await;
}

/// Where sockets here are seen from the page's address number `k`, where this end counts: `EACH` sent to
/// each of its addresses, one after the other. `before` and `after`: what others were seen as then.
fn guess(before: &[SocketAddr], after: &[SocketAddr], k: usize) -> Vec<SocketAddr> {
    let last = before[0];
    let counts = after.iter().any(|a| a.ip() == last.ip() && (1..=EACH as u16 * 8).contains(&a.port().wrapping_sub(last.port())));
    // (Something else on this network may have taken a few in between.)
    let from = last.port().saturating_add((k * EACH) as u16 + 4);
    let next = (from..=u16::MAX).take(if counts { PLACES * 2 / 3 } else { PLACES / 6 });
    // The others are anywhere in the blocks.
    let blocks: HashSet<u16> = before[1..].iter().chain(after).filter(|a| a.ip() == last.ip()).map(|a| a.port() / BLOCK).collect();
    let any = blocks.into_iter().flat_map(|b| b * BLOCK..=b * BLOCK + (BLOCK - 1)).filter(|p| *p >= 1024);
    let mut known = HashSet::new();
    let all = next.chain(shuffled(any.collect())).filter(|p| known.insert(*p)).take(PLACES);
    all.map(|p| SocketAddr::new(last.ip(), p)).collect()
}

fn shuffled(mut all: Vec<u16>) -> Vec<u16> {
    let mut any = vec![0; 2 * all.len()];
    let _ = getrandom::fill(&mut any);
    let mut by: Vec<_> = any.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).zip(all.drain(..)).collect();
    by.sort();
    by.into_iter().map(|(_, p)| p).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_this_end_counts() {
        let at = |p: u16| SocketAddr::from(([203, 0, 113, 5], p));
        // 192 ports were given out one after the other, some to others.
        let (before, after) = ([at(30206), at(30206), at(23742)], [at(30405), at(30406), at(23750)]);
        for k in 0..PORTS {
            let all = guess(&before, &after, k);
            assert_eq!(all.len(), PLACES);
            let first = 30207 + (k * EACH) as u16;
            // Whether nobody took one or a dozen in between.
            for others in [0, 12] {
                let real = first + others..first + others + EACH as u16;
                assert!(all.iter().filter(|a| real.contains(&a.port())).count() >= 20, "{k} {others}");
            }
            assert!(all.iter().any(|a| a.port() / BLOCK == 23742 / BLOCK));
        }
        // They come from anywhere in the blocks.
        let all = guess(&before, &[at(23900), at(30001)], 0);
        assert_eq!(all.len(), PLACES);
        assert!(all.iter().filter(|a| a.port() / BLOCK == 23742 / BLOCK).count() > 2);
    }
}
