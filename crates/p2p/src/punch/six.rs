//! Extra desktop-to-desktop UDP6 attempts. Exchange only bound endpoints,
//! never guess ports. The old IPv4/TCP messages are unchanged. The temporary
//! IPv4 names are internal to netwatch, never the actual UDP destinations.
use super::{name_message, new_name, next, packet, read_name, say, some, Here, Pair, Search, Token, ANSWER, ASK, IROH, THIS};
use crate::card;
use anyhow::Result;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::{interval, sleep, timeout, MissedTickBehavior};

const TAG: &[u8] = b"UU6\x01";
const MAX: usize = 4;
const ATTEMPTS: u8 = 3;
const WINDOW: Duration = Duration::from_millis(1800);
const EXCHANGE: Duration = Duration::from_secs(3);

fn usable(ip: IpAddr) -> bool {
    let IpAddr::V6(ip) = ip else { return false };
    let [a, b, ..] = ip.segments();
    // Global unicast, excluding 6to4, the IETF assignments in 2001::/23
    // and the two documentation prefixes.
    a & 0xe000 == 0x2000 && a != 0x2002 && !(a == 0x2001 && (b < 0x0200 || b == 0xdb8))
        && !(a == 0x3fff && b < 0x1000)
}

#[derive(Debug, PartialEq)]
struct Offer {
    name: SocketAddr,
    token: Token,
    at: Vec<SocketAddr>,
}

impl Offer {
    // One offer per uni stream. After the tag, alias message and token,
    // the remaining length gives the number of (IPv6, big-endian port) pairs.
    fn message(&self, round: u8) -> Vec<u8> {
        let mut m = TAG.to_vec();
        m.extend(name_message(round, self.name));
        m.extend(self.token);
        for a in &self.at {
            let SocketAddr::V6(a) = a else { unreachable!() };
            m.extend(a.ip().octets());
            m.extend(a.port().to_be_bytes());
        }
        m
    }

    fn read(m: &[u8], round: u8) -> Option<Self> {
        let (alias, rest) = m.strip_prefix(TAG)?.split_at_checked(8)?;
        let name = read_name(alias, round)?;
        let (&token, rest) = rest.split_first_chunk::<12>()?;
        if rest.is_empty() || rest.len() > MAX * 18 || rest.len() % 18 != 0 {
            return None;
        }
        let mut at = Vec::new();
        for chunk in rest.chunks_exact(18) {
            let (&raw, port) = chunk.split_first_chunk::<16>()?;
            let ip = IpAddr::V6(Ipv6Addr::from(raw));
            let port = u16::from_be_bytes(port.try_into().ok()?);
            if !usable(ip) || port < 1024 || at.iter().any(|a: &SocketAddr| a.ip() == ip) {
                return None;
            }
            at.push(SocketAddr::new(ip, port));
        }
        Some(Self { name, token, at })
    }
}

// Both ends send immediately, then periodically from the same bound sockets.
// Only the viewer chooses, and only after receiving a reply on the same pair.
async fn probe(socks: &[UdpSocket], mine: &Token, other: &Offer, viewer: bool, heard: &mut bool) -> (usize, SocketAddr) {
    let mut tick = interval(Duration::from_millis(180));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut answered = HashMap::new();
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let ask = packet(ASK, Some(&other.token));
                for s in socks {
                    for &to in &other.at {
                        let _ = s.send_to(&ask, to).await;
                    }
                }
            }
            (i, from, what) = next(socks, mine) => {
                if !other.at.contains(&from) {
                    continue;
                }
                *heard = true;
                match what {
                    ASK if !viewer => {
                        // Limit replies even if the peer sends a burst of requests.
                        let now = Instant::now();
                        if answered.get(&(i, from)).is_none_or(|&last| now.duration_since(last) >= Duration::from_millis(80)) {
                            answered.insert((i, from), now);
                            let _ = socks[i].send_to(&packet(ANSWER, Some(&other.token)), from).await;
                        }
                    }
                    ANSWER if viewer => {
                        let _ = socks[i].send_to(&packet(THIS, Some(&other.token)), from).await;
                        return (i, from);
                    }
                    THIS if !viewer && answered.contains_key(&(i, from)) => return (i, from),
                    _ => {}
                }
            }
        }
    }
}

impl Search<'_> {
    pub(super) async fn over_six(&self, main: &Arc<netwatch::UdpSocket>) -> Result<()> {
        for round in 0..ATTEMPTS {
            let sources = tokio::task::spawn_blocking(card::ipv6_sources).await?;
            let mut socks: Vec<_> = sources.into_iter().filter(|&ip| usable(ip))
                .filter_map(|ip| card::at(ip).ok()).take(MAX).collect();
            if socks.is_empty() {
                self.notes.add("UDP6: no usable address on the selected interface");
                break;
            }
            let mine = Offer {
                name: new_name()?,
                token: some()?,
                at: socks.iter().map(UdpSocket::local_addr).collect::<io::Result<_>>()?,
            };
            let exchange = async {
                say(self.c, &mine.message(round)).await?;
                self.hears.that(|m| Offer::read(m, round)).await
            };
            let Ok(other) = timeout(EXCHANGE, exchange).await else {
                self.notes.add("UDP6: no compatible offer in time");
                break;
            };
            let other = other?;
            self.notes.add(format!("UDP6 round {round}: {} local, {} remote", mine.at.len(), other.at.len()));
            let mut heard = false;
            let wait = if self.viewer { WINDOW } else { WINDOW + Duration::from_millis(450) };
            let Ok((i, real)) = timeout(wait, probe(&socks, &mine.token, &other, self.viewer, &mut heard)).await else {
                let status = if heard { "received probes but no agreement" } else { "no matching packet" };
                self.notes.add(format!("UDP6 round {round}: {status}"));
                continue;
            };
            let s = netwatch::UdpSocket::from_std(socks.swap_remove(i).into_std()?)?;
            drop(socks);
            let pair = Arc::new(Pair { s, real, name: mine.name });
            let here = Here::new(self.ep, other.name).await;
            self.put(main, pair.clone(), mine.name, real, here, format!("over UDP6, round {round}"));
            self.notes.add(format!("UDP6 round {round}: pair agreed, waiting for iroh"));
            // A lost selection packet must not leave the host waiting.
            let until = Instant::now() + IROH;
            if self.viewer {
                for _ in 0..8 {
                    sleep(Duration::from_millis(50)).await;
                    pair.say(&packet(THIS, Some(&other.token)));
                }
            }
            sleep(until.saturating_duration_since(Instant::now())).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Told;
    use super::*;
    use crate::{endpoint, runtime, EndpointAddr, Meet, SecretKey, Straight, SESSION};
    use iroh::Endpoint;

    #[test]
    fn offers_are_bounded_and_separate_from_ipv4() {
        let mut offer = Offer {
            name: new_name().unwrap(),
            token: [9; 12],
            at: vec!["[2408:1::1]:53000".parse().unwrap()],
        };
        let msg = offer.message(1);
        assert_eq!(Offer::read(&msg, 1).as_ref(), Some(&offer));
        assert!(Offer::read(&msg, 0).is_none());
        assert!(Told::read(&msg).is_none());
        assert!(Offer::read(&name_message(1, offer.name), 1).is_none());
        let mut bad = msg.clone();
        bad[3] += 1;
        assert!(Offer::read(&bad, 1).is_none());
        let mut bad = msg.clone();
        bad[TAG.len() + 2] = 127;
        assert!(Offer::read(&bad, 1).is_none());
        for len in 0..msg.len() {
            assert!(Offer::read(&msg[..len], 1).is_none());
        }
        for ip in ["::", "::1", "fe80::1", "fd00::2", "ff02::1", "::ffff:127.0.0.1", "2001:db8::2", "2002:7f00:1::1"] {
            offer.at[0].set_ip(ip.parse().unwrap());
            assert!(Offer::read(&offer.message(1), 1).is_none());
        }
        offer.at[0] = "[2408:1::1]:443".parse().unwrap();
        assert!(Offer::read(&offer.message(1), 1).is_none());
        offer.at[0].set_port(53000);
        offer.at.push(offer.at[0]);
        assert!(Offer::read(&offer.message(1), 1).is_none());
        offer.at = (1..=MAX + 1).map(|n| format!("[2408:1::{n}]:53000").parse().unwrap()).collect();
        assert!(Offer::read(&offer.message(1), 1).is_none());
        offer.at.pop();
        assert_eq!(Offer::read(&offer.message(1), 1).as_ref(), Some(&offer));
    }

    async fn local() -> UdpSocket {
        UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap()
    }

    fn offer(s: &[UdpSocket]) -> Offer {
        Offer {
            name: new_name().unwrap(),
            token: some().unwrap(),
            at: s.iter().map(|s| s.local_addr().unwrap()).collect(),
        }
    }

    #[tokio::test]
    async fn rejects_wrong_source_wrong_token_and_one_way_traffic() {
        let viewer = [local().await];
        let host = [local().await];
        let (v, h) = (offer(&viewer), offer(&host));
        let other = local().await;
        other.send_to(&packet(ANSWER, Some(&v.token)), v.at[0]).await.unwrap();
        host[0].send_to(&packet(ANSWER, Some(&[0; 12])), v.at[0]).await.unwrap();
        host[0].send_to(&packet(ASK, Some(&v.token)), v.at[0]).await.unwrap();
        let mut heard = false;
        assert!(timeout(Duration::from_millis(300), probe(&viewer, &v.token, &h, true, &mut heard)).await.is_err());
        assert!(heard);
    }

    #[test]
    fn quic_over_the_selected_ipv6_sockets() {
        runtime().block_on(async {
            timeout(Duration::from_secs(10), async {
                let mut viewer = vec![local().await, local().await];
                let mut host = vec![local().await];
                let (v, h) = (offer(&viewer), offer(&host));
                // Simulate a stale first address by replacing its socket.
                viewer[0] = local().await;
                let (mut vh, mut hh) = (false, false);
                let ((i, there), (j, back)) = tokio::join!(
                    probe(&viewer, &v.token, &h, true, &mut vh),
                    probe(&host, &h.token, &v, false, &mut hh),
                );
                assert_eq!((i, j, there, back), (1, 0, h.at[0], v.at[1]));
                let a = endpoint(SecretKey::generate(), &Meet::Nowhere, Straight::Any, false).await.unwrap();
                let b = endpoint(SecretKey::generate(), &Meet::Nowhere, Straight::Any, true).await.unwrap();
                let attach = |ep: &Endpoint, socket: UdpSocket, name, real| {
                    let main = ep.bound_sockets().into_iter().find(|a| a.is_ipv4()).and_then(netwatch::socket_on).unwrap();
                    let s = netwatch::UdpSocket::from_std(socket.into_std().unwrap()).unwrap();
                    main.set_detour(name, Arc::new(Pair { s, real, name }));
                };
                attach(&a, viewer.swap_remove(i), v.name, there);
                attach(&b, host.swap_remove(j), h.name, back);
                // Give the viewer only the detour. No relay and no other address.
                let to = EndpointAddr::new(b.id()).with_ip_addr(v.name);
                let (client, server) = tokio::join!(a.connect(to, SESSION), async { b.accept().await.unwrap().await });
                let (client, server) = (client.unwrap(), server.unwrap());
                assert_eq!(crate::straight(&client), Some(v.name));
                say(&client, b"via UDP6").await.unwrap();
                let mut rx = server.accept_uni().await.unwrap();
                assert_eq!(rx.read_to_end(64).await.unwrap(), b"via UDP6");
                client.close(0u32.into(), b"done");
            }).await.expect("IPv6 loopback or QUIC handoff timed out");
        });
    }
}
