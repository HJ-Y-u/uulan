//! 外网直连 for a web page. A browser has no sockets, only WebRTC: so this end speaks as much of that as
//! data channels need (`hub`, `peer`), and otherwise it is as between two uulans: the two meet at
//! the same servers, tell each other how their networks are and find a straight way (`plan`); nothing of
//! the session goes over a server, and it has its own encryption, by the password.
//!
//! The page meets this computer under a name of its own there, made from the same key as the door's.
//! What they say is sealed with that key too: who doesn't know the 设备码 can neither read it nor say
//! anything.

mod hub;
mod peer;
mod plan;

use crate::{card, servers, stun, Inside, Straight};
use anyhow::{anyhow, Context as _, Result};
use bytes::Bytes;
use hub::{Hub, Sock};
use iroh::{Endpoint, EndpointId, RelayUrl, SecretKey};
use iroh_relay::client::ClientBuilder;
use iroh_relay::protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg};
use iroh_relay::tls::{default_provider, CaTlsConfig};
use n0_future::{SinkExt, StreamExt};
use ring::{aead, hkdf};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::{interval, sleep, timeout};

/// Pages at a time that look for a way here.
const TALKS: usize = 8;
/// One that says nothing more is forgotten.
const TALK: Duration = Duration::from_secs(30);
/// The server is asked whether it is still there, and taken for gone without an answer.
const PING: Duration = Duration::from_secs(20);
/// Where a line on which nothing is said gets cut (some proxies do so after 10 s).
const PING_OFTEN: Duration = Duration::from_secs(4);
/// The longest between two tries to reach the server.
const AGAIN: Duration = Duration::from_secs(30);

/// What a page says. The same number again: it has had no answer yet.
#[derive(Deserialize)]
struct Says {
    number: u32,
    round: u8,
    /// `plan::Page`.
    #[serde(default)]
    own: Vec<SocketAddr>,
    #[serde(default)]
    seen: Vec<SocketAddr>,
    #[serde(default)]
    now: usize,
    #[serde(default)]
    ip: Vec<IpAddr>,
    #[serde(default)]
    ports: Option<(u16, u16)>,
    /// Its IPv6 addresses.
    #[serde(default)]
    six: Vec<SocketAddr>,
}

/// What it hears.
#[derive(Serialize)]
struct Hears<'a> {
    number: u32,
    /// Say it again with so many connections more, if not 0.
    more: usize,
    /// The ICE name and password here, and the certificate's fingerprint.
    name: &'a str,
    password: &'a str,
    fingerprint: String,
    /// Where this computer is on its own network, or for everybody; over IPv6.
    here: Vec<SocketAddr>,
    six: Vec<SocketAddr>,
    /// `plan::Plan`.
    own: Vec<Vec<SocketAddr>>,
    new: (usize, Vec<SocketAddr>),
    tcp: bool,
    within: u64,
    last: bool,
}

/// The key that both make from the 设备码's.
struct Words(aead::LessSafeKey);

fn derived(key: &[u8; 32], what: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"uulan web").extract(key);
    prk.expand(&[what], hkdf::HKDF_SHA256).and_then(|okm| okm.fill(&mut out)).expect("one key long");
    out
}

/// Which way something goes: from the page, from here.
const ASKED: u8 = 0;
const SAID: u8 = 1;

impl Words {
    fn new(key: &[u8; 32]) -> Words {
        Words(aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &derived(key, b"words")).expect("32 bytes")))
    }

    /// 12 random bytes, then what is sealed; bound to the page it is from or for.
    fn seal(&self, way: u8, page: &EndpointId, mut b: Vec<u8>) -> Result<Vec<u8>> {
        let nonce = crate::punch::some::<12>()?;
        let bound = [&[way], &page.as_bytes()[..]].concat();
        self.0.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(bound), &mut b).map_err(|_| anyhow!("too long"))?;
        Ok([&nonce[..], &b].concat())
    }

    fn open(&self, way: u8, page: &EndpointId, b: &[u8]) -> Option<Vec<u8>> {
        let (nonce, b) = b.split_first_chunk::<12>()?;
        let bound = [&[way], &page.as_bytes()[..]].concat();
        let mut b = b.to_vec();
        let n = self.0.open_in_place(aead::Nonce::assume_unique_for_key(*nonce), aead::Aad::from(bound), &mut b).ok()?.len();
        b.truncate(n);
        Some(b)
    }
}

/// Lets pages in, until it is dropped.
pub struct Pages(AbortHandle);

impl Drop for Pages {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// (On the runtime.) `key`, `ep`: the door's. `own`: the servers besides iroh's.
pub fn open(key: &[u8; 32], ep: Endpoint, own: watch::Receiver<Vec<RelayUrl>>, ways: Straight, inside: Arc<dyn Inside>) -> Result<Pages> {
    let host = Arc::new(Host { hub: Hub::new(inside)?, ep, ways, words: Words::new(key), talks: Mutex::default(), always: Mutex::default(), any: Mutex::default() });
    let name = SecretKey::from_bytes(&derived(key, b"door"));
    Ok(Pages(tokio::spawn(host.everywhere(name, own)).abort_handle()))
}

struct Talk {
    number: u32,
    at: Instant,
    answer: Option<Vec<u8>>,
}

struct Host {
    hub: Arc<Hub>,
    ep: Endpoint,
    ways: Straight,
    words: Words,
    talks: Mutex<HashMap<EndpointId, Talk>>,
    always: Mutex<Option<Always>>,
    /// `Plan::any`, for the page that was told to come again.
    any: Mutex<Option<(Instant, (IpAddr, RangeInclusive<u16>))>>,
}

/// Sockets that are there all the time, for the ways that need no looking for.
struct Always {
    four: Option<(Arc<Sock>, SocketAddr)>,
    six: Option<(Arc<Sock>, SocketAddr)>,
    /// The router's port for `four`, if it gives any (UPnP and the like).
    mapped: Option<portmapper::Client>,
}

impl Host {
    /// Where pages find this computer: at all of them at once.
    async fn everywhere(self: Arc<Self>, name: SecretKey, mut own: watch::Receiver<Vec<RelayUrl>>) {
        let _irohs = Pages(tokio::spawn(self.clone().meets(name.clone(), None)).abort_handle());
        let mut at: Vec<(RelayUrl, Pages)> = Vec::new();
        loop {
            let now = own.borrow_and_update().clone();
            at.retain(|(s, _)| now.contains(s));
            for s in now {
                if !at.iter().any(|(there, _)| *there == s) {
                    at.push((s.clone(), Pages(tokio::spawn(self.clone().meets(name.clone(), Some(s))).abort_handle())));
                }
            }
            if own.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// `own`; None: iroh's for this computer.
    fn server(&self, own: &Option<RelayUrl>) -> Option<RelayUrl> {
        own.clone().or_else(|| self.ep.addr().relay_urls().next().cloned())
    }

    async fn meets(self: Arc<Self>, name: SecretKey, own: Option<RelayUrl>) {
        let (mut wait, mut ping) = (Duration::ZERO, PING);
        loop {
            let Some(url) = self.server(&own) else {
                sleep(Duration::from_millis(500)).await;
                continue;
            };
            let mut met = None;
            let Err(e) = self.meet_at(&url, &own, &name, ping, &mut met).await;
            wait = match met.map(|t: Instant| t.elapsed()) {
                Some(lasted) => {
                    if lasted < PING * 2 && ping == PING {
                        self.hub.inside.log(&format!("web: the line to {} was cut after {} s: {e:#}", servers::shown(&url), lasted.as_secs()));
                        ping = PING_OFTEN;
                    }
                    // (Nobody finds this computer until it is back.)
                    if lasted > Duration::from_secs(5) { Duration::ZERO } else { Duration::from_secs(2) }
                }
                None => (wait * 2).clamp(Duration::from_secs(1), AGAIN),
            };
            sleep(wait).await;
        }
    }

    /// Until the server is gone or isn't this computer's any more. `met`: since when it is there.
    async fn meet_at(self: &Arc<Self>, url: &RelayUrl, own: &Option<RelayUrl>, name: &SecretKey, every: Duration, met: &mut Option<Instant>) -> Result<Infallible> {
        let tls = CaTlsConfig::default().client_config(default_provider())?;
        let to = ClientBuilder::new(url.clone(), name.clone(), self.ep.dns_resolver()?.clone()).tls_client_config(tls);
        let mut c = timeout(Duration::from_secs(20), to.connect()).await?.map_err(|e| anyhow!("{e:#}"))?;
        // (Ready for the first one.)
        self.always();
        *met = Some(Instant::now());
        let (tx, mut rx) = mpsc::channel::<(EndpointId, Vec<u8>)>(32);
        let (mut ping, mut heard) = (interval(every), Instant::now());
        loop {
            tokio::select! {
                m = c.next() => {
                    heard = Instant::now();
                    match m.context("closed")?.map_err(|e| anyhow!("{e:#}"))? {
                        RelayToClientMsg::Datagrams { remote_endpoint_id, datagrams } => self.said(remote_endpoint_id, &datagrams.contents, &tx),
                        RelayToClientMsg::Ping(b) => c.send(ClientToRelayMsg::Pong(b)).await.map_err(|e| anyhow!("{e:#}"))?,
                        _ => {}
                    }
                }
                Some((page, b)) = rx.recv() => {
                    let datagrams = Datagrams::from(Bytes::from(b));
                    c.send(ClientToRelayMsg::Datagrams { dst_endpoint_id: page, datagrams }).await.map_err(|e| anyhow!("{e:#}"))?;
                }
                _ = ping.tick() => {
                    anyhow::ensure!(heard.elapsed() < every * 2 + Duration::from_secs(10), "no answer");
                    anyhow::ensure!(self.server(own).is_none_or(|now| now == *url), "another server now");
                    c.send(ClientToRelayMsg::Ping([0; 8])).await.map_err(|e| anyhow!("{e:#}"))?;
                }
            }
        }
    }

    fn said(self: &Arc<Self>, page: EndpointId, b: &[u8], tx: &mpsc::Sender<(EndpointId, Vec<u8>)>) {
        let Some(says) = self.words.open(ASKED, &page, b).and_then(|b| serde_json::from_slice::<Says>(&b).ok()) else { return };
        let mut talks = self.talks.lock().unwrap();
        talks.retain(|_, t| t.at.elapsed() < TALK);
        if let Some(t) = talks.get_mut(&page).filter(|t| t.number >= says.number) {
            t.at = Instant::now();
            if let Some(a) = t.answer.clone().filter(|_| t.number == says.number) {
                let _ = tx.try_send((page, a));
            }
            return;
        }
        if talks.len() >= TALKS && !talks.contains_key(&page) {
            return;
        }
        let (host, tx, number) = (self.clone(), tx.clone(), says.number);
        // (What was tried before stays until it is over: it may just have worked.)
        tokio::spawn(async move {
            let (answer, plan) = host.answer(says).await;
            let Ok(sealed) = serde_json::to_vec(&answer).map_err(Into::into).and_then(|b| host.words.seal(SAID, &page, b)) else { return };
            if let Some(t) = host.talks.lock().unwrap().get_mut(&page).filter(|t| t.number == number) {
                t.answer = Some(sealed.clone());
            }
            let _ = tx.send((page, sealed)).await;
            // The sockets are open as long as the page may be trying them.
            sleep(plan.within + Duration::from_secs(4)).await;
        });
        talks.insert(page, Talk { number, at: Instant::now(), answer: None });
    }

    async fn answer(&self, mut says: Says) -> (Hears<'_>, plan::Plan) {
        let (here, six) = self.always();
        says.own.truncate(64);
        says.seen.truncate(128);
        // Over IPv6 both ask at once: that opens the routers.
        if let Some((s, _)) = &six {
            for to in says.six.iter().filter(|a| global(a)).take(4) {
                s.send(&crate::punch::packet(crate::punch::THIS, None), *to).await;
            }
        }
        let ports = says.ports.map_or(1024..=u16::MAX, |(a, b)| a.clamp(1024, u16::MAX - 4096)..=b.max(a.saturating_add(4096)));
        let page = plan::Page { own: says.own, seen: says.seen, now: says.now, ip: says.ip, ports };
        let any = self.any.lock().unwrap().take().filter(|(at, _)| at.elapsed() < Duration::from_secs(5)).map(|(_, any)| any);
        let mut plan = plan::round(&self.hub, &self.ep, &page, says.round, any).await;
        if let Some(any) = plan.any.take() {
            *self.any.lock().unwrap() = Some((Instant::now(), any));
        }
        self.hub.inside.log(&format!("web: a page looks for a way here, round {}: {}", says.round, plan.how));
        let answer = Hears {
            number: says.number,
            more: plan.more,
            name: &self.hub.name,
            password: self.hub.password(),
            fingerprint: self.hub.dtls.fingerprint(),
            here,
            six: six.map(|(_, at)| at).into_iter().collect(),
            own: std::mem::take(&mut plan.own),
            new: std::mem::take(&mut plan.new),
            tcp: plan.tcp,
            within: plan.within.as_millis() as u64,
            last: says.round + 1 >= plan::ROUNDS,
        };
        (answer, plan)
    }

    /// Where this computer is without any looking; the sockets there, anew if it changed networks.
    fn always(&self) -> (Vec<SocketAddr>, Option<(Arc<Sock>, SocketAddr)>) {
        let mut always = self.always.lock().unwrap();
        let (four, six) = card::here();
        let same = |s: &Option<(Arc<Sock>, SocketAddr)>, now: Option<std::net::IpAddr>| s.as_ref().map(|(_, a)| a.ip()) == now;
        if !always.as_ref().is_some_and(|a| same(&a.four, four) && same(&a.six, six)) {
            let listen = |ip: Option<std::net::IpAddr>| {
                let s = card::at(ip?).ok()?;
                let at = SocketAddr::new(ip?, s.local_addr().ok()?.port());
                Some((self.hub.listen(s), at))
            };
            let (four, six) = (listen(four), listen(six));
            let mapped = four.as_ref().and_then(|(_, a)| NonZeroU16::new(a.port())).map(|port| {
                let m = portmapper::Client::new(portmapper::Config::default());
                m.update_local_port(port);
                m.procure_mapping();
                m
            });
            *always = Some(Always { four, six, mapped });
        }
        let a = always.as_ref().unwrap();
        let own = a.four.as_ref().map(|(_, a)| *a).filter(|_| self.ways != Straight::Far);
        let mapped = a.mapped.as_ref().and_then(|m| *m.watch_external_address().borrow()).map(SocketAddr::V4).filter(stun::public);
        (own.into_iter().chain(mapped).collect(), a.six.clone())
    }
}

/// An IPv6 address of the open internet.
fn global(a: &SocketAddr) -> bool {
    matches!(a, SocketAddr::V6(a) if a.ip().segments()[0] & 0xE000 == 0x2000) && a.port() >= 1024
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page (crates/web/page/far.js) must make the same of a 设备码's key.
    #[test]
    fn what_both_make_of_the_key() {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(&derived(&[7; 32], b"door")), hex(&derived(&[7; 32], b"door")));
        assert_ne!(derived(&[7; 32], b"door"), derived(&[7; 32], b"words"));
        let (words, page) = (Words::new(&[7; 32]), SecretKey::from_bytes(&[1; 32]).public());
        let sealed = words.seal(ASKED, &page, b"hello".to_vec()).unwrap();
        assert_eq!(words.open(ASKED, &page, &sealed).unwrap(), b"hello");
        assert!(words.open(SAID, &page, &sealed).is_none());
        assert!(words.open(ASKED, &SecretKey::from_bytes(&[2; 32]).public(), &sealed).is_none());
        assert!(Words::new(&[8; 32]).open(ASKED, &page, &sealed).is_none());
    }
}
