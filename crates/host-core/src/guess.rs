//! Wrong passwords: whoever sends several has to wait before the next, longer each time, so that
//! a short password can't be found by trying. An attempt counts from its start (many at once don't
//! get in before the first is judged) until it turns out right.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Mistyped now and then.
const FREE: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(10);
const MAX_WAIT: Duration = Duration::from_secs(10 * 60);
/// No longer held against an address after this long.
const FORGET: Duration = Duration::from_secs(60 * 60);
/// From all addresses of the open internet together within `FORGET`: one attacker has many.
const PUBLIC: u32 = 20;
const KEEP: usize = 4096;

#[derive(Default)]
pub struct Guesses {
    from: HashMap<IpAddr, (u32, Instant)>,
    public: Vec<Instant>,
}

fn wait_after(n: u32) -> Duration {
    match n.checked_sub(FREE) {
        None => Duration::ZERO,
        Some(over) => FIRST_WAIT.saturating_mul(1 << over.min(10)).min(MAX_WAIT),
    }
}

impl Guesses {
    /// An attempt from `ip` begins; an error: how long until it may.
    pub fn begin(&mut self, ip: IpAddr, public: bool, now: Instant) -> Result<(), Duration> {
        self.from.retain(|_, (_, t)| now.duration_since(*t) < FORGET);
        self.public.retain(|t| now.duration_since(*t) < FORGET);
        let left = |since: Instant, wait: Duration| wait.saturating_sub(now.duration_since(since));
        let wait = self.from.get(&ip).map_or(Duration::ZERO, |(n, t)| left(*t, wait_after(*n)));
        let wait = wait.max(match self.public.first() {
            Some(t) if public && self.public.len() >= PUBLIC as usize => left(*t, FORGET),
            _ => Duration::ZERO,
        });
        // (Too many addresses to keep: they are being made up.)
        if !wait.is_zero() || (self.from.len() >= KEEP && !self.from.contains_key(&ip)) {
            return Err(wait.max(Duration::from_secs(1)));
        }
        let e = self.from.entry(ip).or_insert((0, now));
        *e = (e.0 + 1, now);
        if public {
            self.public.push(now);
        }
        Ok(())
    }

    /// It was the right password.
    pub fn right(&mut self, ip: IpAddr, public: bool) {
        self.from.remove(&ip);
        if public {
            self.public.pop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guessing_takes_longer_and_longer() {
        let mut g = Guesses::default();
        let (t0, ip) = (Instant::now(), |n| IpAddr::from([10, 0, 0, n]));
        let at = |s: u64| t0 + Duration::from_secs(s);
        for _ in 0..FREE {
            assert_eq!(g.begin(ip(1), false, at(0)), Ok(()));
        }
        assert_eq!(g.begin(ip(1), false, at(4)), Err(Duration::from_secs(6)));
        // Others aren't held up by it.
        assert_eq!(g.begin(ip(2), false, at(4)), Ok(()));
        assert_eq!(g.begin(ip(1), false, at(10)), Ok(()));
        assert_eq!(g.begin(ip(1), false, at(20)), Err(Duration::from_secs(10)));
        // One that is right starts over.
        assert_eq!(g.begin(ip(1), false, at(30)), Ok(()));
        g.right(ip(1), false);
        assert_eq!(g.begin(ip(1), false, at(30)), Ok(()));

        // A day of trying from one address, and from as many as one likes.
        let tries = |many: bool| {
            let mut g = Guesses::default();
            (0..86_400u64).filter(|s| g.begin(IpAddr::from([198, 51, (s / 256 % 256 * many as u64) as u8, (s % 256 * many as u64) as u8]), true, at(*s)).is_ok()).count()
        };
        assert!(tries(false) < 200, "{}", tries(false));
        assert!(tries(true) <= 24 * PUBLIC as usize + PUBLIC as usize, "{}", tries(true));
    }

    #[test]
    fn many_at_once_count_from_their_start() {
        let mut g = Guesses::default();
        let now = Instant::now();
        assert_eq!((0..100).filter(|_| g.begin(IpAddr::from([10, 0, 0, 1]), false, now).is_ok()).count(), FREE as usize);
    }
}
