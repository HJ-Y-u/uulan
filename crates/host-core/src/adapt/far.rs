//! The bitrate for a viewer far away (over the internet), from its reports every 500 ms. On a LAN
//! the bitrate asked for usually fits, and a long round trip means a full link
//! ([`super::controller`], [`super::pace`]). Here the round trip is long to begin with, some packets
//! get lost whatever is sent, and what the link carries has to be found out:
//!
//! - It starts at [`START_KBPS`] and goes up by a sixth each time until packets begin to queue, then
//!   in small steps. Only while the picture uses it: a still screen says nothing about the link.
//! - Full shows in the round trip: packets that queue take longer than the least it took lately.
//!   Then the bitrate goes to what arrived meanwhile, and a bit below for the queue to empty.
//! - Loss alone counts only when it is far more than this link usually has: it is repaired
//!   (`uulan_core::fec`), and slowing down doesn't make it less.

use std::collections::VecDeque;
use uulan_core::proto::FAR_RTT_US;

pub const START_KBPS: u32 = 8_000;
const FLOOR_KBPS: u32 = 1_000;
/// The least round trip is looked for this far back: a path can change.
const WINDOW_US: u64 = 30_000_000;
/// Packets are sent this much faster than the bitrate: a frame shouldn't take its whole interval, but
/// not all of it should hit the narrowest hop at once.
const PACE: f64 = 2.5;
/// Region updates keep to a slow link by waiting for the last ones to be sent, so that has to take as
/// long as it does on the link.
const PACE_REGIONS: f64 = 1.15;

/// What a report says about the link.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// 0: no ping came back.
    pub rtt_min_us: u64,
    pub rtt_p95_us: u64,
    pub expected: u32,
    pub missing: u32,
    /// Sent by the host since the last one, repair packets too.
    pub sent_kbps: u32,
}

#[derive(Debug)]
pub struct FarLink {
    max_kbps: u32,
    kbps: f64,
    /// Least round trips by the time they were reported.
    rtts: VecDeque<(u64, u64)>,
    queue_us: u64,
    /// Until the first sign of a full link.
    starting: bool,
    /// What it was full at.
    full_at: f64,
    next_raise_us: u64,
    next_cut_us: u64,
    /// The loss this link usually has; and lately, for how much to repair.
    usual_loss: f64,
    loss: f64,
    much_loss: u32,
    /// Cuts in a row that didn't make the queue shorter, and the bitrate and queue before them.
    in_vain: u32,
    before: (f64, u64),
}

impl FarLink {
    /// `rtt_us`: as far as known.
    pub fn new(max_kbps: u32, rtt_us: u64, now_us: u64) -> FarLink {
        FarLink {
            max_kbps: max_kbps.max(FLOOR_KBPS),
            kbps: START_KBPS.min(max_kbps).max(FLOOR_KBPS) as f64,
            rtts: VecDeque::from([(now_us, rtt_us)]),
            queue_us: 0,
            starting: true,
            full_at: f64::INFINITY,
            next_raise_us: 0,
            next_cut_us: 0,
            usual_loss: 0.01,
            loss: 0.01,
            much_loss: 0,
            in_vain: 0,
            before: (0.0, 0),
        }
    }

    /// For everything sent, repair packets too.
    pub fn kbps(&self) -> u32 {
        self.kbps as u32
    }

    /// The round trip without queues.
    pub fn rtt_us(&self) -> u64 {
        self.rtts.iter().map(|(_, r)| *r).min().unwrap_or(0)
    }

    pub fn loss(&self) -> f64 {
        self.loss
    }

    /// The link carries less than was asked for, as far as is known.
    pub fn held_down(&self) -> bool {
        self.full_at.is_finite() && self.kbps < self.max_kbps as f64 * 0.95
    }

    pub fn pace_mbps(&self, regions: bool) -> u32 {
        let rate = self.kbps / 1000.0 * if regions { PACE_REGIONS } else { PACE };
        rate.ceil().max(2.0) as u32
    }

    pub fn on_report(&mut self, r: &Report, now_us: u64) {
        let share = if r.expected > 0 { r.missing.min(r.expected) as f64 / r.expected as f64 } else { 0.0 };
        if r.rtt_min_us > 0 {
            self.rtts.retain(|(t, _)| now_us.saturating_sub(*t) < WINDOW_US);
            self.rtts.push_back((now_us, r.rtt_min_us));
        }
        let base = self.rtt_us();
        // A report of nothing but loss: the pings got lost in the same queue.
        // A round trip that was never short is a queue and not jitter; while that grows, the longest
        // is the latest one.
        let queue = match r.rtt_min_us {
            0 => self.queue_us,
            min if min > base + 4_000 && min > base + self.queue_us => r.rtt_p95_us.max(min) - base,
            min => min - base,
        };
        let last = std::mem::replace(&mut self.queue_us, queue);
        let full = queue > (base / 4).clamp(15_000, 40_000);
        self.much_loss = if r.expected >= 50 && share > (2.0 * self.usual_loss + 0.05).max(0.1) { self.much_loss + 1 } else { 0 };
        let arrived = r.sent_kbps as f64 * (1.0 - share);
        let filling = queue > (base / 8).clamp(7_500, 20_000);
        // What a full link drops isn't to be repaired: that would fill it even more.
        if r.expected >= 20 && !filling && last < 40_000 {
            // Up quickly, down slowly: too much repair costs little, too little a round trip.
            let k = if share > self.loss { 0.4 } else { 0.04 } * (r.expected as f64 / 200.0).min(1.0);
            self.loss += (share.min(0.2) - self.loss) * k;
        }

        if full || self.much_loss >= 2 {
            if now_us < self.next_cut_us {
                return;
            }
            // Emptying already: it only takes time.
            if full && last.saturating_sub(queue) > (last / 5).max(5_000) {
                return;
            }
            if self.in_vain == 0 {
                self.before = (self.kbps, queue);
            } else if self.in_vain >= 3 && queue * 5 > self.before.1 * 4 && self.kbps < self.before.0 / 2.0 {
                // Half the bitrate changed nothing: the way itself got longer.
                self.rtts = VecDeque::from([(now_us, r.rtt_min_us.max(1))]);
                self.kbps = self.before.0 * 0.9;
                (self.in_vain, self.queue_us) = (0, 0);
                return;
            }
            // As much as got through, and less while a long queue empties.
            let fits = if arrived > self.kbps * 0.5 { arrived.min(self.kbps) } else { self.kbps * 0.85 };
            if self.in_vain == 0 {
                // (Later ones only empty the queue.)
                self.full_at = fits;
            }
            self.in_vain += 1;
            self.starting = false;
            let empty = if queue > 80_000 { 0.72 } else { 0.88 };
            self.kbps = (fits * empty).max(FLOOR_KBPS as f64);
            self.next_cut_us = now_us + base + 700_000;
            self.next_raise_us = now_us + base + 1_500_000;
            return;
        }
        self.in_vain = 0;
        if r.expected >= 50 {
            self.usual_loss += (share - self.usual_loss) * 0.05;
        }
        // (A report comes every 500 ms, a bit less or more.)
        if self.starting && queue > 5_000 && last > 5_000 {
            // About full. Another big step would overflow the queue before that showed here.
            self.starting = false;
            self.full_at = self.kbps;
        }
        let used = r.sent_kbps as f64 > self.kbps * 0.6;
        if !used || filling || self.much_loss > 0 || now_us < self.next_raise_us {
            return;
        }
        let step = if self.starting {
            1.17
        } else if self.kbps < self.full_at * 0.8 {
            1.1
        } else {
            1.03
        };
        self.kbps = (self.kbps * step).min(self.max_kbps as f64);
        // What it does shows a round trip later, and in the report after that.
        self.next_raise_us = now_us + base + if self.starting { 700_000 } else { 400_000 };
    }
}

/// Whether the viewer is far away, from the least round trip of each report: far when all of the first
/// 3 s were long, close again with the first short one (then only the link was full).
#[derive(Debug)]
pub struct Distance {
    least_us: u64,
    reports: u32,
}

impl Distance {
    /// `rtt_us`: what is known already, 0 = nothing.
    pub fn new(rtt_us: u64) -> Distance {
        Distance { least_us: if rtt_us == 0 { u64::MAX } else { rtt_us }, reports: 0 }
    }

    /// Some: it just became clear. The round trip, 0 = close.
    pub fn on_report(&mut self, rtt_min_us: u64, far: bool) -> Option<u64> {
        if rtt_min_us == 0 {
            return None;
        }
        self.least_us = self.least_us.min(rtt_min_us);
        self.reports += 1;
        if far {
            return (rtt_min_us < FAR_RTT_US / 2).then_some(0);
        }
        (self.reports >= 6 && self.least_us > FAR_RTT_US).then_some(self.least_us)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link of `mbit` with `rtt_ms`, that loses `loss`, and a queue of 150 ms before it. The
    /// bitrate in each half second, and the longest the queue was after the first 10 s.
    fn over(link: &mut dyn FnMut(f64) -> (f64, f64, f64), secs: u32, max: u32) -> (Vec<f64>, f64) {
        let mut far = FarLink::new(max, (link(0.0).1 * 1000.0) as u64, 0);
        let (mut queue, mut worst) = (0.0f64, 0.0f64);
        let mut rates = Vec::new();
        // The reports lag behind by one.
        let mut late = Report::default();
        for i in 0..secs * 2 {
            let t = i as f64 / 2.0;
            let (mbit, rtt, loss) = link(t);
            let sent = far.kbps() as f64;
            let before = queue;
            queue += (sent / 1000.0 / mbit - 1.0) * 500.0;
            let dropped = (queue - 150.0).max(0.0) / 500.0;
            let least = queue.clamp(0.0, 150.0);
            queue = least;
            if t > 10.0 {
                worst = worst.max(queue);
            }
            let expected = (sent * 500.0 / 8.0 / 1376.0) as u32;
            let r = Report {
                rtt_min_us: ((rtt + least.min(before)) * 1000.0) as u64,
                rtt_p95_us: ((rtt + least.max(before) + 3.0) * 1000.0) as u64,
                expected,
                missing: (expected as f64 * (loss + dropped)) as u32,
                sent_kbps: sent as u32,
            };
            far.on_report(&std::mem::replace(&mut late, r), (i as u64 + 1) * 500_000);
            rates.push(far.kbps() as f64 / 1000.0);
        }
        (rates, worst)
    }

    fn average(v: &[f64]) -> f64 {
        v.iter().sum::<f64>() / v.len() as f64
    }

    #[test]
    fn it_finds_what_the_link_carries() {
        for (mbit, rtt, loss) in [(30.0, 50.0, 0.01), (10.0, 50.0, 0.01), (30.0, 60.0, 0.05), (20.0, 200.0, 0.02), (4.0, 120.0, 0.0)] {
            let (rates, worst) = over(&mut |_| (mbit, rtt, loss), 60, 50_000);
            let late = average(&rates[40..]);
            assert!(late > mbit * 0.75 && late < mbit * 1.02, "{mbit} Mbit/s, {rtt} ms, {loss}: {late} {rates:?}");
            assert!(worst < 140.0, "{mbit} Mbit/s, {rtt} ms: a queue of {worst} ms");
        }
        // More than was asked for: all of that, soon.
        let (rates, _) = over(&mut |_| (200.0, 40.0, 0.02), 20, 40_000);
        assert!(rates[24..].iter().all(|r| *r == 40.0), "{rates:?}");
    }

    #[test]
    fn it_follows_a_link_that_changes() {
        // 30 Mbit/s, 8 for a while, 30 again.
        let (rates, _) = over(&mut |t| (if (30.0..60.0).contains(&t) { 8.0 } else { 30.0 }, 50.0, 0.01), 100, 50_000);
        assert!(average(&rates[80..118]) < 8.5, "{rates:?}");
        assert!(average(&rates[160..]) > 20.0, "{rates:?}");
        // A detour of 80 ms: no queue, though it looks like one.
        let (rates, _) = over(&mut |t| (30.0, if t < 30.0 { 50.0 } else { 130.0 }, 0.0), 80, 25_000);
        assert!(average(&rates[120..]) > 18.0, "{rates:?}");
    }

    #[test]
    fn a_still_screen_proves_nothing() {
        let mut far = FarLink::new(50_000, 50_000, 0);
        for i in 1..40 {
            far.on_report(&Report { rtt_min_us: 50_000, rtt_p95_us: 55_000, expected: 30, missing: 0, sent_kbps: 300 }, i * 500_000);
        }
        assert_eq!(far.kbps(), START_KBPS);
    }

    #[test]
    fn far_or_only_full() {
        // A full LAN: the first round trip was short.
        let mut d = Distance::new(3_000);
        assert!([40_000, 60_000, 60_000, 60_000, 60_000, 60_000, 60_000].iter().all(|r| d.on_report(*r, false).is_none()));
        let mut d = Distance::new(0);
        let far: Vec<_> = [40_000, 38_000, 0, 41_000, 60_000, 45_000, 40_000].iter().map(|r| d.on_report(*r, false)).collect();
        assert_eq!(far[..6], [None; 6]);
        assert_eq!(far[6], Some(38_000));
        assert_eq!((d.on_report(20_000, true), d.on_report(3_000, true)), (None, Some(0)));
    }
}
