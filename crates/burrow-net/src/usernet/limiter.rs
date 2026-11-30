//! The sandbox's bandwidth limits, a token bucket on each direction of its
//! link, with the semantics Firecracker gives the same limits on Linux.
//!
//! Egress is held back at the source: while its bucket is empty the stack
//! reads nothing more from the guest, so frames wait in the socket pair and
//! the guest's own TCP paces itself by the acknowledgements. Ingress from
//! smoltcp is held back the same way, by refusing smoltcp a transmit token:
//! the data stays in the flow's socket buffer and the upstream connection
//! feels it as backpressure. Everything else for the guest (other sandboxes'
//! packets, UDP replies, DNS, ARP) is queued for up to a fifth of a second at
//! the rate and dropped past that, as a full NIC queue would.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use burrow_common::bandwidth::{Bandwidth, Limit, min_burst};

/// One direction's bucket. It starts full. A frame passes whenever the
/// bucket holds anything and takes its whole size, so a frame larger than
/// what is left runs the bucket into debt rather than waiting forever, and
/// the rate still holds on average.
#[derive(Debug)]
pub(super) struct Bucket {
    bytes_per_sec: f64,
    capacity: f64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new(limit: Limit, now: Instant) -> Option<Self> {
        let (capacity, _) = limit.bucket()?;
        Some(Self {
            bytes_per_sec: limit.bytes_per_sec as f64,
            capacity: capacity as f64,
            tokens: capacity as f64,
            at: now,
        })
    }

    fn is_ready(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.capacity);
        self.at = self.at.max(now);
        self.tokens > 0.0
    }

    fn take(&mut self, bytes: usize) {
        self.tokens -= bytes as f64;
    }

    /// How long until the bucket holds a byte again, as of its last refill.
    fn wait(&self) -> Duration {
        Duration::from_secs_f64((1.0 - self.tokens).max(0.0) / self.bytes_per_sec)
    }

    /// The same bucket at a new limit, keeping what it holds up to the new
    /// capacity.
    fn reset(&mut self, limit: Limit, now: Instant) -> Option<Self> {
        let mut next = Self::new(limit, now)?;
        self.is_ready(now);
        next.tokens = self.tokens.min(next.capacity);
        Some(next)
    }
}

fn is_ready(bucket: &mut Option<Bucket>, now: Instant) -> bool {
    bucket.as_mut().is_none_or(|bucket| bucket.is_ready(now))
}

fn take(bucket: &mut Option<Bucket>, bytes: usize) {
    if let Some(bucket) = bucket {
        bucket.take(bytes);
    }
}

fn reset(bucket: &mut Option<Bucket>, limit: Limit, now: Instant) {
    *bucket = match bucket {
        Some(bucket) => bucket.reset(limit, now),
        None => Bucket::new(limit, now),
    };
}

#[derive(Debug, Default)]
pub(super) struct Limiter {
    egress: Option<Bucket>,
    ingress: Option<Bucket>,
    /// Frames for the guest that do not come from smoltcp, waiting for
    /// ingress tokens.
    held: VecDeque<Vec<u8>>,
    held_bytes: usize,
    /// Most `held_bytes` may reach.
    hold: usize,
    /// smoltcp was refused a transmit since the last [`Self::ingress_wait`].
    is_refused: bool,
}

impl Limiter {
    pub fn new(bandwidth: Bandwidth, now: Instant) -> Self {
        let mut limiter = Self::default();
        limiter.set(bandwidth, now);
        limiter
    }

    /// Takes new limits at once.
    pub fn set(&mut self, bandwidth: Bandwidth, now: Instant) {
        reset(&mut self.egress, bandwidth.egress, now);
        reset(&mut self.ingress, bandwidth.ingress, now);
        self.hold = match bandwidth.ingress.is_unlimited() {
            true => 0,
            false => min_burst(bandwidth.ingress.bytes_per_sec) as usize,
        };
    }

    pub fn is_egress_ready(&mut self, now: Instant) -> bool {
        is_ready(&mut self.egress, now)
    }

    pub fn sent(&mut self, bytes: usize) {
        take(&mut self.egress, bytes);
    }

    /// How long until the guest may send again, while it may not.
    pub fn egress_wait(&self) -> Option<Duration> {
        self.egress
            .as_ref()
            .filter(|bucket| bucket.tokens <= 0.0)
            .map(Bucket::wait)
    }

    /// Whether smoltcp may transmit a frame to the guest now.
    pub fn may_deliver(&mut self, now: Instant) -> bool {
        let is_ready = is_ready(&mut self.ingress, now);
        self.is_refused |= !is_ready;
        is_ready
    }

    pub fn delivered(&mut self, bytes: usize) {
        take(&mut self.ingress, bytes);
    }

    /// Passes frames for the guest into `out` as far as the ingress bucket
    /// allows, behind any already waiting. The rest wait up to the hold and
    /// are dropped past it. Returns how many were dropped.
    pub fn deliver(
        &mut self,
        frames: impl IntoIterator<Item = Vec<u8>>,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) -> usize {
        while !self.held.is_empty() && is_ready(&mut self.ingress, now) {
            let frame = self.held.pop_front().expect("not empty");
            self.held_bytes -= frame.len();
            take(&mut self.ingress, frame.len());
            out.push(frame);
        }
        let mut dropped = 0;
        for frame in frames {
            if self.held.is_empty() && is_ready(&mut self.ingress, now) {
                take(&mut self.ingress, frame.len());
                out.push(frame);
            } else if self.held_bytes + frame.len() <= self.hold {
                self.held_bytes += frame.len();
                self.held.push_back(frame);
            } else {
                dropped += 1;
            }
        }
        dropped
    }

    /// Whether ingress held anything back since the last call, and if so
    /// how long until it can pass more.
    pub fn ingress_wait(&mut self) -> Option<Duration> {
        let is_held = std::mem::take(&mut self.is_refused) || !self.held.is_empty();
        self.ingress
            .as_ref()
            .filter(|_| is_held)
            .map(Bucket::wait)
    }

    pub fn has_held(&self) -> bool {
        !self.held.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(bytes_per_sec: u64, burst_bytes: u64) -> Limit {
        Limit {
            bytes_per_sec,
            burst_bytes,
        }
    }

    fn egress(bytes_per_sec: u64, burst_bytes: u64) -> Bandwidth {
        Bandwidth {
            egress: limit(bytes_per_sec, burst_bytes),
            ingress: Limit::default(),
        }
    }

    #[test]
    fn a_bucket_passes_its_burst_then_the_rate() {
        let start = Instant::now();
        let mut limiter = Limiter::new(egress(1_000_000, 100_000), start);
        let mut sent = 0;
        while limiter.is_egress_ready(start) {
            limiter.sent(1500);
            sent += 1500;
        }
        assert_eq!(sent, 100_500);
        let wait = limiter.egress_wait().unwrap().as_secs_f64();
        assert!((wait - 501e-6).abs() < 1e-9, "{wait}");
        let later = start + Duration::from_millis(100);
        let mut more = 0;
        while limiter.is_egress_ready(later) {
            limiter.sent(1000);
            more += 1000;
        }
        assert_eq!(more, 100_000);
        assert!(limiter.egress_wait().is_some());
    }

    #[test]
    fn a_quiet_bucket_fills_only_to_its_burst() {
        let start = Instant::now();
        let mut limiter = Limiter::new(egress(1_000_000, 100_000), start);
        let later = start + Duration::from_secs(10);
        let mut sent = 0;
        while limiter.is_egress_ready(later) {
            limiter.sent(1000);
            sent += 1000;
        }
        assert_eq!(sent, 100_000);
    }

    #[test]
    fn unlimited_never_waits() {
        let now = Instant::now();
        let mut limiter = Limiter::new(Bandwidth::default(), now);
        for _ in 0..10_000 {
            assert!(limiter.is_egress_ready(now));
            assert!(limiter.may_deliver(now));
            limiter.sent(65_536);
            limiter.delivered(65_536);
        }
        assert_eq!(limiter.egress_wait(), None);
        let mut out = Vec::new();
        assert_eq!(limiter.deliver(vec![vec![0; 1500]; 1000], now, &mut out), 0);
        assert_eq!(out.len(), 1000);
        assert_eq!(limiter.ingress_wait(), None);
    }

    #[test]
    fn a_new_limit_keeps_what_the_bucket_holds() {
        let start = Instant::now();
        let mut limiter = Limiter::new(egress(1_000_000, 500_000), start);
        limiter.sent(400_000);
        limiter.set(egress(10_000_000, 2_000_000), start);
        let mut sent = 0;
        while limiter.is_egress_ready(start) {
            limiter.sent(1000);
            sent += 1000;
        }
        assert_eq!(sent, 100_000);
        limiter.set(egress(1_000_000, 65_536), start + Duration::from_secs(1));
        let mut sent = 0;
        while limiter.is_egress_ready(start + Duration::from_secs(1)) {
            limiter.sent(1000);
            sent += 1000;
        }
        assert_eq!(sent, 66_000);
        limiter.set(Bandwidth::default(), start + Duration::from_secs(1));
        assert!(limiter.is_egress_ready(start + Duration::from_secs(1)));
    }

    #[test]
    fn ingress_holds_a_fifth_of_a_second_and_drops_the_rest() {
        let start = Instant::now();
        let bandwidth = Bandwidth {
            egress: Limit::default(),
            ingress: limit(1_000_000, 200_000),
        };
        let mut limiter = Limiter::new(bandwidth, start);
        let mut out = Vec::new();
        let frames = || vec![vec![0; 1000]; 600];
        assert_eq!(limiter.deliver(frames(), start, &mut out), 200);
        assert_eq!(out.len(), 200);
        assert!(limiter.has_held());
        assert!(limiter.ingress_wait().is_some());
        assert_eq!(limiter.deliver(frames(), start, &mut out), 600);
        let later = start + Duration::from_millis(50);
        assert_eq!(limiter.deliver([], later, &mut out), 0);
        assert_eq!(out.len(), 250);
        assert!(!limiter.may_deliver(later));
        assert!(limiter.ingress_wait().is_some());
        let later = start + Duration::from_millis(400);
        assert_eq!(limiter.deliver([], later, &mut out), 0);
        assert_eq!(out.len(), 400);
        assert!(!limiter.has_held());
        assert!(limiter.may_deliver(later));
        assert_eq!(limiter.ingress_wait(), None);
    }
}
