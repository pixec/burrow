//! A sandbox's disk I/O: a token bucket on the bytes and one on the
//! operations each of its drives serves, resolved from what a caller asked
//! for against the node's defaults and maximum.

/// Firecracker and Cloud Hypervisor both look at a blocked queue again only
/// every 100 ms, and a bucket that fills before then wastes what it cannot
/// hold. A fifth of a second at the rate leaves room for one wait and a
/// request.
const MIN_BURST_SECS_DIVISOR: u64 = 5;

/// What a bucket counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Bytes,
    Ops,
}

impl Unit {
    /// The smallest burst either bucket takes. For bytes, the largest request
    /// the Firecracker guest kernel sends (`max_sectors_kb` of 1280); a larger
    /// one still passes whole, and the drive then waits until the bucket has
    /// refilled what it took. For operations, one.
    pub fn floor(self) -> u64 {
        match self {
            Self::Bytes => 1280 * 1024,
            Self::Ops => 1,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Bytes => "disk byte",
            Self::Ops => "disk operation",
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Ops => "operations",
        }
    }

    fn rate_text(self, per_sec: u64) -> String {
        match per_sec {
            0 => "unlimited".into(),
            rate => format!("{rate} {}/s", self.noun()),
        }
    }
}

/// One bucket. A rate of 0 is unlimited, and its burst is 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limit {
    pub per_sec: u64,
    pub burst: u64,
}

impl Limit {
    pub fn is_unlimited(&self) -> bool {
        self.per_sec == 0
    }

    /// The token bucket a VMM is given for this limit, as its capacity and
    /// the milliseconds it takes to refill from empty, kept exact to the rate
    /// as [`crate::bandwidth::Limit::bucket`] does.
    pub fn bucket(&self, unit: Unit) -> Option<(u64, u64)> {
        if self.is_unlimited() {
            return None;
        }
        let rate = u128::from(self.per_sec);
        let burst = u128::from(self.burst.max(unit.floor()));
        let refill_ms = ((burst * 1000 + rate / 2) / rate).clamp(1, u128::from(u32::MAX));
        let size = (rate * refill_ms / 1000).max(1);
        Some((size as u64, refill_ms as u64))
    }
}

/// Both buckets, each drive of the sandbox taking its own pair.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskIo {
    pub bytes: Limit,
    pub ops: Limit,
}

impl DiskIo {
    pub fn is_unlimited(&self) -> bool {
        self.bytes.is_unlimited() && self.ops.is_unlimited()
    }
}

/// What a caller asked of one bucket; `None` leaves a field to the base it
/// is resolved over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Request {
    pub per_sec: Option<u64>,
    pub burst: Option<u64>,
}

impl Request {
    pub fn is_empty(&self) -> bool {
        self.per_sec.is_none() && self.burst.is_none()
    }
}

/// A node's default for one bucket and the most it allows, where a rate or
/// burst of 0 in `max` is no maximum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeLimit {
    pub default: Limit,
    pub max: Limit,
}

impl NodeLimit {
    /// The default with its burst filled in, which a create starts from.
    pub fn base(&self, unit: Unit) -> Limit {
        filled(unit, self.default.per_sec, self.default.burst)
    }

    /// Refuses a node configuration whose default it would itself refuse.
    pub fn validate(&self, unit: Unit) -> Result<(), String> {
        let default = Request {
            per_sec: Some(self.default.per_sec),
            burst: (self.default.burst > 0).then_some(self.default.burst),
        };
        resolve(unit, default, Limit::default(), self).map(drop)
    }
}

/// The burst a rate takes when none is named: half a second of it, and at
/// least [`Unit::floor`].
pub fn default_burst(unit: Unit, per_sec: u64) -> u64 {
    match per_sec {
        0 => 0,
        rate => (rate / 2).max(unit.floor()),
    }
}

/// The smallest burst a rate takes: a fifth of a second of it, and at least
/// [`Unit::floor`].
pub fn min_burst(unit: Unit, per_sec: u64) -> u64 {
    (per_sec / MIN_BURST_SECS_DIVISOR).max(unit.floor())
}

fn filled(unit: Unit, per_sec: u64, burst: u64) -> Limit {
    Limit {
        per_sec,
        burst: match (per_sec, burst) {
            (0, _) => 0,
            (rate, 0) => default_burst(unit, rate),
            (_, burst) => burst,
        },
    }
}

/// Resolves `request` over `base`, the node's default at a create and the
/// sandbox's current limit at an update, by the rules of
/// [`crate::bandwidth::resolve`]: a rate without a burst takes
/// [`default_burst`], and a limit above the node's maximum, a burst below
/// [`min_burst`] or a burst without a rate is refused with the reason.
pub fn resolve(
    unit: Unit,
    request: Request,
    base: Limit,
    node: &NodeLimit,
) -> Result<Limit, String> {
    if request.is_empty() {
        return Ok(base);
    }
    let name = unit.name();
    let noun = unit.noun();
    let rate = request.per_sec.unwrap_or(base.per_sec);
    let burst = match (request.burst, request.per_sec) {
        (Some(burst), _) => burst,
        (None, Some(_)) => 0,
        (None, None) => base.burst,
    };
    if rate == 0 && request.burst.is_some_and(|burst| burst > 0) {
        return Err(format!(
            "a {name} burst needs a {name} rate; 0 is unlimited"
        ));
    }
    let limit = filled(unit, rate, burst);
    if !limit.is_unlimited() && limit.burst < min_burst(unit, rate) {
        return Err(format!(
            "a {name} burst at {} must be at least {} {noun}, a fifth of a second of it \
             and never under {}",
            unit.rate_text(rate),
            min_burst(unit, rate),
            unit.floor()
        ));
    }
    let max = node.max;
    if max.per_sec > 0 && (limit.is_unlimited() || limit.per_sec > max.per_sec) {
        let asked = match limit.is_unlimited() {
            true => format!("an unlimited {name} rate"),
            false => format!("a {name} rate of {}", unit.rate_text(limit.per_sec)),
        };
        return Err(format!(
            "{asked} is above this node's maximum of {}",
            unit.rate_text(max.per_sec)
        ));
    }
    if max.burst > 0 && limit.burst > max.burst {
        return Err(format!(
            "a {name} burst of {} {noun} is above this node's maximum of {}",
            limit.burst, max.burst
        ));
    }
    Ok(limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1_000_000;

    fn node(default: u64, max: u64) -> NodeLimit {
        NodeLimit {
            default: Limit {
                per_sec: default,
                burst: 0,
            },
            max: Limit {
                per_sec: max,
                burst: 0,
            },
        }
    }

    fn asked(rate: Option<u64>, burst: Option<u64>) -> Request {
        Request {
            per_sec: rate,
            burst,
        }
    }

    #[test]
    fn an_absent_request_takes_the_node_default() {
        let node = node(100 * MB, 0);
        let base = node.base(Unit::Bytes);
        let limit = resolve(Unit::Bytes, Request::default(), base, &node).unwrap();
        assert_eq!((limit.per_sec, limit.burst), (100 * MB, 50 * MB));
        let unlimited = NodeLimit::default();
        let base = unlimited.base(Unit::Ops);
        assert!(
            resolve(Unit::Ops, Request::default(), base, &unlimited)
                .unwrap()
                .is_unlimited()
        );
    }

    #[test]
    fn small_rates_burst_one_request() {
        let node = NodeLimit::default();
        let limit = resolve(Unit::Bytes, asked(Some(MB), None), Limit::default(), &node).unwrap();
        assert_eq!(limit.burst, Unit::Bytes.floor());
        let limit = resolve(Unit::Ops, asked(Some(1), None), Limit::default(), &node).unwrap();
        assert_eq!(limit.burst, 1);
        let limit = resolve(Unit::Ops, asked(Some(500), None), Limit::default(), &node).unwrap();
        assert_eq!(limit.burst, 250);
    }

    #[test]
    fn anything_above_the_maximum_is_refused() {
        let node = node(100, 1000);
        let base = node.base(Unit::Ops);
        assert!(resolve(Unit::Ops, asked(Some(1000), None), base, &node).is_ok());
        let err = resolve(Unit::Ops, asked(Some(1001), None), base, &node).unwrap_err();
        assert!(err.contains("above this node's maximum"), "{err}");
        let err = resolve(Unit::Ops, asked(Some(0), None), base, &node).unwrap_err();
        assert!(err.contains("unlimited"), "{err}");
        let capped = NodeLimit {
            max: Limit {
                per_sec: 0,
                burst: 300,
            },
            ..node
        };
        let err = resolve(Unit::Ops, asked(None, Some(301)), base, &capped).unwrap_err();
        assert!(err.contains("burst"), "{err}");
    }

    #[test]
    fn a_default_above_the_maximum_is_a_bad_node() {
        assert!(node(10 * MB, 5 * MB).validate(Unit::Bytes).is_err());
        assert!(node(0, 5 * MB).validate(Unit::Bytes).is_err());
        assert!(node(5 * MB, 5 * MB).validate(Unit::Bytes).is_ok());
    }

    #[test]
    fn bursts_are_refused_below_a_fifth_of_a_second_and_without_a_rate() {
        let node = NodeLimit::default();
        let none = Limit::default();
        let err = resolve(Unit::Bytes, asked(Some(50 * MB), Some(MB)), none, &node).unwrap_err();
        assert!(err.contains("10000000"), "{err}");
        assert!(
            resolve(
                Unit::Bytes,
                asked(Some(50 * MB), Some(10 * MB)),
                none,
                &node
            )
            .is_ok()
        );
        assert!(resolve(Unit::Ops, asked(Some(1000), Some(100)), none, &node).is_err());
        assert!(resolve(Unit::Ops, asked(Some(0), Some(10)), none, &node).is_err());
    }

    #[test]
    fn an_update_keeps_what_it_does_not_name() {
        let node = NodeLimit::default();
        let current = Limit {
            per_sec: 1000,
            burst: 400,
        };
        assert_eq!(
            resolve(Unit::Ops, Request::default(), current, &node).unwrap(),
            current
        );
        let limit = resolve(Unit::Ops, asked(None, Some(200)), current, &node).unwrap();
        assert_eq!((limit.per_sec, limit.burst), (1000, 200));
    }

    #[test]
    fn the_bucket_keeps_the_rate_exact() {
        let bytes = Limit {
            per_sec: 50 * MB,
            burst: 25 * MB,
        };
        assert_eq!(bytes.bucket(Unit::Bytes), Some((25 * MB, 500)));
        let ops = Limit {
            per_sec: 3,
            burst: 1,
        };
        assert_eq!(ops.bucket(Unit::Ops), Some((1, 333)));
        assert!(Limit::default().bucket(Unit::Ops).is_none());
    }
}
