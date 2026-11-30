//! A sandbox's network bandwidth: a token bucket on each direction of its
//! virtual NIC, resolved from what a caller asked for against the node's
//! defaults and maximum.

/// The smallest burst any limit takes: one full segmentation-offload frame,
/// which a smaller bucket could never pass in one piece.
pub const MIN_BURST_BYTES: u64 = 64 * 1024;

/// Firecracker and Cloud Hypervisor both look at a blocked queue again only
/// every 100 ms, and a bucket that fills before then wastes what it cannot
/// hold. A fifth of a second at the rate leaves room for one wait and a frame.
const MIN_BURST_SECS_DIVISOR: u64 = 5;

/// One direction's limit. A rate of 0 is unlimited, and its burst is 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limit {
    pub bytes_per_sec: u64,
    pub burst_bytes: u64,
}

impl Limit {
    pub fn is_unlimited(&self) -> bool {
        self.bytes_per_sec == 0
    }

    /// The token bucket a VMM is given for this limit, as its capacity in
    /// bytes and the milliseconds it takes to refill from empty. The refill
    /// time is the burst at the rate, in whole milliseconds, and the capacity
    /// is what the rate refills in that time, so the rate is kept exactly and
    /// the burst to within a millisecond of traffic.
    pub fn bucket(&self) -> Option<(u64, u64)> {
        if self.is_unlimited() {
            return None;
        }
        let rate = u128::from(self.bytes_per_sec);
        let burst = u128::from(self.burst_bytes.max(MIN_BURST_BYTES));
        let refill_ms = ((burst * 1000 + rate / 2) / rate).clamp(1, u128::from(u32::MAX));
        let size = (rate * refill_ms / 1000).max(1);
        Some((size as u64, refill_ms as u64))
    }
}

/// Both directions, as the guest sees them: egress is what it sends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bandwidth {
    pub egress: Limit,
    pub ingress: Limit,
}

impl Bandwidth {
    pub fn is_unlimited(&self) -> bool {
        self.egress.is_unlimited() && self.ingress.is_unlimited()
    }
}

/// What a caller asked of one direction; `None` leaves a field to the base
/// it is resolved over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Request {
    pub bytes_per_sec: Option<u64>,
    pub burst_bytes: Option<u64>,
}

impl Request {
    pub fn is_empty(&self) -> bool {
        self.bytes_per_sec.is_none() && self.burst_bytes.is_none()
    }
}

/// A node's default for one direction and the most it allows, where a rate
/// or burst of 0 in `max` is no maximum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeLimit {
    pub default: Limit,
    pub max: Limit,
}

impl NodeLimit {
    /// The default with its burst filled in, which a create starts from.
    pub fn base(&self) -> Limit {
        filled(self.default.bytes_per_sec, self.default.burst_bytes)
    }

    /// Refuses a node configuration whose default it would itself refuse.
    pub fn validate(&self, direction: &str) -> Result<(), String> {
        let default = Request {
            bytes_per_sec: Some(self.default.bytes_per_sec),
            burst_bytes: (self.default.burst_bytes > 0).then_some(self.default.burst_bytes),
        };
        resolve(direction, default, Limit::default(), self).map(drop)
    }
}

/// The burst a rate takes when none is named: half a second of it, and at
/// least [`MIN_BURST_BYTES`].
pub fn default_burst(bytes_per_sec: u64) -> u64 {
    match bytes_per_sec {
        0 => 0,
        rate => (rate / 2).max(MIN_BURST_BYTES),
    }
}

/// The smallest burst a rate takes: a fifth of a second of it, and at least
/// [`MIN_BURST_BYTES`].
pub fn min_burst(bytes_per_sec: u64) -> u64 {
    (bytes_per_sec / MIN_BURST_SECS_DIVISOR).max(MIN_BURST_BYTES)
}

fn filled(bytes_per_sec: u64, burst_bytes: u64) -> Limit {
    Limit {
        bytes_per_sec,
        burst_bytes: match (bytes_per_sec, burst_bytes) {
            (0, _) => 0,
            (rate, 0) => default_burst(rate),
            (_, burst) => burst,
        },
    }
}

/// Resolves `request` over `base`, the node's default at a create and the
/// sandbox's current limit at an update. A rate asked for without a burst
/// takes [`default_burst`] for it. Refused, with the reason, above the node's
/// maximum, for a burst below [`min_burst`], or for a burst on an unlimited
/// direction. An empty request is `base`, unchecked: the node's default was
/// checked when it started, and a sandbox's own limit when it was set.
pub fn resolve(
    direction: &str,
    request: Request,
    base: Limit,
    node: &NodeLimit,
) -> Result<Limit, String> {
    if request.is_empty() {
        return Ok(base);
    }
    let rate = request.bytes_per_sec.unwrap_or(base.bytes_per_sec);
    let burst = match (request.burst_bytes, request.bytes_per_sec) {
        (Some(burst), _) => burst,
        (None, Some(_)) => 0,
        (None, None) => base.burst_bytes,
    };
    if rate == 0 && request.burst_bytes.is_some_and(|burst| burst > 0) {
        return Err(format!(
            "an {direction} burst needs an {direction} rate; 0 is unlimited"
        ));
    }
    let limit = filled(rate, burst);
    if !limit.is_unlimited() && limit.burst_bytes < min_burst(rate) {
        return Err(format!(
            "an {direction} burst at {} must be at least {} bytes, a fifth of a second of it \
             and never under {MIN_BURST_BYTES}",
            rate_text(rate),
            min_burst(rate)
        ));
    }
    let max = node.max;
    if max.bytes_per_sec > 0 && (limit.is_unlimited() || limit.bytes_per_sec > max.bytes_per_sec) {
        let asked = match limit.is_unlimited() {
            true => format!("unlimited {direction}"),
            false => format!("{direction} of {}", rate_text(limit.bytes_per_sec)),
        };
        return Err(format!(
            "{asked} is above this node's maximum of {}",
            rate_text(max.bytes_per_sec)
        ));
    }
    if max.burst_bytes > 0 && limit.burst_bytes > max.burst_bytes {
        return Err(format!(
            "an {direction} burst of {} bytes is above this node's maximum of {} bytes",
            limit.burst_bytes, max.burst_bytes
        ));
    }
    Ok(limit)
}

/// A rate for a message: bytes per second, with bits per second beside it.
pub fn rate_text(bytes_per_sec: u64) -> String {
    if bytes_per_sec == 0 {
        return "unlimited".into();
    }
    let bits = bytes_per_sec.saturating_mul(8);
    let (value, unit) = match bits {
        b if b >= 1_000_000_000 => (b as f64 / 1e9, "Gbit/s"),
        b if b >= 1_000_000 => (b as f64 / 1e6, "Mbit/s"),
        b => (b as f64 / 1e3, "kbit/s"),
    };
    let value = format!("{value:.2}");
    let value = value.trim_end_matches('0').trim_end_matches('.');
    format!("{bytes_per_sec} B/s ({value} {unit})")
}

/// A rate or a size as a caller writes one: bytes, a number with k, m or g
/// for thousands, millions or billions of bytes, or with kbit, mbit or gbit
/// for bits. `100mbit` is 12,500,000 bytes per second; 0 is unlimited.
pub fn parse_bytes(text: &str) -> Result<u64, String> {
    let lower = text.trim().to_ascii_lowercase();
    let units: [(&str, u64, u64); 6] = [
        ("kbit", 1_000, 8),
        ("mbit", 1_000_000, 8),
        ("gbit", 1_000_000_000, 8),
        ("k", 1_000, 1),
        ("m", 1_000_000, 1),
        ("g", 1_000_000_000, 1),
    ];
    let (digits, scale, divisor) = units
        .iter()
        .find_map(|(suffix, scale, divisor)| {
            lower
                .strip_suffix(suffix)
                .map(|digits| (digits, *scale, *divisor))
        })
        .unwrap_or((lower.as_str(), 1, 1));
    let value: u64 = digits
        .trim()
        .parse()
        .map_err(|_| format!("{text:?} is not a number of bytes like 12500000, 50m or 100mbit"))?;
    value
        .checked_mul(scale)
        .map(|bytes| bytes / divisor)
        .ok_or_else(|| format!("{text:?} is too large"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1_000_000;

    fn node(default: u64, max: u64) -> NodeLimit {
        NodeLimit {
            default: Limit {
                bytes_per_sec: default,
                burst_bytes: 0,
            },
            max: Limit {
                bytes_per_sec: max,
                burst_bytes: 0,
            },
        }
    }

    fn asked(rate: Option<u64>, burst: Option<u64>) -> Request {
        Request {
            bytes_per_sec: rate,
            burst_bytes: burst,
        }
    }

    #[test]
    fn an_absent_request_takes_the_node_default() {
        let node = node(10 * MB, 0);
        let limit = resolve("egress", Request::default(), node.base(), &node).unwrap();
        assert_eq!(limit.bytes_per_sec, 10 * MB);
        assert_eq!(limit.burst_bytes, 5 * MB);
        let unlimited = NodeLimit::default();
        let limit = resolve("egress", Request::default(), unlimited.base(), &unlimited).unwrap();
        assert!(limit.is_unlimited());
        assert_eq!(limit.burst_bytes, 0);
    }

    #[test]
    fn a_node_default_burst_is_kept_until_the_rate_changes() {
        let node = NodeLimit {
            default: Limit {
                bytes_per_sec: 10 * MB,
                burst_bytes: 4 * MB,
            },
            max: Limit::default(),
        };
        let limit = resolve("ingress", Request::default(), node.base(), &node).unwrap();
        assert_eq!(limit.burst_bytes, 4 * MB);
        let limit = resolve("ingress", asked(Some(2 * MB), None), node.base(), &node).unwrap();
        assert_eq!(limit.burst_bytes, MB);
        let limit = resolve("ingress", asked(None, Some(3 * MB)), node.base(), &node).unwrap();
        assert_eq!((limit.bytes_per_sec, limit.burst_bytes), (10 * MB, 3 * MB));
    }

    #[test]
    fn a_small_rate_bursts_one_frame() {
        let node = NodeLimit::default();
        let limit = resolve("egress", asked(Some(100_000), None), node.base(), &node).unwrap();
        assert_eq!(limit.burst_bytes, MIN_BURST_BYTES);
    }

    #[test]
    fn anything_above_the_maximum_is_refused() {
        let node = node(MB, 5 * MB);
        assert!(resolve("egress", asked(Some(5 * MB), None), node.base(), &node).is_ok());
        let err = resolve("egress", asked(Some(6 * MB), None), node.base(), &node).unwrap_err();
        assert!(err.contains("above this node's maximum"), "{err}");
        let err = resolve("egress", asked(Some(0), None), node.base(), &node).unwrap_err();
        assert!(err.contains("unlimited"), "{err}");
        let capped = NodeLimit {
            max: Limit {
                bytes_per_sec: 0,
                burst_bytes: 2 * MB,
            },
            ..node
        };
        let err =
            resolve("ingress", asked(None, Some(3 * MB)), capped.base(), &capped).unwrap_err();
        assert!(err.contains("burst"), "{err}");
    }

    #[test]
    fn a_default_above_the_maximum_is_a_bad_node() {
        assert!(node(10 * MB, 5 * MB).validate("egress").is_err());
        assert!(node(0, 5 * MB).validate("egress").is_err());
        assert!(node(5 * MB, 5 * MB).validate("egress").is_ok());
    }

    #[test]
    fn bursts_are_refused_below_a_fifth_of_a_second_and_without_a_rate() {
        let node = NodeLimit::default();
        assert!(resolve("egress", asked(Some(MB), Some(1000)), node.base(), &node).is_err());
        let err =
            resolve("egress", asked(Some(10 * MB), Some(MB)), node.base(), &node).unwrap_err();
        assert!(err.contains("2000000"), "{err}");
        assert!(
            resolve(
                "egress",
                asked(Some(10 * MB), Some(2 * MB)),
                node.base(),
                &node
            )
            .is_ok()
        );
        assert!(resolve("egress", asked(Some(0), Some(MB)), node.base(), &node).is_err());
        let limit = resolve("egress", asked(Some(0), Some(0)), node.base(), &node).unwrap();
        assert!(limit.is_unlimited());
    }

    #[test]
    fn an_update_keeps_what_it_does_not_name() {
        let node = NodeLimit::default();
        let current = Limit {
            bytes_per_sec: 3 * MB,
            burst_bytes: 2 * MB,
        };
        assert_eq!(
            resolve("egress", Request::default(), current, &node).unwrap(),
            current
        );
        let limit = resolve("egress", asked(None, Some(MB)), current, &node).unwrap();
        assert_eq!((limit.bytes_per_sec, limit.burst_bytes), (3 * MB, MB));
        let capped = NodeLimit {
            max: Limit {
                bytes_per_sec: MB,
                burst_bytes: 0,
            },
            ..node
        };
        assert_eq!(
            resolve("egress", Request::default(), current, &capped).unwrap(),
            current
        );
    }

    #[test]
    fn the_bucket_keeps_the_rate_exact() {
        let limit = Limit {
            bytes_per_sec: 12_500_000,
            burst_bytes: 1_250_000,
        };
        assert_eq!(limit.bucket(), Some((1_250_000, 100)));
        let odd = Limit {
            bytes_per_sec: 1_000_003,
            burst_bytes: 65_536,
        };
        let (size, refill_ms) = odd.bucket().unwrap();
        assert_eq!(refill_ms, 66);
        assert_eq!(size, 66_000);
        assert!(Limit::default().bucket().is_none());
        let fast = Limit {
            bytes_per_sec: 100_000_000_000,
            burst_bytes: 65_536,
        };
        assert_eq!(fast.bucket(), Some((100_000_000, 1)));
    }

    #[test]
    fn rates_parse_in_bytes_or_bits() {
        assert_eq!(parse_bytes("12500000"), Ok(12_500_000));
        assert_eq!(parse_bytes("100mbit"), Ok(12_500_000));
        assert_eq!(parse_bytes("1Gbit"), Ok(125_000_000));
        assert_eq!(parse_bytes("50m"), Ok(50_000_000));
        assert_eq!(parse_bytes("64k"), Ok(64_000));
        assert_eq!(parse_bytes("0"), Ok(0));
        assert!(parse_bytes("fast").is_err());
        assert!(parse_bytes("99999999999999g").is_err());
    }

    #[test]
    fn rates_read_in_both_units() {
        assert_eq!(rate_text(12_500_000), "12500000 B/s (100 Mbit/s)");
        assert_eq!(rate_text(0), "unlimited");
    }
}
