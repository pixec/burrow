//! A sandbox's bandwidth policy against this node's defaults and maximum.

use burrow_common::bandwidth::{Bandwidth, Limit, NodeLimit, Request};
use burrow_proto::common::v1 as common;
use burrow_vmm::{Hypervisor, HypervisorExt};
use tonic::Status;

/// `burrowd --sandbox-egress-*` and `--sandbox-ingress-*`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NodeBandwidth {
    pub egress: NodeLimit,
    pub ingress: NodeLimit,
}

impl NodeBandwidth {
    pub fn validate(&self) -> Result<(), String> {
        self.egress.validate("egress")?;
        self.ingress.validate("ingress")
    }

    /// The limits a new sandbox runs with: what `requested` asks, and the
    /// node's defaults for what it leaves out. A hypervisor whose NIC has no
    /// limiter takes none, and refuses one asked for.
    pub fn resolve(
        &self,
        requested: Option<&common::BandwidthPolicy>,
        hypervisor: Hypervisor,
    ) -> Result<Option<common::BandwidthPolicy>, Status> {
        if !hypervisor.capabilities().is_bandwidth_limited {
            return match requested.is_some_and(|policy| !is_empty(policy)) {
                true => Err(unlimitable()),
                false => Ok(None),
            };
        }
        let base = Bandwidth {
            egress: self.egress.base(),
            ingress: self.ingress.base(),
        };
        self.apply(requested, base).map(Some)
    }

    /// `requested` over a sandbox's current limits, for an update.
    pub fn update(
        &self,
        requested: &common::BandwidthPolicy,
        current: Bandwidth,
        hypervisor: Hypervisor,
    ) -> Result<common::BandwidthPolicy, Status> {
        if !hypervisor.capabilities().is_bandwidth_limited {
            return Err(unlimitable());
        }
        self.apply(Some(requested), current)
    }

    fn apply(
        &self,
        requested: Option<&common::BandwidthPolicy>,
        base: Bandwidth,
    ) -> Result<common::BandwidthPolicy, Status> {
        let request = |limit: Option<&common::BandwidthLimit>| Request {
            bytes_per_sec: limit.and_then(|limit| limit.bytes_per_sec),
            burst_bytes: limit.and_then(|limit| limit.burst_bytes),
        };
        let egress = burrow_common::bandwidth::resolve(
            "egress",
            request(requested.and_then(|policy| policy.egress.as_ref())),
            base.egress,
            &self.egress,
        );
        let ingress = burrow_common::bandwidth::resolve(
            "ingress",
            request(requested.and_then(|policy| policy.ingress.as_ref())),
            base.ingress,
            &self.ingress,
        );
        match (egress, ingress) {
            (Ok(egress), Ok(ingress)) => Ok(policy(Bandwidth { egress, ingress })),
            (Err(reason), _) | (_, Err(reason)) => Err(Status::invalid_argument(reason)),
        }
    }
}

fn unlimitable() -> Status {
    Status::failed_precondition(
        "a macOS sandbox's network has no rate limiter; leave bandwidth unset",
    )
}

fn is_empty(policy: &common::BandwidthPolicy) -> bool {
    [&policy.egress, &policy.ingress]
        .into_iter()
        .flatten()
        .all(|limit| limit.bytes_per_sec.is_none() && limit.burst_bytes.is_none())
}

fn limit(limit: Option<&common::BandwidthLimit>) -> Limit {
    limit.map_or_else(Limit::default, |limit| Limit {
        bytes_per_sec: limit.bytes_per_sec.unwrap_or(0),
        burst_bytes: limit.burst_bytes.unwrap_or(0),
    })
}

/// The limits a sandbox's policy holds, unlimited where it holds none.
pub fn of(policy: Option<&common::Policy>) -> Bandwidth {
    limits(policy.and_then(|policy| policy.bandwidth.as_ref()))
}

pub fn limits(bandwidth: Option<&common::BandwidthPolicy>) -> Bandwidth {
    Bandwidth {
        egress: limit(bandwidth.and_then(|b| b.egress.as_ref())),
        ingress: limit(bandwidth.and_then(|b| b.ingress.as_ref())),
    }
}

fn policy(bandwidth: Bandwidth) -> common::BandwidthPolicy {
    let limit = |limit: Limit| common::BandwidthLimit {
        bytes_per_sec: Some(limit.bytes_per_sec),
        burst_bytes: Some(limit.burst_bytes),
    };
    common::BandwidthPolicy {
        egress: Some(limit(bandwidth.egress)),
        ingress: Some(limit(bandwidth.ingress)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1_000_000;

    fn node() -> NodeBandwidth {
        NodeBandwidth {
            egress: NodeLimit {
                default: Limit {
                    bytes_per_sec: 10 * MB,
                    burst_bytes: 0,
                },
                max: Limit {
                    bytes_per_sec: 100 * MB,
                    burst_bytes: 0,
                },
            },
            ingress: NodeLimit::default(),
        }
    }

    fn asked(egress: Option<u64>, ingress: Option<u64>) -> common::BandwidthPolicy {
        let limit = |rate: Option<u64>| {
            rate.map(|rate| common::BandwidthLimit {
                bytes_per_sec: Some(rate),
                burst_bytes: None,
            })
        };
        common::BandwidthPolicy {
            egress: limit(egress),
            ingress: limit(ingress),
        }
    }

    #[test]
    fn a_create_records_what_it_resolved_to() {
        let resolved = node()
            .resolve(None, Hypervisor::Firecracker)
            .unwrap()
            .unwrap();
        let egress = resolved.egress.unwrap();
        assert_eq!(egress.bytes_per_sec, Some(10 * MB));
        assert_eq!(egress.burst_bytes, Some(5 * MB));
        assert_eq!(resolved.ingress.unwrap().bytes_per_sec, Some(0));
        let resolved = node()
            .resolve(
                Some(&asked(None, Some(2 * MB))),
                Hypervisor::CloudHypervisor,
            )
            .unwrap()
            .unwrap();
        assert_eq!(resolved.egress.unwrap().bytes_per_sec, Some(10 * MB));
        assert_eq!(resolved.ingress.unwrap().bytes_per_sec, Some(2 * MB));
    }

    #[test]
    fn a_rate_above_the_maximum_is_refused() {
        let err = node()
            .resolve(Some(&asked(Some(200 * MB), None)), Hypervisor::Firecracker)
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("maximum"), "{}", err.message());
    }

    #[test]
    fn a_mac_takes_no_limit_and_refuses_one() {
        assert_eq!(node().resolve(None, Hypervisor::Vz).unwrap(), None);
        let err = node()
            .resolve(Some(&asked(Some(MB), None)), Hypervisor::Vz)
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(
            node()
                .update(&asked(Some(MB), None), Bandwidth::default(), Hypervisor::Vz)
                .is_err()
        );
    }

    #[test]
    fn an_update_keeps_the_direction_it_does_not_name() {
        let current = of(Some(&common::Policy {
            bandwidth: node().resolve(None, Hypervisor::Firecracker).unwrap(),
            ..Default::default()
        }));
        let updated = node()
            .update(&asked(None, Some(3 * MB)), current, Hypervisor::Firecracker)
            .unwrap();
        assert_eq!(updated.egress.unwrap().bytes_per_sec, Some(10 * MB));
        assert_eq!(updated.ingress.unwrap().burst_bytes, Some(1_500_000));
    }
}
