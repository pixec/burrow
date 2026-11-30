//! A sandbox's disk I/O policy against this node's defaults and maximum.

use burrow_common::diskio::{DiskIo, Limit, NodeLimit, Request, Unit};
use burrow_proto::common::v1 as common;
use burrow_vmm::{Hypervisor, HypervisorExt};
use tonic::Status;

/// `burrowd --sandbox-disk-*`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NodeDiskIo {
    pub bytes: NodeLimit,
    pub ops: NodeLimit,
}

impl NodeDiskIo {
    pub fn validate(&self) -> Result<(), String> {
        self.bytes.validate(Unit::Bytes)?;
        self.ops.validate(Unit::Ops)
    }

    /// The limits a new sandbox runs with: what `requested` asks, and the
    /// node's defaults for what it leaves out. A hypervisor whose drives have
    /// no limiter takes none, and refuses one asked for.
    pub fn resolve(
        &self,
        requested: Option<&common::DiskIoPolicy>,
        hypervisor: Hypervisor,
    ) -> Result<Option<common::DiskIoPolicy>, Status> {
        if !hypervisor.capabilities().is_disk_io_limited {
            return match requested.is_some_and(|policy| !is_empty(policy)) {
                true => Err(unlimitable()),
                false => Ok(None),
            };
        }
        let base = DiskIo {
            bytes: self.bytes.base(Unit::Bytes),
            ops: self.ops.base(Unit::Ops),
        };
        self.apply(requested, base).map(Some)
    }

    /// `requested` over a sandbox's current limits, for an update.
    pub fn update(
        &self,
        requested: &common::DiskIoPolicy,
        current: DiskIo,
        hypervisor: Hypervisor,
    ) -> Result<common::DiskIoPolicy, Status> {
        if !hypervisor.capabilities().is_disk_io_limited {
            return Err(unlimitable());
        }
        self.apply(Some(requested), current)
    }

    fn apply(
        &self,
        requested: Option<&common::DiskIoPolicy>,
        base: DiskIo,
    ) -> Result<common::DiskIoPolicy, Status> {
        let bytes = burrow_common::diskio::resolve(
            Unit::Bytes,
            Request {
                per_sec: requested.and_then(|policy| policy.bytes_per_sec),
                burst: requested.and_then(|policy| policy.burst_bytes),
            },
            base.bytes,
            &self.bytes,
        );
        let ops = burrow_common::diskio::resolve(
            Unit::Ops,
            Request {
                per_sec: requested.and_then(|policy| policy.ops_per_sec),
                burst: requested.and_then(|policy| policy.burst_ops),
            },
            base.ops,
            &self.ops,
        );
        match (bytes, ops) {
            (Ok(bytes), Ok(ops)) => Ok(policy(DiskIo { bytes, ops })),
            (Err(reason), _) | (_, Err(reason)) => Err(Status::invalid_argument(reason)),
        }
    }
}

fn unlimitable() -> Status {
    Status::failed_precondition("a macOS sandbox's disks have no rate limiter; leave disk_io unset")
}

pub fn is_empty(policy: &common::DiskIoPolicy) -> bool {
    policy.bytes_per_sec.is_none()
        && policy.burst_bytes.is_none()
        && policy.ops_per_sec.is_none()
        && policy.burst_ops.is_none()
}

/// The limits a sandbox's policy holds, unlimited where it holds none.
pub fn of(policy: Option<&common::Policy>) -> DiskIo {
    limits(policy.and_then(|policy| policy.disk_io.as_ref()))
}

pub fn limits(disk_io: Option<&common::DiskIoPolicy>) -> DiskIo {
    let Some(disk_io) = disk_io else {
        return DiskIo::default();
    };
    DiskIo {
        bytes: Limit {
            per_sec: disk_io.bytes_per_sec.unwrap_or(0),
            burst: disk_io.burst_bytes.unwrap_or(0),
        },
        ops: Limit {
            per_sec: disk_io.ops_per_sec.unwrap_or(0),
            burst: disk_io.burst_ops.unwrap_or(0),
        },
    }
}

/// Takes a cold boot's disk limits off `spec`, so the guest boots and grows
/// its root filesystem at full speed. The caller hands them to [`apply`] once
/// the guest's agent answers its handshake, or stops the VM.
pub fn defer(spec: &mut burrow_vmm::MachineSpec) -> DiskIo {
    std::mem::take(&mut spec.devices.disk_io)
}

/// Puts the limits [`defer`] took on every drive of the running VM.
pub async fn apply(vm: &mut burrow_vmm::Vm, deferred: &DiskIo) -> Result<(), Status> {
    if deferred.is_unlimited() {
        return Ok(());
    }
    vm.set_disk_io(deferred)
        .await
        .map_err(|err| Status::internal(format!("applying the sandbox's disk limits: {err}")))
}

fn policy(disk_io: DiskIo) -> common::DiskIoPolicy {
    common::DiskIoPolicy {
        bytes_per_sec: Some(disk_io.bytes.per_sec),
        burst_bytes: Some(disk_io.bytes.burst),
        ops_per_sec: Some(disk_io.ops.per_sec),
        burst_ops: Some(disk_io.ops.burst),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1_000_000;

    fn node() -> NodeDiskIo {
        NodeDiskIo {
            bytes: NodeLimit {
                default: Limit {
                    per_sec: 100 * MB,
                    burst: 0,
                },
                max: Limit {
                    per_sec: 500 * MB,
                    burst: 0,
                },
            },
            ops: NodeLimit::default(),
        }
    }

    fn asked(bytes: Option<u64>, ops: Option<u64>) -> common::DiskIoPolicy {
        common::DiskIoPolicy {
            bytes_per_sec: bytes,
            ops_per_sec: ops,
            ..Default::default()
        }
    }

    #[test]
    fn a_create_records_what_it_resolved_to() {
        let resolved = node()
            .resolve(None, Hypervisor::Firecracker)
            .unwrap()
            .unwrap();
        assert_eq!(resolved.bytes_per_sec, Some(100 * MB));
        assert_eq!(resolved.burst_bytes, Some(50 * MB));
        assert_eq!(resolved.ops_per_sec, Some(0));
        let resolved = node()
            .resolve(Some(&asked(None, Some(2000))), Hypervisor::CloudHypervisor)
            .unwrap()
            .unwrap();
        assert_eq!(resolved.bytes_per_sec, Some(100 * MB));
        assert_eq!(
            (resolved.ops_per_sec, resolved.burst_ops),
            (Some(2000), Some(1000))
        );
    }

    #[test]
    fn a_rate_above_the_maximum_is_refused() {
        let err = node()
            .resolve(Some(&asked(Some(600 * MB), None)), Hypervisor::Firecracker)
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("maximum"), "{}", err.message());
    }

    #[test]
    fn a_mac_takes_no_limit_and_refuses_one() {
        assert_eq!(node().resolve(None, Hypervisor::Vz).unwrap(), None);
        let err = node()
            .resolve(Some(&asked(None, Some(100))), Hypervisor::Vz)
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(
            node()
                .update(&asked(Some(MB), None), DiskIo::default(), Hypervisor::Vz)
                .is_err()
        );
    }

    #[test]
    fn a_cold_boot_starts_unlimited_and_keeps_the_limits_for_later() {
        let mut spec = burrow_vmm::MachineSpec::new(
            "sbx",
            "/nonexistent",
            burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
                bin: "/nonexistent/firecracker".into(),
                jail: None,
                io_engine: Default::default(),
                is_huge_page_fill_enabled: false,
                is_pci_enabled: false,
            }),
        );
        let limits = limits(
            node()
                .resolve(None, Hypervisor::Firecracker)
                .unwrap()
                .as_ref(),
        );
        spec.devices.disk_io = limits;
        assert_eq!(defer(&mut spec), limits);
        assert!(spec.devices.disk_io.is_unlimited());
    }

    #[test]
    fn an_update_keeps_the_bucket_it_does_not_name() {
        let current = of(Some(&common::Policy {
            disk_io: node().resolve(None, Hypervisor::Firecracker).unwrap(),
            ..Default::default()
        }));
        let updated = node()
            .update(&asked(None, Some(300)), current, Hypervisor::Firecracker)
            .unwrap();
        assert_eq!(updated.bytes_per_sec, Some(100 * MB));
        assert_eq!(updated.burst_ops, Some(150));
    }
}
