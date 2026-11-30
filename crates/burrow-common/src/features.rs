//! What a node's platform enforces, named on its `NodeInfo.policy_features`.
//!
//! The orchestrator places and updates a policy only on a node that names
//! every feature it uses.

/// `NetworkPolicy.ingress`, enforced on a sandbox's public addresses.
pub const INGRESS: &str = "ingress";
/// Dedicated public addresses routed to a sandbox's tap.
pub const PUBLIC_IPS: &str = "public_ips";
/// `Policy.bandwidth`, a rate limiter on each direction of a sandbox's NIC.
pub const BANDWIDTH: &str = "bandwidth";
/// `Policy.disk_io`, a rate limiter on each of a sandbox's drives.
pub const DISK_IO: &str = "disk_io";

/// Every feature this build enforces.
pub const ALL: &[&str] = &[INGRESS, PUBLIC_IPS, BANDWIDTH, DISK_IO];

/// What a node on this platform enforces. A macOS node's sandboxes sit behind
/// a userspace stack with no route a public address could arrive on, so it
/// names neither ingress nor public addresses, and their disks have no rate
/// limiter, so it names no disk I/O either. The same stack limits their
/// bandwidth.
pub fn enforced() -> Vec<&'static str> {
    ALL.iter()
        .copied()
        .filter(|feature| {
            cfg!(target_os = "linux") || !matches!(*feature, INGRESS | PUBLIC_IPS | DISK_IO)
        })
        .collect()
}
