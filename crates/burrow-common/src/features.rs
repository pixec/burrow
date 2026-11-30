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

/// Every feature this build enforces.
pub const ALL: &[&str] = &[INGRESS, PUBLIC_IPS, BANDWIDTH];

/// What a node on this platform enforces. A macOS node's sandboxes sit behind
/// a userspace stack with no route a public address could arrive on and no
/// rate limiter, so it names none of these and is refused all three.
pub fn enforced() -> Vec<&'static str> {
    ALL.iter()
        .copied()
        .filter(|_| cfg!(target_os = "linux"))
        .collect()
}
