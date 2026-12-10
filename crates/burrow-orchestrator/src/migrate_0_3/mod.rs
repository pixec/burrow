//! Bridges from 0.3 for the orchestrator. Removed in the release after this
//! one.
//!
//! - [`reseal`]: a snapshot's lone captured memory layer was sealed under
//!   its source sandbox's key; the node holding it is handed that key until
//!   it reports the snapshot sealed again under its own.
//! - [`layout`]: stored state kept at the root of the store's prefix, from
//!   before node prefixes, is moved into a node's prefix.
//! - [`manifests`]: snapshot and stored sandbox manifests from before the
//!   vCPU ceiling are written again by the node holding them.

pub mod layout;
pub mod manifests;
pub mod reseal;

/// The one-time passes the orchestrator runs, as this replica last saw
/// them.
pub fn migrations() -> Vec<burrow_proto::common::v1::Migration> {
    vec![layout::status()]
}

/// What the store says stands in the way of the next release beyond the
/// passes themselves, given the nodes still heartbeating.
pub async fn blockers(
    state: &crate::OrchestratorState,
    live: &std::collections::HashSet<String>,
) -> Result<Vec<burrow_proto::api::v1::UpgradeBlocker>, tonic::Status> {
    let mut blockers = reseal::unreached(state, live).await?;
    blockers.extend(manifests::unreached(state, live).await?);
    Ok(blockers)
}

/// What to do about a node's pass that is not done, where this release's
/// passes say more than the default.
pub fn node_action(
    migration: &burrow_proto::common::v1::Migration,
    node_id: &str,
) -> Option<String> {
    manifests::action(migration, node_id)
}
