//! Bridges from 0.3 for the orchestrator. Removed in the release after this
//! one.
//!
//! - [`reseal`]: a snapshot's lone captured memory layer was sealed under
//!   its source sandbox's key; the node holding it is handed that key until
//!   it reports the snapshot sealed again under its own.
//! - [`layout`]: stored state kept at the root of the store's prefix, from
//!   before node prefixes, is moved into a node's prefix.

pub mod layout;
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
    reseal::unreached(state, live).await
}
