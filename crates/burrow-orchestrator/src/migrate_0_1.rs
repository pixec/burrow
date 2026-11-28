//! The upgrade of the orchestrator's records from 0.1.0. Removed in the
//! release after this one.
//!
//! Snapshot and volume rows written by 0.1.0 name no node, and a node is
//! handed a snapshot's or volume's data key only while its row names that
//! node. Each node's first heartbeat to this replica records it as the
//! holder of every such row it reports.

use std::collections::HashSet;
use std::sync::Mutex;

use crate::OrchestratorState;

static RECORDED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

pub async fn record_holdings(
    state: &OrchestratorState,
    node_id: &str,
    snapshots: &[String],
    volumes: &[String],
) {
    let is_first = RECORDED
        .lock()
        .unwrap()
        .get_or_insert_with(HashSet::new)
        .insert(node_id.to_string());
    if !is_first {
        return;
    }
    if let Err(err) = state
        .sandboxes
        .store()
        .adopt_unrecorded_holdings(node_id, snapshots, volumes)
        .await
    {
        RECORDED
            .lock()
            .unwrap()
            .get_or_insert_with(HashSet::new)
            .remove(node_id);
        tracing::warn!(node_id, %err, "could not record the holder of 0.1.0 snapshots and volumes");
    }
}
