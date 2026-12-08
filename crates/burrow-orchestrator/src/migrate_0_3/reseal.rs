//! 0.3 kept a snapshot's memory as it was when it was one captured layer,
//! as every Cloud Hypervisor snapshot's is: sealed under its source
//! sandbox's key, which nothing hands out once that sandbox is deleted. The
//! store lists the snapshots that existed as it moved to 0.4, all taken by
//! 0.3. Each node seals those it holds again under their own keys at start,
//! and a node restoring one that is not yet does so before the restore.
//! For that, and only while the snapshot is not yet resealed, its source's
//! key goes to the node holding it or restoring it.

use burrow_common::datakey::Kind;
use burrow_proto::common::v1 as common;
use burrow_proto::node::v1 as nodepb;
use tonic::Status;

use crate::OrchestratorState;

/// Whether `node_id` may be handed sandbox `id`'s key to reseal, or restore,
/// a snapshot taken by 0.3 of it: one that is not yet resealed, held by
/// `node_id` or in the lineage of a sandbox placed there.
pub async fn may_have_source(
    state: &OrchestratorState,
    node_id: &str,
    kind: Kind,
    id: &str,
) -> Result<bool, Status> {
    if kind != Kind::Sandbox {
        return Ok(false);
    }
    source_key_is_owed(state, node_id, id)
        .await
        .map_err(|err| Status::unavailable(format!("reading snapshots taken by 0.3: {err}")))
}

async fn source_key_is_owed(
    state: &OrchestratorState,
    node_id: &str,
    id: &str,
) -> burrow_store::Result<bool> {
    let store = state.sandboxes.store();
    for snapshot in store.snapshots_from_0_3().await? {
        if snapshot.is_resealed || source(state, &snapshot.id).await?.as_deref() != Some(id) {
            continue;
        }
        let is_holder = holder(state, &snapshot) == node_id;
        if is_holder
            || store
                .is_in_lineage_on(node_id, Kind::Snapshot.as_str(), &snapshot.id)
                .await?
        {
            tracing::info!(
                node_id,
                snapshot = snapshot.id,
                sandbox = id,
                "handed out the key of a snapshot's source to reseal the snapshot"
            );
            return Ok(true);
        }
    }
    Ok(false)
}

/// The sandbox snapshot `id` was taken of, as the orchestrator has it on
/// record.
async fn source(state: &OrchestratorState, id: &str) -> burrow_store::Result<Option<String>> {
    use prost::Message as _;
    if let Some(snapshot) = state.snapshots.get(id) {
        return Ok(Some(snapshot.sandbox_id));
    }
    Ok(state
        .sandboxes
        .store()
        .stored_records(Kind::Snapshot.as_str())
        .await?
        .into_iter()
        .find(|(stored, _, _)| stored == id)
        .and_then(|(_, _, record)| common::Snapshot::decode(record.as_slice()).ok())
        .map(|snapshot| snapshot.sandbox_id))
}

fn holder(state: &OrchestratorState, snapshot: &burrow_store::SnapshotFrom03) -> String {
    match snapshot.node_id.is_empty() {
        false => snapshot.node_id.clone(),
        true => state
            .snapshots
            .get(&snapshot.id)
            .map(|held| held.node_id)
            .unwrap_or_default(),
    }
}

/// Marks the snapshots `node_id` names as resealed where it holds them, or,
/// for one no node holds, restores it, and answers how many are left.
pub async fn resealed_snapshots(
    state: &OrchestratorState,
    node_id: &str,
    ids: &[String],
) -> Result<nodepb::ResealedSnapshotsResponse, Status> {
    let unavailable = |err| Status::unavailable(format!("reading snapshots taken by 0.3: {err}"));
    let store = state.sandboxes.store();
    let from_0_3 = store.snapshots_from_0_3().await.map_err(unavailable)?;
    for snapshot in from_0_3
        .iter()
        .filter(|s| !s.is_resealed && ids.contains(&s.id))
    {
        let held_by = holder(state, snapshot);
        let may_mark = held_by == node_id
            || (held_by.is_empty()
                && store
                    .is_in_lineage_on(node_id, Kind::Snapshot.as_str(), &snapshot.id)
                    .await
                    .map_err(unavailable)?);
        if may_mark {
            store
                .mark_resealed(&snapshot.id)
                .await
                .map_err(unavailable)?;
            tracing::info!(
                node_id,
                snapshot = snapshot.id,
                "snapshot taken by 0.3 resealed"
            );
        }
    }
    let left: Vec<_> = store
        .snapshots_from_0_3()
        .await
        .map_err(unavailable)?
        .into_iter()
        .filter(|snapshot| !snapshot.is_resealed)
        .collect();
    let remaining = left
        .iter()
        .filter(|snapshot| holder(state, snapshot) == node_id)
        .count() as u64;
    let fleet_remaining = left.len() as u64;
    match remaining {
        0 => tracing::info!(
            node_id,
            fleet_remaining,
            "node holds no snapshot taken by 0.3 that is not resealed"
        ),
        _ => tracing::warn!(
            node_id,
            remaining,
            fleet_remaining,
            "node holds snapshots taken by 0.3 that are not yet resealed"
        ),
    }
    Ok(nodepb::ResealedSnapshotsResponse {
        remaining,
        fleet_remaining,
    })
}

/// What the store says stands in the way of the next release: snapshots
/// taken by 0.3 not yet resealed whose holder is not among `live`, which
/// no node's own pass will reach.
pub async fn unreached(
    state: &OrchestratorState,
    live: &std::collections::HashSet<String>,
) -> Result<Vec<burrow_proto::api::v1::UpgradeBlocker>, Status> {
    let left = state
        .sandboxes
        .store()
        .snapshots_from_0_3()
        .await
        .map_err(|err| Status::unavailable(format!("reading snapshots taken by 0.3: {err}")))?;
    let mut by_holder: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for snapshot in left.iter().filter(|s| !s.is_resealed) {
        let held_by = holder(state, snapshot);
        if !live.contains(&held_by) {
            by_holder
                .entry(held_by)
                .or_default()
                .push(snapshot.id.clone());
        }
    }
    Ok(by_holder
        .into_iter()
        .map(|(held_by, ids)| {
            let count = match ids.len() {
                1 => "1 snapshot taken by 0.3".to_string(),
                n => format!("{n} snapshots taken by 0.3"),
            };
            match held_by.is_empty() {
                true => burrow_proto::api::v1::UpgradeBlocker {
                    subject: ids.join(", "),
                    problem: format!("{count}, held by no node, not yet resealed"),
                    action: "create a sandbox from each once, which reseals it, or delete it"
                        .into(),
                },
                false => burrow_proto::api::v1::UpgradeBlocker {
                    subject: held_by.clone(),
                    problem: format!(
                        "is offline or written off and holds {count} not yet resealed ({})",
                        ids.join(", ")
                    ),
                    action: format!(
                        "bring {held_by} back so its pass reseals them, or delete the snapshots"
                    ),
                },
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    async fn state() -> (Arc<OrchestratorState>, Arc<burrow_store::Store>) {
        let api = crate::api::tests::replica(crate::sandboxes::SandboxRegistry::in_memory().await);
        let store = Arc::clone(api.0.sandboxes.store());
        (Arc::clone(&api.0), store)
    }

    async fn taken(state: &OrchestratorState, id: &str, of: &str, node: &str, is_0_3: bool) {
        let store = state.sandboxes.store();
        store.insert_snapshot(id, node, 1).await.unwrap();
        if is_0_3 {
            store.insert_snapshot_from_0_3(id).await.unwrap();
        }
        state.snapshots.insert(
            node,
            common::Snapshot {
                id: id.into(),
                sandbox_id: of.into(),
                ..Default::default()
            },
        );
    }

    async fn may(state: &Arc<OrchestratorState>, node: &str, sandbox: &str) -> bool {
        use crate::NodeRegistry as _;
        let req = crate::nodeauth::as_node(
            state.sandboxes.store(),
            node,
            nodepb::DataKeysRequest {
                node_id: node.into(),
                refs: vec![nodepb::DataKeyRef {
                    kind: "sandbox".into(),
                    id: sandbox.into(),
                }],
            },
        )
        .await;
        let registry = crate::NodeRegistryService(Arc::clone(state));
        match registry.data_keys(req).await {
            Ok(_) => true,
            Err(err) if err.code() == tonic::Code::PermissionDenied => false,
            Err(err) => panic!("{err}"),
        }
    }

    /// The node holding a snapshot taken by 0.3 is handed its deleted
    /// source's key until it reports it resealed; no other node is, and
    /// the holder gets the key alone, not the sandbox's stored state.
    #[tokio::test]
    async fn only_the_holder_gets_the_source_key_until_it_reseals() {
        let (state, _) = state().await;
        taken(&state, "snap_1", "sbx_gone", "n1", true).await;
        assert!(may(&state, "n1", "sbx_gone").await);
        assert!(!may(&state, "n2", "sbx_gone").await);
        assert!(!may(&state, "n1", "sbx_other").await);
        assert!(
            !may_have_source(&state, "n1", Kind::Snapshot, "sbx_gone")
                .await
                .unwrap()
        );
        use crate::NodeRegistry as _;
        let req = crate::nodeauth::as_node(
            state.sandboxes.store(),
            "n1",
            nodepb::RecordStoredRequest {
                node_id: "n1".into(),
                object: Some(nodepb::DataKeyRef {
                    kind: "sandbox".into(),
                    id: "sbx_gone".into(),
                }),
                ..Default::default()
            },
        )
        .await;
        let refused = crate::NodeRegistryService(Arc::clone(&state))
            .record_stored(req)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);

        let left = resealed_snapshots(&state, "n2", &["snap_1".into()])
            .await
            .unwrap();
        assert_eq!((left.remaining, left.fleet_remaining), (0, 1));
        assert!(may(&state, "n1", "sbx_gone").await);
        let left = resealed_snapshots(&state, "n1", &["snap_1".into()])
            .await
            .unwrap();
        assert_eq!((left.remaining, left.fleet_remaining), (0, 0));
        assert!(!may(&state, "n1", "sbx_gone").await);
    }

    /// A node restoring a snapshot taken by 0.3 that is not yet resealed is
    /// handed its source's key while the restored sandbox is placed there.
    #[tokio::test]
    async fn a_node_restoring_a_snapshot_taken_by_0_3_gets_the_source_key() {
        let (state, store) = state().await;
        taken(&state, "snap_1", "sbx_gone", "n1", true).await;
        assert!(!may(&state, "n2", "sbx_gone").await);
        store
            .insert_placement(&burrow_store::PlacementRow {
                id: "sbx_restored".into(),
                node_id: "n2".into(),
                generation: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .add_key_lineage("sbx_restored", &[("snapshot".into(), "snap_1".into())])
            .await
            .unwrap();
        assert!(may(&state, "n2", "sbx_gone").await);
        assert!(!may(&state, "n3", "sbx_gone").await);
    }

    /// A deleted snapshot, and one taken after the upgrade, hand out
    /// nothing.
    #[tokio::test]
    async fn a_deleted_or_new_snapshot_hands_out_no_source_key() {
        let (state, store) = state().await;
        taken(&state, "snap_old", "sbx_a", "n1", true).await;
        taken(&state, "snap_new", "sbx_b", "n1", false).await;
        assert!(!may(&state, "n1", "sbx_b").await);
        store.remove_snapshot("snap_old").await.unwrap();
        assert!(!may(&state, "n1", "sbx_a").await);
    }
}
