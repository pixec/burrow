//! 0.3 wrote snapshot and stored sandbox manifests in format 2, from before
//! the vCPU ceiling. Each node rewrites those under its own prefix and
//! reports what is left in its pass; the store names the node holding each
//! stored object, so what a node that is gone holds is read here.

use std::collections::{BTreeMap, HashSet};

use burrow_common::datakey::Kind;
use burrow_proto::api::v1::UpgradeBlocker;
use burrow_proto::common::v1 as common;
use tonic::Status;

use crate::OrchestratorState;
use crate::objstore;

/// The pass each node runs, by the name it reports it under.
pub const NAME: &str = "rewrite-0.3-manifests";

const FORMAT: u64 = 2;

/// What to do about `node_id`'s pass when it is not done.
pub fn action(migration: &common::Migration, node_id: &str) -> Option<String> {
    (migration.name == NAME).then(|| {
        format!(
            "restart burrowd on {node_id}; its pass rewrites them as it starts, and its log names \
             any it could not"
        )
    })
}

/// Manifests from 0.3 held under the prefix of a node not among `live`,
/// which no node's own pass will reach.
pub async fn unreached(
    state: &OrchestratorState,
    live: &HashSet<String>,
) -> Result<Vec<UpgradeBlocker>, Status> {
    let Some(fleet) = &state.object_store else {
        return Ok(Vec::new());
    };
    let unavailable = |err| Status::unavailable(format!("reading stored objects: {err}"));
    let store = state.sandboxes.store();
    let mut by_holder: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for kind in [Kind::Sandbox, Kind::Snapshot] {
        for (id, node, _) in store
            .stored_records(kind.as_str())
            .await
            .map_err(unavailable)?
        {
            if node.is_empty() || live.contains(&node) {
                continue;
            }
            let path = format!(
                "{}{}manifest.json",
                objstore::node_root(&node),
                objstore::object_dir(kind, &id)
            );
            let bytes = match fleet.operator().read(&path).await {
                Ok(bytes) => bytes.to_vec(),
                Err(err) if err.kind() == opendal::ErrorKind::NotFound => continue,
                Err(err) => return Err(Status::unavailable(format!("reading {path}: {err}"))),
            };
            let is_old = serde_json::from_slice::<serde_json::Value>(&bytes)
                .is_ok_and(|manifest| manifest["format"].as_u64() == Some(FORMAT));
            if is_old {
                by_holder.entry(node).or_default().push(id);
            }
        }
    }
    Ok(by_holder
        .into_iter()
        .map(|(node, ids)| {
            let count = match ids.len() {
                1 => "1 manifest".to_string(),
                n => format!("{n} manifests"),
            };
            UpgradeBlocker {
                subject: node.clone(),
                problem: format!(
                    "is offline or written off and holds {count} from 0.3 not yet rewritten ({})",
                    ids.join(", ")
                ),
                action: format!(
                    "bring {node} back so its pass rewrites them, or delete those sandboxes and \
                     snapshots"
                ),
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn put(state: &OrchestratorState, path: &str, format: u64) {
        let manifest = serde_json::json!({ "format": format, "vcpus": 2 });
        state
            .object_store
            .as_ref()
            .unwrap()
            .operator()
            .write(path, serde_json::to_vec(&manifest).unwrap())
            .await
            .unwrap();
    }

    /// A node that is gone, holding stored objects whose manifests are from
    /// 0.3, is named with them; one heartbeating, and a manifest already
    /// rewritten, are not.
    #[tokio::test]
    async fn a_node_that_is_gone_holding_manifests_from_0_3_is_named() {
        let mut state =
            crate::api::tests::state(crate::sandboxes::SandboxRegistry::in_memory().await);
        state.object_store = Some(objstore::FleetStore::in_memory());
        let store = state.sandboxes.store();
        for (kind, id, node, format) in [
            (Kind::Sandbox, "sbx_old", "node-5", 2),
            (Kind::Snapshot, "snap_old", "node-5", 2),
            (Kind::Sandbox, "sbx_new", "node-5", 3),
            (Kind::Sandbox, "sbx_live", "node-1", 2),
        ] {
            store
                .record_stored(kind.as_str(), id, node, b"")
                .await
                .unwrap();
            put(
                &state,
                &format!(
                    "{}{}manifest.json",
                    objstore::node_root(node),
                    objstore::object_dir(kind, id)
                ),
                format,
            )
            .await;
        }
        store
            .record_stored("snapshot", "snap_gone", "node-5", b"")
            .await
            .unwrap();
        let live = HashSet::from(["node-1".to_string()]);
        assert_eq!(
            unreached(&state, &live).await.unwrap(),
            [UpgradeBlocker {
                subject: "node-5".into(),
                problem: "is offline or written off and holds 2 manifests from 0.3 not yet \
                          rewritten (sbx_old, snap_old)"
                    .into(),
                action: "bring node-5 back so its pass rewrites them, or delete those sandboxes \
                         and snapshots"
                    .into(),
            }]
        );
        put(&state, "nodes/node-5/sandboxes/sbx_old/manifest.json", 3).await;
        put(&state, "nodes/node-5/snapshots/snap_old/manifest.json", 3).await;
        assert!(unreached(&state, &live).await.unwrap().is_empty());
    }
}
