//! Collects what the object store holds that no row references: the stored
//! state of deleted sandboxes, snapshots and volumes whose node was not
//! there to delete it, or was not told in time, the copies a node keeps of
//! a sandbox or volume that moved on and was uploaded elsewhere, and the
//! builds retention dropped.
//!
//! Each node's key reaches only its own prefix, so each node removes what
//! it is told to from its own, and a node that is away keeps its copies
//! until it is back. Builds are in `shared/`, which the orchestrator alone
//! writes, and it collects them itself: a build's manifest once no row
//! keeps it, and its files once no build there names them.
//!
//! A delete removes the row and succeeds at once. Whatever a reachable node
//! was holding it deletes then, and an absent node at its next heartbeat;
//! what is in the object store is left to this. Nothing is ever kept for a
//! row that is gone, so nothing can come back. Rows are written before any
//! node makes what they name, so nothing in flight is taken.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use burrow_proto::node::v1 as nodepb;

use crate::OrchestratorState;

/// How often the leader collects.
pub const INTERVAL: Duration = Duration::from_secs(600);

/// What one pass removed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Collected {
    pub sandboxes: usize,
    pub snapshots: usize,
    pub volumes: usize,
    pub builds: usize,
}

/// One pass: every healthy node with the object store is asked what its own
/// prefix holds and told to remove what no row keeps there, and the
/// orchestrator collects `shared/` itself. `None` when no node could be
/// asked.
pub async fn once(state: &OrchestratorState) -> Option<Collected> {
    let store = state.sandboxes.store();
    let mut collected = Collected::default();
    let mut is_asked = false;
    for node_id in state.nodes.healthy_ids() {
        let Some(endpoint) = state.nodes.endpoint(&node_id) else {
            continue;
        };
        let Ok(mut client) = crate::api::connect_node(endpoint, &node_id, &state.node_keys).await
        else {
            continue;
        };
        let stored = match client
            .list_stored_sandboxes(nodepb::NodeListStoredRequest {})
            .await
        {
            Ok(stored) => stored.into_inner().sandbox_ids,
            Err(err) if err.code() == tonic::Code::FailedPrecondition => continue,
            Err(err) => {
                tracing::warn!(node_id, %err, "could not list stored sandboxes to collect");
                continue;
            }
        };
        let Ok(snapshots) = client
            .list_durable_snapshots(nodepb::NodeListSnapshotsRequest {
                sandbox_id: String::new(),
            })
            .await
        else {
            continue;
        };
        let Ok(volumes) = client
            .list_durable_volumes(burrow_proto::api::v1::ListVolumesRequest {
                node_id: String::new(),
            })
            .await
        else {
            continue;
        };
        let (snapshots, volumes) = (
            snapshots.into_inner().snapshots,
            volumes.into_inner().volumes,
        );

        // Read after the listings: a row written since is for something a
        // node has not made yet, and one deleted since is collected next time.
        let placed: HashMap<String, String> = store
            .list_placements()
            .await
            .ok()?
            .into_iter()
            .map(|row| (row.id, row.node_id))
            .collect();
        let named_snapshots = store.snapshot_ids().await.ok()?;
        let named_volumes = store.volume_names().await.ok()?;
        is_asked = true;

        // A copy is stale once the row records another node as holding the
        // latest stored state and this node does not hold the sandbox or
        // volume either: it moved on, and the node it moved to has uploaded.
        let mut is_stale = Vec::new();
        for id in &stored {
            let elsewhere = match store.stored_on("sandbox", id).await.ok()? {
                Some(on) => !on.is_empty() && on != node_id,
                None => false,
            };
            is_stale.push(match placed.get(id) {
                None => true,
                Some(holder) => elsewhere && *holder != node_id,
            });
        }
        for (id, _) in stored
            .iter()
            .zip(is_stale)
            .filter(|(_, is_stale)| *is_stale)
        {
            match client
                .purge_sandbox(nodepb::NodeSandboxRef {
                    sandbox_id: id.clone(),
                })
                .await
            {
                Ok(_) => collected.sandboxes += 1,
                Err(err) => tracing::warn!(sandbox = id, %err, "could not collect stored state"),
            }
        }
        for snapshot in snapshots
            .iter()
            .filter(|snapshot| !named_snapshots.contains(&snapshot.id))
        {
            match client
                .delete_snapshot(burrow_proto::api::v1::SnapshotRef {
                    id: snapshot.id.clone(),
                })
                .await
            {
                Ok(_) => collected.snapshots += 1,
                Err(err) if err.code() == tonic::Code::NotFound => {}
                Err(err) => {
                    tracing::warn!(snapshot = snapshot.id, %err, "could not collect a stored snapshot")
                }
            }
        }
        let mut gone = Vec::new();
        for volume in &volumes {
            // A Kit's volume belongs to its sandbox, and goes with it.
            let is_kept = match volume.labels.get(burrow_common::kit::VOLUME_OWNER_LABEL) {
                Some(sandbox) => placed.contains_key(sandbox),
                None => named_volumes.contains(&volume.name),
            };
            let elsewhere = match store.stored_on("volume", &volume.name).await.ok()? {
                Some(on) => !on.is_empty() && on != node_id,
                None => false,
            };
            let is_held = store
                .volume_node(&volume.name)
                .await
                .ok()?
                .is_some_and(|holder| holder == node_id);
            if !is_kept || (elsewhere && !is_held) {
                gone.push(volume.name.clone());
            }
        }
        for name in gone {
            match client
                .purge_volume(burrow_proto::api::v1::VolumeRef { name: name.clone() })
                .await
            {
                Ok(_) => collected.volumes += 1,
                Err(err) => {
                    tracing::warn!(volume = name, %err, "could not collect a stored volume")
                }
            }
        }
    }
    if !is_asked {
        return None;
    }
    collected.builds = collect_builds(state).await;
    if let Err(err) = store.prune_stored().await {
        tracing::warn!(%err, "could not drop records of stored state no row keeps");
    }
    if collected != Collected::default() {
        tracing::info!(
            sandboxes = collected.sandboxes,
            snapshots = collected.snapshots,
            volumes = collected.volumes,
            builds = collected.builds,
            "collected stored state no row references"
        );
    }
    Some(collected)
}

/// How long a build is in `shared/` before it may be collected: longer than
/// any publish takes to be recorded.
const BUILD_GRACE: Duration = Duration::from_secs(3600);

/// Removes the builds in `shared/` no row keeps, then the files no build
/// there names. Returns how many builds went.
async fn collect_builds(state: &OrchestratorState) -> usize {
    let (Some(fleet), Some(rows)) = (&state.object_store, &state.store) else {
        return 0;
    };
    // A build is kept while its row is; retention drops a row rather than
    // deleting it.
    let stored = match fleet.stored_builds(BUILD_GRACE).await {
        Ok(stored) => stored,
        Err(err) => {
            tracing::warn!(%err, "could not list the builds in the object store");
            return 0;
        }
    };
    let Ok(kept) = rows.list_builds(None).await.map(|builds| {
        builds
            .into_iter()
            .filter(|build| build.status != burrow_store::DROPPED)
            .map(|build| build.digest)
            .collect::<HashSet<String>>()
    }) else {
        return 0;
    };
    let mut removed = 0;
    for digest in stored.iter().filter(|digest| !kept.contains(*digest)) {
        match fleet.purge_build(digest, BUILD_GRACE).await {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(err) => tracing::warn!(build = digest, %err, "could not collect a stored build"),
        }
    }
    match fleet.collect_shared().await {
        Ok((images, chunks)) if images > 0 || chunks > 0 => {
            tracing::info!(images, chunks, "collected build files no build names")
        }
        Ok(_) => {}
        Err(err) => tracing::warn!(%err, "could not collect build files"),
    }
    removed
}

/// Collects every [`INTERVAL`], on the leader only.
pub async fn run(state: std::sync::Arc<OrchestratorState>) {
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if state.leader.is_leader() {
            once(&state).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use burrow_proto::api::v1 as api;
    use burrow_proto::common::v1 as common;
    use tonic::codegen::{BoxFuture, Service, http};
    use tonic::{Request, Response, Status};

    use super::*;

    /// A node with the object store, holding what it is built with, and
    /// recording what it is asked to remove.
    #[derive(Clone, Default)]
    struct Stored {
        sandboxes: Vec<String>,
        snapshots: Vec<String>,
        volumes: Vec<(String, Option<String>)>,
        removed: Arc<Mutex<Vec<String>>>,
    }

    impl tonic::server::NamedService for Stored {
        const NAME: &'static str = "burrow.node.v1.NodeService";
    }

    macro_rules! unary {
        ($name:ident, $req:ty, $resp:ty, |$node:ident, $request:ident| $body:expr) => {
            struct $name(Stored);
            impl tonic::server::UnaryService<$req> for $name {
                type Response = $resp;
                type Future = BoxFuture<Response<$resp>, Status>;
                fn call(&mut self, $request: Request<$req>) -> Self::Future {
                    let $node = self.0.clone();
                    Box::pin(async move { Ok(Response::new($body)) })
                }
            }
        };
    }

    unary!(
        ListStored,
        nodepb::NodeListStoredRequest,
        nodepb::NodeListStoredResponse,
        |node, _r| {
            nodepb::NodeListStoredResponse {
                sandbox_ids: node.sandboxes,
            }
        }
    );
    unary!(
        ListSnapshots,
        nodepb::NodeListSnapshotsRequest,
        api::ListSnapshotsResponse,
        |node, _r| {
            api::ListSnapshotsResponse {
                snapshots: node
                    .snapshots
                    .iter()
                    .map(|id| common::Snapshot {
                        id: id.clone(),
                        is_durable: true,
                        ..Default::default()
                    })
                    .collect(),
            }
        }
    );
    unary!(
        ListVolumes,
        api::ListVolumesRequest,
        api::ListVolumesResponse,
        |node, _r| {
            api::ListVolumesResponse {
                volumes: node
                    .volumes
                    .iter()
                    .map(|(name, owner)| common::Volume {
                        name: name.clone(),
                        is_durable: true,
                        labels: owner
                            .iter()
                            .map(|owner| {
                                (
                                    burrow_common::kit::VOLUME_OWNER_LABEL.to_string(),
                                    owner.clone(),
                                )
                            })
                            .collect(),
                        ..Default::default()
                    })
                    .collect(),
            }
        }
    );
    unary!(
        PurgeSandbox,
        nodepb::NodeSandboxRef,
        nodepb::NodeDeleteResponse,
        |node, request| {
            node.removed
                .lock()
                .unwrap()
                .push(request.into_inner().sandbox_id);
            nodepb::NodeDeleteResponse {}
        }
    );
    unary!(
        DeleteSnapshot,
        api::SnapshotRef,
        api::DeleteSnapshotResponse,
        |node, request| {
            node.removed.lock().unwrap().push(request.into_inner().id);
            api::DeleteSnapshotResponse {}
        }
    );
    unary!(
        PurgeVolume,
        api::VolumeRef,
        api::DeleteVolumeResponse,
        |node, request| {
            node.removed.lock().unwrap().push(request.into_inner().name);
            api::DeleteVolumeResponse {}
        }
    );

    impl Service<http::Request<tonic::body::Body>> for Stored {
        type Response = http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
            let node = self.clone();
            Box::pin(async move {
                macro_rules! serve {
                    ($service:expr) => {
                        tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                            .unary($service, req)
                            .await
                    };
                }
                let method = req.uri().path().rsplit('/').next().unwrap_or_default();
                Ok(match method {
                    "ListStoredSandboxes" => serve!(ListStored(node)),
                    "ListDurableSnapshots" => serve!(ListSnapshots(node)),
                    "ListDurableVolumes" => serve!(ListVolumes(node)),
                    "PurgeSandbox" => serve!(PurgeSandbox(node)),
                    "DeleteSnapshot" => serve!(DeleteSnapshot(node)),
                    _ => serve!(PurgeVolume(node)),
                })
            })
        }
    }

    /// Deleted while their nodes were away, a sandbox, a snapshot and a
    /// volume left state in the object store, and a sandbox and a volume
    /// moved to another node that has uploaded them since. The collector
    /// removes exactly that from the node's prefix.
    #[tokio::test]
    async fn stored_state_no_row_references_is_collected() {
        let node = Stored {
            sandboxes: vec![
                "sbx_kept".into(),
                "sbx_deleted".into(),
                "sbx_moved".into(),
                "sbx_moving".into(),
            ],
            snapshots: vec!["snap_kept".into(), "snap_deleted".into()],
            volumes: vec![
                ("vol_kept".into(), None),
                ("vol_deleted".into(), None),
                ("vol_moved".into(), None),
                ("kit-kept".into(), Some("sbx_kept".into())),
                ("kit-deleted".into(), Some("sbx_deleted".into())),
            ],
            ..Default::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(node.clone())
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        let rows = Arc::new(burrow_store::Store::open_in_memory().await.unwrap());
        let mut api = crate::api::tests::replica(
            crate::sandboxes::SandboxRegistry::open(Arc::clone(&rows))
                .await
                .unwrap(),
        );
        Arc::get_mut(&mut api.0).unwrap().store = Some(Arc::clone(&rows));
        api.0
            .nodes
            .register(
                common::NodeInfo {
                    id: "n1".into(),
                    address: address.to_string(),
                    ..Default::default()
                },
                String::new(),
                String::new(),
                None,
            )
            .unwrap();
        api.0
            .nodes
            .heartbeat("n1", common::NodeStatus::default(), None);
        let store = api.0.sandboxes.store();
        for (id, node) in [
            ("sbx_kept", "n1"),
            ("sbx_moved", "n2"),
            ("sbx_moving", "n2"),
        ] {
            api.0
                .sandboxes
                .put(common::Sandbox {
                    id: id.into(),
                    node_id: node.into(),
                    ..Default::default()
                })
                .await;
        }
        store
            .record_stored("sandbox", "sbx_moved", "n2", &[])
            .await
            .unwrap();
        store
            .record_stored("sandbox", "sbx_moving", "n1", &[])
            .await
            .unwrap();
        store.insert_snapshot("snap_kept", "n1", 1).await.unwrap();
        store.insert_volume("vol_kept", "n1", 1).await.unwrap();
        store.insert_volume("vol_moved", "n2", 1).await.unwrap();
        store
            .record_stored("volume", "vol_moved", "n2", &[])
            .await
            .unwrap();

        let collected = once(&api.0).await.unwrap();
        assert_eq!(
            collected,
            Collected {
                sandboxes: 2,
                snapshots: 1,
                volumes: 3,
                builds: 0,
            }
        );
        let mut removed = node.removed.lock().unwrap().clone();
        removed.sort();
        assert_eq!(
            removed,
            [
                "kit-deleted",
                "sbx_deleted",
                "sbx_moved",
                "snap_deleted",
                "vol_deleted",
                "vol_moved"
            ]
        );
    }
}
