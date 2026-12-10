//! The cluster's status and the check before an upgrade.
//!
//! Both read the migration passes in the one shape every release uses: a
//! node reports its own in its heartbeat, the orchestrator runs its own, and
//! what a pass cannot reach on its own (state held by a node that is gone)
//! comes from the release's bridge code.

use std::collections::HashSet;
use std::sync::LazyLock;

use burrow_proto::api::v1 as api;
use tonic::Status;

use crate::OrchestratorState;

/// This replica's id in the store's replica list.
pub static REPLICA_ID: LazyLock<String> =
    LazyLock::new(|| format!("orch_{}", uuid::Uuid::new_v4().simple()));

pub async fn cluster(state: &OrchestratorState) -> Result<api::ClusterStatus, Status> {
    let nodes: Vec<api::ClusterNode> = state
        .nodes
        .snapshot()
        .into_iter()
        .map(|node| {
            let info = node.info.unwrap_or_default();
            let status = node.status.unwrap_or_default();
            api::ClusterNode {
                id: info.id,
                version: info.version,
                is_healthy: node.is_healthy,
                is_ready: node.is_ready,
                readiness: status.readiness,
                migrations: status.migrations,
                last_heartbeat_at_unix_ms: node.last_heartbeat_at_unix_ms,
                is_draining: status.is_draining,
            }
        })
        .collect();
    let replicas = match &state.store {
        Some(store) => store
            .replicas(burrow_common::unix_now_ms() - crate::REPLICA_SEEN_MS)
            .await
            .map_err(|err| Status::unavailable(format!("reading replicas: {err}")))?
            .into_iter()
            .map(|replica| api::OrchestratorReplica {
                is_self: replica.id == *REPLICA_ID,
                id: replica.id,
                address: replica.address,
                version: replica.version,
                last_seen_at_unix_ms: replica.last_seen_ms,
                is_leader: replica.is_leader,
            })
            .collect(),
        None => Vec::new(),
    };
    let migrations = crate::migrate_0_3::migrations();
    let is_migrated = migrations.iter().all(|m| m.is_done)
        && nodes
            .iter()
            .all(|node| node.is_healthy && node.migrations.iter().all(|m| m.is_done));
    Ok(api::ClusterStatus {
        version: burrow_common::VERSION.into(),
        nodes,
        replicas,
        migrations,
        is_migrated,
    })
}

pub async fn upgrade_check(state: &OrchestratorState) -> Result<api::UpgradeCheckResponse, Status> {
    let status = cluster(state).await?;
    let live: HashSet<String> = status
        .nodes
        .iter()
        .filter(|node| node.is_healthy)
        .map(|node| node.id.clone())
        .collect();
    let mut blockers = blockers(&status, burrow_common::unix_now_ms());
    blockers.extend(crate::migrate_0_3::blockers(state, &live).await?);
    Ok(api::UpgradeCheckResponse {
        is_ready: blockers.is_empty(),
        version: status.version,
        blockers,
    })
}

fn blocker(subject: &str, problem: String, action: impl Into<String>) -> api::UpgradeBlocker {
    api::UpgradeBlocker {
        subject: subject.into(),
        problem,
        action: action.into(),
    }
}

/// What the status shows standing in the way of the next release.
fn blockers(status: &api::ClusterStatus, now_ms: i64) -> Vec<api::UpgradeBlocker> {
    let version = &status.version;
    let mut out = Vec::new();
    for replica in &status.replicas {
        if replica.version != *version {
            let name = match replica.address.is_empty() {
                true => format!("replica {}", replica.id),
                false => format!("replica at {}", replica.address),
            };
            out.push(blocker(
                &name,
                format!("runs {}, not {version}", shown(&replica.version)),
                format!("upgrade every orchestrator replica to {version}"),
            ));
        }
    }
    for migration in status.migrations.iter().filter(|m| !m.is_done) {
        out.push(blocker(
            "orchestrator",
            format!("{}: {}", migration.name, migration.detail),
            "keep the orchestrator running; its leader works through the pass every minute, \
             and an object whose node is offline waits for that node",
        ));
    }
    for node in &status.nodes {
        if !node.is_healthy {
            let silent = (now_ms - node.last_heartbeat_at_unix_ms).max(0) / 1000;
            out.push(blocker(
                &node.id,
                format!("is offline (silent for {silent}s) and has not reported its passes"),
                format!(
                    "bring {} back until its passes are done, or wait for it to be written off",
                    node.id
                ),
            ));
            continue;
        }
        if node.version != *version {
            out.push(blocker(
                &node.id,
                format!("runs {}, not {version}", shown(&node.version)),
                format!("upgrade {} to {version}", node.id),
            ));
        }
        for migration in node.migrations.iter().filter(|m| !m.is_done) {
            out.push(blocker(
                &node.id,
                format!("{}: {}", migration.name, migration.detail),
                crate::migrate_0_3::node_action(migration, &node.id).unwrap_or_else(|| {
                    format!(
                        "keep {} running until the pass is done; a restart runs it again",
                        node.id
                    )
                }),
            ));
        }
    }
    out
}

fn shown(version: &str) -> &str {
    match version {
        "" => "an unknown release",
        version => version,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_proto::common::v1 as common;

    fn pass(name: &str, remaining: u64, detail: &str) -> common::Migration {
        common::Migration {
            name: name.into(),
            scope: "node".into(),
            remaining,
            is_done: remaining == 0 && detail == "done",
            detail: detail.into(),
        }
    }

    fn node(id: &str, version: &str, migrations: Vec<common::Migration>) -> api::ClusterNode {
        api::ClusterNode {
            id: id.into(),
            version: version.into(),
            is_healthy: true,
            is_ready: true,
            migrations,
            last_heartbeat_at_unix_ms: 1_000,
            ..Default::default()
        }
    }

    fn ready() -> api::ClusterStatus {
        api::ClusterStatus {
            version: "0.4.0".into(),
            nodes: vec![node("node-1", "0.4.0", vec![pass("reseal", 0, "done")])],
            replicas: vec![api::OrchestratorReplica {
                id: "r1".into(),
                address: "10.0.0.1".into(),
                version: "0.4.0".into(),
                ..Default::default()
            }],
            migrations: vec![pass("move-old-layout", 0, "done")],
            is_migrated: true,
        }
    }

    #[test]
    fn a_cluster_on_one_release_with_every_pass_done_has_no_blockers() {
        assert_eq!(blockers(&ready(), 2_000), []);
    }

    #[test]
    fn each_blocker_names_its_subject_and_what_to_do() {
        let mut status = ready();
        status.nodes = vec![
            node("node-1", "0.4.0", vec![pass("reseal", 0, "done")]),
            node(
                "node-3",
                "0.4.0",
                vec![pass("reseal", 2, "2 snapshots left to reseal")],
            ),
            node("node-4", "0.3.1", vec![pass("reseal", 0, "done")]),
            api::ClusterNode {
                is_healthy: false,
                ..node("node-5", "0.4.0", vec![])
            },
        ];
        status.replicas[0].version = "0.3.1".into();
        status.migrations = vec![pass(
            "move-old-layout",
            7,
            "7 stored objects left in the layout from before node prefixes",
        )];
        let found: Vec<(String, String)> = blockers(&status, 61_000)
            .into_iter()
            .map(|b| (b.subject, b.problem))
            .collect();
        assert_eq!(
            found,
            [
                ("replica at 10.0.0.1".into(), "runs 0.3.1, not 0.4.0".into()),
                (
                    "orchestrator".into(),
                    "move-old-layout: 7 stored objects left in the layout from before node \
                     prefixes"
                        .into()
                ),
                ("node-3".into(), "reseal: 2 snapshots left to reseal".into()),
                ("node-4".into(), "runs 0.3.1, not 0.4.0".into()),
                (
                    "node-5".into(),
                    "is offline (silent for 60s) and has not reported its passes".into()
                ),
            ]
        );
    }

    /// A node with manifests from 0.3 left is told to restart, which runs
    /// its rewrite again.
    #[test]
    fn a_node_with_manifests_from_0_3_left_is_told_to_restart() {
        let mut status = ready();
        status.nodes = vec![node(
            "node-2",
            "0.4.0",
            vec![
                pass("reseal-0.3-snapshots", 0, "done"),
                pass(
                    "rewrite-0.3-manifests",
                    1,
                    "1 manifest from 0.3 could not be rewritten; the node's log names them, and \
                     the next start tries again",
                ),
            ],
        )];
        let found = blockers(&status, 2_000);
        assert_eq!(
            found,
            [blocker(
                "node-2",
                "rewrite-0.3-manifests: 1 manifest from 0.3 could not be rewritten; the node's \
                 log names them, and the next start tries again"
                    .into(),
                "restart burrowd on node-2; its pass rewrites them as it starts, and its log \
                 names any it could not",
            )]
        );
    }

    /// The status reports this replica's own migrations and the nodes'
    /// passes, and is migrated only once all are done.
    #[tokio::test]
    async fn the_status_aggregates_the_passes_of_every_node() {
        let api = crate::api::tests::replica(crate::sandboxes::SandboxRegistry::in_memory().await);
        let state = &api.0;
        let info = |id: &str| common::NodeInfo {
            id: id.into(),
            address: format!("{id}:7071"),
            version: burrow_common::VERSION.into(),
            ..Default::default()
        };
        for id in ["n1", "n2"] {
            let _ = state
                .nodes
                .register(info(id), String::new(), String::new(), None);
        }
        let reported = |remaining| common::NodeStatus {
            migrations: vec![pass(
                "reseal-0.3-snapshots",
                remaining,
                if remaining == 0 {
                    "done"
                } else {
                    "1 snapshot left to reseal"
                },
            )],
            ..Default::default()
        };
        state.nodes.heartbeat("n1", reported(0), None);
        state.nodes.heartbeat("n2", reported(1), None);
        let status = cluster(state).await.unwrap();
        assert_eq!(status.nodes.len(), 2);
        assert_eq!(status.nodes[1].migrations[0].remaining, 1);
        assert!(!status.is_migrated);
        state.nodes.heartbeat("n2", reported(0), None);
        let status = cluster(state).await.unwrap();
        assert_eq!(
            status.is_migrated,
            status.migrations.iter().all(|m| m.is_done)
        );

        let check = upgrade_check(state).await.unwrap();
        assert!(
            check.blockers.iter().all(|b| b.subject == "orchestrator"),
            "{:?}",
            check.blockers
        );
    }

    /// A snapshot taken by 0.3 held by a node that is gone is named, since
    /// no node's pass reaches it.
    #[tokio::test]
    async fn a_written_off_node_holding_unresealed_snapshots_blocks_the_upgrade() {
        let api = crate::api::tests::replica(crate::sandboxes::SandboxRegistry::in_memory().await);
        let store = api.0.sandboxes.store();
        store
            .insert_snapshot("snap_old", "node-5", 1)
            .await
            .unwrap();
        store.insert_snapshot_from_0_3("snap_old").await.unwrap();
        let check = upgrade_check(&api.0).await.unwrap();
        assert!(!check.is_ready);
        let gone = check
            .blockers
            .iter()
            .find(|b| b.subject == "node-5")
            .expect("node-5 is named");
        assert!(
            gone.problem.contains("1 snapshot taken by 0.3"),
            "{}",
            gone.problem
        );
        store.mark_resealed("snap_old").await.unwrap();
        let check = upgrade_check(&api.0).await.unwrap();
        assert!(check.blockers.iter().all(|b| b.subject != "node-5"));
    }
}
