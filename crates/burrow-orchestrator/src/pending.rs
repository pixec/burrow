//! Starts and moves refused for want of a slot, placed once one frees.
//!
//! A start of a sandbox no node holds, or a move, that finds every node its
//! lessee may use full is recorded in the store as pending, and the caller is
//! told it waits. The leader tries each again whenever room may have
//! appeared, a slot freed, a lease granted or a node returning, and on a slow
//! timer besides. The record lives in the store, so a new leader takes the
//! work up where the old one left it. A remove cancels it with the sandbox,
//! and a stop cancels a pending start. Nothing is started that no caller
//! asked to start.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use tonic::Status;

use burrow_proto::common::v1 as common;

use super::{ApiService, MoveFailure, drop_cpuset};

/// How often the leader looks for room appearing.
const POLL: Duration = Duration::from_secs(1);

/// How long a pending placement waits between attempts with nothing seen to
/// change.
const RETRY_PERIOD: Duration = Duration::from_secs(30);

/// Whether `err` refused a placement because every node it may use is full.
pub fn is_slot_refusal(err: &Status) -> bool {
    err.code() == tonic::Code::ResourceExhausted && err.message().contains("no slot free")
}

/// What a pending placement does, for a reader.
fn kind(source: &str) -> &'static str {
    match source {
        "" => "start",
        _ => "move",
    }
}

impl ApiService {
    /// Records `sandbox`'s start, or its move to `node_id` and `node_labels`,
    /// as waiting for a slot, and says so in the status the caller is given.
    pub(super) async fn queue_placement(
        &self,
        sandbox: &common::Sandbox,
        node_id: &str,
        node_labels: &HashMap<String, String>,
        is_cpuset_dropped: bool,
        refused: Status,
    ) -> Status {
        let now = burrow_common::unix_now_ms();
        let row = burrow_store::PendingPlacementRow {
            sandbox_id: sandbox.id.clone(),
            lessee: sandbox.lessee.clone(),
            source: sandbox.node_id.clone(),
            node_id: node_id.to_string(),
            node_labels: serde_json::to_string(node_labels).unwrap_or_else(|_| "{}".into()),
            is_cpuset_dropped,
            reason: refused.message().to_string(),
            requested_at_ms: now,
            attempted_at_ms: now,
        };
        if let Err(err) = self.0.sandboxes.store().put_pending(&row).await {
            tracing::warn!(sandbox = sandbox.id, %err, "could not record a pending placement");
            return refused;
        }
        tracing::info!(
            sandbox = sandbox.id,
            lessee = sandbox.lessee,
            kind = kind(&row.source),
            "placement waits for a slot"
        );
        Status::resource_exhausted(format!(
            "{}; the {} waits for a slot and goes ahead once one frees: `burrow inspect` shows \
             it, and `burrow stop` or `burrow remove` cancels it",
            refused.message(),
            kind(&row.source)
        ))
    }

    /// Marks each of `sandboxes` waiting for a slot as such.
    pub(super) async fn mark_pending(&self, sandboxes: &mut [common::Sandbox]) {
        let Ok(rows) = self.0.sandboxes.store().list_pending().await else {
            return;
        };
        if rows.is_empty() {
            return;
        }
        let rows: HashMap<&str, &burrow_store::PendingPlacementRow> = rows
            .iter()
            .map(|row| (row.sandbox_id.as_str(), row))
            .collect();
        for sandbox in sandboxes {
            if let Some(row) = rows.get(sandbox.id.as_str()) {
                sandbox.is_placement_pending = true;
                sandbox.state_reason = format!(
                    "waiting for a slot to {}, asked at {}: {}",
                    kind(&row.source),
                    burrow_common::rfc3339_from_unix_secs(row.requested_at_ms / 1000),
                    row.reason
                );
            }
        }
    }

    /// One attempt at a pending placement. Ok once it is placed, or moot: the
    /// sandbox gone or moved by another call.
    pub(super) async fn retry_placement(
        &self,
        row: &burrow_store::PendingPlacementRow,
    ) -> Result<(), Status> {
        let (mut current, generation) = self.0.sandboxes.placed(&row.sandbox_id).await?;
        let labels: HashMap<String, String> =
            serde_json::from_str(&row.node_labels).unwrap_or_default();
        if current.node_id.is_empty() {
            if row.is_cpuset_dropped {
                drop_cpuset(&mut current);
            }
            return self
                .adopt_from(current, "", generation, &row.node_id, labels)
                .await
                .map(drop);
        }
        if row.source.is_empty() || current.node_id != row.source {
            return Ok(());
        }
        self.move_placed(
            current,
            generation,
            &row.node_id,
            labels,
            row.is_cpuset_dropped,
        )
        .await
        .map(drop)
        .map_err(MoveFailure::into_status)
    }

    /// Tries every pending placement once, keeping those still without room.
    pub(super) async fn retry_pending(&self, rows: Vec<burrow_store::PendingPlacementRow>) {
        let store = self.0.sandboxes.store();
        for row in rows {
            let now = burrow_common::unix_now_ms();
            match self.retry_placement(&row).await {
                Ok(()) => {
                    let _ = store.remove_pending(&row.sandbox_id).await;
                    tracing::info!(
                        sandbox = row.sandbox_id,
                        lessee = row.lessee,
                        kind = kind(&row.source),
                        "placement that waited for a slot went ahead"
                    );
                }
                Err(err)
                    if is_slot_refusal(&err)
                        || matches!(
                            err.code(),
                            tonic::Code::Unavailable | tonic::Code::Aborted
                        ) =>
                {
                    let _ = store
                        .touch_pending(&row.sandbox_id, err.message(), now)
                        .await;
                }
                Err(err) => {
                    let _ = store.remove_pending(&row.sandbox_id).await;
                    tracing::warn!(
                        sandbox = row.sandbox_id,
                        kind = kind(&row.source),
                        err = err.message(),
                        "placement that waited for a slot failed; it is no longer pending"
                    );
                }
            }
        }
    }
}

/// Runs the leader's half: pending placements are tried again when room may
/// have appeared, and every [`RETRY_PERIOD`] regardless.
pub fn spawn(api: ApiService) {
    tokio::spawn(async move {
        let mut seen = None;
        let mut tried = Instant::now();
        loop {
            tokio::time::sleep(POLL).await;
            if !api.0.leader.is_leader() {
                seen = None;
                continue;
            }
            let store = api.0.sandboxes.store();
            let rows = match store.list_pending().await {
                Ok(rows) if !rows.is_empty() => rows,
                _ => continue,
            };
            let mut healthy: Vec<String> = api.0.nodes.healthy_ids().into_iter().collect();
            healthy.sort();
            let room = (store.room_fingerprint().await.ok(), healthy);
            if seen.as_ref() == Some(&room) && tried.elapsed() < RETRY_PERIOD {
                continue;
            }
            seen = Some(room);
            tried = Instant::now();
            api.retry_pending(rows).await;
        }
    });
}
