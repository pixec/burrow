//! Which node holds which snapshot.
//!
//! A snapshot encodes host cpu features and the exact Firecracker version, so
//! it can only be restored where it was taken. That makes it node-local, and
//! makes this table the thing that decides where a create from a snapshot is
//! placed.
//!
//! Which snapshots exist is the store's: each has a row, written before its
//! node is asked to take it, and a node destroys any snapshot no row names.
//! Where each one is, and whether it is durable, is learned here from the
//! nodes, every one of which lists its snapshots when it registers and on
//! every heartbeat, filtered to those with rows.
//!
//! A durable snapshot, one copied to the object store, is the exception to
//! "only where it was taken": it survives its node here with an empty
//! `node_id`, and nodes list what the store holds on registration so a
//! restarted orchestrator re-learns those too. That listing is also the only
//! word on a holderless one being swept, so each listing replaces them.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use burrow_proto::common::v1 as common;

#[derive(Default)]
pub struct SnapshotRegistry {
    snapshots: Arc<Mutex<HashMap<String, common::Snapshot>>>,
}

impl SnapshotRegistry {
    /// Publishes every known snapshot's age and durability on the global meter.
    ///
    /// The console reads the same record, so a snapshot stuck in `taking` or
    /// left not durable shows up here instead of only in a log. Without an
    /// exporter the global meter is a no-op and nothing is read.
    pub fn register(&self) {
        let meter = opentelemetry::global::meter("burrow-orchestrator");
        let snapshots = Arc::clone(&self.snapshots);
        meter
            .u64_observable_gauge("burrow.snapshot.age_s")
            .with_description("Seconds since the snapshot was taken")
            .with_callback(move |observer| {
                let now_ms = unix_ms();
                for snapshot in snapshots.lock().unwrap().values() {
                    let age_s = (now_ms - snapshot.created_at_unix_ms).max(0) / 1000;
                    observer.observe(age_s as u64, &snapshot_attributes(snapshot));
                }
            })
            .build();
        let snapshots = Arc::clone(&self.snapshots);
        meter
            .u64_observable_gauge("burrow.snapshot.durable")
            .with_description("1 when the snapshot is in the fleet's object store")
            .with_callback(move |observer| {
                for snapshot in snapshots.lock().unwrap().values() {
                    observer.observe(
                        u64::from(snapshot.is_durable),
                        &snapshot_attributes(snapshot),
                    );
                }
            })
            .build();
    }
    /// Records a snapshot a node reported, stamped with the node holding it.
    pub fn insert(&self, node_id: &str, mut snapshot: common::Snapshot) {
        // The node cannot know its own id in a record it built for itself.
        snapshot.node_id = node_id.to_string();
        self.snapshots
            .lock()
            .unwrap()
            .insert(snapshot.id.clone(), snapshot);
    }

    pub fn get(&self, id: &str) -> Option<common::Snapshot> {
        self.snapshots.lock().unwrap().get(id).cloned()
    }

    /// Marks a snapshot already recorded as also being in the object store.
    pub fn mark_durable(&self, id: &str) {
        if let Some(snapshot) = self.snapshots.lock().unwrap().get_mut(id) {
            snapshot.is_durable = true;
        }
    }

    /// Makes the snapshots without a holder exactly those the object store
    /// lists, returning how many were adopted and how many forgotten.
    ///
    /// A snapshot a node already lists keeps its node: the local copy is the
    /// one a create should use. One with no holder that the store no longer
    /// lists was deleted, most likely through another replica, and nothing
    /// else would ever drop it: no node reports it, so no heartbeat or node
    /// inventory mentions it again.
    pub fn reconcile_remote(&self, reported: Vec<common::Snapshot>) -> (usize, Vec<String>) {
        let mut snapshots = self.snapshots.lock().unwrap();
        let listed: std::collections::HashSet<String> = reported
            .iter()
            .map(|snapshot| snapshot.id.clone())
            .collect();
        let mut forgotten = Vec::new();
        snapshots.retain(|id, snapshot| {
            let kept = !snapshot.node_id.is_empty() || listed.contains(id);
            if !kept {
                forgotten.push(id.clone());
            }
            kept
        });
        let mut adopted = 0;
        for mut snapshot in reported {
            if snapshots.contains_key(&snapshot.id) {
                continue;
            }
            snapshot.node_id = String::new();
            snapshot.is_durable = true;
            snapshots.insert(snapshot.id.clone(), snapshot);
            adopted += 1;
        }
        (adopted, forgotten)
    }

    pub fn remove(&self, id: &str) -> Option<common::Snapshot> {
        self.snapshots.lock().unwrap().remove(id)
    }

    /// Every snapshot, newest first, optionally only one sandbox's.
    pub fn list(&self, sandbox_id: Option<&str>) -> Vec<common::Snapshot> {
        let mut out: Vec<_> = self
            .snapshots
            .lock()
            .unwrap()
            .values()
            .filter(|snapshot| sandbox_id.is_none_or(|id| snapshot.sandbox_id == id))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.created_at_unix_ms
                .cmp(&a.created_at_unix_ms)
                .then(b.id.cmp(&a.id))
        });
        out
    }

    /// Replaces everything recorded against a node with what it reports.
    ///
    /// Called when a node registers, for the same reason sandboxes are
    /// reconciled then: the node owns its snapshots, and this table is a cache
    /// that an orchestrator restart rebuilds from the fleet.
    pub fn reconcile_node(&self, node_id: &str, reported: Vec<common::Snapshot>) -> usize {
        let mut snapshots = self.snapshots.lock().unwrap();
        release_node(&mut snapshots, node_id, |_| false);
        for mut snapshot in reported {
            snapshot.node_id = node_id.to_string();
            snapshots.insert(snapshot.id.clone(), snapshot);
        }
        snapshots
            .values()
            .filter(|snapshot| snapshot.node_id == node_id)
            .count()
    }

    /// Forgets snapshots a node no longer lists, returning those gone for
    /// good: the ones not in the object store either.
    ///
    /// Nodes sweep expired snapshots and evict old ones under retention without
    /// being asked, so a heartbeat is the only place the orchestrator learns
    /// that a snapshot it still lists no longer exists.
    ///
    /// An empty report is not read as an empty node: one that has just started
    /// may not have scanned its store yet.
    pub fn apply_report(
        &self,
        node_id: &str,
        reported: &[String],
        durable: &[String],
    ) -> Vec<String> {
        let mut snapshots = self.snapshots.lock().unwrap();
        for id in durable {
            if let Some(snapshot) = snapshots.get_mut(id) {
                snapshot.is_durable = true;
            }
        }
        if reported.is_empty() {
            return Vec::new();
        }
        // A durable snapshot this node fetched has a holder again. One whose
        // holder is another node keeps it: that node may well still be up.
        for id in reported {
            if let Some(snapshot) = snapshots.get_mut(id)
                && snapshot.node_id.is_empty()
            {
                snapshot.node_id = node_id.to_string();
            }
        }
        let held: std::collections::HashSet<&str> = reported.iter().map(String::as_str).collect();
        release_node(&mut snapshots, node_id, |id| held.contains(id))
    }

    /// Drops every snapshot recorded against a node written off entirely.
    /// Durable ones stay, with no holder, since the store still has them.
    pub fn forget_node(&self, node_id: &str) {
        release_node(&mut self.snapshots.lock().unwrap(), node_id, |_| false);
    }
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as i64)
}

fn snapshot_attributes(snapshot: &common::Snapshot) -> [opentelemetry::KeyValue; 4] {
    [
        opentelemetry::KeyValue::new("snapshot_id", snapshot.id.clone()),
        opentelemetry::KeyValue::new("sandbox_id", snapshot.sandbox_id.clone()),
        opentelemetry::KeyValue::new("node_id", snapshot.node_id.clone()),
        opentelemetry::KeyValue::new("durable", snapshot.is_durable.to_string()),
    ]
}

/// Detaches a node's snapshots other than those `is_kept`: a durable one loses
/// its holder, anything else is forgotten. Returns those forgotten.
fn release_node(
    snapshots: &mut HashMap<String, common::Snapshot>,
    node_id: &str,
    is_kept: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut forgotten = Vec::new();
    snapshots.retain(|id, snapshot| {
        if snapshot.node_id != node_id || is_kept(id) {
            return true;
        }
        if snapshot.is_durable {
            snapshot.node_id = String::new();
            return true;
        }
        forgotten.push(id.clone());
        false
    });
    forgotten
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(id: &str, sandbox: &str, created_at: &str) -> common::Snapshot {
        common::Snapshot {
            id: id.into(),
            sandbox_id: sandbox.into(),
            template: "default".into(),
            created_at_unix_ms: burrow_common::unix_from_rfc3339(created_at).unwrap() * 1000,
            ..Default::default()
        }
    }

    #[test]
    fn a_snapshot_metric_carries_its_identity_and_durability() {
        let mut value = snapshot("snap-1", "sbx-1", "2026-12-01T00:00:00Z");
        value.node_id = "node-1".into();
        value.is_durable = true;
        let pairs: Vec<(String, String)> = snapshot_attributes(&value)
            .iter()
            .map(|kv| (kv.key.as_str().to_string(), kv.value.to_string()))
            .collect();
        assert!(pairs.contains(&("snapshot_id".into(), "snap-1".into())));
        assert!(pairs.contains(&("sandbox_id".into(), "sbx-1".into())));
        assert!(pairs.contains(&("node_id".into(), "node-1".into())));
        assert!(pairs.contains(&("durable".into(), "true".into())));
    }

    #[test]
    fn a_durable_snapshot_outlives_its_node() {
        let registry = SnapshotRegistry::default();
        registry.insert(
            "node1",
            snapshot("snap_local", "sbx_a", "2026-09-01T00:00:00Z"),
        );
        registry.insert(
            "node1",
            snapshot("snap_durable", "sbx_a", "2026-09-01T00:00:01Z"),
        );
        registry.apply_report(
            "node1",
            &["snap_local".to_string(), "snap_durable".to_string()],
            &["snap_durable".to_string()],
        );
        assert!(registry.get("snap_durable").unwrap().is_durable);

        registry.forget_node("node1");
        assert!(registry.get("snap_local").is_none());
        let kept = registry.get("snap_durable").unwrap();
        assert!(kept.is_durable);
        assert_eq!(kept.node_id, "");

        // A node that fetched it becomes its holder again, on its next beat.
        registry.apply_report("node2", &["snap_durable".to_string()], &[]);
        assert_eq!(registry.get("snap_durable").unwrap().node_id, "node2");
    }

    #[test]
    fn the_object_store_listing_fills_gaps_without_taking_holders() {
        let registry = SnapshotRegistry::default();
        registry.insert(
            "node1",
            snapshot("snap_held", "sbx_a", "2026-09-01T00:00:00Z"),
        );
        let (adopted, _) = registry.reconcile_remote(vec![
            snapshot("snap_held", "sbx_a", "2026-09-01T00:00:00Z"),
            snapshot("snap_orphan", "sbx_b", "2026-09-01T00:00:00Z"),
        ]);
        assert_eq!(adopted, 1);
        assert_eq!(registry.get("snap_held").unwrap().node_id, "node1");
        let orphan = registry.get("snap_orphan").unwrap();
        assert!(orphan.is_durable);
        assert_eq!(orphan.node_id, "");
    }

    /// Deleted through another replica, a snapshot with no holder is reported
    /// by no node, so the store's listing is the only thing that can say so.
    /// Kept, it listed forever and every delete of it answered "no snapshot".
    #[test]
    fn a_holderless_snapshot_the_store_no_longer_lists_is_forgotten() {
        let registry = SnapshotRegistry::default();
        registry.insert(
            "node1",
            snapshot("snap_held", "sbx_a", "2026-09-01T00:00:00Z"),
        );
        registry.mark_durable("snap_held");
        registry.reconcile_remote(vec![
            snapshot("snap_held", "sbx_a", "2026-09-01T00:00:00Z"),
            snapshot("snap_orphan", "sbx_b", "2026-09-01T00:00:00Z"),
        ]);
        assert_eq!(registry.get("snap_orphan").unwrap().node_id, "");

        let (adopted, forgotten) = registry.reconcile_remote(Vec::new());
        assert_eq!((adopted, forgotten), (0, vec!["snap_orphan".to_string()]));
        assert!(registry.get("snap_orphan").is_none());
        assert!(
            registry.get("snap_held").is_some(),
            "a held snapshot is its node's to report, not the store's"
        );

        // Once its holder goes, it is the store's again.
        registry.forget_node("node1");
        registry.reconcile_remote(Vec::new());
        assert!(registry.get("snap_held").is_none());
    }

    #[test]
    fn a_snapshot_is_recorded_against_the_node_holding_it() {
        let registry = SnapshotRegistry::default();
        registry.insert("node1", snapshot("snap_a", "sbx_a", "2026-09-01T00:00:00Z"));
        assert_eq!(registry.get("snap_a").unwrap().node_id, "node1");
        assert!(registry.get("snap_missing").is_none());
    }

    #[test]
    fn listing_is_newest_first_and_filterable_by_sandbox() {
        let registry = SnapshotRegistry::default();
        registry.insert("node1", snapshot("snap_a", "sbx_a", "2026-09-01T00:00:00Z"));
        registry.insert("node1", snapshot("snap_b", "sbx_a", "2026-09-03T00:00:00Z"));
        registry.insert("node2", snapshot("snap_c", "sbx_b", "2026-09-02T00:00:00Z"));

        let ids: Vec<String> = registry.list(None).into_iter().map(|s| s.id).collect();
        assert_eq!(ids, ["snap_b", "snap_c", "snap_a"]);
        assert_eq!(registry.list(Some("sbx_a")).len(), 2);
        assert!(registry.list(Some("sbx_missing")).is_empty());
    }

    /// The node swept it; continuing to list it would offer a create a
    /// snapshot that is not there.
    #[test]
    fn a_snapshot_the_node_no_longer_holds_is_forgotten() {
        let registry = SnapshotRegistry::default();
        registry.insert(
            "node1",
            snapshot("snap_gone", "sbx_a", "2026-09-01T00:00:00Z"),
        );
        registry.insert(
            "node1",
            snapshot("snap_kept", "sbx_a", "2026-09-02T00:00:00Z"),
        );
        registry.insert(
            "node2",
            snapshot("snap_other", "sbx_b", "2026-09-02T00:00:00Z"),
        );

        assert_eq!(
            registry.apply_report("node1", &["snap_kept".to_string()], &[]),
            ["snap_gone"]
        );
        assert!(registry.get("snap_gone").is_none());
        assert!(registry.get("snap_kept").is_some());
        assert!(
            registry.get("snap_other").is_some(),
            "one node's report says nothing about another's"
        );

        // A node that has not scanned its store yet reports nothing, which is
        // not the same claim as holding nothing.
        assert!(registry.apply_report("node1", &[], &[]).is_empty());
        assert!(registry.get("snap_kept").is_some());
    }

    #[test]
    fn reconciling_replaces_a_nodes_records() {
        let registry = SnapshotRegistry::default();
        registry.insert(
            "node1",
            snapshot("snap_stale", "sbx_a", "2026-09-01T00:00:00Z"),
        );
        registry.insert(
            "node2",
            snapshot("snap_other", "sbx_b", "2026-09-01T00:00:00Z"),
        );

        let adopted = registry.reconcile_node(
            "node1",
            vec![snapshot("snap_fresh", "sbx_a", "2026-09-04T00:00:00Z")],
        );
        assert_eq!(adopted, 1);
        assert!(registry.get("snap_stale").is_none());
        assert_eq!(registry.get("snap_fresh").unwrap().node_id, "node1");
        assert!(registry.get("snap_other").is_some());

        registry.forget_node("node2");
        assert!(registry.get("snap_other").is_none());
        assert!(registry.get("snap_fresh").is_some());
    }
}
