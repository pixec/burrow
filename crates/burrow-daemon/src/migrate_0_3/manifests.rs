//! 0.3 wrote snapshot and stored sandbox manifests in format 2, which
//! [`super::vcpus`] reads with a `max_vcpus` of 0. Each is written again
//! here in the current format with that value, through the write a fresh
//! one takes, so the next release finds none to read.
//!
//! The snapshot manifests on the node and those under its prefix are
//! written at start, before anything else on the node touches them, and
//! each sandbox's durable record as recovery reaches it. Each write is whole
//! or not at all, so a stop part way leaves records in format 2 that the
//! next start writes. A manifest moved into the prefix later, from the
//! layout before node prefixes, is counted once the move or the reseal
//! pass finishes: a snapshot's is written then, under the lock its upload
//! publishes with, and a stored sandbox's at the next start, since this
//! node's own operations hold its lease by conditional writes.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use burrow_proto::common::v1 as common;
use serde_json::Value;
use tonic::Status;

use crate::objstore::ObjectStore;
use crate::snapshot::SnapshotStore;

pub const NAME: &str = "rewrite-0.3-manifests";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Record {
    Snapshot,
    StoredSnapshot,
    StoredSandbox,
    LocalSandbox,
}

/// Why a record in format 2 is left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    Failed,
    NextStart,
}

struct Pass {
    has_run: bool,
    left: BTreeMap<(Record, String), Left>,
}

static PASS: Mutex<Pass> = Mutex::new(Pass {
    has_run: false,
    left: BTreeMap::new(),
});
static RECOUNTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static IS_RECOUNT_OWED: AtomicBool = AtomicBool::new(false);

/// The pass as the node reports it.
pub fn status() -> common::Migration {
    migration(&PASS.lock().unwrap())
}

fn migration(pass: &Pass) -> common::Migration {
    let failed = pass.left.values().filter(|l| **l == Left::Failed).count();
    let waiting = pass.left.len() - failed;
    let manifests = |n: usize| match n {
        1 => "1 manifest".to_string(),
        n => format!("{n} manifests"),
    };
    let detail = match (pass.has_run, failed, waiting) {
        (false, ..) => "not run yet: it runs as the node starts".to_string(),
        (true, 0, 0) => "done".to_string(),
        (true, failed, 0) => format!(
            "{} from 0.3 could not be rewritten; the node's log names them, and the next start \
             tries again",
            manifests(failed)
        ),
        (true, 0, waiting) => format!(
            "{} from 0.3 moved into this node's prefix after it started; the next start \
             rewrites them",
            manifests(waiting)
        ),
        (true, failed, waiting) => format!(
            "{} from 0.3 left: {failed} could not be rewritten and {waiting} moved into this \
             node's prefix after it started; the next start rewrites them",
            manifests(failed + waiting)
        ),
    };
    common::Migration {
        name: NAME.into(),
        scope: "node".into(),
        remaining: pass.left.len() as u64,
        is_done: detail == "done",
        detail,
    }
}

fn settle(record: Record, left: Vec<(String, Left)>) {
    let mut pass = PASS.lock().unwrap();
    pass.left.retain(|(kind, _), _| *kind != record);
    pass.left
        .extend(left.into_iter().map(|(id, why)| ((record, id), why)));
}

fn is_format_2(manifest: &Value) -> bool {
    manifest.get("format").and_then(Value::as_u64) == Some(super::vcpus::FORMAT)
}

fn is_format_2_json(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(bytes).is_ok_and(|manifest| is_format_2(&manifest))
}

fn failed(kind: &str, id: String, err: &Status) -> (String, Left) {
    tracing::warn!(
        kind,
        id,
        err = err.message(),
        "could not rewrite a manifest from 0.3; the next start tries again"
    );
    (id, Left::Failed)
}

/// Rewrites every manifest from 0.3 on the node and under its prefix. Run
/// at start, before anything else reads or writes them.
pub async fn at_start(snapshots: &SnapshotStore) {
    settle(Record::Snapshot, rewrite_snapshots(snapshots).await);
    if let Some(remote) = snapshots.remote() {
        settle(
            Record::StoredSnapshot,
            rewrite_stored_snapshots(snapshots, remote).await,
        );
        settle(
            Record::StoredSandbox,
            rewrite_stored_sandboxes(remote, true).await,
        );
    }
    PASS.lock().unwrap().has_run = true;
}

/// Counts the manifests from 0.3 under the node's prefix again, rewriting
/// the snapshots' among them, once whatever moved them there has finished.
pub fn recount(snapshots: &SnapshotStore) {
    if IS_RECOUNT_OWED.swap(true, Ordering::AcqRel) {
        return;
    }
    let snapshots = snapshots.clone();
    tokio::spawn(async move {
        let _recounting = RECOUNTING.lock().await;
        IS_RECOUNT_OWED.store(false, Ordering::Release);
        let Some(remote) = snapshots.remote() else {
            return;
        };
        settle(
            Record::StoredSnapshot,
            rewrite_stored_snapshots(&snapshots, remote).await,
        );
        settle(
            Record::StoredSandbox,
            rewrite_stored_sandboxes(remote, false).await,
        );
    });
}

/// Rewrites sandbox `id`'s durable record in `workdir` when it is from 0.3.
/// Run as recovery reaches the sandbox, before anything else reads it.
pub async fn recover_local(id: &str, workdir: &Path) {
    let Ok(bytes) = tokio::fs::read(workdir.join(crate::durable::LOCAL)).await else {
        return;
    };
    let left = match rewrite_local(workdir, &bytes).await {
        Ok(_) => None,
        Err(err) => Some(failed("sandbox", id.to_string(), &err).1),
    };
    let mut pass = PASS.lock().unwrap();
    let key = (Record::LocalSandbox, id.to_string());
    match left {
        Some(why) => pass.left.insert(key, why),
        None => pass.left.remove(&key),
    };
}

/// Says whether the record was from 0.3.
async fn rewrite_local(workdir: &Path, bytes: &[u8]) -> Result<bool, Status> {
    let is_old = serde_json::from_slice::<Value>(bytes)
        .is_ok_and(|local| local.get("manifest").is_some_and(is_format_2));
    if !is_old {
        return Ok(false);
    }
    let local = crate::durable::load_local(workdir)
        .await
        .ok_or_else(|| Status::data_loss("the durable record does not read"))?;
    crate::durable::save_local(workdir, &local).await?;
    Ok(true)
}

async fn rewrite_snapshots(snapshots: &SnapshotStore) -> Vec<(String, Left)> {
    let mut left = Vec::new();
    for id in snapshots.ids().await {
        let dir = snapshots.path(&id);
        let rewritten = async {
            let bytes = tokio::fs::read(dir.join(crate::snapshot::MANIFEST))
                .await
                .map_err(|err| Status::internal(err.to_string()))?;
            if !is_format_2_json(&bytes) {
                return Ok(false);
            }
            let manifest = snapshots.manifest(&id).await?;
            crate::snapshot::write_manifest(&dir, &manifest).await?;
            Ok::<_, Status>(true)
        };
        if let Err(err) = rewritten.await {
            left.push(failed("snapshot", id, &err));
        }
    }
    left
}

async fn rewrite_stored_snapshots(
    snapshots: &SnapshotStore,
    remote: &ObjectStore,
) -> Vec<(String, Left)> {
    let keys = match remote.list("snapshots/").await {
        Ok(keys) => keys,
        Err(err) => return vec![failed("stored snapshot", "*".into(), &err)],
    };
    let mut left = Vec::new();
    for key in keys {
        let Some(id) = key
            .strip_prefix("snapshots/")
            .and_then(|rest| rest.strip_suffix(&format!("/{}", crate::snapshot::MANIFEST)))
        else {
            continue;
        };
        if let Err(err) = rewrite_stored_snapshot(snapshots, remote, &key).await {
            left.push(failed("stored snapshot", id.to_string(), &err));
        }
    }
    left
}

/// Says whether the manifest at `key` was from 0.3.
async fn rewrite_stored_snapshot(
    snapshots: &SnapshotStore,
    remote: &ObjectStore,
    key: &str,
) -> Result<bool, Status> {
    let is_old = |bytes: &Option<Vec<u8>>| bytes.as_deref().is_some_and(is_format_2_json);
    if !is_old(&remote.get_bytes(key).await?) {
        return Ok(false);
    }
    let _publishing = snapshots.publishing.lock().await;
    let bytes = remote.get_bytes(key).await?;
    if !is_old(&bytes) {
        return Ok(false);
    }
    let manifest = crate::snapshot::parse_manifest(bytes.as_deref().unwrap_or_default())
        .map_err(|err| Status::data_loss(err.to_string()))?
        .ok_or_else(|| Status::data_loss("the manifest does not read"))?;
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| Status::internal(format!("encoding the manifest: {err}")))?;
    remote.put_bytes(key, json).await?;
    Ok(true)
}

/// Rewrites, or with `may_write` false counts, the stored sandbox manifests
/// from 0.3 under the node's prefix.
async fn rewrite_stored_sandboxes(remote: &ObjectStore, may_write: bool) -> Vec<(String, Left)> {
    let ids = match crate::durable::stored_ids(remote).await {
        Ok(ids) => ids,
        Err(err) => return vec![failed("stored sandbox", "*".into(), &err)],
    };
    let mut left = Vec::new();
    for id in ids {
        match rewrite_stored_sandbox(remote, &id, may_write).await {
            Ok(true) if !may_write => left.push((id, Left::NextStart)),
            Ok(_) => {}
            Err(err) => left.push(failed("stored sandbox", id, &err)),
        }
    }
    left
}

/// Says whether sandbox `id`'s manifest was from 0.3. Conditional on the
/// version read, as every write of it is.
async fn rewrite_stored_sandbox(
    remote: &ObjectStore,
    id: &str,
    may_write: bool,
) -> Result<bool, Status> {
    let bytes = remote.get_bytes(&crate::durable::manifest_key(id)).await?;
    if !bytes.as_deref().is_some_and(is_format_2_json) {
        return Ok(false);
    }
    if may_write && let Some(held) = crate::durable::read_manifest(remote, id).await? {
        crate::durable::replace_manifest(remote, Some(&held), &held.manifest).await?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SNAPSHOT: &str = include_str!("snapshot-format-2.json");
    const DURABLE: &str = include_str!("durable-format-2.json");
    const DURABLE_LOCAL: &str = include_str!("durable-local-format-2.json");
    const SNAPSHOT_ID: &str = "snap_6aefc56ed57b4d82b84ff7830f072ff8";
    const SANDBOX_ID: &str = "sbx_75c4e9b7984e48e79ae886cf02ad980e";

    fn read_back(manifest: &impl serde::Serialize) -> Value {
        serde_json::to_value(manifest).unwrap()
    }

    fn pass(has_run: bool, left: &[(Record, &str, Left)]) -> Pass {
        Pass {
            has_run,
            left: left
                .iter()
                .map(|(record, id, why)| ((*record, id.to_string()), *why))
                .collect(),
        }
    }

    #[test]
    fn the_pass_is_done_once_nothing_from_0_3_is_left() {
        let reported = |pass: Pass| {
            let m = migration(&pass);
            (m.name, m.remaining, m.is_done, m.detail)
        };
        assert_eq!(
            reported(pass(false, &[])),
            (
                NAME.into(),
                0,
                false,
                "not run yet: it runs as the node starts".into()
            )
        );
        assert_eq!(
            reported(pass(true, &[])),
            (NAME.into(), 0, true, "done".into())
        );
        assert_eq!(
            reported(pass(
                true,
                &[
                    (Record::Snapshot, "snap_a", Left::Failed),
                    (Record::LocalSandbox, "sbx_a", Left::Failed),
                ]
            )),
            (
                NAME.into(),
                2,
                false,
                "2 manifests from 0.3 could not be rewritten; the node's log names them, and the \
                 next start tries again"
                    .into()
            )
        );
        assert_eq!(
            reported(pass(
                true,
                &[(Record::StoredSandbox, "sbx_a", Left::NextStart)]
            ))
            .3,
            "1 manifest from 0.3 moved into this node's prefix after it started; the next start \
             rewrites them"
        );
        assert_eq!(
            reported(pass(
                true,
                &[
                    (Record::StoredSnapshot, "snap_a", Left::Failed),
                    (Record::StoredSandbox, "sbx_a", Left::NextStart),
                ]
            ))
            .1,
            2
        );
    }

    /// Snapshot manifests from 0.3, on the node and under its prefix, are
    /// written in the current format and read back as they read before; a
    /// second pass changes nothing.
    #[tokio::test]
    async fn snapshot_manifests_are_rewritten_once_and_read_back_the_same() {
        let remote = crate::objstore::fake::store(true).await;
        let root = tempfile::tempdir().unwrap();
        let snapshots = SnapshotStore::new(
            root.path(),
            Some(remote.clone()),
            Default::default(),
            crate::keys::DataKeys::for_tests(),
        );
        let dir = snapshots.path(SNAPSHOT_ID);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(crate::snapshot::MANIFEST), SNAPSHOT).unwrap();
        let key = crate::snapshot::remote_key(SNAPSHOT_ID, crate::snapshot::MANIFEST);
        remote
            .put_bytes(&key, SNAPSHOT.as_bytes().to_vec())
            .await
            .unwrap();
        let mut current =
            crate::snapshot::tests::manifest("snap_new", "sbx_new", "2026-12-01T00:00:00Z");
        current.max_vcpus = 4;
        let current_key = crate::snapshot::remote_key("snap_new", crate::snapshot::MANIFEST);
        let current_json = serde_json::to_vec_pretty(&current).unwrap();
        remote
            .put_bytes(&current_key, current_json.clone())
            .await
            .unwrap();
        let before = read_back(
            &crate::snapshot::parse_manifest(SNAPSHOT.as_bytes())
                .unwrap()
                .unwrap(),
        );

        assert!(rewrite_snapshots(&snapshots).await.is_empty());
        assert!(
            rewrite_stored_snapshots(&snapshots, &remote)
                .await
                .is_empty()
        );

        let local = std::fs::read(dir.join(crate::snapshot::MANIFEST)).unwrap();
        let stored = remote.get_bytes(&key).await.unwrap().unwrap();
        for bytes in [&local, &stored] {
            assert!(!is_format_2_json(bytes));
            let read = crate::snapshot::parse_manifest(bytes).unwrap().unwrap();
            assert_eq!((read.vcpus, read.max_vcpus), (2, 0));
            assert_eq!(read_back(&read), before);
        }
        assert_eq!(
            remote.get_bytes(&current_key).await.unwrap().unwrap(),
            current_json
        );

        assert!(
            !rewrite_stored_snapshot(&snapshots, &remote, &key)
                .await
                .unwrap()
        );
        rewrite_snapshots(&snapshots).await;
        assert_eq!(
            std::fs::read(dir.join(crate::snapshot::MANIFEST)).unwrap(),
            local
        );
        assert_eq!(remote.get_bytes(&key).await.unwrap().unwrap(), stored);
    }

    /// A stored sandbox manifest from 0.3 is counted while the node runs,
    /// and rewritten at start under the version it was read at.
    #[tokio::test]
    async fn stored_sandbox_manifests_are_counted_then_rewritten_once() {
        let remote = crate::objstore::fake::store(true).await;
        let key = crate::durable::manifest_key(SANDBOX_ID);
        remote
            .put_bytes(&key, DURABLE.as_bytes().to_vec())
            .await
            .unwrap();
        let mut current =
            crate::durable::tests::manifest("node-a", crate::durable::STATE_SUSPENDED);
        current.id = "sbx_new".into();
        current.max_vcpus = 4;
        let current_json = serde_json::to_vec_pretty(&current).unwrap();
        remote
            .put_bytes(
                &crate::durable::manifest_key("sbx_new"),
                current_json.clone(),
            )
            .await
            .unwrap();
        let before = read_back(
            &crate::durable::read_manifest(&remote, SANDBOX_ID)
                .await
                .unwrap()
                .unwrap()
                .manifest,
        );

        assert_eq!(
            rewrite_stored_sandboxes(&remote, false).await,
            [(SANDBOX_ID.to_string(), Left::NextStart)]
        );
        assert_eq!(
            remote.get_bytes(&key).await.unwrap().unwrap(),
            DURABLE.as_bytes()
        );

        assert!(rewrite_stored_sandboxes(&remote, true).await.is_empty());
        let stored = remote.get_bytes(&key).await.unwrap().unwrap();
        assert!(!is_format_2_json(&stored));
        let read = crate::durable::read_manifest(&remote, SANDBOX_ID)
            .await
            .unwrap()
            .unwrap()
            .manifest;
        assert_eq!((read.vcpus, read.max_vcpus), (2, 0));
        assert_eq!(read_back(&read), before);
        assert_eq!(
            remote
                .get_bytes(&crate::durable::manifest_key("sbx_new"))
                .await
                .unwrap()
                .unwrap(),
            current_json
        );

        assert!(rewrite_stored_sandboxes(&remote, false).await.is_empty());
        assert!(
            !rewrite_stored_sandbox(&remote, SANDBOX_ID, true)
                .await
                .unwrap()
        );
        assert_eq!(remote.get_bytes(&key).await.unwrap().unwrap(), stored);
    }

    /// A durable record from 0.3 is saved again in the current format and
    /// loads as it loaded before; a second pass leaves it.
    #[tokio::test]
    async fn a_local_durable_record_is_rewritten_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(crate::durable::LOCAL);
        std::fs::write(&path, DURABLE_LOCAL).unwrap();
        let before = read_back(&crate::durable::load_local(dir.path()).await.unwrap());

        assert!(
            rewrite_local(dir.path(), DURABLE_LOCAL.as_bytes())
                .await
                .unwrap()
        );
        let rewritten = std::fs::read(&path).unwrap();
        let value: Value = serde_json::from_slice(&rewritten).unwrap();
        assert!(!is_format_2(&value["manifest"]));
        let read = crate::durable::load_local(dir.path()).await.unwrap();
        assert_eq!((read.manifest.vcpus, read.manifest.max_vcpus), (2, 0));
        assert!(read.is_published);
        assert_eq!(read_back(&read), before);

        assert!(!rewrite_local(dir.path(), &rewritten).await.unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), rewritten);
    }
}
