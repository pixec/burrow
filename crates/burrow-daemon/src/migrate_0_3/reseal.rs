//! 0.3 kept a snapshot's memory as it was when it was one captured layer,
//! as every Cloud Hypervisor snapshot's is: sealed under its source
//! sandbox's key, which the orchestrator stops handing out once that
//! sandbox is deleted. Each is sealed again here under the snapshot's own
//! key: every snapshot this node holds, once it has registered, and one a
//! restore takes up before it is staged. The orchestrator hands out the
//! source's key for this until it is told the snapshot is resealed.
//!
//! The layer is sealed to a temporary and renamed over the old one, so a
//! stop part way leaves the old one, which the next start seals again. A
//! snapshot in the object store is uploaded again, which the orchestrator
//! records only once the new copy is whole; a marker beside the manifest
//! says that upload is owed, and the next start makes it if it did not
//! finish.

use std::path::Path;
use std::sync::Mutex;

use burrow_common::datakey::{self, Kind};
use burrow_proto::common::v1 as common;
use tonic::Status;

use crate::snapshot::SnapshotStore;

const UPLOAD_OWED: &str = "resealed-upload-owed";
pub const NAME: &str = "reseal-0.3-snapshots";

static RESEALING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static PASS: Mutex<Pass> = Mutex::new(Pass::NotRun);

/// How far this process's pass has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    NotRun,
    Running {
        left: usize,
    },
    /// `remaining` is what the orchestrator last said this node holds that
    /// is not yet resealed, `None` before it has said.
    Finished {
        failed: usize,
        remaining: Option<u64>,
    },
}

/// The pass as the node reports it.
pub fn status() -> common::Migration {
    migration(*PASS.lock().unwrap())
}

fn migration(pass: Pass) -> common::Migration {
    let plural = |n: u64| if n == 1 { "snapshot" } else { "snapshots" };
    let (remaining, is_done, detail) = match pass {
        Pass::NotRun => (
            0,
            false,
            "not run yet: it runs once the node registers".to_string(),
        ),
        Pass::Running { left } => (
            left as u64,
            false,
            format!("{left} {} left to check", plural(left as u64)),
        ),
        Pass::Finished { failed, .. } if failed > 0 => (
            failed as u64,
            false,
            format!(
                "{failed} {} could not be resealed; they are tried again on the next start",
                plural(failed as u64)
            ),
        ),
        Pass::Finished {
            remaining: None, ..
        } => (
            0,
            false,
            "run; the orchestrator has not confirmed it yet".to_string(),
        ),
        Pass::Finished {
            remaining: Some(0), ..
        } => (0, true, "done".to_string()),
        Pass::Finished {
            remaining: Some(left),
            ..
        } => (
            left,
            false,
            format!("{left} {} left to reseal", plural(left)),
        ),
    };
    common::Migration {
        name: NAME.into(),
        scope: "node".into(),
        remaining,
        is_done,
        detail,
    }
}

/// Reseals every snapshot this node holds, then tells the orchestrator
/// which need no key but their own. Run once per process.
pub fn after_registration(snapshots: SnapshotStore) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        tokio::spawn(async move {
            let (settled, failed) = reseal_all(&snapshots).await;
            let remaining = report(&settled).await;
            *PASS.lock().unwrap() = Pass::Finished { failed, remaining };
            super::manifests::recount(&snapshots);
        });
    });
}

/// Reseals snapshot `id` before a restore stages it, so the restored
/// sandbox's memory needs the snapshot's key alone. A snapshot no node
/// holds is uploaded again from here.
pub async fn before_restore(snapshots: &SnapshotStore, id: &str) -> Result<(), Status> {
    if reseal(snapshots, id).await? {
        let snapshots = snapshots.clone();
        let id = id.to_string();
        tokio::spawn(async move {
            match upload_owed(&snapshots, &id).await {
                Ok(()) => {
                    let reported = report(std::slice::from_ref(&id)).await;
                    if let (Some(left), Pass::Finished { remaining, .. }) =
                        (reported, &mut *PASS.lock().unwrap())
                    {
                        *remaining = Some(left);
                    }
                }
                Err(err) => tracing::warn!(
                    snapshot = id,
                    err = err.message(),
                    "could not upload a resealed snapshot; it is tried again on the next start"
                ),
            }
        });
    }
    Ok(())
}

async fn reseal_all(snapshots: &SnapshotStore) -> (Vec<String>, usize) {
    let mut settled = Vec::new();
    let mut resealed = 0;
    let ids = snapshots.ids().await;
    let mut left = ids.len();
    let mut failed = 0;
    *PASS.lock().unwrap() = Pass::Running { left };
    for id in ids {
        let done = async {
            let is_resealed = reseal(snapshots, &id).await?;
            upload_owed(snapshots, &id).await?;
            Ok::<_, Status>(is_resealed)
        };
        match done.await {
            Ok(is_resealed) => {
                resealed += usize::from(is_resealed);
                settled.push(id);
            }
            Err(err) => {
                failed += 1;
                tracing::warn!(
                    snapshot = id,
                    err = err.message(),
                    "could not reseal a snapshot taken by 0.3; it is tried again on the next start"
                )
            }
        }
        left -= 1;
        *PASS.lock().unwrap() = Pass::Running { left };
    }
    if resealed > 0 {
        tracing::info!(
            resealed,
            "resealed snapshots taken by 0.3 under their own keys"
        );
    }
    (settled, failed)
}

/// Seals snapshot `id`'s memory under its own key when it is still sealed
/// under its source's. Says whether it was.
async fn reseal(snapshots: &SnapshotStore, id: &str) -> Result<bool, Status> {
    let Some((manifest, path)) = snapshots.whole_memory(id).await? else {
        return Ok(false);
    };
    let source = datakey::owner(Kind::Sandbox, &manifest.sandbox_id);
    let _resealing = RESEALING.lock().await;
    if owner(&path)?.as_deref() != Some(source.as_str()) {
        return Ok(false);
    }
    let keys = crate::keys::installed();
    let opening = keys.for_files(std::slice::from_ref(&path)).await?;
    let sealer = burrow_vmm::sealed::Sealer {
        owner: datakey::owner(Kind::Snapshot, id),
        key: keys.get(Kind::Snapshot, id).await?,
    };
    let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let io =
        |err: std::io::Error| Status::internal(format!("resealing snapshot {id}'s memory: {err}"));
    if manifest.is_durable {
        tokio::fs::write(dir.join(UPLOAD_OWED), b"")
            .await
            .map_err(io)?;
    }
    let layer = path.clone();
    tokio::task::spawn_blocking(move || {
        burrow_vmm::sealed::merge(std::slice::from_ref(&layer), &opening, &layer, &sealer)
    })
    .await
    .map_err(|err| Status::internal(format!("resealing did not run: {err}")))?
    .map_err(io)?;
    crate::fsync::dir(&dir).await.map_err(io)?;
    tracing::info!(
        snapshot = id,
        "resealed a snapshot taken by 0.3 under its own key"
    );
    Ok(true)
}

/// Uploads snapshot `id` again when a reseal left that owed.
async fn upload_owed(snapshots: &SnapshotStore, id: &str) -> Result<(), Status> {
    let marker = snapshots.path(id).join(UPLOAD_OWED);
    if !tokio::fs::try_exists(&marker).await.unwrap_or(false) {
        return Ok(());
    }
    snapshots.upload(id).await?;
    tokio::fs::remove_file(&marker)
        .await
        .map_err(|err| Status::internal(format!("{}: {err}", marker.display())))
}

fn owner(path: &Path) -> Result<Option<String>, Status> {
    burrow_vmm::sealed::owner(path)
        .map_err(|err| Status::internal(format!("reading {}: {err}", path.display())))
}

/// Tells the orchestrator which snapshots are settled, and answers how many
/// it says this node holds that are not yet resealed.
async fn report(settled: &[String]) -> Option<u64> {
    use burrow_proto::node::v1 as nodepb;
    let keys = crate::keys::installed();
    let reported = async {
        let (mut client, node_id) = keys.client().await?;
        client
            .resealed_snapshots(nodepb::ResealedSnapshotsRequest {
                node_id,
                ids: settled.to_vec(),
            })
            .await
            .inspect_err(|_| keys.drop_client())
            .map(tonic::Response::into_inner)
    };
    match reported.await {
        Ok(left) if left.remaining == 0 => {
            tracing::info!(
                fleet_remaining = left.fleet_remaining,
                "this node holds no snapshot taken by 0.3 that is not resealed"
            );
            Some(0)
        }
        Ok(left) => {
            tracing::warn!(
                remaining = left.remaining,
                fleet_remaining = left.fleet_remaining,
                "this node holds snapshots taken by 0.3 that are not yet resealed"
            );
            Some(left.remaining)
        }
        Err(err) => {
            tracing::warn!(
                err = err.message(),
                "could not tell the orchestrator which snapshots are resealed"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_vmm::HypervisorExt as _;
    use burrow_vmm::sealed::{self, Sealer};
    use std::os::unix::fs::FileExt as _;

    /// The pass is done only once it ran without a failure and the
    /// orchestrator confirmed nothing is left here.
    #[test]
    fn the_pass_is_done_once_the_orchestrator_confirms_it() {
        let reported = |pass| {
            let m = migration(pass);
            (m.remaining, m.is_done, m.detail)
        };
        assert!(!reported(Pass::NotRun).1);
        assert_eq!(
            reported(Pass::Running { left: 3 }),
            (3, false, "3 snapshots left to check".into())
        );
        assert_eq!(
            reported(Pass::Finished {
                failed: 0,
                remaining: Some(2)
            }),
            (2, false, "2 snapshots left to reseal".into())
        );
        assert!(
            !reported(Pass::Finished {
                failed: 1,
                remaining: Some(0)
            })
            .1
        );
        assert!(
            !reported(Pass::Finished {
                failed: 0,
                remaining: None
            })
            .1
        );
        assert_eq!(
            reported(Pass::Finished {
                failed: 0,
                remaining: Some(0)
            }),
            (0, true, "done".into())
        );
    }

    /// A Cloud Hypervisor snapshot as 0.3 left it: its one layer sealed
    /// under its source sandbox's key.
    async fn taken_by_0_3(store: &SnapshotStore, id: &str, is_durable: bool) -> std::path::PathBuf {
        let dir = store.path(id);
        std::fs::create_dir_all(&dir).unwrap();
        let mut manifest = crate::snapshot::tests::manifest(id, "sbx_gone", "2026-11-01T00:00:00Z");
        manifest.format = 2;
        manifest.hypervisor = burrow_vmm::Hypervisor::CloudHypervisor.to_string();
        manifest.is_durable = is_durable;
        let mut json = serde_json::to_value(&manifest).unwrap();
        json.as_object_mut().unwrap().remove("max_vcpus");
        std::fs::write(dir.join("manifest.json"), json.to_string()).unwrap();
        let memory = burrow_vmm::Hypervisor::CloudHypervisor
            .layout()
            .memory
            .unwrap();
        let path = dir.join(memory);
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(8 * 4096).unwrap();
        file.write_all_at(&[5; 4096], 2 * 4096).unwrap();
        drop(file);
        let keys = crate::keys::installed();
        let sealer = Sealer {
            owner: datakey::owner(Kind::Sandbox, "sbx_gone"),
            key: keys.get(Kind::Sandbox, "sbx_gone").await.unwrap(),
        };
        sealed::seal_in_place(&path, 0, &sealer).unwrap();
        path
    }

    async fn page(path: &Path, keys: datakey::Keys) -> Vec<u8> {
        let out = path.with_extension("plain");
        sealed::unseal(path, &keys, &out).unwrap();
        let mut buf = vec![0; 4096];
        std::fs::File::open(&out)
            .unwrap()
            .read_exact_at(&mut buf, 2 * 4096)
            .unwrap();
        std::fs::remove_file(&out).unwrap();
        buf
    }

    async fn snapshot_key(id: &str) -> datakey::Keys {
        let key = crate::keys::installed()
            .get(Kind::Snapshot, id)
            .await
            .unwrap();
        [(datakey::owner(Kind::Snapshot, id), key)].into()
    }

    /// The pass seals the layer under the snapshot's own key, which alone
    /// opens it after, and a second pass finds nothing to do.
    #[tokio::test]
    async fn the_pass_reseals_a_lone_layer_once() {
        let (store, root) = crate::snapshot::tests::store();
        let path = taken_by_0_3(&store, "snap_old", false).await;
        assert_eq!(reseal_all(&store).await.0, ["snap_old"]);
        assert_eq!(owner(&path).unwrap().as_deref(), Some("snapshot/snap_old"));
        assert_eq!(page(&path, snapshot_key("snap_old").await).await, [5; 4096]);
        assert!(!reseal(&store, "snap_old").await.unwrap());
        assert_eq!(reseal_all(&store).await.0, ["snap_old"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A pass stopped before its rename leaves the old layer as it was, and
    /// the next pass reseals it.
    #[tokio::test]
    async fn a_stopped_pass_leaves_the_old_layer_and_resumes() {
        let (store, root) = crate::snapshot::tests::store();
        let path = taken_by_0_3(&store, "snap_old", false).await;
        std::fs::write(path.with_extension("sealing"), b"half written").unwrap();
        assert_eq!(owner(&path).unwrap().as_deref(), Some("sandbox/sbx_gone"));
        assert!(reseal(&store, "snap_old").await.unwrap());
        assert_eq!(page(&path, snapshot_key("snap_old").await).await, [5; 4096]);
        assert!(!path.with_extension("sealing").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A stored snapshot owes an upload from its reseal until one finishes,
    /// on the next pass when this one stopped first.
    #[tokio::test]
    async fn a_stored_snapshot_owes_its_upload_until_it_is_made() {
        let (store, root) = crate::snapshot::tests::store();
        taken_by_0_3(&store, "snap_old", true).await;
        let marker = store.path("snap_old").join(UPLOAD_OWED);
        assert!(reseal(&store, "snap_old").await.unwrap());
        assert!(marker.exists());
        assert_eq!(reseal_all(&store).await.0, ["snap_old"]);
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A restore of a snapshot the pass has not reached reseals it first,
    /// and one after the pass leaves it as it is.
    #[tokio::test]
    async fn a_restore_reseals_a_snapshot_the_pass_has_not_reached() {
        let (store, root) = crate::snapshot::tests::store();
        let path = taken_by_0_3(&store, "snap_old", false).await;
        before_restore(&store, "snap_old").await.unwrap();
        assert_eq!(owner(&path).unwrap().as_deref(), Some("snapshot/snap_old"));
        let resealed = std::fs::read(&path).unwrap();
        before_restore(&store, "snap_old").await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), resealed);
        assert_eq!(page(&path, snapshot_key("snap_old").await).await, [5; 4096]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
