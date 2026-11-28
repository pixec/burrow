//! 0.1.0 kept guest data in the clear: suspended memory and snapshots on
//! nodes, and stored sandboxes, snapshots and volumes in the object store.
//! Each is sealed under its data key here, in place.
//!
//! Every step is safe to run twice and to stop part way. A memory file is
//! sealed to a temporary and renamed over the plain one. An object in the
//! store is rewritten sealed beside a manifest that still says format 1, so
//! nothing reads the half done set, and the manifest is switched to format 2
//! last, conditional on the version read. A chunk is stored once more under
//! its keyed id; the plain one is left to the collector.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use burrow_common::datakey::{self, Kind};
use serde_json::Value;
use tonic::Status;

use crate::chunks::ImageIndex;
use crate::objstore::ObjectStore;

const MANIFEST: &str = "manifest.json";

/// Rewrites local snapshots' manifests from format 1 to 2, which hold the
/// same fields, before the snapshot store sweeps what it cannot read.
pub fn bump_local_snapshots(data_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(data_dir.join("snapshots")) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path().join(MANIFEST);
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(mut manifest) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if manifest["format"] != 1 {
            continue;
        }
        manifest["format"] = 2.into();
        let temp = path.with_extension("json.migrating");
        let written = serde_json::to_vec_pretty(&manifest)
            .map_err(std::io::Error::other)
            .and_then(|json| std::fs::write(&temp, json))
            .and_then(|()| std::fs::rename(&temp, &path));
        if let Err(err) = written {
            tracing::warn!(path = %path.display(), %err, "could not move a snapshot to format 2");
        }
    }
}

/// Seals the memory of every sandbox suspended here, and of every local
/// snapshot.
pub async fn seal_local(manager: &crate::sandbox::SandboxManager) {
    let keys = manager.data_keys();
    for sandbox in manager.suspended().await {
        sandbox.seal_plain_layers().await;
        keys.forget(Kind::Sandbox, sandbox.id());
    }
    let snapshots = manager.snapshots();
    for id in snapshots.ids().await {
        let dir = snapshots.path(&id);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let is_plain_own = burrow_vmm::memfile::is_memory_file(&name)
                && !burrow_vmm::sealed::is_sealed(&path).unwrap_or(true)
                && entry.metadata().is_ok_and(|meta| {
                    use std::os::unix::fs::MetadataExt as _;
                    meta.nlink() == 1
                });
            if !is_plain_own {
                continue;
            }
            let key = match keys.get(Kind::Snapshot, &id).await {
                Ok(key) => key,
                Err(err) => {
                    tracing::warn!(
                        snapshot = id,
                        err = err.message(),
                        "could not seal a snapshot's memory"
                    );
                    continue;
                }
            };
            let sealer = burrow_vmm::sealed::Sealer {
                owner: datakey::owner(Kind::Snapshot, &id),
                key,
            };
            let sealed = tokio::task::spawn_blocking(move || {
                burrow_vmm::sealed::seal_in_place(&path, 0, &sealer)
            })
            .await
            .map_err(std::io::Error::other)
            .and_then(|sealed| sealed);
            match sealed {
                Ok(()) => tracing::info!(snapshot = id, "sealed a snapshot's memory"),
                Err(err) => {
                    tracing::warn!(snapshot = id, %err, "could not seal a snapshot's memory")
                }
            }
        }
    }
}

/// Seals every stored sandbox, snapshot and volume still in format 1 that
/// this node holds: the orchestrator hands a node only those keys.
pub async fn seal_store(store: &ObjectStore, manager: &crate::sandbox::SandboxManager) {
    let mut held: HashSet<(Kind, String)> = HashSet::new();
    held.extend(
        manager
            .state_reports()
            .await
            .into_iter()
            .map(|s| (Kind::Sandbox, s.sandbox_id)),
    );
    held.extend(
        manager
            .snapshots()
            .ids()
            .await
            .into_iter()
            .map(|id| (Kind::Snapshot, id)),
    );
    held.extend(
        manager
            .volumes()
            .list()
            .await
            .into_iter()
            .map(|v| (Kind::Volume, v.name)),
    );
    seal_held(store, manager.data_keys(), |kind, id| {
        held.contains(&(kind, id.to_string()))
    })
    .await;
}

/// Seals stored state still in format 1 as a node takes it up from the
/// store: a sandbox adopted, a snapshot fetched, a volume adopted or read.
/// What no node held at the upgrade is sealed here, by the first node handed
/// its key.
pub async fn seal_on_take_up(store: &ObjectStore, kind: Kind, id: &str) {
    let prefix = match kind {
        Kind::Sandbox => "sandboxes",
        Kind::Snapshot => "snapshots",
        Kind::Volume => "volumes",
    };
    let keys = crate::keys::installed();
    match transcode(&store.plain(), &keys, &format!("{prefix}/{id}/"), kind, id).await {
        Ok(true) => tracing::info!(kind = kind.as_str(), id, "sealed stored state on take up"),
        Ok(false) => {}
        Err(err) => tracing::warn!(
            kind = kind.as_str(),
            id,
            err = err.message(),
            "could not seal stored state on take up"
        ),
    }
}

async fn seal_held(
    store: &ObjectStore,
    keys: &Arc<crate::keys::DataKeys>,
    is_held: impl Fn(Kind, &str) -> bool,
) {
    for (prefix, kind) in [
        ("sandboxes/", Kind::Sandbox),
        ("snapshots/", Kind::Snapshot),
        ("volumes/", Kind::Volume),
    ] {
        let listed = match store.list(prefix).await {
            Ok(listed) => listed,
            Err(err) => {
                tracing::warn!(
                    prefix,
                    err = err.message(),
                    "could not list the store to seal it"
                );
                continue;
            }
        };
        let ids: Vec<&str> = listed
            .iter()
            .filter_map(|key| {
                key.strip_prefix(prefix)?
                    .strip_suffix(&format!("/{MANIFEST}"))
            })
            .filter(|id| !id.contains('/') && is_held(kind, id))
            .collect();
        for id in ids {
            match transcode(store, keys, &format!("{prefix}{id}/"), kind, id).await {
                Ok(true) => tracing::info!(kind = kind.as_str(), id, "sealed stored state"),
                Ok(false) => {}
                Err(err) => tracing::warn!(
                    kind = kind.as_str(),
                    id,
                    err = err.message(),
                    "could not seal stored state; it is tried again on the next start"
                ),
            }
        }
    }
}

/// Points each volume held here at its sealed upload once the store has it,
/// so the volume stays stored, and free to move, without waiting on its next
/// upload. Its data is what that upload took, so only its record changes.
pub async fn refresh_volumes(manager: &crate::sandbox::SandboxManager, store: &ObjectStore) {
    let volumes = manager.volumes();
    for volume in volumes.list().await {
        let name = volume.name;
        let path = volumes.dir(&name).join(crate::volstore::LOCAL);
        let Ok(bytes) = tokio::fs::read(&path).await else {
            continue;
        };
        let Ok(mut local) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(generation) = local["manifest"]["generation"].as_u64() else {
            continue;
        };
        if local["manifest"]["format"] != 1 {
            continue;
        }
        let refreshed = async {
            let Some(remote) = store
                .get_bytes(&format!("volumes/{name}/{MANIFEST}"))
                .await?
            else {
                return Ok(false);
            };
            let remote: Value = serde_json::from_slice(&remote)
                .map_err(|err| Status::data_loss(format!("volume {name}'s manifest: {err}")))?;
            if remote["format"] != 2 || remote["generation"].as_u64() != Some(generation) {
                return Ok(false);
            }
            let sealed = store.sealed(manager.data_keys().get(Kind::Volume, &name).await?);
            let Some(index) =
                crate::chunks::read_index(&sealed, &format!("volumes/{name}/{generation}.caibx"))
                    .await?
            else {
                return Ok(false);
            };
            local["manifest"]["format"] = 2.into();
            local["index"] = serde_json::to_value(&index)
                .map_err(|err| Status::internal(format!("encoding an index: {err}")))?;
            let json = serde_json::to_vec(&local)
                .map_err(|err| Status::internal(format!("encoding a volume's record: {err}")))?;
            let temp = path.with_extension("json.migrating");
            let io = |err: std::io::Error| {
                Status::internal(format!("writing {}: {err}", path.display()))
            };
            tokio::fs::write(&temp, json).await.map_err(io)?;
            tokio::fs::rename(&temp, &path).await.map_err(io)?;
            Ok::<_, Status>(true)
        };
        match refreshed.await {
            Ok(true) => tracing::info!(volume = name, "pointed a volume at its sealed upload"),
            Ok(false) => {}
            Err(err) => tracing::warn!(
                volume = name,
                err = err.message(),
                "could not point a volume at its sealed upload"
            ),
        }
    }
}

/// Seals what `prefix` holds and moves its manifest to format 2. Says
/// whether there was anything to do.
async fn transcode(
    plain: &ObjectStore,
    keys: &Arc<crate::keys::DataKeys>,
    prefix: &str,
    kind: Kind,
    id: &str,
) -> Result<bool, Status> {
    let manifest_key = format!("{prefix}{MANIFEST}");
    let Some((bytes, etag)) = plain.get_bytes_versioned(&manifest_key).await? else {
        return Ok(false);
    };
    let mut manifest: Value = serde_json::from_slice(&bytes)
        .map_err(|err| Status::data_loss(format!("{manifest_key}: {err}")))?;
    if manifest["format"] != 1 {
        return Ok(false);
    }
    let sealed = plain.sealed(keys.get(kind, id).await?);

    // A disk's chunks still its template image's are the image's, in the
    // clear for every disk made from it.
    let mut kept = HashSet::new();
    if let Some(digest) = manifest["rootfs_digest"].as_str().filter(|d| !d.is_empty())
        && let Some(index) =
            crate::chunks::read_index(plain, &crate::rootdisk::remote_index_key(digest)).await?
    {
        kept.extend(index.digests());
    }
    let mut renamed = HashMap::new();
    for key in plain.list(prefix).await? {
        let name = &key[prefix.len()..];
        if name == MANIFEST || name.starts_with("pins/") {
            continue;
        }
        let Some(bytes) = plain.get_bytes(&key).await? else {
            continue;
        };
        if key.ends_with(".caibx") {
            let index = crate::chunks::read_index(plain, &key)
                .await?
                .unwrap_or_default();
            let index = transcode_index(plain, &sealed, index, &kept, &mut renamed).await?;
            crate::chunks::put_index(&sealed, &key, &index).await?;
        } else if let Ok(logs) = serde_json::from_slice::<BTreeMap<String, ImageIndex>>(&bytes) {
            let mut sealed_logs = BTreeMap::new();
            for (name, index) in logs {
                let index = transcode_index(plain, &sealed, index, &kept, &mut renamed).await?;
                sealed_logs.insert(name, index);
            }
            let json = serde_json::to_vec(&sealed_logs)
                .map_err(|err| Status::internal(format!("encoding {key}: {err}")))?;
            plain.put_bytes(&key, json).await?;
        } else if name.ends_with(".json") || datakey::is_sealed(&bytes) {
            continue;
        } else {
            sealed.put_data(&key, bytes).await?;
        }
    }
    if let Some(tpm) = manifest["tpm_digest"].as_str().filter(|d| !d.is_empty()) {
        let to = format!("blobs/{}", sealed.blob_name(tpm));
        if !plain.exists(&to).await?
            && let Some(bytes) = plain.get_bytes(&format!("blobs/{tpm}")).await?
        {
            sealed.put_data(&to, bytes).await?;
        }
    }
    manifest["format"] = 2.into();
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| Status::internal(format!("encoding {manifest_key}: {err}")))?;
    Ok(plain
        .put_bytes_if(&manifest_key, json, Some(&etag))
        .await?
        .is_some())
}

/// The index of the same image with each chunk stored sealed under its keyed
/// id. A chunk already sealed, by an earlier run, is kept as it is.
async fn transcode_index(
    plain: &ObjectStore,
    sealed: &ObjectStore,
    mut index: ImageIndex,
    kept: &HashSet<String>,
    renamed: &mut HashMap<String, String>,
) -> Result<ImageIndex, Status> {
    for digest in index.chunks.values_mut() {
        if kept.contains(digest.as_str()) {
            continue;
        }
        if let Some(new) = renamed.get(digest.as_str()) {
            *digest = new.clone();
            continue;
        }
        let key = crate::chunks::chunk_key(digest);
        let Some(raw) = plain.get_bytes(&key).await? else {
            return Err(Status::data_loss(format!("chunk {digest} is missing")));
        };
        if datakey::is_sealed(&raw) {
            continue;
        }
        let bytes = crate::chunks::fetch_chunk(plain, digest).await?;
        let new = sealed.chunk_ids().of(&bytes);
        let packed = crate::chunks::compress(&bytes)
            .map_err(|err| Status::internal(format!("compressing chunk {digest}: {err}")))?;
        sealed
            .put_chunk(&crate::chunks::chunk_key(&new), packed)
            .await?;
        renamed.insert(digest.clone(), new.clone());
        *digest = new;
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 0.1.0 stored sandbox reads back sealed, with its disk's template
    /// chunks left the image's, and a second run finds nothing to do.
    #[tokio::test]
    async fn a_stored_sandbox_is_sealed_in_place_once() {
        let store = crate::objstore::fake::store(true).await;
        let keys = crate::keys::DataKeys::for_tests();
        let dir = std::env::temp_dir().join(format!("burrow-migrate-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("image");
        std::fs::write(&image, vec![5u8; 4096]).unwrap();
        let memory = dir.join("memory");
        std::fs::write(&memory, vec![7u8; 4096]).unwrap();
        let image_index =
            crate::chunks::put_image(&store, &dir, &["image".into()], None, &HashSet::new())
                .await
                .unwrap();
        crate::chunks::put_index(
            &store,
            &crate::rootdisk::remote_index_key("abc"),
            &image_index,
        )
        .await
        .unwrap();
        let memory_index =
            crate::chunks::put_image(&store, &dir, &["memory".into()], None, &HashSet::new())
                .await
                .unwrap();
        crate::chunks::put_index(
            &store,
            "sandboxes/sbx_1/1/snapshot.mem.caibx",
            &memory_index,
        )
        .await
        .unwrap();
        crate::chunks::put_index(&store, "sandboxes/sbx_1/1/root.ext4.caibx", &image_index)
            .await
            .unwrap();
        store
            .put_bytes("sandboxes/sbx_1/1/snapshot.vmstate", b"vmstate".to_vec())
            .await
            .unwrap();
        let manifest = serde_json::json!({ "format": 1, "id": "sbx_1", "rootfs_digest": "abc" });
        store
            .put_bytes(
                "sandboxes/sbx_1/manifest.json",
                serde_json::to_vec(&manifest).unwrap(),
            )
            .await
            .unwrap();

        seal_held(&store, &keys, |_, _| false).await;
        let untouched: Value = serde_json::from_slice(
            &store
                .get_bytes("sandboxes/sbx_1/manifest.json")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(untouched["format"], 1);
        seal_held(&store, &keys, |kind, id| {
            kind == Kind::Sandbox && id == "sbx_1"
        })
        .await;
        let sealed = store.sealed(keys.get(Kind::Sandbox, "sbx_1").await.unwrap());
        let memory = crate::chunks::read_index(&sealed, "sandboxes/sbx_1/1/snapshot.mem.caibx")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(memory.chunks, memory_index.chunks);
        let out = dir.join("out");
        crate::chunks::get_image(&sealed, &memory, &out)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), vec![7u8; 4096]);
        let disk = crate::chunks::read_index(&sealed, "sandboxes/sbx_1/1/root.ext4.caibx")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(disk.chunks, image_index.chunks);
        let state = store
            .get_bytes("sandboxes/sbx_1/1/snapshot.vmstate")
            .await
            .unwrap()
            .unwrap();
        assert!(datakey::is_sealed(&state));
        let manifest: Value = serde_json::from_slice(
            &store
                .get_bytes("sandboxes/sbx_1/manifest.json")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(manifest["format"], 2);
        assert!(
            !transcode(&store, &keys, "sandboxes/sbx_1/", Kind::Sandbox, "sbx_1")
                .await
                .unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
