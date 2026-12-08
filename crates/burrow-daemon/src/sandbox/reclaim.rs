//! Making room on the node's disk for what an import or a build writes.
//!
//! A node keeps much it can do without: its copies of builds no tag
//! resolves to, which the object store still holds; blobs nothing links to;
//! the warm snapshots and standbys of those builds and of shapes no longer
//! pinned; and the unpacked layer trees of images no current build came
//! from. An import or a build that would not fit in the room left above the
//! node's disk reserve has these removed first, and is refused before it
//! writes when even that leaves too little, rather than failing part way
//! with the disk full.
//!
//! Nothing a sandbox, a snapshot, a volume, a base disk or a build in
//! progress uses is removed. A build goes only through
//! [`SandboxManager::delete_build`], which refuses one in use, and only once
//! it is [`MIN_BUILD_AGE`] old, so a build an import has just published and
//! no tag resolves to yet is kept. A blob goes only once nothing links to
//! it. A sandbox restored from a warm snapshot holds links of its own to the
//! files it needs.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tonic::Status;

use super::SandboxManager;

/// How old the node's copy of a build has to be before room is made by
/// removing it.
pub(crate) const MIN_BUILD_AGE: Duration = Duration::from_secs(60 * 60);

/// What a layer unpacks to, against its compressed size, when neither the
/// layer nor its compression says.
const UNPACK_RATIO: u64 = 2;

/// Room made one import or build at a time, so two do not both count the
/// same free space as theirs.
static MAKING_ROOM: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The disk an image import takes from here: `download`, the compressed
/// layers still to fetch; `unstaged`, the contents of those not yet in the
/// layer cache; `unpacked`, the contents of every layer, which the root
/// filesystem holds; and `warm`, the template's warm snapshots.
pub(crate) fn import_need(download: u64, unstaged: u64, unpacked: u64, warm: u64) -> u64 {
    download
        .saturating_add(unstaged)
        .saturating_add(unpacked)
        .saturating_add(warm)
}

/// What `layer`, of `compressed` bytes, unpacks to: the size a gzip layer
/// records of its contents or a zstd frame of its own, a plain tar's size,
/// and otherwise, or for a layer not yet fetched, [`UNPACK_RATIO`] times its
/// compressed size. Never less than its compressed size.
pub(crate) fn unpacked_size(layer: &Path, compressed: u64) -> u64 {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let guessed = compressed.saturating_mul(UNPACK_RATIO);
    let Ok(mut file) = std::fs::File::open(layer) else {
        return guessed;
    };
    let mut head = [0u8; 18];
    let Ok(read) = file.read(&mut head) else {
        return guessed;
    };
    let head = &head[..read];
    let recorded = match head {
        [0x1f, 0x8b, ..] => {
            // ISIZE, the contents' size modulo 2^32, closes the member.
            let mut tail = [0u8; 4];
            file.seek(SeekFrom::End(-4))
                .and_then(|_| file.read_exact(&mut tail))
                .ok()
                .map(|()| u64::from(u32::from_le_bytes(tail)))
        }
        [0x28, 0xb5, 0x2f, 0xfd, descriptor, rest @ ..] => zstd_content_size(*descriptor, rest),
        [_, ..] => Some(compressed),
        _ => None,
    };
    recorded.map_or(guessed, |size| size.max(compressed))
}

/// The content size a zstd frame header with `descriptor` records in the
/// bytes after it, when it records one.
fn zstd_content_size(descriptor: u8, rest: &[u8]) -> Option<u64> {
    let is_single_segment = descriptor & 0x20 != 0;
    let dictionary = [0, 1, 2, 4][usize::from(descriptor & 0x03)];
    let field = match descriptor >> 6 {
        0 if is_single_segment => 1,
        0 => return None,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let at = usize::from(!is_single_segment) + dictionary;
    let bytes = rest.get(at..at + field)?;
    let mut value = [0u8; 8];
    value[..field].copy_from_slice(bytes);
    let size = u64::from_le_bytes(value);
    Some(if field == 2 { size + 256 } else { size })
}

/// What `layers`, each with its compressed size, unpack to: those after the
/// longest prefix the layer cache holds, and all of them.
pub(crate) fn unpacked_sizes(data_dir: &Path, layers: &[(PathBuf, u64)]) -> (u64, u64) {
    let paths: Vec<PathBuf> = layers.iter().map(|(path, _)| path.clone()).collect();
    let staged = crate::staged::Cache::new(data_dir).staged(&paths);
    let sizes: Vec<u64> = layers
        .iter()
        .map(|(path, compressed)| unpacked_size(path, *compressed))
        .collect();
    (sizes[staged..].iter().sum(), sizes.iter().sum())
}

/// `bytes` as an operator reads a disk size.
fn gb(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / 1e9)
}

/// The refusal of `what`, which needs about `needed` bytes where the node
/// has `free` above its reserve after removing what it could.
pub(crate) fn refusal(what: &str, needed: u64, free: u64) -> Status {
    Status::resource_exhausted(format!(
        "{what} needs about {} of disk, {} free after reclaiming",
        gb(needed),
        gb(free)
    ))
}

/// Whether `err` is a write that found the disk full.
pub(crate) fn is_disk_full(err: &Status) -> bool {
    let message = err.message();
    message.contains("No space left on device") || message.contains("os error 28")
}

/// Of the builds this node holds, by key and when its copy was published,
/// those it may remove to make room: none that `wanted`, the builds a tag
/// resolves to, names, and none newer than [`MIN_BUILD_AGE`].
pub(crate) fn reclaimable_builds(
    held: &[(String, SystemTime)],
    wanted: &HashSet<String>,
    now: SystemTime,
) -> Vec<String> {
    held.iter()
        .filter(|(key, published)| {
            !wanted.contains(key)
                && now
                    .duration_since(*published)
                    .is_ok_and(|age| age >= MIN_BUILD_AGE)
        })
        .map(|(key, _)| key.clone())
        .collect()
}

/// Of the warm snapshots on the node, those of builds `wanted` does not
/// name, when it is known; with `is_unpinned`, those of shapes the node
/// does not pin as well.
pub(crate) fn reclaimable_warm(
    entries: &[(String, crate::warm::Warm)],
    wanted: Option<&HashSet<String>>,
    policy: &crate::warm::WarmPolicy,
    is_unpinned: bool,
) -> Vec<usize> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, (key, warm))| {
            wanted.is_some_and(|wanted| !wanted.contains(key))
                || (is_unpinned && !policy.is_pinned(warm.shape))
        })
        .map(|(index, _)| index)
        .collect()
}

/// The builds on disk under `builds_dir`, each with when its manifest was
/// written.
async fn held_builds(builds_dir: &Path) -> Vec<(String, SystemTime)> {
    let builds_dir = builds_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::fs::read_dir(&builds_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let key = entry.file_name().to_string_lossy().into_owned();
                if key.starts_with('.') {
                    return None;
                }
                let published = std::fs::metadata(entry.path().join(crate::template::MANIFEST))
                    .and_then(|meta| meta.modified())
                    .ok()?;
                Some((key, published))
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

impl SandboxManager {
    /// The bytes free above the node's disk reserve on the filesystem builds
    /// are kept on.
    async fn disk_room(&self) -> u64 {
        let builds_dir = self.config.builds_dir();
        let reserve_mib = self.config.disk.reserve_mib;
        tokio::task::spawn_blocking(move || {
            crate::diskcap::filesystem_space(&builds_dir).map_or(u64::MAX, |(free, total)| {
                free.saturating_sub(burrow_common::disk::reserve_bytes(reserve_mib, total))
            })
        })
        .await
        .unwrap_or(u64::MAX)
    }

    /// The disk the pinned warm snapshots of a new template take: each
    /// one's memory.
    pub(crate) fn warm_need(&self) -> u64 {
        self.config
            .warm
            .pinned
            .iter()
            .map(|shape| u64::from(shape.mem_mib) * burrow_common::disk::MIB)
            .sum()
    }

    /// Makes `needed` bytes free above the node's disk reserve for `what`,
    /// removing what the node can do without, or refuses with
    /// `ResourceExhausted` when even that leaves too little. `keep` are the
    /// layers `what` itself unpacks, whose cached trees stay.
    pub(crate) async fn make_disk_room(
        &self,
        what: &str,
        needed: u64,
        keep: &[PathBuf],
    ) -> Result<(), Status> {
        let _one_at_a_time = MAKING_ROOM.lock().await;
        if self.disk_room().await >= needed {
            return Ok(());
        }
        let before = self.disk_room().await;
        self.reclaim(needed, keep).await;
        let free = self.disk_room().await;
        tracing::info!(
            what,
            needed,
            freed = free.saturating_sub(before),
            free,
            "reclaimed disk for an import or a build"
        );
        match free >= needed {
            true => Ok(()),
            false => Err(refusal(what, needed, free)),
        }
    }

    /// Removes everything the node can do without, for a write that found
    /// the disk full after room was made for it.
    pub(crate) async fn reclaim_everything(&self, keep: &[PathBuf]) {
        let _one_at_a_time = MAKING_ROOM.lock().await;
        self.reclaim(u64::MAX, keep).await;
    }

    /// Removes what the node can do without, cheapest to bring back first,
    /// until `needed` bytes are free above the reserve.
    async fn reclaim(&self, needed: u64, keep: &[PathBuf]) {
        let wanted = self.warm_wanted.lock().unwrap().clone();
        self.reclaim_warm(wanted.as_ref(), false).await;
        if self.disk_room().await >= needed {
            return;
        }
        if let Some(wanted) = &wanted
            && self.config.object_store.is_some()
        {
            let builds_dir = self.config.builds_dir();
            let held = held_builds(&builds_dir).await;
            for key in reclaimable_builds(&held, wanted, SystemTime::now()) {
                match self.delete_build(&crate::template::digest_of(&key)).await {
                    Ok(()) => tracing::info!(build = key, "removed a build no tag resolves to"),
                    Err(err) => {
                        tracing::debug!(build = key, err = err.message(), "kept a build");
                        continue;
                    }
                }
                self.collect_blobs(keep).await;
                if self.disk_room().await >= needed {
                    return;
                }
            }
        }
        self.collect_blobs(keep).await;
        if self.disk_room().await >= needed {
            return;
        }
        if let Some(wanted) = wanted.clone() {
            let (cache, keep) = (
                crate::staged::Cache::new(&self.config.data_dir),
                keep.to_vec(),
            );
            let removed = tokio::task::spawn_blocking(move || cache.reclaim(&keep, &wanted)).await;
            if let Ok(removed) = removed
                && removed > 0
            {
                tracing::info!(
                    removed,
                    "removed staged layer trees no current build came from"
                );
            }
            if self.disk_room().await >= needed {
                return;
            }
        }
        self.reclaim_warm(wanted.as_ref(), true).await;
    }

    /// Removes the blobs nothing on the node links to or indexes, past
    /// [`MIN_BUILD_AGE`]: a removed build's files, which are links to its
    /// blobs, and the layers of images no import is using. The layers in
    /// `keep` stay.
    async fn collect_blobs(&self, keep: &[PathBuf]) {
        let referenced = keep
            .iter()
            .filter_map(|layer| layer.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        let (removed, freed) = crate::blobs::BlobStore::new(&self.config.data_dir)
            .collect_garbage(&referenced, MIN_BUILD_AGE)
            .await;
        if removed > 0 {
            tracing::info!(removed, freed, "removed blobs nothing uses to make room");
        }
    }

    /// Removes the warm snapshots of builds `wanted` does not name and, with
    /// `is_unpinned`, of shapes the node does not pin, with their standbys.
    async fn reclaim_warm(&self, wanted: Option<&HashSet<String>>, is_unpinned: bool) {
        let entries = crate::warm::list_all(&self.config.builds_dir()).await;
        for index in reclaimable_warm(&entries, wanted, &self.config.warm, is_unpinned) {
            let (template, warm) = &entries[index];
            if let Some(standby) = self.standbys.take(&warm.dir) {
                self.discard_standby(standby).await;
            }
            let _no_builds = crate::warm::hold_builds().await;
            if let Err(err) = super::remove_shredded(&warm.dir).await {
                tracing::warn!(template, %err, "could not remove a warm snapshot");
                continue;
            }
            self.forget_warm(&super::ShapeKey {
                template: template.clone(),
                vcpus: warm.shape.vcpus,
                mem_mib: warm.shape.mem_mib,
                max_mem_mib: warm.shape.max_mem_mib,
                max_vcpus: warm.shape.max_vcpus,
            });
            tracing::info!(
                template,
                vcpus = warm.shape.vcpus,
                mem_mib = warm.shape.mem_mib,
                bytes = warm.bytes,
                "removed a warm snapshot to make room"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warm(shape: crate::warm::Shape) -> crate::warm::Warm {
        crate::warm::Warm {
            dir: PathBuf::new(),
            hypervisor: burrow_vmm::Hypervisor::Firecracker,
            shape,
            cpu: "none".into(),
            bytes: 1 << 30,
            used_at: 0,
        }
    }

    /// A build published `age` ago, of an image holding `contents`.
    async fn build(data_dir: &Path, contents: &[u8], age: Duration) -> String {
        let staging = crate::template::staging_dir(data_dir, "test")
            .await
            .unwrap();
        tokio::fs::write(staging.join(crate::rootdisk::IMAGE), contents)
            .await
            .unwrap();
        let manifest = crate::template::manifest_for(&staging, &Default::default(), String::new())
            .await
            .unwrap();
        let key = crate::template::publish(data_dir, &staging, &manifest)
            .await
            .unwrap();
        std::fs::File::options()
            .write(true)
            .open(
                crate::template::builds_dir(data_dir)
                    .join(&key)
                    .join(crate::template::MANIFEST),
            )
            .unwrap()
            .set_modified(SystemTime::now() - age)
            .unwrap();
        key
    }

    /// Making room removes an old build no tag resolves to, and none that a
    /// tag resolves to, a create in flight holds or an import has just
    /// published; when that is not room enough, the import is refused.
    #[tokio::test]
    async fn making_room_never_touches_what_is_in_use() {
        let mut manager = crate::sandbox::tests::manager().await;
        manager.config.object_store = Some(crate::objstore::fake::store(true).await);
        let data_dir = manager.config.data_dir.clone();
        let old = MIN_BUILD_AGE * 2;
        let tagged = build(&data_dir, b"tagged", old).await;
        let dropped = build(&data_dir, b"dropped", old).await;
        let held = build(&data_dir, b"held", old).await;
        let fresh = build(&data_dir, b"fresh", Duration::ZERO).await;
        *manager.warm_wanted.lock().unwrap() = Some([tagged.clone()].into());
        let _in_flight = crate::template::hold(&held).await;

        let refused = manager
            .make_disk_room("importing big:latest", u64::MAX / 2, &[])
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        assert!(
            refused
                .message()
                .starts_with("importing big:latest needs about "),
            "{}",
            refused.message()
        );
        let builds = crate::template::builds_dir(&data_dir);
        for key in [&tagged, &held, &fresh] {
            assert!(builds.join(key).exists(), "{key}");
        }
        assert!(!builds.join(&dropped).exists());
        manager
            .make_disk_room("importing small:latest", 1, &[])
            .await
            .unwrap();
    }

    /// A build a tag resolves to stays whatever its age, and so does one
    /// published too recently for a tag to have reached it.
    #[test]
    fn only_old_builds_no_tag_resolves_to_are_reclaimed() {
        let now = SystemTime::now();
        let old = now - MIN_BUILD_AGE - Duration::from_secs(1);
        let held = vec![
            ("tagged".to_string(), old),
            ("dropped".to_string(), old),
            ("fresh".to_string(), now - Duration::from_secs(60)),
            ("future".to_string(), now + Duration::from_secs(60)),
        ];
        let wanted: HashSet<String> = ["tagged".to_string()].into();
        assert_eq!(reclaimable_builds(&held, &wanted, now), vec!["dropped"]);
    }

    /// A warm snapshot of a build a tag resolves to stays at a pinned shape,
    /// and stays at any shape until the unpinned pass; nothing of any build
    /// is taken as unwanted before the node knows which are wanted.
    #[test]
    fn warm_snapshots_are_reclaimed_by_build_then_by_shape() {
        let policy = crate::warm::WarmPolicy::default();
        let pinned = policy.pinned[0];
        let entries = vec![
            ("tagged".to_string(), warm(pinned)),
            (
                "tagged".to_string(),
                warm(crate::warm::Shape {
                    vcpus: 4,
                    mem_mib: 4096,
                    ..pinned
                }),
            ),
            ("dropped".to_string(), warm(pinned)),
        ];
        let wanted: HashSet<String> = ["tagged".to_string()].into();
        assert_eq!(
            reclaimable_warm(&entries, Some(&wanted), &policy, false),
            vec![2]
        );
        assert_eq!(
            reclaimable_warm(&entries, Some(&wanted), &policy, true),
            vec![1, 2]
        );
        assert!(reclaimable_warm(&entries, None, &policy, false).is_empty());
        assert_eq!(reclaimable_warm(&entries, None, &policy, true), vec![1]);
    }

    #[test]
    fn a_refusal_says_what_is_needed_and_what_is_free() {
        let refused = refusal("importing ubuntu:26.04", 14_200_000_000, 9_100_000_000);
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            refused.message(),
            "importing ubuntu:26.04 needs about 14.2 GB of disk, 9.1 GB free after reclaiming"
        );
    }

    #[test]
    fn an_import_counts_its_downloads_unpacking_and_warm_snapshots() {
        assert_eq!(import_need(100, 300, 900, 512), 1812);
        assert!(is_disk_full(&Status::internal(
            "mkfs.ext4: No space left on device while populating file system"
        )));
        assert!(!is_disk_full(&Status::internal("mkfs.ext4 failed")));
    }

    /// A gzip layer is taken at the size it records of its contents, a zstd
    /// one at the size its frame records, a plain tar at its own size, and a
    /// layer not yet fetched at twice its compressed size.
    #[test]
    fn a_layer_is_taken_at_the_size_it_unpacks_to() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let contents = vec![b'a'; 1 << 20];

        let gzip = dir.path().join("gzip");
        let mut encoder = flate2::write::GzEncoder::new(
            std::fs::File::create(&gzip).unwrap(),
            flate2::Compression::default(),
        );
        encoder.write_all(&contents).unwrap();
        encoder.finish().unwrap();
        let compressed = std::fs::metadata(&gzip).unwrap().len();
        assert_eq!(unpacked_size(&gzip, compressed), 1 << 20);

        let zstd = dir.path().join("zstd");
        std::fs::write(&zstd, zstd::bulk::compress(&contents, 3).unwrap()).unwrap();
        let compressed = std::fs::metadata(&zstd).unwrap().len();
        assert_eq!(unpacked_size(&zstd, compressed), 1 << 20);

        let plain = dir.path().join("plain");
        std::fs::write(&plain, &contents).unwrap();
        assert_eq!(unpacked_size(&plain, 1 << 20), 1 << 20);

        assert_eq!(unpacked_size(&dir.path().join("absent"), 1000), 2000);
    }
}
