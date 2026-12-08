//! Suspended sandboxes kept in the object store, so they outlive their node.
//!
//! After every suspend a node uploads the sandbox's state: its memory chain
//! flattened into one chunked image, its disk, its vmstate, and its kernel as
//! a blob. A root disk is stored as a chunk index naming its image, whose own
//! chunks are stored once for every disk cloned from it: only the chunks the
//! guest changed are sent, and a node adopting the sandbox clones its own copy
//! of the image and fetches only those. A manifest written last names the
//! generation that is complete. Another node can then adopt the sandbox: fetch
//! the small parts, start the VM, and take memory as the guest faults on it.
//!
//! The manifest also carries who holds the sandbox and whether it is running.
//! A node marks it running *before* it resumes the guest, so a node adopting
//! it after this one was written off reads `running` and refuses: the state in
//! the store is from the last suspend, and the guest has moved on since.
//!
//! The exception is a checkpoint, uploaded while the sandbox runs and marked
//! as one. A disk checkpoint holds the root disk alone, cloned with the
//! guest's filesystem frozen, and is adopted by booting on it; a memory
//! checkpoint is a suspend's state written without stopping the guest, and is
//! adopted by restoring it. Either way what the guest did after it is lost,
//! which is the point of taking one.
//!
//! Every write that hands the sandbox to a node is conditional on the version
//! of the manifest it was decided on (`If-Match` on its ETag, `If-None-Match`
//! for the first), so two nodes that both read it suspended cannot both take
//! it: one write lands and the other is refused before anything starts. A
//! node writing as the holder checks the manifest still names it at no newer
//! placement generation, so one the sandbox moved off cannot write over the
//! node running it now. Together with
//! the lease a node holds through its heartbeats, that is what keeps one
//! sandbox from running in two places.
//!
//! Each node keeps what it uploads under its own prefix, and a manifest names
//! only objects beside it. A node adopting a sandbox reads the holder's
//! objects through reads the orchestrator signs, claims it in a manifest of
//! its own, and puts its whole state under its own prefix at its first
//! upload, after which the orchestrator records it as the place the sandbox
//! is stored. Exclusion between nodes is the orchestrator's: it places a
//! sandbox on one node at a time, at a raised placement generation, and a
//! node stops resuming on its own say once its lease lapses. The holder's
//! manifest still records `running` before a resume, so an adopter that
//! reads it refuses state the guest has moved on from.
//!
//! Layout, under the node's prefix:
//!
//! ```text
//! sandboxes/<id>/manifest.json
//! sandboxes/<id>/<generation>/<state>
//! sandboxes/<id>/<generation>/<memory>.caibx
//! sandboxes/<id>/<generation>/<disk>.caibx
//! sandboxes/<id>/<generation>/command-logs.json
//! images/<digest>.caibx
//! chunks.castr/<first 4 hex>/<sha256>.cacnk
//! blobs/<digest>
//! ```
//!
//! `<state>` and `<memory>` are the sandbox's hypervisor's [`burrow_vmm::Layout`],
//! and `<disk>` is `root.ext4`.

#![allow(clippy::result_large_err)]

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tonic::Status;

use burrow_vmm::HypervisorExt;

use crate::chunks::{Hydrator, ImageIndex, LayerId, Reuse};
use crate::objstore::ObjectStore;

/// 2 seals the guest data under its data key ([`ObjectStore::sealed`]).
const FORMAT: u32 = 3;
const MANIFEST: &str = "manifest.json";
/// The last upload, as this node made or adopted it, in the working directory.
const LOCAL: &str = "durable.json";
const TEMPLATE_ROOTFS: &str = crate::rootdisk::IMAGE;
/// The sandbox's command logs, by file name, as chunked images.
const COMMAND_LOGS: &str = "command-logs.json";

/// The guest-memory offsets a VM faulted on while it ran, recorded by the
/// page-fault handler as it exits. Uploaded with the state, so a node adopting
/// the sandbox fetches what the guest was using before the guest asks for it.
pub const WORKING_SET: &str = "workingset.bin";

pub const STATE_SUSPENDED: &str = "suspended";
pub const STATE_RUNNING: &str = "running";
/// Being purged: no node may adopt or resume it.
pub const STATE_DELETING: &str = "deleting";

/// How old an object must be before the collector may take it. Far longer than
/// any upload, which puts its chunks before the manifest that names them.
const GARBAGE_GRACE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub id: String,
    /// Names the directory this upload's objects are under. Unix milliseconds,
    /// raised past the previous one if the clock disagrees.
    pub generation: u64,
    /// The node that last held the sandbox.
    pub node_id: String,
    /// The placement generation `node_id` held it at. A node never writes
    /// over a newer placement's manifest, and adopts only at a newer one.
    pub placement: u64,
    pub state: String,
    pub template: String,
    /// The build it was created from.
    pub build_digest: String,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk_mib: u32,
    /// What the VM booted with, of `mem_mib`, and what it could grow to.
    pub boot_mem_mib: u32,
    pub max_mem_mib: u32,
    /// What the vCPUs could go up to, all of which the VM booted with where
    /// its guest parks those above `vcpus`.
    pub max_vcpus: u32,
    /// See [`crate::snapshot::Manifest::is_nested_virt_enabled`].
    pub is_nested_virt_enabled: bool,
    pub is_systemd: bool,
    pub arch: String,
    /// The version of `hypervisor` that wrote the state.
    pub hypervisor_version: String,
    /// The sandbox's hypervisor, the only one its state restores under.
    pub hypervisor: String,
    /// The CPU the state was written on; see [`crate::cpuid`].
    pub cpu: crate::cpuid::Cpu,
    /// The kernel the guest ran, by the node's name for it and by digest:
    /// the only one its memory restores onto.
    pub kernel: String,
    pub kernel_digest: String,
    /// The UEFI firmware a firmware guest booted, by digest: the blob it is in
    /// the store under, as `kernel_digest` is for a kernel.
    pub firmware_digest: String,
    /// A TPM guest's emulator state, packed ([`crate::tpm`]), by blob digest;
    /// empty for a guest without one.
    pub tpm_digest: String,
    /// The template's image. The disk's index is a diff against it, by
    /// chunk, and it is in the store under `images/`.
    pub rootfs_digest: String,
    pub cpu_usage_usec: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// The sandbox's brokered credentials, sealed under the fleet's store key
    /// and keyed by where each sits in its record. The orchestrator only ever
    /// sees them redacted, so this is the one place an adopting node can get
    /// them back from.
    pub secrets: std::collections::BTreeMap<String, String>,
    /// SHA-256 of the TLS inspection root the guest was told to trust, when
    /// it is inspected. Its processes hold that root in memory, so the state
    /// restores only on a node whose leaves chain to the same one. Empty when
    /// it is not inspected.
    pub inspection_root: String,
    /// [`CHECKPOINT_DISK`] or [`CHECKPOINT_MEMORY`] for state uploaded while
    /// the sandbox ran; empty for a suspend's.
    pub checkpoint: String,
    /// Unix milliseconds the checkpoint was captured at.
    pub checkpoint_at_ms: i64,
    /// The generation of each writable volume a memory checkpoint was taken
    /// with. The guest's memory holds those volumes' caches, so it restores
    /// only over the same generations, and boots on its disk otherwise.
    pub volumes: std::collections::BTreeMap<String, u64>,
    /// The template's environment as the sandbox ran with it: its systemd
    /// mode, guest OS, image environment and Kit. A node adopting the sandbox
    /// may never have had the template, so it keeps this copy instead.
    pub image: crate::oci::ImageEnvironment,
}

pub const CHECKPOINT_DISK: &str = "disk";
pub const CHECKPOINT_MEMORY: &str = "memory";

impl Manifest {
    pub fn hypervisor(&self) -> Result<burrow_vmm::Hypervisor, Status> {
        burrow_vmm::Hypervisor::from_record(&self.hypervisor).ok_or_else(|| {
            Status::failed_precondition(format!(
                "sandbox {} was stored under {:?}, which this build does not know",
                self.id, self.hypervisor
            ))
        })
    }

    pub fn kernel(&self) -> Option<burrow_proto::common::v1::Kernel> {
        (!self.kernel_digest.is_empty()).then(|| burrow_proto::common::v1::Kernel {
            name: self.kernel.clone(),
            digest: self.kernel_digest.clone(),
            ..Default::default()
        })
    }

    fn layout(&self) -> Result<burrow_vmm::Layout, Status> {
        self.hypervisor().map(burrow_vmm::Hypervisor::layout)
    }

    /// The file the guest boots beside its disk; see [`crate::boot`].
    fn boot_file(&self) -> &'static str {
        crate::boot::file(
            burrow_vmm::GuestOs::from_record(&self.image.guest_os).unwrap_or_default(),
        )
    }

    /// The boot file's digest in the store.
    fn boot_digest(&self) -> &str {
        match self.boot_file() {
            crate::boot::FIRMWARE => &self.firmware_digest,
            _ => &self.kernel_digest,
        }
    }

    /// Itself with `digest` as its boot file's.
    fn with_boot_digest(mut self, digest: String) -> Self {
        match self.boot_file() {
            crate::boot::FIRMWARE => self.firmware_digest = digest,
            _ => self.kernel_digest = digest,
        }
        self
    }

    /// `base` with the machine it holds, which a restore cannot change.
    pub fn resources(
        &self,
        base: burrow_proto::common::v1::ResourcePolicy,
    ) -> burrow_proto::common::v1::ResourcePolicy {
        burrow_proto::common::v1::ResourcePolicy {
            vcpus: self.vcpus,
            mem_mib: self.mem_mib,
            disk_mib: self.disk_mib,
            max_mem_mib: self.max_mem_mib,
            max_vcpus: self.max_vcpus,
            boot_mem_mib: self.boot_mem_mib,
            is_nested_virt_enabled: self.is_nested_virt_enabled,
            ..base
        }
    }

    /// Whether another node may take the sandbox up from this manifest: a
    /// suspend's state, or a checkpoint of a running sandbox.
    pub fn is_adoptable(&self) -> bool {
        self.state == STATE_SUSPENDED
            || (self.state == STATE_RUNNING && !self.checkpoint.is_empty())
    }
}

fn sandbox_prefix(id: &str) -> String {
    format!("sandboxes/{id}/")
}

fn manifest_key(id: &str) -> String {
    format!("sandboxes/{id}/{MANIFEST}")
}

fn generation_key(id: &str, generation: u64, file: &str) -> String {
    format!("sandboxes/{id}/{generation}/{file}")
}

fn index_key(id: &str, generation: u64, file: &str) -> String {
    generation_key(id, generation, &format!("{file}.caibx"))
}

/// Which version of a file this is, cheaply. Firecracker writes a fresh
/// vmstate on every suspend and the guest writes its disk while it runs, so a
/// file whose stamp is unchanged is the file that was uploaded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
}

impl Stamp {
    pub fn of(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(path)?;
        Ok(Self {
            ino: meta.ino(),
            size: meta.len(),
            mtime_ns: meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128,
        })
    }
}

/// What this node knows about a sandbox's stored state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalState {
    pub manifest: Manifest,
    /// Whether the manifest above reached the store. Saved before the
    /// manifest is written as well as after, so a crash between the two still
    /// leaves the node knowing there may be stored state to mark running.
    pub is_published: bool,
    pub layers: Vec<LayerId>,
    pub vmstate: Stamp,
    pub disk: Stamp,
    pub kernel: Stamp,
    pub rootfs: Stamp,
    pub memory: ImageIndex,
    pub disk_index: ImageIndex,
    pub logs: std::collections::BTreeMap<String, LogImage>,
    /// The node whose prefix holds what this names. Only state under this
    /// node's own prefix is reused by its next upload; anything else is put
    /// there whole.
    #[serde(default)]
    pub store_node: String,
}

/// One command log file as uploaded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogImage {
    pub stamp: Stamp,
    pub index: ImageIndex,
}

impl LocalState {
    /// Whether the stored state is the sandbox as it sits on disk now.
    pub fn is_current(&self, workdir: &Path, chain: &[String]) -> bool {
        self.is_published
            && self.manifest.state == STATE_SUSPENDED
            && self.layers.len() == chain.len()
            && self
                .layers
                .iter()
                .zip(chain)
                .all(|(layer, name)| LayerId::of(workdir, name).is_ok_and(|now| now == *layer))
            && self.manifest.layout().is_ok_and(|layout| {
                Stamp::of(&workdir.join(layout.state)).is_ok_and(|now| now == self.vmstate)
            })
            && Stamp::of(&workdir.join(crate::rootdisk::ROOT_DISK))
                .is_ok_and(|now| now == self.disk)
    }

    /// Where the index of the memory image this names is.
    pub fn memory_index_key(&self) -> Option<String> {
        let memory = self.manifest.layout().ok()?.memory?;
        Some(index_key(
            &self.manifest.id,
            self.manifest.generation,
            memory,
        ))
    }

    fn digests(&self) -> HashSet<String> {
        self.memory
            .digests()
            .chain(self.disk_index.digests())
            .chain(self.logs.values().flat_map(|log| log.index.digests()))
            .collect()
    }
}

/// What this node last stored of a sandbox, when it is of this build's
/// format.
pub async fn load_local(workdir: &Path) -> Option<LocalState> {
    let bytes = tokio::fs::read(workdir.join(LOCAL)).await.ok()?;
    let mut local: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    is_current(local.get_mut("manifest")?)
        .then(|| serde_json::from_value(local).ok())
        .flatten()
}

/// Whether `manifest` is of this build's format, once upgraded from before
/// the vCPU ceiling if it is.
fn is_current(manifest: &mut serde_json::Value) -> bool {
    crate::migrate_0_3::vcpus::upgrade(manifest, FORMAT, "sandbox");
    manifest["format"].as_u64() == Some(FORMAT.into())
}

pub async fn save_local(workdir: &Path, local: &LocalState) -> Result<(), Status> {
    let json = serde_json::to_vec(local)
        .map_err(|err| Status::internal(format!("encoding the durable state: {err}")))?;
    let temp = workdir.join(format!(".{LOCAL}.tmp"));
    // Beside the suspended state it describes, and synced like it.
    crate::fsync::replace(&workdir.join(LOCAL), &temp, json)
        .await
        .map_err(|err| Status::internal(format!("writing the durable state: {err}")))
}

pub async fn remove_local(workdir: &Path) {
    let _ = tokio::fs::remove_file(workdir.join(LOCAL)).await;
}

/// A sandbox's standing with the object store, held on the sandbox.
#[derive(Default)]
pub struct Durability {
    /// Held across an upload, and taken by a resume once it has cancelled
    /// one, so the guest never starts writing a disk that is being read.
    pub upload: tokio::sync::Mutex<()>,
    pub cancel: std::sync::Mutex<tokio_util::sync::CancellationToken>,
    pub stored: std::sync::Mutex<Option<LocalState>>,
    /// The stored state is the sandbox as it is now. Only ever true while
    /// suspended.
    pub is_current: AtomicBool,
    /// Not to be resumed until the orchestrator confirms it still lives here.
    pub is_fenced: AtomicBool,
    /// The base memory image, while it is still arriving from the store.
    pub hydration: std::sync::Mutex<Option<Arc<Hydrator>>>,
}

impl Durability {
    pub fn is_current(&self) -> bool {
        self.is_current.load(Ordering::Relaxed)
    }

    pub fn is_fenced(&self) -> bool {
        self.is_fenced.load(Ordering::Relaxed)
    }

    pub fn set_fenced(&self, fenced: bool) {
        self.is_fenced.store(fenced, Ordering::Relaxed);
    }

    pub fn invalidate(&self) {
        self.is_current.store(false, Ordering::Relaxed);
    }

    /// Whether the store may hold state for this sandbox.
    pub fn has_stored(&self) -> bool {
        self.stored.lock().unwrap().is_some()
    }

    /// The memory image still arriving, if there is one.
    pub fn arriving(&self) -> Option<Arc<Hydrator>> {
        let mut hydration = self.hydration.lock().unwrap();
        if hydration.as_ref().is_some_and(|h| h.is_complete()) {
            *hydration = None;
        }
        hydration.clone()
    }

    /// Waits for the memory image to finish arriving. Anything that reads the
    /// layer files directly, rather than through the page-fault handler, has
    /// to wait here first: until then the base has holes that are not zeroes.
    pub async fn settle_memory(&self) {
        let arriving = self.arriving();
        if let Some(hydrator) = arriving {
            hydrator.wait().await;
            *self.hydration.lock().unwrap() = None;
        }
    }

    /// Cancels an upload in flight and holds off any other until dropped.
    pub async fn stop_uploading(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.cancel.lock().unwrap().cancel();
        let guard = self.upload.lock().await;
        *self.cancel.lock().unwrap() = tokio_util::sync::CancellationToken::new();
        guard
    }
}

/// The memory image a stored sandbox is made of. A backend whose memory lives
/// inside a host-bound state file has none to chunk or rehydrate elsewhere,
/// so its state cannot be stored.
fn memory_file(layout: burrow_vmm::Layout) -> Result<&'static str, Status> {
    layout.memory.ok_or_else(|| {
        Status::failed_precondition(
            "this hypervisor keeps guest memory inside its saved state, which cannot be stored",
        )
    })
}

/// Uploads a suspended sandbox's state, returning what was stored.
///
/// `draft` carries what the manifest says about the sandbox; the generation,
/// digests and state are filled in here. `previous` is the last upload, whose
/// chunks are reused where the layers they came from are unchanged.
#[allow(clippy::too_many_arguments)]
pub async fn upload(
    store: &ObjectStore,
    blobs: &crate::blobs::BlobStore,
    workdir: &Path,
    logs_dir: &Path,
    chain: &[String],
    draft: Manifest,
    previous: Option<&LocalState>,
) -> Result<LocalState, Status> {
    let io = |what: &str, err: std::io::Error| Status::internal(format!("{what}: {err}"));
    let started = std::time::Instant::now();
    let id = draft.id.clone();
    let layout = draft.layout()?;
    let memory_file = memory_file(layout)?;
    let layers = chain
        .iter()
        .map(|name| LayerId::of(workdir, name))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|err| io("reading the memory chain", err))?;
    let stamp = |file: &str| Stamp::of(&workdir.join(file)).map_err(|err| io(file, err));
    let disk_file = crate::rootdisk::ROOT_DISK;
    let vmstate = stamp(layout.state)?;
    let disk = stamp(disk_file)?;
    let boot_file = draft.boot_file();
    let kernel = stamp(boot_file)?;
    let rootfs = stamp(TEMPLATE_ROOTFS)?;
    let reusable = previous.filter(|p| p.store_node == store.node());
    let known = reusable.map(LocalState::digests).unwrap_or_default();

    let blob = |file: &'static str, stamp: &Stamp, held: Option<(&Stamp, String)>| {
        let path = workdir.join(file);
        let reused = held
            .filter(|(was, _)| *was == stamp)
            .map(|(_, digest)| digest);
        async move {
            match reused {
                Some(digest) => Ok(digest),
                None => crate::snapshot::put_blob(&store.plain(), &path).await,
            }
        }
    };
    let boot_digest = blob(
        boot_file,
        &kernel,
        reusable.map(|p| (&p.kernel, p.manifest.boot_digest().to_string())),
    )
    .await?;
    // The image goes to the store once, as chunks every disk cloned from it
    // shares.
    let image = crate::rootdisk::image_of(blobs, &workdir.join(TEMPLATE_ROOTFS)).await?;
    crate::rootdisk::upload_image(store, &image).await?;
    let rootfs_digest = image.digest.clone();

    let reuse = reusable
        .filter(|p| layers.starts_with(&p.layers))
        .map(|p| Reuse {
            index: &p.memory,
            covered: p.layers.len(),
        });
    let memory = crate::chunks::put_image(store, workdir, chain, reuse, &known).await?;
    let disk_index = match reusable.filter(|p| p.disk == disk) {
        Some(previous) => previous.disk_index.clone(),
        None => {
            crate::chunks::put_disk(store, &workdir.join(disk_file), Some(&image), &known).await?
        }
    };

    let logs = upload_logs(store, logs_dir, reusable, &known).await?;

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let generation = now_ms.max(previous.map_or(0, |p| p.manifest.generation + 1));
    store
        .put_file(
            &generation_key(&id, generation, layout.state),
            &workdir.join(layout.state),
        )
        .await?;
    if tokio::fs::try_exists(workdir.join(WORKING_SET))
        .await
        .unwrap_or(false)
    {
        store
            .put_file(
                &generation_key(&id, generation, WORKING_SET),
                &workdir.join(WORKING_SET),
            )
            .await?;
    }
    for (file, index) in [(memory_file, &memory), (disk_file, &disk_index)] {
        crate::chunks::put_index(store, &index_key(&id, generation, file), index).await?;
    }
    let indexes: std::collections::BTreeMap<&String, &ImageIndex> =
        logs.iter().map(|(name, log)| (name, &log.index)).collect();
    let json = serde_json::to_vec(&indexes)
        .map_err(|err| Status::internal(format!("encoding an index: {err}")))?;
    store
        .put_bytes(&generation_key(&id, generation, COMMAND_LOGS), json)
        .await?;

    // The sandbox's files were read without holding them still. A resume
    // cancels the upload before it starts the guest, so a change here is a
    // bug rather than a race, and is refused rather than published.
    if stamp(layout.state)? != vmstate || stamp(disk_file)? != disk {
        return Err(Status::aborted(
            "the sandbox changed while it was being uploaded",
        ));
    }

    let state = match draft.checkpoint.is_empty() {
        true => STATE_SUSPENDED,
        false => STATE_RUNNING,
    };
    let mut local = LocalState {
        manifest: Manifest {
            format: FORMAT,
            generation,
            state: state.to_string(),
            rootfs_digest,
            ..draft
        }
        .with_boot_digest(boot_digest),
        is_published: false,
        layers,
        vmstate,
        disk,
        kernel,
        rootfs,
        memory,
        disk_index,
        logs,
        store_node: store.node().to_string(),
    };
    save_local(workdir, &local).await?;
    // A previous upload that never heard back may or may not have landed.
    let may_create = previous.is_none_or(|previous| !previous.is_published);
    write_held(store, &local.manifest.node_id, &local.manifest, may_create).await?;
    local.is_published = true;
    save_local(workdir, &local).await?;
    crate::rootdisk::confirm_image(store, &image).await?;
    record_stored(&id).await?;

    if let Some(previous) = reusable
        && previous.manifest.generation != generation
    {
        delete_generation(store, &id, previous.manifest.generation).await;
    }
    tracing::info!(
        sandbox = id,
        generation,
        memory_bytes = local.memory.stored_bytes(),
        disk_bytes = local.disk_index.stored_bytes(),
        took_ms = started.elapsed().as_millis() as u64,
        "sandbox state is in the object store"
    );
    Ok(local)
}

/// Tells the orchestrator this node's prefix holds the sandbox's latest
/// state. Until it has, the upload is not done: a node adopting the sandbox
/// would read the older state where the orchestrator last recorded it.
async fn record_stored(id: &str) -> Result<(), Status> {
    crate::keys::installed()
        .record_stored(burrow_common::datakey::Kind::Sandbox, id, None, None)
        .await
}

/// Records in the store that the sandbox is about to run on `node_id`, which
/// a node must do before it starts the guest. Refused when the store says
/// another node holds it now.
pub async fn mark_running(
    store: &ObjectStore,
    workdir: &Path,
    local: &mut LocalState,
    node_id: &str,
) -> Result<(), Status> {
    let mut manifest = local.manifest.clone();
    manifest.state = STATE_RUNNING.to_string();
    manifest.node_id = node_id.to_string();
    manifest.checkpoint.clear();
    manifest.checkpoint_at_ms = 0;
    write_held(store, node_id, &manifest, false).await?;
    local.manifest = manifest;
    save_local(workdir, local).await
}

/// A sandbox's manifest as the store holds it, with the ETag it was read at.
#[derive(Debug)]
pub struct Held {
    pub manifest: Manifest,
    etag: String,
}

pub async fn read_manifest(store: &ObjectStore, id: &str) -> Result<Option<Held>, Status> {
    let Some((bytes, etag)) = store.get_bytes_versioned(&manifest_key(id)).await? else {
        return Ok(None);
    };
    let unreadable = |err| Status::data_loss(format!("sandbox {id}'s stored manifest: {err}"));
    let mut manifest: serde_json::Value = serde_json::from_slice(&bytes).map_err(unreadable)?;
    if !is_current(&mut manifest) {
        return Err(Status::failed_precondition(format!(
            "sandbox {id} was stored by another build of burrowd"
        )));
    }
    let manifest = serde_json::from_value(manifest).map_err(unreadable)?;
    Ok(Some(Held { manifest, etag }))
}

/// Writes `next` over the manifest `held` was read as, or as the sandbox's
/// first when `held` is `None`.
///
/// This is the lease. The write is conditional on the version read, so of
/// two nodes that read the same manifest and both try to take the sandbox,
/// one lands and the other is refused here, naming the holder, before it has
/// started anything.
pub async fn replace_manifest(
    store: &ObjectStore,
    held: Option<&Held>,
    next: &Manifest,
) -> Result<Held, Status> {
    let json = serde_json::to_vec_pretty(next)
        .map_err(|err| Status::internal(format!("encoding the manifest: {err}")))?;
    let key = manifest_key(&next.id);
    match store
        .put_bytes_if(&key, json.clone(), held.map(|held| held.etag.as_str()))
        .await?
    {
        Some(etag) => Ok(Held {
            manifest: next.clone(),
            etag,
        }),
        // A write retried after its first try landed finds itself there.
        None => match read_manifest(store, &next.id).await? {
            Some(current) if serde_json::to_vec_pretty(&current.manifest).ok() == Some(json) => {
                Ok(current)
            }
            current => Err(lost(&next.id, current.as_ref())),
        },
    }
}

/// Writes `next` for a sandbox the store must record as held by `holder`, or,
/// when `may_create`, have nothing for yet.
///
/// Only a node writes its own name in, never at an older placement than the
/// store has, and a failed adopt hands back exactly what it read, so while
/// the manifest names `holder` no other node runs the sandbox, whatever else
/// changed.
pub async fn write_held(
    store: &ObjectStore,
    holder: &str,
    next: &Manifest,
    may_create: bool,
) -> Result<Held, Status> {
    let current = read_manifest(store, &next.id).await?;
    match &current {
        Some(held)
            if held.manifest.node_id == holder
                && (next.node_id != holder || next.placement >= held.manifest.placement) =>
        {
            replace_manifest(store, Some(held), next).await
        }
        None if may_create => replace_manifest(store, None, next).await,
        _ => Err(lost(&next.id, current.as_ref())),
    }
}

/// Refuses to restore `stored` when `claimant`, the manifest of a node the
/// sandbox was handed to for an adopt since, was written at a newer
/// placement: that node claimed the sandbox, so it may have resumed it, and
/// the stored state is older than what the guest went on to do.
pub fn refuse_superseded(stored: &Manifest, claimant: Option<&Manifest>) -> Result<(), Status> {
    match claimant {
        Some(claimed) if claimed.placement > stored.placement => {
            Err(Status::failed_precondition(format!(
                "sandbox {} was taken up by node {} at placement {} after its state was stored at \
                 placement {}, and may have run there since; what the object store holds is from \
                 before that, and is not resumed in its place",
                stored.id, claimed.node_id, claimed.placement, stored.placement
            )))
        }
        _ => Ok(()),
    }
}

/// Claims a sandbox read from `source` as `claimed`, in this node's own
/// manifest. Conditional on the version read when `source` is this node's
/// own prefix; otherwise on whatever this node's prefix holds for it, which
/// is at most a stale copy from an earlier stay.
pub async fn claim(
    store: &ObjectStore,
    source: &ObjectStore,
    held: &Held,
    claimed: &Manifest,
) -> Result<Held, Status> {
    if source.owner() == store.node() {
        return replace_manifest(store, Some(held), claimed).await;
    }
    let current = read_manifest(store, &claimed.id).await?;
    replace_manifest(store, current.as_ref(), claimed).await
}

/// Takes back what [`claim`] wrote for a failed adopt at `placement`: the
/// manifest as it was read, when it was this node's own, and otherwise the
/// claim itself, leaving the holder's manifest as the one to adopt from.
pub async fn release_claim(
    store: &ObjectStore,
    source: &ObjectStore,
    node_id: &str,
    read: &Manifest,
    placement: u64,
) -> Result<(), Status> {
    if source.owner() == store.node() {
        let back = handed_back(read, placement);
        return write_held(store, node_id, &back, false).await.map(drop);
    }
    match read_manifest(store, &read.id).await? {
        Some(held) if held.manifest.node_id == node_id && held.manifest.placement == placement => {
            store.delete(&manifest_key(&read.id)).await
        }
        _ => Ok(()),
    }
}

/// What a failed adopt that claimed `read` at `placement` writes back: the
/// state as it read it, at the placement it was given, so a node taking back
/// a sandbox it released, whose manifest still names it at the older
/// placement, can hand it back too.
pub fn handed_back(read: &Manifest, placement: u64) -> Manifest {
    Manifest {
        placement,
        ..read.clone()
    }
}

fn lost(id: &str, current: Option<&Held>) -> Status {
    match current {
        Some(held) => Status::aborted(format!(
            "sandbox {id} is held by node {} in the object store ({}, generation {}); this node \
             lost it and does not run it",
            held.manifest.node_id, held.manifest.state, held.manifest.generation
        )),
        None => Status::aborted(format!(
            "sandbox {id} is no longer in the object store; this node does not run it"
        )),
    }
}

/// The ids of every sandbox with a manifest in the store.
pub async fn stored_ids(store: &ObjectStore) -> Result<Vec<String>, Status> {
    Ok(store
        .list("sandboxes/")
        .await?
        .into_iter()
        .filter_map(|key| {
            key.strip_prefix("sandboxes/")
                .and_then(|rest| rest.strip_suffix(&format!("/{MANIFEST}")))
                .map(str::to_string)
        })
        .collect())
}

async fn delete_generation(store: &ObjectStore, id: &str, generation: u64) {
    let prefix = format!("sandboxes/{id}/{generation}/");
    match store.list(&prefix).await {
        Ok(keys) => {
            for key in keys {
                let _ = store.delete(&key).await;
            }
        }
        Err(err) => tracing::debug!(sandbox = id, %err, "could not remove an old generation"),
    }
}

/// Removes everything stored for a sandbox, as `holder` at a placement
/// generation or, with `None`, for a sandbox the orchestrator no longer has
/// a row for, whatever the manifest says.
///
/// Conditional the way every other write is: the manifest is first marked
/// deleting under the version it was read at, so a node that took the
/// sandbox in between keeps it and the purge is refused naming that node,
/// and one reading it afterwards finds nothing to adopt. Then the manifest
/// goes, so a node reading it mid-purge finds nothing rather than a
/// generation half deleted. Chunks are left to the collector, since other
/// images may share them.
pub async fn purge(
    store: &ObjectStore,
    id: &str,
    holder: Option<(&str, u64)>,
) -> Result<(), Status> {
    if let Some(held) = read_manifest(store, id).await? {
        let is_ours = match holder {
            Some((holder, placement)) => {
                held.manifest.node_id == holder && held.manifest.placement <= placement
            }
            None => true,
        };
        if !is_ours {
            return Err(Status::aborted(format!(
                "sandbox {id} is held by node {} in the object store ({}, generation {}); its \
                 stored state is not deleted from here",
                held.manifest.node_id, held.manifest.state, held.manifest.generation
            )));
        }
        let mut deleting = held.manifest.clone();
        deleting.state = STATE_DELETING.to_string();
        replace_manifest(store, Some(&held), &deleting).await?;
    }
    store.delete(&manifest_key(id)).await?;
    for key in store.list(&sandbox_prefix(id)).await? {
        store.delete(&key).await?;
    }
    Ok(())
}

/// Brings a stored sandbox's state into `dest` for a restore: everything but
/// memory up front, memory as it is asked for.
pub async fn stage(
    store: &ObjectStore,
    snapshots: &crate::snapshot::SnapshotStore,
    manifest: &Manifest,
    dest: &Path,
    logs_dir: &Path,
) -> Result<(Vec<String>, Option<Arc<Hydrator>>), Status> {
    let id = &manifest.id;
    let generation = manifest.generation;
    let missing =
        |file: &str| Status::not_found(format!("sandbox {id}'s stored state is missing {file}"));
    let started = std::time::Instant::now();
    let layout = manifest.layout()?;
    let vmstate = layout.state;
    let memory_file = memory_file(layout)?;
    let disk_file = crate::rootdisk::ROOT_DISK;
    // Everything small at once: each is a round trip, and none depends on
    // another. The image comes from this node's own copy, or once from the
    // store when it has none.
    let (kernel_path, rootfs_path) = (dest.join(manifest.boot_file()), dest.join(TEMPLATE_ROOTFS));
    let (vmstate_path, working_set_path) = (dest.join(vmstate), dest.join(WORKING_SET));
    let vmstate_key = generation_key(id, generation, vmstate);
    let working_set_key = generation_key(id, generation, WORKING_SET);
    let disk_key = index_key(id, generation, disk_file);
    let memory_key = index_key(id, generation, memory_file);
    let rootfs = async {
        let image = crate::rootdisk::fetch_image(
            store,
            snapshots.blobs(),
            &snapshots.builds_dir(),
            &manifest.rootfs_digest,
        )
        .await?;
        crate::rootdisk::link_or_clone(&image.path, &rootfs_path)
            .await
            .map_err(|err| Status::internal(format!("linking the image: {err}")))?;
        Ok::<_, Status>(image)
    };
    let plain = store.plain();
    let (kernel, image, vmstate_fetched, working_set, disk_index, memory, tpm) = tokio::join!(
        snapshots.fetch_blob(&plain, manifest.boot_digest(), &kernel_path),
        rootfs,
        store.get_to_file(&vmstate_key, &vmstate_path),
        store.get_to_file(&working_set_key, &working_set_path),
        crate::chunks::read_index(store, &disk_key),
        crate::chunks::read_index(store, &memory_key),
        fetch_tpm(store, snapshots, manifest, dest),
    );
    kernel?;
    tpm?;
    let image = image?;
    vmstate_fetched?.ok_or_else(|| missing(vmstate))?;
    let disk_index = disk_index?.ok_or_else(|| missing(disk_file))?;
    let memory = memory?.ok_or_else(|| missing(memory_file))?;
    let working_set = match working_set? {
        Some(()) => read_offsets(&working_set_path).await,
        None => Vec::new(),
    };
    let fetched_small = started.elapsed();
    keep_image(manifest, dest).await?;

    store
        .prefetch(
            memory
                .chunks
                .values()
                .map(|digest| crate::chunks::chunk_key(digest)),
        )
        .await?;
    let hydrator = Hydrator::begin(store.clone(), memory.clone(), &dest.join(memory_file))
        .map_err(|err| Status::internal(format!("preparing guest memory: {err}")))?;
    // The pages the guest was using, fetched alongside the disk rather than
    // one fault at a time once it runs. A failure here costs
    // only faults later, which fetch for themselves. The rest of the image
    // waits until both are in: it is what the guest does not need yet, and
    // fetching it alongside them only makes the restore wait longer.
    let warming = {
        let hydrator = Arc::clone(&hydrator);
        tokio::task::spawn_blocking(move || {
            use burrow_vmm::PageSource as _;
            hydrator.ensure_all(&working_set, PAGE)
        })
    };
    let disk_path = dest.join(disk_file);
    let (fetched_disk, warmed) = tokio::join!(
        crate::rootdisk::materialise(store, &disk_index, Some(&image), &disk_path),
        warming
    );
    let disk_fetched_bytes = fetched_disk?;
    if let Ok(Err(err)) = warmed {
        tracing::warn!(sandbox = %id, %err, "could not fetch the working set ahead of the guest");
    }
    hydrator.start();
    let fetched_scratch = started.elapsed();
    // On the disk before the guest runs on it: a manifest marked running with
    // a disk still in the page cache is a disk a power cut takes back.
    crate::fsync::tree(dest)
        .await
        .map_err(|err| Status::internal(format!("syncing the adopted state: {err}")))?;
    let logs = stage_logs(store, id, generation, logs_dir).await?;

    let io = |what: &str, err: std::io::Error| Status::internal(format!("{what}: {err}"));
    let stamp = |file: &str| Stamp::of(&dest.join(file)).map_err(|err| io(file, err));
    let local = LocalState {
        manifest: manifest.clone(),
        is_published: true,
        layers: vec![LayerId::of(dest, memory_file).map_err(|err| io(memory_file, err))?],
        vmstate: stamp(vmstate)?,
        disk: stamp(disk_file)?,
        kernel: stamp(manifest.boot_file())?,
        rootfs: stamp(TEMPLATE_ROOTFS)?,
        memory,
        disk_index,
        logs,
        store_node: store.owner().to_string(),
    };
    save_local(dest, &local).await?;
    tracing::info!(
        sandbox = %id,
        small_ms = fetched_small.as_millis() as u64,
        disk_and_working_set_ms = (fetched_scratch - fetched_small).as_millis() as u64,
        disk_bytes = local.disk_index.stored_bytes(),
        disk_fetched_bytes,
        rest_ms = (started.elapsed() - fetched_scratch).as_millis() as u64,
        "staged stored state"
    );
    Ok((vec![memory_file.to_string()], Some(hydrator)))
}

const PAGE: u64 = 4096;

/// Fetches a TPM guest's packed emulator state beside the rest.
async fn fetch_tpm(
    store: &ObjectStore,
    snapshots: &crate::snapshot::SnapshotStore,
    manifest: &Manifest,
    dest: &Path,
) -> Result<(), Status> {
    if manifest.tpm_digest.is_empty() {
        return Ok(());
    }
    snapshots
        .fetch_blob(store, &manifest.tpm_digest, &dest.join(crate::tpm::FILE))
        .await
}

/// Keeps the template environment a manifest carries as the adopted
/// sandbox's own.
async fn keep_image(manifest: &Manifest, dest: &Path) -> Result<(), Status> {
    crate::oci::keep_environment(dest, &manifest.image)
        .await
        .map_err(|err| Status::internal(format!("keeping the image environment: {err}")))
}

/// Where a disk checkpoint's clone is kept once uploaded, the base the next
/// one is compared with.
pub const CHECKPOINT_BASE: &str = "checkpoint-base.ext4";

/// The small files a macOS machine needs beside its disk and auxiliary
/// storage to boot as the same Mac.
const MACHINE_FILES: [&str; 3] = [
    burrow_vmm::VZ_HARDWARE_MODEL_FILE,
    burrow_vmm::VZ_REQUIREMENTS_FILE,
    burrow_vmm::VZ_MACHINE_ID_FILE,
];

impl Manifest {
    /// Whether this is a macOS machine's state: its disk, its auxiliary
    /// storage and its identity, booted cold, with no kernel or image of
    /// burrow's own.
    pub fn is_machine(&self) -> bool {
        self.image
            .machine()
            .is_ok_and(|(_, guest_os)| crate::macnode::is_macos(guest_os))
    }

    fn disk_file(&self) -> &'static str {
        match self.is_machine() {
            true => burrow_vmm::VZ_DISK_FILE,
            false => crate::rootdisk::ROOT_DISK,
        }
    }
}

/// Uploads a disk checkpoint: `capture`, a clone of the running sandbox's
/// disk taken with its filesystem frozen, beside the kernel and image the
/// sandbox boots from. `disk` is the live disk's stamp as the clone was taken,
/// which the next checkpoint compares to skip itself when nothing changed.
///
/// A macOS machine's has no kernel or image of its own: its disk goes as the
/// chunks it changed from `image`, its template's disk where the node has
/// it, with its auxiliary storage and identity beside it. A stopped
/// sandbox's is written as suspended, being exactly its state.
#[allow(clippy::too_many_arguments)]
pub async fn upload_disk_checkpoint(
    store: &ObjectStore,
    blobs: &crate::blobs::BlobStore,
    workdir: &Path,
    capture: &Path,
    image: Option<&Path>,
    disk: Stamp,
    draft: Manifest,
    previous: Option<&LocalState>,
) -> Result<LocalState, Status> {
    let io = |what: &str, err: std::io::Error| Status::internal(format!("{what}: {err}"));
    let started = std::time::Instant::now();
    let id = draft.id.clone();
    let is_machine = draft.is_machine();
    let disk_file = draft.disk_file();
    let stamp = |file: &str| Stamp::of(&workdir.join(file)).map_err(|err| io(file, err));
    let boot_file = draft.boot_file();
    let (kernel, boot_digest) = match is_machine {
        true => (Stamp::default(), String::new()),
        false => {
            let kernel = stamp(boot_file)?;
            let digest = match previous
                .filter(|p| p.store_node == store.node() && p.kernel == kernel)
            {
                Some(previous) => previous.manifest.boot_digest().to_string(),
                None => crate::snapshot::put_blob(&store.plain(), &workdir.join(boot_file)).await?,
            };
            (kernel, digest)
        }
    };
    let image = match image {
        Some(path) => {
            let image = crate::rootdisk::image_of(blobs, path).await?;
            crate::rootdisk::upload_image(store, &image).await?;
            Some(image)
        }
        None => None,
    };
    let rootfs = match is_machine {
        true => Stamp::default(),
        false => stamp(TEMPLATE_ROOTFS)?,
    };
    let rootfs_digest = image
        .as_ref()
        .map(|image| image.digest.clone())
        .unwrap_or_default();
    let reusable = previous.filter(|p| p.store_node == store.node());
    let known = reusable.map(LocalState::digests).unwrap_or_default();
    let base_path = workdir.join(CHECKPOINT_BASE);
    let previous_disk = reusable
        .filter(|p| p.manifest.checkpoint == CHECKPOINT_DISK && !p.disk_index.chunks.is_empty());
    let base = match previous_disk {
        Some(previous) if tokio::fs::try_exists(&base_path).await.unwrap_or(false) => {
            Some((base_path.as_path(), &previous.disk_index))
        }
        _ => image
            .as_ref()
            .map(|image| (image.path.as_path(), &image.index)),
    };
    let mut known = known;
    if let Some(image) = &image {
        known.extend(image.index.digests());
    }
    let disk_index = crate::chunks::put_disk_since(store, capture, base, &known).await?;

    let now_ms = burrow_common::unix_now_ms();
    let generation = (now_ms as u64).max(previous.map_or(0, |p| p.manifest.generation + 1));
    crate::chunks::put_index(store, &index_key(&id, generation, disk_file), &disk_index).await?;
    if is_machine {
        let aux = burrow_vmm::VZ_AUX_FILE;
        let index = crate::chunks::put_image(
            store,
            workdir,
            &[aux.to_string()],
            None,
            &Default::default(),
        )
        .await?;
        crate::chunks::put_index(store, &index_key(&id, generation, aux), &index).await?;
        for file in MACHINE_FILES {
            store
                .put_file(&generation_key(&id, generation, file), &workdir.join(file))
                .await?;
        }
    }
    let state = match draft.state.is_empty() {
        true => STATE_RUNNING.to_string(),
        false => draft.state.clone(),
    };
    let mut local = LocalState {
        manifest: Manifest {
            format: FORMAT,
            generation,
            state,
            rootfs_digest,
            checkpoint: CHECKPOINT_DISK.to_string(),
            ..draft
        }
        .with_boot_digest(boot_digest),
        is_published: false,
        layers: Vec::new(),
        vmstate: Stamp::default(),
        disk,
        kernel,
        rootfs,
        memory: ImageIndex::default(),
        disk_index,
        logs: Default::default(),
        store_node: store.node().to_string(),
    };
    save_local(workdir, &local).await?;
    let may_create = previous.is_none_or(|previous| !previous.is_published);
    write_held(store, &local.manifest.node_id, &local.manifest, may_create).await?;
    local.is_published = true;
    save_local(workdir, &local).await?;
    if let Some(image) = &image {
        crate::rootdisk::confirm_image(store, image).await?;
    }
    record_stored(&id).await?;
    let _ = tokio::fs::rename(capture, &base_path).await;
    if let Some(previous) = reusable
        && previous.manifest.generation != generation
    {
        delete_generation(store, &id, previous.manifest.generation).await;
    }
    tracing::info!(
        sandbox = id,
        generation,
        disk_bytes = local.disk_index.stored_bytes(),
        took_ms = started.elapsed().as_millis() as u64,
        "disk checkpoint is in the object store"
    );
    Ok(local)
}

/// Brings a disk checkpoint into `dest` for a boot: the kernel, the image and
/// the disk, rebuilt from the image and the chunks that differ from it. A
/// macOS machine's is its disk, rebuilt from its template's where it was
/// stored as a diff, its auxiliary storage and its identity.
pub async fn stage_disk(
    store: &ObjectStore,
    snapshots: &crate::snapshot::SnapshotStore,
    manifest: &Manifest,
    dest: &Path,
) -> Result<LocalState, Status> {
    let id = &manifest.id;
    let is_machine = manifest.is_machine();
    let disk_file = manifest.disk_file();
    let (kernel_path, rootfs_path) = (dest.join(manifest.boot_file()), dest.join(TEMPLATE_ROOTFS));
    let disk_key = index_key(id, manifest.generation, disk_file);
    let rootfs = async {
        if manifest.rootfs_digest.is_empty() {
            return Ok(None);
        }
        let image = crate::rootdisk::fetch_image(
            store,
            snapshots.blobs(),
            &snapshots.builds_dir(),
            &manifest.rootfs_digest,
        )
        .await?;
        if !is_machine {
            crate::rootdisk::link_or_clone(&image.path, &rootfs_path)
                .await
                .map_err(|err| Status::internal(format!("linking the image: {err}")))?;
        }
        Ok::<_, Status>(Some(image))
    };
    let kernel = async {
        match is_machine {
            true => Ok(()),
            false => {
                snapshots
                    .fetch_blob(&store.plain(), manifest.boot_digest(), &kernel_path)
                    .await
            }
        }
    };
    let (kernel, image, disk_index, tpm) = tokio::join!(
        kernel,
        rootfs,
        crate::chunks::read_index(store, &disk_key),
        fetch_tpm(store, snapshots, manifest, dest)
    );
    kernel?;
    tpm?;
    let image = image?;
    let missing =
        |file: &str| Status::not_found(format!("sandbox {id}'s checkpoint is missing {file}"));
    let disk_index = disk_index?.ok_or_else(|| missing(disk_file))?;
    let disk_path = dest.join(disk_file);
    crate::rootdisk::materialise(store, &disk_index, image.as_ref(), &disk_path).await?;
    if is_machine {
        let aux = burrow_vmm::VZ_AUX_FILE;
        let index = crate::chunks::read_index(store, &index_key(id, manifest.generation, aux))
            .await?
            .ok_or_else(|| missing(aux))?;
        crate::chunks::get_image(store, &index, &dest.join(aux)).await?;
        for file in MACHINE_FILES {
            if store
                .get_to_file(
                    &generation_key(id, manifest.generation, file),
                    &dest.join(file),
                )
                .await?
                .is_none()
            {
                return Err(missing(file));
            }
        }
    }
    keep_image(manifest, dest).await?;
    crate::fsync::tree(dest)
        .await
        .map_err(|err| Status::internal(format!("syncing the adopted disk: {err}")))?;
    let io = |what: &str, err: std::io::Error| Status::internal(format!("{what}: {err}"));
    let stamp = |file: &str| Stamp::of(&dest.join(file)).map_err(|err| io(file, err));
    let (kernel, rootfs) = match is_machine {
        true => (Stamp::default(), Stamp::default()),
        false => (stamp(manifest.boot_file())?, stamp(TEMPLATE_ROOTFS)?),
    };
    let local = LocalState {
        manifest: manifest.clone(),
        is_published: true,
        layers: Vec::new(),
        vmstate: Stamp::default(),
        disk: stamp(disk_file)?,
        kernel,
        rootfs,
        memory: ImageIndex::default(),
        disk_index,
        logs: Default::default(),
        store_node: store.owner().to_string(),
    };
    save_local(dest, &local).await?;
    Ok(local)
}

/// Uploads the sandbox's command logs, each a chunked image so what an
/// earlier upload put is not put again: a log only grows.
async fn upload_logs(
    store: &ObjectStore,
    dir: &Path,
    previous: Option<&LocalState>,
    known: &HashSet<String>,
) -> Result<std::collections::BTreeMap<String, LogImage>, Status> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".log"))
        .collect();
    names.sort();
    let mut logs = std::collections::BTreeMap::new();
    for name in names {
        let Ok(stamp) = Stamp::of(&dir.join(&name)) else {
            continue;
        };
        let held = previous
            .and_then(|p| p.logs.get(&name))
            .filter(|log| log.stamp == stamp);
        let index = match held {
            Some(log) => log.index.clone(),
            None => {
                crate::chunks::put_image(store, dir, std::slice::from_ref(&name), None, known)
                    .await?
            }
        };
        logs.insert(name, LogImage { stamp, index });
    }
    Ok(logs)
}

/// Brings a stored sandbox's command logs into `dir`.
async fn stage_logs(
    store: &ObjectStore,
    id: &str,
    generation: u64,
    dir: &Path,
) -> Result<std::collections::BTreeMap<String, LogImage>, Status> {
    let key = generation_key(id, generation, COMMAND_LOGS);
    let bytes = store.get_bytes(&key).await?.ok_or_else(|| {
        Status::not_found(format!(
            "sandbox {id}'s stored state is missing {COMMAND_LOGS}"
        ))
    })?;
    let indexes: std::collections::BTreeMap<String, ImageIndex> = serde_json::from_slice(&bytes)
        .map_err(|err| Status::data_loss(format!("index {key} is unreadable: {err}")))?;
    for index in indexes.values() {
        store.learn_index(&key, index);
    }
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|err| Status::internal(format!("creating {}: {err}", dir.display())))?;
    }
    let mut logs = std::collections::BTreeMap::new();
    for (name, index) in indexes {
        if name.contains('/') || !name.ends_with(".log") {
            continue;
        }
        let path = dir.join(&name);
        crate::chunks::get_image(store, &index, &path).await?;
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .map_err(|err| Status::internal(format!("{}: {err}", path.display())))?;
        }
        let stamp = Stamp::of(&path)
            .map_err(|err| Status::internal(format!("{}: {err}", path.display())))?;
        logs.insert(name, LogImage { stamp, index });
    }
    Ok(logs)
}

/// A plan file's offsets: little-endian `u64`s, the page-fault handler's
/// format. One that cannot be read is empty, since a plan only saves faults.
async fn read_offsets(path: &Path) -> Vec<u64> {
    tokio::fs::read(path)
        .await
        .unwrap_or_default()
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect()
}

/// Folds an adopted sandbox's working set into its prefetch plan, so the
/// restore populates both before the guest runs. Written by rename, because
/// the plan may be a link to the template's.
pub async fn merge_working_set(workdir: &Path, plan: &str) -> std::io::Result<bool> {
    let mut offsets = read_offsets(&workdir.join(WORKING_SET)).await;
    if offsets.is_empty() {
        return Ok(false);
    }
    offsets.extend(read_offsets(&workdir.join(plan)).await);
    offsets.sort_unstable();
    offsets.dedup();
    let bytes: Vec<u8> = offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
    let temp = workdir.join(format!(".{plan}.merging"));
    tokio::fs::write(&temp, bytes).await?;
    tokio::fs::rename(&temp, workdir.join(plan)).await?;
    Ok(true)
}

/// Deletes chunks and old generations nothing references any more.
///
/// Run by every node with the store, unsynchronised: deletes are idempotent,
/// and everything younger than [`GARBAGE_GRACE`] is left whatever it looks
/// like, which covers an upload that has put its chunks but not yet the
/// manifest that names them.
pub async fn collect_garbage(
    store: &ObjectStore,
    snapshots: &crate::snapshot::SnapshotStore,
) -> Result<(), Status> {
    let mut referenced = HashSet::new();
    let mut images = HashSet::new();
    snapshots
        .remote_chunk_refs(&mut referenced, &mut images)
        .await?;

    let objects = store.list_aged("sandboxes/").await?;
    let mut current: HashMap<String, u64> = HashMap::new();
    for (key, _) in &objects {
        let Some(id) = key
            .strip_prefix("sandboxes/")
            .and_then(|rest| rest.strip_suffix(&format!("/{MANIFEST}")))
        else {
            continue;
        };
        // A manifest that cannot be read stops the pass: taking the sandbox
        // for gone would sweep its current generation below.
        let Some(Held { manifest, .. }) = read_manifest(store, id).await? else {
            continue;
        };
        // Every index the current generation holds, whatever its backend
        // and guest named its files: a memory image, a root disk, or a
        // macOS machine's disk and auxiliary storage.
        images.insert(manifest.rootfs_digest.clone());
        let prefix = generation_key(id, manifest.generation, "");
        let files: std::collections::BTreeSet<&str> = objects
            .iter()
            .filter_map(|(key, _)| key.strip_prefix(&prefix))
            .filter_map(|rest| rest.strip_suffix(".caibx"))
            .filter(|file| !file.contains('/'))
            .collect();
        for file in files {
            if let Some(index) =
                crate::chunks::read_index(store, &index_key(id, manifest.generation, file)).await?
            {
                referenced.extend(index.digests());
            }
        }
        if let Some(bytes) = store
            .get_bytes(&generation_key(id, manifest.generation, COMMAND_LOGS))
            .await?
        {
            let logs: std::collections::BTreeMap<String, ImageIndex> =
                serde_json::from_slice(&bytes).map_err(|err| {
                    Status::data_loss(format!(
                        "sandbox {id}'s command log index is unreadable: {err}"
                    ))
                })?;
            referenced.extend(logs.values().flat_map(ImageIndex::digests));
        }
        current.insert(id.to_string(), manifest.generation);
    }

    let cutoff = std::time::SystemTime::now() - GARBAGE_GRACE;
    let mut stale = 0;
    for (key, modified) in &objects {
        let Some((id, rest)) = key
            .strip_prefix("sandboxes/")
            .and_then(|rest| rest.split_once('/'))
        else {
            continue;
        };
        if rest == MANIFEST || modified.is_none_or(|at| at > cutoff) {
            continue;
        }
        let generation = rest
            .split_once('/')
            .and_then(|(g, _)| g.parse::<u64>().ok());
        if generation.is_some() && generation == current.get(id).copied() {
            continue;
        }
        if store.delete(key).await.is_ok() {
            stale += 1;
        }
    }

    stale += crate::volstore::collect_refs(store, GARBAGE_GRACE, &mut referenced).await?;
    stale += crate::buildstore::collect_staged(store, GARBAGE_GRACE).await?;
    crate::buildstore::remote_refs(store, &mut images).await?;
    let images =
        crate::rootdisk::remote_image_refs(store, &images, GARBAGE_GRACE, &mut referenced).await?;
    let removed = crate::chunks::collect_garbage(store, &referenced, GARBAGE_GRACE).await?;
    if removed > 0 || stale > 0 || images > 0 {
        tracing::info!(
            chunks = removed,
            objects = stale,
            images,
            "collected unreferenced stored state"
        );
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A node handed the sandbox for an adopt claims it and may resume it
    /// before anything is recorded. Once it is written off, a node adopting
    /// from the stored state must refuse: the claim is newer.
    #[test]
    fn a_claim_newer_than_the_stored_state_is_never_passed_over() {
        let stored = Manifest {
            placement: 3,
            ..manifest("node-a", STATE_SUSPENDED)
        };
        let claimed = Manifest {
            placement: 4,
            ..manifest("node-b", STATE_RUNNING)
        };
        let refused = refuse_superseded(&stored, Some(&claimed)).unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("node-b"),
            "{}",
            refused.message()
        );
        assert!(refuse_superseded(&stored, None).is_ok());
        let released = Manifest {
            placement: 3,
            ..manifest("node-a", STATE_SUSPENDED)
        };
        assert!(refuse_superseded(&stored, Some(&released)).is_ok());
    }

    pub(crate) fn manifest(node_id: &str, state: &str) -> Manifest {
        Manifest {
            format: FORMAT,
            id: "sbx_1".into(),
            generation: 1,
            node_id: node_id.into(),
            placement: 1,
            state: state.into(),
            template: "alpine".into(),
            build_digest: String::new(),
            vcpus: 1,
            mem_mib: 512,
            boot_mem_mib: 512,
            max_mem_mib: 8192,
            max_vcpus: 0,
            is_nested_virt_enabled: false,
            disk_mib: 1024,
            is_systemd: false,
            arch: "aarch64".into(),
            hypervisor_version: "1".into(),
            hypervisor: "firecracker".into(),
            cpu: Default::default(),
            kernel: String::new(),
            kernel_digest: String::new(),
            firmware_digest: String::new(),
            tpm_digest: String::new(),
            rootfs_digest: String::new(),
            cpu_usage_usec: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            secrets: Default::default(),
            inspection_root: String::new(),
            checkpoint: String::new(),
            checkpoint_at_ms: 0,
            volumes: Default::default(),
            image: Default::default(),
        }
    }

    /// A Windows guest's stored state names the firmware it booted in place
    /// of a kernel, and the kernel stays unrecorded.
    #[test]
    fn a_firmware_guest_stores_its_firmware_instead_of_a_kernel() {
        let mut windows = manifest("node_a", STATE_SUSPENDED);
        windows.image.guest_os = "windows".into();
        let windows = windows.with_boot_digest("fw".into());
        assert_eq!(windows.boot_file(), crate::boot::FIRMWARE);
        assert_eq!(
            (windows.kernel_digest.as_str(), windows.boot_digest()),
            ("", "fw")
        );
        assert!(windows.kernel().is_none());
        let linux = manifest("node_a", STATE_SUSPENDED).with_boot_digest("k".into());
        assert_eq!(linux.boot_file(), crate::boot::KERNEL);
        assert_eq!(
            (linux.firmware_digest.as_str(), linux.boot_digest()),
            ("", "k")
        );
    }

    /// Only a suspend's state or a checkpoint can be taken up elsewhere, and
    /// a resume over a checkpoint says the guest has moved on from it.
    #[tokio::test]
    async fn a_checkpoint_is_adoptable_until_the_sandbox_resumes_past_it() {
        assert!(manifest("node-a", STATE_SUSPENDED).is_adoptable());
        let mut running = manifest("node-a", STATE_RUNNING);
        assert!(!running.is_adoptable());
        running.checkpoint = CHECKPOINT_DISK.into();
        assert!(running.is_adoptable());
        assert!(!manifest("node-a", STATE_DELETING).is_adoptable());

        let store = crate::objstore::fake::store(true).await;
        let dir = std::env::temp_dir().join(format!("burrow-mark-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut suspended = manifest("node-a", STATE_SUSPENDED);
        suspended.checkpoint = CHECKPOINT_MEMORY.into();
        suspended.checkpoint_at_ms = 5;
        replace_manifest(&store, None, &suspended).await.unwrap();
        let mut local = LocalState {
            manifest: suspended,
            is_published: true,
            layers: Vec::new(),
            vmstate: Stamp::default(),
            disk: Stamp::default(),
            kernel: Stamp::default(),
            rootfs: Stamp::default(),
            memory: ImageIndex::default(),
            disk_index: ImageIndex::default(),
            logs: Default::default(),
            store_node: "test".into(),
        };
        mark_running(&store, &dir, &mut local, "node-a")
            .await
            .unwrap();
        let held = read_manifest(&store, "sbx_1").await.unwrap().unwrap();
        assert!(!held.manifest.is_adoptable());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A disk checkpoint sends only the chunks the guest changed since the
    /// image, then only those changed since the last checkpoint, and another
    /// node rebuilds the disk from it byte for byte.
    #[tokio::test]
    async fn a_disk_checkpoint_rebuilds_the_disk_on_another_node() {
        use std::os::unix::fs::FileExt as _;
        let store = crate::objstore::fake::store(true).await;
        let root = std::env::temp_dir().join(format!("burrow-ckpt-{}", uuid::Uuid::new_v4()));
        let workdir = root.join("a");
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::write(workdir.join(crate::boot::KERNEL), b"kernel").unwrap();
        let image = std::fs::File::create(workdir.join(TEMPLATE_ROOTFS)).unwrap();
        image.set_len(4 << 20).unwrap();
        image.write_all_at(&[1; 4096], 0).unwrap();
        image.write_all_at(&[2; 4096], 1 << 20).unwrap();
        drop(image);
        let disk = workdir.join(crate::rootdisk::ROOT_DISK);
        crate::rootdisk::clone(&workdir.join(TEMPLATE_ROOTFS), &disk)
            .await
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&disk)
            .unwrap()
            .write_all_at(&[3; 4096], 2 << 20)
            .unwrap();
        let blobs = crate::blobs::BlobStore::new(&root.join("data-a"));
        let mut draft = manifest("node-a", "");
        draft.checkpoint_at_ms = 42;
        draft.image = crate::oci::ImageEnvironment {
            systemd: true,
            env: vec!["PATH=/opt/tool/bin".into()],
            user: "app".into(),
            ..Default::default()
        };

        let capture = workdir.join(".checkpoint.ext4");
        crate::rootdisk::clone(&disk, &capture).await.unwrap();
        let stamp = Stamp::of(&disk).unwrap();
        let first = upload_disk_checkpoint(
            &store,
            &blobs,
            &workdir,
            &capture,
            Some(&workdir.join(TEMPLATE_ROOTFS)),
            stamp.clone(),
            draft.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(first.manifest.checkpoint, CHECKPOINT_DISK);
        assert_eq!(first.manifest.state, STATE_RUNNING);
        assert_eq!(first.disk, stamp);
        assert!(workdir.join(CHECKPOINT_BASE).exists());

        std::fs::OpenOptions::new()
            .write(true)
            .open(&disk)
            .unwrap()
            .write_all_at(&[4; 4096], 3 << 20)
            .unwrap();
        crate::rootdisk::clone(&disk, &capture).await.unwrap();
        let tpm = root.join("tpm.packed");
        std::fs::write(&tpm, b"packed tpm").unwrap();
        draft.tpm_digest = crate::snapshot::put_blob(&store, &tpm).await.unwrap();
        let second = upload_disk_checkpoint(
            &store,
            &blobs,
            &workdir,
            &capture,
            Some(&workdir.join(TEMPLATE_ROOTFS)),
            Stamp::of(&disk).unwrap(),
            draft,
            Some(&first),
        )
        .await
        .unwrap();
        assert!(second.manifest.generation > first.manifest.generation);
        assert_eq!(second.disk_index.chunks.len(), 4);
        assert_eq!(
            second.disk_index.chunks[&2], first.disk_index.chunks[&2],
            "an unchanged chunk keeps its digest"
        );

        let held = read_manifest(&store, "sbx_1").await.unwrap().unwrap();
        assert!(held.manifest.is_adoptable());
        let snapshots = crate::snapshot::SnapshotStore::new(
            &root.join("data-b"),
            Some(store.clone()),
            HashMap::new(),
            crate::keys::DataKeys::for_tests(),
        );
        let dest = root.join("b");
        std::fs::create_dir_all(&dest).unwrap();
        stage_disk(&store, &snapshots, &held.manifest, &dest)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(dest.join(crate::rootdisk::ROOT_DISK)).unwrap(),
            std::fs::read(&disk).unwrap()
        );
        assert_eq!(
            std::fs::read(dest.join(crate::boot::KERNEL)).unwrap(),
            b"kernel"
        );
        assert_eq!(
            std::fs::read(dest.join(crate::tpm::FILE)).unwrap(),
            b"packed tpm",
            "a TPM guest's state comes with its disk"
        );

        // Node b has never had the template, so the sandbox boots with the
        // environment its checkpoint carried: systemd mode, image env, user.
        let environment =
            crate::oci::sandbox_environment(&root.join("data-b"), &dest, "never-pulled").await;
        assert!(environment.systemd);
        assert_eq!(environment.env, ["PATH=/opt/tool/bin"]);
        assert_eq!(environment.user, "app");
        assert!(
            !crate::oci::sandbox_environment(&root.join("data-b"), &root, "never-pulled")
                .await
                .systemd,
            "a sandbox with no copy of its own reads its template's"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A macOS machine's checkpoint is its disk as a diff against its
    /// template's, its auxiliary storage and its identity. The collector
    /// keeps every chunk of it, and another Mac that has the template
    /// rebuilds all of it with no kernel or image of burrow's.
    #[tokio::test]
    async fn a_machine_checkpoint_outlives_the_collector_and_rebuilds_on_another_mac() {
        use std::os::unix::fs::FileExt as _;
        let (store, _, objects) = crate::objstore::fake::controlled().await;
        let root = std::env::temp_dir().join(format!("burrow-mac-{}", uuid::Uuid::new_v4()));
        let template = root.join("data-a/builds").join("c".repeat(64));
        std::fs::create_dir_all(&template).unwrap();
        let base = std::fs::File::create(template.join(burrow_vmm::VZ_DISK_FILE)).unwrap();
        base.set_len(4 << 20).unwrap();
        base.write_all_at(&[1; 4096], 0).unwrap();
        drop(base);
        let workdir = root.join("a");
        std::fs::create_dir_all(&workdir).unwrap();
        let disk = workdir.join(burrow_vmm::VZ_DISK_FILE);
        crate::rootdisk::clone(&template.join(burrow_vmm::VZ_DISK_FILE), &disk)
            .await
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&disk)
            .unwrap()
            .write_all_at(&[5; 4096], 3 << 20)
            .unwrap();
        std::fs::write(workdir.join(burrow_vmm::VZ_AUX_FILE), [7u8; 8192]).unwrap();
        for file in MACHINE_FILES {
            std::fs::write(workdir.join(file), file.as_bytes()).unwrap();
        }
        let mut draft = manifest("node-a", "");
        draft.hypervisor = "vz".into();
        draft.image = crate::oci::ImageEnvironment {
            hypervisor: "vz".into(),
            guest_os: "macos".into(),
            ..Default::default()
        };
        draft.state = STATE_SUSPENDED.into();
        assert!(draft.is_machine());
        let capture = workdir.join(".release.img");
        crate::rootdisk::clone(&disk, &capture).await.unwrap();
        let blobs = crate::blobs::BlobStore::new(&root.join("data-a"));
        let stored = upload_disk_checkpoint(
            &store,
            &blobs,
            &workdir,
            &capture,
            Some(&template.join(burrow_vmm::VZ_DISK_FILE)),
            Stamp::of(&disk).unwrap(),
            draft,
            None,
        )
        .await
        .unwrap();
        assert_eq!(stored.manifest.state, STATE_SUSPENDED);
        assert!(stored.manifest.kernel_digest.is_empty());
        assert!(!stored.manifest.rootfs_digest.is_empty());

        let held = read_manifest(&store, "sbx_1").await.unwrap().unwrap();
        assert!(held.manifest.is_adoptable());
        objects.lock().unwrap().age("", 2 * GARBAGE_GRACE);
        let collector = crate::snapshot::SnapshotStore::new(
            &root.join("data-c"),
            Some(store.clone()),
            HashMap::new(),
            crate::keys::DataKeys::for_tests(),
        );
        collect_garbage(&store, &collector).await.unwrap();
        let other = root.join("data-b/builds").join("c".repeat(64));
        std::fs::create_dir_all(&other).unwrap();
        crate::rootdisk::clone(
            &template.join(burrow_vmm::VZ_DISK_FILE),
            &other.join(burrow_vmm::VZ_DISK_FILE),
        )
        .await
        .unwrap();
        let snapshots = crate::snapshot::SnapshotStore::new(
            &root.join("data-b"),
            Some(store.clone()),
            HashMap::new(),
            crate::keys::DataKeys::for_tests(),
        );
        let dest = root.join("b");
        std::fs::create_dir_all(&dest).unwrap();
        stage_disk(&store, &snapshots, &held.manifest, &dest)
            .await
            .unwrap();
        for file in [burrow_vmm::VZ_DISK_FILE, burrow_vmm::VZ_AUX_FILE]
            .into_iter()
            .chain(MACHINE_FILES)
        {
            assert_eq!(
                std::fs::read(dest.join(file)).unwrap(),
                std::fs::read(workdir.join(file)).unwrap(),
                "{file}"
            );
        }
        assert!(!dest.join(crate::boot::KERNEL).exists());
        assert!(!dest.join(crate::rootdisk::ROOT_DISK).exists());
        let environment =
            crate::oci::sandbox_environment(&root.join("data-b"), &dest, "never-pulled").await;
        assert_eq!(environment.guest_os, "macos");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A manifest the collector cannot read, for a moment or for good, stops
    /// the pass rather than reading as a sandbox that is gone, whose current
    /// generation the sweep would then delete.
    #[tokio::test]
    async fn an_unreadable_manifest_stops_the_collector() {
        let (store, faults, objects) = crate::objstore::fake::controlled().await;
        replace_manifest(&store, None, &manifest("node-a", STATE_SUSPENDED))
            .await
            .unwrap();
        let vmstate = generation_key("sbx_1", 1, "snapshot.vmstate");
        store.put_bytes(&vmstate, b"state".to_vec()).await.unwrap();
        objects.lock().unwrap().age("", 2 * GARBAGE_GRACE);
        *faults.failing_gets.lock().unwrap() = Some("sbx_1/manifest.json".into());
        let root = std::env::temp_dir().join(format!("burrow-gc-{}", uuid::Uuid::new_v4()));
        let snapshots = crate::snapshot::SnapshotStore::new(
            &root,
            Some(store.clone()),
            HashMap::new(),
            crate::keys::DataKeys::for_tests(),
        );
        assert!(collect_garbage(&store, &snapshots).await.is_err());
        assert!(store.exists(&vmstate).await.unwrap());
        *faults.failing_gets.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A move racing a start, or two orchestrators placing one sandbox: both
    /// nodes read it suspended and both claim it. Only one may run it.
    #[tokio::test]
    async fn of_two_nodes_claiming_one_sandbox_only_one_takes_it() {
        let store = crate::objstore::fake::store(true).await;
        replace_manifest(&store, None, &manifest("node-a", STATE_SUSPENDED))
            .await
            .unwrap();
        let held = read_manifest(&store, "sbx_1").await.unwrap().unwrap();
        let (claim_b, claim_c) = (
            manifest("node-b", STATE_RUNNING),
            manifest("node-c", STATE_RUNNING),
        );
        let (b, c) = tokio::join!(
            replace_manifest(&store, Some(&held), &claim_b),
            replace_manifest(&store, Some(&held), &claim_c),
        );
        let (winner, lost) = match (b, c) {
            (Ok(_), Err(lost)) => ("node-b", lost),
            (Err(lost), Ok(_)) => ("node-c", lost),
            (b, c) => panic!(
                "exactly one claim should land: {:?} {:?}",
                b.is_ok(),
                c.is_ok()
            ),
        };
        assert_eq!(lost.code(), tonic::Code::Aborted);
        assert!(lost.message().contains(winner), "{}", lost.message());
        let now = read_manifest(&store, "sbx_1").await.unwrap().unwrap();
        assert_eq!(now.manifest.node_id, winner);
        assert_eq!(now.manifest.state, STATE_RUNNING);
    }

    /// A conditional write the SDK retried after its first try landed meets
    /// its own version, which is not another node's.
    #[tokio::test]
    async fn a_manifest_write_that_already_landed_is_not_lost() {
        let store = crate::objstore::fake::store(true).await;
        let next = manifest("node-a", STATE_SUSPENDED);
        replace_manifest(&store, None, &next).await.unwrap();
        let again = replace_manifest(&store, None, &next).await.unwrap();
        assert_eq!(again.manifest.node_id, next.node_id);
        let other = manifest("node-b", STATE_SUSPENDED);
        let lost = replace_manifest(&store, None, &other).await.unwrap_err();
        assert_eq!(lost.code(), tonic::Code::Aborted);
    }

    /// The node the sandbox moved off still has its copy. Neither a resume
    /// nor an upload from it may land over the node that runs it now.
    #[tokio::test]
    async fn a_node_that_lost_the_sandbox_cannot_write_over_its_holder() {
        let store = crate::objstore::fake::store(true).await;
        let suspended = manifest("node-a", STATE_SUSPENDED);
        let held = replace_manifest(&store, None, &suspended).await.unwrap();
        replace_manifest(&store, Some(&held), &manifest("node-b", STATE_RUNNING))
            .await
            .unwrap();

        let stale = write_held(&store, "node-a", &manifest("node-a", STATE_RUNNING), true)
            .await
            .unwrap_err();
        assert_eq!(stale.code(), tonic::Code::Aborted);
        assert!(stale.message().contains("node-b"), "{}", stale.message());
        let first = replace_manifest(&store, None, &suspended)
            .await
            .unwrap_err();
        assert_eq!(first.code(), tonic::Code::Aborted);
        assert_eq!(
            read_manifest(&store, "sbx_1")
                .await
                .unwrap()
                .unwrap()
                .manifest
                .node_id,
            "node-b"
        );

        // A failed adopt hands back exactly what it read, after which the
        // node it came from holds it again.
        write_held(&store, "node-b", &suspended, false)
            .await
            .unwrap();
        write_held(&store, "node-a", &manifest("node-a", STATE_RUNNING), false)
            .await
            .unwrap();
    }

    /// The node a move released the sandbox from takes it back and fails:
    /// the manifest it read still names it, at the placement of the release.
    #[tokio::test]
    async fn a_failed_take_back_by_the_source_leaves_it_adoptable() {
        let store = crate::objstore::fake::store(true).await;
        let released = manifest("node-a", STATE_SUSPENDED);
        let held = replace_manifest(&store, None, &released).await.unwrap();
        let claimed = Manifest {
            placement: 3,
            ..manifest("node-a", STATE_RUNNING)
        };
        replace_manifest(&store, Some(&held), &claimed)
            .await
            .unwrap();

        let as_read = write_held(&store, "node-a", &released, false)
            .await
            .unwrap_err();
        assert_eq!(as_read.code(), tonic::Code::Aborted);
        write_held(&store, "node-a", &handed_back(&released, 3), false)
            .await
            .unwrap();
        let back = read_manifest(&store, "sbx_1").await.unwrap().unwrap();
        assert!(back.manifest.is_adoptable());
        assert_eq!(back.manifest.placement, 3);
    }

    /// A node holding a sandbox at an older placement than the store records
    /// for it, its copy from before a move away and back, writes nothing.
    #[tokio::test]
    async fn a_holder_cannot_write_at_an_older_placement() {
        let store = crate::objstore::fake::store(true).await;
        let newer = Manifest {
            placement: 3,
            ..manifest("node-a", STATE_RUNNING)
        };
        replace_manifest(&store, None, &newer).await.unwrap();
        let stale = write_held(
            &store,
            "node-a",
            &manifest("node-a", STATE_SUSPENDED),
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(stale.code(), tonic::Code::Aborted);
        write_held(
            &store,
            "node-a",
            &Manifest {
                placement: 3,
                ..manifest("node-a", STATE_SUSPENDED)
            },
            false,
        )
        .await
        .unwrap();
    }

    /// A delete reaching the node the sandbox moved off, or the orchestrator
    /// purging one it thinks no node holds, used to delete the state the
    /// node running it now depends on.
    #[tokio::test]
    async fn a_purge_cannot_take_state_from_the_node_holding_it() {
        let store = crate::objstore::fake::store(true).await;
        let running = manifest("node-b", STATE_RUNNING);
        replace_manifest(&store, None, &running).await.unwrap();
        let generation = generation_key("sbx_1", 1, "snapshot");
        store
            .put_bytes(&generation, b"state".to_vec())
            .await
            .unwrap();

        // The node it moved off, and the node it runs on at an older
        // placement.
        for holder in [Some(("node-a", 1)), Some(("node-b", 0))] {
            let refused = purge(&store, "sbx_1", holder).await.unwrap_err();
            assert_eq!(refused.code(), tonic::Code::Aborted);
            assert!(
                refused.message().contains("node-b"),
                "{}",
                refused.message()
            );
        }
        assert!(read_manifest(&store, "sbx_1").await.unwrap().is_some());
        assert!(store.exists(&generation).await.unwrap());

        purge(&store, "sbx_1", Some(("node-b", 1))).await.unwrap();
        assert!(read_manifest(&store, "sbx_1").await.unwrap().is_none());

        // The orchestrator purges only what no row references, running or not.
        replace_manifest(&store, None, &manifest("node-b", STATE_RUNNING))
            .await
            .unwrap();
        purge(&store, "sbx_1", None).await.unwrap();
        assert!(read_manifest(&store, "sbx_1").await.unwrap().is_none());
    }
}
