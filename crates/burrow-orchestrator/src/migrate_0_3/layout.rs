//! Moves stored state kept in the layout from before node prefixes into a
//! node's prefix, once.
//!
//! 0.2 kept every stored sandbox, snapshot and volume at the root of the
//! store's prefix, and 0.3 read them there until their next upload. This
//! release reads stored state only under a node's prefix, so the leader moves
//! what is still at the root:
//!
//! - **Where to.** The node holding the sandbox, snapshot or volume, which
//!   its manifest names and whose next upload then finds its own copy. Any
//!   healthy node once that node is gone. The node taking one up, when it
//!   asks for reads before the pass reaches it ([`move_for`]).
//! - **Who copies.** The orchestrator's key reads the root but writes only
//!   `shared/`, and a node's key writes only its own prefix, so the
//!   orchestrator signs a read of each object and the node writes it under
//!   the same key in its own prefix: the chunks, blobs and images the node's
//!   prefix lacks, then the object's own files, then its manifest. Objects
//!   keep their sealing, which is bound to the object and its key, not to
//!   where it is kept.
//! - **The switch.** Once every object is verified under the node's prefix,
//!   the node is recorded as holding the state, only where no node is. Until
//!   then the root copy is the one moved from, and a pass stopped part way
//!   starts the object again.
//! - **Deletion.** An object's own directory at the root goes once its node
//!   is recorded. The chunks, blobs, images and builds at the root, which
//!   objects share, and the directories no row needs, go once nothing is left
//!   to move.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use burrow_common::datakey::Kind;
use burrow_proto::node::v1 as nodepb;
use futures::{FutureExt as _, StreamExt as _, TryStreamExt as _};
use opendal::ErrorKind;
use tonic::Status;

use crate::OrchestratorState;
use crate::objstore::{self, FleetStore, SHARED};

const KINDS: [Kind; 3] = [Kind::Sandbox, Kind::Snapshot, Kind::Volume];
/// What objects shared at the root, beside their own directories.
const SHARED_DIRS: [&str; 4] = [
    burrow_common::caibx::CHUNK_STORE,
    "blobs/",
    "images/",
    "builds/",
];
const MANIFEST: &str = "manifest.json";
/// Objects one call to a node copies.
const BATCH: usize = 100;
/// Requests to the store in flight at once.
const REQUESTS: usize = 16;
const INTERVAL: Duration = Duration::from_secs(60);

pub const NAME: &str = "move-old-layout";

static IS_DONE: AtomicBool = AtomicBool::new(false);
static IS_COUNTED: AtomicBool = AtomicBool::new(false);
static REMAINING: AtomicU64 = AtomicU64::new(0);

/// The move as this replica last counted it.
pub fn status() -> burrow_proto::common::v1::Migration {
    let remaining = REMAINING.load(Ordering::Relaxed);
    let (is_done, detail) = match (
        IS_DONE.load(Ordering::Acquire),
        IS_COUNTED.load(Ordering::Acquire),
    ) {
        (true, _) => (true, "done".to_string()),
        (false, false) => (
            false,
            "not counted yet: the first count runs within a minute of start".to_string(),
        ),
        (false, true) => (
            false,
            format!("{remaining} stored objects left in the layout from before node prefixes"),
        ),
    };
    burrow_proto::common::v1::Migration {
        name: NAME.into(),
        scope: "orchestrator".into(),
        remaining: if is_done { 0 } else { remaining },
        is_done,
        detail,
    }
}

fn counted(left: usize) {
    REMAINING.store(left as u64, Ordering::Relaxed);
    IS_COUNTED.store(true, Ordering::Release);
    if left == 0 {
        IS_DONE.store(true, Ordering::Release);
    }
}
type Gate = Arc<tokio::sync::Mutex<()>>;
/// One move at a time of each object, between the pass and the reads.
static MOVING: LazyLock<Mutex<HashMap<(Kind, String), Gate>>> = LazyLock::new(Default::default);

/// Writes objects under a node's prefix, each as `(key under the node's
/// prefix, path under the store's prefix it is read from)`.
pub trait Copier: Sync {
    fn copy(
        &self,
        node: &str,
        objects: Vec<(String, String)>,
    ) -> impl Future<Output = Result<(), Status>> + Send;
}

/// The node writes them, through reads the orchestrator signs.
struct ThroughNode(Arc<OrchestratorState>);

impl Copier for ThroughNode {
    async fn copy(&self, node: &str, objects: Vec<(String, String)>) -> Result<(), Status> {
        let fleet = fleet(&self.0)?;
        let endpoint = self
            .0
            .nodes
            .endpoint(node)
            .ok_or_else(|| Status::unavailable(format!("node {node} has no address")))?;
        let mut client = crate::api::connect_node(endpoint, node, &self.0.node_keys)
            .await
            .map_err(|err| Status::unavailable(format!("dialing node {node}: {err}")))?;
        let mut signed = Vec::with_capacity(objects.len());
        for (key, from) in objects {
            signed.push(nodepb::NodeSignedObject {
                url: fleet.presign(&from).await?,
                key,
            });
        }
        client
            .copy_into_prefix(nodepb::NodeCopyIntoPrefixRequest { objects: signed })
            .await?;
        Ok(())
    }
}

/// Moves what is left at the root, every [`INTERVAL`] on the leader, until
/// nothing is.
pub async fn run(state: Arc<OrchestratorState>) {
    if state.object_store.is_none() {
        IS_DONE.store(true, Ordering::Release);
        return;
    }
    opentelemetry::global::meter("burrow-orchestrator")
        .u64_observable_gauge("burrow.migrate.old_layout_remaining")
        .with_description("Stored objects still in the layout from before node prefixes")
        .with_callback(|observer| observer.observe(REMAINING.load(Ordering::Relaxed), &[]))
        .build();
    let copier = ThroughNode(Arc::clone(&state));
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if !state.leader.is_leader() {
            if let Ok(left) = pending(&state).await {
                counted(left.len());
            }
            continue;
        }
        match pass(&state, &copier).await {
            Ok(0) => {
                IS_DONE.store(true, Ordering::Release);
                tracing::info!("nothing is left in the layout from before node prefixes");
                return;
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(%err, "could not move stored state from the layout before node prefixes")
            }
        }
    }
}

/// Moves `kind` `id` into `node`'s prefix first when its stored state is
/// still at the root, for a node taking it up before the pass reaches it.
pub async fn move_for(
    state: &Arc<OrchestratorState>,
    kind: Kind,
    id: &str,
    node: &str,
) -> Result<(), Status> {
    if IS_DONE.load(Ordering::Acquire) || state.object_store.is_none() {
        return Ok(());
    }
    let (state, id, node) = (Arc::clone(state), id.to_string(), node.to_string());
    tokio::spawn(async move {
        let copier = ThroughNode(Arc::clone(&state));
        take_up(&state, &copier, kind, &id, &node).await
    })
    .await
    .map_err(|err| Status::internal(format!("moving stored state: {err}")))?
}

async fn take_up(
    state: &OrchestratorState,
    copier: &impl Copier,
    kind: Kind,
    id: &str,
    node: &str,
) -> Result<(), Status> {
    if needs_move(state, kind, id).await? {
        move_one(state, copier, kind, id, node).await?;
    }
    Ok(())
}

/// One pass: moves what it can, then, once nothing is left to move, deletes
/// the rest of the root. Returns how many objects are left to move.
pub async fn pass(state: &OrchestratorState, copier: &impl Copier) -> Result<usize, Status> {
    let left = pending(state).await?;
    REMAINING.store(left.len() as u64, Ordering::Relaxed);
    IS_COUNTED.store(true, Ordering::Release);
    if !left.is_empty() {
        tracing::info!(
            remaining = left.len(),
            "stored state left in the layout from before node prefixes"
        );
    }
    for (kind, id) in &left {
        let holder = holder(state, *kind, id).await?;
        let targets = targets(state, &holder);
        if targets.is_empty() {
            tracing::info!(
                kind = kind.as_str(),
                id,
                holder,
                "waiting for the holder to move stored state from the layout before node prefixes"
            );
        }
        for node in targets {
            match move_one(state, copier, *kind, id, &node).await {
                Ok(_) => break,
                Err(err) => {
                    tracing::warn!(kind = kind.as_str(), id, node, %err, "could not move stored state from the layout before node prefixes");
                    if err.code() != tonic::Code::FailedPrecondition {
                        break;
                    }
                }
            }
        }
    }
    let left = pending(state).await?;
    REMAINING.store(left.len() as u64, Ordering::Relaxed);
    if left.is_empty() {
        sweep(state).await?;
    }
    Ok(left.len())
}

/// The sandboxes, snapshots and volumes whose stored state is at the root,
/// recorded under no node, and still kept by a row.
pub async fn pending(state: &OrchestratorState) -> Result<Vec<(Kind, String)>, Status> {
    let fleet = fleet(state)?;
    let mut left = Vec::new();
    for kind in KINDS {
        let dir = root_dir(kind);
        for path in list(fleet, dir, false).await? {
            let Some(id) = path.strip_prefix(dir).and_then(|id| id.strip_suffix('/')) else {
                continue;
            };
            if id.is_empty() || id.starts_with('.') || id.contains('/') {
                continue;
            }
            if needs_move(state, kind, id).await? {
                left.push((kind, id.to_string()));
            }
        }
    }
    Ok(left)
}

async fn needs_move(state: &OrchestratorState, kind: Kind, id: &str) -> Result<bool, Status> {
    let store = state.sandboxes.store();
    let recorded = store
        .stored_on(kind.as_str(), id)
        .await
        .map_err(unavailable)?;
    if recorded.is_some_and(|node| !node.is_empty()) {
        return Ok(false);
    }
    let fleet = fleet(state)?;
    let manifest = format!("{}{MANIFEST}", objstore::object_dir(kind, id));
    if size(fleet, &manifest).await?.is_none() {
        return Ok(false);
    }
    Ok(match kind {
        Kind::Sandbox => store
            .get_placement(id)
            .await
            .map_err(unavailable)?
            .is_some(),
        Kind::Snapshot => store
            .snapshot_node(id)
            .await
            .map_err(unavailable)?
            .is_some(),
        Kind::Volume => {
            store.volume_node(id).await.map_err(unavailable)?.is_some()
                || match kit_owner(fleet, id).await? {
                    Some(sandbox) => store
                        .get_placement(&sandbox)
                        .await
                        .map_err(unavailable)?
                        .is_some(),
                    None => false,
                }
        }
    })
}

/// The sandbox a Kit volume at the root belongs to, as its manifest labels it.
async fn kit_owner(fleet: &FleetStore, name: &str) -> Result<Option<String>, Status> {
    let manifest = format!("{}{MANIFEST}", objstore::object_dir(Kind::Volume, name));
    let Some(bytes) = read(fleet, &manifest).await? else {
        return Ok(None);
    };
    Ok(serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|fields| {
            fields
                .get("labels")?
                .get(burrow_common::kit::VOLUME_OWNER_LABEL)?
                .as_str()
                .map(str::to_string)
        }))
}

/// The node holding `kind` `id`, empty for none.
async fn holder(state: &OrchestratorState, kind: Kind, id: &str) -> Result<String, Status> {
    let store = state.sandboxes.store();
    let placed = |sandbox: String| async move {
        Ok::<_, Status>(
            store
                .get_placement(&sandbox)
                .await
                .map_err(unavailable)?
                .map(|row| row.node_id)
                .unwrap_or_default(),
        )
    };
    Ok(match kind {
        Kind::Sandbox => placed(id.to_string()).await?,
        Kind::Snapshot => match store.snapshot_node(id).await.map_err(unavailable)? {
            Some(node) if !node.is_empty() => node,
            _ => state
                .snapshots
                .get(id)
                .map(|snapshot| snapshot.node_id)
                .unwrap_or_default(),
        },
        Kind::Volume => match store.volume_node(id).await.map_err(unavailable)? {
            Some(node) if !node.is_empty() => node,
            _ => match kit_owner(fleet(state)?, id).await? {
                Some(sandbox) => placed(sandbox).await?,
                None => String::new(),
            },
        },
    })
}

/// The nodes to move into, in order: the holder while it heartbeats, none
/// while it is only late, and otherwise every healthy node.
fn targets(state: &OrchestratorState, holder: &str) -> Vec<String> {
    let healthy = state.nodes.healthy_ids();
    if !holder.is_empty() {
        if healthy.contains(holder) {
            return vec![holder.to_string()];
        }
        if !state.nodes.is_absent(holder) {
            return Vec::new();
        }
    }
    let mut nodes: Vec<String> = healthy.into_iter().collect();
    nodes.sort();
    nodes
}

/// Moves `kind` `id` from the root into `node`'s prefix, and returns the
/// node its stored state is recorded under afterwards.
async fn move_one(
    state: &OrchestratorState,
    copier: &impl Copier,
    kind: Kind,
    id: &str,
    node: &str,
) -> Result<Option<String>, Status> {
    let gate = Arc::clone(
        MOVING
            .lock()
            .unwrap()
            .entry((kind, id.to_string()))
            .or_default(),
    );
    let _moving = gate.lock().await;
    let store = state.sandboxes.store();
    let recorded = || async {
        store
            .stored_on(kind.as_str(), id)
            .await
            .map(|on| on.filter(|node| !node.is_empty()))
            .map_err(unavailable)
    };
    if !needs_move(state, kind, id).await? {
        return recorded().await;
    }
    let started = std::time::Instant::now();
    let fleet = fleet(state)?;
    let dir = objstore::object_dir(kind, id);
    let manifest = format!("{dir}{MANIFEST}");
    let ours = read(fleet, &manifest)
        .await?
        .ok_or_else(|| Status::not_found(format!("{manifest} is gone")))?;
    let target = objstore::node_root(node);
    let files = list(fleet, &dir, true).await?;
    // State the node itself stored since, and has not been recorded under
    // it, is newer than what the root holds.
    let is_newer_there = read(fleet, &format!("{target}{manifest}"))
        .await?
        .is_some_and(|theirs| generation(&theirs) > generation(&ours));
    let mut copied = 0;
    if !is_newer_there {
        let named = named(state, fleet, kind, id, &files, &ours, &target).await?;
        let content: Vec<(String, String)> = futures::stream::iter(named)
            .map(|names| source(fleet.clone(), target.clone(), names).boxed())
            .buffered(REQUESTS)
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .flatten()
            .collect();
        let own: Vec<(String, String)> = files
            .iter()
            .filter(|file| **file != manifest)
            .map(|file| (file.clone(), file.clone()))
            .collect();
        let last = vec![(manifest.clone(), manifest.clone())];
        for objects in [&content, &own, &last] {
            for batch in objects.chunks(BATCH) {
                copier.copy(node, batch.to_vec()).await?;
            }
        }
        let written: Vec<(String, String)> = [&content, &own, &last]
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        futures::stream::iter(written)
            .map(|(key, from)| verify(fleet.clone(), target.clone(), key, from).boxed())
            .buffer_unordered(REQUESTS)
            .try_collect::<Vec<()>>()
            .await?;
        copied = content.len() + own.len() + 1;
    }
    if read(fleet, &format!("{target}{manifest}")).await?.is_none() {
        return Err(Status::data_loss(format!(
            "{manifest} did not land under node {node}'s prefix"
        )));
    }
    if !store
        .move_stored(kind.as_str(), id, node)
        .await
        .map_err(unavailable)?
    {
        return recorded().await;
    }
    tracing::info!(
        kind = kind.as_str(),
        id,
        node,
        objects = copied,
        took_ms = started.elapsed().as_millis() as u64,
        "moved stored state from the layout before node prefixes"
    );
    match delete(fleet, &files).await {
        Ok(true) => {}
        Ok(false) => tracing::debug!(
            kind = kind.as_str(),
            id,
            "the orchestrator's key cannot delete the layout before node prefixes"
        ),
        Err(err) => {
            tracing::warn!(kind = kind.as_str(), id, %err, "could not delete moved stored state")
        }
    }
    Ok(Some(node.to_string()))
}

/// The chunks, blobs and images `kind` `id`'s files name, each as the names
/// it may be stored under: one for a chunk or an image, the plain and the
/// keyed one for a blob. Data chunks first, the indexes naming them last.
async fn named(
    state: &OrchestratorState,
    fleet: &FleetStore,
    kind: Kind,
    id: &str,
    files: &[String],
    manifest: &[u8],
    target: &str,
) -> Result<Vec<Names>, Status> {
    let mut chunks = BTreeSet::new();
    let mut zeros = HashSet::new();
    // A snapshot's `command-logs.json` names its logs, each indexed beside it.
    let is_index = |file: &&String| {
        file.ends_with(".caibx") || (kind == Kind::Sandbox && objstore::is_index(file))
    };
    for file in files.iter().filter(is_index) {
        let bytes = read(fleet, file)
            .await?
            .ok_or_else(|| Status::not_found(format!("{file} is gone")))?;
        let (data, holes) = index_chunks(file, &bytes)?;
        chunks.extend(data);
        zeros.extend(holes);
    }
    let fields: serde_json::Value = serde_json::from_slice(manifest)
        .map_err(|err| Status::data_loss(format!("{} {id}'s manifest: {err}", kind.as_str())))?;
    let digest = |field: &str| {
        fields
            .get(field)
            .and_then(serde_json::Value::as_str)
            .filter(|digest| burrow_common::build::Digest::parse(digest).is_some())
            .map(str::to_string)
    };
    let mut blobs = Vec::new();
    let key = state.data_key.derive(kind, id);
    for field in ["kernel_digest", "firmware_digest", "tpm_digest"] {
        if let Some(digest) = digest(field) {
            let keyed = key.chunk_id(format!("blob {digest}").as_bytes());
            blobs.push(Names::required(vec![
                format!("blobs/{digest}"),
                format!("blobs/{keyed}"),
            ]));
        }
    }
    let mut images = Vec::new();
    if let Some(digest) = digest("rootfs_digest") {
        let index = format!("images/{digest}.caibx");
        let mut bytes = None;
        for root in ["", SHARED, target] {
            if let Some(found) = read(fleet, &format!("{root}{index}")).await? {
                bytes = Some(found);
                break;
            }
        }
        let bytes = bytes.ok_or_else(|| {
            Status::data_loss(format!(
                "{} {id} names {index}, which is nowhere",
                kind.as_str()
            ))
        })?;
        let (data, holes) = index_chunks(&index, &bytes)?;
        chunks.extend(data);
        zeros.extend(holes);
        images.push(Names::required(vec![index]));
    }
    let zeros: Vec<Names> = zeros
        .into_iter()
        .filter(|zero| !chunks.contains(zero))
        .map(|zero| Names {
            names: vec![zero],
            is_required: false,
        })
        .collect();
    Ok(chunks
        .into_iter()
        .map(|chunk| Names::required(vec![chunk]))
        .chain(zeros)
        .chain(blobs)
        .chain(images)
        .collect())
}

struct Names {
    names: Vec<String>,
    /// A zero chunk is never read, and need not be anywhere.
    is_required: bool,
}

impl Names {
    fn required(names: Vec<String>) -> Self {
        Self {
            names,
            is_required: true,
        }
    }
}

/// The chunk keys an index names: those holding data, and the zero chunks
/// of its holes.
fn index_chunks(path: &str, bytes: &[u8]) -> Result<(Vec<String>, Vec<String>), Status> {
    let named = objstore::chunks_named(path, bytes)?;
    let indexes: Vec<burrow_common::caibx::ImageIndex> = match path.ends_with(".caibx") {
        true => {
            let (body, _) = burrow_common::caibx::split_mac(bytes);
            vec![
                burrow_common::caibx::decode(body)
                    .map_err(|err| Status::data_loss(format!("{path}: {err}")))?,
            ]
        }
        false => serde_json::from_slice::<
            std::collections::BTreeMap<String, burrow_common::caibx::ImageIndex>,
        >(bytes)
        .map_err(|err| Status::data_loss(format!("{path}: {err}")))?
        .into_values()
        .collect(),
    };
    let data: HashSet<String> = indexes
        .iter()
        .flat_map(|index| index.chunks.values())
        .map(|id| burrow_common::caibx::chunk_key(id))
        .collect();
    let (data, holes) = named.into_iter().partition(|key| data.contains(key));
    Ok((data, holes))
}

/// Where to copy one of `names` from: `None` when the node's prefix holds
/// one already.
async fn source(
    fleet: FleetStore,
    target: String,
    names: Names,
) -> Result<Option<(String, String)>, Status> {
    for name in &names.names {
        if size(&fleet, &format!("{target}{name}")).await?.is_some() {
            return Ok(None);
        }
    }
    for name in &names.names {
        for root in ["", SHARED] {
            let from = format!("{root}{name}");
            if size(&fleet, &from).await?.is_some() {
                return Ok(Some((name.clone(), from)));
            }
        }
    }
    match names.is_required {
        true => Err(Status::data_loss(format!(
            "{} is neither at the root of the store's prefix, in {SHARED} nor under {target}",
            names.names[0]
        ))),
        false => Ok(None),
    }
}

/// That `key` is under `target` as it is at `from`.
async fn verify(
    fleet: FleetStore,
    target: String,
    key: String,
    from: String,
) -> Result<(), Status> {
    let copy = size(&fleet, &format!("{target}{key}")).await?;
    let original = size(&fleet, &from).await?;
    match copy.is_some() && copy == original {
        true => Ok(()),
        false => Err(Status::data_loss(format!(
            "{key} under {target} does not match {from}"
        ))),
    }
}

/// Deletes what is left at the root once nothing is left to move: builds
/// with rows are published to `shared/` first.
async fn sweep(state: &OrchestratorState) -> Result<(), Status> {
    let fleet = fleet(state)?;
    publish_builds(state, fleet).await?;
    let mut paths = Vec::new();
    for dir in KINDS.map(root_dir).into_iter().chain(SHARED_DIRS) {
        paths.extend(list(fleet, dir, true).await?);
    }
    if paths.is_empty() {
        return Ok(());
    }
    match delete(fleet, &paths).await? {
        true => tracing::info!(
            objects = paths.len(),
            "deleted the layout from before node prefixes"
        ),
        false => tracing::warn!(
            objects = paths.len(),
            "the orchestrator's key cannot delete the layout from before node prefixes; delete \
             sandboxes/, snapshots/, volumes/, chunks.castr/, blobs/, images/ and builds/ at the \
             root of the store's prefix"
        ),
    }
    Ok(())
}

/// Publishes every build at the root that has a row and that `shared/`
/// lacks.
async fn publish_builds(state: &OrchestratorState, fleet: &FleetStore) -> Result<(), Status> {
    let Some(rows) = &state.store else {
        return Ok(());
    };
    let at_root: Vec<burrow_common::build::Digest> = list(fleet, "builds/", true)
        .await?
        .iter()
        .filter_map(|key| {
            let hex = key.strip_prefix("builds/")?.strip_suffix(".json")?;
            burrow_common::build::Digest::parse(hex)
        })
        .collect();
    if at_root.is_empty() {
        return Ok(());
    }
    let kept: HashSet<String> = rows
        .list_builds(None)
        .await
        .map_err(unavailable)?
        .into_iter()
        .filter(|build| build.status != burrow_store::DROPPED)
        .map(|build| build.digest)
        .collect();
    for digest in at_root {
        let shared = format!("{SHARED}builds/{}.json", digest.hex());
        if kept.contains(&digest.to_string()) && size(fleet, &shared).await?.is_none() {
            fleet.publish_build("", &digest.to_string()).await?;
        }
    }
    Ok(())
}

fn root_dir(kind: Kind) -> &'static str {
    match kind {
        Kind::Sandbox => "sandboxes/",
        Kind::Snapshot => "snapshots/",
        Kind::Volume => "volumes/",
    }
}

fn generation(manifest: &[u8]) -> u64 {
    serde_json::from_slice::<serde_json::Value>(manifest)
        .ok()
        .and_then(|fields| fields.get("generation")?.as_u64())
        .unwrap_or(0)
}

fn fleet(state: &OrchestratorState) -> Result<&FleetStore, Status> {
    state
        .object_store
        .as_ref()
        .ok_or_else(|| Status::failed_precondition("the orchestrator has no object store"))
}

async fn list(fleet: &FleetStore, prefix: &str, recursive: bool) -> Result<Vec<String>, Status> {
    let failed = |err: opendal::Error| Status::unavailable(format!("listing {prefix}: {err}"));
    let mut lister = fleet
        .operator()
        .lister_with(prefix)
        .recursive(recursive)
        .await
        .map_err(failed)?;
    let mut paths = Vec::new();
    while let Some(entry) = lister.try_next().await.map_err(failed)? {
        if entry.path() != prefix && (!recursive || entry.metadata().is_file()) {
            paths.push(entry.path().to_string());
        }
    }
    Ok(paths)
}

async fn read(fleet: &FleetStore, path: &str) -> Result<Option<Vec<u8>>, Status> {
    match fleet.operator().read(path).await {
        Ok(bytes) => Ok(Some(bytes.to_vec())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Status::unavailable(format!("reading {path}: {err}"))),
    }
}

async fn size(fleet: &FleetStore, path: &str) -> Result<Option<u64>, Status> {
    match fleet.operator().stat(path).await {
        Ok(meta) => Ok(Some(meta.content_length())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Status::unavailable(format!("reading {path}: {err}"))),
    }
}

/// Deletes `paths`. False when the orchestrator's key may not.
async fn delete(fleet: &FleetStore, paths: &[String]) -> Result<bool, Status> {
    let refused = futures::stream::iter(paths.to_vec())
        .map(|path| {
            let fleet = fleet.clone();
            async move {
                match fleet.operator().delete(&path).await {
                    Ok(()) => Ok(false),
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => Ok(true),
                    Err(err) => Err(Status::unavailable(format!("deleting {path}: {err}"))),
                }
            }
            .boxed()
        })
        .buffer_unordered(REQUESTS)
        .try_collect::<Vec<bool>>()
        .await?;
    Ok(!refused.contains(&true))
}

fn unavailable(err: burrow_store::StoreError) -> Status {
    Status::unavailable(format!("reading the store: {err}"))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use burrow_common::caibx::{CHUNK_SIZE, ImageIndex, chunk_key};
    use burrow_proto::common::v1 as common;

    use super::*;

    /// Writes as a node does, in the order given, recording each write. The
    /// `fail_at`th write fails once, and `short` is written a byte short.
    #[derive(Default)]
    struct Node {
        fleet: Option<FleetStore>,
        written: Mutex<Vec<(String, String)>>,
        fail_at: AtomicUsize,
        short: Option<String>,
    }

    impl Copier for Node {
        async fn copy(&self, node: &str, objects: Vec<(String, String)>) -> Result<(), Status> {
            let op = self.fleet.as_ref().unwrap().operator();
            for (key, from) in objects {
                let count = {
                    let mut written = self.written.lock().unwrap();
                    written.push((node.to_string(), key.clone()));
                    written.len()
                };
                if self.fail_at.load(Ordering::Relaxed) == count {
                    self.fail_at.store(0, Ordering::Relaxed);
                    return Err(Status::unavailable("the node stopped"));
                }
                let mut bytes = op.read(&from).await.unwrap().to_vec();
                if self.short.as_deref() == Some(key.as_str()) {
                    bytes.pop();
                }
                op.write(&format!("{}{key}", objstore::node_root(node)), bytes)
                    .await
                    .unwrap();
            }
            Ok(())
        }
    }

    fn hex(byte: &str) -> String {
        byte.repeat(32)
    }

    fn index(ids: &[String]) -> Vec<u8> {
        burrow_common::caibx::encode(&ImageIndex {
            size: ids.len() as u64 * CHUNK_SIZE,
            chunk_size: CHUNK_SIZE,
            chunks: ids
                .iter()
                .enumerate()
                .map(|(at, id)| (at as u64, id.clone()))
                .collect(),
        })
        .unwrap()
    }

    async fn put(fleet: &FleetStore, path: &str, bytes: impl Into<Vec<u8>>) {
        fleet.operator().write(path, bytes.into()).await.unwrap();
    }

    async fn keys(fleet: &FleetStore, prefix: &str) -> Vec<String> {
        let mut keys = list(fleet, prefix, true).await.unwrap();
        keys.sort();
        keys
    }

    /// Two healthy nodes, and what 0.2 stored at the root: snapshot `snap_1`
    /// held by n2, recorded under no node, with a kernel, a sealed TPM blob
    /// and a disk over an image published to `shared/`; and volume `data`
    /// held by n1, never recorded, sharing a chunk with the snapshot. Beside
    /// them, snapshot `snap_new` stored under n1's prefix.
    async fn fleet() -> (OrchestratorState, FleetStore) {
        let mut state =
            crate::api::tests::state(crate::sandboxes::SandboxRegistry::in_memory().await);
        let fleet = FleetStore::in_memory();
        state.object_store = Some(fleet.clone());
        for id in ["n1", "n2"] {
            state
                .nodes
                .register(
                    common::NodeInfo {
                        id: id.into(),
                        address: format!("{id}:7071"),
                        ..Default::default()
                    },
                    String::new(),
                    String::new(),
                    None,
                )
                .unwrap();
            state
                .nodes
                .heartbeat(id, common::NodeStatus::default(), None);
        }
        let tpm = state
            .data_key
            .derive(Kind::Snapshot, "snap_1")
            .chunk_id(format!("blob {}", hex("77")).as_bytes());
        let manifest = serde_json::json!({
            "format": 3,
            "id": "snap_1",
            "kernel_digest": hex("66"),
            "tpm_digest": hex("77"),
            "rootfs_digest": hex("88"),
        });
        put(
            &fleet,
            "snapshots/snap_1/manifest.json",
            manifest.to_string(),
        )
        .await;
        put(
            &fleet,
            "snapshots/snap_1/memory.caibx",
            index(&[hex("aa"), hex("bb")]),
        )
        .await;
        put(&fleet, "snapshots/snap_1/vmstate", vec![1; 300]).await;
        put(
            &fleet,
            "snapshots/snap_1/command-logs.json",
            r#"["cmd_1.0.log"]"#,
        )
        .await;
        put(
            &fleet,
            "snapshots/snap_1/command-logs/cmd_1.0.log.caibx",
            index(&[hex("bb")]),
        )
        .await;
        for id in ["aa", "bb", "dd"] {
            put(&fleet, &chunk_key(&hex(id)), vec![2; 100]).await;
        }
        put(&fleet, &format!("blobs/{}", hex("66")), vec![3; 50]).await;
        put(&fleet, &format!("blobs/{tpm}"), vec![4; 40]).await;
        put(
            &fleet,
            &format!("{SHARED}images/{}.caibx", hex("88")),
            index(&[hex("cc")]),
        )
        .await;
        put(
            &fleet,
            &format!("{SHARED}{}", chunk_key(&hex("cc"))),
            vec![5; 100],
        )
        .await;
        let volume = serde_json::json!({
            "format": 2,
            "name": "data",
            "generation": 5,
            "node_id": "n1",
            "state": "held",
            "labels": {},
        });
        put(&fleet, "volumes/data/manifest.json", volume.to_string()).await;
        put(
            &fleet,
            "volumes/data/5.caibx",
            index(&[hex("aa"), hex("dd")]),
        )
        .await;
        put(&fleet, "nodes/n1/snapshots/snap_new/manifest.json", "{}").await;
        put(
            &fleet,
            &format!("nodes/n1/{}", chunk_key(&hex("ee"))),
            vec![6; 10],
        )
        .await;

        let store = state.sandboxes.store();
        store.insert_snapshot("snap_1", "n2", 1).await.unwrap();
        store
            .record_stored("snapshot", "snap_1", "", b"listed")
            .await
            .unwrap();
        store.insert_volume("data", "n1", 1).await.unwrap();
        store.insert_snapshot("snap_new", "n1", 1).await.unwrap();
        store
            .record_stored("snapshot", "snap_new", "n1", b"new")
            .await
            .unwrap();
        (state, fleet)
    }

    /// The pass moves the snapshot into its holder's prefix and the volume
    /// into its own, chunks, blobs and images included, records each there,
    /// survives a node stopping part way, copies nothing twice, and empties
    /// the root once nothing is left. State already under a node's prefix
    /// is left as it was.
    #[tokio::test]
    async fn the_pass_moves_the_old_layout_once_and_resumes_after_a_crash() {
        let (state, fleet) = fleet().await;
        let node = Node {
            fleet: Some(fleet.clone()),
            fail_at: AtomicUsize::new(3),
            ..Default::default()
        };
        assert_eq!(pass(&state, &node).await.unwrap(), 1);
        let store = state.sandboxes.store();
        assert_eq!(
            store.stored_on("snapshot", "snap_1").await.unwrap(),
            Some(String::new())
        );
        assert_eq!(
            store.stored_on("volume", "data").await.unwrap().as_deref(),
            Some("n1")
        );
        assert_eq!(
            keys(&fleet, "snapshots/").await.len(),
            5,
            "the root copy stays until its move is recorded"
        );
        assert!(keys(&fleet, "volumes/").await.is_empty());
        assert_eq!(keys(&fleet, "chunks.castr/").await.len(), 3);

        assert_eq!(pass(&state, &node).await.unwrap(), 0);
        assert_eq!(
            store
                .stored_on("snapshot", "snap_1")
                .await
                .unwrap()
                .as_deref(),
            Some("n2")
        );
        assert_eq!(
            store.stored_records("snapshot").await.unwrap(),
            [
                ("snap_1".to_string(), "n2".to_string(), b"listed".to_vec()),
                ("snap_new".to_string(), "n1".to_string(), b"new".to_vec()),
            ]
        );
        let tpm = state
            .data_key
            .derive(Kind::Snapshot, "snap_1")
            .chunk_id(format!("blob {}", hex("77")).as_bytes());
        let mut moved = vec![
            chunk_key(&hex("aa")),
            chunk_key(&hex("bb")),
            chunk_key(&hex("cc")),
            format!("blobs/{}", hex("66")),
            format!("blobs/{tpm}"),
            format!("images/{}.caibx", hex("88")),
            "snapshots/snap_1/command-logs.json".to_string(),
            "snapshots/snap_1/command-logs/cmd_1.0.log.caibx".to_string(),
            "snapshots/snap_1/manifest.json".to_string(),
            "snapshots/snap_1/memory.caibx".to_string(),
            "snapshots/snap_1/vmstate".to_string(),
        ];
        moved.sort();
        assert_eq!(
            keys(&fleet, "nodes/n2/").await,
            moved
                .iter()
                .map(|key| format!("nodes/n2/{key}"))
                .collect::<Vec<_>>()
        );
        let mut on_n1 = [
            chunk_key(&hex("aa")),
            chunk_key(&hex("dd")),
            chunk_key(&hex("ee")),
            "snapshots/snap_new/manifest.json".to_string(),
            "volumes/data/5.caibx".to_string(),
            "volumes/data/manifest.json".to_string(),
        ];
        on_n1.sort();
        assert_eq!(
            keys(&fleet, "nodes/n1/").await,
            on_n1
                .iter()
                .map(|key| format!("nodes/n1/{key}"))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            read(&fleet, "nodes/n1/snapshots/snap_new/manifest.json")
                .await
                .unwrap()
                .unwrap(),
            b"{}"
        );

        let written = node.written.lock().unwrap().clone();
        let to_n2: Vec<&str> = written
            .iter()
            .filter(|(node, _)| node == "n2")
            .map(|(_, key)| key.as_str())
            .collect();
        assert_eq!(to_n2.last(), Some(&"snapshots/snap_1/manifest.json"));
        assert_eq!(
            to_n2
                .iter()
                .filter(|key| **key == chunk_key(&hex("aa")))
                .count(),
            1,
            "what landed before the node stopped is not copied again"
        );
        let to_n1: Vec<&str> = written
            .iter()
            .filter(|(node, _)| node == "n1")
            .map(|(_, key)| key.as_str())
            .collect();
        assert_eq!(to_n1.last(), Some(&"volumes/data/manifest.json"));

        for dir in KINDS.map(root_dir).into_iter().chain(SHARED_DIRS) {
            assert!(keys(&fleet, dir).await.is_empty(), "{dir} is left");
        }
        assert_eq!(keys(&fleet, SHARED).await.len(), 2);

        assert_eq!(pass(&state, &node).await.unwrap(), 0);
        assert_eq!(node.written.lock().unwrap().len(), written.len());
    }

    /// A copy that does not match what the root holds is not recorded, and
    /// the root copy stays.
    #[tokio::test]
    async fn the_root_copy_stays_until_the_copy_is_verified() {
        let (state, fleet) = fleet().await;
        let node = Node {
            fleet: Some(fleet.clone()),
            short: Some("snapshots/snap_1/vmstate".into()),
            ..Default::default()
        };
        let err = move_one(&state, &node, Kind::Snapshot, "snap_1", "n2")
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::DataLoss);
        assert_eq!(
            state
                .sandboxes
                .store()
                .stored_on("snapshot", "snap_1")
                .await
                .unwrap(),
            Some(String::new())
        );
        assert_eq!(keys(&fleet, "snapshots/").await.len(), 5);
        assert_eq!(pending(&state).await.unwrap().len(), 2);
    }

    /// A node taking up a snapshot before the pass reaches it gets it moved
    /// into its own prefix first, and reads it there.
    #[tokio::test]
    async fn a_restore_before_the_pass_moves_the_object_to_its_node_first() {
        let (state, fleet) = fleet().await;
        let node = Node {
            fleet: Some(fleet.clone()),
            ..Default::default()
        };
        take_up(&state, &node, Kind::Snapshot, "snap_1", "n1")
            .await
            .unwrap();
        let store = state.sandboxes.store();
        assert_eq!(
            store
                .stored_on("snapshot", "snap_1")
                .await
                .unwrap()
                .as_deref(),
            Some("n1")
        );
        assert!(
            read(&fleet, "nodes/n1/snapshots/snap_1/memory.caibx")
                .await
                .unwrap()
                .is_some()
        );
        assert!(keys(&fleet, "snapshots/").await.is_empty());
        assert_eq!(
            keys(&fleet, "chunks.castr/").await.len(),
            3,
            "shared objects stay while anything is left to move"
        );

        let before = node.written.lock().unwrap().len();
        take_up(&state, &node, Kind::Snapshot, "snap_1", "n2")
            .await
            .unwrap();
        take_up(&state, &node, Kind::Snapshot, "snap_new", "n2")
            .await
            .unwrap();
        assert_eq!(node.written.lock().unwrap().len(), before);
        assert_eq!(
            pending(&state).await.unwrap(),
            [(Kind::Volume, "data".into())]
        );
    }
}
