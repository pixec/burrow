//! Templates as builds, in the store: resolving what a caller names to one
//! build, recording builds as nodes make them, listing them, and dropping
//! the ones nothing keeps.
//!
//! A build is immutable and named by its manifest's digest. A tag resolves
//! to its newest assignment whose build is ready, so a build in progress or
//! one that failed never moves it. Nodes report the builds they hold; that
//! is kept as a cache for placement and display, never as the truth about a
//! build.

#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use tonic::Status;

use burrow_common::build::{Digest, Manifest, TemplateRef};
use burrow_proto::api::v1 as api;
use burrow_proto::common::v1 as common;
use burrow_store::{BuildRow, Finished, Store, StoreError, TagRow};

use crate::OrchestratorState;

/// Assignments kept per tag, the current one among them.
pub const KEEP_ASSIGNMENTS: usize = 5;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// How long a build no tag keeps is kept, unless something uses it.
pub const UNTAGGED_RETENTION_MS: i64 = 7 * DAY_MS;
/// How long the builds of a deleted template are kept, unless something
/// uses them: long enough for a create that resolved one to reach its node.
pub const DELETED_GRACE_MS: i64 = 10 * 60 * 1000;
/// A build still building after this long lost its orchestrator or node.
const STALE_BUILD_MS: i64 = DAY_MS;
const RETENTION_INTERVAL: Duration = Duration::from_secs(10 * 60);

fn store_error(err: StoreError) -> Status {
    Status::unavailable(format!("the template store: {err}"))
}

pub fn store(state: &OrchestratorState) -> Result<&Arc<Store>, Status> {
    state.store.as_ref().ok_or_else(|| {
        Status::unavailable("templates are kept in the orchestrator's store, which is not open")
    })
}

/// The ready build `text` names: `name`, `name:tag`, `name@sha256:<hex>` or
/// `sha256:<hex>`.
pub async fn resolve(store: &Store, text: &str) -> Result<String, Status> {
    let reference = TemplateRef::parse(text).map_err(Status::invalid_argument)?;
    match &reference {
        TemplateRef::Tag { name, tag } => store
            .resolve_tag(name, tag)
            .await
            .map_err(store_error)?
            .ok_or_else(|| {
                Status::not_found(format!(
                    "no ready build of template {reference}; import one with `burrow pull` or \
                     build one"
                ))
            }),
        TemplateRef::Build { name, digest } => {
            let digest = digest.to_string();
            let build = store
                .get_build(&digest)
                .await
                .map_err(store_error)?
                .filter(|build| build.status == burrow_store::READY)
                .ok_or_else(|| Status::not_found(format!("no ready build {digest}")))?;
            if let Some(name) = name
                && &build.template != name
                && !store
                    .list_tags(Some(name))
                    .await
                    .map_err(store_error)?
                    .iter()
                    .any(|tag| tag.digest == digest)
            {
                return Err(Status::not_found(format!(
                    "{digest} is not a build of template {name}"
                )));
            }
            Ok(digest)
        }
    }
}

/// A ready build's manifest.
pub async fn manifest(store: &Store, digest: &str) -> Result<Manifest, Status> {
    let build = store
        .get_build(digest)
        .await
        .map_err(store_error)?
        .ok_or_else(|| Status::not_found(format!("no build {digest}")))?;
    serde_json::from_str(&build.manifest)
        .map_err(|err| Status::internal(format!("build {digest}'s manifest: {err}")))
}

/// Manifests read from the store, by digest. A build is immutable and named
/// by its manifest's digest, so what is read once never changes.
#[derive(Default)]
pub struct Manifests(std::sync::Mutex<std::collections::HashMap<String, Arc<Manifest>>>);

/// Manifests kept before the cache starts over.
const KEEP_MANIFESTS: usize = 256;

impl Manifests {
    /// A ready build's manifest, read from the store the first time.
    pub async fn get(&self, store: &Store, digest: &str) -> Result<Arc<Manifest>, Status> {
        if let Some(held) = self.0.lock().unwrap().get(digest) {
            return Ok(Arc::clone(held));
        }
        let read = Arc::new(manifest(store, digest).await?);
        let mut held = self.0.lock().unwrap();
        if held.len() >= KEEP_MANIFESTS {
            held.clear();
        }
        held.insert(digest.to_string(), Arc::clone(&read));
        Ok(read)
    }
}

/// The hypervisor a build runs under: the one it records, or its guest's
/// default where it names none.
pub fn hypervisor_of(manifest: &Manifest) -> String {
    match manifest.config["hypervisor"].as_str() {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => guest_os_of(manifest).default_hypervisor().to_string(),
    }
}

/// The hypervisor `digest` runs under, as its manifest says, or empty for a
/// build with none recorded.
pub async fn runs_under(store: &Store, digest: &str) -> Result<String, Status> {
    let build = store.get_build(digest).await.map_err(store_error)?;
    Ok(build
        .and_then(|build| serde_json::from_str::<Manifest>(&build.manifest).ok())
        .map(|manifest| hypervisor_of(&manifest))
        .unwrap_or_default())
}

/// Whether a build's sandboxes are shown their node's CPU rather than their
/// pool's CPU baseline (`--cpu-baseline host`); false for a build whose
/// manifest says nothing.
pub fn is_host_cpu(manifest: &Manifest) -> bool {
    manifest.config["host_cpu"].as_bool().unwrap_or(false)
}

/// Whether a build boots its own kernel, rather than the node's firmware.
pub fn boots_kernel(manifest: &Manifest) -> bool {
    !guest_os_of(manifest).profile().boots_firmware
}

fn guest_os_of(manifest: &Manifest) -> burrow_common::hypervisor::GuestOs {
    burrow_common::hypervisor::GuestOs::from_record(
        manifest.config["guest_os"].as_str().unwrap_or_default(),
    )
    .unwrap_or_default()
}

/// What a build is tagged under: `name` or `name:tag`.
pub fn target(text: &str) -> Result<(String, String), Status> {
    match TemplateRef::parse(text).map_err(Status::invalid_argument)? {
        TemplateRef::Tag { name, tag } => Ok((name, tag)),
        TemplateRef::Build { .. } => Err(Status::invalid_argument(
            "a build is published under name or name:tag, not a digest",
        )),
    }
}

/// The digest a node's report of a build claims, checked against its
/// manifest.
fn verified(done: &api::BuildDone) -> Result<String, Status> {
    let digest = Digest::parse(&done.digest)
        .ok_or_else(|| Status::data_loss(format!("{:?} is not a build digest", done.digest)))?;
    Manifest::verified(&done.manifest, &digest).map_err(Status::data_loss)?;
    Ok(digest.to_string())
}

/// One build as its node's log goes by: a row while it builds, a ready row
/// for each step it keeps, and the tag once it is ready.
pub struct Recorder {
    store: Arc<Store>,
    id: String,
    name: String,
    tag: String,
    node_id: String,
    parent: String,
    is_begun: bool,
    is_finished: bool,
    /// Where each build the node reports is published, from the node's
    /// prefix into `shared/`, before it is recorded ready.
    fleet: Option<crate::objstore::FleetStore>,
}

impl Recorder {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Starts recording. A build whose name is not known yet, a Kit set named
    /// from its digests, gets its row when it finishes.
    pub async fn begin(
        store: Arc<Store>,
        name: String,
        tag: String,
        node_id: String,
        parent: String,
        fleet: Option<crate::objstore::FleetStore>,
    ) -> Result<Self, Status> {
        let mut recorder = Self {
            store,
            id: format!("bld_{}", uuid::Uuid::new_v4().simple()),
            name,
            tag,
            node_id,
            parent,
            is_begun: false,
            is_finished: false,
            fleet,
        };
        if !recorder.name.is_empty() {
            recorder.start().await?;
        }
        Ok(recorder)
    }

    async fn start(&mut self) -> Result<(), Status> {
        self.store
            .begin_build(&BuildRow {
                id: self.id.clone(),
                template: self.name.clone(),
                parent_digest: self.parent.clone(),
                node_id: self.node_id.clone(),
                created_at_ms: burrow_common::unix_now_ms(),
                ..Default::default()
            })
            .await
            .map_err(store_error)?;
        self.is_begun = true;
        Ok(())
    }

    /// Records what `log` says about the build.
    pub async fn observe(&mut self, log: &api::BuildLog) -> Result<(), Status> {
        match &log.event {
            Some(api::build_log::Event::Layer(layer)) => {
                let digest = verified(layer)?;
                self.publish(&digest).await?;
                let template = match self.name.is_empty() {
                    true => layer.template.clone(),
                    false => self.name.clone(),
                };
                self.store
                    .put_ready_build(&BuildRow {
                        id: format!("bld_{}", uuid::Uuid::new_v4().simple()),
                        digest,
                        template,
                        manifest: layer.manifest.clone(),
                        parent_digest: layer.parent_digest.clone(),
                        node_id: self.node_id.clone(),
                        created_at_ms: burrow_common::unix_now_ms(),
                        ..Default::default()
                    })
                    .await
                    .map_err(store_error)
            }
            Some(api::build_log::Event::Done(done)) => {
                let digest = verified(done)?;
                self.publish(&digest).await?;
                if !self.is_begun {
                    self.name = done.template.clone();
                    self.parent = done.parent_digest.clone();
                    self.start().await?;
                }
                let finished = self
                    .store
                    .finish_build(
                        &self.id,
                        &digest,
                        &done.manifest,
                        std::slice::from_ref(&self.tag),
                        burrow_common::unix_now_ms(),
                    )
                    .await
                    .map_err(store_error)?;
                self.is_finished = true;
                match finished {
                    Finished::Ready | Finished::Existing => {
                        tracing::info!(
                            template = self.name,
                            tag = self.tag,
                            build = digest,
                            node_id = self.node_id,
                            "build ready"
                        );
                        Ok(())
                    }
                    Finished::NotBuilding => Err(Status::aborted(format!(
                        "build {} of {} was marked failed before it finished",
                        self.id, self.name
                    ))),
                }
            }
            _ => Ok(()),
        }
    }

    /// Copies a build the node uploaded to its own prefix into `shared/`,
    /// where every node fetches builds from.
    async fn publish(&self, digest: &str) -> Result<(), Status> {
        match &self.fleet {
            Some(fleet) => {
                fleet
                    .publish_build(&crate::objstore::node_root(&self.node_id), digest)
                    .await
            }
            None => Ok(()),
        }
    }

    /// The template and tag the build is published under, as a caller
    /// names them.
    pub fn reference(&self) -> String {
        TemplateRef::Tag {
            name: self.name.clone(),
            tag: self.tag.clone(),
        }
        .to_string()
    }

    /// Records the build failed, unless it finished.
    pub async fn fail(&mut self, why: &str) {
        if !self.is_begun || self.is_finished {
            return;
        }
        self.is_finished = true;
        if let Err(err) = self
            .store
            .fail_build(&self.id, why, burrow_common::unix_now_ms())
            .await
        {
            tracing::warn!(build = self.id, %err, "could not record a failed build");
        }
    }
}

/// The builds tags resolve to, read from the store at most every
/// [`TAGGED_FOR`].
#[derive(Default)]
pub struct Tagged(
    std::sync::Mutex<Option<(std::time::Instant, Vec<String>)>>,
    /// Nodes whose snapshots this replica has read since it started.
    std::sync::Mutex<HashSet<String>>,
);

const TAGGED_FOR: std::time::Duration = std::time::Duration::from_secs(10);

/// The builds tags resolve to now, for nodes to keep warm. The last list
/// read stands while the store cannot be read.
pub async fn tagged(state: &OrchestratorState) -> Vec<String> {
    if let Some((at, digests)) = &*state.tagged.0.lock().unwrap()
        && at.elapsed() < TAGGED_FOR
    {
        return digests.clone();
    }
    let Some(store) = &state.store else {
        return Vec::new();
    };
    let read = async {
        let live: HashSet<String> = store
            .list_templates()
            .await?
            .into_iter()
            .filter(|template| template.deleted_at_ms == 0)
            .map(|template| template.name)
            .collect();
        let builds = store.list_builds(None).await?;
        let tags = store.list_tags(None).await?;
        let ready: HashSet<&str> = builds
            .iter()
            .filter(|build| build.status == burrow_store::READY)
            .map(|build| build.digest.as_str())
            .collect();
        let mut digests: Vec<String> = current(&tags, &ready)
            .into_iter()
            .filter(|((template, _), _)| live.contains(*template))
            .map(|(_, tag)| tag.digest.clone())
            .collect();
        digests.sort();
        digests.dedup();
        Ok::<_, StoreError>(digests)
    };
    match read.await {
        Ok(digests) => {
            *state.tagged.0.lock().unwrap() = Some((std::time::Instant::now(), digests.clone()));
            digests
        }
        Err(err) => {
            tracing::warn!(%err, "could not read which builds are tagged");
            state
                .tagged
                .0
                .lock()
                .unwrap()
                .as_ref()
                .map(|(_, digests)| digests.clone())
                .unwrap_or_default()
        }
    }
}

/// Every node's last status, by node id.
fn statuses(state: &OrchestratorState) -> Vec<(String, common::NodeStatus)> {
    state.nodes.statuses()
}

/// Which build each tag resolves to: its newest assignment whose build is
/// ready, by (template, tag).
fn current<'a>(
    tags: &'a [TagRow],
    ready: &HashSet<&str>,
) -> BTreeMap<(&'a str, &'a str), &'a TagRow> {
    let mut out = BTreeMap::new();
    for tag in tags {
        if ready.contains(tag.digest.as_str()) {
            out.insert((tag.template.as_str(), tag.tag.as_str()), tag);
        }
    }
    out
}

fn info(build: &BuildRow, statuses: &[(String, common::NodeStatus)]) -> api::TemplateInfo {
    let manifest: Manifest = serde_json::from_str(&build.manifest).unwrap_or_default();
    let warm_shapes = warm_shapes(&build.digest, &build.template, statuses);
    api::TemplateInfo {
        name: build.template.clone(),
        size_bytes: manifest.rootfs.bytes,
        is_warm: warm_shapes
            .iter()
            .any(|shape| shape.state() == common::WarmState::Ready),
        is_kit: !manifest.config["kit"].is_null(),
        is_systemd: manifest.config["systemd"].as_bool().unwrap_or(false),
        is_host_cpu: is_host_cpu(&manifest),
        guest_os: match build.digest.is_empty() {
            true => String::new(),
            false => guest_os_of(&manifest).as_str().to_string(),
        },
        hypervisor: match build.digest.is_empty() {
            true => String::new(),
            false => hypervisor_of(&manifest),
        },
        warm_shapes,
        kernel: statuses
            .iter()
            .find_map(|(_, status)| status.build_kernels.get(&build.digest))
            .cloned(),
        tag: String::new(),
        digest: build.digest.clone(),
        status: build.status.clone(),
        created_at_unix_ms: build.created_at_ms,
    }
}

fn warm_shapes(
    digest: &str,
    template: &str,
    statuses: &[(String, common::NodeStatus)],
) -> Vec<common::WarmShape> {
    statuses
        .iter()
        .flat_map(|(node_id, status)| {
            status
                .warm_shapes
                .iter()
                .filter(|shape| shape.build_digest == digest)
                .map(|shape| common::WarmShape {
                    node_id: node_id.clone(),
                    template: template.to_string(),
                    ..shape.clone()
                })
        })
        .collect()
}

/// One row per tag, at the build it resolves to, and each template's newest
/// build when it is building or failed after its newest ready one.
pub async fn list(state: &OrchestratorState) -> Result<Vec<api::TemplateInfo>, Status> {
    let store = store(state)?;
    let live: HashSet<String> = store
        .list_templates()
        .await
        .map_err(store_error)?
        .into_iter()
        .filter(|template| template.deleted_at_ms == 0)
        .map(|template| template.name)
        .collect();
    let builds = store.list_builds(None).await.map_err(store_error)?;
    let tags = store.list_tags(None).await.map_err(store_error)?;
    let ready: HashSet<&str> = builds
        .iter()
        .filter(|build| build.status == burrow_store::READY)
        .map(|build| build.digest.as_str())
        .collect();
    let by_digest: std::collections::HashMap<&str, &BuildRow> = builds
        .iter()
        .filter(|build| !build.digest.is_empty())
        .map(|build| (build.digest.as_str(), build))
        .collect();
    let statuses = statuses(state);
    let mut out = Vec::new();
    for ((template, tag), assignment) in current(&tags, &ready) {
        if !live.contains(template) {
            continue;
        }
        let Some(build) = by_digest.get(assignment.digest.as_str()) else {
            continue;
        };
        out.push(api::TemplateInfo {
            name: template.to_string(),
            tag: tag.to_string(),
            ..info(build, &statuses)
        });
    }
    for template in &live {
        let newest_ready = builds
            .iter()
            .filter(|build| &build.template == template && build.status == burrow_store::READY)
            .map(|build| build.created_at_ms)
            .max()
            .unwrap_or(i64::MIN);
        if let Some(pending) = builds
            .iter()
            .filter(|build| {
                &build.template == template
                    && matches!(
                        build.status.as_str(),
                        burrow_store::BUILDING | burrow_store::FAILED
                    )
                    && build.created_at_ms > newest_ready
            })
            .max_by_key(|build| build.created_at_ms)
        {
            out.push(info(pending, &statuses));
        }
    }
    out.sort_by(|a, b| (&a.name, &a.tag).cmp(&(&b.name, &b.tag)));
    Ok(out)
}

/// One template's builds, its tag history and where each build is.
pub async fn detail(state: &OrchestratorState, name: &str) -> Result<api::TemplateDetail, Status> {
    let store = store(state)?;
    burrow_common::build::validate_name(name).map_err(Status::invalid_argument)?;
    let exists = store
        .list_templates()
        .await
        .map_err(store_error)?
        .into_iter()
        .any(|template| template.name == name && template.deleted_at_ms == 0);
    if !exists {
        return Err(Status::not_found(format!("no template {name}")));
    }
    let tags = store.list_tags(Some(name)).await.map_err(store_error)?;
    let mut builds = store.list_builds(Some(name)).await.map_err(store_error)?;
    // A tag can point at another template's build; it is listed too.
    for tag in &tags {
        if !builds.iter().any(|build| build.digest == tag.digest)
            && let Some(build) = store.get_build(&tag.digest).await.map_err(store_error)?
        {
            builds.push(build);
        }
    }
    let ready: HashSet<&str> = builds
        .iter()
        .filter(|build| build.status == burrow_store::READY)
        .map(|build| build.digest.as_str())
        .collect();
    let resolved = current(&tags, &ready);
    let holders = store.list_node_builds().await.map_err(store_error)?;
    let statuses = statuses(state);
    let builds = builds
        .iter()
        .map(|build| {
            let manifest: Manifest = serde_json::from_str(&build.manifest).unwrap_or_default();
            api::TemplateBuild {
                digest: build.digest.clone(),
                status: build.status.clone(),
                parent_digest: build.parent_digest.clone(),
                created_at_unix_ms: build.created_at_ms,
                finished_at_unix_ms: build.finished_at_ms,
                size_bytes: manifest.rootfs.bytes,
                hypervisor: match build.digest.is_empty() {
                    true => String::new(),
                    false => hypervisor_of(&manifest),
                },
                guest_os: match build.digest.is_empty() {
                    true => String::new(),
                    false => guest_os_of(&manifest).as_str().to_string(),
                },
                tags: resolved
                    .iter()
                    .filter(|(_, tag)| !build.digest.is_empty() && tag.digest == build.digest)
                    .map(|((_, tag), _)| tag.to_string())
                    .collect(),
                node_ids: holders
                    .iter()
                    .filter(|(_, digest)| !build.digest.is_empty() && digest == &build.digest)
                    .map(|(node_id, _)| node_id.clone())
                    .collect(),
                error: build.error.clone(),
                warm_shapes: warm_shapes(&build.digest, name, &statuses),
                built_on: build.node_id.clone(),
            }
        })
        .collect();
    Ok(api::TemplateDetail {
        name: name.to_string(),
        builds,
        tag_history: tags
            .into_iter()
            .map(|tag| api::TagAssignment {
                tag: tag.tag,
                digest: tag.digest,
                assigned_at_unix_ms: tag.assigned_at_ms,
            })
            .collect(),
    })
}

/// Deletes a template, or one tag of it. Its builds stay until retention
/// drops them, which it does once nothing uses them.
pub async fn delete(state: &OrchestratorState, text: &str) -> Result<(), Status> {
    let store = store(state)?;
    let (name, tag) = match text.split_once(':') {
        Some((name, tag)) => (name, Some(tag)),
        None => (text, None),
    };
    burrow_common::build::validate_name(name).map_err(Status::invalid_argument)?;
    let removed = match tag {
        Some(tag) => {
            store
                .delete_tag(name, tag, burrow_common::unix_now_ms())
                .await
                .map_err(store_error)?
                > 0
        }
        None => store
            .delete_template(name, burrow_common::unix_now_ms())
            .await
            .map_err(store_error)?,
    };
    match removed {
        true => Ok(()),
        false => Err(Status::not_found(format!("no template {text}"))),
    }
}

/// Records which builds `node_id` holds when its report changes them.
pub async fn note_builds(state: &OrchestratorState, node_id: &str, status: &common::NodeStatus) {
    let Some(store) = &state.store else {
        return;
    };
    let mut reported = status.builds.clone();
    reported.sort();
    let held = state.nodes.builds_of(node_id).map(|mut held| {
        held.sort();
        held
    });
    if held.as_ref() == Some(&reported) {
        return;
    }
    if let Err(err) = store
        .replace_node_builds(node_id, &reported, burrow_common::unix_now_ms())
        .await
    {
        tracing::warn!(node_id, %err, "could not record the builds a node holds");
    }
}

/// Records that a node's snapshots have been read, so retention knows what
/// they use.
pub fn note_inventory(state: &OrchestratorState, node_id: &str) {
    state.tagged.1.lock().unwrap().insert(node_id.to_string());
}

/// Whether every healthy node's snapshots have been read since this replica
/// started. Until then a build only a snapshot uses looks unused.
fn is_inventoried(state: &OrchestratorState) -> bool {
    let inventoried = state.tagged.1.lock().unwrap();
    state
        .nodes
        .healthy_ids()
        .iter()
        .all(|node_id| inventoried.contains(node_id))
}

/// Drops builds nothing keeps, once per interval, on the leader. The first
/// pass waits an interval, for nodes to register and report.
pub async fn retain_forever(state: Arc<OrchestratorState>) {
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + RETENTION_INTERVAL,
        RETENTION_INTERVAL,
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if !state.leader.is_leader() {
            continue;
        }
        match retain(&state, burrow_common::unix_now_ms()).await {
            Ok(dropped) if dropped.is_empty() => {}
            Ok(dropped) => tracing::info!(builds = dropped.len(), "dropped builds nothing keeps"),
            Err(err) => tracing::warn!(%err, "could not apply build retention"),
        }
        evict(&state).await;
    }
}

/// The builds snapshots use, as nodes last reported them: a snapshot's row
/// in the store names no build. A build column there would make this read
/// the store instead.
fn snapshot_builds(state: &OrchestratorState) -> impl Iterator<Item = String> {
    state
        .snapshots
        .list(None)
        .into_iter()
        .map(|snapshot| snapshot.build_digest)
}

/// Marks dropped every ready build that no tag keeps among its last
/// [`KEEP_ASSIGNMENTS`] assignments and no sandbox or snapshot uses, once it
/// has been untagged for [`UNTAGGED_RETENTION_MS`], or its template deleted
/// for [`DELETED_GRACE_MS`]. Warm snapshots keep nothing: they are evicted
/// with their build. The rows stay for the chunk collector. Does nothing
/// until every healthy node's snapshots are known. Returns what was dropped.
pub async fn retain(state: &OrchestratorState, now_ms: i64) -> Result<Vec<String>, StoreError> {
    let Some(store) = &state.store else {
        return Ok(Vec::new());
    };
    if !is_inventoried(state) {
        tracing::debug!("build retention waits for every node's snapshots");
        return Ok(Vec::new());
    }
    store
        .fail_stale_builds(now_ms - STALE_BUILD_MS, now_ms)
        .await?;
    store.prune_tags(KEEP_ASSIGNMENTS, now_ms).await?;
    let mut kept: HashSet<String> = store
        .list_tags(None)
        .await?
        .into_iter()
        .map(|tag| tag.digest)
        .collect();
    kept.extend(
        state
            .sandboxes
            .list_tagged(None)
            .into_iter()
            .map(|sandbox| sandbox.build_digest),
    );
    kept.extend(snapshot_builds(state));
    let deleted: std::collections::HashMap<String, i64> = store
        .list_templates()
        .await?
        .into_iter()
        .filter(|template| template.deleted_at_ms != 0)
        .map(|template| (template.name, template.deleted_at_ms))
        .collect();
    let dropped: Vec<String> = store
        .list_builds(None)
        .await?
        .into_iter()
        .filter(|build| {
            if build.status != burrow_store::READY
                || build.digest.is_empty()
                || kept.contains(&build.digest)
            {
                return false;
            }
            let (since, grace) = match deleted.get(&build.template) {
                Some(&deleted_at) => (deleted_at, DELETED_GRACE_MS),
                None if build.untagged_at_ms > 0 => (build.untagged_at_ms, UNTAGGED_RETENTION_MS),
                None => return false,
            };
            now_ms - since > grace
        })
        .map(|build| build.digest)
        .collect();
    store.drop_builds(&dropped, now_ms).await?;
    Ok(dropped)
}

/// Asks every node reporting a dropped build to delete it, on every pass,
/// so a node that missed one is asked again. A build brought back since is
/// left alone, and a node refuses one it still uses.
async fn evict(state: &OrchestratorState) {
    let Some(store) = &state.store else {
        return;
    };
    let dropped: HashSet<String> = match store.list_builds(None).await {
        Ok(builds) => builds
            .into_iter()
            .filter(|build| build.status == burrow_store::DROPPED)
            .map(|build| build.digest)
            .collect(),
        Err(err) => {
            tracing::warn!(%err, "could not read dropped builds");
            return;
        }
    };
    for (node_id, status) in statuses(state) {
        let held: Vec<String> = status
            .builds
            .into_iter()
            .filter(|digest| dropped.contains(digest))
            .collect();
        if held.is_empty() {
            continue;
        }
        let Some(endpoint) = state.nodes.endpoint(&node_id) else {
            continue;
        };
        let Ok(mut client) =
            crate::api::connect_node_unary(endpoint, &node_id, &state.node_keys).await
        else {
            continue;
        };
        for digest in held {
            let still_dropped = matches!(
                store.get_build(&digest).await,
                Ok(Some(build)) if build.status == burrow_store::DROPPED
            );
            if !still_dropped {
                continue;
            }
            match client
                .delete_template(api::DeleteTemplateRequest {
                    name: digest.clone(),
                })
                .await
            {
                Ok(_) => tracing::info!(node_id, build = digest, "evicted a dropped build"),
                Err(err) if err.code() == tonic::Code::NotFound => {}
                Err(err) if err.code() == tonic::Code::FailedPrecondition => {
                    tracing::debug!(node_id, build = digest, err = err.message(), "kept in use")
                }
                Err(err) => {
                    tracing::warn!(node_id, build = digest, %err, "could not evict a dropped build")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_builds_hypervisor_is_read_from_its_config() {
        let manifest = |config: serde_json::Value| Manifest {
            config,
            ..Default::default()
        };
        assert_eq!(
            hypervisor_of(&manifest(
                serde_json::json!({"hypervisor": "cloud-hypervisor"})
            )),
            "cloud-hypervisor"
        );
        assert_eq!(
            hypervisor_of(&manifest(serde_json::json!({}))),
            "firecracker"
        );
        assert_eq!(
            hypervisor_of(&manifest(serde_json::json!({"guest_os": "windows"}))),
            "cloud-hypervisor"
        );
    }

    /// Nested virtualization asks a template's kernel for KVM only where the
    /// build boots one: a Windows build boots the node's firmware.
    #[test]
    fn only_a_linux_build_boots_its_own_kernel() {
        let manifest = |config: serde_json::Value| Manifest {
            config,
            ..Default::default()
        };
        assert!(boots_kernel(&manifest(serde_json::json!({}))));
        assert!(boots_kernel(&manifest(
            serde_json::json!({"hypervisor": "cloud-hypervisor"})
        )));
        assert!(!boots_kernel(&manifest(
            serde_json::json!({"guest_os": "windows"})
        )));
    }

    /// A template is warm only once a node holds a ready snapshot of it,
    /// though every shape is listed with its node and state.
    #[test]
    fn only_a_ready_snapshot_makes_a_template_warm() {
        let build = BuildRow {
            digest: digest('a'),
            template: "app".into(),
            ..Default::default()
        };
        let shape = |state: common::WarmState| common::WarmShape {
            build_digest: digest('a'),
            state: state.into(),
            ..Default::default()
        };
        let node = |shapes: Vec<common::WarmShape>| {
            (
                "n1".to_string(),
                common::NodeStatus {
                    warm_shapes: shapes,
                    ..Default::default()
                },
            )
        };
        let unready = [
            node(vec![shape(common::WarmState::Warming)]),
            node(vec![shape(common::WarmState::Failed)]),
        ];
        let template = info(&build, &unready);
        assert!(!template.is_warm);
        assert_eq!(template.warm_shapes.len(), 2);
        assert!(
            template
                .warm_shapes
                .iter()
                .all(|shape| shape.node_id == "n1" && shape.template == "app")
        );

        let ready = [node(vec![
            shape(common::WarmState::Queued),
            shape(common::WarmState::Ready),
        ])];
        assert!(info(&build, &ready).is_warm);
    }

    const DAY: i64 = 24 * 60 * 60 * 1000;
    const NOW: i64 = 100 * DAY;

    fn digest(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    /// A replica with a store, one healthy node whose snapshots it has
    /// read, and `builds` put into the store at `created_at`.
    async fn fleet(builds: &[(char, &str)]) -> (crate::api::ApiService, Arc<Store>) {
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut api = crate::api::tests::replica(
            crate::sandboxes::SandboxRegistry::open(Arc::clone(&store))
                .await
                .unwrap(),
        );
        for (n, (c, template)) in builds.iter().enumerate() {
            store
                .put_ready_build(&BuildRow {
                    id: format!("b{n}"),
                    digest: digest(*c),
                    template: template.to_string(),
                    created_at_ms: DAY,
                    ..Default::default()
                })
                .await
                .unwrap();
        }
        Arc::get_mut(&mut api.0).unwrap().store = Some(Arc::clone(&store));
        api.0
            .nodes
            .register(
                common::NodeInfo {
                    id: "n1".into(),
                    address: "n1:1".into(),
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
        note_inventory(&api.0, "n1");
        (api, store)
    }

    /// Each rule of retention: what a tag, a sandbox or a snapshot uses is
    /// kept, a warm snapshot keeps nothing, and the grace counts from when
    /// a build lost its last tag or its template was deleted, not from when
    /// it was built.
    #[tokio::test]
    async fn retention_drops_only_what_nothing_keeps() {
        let (api, store) = fleet(&[
            ('a', "py"),
            ('b', "py"),
            ('c', "py"),
            ('d', "py"),
            ('e', "py"),
            ('f', "gone"),
            ('g', "gone"),
            ('h', "py"),
        ])
        .await;
        // Tagged long ago and still tagged.
        store
            .assign_tag("py", "latest", &digest('a'), DAY)
            .await
            .unwrap();
        // Untagged yesterday: within the week.
        store
            .assign_tag("py", "old", &digest('b'), DAY)
            .await
            .unwrap();
        store.delete_tag("py", "old", NOW - DAY).await.unwrap();
        // Never tagged, and old, but a sandbox and a snapshot use them.
        api.0
            .sandboxes
            .put(common::Sandbox {
                id: "sbx_1".into(),
                node_id: "n1".into(),
                build_digest: digest('c'),
                ..Default::default()
            })
            .await;
        api.0.snapshots.insert(
            "n1",
            common::Snapshot {
                id: "snap_1".into(),
                build_digest: digest('d'),
                ..Default::default()
            },
        );
        // Warm on a node, which keeps nothing.
        api.0.nodes.heartbeat(
            "n1",
            common::NodeStatus {
                warm_shapes: vec![common::WarmShape {
                    build_digest: digest('e'),
                    ..Default::default()
                }],
                ..Default::default()
            },
            None,
        );
        // A deleted template's builds go ten minutes after the delete, but
        // not before, however old they are.
        store
            .assign_tag("gone", "latest", &digest('f'), DAY)
            .await
            .unwrap();
        store
            .delete_template("gone", NOW - DELETED_GRACE_MS / 2)
            .await
            .unwrap();
        // Assigned five times since: out of the history, untagged now.
        store
            .assign_tag("py", "v", &digest('h'), DAY)
            .await
            .unwrap();
        for _ in 0..KEEP_ASSIGNMENTS {
            store
                .assign_tag("py", "v", &digest('a'), DAY)
                .await
                .unwrap();
        }

        let mut dropped = retain(&api.0, NOW).await.unwrap();
        dropped.sort();
        assert_eq!(dropped, vec![digest('e')]);
        assert!(
            store
                .list_tags(Some("py"))
                .await
                .unwrap()
                .iter()
                .all(|t| t.digest != digest('h'))
        );

        let later = NOW + DELETED_GRACE_MS;
        let mut dropped = retain(&api.0, later).await.unwrap();
        dropped.sort();
        assert_eq!(dropped, vec![digest('f'), digest('g')]);

        let mut dropped = retain(&api.0, NOW + 8 * DAY).await.unwrap();
        dropped.sort();
        assert_eq!(dropped, vec![digest('b'), digest('h')]);
        assert_eq!(
            store.get_build(&digest('a')).await.unwrap().unwrap().status,
            burrow_store::READY
        );
    }

    /// Until every healthy node's snapshots are known, a build only a
    /// snapshot uses would look unused, so nothing is dropped.
    #[tokio::test]
    async fn retention_waits_for_every_nodes_snapshots() {
        let (api, _store) = fleet(&[('a', "py")]).await;
        api.0
            .nodes
            .register(
                common::NodeInfo {
                    id: "n2".into(),
                    address: "n2:1".into(),
                    ..Default::default()
                },
                String::new(),
                String::new(),
                None,
            )
            .unwrap();
        api.0
            .nodes
            .heartbeat("n2", common::NodeStatus::default(), None);
        assert!(retain(&api.0, NOW).await.unwrap().is_empty());
        note_inventory(&api.0, "n2");
        assert_eq!(retain(&api.0, NOW).await.unwrap(), vec![digest('a')]);
    }

    #[tokio::test]
    async fn a_reference_resolves_to_a_ready_build() {
        let store = Store::open_in_memory().await.unwrap();
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            resolve(&store, "py").await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        store
            .put_ready_build(&BuildRow {
                id: "b1".into(),
                digest: digest.clone(),
                template: "py".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        store.assign_tag("py", "3.12", &digest, 1).await.unwrap();
        assert_eq!(resolve(&store, "py:3.12").await.unwrap(), digest);
        assert!(resolve(&store, "py").await.is_err());
        assert_eq!(
            resolve(&store, &format!("py@{digest}")).await.unwrap(),
            digest
        );
        assert_eq!(resolve(&store, &digest).await.unwrap(), digest);
        assert!(resolve(&store, &format!("other@{digest}")).await.is_err());
        assert_eq!(
            resolve(&store, "py@sha256:zz").await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
}
