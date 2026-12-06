//! Node leases and slot caps: who a node is leased to, and the slots
//! everything placed on a node holds there.
//!
//! Placement picks a node from this replica's view of leases and caps; the
//! store's slot claim checks the lease and the caps again, and takes the slot,
//! in one transaction, which is what keeps two replicas from both taking the
//! last slot or placing on a node leased away a moment ago.

use std::collections::HashMap;
use std::sync::Arc;

use tonic::{Request, Response, Status};

use burrow_proto::api::v1 as api;

use super::{ApiService, ips};

/// The longest a lessee may be: it is matched exactly, stored with every
/// sandbox and printed in errors.
const MAX_LESSEE_LEN: usize = 128;

/// How often a create waiting for a slot tries again.
const SLOT_POLL: std::time::Duration = std::time::Duration::from_secs(1);

/// The most a create waits for a slot.
pub const MAX_SLOT_WAIT_SECS: u32 = 3600;

/// Refuses a lessee that is too long or carries anything unprintable.
pub fn validate_lessee(lessee: &str) -> Result<(), Status> {
    if lessee.len() > MAX_LESSEE_LEN || lessee.chars().any(char::is_control) {
        return Err(Status::invalid_argument(format!(
            "a lessee is at most {MAX_LESSEE_LEN} bytes without control characters"
        )));
    }
    Ok(())
}

/// A slot taken on a node, freed unless kept.
pub struct SlotGuard {
    store: Arc<burrow_store::Store>,
    holder: String,
    node_id: String,
    is_kept: bool,
}

impl SlotGuard {
    pub fn taken(store: Arc<burrow_store::Store>, holder: &str, node_id: &str) -> Self {
        Self {
            store,
            holder: holder.to_string(),
            node_id: node_id.to_string(),
            is_kept: false,
        }
    }

    pub fn keep(mut self) {
        self.is_kept = true;
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if self.is_kept {
            return;
        }
        let store = Arc::clone(&self.store);
        let holder = std::mem::take(&mut self.holder);
        let node_id = std::mem::take(&mut self.node_id);
        tokio::spawn(async move {
            if let Err(err) = store.release_slot(&holder, &node_id).await {
                tracing::warn!(holder, node_id, %err, "could not free a slot");
            }
        });
    }
}

/// Why a node refused a slot.
pub enum SlotRefused {
    /// Leased to someone else, or to no one for a lessee.
    NotLeased(String),
    /// A cap is reached, with the usage that reached it.
    Full(String),
    /// The node lacks the capacity asked for with the slot.
    NoRoom(String),
    /// The row asked to be written with the slot exists.
    Exists(String),
    Store(String),
}

impl SlotRefused {
    pub fn into_status(self) -> Status {
        match self {
            SlotRefused::NotLeased(why) => Status::failed_precondition(why),
            SlotRefused::Full(usage) => {
                Status::resource_exhausted(format!("no slot free: {usage}"))
            }
            SlotRefused::NoRoom(why) => Status::resource_exhausted(why),
            SlotRefused::Exists(why) => Status::already_exists(why),
            SlotRefused::Store(err) => Status::unavailable(format!("taking a slot: {err}")),
        }
    }
}

fn who(lessee: &str) -> String {
    match lessee {
        "" => "sandboxes without a lessee".to_string(),
        lessee => format!("lessee {lessee}"),
    }
}

impl ApiService {
    /// Takes a slot for `holder` on `node_id`, under `lessee`, for something
    /// running under `hypervisor` from `template`.
    pub(super) async fn claim_slot(
        &self,
        node_id: &str,
        holder: &str,
        lessee: &str,
        hypervisor: &str,
        template: &str,
    ) -> Result<SlotGuard, SlotRefused> {
        self.claim_slot_placing(node_id, holder, lessee, hypervisor, template, None)
            .await
    }

    /// [`claim_slot`](Self::claim_slot), taking with the slot what `placing`
    /// asks for, all or nothing.
    pub(super) async fn claim_slot_placing(
        &self,
        node_id: &str,
        holder: &str,
        lessee: &str,
        hypervisor: &str,
        template: &str,
        placing: Option<&burrow_store::Placing>,
    ) -> Result<SlotGuard, SlotRefused> {
        let store = Arc::clone(self.0.sandboxes.store());
        let class = self.0.nodes.slot_class(node_id, hypervisor, template);
        let rules = self.0.nodes.rules(node_id);
        let claimed = store
            .place_on_node(
                &burrow_store::SlotClaim {
                    holder: holder.to_string(),
                    node_id: node_id.to_string(),
                    class,
                    lessee: lessee.to_string(),
                    at_ms: burrow_common::unix_now_ms(),
                },
                &rules,
                placing,
            )
            .await
            .map_err(|err| SlotRefused::Store(err.to_string()))?;
        match claimed {
            burrow_store::Claimed::Taken => Ok(SlotGuard::taken(store, holder, node_id)),
            burrow_store::Claimed::NotLeased(holder) => {
                self.0.nodes.set_lease(node_id, holder.clone());
                Err(SlotRefused::NotLeased(match holder {
                    Some(holder) if lessee.is_empty() => format!(
                        "node {node_id} is leased to {holder} and takes only that lessee's \
                         sandboxes"
                    ),
                    Some(holder) => {
                        format!("node {node_id} is leased to {holder}, not to {lessee}")
                    }
                    None if lessee.is_empty() => format!(
                        "node {node_id} requires a lease and takes only its lessee's sandboxes"
                    ),
                    None => format!("node {node_id} is not leased to {lessee}"),
                }))
            }
            burrow_store::Claimed::Full { class, used, max } => Err(SlotRefused::Full(format!(
                "node {node_id} holds {used} of {max} {}slots, and {} cannot take another \
                     there",
                match class.as_str() {
                    "" => String::new(),
                    class => format!("{class} "),
                },
                who(lessee)
            ))),
            burrow_store::Claimed::NoRoom => Err(SlotRefused::NoRoom(format!(
                "node {node_id} has no room for the sandbox"
            ))),
            burrow_store::Claimed::Exists => {
                Err(SlotRefused::Exists(format!("sandbox {holder} exists")))
            }
        }
    }

    /// [`claim_slot`](Self::claim_slot) on a node already decided, as a
    /// caller's error.
    pub(super) async fn claim_pinned(
        &self,
        node_id: &str,
        holder: &str,
        lessee: &str,
        hypervisor: &str,
        template: &str,
    ) -> Result<SlotGuard, Status> {
        self.claim_slot(node_id, holder, lessee, hypervisor, template)
            .await
            .map_err(SlotRefused::into_status)
    }

    /// [`claim_pinned`](Self::claim_pinned), trying again until `deadline`
    /// while the node is full.
    pub(super) async fn claim_pinned_until(
        &self,
        node_id: &str,
        holder: &str,
        lessee: &str,
        hypervisor: &str,
        template: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<SlotGuard, Status> {
        loop {
            match self
                .claim_slot(node_id, holder, lessee, hypervisor, template)
                .await
            {
                Err(SlotRefused::Full(_))
                    if deadline.is_some_and(|at| std::time::Instant::now() < at) =>
                {
                    tokio::time::sleep(SLOT_POLL).await
                }
                claimed => return claimed.map_err(SlotRefused::into_status),
            }
        }
    }

    /// Places `want` for `holder`, waiting until `deadline` while every node
    /// the sandbox may go on is full.
    pub(super) async fn place_until(
        &self,
        want: &crate::registry::Placement,
        holder: &str,
        excluded: std::collections::HashSet<String>,
        deadline: Option<std::time::Instant>,
        ahead: Option<&burrow_proto::common::v1::Sandbox>,
    ) -> Result<String, crate::registry::PlacementError> {
        loop {
            match self
                .place_writing(want, Some(holder), excluded.clone(), ahead)
                .await
            {
                Err(crate::registry::PlacementError::NoSlot { .. })
                    if deadline.is_some_and(|at| std::time::Instant::now() < at) =>
                {
                    tokio::time::sleep(SLOT_POLL).await
                }
                placed => return placed,
            }
        }
    }

    /// Every slot the lessee holds, for an error that says why there is no
    /// room.
    pub(super) async fn lessee_usage(&self, lessee: &str) -> String {
        let Ok(slots) = self.0.sandboxes.store().list_slots(None).await else {
            return String::new();
        };
        let mut by_node: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        for slot in slots.iter().filter(|slot| slot.lessee == lessee) {
            by_node
                .entry(slot.node_id.clone())
                .or_default()
                .push(slot.class.clone());
        }
        let mut parts = Vec::new();
        for (node_id, classes) in by_node {
            let used = usage_on(&self.0.nodes.rules(&node_id).caps, &classes);
            parts.push(format!("node {node_id}: {used}"));
        }
        match parts.is_empty() {
            true => format!("{} holds no slot", who(lessee)),
            false => format!("{} holds {}", who(lessee), parts.join("; ")),
        }
    }

    /// Refuses a vz sandbox or build without a lessee, or for a lessee with
    /// no leased Mac: every node offering vz requires a lease.
    pub(super) fn require_lessee_for(&self, hypervisor: &str, lessee: &str) -> Result<(), Status> {
        let vz = burrow_common::hypervisor::Hypervisor::Vz.as_str();
        if hypervisor != vz {
            return Ok(());
        }
        if lessee.is_empty() {
            return Err(Status::failed_precondition(
                "a macOS guest runs only on a Mac leased to its lessee; name the lessee \
                 (`--lessee`)",
            ));
        }
        if !self.0.nodes.is_leased_offering(lessee, vz) {
            return Err(Status::failed_precondition(format!(
                "lessee {lessee} holds no lease on a Mac (a node offering vz); lease one with \
                 `burrow leases grant`"
            )));
        }
        Ok(())
    }

    /// Refuses a mount of a volume of any lessee but the sandbox's own. A Kit
    /// volume, which belongs to its sandbox and has no row, is the sandbox's.
    pub(super) async fn require_volume_lessee(
        &self,
        mounts: &[burrow_proto::common::v1::VolumeMount],
        lessee: &str,
    ) -> Result<(), Status> {
        if mounts.iter().all(|mount| mount.is_tmpfs) {
            return Ok(());
        }
        let owners = self
            .0
            .sandboxes
            .store()
            .volume_lessees()
            .await
            .map_err(|err| Status::unavailable(format!("reading volumes: {err}")))?;
        for mount in mounts.iter().filter(|mount| !mount.is_tmpfs) {
            match owners.get(&mount.volume) {
                Some(owner) if owner != lessee => {
                    return Err(Status::failed_precondition(format!(
                        "volume {} belongs to {}, and {} cannot mount it",
                        mount.volume,
                        who(owner),
                        who(lessee)
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Refuses a restore of snapshot `id` for any lessee but the one whose
    /// sandbox it was taken of: a leased sandbox's snapshot never becomes
    /// another lessee's, or a sandbox's without one.
    pub(super) async fn require_snapshot_lessee(
        &self,
        id: &str,
        lessee: &str,
    ) -> Result<(), Status> {
        let owner = self
            .0
            .sandboxes
            .store()
            .snapshot_holding(id)
            .await
            .map_err(|err| Status::unavailable(format!("reading the snapshot: {err}")))?
            .map(|(_, owner)| owner)
            .unwrap_or_default();
        if owner == lessee {
            return Ok(());
        }
        Err(Status::failed_precondition(match owner.is_empty() {
            true => format!(
                "snapshot {id} was taken of a sandbox without a lessee; a sandbox from it has \
                 no lessee either"
            ),
            false => format!(
                "snapshot {id} belongs to lessee {owner}; a sandbox from it is created with that \
                 lessee"
            ),
        }))
    }

    /// The deadline a create asking to wait `secs` for a slot waits until.
    pub(super) fn slot_deadline(secs: u32) -> Result<Option<std::time::Instant>, Status> {
        if secs > MAX_SLOT_WAIT_SECS {
            return Err(Status::invalid_argument(format!(
                "wait_for_slot_secs is at most {MAX_SLOT_WAIT_SECS}"
            )));
        }
        Ok((secs > 0)
            .then(|| std::time::Instant::now() + std::time::Duration::from_secs(u64::from(secs))))
    }

    pub(super) async fn lease_node(
        &self,
        req: Request<api::LeaseNodeRequest>,
    ) -> Result<Response<api::Lease>, Status> {
        let actor = self.operator_identity(&req, "leasing a node")?;
        let req = req.into_inner();
        if req.node_id.is_empty() || req.lessee.is_empty() {
            return Err(Status::invalid_argument("node_id and lessee are required"));
        }
        validate_lessee(&req.lessee)?;
        if !self.0.nodes.knows(&req.node_id) {
            return Err(Status::not_found(format!("no node {}", req.node_id)));
        }
        let now = burrow_common::unix_now_ms();
        let min_release_at = now.saturating_add(
            i64::try_from(req.min_duration_secs.saturating_mul(1000)).unwrap_or(i64::MAX),
        );
        let granted = self
            .0
            .sandboxes
            .store()
            .grant_lease(&req.node_id, &req.lessee, now, min_release_at, &actor)
            .await
            .map_err(|err| Status::unavailable(format!("recording the lease: {err}")))?;
        match granted {
            burrow_store::Granted::Granted => {}
            burrow_store::Granted::Leased(holder) => {
                return Err(Status::failed_precondition(format!(
                    "node {} is leased to {holder} already",
                    req.node_id
                )));
            }
            burrow_store::Granted::Occupied(count) => {
                return Err(Status::failed_precondition(format!(
                    "node {} holds {count} sandbox(es), build(s) or snapshot(s); a node is \
                     leased only while it holds nothing of anyone else's",
                    req.node_id
                )));
            }
        }
        self.0
            .nodes
            .set_lease(&req.node_id, Some(req.lessee.clone()));
        tracing::info!(
            node_id = req.node_id,
            lessee = req.lessee,
            min_release_at,
            actor,
            "node leased"
        );
        Ok(Response::new(api::Lease {
            slots: self.lease_slots(&req.node_id, &req.lessee).await,
            node_id: req.node_id,
            lessee: req.lessee,
            started_at_unix_ms: now,
            min_release_at_unix_ms: min_release_at,
        }))
    }

    pub(super) async fn release_node(
        &self,
        req: Request<api::ReleaseNodeRequest>,
    ) -> Result<Response<api::ReleaseNodeResponse>, Status> {
        let actor = self.operator_identity(&req, "releasing a node")?;
        let req = req.into_inner();
        if req.node_id.is_empty() || req.lessee.is_empty() {
            return Err(Status::invalid_argument("node_id and lessee are required"));
        }
        let released = self
            .0
            .sandboxes
            .store()
            .release_lease(
                &req.node_id,
                &req.lessee,
                burrow_common::unix_now_ms(),
                &actor,
            )
            .await
            .map_err(|err| Status::unavailable(format!("releasing the lease: {err}")))?;
        match released {
            burrow_store::Released::Released => {
                self.0.nodes.set_lease(&req.node_id, None);
                tracing::info!(
                    node_id = req.node_id,
                    lessee = req.lessee,
                    actor,
                    "lease released"
                );
                Ok(Response::new(api::ReleaseNodeResponse {}))
            }
            burrow_store::Released::NotLeased => Err(Status::not_found(format!(
                "node {} is not leased to {}",
                req.node_id, req.lessee
            ))),
            burrow_store::Released::Refused(why) => Err(Status::failed_precondition(format!(
                "node {} stays leased to {}: {why}",
                req.node_id, req.lessee
            ))),
        }
    }

    pub(super) async fn list_leases(
        &self,
        req: Request<api::ListLeasesRequest>,
    ) -> Result<Response<api::ListLeasesResponse>, Status> {
        let req = req.into_inner();
        let rows = self
            .0
            .sandboxes
            .store()
            .active_leases()
            .await
            .map_err(|err| Status::unavailable(format!("reading leases: {err}")))?;
        let slots = self
            .0
            .sandboxes
            .store()
            .list_slots(None)
            .await
            .map_err(|err| Status::unavailable(format!("reading slots: {err}")))?;
        let mut leases = Vec::new();
        for row in rows {
            if (!req.lessee.is_empty() && row.lessee != req.lessee)
                || (!req.node_id.is_empty() && row.node_id != req.node_id)
            {
                continue;
            }
            let held: Vec<String> = slots
                .iter()
                .filter(|slot| slot.node_id == row.node_id && slot.lessee == row.lessee)
                .map(|slot| slot.class.clone())
                .collect();
            leases.push(api::Lease {
                slots: slot_usage(&self.0.nodes.rules(&row.node_id).caps, &held),
                node_id: row.node_id,
                lessee: row.lessee,
                started_at_unix_ms: row.started_at_ms,
                min_release_at_unix_ms: row.min_release_at_ms,
            });
        }
        Ok(Response::new(api::ListLeasesResponse { leases }))
    }

    pub(super) async fn list_lease_events(
        &self,
        req: Request<api::ListLeaseEventsRequest>,
    ) -> Result<Response<api::ListLeaseEventsResponse>, Status> {
        let req = req.into_inner();
        let rows = self
            .0
            .sandboxes
            .store()
            .list_lease_events(&burrow_store::LeaseEventFilter {
                node_id: req.node_id,
                lessee: req.lessee,
                from_ms: req.from_unix_ms,
                to_ms: req.to_unix_ms,
                limit: req.limit,
            })
            .await
            .map_err(|err| Status::unavailable(format!("reading lease events: {err}")))?;
        let events = rows
            .into_iter()
            .map(|row| api::LeaseEvent {
                id: row.id as u64,
                at_unix_ms: row.at_ms,
                kind: match row.kind.as_str() {
                    burrow_store::GRANTED => api::LeaseEventKind::Granted,
                    burrow_store::RELEASED => api::LeaseEventKind::Released,
                    burrow_store::RELEASE_REFUSED => api::LeaseEventKind::ReleaseRefused,
                    _ => api::LeaseEventKind::Unspecified,
                } as i32,
                node_id: row.node_id,
                lessee: row.lessee,
                reason: row.reason,
                actor: row.actor,
            })
            .collect();
        Ok(Response::new(api::ListLeaseEventsResponse { events }))
    }

    async fn lease_slots(&self, node_id: &str, lessee: &str) -> Vec<api::SlotUsage> {
        let held: Vec<String> = self
            .0
            .sandboxes
            .store()
            .list_slots(Some(node_id))
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|slot| slot.lessee == lessee)
            .map(|slot| slot.class)
            .collect();
        slot_usage(&self.0.nodes.rules(node_id).caps, &held)
    }

    /// The caller's identity, a digest of its token, when it is an operator.
    fn operator_identity<T>(&self, req: &Request<T>, what: &str) -> Result<String, Status> {
        let caller = ips::caller(req.metadata(), &self.0.ips);
        if !caller.is_operator {
            return Err(Status::permission_denied(format!(
                "{what} is for operators; this credential is not an operator's"
            )));
        }
        Ok(caller.owner)
    }
}

/// Slots in use against each cap, from the classes of the slots held.
pub fn slot_usage(caps: &[(String, u32)], held: &[String]) -> Vec<api::SlotUsage> {
    caps.iter()
        .map(|(class, max)| api::SlotUsage {
            class: class.clone(),
            used: held
                .iter()
                .filter(|held| class.is_empty() || *held == class)
                .count() as u32,
            max: *max,
        })
        .collect()
}

fn usage_on(caps: &[(String, u32)], held: &[String]) -> String {
    let usage = slot_usage(caps, held);
    if usage.is_empty() {
        return format!("{} slot(s), uncapped", held.len());
    }
    usage
        .iter()
        .map(|slot| match slot.class.as_str() {
            "" => format!("{} of {} slots", slot.used, slot.max),
            class => format!("{} of {} {class} slots", slot.used, slot.max),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Each node's lease from the store's rows.
pub fn lease_map(rows: Vec<burrow_store::LeaseRow>) -> HashMap<String, String> {
    rows.into_iter()
        .map(|row| (row.node_id, row.lessee))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll};

    use burrow_proto::api::v1::burrow_server::Burrow as _;
    use burrow_proto::common::v1 as common;
    use burrow_proto::node::v1 as nodepb;
    use tonic::codegen::{BoxFuture, Service, http};

    use super::*;

    /// A node that builds whatever it is asked to, carrying the lessee it
    /// was given, as a node does.
    #[derive(Clone)]
    struct Node {
        id: String,
    }

    impl tonic::server::NamedService for Node {
        const NAME: &'static str = "burrow.node.v1.NodeService";
    }

    impl Service<http::Request<tonic::body::Body>> for Node {
        type Response = http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
            let node = self.clone();
            Box::pin(async move {
                let path = req.uri().path().to_string();
                Ok(match path.rsplit('/').next() {
                    Some("AdoptSandbox") => {
                        tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                            .unary(Adopt(node), req)
                            .await
                    }
                    Some("ReleaseSandbox") => {
                        tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                            .unary(Release, req)
                            .await
                    }
                    Some("BuildTemplate") => {
                        Status::unavailable(format!("built on {}", node.id)).into_http()
                    }
                    _ => {
                        tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                            .unary(node, req)
                            .await
                    }
                })
            })
        }
    }

    /// Takes up whatever it is handed, running.
    struct Adopt(Node);

    impl tonic::server::UnaryService<nodepb::NodeAdoptRequest> for Adopt {
        type Response = common::Sandbox;
        type Future = BoxFuture<Response<common::Sandbox>, Status>;

        fn call(&mut self, req: Request<nodepb::NodeAdoptRequest>) -> Self::Future {
            let node = self.0.id.clone();
            Box::pin(async move {
                let record = req.into_inner().record.unwrap_or_default();
                Ok(Response::new(common::Sandbox {
                    node_id: node,
                    state: common::SandboxState::Running as i32,
                    ..record
                }))
            })
        }
    }

    /// Lets go of whatever it is asked to, suspended in the object store.
    struct Release;

    impl tonic::server::UnaryService<nodepb::NodeSandboxRef> for Release {
        type Response = common::Sandbox;
        type Future = BoxFuture<Response<common::Sandbox>, Status>;

        fn call(&mut self, req: Request<nodepb::NodeSandboxRef>) -> Self::Future {
            Box::pin(async move {
                Ok(Response::new(common::Sandbox {
                    id: req.into_inner().sandbox_id,
                    state: common::SandboxState::Suspended as i32,
                    is_durable: true,
                    hypervisor: "firecracker".into(),
                    lessee: "acme".into(),
                    ..Default::default()
                }))
            })
        }
    }

    impl tonic::server::UnaryService<nodepb::NodeCreateRequest> for Node {
        type Response = common::Sandbox;
        type Future = BoxFuture<Response<common::Sandbox>, Status>;

        fn call(&mut self, req: Request<nodepb::NodeCreateRequest>) -> Self::Future {
            let node = self.id.clone();
            Box::pin(async move {
                let req = req.into_inner();
                Ok(Response::new(common::Sandbox {
                    id: req.sandbox_id,
                    node_id: node,
                    template: req.template,
                    state: common::SandboxState::Running as i32,
                    lessee: req.lessee,
                    hypervisor: "firecracker".into(),
                    is_memory_discarded: !req.memory_unrestorable.is_empty(),
                    memory_discarded_reason: req.memory_unrestorable,
                    ..Default::default()
                }))
            })
        }
    }

    const LINUX: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const MACOS: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    /// A fleet of nodes, each offering the hypervisors beside it, with a
    /// Linux template `linux` and a macOS one `macos`.
    async fn fleet(nodes: &[(&str, &[&str], common::NodeInfo)]) -> ApiService {
        let store = Arc::new(burrow_store::Store::open_in_memory().await.unwrap());
        let mut api = super::super::tests::replica(
            crate::sandboxes::SandboxRegistry::open(Arc::clone(&store))
                .await
                .unwrap(),
        );
        for (name, digest, hypervisor) in [("linux", LINUX, "firecracker"), ("macos", MACOS, "vz")]
        {
            let manifest = serde_json::json!({
                "version": 1,
                "rootfs": {"file": "rootfs.ext4", "digest": digest, "bytes": 1},
                "config": {"hypervisor": hypervisor},
            });
            store
                .put_ready_build(&burrow_store::BuildRow {
                    id: name.into(),
                    digest: digest.into(),
                    template: name.into(),
                    manifest: manifest.to_string(),
                    ..Default::default()
                })
                .await
                .unwrap();
            store.assign_tag(name, "latest", digest, 1).await.unwrap();
        }
        Arc::get_mut(&mut api.0).unwrap().store = Some(Arc::clone(&store));
        for (id, hypervisors, extra) in nodes {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(Node { id: id.to_string() })
                    .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
            );
            let info = common::NodeInfo {
                id: id.to_string(),
                address: addr.to_string(),
                hypervisors: hypervisors.iter().map(|h| h.to_string()).collect(),
                ..extra.clone()
            };
            let status = common::NodeStatus {
                builds: vec![LINUX.into(), MACOS.into()],
                build_hypervisors: [
                    (LINUX.to_string(), "firecracker".to_string()),
                    (MACOS.to_string(), "vz".to_string()),
                ]
                .into(),
                free_mem_mib: 1 << 20,
                ..Default::default()
            };
            let row = crate::cluster::node_row(&info, &status, "", "");
            store.register_node(&row, None, 64).await.unwrap();
            api.0
                .nodes
                .register(info, String::new(), String::new(), None)
                .unwrap();
            api.0.nodes.heartbeat(id, status, None);
        }
        api
    }

    fn create(template: &str, lessee: &str) -> Request<api::CreateSandboxRequest> {
        Request::new(api::CreateSandboxRequest {
            template: template.into(),
            lessee: lessee.into(),
            ..Default::default()
        })
    }

    async fn lease(api: &ApiService, node: &str, lessee: &str) {
        api.lease_node(Request::new(api::LeaseNodeRequest {
            node_id: node.into(),
            lessee: lessee.into(),
            min_duration_secs: 0,
        }))
        .await
        .unwrap();
    }

    fn plain() -> common::NodeInfo {
        common::NodeInfo::default()
    }

    /// A lessee's sandbox goes only on its leased node, one without a lessee
    /// never does, and neither falls back to the other's nodes.
    #[tokio::test]
    async fn leased_nodes_are_exclusive_both_ways() {
        let api = fleet(&[
            ("shared", &["firecracker"], plain()),
            ("acme-1", &["firecracker"], plain()),
        ])
        .await;
        lease(&api, "acme-1", "acme").await;
        for _ in 0..3 {
            let leased = api.create_sandbox(create("linux", "acme")).await.unwrap();
            assert_eq!(leased.get_ref().node_id, "acme-1");
            assert_eq!(leased.get_ref().lessee, "acme");
            let shared = api.create_sandbox(create("linux", "")).await.unwrap();
            assert_eq!(shared.get_ref().node_id, "shared");
        }
        let refused = api
            .create_sandbox(create("linux", "globex"))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("globex"),
            "{}",
            refused.message()
        );

        let listed = api
            .list_sandboxes(Request::new(api::ListSandboxesRequest {
                lessee: "acme".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
            .sandboxes;
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().all(|s| s.lessee == "acme"));
    }

    /// A node requiring a lease takes nothing until it is leased, and then
    /// only its lessee's sandboxes.
    #[tokio::test]
    async fn a_node_requiring_a_lease_takes_only_its_lessee() {
        let required = common::NodeInfo {
            is_lease_required: true,
            ..Default::default()
        };
        let api = fleet(&[("dedicated", &["firecracker"], required)]).await;
        let refused = api.create_sandbox(create("linux", "")).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        lease(&api, "dedicated", "acme").await;
        assert_eq!(
            api.create_sandbox(create("linux", "acme"))
                .await
                .unwrap()
                .get_ref()
                .node_id,
            "dedicated"
        );
        assert!(api.create_sandbox(create("linux", "")).await.is_err());
    }

    /// A macOS create needs a lessee, and a lessee needs a leased Mac. A Mac
    /// requires a lease and caps vz at two whatever it reports.
    #[tokio::test]
    async fn a_macos_sandbox_needs_a_lessee_with_a_leased_mac() {
        let api = fleet(&[
            ("linux", &["firecracker"], plain()),
            ("mac", &["vz"], plain()),
        ])
        .await;
        let refused = api.create_sandbox(create("macos", "")).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("--lessee"),
            "{}",
            refused.message()
        );
        lease(&api, "linux", "acme").await;
        let refused = api
            .create_sandbox(create("macos", "acme"))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(refused.message().contains("Mac"), "{}", refused.message());

        lease(&api, "mac", "globex").await;
        for _ in 0..2 {
            assert_eq!(
                api.create_sandbox(create("macos", "globex"))
                    .await
                    .unwrap()
                    .get_ref()
                    .node_id,
                "mac"
            );
        }
        let full = api
            .create_sandbox(create("macos", "globex"))
            .await
            .unwrap_err();
        assert_eq!(full.code(), tonic::Code::ResourceExhausted);
        assert!(full.message().contains("2 of 2 vz"), "{}", full.message());
        assert!(full.message().contains("globex"), "{}", full.message());

        let leases = api
            .list_leases(Request::new(api::ListLeasesRequest {
                lessee: "globex".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
            .leases;
        assert_eq!(leases.len(), 1);
        assert_eq!(
            leases[0].slots,
            [api::SlotUsage {
                class: "vz".into(),
                used: 2,
                max: 2
            }]
        );
    }

    /// A create told to wait for a slot takes the first one that frees.
    #[tokio::test]
    async fn a_create_waits_for_a_slot_when_asked() {
        let capped = common::NodeInfo {
            max_sandboxes: 1,
            ..Default::default()
        };
        let api = fleet(&[("small", &["firecracker"], capped)]).await;
        let first = api
            .create_sandbox(create("linux", ""))
            .await
            .unwrap()
            .into_inner();
        let full = api.create_sandbox(create("linux", "")).await.unwrap_err();
        assert_eq!(full.code(), tonic::Code::ResourceExhausted);
        assert!(full.message().contains("1 of 1"), "{}", full.message());

        let store = Arc::clone(api.0.sandboxes.store());
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            store.release_slots(&first.id).await.unwrap();
        });
        let waited = api
            .create_sandbox(Request::new(api::CreateSandboxRequest {
                template: "linux".into(),
                wait_for_slot_secs: 10,
                ..Default::default()
            }))
            .await
            .unwrap();
        assert_eq!(waited.get_ref().node_id, "small");
    }

    /// A build holds a slot for as long as it runs, so a Mac running two
    /// builds has no room for a sandbox, and a macOS build needs a lessee.
    #[tokio::test]
    async fn builds_hold_slots_and_a_macos_build_needs_a_lessee() {
        let api = fleet(&[("mac", &["vz"], plain())]).await;
        let refused = api
            .build_template(Request::new(api::BuildTemplateRequest {
                name: "macos-dev".into(),
                from: "macos".into(),
                ..Default::default()
            }))
            .await
            .err()
            .unwrap();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("--lessee"),
            "{}",
            refused.message()
        );

        lease(&api, "mac", "acme").await;
        let rules = api.0.nodes.rules("mac");
        for build in ["build:a", "build:b"] {
            assert_eq!(
                api.0
                    .sandboxes
                    .store()
                    .claim_slot(
                        &burrow_store::SlotClaim {
                            holder: build.into(),
                            node_id: "mac".into(),
                            class: "vz".into(),
                            lessee: "acme".into(),
                            at_ms: 1,
                        },
                        &rules,
                    )
                    .await
                    .unwrap(),
                burrow_store::Claimed::Taken
            );
        }
        let full = api
            .create_sandbox(create("macos", "acme"))
            .await
            .unwrap_err();
        assert_eq!(full.code(), tonic::Code::ResourceExhausted);
    }

    fn labelled(pairs: &[(&str, &str)]) -> common::NodeInfo {
        common::NodeInfo {
            labels: pairs
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    /// Runs a build of `linux` and says which node took it: the fake node
    /// refuses every build, naming itself.
    async fn build_on(
        api: &ApiService,
        lessee: &str,
        labels: &[(&str, &str)],
    ) -> Result<String, Status> {
        let err = api
            .build_template(Request::new(api::BuildTemplateRequest {
                name: "app".into(),
                from: "linux".into(),
                lessee: lessee.into(),
                node_labels: labels
                    .iter()
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .collect(),
                ..Default::default()
            }))
            .await
            .err()
            .unwrap();
        match err.message().strip_prefix("built on ") {
            Some(node) => Ok(node.to_string()),
            None => Err(err),
        }
    }

    /// A labelled build runs only on a node carrying every label, and one
    /// without labels may run on any node, labelled or not.
    #[tokio::test]
    async fn a_build_runs_only_on_a_node_carrying_its_labels() {
        let api = fleet(&[
            ("app", &["firecracker"], plain()),
            ("builder", &["firecracker"], labelled(&[("role", "build")])),
        ])
        .await;
        for _ in 0..4 {
            assert_eq!(
                build_on(&api, "", &[("role", "build")]).await.unwrap(),
                "builder"
            );
        }
        let refused = build_on(&api, "", &[("role", "build"), ("gpu", "yes")])
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("gpu=yes"),
            "{}",
            refused.message()
        );

        let only_labelled =
            fleet(&[("builder", &["firecracker"], labelled(&[("role", "build")]))]).await;
        assert_eq!(build_on(&only_labelled, "", &[]).await.unwrap(), "builder");
    }

    /// Labels narrow the nodes a build's lease allows rather than widening
    /// them: a lessee's labelled build runs on its own labelled node only.
    #[tokio::test]
    async fn a_builds_labels_combine_with_its_lessee() {
        let api = fleet(&[
            ("acme-app", &["firecracker"], plain()),
            (
                "acme-builder",
                &["firecracker"],
                labelled(&[("role", "build")]),
            ),
            ("builder", &["firecracker"], labelled(&[("role", "build")])),
        ])
        .await;
        lease(&api, "acme-app", "acme").await;
        lease(&api, "acme-builder", "acme").await;
        assert_eq!(
            build_on(&api, "acme", &[("role", "build")]).await.unwrap(),
            "acme-builder"
        );
        assert_eq!(
            build_on(&api, "", &[("role", "build")]).await.unwrap(),
            "builder"
        );
        let refused = build_on(&api, "acme", &[("role", "gpu")])
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    }

    /// A disk import runs on the node holding the disk, so labels it does
    /// not carry are refused rather than ignored.
    #[tokio::test]
    async fn a_disk_import_is_refused_on_a_node_without_its_labels() {
        let api = fleet(&[("win", &["cloud-hypervisor"], plain())]).await;
        let refused = api
            .build_template(Request::new(api::BuildTemplateRequest {
                name: "windows".into(),
                from_disk: "win.raw".into(),
                node_id: "win".into(),
                hypervisor: "cloud-hypervisor".into(),
                node_labels: [("role".to_string(), "build".to_string())].into(),
                ..Default::default()
            }))
            .await
            .err()
            .unwrap();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("role=build"),
            "{}",
            refused.message()
        );
    }

    /// Warm builds a node runs on its own hold slots it reports, which the
    /// orchestrator counts with what it placed.
    #[tokio::test]
    async fn warm_builds_a_node_reports_count_against_its_cap() {
        let capped = common::NodeInfo {
            max_sandboxes_by_hypervisor: [("firecracker".to_string(), 1)].into(),
            ..Default::default()
        };
        let api = fleet(&[("n1", &["firecracker"], capped)]).await;
        let mut status = common::NodeStatus {
            builds: vec![LINUX.into()],
            free_mem_mib: 1 << 20,
            unrecorded_slots: [("firecracker".to_string(), 1)].into(),
            ..Default::default()
        };
        api.0.nodes.heartbeat("n1", status.clone(), None);
        let full = api.create_sandbox(create("linux", "")).await.unwrap_err();
        assert_eq!(full.code(), tonic::Code::ResourceExhausted);
        status.unrecorded_slots.clear();
        api.0.nodes.heartbeat("n1", status, None);
        assert!(api.create_sandbox(create("linux", "")).await.is_ok());
    }

    /// A lease is granted only on a node holding nothing of anyone's, and
    /// released only once its lessee has nothing left there; both, and the
    /// refusal, are recorded with the operator who asked.
    #[tokio::test]
    async fn a_lease_is_granted_and_released_only_when_the_node_is_clear() {
        let api = fleet(&[("n1", &["firecracker"], plain())]).await;
        let held = api.create_sandbox(create("linux", "")).await.unwrap();
        let refused = api
            .lease_node(Request::new(api::LeaseNodeRequest {
                node_id: "n1".into(),
                lessee: "acme".into(),
                min_duration_secs: 0,
            }))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        api.0.sandboxes.remove(&held.get_ref().id).await.unwrap();
        lease(&api, "n1", "acme").await;
        let sandbox = api.create_sandbox(create("linux", "acme")).await.unwrap();

        let release = || {
            Request::new(api::ReleaseNodeRequest {
                node_id: "n1".into(),
                lessee: "acme".into(),
            })
        };
        let refused = api.release_node(release()).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("sandbox"),
            "{}",
            refused.message()
        );
        api.drain_node(Request::new(api::DrainNodeRequest {
            node_id: "n1".into(),
            is_draining: true,
            ..Default::default()
        }))
        .await
        .ok();
        assert_eq!(api.0.nodes.lease("n1").as_deref(), Some("acme"));
        api.0.sandboxes.remove(&sandbox.get_ref().id).await.unwrap();
        api.release_node(release()).await.unwrap();
        assert!(api.0.nodes.lease("n1").is_none());

        let events = api
            .list_lease_events(Request::new(api::ListLeaseEventsRequest::default()))
            .await
            .unwrap()
            .into_inner()
            .events;
        let kinds: Vec<_> = events.iter().map(|e| e.kind()).collect();
        assert_eq!(
            kinds,
            [
                api::LeaseEventKind::Released,
                api::LeaseEventKind::ReleaseRefused,
                api::LeaseEventKind::Granted
            ]
        );
        assert!(events[1].reason.contains("sandbox"));
        assert_eq!(events[0].actor, "anonymous");
    }

    /// Only an operator leases or releases a node.
    #[tokio::test]
    async fn leasing_is_for_operators() {
        let mut api = fleet(&[("n1", &["firecracker"], plain())]).await;
        Arc::get_mut(&mut api.0).unwrap().ips.operator_tokens = vec!["op-token".into()];
        let mut asked = Request::new(api::LeaseNodeRequest {
            node_id: "n1".into(),
            lessee: "acme".into(),
            min_duration_secs: 86_400,
        });
        asked
            .metadata_mut()
            .insert("authorization", "Bearer tenant".parse().unwrap());
        let refused = api.lease_node(asked).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);
        let mut asked = Request::new(api::LeaseNodeRequest {
            node_id: "n1".into(),
            lessee: "acme".into(),
            min_duration_secs: 86_400,
        });
        asked
            .metadata_mut()
            .insert("authorization", "Bearer op-token".parse().unwrap());
        let lease = api.lease_node(asked).await.unwrap().into_inner();
        assert!(lease.min_release_at_unix_ms >= lease.started_at_unix_ms + 86_400_000);
        let mut release = Request::new(api::ReleaseNodeRequest {
            node_id: "n1".into(),
            lessee: "acme".into(),
        });
        release
            .metadata_mut()
            .insert("authorization", "Bearer op-token".parse().unwrap());
        let early = api.release_node(release).await.unwrap_err();
        assert_eq!(early.code(), tonic::Code::FailedPrecondition);
        assert!(
            early.message().contains("until at least"),
            "{}",
            early.message()
        );
    }

    async fn snapshot_of(api: &ApiService, id: &str, node: &str, lessee: &str, hypervisor: &str) {
        api.0
            .sandboxes
            .store()
            .insert_snapshot_of(id, node, lessee, 1)
            .await
            .unwrap();
        api.0.snapshots.insert(
            node,
            common::Snapshot {
                id: id.into(),
                hypervisor: hypervisor.into(),
                build_digest: LINUX.into(),
                is_durable: true,
                ..Default::default()
            },
        );
    }

    fn restore(snapshot: &str, lessee: &str) -> Request<api::CreateSandboxRequest> {
        Request::new(api::CreateSandboxRequest {
            snapshot: snapshot.into(),
            lessee: lessee.into(),
            policy: Some(Default::default()),
            ..Default::default()
        })
    }

    /// A leased sandbox's snapshot restores only for its own lessee, on a
    /// node leased to that lessee; never for another lessee or none.
    #[tokio::test]
    async fn a_leased_snapshot_restores_only_for_its_lessee() {
        let api = fleet(&[
            ("acme-1", &["firecracker"], plain()),
            ("acme-2", &["firecracker"], plain()),
            ("globex-1", &["firecracker"], plain()),
            ("shared", &["firecracker"], plain()),
        ])
        .await;
        lease(&api, "acme-1", "acme").await;
        snapshot_of(&api, "snap_acme", "acme-1", "acme", "firecracker").await;
        lease(&api, "acme-2", "acme").await;
        lease(&api, "globex-1", "globex").await;

        for (lessee, code) in [
            ("globex", tonic::Code::FailedPrecondition),
            ("", tonic::Code::FailedPrecondition),
        ] {
            let refused = api
                .create_sandbox(restore("snap_acme", lessee))
                .await
                .unwrap_err();
            assert_eq!(refused.code(), code, "{lessee}: {}", refused.message());
            assert!(refused.message().contains("acme"), "{}", refused.message());
        }
        let restored = api
            .create_sandbox(restore("snap_acme", "acme"))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(restored.node_id, "acme-1");
        assert_eq!(restored.lessee, "acme");

        // Its node gone, the durable copy goes to another node of the same
        // lessee, and nowhere else.
        api.0
            .nodes
            .age("acme-1", std::time::Duration::from_secs(120));
        for _ in 0..3 {
            let moved = api
                .create_sandbox(restore("snap_acme", "acme"))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(moved.node_id, "acme-2");
        }
        snapshot_of(&api, "snap_shared", "shared", "", "firecracker").await;
        assert!(
            api.create_sandbox(restore("snap_shared", "acme"))
                .await
                .is_err()
        );
    }

    /// A macOS snapshot restores only on the Mac that took it, even within
    /// its lessee: the framework's saved state is bound to that Mac.
    #[tokio::test]
    async fn a_macos_snapshot_stays_on_its_mac() {
        let api = fleet(&[("mac-1", &["vz"], plain()), ("mac-2", &["vz"], plain())]).await;
        lease(&api, "mac-1", "acme").await;
        lease(&api, "mac-2", "acme").await;
        snapshot_of(&api, "snap_mac", "mac-1", "acme", "vz").await;
        api.0
            .nodes
            .age("mac-1", std::time::Duration::from_secs(120));
        let refused = api
            .create_sandbox(restore("snap_mac", "acme"))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("Mac that took it"),
            "{}",
            refused.message()
        );
    }

    /// A leased sandbox moved or taken up again goes only to a node of its
    /// own lessee running its hypervisor; with none, it stays where it is.
    #[tokio::test]
    async fn a_leased_sandbox_moves_only_within_its_lessee_and_platform() {
        let api = fleet(&[
            ("acme-fc", &["firecracker"], plain()),
            ("acme-ch", &["cloud-hypervisor"], plain()),
            ("globex-fc", &["firecracker"], plain()),
            ("shared-fc", &["firecracker"], plain()),
        ])
        .await;
        lease(&api, "acme-fc", "acme").await;
        lease(&api, "acme-ch", "acme").await;
        lease(&api, "globex-fc", "globex").await;
        let sandbox = common::Sandbox {
            id: "sbx_a".into(),
            hypervisor: "firecracker".into(),
            lessee: "acme".into(),
            ..Default::default()
        };
        let want = api.adoption_placement(&sandbox, HashMap::new());
        assert_eq!(api.0.nodes.place_for(&want).unwrap(), "acme-fc");
        let mut excluded = std::collections::HashSet::new();
        excluded.insert("acme-fc".to_string());
        let nowhere = api.0.nodes.place_excluding(&want, &excluded).unwrap_err();
        assert!(matches!(
            nowhere,
            crate::registry::PlacementError::NoNodeWithHypervisor(_)
        ));
        let named = api
            .claim_pinned("globex-fc", "sbx_a", "acme", "firecracker", "")
            .await
            .err()
            .unwrap();
        assert_eq!(named.code(), tonic::Code::FailedPrecondition);
        assert!(
            api.claim_pinned("shared-fc", "sbx_a", "acme", "firecracker", "")
                .await
                .is_err()
        );
        assert!(
            api.claim_pinned("acme-fc", "sbx_a", "acme", "firecracker", "")
                .await
                .is_ok()
        );
    }

    async fn volume_of(api: &ApiService, name: &str, node: &str, lessee: &str) {
        api.0
            .sandboxes
            .store()
            .insert_volume_of(name, node, lessee, 1)
            .await
            .unwrap();
        api.0.volumes.insert(
            node,
            common::Volume {
                name: name.into(),
                ..Default::default()
            },
        );
    }

    fn mounting(volume: &str, lessee: &str) -> Request<api::CreateSandboxRequest> {
        Request::new(api::CreateSandboxRequest {
            template: "linux".into(),
            lessee: lessee.into(),
            policy: Some(common::Policy {
                volumes: vec![common::VolumeMount {
                    volume: volume.into(),
                    path: "/data".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    /// A volume of a lessee is placed only on its nodes and mounted only by
    /// its sandboxes, which it pins to its node through the slot claim; it
    /// keeps the lease on that node.
    #[tokio::test]
    async fn a_lessees_volume_is_placed_mounted_and_held_by_that_lessee() {
        let api = fleet(&[
            ("acme-1", &["firecracker"], plain()),
            ("acme-2", &["firecracker"], plain()),
            ("shared", &["firecracker"], plain()),
        ])
        .await;
        lease(&api, "acme-1", "acme").await;
        lease(&api, "acme-2", "acme").await;
        let want = crate::registry::Placement {
            lessee: "acme".into(),
            ..Default::default()
        };
        for _ in 0..3 {
            let placed = api.place(&want).await.unwrap();
            assert!(placed.starts_with("acme-"), "{placed}");
        }
        assert_eq!(
            api.place(&crate::registry::Placement::default())
                .await
                .unwrap(),
            "shared"
        );

        volume_of(&api, "data", "acme-2", "acme").await;
        for lessee in ["globex", ""] {
            let refused = api
                .create_sandbox(mounting("data", lessee))
                .await
                .unwrap_err();
            assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
            assert!(
                refused.message().contains("belongs to lessee acme"),
                "{}",
                refused.message()
            );
        }
        let pinned = api
            .create_sandbox(mounting("data", "acme"))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(pinned.node_id, "acme-2");
        api.0.sandboxes.remove(&pinned.id).await.unwrap();

        let refused = api
            .release_node(Request::new(api::ReleaseNodeRequest {
                node_id: "acme-2".into(),
                lessee: "acme".into(),
            }))
            .await
            .unwrap_err();
        assert!(
            refused.message().contains("volume"),
            "{}",
            refused.message()
        );
    }

    /// A snapshot shows the lessee of the sandbox it was taken of, and a
    /// listing filters by it.
    #[tokio::test]
    async fn a_snapshot_shows_and_filters_by_its_lessee() {
        let api = fleet(&[("n1", &["firecracker"], plain())]).await;
        snapshot_of(&api, "snap_acme", "n1", "acme", "firecracker").await;
        snapshot_of(&api, "snap_none", "n1", "", "firecracker").await;
        let got = api
            .get_snapshot(Request::new(api::SnapshotRef {
                id: "snap_acme".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(got.lessee, "acme");
        let listed = api
            .list_snapshots(Request::new(api::ListSnapshotsRequest {
                lessee: "acme".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
            .snapshots;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "snap_acme");
    }

    fn capped(max: u32) -> common::NodeInfo {
        common::NodeInfo {
            max_sandboxes: max,
            ..Default::default()
        }
    }

    /// A start of a sandbox no node holds, refused for want of a slot, waits
    /// recorded in the store, shows as waiting, is cancelled by a stop, and
    /// goes ahead once a slot frees.
    #[tokio::test]
    async fn a_start_without_a_slot_waits_and_goes_ahead_once_one_frees() {
        let api = fleet(&[("small", &["firecracker"], capped(1))]).await;
        let held = api
            .create_sandbox(create("linux", ""))
            .await
            .unwrap()
            .into_inner();
        api.0
            .sandboxes
            .put(common::Sandbox {
                id: "sbx_lost".into(),
                hypervisor: "firecracker".into(),
                build_digest: LINUX.into(),
                state: common::SandboxState::Suspended as i32,
                is_durable: true,
                ..Default::default()
            })
            .await;
        let start = || {
            Request::new(api::StartSandboxRequest {
                sandbox_id: "sbx_lost".into(),
                ..Default::default()
            })
        };
        let waits = api.start_sandbox(start()).await.unwrap_err();
        assert_eq!(waits.code(), tonic::Code::ResourceExhausted);
        assert!(
            waits.message().contains("waits for a slot"),
            "{}",
            waits.message()
        );
        let shown = api
            .get_sandbox(Request::new(api::SandboxRef {
                sandbox_id: "sbx_lost".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(shown.is_placement_pending);
        assert!(
            shown
                .state_reason
                .starts_with("waiting for a slot to start"),
            "{}",
            shown.state_reason
        );

        api.stop_sandbox(Request::new(api::SandboxRef {
            sandbox_id: "sbx_lost".into(),
        }))
        .await
        .unwrap();
        let store = Arc::clone(api.0.sandboxes.store());
        assert!(store.list_pending().await.unwrap().is_empty());

        api.start_sandbox(start()).await.unwrap_err();
        let pending = store.list_pending().await.unwrap();
        api.retry_pending(pending.clone()).await;
        assert_eq!(store.list_pending().await.unwrap().len(), 1);
        store.release_slots(&held.id).await.unwrap();
        api.retry_pending(pending).await;
        assert!(store.list_pending().await.unwrap().is_empty());
        let (started, _) = api.0.sandboxes.placed("sbx_lost").await.unwrap();
        assert_eq!(started.node_id, "small");
    }

    /// A move to a full node waits where it is, and goes once a slot frees
    /// there; a remove cancels a waiting move.
    #[tokio::test]
    async fn a_move_to_a_full_node_waits_and_completes_once_a_slot_frees() {
        let api = fleet(&[
            ("acme-1", &["firecracker"], plain()),
            ("acme-2", &["firecracker"], capped(1)),
        ])
        .await;
        lease(&api, "acme-1", "acme").await;
        lease(&api, "acme-2", "acme").await;
        let store = Arc::clone(api.0.sandboxes.store());
        let rules = api.0.nodes.rules("acme-2");
        store
            .claim_slot(
                &burrow_store::SlotClaim {
                    holder: "sbx_other".into(),
                    node_id: "acme-2".into(),
                    class: "firecracker".into(),
                    lessee: "acme".into(),
                    at_ms: 1,
                },
                &rules,
            )
            .await
            .unwrap();
        let mover = loop {
            let created = api
                .create_sandbox(create("linux", "acme"))
                .await
                .unwrap()
                .into_inner();
            if created.node_id == "acme-1" {
                break created;
            }
        };
        let moving = || {
            Request::new(api::MoveSandboxRequest {
                sandbox_id: mover.id.clone(),
                node_id: "acme-2".into(),
                ..Default::default()
            })
        };
        let waits = api.move_sandbox(moving()).await.unwrap_err();
        assert_eq!(
            waits.code(),
            tonic::Code::ResourceExhausted,
            "{}",
            waits.message()
        );
        assert!(
            waits.message().contains("the move waits"),
            "{}",
            waits.message()
        );
        let (stays, _) = api.0.sandboxes.placed(&mover.id).await.unwrap();
        assert_eq!(stays.node_id, "acme-1");

        store.release_slots("sbx_other").await.unwrap();
        api.retry_pending(store.list_pending().await.unwrap()).await;
        assert!(store.list_pending().await.unwrap().is_empty());
        let (moved, _) = api.0.sandboxes.placed(&mover.id).await.unwrap();
        assert_eq!(moved.node_id, "acme-2");

        let other = api
            .create_sandbox(create("linux", "acme"))
            .await
            .unwrap()
            .into_inner();
        api.move_sandbox(Request::new(api::MoveSandboxRequest {
            sandbox_id: other.id.clone(),
            node_id: "acme-2".into(),
            ..Default::default()
        }))
        .await
        .unwrap_err();
        assert_eq!(store.list_pending().await.unwrap().len(), 1);
        api.0.sandboxes.remove(&other.id).await.unwrap();
        assert!(store.list_pending().await.unwrap().is_empty());
    }

    /// A durable snapshot whose node is full for its lessee restores on
    /// another node of the lessee instead.
    #[tokio::test]
    async fn a_snapshot_on_a_full_node_restores_on_the_lessees_other_node() {
        let api = fleet(&[
            ("acme-1", &["firecracker"], capped(1)),
            ("acme-2", &["firecracker"], plain()),
        ])
        .await;
        lease(&api, "acme-1", "acme").await;
        lease(&api, "acme-2", "acme").await;
        snapshot_of(&api, "snap_acme", "acme-1", "acme", "firecracker").await;
        let rules = api.0.nodes.rules("acme-1");
        api.0
            .sandboxes
            .store()
            .claim_slot(
                &burrow_store::SlotClaim {
                    holder: "sbx_full".into(),
                    node_id: "acme-1".into(),
                    class: "firecracker".into(),
                    lessee: "acme".into(),
                    at_ms: 1,
                },
                &rules,
            )
            .await
            .unwrap();
        let restored = api
            .create_sandbox(restore("snap_acme", "acme"))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(restored.node_id, "acme-2");
    }

    fn running_fc(version: &str, cpu: Option<common::CpuFingerprint>) -> common::NodeInfo {
        common::NodeInfo {
            max_sandboxes: 1,
            hypervisor_versions: [("firecracker".to_string(), version.to_string())].into(),
            cpu,
            ..Default::default()
        }
    }

    fn intel(model: u32) -> common::CpuFingerprint {
        common::CpuFingerprint {
            vendor: "GenuineIntel".into(),
            family: 6,
            model,
            physical_address_bits: 46,
            ..Default::default()
        }
    }

    /// A durable snapshot of memory from a node that is gone.
    async fn stranded(
        api: &ApiService,
        id: &str,
        version: &str,
        cpu: Option<common::CpuFingerprint>,
    ) {
        api.0
            .sandboxes
            .store()
            .insert_snapshot_of(id, "gone", "", 1)
            .await
            .unwrap();
        api.0.snapshots.insert(
            "gone",
            common::Snapshot {
                id: id.into(),
                hypervisor: "firecracker".into(),
                hypervisor_version: version.into(),
                cpu,
                build_digest: LINUX.into(),
                is_durable: true,
                ..Default::default()
            },
        );
    }

    fn restore_requiring(
        snapshot: &str,
        is_memory_required: bool,
    ) -> Request<api::CreateSandboxRequest> {
        Request::new(api::CreateSandboxRequest {
            is_memory_required,
            ..restore(snapshot, "").into_inner()
        })
    }

    /// A durable snapshot goes to a node that can restore its memory while
    /// one has room, to a node that can only boot its disk once none has, and
    /// nowhere when the caller requires the memory.
    #[tokio::test]
    async fn a_snapshot_prefers_a_node_that_restores_its_memory() {
        let api = fleet(&[
            ("older", &["firecracker"], running_fc("v1.16.1", None)),
            ("same", &["firecracker"], running_fc("v1.16.2", None)),
        ])
        .await;
        stranded(&api, "snap_mem", "v1.16.2", None).await;
        let restored = api
            .create_sandbox(restore_requiring("snap_mem", false))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(restored.node_id, "same");
        assert!(!restored.is_memory_discarded);

        let refused = api
            .create_sandbox(restore_requiring("snap_mem", true))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);

        let booted = api
            .create_sandbox(restore_requiring("snap_mem", false))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(booted.node_id, "older");
    }

    /// No node whose CPU can take a snapshot's memory still restores its
    /// disk, on a node the orchestrator tells why, unless the caller
    /// requires the memory.
    #[tokio::test]
    async fn a_snapshot_no_cpu_can_restore_boots_its_disk() {
        let api = fleet(&[(
            "other",
            &["firecracker"],
            running_fc("v1.16.2", Some(intel(0x8f))),
        )])
        .await;
        stranded(&api, "snap_cpu", "v1.16.2", Some(intel(0x55))).await;
        let refused = api
            .create_sandbox(restore_requiring("snap_cpu", true))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(refused.message().contains("CPU"), "{}", refused.message());

        let booted = api
            .create_sandbox(restore_requiring("snap_cpu", false))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(booted.node_id, "other");
        assert!(booted.is_memory_discarded);
        assert!(
            booted
                .memory_discarded_reason
                .contains("node other cannot restore snapshot snap_cpu's memory on its CPU"),
            "{}",
            booted.memory_discarded_reason
        );
    }

    /// A snapshot of memory saved by Burrow 0.1, with no version, is placed
    /// like any other: the node finds it unrestorable and boots its disk.
    #[tokio::test]
    async fn a_snapshot_of_unversioned_memory_is_placed_to_boot_its_disk() {
        let api = fleet(&[("node", &["firecracker"], running_fc("v1.16.2", None))]).await;
        stranded(&api, "snap_old", "", None).await;
        let placed = api
            .create_sandbox(restore_requiring("snap_old", false))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(placed.node_id, "node");
    }
}
