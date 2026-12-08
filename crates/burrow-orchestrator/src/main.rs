mod admission;
mod api;
mod builds;
mod cluster;
mod collect;
mod cpubase;
mod events;
mod health;
mod leader;
mod ledger;
mod migrate_0_3;
mod nodeauth;
mod objstore;
mod registry;
mod sandboxes;
mod secrets;
mod snapshots;
mod status;
mod volumes;

use std::sync::Arc;

use anyhow::Context as _;

use clap::Parser;
use tonic::{Request, Response, Status, transport::Server};

use burrow_common::datakey::Kind;
use burrow_proto::api::v1::burrow_server::BurrowServer;
use burrow_proto::node::v1 as nodepb;
use burrow_proto::node::v1::node_registry_server::{NodeRegistry, NodeRegistryServer};
use registry::HEARTBEAT_INTERVAL;

#[derive(Parser)]
#[command(name = "burrow-orchestrator", about = "Burrow control plane")]
struct Args {
    /// Address to serve the public + node gRPC APIs on.
    #[arg(
        long,
        default_value = "127.0.0.1:7070",
        env = "BURROW_ORCHESTRATOR_LISTEN"
    )]
    listen: std::net::SocketAddr,
    /// Bearer token clients must present. Prefer --api-key-file: a token on
    /// the command line is visible in `ps` to every user on the host.
    #[arg(long, env = "BURROW_API_KEY", hide_env_values = true)]
    api_key: Option<String>,
    /// File of accepted tokens, one per line; `#` comments allowed. Multiple
    /// tokens let a key be rotated without downtime.
    #[arg(long, env = "BURROW_API_KEY_FILE")]
    api_key_file: Option<std::path::PathBuf>,
    /// File of operator tokens, one per line. Only these may create, change
    /// and remove public IP pools, and they are accepted as API keys too.
    /// Unset, every API key is an operator's.
    #[arg(long, env = "BURROW_OPERATOR_KEY_FILE")]
    operator_key_file: Option<std::path::PathBuf>,
    /// Public IPs one credential may hold at once. Operators are not limited.
    #[arg(long, default_value_t = 4, env = "BURROW_IP_QUOTA")]
    ip_quota: u32,
    /// Seconds a released public IP waits before it is allocated again, so it
    /// does not inherit its last holder's blocklist entries at once. A pool
    /// may set its own.
    #[arg(long, default_value_t = 86_400, env = "BURROW_IP_QUARANTINE_SECS")]
    ip_quarantine_secs: i64,
    /// The join token, shared with every joining node's --node-token.
    ///
    /// Nodes join the fleet with it and are issued a credential of their own,
    /// which every later call presents; this orchestrator signs its calls to
    /// each node with a key derived from that node's credential. Distinct from
    /// --api-key because registration decides where exec and logs are routed.
    /// Unset, no node joins, and only nodes holding a credential register.
    #[arg(long, env = "BURROW_NODE_TOKEN", hide_env_values = true)]
    node_token: Option<String>,
    /// File of accepted node tokens, one per line; `#` comments allowed.
    #[arg(long, env = "BURROW_NODE_TOKEN_FILE")]
    node_token_file: Option<std::path::PathBuf>,
    /// TLS certificate for the API and the node registry, PEM, with
    /// --tls-key. It is also the client certificate this orchestrator
    /// presents to nodes. Without it the listener is plaintext.
    #[arg(long, env = "BURROW_TLS_CERT", requires = "tls_key")]
    tls_cert: Option<std::path::PathBuf>,
    #[arg(long, env = "BURROW_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<std::path::PathBuf>,
    /// CA, PEM, that every caller's client certificate must chain to, API
    /// clients and nodes alike, before the listener answers it.
    #[arg(long, env = "BURROW_TLS_CLIENT_CA", requires = "tls_cert")]
    tls_client_ca: Option<std::path::PathBuf>,
    /// CA, PEM, that nodes' --tls-cert certificates chain to. With it, this
    /// orchestrator dials every node over TLS and checks it against this CA.
    #[arg(long, env = "BURROW_NODE_TLS_CA")]
    node_tls_ca: Option<std::path::PathBuf>,
    /// Refuse registrations that present the join token, so only nodes
    /// holding their own credential register. A revoked node then stays out.
    /// Every replica needs the same setting.
    #[arg(long = "no-node-join", env = "BURROW_NO_NODE_JOIN")]
    is_node_join_disabled: bool,
    #[command(flatten)]
    telemetry: burrow_common::telemetry::TelemetryArgs,
    /// Where the orchestrator keeps its key material and, without
    /// --database-url, its SQLite store. Nodes stay authoritative, so the
    /// store only covers the case they cannot: the whole fleet restarting at
    /// once, losing the sandbox-to-node mapping.
    #[arg(long, default_value = "/var/lib/burrow")]
    data_dir: std::path::PathBuf,
    /// The fleet's object store, as `s3://bucket[/prefix]`: the same bucket
    /// and prefix every node's --object-store names. The orchestrator signs
    /// nodes' reads of each other's objects with its key, from
    /// AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, which reads the whole
    /// prefix and writes only `shared/`.
    #[arg(long, env = "BURROW_OBJECT_STORE")]
    object_store: Option<String>,
    /// The store's S3 endpoint, as the nodes reach it: the reads it signs
    /// are for that address. Required with --object-store.
    #[arg(long, env = "BURROW_OBJECT_STORE_ENDPOINT")]
    object_store_endpoint: Option<String>,
    #[arg(long, default_value = "us-east-1", env = "BURROW_OBJECT_STORE_REGION")]
    object_store_region: String,
    /// Seconds a read the orchestrator signs for a node stays good. A node
    /// asks again for what it still needs once one lapses.
    #[arg(
        long,
        default_value_t = 900,
        env = "BURROW_OBJECT_STORE_GRANT_TTL_SECS"
    )]
    object_store_grant_ttl_secs: u64,
    /// PostgreSQL to keep placements and secrets in, as a libpq
    /// URL. Unset keeps them in SQLite under --data-dir, which is fine for one
    /// host but ties the control plane to its disk. `sslmode` in the URL
    /// governs TLS; it is attempted by default.
    #[arg(long, env = "BURROW_DATABASE_URL", hide_env_values = true)]
    database_url: Option<String>,
    /// Key that seals stored secrets. Every replica must use the same one,
    /// so with several, mount it from one place. Defaults to `secrets.key`
    /// under --data-dir, created on first start.
    #[arg(long, env = "BURROW_SECRETS_KEY_FILE")]
    secrets_key_file: Option<std::path::PathBuf>,
    /// The cluster key every sandbox's, snapshot's and volume's data key is
    /// derived from, which seals guest data at rest: suspended memory on
    /// nodes and everything with guest data in the object store. Every
    /// replica must use the same one, so with several, mount it from one
    /// place. Defaults to `data.key` under --data-dir, created on first
    /// start. Losing it loses every sandbox's stored state: back it up.
    #[arg(long, env = "BURROW_DATA_KEY_FILE")]
    data_key_file: Option<std::path::PathBuf>,
    /// Ed25519 key, PKCS#8 PEM, that Access tokens are signed with. Every
    /// replica must use the same one, so with several, mount it from one
    /// place. Defaults to `access.key` under --data-dir, created on first
    /// start.
    #[arg(long, env = "BURROW_ACCESS_KEY_FILE")]
    access_key_file: Option<std::path::PathBuf>,
    /// A key nodes accept tokens from but this orchestrator never signs
    /// with, public PEM or private; repeatable. How the signing key is
    /// rotated without a token failing: trust the new key on every replica,
    /// switch --access-key-file to it with the old one trusted here instead,
    /// and drop the old one an hour later, once every token it signed has
    /// expired.
    #[arg(long = "access-trusted-key-file", value_name = "PATH")]
    access_trusted_key_files: Vec<std::path::PathBuf>,
    /// This replica's own address, which nodes deny to sandboxes alongside
    /// every other replica's. Defaults to what this host's name resolves to,
    /// which in a container or a pod is its own IP. In Kubernetes, set it
    /// from the pod IP with the downward API.
    #[arg(long, env = "BURROW_ORCHESTRATOR_ADVERTISE")]
    advertise: Option<String>,
    /// Seconds without a heartbeat after which a node is written off: its entry
    /// is dropped, and its suspended sandboxes with state in the object store
    /// are kept with no node, for a start to place elsewhere. The rest wait
    /// for it, placed there. 0 disables it. Far longer than the 15s health
    /// threshold, which only means "unreachable right now".
    #[arg(long, default_value_t = 86_400, env = "BURROW_NODE_EXPIRY_SECS")]
    node_expiry_secs: u64,
    /// Creates and lifecycle calls (start, stop, pause, resume, delete, fork,
    /// move, snapshot) this replica sends one node at once. More queue here
    /// instead of piling onto the node.
    #[arg(
        long,
        default_value_t = admission::DEFAULT_LIMIT,
        value_parser = clap::value_parser!(u32).range(1..),
        env = "BURROW_NODE_CONCURRENCY"
    )]
    node_concurrency: u32,
    /// A node label, KEY=VALUE, every create that activates Windows with the
    /// caller's own license is placed on, as `--node-label` would place it:
    /// for keeping bring-your-own-license guests on the hosts that license
    /// covers. Repeatable.
    #[arg(
        long = "byol-node-label",
        env = "BURROW_BYOL_NODE_LABEL",
        value_delimiter = ','
    )]
    byol_node_labels: Vec<String>,
    /// How a create picks among the nodes that can run it: balanced, pack or
    /// spread. Comma-separated KEY=VALUE:STRATEGY entries choose a strategy
    /// for creates asking for that node label, the first match winning, and
    /// default:STRATEGY for the rest, as in pool=gpu:spread,default:balanced.
    #[arg(long, default_value = "balanced", env = "BURROW_PLACEMENT_STRATEGY")]
    placement_strategy: registry::Strategies,
    /// The fraction of headroom, from 0 up to 1, a node holding a warm
    /// snapshot for the create may give up under balanced: 0.5 places on it
    /// until its headroom falls below half of a cold node's.
    #[arg(
        long,
        default_value_t = registry::DEFAULT_WARM_BONUS,
        value_parser = registry::parse_bonus,
        env = "BURROW_PLACEMENT_WARM_BONUS"
    )]
    placement_warm_bonus: f64,
    /// The fraction of headroom, from 0 up to 1, a node holding the
    /// template's build may give up under balanced against one that would
    /// fetch it from the object store first.
    #[arg(
        long,
        default_value_t = registry::DEFAULT_BUILD_BONUS,
        value_parser = registry::parse_bonus,
        env = "BURROW_PLACEMENT_BUILD_BONUS"
    )]
    placement_build_bonus: f64,
    /// The fleet's sandbox address pool: one /30 per sandbox, sliced between
    /// nodes. Private: inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or
    /// 100.64.0.0/10, a /10 at most, and overlapping no node's own network.
    /// Nodes are given it at registration. Kept in the store, and changed only
    /// while no sandbox is placed anywhere: startup is refused otherwise.
    /// Every replica must be given the same one.
    #[arg(
        long,
        default_value = burrow_net::ipam::DEFAULT_POOL,
        env = "BURROW_SANDBOX_POOL"
    )]
    sandbox_pool: String,
    /// The IPv6 pool beside it: a ULA prefix with a /64 for every /30 of
    /// --sandbox-pool, so a /48 serves a /16 and a /44 a /10.
    #[arg(
        long,
        default_value = burrow_net::ipam::DEFAULT_POOL6,
        env = "BURROW_SANDBOX_POOL6"
    )]
    sandbox_pool6: String,
    /// /30 blocks in each node's slice of --sandbox-pool, a power of two: the
    /// most sandboxes one node holds (one fewer on the first node). The pool
    /// holds as many nodes as it has slices, less the top two blocks.
    #[arg(
        long,
        default_value_t = burrow_net::ipam::DEFAULT_BLOCKS_PER_NODE,
        env = "BURROW_SANDBOX_POOL_NODE_BLOCKS"
    )]
    sandbox_pool_node_blocks: u32,
    /// Whether new x86_64 guests boot under their pool's CPU baseline, the
    /// features every node of the pool shares, so their saved memory
    /// restores on any node of it: auto, or off to show every guest its
    /// node's own CPU. Templates built with --cpu-baseline host opt out.
    #[arg(
        long,
        value_enum,
        default_value_t = cpubase::Mode::Auto,
        env = "BURROW_CPU_BASELINE"
    )]
    cpu_baseline: cpubase::Mode,
    /// A node label dividing each CPU vendor's nodes into pools with a CPU
    /// baseline each, one per value. Unset, each vendor's nodes are one pool.
    #[arg(long, env = "BURROW_CPU_BASELINE_POOL")]
    cpu_baseline_pool: Option<String>,
    /// Address to serve the /livez and /readyz probes on, over plain HTTP.
    /// They carry check names and failure reasons, nothing else.
    #[arg(
        long,
        default_value = "127.0.0.1:7078",
        env = "BURROW_ORCHESTRATOR_HEALTH_LISTEN"
    )]
    health_listen: std::net::SocketAddr,
}

pub struct OrchestratorState {
    pub nodes: registry::NodeRegistry,
    pub sandboxes: sandboxes::SandboxRegistry,
    /// Where every replica's state meets. `None` only when even the local
    /// SQLite file could not be opened, which leaves a single process
    /// running from memory.
    pub store: Option<Arc<burrow_store::Store>>,
    /// Build manifests already read.
    pub manifests: builds::Manifests,
    /// Whether this replica runs the fleet's background work.
    pub leader: Arc<leader::Leader>,
    /// Every live replica's address, as last read from the store, for nodes
    /// to deny to their sandboxes.
    pub control_plane_hosts: std::sync::Mutex<Vec<String>>,
    /// Every node's lifecycle events, pushed here as they happen.
    pub events: events::EventLog,
    /// Credentials Kits ask for by service name, encrypted at rest. `None`
    /// without a durable store, in which case no secret can be bound.
    pub secrets: Option<secrets::Secrets>,
    /// Derives the data keys nodes seal guest data at rest with.
    pub data_key: Arc<burrow_common::datakey::ClusterKey>,
    /// Signs Access tokens. `None` when the key could not be opened, and
    /// then IssueAccess is refused and exec and files go through here.
    pub access: Option<burrow_common::access::Signer>,
    /// Keys announced alongside the signing key, as `(kid, public key)`.
    pub access_trusted: Vec<(String, Vec<u8>)>,
    /// Which node holds which snapshot, so a create from one is placed where
    /// it is.
    pub snapshots: snapshots::SnapshotRegistry,
    /// Which node holds which volume. A volume is a disk image on one machine,
    /// so a sandbox mounting one has to be placed where it is.
    pub volumes: volumes::VolumeRegistry,
    /// Reused channels to nodes, so routing a call does not dial one.
    pub channels: api::NodeChannels,
    /// Signs calls *out* to nodes, each with the key of the node it goes to,
    /// which comes from that node's own credential.
    pub node_keys: Arc<nodeauth::NodeKeys>,
    /// Who may register with the join token rather than a node credential.
    pub node_join: nodeauth::Join,
    /// How long a node may go unheard before it must stop resuming durable
    /// sandboxes on its own say. 0 when nodes are never written off.
    pub sandbox_lease_secs: u32,
    /// Who may manage address pools, and the limits on everyone else.
    pub ips: api::ips::IpConfig,
    /// Bounds the creates and lifecycle calls in flight to each node.
    pub admission: admission::Admission,
    /// Labels a create activating Windows with the caller's license needs.
    pub byol_node_labels: std::collections::HashMap<String, String>,
    /// The builds tags resolve to, as last read from the store.
    pub tagged: builds::Tagged,
    /// One gate per sandbox a refused resume or start is moving, so
    /// concurrent calls wait for one move instead of racing their own.
    pub relocating: api::Relocating,
    /// Each pool's CPU baseline.
    pub cpu_baselines: cpubase::CpuBaselines,
    /// The fleet's object store, for the reads it signs for nodes and the
    /// builds it publishes.
    pub object_store: Option<objstore::FleetStore>,
}

/// Makes `pool` the fleet's sandbox address pool, refusing when the store
/// records another and a sandbox is placed on it: every one of them has an
/// address from the pool it records.
async fn adopt_address_pool(
    store: &burrow_store::Store,
    pool: burrow_net::ipam::AddressPool,
) -> anyhow::Result<()> {
    let (v4, v6, blocks) = store
        .address_pool()
        .await
        .context("reading the sandbox address pool")?;
    let recorded = burrow_net::ipam::AddressPool::new(&v4, &v6, blocks)
        .map_err(|err| anyhow::anyhow!("the recorded sandbox address pool: {err}"))?;
    if recorded == pool {
        return Ok(());
    }
    let changed = store
        .change_address_pool(&pool.cidr(), &pool.cidr6(), pool.blocks_per_node())
        .await
        .context("changing the sandbox address pool")?;
    if !changed {
        anyhow::bail!(
            "the fleet's sandbox address pool is {v4} {v6} with {blocks} blocks per node, and \
             sandboxes are placed on it; {} {} with {} blocks per node can take its place only \
             once every sandbox is deleted. Start with the recorded pool, or delete every \
             sandbox first",
            pool.cidr(),
            pool.cidr6(),
            pool.blocks_per_node()
        );
    }
    tracing::warn!(
        from = %recorded,
        to = %pool,
        "changed the fleet's sandbox address pool; every node registers again and is given it"
    );
    Ok(())
}

#[derive(Clone)]
struct NodeRegistryService(Arc<OrchestratorState>);

#[tonic::async_trait]
impl NodeRegistry for NodeRegistryService {
    async fn register(
        &self,
        req: Request<nodepb::RegisterRequest>,
    ) -> Result<Response<nodepb::RegisterResponse>, Status> {
        let credentials = self.0.sandboxes.store();
        let caller = match nodeauth::presents_credential(req.metadata()) {
            true => {
                Some(nodeauth::authenticate(credentials, &self.0.node_keys, req.metadata()).await?)
            }
            false => {
                nodeauth::admit(&self.0.node_join, req.metadata())?;
                None
            }
        };
        let mut req = req.into_inner();
        let mut info = req
            .info
            .take()
            .ok_or_else(|| Status::invalid_argument("missing node info"))?;
        if info.address.is_empty() {
            return Err(Status::invalid_argument("node address is required"));
        }
        // Labels are rendered into operator output and into placement errors,
        // so they are bounded at the door like any other caller-supplied map.
        burrow_common::tags::validate_labels(&info.labels)?;
        match &caller {
            Some(caller) => {
                caller.require(&info.id)?;
                info.id = caller.node_id.clone();
            }
            None if info.id.is_empty() => info.id = burrow_common::NodeId::generate().to_string(),
            None => {}
        }
        // Claimed before the node's row is written, so a join naming a node
        // that holds a credential changes nothing about that node.
        let joined = match &caller {
            Some(_) => None,
            None => Some(nodeauth::claim(credentials, &self.0.node_keys, &info.id).await?),
        };
        let claimed_id = info.id.clone();
        let (node_id, node_index, pool) = match self.admit_node(info, req).await {
            Ok(admitted) => admitted,
            Err(err) => {
                if joined.is_some() {
                    let _ = credentials.revoke_node_credential(&claimed_id).await;
                    self.0.node_keys.forget(&claimed_id);
                }
                return Err(err);
            }
        };
        let credential = match &caller {
            Some(caller) => caller.rotate(credentials).await?.unwrap_or_default(),
            None => joined.unwrap_or_default(),
        };
        tracing::info!(
            node_id,
            node_index,
            joined = caller.is_none(),
            "node registered"
        );
        let report_seq = self
            .0
            .sandboxes
            .store()
            .node_report_seq(&node_id)
            .await
            .map_err(|err| Status::unavailable(format!("reading the node: {err}")))?;

        // Off the registration path: the node is mid-call to us and is not
        // yet serving this request's caller.
        let state = Arc::clone(&self.0);
        let id = node_id.clone();
        tokio::spawn(async move { refresh_inventory(&state, &id).await });
        let baseline = cpubase::for_node(&self.0, &node_id).await;
        Ok(Response::new(nodepb::RegisterResponse {
            cpu_baseline: baseline.baseline,
            is_cpu_baseline_pending: baseline.is_pending,
            node_id,
            heartbeat_interval_secs: HEARTBEAT_INTERVAL.as_secs() as u32,
            node_index,
            report_seq: report_seq as u64,
            access_keys: access_keys(&self.0),
            address_pool: Some(nodepb::AddressPool {
                v4: pool.cidr(),
                v6: pool.cidr6(),
                blocks_per_node: pool.blocks_per_node(),
            }),
            credential,
        }))
    }

    async fn heartbeat(
        &self,
        req: Request<nodepb::HeartbeatRequest>,
    ) -> Result<Response<nodepb::HeartbeatResponse>, Status> {
        let caller =
            nodeauth::authenticate(self.0.sandboxes.store(), &self.0.node_keys, req.metadata())
                .await?;
        let mut req = req.into_inner();
        caller.require(&req.node_id)?;
        req.node_id = caller.node_id.clone();
        // A node describes itself on every beat, and what it says about itself
        // is checked exactly as it is at registration: an unbounded label map
        // would otherwise reach the registry and every `nodes ls` after it.
        if let Some(info) = &req.info {
            burrow_common::tags::validate_labels(&info.labels)?;
        }
        let mut status = req.status.unwrap_or_default();
        let volumes = std::mem::take(&mut status.volumes);
        let mut lost_volumes = Vec::new();
        self.0.nodes.touch(&req.node_id);
        if let Some(endpoint) = self.0.nodes.endpoint(&req.node_id) {
            let state = Arc::clone(&self.0);
            let node_id = req.node_id.clone();
            tokio::spawn(async move {
                state
                    .channels
                    .warm(&endpoint, &node_id, &state.node_keys)
                    .await
            });
        }
        let mut info = req.info.clone().unwrap_or_default();
        info.id = req.node_id.clone();
        let row = cluster::node_row(&info, &status, "", "");
        let row = burrow_store::NodeRow {
            is_reported: true,
            info: match &req.info {
                Some(_) => row.info.clone(),
                None => Vec::new(),
            },
            ..row
        };
        // A Kit's volumes are made and removed with their sandbox on its node,
        // so the store names none of them.
        let named_volumes = volumes
            .iter()
            .filter(|volume| {
                !volume
                    .labels
                    .contains_key(burrow_common::kit::VOLUME_OWNER_LABEL)
            })
            .map(|volume| volume.name.clone())
            .collect::<Vec<_>>();
        let started = std::time::Instant::now();
        let reconciled = self
            .0
            .sandboxes
            .reconcile(
                row,
                &info,
                req.report_seq,
                &req.sandboxes,
                sandboxes::Holdings {
                    snapshots: req.snapshots.clone(),
                    swept_snapshots: req.swept_snapshots.clone(),
                    volumes: named_volumes,
                },
            )
            .await?;
        tracing::debug!(
            node_id = req.node_id,
            sandboxes = req.sandboxes.len(),
            elapsed_ms = started.elapsed().as_secs_f64() * 1000.0,
            "reconciled a heartbeat"
        );
        // The store decides whether the fleet knows this node: it may have
        // registered through another replica, whose cache this one only
        // catches up with once a second.
        if !reconciled.is_known {
            self.0.nodes.remove_node(&req.node_id);
        } else if !self.0.nodes.knows(&req.node_id)
            && let Some(store) = &self.0.store
        {
            let _ = cluster::reload_nodes(&self.0, store).await;
        }
        let known = match reconciled.is_applied {
            true => {
                builds::note_builds(&self.0, &req.node_id, &status).await;
                self.0.nodes.heartbeat(&req.node_id, status, req.info)
            }
            false => self.0.nodes.knows(&req.node_id),
        };
        if !known {
            tracing::warn!(
                node_id = req.node_id,
                "heartbeat from unknown node; asking to re-register"
            );
        } else if !reconciled.is_applied {
            tracing::info!(
                node_id = req.node_id,
                seq = req.report_seq,
                "ignored a heartbeat no newer than one already applied"
            );
        } else {
            if let Some(store) = &self.0.store
                && self.0.nodes.usage_due(&req.node_id)
            {
                let totals: Vec<_> = req
                    .sandboxes
                    .iter()
                    .map(|s| {
                        (
                            s.sandbox_id.clone(),
                            s.cpu_usage_usec,
                            s.rx_bytes,
                            s.tx_bytes,
                        )
                    })
                    .collect();
                let now = burrow_common::unix_now_ms();
                if let Err(err) = store.observe_usage(&req.node_id, now, &totals).await {
                    tracing::warn!(node_id = req.node_id, %err, "could not record usage from a heartbeat");
                }
                match ledger::meter_put_back(store, &req.node_id, now, &req.sandboxes).await {
                    Ok(0) => {}
                    Ok(opened) => tracing::info!(
                        node_id = req.node_id,
                        opened,
                        "metering again the sandboxes the node kept through its write-off"
                    ),
                    Err(err) => {
                        tracing::warn!(node_id = req.node_id, %err, "could not meter the sandboxes the node kept through its write-off")
                    }
                }
            }
            let unnamed_snapshots: std::collections::HashSet<&str> = reconciled
                .destroy_snapshots
                .iter()
                .map(String::as_str)
                .collect();
            let held: Vec<String> = req
                .snapshots
                .iter()
                .filter(|id| !unnamed_snapshots.contains(id.as_str()))
                .cloned()
                .collect();
            let forgotten =
                self.0
                    .snapshots
                    .apply_report(&req.node_id, &held, &req.durable_snapshots);
            if !forgotten.is_empty() {
                tracing::info!(
                    node_id = req.node_id,
                    dropped = forgotten.len(),
                    "forgot snapshots the node no longer holds"
                );
            }
            lost_volumes = held_elsewhere(&self.0, &req.node_id, &volumes)
                .await
                .map_err(|err| Status::unavailable(format!("reading volume holders: {err}")))?;
            let volumes = volumes
                .into_iter()
                .filter(|volume| {
                    !reconciled.destroy_volumes.contains(&volume.name)
                        && !lost_volumes.contains(&volume.name)
                })
                .collect();
            self.0.volumes.reconcile_node(&req.node_id, volumes);
            if !reconciled.destroy_snapshots.is_empty() || !reconciled.destroy_volumes.is_empty() {
                tracing::warn!(
                    node_id = req.node_id,
                    snapshots = reconciled.destroy_snapshots.len(),
                    volumes = reconciled.destroy_volumes.len(),
                    "node holds snapshots or volumes no row names; telling it to destroy them"
                );
            }
            if reconciled.restated > 0 || !reconciled.lost.is_empty() {
                tracing::info!(
                    node_id = req.node_id,
                    restated = reconciled.restated,
                    lost = reconciled.lost.len(),
                    first_lost = reconciled.lost.first(),
                    "took node-initiated sandbox changes"
                );
            }
            if !reconciled.replaced.is_empty() {
                tracing::info!(
                    node_id = req.node_id,
                    count = reconciled.replaced.len(),
                    first = reconciled.replaced.first(),
                    "node still holds sandboxes nothing placed since it was written off; \
                     placing them back there"
                );
            }
            if !reconciled.destroy.is_empty() {
                tracing::warn!(
                    node_id = req.node_id,
                    count = reconciled.destroy.len(),
                    first = reconciled.destroy.first().map(|d| d.sandbox_id.as_str()),
                    "node holds sandboxes the store does not list for it; telling it to destroy them"
                );
            }
            if !reconciled.unanswered.is_empty() {
                tokio::spawn(settle_unanswered(
                    Arc::clone(&self.0),
                    req.node_id.clone(),
                    reconciled.unanswered,
                ));
            }
        }
        let credential = match known && caller.is_due_for_rotation(burrow_common::unix_now_ms()) {
            true => caller
                .rotate(self.0.sandboxes.store())
                .await?
                .unwrap_or_default(),
            false => String::new(),
        };
        let baseline = match known {
            true => cpubase::for_node(&self.0, &req.node_id).await,
            false => cpubase::ForNode {
                baseline: None,
                is_pending: true,
            },
        };
        // The peer list and cross-node membership ride on the heartbeat, so a
        // node converges on the current fleet without a separate subscription.
        Ok(Response::new(nodepb::HeartbeatResponse {
            cpu_baseline: baseline.baseline,
            is_cpu_baseline_pending: baseline.is_pending,
            credential,
            warm_builds: builds::tagged(&self.0).await,
            is_reregistration_required: !known,
            peers: self.0.nodes.mesh_peers(&req.node_id),
            network_members: self.0.sandboxes.network_members(&req.node_id),
            // Including the beating node's own: every edge in the fleet is
            // denied to every sandbox, and a node cannot know from its own
            // flags which of its peers serves one.
            edge_hosts: self.0.nodes.edge_hosts(),
            node_hosts: self.0.nodes.node_hosts(),
            control_plane_hosts: self.0.control_plane_hosts.lock().unwrap().clone(),
            sandbox_lease_secs: self.0.sandbox_lease_secs,
            is_report_applied: reconciled.is_applied,
            destroyed_sandboxes: reconciled.destroy,
            destroyed_snapshots: reconciled.destroy_snapshots,
            destroyed_volumes: reconciled.destroy_volumes,
            lost_volumes,
            access_keys: access_keys(&self.0),
        }))
    }

    async fn push_events(
        &self,
        req: Request<nodepb::PushEventsRequest>,
    ) -> Result<Response<nodepb::PushEventsResponse>, Status> {
        let caller =
            nodeauth::authenticate(self.0.sandboxes.store(), &self.0.node_keys, req.metadata())
                .await?;
        let mut req = req.into_inner();
        caller.require(&req.node_id)?;
        req.node_id = caller.node_id;
        let committed_seq = self
            .0
            .events
            .push(&req.node_id, req.events)
            .await
            .map_err(|err| Status::unavailable(format!("recording events: {err}")))?;
        Ok(Response::new(nodepb::PushEventsResponse { committed_seq }))
    }

    async fn grant_reads(
        &self,
        req: Request<nodepb::GrantReadsRequest>,
    ) -> Result<Response<nodepb::GrantReadsResponse>, Status> {
        let caller =
            nodeauth::authenticate(self.0.sandboxes.store(), &self.0.node_keys, req.metadata())
                .await?;
        let req = req.into_inner();
        caller.require(&req.node_id)?;
        let node_id = caller.node_id;
        let (kind, id) = object_ref(req.object.as_ref())?;
        if req.keys.len() > objstore::MAX_GRANT {
            return Err(Status::invalid_argument(format!(
                "a grant names at most {} keys",
                objstore::MAX_GRANT
            )));
        }
        let fleet = self.0.object_store.as_ref().ok_or_else(|| {
            Status::failed_precondition("the orchestrator has no object store configured")
        })?;
        let allowed = nodeauth::may_have(&self.0, &node_id, kind, &id)
            .await
            .map_err(|err| Status::unavailable(format!("reading what the node holds: {err}")))?;
        if !allowed {
            tracing::warn!(
                node_id,
                kind = kind.as_str(),
                id,
                "refused reads for what the node neither holds nor is taking up"
            );
            return Err(Status::permission_denied(format!(
                "node {node_id} holds nothing that needs the stored state of {} {id}",
                kind.as_str()
            )));
        }
        migrate_0_3::layout::move_for(&self.0, kind, &id, &node_id).await?;
        let (stored, claimants) = self
            .0
            .sandboxes
            .store()
            .stored_and_claims(kind.as_str(), &id)
            .await
            .map_err(|err| Status::unavailable(format!("reading where it is stored: {err}")))?;
        let owner = (!stored.is_empty()).then_some(stored);
        let reading = match req.claimant.is_empty() {
            true => owner.clone(),
            false if claimants.contains(&req.claimant) => Some(req.claimant.clone()),
            false => {
                return Err(Status::permission_denied(format!(
                    "node {} holds no claim on {} {id}",
                    req.claimant,
                    kind.as_str()
                )));
            }
        };
        if reading.as_deref() == Some(node_id.as_str()) {
            return Ok(Response::new(nodepb::GrantReadsResponse {
                owner_node_id: node_id,
                claimant_node_ids: claimants,
                ..Default::default()
            }));
        }
        let root = match &reading {
            Some(node) => objstore::node_root(node),
            None if req.keys.is_empty() && req.indexes.is_empty() => String::new(),
            None => {
                return Err(Status::not_found(format!(
                    "no node's prefix holds the stored state of {} {id}",
                    kind.as_str()
                )));
            }
        };
        let path_of = |key: &str| format!("{root}{key}");
        let mut named = std::collections::HashSet::new();
        for index in &req.indexes {
            if !objstore::is_index(index)
                || index.starts_with(burrow_common::caibx::CHUNK_STORE)
                || !objstore::grantable(kind, &id, index)
            {
                return Err(Status::permission_denied(format!(
                    "{index:?} is not an index of {} {id}'s stored state",
                    kind.as_str()
                )));
            }
            named.extend(fleet.named_chunks(&path_of(index)).await?.iter().cloned());
        }
        let mut urls = Vec::with_capacity(req.keys.len());
        for key in &req.keys {
            let is_chunk = key.starts_with(burrow_common::caibx::CHUNK_STORE);
            let is_granted = (req.claimant.is_empty()
                || key.starts_with(&objstore::object_dir(kind, &id)))
                && (!is_chunk || named.contains(key))
                && objstore::grantable(kind, &id, key);
            if !is_granted {
                return Err(Status::permission_denied(format!(
                    "{key:?} is not part of {} {id}'s stored state",
                    kind.as_str()
                )));
            }
            urls.push(fleet.presign(&path_of(key)).await?);
        }
        tracing::debug!(
            node_id,
            kind = kind.as_str(),
            id,
            from = reading.as_deref().unwrap_or_default(),
            claimants = claimants.join(" "),
            keys = urls.len(),
            "granted reads"
        );
        Ok(Response::new(nodepb::GrantReadsResponse {
            owner_node_id: reading.unwrap_or_default(),
            urls,
            expires_at_unix_ms: burrow_common::unix_now_ms() + fleet.ttl().as_millis() as i64,
            claimant_node_ids: claimants,
        }))
    }

    async fn record_stored(
        &self,
        req: Request<nodepb::RecordStoredRequest>,
    ) -> Result<Response<nodepb::RecordStoredResponse>, Status> {
        use prost::Message as _;
        let caller =
            nodeauth::authenticate(self.0.sandboxes.store(), &self.0.node_keys, req.metadata())
                .await?;
        let req = req.into_inner();
        caller.require(&req.node_id)?;
        let node_id = caller.node_id;
        let (kind, id) = object_ref(req.object.as_ref())?;
        let allowed = nodeauth::may_have(&self.0, &node_id, kind, &id)
            .await
            .map_err(|err| Status::unavailable(format!("reading what the node holds: {err}")))?;
        if !allowed {
            return Err(Status::permission_denied(format!(
                "node {node_id} does not hold {} {id}",
                kind.as_str()
            )));
        }
        let record = match kind {
            Kind::Sandbox => Vec::new(),
            Kind::Snapshot => req.snapshot.unwrap_or_default().encode_to_vec(),
            Kind::Volume => req.volume.unwrap_or_default().encode_to_vec(),
        };
        self.0
            .sandboxes
            .store()
            .record_stored(kind.as_str(), &id, &node_id, &record)
            .await
            .map_err(|err| Status::unavailable(format!("recording where it is stored: {err}")))?;
        tracing::debug!(node_id, kind = kind.as_str(), id, "recorded stored state");
        Ok(Response::new(nodepb::RecordStoredResponse {}))
    }

    async fn volume_pins(
        &self,
        req: Request<nodepb::VolumePinsRequest>,
    ) -> Result<Response<nodepb::VolumePinsResponse>, Status> {
        let caller =
            nodeauth::authenticate(self.0.sandboxes.store(), &self.0.node_keys, req.metadata())
                .await?;
        let req = req.into_inner();
        caller.require(&req.node_id)?;
        let pins = volume_pins(&self.0, &caller.node_id, &req.names)
            .await
            .map_err(|err| Status::unavailable(format!("reading volume readers: {err}")))?;
        Ok(Response::new(nodepb::VolumePinsResponse { pins }))
    }

    async fn resealed_snapshots(
        &self,
        req: Request<nodepb::ResealedSnapshotsRequest>,
    ) -> Result<Response<nodepb::ResealedSnapshotsResponse>, Status> {
        let caller =
            nodeauth::authenticate(self.0.sandboxes.store(), &self.0.node_keys, req.metadata())
                .await?;
        let req = req.into_inner();
        caller.require(&req.node_id)?;
        migrate_0_3::reseal::resealed_snapshots(&self.0, &caller.node_id, &req.ids)
            .await
            .map(Response::new)
    }

    async fn data_keys(
        &self,
        req: Request<nodepb::DataKeysRequest>,
    ) -> Result<Response<nodepb::DataKeysResponse>, Status> {
        let caller =
            nodeauth::authenticate(self.0.sandboxes.store(), &self.0.node_keys, req.metadata())
                .await?;
        let req = req.into_inner();
        caller.require(&req.node_id)?;
        let node_id = caller.node_id;
        let mut keys = Vec::with_capacity(req.refs.len());
        let mut refused = Vec::new();
        for r in req.refs {
            let kind = burrow_common::datakey::Kind::parse(&r.kind).ok_or_else(|| {
                Status::invalid_argument(format!("{:?} is not a kind of data key", r.kind))
            })?;
            if r.id.is_empty() {
                return Err(Status::invalid_argument("a data key needs an id"));
            }
            let allowed = nodeauth::may_have(&self.0, &node_id, kind, &r.id)
                .await
                .map_err(|err| {
                    Status::unavailable(format!("reading what the node holds: {err}"))
                })?;
            let allowed = allowed
                || migrate_0_3::reseal::may_have_source(&self.0, &node_id, kind, &r.id).await?;
            if !allowed {
                refused.push(format!("{} {}", r.kind, r.id));
                continue;
            }
            let key = self.0.data_key.derive(kind, &r.id);
            keys.push(nodepb::DataKey {
                key: key.as_bytes().to_vec(),
                r#ref: Some(r),
            });
        }
        if !refused.is_empty() {
            tracing::warn!(
                node_id,
                refused = refused.join(", "),
                "refused data keys for what the node neither holds nor is taking up"
            );
            return Err(Status::permission_denied(format!(
                "node {node_id} holds nothing that needs the data key of {}",
                refused.join(", ")
            )));
        }
        tracing::debug!(node_id, keys = keys.len(), "handed out data keys");
        Ok(Response::new(nodepb::DataKeysResponse { keys }))
    }
}

/// The volumes of `volumes`, as `node_id` reports holding them, that the
/// orchestrator records another node as holding: taken from it while it was
/// written off.
async fn held_elsewhere(
    state: &OrchestratorState,
    node_id: &str,
    volumes: &[burrow_proto::common::v1::Volume],
) -> burrow_store::Result<Vec<String>> {
    let store = state.sandboxes.store();
    let mut lost = Vec::new();
    for volume in volumes {
        if store
            .volume_node(&volume.name)
            .await?
            .is_some_and(|holder| !holder.is_empty() && holder != node_id)
        {
            lost.push(volume.name.clone());
        }
    }
    Ok(lost)
}

/// The generations of `node_id`'s volumes among `names` that a sandbox on
/// any node mounts read-only from a copy.
async fn volume_pins(
    state: &OrchestratorState,
    node_id: &str,
    names: &[String],
) -> burrow_store::Result<Vec<nodepb::VolumePin>> {
    let store = state.sandboxes.store();
    let mut held = std::collections::BTreeMap::new();
    for name in names {
        if store
            .volume_node(name)
            .await?
            .is_some_and(|holder| holder == node_id)
        {
            held.insert(name.clone(), std::collections::BTreeSet::new());
        }
    }
    for row in store.list_placements().await? {
        let Some(record) = sandboxes::decode(&row.record) else {
            continue;
        };
        let mounts = record
            .policy
            .map(|policy| policy.volumes)
            .unwrap_or_default();
        for mount in mounts
            .iter()
            .filter(|mount| mount.is_read_only && mount.generation != 0)
        {
            if let Some(generations) = held.get_mut(&mount.volume) {
                generations.insert(mount.generation);
            }
        }
    }
    Ok(held
        .into_iter()
        .filter(|(_, generations)| !generations.is_empty())
        .map(|(name, generations)| nodepb::VolumePin {
            name,
            generations: generations.into_iter().collect(),
        })
        .collect())
}

/// The sandbox, snapshot or volume a node call names.
#[allow(clippy::result_large_err)]
fn object_ref(object: Option<&nodepb::DataKeyRef>) -> Result<(Kind, String), Status> {
    let object = object.ok_or_else(|| Status::invalid_argument("no object named"))?;
    let kind = Kind::parse(&object.kind).ok_or_else(|| {
        Status::invalid_argument(format!("{:?} is not a kind of stored state", object.kind))
    })?;
    if object.id.is_empty() || object.id.contains('/') {
        return Err(Status::invalid_argument(format!(
            "{:?} is not an id",
            object.id
        )));
    }
    Ok((kind, object.id.clone()))
}

impl NodeRegistryService {
    /// Records `info`'s node and gives it its slice of the address pool.
    async fn admit_node(
        &self,
        info: burrow_proto::common::v1::NodeInfo,
        req: nodepb::RegisterRequest,
    ) -> Result<(String, u32, burrow_net::ipam::AddressPool), Status> {
        // A node that cannot be given a guest-address slice of its own is
        // refused: admitting it on someone else's slice would give two nodes
        // the same guest addresses, which is what the slicing exists to
        // prevent.
        // The store's pool, not this replica's flags: during a rolling change
        // another replica may already have moved it.
        let pool = match &self.0.store {
            Some(store) => cluster::reload_pool(&self.0, store)
                .await
                .map_err(|err| Status::unavailable(format!("reading the address pool: {err}")))?,
            None => self.0.nodes.pool(),
        };
        let (node_id, node_index) = match &self.0.store {
            // The slice is chosen by the store, so two replicas registering
            // two nodes at once cannot hand out the same one.
            Some(store) => {
                let max_nodes = pool.max_nodes();
                if let Some(claimed) = req.claimed_node_index
                    && claimed >= max_nodes
                {
                    return Err(Status::invalid_argument(
                        crate::registry::RegisterError::ClaimOutOfRange {
                            index: claimed,
                            max: max_nodes,
                        }
                        .to_string(),
                    ));
                }
                let row = cluster::node_row(
                    &info,
                    &burrow_proto::common::v1::NodeStatus::default(),
                    &req.wireguard_public_key,
                    &req.wireguard_endpoint,
                );
                let index = store
                    .register_node(&row, req.claimed_node_index, max_nodes)
                    .await
                    .map_err(|err| Status::unavailable(format!("recording the node: {err}")))?
                    .ok_or_else(|| {
                        Status::resource_exhausted(
                            crate::registry::RegisterError::NoAddressSlice(max_nodes).to_string(),
                        )
                    })?;
                if let Some(claimed) = req.claimed_node_index
                    && claimed != index
                {
                    tracing::error!(
                        node_id = info.id,
                        claimed,
                        assigned = index,
                        "node claimed an address slice another node holds; its existing \
                         sandboxes may have colliding addresses"
                    );
                }
                let node_id = info.id.clone();
                self.0.nodes.register_at(
                    info,
                    req.wireguard_public_key,
                    req.wireguard_endpoint,
                    index,
                );
                (node_id, index)
            }
            None => self
                .0
                .nodes
                .register(
                    info,
                    req.wireguard_public_key,
                    req.wireguard_endpoint,
                    req.claimed_node_index,
                )
                .map_err(|err| match err {
                    crate::registry::RegisterError::NoAddressSlice(_) => {
                        Status::resource_exhausted(err.to_string())
                    }
                    crate::registry::RegisterError::ClaimOutOfRange { .. } => {
                        Status::invalid_argument(err.to_string())
                    }
                })?,
        };
        Ok((node_id, node_index, pool))
    }
}

fn access_keys(state: &OrchestratorState) -> Vec<nodepb::AccessKey> {
    let signing = state
        .access
        .iter()
        .map(|signer| (signer.kid().to_string(), signer.public_key().to_vec()));
    let mut keys: Vec<nodepb::AccessKey> = signing
        .chain(state.access_trusted.iter().cloned())
        .map(|(kid, public_key)| nodepb::AccessKey { kid, public_key })
        .collect();
    keys.sort_by(|a, b| a.kid.cmp(&b.kid));
    keys.dedup_by(|a, b| a.kid == b.kid);
    keys
}

/// Records what a node built for creates and adopts whose answer never
/// reached the store: the replica that asked died, or lost the node's reply.
/// The node reports the sandbox at the generation the row has, so the record
/// it holds is the one the row should.
async fn settle_unanswered(state: Arc<OrchestratorState>, node_id: String, ids: Vec<String>) {
    let Some(endpoint) = state.nodes.endpoint(&node_id) else {
        return;
    };
    let mut client = match crate::api::connect_node(endpoint, &node_id, &state.node_keys).await {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(node_id, %err, "cannot reach node to record what it built");
            return;
        }
    };
    for id in ids {
        let Ok(Some(row)) = state.sandboxes.store().get_placement(&id).await else {
            continue;
        };
        if row.node_id != node_id {
            continue;
        }
        let record = match client
            .get_sandbox(nodepb::NodeSandboxRef {
                sandbox_id: id.clone(),
            })
            .await
        {
            Ok(record) => record.into_inner(),
            Err(err) => {
                tracing::warn!(node_id, sandbox = id, %err, "could not read what the node built");
                continue;
            }
        };
        let record = burrow_proto::common::v1::Sandbox {
            node_id: node_id.clone(),
            ..record
        };
        match state.sandboxes.settle(record, row.generation).await {
            Ok(true) => tracing::info!(
                node_id,
                sandbox = id,
                "recorded a sandbox whose create or adopt went unanswered"
            ),
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(node_id, sandbox = id, %err, "could not record what the node built")
            }
        }
    }
}

/// Re-reads a node's snapshots and volumes, for a replica that does not get
/// that node's heartbeats.
pub async fn refresh_inventory(state: &OrchestratorState, node_id: &str) {
    let Some(endpoint) = state.nodes.endpoint(node_id) else {
        return;
    };
    match crate::api::connect_node(endpoint, node_id, &state.node_keys).await {
        Ok(mut client) => inventory(state, node_id, &mut client).await,
        Err(err) => tracing::debug!(node_id, %err, "cannot reach node to refresh its inventory"),
    }
}

/// The snapshots among `listed` the store has rows for.
pub async fn named_snapshots(
    state: &OrchestratorState,
    mut listed: Vec<burrow_proto::common::v1::Snapshot>,
) -> burrow_store::Result<Vec<burrow_proto::common::v1::Snapshot>> {
    let named = state.sandboxes.store().snapshot_lessees().await?;
    listed.retain_mut(|snapshot| match named.get(&snapshot.id) {
        Some(lessee) => {
            snapshot.lessee = lessee.clone();
            true
        }
        None => false,
    });
    Ok(listed)
}

/// The volumes among `listed` the store has rows for, and every Kit volume,
/// which belongs to its sandbox.
pub async fn named_volumes(
    state: &OrchestratorState,
    mut listed: Vec<burrow_proto::common::v1::Volume>,
) -> burrow_store::Result<Vec<burrow_proto::common::v1::Volume>> {
    let named = state.sandboxes.store().volume_lessees().await?;
    listed.retain_mut(|volume| match named.get(&volume.name) {
        Some(lessee) => {
            volume.lessee = lessee.clone();
            true
        }
        None => volume
            .labels
            .contains_key(burrow_common::kit::VOLUME_OWNER_LABEL),
    });
    Ok(listed)
}

async fn inventory(state: &OrchestratorState, node_id: &str, client: &mut crate::api::NodeClient) {
    let node_id = node_id.to_string();
    // Where each snapshot lives is learned from the nodes, which of them
    // exist from the store.
    match client
        .list_snapshots(nodepb::NodeListSnapshotsRequest {
            sandbox_id: String::new(),
        })
        .await
    {
        Ok(resp) => match named_snapshots(state, resp.into_inner().snapshots).await {
            Ok(listed) => {
                let held = state.snapshots.reconcile_node(&node_id, listed);
                builds::note_inventory(state, &node_id);
                tracing::debug!(node_id, held, "refreshed node snapshots");
            }
            Err(err) => tracing::warn!(node_id, %err, "could not read snapshot rows"),
        },
        Err(err) => tracing::warn!(node_id, %err, "node snapshot inventory unavailable"),
    }

    match client
        .list_volumes(burrow_proto::api::v1::ListVolumesRequest {
            node_id: String::new(),
        })
        .await
    {
        Ok(resp) => match named_volumes(state, resp.into_inner().volumes).await {
            Ok(listed) => {
                let held = state.volumes.reconcile_node(&node_id, listed);
                tracing::debug!(node_id, held, "refreshed node volumes");
            }
            Err(err) => tracing::warn!(node_id, %err, "could not read volume rows"),
        },
        Err(err) => tracing::warn!(node_id, %err, "node volume inventory unavailable"),
    }
    reconcile_stored(state).await;
}

/// Makes the snapshots and volumes no node holds exactly the durable ones
/// recorded as stored, as each was when it was last uploaded.
pub async fn reconcile_stored(state: &OrchestratorState) {
    use prost::Message as _;
    let store = state.sandboxes.store();
    let records = |kind: &'static str| async move {
        store.stored_records(kind).await.map(|rows| {
            rows.into_iter()
                .map(|(_, _, record)| record)
                .collect::<Vec<Vec<u8>>>()
        })
    };
    match records("snapshot").await {
        Ok(rows) => {
            let listed = rows
                .iter()
                .filter_map(|record| burrow_proto::common::v1::Snapshot::decode(&record[..]).ok())
                .filter(|snapshot| snapshot.is_durable)
                .collect();
            match named_snapshots(state, listed).await {
                Ok(listed) => {
                    let (adopted, forgotten) = state.snapshots.reconcile_remote(listed);
                    if adopted > 0 || !forgotten.is_empty() {
                        tracing::info!(
                            adopted,
                            forgotten = forgotten.len(),
                            "reconciled snapshots with what is stored"
                        );
                    }
                }
                Err(err) => tracing::warn!(%err, "could not read snapshot rows"),
            }
        }
        Err(err) => tracing::warn!(%err, "could not read stored snapshots"),
    }
    match records("volume").await {
        Ok(rows) => {
            let listed = rows
                .iter()
                .filter_map(|record| burrow_proto::common::v1::Volume::decode(&record[..]).ok())
                .collect();
            match named_volumes(state, listed).await {
                Ok(listed) => {
                    let (adopted, forgotten) = state
                        .volumes
                        .reconcile_remote(listed, |node| state.nodes.knows(node));
                    if adopted > 0 || forgotten > 0 {
                        tracing::info!(
                            adopted,
                            forgotten,
                            "reconciled volumes with what is stored"
                        );
                    }
                }
                Err(err) => tracing::warn!(%err, "could not read volume rows"),
            }
        }
        Err(err) => tracing::warn!(%err, "could not read stored volumes"),
    }
}

/// Publishes this replica's address and reads every live replica's back, so
/// heartbeat responses carry the whole control plane for nodes to deny.
async fn advertise_replica(state: Arc<OrchestratorState>, address: Option<String>) {
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        ticker.tick().await;
        let now = burrow_common::unix_now_ms();
        let mut hosts = match &state.store {
            Some(store) => {
                let replica = burrow_store::ReplicaRow {
                    id: status::REPLICA_ID.clone(),
                    address: address.clone().unwrap_or_default(),
                    last_seen_ms: now,
                    version: burrow_common::VERSION.into(),
                    is_leader: state.leader.is_leader(),
                };
                if let Err(err) = store.touch_replica(&replica).await {
                    tracing::warn!(%err, "could not advertise this replica");
                }
                store
                    .replica_addresses(now - REPLICA_SEEN_MS)
                    .await
                    .unwrap_or_default()
            }
            None => Vec::new(),
        };
        if let Some(address) = &address
            && !hosts.contains(address)
        {
            hosts.push(address.clone());
        }
        *state.control_plane_hosts.lock().unwrap() = hosts;
    }
}

/// How recently a replica must have advertised itself to be denied. A dead
/// replica's address is still denied for this long, which costs nothing.
pub const REPLICA_SEEN_MS: i64 = 60_000;

/// What this host's name resolves to, skipping loopback.
async fn own_address() -> Option<String> {
    let name = std::env::var("HOSTNAME")
        .ok()
        .filter(|name| !name.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|name| name.trim().to_string())
        })?;
    tokio::net::lookup_host((name.as_str(), 0))
        .await
        .ok()?
        .map(|address| address.ip())
        .find(|ip| !ip.is_loopback())
        .map(|ip| ip.to_string())
}

/// How often the reaper looks, capped so a short expiry is still enforced
/// promptly and a long one does not mean a busy loop.
const REAP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a claim may sit without a sandbox before it is read as an
/// abandoned create. Far longer than any create takes.
const CLAIM_ORPHAN_SECS: i64 = 600;

/// Writes off nodes that have been silent far longer than unhealthy.
///
/// A node silent for `expiry` is presumed gone, and its entry and credential
/// are dropped. A suspended sandbox whose state is in the object store is
/// kept, unplaced, for the next start to put on another node. Every other
/// sandbox stays placed on it: if it comes back holding one at the same
/// generation it keeps it, and it destroys only what was deleted or placed
/// elsewhere since. Its open usage intervals are closed at its last
/// heartbeat, so none of the silence is attributed to its sandboxes, and
/// those it still holds are metered again from its first heartbeat back.
async fn reap_dead_nodes(state: Arc<OrchestratorState>, expiry: Option<std::time::Duration>) {
    let period = expiry.map_or(REAP_INTERVAL, |expiry| REAP_INTERVAL.min(expiry));
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        // Once for the fleet, not once per replica.
        if !state.leader.is_leader() {
            continue;
        }
        if let Some(expiry) = expiry {
            for node_id in state.nodes.expired(expiry) {
                write_off_node(&state, &node_id, expiry).await;
            }
        }
        // A replica that died half way through a create leaves its claims on
        // an id and a name with no sandbox behind them.
        if let Some(store) = &state.store {
            match store
                .sweep_claims(burrow_common::unix_now() - CLAIM_ORPHAN_SECS)
                .await
            {
                Ok(0) => {}
                Ok(swept) => {
                    tracing::info!(swept, "released claims of creates that never finished")
                }
                Err(err) => tracing::warn!(%err, "could not sweep abandoned claims"),
            }
            let before = burrow_common::unix_now_ms() - PLACEMENT_DELETES_KEPT_MS;
            if let Err(err) = store.prune_placement_deletes(before).await {
                tracing::warn!(%err, "could not prune the placement delete log");
            }
            if let Err(err) = store.prune_key_lineage().await {
                tracing::warn!(%err, "could not prune the lineage of deleted sandboxes");
            }
        }
    }
}

/// How long deleted placement ids are kept for replicas catching up, far
/// past the furthest back one reads.
const PLACEMENT_DELETES_KEPT_MS: i64 = 600_000;

fn read_pem(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {}", path.display()))
}

/// TLS for the listener, and for calls out to nodes.
fn configure_tls(args: &Args) -> anyhow::Result<Option<tonic::transport::ServerTlsConfig>> {
    use tonic::transport::{Certificate, ClientTlsConfig, Identity, ServerTlsConfig};
    let identity = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(Identity::from_pem(read_pem(cert)?, read_pem(key)?)),
        _ => None,
    };
    if let Some(ca) = &args.node_tls_ca {
        let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(read_pem(ca)?));
        if let Some(identity) = identity.clone() {
            tls = tls.identity(identity);
        }
        let _ = api::NODE_TLS.set(tls);
    }
    let Some(identity) = identity else {
        tracing::warn!(
            "the API and node registry are PLAINTEXT: anyone on the path can read the api key, \
             node credentials and the traffic they carry. Set --tls-cert and --tls-key outside \
             a trusted network."
        );
        return Ok(None);
    };
    let mut tls = ServerTlsConfig::new().identity(identity);
    if let Some(ca) = &args.tls_client_ca {
        tls = tls.client_ca_root(Certificate::from_pem(read_pem(ca)?));
    }
    Ok(Some(tls))
}

/// Rereads every node's call key, so a key another replica issued, rotated
/// or revoked reaches this one.
async fn refresh_node_keys(state: Arc<OrchestratorState>) {
    let mut tick = tokio::time::interval(nodeauth::CALL_KEYS_REFRESH);
    loop {
        tick.tick().await;
        if let Err(err) = state.node_keys.refresh(state.sandboxes.store()).await {
            tracing::warn!(%err, "could not reread the nodes' call keys");
        }
    }
}

/// Writes off one node, if this replica still leads and the node is still
/// silent in the store, which another replica's heartbeat may have updated
/// since this one read it. Returns whether it did.
async fn write_off_node(
    state: &OrchestratorState,
    node_id: &str,
    expiry: std::time::Duration,
) -> bool {
    let Some(epoch) = state.leader.epoch() else {
        return false;
    };
    let info = state.nodes.info(node_id).unwrap_or_default();
    let before = burrow_common::unix_now_ms() - expiry.as_millis() as i64;
    let written_off = match state
        .sandboxes
        .write_off(node_id, &info, before, epoch)
        .await
    {
        Ok(Some(written_off)) => written_off,
        Ok(None) => return false,
        Err(err) => {
            tracing::warn!(node_id, %err, "could not write off a node in the store");
            return false;
        }
    };
    ledger::write_off_node(state, node_id).await;
    let sandboxes::WrittenOff { stayed, unplaced } = written_off;
    // Its snapshots go with it: they only ever existed on that node.
    // Its durable volumes stay, to be taken from it.
    state.snapshots.forget_node(node_id);
    let volumes = state.volumes.forget_node(node_id);
    state.nodes.remove_node(node_id);
    state.node_keys.forget(node_id);
    for sandbox in unplaced.iter().filter(|s| !s.public_ips.is_empty()) {
        tracing::warn!(
            node_id,
            sandbox = sandbox.id,
            "sandbox holds public addresses that reach only this node; it stays \
             unplaced until the node returns or its addresses are detached"
        );
    }
    tracing::warn!(
        node_id,
        stayed = stayed.len(),
        first_stayed = stayed.first().map(|s| s.id.as_str()),
        unplaced = unplaced.len(),
        volumes,
        "node has been silent past its expiry; forgetting it. What the object store \
         can bring back is kept with no node; the rest stays placed on it, unreachable \
         until it returns or is deleted"
    );
    true
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    burrow_common::banner::print(env!("CARGO_PKG_VERSION"));
    // Replicas are told apart by host name, which is the pod name under
    // Kubernetes.
    let telemetry = burrow_common::telemetry::init(
        "burrow-orchestrator",
        None,
        &args.telemetry,
        std::time::Duration::from_secs(15),
    );
    let result = run(args).await;
    telemetry.shutdown().await;
    result
}

async fn run(args: Args) -> anyhow::Result<()> {
    let listener_tls = configure_tls(&args)?;
    let health_listener = tokio::net::TcpListener::bind(args.health_listen)
        .await
        .with_context(|| format!("--health-listen {}", args.health_listen))?;
    let operator_tokens = burrow_common::auth::load_tokens(None, args.operator_key_file.as_deref());
    let mut tokens =
        burrow_common::auth::load_tokens(args.api_key.as_deref(), args.api_key_file.as_deref());
    tokens.extend(operator_tokens.iter().cloned());
    let auth = burrow_common::auth::TokenAuth::new(tokens.clone());
    if !auth.is_enabled() {
        tracing::warn!(
            "no --api-key configured: the API is UNAUTHENTICATED and anyone \
             who can reach it can create and exec into sandboxes"
        );
    }

    // The join token is a separate privilege from using the API: it admits a
    // node to the fleet, and sharing it with clients would let any API client
    // register a node over a real one and have other tenants' exec and log
    // streams routed to it. Calls out to nodes are signed with each node's own
    // key, never with it.
    let node_tokens = burrow_common::auth::load_tokens(
        args.node_token.as_deref(),
        args.node_token_file.as_deref(),
    );
    if node_tokens.is_empty() && !args.is_node_join_disabled {
        tracing::warn!(
            "no --node-token configured: no node can join, and only nodes holding their own \
             credential register. Set --node-token (or BURROW_NODE_TOKEN) and give joining \
             nodes the same value."
        );
    }
    let node_auth = burrow_common::auth::TokenAuth::new(node_tokens.clone());

    let mut secrets = None;
    let store: Option<Arc<burrow_store::Store>> = match &args.database_url {
        // A database that was asked for and cannot be reached is a
        // misconfiguration, not something to paper over with an empty
        // in-memory registry that would then diverge from it.
        Some(url) => Some(Arc::new(
            burrow_store::Store::connect_postgres(url)
                .await
                .context("connecting to --database-url")?,
        )),
        None => Some(Arc::new(
            burrow_store::Store::open(&args.data_dir.join("orchestrator.db"))
                .await
                .with_context(|| {
                    format!(
                        "opening {}",
                        args.data_dir.join("orchestrator.db").display()
                    )
                })?,
        )),
    };
    let pool = burrow_net::ipam::AddressPool::new(
        &args.sandbox_pool,
        &args.sandbox_pool6,
        args.sandbox_pool_node_blocks,
    )
    .map_err(|err| anyhow::anyhow!("--sandbox-pool: {err}"))?;
    if let Some(store) = &store {
        adopt_address_pool(store, pool).await?;
    }
    let sandboxes = match &store {
        Some(store) => {
            let key = args
                .secrets_key_file
                .clone()
                .unwrap_or_else(|| args.data_dir.join("secrets.key"));
            match secrets::Secrets::open(Arc::clone(store), &key) {
                Ok(opened) => secrets = Some(opened),
                Err(err) => tracing::error!(%err, "secrets are unavailable: no usable key"),
            }
            sandboxes::SandboxRegistry::open(Arc::clone(store))
                .await
                .context("reading placements")?
        }
        None => anyhow::bail!("the orchestrator has no store"),
    };

    let data_key_file = args
        .data_key_file
        .clone()
        .unwrap_or_else(|| args.data_dir.join("data.key"));
    if !data_key_file.exists()
        && !sandboxes
            .store()
            .list_nodes()
            .await
            .context("reading nodes")?
            .is_empty()
    {
        anyhow::bail!(
            "there is no cluster data key at {}, but the database already holds nodes: a \
             cluster on Burrow 0.1 upgrades through 0.2 first, and any other cluster restores \
             the key every replica shares",
            data_key_file.display()
        );
    }
    let data_key = Arc::new(
        burrow_common::datakey::ClusterKey::open(&data_key_file)
            .context("opening the cluster data key")?,
    );

    let access_key = args
        .access_key_file
        .clone()
        .unwrap_or_else(|| args.data_dir.join("access.key"));
    let access_trusted = args
        .access_trusted_key_files
        .iter()
        .map(|path| burrow_common::access::trusted_key(path))
        .collect::<Result<Vec<_>, _>>()
        .context("--access-trusted-key-file")?;
    let access = match burrow_common::access::Signer::open(&access_key) {
        Ok(signer) => Some(signer),
        Err(err) => {
            tracing::error!(%err, "access tokens are unavailable: no usable key");
            None
        }
    };

    let object_store = match (&args.object_store, &args.object_store_endpoint) {
        (Some(url), Some(endpoint)) => {
            let store = objstore::FleetStore::open(&objstore::Options {
                url: url.clone(),
                endpoint: endpoint.clone(),
                region: args.object_store_region.clone(),
                grant_ttl: std::time::Duration::from_secs(args.object_store_grant_ttl_secs.max(60)),
            })?;
            tracing::info!(store = store.describe(), "using the object store");
            Some(store)
        }
        (Some(_), None) => anyhow::bail!("--object-store needs --object-store-endpoint"),
        (None, _) => anyhow::bail!(
            "the orchestrator needs the fleet's object store: nodes read each other's stored \
             state only through reads it signs. Pass --object-store and --object-store-endpoint"
        ),
    };

    let sandbox_lease_secs = match args.node_expiry_secs {
        0 => 0,
        // Short of the expiry by a few beats, so a node has stopped resuming
        // its durable sandboxes before any other node can be handed them.
        secs => secs
            .saturating_sub(3 * HEARTBEAT_INTERVAL.as_secs())
            .max(1)
            .min(u32::MAX as u64) as u32,
    };
    tracing::info!(
        strategy = %args.placement_strategy,
        warm_bonus = args.placement_warm_bonus,
        build_bonus = args.placement_build_bonus,
        "placement"
    );
    let state = Arc::new(OrchestratorState {
        nodes: registry::NodeRegistry::new(pool).with_placement(registry::PlacementConfig {
            strategies: args.placement_strategy.clone(),
            warm_bonus: args.placement_warm_bonus,
            build_bonus: args.placement_build_bonus,
        }),
        sandboxes,
        leader: leader::Leader::spawn(store.clone()),
        events: events::EventLog::new(store.clone()),
        store: store.clone(),
        control_plane_hosts: std::sync::Mutex::new(Vec::new()),
        node_keys: Arc::new(nodeauth::NodeKeys::new(Arc::clone(&data_key))),
        data_key,
        secrets,
        access,
        access_trusted,
        snapshots: snapshots::SnapshotRegistry::default(),
        volumes: volumes::VolumeRegistry::default(),
        channels: api::NodeChannels::default(),
        node_join: nodeauth::Join {
            token: node_auth,
            is_disabled: args.is_node_join_disabled,
        },
        sandbox_lease_secs,
        ips: api::ips::IpConfig {
            operator_tokens,
            quota: args.ip_quota,
            quarantine_secs: args.ip_quarantine_secs.max(0),
        },
        admission: admission::Admission::new(args.node_concurrency),
        tagged: Default::default(),
        relocating: Default::default(),
        cpu_baselines: cpubase::CpuBaselines::new(
            args.cpu_baseline,
            args.cpu_baseline_pool.clone(),
        ),
        object_store,
        manifests: Default::default(),
        byol_node_labels: args
            .byol_node_labels
            .iter()
            .map(|pair| {
                pair.split_once('=')
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .ok_or_else(|| anyhow::anyhow!("--byol-node-label {pair:?} is not KEY=VALUE"))
            })
            .collect::<anyhow::Result<_>>()?,
    });

    tracing::info!(
        listen = %args.listen,
        authenticated = auth.is_enabled(),
        node_token = !node_tokens.is_empty(),
        node_join = !args.is_node_join_disabled,
        node_expiry_secs = args.node_expiry_secs,
        "burrow-orchestrator starting"
    );
    state.snapshots.register();

    let expiry = match args.node_expiry_secs {
        0 => {
            tracing::warn!(
                "--node-expiry-secs is 0: a node that never comes back keeps its \
                 placements, and the names and capacity they hold, indefinitely"
            );
            None
        }
        secs => Some(std::time::Duration::from_secs(secs)),
    };
    state
        .node_keys
        .refresh(state.sandboxes.store())
        .await
        .context("reading the nodes' call keys")?;
    tokio::spawn(refresh_node_keys(Arc::clone(&state)));
    tokio::spawn(reap_dead_nodes(Arc::clone(&state), expiry));
    tokio::spawn(builds::retain_forever(Arc::clone(&state)));
    tokio::spawn(collect::run(Arc::clone(&state)));
    tokio::spawn(migrate_0_3::layout::run(Arc::clone(&state)));
    tokio::spawn(cpubase::log_at_startup(Arc::clone(&state)));
    let advertise = match args.advertise.clone() {
        Some(address) => Some(address),
        None => own_address().await,
    };
    match &advertise {
        Some(address) => tracing::info!(
            address,
            "advertising this replica to nodes as a host to deny"
        ),
        None => tracing::warn!(
            "cannot tell this replica's own address; set --advertise, or sandboxes \
             may be able to reach it directly"
        ),
    }
    tokio::spawn(advertise_replica(Arc::clone(&state), advertise));
    tokio::spawn(ledger::run(Arc::clone(&state)));
    api::pending::spawn(api::ApiService(Arc::clone(&state)));
    // Several replicas share a Postgres; each catches up with the others'
    // writes. One replica on SQLite has nobody to catch up with.
    if let Some(store) = &store
        && store.is_postgres()
    {
        if let Err(err) = cluster::reload_nodes(&state, store).await {
            tracing::warn!(%err, "could not read the fleet from the store");
        }
        cluster::spawn(Arc::clone(&state), Arc::clone(store));
    }

    tracing::info!(listen = %args.health_listen, "health probes listening on /livez and /readyz");
    {
        let state = Arc::clone(&state);
        tokio::spawn(burrow_common::health::serve_on(
            health_listener,
            move || {
                let state = Arc::clone(&state);
                async move { health::report(&state).await }
            },
        ));
    }
    let grpc_health = {
        let state = Arc::clone(&state);
        burrow_common::health::grpc(move || {
            let state = Arc::clone(&state);
            async move { health::report(&state).await }
        })
    };
    let mut server = Server::builder();
    if let Some(tls) = listener_tls {
        server = server.tls_config(tls).context("--tls-cert/--tls-key")?;
    }
    server
        .layer(burrow_common::telemetry::propagation::TraceContextLayer)
        .add_service(tonic::service::interceptor::InterceptedService::new(
            BurrowServer::new(api::ApiService(state.clone()))
                .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
                .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES),
            auth.clone(),
        ))
        .add_service(grpc_health)
        .add_service(
            NodeRegistryServer::new(NodeRegistryService(state))
                .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES),
        )
        .serve(args.listen)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_proto::common::v1 as common;
    use prost::Message as _;

    async fn registry() -> (NodeRegistryService, Arc<burrow_store::Store>) {
        let api = crate::api::tests::replica(sandboxes::SandboxRegistry::in_memory().await);
        let store = Arc::clone(api.0.sandboxes.store());
        (NodeRegistryService(Arc::clone(&api.0)), store)
    }

    fn key(kind: &str, id: &str) -> nodepb::DataKeyRef {
        nodepb::DataKeyRef {
            kind: kind.into(),
            id: id.into(),
        }
    }

    async fn place(store: &burrow_store::Store, id: &str, node: &str, mounts: &[&str]) {
        let record = common::Sandbox {
            id: id.into(),
            node_id: node.into(),
            policy: Some(common::Policy {
                volumes: mounts
                    .iter()
                    .map(|volume| common::VolumeMount {
                        volume: volume.to_string(),
                        is_read_only: true,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        store
            .insert_placement(&burrow_store::PlacementRow {
                id: id.into(),
                node_id: node.into(),
                record: record.encode_to_vec(),
                generation: 1,
                ..Default::default()
            })
            .await
            .unwrap();
    }

    async fn keys(
        registry: &NodeRegistryService,
        store: &burrow_store::Store,
        node: &str,
        refs: Vec<nodepb::DataKeyRef>,
    ) -> Result<Vec<nodepb::DataKey>, tonic::Code> {
        let req = nodeauth::as_node(
            store,
            node,
            nodepb::DataKeysRequest {
                node_id: node.into(),
                refs,
            },
        )
        .await;
        registry
            .data_keys(req)
            .await
            .map(|resp| resp.into_inner().keys)
            .map_err(|err| err.code())
    }

    fn info(id: &str) -> nodepb::RegisterRequest {
        nodepb::RegisterRequest {
            info: Some(common::NodeInfo {
                id: id.into(),
                address: format!("http://{id}:7071"),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// A node is handed the keys of what it holds, as every replica derives
    /// them, and refused the keys of what another node holds.
    #[tokio::test]
    async fn a_node_is_handed_keys_only_for_what_it_holds() {
        let (registry, store) = registry().await;
        place(&store, "sbx_1", "n1", &[]).await;
        store.insert_snapshot("snap_1", "n1", 1).await.unwrap();
        let handed = keys(
            &registry,
            &store,
            "n1",
            vec![key("sandbox", "sbx_1"), key("snapshot", "snap_1")],
        )
        .await
        .unwrap();
        assert_eq!(handed.len(), 2);
        let derived = registry
            .0
            .data_key
            .derive(burrow_common::datakey::Kind::Sandbox, "sbx_1");
        assert_eq!(handed[0].key, derived.as_bytes());
        assert_ne!(handed[0].key, handed[1].key);

        for refs in [
            vec![key("sandbox", "sbx_1")],
            vec![key("snapshot", "snap_1")],
            vec![key("sandbox", "sbx_unknown")],
        ] {
            assert_eq!(
                keys(&registry, &store, "n2", refs).await.unwrap_err(),
                tonic::Code::PermissionDenied
            );
        }
        assert_eq!(
            keys(&registry, &store, "n1", vec![key("template", "t")])
                .await
                .unwrap_err(),
            tonic::Code::InvalidArgument
        );
    }

    /// A move writes the row onto its target before the target is asked to
    /// take the sandbox up, and from then the target is handed its key and
    /// the source is not.
    #[tokio::test]
    async fn a_move_target_is_handed_the_key_and_the_source_is_not() {
        let (registry, store) = registry().await;
        place(&store, "sbx_1", "n1", &[]).await;
        let sandbox = || vec![key("sandbox", "sbx_1")];
        assert!(keys(&registry, &store, "n1", sandbox()).await.is_ok());
        assert!(keys(&registry, &store, "n2", sandbox()).await.is_err());
        store
            .move_placement("sbx_1", "n1", 1, "n2", &[], 1)
            .await
            .unwrap()
            .unwrap();
        assert!(keys(&registry, &store, "n2", sandbox()).await.is_ok());
        assert_eq!(
            keys(&registry, &store, "n1", sandbox()).await.unwrap_err(),
            tonic::Code::PermissionDenied
        );
    }

    /// A fork or a restore elsewhere holds memory sealed under what it was
    /// made from, so its node is handed those keys too, and only its node.
    #[tokio::test]
    async fn a_child_node_is_handed_the_keys_of_what_the_child_came_from() {
        let (registry, store) = registry().await;
        store.insert_snapshot("snap_1", "n1", 1).await.unwrap();
        place(&store, "sbx_restored", "n2", &[]).await;
        store
            .add_key_lineage("sbx_restored", &[("snapshot".into(), "snap_1".into())])
            .await
            .unwrap();
        place(&store, "sbx_fork", "n2", &[]).await;
        store
            .add_key_lineage(
                "sbx_fork",
                &[
                    ("sandbox".into(), "sbx_restored".into()),
                    ("snapshot".into(), "snap_1".into()),
                ],
            )
            .await
            .unwrap();
        assert!(
            keys(
                &registry,
                &store,
                "n2",
                vec![key("snapshot", "snap_1"), key("sandbox", "sbx_restored")]
            )
            .await
            .is_ok()
        );
        assert!(
            keys(&registry, &store, "n3", vec![key("snapshot", "snap_1")])
                .await
                .is_err()
        );
    }

    /// A node back from a write-off reports a volume another node took from
    /// it: that copy is lost. Its holder is told which generations readers
    /// elsewhere mount, and no other node is.
    #[tokio::test]
    async fn a_volume_taken_elsewhere_is_lost_and_its_read_generations_pinned() {
        let (registry, store) = registry().await;
        store.insert_volume("data", "n2", 1).await.unwrap();
        store.insert_volume("mine", "n1", 1).await.unwrap();
        let reported = |name: &str| common::Volume {
            name: name.into(),
            ..Default::default()
        };
        assert_eq!(
            held_elsewhere(&registry.0, "n1", &[reported("data"), reported("mine")])
                .await
                .unwrap(),
            ["data"]
        );
        let record = common::Sandbox {
            id: "sbx_reader".into(),
            node_id: "n3".into(),
            policy: Some(common::Policy {
                volumes: vec![common::VolumeMount {
                    volume: "data".into(),
                    is_read_only: true,
                    generation: 7,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        store
            .insert_placement(&burrow_store::PlacementRow {
                id: "sbx_reader".into(),
                node_id: "n3".into(),
                record: record.encode_to_vec(),
                generation: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        let names = ["data".to_string(), "mine".to_string()];
        let pins = volume_pins(&registry.0, "n2", &names).await.unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(
            (pins[0].name.as_str(), pins[0].generations.as_slice()),
            ("data", &[7][..])
        );
        assert!(
            volume_pins(&registry.0, "n1", &names)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A volume's key goes to its holder, to the node it is being moved to,
    /// to a node whose sandbox mounts it, and a Kit volume's to its
    /// sandbox's node.
    #[tokio::test]
    async fn a_volume_key_follows_its_holder_and_its_mounts() {
        let (registry, store) = registry().await;
        store.insert_volume("data", "n1", 1).await.unwrap();
        place(&store, "sbx_reader", "n2", &["data"]).await;
        place(&store, "sbx_0123", "n3", &[]).await;
        let data = || vec![key("volume", "data")];
        assert!(keys(&registry, &store, "n1", data()).await.is_ok());
        assert!(keys(&registry, &store, "n2", data()).await.is_ok());
        assert!(keys(&registry, &store, "n3", data()).await.is_err());
        store.set_volume_node("data", "n3").await.unwrap();
        assert!(keys(&registry, &store, "n3", data()).await.is_ok());
        assert!(keys(&registry, &store, "n1", data()).await.is_err());
        let kit = || vec![key("volume", "kit-sbx-0123-0a1b2c3d4e5f")];
        assert!(keys(&registry, &store, "n3", kit()).await.is_ok());
        assert!(keys(&registry, &store, "n1", kit()).await.is_err());
    }

    /// The join token registers a node and nothing else: it is refused for
    /// keys and heartbeats, and cannot take the id of a node holding a
    /// credential.
    #[tokio::test]
    async fn the_join_token_only_joins() {
        let (registry, store) = registry().await;
        place(&store, "sbx_1", "n1", &[]).await;
        let joined = registry
            .register(nodeauth::with_bearer(info("n1"), "join"))
            .await
            .unwrap()
            .into_inner();
        assert!(joined.credential.starts_with("bn1.n1."));

        let forged = registry
            .data_keys(nodeauth::with_bearer(
                nodepb::DataKeysRequest {
                    node_id: "n1".into(),
                    refs: vec![key("sandbox", "sbx_1")],
                },
                "join",
            ))
            .await
            .unwrap_err();
        assert_eq!(forged.code(), tonic::Code::Unauthenticated);
        let beat = registry
            .heartbeat(nodeauth::with_bearer(
                nodepb::HeartbeatRequest {
                    node_id: "n1".into(),
                    ..Default::default()
                },
                "join",
            ))
            .await
            .unwrap_err();
        assert_eq!(beat.code(), tonic::Code::Unauthenticated);

        let impostor = registry
            .register(nodeauth::with_bearer(info("n1"), "join"))
            .await
            .unwrap_err();
        assert_eq!(impostor.code(), tonic::Code::PermissionDenied);

        let handed = registry
            .data_keys(nodeauth::with_bearer(
                nodepb::DataKeysRequest {
                    node_id: String::new(),
                    refs: vec![key("sandbox", "sbx_1")],
                },
                &joined.credential,
            ))
            .await
            .unwrap();
        assert_eq!(handed.into_inner().keys.len(), 1);
    }

    /// A node's credential names it: it cannot speak for another node, nor
    /// re-register as one.
    #[tokio::test]
    async fn a_credential_speaks_only_for_its_node() {
        let (registry, store) = registry().await;
        place(&store, "sbx_2", "n2", &[]).await;
        let req = nodeauth::as_node(
            &store,
            "n1",
            nodepb::DataKeysRequest {
                node_id: "n2".into(),
                refs: vec![key("sandbox", "sbx_2")],
            },
        )
        .await;
        assert_eq!(
            registry.data_keys(req).await.unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
        let req = nodeauth::as_node(&store, "n1", info("n2")).await;
        assert_eq!(
            registry.register(req).await.unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
    }

    /// A revoked node is refused everything until it joins again, and a
    /// node written off loses its credential with it.
    #[tokio::test]
    async fn a_revoked_node_is_refused() {
        let (registry, store) = registry().await;
        place(&store, "sbx_1", "n1", &[]).await;
        let credential = registry
            .register(nodeauth::with_bearer(info("n1"), "join"))
            .await
            .unwrap()
            .into_inner()
            .credential;
        let fetch = || {
            registry.data_keys(nodeauth::with_bearer(
                nodepb::DataKeysRequest {
                    node_id: "n1".into(),
                    refs: vec![key("sandbox", "sbx_1")],
                },
                &credential,
            ))
        };
        assert!(fetch().await.is_ok());
        assert!(store.revoke_node_credential("n1").await.unwrap());
        assert_eq!(
            fetch().await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
        let again = registry
            .register(nodeauth::with_bearer(info("n1"), &credential))
            .await
            .unwrap_err();
        assert_eq!(again.code(), tonic::Code::Unauthenticated);
        let rejoined = registry
            .register(nodeauth::with_bearer(info("n1"), "join"))
            .await
            .unwrap()
            .into_inner();
        assert_ne!(rejoined.credential, credential);
    }

    /// Calls to each node are signed with a key from that node's own
    /// credential: node A's key is refused by node B, a rotation moves the
    /// key on, a revocation removes it, and a replica sharing the store signs
    /// with the same keys.
    #[tokio::test]
    async fn calls_to_each_node_are_signed_with_its_own_key() {
        use burrow_common::{nodecall, nodecred};
        let (registry, store) = registry().await;
        let join = |id: &'static str| {
            let registry = &registry;
            async move {
                registry
                    .register(nodeauth::with_bearer(info(id), "join"))
                    .await
                    .unwrap()
                    .into_inner()
                    .credential
            }
        };
        let (a, b) = (join("n1").await, join("n2").await);
        let now = burrow_common::unix_now_ms();
        let held_by = |credential: &str| {
            [nodecall::Key::new(&nodecred::call_key(
                nodecred::parse(credential).unwrap().secret,
            ))]
        };
        let signed = |keys: &nodeauth::NodeKeys, signer: &str, named: &str| {
            nodecall::mint(&keys.get(signer).unwrap(), named, now)
        };
        let keys = &registry.0.node_keys;
        assert!(nodecall::verify(&held_by(&a), "n1", &signed(keys, "n1", "n1"), now).is_ok());
        assert!(nodecall::verify(&held_by(&b), "n2", &signed(keys, "n2", "n2"), now).is_ok());
        for named in ["n1", "n2"] {
            assert_eq!(
                nodecall::verify(&held_by(&b), "n2", &signed(keys, "n1", named), now),
                Err(nodecall::Refused::Signature)
            );
        }

        let replica = nodeauth::test_keys();
        replica.refresh(&store).await.unwrap();
        assert!(nodecall::verify(&held_by(&a), "n1", &signed(&replica, "n1", "n1"), now).is_ok());

        let rotated = registry
            .register(nodeauth::with_bearer(info("n1"), &a))
            .await
            .unwrap()
            .into_inner()
            .credential;
        registry
            .push_events(nodeauth::with_bearer(
                nodepb::PushEventsRequest::default(),
                &rotated,
            ))
            .await
            .unwrap();
        let token = signed(keys, "n1", "n1");
        assert!(nodecall::verify(&held_by(&rotated), "n1", &token, now).is_ok());
        assert!(nodecall::verify(&held_by(&a), "n1", &token, now).is_err());

        assert!(store.revoke_node_credential("n1").await.unwrap());
        replica.refresh(&store).await.unwrap();
        assert!(replica.get("n1").is_none());
        assert!(replica.get("n2").is_some());
    }

    /// With joins off, the join token registers nothing, and a node holding
    /// its own credential still registers and is still signed for.
    #[tokio::test]
    async fn joins_off_refuse_the_join_token_and_keep_existing_nodes() {
        let (joining, store) = registry().await;
        let credential = joining
            .register(nodeauth::with_bearer(info("n1"), "join"))
            .await
            .unwrap()
            .into_inner()
            .credential;
        let mut state = crate::api::tests::state(
            sandboxes::SandboxRegistry::open(Arc::clone(&store))
                .await
                .unwrap(),
        );
        state.node_join.is_disabled = true;
        let registry = NodeRegistryService(Arc::new(state));
        let rogue = registry
            .register(nodeauth::with_bearer(info("rogue"), "join"))
            .await
            .unwrap_err();
        assert_eq!(rogue.code(), tonic::Code::PermissionDenied);
        assert!(store.node_credential("rogue").await.unwrap().is_none());
        assert!(
            registry
                .register(nodeauth::with_bearer(info("n1"), &credential))
                .await
                .is_ok()
        );
        registry.0.node_keys.refresh(&store).await.unwrap();
        assert!(registry.0.node_keys.get("n1").is_some());
    }

    /// With no node token, no token joins a node, the API key among them.
    #[tokio::test]
    async fn no_node_token_admits_no_join() {
        let (_, store) = registry().await;
        let mut state = crate::api::tests::state(
            sandboxes::SandboxRegistry::open(Arc::clone(&store))
                .await
                .unwrap(),
        );
        state.node_join.token = burrow_common::auth::TokenAuth::disabled();
        let registry = NodeRegistryService(Arc::new(state));
        for bearer in ["join", "api-key"] {
            let refused = registry
                .register(nodeauth::with_bearer(info("n1"), bearer))
                .await
                .unwrap_err();
            assert_eq!(refused.code(), tonic::Code::PermissionDenied);
        }
        assert!(store.node_credential("n1").await.unwrap().is_none());
    }

    /// A registration with the current credential is handed a replacement,
    /// and the old one is accepted until the replacement is first presented.
    #[tokio::test]
    async fn a_credential_rotates_once_its_replacement_is_used() {
        let (registry, _store) = registry().await;
        let first = registry
            .register(nodeauth::with_bearer(info("n1"), "join"))
            .await
            .unwrap()
            .into_inner()
            .credential;
        let second = registry
            .register(nodeauth::with_bearer(info("n1"), &first))
            .await
            .unwrap()
            .into_inner()
            .credential;
        assert!(second.starts_with("bn1.n1.") && second != first);
        let push = |credential: &str| {
            registry.push_events(nodeauth::with_bearer(
                nodepb::PushEventsRequest::default(),
                credential,
            ))
        };
        assert!(push(&first).await.is_ok());
        assert!(push(&second).await.is_ok());
        assert_eq!(
            push(&first).await.unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
    }
}
