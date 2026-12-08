//! The fleet's object store, spoken to as S3 through Apache OpenDAL.
//!
//! Each node writes only under its own prefix, `nodes/<node>/`, and reads
//! builds from `shared/`, which the orchestrator alone writes. What another
//! node stored is read through a handle for that one sandbox, snapshot or
//! volume ([`ObjectStore::for_object`]), whose requests go to reads the
//! orchestrator signs for exactly the keys asked: the node's own key never
//! reaches another node's prefix.
//!
//! Whole objects only: put, get, head, delete and a prefix listing. Requests
//! go out on the node's own TLS stack, reqwest on rustls and ring, so the
//! musl cross build stays free of a second one. Credentials come from the
//! environment, `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, the way
//! every S3 tool reads them; the endpoint is always addressed path-style,
//! which every self-hosted store supports and which a bucket name with a dot
//! needs.
//!
//! Every request is retried on throttling (S3's `503 SlowDown`) and on
//! transient failures, with exponential backoff and jitter. A read that
//! breaks part way is taken up again from where it stopped.
//!
//! Every request is bounded in time, so a store that stops answering fails
//! a request rather than holding it forever: opening a connection, each step
//! of a try (waiting for an answer to start, each piece of a body), and all
//! tries together. Sockets carry TCP keepalive, and the pool drops a
//! connection idle long enough that the network may have forgotten it.

use std::collections::HashMap;
use std::future::IntoFuture;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures::TryStreamExt as _;
use opendal::layers::{RetryLayer, TimeoutLayer};
use opendal::{ErrorKind, HttpTransporter, Operator};
use opendal_http_transport_reqwest::ReqwestTransport;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tonic::Status;

/// Names chunks: by SHA-256 in the clear, by a MAC under the data key when
/// sealed.
#[derive(Clone)]
pub struct ChunkIds(Option<Arc<burrow_common::datakey::DataKey>>);

impl ChunkIds {
    pub fn of(&self, bytes: &[u8]) -> String {
        use sha2::Digest as _;
        match &self.0 {
            None => hex::encode(sha2::Sha256::digest(bytes)),
            Some(key) => key.chunk_id(bytes),
        }
    }
}

type Signer = reqsign_core::Signer<reqsign_aws_v4::Credential>;

#[derive(Clone)]
pub struct ObjectStore {
    op: Operator,
    /// The same store with a whole try for each part of a file's upload, a
    /// part being far larger than [`Timeouts::read`] is sized for.
    bulk: Operator,
    /// For the bucket itself, which OpenDAL does not reach.
    http: reqwest::Client,
    signer: Arc<Signer>,
    attempts: u32,
    region: String,
    endpoint: String,
    bucket: String,
    /// Key prefix inside the bucket, empty or ending in `/`.
    prefix: String,
    /// Chunk puts in flight on this node, across every upload.
    uploads: Arc<tokio::sync::Semaphore>,
    /// Chunk puts one upload keeps in flight.
    upload_parallelism: usize,
    /// The first wait before an upload that failed whole is tried again.
    requeue_after: Duration,
    timeouts: Timeouts,
    /// Seals what goes through this handle: a sandbox's, snapshot's or
    /// volume's guest data, under its data key. `None` for what has no
    /// guest data in it: template builds and images.
    seal: Option<Arc<burrow_common::datakey::DataKey>>,
    /// The node whose prefix this handle is rooted at: this node's own.
    node: String,
    /// `shared/`, where the orchestrator publishes builds.
    shared: Option<Arc<ObjectStore>>,
    /// A handle that only reads: `shared/`, or another node's objects.
    is_read_only: bool,
    /// Reads of another node's objects, through URLs the orchestrator signs.
    grants: Option<Arc<Grants>>,
}

/// Where the objects of one sandbox, snapshot or volume another node stored
/// are read from: URLs the orchestrator signed for each key, asked for in
/// batches and asked for again once they lapse.
pub struct Grants {
    kind: burrow_common::datakey::Kind,
    id: String,
    /// The node whose prefix holds them.
    owner: String,
    /// Reads of this claimant's manifest rather than the owner's state.
    claimant: String,
    urls: std::sync::Mutex<HashMap<String, (String, i64)>>,
    /// The index each chunk was read through, which a grant of the chunk
    /// names: the orchestrator signs only chunks an index lists.
    named_by: std::sync::Mutex<HashMap<String, String>>,
}

/// Keys asked for in one grant.
const GRANT_BATCH: usize = 500;
/// A signed URL is asked for again this long before it lapses.
const GRANT_MARGIN_MS: i64 = 60_000;

impl Grants {
    async fn url(&self, key: &str) -> Result<String, Status> {
        let now = burrow_common::unix_now_ms();
        let stale: Vec<String> = {
            let urls = self.urls.lock().unwrap();
            if let Some((url, expires)) = urls.get(key)
                && *expires - GRANT_MARGIN_MS > now
            {
                return Ok(url.clone());
            }
            std::iter::once(key.to_string())
                .chain(
                    urls.iter()
                        .filter(|(held, (_, expires))| {
                            held.as_str() != key && *expires - GRANT_MARGIN_MS <= now
                        })
                        .map(|(held, _)| held.clone()),
                )
                .take(GRANT_BATCH)
                .collect()
        };
        self.fetch(stale).await?;
        self.urls
            .lock()
            .unwrap()
            .get(key)
            .map(|(url, _)| url.clone())
            .ok_or_else(|| Status::internal(format!("no signed read of {key} came back")))
    }

    async fn fetch(&self, keys: Vec<String>) -> Result<(), Status> {
        let indexes = {
            let named_by = self.named_by.lock().unwrap();
            let mut indexes = std::collections::BTreeSet::new();
            for key in keys
                .iter()
                .filter(|key| key.starts_with(crate::chunks::CHUNK_STORE))
            {
                let index = named_by.get(key).ok_or_else(|| {
                    Status::internal(format!("{key} is read through no index yet"))
                })?;
                indexes.insert(index.clone());
            }
            indexes.into_iter().collect::<Vec<_>>()
        };
        let grant = crate::keys::installed()
            .grant_reads(self.kind, &self.id, &keys, &indexes, &self.claimant)
            .await?;
        if grant.is_own || grant.owner != self.owner {
            return Err(Status::aborted(format!(
                "{} {} is now stored on node {:?}, not {:?}",
                self.kind.as_str(),
                self.id,
                grant.owner,
                self.owner
            )));
        }
        let mut urls = self.urls.lock().unwrap();
        for (key, url) in keys.into_iter().zip(grant.urls) {
            urls.insert(key, (url, grant.expires_at_ms));
        }
        Ok(())
    }

    fn forget(&self, key: &str) {
        self.urls.lock().unwrap().remove(key);
    }

    fn learn(&self, key: &str, index: &crate::chunks::ImageIndex) {
        let mut named_by = self.named_by.lock().unwrap();
        for digest in index.digests() {
            named_by.insert(crate::chunks::chunk_key(&digest), key.to_string());
        }
    }

    /// Asks for every key in `keys` not yet granted, in batches.
    async fn prefetch(&self, keys: Vec<String>) -> Result<(), Status> {
        let now = burrow_common::unix_now_ms();
        let missing: Vec<String> = {
            let urls = self.urls.lock().unwrap();
            let mut seen = std::collections::HashSet::new();
            keys.into_iter()
                .filter(|key| {
                    urls.get(key)
                        .is_none_or(|(_, expires)| *expires - GRANT_MARGIN_MS <= now)
                })
                .filter(|key| seen.insert(key.clone()))
                .collect()
        };
        for batch in missing.chunks(GRANT_BATCH) {
            self.fetch(batch.to_vec()).await?;
        }
        Ok(())
    }
}

/// A grant the orchestrator gave: whether this node itself holds what was
/// asked about, the node that does, the nodes it was handed to for an adopt
/// since, a URL per key asked for, and when they lapse.
#[derive(Default)]
pub struct Grant {
    pub is_own: bool,
    pub owner: String,
    pub claimants: Vec<String>,
    pub urls: Vec<String>,
    pub expires_at_ms: i64,
}

/// Where the store is, from the flags: `s3://bucket/prefix` and an endpoint,
/// and how hard to push it.
pub struct Options {
    pub url: String,
    pub endpoint: String,
    pub region: String,
    /// Tries per request before it fails.
    pub attempts: u32,
    /// Chunk puts in flight on this node.
    pub uploads: usize,
    /// Chunk puts in flight per upload, which is per sandbox.
    pub uploads_per_sandbox: usize,
    /// The key's access key id and secret, a line each, in place of the
    /// environment's.
    pub credentials_file: Option<std::path::PathBuf>,
}

struct Credentials {
    access_key: String,
    secret_key: String,
}

/// The backoff between tries: doubling from here up to [`MAX_BACKOFF`], with
/// jitter.
const INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(20);

/// Between tries of an upload that failed whole, doubling up to the cap.
const REQUEUE_AFTER: Duration = Duration::from_secs(30);
const MAX_REQUEUE_AFTER: Duration = Duration::from_secs(600);

/// Each part of a file's upload. A file no larger goes up in one request.
const PART_SIZE: usize = 16 << 20;

/// Idle time before a socket's first keepalive probe, the time between
/// probes, and the probes unanswered before the socket is given up on. A
/// connection moving data sends none; an idle one the network dropped is
/// found within two minutes.
const KEEPALIVE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_RETRIES: u32 = 4;

/// How long a connection may sit unused in the pool: shorter than the idle
/// timeout of the NAT gateways and load balancers in front of most stores,
/// so a request is not sent down a connection one of them already dropped.
const POOL_IDLE: Duration = Duration::from_secs(30);

/// How long each request to the store may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Timeouts {
    /// Opening a connection.
    pub connect: Duration,
    /// Each step of a try: from sending a request to the first byte of its
    /// answer, the request's body included, and each wait for more of an
    /// answer's body. A part of a file's upload is given [`Self::attempt`]
    /// instead.
    pub read: Duration,
    /// One try of a part of a file's upload.
    pub attempt: Duration,
    /// Every try of one request, with the waits between them.
    pub operation: Duration,
}

impl Timeouts {
    pub const DEFAULT: Self = Self {
        connect: Duration::from_secs(10),
        read: Duration::from_secs(30),
        attempt: Duration::from_secs(600),
        operation: Duration::from_secs(900),
    };
}

impl ObjectStore {
    /// The store as node `node` reaches it: rooted at its own prefix, with
    /// `shared/` beside it.
    pub fn open(options: &Options, node: &str) -> anyhow::Result<Self> {
        let rest = options
            .url
            .strip_prefix("s3://")
            .ok_or_else(|| anyhow::anyhow!("--object-store must be s3://bucket[/prefix]"))?;
        let (bucket, prefix) = match rest.split_once('/') {
            Some((bucket, prefix)) => (bucket, prefix.trim_matches('/')),
            None => (rest, ""),
        };
        if bucket.is_empty() {
            anyhow::bail!("--object-store names no bucket");
        }
        let (access_key, secret_key) = match &options.credentials_file {
            Some(path) => {
                let text = std::fs::read_to_string(path).map_err(|err| {
                    anyhow::anyhow!("--object-store-credentials-file {}: {err}", path.display())
                })?;
                let mut lines = text.lines().map(str::trim);
                (
                    lines.next().unwrap_or_default().to_string(),
                    lines.next().unwrap_or_default().to_string(),
                )
            }
            None => (
                std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default(),
                std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default(),
            ),
        };
        if access_key.is_empty() || secret_key.is_empty() {
            anyhow::bail!(
                "--object-store needs a key: --object-store-credentials-file, or \
                 AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
            );
        }
        if node.is_empty() || node.contains('/') {
            anyhow::bail!(
                "--object-store needs this node's id, which names its prefix in the store: pass \
                 --node-id"
            );
        }
        let credentials = || Credentials {
            access_key: access_key.clone(),
            secret_key: secret_key.clone(),
        };
        let under = |dir: &str| match prefix {
            "" => dir.to_string(),
            prefix => format!("{prefix}/{dir}"),
        };
        let mut shared = Self::with_timeouts(
            options,
            bucket,
            &under("shared"),
            credentials(),
            Timeouts::DEFAULT,
        )?;
        shared.is_read_only = true;
        let mut store = Self::with_timeouts(
            options,
            bucket,
            &under(&format!("nodes/{node}")),
            credentials(),
            Timeouts::DEFAULT,
        )?;
        store.node = node.to_string();
        store.shared = Some(Arc::new(shared));
        Ok(store)
    }

    fn with_timeouts(
        options: &Options,
        bucket: &str,
        prefix: &str,
        credentials: Credentials,
        timeouts: Timeouts,
    ) -> anyhow::Result<Self> {
        let endpoint = options.endpoint.trim_end_matches('/');
        let http = crate::oci::http_client()
            .connect_timeout(timeouts.connect)
            .tcp_keepalive(KEEPALIVE)
            .tcp_keepalive_interval(KEEPALIVE_INTERVAL)
            .tcp_keepalive_retries(KEEPALIVE_RETRIES)
            .pool_idle_timeout(POOL_IDLE)
            .build()?;
        let s3 = opendal::services::S3::default()
            .endpoint(endpoint)
            .region(&options.region)
            .bucket(bucket)
            .root(&format!("/{prefix}"))
            .access_key_id(&credentials.access_key)
            .secret_access_key(&credentials.secret_key)
            .disable_config_load()
            .disable_ec2_metadata();
        let base = Operator::new(s3)?;
        let transport = HttpTransporter::new(ReqwestTransport::new(http.clone()));
        let base = base
            .clone()
            .with_context(base.base_context().with_http_transport(transport));
        let retry = RetryLayer::new()
            .with_jitter()
            .with_factor(2.0)
            .with_min_delay(INITIAL_BACKOFF)
            .with_max_delay(MAX_BACKOFF)
            .with_max_times(options.attempts.max(1) as usize - 1);
        let timeout = |io| {
            TimeoutLayer::new()
                .with_timeout(timeouts.read)
                .with_io_timeout(io)
        };
        let signer = Signer::new(
            reqsign_core::Context::new(),
            reqsign_aws_v4::StaticCredentialProvider::new(
                &credentials.access_key,
                &credentials.secret_key,
            ),
            reqsign_aws_v4::RequestSigner::new("s3", &options.region),
        );
        Ok(Self {
            op: base
                .clone()
                .layer(timeout(timeouts.read))
                .layer(retry.clone()),
            bulk: base.layer(timeout(timeouts.attempt)).layer(retry),
            http,
            signer: Arc::new(signer),
            attempts: options.attempts.max(1),
            region: options.region.clone(),
            endpoint: endpoint.to_string(),
            bucket: bucket.to_string(),
            prefix: if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}/")
            },
            uploads: Arc::new(tokio::sync::Semaphore::new(options.uploads.max(1))),
            upload_parallelism: options.uploads_per_sandbox.max(1),
            requeue_after: REQUEUE_AFTER,
            timeouts,
            seal: None,
            node: "test".to_string(),
            shared: None,
            is_read_only: false,
            grants: None,
        })
    }

    /// The node this store is rooted at.
    pub fn node(&self) -> &str {
        &self.node
    }

    /// The client this store's requests go out on.
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// The node whose prefix this handle reads: this node's, or the holder
    /// of the object it was opened for ([`Self::for_object`]).
    pub fn owner(&self) -> &str {
        match &self.grants {
            Some(grants) => &grants.owner,
            None => &self.node,
        }
    }

    /// `shared/`, where published builds are read from.
    pub fn shared(&self) -> Self {
        match &self.shared {
            Some(shared) => shared.as_ref().clone(),
            None => self.plain(),
        }
    }

    /// A handle reading `kind` `id`'s stored state wherever it is: this one
    /// when this node's prefix holds it, otherwise one that reads the
    /// holder's objects through the orchestrator. Sealing carries over.
    pub async fn for_object(
        &self,
        kind: burrow_common::datakey::Kind,
        id: &str,
    ) -> Result<Self, Status> {
        let grant = crate::keys::installed()
            .grant_reads(kind, id, &[], &[], "")
            .await?;
        if grant.is_own {
            return Ok(self.clone());
        }
        if grant.owner.is_empty() {
            return Err(Status::not_found(format!(
                "no node's prefix holds the stored state of {} {id}",
                kind.as_str()
            )));
        }
        Ok(self.granted(kind, id, grant.owner, String::new()))
    }

    /// Handles reading the manifests of the nodes `kind` `id` was handed to
    /// for an adopt since its stored state was last recorded, this node's
    /// own prefix among them. Any of them may have resumed it, so what they
    /// wrote outranks the stored state.
    pub async fn for_claimants(
        &self,
        kind: burrow_common::datakey::Kind,
        id: &str,
    ) -> Result<Vec<Self>, Status> {
        let grant = crate::keys::installed()
            .grant_reads(kind, id, &[], &[], "")
            .await?;
        Ok(grant
            .claimants
            .into_iter()
            .map(|claimant| match claimant == self.node {
                true => self.clone(),
                false => self.granted(kind, id, claimant.clone(), claimant),
            })
            .collect())
    }

    fn granted(
        &self,
        kind: burrow_common::datakey::Kind,
        id: &str,
        owner: String,
        claimant: String,
    ) -> Self {
        Self {
            grants: Some(Arc::new(Grants {
                kind,
                id: id.to_string(),
                owner,
                claimant,
                urls: Default::default(),
                named_by: Default::default(),
            })),
            is_read_only: true,
            ..self.clone()
        }
    }

    /// Notes that `index`, read at `key`, names its chunks, so a grant of
    /// them names it. Nothing for this node's own objects.
    pub fn learn_index(&self, key: &str, index: &crate::chunks::ImageIndex) {
        if let Some(grants) = &self.grants {
            grants.learn(key, index);
        }
    }

    /// Readies reads of `keys` through another node's grant in batches, so
    /// a restore is not one request to the orchestrator per chunk. Nothing
    /// for this node's own objects.
    pub async fn prefetch(&self, keys: impl IntoIterator<Item = String>) -> Result<(), Status> {
        match &self.grants {
            Some(grants) => grants.prefetch(keys.into_iter().collect()).await,
            None => Ok(()),
        }
    }

    /// Refuses a write through a handle that only reads.
    fn writable(&self, key: &str) -> Result<(), Status> {
        match self.is_read_only {
            true => Err(Status::internal(format!(
                "{key} is not written through a handle that only reads"
            ))),
            false => Ok(()),
        }
    }

    /// This store, sealing chunks and files under `key`: the handle for one
    /// sandbox's, snapshot's or volume's guest data. Chunks are stored under
    /// ids keyed by it, so equal chunks under different keys share nothing,
    /// and each is sealed with its object key as associated data, so a chunk
    /// moved under another name fails to open.
    pub fn sealed(&self, key: burrow_common::datakey::DataKey) -> Self {
        Self {
            seal: Some(Arc::new(key)),
            ..self.clone()
        }
    }

    /// This store, sealing nothing.
    pub fn plain(&self) -> Self {
        Self {
            seal: None,
            ..self.clone()
        }
    }

    pub fn seal_key(&self) -> Option<&burrow_common::datakey::DataKey> {
        self.seal.as_deref()
    }

    /// The name a blob with SHA-256 `digest` is kept under here: its digest
    /// in the clear, keyed when sealed, so a sealed blob is one handle's own.
    pub fn blob_name(&self, digest: &str) -> String {
        match &self.seal {
            None => digest.to_string(),
            Some(key) => key.chunk_id(format!("blob {digest}").as_bytes()),
        }
    }

    /// What names a chunk of `bytes` here.
    pub fn chunk_ids(&self) -> ChunkIds {
        ChunkIds(self.seal.clone())
    }

    fn seal_bytes(&self, key: &str, bytes: Vec<u8>) -> Result<Vec<u8>, Status> {
        match &self.seal {
            None => Ok(bytes),
            Some(seal) => seal
                .seal(key.as_bytes(), bytes)
                .map_err(|err| Status::internal(format!("sealing {key}: {err}"))),
        }
    }

    fn open_bytes(&self, key: &str, bytes: Vec<u8>) -> Result<Vec<u8>, Status> {
        match &self.seal {
            None => Ok(bytes),
            Some(seal) => seal
                .open(key.as_bytes(), &bytes)
                .map_err(|err| Status::data_loss(err.to_string())),
        }
    }

    /// Fetches a chunk put by [`Self::put_chunk`] through a handle with the
    /// same key.
    pub async fn get_chunk(&self, key: &str) -> Result<Option<Vec<u8>>, Status> {
        match self.get_bytes(key).await? {
            Some(bytes) => self.open_bytes(key, bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Chunk puts one upload keeps in flight.
    pub fn upload_parallelism(&self) -> usize {
        self.upload_parallelism
    }

    /// How long to wait before the `attempt`th retry of an upload that failed
    /// whole: doubling from the first, capped, with jitter.
    pub fn requeue_delay(&self, attempt: u32) -> Duration {
        let cap = self
            .requeue_after
            .saturating_mul(1 << attempt.saturating_sub(1).min(16))
            .min(MAX_REQUEUE_AFTER.max(self.requeue_after));
        let jitter = (uuid::Uuid::new_v4().as_u128() % 1000) as f64 / 2000.0;
        cap.mul_f64(0.5 + jitter)
    }

    /// Puts a chunk, holding one of the node's upload slots while it is sent
    /// and retried.
    pub async fn put_chunk(&self, key: &str, bytes: Vec<u8>) -> Result<(), Status> {
        self.writable(key)?;
        let _slot = self
            .uploads
            .acquire()
            .await
            .expect("the upload semaphore is never closed");
        let bytes = self.seal_bytes(key, bytes)?;
        self.put_bytes(key, bytes).await
    }

    /// Creates the bucket if the store does not have it. Self-hosted stores
    /// start empty, and a node that can create its own tables should not
    /// need an operator to make its bucket by hand. A bucket that is already
    /// there is only looked at, so a pre-created one needs no
    /// `s3:CreateBucket`.
    pub async fn ensure_bucket(&self) -> Result<(), Status> {
        let head = self
            .bucket_request(http::Method::HEAD, "", Vec::new())
            .await?;
        match head.status().as_u16() {
            // A key scoped to this node's prefix may not look at the bucket
            // itself, which is there for it to have been scoped to.
            200 | 403 => return Ok(()),
            404 => {}
            status => {
                return Err(Status::unavailable(format!(
                    "object store head bucket {}: {status}",
                    self.bucket
                )));
            }
        }
        // S3 refuses a create without the bucket's region everywhere but
        // us-east-1, where it refuses one with it.
        let body = match self.region.as_str() {
            "" | "us-east-1" => Vec::new(),
            region => format!(
                "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                 <LocationConstraint>{region}</LocationConstraint></CreateBucketConfiguration>"
            )
            .into_bytes(),
        };
        let create = self.bucket_request(http::Method::PUT, "", body).await?;
        let status = create.status().as_u16();
        let text = create.text().await.unwrap_or_default();
        if status == 200
            || text.contains("<Code>BucketAlreadyOwnedByYou</Code>")
            || text.contains("<Code>BucketAlreadyExists</Code>")
        {
            return Ok(());
        }
        Err(Status::unavailable(format!(
            "object store create bucket {}: {status} {text}",
            self.bucket
        )))
    }

    /// Whether the bucket keeps every version of an object, so what any
    /// node's key overwrites or deletes can be brought back. `None` when the
    /// store does not say.
    pub async fn is_versioned(&self) -> Option<bool> {
        let response = self
            .bucket_request(http::Method::GET, "?versioning", Vec::new())
            .await
            .ok()
            .filter(|response| response.status().is_success())?;
        let text = response.text().await.ok()?;
        Some(text.contains("<Status>Enabled</Status>"))
    }

    /// A signed request to the bucket itself, tried as often as any other
    /// while the store cannot be reached or answers with a server error.
    async fn bucket_request(
        &self,
        method: http::Method,
        query: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, Status> {
        let fail = |err: &dyn std::fmt::Display| {
            Status::unavailable(format!(
                "object store {method} bucket {}: {err}",
                self.bucket
            ))
        };
        let mut backoff = INITIAL_BACKOFF;
        let mut attempt = 1;
        loop {
            let (mut parts, ()) = http::Request::builder()
                .method(method.clone())
                .uri(format!("{}/{}{query}", self.endpoint, self.bucket))
                .body(())
                .map_err(|err| fail(&err))?
                .into_parts();
            self.signer
                .sign(&mut parts, None)
                .await
                .map_err(|err| fail(&err))?;
            let request =
                reqwest::Request::try_from(http::Request::from_parts(parts, body.clone()))
                    .map_err(|err| fail(&err))?;
            let sent = tokio::time::timeout(self.timeouts.read, self.http.execute(request)).await;
            let err: Box<dyn std::fmt::Display> = match sent {
                Ok(Ok(response)) if !response.status().is_server_error() => return Ok(response),
                Ok(Ok(response)) => Box::new(response.status()),
                Ok(Err(err)) => Box::new(err),
                Err(_) => Box::new("timed out"),
            };
            if attempt >= self.attempts {
                return Err(fail(&err));
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
            attempt += 1;
        }
    }

    pub fn describe(&self) -> String {
        format!("s3://{}/{} at {}", self.bucket, self.prefix, self.endpoint)
    }

    /// Where `key` is, as `s3://bucket/prefix/key`.
    pub fn url(&self, key: &str) -> String {
        format!("s3://{}/{}{key}", self.bucket, self.prefix)
    }

    /// `fut` bounded by [`Timeouts::operation`].
    async fn bounded<T>(
        &self,
        fut: impl IntoFuture<Output = opendal::Result<T>>,
    ) -> opendal::Result<T> {
        tokio::time::timeout(self.timeouts.operation, fut)
            .await
            .unwrap_or_else(|_| {
                Err(opendal::Error::new(
                    ErrorKind::Unexpected,
                    "every try together took too long",
                ))
            })
    }

    /// Puts a file, sealed whole when this handle seals. A plain file larger
    /// than a part goes up in parts, one at a time.
    pub async fn put_file(&self, key: &str, path: &Path) -> Result<(), Status> {
        self.writable(key)?;
        if self.seal.is_some() {
            let bytes = tokio::fs::read(path).await.map_err(|err| {
                Status::internal(format!("reading {} to upload: {err}", path.display()))
            })?;
            let sealed = self.seal_bytes(key, bytes)?;
            return self.put_bytes(key, sealed).await;
        }
        let reading =
            |err| Status::internal(format!("reading {} to upload: {err}", path.display()));
        let mut file = tokio::fs::File::open(path).await.map_err(reading)?;
        let mut writer = self
            .bounded(self.bulk.writer(key))
            .await
            .map_err(|err| self.failed("put", key, err))?;
        let sent = async {
            loop {
                let mut part = Vec::with_capacity(PART_SIZE);
                (&mut file)
                    .take(PART_SIZE as u64)
                    .read_to_end(&mut part)
                    .await
                    .map_err(reading)?;
                if part.is_empty() {
                    break;
                }
                self.bounded(writer.write(part))
                    .await
                    .map_err(|err| self.failed("put", key, err))?;
            }
            self.bounded(writer.close())
                .await
                .map(drop)
                .map_err(|err| self.failed("put", key, err))
        }
        .await;
        if sent.is_err() {
            let _ = writer.abort().await;
        }
        sent
    }

    pub async fn put_bytes(&self, key: &str, bytes: Vec<u8>) -> Result<(), Status> {
        self.writable(key)?;
        self.bounded(self.op.write(key, bytes))
            .await
            .map(drop)
            .map_err(|err| self.failed("put", key, err))
    }

    /// Writes an object only if the store holds the version `expect` names,
    /// `None` meaning no object at all. `Ok(None)` when it holds another; the
    /// new version's ETag otherwise.
    ///
    /// The check and the write are one request, so of two writers that read
    /// the same version only one lands. A store that ignores the headers
    /// would land both, which [`Self::probe_conditional_writes`] catches.
    pub async fn put_bytes_if(
        &self,
        key: &str,
        bytes: Vec<u8>,
        expect: Option<&str>,
    ) -> Result<Option<String>, Status> {
        self.writable(key)?;
        let put = self.op.write_with(key, bytes);
        let put = match expect {
            Some(etag) => put.if_match(etag),
            None => put.if_not_exists(true),
        };
        match self.bounded(put).await {
            Ok(meta) => meta
                .etag()
                .map(|etag| Some(etag.to_string()))
                .ok_or_else(|| Status::unavailable(format!("object store put {key}: no ETag"))),
            // A failed precondition, an `If-Match` on an object that is gone,
            // and S3 refusing one of two conditional writes racing each other
            // all mean another version is there.
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConditionNotMatch | ErrorKind::Conflict
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(self.failed("put", key, err)),
        }
    }

    /// Whether the store refuses a conditional write it should. Some
    /// self-hosted ones ignore `If-Match` and `If-None-Match` and write
    /// anyway, which would turn every lease built on them into a race.
    pub async fn probe_conditional_writes(&self) -> Result<bool, Status> {
        let key = format!("probes/conditional-{}", uuid::Uuid::new_v4().simple());
        self.delete(&key).await?;
        let created = self.put_bytes_if(&key, b"1".to_vec(), None).await?;
        let recreated = self.put_bytes_if(&key, b"2".to_vec(), None).await?;
        let mismatched = self
            .put_bytes_if(&key, b"3".to_vec(), Some("\"burrow-probe\""))
            .await?;
        self.delete(&key).await?;
        Ok(created.is_some() && recreated.is_none() && mismatched.is_none())
    }

    /// Streams an object into a file, created fresh. `None` when it does not
    /// exist.
    pub async fn get_to_file(&self, key: &str, path: &Path) -> Result<Option<()>, Status> {
        if self.seal.is_some() || self.grants.is_some() {
            let Some(bytes) = self.get_chunk(key).await? else {
                return Ok(None);
            };
            tokio::fs::write(path, bytes)
                .await
                .map_err(|err| Status::internal(format!("writing {}: {err}", path.display())))?;
            return Ok(Some(()));
        }
        let read = |err| self.failed("get", key, err);
        let writing = |err| Status::internal(format!("writing {}: {err}", path.display()));
        let mut body = self
            .bounded(async { self.op.reader(key).await?.into_stream(..).await })
            .await
            .map_err(read)?;
        match self.bounded(body.metadata()).await {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(read(err)),
        }
        let mut file = tokio::fs::File::create(path).await.map_err(writing)?;
        while let Some(buffer) = self.bounded(body.try_next()).await.map_err(read)? {
            for bytes in buffer {
                file.write_all(&bytes).await.map_err(writing)?;
            }
        }
        file.flush().await.map_err(writing)?;
        Ok(Some(()))
    }

    pub async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, Status> {
        Ok(self.get_bytes_versioned(key).await?.map(|(bytes, _)| bytes))
    }

    /// An object with the ETag it was read at, for a write conditional on it.
    pub async fn get_bytes_versioned(
        &self,
        key: &str,
    ) -> Result<Option<(Vec<u8>, String)>, Status> {
        if let Some(grants) = &self.grants {
            return self.get_granted(grants, key).await;
        }
        let read = async {
            let reader = self.op.reader(key).await?;
            let bytes = reader.read(..).await?.to_vec();
            let etag = reader
                .metadata()
                .and_then(|meta| meta.etag())
                .unwrap_or_default()
                .to_string();
            Ok((bytes, etag))
        };
        match self.bounded(read).await {
            Ok(read) => Ok(Some(read)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(self.failed("get", key, err)),
        }
    }

    pub async fn exists(&self, key: &str) -> Result<bool, Status> {
        if let Some(grants) = &self.grants {
            return Ok(self.get_granted(grants, key).await?.is_some());
        }
        Ok(self.stat(key).await?.is_some())
    }

    /// When the object at `key` was last written, or `None` when there is
    /// none.
    pub async fn modified(&self, key: &str) -> Result<Option<std::time::SystemTime>, Status> {
        Ok(self
            .stat(key)
            .await?
            .and_then(|meta| meta.last_modified())
            .map(std::time::SystemTime::from))
    }

    async fn stat(&self, key: &str) -> Result<Option<opendal::Metadata>, Status> {
        self.listable(key)?;
        match self.bounded(self.op.stat(key)).await {
            Ok(meta) => Ok(Some(meta)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(self.failed("head", key, err)),
        }
    }

    pub async fn delete(&self, key: &str) -> Result<(), Status> {
        self.writable(key)?;
        self.bounded(self.op.delete(key))
            .await
            .map_err(|err| self.failed("delete", key, err))
    }

    /// Whether any object is under `prefix`.
    pub async fn has_any(&self, prefix: &str) -> Result<bool, Status> {
        self.listable(prefix)?;
        let found = async {
            let mut lister = self.op.lister_with(prefix).recursive(true).limit(1).await?;
            while let Some(entry) = lister.try_next().await? {
                if entry.metadata().is_file() {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        self.bounded(found)
            .await
            .map_err(|err| self.failed("list", prefix, err))
    }

    /// Keys under `prefix`, relative to the store's own prefix.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, Status> {
        Ok(self
            .list_aged(prefix)
            .await?
            .into_iter()
            .map(|(key, _)| key)
            .collect())
    }

    /// Keys under `prefix` with when each was last written, for collecting
    /// what nothing references any more.
    pub async fn list_aged(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, Option<std::time::SystemTime>)>, Status> {
        self.listable(prefix)?;
        let list = |err| self.failed("list", prefix, err);
        let mut lister = self
            .bounded(self.op.lister_with(prefix).recursive(true))
            .await
            .map_err(list)?;
        let mut keys = Vec::new();
        while let Some(entry) = self.bounded(lister.try_next()).await.map_err(list)? {
            if entry.metadata().is_file() {
                let modified = entry
                    .metadata()
                    .last_modified()
                    .map(std::time::SystemTime::from);
                keys.push((entry.path().to_string(), modified));
            }
        }
        Ok(keys)
    }
}

impl ObjectStore {
    fn listable(&self, prefix: &str) -> Result<(), Status> {
        match &self.grants {
            Some(grants) => Err(Status::internal(format!(
                "{prefix} on node {:?} is not listed through a grant",
                grants.owner
            ))),
            None => Ok(()),
        }
    }

    /// An object of another node's, read through the URL the orchestrator
    /// signed for it, with its ETag. A URL the store refuses is asked for
    /// again once, in case it lapsed.
    async fn get_granted(
        &self,
        grants: &Grants,
        key: &str,
    ) -> Result<Option<(Vec<u8>, String)>, Status> {
        let fail = |err: &dyn std::fmt::Display| {
            Status::unavailable(format!(
                "object store get {key} on node {:?}: {err}",
                grants.owner
            ))
        };
        let mut backoff = INITIAL_BACKOFF;
        let mut attempt = 1;
        let mut is_resigned = false;
        loop {
            let url = grants.url(key).await?;
            let sent = tokio::time::timeout(self.timeouts.operation, async {
                let response = self.http.get(&url).send().await?;
                let status = response.status();
                let etag = response
                    .headers()
                    .get(http::header::ETAG)
                    .and_then(|etag| etag.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let bytes = match status.is_success() {
                    true => response.bytes().await?.to_vec(),
                    false => Vec::new(),
                };
                Ok::<_, reqwest::Error>((status, etag, bytes))
            })
            .await;
            let err: Box<dyn std::fmt::Display + Send + Sync> = match sent {
                Ok(Ok((status, etag, bytes))) if status.is_success() => {
                    return Ok(Some((bytes, etag)));
                }
                Ok(Ok((status, _, _))) if status == http::StatusCode::NOT_FOUND => {
                    return Ok(None);
                }
                Ok(Ok((status, _, _))) if status == http::StatusCode::FORBIDDEN && !is_resigned => {
                    grants.forget(key);
                    is_resigned = true;
                    continue;
                }
                Ok(Ok((status, _, _))) if !status.is_server_error() => return Err(fail(&status)),
                Ok(Ok((status, _, _))) => Box::new(status),
                Ok(Err(err)) => Box::new(err),
                Err(_) => Box::new("timed out"),
            };
            if attempt >= self.attempts {
                return Err(fail(&err));
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
            attempt += 1;
        }
    }
}

/// Whether a store's refusal, as opendal reports it, is the store having no
/// room left: `507 Insufficient Storage`, or a code some stores send in its
/// place.
fn is_full(err: &str) -> bool {
    err.contains("status: 507")
        || err.contains("InsufficientStorage")
        || err.contains("XMinioStorageFull")
}

impl ObjectStore {
    fn failed(&self, what: &str, key: &str, err: opendal::Error) -> Status {
        let err = err.to_string();
        match is_full(&err) {
            true => Status::resource_exhausted(format!(
                "object store full: {} has no room for {key}",
                self.describe()
            )),
            false => Status::unavailable(format!("object store {what} {key}: {err}")),
        }
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! An S3 server of objects in a map, enough of one for the client: get,
    //! head, put (conditional or not), delete, a one-page listing and head
    //! and create of a bucket, over HTTP/1.1. Puts can be throttled, as S3
    //! throttles them with `SlowDown`.

    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

    use super::{Credentials, ObjectStore, Options, Timeouts};

    #[derive(Default)]
    pub struct Objects {
        by_key: HashMap<String, (Vec<u8>, String)>,
        /// When each object was last written, as listings report it.
        written: HashMap<String, std::time::SystemTime>,
        versions: u64,
        /// Each bucket by name, with the body of the create that made it.
        pub buckets: HashMap<String, String>,
    }

    impl Objects {
        /// The keys under `prefix`.
        pub fn keys(&self, prefix: &str) -> Vec<String> {
            let prefix = format!("/test/{prefix}");
            let mut keys: Vec<String> = self
                .by_key
                .keys()
                .filter_map(|key| key.strip_prefix("/test/"))
                .filter(|key| format!("/test/{key}").starts_with(&prefix))
                .map(str::to_string)
                .collect();
            keys.sort();
            keys
        }

        /// Replaces the body of the object at `key`.
        pub fn overwrite(&mut self, key: &str, bytes: Vec<u8>) {
            if let Some((body, _)) = self.by_key.get_mut(&format!("/test/{key}")) {
                *body = bytes;
            }
        }

        /// Makes every object under `prefix` read as written `by` ago.
        pub fn age(&mut self, prefix: &str, by: std::time::Duration) {
            let prefix = format!("/test/{prefix}");
            for (key, at) in &mut self.written {
                if key.starts_with(&prefix) {
                    *at -= by;
                }
            }
        }
    }

    /// What the store does to puts.
    #[derive(Default)]
    pub struct Faults {
        /// Puts still to be refused with `503 SlowDown`.
        pub slow_downs: AtomicUsize,
        /// How long each put is held, so puts overlap.
        pub put_delay_ms: AtomicUsize,
        in_flight: AtomicUsize,
        /// The most puts that were ever in flight at once.
        pub most_in_flight: AtomicUsize,
        /// GETs of keys ending in this fail with `500`.
        pub failing_gets: Mutex<Option<String>>,
        /// Chunks read, counted per GET.
        pub chunk_gets: AtomicUsize,
        /// Every put is refused with `507 Insufficient Storage`.
        pub is_full: std::sync::atomic::AtomicBool,
    }

    /// A store on a loopback port. `honours_conditions` false is a store that
    /// ignores `If-Match` and `If-None-Match`, as versitygw 1.0.14 does.
    pub async fn store(honours_conditions: bool) -> ObjectStore {
        let objects = Arc::new(Mutex::new(Objects::default()));
        objects
            .lock()
            .unwrap()
            .buckets
            .insert("test".into(), String::new());
        serving(
            honours_conditions,
            Arc::default(),
            objects,
            options(10, 32, 8),
        )
        .await
    }

    /// A store signing for `region` that has no bucket yet, and its contents.
    pub async fn bucketless(region: &str) -> (ObjectStore, Arc<Mutex<Objects>>) {
        let objects = Arc::new(Mutex::new(Objects::default()));
        let mut options = options(10, 32, 8);
        options.region = region.into();
        let store = serving(true, Arc::default(), Arc::clone(&objects), options).await;
        (store, objects)
    }

    /// A store whose requests fail as `faults` says and whose objects the
    /// test can reach, one try per request.
    pub async fn controlled() -> (ObjectStore, Arc<Faults>, Arc<Mutex<Objects>>) {
        let faults = Arc::new(Faults::default());
        let objects = Arc::new(Mutex::new(Objects::default()));
        objects
            .lock()
            .unwrap()
            .buckets
            .insert("test".into(), String::new());
        let store = serving(
            true,
            Arc::clone(&faults),
            Arc::clone(&objects),
            options(1, 32, 8),
        )
        .await;
        (store, faults, objects)
    }

    /// A store whose puts fail as `faults` says, with `options` for the client.
    pub async fn faulty(options: Options) -> (ObjectStore, Arc<Faults>) {
        let faults = Arc::new(Faults::default());
        let mut store = serving(true, Arc::clone(&faults), Arc::default(), options).await;
        store.requeue_after = std::time::Duration::from_millis(20);
        (store, faults)
    }

    /// A store that takes every connection and never answers, with
    /// `timeouts` for the client.
    pub async fn silent(timeouts: super::Timeouts) -> ObjectStore {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut options = options(2, 1, 1);
        options.endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                held.push(stream);
            }
        });
        ObjectStore::with_timeouts(&options, "test", "", credentials(), timeouts).unwrap()
    }

    /// A store that sends the first `sent` bytes of `body` and then holds the
    /// connection without a word more, the first `stalls` times it is asked;
    /// after that it answers in full, from the range asked for.
    pub async fn stalling(
        body: Vec<u8>,
        sent: usize,
        stalls: usize,
        timeouts: Timeouts,
    ) -> (ObjectStore, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut options = options(3, 1, 1);
        options.endpoint = format!("http://{}", listener.local_addr().unwrap());
        let gets = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&gets);
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut from = 0;
                loop {
                    let mut header = String::new();
                    stream.read_line(&mut header).await.unwrap();
                    if header.trim_end().is_empty() {
                        break;
                    }
                    if let Some(range) = header.to_ascii_lowercase().strip_prefix("range: bytes=") {
                        from = range.trim().trim_end_matches('-').parse().unwrap();
                    }
                }
                let rest = &body[from..];
                let status = if from == 0 {
                    "200 OK"
                } else {
                    "206 Partial Content"
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nETag: \"1\"\r\nContent-Length: {}\r\n\r\n",
                    rest.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                if counted.fetch_add(1, Ordering::Relaxed) < stalls {
                    stream.write_all(&rest[..sent]).await.unwrap();
                    held.push(stream);
                } else {
                    stream.write_all(rest).await.unwrap();
                }
            }
        });
        let store =
            ObjectStore::with_timeouts(&options, "test", "", credentials(), timeouts).unwrap();
        (store, gets)
    }

    /// An unsigned GET of `key` in `store`, which the fake answers as it
    /// would a signed one.
    pub fn read_url(store: &ObjectStore, key: &str) -> String {
        format!("{}/{}/{}{key}", store.endpoint, store.bucket, store.prefix)
    }

    pub(super) fn credentials() -> Credentials {
        Credentials {
            access_key: "test".into(),
            secret_key: "test".into(),
        }
    }

    pub fn options(attempts: u32, uploads: usize, uploads_per_sandbox: usize) -> Options {
        Options {
            url: "s3://test".into(),
            endpoint: String::new(),
            region: "us-east-1".into(),
            attempts,
            uploads,
            uploads_per_sandbox,
            credentials_file: None,
        }
    }

    async fn serving(
        honours_conditions: bool,
        faults: Arc<Faults>,
        objects: Arc<Mutex<Objects>>,
        mut options: Options,
    ) -> ObjectStore {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        options.endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let objects = Arc::clone(&objects);
                tokio::spawn(serve(
                    stream,
                    objects,
                    honours_conditions,
                    Arc::clone(&faults),
                ));
            }
        });
        ObjectStore::with_timeouts(&options, "test", "", credentials(), Timeouts::DEFAULT).unwrap()
    }

    async fn serve(
        stream: tokio::net::TcpStream,
        objects: Arc<Mutex<Objects>>,
        honours_conditions: bool,
        faults: Arc<Faults>,
    ) {
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        loop {
            let mut line = String::new();
            if read.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or_default().to_string();
            let target = parts.next().unwrap_or_default();
            let (key, query) = target.split_once('?').unwrap_or((target, ""));
            let key = match query.is_empty() {
                true => key,
                false => key.trim_end_matches('/'),
            }
            .to_string();
            let listing = query.split('&').any(|pair| pair == "list-type=2").then(|| {
                let prefix = query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("prefix="))
                    .unwrap_or_default();
                format!("{key}/{}", decode(prefix))
            });
            let mut headers = HashMap::new();
            loop {
                let mut header = String::new();
                read.read_line(&mut header).await.unwrap();
                let header = header.trim_end();
                if header.is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
                }
            }
            let length = headers
                .get("content-length")
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0; length];
            read.read_exact(&mut body).await.unwrap();

            let bucket = key.trim_matches('/');
            let bucket = (listing.is_none() && !bucket.contains('/')).then(|| bucket.to_string());
            let throttled = method == "PUT"
                && bucket.is_none()
                && faults
                    .slow_downs
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                    .is_ok();
            if method == "PUT" {
                let now = faults.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
                faults.most_in_flight.fetch_max(now, Ordering::Relaxed);
                let delay = faults.put_delay_ms.load(Ordering::Relaxed) as u64;
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                faults.in_flight.fetch_sub(1, Ordering::Relaxed);
            }
            if method == "GET" && key.contains("/chunks.castr/") {
                faults.chunk_gets.fetch_add(1, Ordering::Relaxed);
            }
            let (is_listing, object) = (listing.is_some(), key.clone());
            let failing = method == "GET"
                && listing.is_none()
                && faults
                    .failing_gets
                    .lock()
                    .unwrap()
                    .as_deref()
                    .is_some_and(|suffix| key.ends_with(suffix));
            let is_full =
                method == "PUT" && bucket.is_none() && faults.is_full.load(Ordering::Relaxed);
            let (status, etag, payload) = if throttled {
                (503, None, error("SlowDown"))
            } else if is_full {
                (507, None, error("InsufficientStorage"))
            } else if failing {
                (500, None, error("InternalError"))
            } else {
                let mut objects = objects.lock().unwrap();
                let current = objects.by_key.get(&key).map(|(_, etag)| etag.clone());
                match method.as_str() {
                    "HEAD" if bucket.is_some() => {
                        match objects.buckets.contains_key(bucket.as_ref().unwrap()) {
                            true => (200, None, Vec::new()),
                            false => (404, None, Vec::new()),
                        }
                    }
                    "PUT" if bucket.is_some() => match objects.buckets.entry(bucket.unwrap()) {
                        std::collections::hash_map::Entry::Occupied(_) => {
                            (400, None, error("IllegalLocationConstraintException"))
                        }
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(String::from_utf8(body).unwrap());
                            (200, None, Vec::new())
                        }
                    },
                    "GET" if listing.is_some() => {
                        let prefix = listing.unwrap();
                        let bucket = format!("{key}/");
                        let contents: String = objects
                            .by_key
                            .keys()
                            .filter(|stored| stored.starts_with(&prefix))
                            .map(|stored| {
                                let written = objects
                                    .written
                                    .get(stored)
                                    .map(|at| opendal::raw::Timestamp::try_from(*at).unwrap())
                                    .unwrap_or(opendal::raw::Timestamp::MIN);
                                format!(
                                    "<Contents><Key>{}</Key><Size>{}</Size><LastModified>{written}</LastModified></Contents>",
                                    &stored[bucket.len()..],
                                    objects.by_key[stored].0.len(),
                                )
                            })
                            .collect();
                        let body = format!(
                            "<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>"
                        );
                        (200, None, body.into_bytes())
                    }
                    "GET" | "HEAD" => match objects.by_key.get(&key) {
                        Some((bytes, etag)) => (200, Some(etag.clone()), bytes.clone()),
                        None => (404, None, error("NoSuchKey")),
                    },
                    "DELETE" => {
                        objects.by_key.remove(&key);
                        objects.written.remove(&key);
                        (204, None, Vec::new())
                    }
                    "PUT" => {
                        let refused = honours_conditions
                            && (headers.contains_key("if-none-match") && current.is_some()
                                || headers
                                    .get("if-match")
                                    .is_some_and(|want| current.as_ref() != Some(want)));
                        if refused {
                            (412, None, error("PreconditionFailed"))
                        } else {
                            objects.versions += 1;
                            let etag = format!("\"{}\"", objects.versions);
                            objects
                                .written
                                .insert(key.clone(), std::time::SystemTime::now());
                            objects.by_key.insert(key, (body, etag.clone()));
                            (200, Some(etag), Vec::new())
                        }
                    }
                    _ => (405, None, error("MethodNotAllowed")),
                }
            };
            let mut response = format!("HTTP/1.1 {status} X\r\n");
            if let Some(etag) = etag {
                response.push_str(&format!("ETag: {etag}\r\n"));
            }
            if status == 200
                && !is_listing
                && let Some(at) = objects.lock().unwrap().written.get(&object)
            {
                let at = opendal::raw::Timestamp::try_from(*at)
                    .unwrap()
                    .format_http_date();
                response.push_str(&format!("Last-Modified: {at}\r\n"));
            }
            let sent = if method == "HEAD" { 0 } else { payload.len() };
            response.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));
            let mut bytes = response.into_bytes();
            bytes.extend_from_slice(&payload[..sent]);
            if write.write_all(&bytes).await.is_err() {
                return;
            }
        }
    }

    fn decode(escaped: &str) -> String {
        let mut out = Vec::new();
        let mut rest = escaped.as_bytes();
        while let Some((&byte, tail)) = rest.split_first() {
            let hex = std::str::from_utf8(tail.get(..2).unwrap_or_default()).unwrap_or_default();
            match u8::from_str_radix(hex, 16) {
                Ok(decoded) if byte == b'%' => {
                    out.push(decoded);
                    rest = &tail[2..];
                }
                _ => {
                    out.push(byte);
                    rest = tail;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn error(code: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>{code}</Message></Error>"
        )
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    /// A store with no room left says so by name, rather than as a server
    /// error to try again.
    #[tokio::test]
    async fn a_full_store_is_reported_as_full() {
        let (store, faults) = super::fake::faulty(super::fake::options(3, 32, 8)).await;
        faults
            .is_full
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let refused = store
            .put_bytes("builds/a.json", b"a".to_vec())
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            refused.message(),
            format!(
                "object store full: {} has no room for builds/a.json",
                store.describe()
            )
        );
    }

    /// S3 throttles a burst at one prefix with `503 SlowDown`. A put that
    /// meets it is tried again until it lands.
    #[tokio::test]
    async fn a_throttled_put_is_retried_until_it_lands() {
        let (store, faults) = super::fake::faulty(super::fake::options(10, 32, 8)).await;
        faults.slow_downs.store(3, Ordering::Relaxed);
        store.put_bytes("chunks/a", b"a".to_vec()).await.unwrap();
        assert_eq!(faults.slow_downs.load(Ordering::Relaxed), 0);
        assert_eq!(store.get_bytes("chunks/a").await.unwrap().unwrap(), b"a");
    }

    /// A memory image's chunks go up through a run of throttling, and never
    /// more at once than the node allows.
    #[tokio::test]
    async fn an_image_uploads_through_slow_downs_within_the_node_bound() {
        let (store, faults) = super::fake::faulty(super::fake::options(10, 2, 8)).await;
        faults.slow_downs.store(5, Ordering::Relaxed);
        faults.put_delay_ms.store(20, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "burrow-throttled-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let chunk = crate::chunks::CHUNK_SIZE as usize;
        let image: Vec<u8> = (0..4 * chunk).map(|i| (i / chunk + 1) as u8).collect();
        std::fs::write(dir.join("snapshot.mem"), &image).unwrap();

        let index = crate::chunks::put_image(
            &store,
            &dir,
            &["snapshot.mem".to_string()],
            None,
            &Default::default(),
        )
        .await
        .unwrap();

        assert_eq!(index.chunks.len(), 4);
        for digest in index.digests() {
            assert!(
                store
                    .exists(&crate::chunks::chunk_key(&digest))
                    .await
                    .unwrap()
            );
        }
        assert_eq!(faults.slow_downs.load(Ordering::Relaxed), 0);
        assert!(faults.most_in_flight.load(Ordering::Relaxed) <= 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requeues_back_off_to_a_cap() {
        let mut options = super::fake::options(1, 1, 1);
        options.endpoint = "http://127.0.0.1:1".into();
        let store = super::ObjectStore::with_timeouts(
            &options,
            "test",
            "",
            super::fake::credentials(),
            super::Timeouts::DEFAULT,
        )
        .unwrap();
        let first = store.requeue_delay(1);
        assert!(first >= super::REQUEUE_AFTER / 2 && first <= super::REQUEUE_AFTER);
        assert!(store.requeue_delay(40) <= super::MAX_REQUEUE_AFTER);
        assert!(store.requeue_delay(40) >= super::MAX_REQUEUE_AFTER / 2);
    }

    /// A read whose body stops moving part way, as one does down a
    /// connection the network dropped, fails within the read timeout rather
    /// than hanging, and is taken up again from where it stopped.
    #[tokio::test]
    async fn a_stalled_read_is_cut_off_and_resumed() {
        let ms = std::time::Duration::from_millis;
        let timeouts = super::Timeouts {
            connect: ms(200),
            read: ms(300),
            attempt: ms(300),
            operation: ms(5000),
        };
        let body: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();

        let (store, gets) = super::fake::stalling(body.clone(), 40_000, 1, timeouts).await;
        let started = std::time::Instant::now();
        assert_eq!(store.get_bytes("state").await.unwrap().unwrap(), body);
        assert_eq!(gets.load(Ordering::Relaxed), 2);
        assert!(started.elapsed() < ms(2000), "{:?}", started.elapsed());

        let (store, _) = super::fake::stalling(body.clone(), 40_000, 1, timeouts).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        store.get_to_file("state", &path).await.unwrap().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), body);

        let (store, _) = super::fake::stalling(body, 40_000, usize::MAX, timeouts).await;
        let started = std::time::Instant::now();
        let err = store.get_bytes("state").await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable, "{err:?}");
        assert!(started.elapsed() < ms(3000), "{:?}", started.elapsed());
    }

    /// A store that takes a request and never answers fails it once its
    /// tries run out, rather than holding it.
    #[tokio::test]
    async fn a_store_that_never_answers_fails_the_request() {
        let ms = std::time::Duration::from_millis;
        let store = super::fake::silent(super::Timeouts {
            connect: ms(200),
            read: ms(200),
            attempt: ms(300),
            operation: ms(2000),
        })
        .await;
        let started = std::time::Instant::now();
        let err = store.get_bytes("builds/x.json").await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable, "{err:?}");
        assert!(started.elapsed() < ms(2000), "{:?}", started.elapsed());
        let err = store
            .put_bytes("chunks/a", b"a".to_vec())
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable, "{err:?}");
    }

    /// A pre-created bucket is only looked at: AWS refuses a create of an
    /// existing bucket outside us-east-1 before it says who owns it.
    #[tokio::test]
    async fn an_existing_bucket_is_not_created_again() {
        let store = super::fake::store(true).await;
        store.ensure_bucket().await.unwrap();
    }

    #[tokio::test]
    async fn a_missing_bucket_is_created_in_the_store_region() {
        let (store, objects) = super::fake::bucketless("ap-southeast-5").await;
        store.ensure_bucket().await.unwrap();
        let created = objects.lock().unwrap().buckets["test"].clone();
        assert!(
            created.contains("<LocationConstraint>ap-southeast-5</LocationConstraint>"),
            "{created}"
        );
        store.ensure_bucket().await.unwrap();

        let (store, objects) = super::fake::bucketless("us-east-1").await;
        store.ensure_bucket().await.unwrap();
        assert!(!objects.lock().unwrap().buckets["test"].contains("LocationConstraint"));
    }

    #[tokio::test]
    async fn a_store_that_ignores_conditional_writes_is_found_out() {
        assert!(
            super::fake::store(true)
                .await
                .probe_conditional_writes()
                .await
                .unwrap()
        );
        assert!(
            !super::fake::store(false)
                .await
                .probe_conditional_writes()
                .await
                .unwrap()
        );
    }
}
