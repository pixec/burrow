//! The fleet's object store as the orchestrator reaches it.
//!
//! Every node writes only under its own prefix, `nodes/<node>/`, with a key
//! scoped to that prefix and to reading `shared/`. The orchestrator's key
//! reads everything and writes only `shared/`, where published builds are
//! kept. The orchestrator signs short-lived reads of another node's objects
//! for a node taking up a sandbox, snapshot or volume ([`grantable`]),
//! copies a build a node reports from that node's prefix into `shared/`,
//! and collects what no build in `shared/` names.
//!
//! Layout, under the store's prefix:
//!
//! ```text
//! nodes/<node>/sandboxes/...        written by <node> alone
//! nodes/<node>/snapshots/...
//! nodes/<node>/volumes/...
//! nodes/<node>/images/, blobs/, chunks.castr/, builds/
//! shared/builds/<hex>.json          written by the orchestrator alone
//! shared/images/<digest>.caibx
//! shared/chunks.castr/<first 4 hex>/<id>.cacnk
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use futures::{StreamExt as _, TryStreamExt as _};
use opendal::layers::{RetryLayer, TimeoutLayer};
use opendal::{ErrorKind, HttpTransporter, Operator};
use opendal_http_transport_reqwest::ReqwestTransport;
use tonic::Status;

use burrow_common::datakey::Kind;

pub const NODES: &str = "nodes/";
pub const SHARED: &str = "shared/";
const BUILDS: &str = "builds/";
const IMAGES: &str = "images/";
const BLOBS: &str = "blobs/";

/// Keys one grant may name.
pub const MAX_GRANT: usize = 1000;
/// Indexes whose chunks are kept in memory, each read once per restore.
const INDEX_CACHE: usize = 256;
/// Copies in flight while a build is published.
const COPIES: usize = 16;
/// How old an object in `shared/` must be before the collector may take it.
const GRACE: Duration = Duration::from_secs(24 * 3600);

pub struct Options {
    pub url: String,
    pub endpoint: String,
    pub region: String,
    pub grant_ttl: Duration,
}

#[derive(Clone)]
pub struct FleetStore {
    op: Operator,
    ttl: Duration,
    describe: String,
    /// The chunk keys each index read for a grant names, by its path. An
    /// index is never rewritten under its key, which names its generation.
    indexes: std::sync::Arc<std::sync::Mutex<HashMap<String, std::sync::Arc<HashSet<String>>>>>,
}

/// The root of `node`'s objects.
pub fn node_root(node: &str) -> String {
    format!("{NODES}{node}/")
}

/// Whether a node taking up `kind` `id` may be granted a read of `key` under
/// the prefix holding its state: a key under the object's own directory, or
/// a chunk, blob or image, which are named by their content and so only by
/// whoever has read an index or manifest naming them.
pub fn grantable(kind: Kind, id: &str, key: &str) -> bool {
    let dir = object_dir(kind, id);
    let is_clean = !id.is_empty()
        && !id.contains('/')
        && !key.starts_with('/')
        && key
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    is_clean
        && (key.starts_with(&dir)
            || key.starts_with(burrow_common::caibx::CHUNK_STORE)
            || key.starts_with(BLOBS)
            || key.starts_with(IMAGES))
}

/// The directory `kind` `id`'s own objects are under in a node's prefix.
pub fn object_dir(kind: Kind, id: &str) -> String {
    match kind {
        Kind::Sandbox => format!("sandboxes/{id}/"),
        Kind::Snapshot => format!("snapshots/{id}/"),
        Kind::Volume => format!("volumes/{id}/"),
    }
}

impl FleetStore {
    pub fn open(options: &Options) -> anyhow::Result<Self> {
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
        let access_key = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
        let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default();
        if access_key.is_empty() || secret_key.is_empty() {
            anyhow::bail!("--object-store needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY");
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let endpoint = options.endpoint.trim_end_matches('/');
        let mut http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(30));
        // A plaintext endpoint needs no roots, and a host without any would
        // otherwise refuse to build the client.
        if endpoint.starts_with("http://") {
            http = http.tls_certs_only([]);
        }
        let http = http.build()?;
        let s3 = opendal::services::S3::default()
            .endpoint(endpoint)
            .region(&options.region)
            .bucket(bucket)
            .root(&format!("/{prefix}"))
            .access_key_id(&access_key)
            .secret_access_key(&secret_key)
            .disable_config_load()
            .disable_ec2_metadata();
        let base = Operator::new(s3)?;
        let transport = HttpTransporter::new(ReqwestTransport::new(http));
        let op = base
            .clone()
            .with_context(base.base_context().with_http_transport(transport))
            .layer(
                TimeoutLayer::new()
                    .with_timeout(Duration::from_secs(30))
                    .with_io_timeout(Duration::from_secs(30)),
            )
            .layer(
                RetryLayer::new()
                    .with_jitter()
                    .with_min_delay(Duration::from_millis(200))
                    .with_max_delay(Duration::from_secs(20))
                    .with_max_times(5),
            );
        Ok(Self {
            op,
            ttl: options.grant_ttl,
            describe: format!("s3://{bucket}/{prefix} at {endpoint}"),
            indexes: Default::default(),
        })
    }

    pub fn describe(&self) -> &str {
        &self.describe
    }

    /// How long a presigned read stays good.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// A presigned GET of `path`, relative to the store's prefix.
    pub async fn presign(&self, path: &str) -> Result<String, Status> {
        self.op
            .presign_read(path, self.ttl)
            .await
            .map(|signed| signed.uri().to_string())
            .map_err(|err| unavailable("presign", path, err))
    }

    /// The chunk keys the index at `path` names: a `.caibx`, or a sandbox's
    /// command log indexes. Read from the store once and kept.
    pub async fn named_chunks(
        &self,
        path: &str,
    ) -> Result<std::sync::Arc<HashSet<String>>, Status> {
        if let Some(named) = self.indexes.lock().unwrap().get(path) {
            return Ok(std::sync::Arc::clone(named));
        }
        let bytes = self
            .read(path)
            .await?
            .ok_or_else(|| Status::not_found(format!("no index at {path}")))?;
        let named = std::sync::Arc::new(chunks_named(path, &bytes)?);
        let mut indexes = self.indexes.lock().unwrap();
        if indexes.len() >= INDEX_CACHE {
            indexes.clear();
        }
        indexes.insert(path.to_string(), std::sync::Arc::clone(&named));
        Ok(named)
    }

    async fn read(&self, path: &str) -> Result<Option<Vec<u8>>, Status> {
        match self.op.read(path).await {
            Ok(bytes) => Ok(Some(bytes.to_vec())),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(unavailable("get", path, err)),
        }
    }

    async fn copy(&self, from: &str, to: &str) -> Result<(), Status> {
        self.op
            .copy(from, to)
            .await
            .map(drop)
            .map_err(|err| unavailable("copy", from, err))
    }

    async fn list_aged(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, Option<std::time::SystemTime>)>, Status> {
        let list = |err| unavailable("list", prefix, err);
        let mut lister = self
            .op
            .lister_with(prefix)
            .recursive(true)
            .await
            .map_err(list)?;
        let mut keys = Vec::new();
        while let Some(entry) = lister.try_next().await.map_err(list)? {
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

    async fn exists(&self, path: &str) -> Result<bool, Status> {
        match self.op.stat(path).await {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(unavailable("head", path, err)),
        }
    }

    async fn modified(&self, path: &str) -> Result<Option<std::time::SystemTime>, Status> {
        match self.op.stat(path).await {
            Ok(meta) => Ok(meta.last_modified().map(std::time::SystemTime::from)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(unavailable("head", path, err)),
        }
    }

    async fn delete(&self, path: &str) -> Result<(), Status> {
        self.op
            .delete(path)
            .await
            .map_err(|err| unavailable("delete", path, err))
    }

    /// Copies build `digest` from the prefix `from` (`nodes/<node>/`) into
    /// `shared/`: every chunk its files' indexes name, then each index, then
    /// its manifest, verified against the digest before anything is copied.
    pub async fn publish_build(&self, from: &str, digest: &str) -> Result<(), Status> {
        let started = std::time::Instant::now();
        let parsed = burrow_common::build::Digest::parse(digest)
            .ok_or_else(|| Status::invalid_argument(format!("{digest:?} is not a build digest")))?;
        let manifest_key = format!("{BUILDS}{}.json", parsed.hex());
        let source = format!("{from}{manifest_key}");
        let bytes = self.read(&source).await?.ok_or_else(|| {
            Status::failed_precondition(format!(
                "build {parsed} is not in the object store at {source}"
            ))
        })?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Status::data_loss(format!("build {parsed}'s manifest is not UTF-8")))?;
        let manifest =
            burrow_common::build::Manifest::verified(&text, &parsed).map_err(Status::data_loss)?;
        let label = parsed.to_string();
        let mut copied = 0usize;
        for file in artifacts(&manifest)? {
            let index_key = format!("{IMAGES}{file}.caibx");
            let bytes = self
                .read(&format!("{from}{index_key}"))
                .await?
                .ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "build {parsed} names {file}, which is not in the object store under {from}"
                    ))
                })?;
            let (body, _) = burrow_common::caibx::split_mac(&bytes);
            let index = burrow_common::caibx::decode(body)
                .map_err(|err| Status::data_loss(format!("index of {file}: {err}")))?;
            let chunks: HashSet<String> = index
                .digests()
                .map(|id| burrow_common::caibx::chunk_key(&id))
                .collect();
            copied += chunks.len();
            let label = &label;
            // A chunk the build shares with the build it was made from is
            // uploaded with that one alone, which is in `shared/` already.
            futures::stream::iter(chunks)
                .map(|key| async move {
                    let to = format!("{SHARED}{key}");
                    match self.op.copy(&format!("{from}{key}"), &to).await {
                        Ok(_) => Ok(()),
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            match self.exists(&to).await? {
                                true => Ok(()),
                                false => Err(Status::failed_precondition(format!(
                                    "build {label} names chunk {key}, which is neither under \
                                     {from} nor in {SHARED}"
                                ))),
                            }
                        }
                        Err(err) => Err(unavailable("copy", &key, err)),
                    }
                })
                .buffer_unordered(COPIES)
                .try_collect::<Vec<()>>()
                .await?;
            self.copy(
                &format!("{from}{index_key}"),
                &format!("{SHARED}{index_key}"),
            )
            .await?;
        }
        self.copy(&source, &format!("{SHARED}{manifest_key}"))
            .await?;
        tracing::info!(
            build = %parsed,
            from,
            chunks = copied,
            took_ms = started.elapsed().as_millis() as u64,
            "build published to the shared prefix"
        );
        Ok(())
    }

    /// The builds under `root`, as digests.
    pub async fn builds_under(&self, root: &str) -> Result<Vec<String>, Status> {
        let prefix = format!("{root}{BUILDS}");
        Ok(self
            .list_aged(&prefix)
            .await?
            .into_iter()
            .filter_map(|(key, _)| {
                let hex = key.strip_prefix(&prefix)?.strip_suffix(".json")?;
                burrow_common::build::Digest::parse(hex).map(|digest| digest.to_string())
            })
            .collect())
    }

    /// The builds `shared/` has held for longer than `grace`.
    pub async fn stored_builds(&self, grace: Duration) -> Result<Vec<String>, Status> {
        let cutoff = std::time::SystemTime::now() - grace;
        let prefix = format!("{SHARED}{BUILDS}");
        Ok(self
            .list_aged(&prefix)
            .await?
            .into_iter()
            .filter(|(_, modified)| modified.is_some_and(|at| at <= cutoff))
            .filter_map(|(key, _)| {
                let hex = key.strip_prefix(&prefix)?.strip_suffix(".json")?;
                burrow_common::build::Digest::parse(hex).map(|digest| digest.to_string())
            })
            .collect())
    }

    /// Deletes a build's manifest from `shared/` unless it was published
    /// again within `grace`. Its files go with [`Self::collect_shared`].
    pub async fn purge_build(&self, digest: &str, grace: Duration) -> Result<bool, Status> {
        let parsed = burrow_common::build::Digest::parse(digest)
            .ok_or_else(|| Status::invalid_argument(format!("{digest:?} is not a build digest")))?;
        let key = format!("{SHARED}{BUILDS}{}.json", parsed.hex());
        let cutoff = std::time::SystemTime::now() - grace;
        match self.modified(&key).await? {
            Some(at) if at <= cutoff => {
                self.delete(&key).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Deletes the indexes and chunks in `shared/` that no build there names
    /// and that are older than a day. Returns how many of each went.
    pub async fn collect_shared(&self) -> Result<(usize, usize), Status> {
        let builds = format!("{SHARED}{BUILDS}");
        let mut wanted = HashSet::new();
        for (key, _) in self.list_aged(&builds).await? {
            let Some(digest) = key
                .strip_prefix(&builds)
                .and_then(|rest| rest.strip_suffix(".json"))
                .and_then(burrow_common::build::Digest::parse)
            else {
                continue;
            };
            let Some(bytes) = self.read(&key).await? else {
                continue;
            };
            // One that cannot be read stops the pass rather than leaving its
            // files unwanted.
            let text = String::from_utf8(bytes).map_err(|_| {
                Status::data_loss(format!("build {digest}'s manifest is not UTF-8"))
            })?;
            let manifest = burrow_common::build::Manifest::verified(&text, &digest)
                .map_err(Status::data_loss)?;
            wanted.extend(artifacts(&manifest)?);
        }
        let cutoff = std::time::SystemTime::now() - GRACE;
        let images = format!("{SHARED}{IMAGES}");
        let mut referenced = HashSet::new();
        let mut removed_images = 0;
        for (key, modified) in self.list_aged(&images).await? {
            let Some(file) = key
                .strip_prefix(&images)
                .and_then(|rest| rest.strip_suffix(".caibx"))
            else {
                continue;
            };
            if let Some(bytes) = self.read(&key).await? {
                let (body, _) = burrow_common::caibx::split_mac(&bytes);
                let index = burrow_common::caibx::decode(body)
                    .map_err(|err| Status::data_loss(format!("index {key}: {err}")))?;
                referenced.extend(index.digests());
            }
            if !wanted.contains(file) && modified.is_some_and(|at| at <= cutoff) {
                self.delete(&key).await?;
                removed_images += 1;
            }
        }
        let chunks = format!("{SHARED}{}", burrow_common::caibx::CHUNK_STORE);
        let mut removed_chunks = 0;
        for (key, modified) in self.list_aged(&chunks).await? {
            let Some(id) = key
                .rsplit('/')
                .next()
                .and_then(|name| name.strip_suffix(".cacnk"))
            else {
                continue;
            };
            if referenced.contains(id) || modified.is_none_or(|at| at > cutoff) {
                continue;
            }
            self.delete(&key).await?;
            removed_chunks += 1;
        }
        Ok((removed_images, removed_chunks))
    }
}

/// Whether `key` is an index a grant can name chunks by.
pub fn is_index(key: &str) -> bool {
    key.ends_with(".caibx") || key.ends_with(COMMAND_LOGS)
}

/// A sandbox generation's command log indexes, as one object.
const COMMAND_LOGS: &str = "/command-logs.json";

/// The chunk keys an index's bytes name.
fn chunks_named(path: &str, bytes: &[u8]) -> Result<HashSet<String>, Status> {
    let unreadable = |err: String| Status::data_loss(format!("index {path} is unreadable: {err}"));
    let indexes = match path.ends_with(COMMAND_LOGS) {
        true => serde_json::from_slice::<BTreeMap<String, burrow_common::caibx::ImageIndex>>(bytes)
            .map_err(|err| unreadable(err.to_string()))?
            .into_values()
            .collect(),
        false => {
            let (body, _) = burrow_common::caibx::split_mac(bytes);
            vec![burrow_common::caibx::decode(body).map_err(unreadable)?]
        }
    };
    Ok(indexes
        .iter()
        .flat_map(|index| index.digests())
        .map(|id| burrow_common::caibx::chunk_key(&id))
        .collect())
}

/// The digests of a build's files: its disk, its kernel and the others it
/// names.
fn artifacts(manifest: &burrow_common::build::Manifest) -> Result<Vec<String>, Status> {
    let mut files = vec![manifest.rootfs.digest.clone()];
    if !manifest.kernel.is_empty() {
        files.push(manifest.kernel.clone());
    }
    files.extend(manifest.files.values().cloned());
    for digest in &files {
        let is_digest = digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !is_digest {
            return Err(Status::data_loss(format!(
                "{digest:?} is not a sha-256 digest"
            )));
        }
    }
    Ok(files)
}

fn unavailable(what: &str, key: &str, err: opendal::Error) -> Status {
    Status::unavailable(format!("object store {what} {key}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A grant names a chunk only through an index that lists it: the
    /// chunks of a disk index and of every command log of a generation.
    #[test]
    fn an_index_names_exactly_its_chunks() {
        let index = burrow_common::caibx::ImageIndex {
            size: 2 * burrow_common::caibx::CHUNK_SIZE,
            chunk_size: burrow_common::caibx::CHUNK_SIZE,
            chunks: [(0, "ab".repeat(32))].into(),
        };
        let bytes = burrow_common::caibx::encode(&index).unwrap();
        let named = chunks_named("sandboxes/s/1/root.ext4.caibx", &bytes).unwrap();
        assert!(named.contains(&burrow_common::caibx::chunk_key(&"ab".repeat(32))));
        assert!(named.contains(&burrow_common::caibx::chunk_key(
            &burrow_common::caibx::zero_id(burrow_common::caibx::CHUNK_SIZE)
        )));
        assert_eq!(named.len(), 2);
        let logs = serde_json::to_vec(&BTreeMap::from([("a.log", &index)])).unwrap();
        assert_eq!(
            chunks_named("sandboxes/s/1/command-logs.json", &logs).unwrap(),
            named
        );
        assert!(chunks_named("sandboxes/s/1/root.ext4.caibx", b"junk").is_err());
        assert!(is_index("images/abc.caibx"));
        assert!(is_index("sandboxes/s/1/command-logs.json"));
        assert!(!is_index("sandboxes/s/manifest.json"));
    }

    #[test]
    fn a_grant_reaches_only_the_object_and_what_is_named_by_content() {
        let chunk = burrow_common::caibx::chunk_key(&"ab".repeat(32));
        assert!(grantable(
            Kind::Sandbox,
            "sbx_1",
            "sandboxes/sbx_1/manifest.json"
        ));
        assert!(grantable(
            Kind::Sandbox,
            "sbx_1",
            "sandboxes/sbx_1/17/root.ext4.caibx"
        ));
        assert!(grantable(Kind::Snapshot, "snap_1", &chunk));
        assert!(grantable(Kind::Volume, "data", "images/abc.caibx"));
        assert!(grantable(Kind::Volume, "data", "blobs/abc"));
        assert!(!grantable(
            Kind::Sandbox,
            "sbx_1",
            "sandboxes/sbx_2/manifest.json"
        ));
        assert!(!grantable(
            Kind::Sandbox,
            "sbx_1",
            "snapshots/sbx_1/manifest.json"
        ));
        assert!(!grantable(
            Kind::Sandbox,
            "sbx_1",
            "sandboxes/sbx_1/../sbx_2/x"
        ));
        assert!(!grantable(Kind::Sandbox, "sbx_1", "/sandboxes/sbx_1/x"));
        assert!(!grantable(
            Kind::Volume,
            "data",
            "volumes/database/manifest.json"
        ));
        assert!(!grantable(Kind::Sandbox, "", "sandboxes//x"));
        assert!(!grantable(Kind::Snapshot, "snap_1", "builds/x.json"));
    }
}
