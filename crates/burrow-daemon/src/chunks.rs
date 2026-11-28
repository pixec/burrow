//! Disk and memory images in the object store, as content-addressed chunks.
//!
//! An image is cut into fixed chunks, each stored once under its SHA-256,
//! compressed, and described by an index naming the digest of every chunk.
//! The store is laid out as casync lays one out, chunks at
//! `chunks.castr/<first 4 hex>/<sha256>.cacnk` as zstd frames and indexes in
//! casync's format ([`crate::caibx`]), so casync and desync can rebuild an
//! image from it without Burrow. Two things follow from the chunking:
//!
//! - **Uploads cost what changed.** A sandbox suspended a second time shares
//!   almost every chunk with its first suspend, and a snapshot shares most of
//!   its chunks with the sandbox it came from, so only new digests are sent.
//! - **A restore can start before the image has arrived.** A chunk is a unit
//!   that can be fetched on its own, so guest memory is served lazily: the
//!   page-fault handler asks a [`Hydrator`] for the chunk under a fault, while
//!   the rest is filled in behind the running guest.
//!
//! A memory image is always uploaded flattened, the newest layer of a chain
//! winning page by page, so the index describes one file and a restore never
//! has a chain to rebuild remotely.

#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

use futures::StreamExt as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tonic::Status;

use crate::objstore::ObjectStore;

/// Large enough that a restore is not thousands of requests, small enough that
/// the fault waiting on one is not stalled for long.
pub const CHUNK_SIZE: u64 = 1 << 20;

/// Requests in flight per image, for uploads and background fills alike.
const PARALLELISM: usize = 8;

/// zstd's default: most of what the higher levels save at a fraction of their
/// CPU, and decompressing it is cheap on the page-fault path.
const LEVEL: i32 = 3;

/// The granularity zeroes are left as holes at. A guest page.
const PAGE: usize = 4096;

/// Beside a file being filled in, holding its index. Its presence is what says
/// the file is incomplete, so a restart that finds one fills the file again
/// rather than trusting it.
const MARKER_SUFFIX: &str = "hydrating";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageIndex {
    pub size: u64,
    pub chunk_size: u64,
    /// Chunk number to digest, for every chunk that holds data. A chunk absent
    /// here is zeroes, stored as the zero chunk but never fetched.
    pub chunks: BTreeMap<u64, String>,
}

impl ImageIndex {
    pub fn range(&self, chunk: u64) -> (u64, u64) {
        let start = chunk * self.chunk_size;
        (start, (start + self.chunk_size).min(self.size))
    }

    /// Every chunk id the stored index lists: the chunks holding data, and
    /// the zero chunk of each length its holes come in.
    pub fn digests(&self) -> impl Iterator<Item = String> + '_ {
        self.chunks
            .values()
            .cloned()
            .chain(self.hole_lengths().map(crate::caibx::zero_id))
    }

    /// The lengths of zero chunk the index has: whole ones, and a short last.
    fn hole_lengths(&self) -> impl Iterator<Item = u64> {
        let (whole, tail) = match self.chunk_size {
            0 => (0, 0),
            chunk => (self.size / chunk, self.size % chunk),
        };
        [
            (self.chunks.range(..whole).count() < whole as usize).then_some(self.chunk_size),
            (tail > 0 && !self.chunks.contains_key(&whole)).then_some(tail),
        ]
        .into_iter()
        .flatten()
    }

    pub fn stored_bytes(&self) -> u64 {
        self.chunks
            .keys()
            .map(|&n| {
                let (start, end) = self.range(n);
                end - start
            })
            .sum()
    }
}

const CHUNK_STORE: &str = "chunks.castr/";

pub fn chunk_key(digest: &str) -> String {
    format!("{CHUNK_STORE}{}/{digest}.cacnk", &digest[..4])
}

pub fn compress(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    zstd::bulk::compress(bytes, LEVEL)
}

pub fn decompress(digest: &str, packed: &[u8]) -> Result<Vec<u8>, Status> {
    zstd::bulk::decompress(packed, CHUNK_SIZE as usize)
        .map_err(|err| Status::data_loss(format!("chunk {digest} does not decompress: {err}")))
}

/// What ends a sealed handle's index, after the MAC over it.
const INDEX_MAC: &[u8; 8] = b"BRWIMAC1";

/// Puts an image's index, as casync's `.caibx`. A sealed handle's is left in
/// the clear, for the collector to read the chunks it names, with a MAC
/// under the data key after it, so no chunk of it can be moved or swapped.
pub async fn put_index(store: &ObjectStore, key: &str, index: &ImageIndex) -> Result<(), Status> {
    let mut bytes = crate::caibx::encode(index)
        .map_err(|err| Status::internal(format!("encoding index {key}: {err}")))?;
    if let Some(seal) = store.seal_key() {
        let mac = seal.mac(key.as_bytes(), &bytes);
        bytes.extend_from_slice(&mac);
        bytes.extend_from_slice(INDEX_MAC);
    }
    store.put_bytes(key, bytes).await
}

/// Reads an index. A sealed handle refuses one without a MAC that checks;
/// a plain one reads past it.
pub async fn read_index(store: &ObjectStore, key: &str) -> Result<Option<ImageIndex>, Status> {
    let Some(bytes) = store.get_bytes(key).await? else {
        return Ok(None);
    };
    let (body, mac) = match bytes.strip_suffix(INDEX_MAC) {
        Some(rest) if rest.len() >= 32 => {
            let (body, mac) = rest.split_at(rest.len() - 32);
            (body, Some(mac))
        }
        _ => (bytes.as_slice(), None),
    };
    if let Some(seal) = store.seal_key()
        && !mac.is_some_and(|mac| seal.verify_mac(key.as_bytes(), body, mac))
    {
        return Err(Status::data_loss(format!(
            "index {key} does not carry a MAC that checks under its key"
        )));
    }
    crate::caibx::decode(body)
        .map(Some)
        .map_err(|err| Status::data_loss(format!("index {key} is unreadable: {err}")))
}

const OLD_CHUNKS: &str = "chunks/";

/// Refuses an object store holding chunks in the uncompressed format, which
/// this build does not read.
pub async fn refuse_old_format(store: &ObjectStore) -> Result<(), Status> {
    match store.has_any(OLD_CHUNKS).await? {
        true => Err(Status::failed_precondition(format!(
            "{} holds chunks under `{OLD_CHUNKS}` in an unsupported format; use an empty store",
            store.describe()
        ))),
        false => Ok(()),
    }
}

/// Which file a layer is, without reading it. A memory layer is never written
/// again once it exists, so the same inode at the same size is the same bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerId {
    pub name: String,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
}

impl LayerId {
    pub fn of(dir: &Path, name: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(dir.join(name))?;
        Ok(Self {
            name: name.to_string(),
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
        })
    }
}

/// What an earlier upload of the same chain already established.
pub struct Reuse<'a> {
    pub index: &'a ImageIndex,
    /// How many of the current layers that upload covered. Only chunks the
    /// layers past these touch can have changed.
    pub covered: usize,
}

struct OpenLayer {
    file: std::fs::File,
    layer: burrow_vmm::memfile::Layer,
    /// A sealed layer, read through its key rather than from `file`.
    sealed: Option<Box<burrow_vmm::sealed::SealedFile>>,
}

impl OpenLayer {
    fn chunks(&self, chunk_size: u64) -> impl Iterator<Item = u64> + '_ {
        self.layer
            .defined
            .iter()
            .flat_map(move |&(s, e)| (s / chunk_size)..e.div_ceil(chunk_size))
    }
}

/// Opens a chain, oldest first, each layer with the ranges it defines: a
/// diff's from its page map, never from the filesystem.
fn open_layers(
    paths: &[PathBuf],
    extents: &dyn burrow_vmm::memfile::Extents,
    keys: &burrow_common::datakey::Keys,
) -> std::io::Result<Vec<OpenLayer>> {
    paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let file = std::fs::File::open(path)?;
            if burrow_vmm::sealed::is_sealed(path)? {
                let sealed = burrow_vmm::sealed::SealedFile::open(path, keys)?;
                return Ok(OpenLayer {
                    file,
                    layer: sealed.layer.clone(),
                    sealed: Some(Box::new(sealed)),
                });
            }
            let layer = burrow_vmm::memfile::open_layer_with(path, &file, index, extents)?;
            Ok(OpenLayer {
                file,
                layer,
                sealed: None,
            })
        })
        .collect()
}

/// Reads one chunk of the chain as the guest sees it: oldest layer first, each
/// newer one written over it where it holds data.
fn read_merged(layers: &[OpenLayer], start: u64, end: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; (end - start) as usize];
    for layer in layers {
        for (s, e) in layer.layer.overlapping(start, end) {
            let into = &mut buf[(s - start) as usize..(e - start) as usize];
            match &layer.sealed {
                Some(sealed) => sealed.read_at(into, s)?,
                None => layer.file.read_exact_at(into, s)?,
            }
        }
    }
    Ok(buf)
}

/// Reads the chain's bytes from `start` to `end` and puts them as a chunk,
/// unless they are zeroes or `known`. Returns their digest, `None` for
/// zeroes, and whether they were put.
async fn put_chunk(
    store: &ObjectStore,
    layers: Arc<Vec<OpenLayer>>,
    known: Arc<HashSet<String>>,
    start: u64,
    end: u64,
) -> Result<(Option<String>, bool), Status> {
    let ids = store.chunk_ids();
    let read = tokio::task::spawn_blocking(move || {
        let bytes = read_merged(&layers, start, end)?;
        if bytes.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        let digest = ids.of(&bytes);
        let packed = match known.contains(&digest) {
            true => None,
            false => Some(compress(&bytes)?),
        };
        Ok::<_, std::io::Error>(Some((digest, packed)))
    })
    .await
    .map_err(|err| Status::internal(format!("reading a chunk: {err}")))?
    .map_err(|err| Status::internal(format!("reading a chunk to upload: {err}")))?;
    match read {
        None => Ok((None, false)),
        Some((digest, None)) => Ok((Some(digest), false)),
        Some((digest, Some(packed))) => {
            store.put_chunk(&chunk_key(&digest), packed).await?;
            Ok((Some(digest), true))
        }
    }
}

/// Puts the zero chunks an index lists, on every upload whatever is known:
/// Burrow never fetches them, so nothing else would notice one missing, but
/// casync fetches every chunk an index names.
pub async fn put_zeroes(store: &ObjectStore, index: &ImageIndex) -> Result<(), Status> {
    for len in index.hole_lengths() {
        let packed = compress(&vec![0u8; len as usize])
            .map_err(|err| Status::internal(format!("compressing zeroes: {err}")))?;
        // Zeroes are no one's data, and an index under any key names them.
        store
            .plain()
            .put_chunk(&chunk_key(&crate::caibx::zero_id(len)), packed)
            .await?;
    }
    Ok(())
}

/// Uploads a chain of layers, oldest first, as one flattened image.
///
/// `known` holds digests the store is already relied on to have, because the
/// manifest this upload replaces references them. Anything else is put even
/// if it may be there: a chunk only another, deleted, image referenced could
/// be collected between a check and its reuse, and a put refreshes the age
/// the collector judges by.
pub async fn put_image(
    store: &ObjectStore,
    dir: &Path,
    layers: &[String],
    reuse: Option<Reuse<'_>>,
    known: &HashSet<String>,
) -> Result<ImageIndex, Status> {
    let io = |err: std::io::Error| Status::internal(format!("reading an image to upload: {err}"));
    let opened: Vec<OpenLayer> = {
        let paths: Vec<PathBuf> = layers.iter().map(|name| dir.join(name)).collect();
        let keys = crate::keys::installed().for_files(&paths).await?;
        tokio::task::spawn_blocking(move || open_layers(&paths, &burrow_vmm::memfile::Seek, &keys))
            .await
            .map_err(|err| Status::internal(format!("opening layers: {err}")))?
            .map_err(io)?
    };
    let size = opened
        .iter()
        .map(|layer| layer.layer.len)
        .max()
        .unwrap_or(0);

    let mut index = ImageIndex {
        size,
        chunk_size: CHUNK_SIZE,
        chunks: BTreeMap::new(),
    };
    // Chunks a covered layer left alone keep the digest the earlier upload
    // gave them; only what a newer layer touched is read again.
    let (candidates, carried): (Vec<u64>, BTreeMap<u64, String>) = match &reuse {
        Some(reuse) if reuse.index.size == size && reuse.index.chunk_size == CHUNK_SIZE => {
            let dirty: std::collections::BTreeSet<u64> = opened[reuse.covered.min(opened.len())..]
                .iter()
                .flat_map(|layer| layer.chunks(CHUNK_SIZE))
                .collect();
            let carried = reuse
                .index
                .chunks
                .iter()
                .filter(|(n, _)| !dirty.contains(n))
                .map(|(n, d)| (*n, d.clone()))
                .collect();
            (dirty.into_iter().collect(), carried)
        }
        _ => {
            let all: std::collections::BTreeSet<u64> = opened
                .iter()
                .flat_map(|layer| layer.chunks(CHUNK_SIZE))
                .collect();
            (all.into_iter().collect(), BTreeMap::new())
        }
    };
    index.chunks = carried;

    let opened = Arc::new(opened);
    let known = Arc::new(known.clone());
    let read = candidates.len();
    let mut sent = 0usize;
    let mut results = futures::stream::iter(candidates)
        .map(|n| {
            let start = n * CHUNK_SIZE;
            let put = put_chunk(
                store,
                Arc::clone(&opened),
                Arc::clone(&known),
                start,
                (start + CHUNK_SIZE).min(size),
            );
            async move { put.await.map(|(digest, put)| (n, digest, put)) }
        })
        .buffer_unordered(store.upload_parallelism());
    while let Some(result) = results.next().await {
        let (n, digest, put) = result?;
        sent += put as usize;
        match digest {
            Some(digest) => index.chunks.insert(n, digest),
            None => index.chunks.remove(&n),
        };
    }
    drop(results);
    put_zeroes(store, &index).await?;
    tracing::debug!(chunks = index.chunks.len(), read, sent, "image uploaded");
    Ok(index)
}

/// Uploads a root disk as a chunk index. Chunks the disk still shares with
/// `image`, by the device blocks under them, take the image's digests without
/// being read; only the rest are read, hashed and, where the store lacks them,
/// put. The image's own chunks are in the store already
/// ([`crate::rootdisk::upload_image`]).
pub async fn put_disk(
    store: &ObjectStore,
    path: &Path,
    image: Option<&crate::rootdisk::Image>,
    known: &HashSet<String>,
) -> Result<ImageIndex, Status> {
    put_disk_since(
        store,
        path,
        image.map(|image| (image.path.as_path(), &image.index)),
        known,
    )
    .await
}

/// Uploads a disk as a chunk index against `base`, a file whose chunk digests
/// are already known: a template's image, or a reflink clone of the disk as
/// it was last uploaded. Chunks still on the same device blocks as the base's
/// carry its digests unread.
pub async fn put_disk_since(
    store: &ObjectStore,
    path: &Path,
    base: Option<(&Path, &ImageIndex)>,
    known: &HashSet<String>,
) -> Result<ImageIndex, Status> {
    let io = |err: std::io::Error| Status::internal(format!("reading a disk to upload: {err}"));
    let (layer, size, unchanged) = {
        let path = path.to_path_buf();
        let base_path = base.map(|(path, _)| path.to_path_buf());
        tokio::task::spawn_blocking(move || {
            let file = std::fs::File::open(&path)?;
            let size = file.metadata()?.len();
            let unchanged = match base_path {
                Some(base) => crate::rootdisk::unchanged_chunks(&file, &std::fs::File::open(base)?),
                None => None,
            };
            let layer = burrow_vmm::memfile::Layer::full(size, burrow_vmm::data_extents(&file)?);
            Ok::<_, std::io::Error>((
                OpenLayer {
                    file,
                    layer,
                    sealed: None,
                },
                size,
                unchanged,
            ))
        })
        .await
        .map_err(|err| Status::internal(format!("opening a disk: {err}")))?
        .map_err(io)?
    };
    let mut index = ImageIndex {
        size,
        chunk_size: CHUNK_SIZE,
        chunks: BTreeMap::new(),
    };
    let mut known = known.clone();
    let unchanged = unchanged.unwrap_or_default();
    if let Some((_, base)) = base {
        known.extend(base.digests());
        for n in &unchanged {
            if let Some(digest) = base.chunks.get(n) {
                index.chunks.insert(*n, digest.clone());
            }
        }
    }
    let candidates: std::collections::BTreeSet<u64> = layer
        .chunks(CHUNK_SIZE)
        .filter(|n| !unchanged.contains(n))
        .collect();
    let layers = Arc::new(vec![layer]);
    let known = Arc::new(known);
    let read = candidates.len();
    let mut sent = 0usize;
    let mut results = futures::stream::iter(candidates)
        .map(|n| {
            let start = n * CHUNK_SIZE;
            let put = put_chunk(
                store,
                Arc::clone(&layers),
                Arc::clone(&known),
                start,
                (start + CHUNK_SIZE).min(size),
            );
            async move { put.await.map(|(digest, put)| (n, digest, put)) }
        })
        .buffer_unordered(store.upload_parallelism());
    while let Some(result) = results.next().await {
        let (n, digest, put) = result?;
        sent += put as usize;
        if let Some(digest) = digest {
            index.chunks.insert(n, digest);
        }
    }
    drop(results);
    put_zeroes(store, &index).await?;
    tracing::info!(
        disk = %path.display(),
        chunks = index.chunks.len(),
        shared = unchanged.len(),
        read,
        sent,
        "disk uploaded"
    );
    Ok(index)
}

/// Writes the chunks a disk differs from its image by into `path`, a clone of
/// that image: `Some` digests are fetched and written whole, `None` are
/// zeroed. Returns the bytes fetched.
pub async fn patch(
    store: &ObjectStore,
    path: &Path,
    size: u64,
    chunk_size: u64,
    differing: HashMap<u64, Option<String>>,
) -> Result<u64, Status> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .and_then(|file| file.set_len(size).map(|()| file))
        .map_err(|err| Status::internal(format!("opening {}: {err}", path.display())))?;
    let file = Arc::new(file);
    let fetched = std::sync::atomic::AtomicU64::new(0);
    let count = differing.len();
    let mut results = futures::stream::iter(differing)
        .map(|(n, digest)| {
            let file = Arc::clone(&file);
            let store = store.clone();
            let fetched = &fetched;
            let start = n * chunk_size;
            let end = (start + chunk_size).min(size);
            async move {
                if start >= size {
                    return Ok(());
                }
                let bytes = match digest {
                    Some(digest) => {
                        let bytes = fetch_chunk(&store, &digest).await?;
                        fetched.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        bytes
                    }
                    None => vec![0u8; (end - start) as usize],
                };
                tokio::task::spawn_blocking(move || file.write_all_at(&bytes, start))
                    .await
                    .map_err(|err| Status::internal(format!("writing a chunk: {err}")))?
                    .map_err(|err| Status::internal(format!("writing a chunk: {err}")))
            }
        })
        .buffer_unordered(PARALLELISM);
    while let Some(result) = results.next().await {
        result?;
    }
    drop(results);
    file.sync_all()
        .map_err(|err| Status::internal(format!("flushing {}: {err}", path.display())))?;
    let fetched = fetched.into_inner();
    tracing::info!(
        disk = %path.display(),
        chunks = count,
        fetched_bytes = fetched,
        "disk rebuilt from its image and the chunks that differ"
    );
    Ok(fetched)
}

/// Fetches one chunk and checks it is what its digest says.
pub(crate) async fn fetch_chunk(store: &ObjectStore, digest: &str) -> Result<Vec<u8>, Status> {
    let bytes = get_chunk(store, digest).await?;
    if store.chunk_ids().of(&bytes) != digest {
        return Err(Status::data_loss(format!(
            "chunk {digest} from the object store does not match its digest"
        )));
    }
    Ok(bytes)
}

/// Fetches one chunk unchecked, for a caller that checks the whole file. The
/// store retries each request itself; this retries a body cut off mid-read.
async fn get_chunk(store: &ObjectStore, digest: &str) -> Result<Vec<u8>, Status> {
    let mut delay = std::time::Duration::from_millis(100);
    let mut attempt = 0;
    loop {
        attempt += 1;
        match store.get_chunk(&chunk_key(digest)).await {
            Ok(Some(packed)) => return decompress(digest, &packed),
            Ok(None) => {
                return Err(Status::data_loss(format!(
                    "chunk {digest} is missing from the object store"
                )));
            }
            Err(err) if attempt < 3 => {
                tracing::debug!(digest, %err, attempt, "chunk fetch failed; retrying");
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Writes a chunk at its offset, leaving its zero pages as holes so a filled
/// file is as sparse as the one that was uploaded.
fn write_chunk(file: &std::fs::File, start: u64, bytes: &[u8]) -> std::io::Result<()> {
    let mut run: Option<usize> = None;
    let pages = bytes.len().div_ceil(PAGE);
    for page in 0..=pages {
        let is_data = page < pages && {
            let from = page * PAGE;
            bytes[from..(from + PAGE).min(bytes.len())]
                .iter()
                .any(|&b| b != 0)
        };
        match (is_data, run) {
            (true, None) => run = Some(page * PAGE),
            (false, Some(from)) => {
                let to = (page * PAGE).min(bytes.len());
                file.write_all_at(&bytes[from..to], start + from as u64)?;
                run = None;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Fetches a whole image into `path` before anything uses it.
pub async fn get_image(store: &ObjectStore, index: &ImageIndex, path: &Path) -> Result<(), Status> {
    let file = create_sized(path, index.size)
        .map_err(|err| Status::internal(format!("creating {}: {err}", path.display())))?;
    let file = Arc::new(file);
    let chunks: Vec<(u64, String)> = index
        .chunks
        .iter()
        .map(|(&n, digest)| (index.range(n).0, digest.clone()))
        .collect();
    let mut results = futures::stream::iter(chunks)
        .map(|(start, digest)| {
            let file = Arc::clone(&file);
            let store = store.clone();
            async move {
                let bytes = fetch_chunk(&store, &digest).await?;
                tokio::task::spawn_blocking(move || write_chunk(&file, start, &bytes))
                    .await
                    .map_err(|err| Status::internal(format!("writing a chunk: {err}")))?
                    .map_err(|err| Status::internal(format!("writing a chunk: {err}")))
            }
        })
        .buffer_unordered(PARALLELISM);
    while let Some(result) = results.next().await {
        result?;
    }
    file.sync_data()
        .map_err(|err| Status::internal(format!("flushing {}: {err}", path.display())))
}

/// Chunks fetched or read ahead while [`assemble`] writes a file in order.
const ASSEMBLE_WINDOW: usize = 32;

/// A chunk this node already holds: the file it is in, verified whole, and
/// its offset there.
pub type LocalChunk = (Arc<PathBuf>, u64);

/// What [`assemble`] took from where.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Assembled {
    pub fetched_bytes: u64,
    pub reused_bytes: u64,
}

/// Writes the file `index` describes to `dest`, taking each chunk from
/// `local` where this node holds it and from the store otherwise, and hashes
/// it in order on the way. Refused unless the whole file hashes to
/// `expected`; `dest` is then the caller's to remove.
pub async fn assemble(
    store: &ObjectStore,
    index: &ImageIndex,
    local: &HashMap<String, LocalChunk>,
    dest: &Path,
    expected: &str,
) -> Result<Assembled, Status> {
    if index.chunk_size == 0 || index.chunk_size > CHUNK_SIZE {
        return Err(Status::data_loss(format!(
            "an index cut in {} byte chunks",
            index.chunk_size
        )));
    }
    let file = create_sized(dest, index.size)
        .map_err(|err| Status::internal(format!("creating {}: {err}", dest.display())))?;
    let (size, chunk_size) = (index.size, index.chunk_size);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(u64, Option<Vec<u8>>)>(ASSEMBLE_WINDOW);
    let writer = tokio::task::spawn_blocking(move || {
        let mut whole = Sha256::new();
        let zeroes = vec![0u8; chunk_size as usize];
        while let Some((start, bytes)) = rx.blocking_recv() {
            match bytes {
                None => whole.update(&zeroes[..(size - start).min(chunk_size) as usize]),
                Some(bytes) => {
                    whole.update(&bytes);
                    write_chunk(&file, start, &bytes)?;
                }
            }
        }
        file.sync_data()?;
        Ok::<_, std::io::Error>(hex::encode(whole.finalize()))
    });

    let fetched = std::sync::atomic::AtomicU64::new(0);
    let reused = std::sync::atomic::AtomicU64::new(0);
    let mut chunks = futures::stream::iter(0..size.div_ceil(chunk_size))
        .map(|n| {
            let (start, end) = index.range(n);
            let digest = index.chunks.get(&n);
            let (fetched, reused) = (&fetched, &reused);
            async move {
                let Some(digest) = digest else {
                    return Ok((start, None));
                };
                if let Some((path, offset)) = local.get(digest) {
                    match read_local(Arc::clone(path), *offset, end - start).await {
                        Ok(bytes) => {
                            reused.fetch_add(end - start, std::sync::atomic::Ordering::Relaxed);
                            return Ok((start, Some(bytes)));
                        }
                        Err(err) => tracing::debug!(digest, %err, "a local chunk is unreadable"),
                    }
                }
                // Each chunk is left to the whole file's digest: hashing it
                // on its own as well costs a quarter of a fetch.
                let bytes = get_chunk(store, digest).await?;
                fetched.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                Ok::<_, Status>((start, Some(bytes)))
            }
        })
        .buffered(ASSEMBLE_WINDOW);
    while let Some(chunk) = chunks.next().await {
        if tx.send(chunk?).await.is_err() {
            break;
        }
    }
    drop(chunks);
    drop(tx);
    let actual = writer
        .await
        .map_err(|err| Status::internal(format!("writing {}: {err}", dest.display())))?
        .map_err(|err| Status::internal(format!("writing {}: {err}", dest.display())))?;
    if actual != expected {
        return Err(Status::data_loss(format!(
            "{} assembled from the object store hashes as {actual}, not {expected}",
            dest.display()
        )));
    }
    Ok(Assembled {
        fetched_bytes: fetched.into_inner(),
        reused_bytes: reused.into_inner(),
    })
}

async fn read_local(path: Arc<PathBuf>, offset: u64, len: u64) -> std::io::Result<Vec<u8>> {
    tokio::task::spawn_blocking(move || {
        let mut bytes = vec![0u8; len as usize];
        std::fs::File::open(path.as_path())?.read_exact_at(&mut bytes, offset)?;
        Ok(bytes)
    })
    .await
    .map_err(std::io::Error::other)?
}

fn create_sized(path: &Path, size: u64) -> std::io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.set_len(size)?;
    Ok(file)
}

pub fn marker_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(MARKER_SUFFIX);
    path.with_file_name(name)
}

fn write_marker(path: &Path, index: &ImageIndex) -> std::io::Result<()> {
    let marker = marker_path(path);
    let temp = marker.with_extension("tmp");
    std::fs::write(
        &temp,
        serde_json::to_vec(index).map_err(std::io::Error::other)?,
    )?;
    std::fs::rename(&temp, &marker)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Missing,
    Fetching,
    Present,
}

struct State {
    slots: HashMap<u64, Slot>,
    remaining: usize,
    /// Every name the file is reachable by that carries a marker, removed
    /// together once it is complete.
    markers: Vec<PathBuf>,
}

/// A memory file being filled in from the object store while a guest runs on
/// it.
///
/// Faults and the background fill both go through [`Self::claim`], so a chunk
/// is fetched once whoever wants it first, and a fault for a chunk the fill is
/// already fetching waits for that fetch rather than starting another.
pub struct Hydrator {
    path: PathBuf,
    file: std::fs::File,
    index: ImageIndex,
    store: ObjectStore,
    runtime: tokio::runtime::Handle,
    state: Mutex<State>,
    arrived: Condvar,
    done: tokio::sync::watch::Sender<bool>,
    cancelled: std::sync::atomic::AtomicBool,
}

impl Hydrator {
    /// Starts filling a new file at `path` from `index`.
    pub fn begin(store: ObjectStore, index: ImageIndex, path: &Path) -> std::io::Result<Arc<Self>> {
        let file = create_sized(path, index.size)?;
        write_marker(path, &index)?;
        Ok(Self::new(store, index, path, file))
    }

    /// Picks up a fill a restart interrupted, if `path` has one. Nothing
    /// written before the restart is trusted: a chunk may have been half way
    /// through its write.
    pub fn resume(store: ObjectStore, path: &Path) -> Option<std::io::Result<Arc<Self>>> {
        let bytes = std::fs::read(marker_path(path)).ok()?;
        Some((|| {
            let index: ImageIndex =
                serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?;
            file.set_len(index.size)?;
            Ok(Self::new(store, index, path, file))
        })())
    }

    fn new(store: ObjectStore, index: ImageIndex, path: &Path, file: std::fs::File) -> Arc<Self> {
        let slots: HashMap<u64, Slot> = index.chunks.keys().map(|&n| (n, Slot::Missing)).collect();
        let remaining = slots.len();
        let hydrator = Arc::new(Self {
            path: path.to_path_buf(),
            file,
            store,
            runtime: tokio::runtime::Handle::current(),
            state: Mutex::new(State {
                slots,
                remaining,
                markers: vec![marker_path(path)],
            }),
            arrived: Condvar::new(),
            done: tokio::sync::watch::channel(false).0,
            cancelled: std::sync::atomic::AtomicBool::new(false),
            index,
        });
        if remaining == 0 {
            hydrator.complete(&mut hydrator.state.lock().unwrap());
        }
        hydrator
    }

    /// Fills in every chunk no fault has asked for yet, behind the guest.
    pub fn start(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move { this.fill().await });
    }

    /// Forgets one name of the file, for one reader that is gone. A snapshot
    /// and the sandboxes restored from it share a fill, so it stops only once
    /// no name is left that anything will read.
    pub fn detach(&self, path: &Path) {
        let marker = marker_path(path);
        let mut state = self.state.lock().unwrap();
        state.markers.retain(|held| *held != marker);
        let _ = std::fs::remove_file(&marker);
        if state.markers.is_empty() {
            self.cancelled
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub fn is_complete(&self) -> bool {
        *self.done.borrow()
    }

    /// Waits for the whole file to be present.
    pub async fn wait(&self) {
        let mut done = self.done.subscribe();
        let _ = done.wait_for(|done| *done).await;
    }

    /// Gives the file a second name, marked as incomplete for as long as it
    /// is. Returns whether it still is.
    pub fn link_to(&self, dest: &Path) -> std::io::Result<bool> {
        let mut state = self.state.lock().unwrap();
        std::fs::hard_link(&self.path, dest)?;
        if state.remaining == 0 {
            return Ok(false);
        }
        write_marker(dest, &self.index)?;
        state.markers.push(marker_path(dest));
        Ok(true)
    }

    /// Takes a chunk to fetch, or waits out someone else's fetch of it.
    /// `None` means it is already present.
    fn claim(&self, n: u64, wait: bool) -> Option<()> {
        let mut state = self.state.lock().unwrap();
        loop {
            match state.slots.get(&n).copied() {
                None | Some(Slot::Present) => return None,
                Some(Slot::Fetching) if wait => state = self.arrived.wait(state).unwrap(),
                Some(Slot::Fetching) => return None,
                Some(Slot::Missing) => {
                    state.slots.insert(n, Slot::Fetching);
                    return Some(());
                }
            }
        }
    }

    fn settle(&self, n: u64, result: &Result<(), Status>) {
        let mut state = self.state.lock().unwrap();
        if result.is_ok() {
            state.slots.insert(n, Slot::Present);
            state.remaining -= 1;
            if state.remaining == 0 {
                self.complete(&mut state);
            }
        } else {
            state.slots.insert(n, Slot::Missing);
        }
        drop(state);
        self.arrived.notify_all();
    }

    fn complete(&self, state: &mut State) {
        if let Err(err) = self.file.sync_data() {
            tracing::warn!(path = %self.path.display(), %err, "could not flush a filled image");
            return;
        }
        for marker in state.markers.drain(..) {
            let _ = std::fs::remove_file(marker);
        }
        self.done.send_replace(true);
        tracing::info!(
            path = %self.path.display(),
            bytes = self.index.stored_bytes(),
            "image fully arrived from the object store"
        );
    }

    async fn fetch(&self, n: u64) -> Result<Vec<u8>, Status> {
        fetch_chunk(&self.store, &self.index.chunks[&n]).await
    }

    fn write(&self, n: u64, bytes: &[u8]) -> Result<(), Status> {
        write_chunk(&self.file, self.index.range(n).0, bytes)
            .map_err(|err| Status::internal(format!("writing {}: {err}", self.path.display())))
    }

    async fn fill(self: Arc<Self>) {
        let started = std::time::Instant::now();
        let mut backoff = std::time::Duration::from_secs(1);
        loop {
            if self.is_complete() || self.cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let wanted: Vec<u64> = {
                let state = self.state.lock().unwrap();
                let mut wanted: Vec<u64> = state
                    .slots
                    .iter()
                    .filter(|(_, slot)| **slot == Slot::Missing)
                    .map(|(n, _)| *n)
                    .collect();
                wanted.sort_unstable();
                wanted
            };
            let failed = std::sync::atomic::AtomicUsize::new(0);
            futures::stream::iter(wanted)
                .for_each_concurrent(PARALLELISM, |n| {
                    let this = Arc::clone(&self);
                    let failed = &failed;
                    async move {
                        if this.cancelled.load(std::sync::atomic::Ordering::Relaxed)
                            || this.claim(n, false).is_none()
                        {
                            return;
                        }
                        let result = match this.fetch(n).await {
                            Ok(bytes) => {
                                let writer = Arc::clone(&this);
                                tokio::task::spawn_blocking(move || writer.write(n, &bytes))
                                    .await
                                    .unwrap_or_else(|err| {
                                        Err(Status::internal(format!("writing a chunk: {err}")))
                                    })
                            }
                            Err(err) => Err(err),
                        };
                        if let Err(err) = &result {
                            failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            tracing::warn!(path = %this.path.display(), chunk = n, %err, "could not fill a chunk");
                        }
                        this.settle(n, &result);
                    }
                })
                .await;
            if failed.into_inner() > 0 {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
            } else {
                // Whatever is left is a fault's fetch still in flight.
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
        tracing::debug!(
            path = %self.path.display(),
            took_ms = started.elapsed().as_millis() as u64,
            "background fill finished"
        );
    }

    /// Fetches the chunks `numbers` names that nobody has yet, in parallel,
    /// from a thread outside the runtime.
    fn ensure_chunks(&self, numbers: impl IntoIterator<Item = u64>) -> std::io::Result<()> {
        let mut claimed = Vec::new();
        let mut waited = Vec::new();
        for n in numbers {
            match self.claim(n, false) {
                Some(()) => claimed.push(n),
                None => waited.push(n),
            }
        }
        let fetched: Vec<(u64, Result<Vec<u8>, Status>)> = self.runtime.block_on(
            futures::stream::iter(claimed)
                .map(|n| async move { (n, self.fetch(n).await) })
                .buffer_unordered(PARALLELISM * 2)
                .collect(),
        );
        let mut first_error = None;
        for (n, bytes) in fetched {
            let result = bytes.and_then(|bytes| self.write(n, &bytes));
            self.settle(n, &result);
            if let Err(err) = result {
                first_error.get_or_insert(err);
            }
        }
        if let Some(err) = first_error {
            return Err(std::io::Error::other(err.message().to_string()));
        }
        // Chunks someone else was fetching: wait for theirs, and fetch any
        // whose fetch failed.
        for n in waited {
            while self.claim(n, true).is_some() {
                let result = self
                    .runtime
                    .block_on(self.fetch(n))
                    .and_then(|bytes| self.write(n, &bytes));
                self.settle(n, &result);
                result.map_err(|err| std::io::Error::other(err.message().to_string()))?;
            }
        }
        Ok(())
    }
}

impl burrow_vmm::PageSource for Hydrator {
    fn extents(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        for &n in self.index.chunks.keys() {
            let (start, end) = self.index.range(n);
            match out.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => out.push((start, end)),
            }
        }
        out
    }

    fn ensure(&self, offset: u64, len: u64) -> std::io::Result<()> {
        let chunk = self.index.chunk_size;
        self.ensure_chunks((offset / chunk)..(offset + len).div_ceil(chunk))
    }

    fn ensure_all(&self, offsets: &[u64], page_size: u64) -> std::io::Result<()> {
        let chunk = self.index.chunk_size;
        let numbers: std::collections::BTreeSet<u64> = offsets
            .iter()
            .flat_map(|&offset| (offset / chunk)..(offset + page_size).div_ceil(chunk))
            .collect();
        self.ensure_chunks(numbers)
    }
}

/// Collects chunks no index references any more.
///
/// `referenced` must be gathered before the chunk listing is read, and a chunk
/// younger than `grace` is kept whether referenced or not: an upload puts its
/// chunks before the manifest naming them, and that window must not look like
/// garbage.
pub async fn collect_garbage(
    store: &ObjectStore,
    referenced: &HashSet<String>,
    grace: std::time::Duration,
) -> Result<usize, Status> {
    let cutoff = std::time::SystemTime::now() - grace;
    let mut removed = 0;
    for (key, modified) in store.list_aged(CHUNK_STORE).await? {
        let Some(digest) = key
            .strip_prefix(CHUNK_STORE)
            .and_then(|rest| rest.split_once('/'))
            .and_then(|(_, name)| name.strip_suffix(".cacnk"))
        else {
            continue;
        };
        if referenced.contains(digest) || modified.is_none_or(|at| at > cutoff) {
            continue;
        }
        store.delete(&key).await?;
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chunk still on its base's blocks takes the base's digest without
    /// being read: the base here names a digest no bytes hash to, and only a
    /// chunk that was read would have replaced it. One the disk rewrote is
    /// read and hashed.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unchanged_chunk_keeps_its_digest_unread() {
        let store = crate::objstore::fake::store(true).await;
        let dir = std::env::temp_dir().join(format!("burrow-unread-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let disk = dir.join("disk");
        let file = std::fs::File::create(&disk).unwrap();
        file.set_len(4 * CHUNK_SIZE).unwrap();
        for n in 0..3u64 {
            file.write_all_at(&[n as u8 + 1; 8192], n * CHUNK_SIZE)
                .unwrap();
        }
        file.sync_all().unwrap();
        let base = dir.join("base");
        if crate::rootdisk::clone_blocking(&disk, &base).unwrap() != crate::rootdisk::Made::Clone {
            eprintln!("skipped: {} cannot reflink", dir.display());
            return;
        }
        let carried = ImageIndex {
            size: 4 * CHUNK_SIZE,
            chunk_size: CHUNK_SIZE,
            chunks: (0..3).map(|n| (n, format!("carried-{n}"))).collect(),
        };
        file.write_all_at(&[9; 4096], CHUNK_SIZE).unwrap();
        file.sync_all().unwrap();

        let index = put_disk_since(&store, &disk, Some((&base, &carried)), &HashSet::new())
            .await
            .unwrap();
        assert_eq!(index.chunks[&0], "carried-0");
        assert_eq!(index.chunks[&2], "carried-2");
        let mut rewritten = vec![2u8; 8192];
        rewritten[..4096].fill(9);
        rewritten.resize(CHUNK_SIZE as usize, 0);
        assert_eq!(index.chunks[&1], store.chunk_ids().of(&rewritten));
        assert!(!index.chunks.contains_key(&3));
        assert!(store.exists(&chunk_key(&index.chunks[&1])).await.unwrap());
        assert!(!store.exists(&chunk_key("carried-0")).await.unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_store_with_uncompressed_chunks_is_refused() {
        let store = crate::objstore::fake::store(true).await;
        store
            .put_bytes(&chunk_key(&"ab".repeat(32)), b"a".to_vec())
            .await
            .unwrap();
        refuse_old_format(&store).await.unwrap();
        store
            .put_bytes(&format!("chunks/{}", "ab".repeat(32)), b"a".to_vec())
            .await
            .unwrap();
        let refused = refuse_old_format(&store).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn sealed_chunks_round_trip_and_share_nothing_across_keys() {
        use burrow_common::datakey::{ClusterKey, Kind};
        let plain = crate::objstore::fake::store(true).await;
        let cluster = ClusterKey::from_bytes(&[3; 32]).unwrap();
        let a = plain.sealed(cluster.derive(Kind::Sandbox, "sbx_a"));
        let b = plain.sealed(cluster.derive(Kind::Sandbox, "sbx_b"));
        let dir = std::env::temp_dir().join(format!("burrow-sealed-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = std::fs::File::create(dir.join("image")).unwrap();
        file.set_len(2 * CHUNK_SIZE).unwrap();
        file.write_all_at(b"guest secret", 4096).unwrap();

        let ia = put_image(&a, &dir, &["image".into()], None, &HashSet::new())
            .await
            .unwrap();
        let ib = put_image(&b, &dir, &["image".into()], None, &HashSet::new())
            .await
            .unwrap();
        assert_ne!(ia.chunks[&0], ib.chunks[&0], "equal data, unrelated ids");
        let stored = plain
            .get_bytes(&chunk_key(&ia.chunks[&0]))
            .await
            .unwrap()
            .unwrap();
        assert!(!stored.windows(12).any(|w| w == b"guest secret"));

        put_index(&a, "sandboxes/sbx_a/1/memory.caibx", &ia)
            .await
            .unwrap();
        let read = read_index(&a, "sandboxes/sbx_a/1/memory.caibx")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.chunks, ia.chunks);
        // The collector reads it without the key.
        assert!(
            read_index(&plain, "sandboxes/sbx_a/1/memory.caibx")
                .await
                .is_ok()
        );
        // Another key does not take it.
        assert!(
            read_index(&b, "sandboxes/sbx_a/1/memory.caibx")
                .await
                .is_err()
        );

        let out = dir.join("out");
        get_image(&a, &ia, &out).await.unwrap();
        let mut back = [0u8; 12];
        std::fs::File::open(&out)
            .unwrap()
            .read_exact_at(&mut back, 4096)
            .unwrap();
        assert_eq!(&back, b"guest secret");
        assert!(get_image(&b, &ia, &dir.join("other")).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_sealed_index_whose_mac_does_not_check_is_refused() {
        use burrow_common::datakey::{ClusterKey, Kind};
        let plain = crate::objstore::fake::store(true).await;
        let a = plain.sealed(
            ClusterKey::from_bytes(&[3; 32])
                .unwrap()
                .derive(Kind::Volume, "v"),
        );
        let index = ImageIndex {
            size: 2 * CHUNK_SIZE,
            chunk_size: CHUNK_SIZE,
            chunks: [(0, "ab".repeat(32)), (1, "cd".repeat(32))].into(),
        };
        put_index(&a, "volumes/v/1.caibx", &index).await.unwrap();
        let swapped = ImageIndex {
            chunks: [(0, "cd".repeat(32)), (1, "ab".repeat(32))].into(),
            ..index.clone()
        };
        let mut bytes = crate::caibx::encode(&swapped).unwrap();
        let stored = plain.get_bytes("volumes/v/1.caibx").await.unwrap().unwrap();
        bytes.extend_from_slice(&stored[stored.len() - 40..]);
        plain.put_bytes("volumes/v/1.caibx", bytes).await.unwrap();
        assert!(read_index(&a, "volumes/v/1.caibx").await.is_err());
        let bare = crate::caibx::encode(&swapped).unwrap();
        plain.put_bytes("volumes/v/1.caibx", bare).await.unwrap();
        assert!(read_index(&a, "volumes/v/1.caibx").await.is_err());
    }

    /// An index naming the zero chunk has it in the store, even when the
    /// upload was told the store already had it.
    #[tokio::test]
    async fn the_zero_chunk_is_put_whatever_is_known() {
        let store = crate::objstore::fake::store(true).await;
        let dir = std::env::temp_dir().join(format!("burrow-zero-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = std::fs::File::create(dir.join("image")).unwrap();
        file.set_len(2 * CHUNK_SIZE).unwrap();
        file.write_all_at(&[1; 4096], 0).unwrap();
        let zero = crate::caibx::zero_id(CHUNK_SIZE);
        let index = put_image(
            &store,
            &dir,
            &["image".to_string()],
            None,
            &[zero.clone()].into(),
        )
        .await
        .unwrap();
        assert!(index.digests().any(|digest| digest == zero));
        assert!(store.exists(&chunk_key(&zero)).await.unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_pages_are_left_as_holes() {
        let dir = std::env::temp_dir().join(format!("burrow-chunks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image");
        let file = create_sized(&path, 4 * PAGE as u64).unwrap();
        let mut bytes = vec![0u8; 3 * PAGE];
        bytes[PAGE + 7] = 1;
        bytes[3 * PAGE - 1] = 2;
        write_chunk(&file, PAGE as u64, &bytes).unwrap();
        let read = std::fs::read(&path).unwrap();
        assert_eq!(read.len(), 4 * PAGE);
        assert_eq!(read[2 * PAGE + 7], 1);
        assert_eq!(read[4 * PAGE - 1], 2);
        assert_eq!(read.iter().filter(|&&b| b != 0).count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn layer(path: &Path, defined: Vec<(u64, u64)>) -> OpenLayer {
        let file = std::fs::File::open(path).unwrap();
        let len = file.metadata().unwrap().len();
        OpenLayer {
            file,
            layer: burrow_vmm::memfile::Layer::full(len, defined),
            sealed: None,
        }
    }

    #[test]
    fn a_newer_layer_wins_where_it_holds_data() {
        let dir = std::env::temp_dir().join(format!("burrow-merge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("base"), vec![1u8; 8]).unwrap();
        std::fs::write(dir.join("diff"), [0, 0, 9, 9]).unwrap();
        let layers = vec![
            layer(&dir.join("base"), vec![(0, 8)]),
            layer(&dir.join("diff"), vec![(2, 4)]),
        ];
        assert_eq!(
            read_merged(&layers, 0, 8).unwrap(),
            [1, 1, 9, 9, 1, 1, 1, 1]
        );
        assert_eq!(read_merged(&layers, 3, 6).unwrap(), [9, 1, 1]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extents_map_to_the_chunks_they_touch() {
        let layer = layer(
            Path::new("/dev/null"),
            vec![(0, 10), (CHUNK_SIZE * 3 - 1, CHUNK_SIZE * 3 + 1)],
        );
        assert_eq!(layer.chunks(CHUNK_SIZE).collect::<Vec<_>>(), vec![0, 2, 3]);
    }

    /// A filesystem claiming every byte of every file is data, as ZFS's
    /// records and the old `EINVAL` fallback both could.
    struct Everything;

    impl burrow_vmm::memfile::Extents for Everything {
        fn extents(&self, file: &std::fs::File) -> std::io::Result<Vec<(u64, u64)>> {
            Ok(vec![(0, file.metadata()?.len())])
        }
    }

    #[test]
    fn an_upload_flattens_diffs_by_their_page_maps() {
        use burrow_vmm::memfile::{PAGE, PageMap, append_map};
        let dir = std::env::temp_dir().join(format!("burrow-upload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pages = CHUNK_SIZE * 2 / PAGE;
        let base = dir.join("snapshot.mem");
        std::fs::write(&base, vec![7u8; (pages * PAGE) as usize]).unwrap();
        let diff = dir.join("snapshot.diff1.mem");
        let file = std::fs::File::create(&diff).unwrap();
        file.set_len(pages * PAGE).unwrap();
        file.write_all_at(&[3u8; PAGE as usize], 5 * PAGE).unwrap();
        let mut map = PageMap::new(pages);
        // Page 5 rewritten, page 6 zeroed by the guest.
        map.insert(5);
        map.insert(6);
        append_map(&diff, &map).unwrap();

        let layers = open_layers(&[base, diff], &Everything, &Default::default()).unwrap();
        assert_eq!(layers.iter().map(|l| l.layer.len).max(), Some(pages * PAGE));
        assert_eq!(layers[1].chunks(CHUNK_SIZE).collect::<Vec<_>>(), vec![0]);
        let mut expected = vec![7u8; CHUNK_SIZE as usize];
        expected[(5 * PAGE) as usize..(6 * PAGE) as usize].fill(3);
        expected[(6 * PAGE) as usize..(7 * PAGE) as usize].fill(0);
        assert_eq!(read_merged(&layers, 0, CHUNK_SIZE).unwrap(), expected);
        assert_eq!(
            read_merged(&layers, CHUNK_SIZE, 2 * CHUNK_SIZE).unwrap(),
            vec![7u8; CHUNK_SIZE as usize]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
