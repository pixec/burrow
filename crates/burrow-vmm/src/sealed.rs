//! Memory files sealed at rest.
//!
//! A suspend's memory is user data, so it is kept sealed under a key the node
//! does not keep: each file has a key of its own, derived from its owner's
//! data key and a random salt in its header, and every page is sealed with
//! AES-256-GCM, its index the nonce and the header the associated data. Pages
//! stay where they are in the guest's memory, so one is read and opened on
//! its own: the page-fault handler opens a page as the guest faults on it.
//!
//! ```text
//! 0              header: magic, version, page size, pages, salt, owner
//! 4096 * (1 + i) page i, sealed, for each page the file defines; a hole else
//! tags           16 bytes per page, at 4096 * (1 + pages)
//! map            which pages the file defines, sealed, then its tag
//! ```
//!
//! The map makes a sealed file self-describing the way a diff's appended map
//! does a plain one ([`crate::memfile`]): a full image defines the pages that
//! hold data, a diff the pages it records.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use burrow_common::datakey::{DataKey, Keys, PageKey, TAG_BYTES};

use crate::memfile::{Layer, PAGE, PageMap};

const MAGIC: &[u8; 8] = b"BRWSEAL1";
const VERSION: u32 = 1;
const HEADER: u64 = PAGE;
/// The header bytes the pages are bound to: all but its tail.
const BOUND: usize = 4080;
const MAX_OWNER: usize = 1024;
/// The map's nonce, past every page's.
const MAP_INDEX: u64 = u64::MAX;

/// Who seals what a VM writes, and with what.
#[derive(Debug, Clone)]
pub struct Sealer {
    pub owner: String,
    pub key: DataKey,
}

struct Header {
    pages: u64,
    salt: [u8; 32],
    owner: String,
    bound: Vec<u8>,
}

impl Header {
    fn encode(pages: u64, salt: &[u8; 32], owner: &str) -> io::Result<Vec<u8>> {
        if owner.len() > MAX_OWNER {
            return Err(io::Error::other("a memory file's owner is too long"));
        }
        let mut out = vec![0u8; HEADER as usize];
        out[..8].copy_from_slice(MAGIC);
        out[8..12].copy_from_slice(&VERSION.to_le_bytes());
        out[12..16].copy_from_slice(&(PAGE as u32).to_le_bytes());
        out[16..24].copy_from_slice(&pages.to_le_bytes());
        out[24..56].copy_from_slice(salt);
        out[56..58].copy_from_slice(&(owner.len() as u16).to_le_bytes());
        out[58..58 + owner.len()].copy_from_slice(owner.as_bytes());
        Ok(out)
    }

    fn read(file: &File) -> io::Result<Option<Self>> {
        let mut raw = vec![0u8; HEADER as usize];
        if file.metadata()?.len() < HEADER {
            return Ok(None);
        }
        file.read_exact_at(&mut raw, 0)?;
        if &raw[..8] != MAGIC {
            return Ok(None);
        }
        let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        if word(8) != VERSION || u64::from(word(12)) != PAGE {
            return Err(io::Error::other(
                "a sealed memory file of an unsupported format",
            ));
        }
        let pages = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let salt: [u8; 32] = raw[24..56].try_into().unwrap();
        let len = u16::from_le_bytes(raw[56..58].try_into().unwrap()) as usize;
        if len > MAX_OWNER {
            return Err(io::Error::other("a sealed memory file's owner is corrupt"));
        }
        let owner = String::from_utf8(raw[58..58 + len].to_vec())
            .map_err(|_| io::Error::other("a sealed memory file's owner is corrupt"))?;
        raw.truncate(BOUND);
        Ok(Some(Self {
            pages,
            salt,
            owner,
            bound: raw,
        }))
    }

    fn tags_at(&self) -> u64 {
        HEADER + self.pages * PAGE
    }

    fn map_at(&self) -> u64 {
        self.tags_at() + self.pages * TAG_BYTES as u64
    }
}

/// The owner of the sealed file at `path`, or `None` for a plain one.
pub fn owner(path: &Path) -> io::Result<Option<String>> {
    Ok(Header::read(&File::open(path)?)?.map(|header| header.owner))
}

/// Whether the file at `path` is sealed.
pub fn is_sealed(path: &Path) -> io::Result<bool> {
    owner(path).map(|owner| owner.is_some())
}

/// One sealed memory file, open for reading.
pub struct SealedFile {
    file: File,
    key: PageKey,
    header: Header,
    pub layer: Layer,
}

impl SealedFile {
    /// Opens the sealed file at `path` with its owner's key from `keys`.
    pub fn open(path: &Path, keys: &Keys) -> io::Result<Self> {
        let file = File::open(path)?;
        let header = Header::read(&file)?
            .ok_or_else(|| io::Error::other(format!("{} is not sealed", path.display())))?;
        let key = keys.get(&header.owner).ok_or_else(|| {
            io::Error::other(format!(
                "{} is sealed under {}'s key, which this node was not given",
                path.display(),
                header.owner
            ))
        })?;
        let key = key.file_key(&header.salt);
        let words = header.pages.div_ceil(64) as usize * 8;
        let mut map = vec![0u8; words + TAG_BYTES];
        file.read_exact_at(&mut map, header.map_at())?;
        let (bitmap, tag) = map.split_at_mut(words);
        if !key.open(MAP_INDEX, &header.bound, bitmap, tag) {
            return Err(io::Error::other(format!(
                "{} does not open with its key",
                path.display()
            )));
        }
        let map = PageMap::from_words(
            header.pages,
            bitmap
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_le_bytes(*word))
                .collect(),
        );
        let layer = Layer {
            len: header.pages * PAGE,
            defined: map.ranges(),
        };
        Ok(Self {
            file,
            key,
            header,
            layer,
        })
    }

    pub fn len(&self) -> u64 {
        self.layer.len
    }

    pub fn is_empty(&self) -> bool {
        self.layer.len == 0
    }

    /// Reads `buf.len()` bytes of guest memory from `offset`, both whole
    /// pages, opening each page the file defines and leaving the rest zero.
    pub fn read_pages(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        if !offset.is_multiple_of(PAGE) || !(buf.len() as u64).is_multiple_of(PAGE) {
            return Err(io::Error::other("a sealed read must be whole pages"));
        }
        let first = offset / PAGE;
        let mut tags = vec![0u8; buf.len() / PAGE as usize * TAG_BYTES];
        self.file
            .read_exact_at(&mut tags, self.header.tags_at() + first * TAG_BYTES as u64)?;
        // Each run of defined pages in one read; the rest is zeroes.
        let end = offset + buf.len() as u64;
        let mut at = offset;
        for (s, e) in self.layer.overlapping(offset, end) {
            let (s, e) = (s - s % PAGE, e.div_ceil(PAGE) * PAGE);
            buf[(at - offset) as usize..(s - offset) as usize].fill(0);
            self.file.read_exact_at(
                &mut buf[(s - offset) as usize..(e - offset) as usize],
                HEADER + s,
            )?;
            at = e;
        }
        buf[(at - offset) as usize..].fill(0);
        for (n, page) in buf.chunks_mut(PAGE as usize).enumerate() {
            let index = first + n as u64;
            if !self.layer.defines(index * PAGE) {
                continue;
            }
            let tag = &tags[n * TAG_BYTES..(n + 1) * TAG_BYTES];
            if !self.key.open(index, &self.header.bound, page, tag) {
                return Err(io::Error::other(format!(
                    "page {index} of a sealed memory file does not open: it was changed"
                )));
            }
        }
        Ok(())
    }

    /// [`Self::read_pages`] for any range, whole pages or not.
    pub fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        if offset.is_multiple_of(PAGE) && (buf.len() as u64).is_multiple_of(PAGE) {
            return self.read_pages(buf, offset);
        }
        let start = offset - offset % PAGE;
        let end = (offset + buf.len() as u64).div_ceil(PAGE) * PAGE;
        let mut pages = vec![0u8; (end - start) as usize];
        self.read_pages(&mut pages, start)?;
        let skew = (offset - start) as usize;
        buf.copy_from_slice(&pages[skew..skew + buf.len()]);
        Ok(())
    }
}

/// Which pages a sealed file may leave out, to read as the layers below it.
pub enum Zeroes<'a> {
    /// A full image's: every zero page.
    All,
    /// A diff's whose chain is unknown: none, since a zero page there may
    /// say the guest wrote zeroes over older data.
    Kept,
    /// A diff's over these layers, oldest first: every page that reads as
    /// they do, zeroes where none of them defines it. A guest restored from
    /// them writes few of the pages it reads, so most of a diff is pages it
    /// never changed.
    Below(&'a [LayerFile]),
}

impl Zeroes<'_> {
    /// Which of the pages in `buf`, the first of them page `first`, may be
    /// left out. `below` is room for what the layers below hold there.
    fn skippable(&self, first: u64, buf: &[u8], below: &mut Vec<u8>) -> io::Result<Vec<bool>> {
        let size = PAGE as usize;
        let pages = buf.len() / size;
        let page = |n: usize| &buf[n * size..(n + 1) * size];
        let is_zero = |n: usize| page(n).iter().all(|&b| b == 0);
        let layers = match self {
            Self::All => return Ok((0..pages).map(is_zero).collect()),
            Self::Kept => return Ok(vec![false; pages]),
            Self::Below(layers) => layers,
        };
        let resolve = |n: usize| crate::memfile::resolve(layers, (first + n as u64) * PAGE);
        let mut skippable = vec![false; pages];
        let mut n = 0;
        while n < pages {
            let layer = resolve(n);
            let mut end = n + 1;
            while end < pages && resolve(end) == layer {
                end += 1;
            }
            match layer {
                None => (n..end).for_each(|i| skippable[i] = is_zero(i)),
                Some(index) => {
                    let len = (end - n) * size;
                    below.resize(len.max(below.len()), 0);
                    layers[index].read_exact_at(&mut below[..len], (first + n as u64) * PAGE)?;
                    for i in n..end {
                        skippable[i] = *page(i) == below[(i - n) * size..(i - n + 1) * size];
                    }
                }
            }
            n = end;
        }
        Ok(skippable)
    }
}

/// Seals the plain memory file `plain`, whose defined pages are `map`, into
/// `out` for `sealer`. Written to a temporary and renamed, so `out` is never
/// half a file. A full image's zero pages are left as holes, which read as
/// zeroes; a diff keeps its, which say the guest wrote zeroes there.
pub fn seal(
    plain: &Path,
    map: &PageMap,
    out: &Path,
    sealer: &Sealer,
    zeroes: &Zeroes<'_>,
) -> io::Result<()> {
    let source = File::open(plain)?;
    seal_from(
        &|buf: &mut [u8], offset: u64| read_or_zero(&source, buf, offset),
        map,
        out,
        sealer,
        zeroes,
    )
}

/// Reads guest memory into a buffer from an offset, both whole pages.
pub type Read<'a> = dyn Fn(&mut [u8], u64) -> io::Result<()> + Sync + 'a;

/// [`seal`], reading the plain memory through `read`.
pub fn seal_from(
    read: &Read<'_>,
    map: &PageMap,
    out: &Path,
    sealer: &Sealer,
    zeroes: &Zeroes<'_>,
) -> io::Result<()> {
    let pages = map.pages();
    let salt = burrow_common::datakey::salt().map_err(io::Error::other)?;
    let header = Header::encode(pages, &salt, &sealer.owner)?;
    let bound = header[..BOUND].to_vec();
    let key = sealer.key.file_key(&salt);
    let temp = out.with_extension("sealing");
    let _ = std::fs::remove_file(&temp);
    let dest = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?
    };
    let sealed = (|| {
        let tags_at = HEADER + pages * PAGE;
        dest.set_len(tags_at + pages * TAG_BYTES as u64)?;
        dest.write_all_at(&header, 0)?;
        let ranges = map.ranges();
        let workers = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .clamp(1, 4);
        let chunks: Vec<Vec<(u64, u64)>> = split(&ranges, workers);
        let skipped = std::thread::scope(|scope| {
            let handles: Vec<_> = chunks
                .iter()
                .map(|ranges| {
                    let (dest, key, bound) = (&dest, &key, &bound);
                    scope
                        .spawn(move || seal_ranges(read, dest, key, bound, ranges, tags_at, zeroes))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| io::Error::other("a sealing thread panicked"))?
                })
                .collect::<io::Result<Vec<Vec<u64>>>>()
        })?;
        let mut map = map.clone();
        for page in skipped.into_iter().flatten() {
            map.remove_bytes(page * PAGE, (page + 1) * PAGE);
        }
        let mut bitmap: Vec<u8> = map.words().iter().flat_map(|w| w.to_le_bytes()).collect();
        let tag = key.seal(MAP_INDEX, &bound, &mut bitmap);
        bitmap.extend_from_slice(&tag);
        dest.write_all_at(&bitmap, tags_at + pages * TAG_BYTES as u64)?;
        dest.sync_all()
    })();
    if let Err(err) = sealed {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    crate::memfile::replace_shredding(&temp, out)
}

/// Seals the plain memory file at `path`, layer `index` of its chain, in
/// place: the sealed file replaces it by rename.
pub fn seal_in_place(path: &Path, index: usize, sealer: &Sealer) -> io::Result<()> {
    let file = File::open(path)?;
    let layer = crate::memfile::open_layer(path, &file, index)?;
    let mut map = PageMap::new(layer.len.div_ceil(PAGE));
    for &(start, end) in &layer.defined {
        map.insert_bytes(start, end);
    }
    let next = path.with_extension("resealed");
    seal(
        path,
        &map,
        &next,
        sealer,
        match index {
            0 => &Zeroes::All,
            _ => &Zeroes::Kept,
        },
    )?;
    crate::memfile::replace_shredding(&next, path)
}

/// Opens the sealed file at `path` into `out`, a fresh plain file of the
/// guest's length with the pages the sealed one does not define left as
/// holes.
pub fn unseal(path: &Path, keys: &Keys, out: &Path) -> io::Result<()> {
    const BATCH: u64 = 256 * PAGE;
    let sealed = SealedFile::open(path, keys)?;
    let _ = std::fs::remove_file(out);
    let dest = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(out)?
    };
    dest.set_len(sealed.len())?;
    let mut buf = vec![0u8; BATCH as usize];
    for &(start, end) in &sealed.layer.defined {
        let mut at = start;
        while at < end {
            let len = (end - at).min(BATCH) as usize;
            sealed.read_pages(&mut buf[..len], at)?;
            dest.write_all_at(&buf[..len], at)?;
            at += len as u64;
        }
    }
    Ok(())
}

/// The pages a full memory image holds data in, by its extents.
pub fn full_map(path: &Path) -> io::Result<PageMap> {
    let file = File::open(path)?;
    let mut map = PageMap::new(file.metadata()?.len().div_ceil(PAGE));
    for (start, end) in crate::memfile::data_extents(&file)? {
        map.insert_bytes(start, end);
    }
    Ok(map)
}

/// Cuts `ranges` into about `parts` runs of similar size.
fn split(ranges: &[(u64, u64)], parts: usize) -> Vec<Vec<(u64, u64)>> {
    let total: u64 = ranges.iter().map(|(s, e)| e - s).sum();
    let share = total.div_ceil(parts as u64).max(PAGE).div_ceil(PAGE) * PAGE;
    let mut out = vec![Vec::new()];
    let mut taken = 0u64;
    for &(mut start, end) in ranges {
        while start < end {
            let room = share - taken;
            let cut = (start + room).min(end);
            out.last_mut().unwrap().push((start, cut));
            taken += cut - start;
            start = cut;
            if taken == share {
                out.push(Vec::new());
                taken = 0;
            }
        }
    }
    out.retain(|run| !run.is_empty());
    out
}

fn seal_ranges(
    read: &Read<'_>,
    dest: &File,
    key: &PageKey,
    bound: &[u8],
    ranges: &[(u64, u64)],
    tags_at: u64,
    zeroes: &Zeroes<'_>,
) -> io::Result<Vec<u64>> {
    const BATCH: u64 = 256 * PAGE;
    let mut buf = vec![0u8; BATCH as usize];
    let mut below = Vec::new();
    let mut tags = Vec::with_capacity((BATCH / PAGE) as usize * TAG_BYTES);
    let mut skipped = Vec::new();
    for &(start, end) in ranges {
        let mut at = start;
        while at < end {
            let len = (end - at).min(BATCH);
            let buf = &mut buf[..len as usize];
            read(buf, at)?;
            let first = at / PAGE;
            let pages = buf.len() / PAGE as usize;
            let skippable = zeroes.skippable(first, buf, &mut below)?;
            // Each run of pages kept is sealed and written at once.
            let mut n = 0;
            while n < pages {
                if skippable[n] {
                    skipped.push(first + n as u64);
                    n += 1;
                    continue;
                }
                let run = n;
                while n < pages && !skippable[n] {
                    n += 1;
                }
                tags.clear();
                let bytes = &mut buf[run * PAGE as usize..n * PAGE as usize];
                for (i, page) in bytes.chunks_mut(PAGE as usize).enumerate() {
                    tags.extend_from_slice(&key.seal(first + (run + i) as u64, bound, page));
                }
                let page = first + run as u64;
                dest.write_all_at(bytes, HEADER + page * PAGE)?;
                dest.write_all_at(&tags, tags_at + page * TAG_BYTES as u64)?;
            }
            at += len;
        }
    }
    Ok(skipped)
}

/// Reads what `file` has at `offset`, past its end reading zeroes.
fn read_or_zero(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        match file.read_at(&mut buf[done..], offset + done as u64)? {
            0 => {
                buf[done..].fill(0);
                break;
            }
            n => done += n,
        }
    }
    Ok(())
}

/// Opens the plain or sealed memory file `index` of a chain, as what it
/// defines and a way to read it.
pub enum LayerFile {
    Plain(File, Layer),
    Sealed(Box<SealedFile>),
}

impl LayerFile {
    pub fn open(path: &Path, index: usize, keys: &Keys) -> io::Result<Self> {
        Self::open_with(path, index, keys, &crate::memfile::Seek)
    }

    pub fn open_with(
        path: &Path,
        index: usize,
        keys: &Keys,
        extents: &dyn crate::memfile::Extents,
    ) -> io::Result<Self> {
        let file = File::open(path)?;
        if Header::read(&file)?.is_some() {
            return SealedFile::open(path, keys).map(|sealed| Self::Sealed(Box::new(sealed)));
        }
        let layer = crate::memfile::open_layer_with(path, &file, index, extents)?;
        Ok(Self::Plain(file, layer))
    }

    pub fn layer(&self) -> &Layer {
        match self {
            Self::Plain(_, layer) => layer,
            Self::Sealed(sealed) => &sealed.layer,
        }
    }

    pub fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        match self {
            Self::Plain(file, _) => file.read_exact_at(buf, offset),
            Self::Sealed(sealed) => sealed.read_at(buf, offset),
        }
    }
}

/// Opens a chain, oldest first, plain layers and sealed alike.
pub fn open_chain(paths: &[std::path::PathBuf], keys: &Keys) -> io::Result<Vec<LayerFile>> {
    paths
        .iter()
        .enumerate()
        .map(|(index, path)| LayerFile::open(path, index, keys))
        .collect()
}

/// Reads guest memory from `offset` as a chain holds it: oldest layer first,
/// each newer one written over it where it defines pages.
pub fn read_merged(layers: &[LayerFile], buf: &mut [u8], offset: u64) -> io::Result<()> {
    buf.fill(0);
    let end = offset + buf.len() as u64;
    for layer in layers {
        for (s, e) in layer.layer().overlapping(offset, end) {
            layer.read_exact_at(&mut buf[(s - offset) as usize..(e - offset) as usize], s)?;
        }
    }
    Ok(())
}

/// Flattens a chain into one sealed file at `out` for `sealer`, never
/// holding the merged memory anywhere but in this process.
pub fn merge(
    paths: &[std::path::PathBuf],
    keys: &Keys,
    out: &Path,
    sealer: &Sealer,
) -> io::Result<()> {
    let layers = open_chain(paths, keys)?;
    let len = layers
        .iter()
        .map(|layer| layer.layer().len)
        .max()
        .unwrap_or(0);
    let mut map = PageMap::new(len.div_ceil(PAGE));
    for layer in &layers {
        for &(start, end) in &layer.layer().defined {
            map.insert_bytes(start, end);
        }
    }
    seal_from(
        &|buf: &mut [u8], offset: u64| read_merged(&layers, buf, offset),
        &map,
        out,
        sealer,
        &Zeroes::All,
    )
}

impl AsRef<Layer> for LayerFile {
    fn as_ref(&self) -> &Layer {
        self.layer()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_common::datakey::{ClusterKey, Kind};

    fn sealer() -> Sealer {
        let key = ClusterKey::from_bytes(&[1; 32])
            .unwrap()
            .derive(Kind::Sandbox, "sbx_1");
        Sealer {
            owner: burrow_common::datakey::owner(Kind::Sandbox, "sbx_1"),
            key,
        }
    }

    fn dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "burrow-sealed-{}-{}",
            std::process::id(),
            rand_suffix()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn rand_suffix() -> u64 {
        use std::hash::{BuildHasher as _, Hasher as _};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u8(0);
        hasher.finish()
    }

    #[test]
    fn a_sealed_file_reads_back_the_pages_it_defines() {
        let dir = dir();
        let plain = dir.join("plain");
        let file = File::create(&plain).unwrap();
        file.set_len(64 * PAGE).unwrap();
        file.write_all_at(&[7; 4096], 3 * PAGE).unwrap();
        file.write_all_at(&[9; 8192], 40 * PAGE).unwrap();
        let mut map = PageMap::new(64);
        map.insert(3);
        map.insert(40);
        map.insert(41);
        let sealer = sealer();
        let out = dir.join("sealed");
        seal(&plain, &map, &out, &sealer, &Zeroes::Kept).unwrap();
        assert_eq!(owner(&out).unwrap().as_deref(), Some("sandbox/sbx_1"));
        assert!(!is_sealed(&plain).unwrap());
        let raw = std::fs::read(&out).unwrap();
        assert!(!raw.windows(64).any(|w| w == [7u8; 64]));

        let keys: Keys = [(sealer.owner.clone(), sealer.key.clone())].into();
        let sealed = SealedFile::open(&out, &keys).unwrap();
        assert_eq!(sealed.len(), 64 * PAGE);
        assert_eq!(
            sealed.layer.defined,
            vec![(3 * PAGE, 4 * PAGE), (40 * PAGE, 42 * PAGE)]
        );
        let mut page = vec![0u8; 4096];
        sealed.read_pages(&mut page, 3 * PAGE).unwrap();
        assert_eq!(page, vec![7u8; 4096]);
        let mut two = vec![1u8; 8192];
        sealed.read_pages(&mut two, 41 * PAGE).unwrap();
        assert_eq!(&two[..4096], &[9u8; 4096][..]);
        assert_eq!(&two[4096..], &[0u8; 4096][..]);
        let mut part = vec![0u8; 10];
        sealed.read_at(&mut part, 40 * PAGE + 5).unwrap();
        assert_eq!(part, vec![9u8; 10]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_page_or_a_missing_key_refuses_to_open() {
        let dir = dir();
        let plain = dir.join("plain");
        let file = File::create(&plain).unwrap();
        file.set_len(8 * PAGE).unwrap();
        file.write_all_at(&[5; 4096], 2 * PAGE).unwrap();
        let mut map = PageMap::new(8);
        map.insert(2);
        let sealer = sealer();
        let out = dir.join("sealed");
        seal(&plain, &map, &out, &sealer, &Zeroes::Kept).unwrap();
        assert!(SealedFile::open(&out, &Keys::new()).is_err());
        let keys: Keys = [(sealer.owner.clone(), sealer.key.clone())].into();
        let tampered = File::options().write(true).open(&out).unwrap();
        tampered
            .write_all_at(&[0xff], HEADER + 2 * PAGE + 9)
            .unwrap();
        let sealed = SealedFile::open(&out, &keys).unwrap();
        let mut page = vec![0u8; 4096];
        assert!(sealed.read_pages(&mut page, 2 * PAGE).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A plain warm base under a sealed diff flattens into one sealed file
    /// holding the diff's pages over the base's.
    #[test]
    fn a_chain_flattens_into_one_sealed_file() {
        let dir = dir();
        let base = dir.join("base");
        let file = File::create(&base).unwrap();
        file.set_len(8 * PAGE).unwrap();
        file.write_all_at(&[1; 4096], 0).unwrap();
        file.write_all_at(&[2; 4096], 5 * PAGE).unwrap();
        let plain_diff = dir.join("diff.plain");
        let file = File::create(&plain_diff).unwrap();
        file.set_len(8 * PAGE).unwrap();
        file.write_all_at(&[3; 4096], 5 * PAGE).unwrap();
        let mut map = PageMap::new(8);
        map.insert(5);
        let sealer = sealer();
        let diff = dir.join("diff");
        seal(&plain_diff, &map, &diff, &sealer, &Zeroes::Kept).unwrap();
        let keys: Keys = [(sealer.owner.clone(), sealer.key.clone())].into();
        let out = dir.join("merged");
        merge(&[base, diff], &keys, &out, &sealer).unwrap();
        let merged = SealedFile::open(&out, &keys).unwrap();
        // A full image keeps no zero pages.
        assert_eq!(merged.layer.defined, vec![(0, PAGE), (5 * PAGE, 6 * PAGE)]);
        let mut page = vec![0u8; 4096];
        merged.read_pages(&mut page, 0).unwrap();
        assert_eq!(page, vec![1u8; 4096]);
        merged.read_pages(&mut page, 5 * PAGE).unwrap();
        assert_eq!(page, vec![3u8; 4096]);
        let unsealed = dir.join("unsealed");
        unseal(&out, &keys, &unsealed).unwrap();
        let back = std::fs::read(&unsealed).unwrap();
        assert_eq!(back.len() as u64, 8 * PAGE);
        assert_eq!(&back[5 * 4096..6 * 4096], &[3u8; 4096][..]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A diff leaves out every page that reads as the chain below it does,
    /// a sealed layer of it as much as a plain one.
    #[test]
    fn a_diff_keeps_only_the_pages_that_changed_from_below() {
        let dir = dir();
        let base = dir.join("base");
        let file = File::create(&base).unwrap();
        file.set_len(8 * PAGE).unwrap();
        file.write_all_at(&[1; 4096], 0).unwrap();
        file.write_all_at(&[2; 4096], 5 * PAGE).unwrap();
        let sealer = sealer();
        let keys: Keys = [(sealer.owner.clone(), sealer.key.clone())].into();
        let diff = |name: &str, pages: &[(u64, u8)], below: &[std::path::PathBuf]| {
            let plain = dir.join(format!("{name}.plain"));
            let file = File::create(&plain).unwrap();
            file.set_len(8 * PAGE).unwrap();
            let mut map = PageMap::new(8);
            for &(page, byte) in pages {
                file.write_all_at(&[byte; 4096], page * PAGE).unwrap();
                map.insert(page);
            }
            let layers = open_chain(below, &keys).unwrap();
            let out = dir.join(name);
            seal(&plain, &map, &out, &sealer, &Zeroes::Below(&layers)).unwrap();
            SealedFile::open(&out, &keys).unwrap()
        };
        let first = diff(
            "first",
            &[(0, 1), (5, 4), (6, 0)],
            std::slice::from_ref(&base),
        );
        assert_eq!(first.layer.defined, vec![(5 * PAGE, 6 * PAGE)]);
        let second = diff("second", &[(0, 7), (5, 4)], &[base, dir.join("first")]);
        assert_eq!(second.layer.defined, vec![(0, PAGE)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn work_is_split_in_page_aligned_runs_covering_every_range() {
        let ranges = vec![(0, 10 * PAGE), (20 * PAGE, 23 * PAGE)];
        let runs = split(&ranges, 4);
        let covered: u64 = runs.iter().flatten().map(|(s, e)| e - s).sum();
        assert_eq!(covered, 13 * PAGE);
        assert!(
            runs.iter()
                .flatten()
                .all(|(s, e)| s % PAGE == 0 && e % PAGE == 0)
        );
        assert!(runs.len() <= 5);
    }
}
