//! Keys for the guest data Burrow keeps at rest.
//!
//! The orchestrator holds one cluster key. Every sandbox, snapshot and volume
//! has a data key derived from it by HKDF-SHA256 over what it is and its id,
//! so a key needs nothing stored beside it and is the same on every replica
//! and every node that asks. Nodes are handed data keys over the node channel
//! as they need them and never write one to disk.
//!
//! Everything sealed under a data key uses a subkey of it for one purpose:
//! objects and chunks in the object store, the ids chunks are stored under,
//! and each memory file a suspend writes, which gets a key of its own from a
//! random salt in its header.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, Tag, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{hkdf, hmac};

pub const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
/// What a sealed object starts with.
const SEALED_MAGIC: &[u8; 4] = b"BSE1";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Key(String),
    #[error("no entropy")]
    Entropy,
    #[error("{0} does not open with its key: it was tampered with, or sealed under another")]
    Open(String),
}

/// What a data key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Sandbox,
    Snapshot,
    Volume,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Snapshot => "snapshot",
            Self::Volume => "volume",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "sandbox" => Some(Self::Sandbox),
            "snapshot" => Some(Self::Snapshot),
            "volume" => Some(Self::Volume),
            _ => None,
        }
    }
}

/// Data keys by owner, as [`owner`] names them.
pub type Keys = std::collections::HashMap<String, DataKey>;

/// Names a data key: `<kind>/<id>`, as memory files record their owner.
pub fn owner(kind: Kind, id: &str) -> String {
    format!("{}/{id}", kind.as_str())
}

/// The key every data key is derived from.
pub struct ClusterKey {
    prk: hkdf::Prk,
}

impl ClusterKey {
    /// Opens the key at `path`, creating a fresh one when there is none.
    pub fn open(path: &std::path::Path) -> Result<Self, Error> {
        let io_err = |err: std::io::Error| Error::Key(format!("{}: {err}", path.display()));
        let raw = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut bytes = vec![0u8; KEY_BYTES];
                SystemRandom::new()
                    .fill(&mut bytes)
                    .map_err(|_| Error::Entropy)?;
                match crate::vault::write_private(path, &bytes) {
                    Ok(()) => {
                        tracing::info!(path = %path.display(), "generated a cluster data key");
                        bytes
                    }
                    // Another replica made it first.
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        std::fs::read(path).map_err(io_err)?
                    }
                    Err(err) => return Err(io_err(err)),
                }
            }
            Err(err) => return Err(io_err(err)),
        };
        Self::from_bytes(&raw)
            .ok_or_else(|| Error::Key(format!("{} is not a {KEY_BYTES}-byte key", path.display())))
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        (raw.len() == KEY_BYTES).then(|| Self {
            prk: hkdf::Salt::new(hkdf::HKDF_SHA256, b"burrow data keys v1").extract(raw),
        })
    }

    /// A fresh key that is never written down, gone with the process.
    pub fn ephemeral() -> Result<Self, Error> {
        let raw: [u8; KEY_BYTES] = ring::rand::generate(&SystemRandom::new())
            .map_err(|_| Error::Entropy)?
            .expose();
        Ok(Self::from_bytes(&raw).expect("a 32-byte key"))
    }

    pub fn derive(&self, kind: Kind, id: &str) -> DataKey {
        self.expand(kind.as_str(), id)
    }

    /// The key a node's call key is sealed under in the store. Never handed
    /// to a node.
    pub fn node_key(&self, node_id: &str) -> DataKey {
        self.expand("node", node_id)
    }

    fn expand(&self, kind: &str, id: &str) -> DataKey {
        let info = [kind.as_bytes(), b"\0", id.as_bytes()];
        let mut out = [0u8; KEY_BYTES];
        self.prk
            .expand(&info, Len)
            .and_then(|okm| okm.fill(&mut out))
            .expect("HKDF yields 32 bytes");
        DataKey(out)
    }
}

struct Len;

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        KEY_BYTES
    }
}

/// One sandbox's, snapshot's or volume's key.
#[derive(Clone, PartialEq, Eq)]
pub struct DataKey([u8; KEY_BYTES]);

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey(..)")
    }
}

impl Drop for DataKey {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: a byte of this key, written in place.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

impl DataKey {
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        <[u8; KEY_BYTES]>::try_from(raw).ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn subkey(&self, purpose: &[u8], salt: &[u8]) -> [u8; KEY_BYTES] {
        let mut out = [0u8; KEY_BYTES];
        hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
            .extract(&self.0)
            .expand(&[purpose], Len)
            .and_then(|okm| okm.fill(&mut out))
            .expect("HKDF yields 32 bytes");
        out
    }

    fn aead(&self, purpose: &[u8], salt: &[u8]) -> LessSafeKey {
        let raw = self.subkey(purpose, salt);
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &raw).expect("a 32-byte AES key"))
    }

    /// The id a chunk of `plain` is stored under: keyed, so equal chunks
    /// under different keys have unrelated ids, and the store learns nothing
    /// about which sandboxes hold the same bytes.
    pub fn chunk_id(&self, plain: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.subkey(b"chunk id", b""));
        hex::encode(hmac::sign(&key, plain))
    }

    /// A MAC over `data`, for what is stored in the clear but must not be
    /// changed: a chunk index.
    pub fn mac(&self, context: &[u8], data: &[u8]) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.subkey(b"mac", b""));
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&(context.len() as u64).to_le_bytes());
        ctx.update(context);
        ctx.update(data);
        ctx.sign()
            .as_ref()
            .try_into()
            .expect("HMAC-SHA256 is 32 bytes")
    }

    pub fn verify_mac(&self, context: &[u8], data: &[u8], mac: &[u8]) -> bool {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.subkey(b"mac", b""));
        let mut message = (context.len() as u64).to_le_bytes().to_vec();
        message.extend_from_slice(context);
        message.extend_from_slice(data);
        hmac::verify(&key, &message, mac).is_ok()
    }

    /// Seals `plain` as one object, bound to `aad`: what it is and where it
    /// is kept, so it opens nowhere else.
    pub fn seal(&self, aad: &[u8], mut plain: Vec<u8>) -> Result<Vec<u8>, Error> {
        let mut nonce = [0u8; NONCE_BYTES];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Entropy)?;
        self.aead(b"object", b"")
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut plain,
            )
            .map_err(|_| Error::Entropy)?;
        let mut out = Vec::with_capacity(SEALED_MAGIC.len() + NONCE_BYTES + plain.len());
        out.extend_from_slice(SEALED_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend(plain);
        Ok(out)
    }

    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let refused = || Error::Open(String::from_utf8_lossy(aad).into_owned());
        let body = sealed.strip_prefix(SEALED_MAGIC).ok_or_else(refused)?;
        if body.len() < NONCE_BYTES + TAG_BYTES {
            return Err(refused());
        }
        let (nonce, body) = body.split_at(NONCE_BYTES);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| refused())?;
        let mut buf = body.to_vec();
        let len = self
            .aead(b"object", b"")
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| refused())?
            .len();
        buf.truncate(len);
        Ok(buf)
    }

    /// The key of one memory file, from the random salt in its header.
    pub fn file_key(&self, salt: &[u8]) -> PageKey {
        PageKey(self.aead(b"memory file", salt))
    }
}

/// Whether `bytes` is an object [`DataKey::seal`] made.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(SEALED_MAGIC)
}

/// A fresh salt for a memory file.
pub fn salt() -> Result<[u8; 32], Error> {
    ring::rand::generate(&SystemRandom::new())
        .map(|salt| salt.expose())
        .map_err(|_| Error::Entropy)
}

/// Seals the pages of one memory file, each with its index as the nonce:
/// the file's key is its own, so no index repeats under it, and a page moved
/// to another index fails to open.
pub struct PageKey(LessSafeKey);

impl PageKey {
    fn nonce(index: u64) -> Nonce {
        let mut nonce = [0u8; NONCE_BYTES];
        nonce[4..].copy_from_slice(&index.to_le_bytes());
        Nonce::assume_unique_for_key(nonce)
    }

    pub fn seal(&self, index: u64, aad: &[u8], buf: &mut [u8]) -> [u8; TAG_BYTES] {
        let tag = self
            .0
            .seal_in_place_separate_tag(Self::nonce(index), Aad::from(aad), buf)
            .expect("AES-GCM seals any page");
        tag.as_ref().try_into().expect("a 16-byte tag")
    }

    pub fn open(&self, index: u64, aad: &[u8], buf: &mut [u8], tag: &[u8]) -> bool {
        let Ok(tag) = <[u8; TAG_BYTES]>::try_from(tag) else {
            return false;
        };
        self.0
            .open_in_place_separate_tag(
                Self::nonce(index),
                Aad::from(aad),
                Tag::from(tag),
                buf,
                0..,
            )
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cluster() -> ClusterKey {
        ClusterKey::from_bytes(&[7; KEY_BYTES]).unwrap()
    }

    #[test]
    fn a_data_key_is_the_same_wherever_it_is_derived_and_unique_to_its_owner() {
        let (a, b) = (cluster(), cluster());
        assert_eq!(
            a.derive(Kind::Sandbox, "sbx_1"),
            b.derive(Kind::Sandbox, "sbx_1")
        );
        assert_ne!(
            a.derive(Kind::Sandbox, "sbx_1"),
            a.derive(Kind::Snapshot, "sbx_1")
        );
        assert_ne!(
            a.derive(Kind::Sandbox, "sbx_1"),
            a.derive(Kind::Sandbox, "sbx_2")
        );
        let other = ClusterKey::from_bytes(&[8; KEY_BYTES]).unwrap();
        assert_ne!(
            a.derive(Kind::Sandbox, "sbx_1"),
            other.derive(Kind::Sandbox, "sbx_1")
        );
    }

    #[test]
    fn equal_chunks_under_different_keys_have_unrelated_ids() {
        let key = cluster();
        let (a, b) = (
            key.derive(Kind::Sandbox, "sbx_1"),
            key.derive(Kind::Sandbox, "sbx_2"),
        );
        assert_eq!(a.chunk_id(b"page"), a.chunk_id(b"page"));
        assert_ne!(a.chunk_id(b"page"), b.chunk_id(b"page"));
        assert_eq!(a.chunk_id(b"page").len(), 64);
    }

    #[test]
    fn a_sealed_object_opens_only_where_it_was_sealed_for() {
        let key = cluster().derive(Kind::Sandbox, "sbx_1");
        let sealed = key.seal(b"chunks/aa", b"guest data".to_vec()).unwrap();
        assert!(is_sealed(&sealed));
        assert_eq!(key.open(b"chunks/aa", &sealed).unwrap(), b"guest data");
        assert!(key.open(b"chunks/bb", &sealed).is_err());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(key.open(b"chunks/aa", &tampered).is_err());
        let other = cluster().derive(Kind::Sandbox, "sbx_2");
        assert!(other.open(b"chunks/aa", &sealed).is_err());
    }

    #[test]
    fn a_page_opens_only_at_its_own_index() {
        let key = cluster().derive(Kind::Sandbox, "sbx_1");
        let salt = salt().unwrap();
        let file = key.file_key(&salt);
        let mut page = vec![3u8; 4096];
        let tag = file.seal(5, b"header", &mut page);
        assert_ne!(page, vec![3u8; 4096]);
        let mut moved = page.clone();
        assert!(!file.open(6, b"header", &mut moved, &tag));
        assert!(file.open(5, b"header", &mut page, &tag));
        assert_eq!(page, vec![3u8; 4096]);
        let other = key.file_key(&super::salt().unwrap());
        let mut sealed = vec![3u8; 4096];
        let tag = file.seal(1, b"header", &mut sealed);
        assert!(!other.open(1, b"header", &mut sealed, &tag));
    }

    #[test]
    fn macs_catch_a_changed_index() {
        let key = cluster().derive(Kind::Volume, "vol_1");
        let mac = key.mac(b"volumes/vol_1/disk.caibx", b"index");
        assert!(key.verify_mac(b"volumes/vol_1/disk.caibx", b"index", &mac));
        assert!(!key.verify_mac(b"volumes/vol_1/disk.caibx", b"indey", &mac));
        assert!(!key.verify_mac(b"volumes/vol_2/disk.caibx", b"index", &mac));
    }
}
