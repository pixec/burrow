//! What this node presents to the orchestrator's node registry: its own
//! credential once it has one, the join token until then.
//!
//! The credential is issued at registration and kept in `node.credential`
//! under the data directory, readable by root alone, so a restart presents
//! it again rather than joining anew. Orchestrator calls to this node are
//! signed with a key derived from it, so a node with none accepts none.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

const FILE: &str = "node.credential";

/// How long the credential before a rotation still verifies calls: the
/// orchestrator signs with the old key until the node first presents the new
/// credential, and every replica has reread the keys well within this.
const PREVIOUS_GRACE: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// The id the orchestrator assigned this node, from the credential it kept.
pub fn stored_node_id(data_dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(data_dir.join(FILE)).ok()?;
    burrow_common::nodecred::parse(text.trim()).map(|credential| credential.node_id.to_string())
}

pub struct Credentials {
    join: Option<String>,
    path: PathBuf,
    own: RwLock<Option<String>>,
    previous: RwLock<Option<(String, std::time::Instant)>>,
}

impl Credentials {
    /// Reads the credential kept under `data_dir`, dropping one issued to
    /// another node than `node_id` names.
    pub fn load(data_dir: &Path, join: Option<String>, node_id: &str) -> Arc<Self> {
        let path = data_dir.join(FILE);
        let own = std::fs::read_to_string(&path)
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| match burrow_common::nodecred::parse(text) {
                Some(credential) if node_id.is_empty() || credential.node_id == node_id => true,
                Some(credential) => {
                    tracing::warn!(
                        held = credential.node_id,
                        node_id,
                        "the kept credential is another node's; joining with the join token"
                    );
                    false
                }
                None => false,
            });
        Arc::new(Self {
            join,
            path,
            own: RwLock::new(own),
            previous: RwLock::new(None),
        })
    }

    /// What goes in the `authorization` header.
    pub fn bearer(&self) -> Option<String> {
        self.own
            .read()
            .unwrap()
            .clone()
            .or_else(|| self.join.clone())
    }

    pub fn is_own(&self) -> bool {
        self.own.read().unwrap().is_some()
    }

    /// The node the kept credential names.
    pub fn node_id(&self) -> Option<String> {
        let own = self.own.read().unwrap();
        own.as_deref()
            .and_then(burrow_common::nodecred::parse)
            .map(|credential| credential.node_id.to_string())
    }

    /// The keys an orchestrator call to this node may be signed with: the
    /// current credential's, and for [`PREVIOUS_GRACE`] after a rotation
    /// the one before it.
    pub fn call_keys(&self) -> Vec<burrow_common::nodecall::Key> {
        let previous = self
            .previous
            .read()
            .unwrap()
            .as_ref()
            .filter(|(_, at)| at.elapsed() < PREVIOUS_GRACE)
            .map(|(credential, _)| credential.clone());
        self.own
            .read()
            .unwrap()
            .iter()
            .cloned()
            .chain(previous)
            .filter_map(|credential| {
                burrow_common::nodecred::parse(&credential).map(|parsed| {
                    burrow_common::nodecall::Key::new(&burrow_common::nodecred::call_key(
                        parsed.secret,
                    ))
                })
            })
            .collect()
    }

    /// Keeps `credential` and presents it from now on. It is written before
    /// it is used: the orchestrator retires the one before it on first use.
    pub async fn replace(&self, credential: &str) {
        if credential.is_empty() || self.own.read().unwrap().as_deref() == Some(credential) {
            return;
        }
        match write_private(&self.path, credential).await {
            Ok(()) => {
                let before = self.own.write().unwrap().replace(credential.to_string());
                *self.previous.write().unwrap() =
                    before.map(|before| (before, std::time::Instant::now()));
            }
            Err(err) => tracing::warn!(
                path = %self.path.display(),
                %err,
                "could not keep the node credential; presenting the current one"
            ),
        }
    }

    /// Drops a credential the orchestrator no longer accepts.
    pub async fn forget(&self) {
        *self.own.write().unwrap() = None;
        *self.previous.write().unwrap() = None;
        let _ = tokio::fs::remove_file(&self.path).await;
    }
}

async fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let temp = path.with_extension("tmp");
    let _ = tokio::fs::remove_file(&temp).await;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    crate::fsync::replace(path, &temp, text.as_bytes().to_vec()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Calls verify only under keys from this node's own credentials: none
    /// before it has one, and the one before a rotation alongside the new.
    #[tokio::test]
    async fn calls_verify_under_the_nodes_own_credentials_only() {
        use burrow_common::{nodecall, nodecred};
        let dir = tempfile::tempdir().unwrap();
        let held = Credentials::load(dir.path(), Some("join".into()), "");
        assert!(held.call_keys().is_empty());
        let signed = |secret: &str| {
            nodecall::mint(
                &nodecall::Key::new(&nodecred::call_key(secret)),
                "node_a",
                burrow_common::unix_now_ms(),
            )
        };
        let accepts = |token: &str| {
            nodecall::verify(
                &held.call_keys(),
                "node_a",
                token,
                burrow_common::unix_now_ms(),
            )
            .is_ok()
        };
        held.replace("bn1.node_a.one").await;
        assert!(accepts(&signed("one")));
        assert!(!accepts(&signed("join")));
        held.replace("bn1.node_a.two").await;
        assert!(accepts(&signed("two")) && accepts(&signed("one")));
        held.forget().await;
        assert!(!accepts(&signed("two")));
    }

    #[tokio::test]
    async fn a_credential_is_kept_private_and_presented_over_the_join_token() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let fresh = Credentials::load(dir.path(), Some("join".into()), "");
        assert_eq!(fresh.bearer().as_deref(), Some("join"));
        fresh.replace("bn1.node_a.secret").await;
        assert_eq!(fresh.bearer().as_deref(), Some("bn1.node_a.secret"));
        let mode = std::fs::metadata(dir.path().join(FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let restarted = Credentials::load(dir.path(), Some("join".into()), "");
        assert_eq!(restarted.node_id().as_deref(), Some("node_a"));
        let renamed = Credentials::load(dir.path(), Some("join".into()), "node_b");
        assert_eq!(renamed.bearer().as_deref(), Some("join"));
        restarted.forget().await;
        assert!(!dir.path().join(FILE).exists());
        assert_eq!(restarted.bearer().as_deref(), Some("join"));
    }
}
