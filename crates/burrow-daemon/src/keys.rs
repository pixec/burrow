//! The data keys this node seals guest data with, fetched from the
//! orchestrator as they are needed and kept in memory only.
//!
//! A running sandbox's key is held while it runs, so a suspend can seal its
//! memory whether or not the orchestrator answers then, and dropped once the
//! sandbox is suspended or gone: a suspended sandbox's memory opens again
//! only once the orchestrator hands the key back. Every other key, a
//! snapshot's, a volume's or a fork source's, is dropped a few minutes after
//! its last use.
//!
//! A build sandbox has no placement for the orchestrator to hand its key
//! for, and its memory is of use to nobody once the build ends, so its key
//! is derived from one this process makes at start and never stores.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use burrow_common::datakey::Keys;
use burrow_common::datakey::{DataKey, Kind};
use tonic::Status;

type Client = burrow_proto::node::v1::node_registry_client::NodeRegistryClient<
    tonic::service::interceptor::InterceptedService<
        tonic::transport::Channel,
        crate::serve::OrchestratorAuth,
    >,
>;

static INSTALLED: std::sync::OnceLock<std::sync::Arc<DataKeys>> = std::sync::OnceLock::new();

/// Makes `keys` the ones [`installed`] returns, the first time it is called.
pub fn install(keys: &std::sync::Arc<DataKeys>) {
    let _ = INSTALLED.set(std::sync::Arc::clone(keys));
}

/// This node's data keys, for what has no [`crate::sandbox::NodeConfig`] at
/// hand.
pub fn installed() -> std::sync::Arc<DataKeys> {
    #[cfg(test)]
    install(&DataKeys::for_tests());
    std::sync::Arc::clone(INSTALLED.get().expect("data keys are installed at startup"))
}

/// How long a key nothing holds is kept after its last use.
const IDLE: Duration = Duration::from_secs(300);

enum Source {
    Orchestrator {
        endpoint: String,
        credentials: std::sync::Arc<crate::credential::Credentials>,
        node_id: Mutex<String>,
        /// Kept across fetches, so a create does not wait on a fresh
        /// connection.
        client: tokio::sync::Mutex<Option<Client>>,
    },
    #[cfg(test)]
    Local(burrow_common::datakey::ClusterKey),
}

struct Cached {
    key: DataKey,
    used: Instant,
    is_held: bool,
}

pub struct DataKeys {
    source: Source,
    cache: Mutex<HashMap<(Kind, String), Cached>>,
    builds: burrow_common::datakey::ClusterKey,
    /// What [`DataKeys::volume_pins`] answers in tests.
    #[cfg(test)]
    pub test_pins: Mutex<HashMap<String, std::collections::HashSet<u64>>>,
}

fn is_build(kind: Kind, id: &str) -> bool {
    kind == Kind::Sandbox && id.starts_with(crate::template::BUILD_SANDBOX_PREFIX)
}

impl DataKeys {
    pub fn from_orchestrator(
        endpoint: &str,
        credentials: std::sync::Arc<crate::credential::Credentials>,
        node_id: &str,
    ) -> Result<Self, burrow_common::datakey::Error> {
        Ok(Self {
            source: Source::Orchestrator {
                endpoint: endpoint.to_string(),
                credentials,
                node_id: Mutex::new(node_id.to_string()),
                client: tokio::sync::Mutex::new(None),
            },
            cache: Mutex::default(),
            builds: burrow_common::datakey::ClusterKey::ephemeral()?,
            #[cfg(test)]
            test_pins: Mutex::default(),
        })
    }

    #[cfg(test)]
    pub fn for_tests() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            source: Source::Local(
                burrow_common::datakey::ClusterKey::from_bytes(&[42; 32]).expect("a 32-byte key"),
            ),
            cache: Mutex::default(),
            builds: burrow_common::datakey::ClusterKey::ephemeral().expect("entropy"),
            test_pins: Mutex::default(),
        })
    }

    /// Readies `spec` to run sandbox `id`: what its snapshots seal their
    /// memory for, with its key held until the sandbox stops running, and
    /// the keys of whoever sealed the memory it restores from.
    pub async fn prepare(
        &self,
        id: &str,
        spec: &mut burrow_vmm::MachineSpec,
    ) -> Result<(), Status> {
        if spec.layout().memory.is_none() {
            return Ok(());
        }
        let key = self.hold(Kind::Sandbox, id).await?;
        spec.seal = Some(burrow_vmm::sealed::Sealer {
            owner: burrow_common::datakey::owner(Kind::Sandbox, id),
            key,
        });
        self.open_chain(spec).await
    }

    /// Gives `spec` the keys of the owners of the sealed memory files it
    /// restores from.
    pub async fn open_chain(&self, spec: &mut burrow_vmm::MachineSpec) -> Result<(), Status> {
        let names: Vec<String> = match spec.restore.memory.chain.is_empty() {
            true => spec.layout().memory.map(String::from).into_iter().collect(),
            false => spec.restore.memory.chain.clone(),
        };
        let paths: Vec<std::path::PathBuf> =
            names.iter().map(|name| spec.workdir.join(name)).collect();
        spec.restore.memory.keys = self.for_files(&paths).await?;
        Ok(())
    }

    /// The keys of the owners of whichever of `paths` are sealed.
    pub async fn for_files(&self, paths: &[std::path::PathBuf]) -> Result<Keys, Status> {
        let owners: Vec<String> = paths
            .iter()
            .filter_map(|path| burrow_vmm::sealed::owner(path).ok().flatten())
            .collect();
        match owners.is_empty() {
            true => Ok(Keys::new()),
            false => self.for_owners(owners).await,
        }
    }

    /// The id the orchestrator assigned this node, once it has registered.
    pub fn set_node_id(&self, id: &str) {
        match &self.source {
            Source::Orchestrator { node_id, .. } => *node_id.lock().unwrap() = id.to_string(),
            #[cfg(test)]
            Source::Local(_) => {}
        }
    }

    /// `kind` `id`'s key.
    pub async fn get(&self, kind: Kind, id: &str) -> Result<DataKey, Status> {
        Ok(self
            .get_many(&[(kind, id.to_string())])
            .await?
            .pop()
            .expect("one key per ref"))
    }

    /// `kind` `id`'s key, kept until [`Self::forget`]: a running sandbox's.
    pub async fn hold(&self, kind: Kind, id: &str) -> Result<DataKey, Status> {
        let key = self.get(kind, id).await?;
        self.cache.lock().unwrap().insert(
            (kind, id.to_string()),
            Cached {
                key: key.clone(),
                used: Instant::now(),
                is_held: true,
            },
        );
        Ok(key)
    }

    /// Drops `kind` `id`'s key from memory.
    pub fn forget(&self, kind: Kind, id: &str) {
        self.cache.lock().unwrap().remove(&(kind, id.to_string()));
    }

    pub async fn get_many(&self, refs: &[(Kind, String)]) -> Result<Vec<DataKey>, Status> {
        let now = Instant::now();
        let missing: Vec<(Kind, String)> = {
            let mut cache = self.cache.lock().unwrap();
            cache.retain(|_, cached| cached.is_held || now - cached.used < IDLE);
            refs.iter()
                .filter(|r| !cache.contains_key(*r))
                .cloned()
                .collect()
        };
        let mut fetched: HashMap<(Kind, String), DataKey> = HashMap::new();
        if !missing.is_empty() {
            let keys = self.fetch(&missing).await?;
            let mut cache = self.cache.lock().unwrap();
            for (r, key) in missing.into_iter().zip(keys) {
                // A sandbox's is kept only while it is held, as it runs.
                if r.0 != Kind::Sandbox {
                    cache.entry(r.clone()).or_insert(Cached {
                        key: key.clone(),
                        used: now,
                        is_held: false,
                    });
                }
                fetched.insert(r, key);
            }
        }
        let mut cache = self.cache.lock().unwrap();
        refs.iter()
            .map(|r| match cache.get_mut(r) {
                Some(cached) => {
                    cached.used = now;
                    Ok(cached.key.clone())
                }
                None => fetched
                    .get(r)
                    .cloned()
                    .ok_or_else(|| Status::internal("a data key was neither kept nor fetched")),
            })
            .collect()
    }

    /// The keys of the owners named, as memory files record them.
    pub async fn for_owners(
        &self,
        owners: impl IntoIterator<Item = String>,
    ) -> Result<Keys, Status> {
        let mut named = Vec::new();
        let mut refs = Vec::new();
        for owner in owners {
            if named.contains(&owner) {
                continue;
            }
            let (kind, id) = owner
                .split_once('/')
                .and_then(|(kind, id)| Some((Kind::parse(kind)?, id.to_string())))
                .ok_or_else(|| Status::data_loss(format!("{owner:?} names no data key")))?;
            named.push(owner);
            refs.push((kind, id));
        }
        let keys = self.get_many(&refs).await?;
        Ok(named.into_iter().zip(keys).collect())
    }

    /// The orchestrator client kept across calls, and this node's id.
    pub(crate) async fn client(&self) -> Result<(Client, String), Status> {
        let (endpoint, credentials, node_id, kept) = match &self.source {
            Source::Orchestrator {
                endpoint,
                credentials,
                node_id,
                client,
            } => (endpoint, credentials, node_id, client),
            #[cfg(test)]
            Source::Local(_) => return Err(Status::internal("this node has no orchestrator")),
        };
        let client = {
            let mut kept = kept.lock().await;
            match kept.as_ref() {
                Some(client) => client.clone(),
                None => {
                    let client = crate::serve::connect_orchestrator(
                        endpoint,
                        std::sync::Arc::clone(credentials),
                    )
                    .await
                    .map_err(|err| {
                        Status::unavailable(format!("cannot reach the orchestrator: {err}"))
                    })?;
                    *kept = Some(client.clone());
                    client
                }
            }
        };
        Ok((client, node_id.lock().unwrap().clone()))
    }

    /// Drops the kept client after a call through it failed.
    pub(crate) fn drop_client(&self) {
        if let Source::Orchestrator { client: kept, .. } = &self.source
            && let Ok(mut kept) = kept.try_lock()
        {
            *kept = None;
        }
    }

    /// Signed reads of `keys` of `kind` `id`'s stored state from the node
    /// holding it or, when `claimant` names one, from a node it was handed
    /// to for an adopt.
    pub async fn grant_reads(
        &self,
        kind: Kind,
        id: &str,
        keys: &[String],
        indexes: &[String],
        claimant: &str,
    ) -> Result<crate::objstore::Grant, Status> {
        #[cfg(test)]
        if let Source::Local(_) = &self.source {
            return Ok(crate::objstore::Grant {
                is_own: true,
                ..Default::default()
            });
        }
        use burrow_proto::node::v1 as nodepb;
        let (mut client, node_id) = self.client().await?;
        let response = client
            .grant_reads(nodepb::GrantReadsRequest {
                node_id: node_id.clone(),
                object: Some(nodepb::DataKeyRef {
                    kind: kind.as_str().to_string(),
                    id: id.to_string(),
                }),
                keys: keys.to_vec(),
                claimant: claimant.to_string(),
                indexes: indexes.to_vec(),
            })
            .await
            .map_err(|err| {
                self.drop_client();
                Status::new(
                    match err.code() {
                        tonic::Code::PermissionDenied => tonic::Code::PermissionDenied,
                        _ => tonic::Code::Unavailable,
                    },
                    format!(
                        "the orchestrator signed no reads of {} {id}: {}",
                        kind.as_str(),
                        err.message()
                    ),
                )
            })?
            .into_inner();
        let is_own = response.owner_node_id == node_id;
        if !is_own && response.urls.len() != keys.len() {
            return Err(Status::internal(
                "the orchestrator signed other reads than were asked for",
            ));
        }
        Ok(crate::objstore::Grant {
            is_own,
            owner: response.owner_node_id,
            claimants: response.claimant_node_ids,
            urls: response.urls,
            expires_at_ms: response.expires_at_unix_ms,
        })
    }

    /// The generations of `names`, volumes this node holds, that sandboxes
    /// elsewhere read from copies, by volume.
    pub async fn volume_pins(
        &self,
        names: &[String],
    ) -> Result<HashMap<String, std::collections::HashSet<u64>>, Status> {
        #[cfg(test)]
        if let Source::Local(_) = &self.source {
            return Ok(self.test_pins.lock().unwrap().clone());
        }
        use burrow_proto::node::v1 as nodepb;
        let (mut client, node_id) = self.client().await?;
        let response = client
            .volume_pins(nodepb::VolumePinsRequest {
                node_id,
                names: names.to_vec(),
            })
            .await
            .map_err(|err| {
                self.drop_client();
                Status::unavailable(format!(
                    "the orchestrator did not say which volume generations are read: {}",
                    err.message()
                ))
            })?
            .into_inner();
        Ok(response
            .pins
            .into_iter()
            .map(|pin| (pin.name, pin.generations.into_iter().collect()))
            .collect())
    }

    /// Tells the orchestrator this node's prefix holds `kind` `id`'s latest
    /// stored state, with what a snapshot or volume is as uploaded.
    pub async fn record_stored(
        &self,
        kind: Kind,
        id: &str,
        snapshot: Option<burrow_proto::common::v1::Snapshot>,
        volume: Option<burrow_proto::common::v1::Volume>,
    ) -> Result<(), Status> {
        #[cfg(test)]
        if let Source::Local(_) = &self.source {
            return Ok(());
        }
        use burrow_proto::node::v1 as nodepb;
        let (mut client, node_id) = self.client().await?;
        client
            .record_stored(nodepb::RecordStoredRequest {
                node_id,
                object: Some(nodepb::DataKeyRef {
                    kind: kind.as_str().to_string(),
                    id: id.to_string(),
                }),
                snapshot,
                volume,
            })
            .await
            .map_err(|err| {
                self.drop_client();
                Status::unavailable(format!(
                    "the orchestrator did not record where {} {id} is stored: {}",
                    kind.as_str(),
                    err.message()
                ))
            })?;
        Ok(())
    }

    async fn fetch(&self, refs: &[(Kind, String)]) -> Result<Vec<DataKey>, Status> {
        let remote: Vec<(Kind, String)> = refs
            .iter()
            .filter(|(kind, id)| !is_build(*kind, id))
            .cloned()
            .collect();
        let mut fetched = match remote.is_empty() {
            true => Vec::new(),
            false => self.fetch_remote(&remote).await?,
        }
        .into_iter();
        Ok(refs
            .iter()
            .map(|(kind, id)| match is_build(*kind, id) {
                true => self.builds.derive(*kind, id),
                false => fetched.next().expect("one key per ref"),
            })
            .collect())
    }

    async fn fetch_remote(&self, refs: &[(Kind, String)]) -> Result<Vec<DataKey>, Status> {
        match &self.source {
            #[cfg(test)]
            Source::Local(cluster) => Ok(refs
                .iter()
                .map(|(kind, id)| cluster.derive(*kind, id))
                .collect()),
            Source::Orchestrator { .. } => {
                use burrow_proto::node::v1 as nodepb;
                let (mut client, node_id) = self.client().await?;
                let response = client
                    .data_keys(nodepb::DataKeysRequest {
                        node_id,
                        refs: refs
                            .iter()
                            .map(|(kind, id)| nodepb::DataKeyRef {
                                kind: kind.as_str().to_string(),
                                id: id.clone(),
                            })
                            .collect(),
                    })
                    .await
                    .map_err(|err| {
                        self.drop_client();
                        let code = match err.code() {
                            tonic::Code::PermissionDenied => tonic::Code::PermissionDenied,
                            _ => tonic::Code::Unavailable,
                        };
                        Status::new(
                            code,
                            format!(
                                "the orchestrator handed out no data keys: {}",
                                err.message()
                            ),
                        )
                    })?
                    .into_inner();
                if response.keys.len() != refs.len() {
                    return Err(Status::internal(
                        "the orchestrator answered for other data keys than asked",
                    ));
                }
                response
                    .keys
                    .into_iter()
                    .zip(refs)
                    .map(|(key, (kind, id))| {
                        let matches = key
                            .r#ref
                            .as_ref()
                            .is_some_and(|r| r.kind == kind.as_str() && r.id == *id);
                        match (matches, DataKey::from_bytes(&key.key)) {
                            (true, Some(key)) => Ok(key),
                            _ => Err(Status::internal(format!(
                                "the orchestrator sent no usable key for {} {id}",
                                kind.as_str()
                            ))),
                        }
                    })
                    .collect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_held_key_stays_until_forgotten() {
        let keys = DataKeys::for_tests();
        let held = keys.hold(Kind::Sandbox, "sbx_1").await.unwrap();
        assert_eq!(keys.get(Kind::Sandbox, "sbx_1").await.unwrap(), held);
        assert!(keys.cache.lock().unwrap()[&(Kind::Sandbox, "sbx_1".into())].is_held);
        keys.forget(Kind::Sandbox, "sbx_1");
        assert!(keys.cache.lock().unwrap().is_empty());
    }

    /// A build sandbox's key never comes from the orchestrator, and stays
    /// the same for as long as the process runs.
    #[tokio::test]
    async fn a_build_sandbox_key_is_made_here() {
        let keys = DataKeys::for_tests();
        let other = DataKeys::for_tests();
        let id = format!("{}sbx_1", crate::template::BUILD_SANDBOX_PREFIX);
        let held = keys.hold(Kind::Sandbox, &id).await.unwrap();
        keys.forget(Kind::Sandbox, &id);
        let mixed = keys
            .get_many(&[(Kind::Sandbox, "sbx_1".into()), (Kind::Sandbox, id.clone())])
            .await
            .unwrap();
        assert!(mixed[1] == held);
        assert!(mixed[0] == other.get(Kind::Sandbox, "sbx_1").await.unwrap());
        assert!(other.get(Kind::Sandbox, &id).await.unwrap() != held);
        assert!(mixed[0] != held);
    }

    #[tokio::test]
    async fn owners_resolve_to_their_keys() {
        let keys = DataKeys::for_tests();
        let resolved = keys
            .for_owners(["sandbox/sbx_1".to_string(), "snapshot/snp_1".to_string()])
            .await
            .unwrap();
        assert_eq!(
            resolved["sandbox/sbx_1"],
            keys.get(Kind::Sandbox, "sbx_1").await.unwrap()
        );
        assert!(keys.for_owners(["bogus".to_string()]).await.is_err());
    }
}
