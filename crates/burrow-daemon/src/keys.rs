//! The data keys this node seals guest data with, fetched from the
//! orchestrator as they are needed and kept in memory only.
//!
//! A running sandbox's key is held while it runs, so a suspend can seal its
//! memory whether or not the orchestrator answers then, and dropped once the
//! sandbox is suspended or gone: a suspended sandbox's memory opens again
//! only once the orchestrator hands the key back. Every other key, a
//! snapshot's, a volume's or a fork source's, is dropped a few minutes after
//! its last use.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use burrow_common::datakey::{DataKey, Kind};
use tonic::Status;

/// How long a key nothing holds is kept after its last use.
const IDLE: Duration = Duration::from_secs(300);

enum Source {
    Orchestrator {
        endpoint: String,
        token: Option<String>,
        node_id: Mutex<String>,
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
}

impl DataKeys {
    pub fn from_orchestrator(endpoint: &str, token: Option<String>, node_id: &str) -> Self {
        Self {
            source: Source::Orchestrator {
                endpoint: endpoint.to_string(),
                token,
                node_id: Mutex::new(node_id.to_string()),
            },
            cache: Mutex::default(),
        }
    }

    #[cfg(test)]
    pub fn for_tests() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            source: Source::Local(
                burrow_common::datakey::ClusterKey::from_bytes(&[42; 32]).expect("a 32-byte key"),
            ),
            cache: Mutex::default(),
        })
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
        if !missing.is_empty() {
            let fetched = self.fetch(&missing).await?;
            let mut cache = self.cache.lock().unwrap();
            for (r, key) in missing.into_iter().zip(fetched) {
                cache.entry(r).or_insert(Cached {
                    key,
                    used: now,
                    is_held: false,
                });
            }
        }
        let mut cache = self.cache.lock().unwrap();
        refs.iter()
            .map(|r| {
                let cached = cache
                    .get_mut(r)
                    .ok_or_else(|| Status::unavailable("a data key went before it was used"))?;
                cached.used = now;
                Ok(cached.key.clone())
            })
            .collect()
    }

    async fn fetch(&self, refs: &[(Kind, String)]) -> Result<Vec<DataKey>, Status> {
        match &self.source {
            #[cfg(test)]
            Source::Local(cluster) => Ok(refs
                .iter()
                .map(|(kind, id)| cluster.derive(*kind, id))
                .collect()),
            Source::Orchestrator {
                endpoint,
                token,
                node_id,
            } => {
                use burrow_proto::node::v1 as nodepb;
                let mut client = crate::serve::connect_orchestrator(endpoint, token.clone())
                    .await
                    .map_err(|err| {
                        Status::unavailable(format!(
                            "cannot reach the orchestrator for data keys: {err}"
                        ))
                    })?;
                let node_id = node_id.lock().unwrap().clone();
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
                        Status::unavailable(format!(
                            "the orchestrator handed out no data keys: {}",
                            err.message()
                        ))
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
