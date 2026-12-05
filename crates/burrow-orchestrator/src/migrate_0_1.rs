//! The upgrade of the orchestrator's records from 0.1.0. Removed in the
//! release after this one.
//!
//! Snapshot and volume rows written by 0.1.0 name no node, and a node is
//! handed a snapshot's or volume's data key only while its row names that
//! node. Each node's first heartbeat to this replica records it as the
//! holder of every such row it reports.
//!
//! A node credential issued before call keys were kept has none, and counts
//! as no credential until it gets one: the first time its node presents it.
//!
//! Stored state written before node prefixes is at the root of the store's
//! prefix, where no node's key reaches. A sandbox, snapshot or volume with
//! no record of the node holding its state is read there, through reads the
//! orchestrator signs ([`legacy_key`]), until its next upload puts it under
//! its node's prefix.

use std::collections::HashSet;
use std::sync::Mutex;

use tonic::Status;

use crate::OrchestratorState;
use crate::nodeauth::{NodeKeys, unavailable};

static RECORDED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

pub async fn record_holdings(
    state: &OrchestratorState,
    node_id: &str,
    snapshots: &[String],
    volumes: &[String],
) {
    let is_first = RECORDED
        .lock()
        .unwrap()
        .get_or_insert_with(HashSet::new)
        .insert(node_id.to_string());
    if !is_first {
        return;
    }
    if let Err(err) = state
        .sandboxes
        .store()
        .adopt_unrecorded_holdings(node_id, snapshots, volumes)
        .await
    {
        RECORDED
            .lock()
            .unwrap()
            .get_or_insert_with(HashSet::new)
            .remove(node_id);
        tracing::warn!(node_id, %err, "could not record the holder of 0.1.0 snapshots and volumes");
    }
}

/// Records the durable snapshots and volumes a node lists from the layout
/// before node prefixes, each as stored nowhere but there unless its node
/// has uploaded it since. Asked of every node as it registers, until every
/// node's key is scoped to its own prefix and the listing comes back empty.
pub async fn record_legacy_stored(
    state: &OrchestratorState,
    node_id: &str,
    client: &mut crate::api::NodeClient,
) {
    use prost::Message as _;
    let listed = match client
        .list_legacy_stored(burrow_proto::node::v1::NodeListStoredRequest {})
        .await
    {
        Ok(listed) => listed.into_inner(),
        Err(err) => {
            tracing::debug!(node_id, %err, "no listing of state stored before node prefixes");
            return;
        }
    };
    let store = state.sandboxes.store();
    let snapshots = listed
        .snapshots
        .iter()
        .map(|snapshot| ("snapshot", snapshot.id.clone(), snapshot.encode_to_vec()));
    let volumes = listed
        .volumes
        .iter()
        .map(|volume| ("volume", volume.name.clone(), volume.encode_to_vec()));
    for (kind, id, record) in snapshots.chain(volumes) {
        if let Err(err) = store.record_stored_if_absent(kind, &id, "", &record).await {
            tracing::warn!(kind, id, %err, "could not record state stored before node prefixes");
        }
    }
}

/// Publishes to `shared/` every build with a row that the layout before node
/// prefixes holds and `shared/` lacks, so nodes whose keys reach only their
/// own prefix and `shared/` still fetch it. Retried until a pass finishes.
pub async fn publish_legacy_builds(state: std::sync::Arc<OrchestratorState>) {
    let (Some(fleet), Some(rows)) = (state.object_store.clone(), state.store.clone()) else {
        return;
    };
    loop {
        let pass = async {
            let shared: HashSet<String> = fleet
                .builds_under(crate::objstore::SHARED)
                .await?
                .into_iter()
                .collect();
            let kept: HashSet<String> = rows
                .list_builds(None)
                .await
                .map_err(|err| tonic::Status::unavailable(err.to_string()))?
                .into_iter()
                .filter(|build| build.status != burrow_store::DROPPED)
                .map(|build| build.digest)
                .collect();
            let mut published = 0;
            for digest in fleet.builds_under("").await? {
                if shared.contains(&digest) || !kept.contains(&digest) {
                    continue;
                }
                fleet.publish_build("", &digest).await?;
                published += 1;
            }
            Ok::<_, tonic::Status>(published)
        };
        match pass.await {
            Ok(published) => {
                if published > 0 {
                    tracing::info!(published, "published builds stored before node prefixes");
                }
                return;
            }
            Err(err) => {
                tracing::warn!(%err, "could not publish builds stored before node prefixes");
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        }
    }
}

/// Where a key of state stored before node prefixes is.
pub fn legacy_key(key: &str) -> String {
    key.to_string()
}

/// Gives `node_id`'s credential a call key, if `secret` is its credential's
/// and it has none.
pub async fn key_unkeyed_credential(
    store: &burrow_store::Store,
    keys: &NodeKeys,
    node_id: &str,
    secret: &str,
) -> Result<(), Status> {
    if keys.get(node_id).is_some() {
        return Ok(());
    }
    let (key, sealed) = keys.seal(node_id, secret)?;
    let digest = burrow_common::nodecred::digest(secret);
    if store
        .set_node_call_key(node_id, &digest, &sealed)
        .await
        .map_err(unavailable)?
    {
        keys.learn(node_id, key);
        tracing::info!(
            node_id,
            "gave a node credential from before call keys its call key"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use burrow_common::{nodecall, nodecred};

    use crate::nodeauth;

    /// A credential from before call keys were kept is accepted the first
    /// time its node presents it, and its call key is kept from then on.
    #[tokio::test]
    async fn a_credential_from_before_call_keys_gets_its_key_on_first_use() {
        let store = burrow_store::Store::open_in_memory().await.unwrap();
        let credential = nodecred::issue("n1").unwrap();
        let secret = nodecred::parse(&credential).unwrap().secret;
        store
            .insert_keyless_node_credential("n1", &nodecred::digest(secret), 1)
            .await
            .unwrap();
        let keys = nodeauth::test_keys();
        let wrong = nodecred::issue("n1").unwrap();
        let refused =
            nodeauth::authenticate(&store, &keys, nodeauth::with_bearer((), &wrong).metadata())
                .await
                .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Unauthenticated);
        assert!(keys.get("n1").is_none());

        let caller = nodeauth::authenticate(
            &store,
            &keys,
            nodeauth::with_bearer((), &credential).metadata(),
        )
        .await
        .unwrap();
        assert_eq!(caller.node_id, "n1");
        let replica = nodeauth::test_keys();
        replica.refresh(&store).await.unwrap();
        let now = burrow_common::unix_now_ms();
        let token = nodecall::mint(&replica.get("n1").unwrap(), "n1", now);
        let held = [nodecall::Key::new(&nodecred::call_key(secret))];
        assert!(nodecall::verify(&held, "n1", &token, now).is_ok());
    }
}
