//! Who a node registry call comes from, and which data keys that node may
//! be handed.
//!
//! The join token only admits a node: registering with it issues the node a
//! credential of its own, bound to its id, which every later call presents.
//! A node is handed a data key only while the store shows it holding what
//! the key seals, or taking it up.

use burrow_common::datakey::Kind;
use burrow_common::nodecred;
use burrow_proto::common::v1 as common;
use prost::Message as _;
use tonic::Status;
use tonic::metadata::MetadataMap;

use crate::OrchestratorState;

/// How old a credential grows before a heartbeat hands its node a
/// replacement.
pub const ROTATE_AFTER_MS: i64 = 24 * 3600 * 1000;

/// Who may join the fleet with the join token.
#[derive(Clone, Default)]
pub struct Join {
    pub token: burrow_common::auth::TokenAuth,
    pub is_disabled: bool,
}

/// A node that presented its current credential.
#[derive(Debug)]
pub struct Caller {
    pub node_id: String,
    digest: Vec<u8>,
    issued_at_ms: i64,
}

fn bearer(metadata: &MetadataMap) -> Option<&str> {
    let header = metadata.get("authorization")?.to_str().ok()?;
    header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .map(str::trim)
}

fn unavailable(err: burrow_store::StoreError) -> Status {
    Status::unavailable(format!("reading node credentials: {err}"))
}

/// Whether `metadata` carries a node credential rather than a join token.
pub fn presents_credential(metadata: &MetadataMap) -> bool {
    bearer(metadata).and_then(nodecred::parse).is_some()
}

/// The node whose credential `metadata` carries. A replacement presented for
/// the first time becomes the node's credential, and the one before it stops
/// being accepted.
pub async fn authenticate(
    store: &burrow_store::Store,
    metadata: &MetadataMap,
) -> Result<Caller, Status> {
    let presented = bearer(metadata).and_then(nodecred::parse).ok_or_else(|| {
        Status::unauthenticated(
            "this call needs the node's own credential, which it is issued when it \
                 registers; the join token only registers",
        )
    })?;
    let node_id = presented.node_id.to_string();
    let row = store
        .node_credential(&node_id)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            Status::unauthenticated(format!(
                "node {node_id} holds no credential: it was revoked or the node was written \
                 off; register again with the join token"
            ))
        })?;
    let digest = nodecred::digest(presented.secret);
    if burrow_common::auth::constant_time_eq(&row.digest, &digest) {
        return Ok(Caller {
            node_id,
            digest,
            issued_at_ms: row.issued_at_ms,
        });
    }
    if row
        .pending
        .as_deref()
        .is_some_and(|pending| burrow_common::auth::constant_time_eq(pending, &digest))
    {
        let now = burrow_common::unix_now_ms();
        if store
            .promote_node_credential(&node_id, &digest, now)
            .await
            .map_err(unavailable)?
        {
            tracing::info!(node_id, "node moved to its rotated credential");
        }
        return Ok(Caller {
            node_id,
            digest,
            issued_at_ms: now,
        });
    }
    tracing::warn!(node_id, "refused a node credential that is not current");
    Err(Status::unauthenticated(format!(
        "the credential presented for node {node_id} is not its current one"
    )))
}

impl Caller {
    /// Refuses a request naming another node than the one calling. Empty
    /// names the caller.
    pub fn require(&self, named: &str) -> Result<(), Status> {
        if named.is_empty() || named == self.node_id {
            return Ok(());
        }
        tracing::warn!(
            node_id = self.node_id,
            named,
            "refused a node calling in another node's name"
        );
        Err(Status::permission_denied(format!(
            "node {} cannot call in node {named}'s name",
            self.node_id
        )))
    }

    pub fn is_due_for_rotation(&self, now_ms: i64) -> bool {
        now_ms - self.issued_at_ms >= ROTATE_AFTER_MS
    }

    /// A replacement for this node's credential, recorded as pending. `None`
    /// when the credential changed since it was presented.
    pub async fn rotate(&self, store: &burrow_store::Store) -> Result<Option<String>, Status> {
        let issued = issue(&self.node_id)?;
        let pending = digest_of(&issued);
        Ok(store
            .stage_node_credential(&self.node_id, &self.digest, &pending)
            .await
            .map_err(unavailable)?
            .then_some(issued))
    }
}

fn issue(node_id: &str) -> Result<String, Status> {
    nodecred::issue(node_id).map_err(|err| Status::internal(format!("issuing a credential: {err}")))
}

fn digest_of(credential: &str) -> Vec<u8> {
    nodecred::digest(
        nodecred::parse(credential)
            .expect("an issued credential parses")
            .secret,
    )
}

/// Checks the join token on a registration, refusing when joins are off.
pub fn admit(join: &Join, metadata: &MetadataMap) -> Result<(), Status> {
    if join.is_disabled {
        return Err(Status::permission_denied(
            "joining with the join token is disabled on this orchestrator; a node registers \
             only with its own credential",
        ));
    }
    join.token.check(metadata)
}

/// Issues `node_id` its first credential, as a node joins with the join
/// token. Refused while the id holds one: the join token does not let one
/// node take another's id.
pub async fn claim(store: &burrow_store::Store, node_id: &str) -> Result<String, Status> {
    let issued = issue(node_id)?;
    let claimed = store
        .claim_node_credential(node_id, &digest_of(&issued), burrow_common::unix_now_ms())
        .await
        .map_err(unavailable)?;
    if !claimed {
        tracing::warn!(
            node_id,
            "refused a join with the join token for a node id that holds a credential"
        );
        return Err(Status::permission_denied(format!(
            "node {node_id} already holds a credential, and the join token cannot take its id; \
             register with that credential, or revoke it first (`burrow nodes revoke {node_id}`)"
        )));
    }
    Ok(issued)
}

/// The sandbox a Kit volume belongs to, by the name the node gives it.
fn kit_owner(volume: &str) -> Option<String> {
    let (sandbox, _) = volume.strip_prefix("kit-")?.rsplit_once('-')?;
    Some(sandbox.replacen('-', "_", 1))
}

fn mounts(record: &[u8], volume: &str) -> bool {
    common::Sandbox::decode(record).is_ok_and(|sandbox| {
        sandbox
            .policy
            .iter()
            .flat_map(|p| p.volumes.iter())
            .any(|mount| !mount.is_tmpfs && mount.volume == volume)
    })
}

/// Whether `node_id` may be handed `kind` `id`'s data key: the store shows
/// it holding that sandbox, snapshot or volume, or taking it up, or holding
/// a sandbox whose memory may still be sealed under it.
pub async fn may_have(
    state: &OrchestratorState,
    node_id: &str,
    kind: Kind,
    id: &str,
) -> burrow_store::Result<bool> {
    let store = state.sandboxes.store();
    let placed_here = |sandbox: String| async move {
        Ok::<_, burrow_store::StoreError>(
            store
                .get_placement(&sandbox)
                .await?
                .is_some_and(|row| row.node_id == node_id),
        )
    };
    let is_held = match kind {
        Kind::Sandbox => placed_here(id.to_string()).await?,
        Kind::Snapshot => match store.snapshot_node(id).await? {
            Some(holder) if !holder.is_empty() => holder == node_id,
            _ => state
                .snapshots
                .get(id)
                .is_some_and(|snapshot| snapshot.node_id == node_id),
        },
        Kind::Volume => {
            let is_holder = match store.volume_node(id).await? {
                Some(holder) if !holder.is_empty() => holder == node_id,
                _ => state
                    .volumes
                    .get(id)
                    .is_some_and(|volume| volume.node_id == node_id),
            };
            is_holder
                || match kit_owner(id) {
                    Some(sandbox) => placed_here(sandbox).await?,
                    None => false,
                }
                || store
                    .placement_records_on(node_id)
                    .await?
                    .iter()
                    .any(|record| mounts(record, id))
        }
    };
    Ok(is_held || store.is_in_lineage_on(node_id, kind.as_str(), id).await?)
}

/// `message` as `node_id` sends it, under a credential issued for it in
/// place of any it held.
#[cfg(test)]
pub(crate) async fn as_node<T>(
    store: &burrow_store::Store,
    node_id: &str,
    message: T,
) -> tonic::Request<T> {
    store.revoke_node_credential(node_id).await.unwrap();
    let credential = claim(store, node_id).await.unwrap();
    with_bearer(message, &credential)
}

#[cfg(test)]
pub(crate) fn with_bearer<T>(message: T, token: &str) -> tonic::Request<T> {
    let mut req = tonic::Request::new(message);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kit_volume_names_its_sandbox() {
        assert_eq!(
            kit_owner("kit-sbx-0123abcd-0a1b2c3d4e5f").as_deref(),
            Some("sbx_0123abcd")
        );
        assert_eq!(kit_owner("data"), None);
    }
}
