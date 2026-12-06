//! Lists the durable snapshots and volumes stored before node prefixes.
//!
//! Before node prefixes every node kept its stored state at the root of the
//! store's prefix. That state stays where it is and is read through the
//! orchestrator until its next upload puts it under a node's prefix. The
//! orchestrator learns which durable snapshots and volumes are there from
//! this listing, taken by a node whose key still reads the root, so it can
//! keep offering one whose node is gone.

use burrow_proto::node::v1 as nodepb;
use tonic::Status;

use crate::objstore::ObjectStore;

/// What the root of the store's prefix holds, or nothing when this node's
/// key does not read it.
pub async fn list(store: &ObjectStore) -> Result<nodepb::NodeLegacyStoredResponse, Status> {
    let Some(legacy) = store.legacy() else {
        return Ok(Default::default());
    };
    let listed = async {
        Ok::<_, Status>(nodepb::NodeLegacyStoredResponse {
            snapshots: crate::snapshot::list_stored(&legacy).await?,
            volumes: crate::volstore::list(&legacy)
                .await?
                .iter()
                .map(crate::volstore::Manifest::to_proto)
                .collect(),
        })
    };
    match listed.await {
        Ok(listed) => Ok(listed),
        Err(err) => {
            tracing::debug!(%err, "the store's root is not readable with this node's key");
            Ok(Default::default())
        }
    }
}
