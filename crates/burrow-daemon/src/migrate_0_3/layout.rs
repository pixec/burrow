//! Copies stored state kept in the layout from before node prefixes into
//! this node's own prefix.
//!
//! The orchestrator's key reads the whole store but writes only `shared/`,
//! and this node's key writes only its own prefix, so the orchestrator signs
//! a read of each object where it is and this node writes it under its own
//! prefix, under the same key. Objects keep their sealing: their data keys
//! and the associated data they are sealed with are the object and its key,
//! not where it is kept. The orchestrator orders the calls, verifies the
//! copy and then records this node as holding it.

use std::path::Path;
use std::time::Duration;

use burrow_proto::node::v1 as nodepb;
use futures::{StreamExt as _, TryStreamExt as _};
use tokio::io::AsyncWriteExt as _;
use tonic::Status;

use crate::objstore::ObjectStore;

/// Objects copied at once.
const COPIES: usize = 8;
/// The longest a read may go without a byte.
const STALL: Duration = Duration::from_secs(60);

pub async fn copy(
    store: &ObjectStore,
    data_dir: &Path,
    objects: Vec<nodepb::NodeSignedObject>,
) -> Result<(), Status> {
    let store = store.plain();
    for object in &objects {
        let is_clean = !object.key.starts_with('/')
            && object
                .key
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..");
        if !is_clean {
            return Err(Status::invalid_argument(format!(
                "{:?} is not a key under this node's prefix",
                object.key
            )));
        }
    }
    futures::stream::iter(objects)
        .map(|object| {
            let store = &store;
            async move {
                let path = data_dir.join(format!(".layout-{}", uuid::Uuid::new_v4().simple()));
                let copied = async {
                    fetch(store.http(), &object.url, &object.key, &path).await?;
                    store.put_file(&object.key, &path).await
                }
                .await;
                let _ = tokio::fs::remove_file(&path).await;
                copied
            }
        })
        .buffer_unordered(COPIES)
        .try_collect::<Vec<()>>()
        .await?;
    Ok(())
}

async fn fetch(http: &reqwest::Client, url: &str, key: &str, path: &Path) -> Result<(), Status> {
    let fail = |err: &dyn std::fmt::Display| Status::unavailable(format!("reading {key}: {err}"));
    let mut response = tokio::time::timeout(STALL, http.get(url).send())
        .await
        .map_err(|_| fail(&"timed out"))?
        .map_err(|err| fail(&err))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(Status::not_found(format!("{key} is not where it was")));
    }
    if !response.status().is_success() {
        return Err(fail(&response.status()));
    }
    let writing = |err| Status::internal(format!("writing {}: {err}", path.display()));
    let mut file = tokio::fs::File::create(path).await.map_err(writing)?;
    while let Some(bytes) = tokio::time::timeout(STALL, response.chunk())
        .await
        .map_err(|_| fail(&"timed out"))?
        .map_err(|err| fail(&err))?
    {
        file.write_all(&bytes).await.map_err(writing)?;
    }
    file.flush().await.map_err(writing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objstore::fake;

    #[tokio::test]
    async fn signed_objects_land_under_their_keys_unchanged() {
        let (store, _, objects) = fake::controlled().await;
        store
            .put_bytes("old/snapshots/s/manifest.json", b"{}".to_vec())
            .await
            .unwrap();
        store
            .put_bytes("old/chunks.castr/abcd/abcd.cacnk", vec![7; 4096])
            .await
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let signed = |key: &str| nodepb::NodeSignedObject {
            key: key.to_string(),
            url: fake::read_url(&store, &format!("old/{key}")),
        };
        copy(
            &store,
            dir.path(),
            vec![
                signed("chunks.castr/abcd/abcd.cacnk"),
                signed("snapshots/s/manifest.json"),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            store
                .get_bytes("chunks.castr/abcd/abcd.cacnk")
                .await
                .unwrap()
                .unwrap(),
            vec![7; 4096]
        );
        assert_eq!(
            objects.lock().unwrap().keys("snapshots/"),
            ["snapshots/s/manifest.json"]
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        let missing = copy(
            &store,
            dir.path(),
            vec![signed("snapshots/t/manifest.json")],
        )
        .await
        .unwrap_err();
        assert_eq!(missing.code(), tonic::Code::NotFound);
        let escaping = copy(&store, dir.path(), vec![signed("../x")])
            .await
            .unwrap_err();
        assert_eq!(escaping.code(), tonic::Code::InvalidArgument);
    }
}
