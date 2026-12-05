//! Uploads the builds a node made before the object store held builds.
//!
//! Burrow 0.1.0 kept a build on the node that made it and copied it to
//! others; nodes now fetch a build only from the object store, so a build
//! made under 0.1.0 runs nowhere but on the node holding it. Once a node has
//! registered, it uploads each build it holds whose manifest the store
//! lacks, as a node that finishes a build does: its files first and its
//! manifest last, so a node stopped part way uploads it again at its next
//! start.
//!
//! A build retention had dropped before this node came back is uploaded
//! too, and is collected again: the orchestrator publishes only builds with
//! a row, and the node's collector removes what it uploaded once the grace
//! has passed.

use std::path::Path;

use tonic::Status;

use crate::objstore::ObjectStore;

/// Uploads every build this node holds that `shared` lacks into `store`, and
/// returns their directory keys. One that fails is logged and left for the
/// next start.
pub async fn upload_missing(
    store: &ObjectStore,
    shared: &ObjectStore,
    data_dir: &Path,
) -> Result<Vec<String>, Status> {
    let mut uploaded = Vec::new();
    for info in crate::template::list(data_dir).await {
        let key = crate::template::key_of(&info.digest)?;
        if shared
            .exists(&crate::buildstore::manifest_key(&key))
            .await?
        {
            continue;
        }
        tracing::info!(
            build = info.digest,
            "uploading a build made before the object store held builds"
        );
        match crate::buildstore::upload(store, data_dir, &key, "").await {
            Ok(()) => uploaded.push(key),
            Err(err) => tracing::warn!(
                build = info.digest,
                err = err.message(),
                "could not upload a build made before the object store held builds"
            ),
        }
    }
    Ok(uploaded)
}

#[cfg(test)]
mod tests {
    use crate::buildstore::tests::{build, disk, scratch};

    /// Only the builds the store lacks are uploaded, once, and another node
    /// then fetches them.
    #[tokio::test]
    async fn builds_the_store_lacks_are_uploaded_once() {
        let (store, _, objects) = crate::objstore::fake::controlled().await;
        let (a, b) = (scratch("migrate-a"), scratch("migrate-b"));
        let stored = build(&a, &disk(&[1, 2]), "").await;
        let missing = build(&a, &disk(&[3, 4]), "").await;
        crate::buildstore::upload(&store, &a, &stored, "")
            .await
            .unwrap();
        let err = crate::buildstore::fetch(&store, &b, &missing, |_| Ok(()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        assert_eq!(
            super::upload_missing(&store, &store, &a).await.unwrap(),
            vec![missing.clone()]
        );
        assert_eq!(objects.lock().unwrap().keys("builds/").len(), 2);
        assert!(
            super::upload_missing(&store, &store, &a)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            crate::buildstore::fetch(&store, &b, &missing, |_| Ok(()))
                .await
                .unwrap()
        );
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    /// An upload stopped before its manifest went up is finished at the
    /// next start.
    #[tokio::test]
    async fn an_upload_stopped_before_its_manifest_is_finished() {
        let (store, _, objects) = crate::objstore::fake::controlled().await;
        let a = scratch("migrate-stopped");
        let key = build(&a, &disk(&[5]), "").await;
        crate::buildstore::upload(&store, &a, &key, "")
            .await
            .unwrap();
        store
            .delete(&crate::buildstore::manifest_key(&key))
            .await
            .unwrap();
        assert!(!objects.lock().unwrap().keys("chunks.castr/").is_empty());
        assert_eq!(
            super::upload_missing(&store, &store, &a).await.unwrap(),
            vec![key.clone()]
        );
        assert_eq!(
            objects.lock().unwrap().keys("builds/"),
            vec![crate::buildstore::manifest_key(&key)]
        );
        let _ = std::fs::remove_dir_all(&a);
    }
}
