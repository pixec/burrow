//! The one-time upgrade of a node and its object store from 0.1.0, run on
//! every start until there is nothing left to upgrade. Each step is
//! idempotent and safe to stop part way. Removed in the release after this
//! one.
//!
//! - [`builds`]: builds were kept on the node that made them; they are
//!   uploaded to the object store.
//! - [`uids`]: every VMM ran as one uid; each sandbox's files go to its own.
//! - [`encryption`]: guest data was kept in the clear; it is sealed.

pub mod builds;
pub mod encryption;
pub mod uids;

/// What has to happen before the node reads its state: warm snapshots back
/// to root, and local snapshots readable by this build.
pub fn before_recovery(data_dir: &std::path::Path) {
    uids::secure_warm(data_dir);
    encryption::bump_local_snapshots(data_dir);
}

/// What needs the object store or the orchestrator's keys, once the node has
/// registered: builds made here, the memory suspended here, then the guest
/// data in the store. Run once per process.
pub fn after_registration(manager: crate::sandbox::SandboxManager, data_dir: std::path::PathBuf) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        tokio::spawn(async move {
            if let Ok(store) = manager.object_store()
                && let Err(err) = builds::upload_missing(&store.plain(), &data_dir).await
            {
                tracing::warn!(
                    err = err.message(),
                    "could not look for builds made before the object store held builds"
                );
            }
            encryption::seal_local(&manager).await;
            if let Ok(store) = manager.object_store() {
                encryption::seal_store(&store.plain(), manager.data_keys()).await;
                encryption::refresh_volumes(&manager, &store.plain()).await;
            }
        });
    });
}
