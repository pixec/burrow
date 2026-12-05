//! The one-time upgrade of a node and its object store from 0.1.0, run on
//! every start until there is nothing left to upgrade. Each step is
//! idempotent and safe to stop part way. Removed in the release after this
//! one.
//!
//! - [`builds`]: builds were kept on the node that made them; they are
//!   uploaded to the object store.
//! - [`uids`]: every VMM ran as one uid; each sandbox's files go to its own.
//! - [`encryption`]: guest data was kept in the clear; it is sealed.
//! - [`layout`]: stored state was kept at the root of the store's prefix;
//!   each node now keeps its own under `nodes/<node>/`.

pub mod builds;
pub mod encryption;
pub mod layout;
pub mod uids;

/// What has to happen before the node reads its state: warm snapshots back
/// to root, and local snapshots readable by this build.
pub fn before_recovery(data_dir: &std::path::Path) {
    uids::secure_warm(data_dir);
    encryption::bump_local_snapshots(data_dir);
}

static HEARTBEAT_APPLIED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Says the orchestrator applied a heartbeat from this node. The first one
/// records this node as the holder of its 0.1.0 snapshots and volumes, which
/// the orchestrator hands their keys for only then.
pub fn heartbeat_applied() {
    HEARTBEAT_APPLIED.notify_one();
}

/// What needs the object store or the orchestrator's keys, once the node has
/// registered: builds made here, then, once a heartbeat has been applied,
/// the memory suspended here and the guest data in the store that this node
/// holds. Stored state no node holds is sealed by the node that takes it up
/// ([`encryption::seal_on_take_up`]). Run once per process.
pub fn after_registration(manager: crate::sandbox::SandboxManager, data_dir: std::path::PathBuf) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        tokio::spawn(async move {
            if let Ok(store) = manager.object_store()
                && let Err(err) =
                    builds::upload_missing(&store.plain(), &store.shared(), &data_dir).await
            {
                tracing::warn!(
                    err = err.message(),
                    "could not look for builds made before the object store held builds"
                );
            }
            HEARTBEAT_APPLIED.notified().await;
            encryption::seal_local(&manager).await;
            if let Ok(store) = manager.object_store() {
                encryption::seal_store(&store.plain(), &manager).await;
                encryption::refresh_volumes(&manager, &store.plain()).await;
            }
        });
    });
}
