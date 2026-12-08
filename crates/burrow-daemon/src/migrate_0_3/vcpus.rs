//! Reads snapshot and durable manifests from before the vCPU ceiling.
//!
//! Those are format 2 and record no `max_vcpus`. Their guests booted with
//! no vCPUs parked, so the ceiling is the `vcpus` they were saved with, and
//! a restore at it is the VM they were saved as, memory included. A manifest
//! upgraded here is written in the current format the next time it is
//! written anyway.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

use serde_json::Value;

const FORMAT: u64 = 2;

/// Upgrades `manifest` to `format` in place when it is from before the vCPU
/// ceiling, and leaves any other as it is.
pub fn upgrade(manifest: &mut Value, format: u32, kind: &str) {
    let Some(record) = manifest
        .as_object_mut()
        .filter(|record| record.get("format").and_then(Value::as_u64) == Some(FORMAT))
    else {
        return;
    };
    let vcpus = record.get("vcpus").cloned().unwrap_or(Value::from(0));
    record.insert("max_vcpus".into(), vcpus);
    record.insert("format".into(), Value::from(format));
    let id = record.get("id").and_then(Value::as_str).unwrap_or_default();
    static LOGGED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);
    if LOGGED.lock().unwrap().insert(format!("{kind}/{id}")) {
        tracing::info!(kind, id, "read a manifest from before the vCPU ceiling");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    /// As 0.3.1 wrote them, of a 2 vCPU Firecracker guest.
    pub(crate) const SNAPSHOT: &str = include_str!("snapshot-format-2.json");
    const DURABLE: &str = include_str!("durable-format-2.json");
    const DURABLE_LOCAL: &str = include_str!("durable-local-format-2.json");

    fn with_format(json: &str, format: u32) -> Vec<u8> {
        let mut value: serde_json::Value = serde_json::from_str(json).unwrap();
        value["format"] = format.into();
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn a_snapshot_manifest_reads_with_its_vcpus_as_the_ceiling() {
        let manifest = crate::snapshot::parse_manifest(SNAPSHOT.as_bytes())
            .unwrap()
            .expect("read");
        assert_eq!((manifest.vcpus, manifest.max_vcpus), (2, 2));
        assert_eq!(manifest.format, 3);
        assert_eq!(manifest.resources(Default::default()).max_vcpus, 2);

        let older = crate::snapshot::parse_manifest(&with_format(SNAPSHOT, 1)).unwrap();
        assert!(older.is_none());

        let mut current =
            crate::snapshot::tests::manifest("snap_a", "sbx_a", "2026-12-01T00:00:00Z");
        current.max_vcpus = 4;
        let read = crate::snapshot::parse_manifest(&serde_json::to_vec(&current).unwrap())
            .unwrap()
            .expect("read");
        assert_eq!(
            (read.format, read.vcpus, read.max_vcpus),
            (current.format, 2, 4)
        );
    }

    #[tokio::test]
    async fn a_durable_manifest_reads_with_its_vcpus_as_the_ceiling() {
        let store = crate::objstore::fake::store(true).await;
        let put = |id: &str, bytes: Vec<u8>| {
            let store = store.clone();
            let key = format!("sandboxes/{id}/manifest.json");
            async move { store.put_bytes(&key, bytes).await.unwrap() }
        };
        put("sbx_old", DURABLE.as_bytes().to_vec()).await;
        let held = crate::durable::read_manifest(&store, "sbx_old")
            .await
            .unwrap()
            .expect("held");
        assert_eq!((held.manifest.vcpus, held.manifest.max_vcpus), (2, 2));
        assert!(held.manifest.is_adoptable());

        put("sbx_older", with_format(DURABLE, 1)).await;
        let refused = crate::durable::read_manifest(&store, "sbx_older")
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);

        let mut current =
            crate::durable::tests::manifest("node-a", crate::durable::STATE_SUSPENDED);
        current.id = "sbx_new".into();
        current.max_vcpus = 4;
        put("sbx_new", serde_json::to_vec(&current).unwrap()).await;
        let held = crate::durable::read_manifest(&store, "sbx_new")
            .await
            .unwrap()
            .expect("held");
        assert_eq!(
            (held.manifest.format, held.manifest.max_vcpus),
            (current.format, 4)
        );
    }

    #[tokio::test]
    async fn a_local_durable_record_reads_with_its_vcpus_as_the_ceiling() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("durable.json"), DURABLE_LOCAL).unwrap();
        let local = crate::durable::load_local(dir.path()).await.expect("read");
        assert_eq!((local.manifest.vcpus, local.manifest.max_vcpus), (2, 2));
        assert!(local.is_published);

        let mut older: serde_json::Value = serde_json::from_str(DURABLE_LOCAL).unwrap();
        older["manifest"]["format"] = 1.into();
        std::fs::write(dir.path().join("durable.json"), older.to_string()).unwrap();
        assert!(crate::durable::load_local(dir.path()).await.is_none());
    }
}
