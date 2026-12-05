//! The Firecracker API, over [`UnixHttp`].

use std::path::{Path, PathBuf};

use hyper::Method;

use super::model::*;
use crate::error::Result;
use crate::http::UnixHttp;

pub struct FcApi {
    http: UnixHttp,
}

impl FcApi {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            http: UnixHttp::new(socket),
        }
    }

    pub fn socket_path(&self) -> &Path {
        self.http.socket_path()
    }

    pub async fn instance_info(&self) -> Result<InstanceInfo> {
        self.http.get_json("/").await
    }

    pub async fn set_machine_config(&self, cfg: &MachineConfig) -> Result<()> {
        self.http.put("/machine-config", cfg).await
    }

    /// Only valid before `InstanceStart`.
    pub async fn set_cpu_config(&self, cfg: &super::cpu_config::CpuConfig) -> Result<()> {
        self.http.put("/cpu-config", cfg).await
    }

    /// Only valid before `InstanceStart`.
    pub async fn set_memory_hotplug(&self, hotplug: &MemoryHotplug) -> Result<()> {
        self.http.put("/hotplug/memory", hotplug).await
    }

    /// Sets how much of the virtio-mem region the guest is to have plugged,
    /// which it then works towards.
    pub async fn request_memory(&self, requested_size_mib: u32) -> Result<()> {
        self.http
            .call(
                Method::PATCH,
                "/hotplug/memory",
                Some(&serde_json::json!({ "requested_size_mib": requested_size_mib })),
            )
            .await
            .map(|_| ())
    }

    pub async fn memory_hotplug(&self) -> Result<MemoryHotplugStatus> {
        self.http.get_json("/hotplug/memory").await
    }

    pub async fn set_boot_source(&self, src: &BootSource) -> Result<()> {
        self.http.put("/boot-source", src).await
    }

    pub async fn add_drive(&self, drive: &Drive) -> Result<()> {
        self.http
            .put(&format!("/drives/{}", drive.drive_id), drive)
            .await
    }

    /// Points a drive at its file again after boot. Firecracker reopens it,
    /// takes its size afresh and tells the guest with a config change.
    pub async fn update_drive(&self, drive_id: &str, path_on_host: &str) -> Result<()> {
        self.http
            .call(
                Method::PATCH,
                &format!("/drives/{drive_id}"),
                Some(&serde_json::json!({
                    "drive_id": drive_id,
                    "path_on_host": path_on_host,
                })),
            )
            .await
            .map(|_| ())
    }

    /// Replaces a running drive's rate limiter.
    pub async fn update_drive_rate_limiter(
        &self,
        drive_id: &str,
        rate_limiter: &DriveRateLimiter,
    ) -> Result<()> {
        self.http
            .call(
                Method::PATCH,
                &format!("/drives/{drive_id}"),
                Some(&serde_json::json!({
                    "drive_id": drive_id,
                    "rate_limiter": rate_limiter,
                })),
            )
            .await
            .map(|_| ())
    }

    /// The drives the running VM has, those its snapshot brought and those
    /// attached since alike.
    pub async fn drive_ids(&self) -> Result<Vec<String>> {
        let config: VmConfig = self.http.get_json("/vm/config").await?;
        Ok(config
            .drives
            .into_iter()
            .map(|drive| drive.drive_id)
            .collect())
    }

    pub async fn add_network_interface(&self, iface: &NetworkInterface) -> Result<()> {
        self.http
            .put(&format!("/network-interfaces/{}", iface.iface_id), iface)
            .await
    }

    /// Replaces a running interface's rate limiters.
    pub async fn update_network_interface(&self, update: &NetworkInterfaceUpdate) -> Result<()> {
        self.http
            .call(
                Method::PATCH,
                &format!("/network-interfaces/{}", update.iface_id),
                Some(update),
            )
            .await
            .map(|_| ())
    }

    pub async fn set_vsock(&self, vsock: &Vsock) -> Result<()> {
        self.http.put("/vsock", vsock).await
    }

    pub async fn set_display(&self, display: &Display) -> Result<()> {
        self.http.put("/display", display).await
    }

    pub async fn set_logger(&self, logger: &Logger) -> Result<()> {
        self.http.put("/logger", logger).await
    }

    /// Only valid before `InstanceStart` or a snapshot load.
    pub async fn set_metrics(&self, metrics_path: &str) -> Result<()> {
        self.http
            .put(
                "/metrics",
                &serde_json::json!({ "metrics_path": metrics_path }),
            )
            .await
    }

    /// Has the VMM write its metrics now rather than at its next minute.
    pub async fn flush_metrics(&self) -> Result<()> {
        self.http
            .put(
                "/actions",
                &serde_json::json!({ "action_type": "FlushMetrics" }),
            )
            .await
    }

    pub async fn start_instance(&self) -> Result<()> {
        self.http
            .put(
                "/actions",
                &serde_json::json!({ "action_type": "InstanceStart" }),
            )
            .await
    }

    /// Pauses or resumes the vCPUs of an already-booted VM.
    pub async fn set_vm_state(&self, state: VmState) -> Result<()> {
        self.http
            .call(
                Method::PATCH,
                "/vm",
                Some(&serde_json::json!({ "state": state.as_str() })),
            )
            .await
            .map(|_| ())
    }

    /// The VM must be paused first.
    pub async fn create_snapshot(&self, req: &CreateSnapshot) -> Result<()> {
        self.http.put("/snapshot/create", req).await
    }

    /// Only valid before `InstanceStart` on a fresh VMM process.
    pub async fn load_snapshot(&self, req: &LoadSnapshot) -> Result<()> {
        self.http.put("/snapshot/load", req).await
    }
}
