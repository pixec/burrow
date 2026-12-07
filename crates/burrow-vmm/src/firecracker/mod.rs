//! Firecracker microVM supervision: spawn the VMM, configure it over its API
//! socket, boot it, and drive pause/resume/snapshot.

mod api;
mod cpu_config;
mod metrics;
mod model;
mod process;
#[cfg(target_os = "linux")]
pub mod uffd;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub use api::FcApi;
pub use metrics::{METRICS_FIFO, Throttled};
pub use model::{InstanceInfo, NetworkOverride, SnapshotType, VmState};
pub use process::Jail;
#[cfg(target_os = "linux")]
pub use uffd::UffdBackend;

use tokio::io::AsyncWriteExt as _;
use tokio::net::unix::pipe;

use crate::cgroup::Cgroup;
use crate::error::{Error, Result};
use crate::machine::Machine;
use crate::process::VmmProcess;
use crate::{DriveSpec, MachineSpec};
use model::*;

/// How this node runs Firecracker.
#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    pub bin: PathBuf,
    /// Confines each VMM to a chroot under an unprivileged uid. `None` runs it
    /// as root with the whole host visible.
    pub jail: Option<Jail>,
    /// How Firecracker serves its drives' requests.
    pub io_engine: IoEngine,
    /// Serve lazily restored memory a huge page at a time.
    pub is_huge_page_fill_enabled: bool,
    /// Put virtio devices on a PCI bus instead of MMIO.
    ///
    /// Required for hotplug, which is the only way to attach a volume to a
    /// sandbox restored from a warm snapshot: a snapshot restores only into
    /// the drive set it was captured with, and the warm snapshot is shared by
    /// every sandbox restored from it. MMIO boots faster, with no bus to
    /// enumerate. A snapshot keeps the transport it was taken with (see
    /// [`transport_version`]).
    pub is_pci_enabled: bool,
}

/// What saved state written by Firecracker `version` with its devices on
/// PCI or MMIO is recorded as. A snapshot keeps the transport it was taken
/// with, so state from one does not restore where the other is expected.
pub fn transport_version(version: &str, is_pci_enabled: bool) -> String {
    match is_pci_enabled {
        true => version.to_string(),
        false => format!("{version}.mmio"),
    }
}

/// Firecracker's block I/O engine.
///
/// `Sync` handles one request at a time on the VMM thread, so a guest's
/// queue depth buys it nothing. `Async` submits them through io_uring.
/// Firecracker calls it a developer preview: its io_uring workers count
/// against the host's PID limit, and before Linux 5.12 they ran outside the
/// VMM's cgroup. A snapshot restores with the engine it was taken with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub enum IoEngine {
    #[default]
    Sync,
    Async,
}

/// The kernel and command line a spec boots: Firecracker boots nothing else.
fn kernel(spec: &MachineSpec) -> Result<(&str, &str)> {
    match &spec.boot {
        crate::Boot::Kernel { kernel, cmdline } => Ok((kernel, cmdline)),
        _ => Err(Error::Unsupported {
            hypervisor: crate::Hypervisor::Firecracker,
            what: "boot anything but a kernel",
        }),
    }
}

/// Refuses a spec Firecracker cannot run.
pub(crate) fn check(spec: &MachineSpec) -> Result<()> {
    kernel(spec).map(drop)
}

/// A memory file that is still being filled in while a guest runs from it.
///
/// The page-fault handler maps the file as usual, but a page may not have
/// arrived yet, so before serving one it asks the source to make it present.
/// Which ranges hold data comes from the source as well: a file being written
/// out of order has holes that are not yet data, and `SEEK_DATA` cannot tell
/// those apart from the guest's own zero pages.
pub trait PageSource: Send + Sync {
    /// Byte ranges of the finished file that hold data, sorted.
    fn extents(&self) -> Vec<(u64, u64)>;
    /// Blocks until `[offset, offset + len)` of the file holds its contents.
    fn ensure(&self, offset: u64, len: u64) -> std::io::Result<()>;
    /// Makes many pages present at once, before the guest runs. Fetching them
    /// one fault at a time would pay a round trip per page.
    fn ensure_all(&self, offsets: &[u64], page_size: u64) -> std::io::Result<()> {
        offsets
            .iter()
            .try_for_each(|&offset| self.ensure(offset, page_size))
    }
}

/// The source of a restore's base memory file, when it is still arriving.
#[derive(Clone)]
pub struct MemorySource(pub std::sync::Arc<dyn PageSource>);

impl std::fmt::Debug for MemorySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemorySource")
    }
}

/// Conventional filenames inside a VM's working directory. Keeping these
/// identical for every sandbox is what makes snapshot restore portable across
/// sandboxes on a node.
pub const API_SOCK: &str = "fc.sock";
pub use crate::guest::VSOCK_UDS;
pub const SNAPSHOT_FILE: &str = "snapshot.vmstate";
pub const SNAPSHOT_MEM_FILE: &str = "snapshot.mem";
/// The guest's one NIC.
const IFACE_ID: &str = "eth0";

pub use crate::guest::GUEST_CID;

/// A running (or paused) Firecracker VM.
pub struct MicroVm {
    process: VmmProcess,
    /// Firecracker's stdin, which is wired to the guest serial port, giving a
    /// way to drive a guest that has no agent yet (dev and rescue only).
    console_in: pipe::Sender,
    api: FcApi,
    spec: MachineSpec,
    config: FirecrackerConfig,
    /// Time from process spawn to a successful `InstanceStart`.
    boot_latency: Duration,
    phases: crate::Phases,
    /// Where the VMM writes its metrics, read for the NIC limiters' counts.
    metrics: metrics::MetricsPipe,
    console: crate::console::Capture,
    /// Serves this VM's page faults when restored with lazy memory. Dropped
    /// only after the VMM is gone, because a live guest whose faults stop being
    /// answered hangs instead of failing.
    #[cfg(target_os = "linux")]
    memory: Option<UffdBackend>,
}

/// Unlinks the files a snapshot is about to be written to (see
/// [`crate::snapfile`]).
async fn detach_snapshot_targets(workdir: &Path, mem_file: &str) -> Result<()> {
    for name in [SNAPSHOT_FILE, mem_file] {
        crate::snapfile::replace_target(&workdir.join(name)).await?;
    }
    Ok(())
}

/// Starts the VMM inside the VM's cgroup, made first so the VMM joins it
/// before it execs and never runs outside its caps.
async fn spawn(
    spec: &MachineSpec,
    config: &FirecrackerConfig,
    phases: &mut crate::Phases,
) -> Result<(
    VmmProcess,
    pipe::Sender,
    metrics::MetricsPipe,
    crate::console::Capture,
)> {
    let cgroup = Cgroup::for_vm(
        spec.cgroup_root.as_deref(),
        &spec.vm_id,
        &spec.limits,
        spec.is_limits_required,
    )?;
    if let Some(cgroup) = &cgroup {
        cgroup.forbid_swap()?;
    }
    phases.mark("cgroup");
    if spec.seal.is_some() {
        crate::scratch::mount(
            &spec.workdir,
            config.jail.as_ref().map(|jail| (jail.uid, jail.gid)),
            u64::from(spec.memory.mib + spec.memory.hotplug_mib) + 64,
        )?;
    }
    let metrics = metrics::MetricsPipe::create(
        &spec.workdir,
        config.jail.as_ref().map(|jail| (jail.uid, jail.gid)),
    )?;
    let (mut process, console_in, console) = process::spawn(
        &config.bin,
        &spec.vm_id,
        &spec.workdir,
        API_SOCK,
        config.jail.as_ref(),
        config.is_pci_enabled,
        cgroup,
        phases,
    )
    .await?;
    if let Err(err) = FcApi::new(spec.workdir.join(API_SOCK))
        .set_metrics(METRICS_FIFO)
        .await
    {
        let _ = process.kill().await;
        return Err(err);
    }
    Ok((process, console_in, metrics, console))
}

impl MicroVm {
    /// Spawns the VMM, applies the configuration, and starts the instance.
    pub async fn boot(spec: MachineSpec, config: FirecrackerConfig) -> Result<Self> {
        check(&spec)?;
        let start = Instant::now();
        let mut phases = crate::Phases::start();
        if spec.devices.is_vsock_enabled {
            crate::guest::clear_stale_sockets(&spec.workdir).await?;
        }
        let (process, console_in, metrics, console) = spawn(&spec, &config, &mut phases).await?;
        let api = FcApi::new(spec.workdir.join(API_SOCK));

        // Configure, then start. Any failure here kills the VMM so we never
        // leak a half-configured firecracker process.
        let mut vm = Self {
            process,
            console_in,
            api,
            spec,
            config,
            boot_latency: Duration::ZERO,
            phases,
            metrics,
            console,
            #[cfg(target_os = "linux")]
            memory: None,
        };
        if let Err(err) = vm.configure().await {
            let _ = vm.process.kill().await;
            return Err(err);
        }
        vm.phases.mark("configure");
        if let Err(err) = vm.api.start_instance().await {
            let _ = vm.process.kill().await;
            return Err(cpu_config::name_refused_msrs(err, &vm.spec.cpu.template));
        }
        vm.phases.mark("start");
        vm.boot_latency = start.elapsed();
        tracing::info!(
            vm_id = vm.spec.vm_id,
            pid = vm.process.pid(),
            latency_ms = vm.boot_latency.as_millis() as u64,
            "microvm started"
        );
        Ok(vm)
    }

    async fn configure(&self) -> Result<()> {
        self.api
            .set_machine_config(&MachineConfig {
                vcpu_count: self.spec.cpu.ceiling(),
                mem_size_mib: self.spec.memory.mib,
                smt: None,
                // A booted guest's memory is anonymous, so firecracker finds
                // its dirty pages with mincore. KVM's dirty log would instead
                // trap the first write to every page.
                is_dirty_pages_tracked: false,
            })
            .await?;
        if cfg!(target_arch = "x86_64") {
            let mut template = self.spec.cpu.template.clone();
            if !self.spec.is_nested_virt_enabled {
                template.hide_virtualization();
            }
            cpu_config::check(&template, crate::host_arch_capabilities())?;
            if let Some(cpu_config) = cpu_config::of(&template) {
                self.api.set_cpu_config(&cpu_config).await?;
            }
        }

        if self.spec.memory.hotplug_mib > 0 {
            self.api
                .set_memory_hotplug(&MemoryHotplug {
                    total_size_mib: self.spec.memory.hotplug_mib,
                })
                .await?;
        }

        let (kernel, cmdline) = kernel(&self.spec)?;
        let boot_args = match self.spec.cpu.boot_arg() {
            Some(arg) => format!("{cmdline} {arg}"),
            None => cmdline.to_string(),
        };
        self.api
            .set_boot_source(&BootSource {
                kernel_image_path: kernel.into(),
                boot_args,
                initrd_path: None,
            })
            .await?;

        for drive in &self.spec.devices.drives {
            self.api
                .add_drive(&Drive::from_spec(
                    drive,
                    self.config.io_engine,
                    &self.spec.devices.disk_io,
                ))
                .await?;
        }

        if let Some(net) = &self.spec.devices.net {
            self.api
                .add_network_interface(&NetworkInterface {
                    iface_id: IFACE_ID.into(),
                    host_dev_name: net.tap.clone(),
                    guest_mac: net.guest_mac.clone(),
                    rx_rate_limiter: RateLimiter::for_limit(&net.bandwidth.ingress),
                    tx_rate_limiter: RateLimiter::for_limit(&net.bandwidth.egress),
                })
                .await?;
        }

        if self.spec.devices.is_vsock_enabled {
            self.api
                .set_vsock(&Vsock {
                    guest_cid: GUEST_CID,
                    uds_path: VSOCK_UDS.into(),
                })
                .await?;
        }

        if let Some(display) = &self.spec.devices.display {
            self.api
                .set_display(&Display {
                    width: display.width,
                    height: display.height,
                    socket: crate::DISPLAY_UDS.into(),
                })
                .await?;
        }

        Ok(())
    }

    pub fn api(&self) -> &FcApi {
        &self.api
    }

    pub fn spec(&self) -> &MachineSpec {
        &self.spec
    }

    pub fn console_log_path(&self) -> PathBuf {
        self.spec.workdir.join(crate::console::LOG)
    }

    /// Waits for a marker string in the guest's serial output. Until the guest
    /// agent exists this is how we know a guest reached userspace.
    pub async fn wait_for_console(&self, marker: &str, timeout: Duration) -> Result<Duration> {
        let console_log = self.console_log_path();
        let start = Instant::now();
        let deadline = start + timeout;
        loop {
            if let Ok(text) = tokio::fs::read_to_string(&console_log).await
                && text.contains(marker)
            {
                return Ok(start.elapsed());
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout {
                    what: format!("console marker {marker:?}"),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub async fn instance_info(&self) -> Result<InstanceInfo> {
        self.api.instance_info().await
    }

    /// Snapshots a **paused** VM, writing memory to `mem_file`.
    ///
    /// A diff snapshot must go to its own file: it records only the pages
    /// touched since the last snapshot, so writing it over the base would
    /// destroy everything it does not contain.
    ///
    /// `below` is the chain a diff is layered over, oldest first.
    pub async fn snapshot_to(
        &self,
        kind: SnapshotType,
        mem_file: &str,
        below: &[String],
    ) -> Result<()> {
        self.write_snapshot(kind, mem_file, below)
            .await?
            .finish()
            .await
    }

    /// [`Self::snapshot_to`], returning once Firecracker has written the
    /// snapshot, with what is left of putting its memory in place: the VM
    /// may be resumed before that is finished.
    pub async fn write_snapshot(
        &self,
        kind: SnapshotType,
        mem_file: &str,
        below: &[String],
    ) -> Result<crate::Sealing> {
        // Only what is about to be written is unlinked. A diff is layered over
        // the memory file it was taken against, so removing that base, as
        // detaching everything would, leaves a chain pointing at nothing.
        detach_snapshot_targets(&self.spec.workdir, mem_file).await?;
        if let Some(sealer) = &self.spec.seal {
            return self.write_sealed(kind, mem_file, sealer, below).await;
        }
        self.api
            .create_snapshot(&CreateSnapshot {
                snapshot_type: kind,
                snapshot_path: SNAPSHOT_FILE.into(),
                mem_file_path: mem_file.into(),
            })
            .await?;
        for name in [SNAPSHOT_FILE, mem_file] {
            crate::snapfile::restrict(&self.spec.workdir.join(name)).await?;
        }
        if kind == SnapshotType::Diff {
            let path = self.spec.workdir.join(mem_file);
            let map = self.diff_pages(&path)?;
            tracing::debug!(
                vm_id = self.spec.vm_id,
                pages = map.count(),
                "diff snapshot written"
            );
            crate::memfile::append_map(&path, &map)?;
        }
        Ok(crate::Sealing::done())
    }

    /// [`Self::write_snapshot`] with the memory sealed: Firecracker writes it
    /// to the VM's tmpfs, under a memory ceiling raised by the guest's size
    /// until it is gone, and it is sealed from there into the working
    /// directory once the VM may run again.
    async fn write_sealed(
        &self,
        kind: SnapshotType,
        mem_file: &str,
        sealer: &crate::sealed::Sealer,
        below: &[String],
    ) -> Result<crate::Sealing> {
        let relative = format!("{}/{mem_file}", crate::scratch::DIR);
        let plain = self.spec.workdir.join(&relative);
        crate::snapfile::replace_target(&plain).await?;
        let guest_mib = self.spec.memory.mib + self.spec.memory.hotplug_mib;
        let raised = self
            .process
            .cgroup()
            .and_then(|cgroup| cgroup.raise_memory(guest_mib));
        let mut phases = crate::Phases::start();
        let written = async {
            self.api
                .create_snapshot(&CreateSnapshot {
                    snapshot_type: kind,
                    snapshot_path: SNAPSHOT_FILE.into(),
                    mem_file_path: relative.clone(),
                })
                .await?;
            crate::snapfile::restrict(&self.spec.workdir.join(SNAPSHOT_FILE)).await?;
            let map = match kind {
                SnapshotType::Diff => self.served_or_extents(&plain)?,
                SnapshotType::Full => crate::sealed::full_map(&plain)?,
            };
            Ok::<_, Error>(map)
        }
        .await;
        let map = match written {
            Ok(map) => map,
            Err(err) => {
                let _ = tokio::fs::remove_file(&plain).await;
                return Err(err);
            }
        };
        phases.mark("write");
        let pages = map.count();
        let (to, sealer) = (self.spec.workdir.join(mem_file), sealer.clone());
        // A layer gone from under a diff, flattened since it was named, leaves
        // every page kept.
        let below = match kind {
            SnapshotType::Full => None,
            SnapshotType::Diff => Some(self.open_below(below, &sealer).ok()),
        };
        let vm_id = self.spec.vm_id.clone();
        Ok(crate::Sealing::pending(async move {
            let sealed = tokio::task::spawn_blocking({
                let plain = plain.clone();
                move || {
                    let zeroes = match &below {
                        None => crate::sealed::Zeroes::All,
                        Some(Some(layers)) => crate::sealed::Zeroes::Below(layers),
                        Some(None) => crate::sealed::Zeroes::Kept,
                    };
                    crate::sealed::seal(&plain, &map, &to, &sealer, &zeroes)
                }
            })
            .await
            .map_err(std::io::Error::other)
            .and_then(|sealed| sealed);
            phases.mark("seal");
            tracing::debug!(vm_id, ?kind, pages, %phases, "sealed snapshot written");
            let _ = tokio::fs::remove_file(&plain).await;
            drop(raised);
            sealed.map_err(Error::from)
        }))
    }

    /// The layers of `names` a diff is taken over, opened to be read, with
    /// this VM's own key beside those it was restored with: the diffs it has
    /// written since are sealed with it.
    fn open_below(
        &self,
        names: &[String],
        sealer: &crate::sealed::Sealer,
    ) -> Result<Vec<crate::sealed::LayerFile>> {
        let mut keys = self.spec.restore.memory.keys.clone();
        keys.insert(sealer.owner.clone(), sealer.key.clone());
        names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                crate::sealed::LayerFile::open(&self.spec.workdir.join(name), index, &keys)
                    .map_err(Error::from)
            })
            .collect()
    }

    /// The pages a diff just written to the tmpfs holds: every page the
    /// page-fault handler served, or else its extents, which a tmpfs reports
    /// page by page.
    fn served_or_extents(&self, path: &Path) -> Result<crate::memfile::PageMap> {
        #[cfg(target_os = "linux")]
        if let Some(memory) = &self.memory {
            return Ok(memory.served_pages());
        }
        let file = std::fs::File::open(path)?;
        let mut map = crate::memfile::PageMap::new(file.metadata()?.len() / crate::memfile::PAGE);
        for (start, end) in crate::memfile::Extents::extents(&crate::memfile::Seek, &file)? {
            map.insert_bytes(start, end);
        }
        Ok(map)
    }

    /// Which pages the diff just written to `path` holds. Through the
    /// page-fault handler, every page it served; otherwise the diff's extents,
    /// which only a data directory that reports holes exactly can give.
    fn diff_pages(&self, path: &Path) -> Result<crate::memfile::PageMap> {
        #[cfg(target_os = "linux")]
        if let Some(memory) = &self.memory {
            return Ok(memory.served_pages());
        }
        Ok(crate::memfile::map_from_extents(path)?)
    }

    /// Starts a fresh VMM process and restores a snapshot from `workdir`
    /// instead of cold-booting. `spec` must describe the same resources
    /// (tap name, drive paths) as the snapshotted VM.
    pub async fn restore(
        spec: MachineSpec,
        config: FirecrackerConfig,
        resume: bool,
    ) -> Result<Self> {
        Self::launch(spec, config).await?.load(resume).await
    }

    /// Starts the VMM a restore loads its snapshot into. Nothing in the
    /// working directory is read until [`Self::load`], so the snapshot's files
    /// may still be arriving while this runs.
    pub async fn launch(spec: MachineSpec, config: FirecrackerConfig) -> Result<Self> {
        check(&spec)?;
        let start = Instant::now();
        let mut phases = crate::Phases::start();
        if spec.devices.is_vsock_enabled {
            crate::guest::clear_stale_sockets(&spec.workdir).await?;
        }
        phases.mark("sockets");
        let (process, console_in, metrics, console) = spawn(&spec, &config, &mut phases).await?;
        let api = FcApi::new(spec.workdir.join(API_SOCK));
        Ok(Self {
            process,
            console_in,
            api,
            spec,
            config,
            boot_latency: start.elapsed(),
            phases,
            metrics,
            console,
            #[cfg(target_os = "linux")]
            memory: None,
        })
    }

    /// Loads the snapshot into a VMM from [`Self::launch`].
    pub async fn load(mut self, resume: bool) -> Result<Self> {
        let start = Instant::now();
        self.phases.restart();
        // A chain has no single file for the kernel to map, so lazy memory is
        // not optional there. Started before `load_snapshot`, because
        // firecracker connects to it while handling that request and fails
        // outright if nothing is listening.
        let mem_backend = match self.start_lazy_memory() {
            Ok(Some(backend_path)) => MemBackend {
                backend_type: "Uffd".into(),
                backend_path,
            },
            Ok(None) => MemBackend {
                backend_type: "File".into(),
                backend_path: SNAPSHOT_MEM_FILE.into(),
            },
            Err(err) => {
                let _ = self.process.kill().await;
                return Err(err);
            }
        };
        self.phases.mark("uffd");
        let req = LoadSnapshot {
            snapshot_path: SNAPSHOT_FILE.into(),
            mem_backend,
            // Pages the handler serves are what mincore reports, so only a
            // restore mapping the memory file itself needs KVM's dirty log.
            is_diff_snapshots_enabled: self.spec.restore.is_dirty_pages_tracked
                && !self.is_lazy_memory_active(),
            // Resumed only once the NIC and the drives have this VM's
            // limiters, not the snapshot's.
            is_vm_resumed: false,
            // Point the snapshotted interface at this sandbox's own tap.
            network_overrides: self
                .spec
                .devices
                .net
                .as_ref()
                .map(|net| {
                    vec![NetworkOverride {
                        iface_id: IFACE_ID.into(),
                        host_dev_name: net.tap.clone(),
                    }]
                })
                .unwrap_or_default(),
        };
        if let Err(err) = self.api.load_snapshot(&req).await {
            let _ = self.process.kill().await;
            return Err(err);
        }
        // The snapshot brings its own devices, and a display binds its
        // socket while it loads.
        let has_display = self.spec.workdir.join(crate::DISPLAY_UDS).exists();
        if has_display != self.spec.devices.display.is_some() {
            let _ = self.process.kill().await;
            return Err(Error::Snapshot(format!(
                "the snapshot's guest {} a display and this VM {}",
                if has_display { "has" } else { "does not have" },
                if has_display {
                    "does not"
                } else {
                    "asks for one"
                }
            )));
        }
        // A VM loaded to wait paused is restored, for its handler, once it
        // runs: its first moments are the ones after the resume.
        #[cfg(target_os = "linux")]
        if let Some(memory) = self.memory.as_ref().filter(|_| resume) {
            memory.restored();
        }
        let limited = async {
            if let Some(net) = &self.spec.devices.net {
                self.api
                    .update_network_interface(&NetworkInterfaceUpdate::new(
                        IFACE_ID,
                        &net.bandwidth,
                    ))
                    .await?;
            }
            self.limit_drives(&self.spec.devices.disk_io).await?;
            match resume {
                true => self.api.set_vm_state(VmState::Resumed).await,
                false => Ok(()),
            }
        };
        if let Err(err) = limited.await {
            let _ = self.process.kill().await;
            return Err(err);
        }
        self.phases.mark("load");
        // The VMM's own time, not the time it spent waiting to be loaded.
        self.boot_latency += start.elapsed();
        tracing::info!(
            vm_id = self.spec.vm_id,
            latency_ms = self.boot_latency.as_millis() as u64,
            lazy_memory = self.is_lazy_memory_active(),
            "microvm restored from snapshot"
        );
        Ok(self)
    }

    /// Hands this VM to sandbox `vm_id`, whose working directory its own was
    /// just renamed to, with its key for the snapshots the VM writes.
    pub fn move_to(
        &mut self,
        workdir: PathBuf,
        vm_id: String,
        seal: Option<crate::sealed::Sealer>,
    ) {
        self.api = FcApi::new(workdir.join(API_SOCK));
        self.process.move_console(&workdir);
        self.console.move_to(&workdir);
        #[cfg(target_os = "linux")]
        if let Some(memory) = &mut self.memory {
            memory.move_to(&workdir);
        }
        self.spec.workdir = workdir;
        self.spec.vm_id = vm_id;
        self.spec.seal = seal;
    }

    /// Stops a VMM from [`Self::launch`] that will not be loaded.
    pub async fn abandon(self) {
        let _ = self.kill().await;
    }

    /// Brings up this VM's page-fault handler, returning the path firecracker
    /// should be pointed at.
    #[cfg(target_os = "linux")]
    fn start_lazy_memory(&mut self) -> Result<Option<String>> {
        let chained = self.spec.restore.memory.chain.len() > 1;
        // A prefetch plan can only be served by the handler, so asking for one
        // is asking for lazy memory.
        let prefetching = self.spec.restore.memory.prefetch.is_some()
            || self.spec.restore.memory.record_prefetch.is_some()
            || self.spec.restore.memory.record_early.is_some();
        if !self.spec.restore.memory.is_lazy
            && !chained
            && !prefetching
            && self.spec.restore.memory.source.is_none()
            && !self.is_base_unreadable()
        {
            return Ok(None);
        }
        let chain: Vec<PathBuf> = if self.spec.restore.memory.chain.is_empty() {
            vec![self.spec.workdir.join(SNAPSHOT_MEM_FILE)]
        } else {
            self.spec
                .restore
                .memory
                .chain
                .iter()
                .map(|name| self.spec.workdir.join(name))
                .collect()
        };
        let backend = UffdBackend::start(
            &self.spec.workdir,
            &uffd::MemoryPlan {
                chain,
                owner: self.config.jail.as_ref().map(|jail| (jail.uid, jail.gid)),
                prefetch: self
                    .spec
                    .restore
                    .memory
                    .prefetch
                    .as_ref()
                    .map(|name| self.spec.workdir.join(name)),
                record_to: self
                    .spec
                    .restore
                    .memory
                    .record_prefetch
                    .as_ref()
                    .map(|name| self.spec.workdir.join(name)),
                record_early_to: self
                    .spec
                    .restore
                    .memory
                    .record_early
                    .as_ref()
                    .map(|name| self.spec.workdir.join(name)),
                base_source: self
                    .spec
                    .restore
                    .memory
                    .source
                    .as_ref()
                    .map(|s| s.0.clone()),
                keys: self.spec.restore.memory.keys.clone(),
                is_huge_page_fill_enabled: self.config.is_huge_page_fill_enabled,
            },
        )?;
        self.memory = Some(backend);
        Ok(Some(UffdBackend::backend_path().to_string()))
    }

    /// Whether the base memory file is one the VMM cannot map itself, so the
    /// page-fault handler serves it: sealed, or not the jailed VMM's own, as a
    /// warm snapshot's is, which every sandbox restored from it shares and
    /// which only burrowd may open.
    #[cfg(target_os = "linux")]
    fn is_base_unreadable(&self) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        let base = match self.spec.restore.memory.chain.first() {
            Some(name) => self.spec.workdir.join(name),
            None => self.spec.workdir.join(SNAPSHOT_MEM_FILE),
        };
        let is_foreign =
            self.config.jail.as_ref().is_some_and(|jail| {
                std::fs::metadata(&base).is_ok_and(|meta| meta.uid() != jail.uid)
            });
        is_foreign || crate::sealed::is_sealed(&base).unwrap_or(false)
    }

    #[cfg(not(target_os = "linux"))]
    fn start_lazy_memory(&mut self) -> Result<Option<String>> {
        Ok(None)
    }

    /// Whether this VM's memory is being served lazily.
    pub fn is_lazy_memory_active(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.memory.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Gives every drive the VM has, attached since a restore or not, the
    /// limiter `disk_io` describes.
    async fn limit_drives(&self, disk_io: &burrow_common::diskio::DiskIo) -> Result<()> {
        let limiter = DriveRateLimiter::new(disk_io);
        for id in self.api.drive_ids().await? {
            self.api.update_drive_rate_limiter(&id, &limiter).await?;
        }
        Ok(())
    }
}

impl Machine for MicroVm {
    fn hypervisor(&self) -> crate::Hypervisor {
        crate::Hypervisor::Firecracker
    }

    fn workdir(&self) -> &Path {
        &self.spec.workdir
    }

    fn display(&self) -> Option<PathBuf> {
        self.spec
            .devices
            .display
            .as_ref()
            .map(|_| self.spec.workdir.join(crate::DISPLAY_UDS))
    }

    fn boot_latency(&self) -> Duration {
        self.boot_latency
    }

    async fn pause(&self) -> Result<()> {
        self.api.set_vm_state(VmState::Paused).await
    }

    async fn resume(&self) -> Result<()> {
        self.api.set_vm_state(VmState::Resumed).await?;
        #[cfg(target_os = "linux")]
        if let Some(memory) = &self.memory {
            memory.restored();
        }
        Ok(())
    }

    async fn snapshot(&self) -> Result<()> {
        self.snapshot_to(SnapshotType::Full, SNAPSHOT_MEM_FILE, &[])
            .await
    }

    async fn throttled(&self) -> Option<Throttled> {
        self.api.flush_metrics().await.ok()?;
        Some(self.metrics.read())
    }

    /// The drives' counts as of the last flush, asking for the next one
    /// without waiting for it: a VMM slow to answer delays the figures by a
    /// read, never the read.
    async fn drive_io(&self) -> Option<Vec<crate::DriveIo>> {
        if let Some(flushing) = self.metrics.claim_flush() {
            let api = FcApi::new(self.api.socket_path());
            tokio::spawn(async move {
                let _ = api.flush_metrics().await;
                flushing.store(false, std::sync::atomic::Ordering::Release);
            });
        }
        Some(self.metrics.drives())
    }

    async fn set_bandwidth(
        &mut self,
        bandwidth: &burrow_common::bandwidth::Bandwidth,
    ) -> Result<()> {
        let Some(net) = self.spec.devices.net.as_mut() else {
            return Err(Error::Unsupported {
                hypervisor: crate::Hypervisor::Firecracker,
                what: "limit a guest without a network",
            });
        };
        self.api
            .update_network_interface(&NetworkInterfaceUpdate::new(IFACE_ID, bandwidth))
            .await?;
        net.bandwidth = *bandwidth;
        Ok(())
    }

    async fn set_disk_io(&mut self, disk_io: &burrow_common::diskio::DiskIo) -> Result<()> {
        self.limit_drives(disk_io).await?;
        self.spec.devices.disk_io = *disk_io;
        Ok(())
    }

    async fn kill(mut self) -> Result<()> {
        let result = self.process.kill().await;
        // Strictly after the VMM is reaped: stopping the handler while a guest
        // is still running would stall it on its next fault rather than fail.
        // Joining its thread blocks, and may write a prefetch plan.
        #[cfg(target_os = "linux")]
        if let Some(memory) = self.memory.take() {
            let _ = tokio::task::spawn_blocking(move || drop(memory)).await;
        }
        crate::scratch::unmount(&self.spec.workdir);
        // Only removable once it holds no processes, so this must follow the
        // reap rather than accompany it.
        self.process.release_cgroup();
        result
    }

    fn phases(&self) -> crate::Phases {
        self.phases.clone()
    }

    async fn console_tail(&self, lines: usize) -> String {
        crate::console::tail(&self.spec.workdir, lines).await
    }

    /// Writes to the guest serial console. Only useful for guests running a
    /// getty/shell on ttyS0; the supported control path is the guest agent.
    async fn console_write(&mut self, input: &str) -> Result<()> {
        self.console_in.write_all(input.as_bytes()).await?;
        self.console_in.flush().await?;
        Ok(())
    }

    /// Whether a diff taken now can record exactly which pages it holds.
    fn can_map_diff(&self) -> bool {
        self.spec.seal.is_some()
            || self.is_lazy_memory_active()
            || crate::memfile::are_holes_exact()
    }

    /// Attaches a drive to a running VM.
    ///
    /// Only possible with `is_pci_enabled`, and the guest sees nothing until it
    /// rescans its PCI bus: firecracker has no way to notify it. This is how a
    /// volume reaches a sandbox restored from a warm snapshot, which was
    /// captured without it.
    async fn attach_drive(&self, drive: &DriveSpec) -> Result<()> {
        self.api
            .add_drive(&Drive::from_spec(
                drive,
                self.config.io_engine,
                &self.spec.devices.disk_io,
            ))
            .await
    }

    /// Tells the running guest that a drive's file changed size, which the
    /// caller has already changed; the size is the file's.
    async fn resize_disk(&self, id: &str, _bytes: u64) -> Result<()> {
        let drive = self
            .spec
            .devices
            .drives
            .iter()
            .find(|drive| drive.id == id)
            .ok_or_else(|| crate::Error::NoDrive(id.to_string()))?;
        self.api.update_drive(id, &drive.path).await
    }

    async fn request_memory(&self, plugged_mib: u32) -> Result<()> {
        self.api.request_memory(plugged_mib).await
    }

    async fn plugged_memory(&self) -> Result<u32> {
        Ok(self.api.memory_hotplug().await?.plugged_size_mib)
    }

    async fn snapshot_diff(&self, mem_file: &str, below: &[String]) -> Result<()> {
        self.snapshot_to(SnapshotType::Diff, mem_file, below).await
    }

    fn process(&self) -> Option<&VmmProcess> {
        Some(&self.process)
    }

    fn process_mut(&mut self) -> Option<&mut VmmProcess> {
        Some(&mut self.process)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmio_state_is_recorded_apart_from_pci_state() {
        let version = "v1.16.1-burrow.1+f99c85ae";
        assert_eq!(transport_version(version, true), version);
        assert_eq!(
            transport_version(version, false),
            "v1.16.1-burrow.1+f99c85ae.mmio"
        );
    }

    #[test]
    fn nested_virtualization_is_given_on_x86_64_only() {
        let config = FirecrackerConfig {
            bin: "firecracker".into(),
            jail: None,
            io_engine: IoEngine::Sync,
            is_huge_page_fill_enabled: true,
            is_pci_enabled: true,
        };
        let backend = crate::Backend::Firecracker(config);
        let mut vm = MachineSpec::new("sbx_1", "/tmp/sbx_1", backend);
        let capabilities = vm.capabilities();
        assert!(capabilities.check(&vm, None).is_ok());
        vm.is_nested_virt_enabled = true;
        match cfg!(target_arch = "x86_64") {
            true => assert!(capabilities.check(&vm, None).is_ok()),
            false => assert!(matches!(
                capabilities.check(&vm, None),
                Err(crate::Error::Unsupported { .. })
            )),
        }
    }

    /// A warm-created sandbox shares its snapshot files with the template by
    /// hard link. Writing a new snapshot through that link would publish the
    /// sandbox's memory as the template, so the link must be broken first.
    #[tokio::test]
    async fn snapshot_targets_are_detached_from_the_template() {
        let dir = std::env::temp_dir().join(format!("burrow-detach-{}", std::process::id()));
        let template = dir.join("template");
        tokio::fs::create_dir_all(&template).await.unwrap();

        let warm_mem = template.join("warm.mem");
        tokio::fs::write(&warm_mem, b"pristine template memory")
            .await
            .unwrap();
        tokio::fs::hard_link(&warm_mem, dir.join(SNAPSHOT_MEM_FILE))
            .await
            .unwrap();
        tokio::fs::write(dir.join(SNAPSHOT_FILE), b"state")
            .await
            .unwrap();

        detach_snapshot_targets(&dir, SNAPSHOT_MEM_FILE)
            .await
            .unwrap();

        // Firecracker now creates its own files; the template is untouched.
        assert!(
            !tokio::fs::try_exists(dir.join(SNAPSHOT_MEM_FILE))
                .await
                .unwrap()
        );
        assert!(
            !tokio::fs::try_exists(dir.join(SNAPSHOT_FILE))
                .await
                .unwrap()
        );
        assert_eq!(
            tokio::fs::read(&warm_mem).await.unwrap(),
            b"pristine template memory"
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn detaching_a_workdir_with_no_snapshot_is_not_an_error() {
        let dir = std::env::temp_dir().join(format!("burrow-detach-empty-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        detach_snapshot_targets(&dir, SNAPSHOT_MEM_FILE)
            .await
            .unwrap();
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    /// A diff is layered over the memory file it was taken against, so that
    /// base must survive being written alongside.
    #[tokio::test]
    async fn writing_a_diff_leaves_the_base_it_layers_over() {
        let dir = std::env::temp_dir().join(format!("burrow-diff-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await.unwrap();

        tokio::fs::write(dir.join(SNAPSHOT_MEM_FILE), b"base memory")
            .await
            .unwrap();
        tokio::fs::write(dir.join(SNAPSHOT_FILE), b"state")
            .await
            .unwrap();
        tokio::fs::write(dir.join("snapshot.diff1.mem"), b"old diff")
            .await
            .unwrap();

        detach_snapshot_targets(&dir, "snapshot.diff1.mem")
            .await
            .unwrap();

        assert_eq!(
            tokio::fs::read(dir.join(SNAPSHOT_MEM_FILE)).await.unwrap(),
            b"base memory",
            "the base a diff layers over must not be removed"
        );
        // The vmstate is always rewritten, and the diff target is cleared.
        assert!(
            !tokio::fs::try_exists(dir.join(SNAPSHOT_FILE))
                .await
                .unwrap()
        );
        assert!(
            !tokio::fs::try_exists(dir.join("snapshot.diff1.mem"))
                .await
                .unwrap()
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
