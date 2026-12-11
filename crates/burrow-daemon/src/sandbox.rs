//! Node-local sandbox lifecycle.
//!
//! Owns the microVMs running on this node: creating their working directories,
//! booting them, holding the agent connection, and tearing them down.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::Mutex;
use tonic::{Status, transport::Channel};
use tracing::Instrument as _;

use burrow_common::cpu::cpus_text;
use burrow_common::hypervisor::{MemoryHotplug, VcpuResize};
use burrow_net::ipam::AddressPool;
use burrow_net::{Ipam, Lease, firewall, tap};
use burrow_proto::common::v1 as common;
use burrow_proto::guest::v1::guest_client::GuestClient;
use burrow_vmm::{DriveSpec, GuestAddr, Hypervisor, HypervisorExt, Layout, MachineSpec, Vm};

use crate::guestconn;
use crate::rootdisk::IMAGE as TEMPLATE_ROOTFS;
use burrow_proto::api::v1::{LimitsOutcome, ResourceChange, ResourceOutcome};

pub(crate) mod reclaim;
mod recreate;
pub mod stats;
pub use recreate::Replacement;

/// Conventional filenames inside a template directory.
const TEMPLATE_KERNEL: &str = crate::boot::KERNEL;

/// What a restore does with saved memory this node cannot restore: boots
/// the disk saved with it cold, unless the caller requires the memory.
#[derive(Debug, Clone, Default)]
pub struct SavedMemory {
    /// Refuse rather than boot the disk cold.
    pub is_required: bool,
    /// Why the orchestrator found the memory unrestorable on this node, for
    /// what the node cannot see for itself (its CPU against the memory's).
    pub unrestorable: String,
}

impl SavedMemory {
    /// `reason` to discard the memory for, or the refusal naming it when the
    /// caller requires the memory.
    #[allow(clippy::result_large_err)]
    fn discard(&self, reason: String) -> Result<Option<String>, Status> {
        match self.is_required {
            true => Err(Status::failed_precondition(reason)),
            false => Ok(Some(reason)),
        }
    }
}

/// What a restore's VMM refusing its saved state answers with.
const RESTORE_FAILED: &str = "restore failed";

/// Whether `err` is a VMM refusing to load saved state, which a cold boot
/// of the disk saved with it does without.
fn is_unloadable(err: &Status) -> bool {
    err.code() == tonic::Code::Internal && err.message().starts_with(RESTORE_FAILED)
}

/// The kernel a cold boot of a stopped sandbox runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootKernel {
    /// Its chosen kernel if it has one, else its build's.
    Default,
    /// The one it last ran.
    Kept,
    /// This node's kernel of that name, which becomes its chosen kernel.
    Named(String),
    /// Its build's, clearing its chosen kernel.
    Build,
}

/// Where a boot takes its kernel from.
#[derive(Debug, PartialEq, Eq)]
enum KernelTake {
    Build,
    Node(String),
    Last,
}

impl BootKernel {
    pub fn of(is_kernel_kept: bool, kernel: String, is_build_kernel: bool) -> Result<Self, Status> {
        match (is_kernel_kept, kernel.is_empty(), is_build_kernel) {
            (false, true, false) => Ok(Self::Default),
            (true, true, false) => Ok(Self::Kept),
            (false, false, false) => Ok(Self::Named(kernel)),
            (false, true, true) => Ok(Self::Build),
            _ => Err(Status::invalid_argument(
                "a boot keeps the kernel the sandbox last ran, names another, or takes its \
                 build's, only one of them",
            )),
        }
    }

    /// What a boot of a sandbox whose chosen kernel is `chosen` takes, where
    /// `is_held` says this node has a kernel of that name for it.
    fn take(&self, chosen: &str, is_held: bool) -> KernelTake {
        match self {
            Self::Default if chosen.is_empty() => KernelTake::Build,
            Self::Default if is_held => KernelTake::Node(chosen.to_string()),
            Self::Default | Self::Kept => KernelTake::Last,
            Self::Named(name) => KernelTake::Node(name.clone()),
            Self::Build => KernelTake::Build,
        }
    }

    /// The chosen kernel a sandbox has after this boot, from `chosen`.
    fn chosen_after(&self, chosen: &str) -> String {
        match self {
            Self::Named(name) => name.clone(),
            Self::Build => String::new(),
            Self::Default | Self::Kept => chosen.to_string(),
        }
    }
}

/// Makes `source`, of `digest`, the kernel in `workdir`, unless it already
/// is. Hard-linked when `is_linked` and the two share a filesystem, else
/// copied.
async fn replace_kernel(
    workdir: &Path,
    source: &Path,
    digest: &str,
    is_linked: bool,
) -> std::io::Result<()> {
    let current = workdir.join(TEMPLATE_KERNEL);
    if crate::kernels::digest_unfollowed(&current)
        .await?
        .as_deref()
        == Some(digest)
    {
        return Ok(());
    }
    let next = workdir.join("vmlinux.next");
    let _ = tokio::fs::remove_file(&next).await;
    if !is_linked || tokio::fs::hard_link(source, &next).await.is_err() {
        let mut to = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&next)
            .await?;
        let mut from = tokio::fs::File::open(source).await?;
        tokio::io::copy(&mut from, &mut to).await?;
    }
    tokio::fs::rename(&next, &current).await
}

/// A volume's image, hard-linked into the sandbox's working directory.
///
/// Linked rather than referenced in place because firecracker takes drive
/// paths relative to the VM's working directory, which under the jailer is the
/// chroot: a path outside it does not exist as far as the VMM is concerned.
/// The link shares the inode, so the volume's bytes are not copied and
/// removing the sandbox's directory does not remove the volume.
pub(crate) fn volume_image(index: usize) -> String {
    match cfg!(target_os = "macos") {
        true => format!("volume{index}.img"),
        false => format!("volume{index}.ext4"),
    }
}

/// The CPU a guest of `environment`'s build that boots now is shown, `None`
/// for its node's, and the template that shows it.
#[allow(clippy::result_large_err)]
fn guest_cpu(
    environment: &crate::oci::ImageEnvironment,
    hypervisor: Hypervisor,
) -> Result<(Option<common::CpuFingerprint>, burrow_vmm::CpuTemplate), Status> {
    let cpu = match hypervisor {
        Hypervisor::Vz => None,
        _ => crate::cpuid::guest_cpu(environment.host_cpu),
    };
    let template = match &cpu {
        Some(baseline) => crate::cpuid::template(baseline).map_err(Status::failed_precondition)?,
        None => Default::default(),
    };
    Ok((cpu, template))
}

#[allow(clippy::result_large_err)]
pub(crate) fn require_min_machine(
    template: &str,
    guest_os: burrow_vmm::GuestOs,
    shape: crate::warm::Shape,
) -> Result<(), Status> {
    let (vcpus, mem_mib) = guest_os.min_machine();
    if shape.vcpus < vcpus || shape.mem_mib < mem_mib {
        return Err(Status::invalid_argument(format!(
            "template {template} is a {guest_os} guest, which needs at least {vcpus} vCPUs and \
             {mem_mib} MiB; asked for {}x{}",
            shape.vcpus, shape.mem_mib
        )));
    }
    Ok(())
}

/// Has the guest write what it holds in memory back to its disks, so a VMM
/// killed next leaves them as the guest last saw them. Best effort: a guest
/// that has stopped answering is stopped all the same.
async fn flush_guest(sandbox: &RunningSandbox) {
    let guest_os = burrow_vmm::GuestOs::from_record(&sandbox.record().guest_os).unwrap_or_default();
    let start = burrow_proto::guest::v1::ExecStart {
        cmd: guest_os
            .profile()
            .flush_command
            .iter()
            .map(|arg| arg.to_string())
            .collect(),
        ..Default::default()
    };
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        guestconn::run_to_completion(sandbox, start),
    )
    .await;
}

/// Freezes a guest's root filesystem through its agent and leaves it frozen,
/// for a VM about to be killed. False where it could not be.
async fn freeze_root(sandbox: &RunningSandbox) -> bool {
    use burrow_proto::guest::v1::{RootDiskRequest, root_disk_request::Op};
    if !sandbox.guest_os().profile().is_root_freezable {
        return false;
    }
    let Ok(mut agent) = sandbox.agent().await else {
        return false;
    };
    let request = RootDiskRequest {
        op: Op::Freeze as i32,
        paths: vec!["/".to_string()],
        ..Default::default()
    };
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(10), agent.root_disk(request)).await,
        Ok(Ok(_))
    )
}

/// Runs `capture` with the guest's filesystems at `paths` frozen through its
/// agent: synced, clean and still until the thaw. A guest that cannot freeze
/// them is synced instead, and the capture is what a power cut would leave.
/// Returns what `capture` did, how long the guest's writes were held, and
/// whether they were frozen.
async fn with_frozen<T>(
    sandbox: &RunningSandbox,
    paths: Vec<String>,
    capture: impl std::future::Future<Output = T>,
) -> (T, std::time::Duration, bool) {
    use burrow_proto::guest::v1::{RootDiskRequest, root_disk_request::Op};
    let request = |op: Op| RootDiskRequest {
        op: op as i32,
        paths: paths.clone(),
        ..Default::default()
    };
    let started = std::time::Instant::now();
    let frozen = match sandbox.agent().await {
        Ok(mut agent) => matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                agent.root_disk(request(Op::Freeze)),
            )
            .await,
            Ok(Ok(_))
        ),
        Err(_) => false,
    };
    if !frozen {
        flush_guest(sandbox).await;
    }
    let held = std::time::Instant::now();
    let out = capture.await;
    if frozen {
        let mut thawed = false;
        for _ in 0..5 {
            if let Ok(mut agent) = sandbox.agent().await
                && agent.root_disk(request(Op::Thaw)).await.is_ok()
            {
                thawed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        if !thawed {
            tracing::error!(
                sandbox = sandbox.id(),
                ?paths,
                "could not thaw the guest's filesystems after a capture; writes to them block \
                 until it is restarted"
            );
        }
    }
    let took = match frozen {
        true => started.elapsed(),
        false => held.elapsed(),
    };
    (out, took, frozen)
}

/// Range the node draws from when a caller does not request a specific host
/// port. Deliberately above the ephemeral range used for outbound sockets so
/// published ports cannot collide with the host's own connections.
const HOST_PORT_RANGE: std::ops::Range<u16> = 20000..30000;

#[derive(Clone)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    /// Each sandbox's default and maximum network bandwidth.
    pub bandwidth: crate::bandwidth::NodeBandwidth,
    /// Each sandbox's default and maximum disk I/O.
    pub disk_io: crate::diskio::NodeDiskIo,
    pub firecracker_bin: PathBuf,
    pub firecracker_io_engine: burrow_vmm::IoEngine,
    pub is_firecracker_huge_page_fill_enabled: bool,
    /// Firecracker's devices are on MMIO, so none can be hotplugged.
    pub is_firecracker_mmio: bool,
    /// Appended to every guest kernel command line.
    pub extra_boot_args: String,
    /// Boots every guest with a verbose console, as a create can ask for one.
    pub is_console_verbose: bool,
    /// `--agent-timeout`: raises every guest's agent timeout to at least this.
    /// Read through [`Self::agent_timeout`].
    pub min_agent_timeout: std::time::Duration,
    /// How a command's log rotates when its exec does not say.
    pub command_log_rotation: burrow_common::cmdlog::Rotation,
    /// cgroup2 mount point; `None` disables resource limits entirely.
    pub cgroup_root: Option<PathBuf>,
    pub is_resource_limits_required: bool,
    /// Serve restored guest memory on demand rather than paging the whole
    /// snapshot in. What a sandbox never touches then costs nothing, and
    /// sandboxes restored from one template share the backing page cache.
    pub is_memory_lazy: bool,
    /// Confines each VMM to a chroot under an unprivileged uid, for the
    /// hypervisors that can be jailed. `None` runs every VMM as root with the
    /// whole host visible.
    pub jail: Option<JailConfig>,
    /// How Cloud Hypervisor runs here, whether or not it is enabled: a
    /// sandbox recovered from a run that had it still needs a backend to
    /// describe its VM with, even if all it can then do is fail to resume.
    pub cloud_hypervisor: burrow_vmm::CloudHypervisorConfig,
    /// How QEMU runs here, whether or not it is enabled, for the same reason.
    pub qemu: burrow_vmm::QemuConfig,
    /// swtpm, for templates whose sandboxes get a TPM.
    pub swtpm: PathBuf,
    /// Where those TPMs keep their state; `None` is `tpm/` under the data
    /// directory.
    pub tpm_state_dir: Option<PathBuf>,
    /// The first of the uids those TPMs run as, one per address block.
    pub tpm_uid_base: u32,
    /// The hypervisors this node offers, as it advertises them. A template or
    /// sandbox needing another is refused.
    pub hypervisors: Vec<Hypervisor>,
    /// The kernels templates are built with here (`--kernel`).
    pub kernels: Arc<crate::kernels::Kernels>,
    /// Whether a guest here can be given nested virtualization: a hypervisor
    /// that can show it the extensions, on a KVM with nesting on.
    pub is_nested_virt_supported: bool,
    /// Host memory each hypervisor's VMM is allowed beyond its guest
    /// (`--vmm-memory-overhead-mib`); one not named gets its default.
    pub vmm_memory_overhead_mib: HashMap<Hypervisor, u32>,
    /// How long a build layer and an unreferenced blob are kept.
    ///
    /// Neither has an owner that could delete it: a cached layer outlives the
    /// build that produced it (that is the point of it), and a blob outlives
    /// the template it was stored for. Zero disables collection, which lets a
    /// node keep every artifact it has ever built at the cost of a directory
    /// that only grows.
    pub artifact_retention: std::time::Duration,
    /// Where this node's orchestrator answers, denied to every sandbox.
    ///
    /// The control plane is the fleet's: its API creates and destroys
    /// sandboxes, and routes exec and logs into them. A sandbox that reaches it
    /// has reached every other sandbox, without a packet ever crossing a rule
    /// about them.
    pub control_plane: Vec<std::net::IpAddr>,
    /// Whether the sandbox chains' drops are logged for the audit log.
    pub drop_log: firewall::DropLog,
    /// Whether and through which relay sandboxes here can be shared.
    pub share: crate::share::ShareOptions,
    /// The fleet's object store: builds, and the snapshots and stored state
    /// that outlive this node. Every node is started with one.
    pub object_store: Option<crate::objstore::ObjectStore>,
    /// Seals the brokered credentials of a sandbox stored in `object_store`,
    /// shared by every node so whichever adopts it can open them.
    pub store_vault: Option<Arc<burrow_common::vault::Vault>>,
    /// The data keys guest data at rest is sealed with, from the orchestrator.
    pub data_keys: Arc<crate::keys::DataKeys>,
    /// What `firecracker_bin` reports, recorded on every snapshot: guest state
    /// only restores under the Firecracker that wrote it.
    pub firecracker_version: String,
    /// What the Cloud Hypervisor binary reports, for the same reason.
    pub cloud_hypervisor_version: String,
    /// What QEMU reports, with the machine this node builds for it.
    pub qemu_version: String,
    /// The agents this node ships, one per guest OS. A guest found running
    /// another build on handshake is upgraded to its OS's in place.
    pub guest_upgrades: Vec<Arc<guestconn::GuestUpgrade>>,
    /// What lifecycle calls do while the orchestrator cannot acknowledge
    /// events.
    pub event_delivery: crate::delivery::Policy,
    /// How much disk this node promises its sandboxes, and what it keeps free.
    pub disk: crate::diskcap::DiskPolicy,
    /// How far CPU committed to sandboxes may exceed the node's cores
    /// (`--cpu-overcommit`).
    pub cpu_overcommit: f64,
    /// Whether a suspended or stopped sandbox's CPU charge is released while
    /// it has no VM (`--cpu-suspend-release`).
    pub cpu_suspend_release: bool,
    /// The most sandboxes, and VMs of any kind, the node holds at once
    /// (`--max-sandboxes`).
    pub slot_caps: crate::slots::SlotCaps,
    /// The node takes only a leaseholder's sandboxes (`--require-lease`, and
    /// always with vz). The orchestrator checks the lease; the node refuses
    /// anything without a lessee at all.
    pub is_lease_required: bool,
    /// What this node itself reaches beyond the control plane: its object
    /// store, its registries and its resolver, which the pool must not hold.
    pub depends_on: Vec<std::net::IpAddr>,
    /// Public addresses: the uplink and ingress limits.
    pub public: crate::publicip::PublicConfig,
    /// Sandboxes that may boot cold at once (`--cold-boots`); 0 is unlimited.
    pub cold_boots: usize,
    /// How long a boot waits for one of those slots; zero is for ever.
    pub cold_boot_wait: std::time::Duration,
    /// Which shapes are warmed, and how many snapshots are kept.
    pub warm: crate::warm::WarmPolicy,
    /// The shortest interval a sandbox's checkpoints are taken at, whatever
    /// its policy asks, so no tenant can hammer the object store.
    pub checkpoint_min_secs: u64,
}

/// How VMMs are jailed on this node.
#[derive(Debug, Clone)]
pub struct JailConfig {
    pub jailer: PathBuf,
    pub layout: burrow_vmm::JailLayout,
    /// The uids VMMs run as, one per address block.
    pub uids: burrow_vmm::UidRange,
}

impl NodeConfig {
    /// How long a `guest_os` sandbox's agent gets to answer: its OS's own
    /// timeout, or the node's `--agent-timeout` where that is longer.
    pub fn agent_timeout(&self, guest_os: burrow_vmm::GuestOs) -> std::time::Duration {
        guest_os.agent_timeout_at_least(self.min_agent_timeout)
    }

    /// The agent a `guest_os` guest is upgraded to, when this node ships one.
    pub(crate) fn upgrade_for(
        &self,
        guest_os: burrow_vmm::GuestOs,
    ) -> Option<&guestconn::GuestUpgrade> {
        self.guest_upgrades
            .iter()
            .map(Arc::as_ref)
            .find(|upgrade| upgrade.guest_os == guest_os)
    }

    pub(crate) fn builds_dir(&self) -> PathBuf {
        crate::template::builds_dir(&self.data_dir)
    }

    /// What `hypervisor` can do as this node runs it.
    pub(crate) fn capabilities(&self, hypervisor: Hypervisor) -> burrow_vmm::Capabilities {
        let mut capabilities = hypervisor.capabilities();
        if hypervisor == Hypervisor::Firecracker && self.is_firecracker_mmio {
            capabilities.is_drive_hotplug_supported = false;
        }
        capabilities
    }

    pub(crate) fn vmm_overhead_mib(&self, hypervisor: Hypervisor) -> u32 {
        self.vmm_memory_overhead_mib
            .get(&hypervisor)
            .copied()
            .unwrap_or_else(|| hypervisor.default_vmm_overhead_mib())
    }

    /// The cgroup memory ceiling of a guest of `guest_mib` under `hypervisor`.
    pub(crate) fn memory_ceiling_mib(&self, hypervisor: Hypervisor, guest_mib: u32) -> u32 {
        hypervisor.memory_ceiling_mib(guest_mib, self.vmm_overhead_mib(hypervisor))
    }

    /// How a VM under `hypervisor` holding address block `block` is run
    /// here: jailed, as the uid and gid of its own that the block gives it.
    pub(crate) fn backend(&self, hypervisor: Hypervisor, block: u32) -> burrow_vmm::Backend {
        let owner = self.jail_owner(hypervisor, block);
        match hypervisor {
            Hypervisor::Firecracker => {
                burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
                    bin: self.firecracker_bin.clone(),
                    jail: self.jail.as_ref().zip(owner).map(|(jail, (uid, gid))| {
                        burrow_vmm::Jail {
                            jailer: jail.jailer.clone(),
                            layout: jail.layout.clone(),
                            uid,
                            gid,
                        }
                    }),
                    io_engine: self.firecracker_io_engine,
                    is_huge_page_fill_enabled: self.is_firecracker_huge_page_fill_enabled,
                    // Node-wide rather than per VM: a snapshot keeps the
                    // transport it was taken with, and warm snapshots are
                    // shared by sandboxes that may need a volume hotplugged.
                    is_pci_enabled: !self.is_firecracker_mmio,
                })
            }
            Hypervisor::CloudHypervisor => {
                let mut config = self.cloud_hypervisor.clone();
                if let (Some(jail), Some((uid, gid))) = (&mut config.jail, owner) {
                    (jail.uid, jail.gid) = (uid, gid);
                }
                burrow_vmm::Backend::CloudHypervisor(config)
            }
            Hypervisor::Qemu => {
                let mut config = self.qemu.clone();
                if let (Some(jail), Some((uid, gid))) = (&mut config.jail, owner) {
                    (jail.uid, jail.gid) = (uid, gid);
                }
                burrow_vmm::Backend::Qemu(config)
            }
            // A template's machine was provisioned and given its agent when
            // it was built, so a sandbox's clone boots straight to it.
            #[cfg(target_os = "macos")]
            Hypervisor::Vz => burrow_vmm::Backend::Vz(burrow_vmm::VzConfig::default()),
            // Never offered here, so never asked for: serve refuses vz off a Mac.
            #[cfg(not(target_os = "macos"))]
            Hypervisor::Vz => unreachable!("vz is offered on macOS only"),
        }
    }

    /// The jail a VM under `hypervisor` runs in, where it can run in one.
    pub(crate) fn jail_for(&self, hypervisor: Hypervisor) -> Option<&burrow_vmm::JailLayout> {
        // Cloud Hypervisor's own confinement is off only where the operator
        // turned it off: see `--unjailed-cloud-hypervisor`.
        let is_jailed = match hypervisor {
            Hypervisor::Firecracker => true,
            Hypervisor::CloudHypervisor => self.cloud_hypervisor.jail.is_some(),
            Hypervisor::Qemu => self.qemu.jail.is_some(),
            Hypervisor::Vz => false,
        };
        self.jail
            .as_ref()
            .map(|jail| &jail.layout)
            .filter(|_| hypervisor.capabilities().is_jailable && is_jailed)
    }

    /// The uid and gid a jailed VM under `hypervisor` holding address block
    /// `block` runs as, and owns its files as: no other VM on the node has
    /// them.
    pub(crate) fn jail_owner(&self, hypervisor: Hypervisor, block: u32) -> Option<(u32, u32)> {
        self.jail_for(hypervisor)?;
        self.jail.as_ref().map(|jail| jail.uids.owner(block))
    }

    /// What `hypervisor` reports itself as, recorded on the state it writes.
    pub(crate) fn version(&self, hypervisor: Hypervisor) -> &str {
        match hypervisor {
            Hypervisor::Firecracker => &self.firecracker_version,
            Hypervisor::CloudHypervisor => &self.cloud_hypervisor_version,
            Hypervisor::Qemu => &self.qemu_version,
            // Never offered: serve refuses vz until a macOS node exists.
            Hypervisor::Vz => "",
        }
    }

    /// The TPM of the sandbox `id` holding address block `block`, when its
    /// template gives it one. Its uid is the block's, which no other sandbox
    /// on the node holds at the same time.
    pub(crate) fn tpm(&self, id: &str, block: u32) -> burrow_vmm::TpmSpec {
        burrow_vmm::TpmSpec {
            swtpm: self.swtpm.clone(),
            dir: self.tpm_dir(id),
            uid: self.tpm_uid_base + block,
        }
    }

    /// Where `id`'s TPM state is: never in its working directory, which a
    /// jailed VMM owns.
    pub(crate) fn tpm_dir(&self, id: &str) -> PathBuf {
        self.tpm_root().join(id)
    }

    fn tpm_root(&self) -> PathBuf {
        match &self.tpm_state_dir {
            Some(root) => root.clone(),
            None => self.data_dir.join("tpm"),
        }
    }

    /// Where a sandbox's files live.
    ///
    /// Under the jailer this *is* the chroot the VMM is pivoted into, because
    /// everything firecracker touches has to be inside it and every path
    /// burrow hands the API is already relative.
    fn sandbox_dir(&self, id: &str, hypervisor: Hypervisor) -> PathBuf {
        match self.jail_for(hypervisor) {
            Some(jail) => jail.chroot_for(hypervisor, id),
            None => self.data_dir.join("sandboxes").join(id),
        }
    }

    /// Removes a VM's working directory, and under the jail the directory
    /// the chroot sits in.
    pub(crate) async fn remove_workdir(&self, workdir: &Path) -> std::io::Result<()> {
        burrow_vmm::scratch::unmount(workdir);
        remove_shredded(self.tree_of(workdir)).await
    }

    /// The directory holding everything of a VM's whose working directory
    /// is `workdir`: under the jail the one its chroot sits in.
    fn tree_of<'a>(&self, workdir: &'a Path) -> &'a Path {
        match &self.jail {
            Some(jail) => jail.layout.tree_of(workdir),
            None => workdir,
        }
    }

    /// The directory whose filesystem holds sandboxes' disks, which is the
    /// one disk admission measures: the jail's base when there is a jail, the
    /// data directory otherwise.
    pub(crate) fn disk_dir(&self) -> PathBuf {
        match &self.jail {
            Some(jail) if jail.layout.chroot_base.exists() => jail.layout.chroot_base.clone(),
            _ => self.data_dir.clone(),
        }
    }

    /// Where a sandbox's command output is kept: beside its directory rather
    /// than in it, since under the jailer that is the VMM's own root.
    fn command_logs_dir(&self, id: &str) -> PathBuf {
        self.data_dir.join("command-logs").join(id)
    }
}

/// Longest chain of memory layers a restore will consult.
///
/// Every layer is another lookup on the path of a page fault, and diffs
/// accumulate one per suspend. Past this a full snapshot is taken instead,
/// which costs one slow pause and resets the chain.
const MAX_MEMORY_CHAIN: usize = 4;

/// Longest chain a sandbox restored from a snapshot object is left with.
///
/// Past this its chain is flattened behind the create, which is sequential
/// file work the running guest never notices. Lower than [`MAX_MEMORY_CHAIN`]
/// because the chain only grows from here, and a flatten now is cheaper than
/// one under a later suspend. A fork is not held to it: its children are
/// mostly short-lived, so theirs waits for [`MAX_MEMORY_CHAIN`].
const MAX_RESTORED_CHAIN: usize = 2;

/// Rebuilds a sandbox's memory chain from the files in its working directory.
///
/// Used on recovery: a node restart has no in-memory chain, and the files are
/// the authority anyway.
///
/// The directory is enumerated rather than probed up to [`MAX_MEMORY_CHAIN`].
/// That cap is a policy about when to flatten, not a fact about what is on
/// disk: flattening happens *after* the diff that exceeds it is written, and a
/// crash or a failed compaction in that window leaves a chain longer than the
/// cap. Probing to the cap would silently truncate it here and restore the
/// guest from a prefix of its own memory, which is worse than a long chain.
/// What a suspend syncs, in order: the state, the memory it wrote (a diff, or
/// the full image), then the writable disks. The directory follows them.
fn suspend_sync_order(layout: Layout, memory: Option<&str>, drives: Vec<String>) -> Vec<String> {
    std::iter::once(layout.state.to_string())
        .chain(memory.map(str::to_string))
        .chain(drives)
        .collect()
}

async fn discover_memory_chain(workdir: &std::path::Path, layout: Layout) -> Vec<String> {
    let Some(memory) = layout.memory else {
        return Vec::new();
    };
    if !tokio::fs::try_exists(workdir.join(memory))
        .await
        .unwrap_or(false)
    {
        return Vec::new();
    }
    let mut chain = vec![memory.to_string()];

    let Ok(mut entries) = tokio::fs::read_dir(workdir).await else {
        return chain;
    };
    let mut diffs: Vec<usize> = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        if let Some(index) = Layout::diff_index(&entry.file_name().to_string_lossy()) {
            diffs.push(index);
        }
    }
    // Numerically, not by filename: `diff10` sorts before `diff9` as text, and
    // a chain applied out of order restores pages from the wrong generation.
    diffs.sort_unstable();

    // Diffs are numbered by the chain length at the time they were written, so
    // a complete chain is 1, 2, 3… without gaps. A gap means a diff is missing,
    // and the ones past it describe memory that no longer exists on disk;
    // stopping there restores from the last consistent point.
    for (expected, index) in (1..).zip(diffs) {
        if index != expected {
            tracing::warn!(
                workdir = %workdir.display(),
                missing = expected,
                "memory chain has a gap; restoring from what precedes it"
            );
            break;
        }
        chain.push(Layout::diff(index));
    }
    chain
}

/// Sessions kept per sandbox before the oldest are evicted.
///
/// The same bound the guest agent puts on its command history, and for the same
/// reason: a sandbox that is suspended and resumed on a loop would otherwise
/// grow a table for as long as it lives.
const MAX_SESSIONS: usize = 64;

/// How long a usage sample waits on one VMM's limiter counts. The counts are
/// totals, so one missed is caught up on the next sample.
const THROTTLED_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
/// How long a resume or boot that holds its CPU charge waits for its
/// sandbox's VMM slot. The slot is held only across a state transition.
const VMM_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// How a VM started, as recorded on the session it opens.
const STARTED_BOOT: common::SessionStart = common::SessionStart::Boot;
const STARTED_RESTORE: common::SessionStart = common::SessionStart::Restore;
const STARTED_RESUME: common::SessionStart = common::SessionStart::Resume;
/// How one stopped.
const ENDED_SUSPENDED: common::SessionEnd = common::SessionEnd::Suspended;
const ENDED_DELETED: common::SessionEnd = common::SessionEnd::Deleted;
const ENDED_FAILED: common::SessionEnd = common::SessionEnd::Failed;
const ENDED_STOPPED: common::SessionEnd = common::SessionEnd::Stopped;
/// A VMM that exited on its own: cleanly, because its guest reset itself, or
/// not.
const ENDED_GUEST_EXITED: common::SessionEnd = common::SessionEnd::GuestExited;
const ENDED_CRASHED: common::SessionEnd = common::SessionEnd::Crashed;
/// A session that was still open when the node died. Nothing observed when its
/// VM stopped, so its end time stays unset rather than being invented.
const ENDED_UNKNOWN: common::SessionEnd = common::SessionEnd::Unknown;

/// Event kinds, as the log records them. A sandbox's life reads
/// created, started, agent_ready, then stopped and started per suspend and
/// resume, then destroyed; snapshot_created sits wherever a commit happened,
/// and recovered wherever the node restarted.
const EVENT_CREATED: common::EventKind = common::EventKind::Created;
const EVENT_STARTED: common::EventKind = common::EventKind::Started;
const EVENT_AGENT_READY: common::EventKind = common::EventKind::AgentReady;
const EVENT_STOPPED: common::EventKind = common::EventKind::Stopped;
const EVENT_DESTROYED: common::EventKind = common::EventKind::Destroyed;
/// Why a sandbox is destroyed here.
#[derive(Clone, Copy)]
enum Destroy {
    /// Deleted, its stored state with it.
    Deleted,
    /// Not listed here by the store at this generation. Only the local copy
    /// goes.
    Unlisted(u64),
}

/// The generation of every new sandbox's first placement: a create, a fork
/// and a restore from a snapshot all make one.
const FIRST_GENERATION: u64 = 1;
/// A destroyed event's detail for a copy the store no longer lists here, or
/// lists at a newer generation. Anything but a deliberate delete keeps a
/// sandbox the object store can bring back.
const DETAIL_UNLISTED: &str = "unlisted";
const EVENT_SNAPSHOT_CREATED: common::EventKind = common::EventKind::SnapshotCreated;
/// Logged on a node's start for each sandbox it holds, in the state it found
/// it in.
const EVENT_RECOVERED: common::EventKind = common::EventKind::Recovered;
const EVENT_IP_ATTACHED: common::EventKind = common::EventKind::IpAttached;
const EVENT_IP_DETACHED: common::EventKind = common::EventKind::IpDetached;
const EVENT_MEMORY_DISCARDED: common::EventKind = common::EventKind::MemoryDiscarded;
/// Logged when a running sandbox's vCPUs or memory change, so its usage is
/// billed at the new shape from then on.
const EVENT_RESIZED: common::EventKind = common::EventKind::Resized;
/// The detail of an event recovery logs for a VM that was gone when it
/// looked: its figures are the last the node recorded, not a reading.
const DETAIL_LOST: &str = "lost";
const REASON_LOST: &str = "the node stopped without suspending its VM, so its memory is lost; \
                           its disk is kept, and `burrow boot` starts it again";
const REASON_VMM_EXITED: &str = "its VMM exited while it was running, so its memory is lost; \
                                 its disk is kept, and `burrow boot` starts it again";
const REASON_GUEST_EXITED: &str = "its guest shut down or reset itself, so its memory is lost; \
                                   its disk is kept, and `burrow boot` starts it again";
const REASON_MEMORY_UNRESTORABLE: &str = "its memory was saved by a VMM build this node cannot \
                                          restore, so it was discarded and it booted on its disk; \
                                          what it had not written to its disk is lost";
const REASON_MEMORY_DISCARDED: &str = "stopped while suspended, and the guest could not be resumed \
                                       to shut down cleanly, so its memory was discarded and what \
                                       it had not written to its disk is lost";

/// Guest memory when the policy names none.
pub(crate) const DEFAULT_MEM_MIB: u32 = 512;

/// `burrowd --memory-hotplug-max-mib`: the most a sandbox's memory grows to
/// by default, and the most it may ask to.
static MEMORY_HOTPLUG_MAX_MIB: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(DEFAULT_MEMORY_HOTPLUG_MAX_MIB);
pub(crate) const DEFAULT_MEMORY_HOTPLUG_MAX_MIB: u32 = 16_384;
/// How many times its boot memory a sandbox grows to by default. Memory
/// plugged into ZONE_MOVABLE has its page structures, 1/64 of it, allocated
/// from boot memory, so at 16 times a guest spends a quarter of its boot
/// memory describing what was plugged.
const DEFAULT_MEMORY_GROWTH: u32 = 16;

pub fn set_memory_hotplug_max(mib: u32) {
    MEMORY_HOTPLUG_MAX_MIB.store(mib, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn memory_hotplug_max() -> u32 {
    MEMORY_HOTPLUG_MAX_MIB.load(std::sync::atomic::Ordering::Relaxed)
}

/// How far a sandbox of `mem_mib` grows while it runs, `requested` being
/// what its policy asked for and 0 the node's default.
pub(crate) fn max_mem_mib(mem_mib: u32, requested: u32) -> u32 {
    match requested {
        0 => mem_mib
            .saturating_mul(DEFAULT_MEMORY_GROWTH)
            .min(memory_hotplug_max())
            .max(mem_mib),
        n => n.max(mem_mib),
    }
}

/// Whether a guest's memory can grow while it runs: through virtio-mem for
/// Linux, and through ACPI hotplug for Windows, which has no virtio-mem
/// driver and only ever takes memory.
fn can_plug_memory(hypervisor: Hypervisor, guest_os: burrow_vmm::GuestOs) -> bool {
    let capabilities = hypervisor.capabilities();
    match guest_os.profile().memory_hotplug {
        Some(MemoryHotplug::VirtioMem) => capabilities.is_memory_hotplug_supported,
        Some(MemoryHotplug::Acpi) => capabilities.is_acpi_memory_hotplug_supported,
        None => false,
    }
}

/// What a running guest's memory moves in above what it booted with.
fn memory_step_mib(guest_os: burrow_vmm::GuestOs) -> u32 {
    match guest_os.profile().memory_hotplug {
        Some(MemoryHotplug::Acpi) => burrow_vmm::ACPI_MEMORY_BLOCK_MIB,
        _ => burrow_vmm::MEMORY_BLOCK_MIB,
    }
}

/// How many times its vCPUs a sandbox can go up to by default. Each parked
/// vCPU adds a few milliseconds to a guest kernel's boot, for the per-CPU
/// state it sets up, so the default stays at twice.
const DEFAULT_VCPU_GROWTH: u32 = 2;
/// The most vCPUs a sandbox can go up to by default: Firecracker's limit,
/// the lowest of the backends that resize them.
const DEFAULT_VCPU_CEILING_MAX: u32 = 32;

/// Whether a guest's vCPUs can change while it runs: a Linux guest's agent
/// brings online those it booted parked, and a Windows guest is given more
/// through ACPI hotplug.
fn can_resize_vcpus(hypervisor: Hypervisor, guest_os: burrow_vmm::GuestOs) -> bool {
    let capabilities = hypervisor.capabilities();
    match guest_os.profile().vcpu_resize {
        Some(VcpuResize::Online) => capabilities.max_vcpus > 0,
        Some(VcpuResize::Acpi) => capabilities.is_acpi_vcpu_hotplug_supported,
        None => false,
    }
}

/// How far a sandbox of `vcpus` goes while it runs, `requested` being what
/// its policy asked for and 0 the default: twice its vCPUs, within the
/// node's CPU count.
pub(crate) fn max_vcpus(vcpus: u32, requested: u32) -> u32 {
    match requested {
        0 => vcpus
            .saturating_mul(DEFAULT_VCPU_GROWTH)
            .min(node_cpus())
            .min(DEFAULT_VCPU_CEILING_MAX)
            .max(vcpus),
        n => n.max(vcpus),
    }
}

/// The host CPU a guest with vCPUs parked above those online is held to:
/// its vCPUs online and one CPU for its VMM's own threads, which the vCPUs
/// leave free unless the guest brings parked ones online itself. 0 for a
/// guest with none parked.
pub(crate) fn cpu_online_millis(vcpus: u32, max_vcpus: u32) -> u64 {
    match max_vcpus > vcpus {
        true => u64::from(vcpus + 1) * 1000,
        false => 0,
    }
}

/// Why a Windows guest keeps its vCPUs or memory until it boots again.
const WINDOWS_KEEPS: &str = "a Windows guest gives up neither vCPUs nor memory";

/// The root disk sandbox `id` is made with. A build's keeps its image's agent.
pub(crate) fn disk_wanted(
    id: &str,
    guest_os: burrow_vmm::GuestOs,
    mib: u32,
) -> crate::rootdisk::Wanted {
    crate::rootdisk::Wanted {
        mib,
        is_linux: guest_os == burrow_vmm::GuestOs::Linux,
        is_agent_kept: id.starts_with(crate::template::BUILD_SANDBOX_PREFIX),
    }
}

/// The virtio-mem region a VM booting with `boot_mib` gets to grow to
/// `max_mib`: none where its memory cannot change while it runs, and
/// otherwise rounded up to what both backends size a region in.
pub(crate) fn hotplug_region(
    hypervisor: Hypervisor,
    guest_os: burrow_vmm::GuestOs,
    boot_mib: u32,
    max_mib: u32,
) -> u32 {
    if !can_plug_memory(hypervisor, guest_os) {
        return 0;
    }
    max_mib
        .saturating_sub(boot_mib)
        .next_multiple_of(burrow_vmm::MEMORY_REGION_ALIGN_MIB)
}

/// Gives a machine about to boot the smaller shape its guest could not take
/// while it ran.
fn take_pending(resources: &mut common::ResourcePolicy, pending: Option<common::PendingResources>) {
    let Some(pending) = pending else {
        return;
    };
    if pending.vcpus > 0 {
        resources.vcpus = pending.vcpus;
    }
    if pending.mem_mib > 0 {
        resources.mem_mib = pending.mem_mib;
    }
}

/// Fixes the memory of a VM about to boot, or to restore a warm snapshot
/// taken at boot: all of it is boot memory, and it can grow as far as the
/// policy asks or the node's default, where anything can plug it. A limit
/// left below the memory by a change made while shut down rises to it.
#[allow(clippy::result_large_err)]
fn pin_boot_memory(
    resources: &mut common::ResourcePolicy,
    hypervisor: Hypervisor,
    guest_os: burrow_vmm::GuestOs,
) -> Result<(), Status> {
    if resources.mem_mib == 0 {
        resources.mem_mib = DEFAULT_MEM_MIB;
    }
    let mem = resources.mem_mib;
    let requested = resources.max_mem_mib;
    resources.max_mem_mib = match can_plug_memory(hypervisor, guest_os) {
        false if requested > mem => {
            return Err(Status::invalid_argument(format!(
                "max_mem_mib {requested} is more than mem_mib {mem}, and a {guest_os} guest \
                 under {hypervisor} cannot be given memory while it runs"
            )));
        }
        false => mem,
        true => max_mem_mib(mem, requested),
    };
    resources.boot_mem_mib = mem;
    Ok(())
}

/// Fixes the vCPUs a VM about to boot can go up to while it runs: as far as
/// the policy asks or the node's default, where they can change at all.
#[allow(clippy::result_large_err)]
fn pin_boot_vcpus(
    resources: &mut common::ResourcePolicy,
    hypervisor: Hypervisor,
    guest_os: burrow_vmm::GuestOs,
) -> Result<(), Status> {
    let vcpus = resources.vcpus.max(1);
    let requested = resources.max_vcpus;
    resources.max_vcpus = match can_resize_vcpus(hypervisor, guest_os) {
        false if requested > vcpus => {
            return Err(Status::invalid_argument(format!(
                "max_vcpus {requested} is more than vcpus {vcpus}, and a {guest_os} guest under \
                 {hypervisor} cannot change its vCPUs while it runs"
            )));
        }
        false => vcpus,
        true => {
            let limit = hypervisor.capabilities().max_vcpus;
            match max_vcpus(vcpus, requested) {
                max if max > limit => {
                    return Err(Status::invalid_argument(format!(
                        "max_vcpus {max} is more than {hypervisor} boots a guest with, {limit}"
                    )));
                }
                max => max,
            }
        }
    };
    Ok(())
}

/// How long a Windows guest's `slmgr` gets to activate: a KMS host that
/// does not answer holds it for most of a minute per attempt.
const ACTIVATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// The most of an activation status a sandbox's record keeps.
const ACTIVATION_STATUS_MAX: usize = 512;

/// The machine a restore brings a sandbox back as, which only a change made
/// once it runs can move.
#[derive(Debug, Clone, Copy)]
struct RestoredShape {
    hypervisor: Hypervisor,
    guest_os: burrow_vmm::GuestOs,
    vcpus: u32,
    max_vcpus: u32,
    mem_mib: u32,
    boot_mem_mib: u32,
    max_mem_mib: u32,
    disk_mib: u32,
    /// The host CPU it is capped at or reserved, in thousandths, which its
    /// vCPUs may not go below.
    cpu_floor_millis: u64,
}

/// What a restored sandbox is changed to once it runs; each field set differs
/// from the shape it restored at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Reshape {
    vcpus: Option<u32>,
    mem_mib: Option<u32>,
    disk_mib: Option<u32>,
}

impl Reshape {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// `resources` as they are once the change is made.
    fn applied(&self, mut resources: common::ResourcePolicy) -> common::ResourcePolicy {
        resources.vcpus = self.vcpus.unwrap_or(resources.vcpus);
        resources.mem_mib = self.mem_mib.unwrap_or(resources.mem_mib);
        resources.disk_mib = self.disk_mib.unwrap_or(resources.disk_mib);
        resources
    }
}

/// The change from `from` to `wanted` that a restored guest can take while it
/// runs, or why it cannot: memory moves only within the virtio-mem region it
/// restored with, a disk only grows, and vCPUs change only where the
/// hypervisor hotplugs them. A field of 0 keeps what `from` has.
#[allow(clippy::result_large_err)]
fn plan_reshape(
    what: &str,
    from: &RestoredShape,
    wanted: &common::ResourcePolicy,
) -> Result<Reshape, Status> {
    let pick = |want: u32, current: u32| (want != 0 && want != current).then_some(want);
    let reshape = Reshape {
        vcpus: pick(wanted.vcpus, from.vcpus),
        mem_mib: pick(wanted.mem_mib, from.mem_mib),
        disk_mib: pick(wanted.disk_mib, from.disk_mib),
    };
    if wanted.max_mem_mib != 0 && wanted.max_mem_mib != from.max_mem_mib {
        return Err(Status::invalid_argument(format!(
            "{what} keeps the max_mem_mib it restores with, {} MiB; leave max_mem_mib unset",
            from.max_mem_mib
        )));
    }
    if wanted.max_vcpus != 0 && wanted.max_vcpus != from.max_vcpus {
        return Err(Status::invalid_argument(format!(
            "{what} keeps the max_vcpus it restores with, {}; leave max_vcpus unset",
            from.max_vcpus
        )));
    }
    if reshape.is_empty() {
        return Ok(reshape);
    }
    let profile = from.guest_os.profile();
    if !profile.can_reshape_restored {
        return Err(Status::failed_precondition(format!(
            "{what} of a {} guest keeps its source's {} vcpu / {} MiB / {} MiB disk; leave \
             vcpus, mem_mib and disk_mib unset",
            from.guest_os, from.vcpus, from.mem_mib, from.disk_mib
        )));
    }
    if !profile.can_shrink_running {
        let shrinks = [
            ("vcpus", reshape.vcpus, from.vcpus),
            ("mem_mib", reshape.mem_mib, from.mem_mib),
        ];
        if let Some((field, Some(want), current)) = shrinks
            .into_iter()
            .find(|(_, want, current)| want.is_some_and(|want| want < *current))
        {
            return Err(Status::failed_precondition(format!(
                "{what} restores a Windows guest at {field} {current}, and {WINDOWS_KEEPS} \
                 while it runs; ask for at least {current} instead of {want}, or shut it \
                 down and boot it smaller"
            )));
        }
    }
    let capabilities = from.hypervisor.capabilities();
    if let Some(mib) = reshape.disk_mib {
        if mib < from.disk_mib {
            return Err(Status::failed_precondition(format!(
                "{what} restores a {} MiB disk, and a running guest's disk only grows; ask for \
                 at least {} MiB",
                from.disk_mib, from.disk_mib
            )));
        }
        if !capabilities.is_live_disk_growth_supported {
            return Err(Status::failed_precondition(format!(
                "{} cannot grow a running guest's disk; {what} keeps its {} MiB",
                from.hypervisor, from.disk_mib
            )));
        }
    }
    if let Some(vcpus) = reshape.vcpus {
        if !can_resize_vcpus(from.hypervisor, from.guest_os) {
            return Err(Status::failed_precondition(format!(
                "a {} guest under {} on this node cannot change its vCPUs while it runs; {what} \
                 keeps its {}",
                from.guest_os, from.hypervisor, from.vcpus
            )));
        }
        if vcpus > from.max_vcpus {
            return Err(Status::failed_precondition(format!(
                "{what} restores a guest that can go up to {} vCPUs (its max_vcpus); {vcpus} \
                 were asked for",
                from.max_vcpus
            )));
        }
        if from.cpu_floor_millis > u64::from(vcpus) * 1000 {
            return Err(Status::failed_precondition(format!(
                "{what} is capped at or reserved {} cpus, more than {vcpus} vcpus; lower its \
                 cpus or reserved_cpus with them",
                cpus_text(from.cpu_floor_millis)
            )));
        }
    }
    if let Some(mib) = reshape.mem_mib {
        let region = hotplug_region(
            from.hypervisor,
            from.guest_os,
            from.boot_mem_mib,
            from.max_mem_mib,
        );
        if region == 0 {
            return Err(Status::failed_precondition(format!(
                "{what} restores a guest with no room to plug memory into; it keeps its {} MiB",
                from.mem_mib
            )));
        }
        if mib < from.boot_mem_mib {
            return Err(Status::failed_precondition(format!(
                "{what} restores a guest that booted with {} MiB, and a running guest cannot go \
                 below the memory it booted with",
                from.boot_mem_mib
            )));
        }
        if mib > from.max_mem_mib {
            return Err(Status::failed_precondition(format!(
                "{what} restores a guest that can grow to {} MiB while it runs (its \
                 max_mem_mib); {mib} MiB was asked for",
                from.max_mem_mib
            )));
        }
        let step = memory_step_mib(from.guest_os);
        if !(mib - from.boot_mem_mib).is_multiple_of(step) {
            return Err(Status::invalid_argument(format!(
                "a running {} guest's memory moves in steps of {step} MiB above the {} MiB it \
                 booted with",
                from.guest_os, from.boot_mem_mib
            )));
        }
    }
    Ok(reshape)
}

/// How long a macOS guest gets to resize its APFS container, which takes
/// minutes on a busy Mac; the sandbox's own client gives up after the agent
/// timeout.
const CONTAINER_RESIZE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

async fn container_agent(guest: GuestAddr) -> Result<GuestClient<Channel>, Status> {
    guestconn::connect(guest, CONTAINER_RESIZE_TIMEOUT)
        .await
        .map_err(|err| Status::internal(format!("reaching the agent: {err}")))
}

/// The file a sandbox's writable disk is, which is all a stopped sandbox is.
fn disk_file(guest_os: burrow_vmm::GuestOs) -> &'static str {
    crate::macnode::disk_file(guest_os).unwrap_or(crate::rootdisk::ROOT_DISK)
}

/// A disk's size in MiB, as a record states it.
fn size_mib(path: &Path) -> u32 {
    u32::try_from(crate::rootdisk::provisioned_bytes(path).div_ceil(burrow_common::disk::MIB))
        .unwrap_or(u32::MAX)
}

/// The clocks an `UpdateLifetime` moves; `None` leaves one as it is.
#[derive(Default)]
pub struct Lifetimes {
    pub max_lifetime_secs: Option<u64>,
    pub idle_suspend_secs: Option<u64>,
    pub suspended_ttl_secs: Option<u64>,
    pub snapshot_expiration_secs: Option<u64>,
    pub snapshot_keep_last: Option<u32>,
    pub is_evicted_snapshot_kept: Option<bool>,
    pub checkpoint_secs: Option<u64>,
    pub is_memory_checkpointed: Option<bool>,
}

/// What became of each field of a resources update, `None` for a field not
/// asked for.
#[derive(Debug, Default)]
pub struct ResourcesUpdated {
    pub vcpus: Option<ResourceOutcome>,
    pub mem_mib: Option<ResourceOutcome>,
    pub disk_mib: Option<ResourceOutcome>,
    /// The root filesystem's size as the guest reported it after a disk
    /// change, or 0 when no guest has seen the disk yet.
    pub filesystem_bytes: u64,
    pub limits: Option<LimitsOutcome>,
}

/// The host limits a resources update asks for; `None` leaves one as it is.
#[derive(Default)]
pub struct LimitsUpdate {
    pub cpus: Option<f64>,
    pub reserved_cpus: Option<f64>,
    pub cpu_shares: Option<u32>,
    pub cpuset_cpus: Option<String>,
    pub blkio_weight: Option<u32>,
}

impl LimitsUpdate {
    pub fn is_empty(&self) -> bool {
        self.cpus.is_none()
            && self.reserved_cpus.is_none()
            && self.cpu_shares.is_none()
            && self.cpuset_cpus.is_none()
            && self.blkio_weight.is_none()
    }

    fn apply(self, resources: &mut common::ResourcePolicy) {
        if let Some(cpus) = self.cpus {
            resources.cpus = cpus;
        }
        if let Some(reserved) = self.reserved_cpus {
            resources.reserved_cpus = reserved;
        }
        if let Some(shares) = self.cpu_shares {
            resources.cpu_shares = shares;
        }
        if let Some(cpuset) = self.cpuset_cpus {
            resources.cpuset_cpus = cpuset;
        }
        if let Some(weight) = self.blkio_weight {
            resources.blkio_weight = weight;
        }
    }
}

/// The host CPUs this node has.
pub(crate) fn node_cpus() -> u32 {
    std::thread::available_parallelism().map_or(0, |n| n.get() as u32)
}

/// The disk and CPU a new sandbox is charged until it is registered and
/// counted on its own, which its caller drops it after.
pub(crate) struct Admitted {
    _disk: crate::diskcap::Admitted,
    _cpu: CpuAdmitted,
}

/// CPU charged to a sandbox being created, or to a standby, until it is
/// dropped.
pub(crate) struct CpuAdmitted {
    admitted: Arc<std::sync::Mutex<u64>>,
    millis: u64,
}

impl Drop for CpuAdmitted {
    fn drop(&mut self) {
        *self.admitted.lock().unwrap() -= self.millis;
    }
}

/// The CPU a sandbox of `resources` is charged, in thousandths of a CPU.
fn charge_of(resources: &common::ResourcePolicy) -> u64 {
    use burrow_common::cpu;
    cpu::charge_millis(
        resources.vcpus,
        cpu::cap_millis(resources.cpus),
        cpu::cap_millis(resources.reserved_cpus),
    )
}

/// Refuses `more` CPU on a node of `cores` that has `committed`, all in
/// thousandths of a CPU but the cores.
#[allow(clippy::result_large_err)]
fn cpu_fit(cores: u32, overcommit: f64, committed: u64, more: u64) -> Result<(), Status> {
    let capacity = burrow_common::cpu::capacity_millis(cores, overcommit);
    if committed + more <= capacity {
        return Ok(());
    }
    let has = if overcommit == 1.0 {
        format!("{cores} CPUs")
    } else {
        format!("{cores} CPUs overcommitted to {}", cpus_text(capacity))
    };
    Err(burrow_common::cpu::cpu_refusal(format!(
        "this node has {has} and {} committed; {} more do not fit",
        cpus_text(committed),
        cpus_text(more)
    )))
}

/// The cgroup limits a sandbox's resources ask for, under a memory ceiling.
pub(crate) fn cgroup_limits(
    resources: &common::ResourcePolicy,
    memory_mib: u32,
) -> burrow_vmm::Limits {
    use burrow_common::cpu;
    let cap = cpu::cap_millis(resources.cpus);
    let reserve = cpu::cap_millis(resources.reserved_cpus);
    let charge = cpu::charge_millis(resources.vcpus, cap, reserve);
    burrow_vmm::Limits {
        cpu_max_millis: cap,
        cpu_online_millis: cpu_online_millis(resources.vcpus.max(1), resources.max_vcpus),
        cpu_reserve_millis: reserve,
        cpu_weight: cpu::shares_to_weight(cpu::shares(resources.cpu_shares, charge)),
        cpuset_cpus: resources.cpuset_cpus.clone(),
        io_weight: match resources.blkio_weight {
            0 => 0,
            weight => cpu::blkio_to_io_weight(weight),
        },
        memory_mib,
        pids_max: 0,
    }
}

/// Starts a sandbox's `cpus` cap on a VMM whose guest has answered. A VMM
/// boots and restores without it, since a cap below its vCPUs can stall a
/// kernel boot past the agent's deadline.
fn start_cpu_cap(vm: &Vm, limits: &burrow_vmm::Limits, sandbox: &str) {
    if limits.cpu_cap_millis() == 0 {
        return;
    }
    if let Err(err) = vm.set_limits(limits) {
        tracing::error!(sandbox, %err, "the sandbox's host cpu cap was NOT applied");
    }
}

/// Whether a policy names a host CPU or IO limit, which a Mac node has no
/// cgroup to enforce.
fn has_host_limits(resources: &common::ResourcePolicy) -> bool {
    resources.cpus > 0.0
        || resources.reserved_cpus > 0.0
        || resources.cpu_shares > 0
        || !resources.cpuset_cpus.is_empty()
        || resources.blkio_weight > 0
}

fn outcome(change: ResourceChange, previous: u32, value: u32) -> ResourceOutcome {
    ResourceOutcome {
        change: change as i32,
        previous,
        value,
        reason: String::new(),
    }
}

/// A field that could not be applied, reported rather than failing the call:
/// what the sandbox's state or hypervisor rules out, or what the node has no
/// room for. Anything else is an error.
#[allow(clippy::result_large_err)]
fn refused(err: Status, previous: u32) -> Result<ResourceOutcome, Status> {
    match err.code() {
        tonic::Code::FailedPrecondition | tonic::Code::ResourceExhausted => Ok(ResourceOutcome {
            change: ResourceChange::Refused as i32,
            previous,
            value: previous,
            reason: err.message().to_string(),
        }),
        _ => Err(err),
    }
}

fn throttled_of(record: &common::Sandbox) -> burrow_vmm::Throttled {
    burrow_vmm::Throttled {
        egress: record.egress_throttled,
        ingress: record.ingress_throttled,
        disk: record.disk_throttled,
    }
}

/// `record` with its totals replaced by `usage`, if given.
fn with_totals(mut record: common::Sandbox, usage: Option<Usage>) -> common::Sandbox {
    if let Some(usage) = usage {
        record.cpu_usage_usec = usage.cpu_usec;
        record.rx_bytes = usage.rx_bytes;
        record.tx_bytes = usage.tx_bytes;
        record.egress_throttled = usage.throttled.egress;
        record.ingress_throttled = usage.throttled.ingress;
        record.disk_throttled = usage.throttled.disk;
    }
    record
}

/// What a sandbox has consumed, and the raw readings the totals came from.
///
/// The totals span every VM the sandbox has run; the readings do not, because
/// a resume builds a fresh cgroup and a firewall re-render rebuilds the byte
/// counters. Keeping both is what turns a series of counters that restart at
/// zero into one figure that only goes up.
#[derive(Debug, Clone, Copy, Default)]
struct Usage {
    cpu_usec: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    last_cpu: u64,
    last_rx: u64,
    last_tx: u64,
    /// Times the NIC's and the drives' limiters held the guest back, and the
    /// running VM's own count as last read.
    throttled: burrow_vmm::Throttled,
    last_throttled: burrow_vmm::Throttled,
}

impl Usage {
    /// Folds a set of raw readings into the running totals.
    ///
    /// A reading below the last one came from a counter that was replaced
    /// rather than rewound (a resume builds a new cgroup, a re-render rebuilds
    /// the byte counters), so the whole of it is new.
    fn advance(&mut self, cpu: Option<u64>, traffic: Option<firewall::Traffic>) {
        fn delta(raw: u64, last: u64) -> u64 {
            if raw >= last { raw - last } else { raw }
        }
        if let Some(raw) = cpu {
            self.cpu_usec = self.cpu_usec.saturating_add(delta(raw, self.last_cpu));
            self.last_cpu = raw;
        }
        if let Some(raw) = traffic {
            self.rx_bytes = self
                .rx_bytes
                .saturating_add(delta(raw.rx_bytes, self.last_rx));
            self.last_rx = raw.rx_bytes;
            self.tx_bytes = self
                .tx_bytes
                .saturating_add(delta(raw.tx_bytes, self.last_tx));
            self.last_tx = raw.tx_bytes;
        }
    }

    /// Folds a VM's limiter counts into the totals. A count below the last
    /// one is a new VM's, counted from zero.
    fn advance_throttled(&mut self, raw: burrow_vmm::Throttled) {
        let delta = |raw: u64, last: u64| if raw >= last { raw - last } else { raw };
        self.throttled.egress = self
            .throttled
            .egress
            .saturating_add(delta(raw.egress, self.last_throttled.egress));
        self.throttled.ingress = self
            .throttled
            .ingress
            .saturating_add(delta(raw.ingress, self.last_throttled.ingress));
        self.throttled.disk = self
            .throttled
            .disk
            .saturating_add(delta(raw.disk, self.last_throttled.disk));
        self.last_throttled = raw;
    }

    /// Takes a reading as the new baseline without counting it: bytes that
    /// reached a sandbox with no VM to deliver them to.
    fn rebase(&mut self, traffic: firewall::Traffic) {
        self.last_rx = traffic.rx_bytes;
        self.last_tx = traffic.tx_bytes;
    }
}

/// How far this VM's agent handshake has got.
///
/// A warm create does not wait for it, so it is a piece of state a sandbox can
/// be observed in rather than a step inside a function.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Handshake {
    /// The VM is up and the guest has not answered yet.
    Pending,
    /// The guest answered: its address, entropy and clock are its own.
    Done,
    /// It never answered, and this is what that looked like. Terminal for this
    /// VM: only a resume, which handshakes for itself, clears it.
    Failed(String),
}

const SCROLL_ASK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const CLOCK_SYNC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
const CLOCK_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// How far the node's wall clock may move against its monotonic one between
/// checks before guests are synced at once.
const CLOCK_JUMP: std::time::Duration = std::time::Duration::from_secs(1);

/// Whether guest clocks are due a sync, given the node's monotonic and wall
/// clocks at the last one and now.
fn clocks_due(
    last: (std::time::Instant, std::time::SystemTime),
    now: (std::time::Instant, std::time::SystemTime),
) -> bool {
    let steady = now.0.duration_since(last.0);
    if steady >= CLOCK_SYNC_INTERVAL {
        return true;
    }
    match now.1.duration_since(last.1) {
        Ok(wall) => wall.abs_diff(steady) > CLOCK_JUMP,
        Err(_) => true,
    }
}

/// A handshake that has already happened, for every path that waits for one.
fn settled() -> Arc<tokio::sync::watch::Sender<Handshake>> {
    Arc::new(tokio::sync::watch::channel(Handshake::Done).0)
}

/// Everything a half-provisioned sandbox is holding, given back unless the
/// create reaches the end.
///
/// A create takes an address lease, volume claims, a working directory, a tap
/// and finally a VMM, and every failure between the first of those and the
/// record being handed back has to undo all of them. Written out per error
/// path, that is five copies of the same five lines, and the one that gets
/// forgotten leaks an address and an interface for the life of the node.
///
/// So the guard owns the cleanup and the success path is what has to say
/// something, by calling [`Self::keep`]. Release is deliberately explicit
/// rather than done from `Drop`: the ordering matters (the VMM must die before
/// its tap goes, and the workdir must not be removed while firecracker is
/// still in it), and a create that returns before its directory is gone can be
/// retried straight into the middle of its own cleanup. `Drop` is left as the
/// backstop that says loudly when a path forgot.
/// `work`'s output and how long it took.
async fn timed<T>(work: impl std::future::Future<Output = T>) -> (T, std::time::Duration) {
    let began = std::time::Instant::now();
    (work.await, began.elapsed())
}

/// What the firewall needs of a sandbox, which a create has before its VM.
#[derive(Clone)]
struct Ruled {
    id: String,
    tap: String,
    lease: Lease,
    hypervisor: Hypervisor,
    record: common::Sandbox,
    rules: Rules,
}

/// Which of its rules a sandbox ruled ahead brings to the ruleset.
#[derive(Clone, PartialEq, Eq)]
enum Rules {
    /// All of its own.
    Own,
    /// A standby's: those every policy shares, none of which accepts.
    Standby,
    /// The rest of its own, for a sandbox that took over the standby named,
    /// whose rules are in place.
    TakenOver(String),
}

impl Ruled {
    fn of(sandbox: &RunningSandbox) -> Self {
        Self {
            id: sandbox.id().to_string(),
            tap: sandbox.tap.clone(),
            lease: sandbox.lease,
            hypervisor: sandbox.hypervisor,
            record: sandbox.record(),
            rules: Rules::Own,
        }
    }

    fn id(&self) -> &str {
        &self.id
    }

    fn record(&self) -> common::Sandbox {
        self.record.clone()
    }
}

struct Provisioning<'a> {
    manager: &'a SandboxManager,
    id: String,
    workdir: PathBuf,
    /// `None` until the tap is up; taken back out once the sandbox owns it.
    tap: Option<String>,
    /// `None` until the VM boots or restores.
    vm: Option<Vm>,
    /// A warm create's dial to its guest, started as the VM came up.
    dialing: Option<guestconn::Dialing>,
    /// A cold boot's slot, until its guest's agent accepts.
    cold_boot: Option<crate::coldboot::ColdBoot>,
    is_kept: bool,
}

impl<'a> Provisioning<'a> {
    /// Starts guarding a create that has already taken its lease and claims.
    fn new(manager: &'a SandboxManager, id: &str, workdir: &Path) -> Self {
        Self {
            manager,
            id: id.to_string(),
            workdir: workdir.to_path_buf(),
            tap: None,
            vm: None,
            dialing: None,
            cold_boot: None,
            is_kept: false,
        }
    }

    /// The VM this create started, which it has by the time anything asks.
    fn vm(&self) -> &Vm {
        self.vm
            .as_ref()
            .expect("the vm is recorded before anything uses it")
    }

    fn vm_mut(&mut self) -> &mut Vm {
        self.vm
            .as_mut()
            .expect("the vm is recorded before anything uses it")
    }

    /// Gives everything back and turns `err` into the create's answer.
    ///
    /// Every failure path goes through here, so the order below is the only
    /// order teardown happens in.
    async fn fail(mut self, err: Status) -> Status {
        self.cold_boot = None;
        if let Some(dialing) = self.dialing.take() {
            dialing.abort();
        }
        if let Some(vm) = self.vm.take() {
            let _ = vm.kill().await;
        }
        if let Some(tap) = self.tap.take() {
            tap::delete(&tap).await;
        }
        // Before the lease goes back, so its next holder never inherits them.
        // Unconditional: a create dropped part way may have ruled ahead
        // without ever hearing back.
        self.manager.unrule(&self.id).await;
        self.manager.release_lease(&self.id).await;
        self.manager.volumes.release_all(&self.id);
        let _ = self.manager.config.remove_workdir(&self.workdir).await;
        let _ = tokio::fs::remove_dir_all(self.manager.config.tpm_dir(&self.id)).await;
        let _ = tokio::fs::remove_dir_all(self.manager.config.command_logs_dir(&self.id)).await;
        self.is_kept = true;
        err
    }

    /// The create succeeded: the sandbox owns all of this now.
    fn keep(mut self) -> Option<Vm> {
        self.is_kept = true;
        self.vm.take()
    }
}

impl Drop for Provisioning<'_> {
    fn drop(&mut self) {
        if self.is_kept {
            return;
        }
        // Reached only if a path added later returns without going through
        // `fail`. Cleaning up from here cannot be awaited, so it is spawned
        // and the node is told: a leaked lease and tap is a bug worth a log
        // line even when the spawn puts them back.
        tracing::error!(
            sandbox = self.id,
            "a create returned without releasing what it had provisioned"
        );
        let (manager, id, tap, workdir) = (
            self.manager.clone(),
            self.id.clone(),
            self.tap.take(),
            self.workdir.clone(),
        );
        if let Some(dialing) = self.dialing.take() {
            dialing.abort();
        }
        let vm = self.vm.take();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Some(vm) = vm {
                    let _ = vm.kill().await;
                }
                if let Some(tap) = tap {
                    tap::delete(&tap).await;
                }
                manager.unrule(&id).await;
                manager.release_lease(&id).await;
                manager.volumes.release_all(&id);
                let _ = manager.config.remove_workdir(&workdir).await;
                let _ = tokio::fs::remove_dir_all(manager.config.tpm_dir(&id)).await;
            });
        }
    }
}

/// Runs a warm create's handshake behind the create that started it.
///
/// The guest is still told its address, given fresh entropy and set to the
/// host's clock before anything can run inside it, because
/// [`RunningSandbox::agent`] waits for this to settle. Only the waiting moves:
/// the caller gets its record as soon as the VM is up.
///
/// Bounded as a whole, because the watch this settles is what everything else
/// waits on: a guest that hangs half way through a handshake must become an
/// error on the next call rather than a call that never returns.
///
/// `grow_to` is the size of a root disk grown under the guest before it
/// handshook, whose filesystem it grows to fill before the sandbox is ready.
/// `dialing` is a connect to the guest already started, which is used rather
/// than dialling again.
fn spawn_handshake(
    manager: &SandboxManager,
    sandbox: &Arc<RunningSandbox>,
    request: burrow_proto::guest::v1::HandshakeRequest,
    grow_to: Option<u64>,
    dialing: Option<guestconn::Dialing>,
    timeout: std::time::Duration,
    warm: Option<WarmOrigin>,
) {
    let id = sandbox.id.clone();
    let guest = GuestAddr::in_workdir(&sandbox.workdir);
    let signal = sandbox.handshake.clone();
    let manager = manager.clone();
    // Weak: a sandbox deleted while its guest is still waking must not be kept
    // alive by the task that was going to talk to it.
    let weak = Arc::downgrade(sandbox);
    let guest_os = sandbox.guest_os();
    let upgrade = manager.config.upgrade_for(guest_os).cloned();
    let console = sandbox.workdir.clone();
    let handshake = async move {
        let began = std::time::Instant::now();
        // Which step the deadline caught, so a guest that never came up says
        // whether its vsock never accepted or its agent never answered.
        let step = std::sync::Mutex::new("waiting for the guest's vsock to accept");
        // An upgrade has its own bound on top, for the new agent's first
        // launch.
        let phases = std::sync::Mutex::new(burrow_vmm::Phases::start());
        let guest_timing = std::sync::Mutex::new(None);
        let reached = std::sync::Mutex::new(Reached::Nothing);
        let mut bound = timeout + guestconn::UPGRADE_TIMEOUT;
        // A guest restarting for its name boots again, on top.
        if guest_os.profile().restarts_for_name {
            bound += guestconn::RESTART_TIMEOUT + timeout;
        }
        let dial = dialing.as_ref().map(guestconn::Dialing::abort_handle);
        let handshaking = tokio::time::timeout(bound, async {
            let (agent, accepted_at) = match dialing {
                Some(dialing) => dialing.await??,
                None => guestconn::connect_when_ready(guest.clone(), timeout).await?,
            };
            if let Some(accepted_at) = accepted_at {
                phases
                    .lock()
                    .unwrap()
                    .add("vsock", accepted_at.duration_since(began));
            }
            phases.lock().unwrap().mark("dial");
            *reached.lock().unwrap() = Reached::Accepted;
            *step.lock().unwrap() = "waiting for the agent to answer the handshake";
            let (mut agent, response) =
                guestconn::handshake_upgrading(agent, guest, request, upgrade.as_ref(), timeout)
                    .await?;
            *reached.lock().unwrap() = Reached::Answered;
            phases.lock().unwrap().mark("handshake");
            *guest_timing.lock().unwrap() = response.timing;
            let features = response.features;
            if let Some(size_bytes) = grow_to {
                *step.lock().unwrap() = "waiting for the guest to grow its filesystem";
                grow_root_disk(&mut agent, &id, size_bytes).await?;
                phases.lock().unwrap().mark("grow");
            }
            Ok::<_, anyhow::Error>((agent, features))
        });
        // A guest whose kernel crashed will never answer, so it is given up on
        // at once rather than at the deadline.
        let outcome = tokio::select! {
            handshook = handshaking => match handshook {
                Ok(outcome) => outcome,
                Err(_) => Err(anyhow::anyhow!(
                    "stalled {} after {timeout:?}",
                    step.lock().unwrap()
                )),
            },
            crashed = guestconn::kernel_crashed(&console) => Err(crashed),
        };
        if let Some(dial) = dial {
            dial.abort();
        }

        let is_snapshot_suspect = outcome
            .as_ref()
            .is_err_and(|err| warm.is_some() && is_snapshot_suspect(*reached.lock().unwrap(), err));
        let outcome = match (outcome, warm.as_ref().filter(|_| is_snapshot_suspect)) {
            (Err(err), Some(origin)) => match weak.upgrade() {
                Some(sandbox) => match manager.boot_cold_after_warm(&sandbox, origin, &err).await {
                    ColdFallback::NotTried => Err(err),
                    ColdFallback::Booted => return,
                    ColdFallback::Failed(reason) => Err(anyhow::anyhow!(reason)),
                },
                None => Err(err),
            },
            (outcome, _) => outcome,
        };
        let (state, ready) = match outcome {
            Ok(ready) => (Handshake::Done, Some(ready)),
            Err(err) => (Handshake::Failed(error_chain(&*err)), None),
        };
        let sandbox = weak.upgrade();
        // The channel this was made on is the one the first exec would
        // otherwise have to dial for itself, so it is in place before anything
        // waiting on the verdict wakes and looks for one.
        let mut channel = match &sandbox {
            Some(sandbox) => Some(sandbox.agent_channel.lock().await),
            None => None,
        };
        // The sandbox may have been resumed under this task, and a resume
        // handshakes for itself, so a verdict on the VM this task was watching
        // is only recorded while that VM's handshake is still the open one.
        // Checked and written together, or the resume's verdict could be
        // overwritten by this one.
        let recorded = signal.send_if_modified(|current| {
            if *current != Handshake::Pending {
                return false;
            }
            *current = state.clone();
            true
        });
        if recorded
            && let (Some(sandbox), Some(channel), Some((agent, features))) =
                (&sandbox, channel.as_mut(), ready)
        {
            **channel = Some(agent);
            *sandbox.agent_features.lock().await = Some(features);
        }
        drop(channel);

        let Some(sandbox) = sandbox else {
            return;
        };
        match state {
            Handshake::Done if recorded => {
                if let Some(vm) = &*sandbox.vm.lock().await {
                    let limits = sandbox.spec.lock().unwrap().limits.clone();
                    start_cpu_cap(vm, &limits, &id);
                }
                manager.emit(&sandbox, EVENT_AGENT_READY, "").await;
                let mut phases = phases.into_inner().unwrap();
                phases.mark("ready");
                let guest = guest_timing.into_inner().unwrap().unwrap_or_default();
                tracing::info!(
                    sandbox = id,
                    total_ms = began.elapsed().as_millis() as u64,
                    %phases,
                    guest_parked_us = guest.parked_us,
                    guest_accept_to_call_us = guest.accept_to_call_us,
                    guest_reseed_us = guest.reseed_us,
                    guest_clock_us = guest.clock_us,
                    guest_trust_us = guest.trust_us,
                    guest_network_us = guest.network_us,
                    guest_handshake_us = guest.total_us,
                    "handshake timing"
                );
            }
            Handshake::Failed(err) if recorded => {
                // A sandbox deleted under its handshake lost its VM to the
                // delete, which says nothing about the guest or the snapshot.
                // One still registering is not deleted, and is reclaimed once
                // it is registered.
                let is_registered = manager.sandboxes.lock().await.contains_key(&id);
                let is_deleted = !is_registered && !manager.creating.lock().await.contains_key(&id);
                if is_deleted {
                    tracing::info!(sandbox = id, err, "deleted before its guest handshook");
                    return;
                }
                // Loud, and with the console, because nothing else will report
                // it: the create it belonged to has already returned.
                let (reason, has_vm) = match &mut *sandbox.vm.lock().await {
                    Some(vm) => (no_agent_reason(vm, NoAgent::Stalled(err)).await, true),
                    None => (err, false),
                };
                tracing::error!(sandbox = id, reason, "the guest agent never came up");
                if let Some(warm) = warm.as_ref().filter(|_| is_snapshot_suspect && has_vm)
                    && let Ok(restored) =
                        crate::warm::Restored::of(&sandbox.workdir.join(sandbox.layout().state))
                {
                    manager
                        .discard_failed_warm(warm, &restored, "its restored guest never came up")
                        .await;
                }
                // This task is the one place that knows the guest has been
                // given up on: nothing else is waiting to fail the create,
                // which returned as soon as the VM was up.
                drop(sandbox);
                manager.stop_unconfirmed(&id).await;
            }
            _ => {}
        }
    };
    tokio::spawn(handshake.in_current_span());
}

/// Has the guest grow its root filesystem to `size_bytes`.
async fn grow_root_disk(
    agent: &mut GuestClient<Channel>,
    id: &str,
    size_bytes: u64,
) -> Result<(), Status> {
    agent
        .root_disk(burrow_proto::guest::v1::RootDiskRequest {
            op: burrow_proto::guest::v1::root_disk_request::Op::Grow as i32,
            size_bytes,
            ..Default::default()
        })
        .instrument(tracing::info_span!(
            "grow_root_disk",
            sandbox = id,
            size_bytes
        ))
        .await
        .map(drop)
}

/// How far a handshake got before it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reached {
    Nothing,
    /// The guest's vsock accepted.
    Accepted,
    /// The agent answered the handshake.
    Answered,
}

/// Whether a failed warm handshake says the snapshot restored a broken guest:
/// its kernel crashed, its vsock never accepted, or the connection failed
/// under the handshake before the agent answered it with anything. An agent
/// that answered, even with an error, came up, and a handshake that went quiet
/// after the guest accepted is as likely an overloaded node as a broken
/// snapshot.
fn is_snapshot_suspect(reached: Reached, err: &anyhow::Error) -> bool {
    if err.is::<guestconn::KernelCrashed>() {
        return true;
    }
    match reached {
        Reached::Nothing => true,
        Reached::Accepted => err
            .downcast_ref::<tonic::Status>()
            .is_some_and(|status| std::error::Error::source(status).is_some()),
        Reached::Answered => false,
    }
}

/// What became of a warm create whose restored guest never came up.
#[derive(Debug, PartialEq, Eq)]
enum ColdFallback {
    /// Not booted cold: the sandbox is gone, or is not one that can be.
    NotTried,
    Booted,
    /// The cold boot failed too, for this reason.
    Failed(String),
}

/// How long after discarding a warm snapshot whose guest never came up the
/// node keeps the next one of the same shape whatever its guests do, so an
/// environment that fails every guest does not rebuild it over and over.
const WARM_DISCARD_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(300);

/// Says whether a snapshot in `dir` may be discarded at `now`, and if so
/// counts this as its shape's discard.
fn may_discard_warm(
    discards: &mut HashMap<PathBuf, std::time::Instant>,
    dir: &Path,
    now: std::time::Instant,
) -> bool {
    if discards
        .get(dir)
        .is_some_and(|at| now.duration_since(*at) < WARM_DISCARD_COOLDOWN)
    {
        return false;
    }
    discards.insert(dir.to_path_buf(), now);
    true
}

/// Refused restores of one warm snapshot in a row before it is discarded. A
/// broken snapshot is refused every time, while a refusal the host caused,
/// such as a tap that went missing under load, is followed by a restore that
/// works and starts the count over.
const WARM_RESTORE_FAILURES: u32 = 3;

/// Refused restores in a row, by the snapshot file they were of.
#[derive(Default)]
struct RestoreFailures(HashMap<crate::warm::Restored, u32>);

/// Snapshots tracked at once; past it the counts start over rather than grow.
const MAX_RESTORE_FAILURES_TRACKED: usize = 64;

impl RestoreFailures {
    /// Counts a failed restore of `restored` with `err`, and says whether the
    /// snapshot is now to be discarded. Only the hypervisor refusing the
    /// snapshot counts: failing to start, to answer in time or to get host
    /// resources says nothing about the files.
    fn record(&mut self, restored: crate::warm::Restored, err: &burrow_vmm::Error) -> bool {
        if !matches!(
            err,
            burrow_vmm::Error::Api { .. } | burrow_vmm::Error::Snapshot(_)
        ) {
            return false;
        }
        if self.0.len() >= MAX_RESTORE_FAILURES_TRACKED && !self.0.contains_key(&restored) {
            self.0.clear();
        }
        let failures = self.0.entry(restored.clone()).or_default();
        *failures += 1;
        if *failures < WARM_RESTORE_FAILURES {
            return false;
        }
        self.0.remove(&restored);
        true
    }
}

/// The warm snapshot a sandbox was restored from.
struct WarmOrigin {
    template: String,
    dir: PathBuf,
    shape: crate::warm::Shape,
}

/// What a guest agent able to take public addresses names among its features.
const PUBLIC_ADDRESSES: &str = "public-addresses";

/// What a guest agent able to bring vCPUs online names among its features.
const FEATURE_SET_CPUS: &str = "set-cpus";

/// What the guest calls the feed of command output it keeps for the host.
pub const OUTPUT_FEED: &str = "output-feed";

/// Writes the guest's command output to the node's logs as it arrives,
/// confirming each frame so the guest can let go of it. Holds the sandbox only
/// long enough to reach its agent, so a deleted one is not kept alive.
async fn feed(
    sandbox: std::sync::Weak<RunningSandbox>,
    logs: &crate::cmdlogs::CommandLogs,
) -> Result<(), Status> {
    let mut agent = {
        let Some(sandbox) = sandbox.upgrade() else {
            return Ok(());
        };
        if !sandbox.agent_has(OUTPUT_FEED).await? {
            return Ok(());
        }
        sandbox.reach_agent().await?
    };
    let (acks, inbound) = tokio::sync::mpsc::channel(64);
    let _ = acks
        .send(burrow_proto::guest::v1::FeedAck {
            seq: 0,
            positions: logs.positions(),
        })
        .await;
    let mut frames = agent
        .feed(tokio_stream::wrappers::ReceiverStream::new(inbound))
        .await?
        .into_inner();
    while let Some(frame) = frames.message().await? {
        let seq = frame.seq;
        logs.append(frame);
        // Acks are cumulative, so one dropped for want of room is covered by
        // the next.
        let _ = acks.try_send(burrow_proto::guest::v1::FeedAck {
            seq,
            positions: Vec::new(),
        });
    }
    Ok(())
}

/// The directory key of the build a record names.
fn build_key(record: &common::Sandbox) -> String {
    crate::template::key_of(&record.build_digest).unwrap_or_default()
}

pub struct RunningSandbox {
    /// Fixed for the sandbox's life, and held outside the record because the
    /// record is rebuilt from policy while these two never change.
    id: String,
    /// The build it was created from, by directory key.
    build: String,
    /// Its template's, and fixed for its life the same way: every VM it ever
    /// runs, and every snapshot it leaves, is this hypervisor's.
    hypervisor: Hypervisor,
    /// The placement generation the orchestrator gave this node the sandbox
    /// at, reported on every heartbeat. A copy at an older one than the
    /// store lists is stale and destroyed.
    generation: std::sync::atomic::AtomicU64,
    /// Everything else about the sandbox. Mutable because a pre-provisioned
    /// sandbox is stamped with the requesting caller's policy and tags
    /// when it is handed out.
    base_record: std::sync::Mutex<common::Sandbox>,
    state: std::sync::atomic::AtomicI32,
    /// `None` while suspended: the VMM process is gone and the sandbox lives
    /// only as a snapshot on disk.
    vm: Mutex<Option<Vm>>,
    /// Kept so a suspended sandbox can be restored with byte-identical
    /// resource paths, which a restore requires. Replaced by a boot from a
    /// stop, which describes the drives afresh.
    spec: std::sync::Mutex<MachineSpec>,
    /// A live channel to this sandbox's agent.
    ///
    /// Reused across calls: a vsock connect plus an HTTP/2 handshake into a
    /// 1-vCPU guest is a real cost to pay on every exec. Dropped whenever the
    /// VM goes away, because a channel does not survive a pause.
    agent_channel: Mutex<Option<GuestClient<Channel>>>,
    /// What the agent behind `agent_channel` says it supports, asked once per
    /// channel and dropped with it: an upgrade can change the answer.
    agent_features: Mutex<Option<Vec<String>>>,
    /// Where this VM's handshake with the guest has got to.
    ///
    /// A warm create returns before the guest has answered, so its address,
    /// entropy and clock land after the caller already holds a record.
    /// Everything that reaches the guest goes through [`Self::agent`], which
    /// waits here first, so nothing ever runs inside a guest that has not been
    /// fixed up. Behind an `Arc` because the task doing the handshake outlives
    /// the call that started it.
    handshake: Arc<tokio::sync::watch::Sender<Handshake>>,
    /// Memory files to restore from, oldest first. Empty until the sandbox has
    /// a snapshot at all; `[snapshot.mem]` after a full one, with a diff
    /// appended per suspend after that.
    memory_chain: Mutex<Vec<String>>,
    /// Where the sandbox stands with the object store.
    durable: crate::durable::Durability,
    /// Unix seconds of the last thing anyone asked this sandbox to do.
    ///
    /// Idle suspension is measured from here rather than from the VM's own
    /// activity: a sandbox running a background job nobody is watching is
    /// exactly what the policy is meant to reclaim.
    last_activity: std::sync::atomic::AtomicI64,
    /// Unix seconds this sandbox entered `Suspended`; 0 while it is running.
    ///
    /// Separate from `last_activity`, which a resume refreshes: retention is
    /// about how long the snapshot has been sitting on disk, not about how
    /// recently anyone touched the guest before it was parked.
    suspended_at: std::sync::atomic::AtomicI64,
    /// What every VM this sandbox has run has cost, carried on the record so it
    /// survives a suspend, a resume and a restart of the daemon.
    usage: std::sync::Mutex<Usage>,
    /// The session opened by the VM currently running, if any.
    session: std::sync::Mutex<Option<String>>,
    workdir: PathBuf,
    /// Every command's output, as the guest feeds it.
    pub logs: Arc<crate::cmdlogs::CommandLogs>,
    /// Deadline every unary call to this sandbox's agent runs under.
    ///
    /// Carried on the sandbox rather than passed in because [`Self::agent`] is
    /// what every exec, transfer and watch goes through, and most of its
    /// callers hold nothing else from the node's configuration. Streaming
    /// calls are deliberately not bounded by it; see [`crate::guestconn`].
    agent_timeout: std::time::Duration,
    pub lease: Lease,
    pub tap: String,
}

impl RunningSandbox {
    pub fn record(&self) -> common::Sandbox {
        let mut record = self.base_record.lock().unwrap().clone();
        record.state = self.state.load(std::sync::atomic::Ordering::Relaxed);
        // Read rather than stored, for the same reason `state` is: it belongs
        // to the VM running now, and a create returns while it is still true.
        record.is_agent_unconfirmed = *self.handshake.borrow() != Handshake::Done;
        let usage = *self.usage.lock().unwrap();
        record.cpu_usage_usec = usage.cpu_usec;
        record.rx_bytes = usage.rx_bytes;
        record.tx_bytes = usage.tx_bytes;
        record.egress_throttled = usage.throttled.egress;
        record.ingress_throttled = usage.throttled.ingress;
        record.disk_throttled = usage.throttled.disk;
        record.is_durable = self.durable.is_current();
        record.checkpoint_at_unix_ms = 0;
        record.checkpoint_kind = common::CheckpointKind::Unspecified as i32;
        record.cpu = None;
        if let Some(stored) = self.durable.stored.lock().unwrap().as_ref() {
            let cpu = stored.manifest.cpu.fingerprint();
            if record.is_durable {
                record.arch = stored.manifest.arch.clone();
                record.hypervisor_version = stored.manifest.hypervisor_version.clone();
                record.cpu = cpu.clone();
            }
            let kind = match stored.manifest.checkpoint.as_str() {
                crate::durable::CHECKPOINT_DISK => common::CheckpointKind::Disk,
                crate::durable::CHECKPOINT_MEMORY => common::CheckpointKind::Memory,
                _ => common::CheckpointKind::Unspecified,
            };
            if stored.is_published
                && kind != common::CheckpointKind::Unspecified
                && record.state != common::SandboxState::Suspended as i32
            {
                record.checkpoint_at_unix_ms = stored.manifest.checkpoint_at_ms;
                record.checkpoint_kind = kind as i32;
                record.arch = stored.manifest.arch.clone();
                record.hypervisor_version = stored.manifest.hypervisor_version.clone();
                record.cpu = cpu;
            }
        }
        record
    }

    /// Folds this VM's cgroup reading into the sandbox's CPU total.
    ///
    /// Called on every sample and once more before a VM is killed, because the
    /// cgroup is removed with it: whatever the guest did since the last sample
    /// is only readable while the VMM is still there.
    fn absorb_cpu(&self, vm: &Vm) {
        self.usage
            .lock()
            .unwrap()
            .advance(vm.cpu_usage_usec(), None);
    }

    /// Folds the limiter counts into the sandbox's totals: its userspace
    /// stack's where it has one, otherwise this VM's own.
    async fn absorb_throttled(&self, vm: &Vm, stack: Option<burrow_vmm::Throttled>) {
        let raw = match stack {
            Some(raw) => Some(raw),
            None => vm.throttled().await,
        };
        if let Some(raw) = raw {
            self.usage.lock().unwrap().advance_throttled(raw);
        }
    }

    /// The last [`Self::absorb_cpu`] of a VM about to be killed. The next VM's
    /// counter (a new cgroup, a new vz service process) starts at zero, so it
    /// is counted from zero rather than from this one's last reading.
    fn retire_cpu(&self, vm: &Vm) {
        let mut usage = self.usage.lock().unwrap();
        usage.advance(vm.cpu_usage_usec(), None);
        usage.last_cpu = 0;
    }

    /// Folds a reading of this sandbox's byte counters into its totals.
    fn absorb_traffic(&self, traffic: firewall::Traffic) {
        self.usage.lock().unwrap().advance(None, Some(traffic));
    }

    fn rebase_traffic(&self, traffic: firewall::Traffic) {
        self.usage.lock().unwrap().rebase(traffic);
    }

    /// The totals as they stand, for an event that has to be bounded by a
    /// reading taken before the VM it reports on started.
    fn totals(&self) -> Usage {
        *self.usage.lock().unwrap()
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The policy this sandbox runs under.
    ///
    /// Separate from `record()` because the exec and fs sections are consulted
    /// on the hot path of every pass-through call, and the caller there wants
    /// the policy rather than a whole record with a freshly loaded state.
    pub fn policy(&self) -> common::Policy {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .clone()
            .unwrap_or_default()
    }

    /// The disk this sandbox's guest writes: its root disk or a macOS
    /// guest's disk image.
    pub fn disk_path(&self) -> PathBuf {
        self.workdir.join(disk_file(self.guest_os()))
    }

    /// Whether the guest has a TPM of its own, whose state its copies carry;
    /// see [`crate::tpm`].
    fn has_tpm(&self) -> bool {
        self.base_record.lock().unwrap().is_tpm
    }

    /// The directory its TPM keeps its state in, when it has one.
    fn tpm_dir(&self) -> Option<PathBuf> {
        self.spec
            .lock()
            .unwrap()
            .devices
            .tpm
            .as_ref()
            .map(|tpm| tpm.dir.clone())
    }

    /// Where a checkpoint captures this sandbox's TPM beside the disk it
    /// captures to `capture`: beside the TPM's own directory.
    fn tpm_capture(&self, capture: &Path) -> Option<PathBuf> {
        let dir = self.tpm_dir()?;
        Some(crate::tpm::capture_path(dir.parent()?, &self.id, capture))
    }

    /// Removes a checkpoint's captures, disk and TPM, that nothing took.
    async fn discard_capture(&self, capture: &Path) {
        let _ = tokio::fs::remove_file(capture).await;
        if let Some(tpm) = self.tpm_capture(capture) {
            let _ = tokio::fs::remove_file(tpm).await;
        }
    }

    fn guest_os(&self) -> burrow_vmm::GuestOs {
        burrow_vmm::GuestOs::from_record(&self.base_record.lock().unwrap().guest_os)
            .unwrap_or_default()
    }

    /// The size of this sandbox's disk in MiB. A macOS guest's is the size
    /// recorded for it, which a shrink records before its next boot cuts the
    /// image to it.
    fn disk_mib(&self) -> u32 {
        let recorded = self
            .base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.as_ref())
            .map_or(0, |resources| resources.disk_mib);
        match crate::macnode::is_macos(self.guest_os()) && recorded != 0 {
            true => recorded,
            false => size_mib(&self.disk_path()),
        }
    }

    /// The build this sandbox was created from, by directory key.
    pub fn build(&self) -> &str {
        &self.build
    }

    /// The template as its creator named it.
    pub fn template_ref(&self) -> String {
        self.base_record.lock().unwrap().template.clone()
    }

    fn layout(&self) -> Layout {
        self.hypervisor.layout()
    }

    /// The files a suspend has to get onto the disk before it is reported:
    /// the state, the memory file it just wrote, and every disk the guest can
    /// write. In that order, which is the order they are synced in.
    fn snapshot_files(&self, memory: Option<&str>) -> Vec<String> {
        let spec = self.spec.lock().unwrap();
        let drives: Vec<String> = spec
            .devices
            .drives
            .iter()
            .filter(|drive| !drive.is_read_only)
            .map(|drive| drive.path.clone())
            .chain(aux_storage(&spec.boot))
            .collect();
        suspend_sync_order(self.layout(), memory, drives)
    }

    /// The disk files this sandbox's guest writes, volumes aside, which
    /// admission charges at their size. A volume is counted as the volume.
    fn disk_files(&self) -> Vec<PathBuf> {
        self.spec
            .lock()
            .unwrap()
            .devices
            .drives
            .iter()
            .filter(|drive| !drive.is_read_only && !crate::volume::is_volume_drive(&drive.id))
            .map(|drive| self.workdir.join(&drive.path))
            .collect()
    }

    /// Syncs what a suspend wrote, then the working directory. A suspend is
    /// not reported until this returns: without it the memory file, the
    /// vmstate and the guest's disk may still be only in the host page cache,
    /// and a power cut leaves a torn state that restores into a corrupt guest.
    async fn sync_snapshot(&self, memory: Option<&str>) -> Result<(), Status> {
        crate::fsync::files_then_dir(&self.workdir, self.snapshot_files(memory))
            .await
            .map_err(|err| Status::internal(format!("syncing the snapshot to disk: {err}")))
    }

    /// vCPUs this sandbox is promised, whether or not its VMM is running.
    /// The machine a restore of this sandbox's state comes back as.
    fn restored_shape(&self) -> RestoredShape {
        let cpu_floor_millis = {
            let spec = self.spec.lock().unwrap();
            spec.limits
                .cpu_max_millis
                .max(spec.limits.cpu_reserve_millis)
        };
        RestoredShape {
            hypervisor: self.hypervisor,
            guest_os: self.guest_os(),
            vcpus: self.vcpus(),
            max_vcpus: self.max_vcpus(),
            mem_mib: self.mem_mib(),
            boot_mem_mib: self.boot_mem_mib(),
            max_mem_mib: self.max_mem_mib(),
            disk_mib: self.disk_mib(),
            cpu_floor_millis,
        }
    }

    pub fn vcpus(&self) -> u32 {
        self.spec.lock().unwrap().cpu.vcpus
    }

    /// What the vCPUs may go up to while the VM runs.
    pub fn max_vcpus(&self) -> u32 {
        self.recorded_max_vcpus().max(self.vcpus())
    }

    /// The ceiling as its policy records it, which its snapshots and stored
    /// state keep: 0 for a VM booted with no vCPUs parked that takes the
    /// node's default at its next fresh boot.
    fn recorded_max_vcpus(&self) -> u32 {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.as_ref())
            .map_or(0, |resources| resources.max_vcpus)
    }

    /// Host memory the running VM holds; 0 without one, or while a suspend
    /// or restore holds it.
    fn resident_bytes(&self) -> u64 {
        match self.vm.try_lock() {
            Ok(slot) if self.is_running() => {
                slot.as_ref().and_then(Vm::resident_bytes).unwrap_or(0)
            }
            _ => 0,
        }
    }

    /// Host CPU this node is charged for the sandbox, in thousandths of a
    /// CPU: its cap where it has one, otherwise its vCPUs.
    pub fn cpu_charge_millis(&self) -> u64 {
        let spec = self.spec.lock().unwrap();
        burrow_common::cpu::charge_millis(
            spec.cpu.vcpus,
            spec.limits.cpu_max_millis,
            spec.limits.cpu_reserve_millis,
        )
    }

    /// The memory the VM is given, the node's default or a macOS guest's
    /// minimum included, where the policy may say 0: what it booted with and
    /// what has been plugged since.
    pub fn mem_mib(&self) -> u32 {
        let spec = self.spec.lock().unwrap();
        spec.memory.mib + spec.memory.plugged_mib
    }

    /// What the VM booted with, the floor a running guest's memory shrinks
    /// to.
    pub fn boot_mem_mib(&self) -> u32 {
        self.spec.lock().unwrap().memory.mib
    }

    /// What the memory may grow to while the VM runs.
    pub fn max_mem_mib(&self) -> u32 {
        let max = self
            .base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.as_ref())
            .map_or(0, |resources| resources.max_mem_mib);
        max.max(self.mem_mib())
    }

    /// Whether the guest was shown the host's virtualization extensions,
    /// which its snapshots keep.
    pub fn is_nested_virt_enabled(&self) -> bool {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.as_ref())
            .is_some_and(|resources| resources.is_nested_virt_enabled)
    }

    /// Marks the sandbox as used, deferring idle suspension.
    pub fn touch(&self) {
        self.last_activity.store(
            burrow_common::unix_now(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    fn idle_secs(&self) -> i64 {
        burrow_common::unix_now()
            - self
                .last_activity
                .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn lifetime(&self) -> common::LifetimePolicy {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.lifetime)
            .unwrap_or_default()
    }

    fn snapshot_policy(&self) -> common::SnapshotPolicy {
        self.base_record
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .and_then(|policy| policy.snapshots)
            .unwrap_or_default()
    }

    /// Seconds since creation.
    fn age_secs(&self) -> i64 {
        let created = self.base_record.lock().unwrap().created_at_unix_ms;
        (burrow_common::unix_now_ms() - created) / 1000
    }

    fn set_state(&self, state: common::SandboxState) {
        self.state
            .store(state as i32, std::sync::atomic::Ordering::Relaxed);
        if state == common::SandboxState::Running {
            self.base_record.lock().unwrap().state_reason.clear();
        }
    }

    /// Whether the sandbox has no VM by design: whatever its counters see
    /// now never reached a guest.
    fn is_parked(&self) -> bool {
        let state = self.state.load(std::sync::atomic::Ordering::Relaxed);
        state == common::SandboxState::Suspended as i32
            || state == common::SandboxState::Stopped as i32
    }

    /// Marks the sandbox suspended and starts its retention clock.
    fn enter_suspended(&self) {
        self.suspended_at.store(
            burrow_common::unix_now(),
            std::sync::atomic::Ordering::Relaxed,
        );
        self.set_state(common::SandboxState::Suspended);
    }

    /// Seconds spent suspended, or 0 for a sandbox that is not.
    fn suspended_secs(&self) -> i64 {
        match self.suspended_at.load(std::sync::atomic::Ordering::Relaxed) {
            0 => 0,
            at => burrow_common::unix_now() - at,
        }
    }

    fn suspended_at(&self) -> i64 {
        self.suspended_at.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn is_running(&self) -> bool {
        self.state.load(std::sync::atomic::Ordering::Relaxed)
            == common::SandboxState::Running as i32
    }

    fn is_suspended(&self) -> bool {
        self.state.load(std::sync::atomic::Ordering::Relaxed)
            == common::SandboxState::Suspended as i32
    }

    /// Takes the VMM slot within `wait` and kills a handle the sandbox should
    /// not have: any while it is not running, and one whose process has
    /// exited. A handle left behind would make every later resume or boot
    /// report "already running". A slot another call holds past `wait` is
    /// refused as busy, so a resume or boot checks it before taking its CPU
    /// charge rather than holding the charge while it waits.
    async fn clear_stale_vmm(
        &self,
        wait: std::time::Duration,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<Vm>>, Status> {
        let mut slot = tokio::time::timeout(wait, self.vm.lock())
            .await
            .map_err(|_| {
                Status::unavailable(format!("sandbox {} is busy; try again shortly", self.id()))
            })?;
        let is_stale = !self.is_running() || slot.as_mut().is_some_and(Vm::has_exited);
        if let Some(vm) = slot.take_if(|_| is_stale) {
            tracing::warn!(
                sandbox = self.id(),
                "cleared a VMM handle the sandbox's state says it should not have"
            );
            self.retire_cpu(&vm);
            let _ = vm.kill().await;
        }
        Ok(slot)
    }

    /// Whether this sandbox's CPU charge is committed while it has no VM to
    /// run. Creating counts, because a registered create is about to take the
    /// CPU; Running does. Suspended, stopped and failed do not.
    fn is_cpu_committed(&self) -> bool {
        let state = self.state.load(std::sync::atomic::Ordering::Relaxed);
        state == common::SandboxState::Creating as i32
            || state == common::SandboxState::Running as i32
    }

    pub async fn agent(&self) -> Result<GuestClient<Channel>, Status> {
        // Every exec, file transfer and watch reaches the guest through here,
        // which makes it the honest definition of "in use". It excludes the
        // orchestrator's own bookkeeping, which must not keep an otherwise
        // idle sandbox alive.
        self.touch();
        self.reach_agent().await
    }

    /// [`Self::agent`] without counting as use, for the node's own traffic.
    async fn reach_agent(&self) -> Result<GuestClient<Channel>, Status> {
        // A warm create hands back a record before the guest has answered, so
        // this is where that debt is paid: the first caller that actually needs
        // the guest waits for it, and hears about it if it never came. Waited
        // for first: a warm create booting cold instead is stopped meanwhile.
        self.await_handshake().await?;
        if !self.is_running() {
            return Err(Status::failed_precondition(
                "sandbox is suspended; resume it first",
            ));
        }

        let mut cached = self.agent_channel.lock().await;
        if let Some(client) = cached.as_ref() {
            // Cloning a tonic client shares the channel rather than dialling
            // again, which is the whole point.
            return Ok(client.clone());
        }
        let client = guestconn::connect(GuestAddr::in_workdir(&self.workdir), self.agent_timeout)
            .await
            .map_err(|err| {
                Status::unavailable(format!("agent unreachable: {}", error_chain(&*err)))
            })?;
        *cached = Some(client.clone());
        Ok(client)
    }

    /// Waits for this VM's handshake to settle, if it has not already.
    ///
    /// No timeout of its own: the task that drives the handshake runs under
    /// one, so the watch always settles, and a second deadline here would only
    /// give up on a guest that was still within the first.
    async fn await_handshake(&self) -> Result<(), Status> {
        let mut settled = self.handshake.subscribe();
        loop {
            match &*settled.borrow_and_update() {
                Handshake::Done => return Ok(()),
                // Named, and named as the agent rather than the network, because
                // the alternative is a caller reading "connection refused" and
                // going looking at its own side.
                Handshake::Failed(err) => {
                    return Err(Status::internal(format!(
                        "sandbox {}: its guest agent never came up: {err}",
                        self.id
                    )));
                }
                Handshake::Pending => {}
            }
            if settled.changed().await.is_err() {
                return Err(Status::internal(format!(
                    "sandbox {}: its guest agent never came up",
                    self.id
                )));
            }
        }
    }

    /// Drops the cached channel.
    ///
    /// Called whenever the VM behind it goes away. A channel kept across a
    /// pause points at a vsock that no longer exists, and fails in ways that
    /// look like the guest is broken rather than the connection.
    async fn forget_agent(&self) {
        *self.agent_channel.lock().await = None;
        *self.agent_features.lock().await = None;
        self.logs.stop_feed();
    }

    /// Whether the agent says it supports `feature`. One it does not name
    /// reads as no.
    pub async fn agent_has(&self, feature: &str) -> Result<bool, Status> {
        let mut agent = self.reach_agent().await?;
        let mut features = self.agent_features.lock().await;
        if features.as_ref().is_none_or(Vec::is_empty) {
            let health = agent
                .health(burrow_proto::guest::v1::GuestHealthRequest {})
                .await?
                .into_inner();
            *features = Some(health.features);
        }
        Ok(features
            .as_ref()
            .is_some_and(|held| held.iter().any(|f| f == feature)))
    }

    /// Tells a macOS guest's display which way its user's scrolling setting
    /// turns the wheel, asked each time since the user may change it. A
    /// guest that does not answer within a second keeps the last answer.
    async fn sync_scroll(&self) {
        if !crate::macnode::is_macos(self.guest_os()) || *self.handshake.borrow() != Handshake::Done
        {
            return;
        }
        let Ok(mut agent) = self.reach_agent().await else {
            return;
        };
        let health = agent.health(burrow_proto::guest::v1::GuestHealthRequest {});
        let Ok(Ok(health)) = tokio::time::timeout(SCROLL_ASK_TIMEOUT, health).await else {
            return;
        };
        if let Ok(vm) = self.vm.try_lock()
            && let Some(vm) = vm.as_ref()
        {
            vm.set_scroll_inverted(health.into_inner().is_scroll_inverted);
        }
    }

    /// Steps the guest's clock to the node's if the two have drifted apart,
    /// measuring first and stepping in a second call. A guest still
    /// handshaking is left to its handshake, which sets the clock itself.
    async fn sync_clock(&self) -> Result<(), Status> {
        if *self.handshake.borrow() != Handshake::Done {
            return Ok(());
        }
        let mut agent = self.reach_agent().await?;
        let sent = std::time::Instant::now();
        let measured = agent
            .sync_clock(guestconn::clock_request(0))
            .await?
            .into_inner();
        let Some(step) = guestconn::clock_step(
            measured.offset_nanos,
            sent.elapsed(),
            measured.is_disciplined,
        ) else {
            return Ok(());
        };
        agent.sync_clock(guestconn::clock_request(step)).await?;
        tracing::info!(
            sandbox = self.id(),
            offset_ms = -step / 1_000_000,
            is_disciplined = measured.is_disciplined,
            "guest clock had drifted from the node's; stepped it"
        );
        Ok(())
    }

    /// Starts draining the guest's output feed into this sandbox's logs, if
    /// nothing is yet. Ends with the VM; the next call starts it again.
    pub fn ensure_feed(self: &Arc<Self>) {
        if !self.is_running() {
            return;
        }
        let weak = Arc::downgrade(self);
        let logs = Arc::clone(&self.logs);
        self.logs.feed_with(|| async move {
            if let Err(err) = feed(weak, &logs).await {
                tracing::debug!(%err, "command output feed ended");
            }
        });
    }

    /// Snapshots to disk and stops the VMM. The sandbox keeps its address,
    /// tap device, and disks, so resuming restores it exactly. `vmm_version`
    /// is what its VMM reports, recorded as the only one that restores it.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id(), diff))]
    async fn suspend(&self, vmm_version: &str) -> Result<(), Status> {
        let began = std::time::Instant::now();
        // A warm create or an adopt returns before its handshake lands. A
        // snapshot taken under it captures a guest half reconfigured, and the
        // task driving it outlives the VM, retrying the vsock path until its
        // deadline: the next VM at that path, a resume or an adopt back onto
        // this node, would be handshaken twice at once.
        self.await_handshake().await?;
        self.sync_guest().await;
        self.forget_agent().await;
        let mut slot = self.vm.lock().await;
        let Some(vm) = slot.take() else {
            let state = self.state.load(std::sync::atomic::Ordering::Relaxed);
            return Err(Status::failed_precondition(
                match common::SandboxState::try_from(state) {
                    Ok(common::SandboxState::Suspended) => "sandbox is already suspended",
                    Ok(common::SandboxState::Stopped) => "sandbox is stopped",
                    _ => "sandbox is marked running but has no VMM",
                },
            ));
        };

        // A diff records only the pages touched since the snapshot this VM was
        // restored from, which is nearly always a small fraction of the guest.
        // It is only possible when there is something to diff *against*, under
        // a hypervisor that can take one, and when the pages it holds can be
        // known exactly.
        let chain = self.memory_chain.lock().await.clone();
        let diff =
            !chain.is_empty() && vm.capabilities().is_diff_snapshot_supported && vm.can_map_diff();
        tracing::Span::current().record("diff", diff);

        let next = Layout::diff(chain.len());
        let result = async {
            vm.pause().await?;
            if diff {
                vm.snapshot_diff(&next, &chain).await
            } else {
                vm.snapshot().await
            }
        }
        .await;

        if let Err(err) = result {
            // The snapshot failed but the VM is still paused and usable;
            // resume it rather than stranding the sandbox.
            let _ = vm.resume().await;
            *slot = Some(vm);
            return Err(Status::internal(format!("snapshot failed: {err}")));
        }
        self.logs.clear_checkpoint();

        // On the disk before anything says suspended. The guest is still
        // paused, so its disks are not moving under the sync, and a sync that
        // fails leaves a VM that can simply carry on.
        let written = if diff {
            Some(next.as_str())
        } else {
            self.layout().memory
        };
        if let Err(err) = self.sync_snapshot(written).await {
            let _ = vm.resume().await;
            *slot = Some(vm);
            return Err(err);
        }

        // Recorded only after the snapshot succeeded: a chain naming a file
        // that was never written would fail every later restore. But recorded
        // *before* the kill, because what reached disk is the truth: a kill
        // that fails must not leave the sandbox marked Running with no VM and
        // a chain missing the diff that was just written, which a later resume
        // would restore around.
        let flattened = {
            let mut current = self.memory_chain.lock().await;
            if diff {
                current.push(next);
            } else {
                // A full snapshot supersedes everything before it.
                *current = self.layout().memory.map(String::from).into_iter().collect();
                Self::remove_stale_diffs(&self.workdir, false).await;
            }
            current.len() > MAX_MEMORY_CHAIN
        };
        self.base_record.lock().unwrap().hypervisor_version = vmm_version.to_string();
        self.enter_suspended();

        // The cgroup goes with the VMM, so this is the last chance to read what
        // it spent.
        self.retire_cpu(&vm);

        // A VMM that will not die is a leak, not a lost snapshot: the sandbox
        // is suspended either way, and the state above already says so.
        if let Err(err) = vm.kill().await {
            tracing::error!(sandbox = self.id(), %err, "vmm did not stop after snapshotting");
        }
        self.seal_plain_layers().await;

        // Flattened here rather than by taking a full snapshot: the VM is gone,
        // so this is sequential file work instead of faulting the whole guest
        // back through the page-fault handler.
        if flattened {
            self.compact_memory_chain().await;
        }
        crate::keys::installed().forget(burrow_common::datakey::Kind::Sandbox, self.id());
        tracing::info!(
            sandbox = self.id(),
            took_ms = began.elapsed().as_millis() as u64,
            diff,
            "suspend timing"
        );

        Ok(())
    }

    /// Has the guest write back what its page cache holds before its memory
    /// is captured, so the snapshot is not the only copy of writes it has
    /// acknowledged: a snapshot lost while suspended, or one a stop has to
    /// discard, still leaves them on the disk. An agent that cannot sync
    /// through RootDisk runs `sync` instead.
    async fn sync_guest(&self) {
        use burrow_proto::guest::v1::{RootDiskRequest, root_disk_request::Op};
        let synced = async {
            self.reach_agent()
                .await?
                .root_disk(RootDiskRequest {
                    op: Op::Sync as i32,
                    ..Default::default()
                })
                .await
        };
        match tokio::time::timeout(std::time::Duration::from_secs(5), synced).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) if err.code() == tonic::Code::Unimplemented => flush_guest(self).await,
            Ok(Err(err)) => {
                tracing::warn!(
                    sandbox = self.id(),
                    err = err.message(),
                    "could not sync the guest before capturing its memory"
                )
            }
            Err(_) => {
                tracing::warn!(
                    sandbox = self.id(),
                    "the guest did not sync within 5s of a capture"
                )
            }
        }
    }

    /// Seals the layers of the memory chain still in the clear that are this
    /// sandbox's alone, a base that arrived from the object store, so that a
    /// suspended sandbox's memory is sealed whole. A warm snapshot's, linked
    /// from its template, is template state and stays as it is, as does a
    /// base still arriving, sealed on a later suspend.
    pub(crate) async fn seal_plain_layers(&self) {
        use std::os::unix::fs::MetadataExt as _;
        let chain = self.memory_chain.lock().await.clone();
        let kind = burrow_common::datakey::Kind::Sandbox;
        for (index, name) in chain.iter().enumerate() {
            let path = self.workdir.join(name);
            let is_own = std::fs::metadata(&path).is_ok_and(|meta| meta.nlink() == 1);
            if !is_own
                || crate::chunks::marker_path(&path).exists()
                || burrow_vmm::sealed::is_sealed(&path).unwrap_or(true)
            {
                continue;
            }
            let key = match crate::keys::installed().hold(kind, self.id()).await {
                Ok(key) => key,
                Err(err) => {
                    tracing::warn!(
                        sandbox = self.id(),
                        err = err.message(),
                        "could not seal the memory chain"
                    );
                    return;
                }
            };
            let sealer = burrow_vmm::sealed::Sealer {
                owner: burrow_common::datakey::owner(kind, self.id()),
                key,
            };
            let sealed = tokio::task::spawn_blocking(move || {
                burrow_vmm::sealed::seal_in_place(&path, index, &sealer)
            })
            .await
            .map_err(std::io::Error::other)
            .and_then(|sealed| sealed);
            if let Err(err) = sealed {
                tracing::warn!(sandbox = self.id(), layer = name, %err, "could not seal a memory layer");
            }
        }
    }

    /// Merges the memory chain back down to a single base file.
    async fn compact_memory_chain(&self) {
        self.durable.settle_memory().await;
        let mut chain = self.memory_chain.lock().await;
        let paths: Vec<std::path::PathBuf> =
            chain.iter().map(|name| self.workdir.join(name)).collect();
        // A chain only grows over a memory file, so a layout without one
        // never has anything to compact.
        let Some(memory) = self.layout().memory else {
            return;
        };
        let target = self.workdir.join(memory);
        let started = std::time::Instant::now();
        // Into one sealed file, through this process alone.
        let keys = crate::keys::installed();
        let sealing = async {
            let key = keys
                .hold(burrow_common::datakey::Kind::Sandbox, self.id())
                .await?;
            let opened = keys.for_files(&paths).await?;
            Ok::<_, Status>((key, opened))
        };
        let (key, opened) = match sealing.await {
            Ok(sealing) => sealing,
            Err(err) => {
                tracing::warn!(
                    sandbox = self.id(),
                    err = err.message(),
                    "could not flatten the memory chain"
                );
                return;
            }
        };
        let sealer = burrow_vmm::sealed::Sealer {
            owner: burrow_common::datakey::owner(burrow_common::datakey::Kind::Sandbox, self.id()),
            key,
        };

        let merged = tokio::task::spawn_blocking({
            let paths = paths.clone();
            let target = target.clone();
            move || burrow_vmm::sealed::merge(&paths, &opened, &target, &sealer)
        })
        .await;

        // The diffs go only once the merged base is on the disk: until then
        // the base may hold a partial merge, which is harmless only while the
        // diffs layered over it are still there to restore through.
        let merged = match merged {
            Ok(Ok(())) => Ok(crate::fsync::file(&target).await.map_err(|err| {
                std::io::Error::new(err.kind(), format!("syncing the merged memory file: {err}"))
            })),
            other => other,
        };
        match merged {
            Ok(Ok(())) => {
                *chain = vec![memory.to_string()];
                drop(chain);
                Self::remove_stale_diffs(&self.workdir, self.is_suspended()).await;
                if let Err(err) = crate::fsync::dir(&self.workdir).await {
                    tracing::warn!(sandbox = self.id(), %err, "could not sync the working directory after flattening");
                }
                tracing::info!(
                    sandbox = self.id(),
                    layers = paths.len(),
                    took_ms = started.elapsed().as_millis() as u64,
                    "flattened the memory chain"
                );
            }
            // The chain is still valid and still restorable; it just stays
            // long, which costs lookups rather than correctness.
            Ok(Err(err)) => {
                tracing::warn!(sandbox = self.id(), %err, "could not flatten the memory chain")
            }
            Err(err) => {
                tracing::warn!(sandbox = self.id(), %err, "chain flattening did not run")
            }
        }
    }

    /// Deletes diff files a full snapshot has made irrelevant.
    /// `is_shredded` only where no VM may still be serving them.
    /// Shredded only where `is_shredded`, which is where no VM can still be
    /// serving them: a running guest's page-fault handler reads the inodes
    /// it opened.
    async fn remove_stale_diffs(workdir: &Path, is_shredded: bool) {
        let Ok(mut entries) = tokio::fs::read_dir(workdir).await else {
            return;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name();
            if Layout::diff_index(&name.to_string_lossy()).is_none() {
                continue;
            }
            let path = entry.path();
            match is_shredded {
                true => {
                    let _ = tokio::task::spawn_blocking(move || burrow_vmm::memfile::shred(&path))
                        .await;
                }
                false => {
                    let _ = tokio::fs::remove_file(&path).await;
                }
            }
        }
    }

    /// Restores from the on-disk snapshot and re-handshakes with the agent.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id()))]
    async fn resume(
        &self,
        request: burrow_proto::guest::v1::HandshakeRequest,
        agent_timeout: std::time::Duration,
        upgrade: Option<&guestconn::GuestUpgrade>,
        is_stored: bool,
    ) -> Result<(), Status> {
        let began = std::time::Instant::now();
        let mut phases = burrow_vmm::Phases::start();
        self.forget_agent().await;
        let mut slot = self.clear_stale_vmm(VMM_SLOT_WAIT).await?;
        if slot.is_some() {
            return Err(Status::failed_precondition("sandbox is already running"));
        }

        let mut spec = self.spec.lock().unwrap().clone();
        spec.restore.memory.chain = self.memory_chain.lock().await.clone();
        // Without the page-fault handler a base still arriving cannot be
        // served as the guest asks for it, so it has to be all here first.
        if !self.hypervisor.capabilities().is_lazy_memory_supported {
            self.durable.settle_memory().await;
        }
        spec.restore.memory.source = self.durable.arriving().map(|h| burrow_vmm::MemorySource(h));
        record_working_set(&mut spec, is_stored);
        crate::keys::installed()
            .prepare(self.id(), &mut spec)
            .await?;
        phases.mark("keys");
        let limits = spec.limits.clone();
        phases.mark("spec");
        let mut vm = Vm::restore(spec, true)
            .await
            .map_err(|err| Status::internal(format!("restore failed: {err}")))?;
        phases.mark("vmm");
        phases.append(&vm.phases());
        // Retried to the deadline, as a warm create's handshake is, and the
        // connection that succeeds is the one kept. Probing first and then
        // dialling again failed a resume outright whenever the second dial was
        // cut off, which a guest still waking does now and then.
        let guest = vm.guest();
        // `restored: true` is what tells the guest to reseed its RNG and reset
        // its clock, which it cannot know on its own.
        let handshook =
            match guestconn::connect_unless_crashed(guest.clone(), &self.workdir, agent_timeout)
                .await
            {
                Ok((agent, _)) => {
                    phases.mark("dial");
                    guestconn::handshake_upgrading(agent, guest, request, upgrade, agent_timeout)
                        .await
                        .map(|(agent, response)| (agent, response.features))
                        .map_err(|err| NoAgent::Handshake(err.message().to_string()))
                }
                Err(err) => Err(NoAgent::Unreachable(agent_timeout, error_chain(&*err))),
            };
        let (agent, features) = match handshook {
            Ok(handshook) => handshook,
            Err(failure) => {
                let reason = no_agent_reason(&mut vm, failure).await;
                let _ = vm.kill().await;
                return Err(Status::internal(format!(
                    "the guest did not come back: {reason}"
                )));
            }
        };
        // Kept, so the first call into the resumed guest does not dial again.
        *self.agent_channel.lock().await = Some(agent);
        *self.agent_features.lock().await = Some(features);
        start_cpu_cap(&vm, &limits, self.id());
        // This VM handshook synchronously, whatever the last one did. A failure
        // recorded there was a verdict on a VM that no longer exists.
        self.handshake.send_replace(Handshake::Done);

        self.touch();
        phases.mark("handshake");
        tracing::info!(
            sandbox = self.id(),
            restore_ms = vm.boot_latency().as_millis() as u64,
            total_ms = began.elapsed().as_millis() as u64,
            %phases,
            "sandbox resumed"
        );
        *slot = Some(vm);
        self.suspended_at
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.set_state(common::SandboxState::Running);
        Ok(())
    }

    /// Kills the VM without snapshotting it. The sandbox keeps its address,
    /// tap and disks; what it loses is its memory, so a later boot starts the
    /// image's init over the same writable disk rather than resuming.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id()))]
    async fn shutdown(&self) -> Result<(), Status> {
        self.forget_agent().await;
        let mut slot = self.vm.lock().await;
        if let Some(vm) = slot.take() {
            self.retire_cpu(&vm);
            if let Err(err) = vm.kill().await {
                tracing::error!(sandbox = self.id(), %err, "vmm did not stop");
            }
        } else if !self.is_running() && !self.is_suspended() {
            // A running sandbox with no VM lost its VMM, and is stopped here.
            return Err(Status::failed_precondition("sandbox is already stopped"));
        }
        self.discard_memory().await;
        Ok(())
    }

    /// Stops a running sandbox whose VMM is gone, its slot emptied or its
    /// process exited on its own, keeping its disk, and says how its session
    /// ended. `None` while it has a live VMM, or a lifecycle call holds the
    /// slot and settles it itself.
    ///
    /// Firecracker exits 0 when the guest resets or powers the machine off,
    /// which a kernel panic does too, under the `panic=1` every guest boots
    /// with. Cloud Hypervisor exits 0 on a power-off, and reboots the VM in
    /// place on a reset. A jailed Cloud Hypervisor's helper exits with the
    /// VMM's code, or 128 and the signal that killed it.
    async fn retire_lost_vmm(&self) -> Option<common::SessionEnd> {
        let Ok(mut slot) = self.vm.try_lock() else {
            return None;
        };
        if !self.is_running() || slot.as_mut().is_some_and(|vm| !vm.has_exited()) {
            return None;
        }
        let (ended_by, reason) = match slot.as_mut().and_then(Vm::exit_status) {
            Some(status) if status.success() => {
                (ENDED_GUEST_EXITED, REASON_GUEST_EXITED.to_string())
            }
            Some(status) => (
                ENDED_CRASHED,
                format!(
                    "its VMM died ({status}) while it was running, so its memory is lost; \
                     its disk is kept, and `burrow boot` starts it again"
                ),
            ),
            None => (ENDED_FAILED, REASON_VMM_EXITED.to_string()),
        };
        if let Some(vm) = slot.take() {
            self.retire_cpu(&vm);
            // Reaps the exited process and removes its cgroup.
            let _ = vm.kill().await;
        }
        self.discard_memory().await;
        self.base_record.lock().unwrap().state_reason = reason;
        drop(slot);
        self.forget_agent().await;
        Some(ended_by)
    }

    /// Drops the memory a stopped sandbox no longer has. A suspended
    /// sandbox's is on disk and goes too, since a boot must not come back to
    /// a snapshot a later resume would restore around.
    async fn discard_memory(&self) {
        self.memory_chain.lock().await.clear();
        crate::keys::installed().forget(burrow_common::datakey::Kind::Sandbox, self.id());
        let layout = self.layout();
        for file in layout.files() {
            let path = self.workdir.join(file);
            let _ = tokio::task::spawn_blocking(move || burrow_vmm::memfile::shred(&path)).await;
        }
        if let (Some(hydrator), Some(memory)) =
            (self.durable.hydration.lock().unwrap().take(), layout.memory)
        {
            hydrator.detach(&self.workdir.join(memory));
        }
        Self::remove_stale_diffs(&self.workdir, true).await;
        self.suspended_at
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.set_state(common::SandboxState::Stopped);
    }

    /// Cold-boots a stopped sandbox on its existing disks and handshakes.
    /// `hotplugged` are volumes attached once the agent is up rather than at
    /// boot, as a create on a root disk attaches them. `cold_boot` is the
    /// boot's slot, given back once the agent accepts.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id()))]
    async fn boot(
        &self,
        spec: MachineSpec,
        request: burrow_proto::guest::v1::HandshakeRequest,
        agent_timeout: std::time::Duration,
        upgrade: Option<&guestconn::GuestUpgrade>,
        hotplugged: &[common::VolumeMount],
        cold_boot: crate::coldboot::ColdBoot,
    ) -> Result<(), Status> {
        self.forget_agent().await;
        let mut slot = self.clear_stale_vmm(VMM_SLOT_WAIT).await?;
        if slot.is_some() {
            return Err(Status::failed_precondition("sandbox is already running"));
        }
        if self.state.load(std::sync::atomic::Ordering::Relaxed)
            != common::SandboxState::Stopped as i32
        {
            return Err(Status::failed_precondition(
                "sandbox is not stopped; resume a suspended one instead",
            ));
        }
        // The guest starts its command ids over.
        self.logs.clear();
        let is_macos = crate::macnode::is_macos(spec.guest_os);
        if is_macos {
            self.cut_mac_disk().await;
            crate::macnode::seed(&spec.workdir, &request.inspection_ca_pem).await;
        }
        let mut sealed = spec.clone();
        crate::keys::installed()
            .prepare(self.id(), &mut sealed)
            .await?;
        let deferred = crate::diskio::defer(&mut sealed);
        let mut vm = Vm::boot(sealed)
            .await
            .map_err(|err| Status::internal(format!("boot failed: {err}")))?;
        let connected =
            guestconn::connect_unless_crashed(vm.guest(), &spec.workdir, agent_timeout).await;
        drop(cold_boot);
        let (agent, _) = match connected {
            Ok(ready) => ready,
            Err(err) => {
                let failure = NoAgent::Unreachable(agent_timeout, error_chain(&*err));
                let reason = no_agent_reason(&mut vm, failure).await;
                let _ = vm.kill().await;
                return Err(Status::internal(reason));
            }
        };
        if let Err(err) = attach_volumes(&vm, hotplugged, spec.guest_os).await {
            let _ = vm.kill().await;
            return Err(err);
        }
        if let Err(err) =
            guestconn::handshake_upgrading(agent, vm.guest(), request, upgrade, agent_timeout).await
        {
            let failure = NoAgent::Handshake(err.message().to_string());
            let reason = no_agent_reason(&mut vm, failure).await;
            let _ = vm.kill().await;
            return Err(Status::internal(reason));
        }
        if let Err(err) = crate::diskio::apply(&mut vm, &deferred).await {
            let _ = vm.kill().await;
            return Err(err);
        }
        start_cpu_cap(&vm, &spec.limits, self.id());
        self.handshake.send_replace(Handshake::Done);
        self.touch();
        tracing::info!(
            sandbox = self.id(),
            boot_ms = vm.boot_latency().as_millis() as u64,
            "sandbox booted"
        );
        *slot = Some(vm);
        *self.spec.lock().unwrap() = spec;
        self.set_state(common::SandboxState::Running);
        let guest = slot.as_ref().map(Vm::guest);
        drop(slot);
        if let Some(guest) = guest.filter(|_| is_macos) {
            self.fill_mac_disk(guest).await;
        }
        Ok(())
    }

    /// Cuts a macOS guest's disk image to the size a shrink recorded, its
    /// container having been shrunk while it ran. A failure leaves the disk
    /// as big as it was, which the guest boots on as before.
    async fn cut_mac_disk(&self) {
        let (recorded, actual) = (self.disk_mib(), size_mib(&self.disk_path()));
        if recorded >= actual {
            return;
        }
        match crate::macnode::cut_disk(&self.workdir, recorded).await {
            Ok(()) => tracing::info!(
                sandbox = self.id(),
                from_mib = actual,
                disk_mib = recorded,
                "cut a macOS sandbox's disk to its shrunk container"
            ),
            Err(err) => tracing::warn!(
                sandbox = self.id(),
                err = err.message(),
                "could not cut a macOS sandbox's disk; it boots at {actual} MiB"
            ),
        }
    }

    /// Has the guest's container take the space a grow added while it was
    /// shut down, on the first boot after the grow and on no other. The
    /// request stays until the guest has done it.
    async fn fill_mac_disk(&self, guest: GuestAddr) {
        if !crate::macnode::is_fill_requested(&self.workdir).await {
            return;
        }
        let filled = async {
            container_agent(guest)
                .await?
                .root_disk(burrow_proto::guest::v1::RootDiskRequest {
                    op: burrow_proto::guest::v1::root_disk_request::Op::Grow as i32,
                    ..Default::default()
                })
                .await
                .map(tonic::Response::into_inner)
        }
        .await;
        match filled {
            Ok(filled) => {
                crate::macnode::clear_fill(&self.workdir).await;
                tracing::info!(
                    sandbox = self.id(),
                    container_mib = filled.size_bytes / burrow_common::disk::MIB,
                    "a macOS guest's container took its grown disk"
                );
            }
            Err(err) => tracing::warn!(
                sandbox = self.id(),
                err = err.message(),
                "a macOS guest's container did not take its grown disk; it tries again on its \
                 next boot"
            ),
        }
    }

    /// Writes the same snapshot a suspend would and leaves the guest running.
    ///
    /// The chain is extended exactly as [`Self::suspend`] extends it, in the
    /// same order and for the same reason: what reached disk is the truth, so
    /// the chain names the new layer before the guest is allowed to dirty
    /// another page. Only the end differs, the VM being resumed rather than
    /// killed.
    ///
    /// Failure never leaves the sandbox between states. A snapshot that fails
    /// wrote nothing and the guest goes back to running; a resume that fails
    /// after a snapshot that succeeded leaves a sandbox that *is* its snapshot,
    /// so it is suspended cleanly and `resume` brings it back.
    ///
    /// `capture`, when given, is where the guest's disk is cloned to while it
    /// is paused, so the disk a fork or a snapshot takes is the one the memory
    /// just written describes rather than one the guest has written to since.
    #[tracing::instrument(skip_all, fields(sandbox = %self.id(), diff))]
    /// Also clones each `(image, dest)` in `also` while the guest is paused,
    /// so volumes are captured at the instant its memory is. Returns how long
    /// the guest was paused.
    ///
    /// `is_synced` has the guest write its page cache back first, for a
    /// capture that may outlive the memory it was taken with.
    async fn checkpoint(
        &self,
        capture: Option<&Path>,
        also: &[(PathBuf, PathBuf)],
        is_synced: bool,
    ) -> Result<std::time::Duration, Status> {
        // As in a suspend: a fork restores whatever the snapshot caught.
        self.await_handshake().await?;
        if is_synced {
            self.sync_guest().await;
        }
        let mut slot = self.vm.lock().await;
        let Some(vm) = slot.as_ref() else {
            return Err(Status::failed_precondition(
                "sandbox is suspended; resume it first",
            ));
        };

        let chain = self.memory_chain.lock().await.clone();
        let diff =
            !chain.is_empty() && vm.capabilities().is_diff_snapshot_supported && vm.can_map_diff();
        tracing::Span::current().record("diff", diff);
        let next = Layout::diff(chain.len());

        let paused = std::time::Instant::now();
        let mut phases = burrow_vmm::Phases::start();
        let result = async {
            vm.pause().await?;
            phases.mark("pause");
            if diff {
                vm.write_diff(&next, &chain).await
            } else {
                vm.snapshot().await.map(|()| burrow_vmm::Sealing::done())
            }
        }
        .await;
        phases.mark("snapshot");

        let sealing = match result {
            Ok(sealing) => sealing,
            Err(err) => {
                // Nothing usable was written; the VM is only paused.
                let _ = vm.resume().await;
                return Err(Status::internal(format!("snapshot failed: {err}")));
            }
        };
        if let Some(capture) = capture
            && let Err(err) = crate::rootdisk::clone(&self.disk_path(), capture).await
        {
            let _ = vm.resume().await;
            return Err(Status::internal(format!("capturing the disk: {err}")));
        }
        for (image, dest) in also {
            if let Err(err) = crate::rootdisk::clone(image, dest).await {
                let _ = vm.resume().await;
                return Err(Status::internal(format!("capturing a volume: {err}")));
            }
        }
        phases.mark("capture");
        // While the guest is still paused, so the mark holds no output the
        // snapshot does not.
        self.logs.mark_checkpoint();

        let tpm = capture
            .filter(|_| self.has_tpm())
            .and_then(|capture| self.tpm_capture(capture));
        // The guest runs again as soon as the VMM has written the snapshot;
        // its memory is sealed into place behind it, from a copy the guest
        // no longer touches. A TPM capture restores from the layer, so it
        // waits for it.
        let (resumed, paused_for, sealed) = match tpm {
            Some(_) => (Ok(()), None, sealing.finish().await),
            None => {
                let resumed = vm.resume().await;
                let paused_for = paused.elapsed();
                phases.mark("resume");
                (resumed, Some(paused_for), sealing.finish().await)
            }
        };
        if let Err(err) = sealed {
            if tpm.is_some() {
                let _ = vm.resume().await;
            }
            return Err(Status::internal(format!("snapshot failed: {err}")));
        }
        phases.mark("seal");

        {
            let mut current = self.memory_chain.lock().await;
            if diff {
                current.push(next.clone());
            } else {
                *current = self.layout().memory.map(String::from).into_iter().collect();
                Self::remove_stale_diffs(&self.workdir, false).await;
            }
        }

        if let Some(tpm) = tpm {
            let written = match diff {
                true => Some(next.as_str()),
                false => self.layout().memory,
            };
            if let Err(err) = self.sync_snapshot(written).await {
                let _ = vm.resume().await;
                return Err(err);
            }
            return self.restore_past_tpm(slot, &tpm, paused).await;
        }

        let paused_for = paused_for.unwrap_or_else(|| paused.elapsed());
        tracing::debug!(
            sandbox = self.id(),
            paused_ms = paused_for.as_millis() as u64,
            %phases,
            "checkpoint timing"
        );
        if let Err(err) = resumed {
            let vm = slot.take().expect("the vm was present a moment ago");
            self.forget_agent().await;
            self.enter_suspended();
            self.retire_cpu(&vm);
            if let Err(err) = vm.kill().await {
                tracing::error!(sandbox = self.id(), %err, "vmm did not stop after a failed resume");
            }
            return Err(Status::internal(format!(
                "checkpoint written but the guest could not be resumed; \
                 the sandbox is suspended and can be resumed: {err}"
            )));
        }

        // The pause severed the guest's vsock, so the cached channel now points
        // at a connection that no longer exists. Dropping it here is what stops
        // the next exec failing as though the guest itself were broken.
        self.forget_agent().await;
        Ok(paused_for)
    }

    /// Ends a checkpoint of a TPM guest, paused with its snapshot written:
    /// packs its TPM's state into `tpm` and restores the guest from that
    /// snapshot. swtpm answers one control connection at a time, which the
    /// running VMM holds, so the state is read once that VMM has stopped and
    /// had the emulator store its volatile state, which the restore resumes
    /// from. The guest carries on from the instant it was paused, as after a
    /// resume. A guest that cannot be restored is left suspended on the
    /// snapshot.
    async fn restore_past_tpm(
        &self,
        mut slot: tokio::sync::MutexGuard<'_, Option<Vm>>,
        tpm: &Path,
        paused: std::time::Instant,
    ) -> Result<std::time::Duration, Status> {
        let vm = slot.take().expect("the vm was present a moment ago");
        self.retire_cpu(&vm);
        if let Err(err) = vm.kill().await {
            tracing::error!(sandbox = self.id(), %err, "vmm did not stop for a TPM capture");
        }
        let packed = match self.tpm_dir() {
            Some(dir) => crate::tpm::pack(&dir, tpm).await,
            None => Err(Status::internal("the sandbox's TPM has no directory")),
        };
        let mut spec = self.spec.lock().unwrap().clone();
        spec.restore.memory.chain = self.memory_chain.lock().await.clone();
        let limits = spec.limits.clone();
        crate::keys::installed()
            .prepare(self.id(), &mut spec)
            .await?;
        let restored = Vm::restore(spec, true).await;
        let paused_for = paused.elapsed();
        self.forget_agent().await;
        match restored {
            Ok(vm) => {
                start_cpu_cap(&vm, &limits, self.id());
                *slot = Some(vm);
            }
            Err(err) => {
                self.enter_suspended();
                return Err(Status::internal(format!(
                    "checkpoint written but the guest could not be restored after its TPM was \
                     captured; the sandbox is suspended and can be resumed: {err}"
                )));
            }
        }
        packed?;
        Ok(paused_for)
    }

    /// Clones a macOS sandbox's machine into `dest` for a cold boot, with its
    /// image environment. A running guest flushes its writes and is paused
    /// for the clone, which is crash-consistent at that instant. The pause,
    /// clone and resume run on a task of their own, so a caller that gives up
    /// cannot leave the guest paused.
    async fn capture_machine(
        self: &Arc<Self>,
        dest: &Path,
        environment: &crate::oci::ImageEnvironment,
    ) -> Result<(), Status> {
        if self.is_running() {
            self.await_handshake().await?;
            self.sync_guest().await;
        }
        let (sandbox, to) = (Arc::clone(self), dest.to_path_buf());
        tokio::spawn(async move {
            let captured = sandbox.capture_paused(&to).await;
            // A macOS guest's clock falls back to its own across a pause.
            if sandbox.is_running()
                && let Err(err) = sandbox.sync_clock().await
            {
                tracing::debug!(sandbox = sandbox.id(), %err, "guest clock not synced after a capture");
            }
            captured
        })
        .await
        .map_err(|err| Status::internal(format!("the capture did not finish: {err}")))??;
        crate::oci::keep_environment(dest, environment)
            .await
            .map_err(|err| Status::internal(format!("keeping the image environment: {err}")))
    }

    /// [`Self::capture_machine`]'s clone, under a paused guest when it runs.
    /// A clone past its deadline is given up on. A guest that cannot be
    /// resumed is stopped on its disk rather than left paused while it reads
    /// as running.
    async fn capture_paused(&self, dest: &Path) -> Result<(), Status> {
        let capture = |dest: &Path| {
            let (from, to) = (self.workdir.clone(), dest.to_path_buf());
            async move {
                match tokio::time::timeout(CAPTURE_TIMEOUT, crate::macnode::capture(&from, &to))
                    .await
                {
                    Ok(captured) => captured
                        .map_err(|err| Status::internal(format!("capturing the machine: {err}"))),
                    Err(_) => Err(Status::deadline_exceeded(format!(
                        "cloning the machine took longer than {}s",
                        CAPTURE_TIMEOUT.as_secs()
                    ))),
                }
            }
        };
        let mut slot = self.vm.lock().await;
        let Some(vm) = slot.as_ref() else {
            return capture(dest).await;
        };
        let mut phases = burrow_vmm::Phases::start();
        vm.pause()
            .await
            .map_err(|err| Status::internal(format!("pausing the guest: {err}")))?;
        phases.mark("pause");
        let captured = capture(dest).await;
        phases.mark("clone");
        let mut resumed = vm.resume().await;
        for _ in 1..RESUME_ATTEMPTS {
            if resumed.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            resumed = vm.resume().await;
        }
        phases.mark("resume");
        tracing::debug!(sandbox = self.id(), %phases, "captured a running macOS machine");
        if let Err(err) = resumed {
            let vm = slot.take().expect("the vm was present a moment ago");
            self.retire_cpu(&vm);
            if let Err(err) = vm.kill().await {
                tracing::error!(sandbox = self.id(), %err, "vmm did not stop");
            }
            drop(slot);
            self.forget_agent().await;
            return Err(Status::internal(format!(
                "the guest paused for a capture could not be resumed, so it was stopped on its \
                 disk: {err}"
            )));
        }
        captured
    }

    /// Flattens the memory chain when it is longer than `depth`.
    ///
    /// Safe with the guest running: `merge_chain` renames a new file over the
    /// base and the diffs are only unlinked, so the page-fault handler keeps
    /// serving the inodes it already holds open.
    async fn compact_past(&self, depth: usize) {
        if self.memory_chain.lock().await.len() > depth {
            self.compact_memory_chain().await;
        }
    }

    /// Copies everything a fork needs into `dest`, and the command logs into
    /// `logs`, returning the child's memory chain. `capture` is the disk a
    /// checkpoint cloned while the guest was paused, moved in as the child's;
    /// without one the source is not running and its disk is cloned as is.
    ///
    /// The VM slot is held throughout, so a suspend, resume or checkpoint
    /// cannot add a layer to the chain half way through copying it.
    ///
    /// The chain is copied whole rather than flattened: the restore path
    /// already reads a chain, being how every suspended sandbox comes back, and
    /// flattening here would put an extra full-image rewrite on the fork's
    /// critical path for a cost the child pays lazily anyway.
    async fn stage_fork(
        &self,
        dest: &Path,
        logs: Option<&Path>,
        capture: Option<&Path>,
    ) -> Result<Vec<String>, Status> {
        self.durable.settle_memory().await;
        let _slot = self.vm.lock().await;
        let chain = self.memory_chain.lock().await.clone();
        if chain.is_empty() {
            return Err(Status::failed_precondition(
                "sandbox has no snapshot to fork from",
            ));
        }

        let io =
            |what: &str, err: std::io::Error| Status::internal(format!("forking {what}: {err}"));

        // Read-only for the guest's whole life, and already links to the
        // template; another link costs nothing and shares the same pages.
        for file in [crate::boot::file(self.guest_os()), TEMPLATE_ROOTFS] {
            crate::rootdisk::link_or_clone(&self.workdir.join(file), &dest.join(file))
                .await
                .map_err(|err| io(file, err))?;
        }
        // Small, and the child writes its own over it on its first suspend.
        let state = self.layout().state;
        tokio::fs::copy(self.workdir.join(state), dest.join(state))
            .await
            .map_err(|err| io(state, err))?;

        // The chain is linked, not copied. A layer is never written again
        // once it exists: a suspend writes a new diff, and a flatten renames
        // a merged base into place and unlinks the old names, so the child's
        // links keep serving the bytes the source had at the fork. The base
        // is already a link to the template's warm image for the same reason.
        for file in &chain {
            crate::rootdisk::link_or_clone(&self.workdir.join(file), &dest.join(file))
                .await
                .map_err(|err| io(file, err))?;
        }
        // The one file both sides write: a clone, which shares its blocks
        // where the filesystem can.
        let disk = crate::rootdisk::ROOT_DISK;
        match capture {
            Some(capture) => {
                if tokio::fs::rename(capture, dest.join(disk)).await.is_err() {
                    crate::rootdisk::clone(capture, &dest.join(disk))
                        .await
                        .map_err(|err| io(disk, err))?;
                    let _ = tokio::fs::remove_file(capture).await;
                }
            }
            None => {
                crate::rootdisk::clone(&self.workdir.join(disk), &dest.join(disk))
                    .await
                    .map_err(|err| io(disk, err))?;
            }
        }
        // The TPM a checkpoint captured with the disk, or a suspended
        // guest's, whose emulator stored its volatile state as it stopped.
        if self.has_tpm() {
            let dest = dest.join(crate::tpm::FILE);
            match capture.and_then(|capture| self.tpm_capture(capture)) {
                Some(captured) => crate::tpm::place(&captured, &dest)
                    .await
                    .map_err(|err| io(crate::tpm::FILE, err))?,
                None => match self.tpm_dir() {
                    Some(dir) => crate::tpm::pack(&dir, &dest).await?,
                    None => return Err(Status::internal("the sandbox's TPM has no directory")),
                },
            }
        }
        // The child's guest holds the same command table, so it needs the
        // output too: without it, a command that finished before the fork
        // replays nothing.
        if let Some(logs) = logs {
            let (source, logs) = (Arc::clone(&self.logs), logs.to_path_buf());
            tokio::task::spawn_blocking(move || source.copy_to(&logs))
                .await
                .map_err(|err| Status::internal(format!("forking command logs: {err}")))?
                .map_err(|err| io("command logs", err))?;
        }
        Ok(chain)
    }

    /// Copies everything a snapshot object needs into `dest`.
    ///
    /// The same files a fork stages, plus the shape they were taken with:
    /// Firecracker restores a machine configuration from the snapshot rather
    /// than from what a later caller asks for, and a snapshot that outlives its
    /// sandbox has nothing else left to read it from.
    async fn stage_snapshot(
        &self,
        dest: &Path,
        capture: Option<&Path>,
    ) -> Result<crate::snapshot::Staged, Status> {
        let chain = self
            .stage_fork(
                dest,
                Some(&dest.join(crate::snapshot::COMMAND_LOGS)),
                capture,
            )
            .await?;
        let (kernel, inspection_root) = {
            let record = self.base_record.lock().unwrap();
            (
                record.kernel.clone(),
                record.inspection_root_fingerprint.clone(),
            )
        };
        let cpu = self.recorded_cpu();
        Ok(crate::snapshot::Staged {
            sandbox_id: self.id.clone(),
            template: self.template_ref(),
            build_digest: crate::template::record_digest(&self.build),
            hypervisor: self.hypervisor,
            guest_os: self.guest_os(),
            vcpus: self.vcpus(),
            mem_mib: self.mem_mib(),
            boot_mem_mib: self.boot_mem_mib(),
            max_mem_mib: self.max_mem_mib(),
            max_vcpus: self.recorded_max_vcpus(),
            is_nested_virt_enabled: self.is_nested_virt_enabled(),
            disk_mib: size_mib(&dest.join(crate::rootdisk::ROOT_DISK)),
            kernel,
            chain,
            inspection_root,
            is_disk_only: false,
            cpu,
        })
    }

    /// What memory this sandbox's guest saves records of its CPU.
    pub fn recorded_cpu(&self) -> crate::cpuid::Cpu {
        let guest = self.base_record.lock().unwrap().guest_cpu.clone();
        crate::cpuid::recorded(guest.as_ref(), self.hypervisor)
    }

    /// A macOS sandbox's disk snapshot, staged into `dest`: its machine as
    /// [`Self::capture_machine`] takes it, at the shape it has now.
    async fn stage_machine_snapshot(
        self: &Arc<Self>,
        dest: &Path,
        environment: &crate::oci::ImageEnvironment,
    ) -> Result<crate::snapshot::Staged, Status> {
        self.capture_machine(dest, environment).await?;
        let _ = tokio::fs::remove_file(dest.join(burrow_vmm::VZ_MACHINE_ID_FILE)).await;
        Ok(crate::snapshot::Staged {
            sandbox_id: self.id.clone(),
            template: self.template_ref(),
            build_digest: crate::template::record_digest(&self.build),
            hypervisor: self.hypervisor,
            guest_os: self.guest_os(),
            vcpus: self.vcpus(),
            mem_mib: self.mem_mib(),
            boot_mem_mib: self.boot_mem_mib(),
            max_mem_mib: self.max_mem_mib(),
            max_vcpus: self.recorded_max_vcpus(),
            is_nested_virt_enabled: false,
            disk_mib: size_mib(&dest.join(burrow_vmm::VZ_DISK_FILE)),
            kernel: None,
            chain: Vec::new(),
            inspection_root: String::new(),
            is_disk_only: true,
            cpu: crate::cpuid::host().clone(),
        })
    }
}

/// Where the state a new sandbox restores from comes from.
///
/// A live sandbox and a snapshot object hold the same files under the same
/// names, which is what makes both restorable, so they differ only in the copy.
/// How long cloning a paused macOS machine may hold it paused.
const CAPTURE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Tries at resuming a guest paused for a capture before it is stopped.
const RESUME_ATTEMPTS: usize = 3;

/// Why a macOS guest's memory never leaves the Mac that ran it.
const MAC_MEMORY_STAYS: &str = "a macOS guest's memory is saved in a file encrypted for the Mac that \
     wrote it, so it cannot be checkpointed, snapshotted, moved or forked; its disk can be: \
     leave is_memory_checkpointed unset for a disk checkpoint";

/// What a macOS agent reports in Health when its Security framework trusts
/// the inspection root it was given.
const FEATURE_ROOT_TRUSTED: &str = "inspection-root-trusted";

/// The certificate inspected guests trust and its fingerprint.
#[derive(Clone)]
struct InspectionRoot {
    pem: String,
    fingerprint: String,
}

/// What a created sandbox's disk starts from, when not its template's image.
#[derive(Clone, Copy)]
pub(crate) enum Seed<'a> {
    /// A stopped macOS machine's directory to clone and boot cold: a fork's
    /// capture, or a disk snapshot. It carries the image environment, so the
    /// template need not be on this node.
    Machine(&'a Path),
}

#[allow(clippy::large_enum_variant)]
enum RestoreSource<'a> {
    /// A live sandbox, and the disk a checkpoint captured of it if it runs.
    Sandbox(&'a Arc<RunningSandbox>, Option<PathBuf>),
    Snapshot {
        id: &'a str,
        template: String,
        build_digest: String,
        hypervisor: Hypervisor,
        disk_mib: u32,
        kernel: Option<common::Kernel>,
        /// The CPU baseline its guest booted under, if any.
        guest_cpu: Option<common::CpuFingerprint>,
    },
    /// A sandbox's own state in the object store, being adopted here.
    Stored {
        store: &'a crate::objstore::ObjectStore,
        manifest: &'a crate::durable::Manifest,
    },
}

impl RestoreSource<'_> {
    /// The CPU baseline the guest restored from it booted under, which it
    /// keeps; `None` for one shown its node's CPU.
    fn guest_cpu(&self) -> Option<common::CpuFingerprint> {
        match self {
            Self::Sandbox(source, _) => source.base_record.lock().unwrap().guest_cpu.clone(),
            Self::Snapshot { guest_cpu, .. } => guest_cpu.clone(),
            Self::Stored { manifest, .. } => crate::cpuid::guest_of(&manifest.cpu),
        }
    }

    /// Stages the state, returning the memory chain and, when the base is
    /// still arriving, what it is arriving from.
    async fn stage_into(
        &self,
        snapshots: &crate::snapshot::SnapshotStore,
        dest: &Path,
        logs_dir: &Path,
    ) -> Result<(Vec<String>, Option<Arc<crate::chunks::Hydrator>>), Status> {
        match self {
            Self::Sandbox(source, capture) => Ok((
                source
                    .stage_fork(dest, Some(logs_dir), capture.as_deref())
                    .await?,
                None,
            )),
            Self::Snapshot { id, .. } => snapshots.stage_into(id, dest, logs_dir).await,
            Self::Stored { store, manifest } => {
                crate::durable::stage(store, snapshots, manifest, dest, logs_dir).await
            }
        }
    }

    /// The build the state was made from, by directory key.
    fn build(&self) -> String {
        match self {
            Self::Sandbox(source, _) => source.build().to_string(),
            Self::Snapshot { build_digest, .. } => {
                crate::template::key_of(build_digest).unwrap_or_default()
            }
            Self::Stored { manifest, .. } => {
                crate::template::key_of(&manifest.build_digest).unwrap_or_default()
            }
        }
    }

    /// The template as the source's creator named it.
    fn template_ref(&self) -> String {
        match self {
            Self::Sandbox(source, _) => source.template_ref(),
            Self::Snapshot { template, .. } => template.clone(),
            Self::Stored { manifest, .. } => manifest.template.clone(),
        }
    }

    /// The hypervisor the state was written by, which is the only one that
    /// can restore it.
    #[allow(clippy::result_large_err)]
    fn hypervisor(&self) -> Result<Hypervisor, Status> {
        match self {
            Self::Sandbox(source, _) => Ok(source.hypervisor),
            Self::Snapshot { hypervisor, .. } => Ok(*hypervisor),
            Self::Stored { manifest, .. } => manifest.hypervisor(),
        }
    }

    /// The kernel the state was saved with, the only one it restores onto.
    fn kernel(&self) -> Option<common::Kernel> {
        match self {
            Self::Sandbox(source, _) => source.record().kernel,
            Self::Snapshot { kernel, .. } => kernel.clone(),
            Self::Stored { manifest, .. } => manifest.kernel(),
        }
    }

    /// The size of the disk the restored sandbox gets, in MiB.
    fn disk_mib(&self) -> u32 {
        match self {
            Self::Sandbox(source, _) => size_mib(&source.disk_path()),
            Self::Snapshot { disk_mib, .. } => *disk_mib,
            Self::Stored { manifest, .. } => manifest.disk_mib,
        }
    }
}

/// How a VM failed to give its sandbox a guest agent.
enum NoAgent {
    /// No vsock connection reached the agent before the deadline.
    Unreachable(std::time::Duration, String),
    /// The agent connected, and its handshake failed.
    Handshake(String),
    /// A deferred handshake gave up, at the step named.
    Stalled(String),
}

/// Lines of the guest's console a failure carries.
const CONSOLE_LINES: usize = 30;

/// Why a VM's guest agent never answered, as an operator debugging a
/// template needs it: the guest kernel's panic, the VMM's exit and what it
/// last printed, or which step ran out of time, then the console's last
/// lines.
async fn no_agent_reason(vm: &mut Vm, failure: NoAgent) -> String {
    let console = vm.console_tail(usize::MAX).await;
    let lines: Vec<&str> = console.lines().collect();
    let tail = lines[lines.len().saturating_sub(CONSOLE_LINES)..].join("\n");
    let why = if let Some(panic) = burrow_vmm::console::kernel_panic(&console) {
        format!("the guest kernel panicked: {panic}")
    } else if let Some(crash) = burrow_vmm::console::kernel_crash(&console) {
        format!("the guest kernel crashed: {crash}")
    } else if let Some(status) = vm.exit_status() {
        let output = vm.vmm_log_tail(20).await;
        if output == tail {
            return format!(
                "the VMM exited ({status}) before the guest agent connected; its last output \
                 and the guest's console:\n{tail}"
            );
        }
        format!(
            "the VMM exited ({status}) before the guest agent connected; it last printed:\n{output}"
        )
    } else {
        match failure {
            NoAgent::Unreachable(timeout, err) => {
                format!("the guest agent made no vsock connection within {timeout:?}: {err}")
            }
            NoAgent::Handshake(err) => {
                format!("the guest agent connected, and its handshake failed: {err}")
            }
            NoAgent::Stalled(err) => format!("the guest agent never came up: {err}"),
        }
    };
    match tail.is_empty() {
        true => format!("{why}\nthe guest wrote nothing to its console"),
        false => format!("{why}\nconsole, last {CONSOLE_LINES} lines:\n{tail}"),
    }
}

/// Flattens an error and its sources. tonic wraps connector failures in an
/// opaque "transport error", so the useful cause is always further down.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut source = err.source();
    while let Some(err) = source {
        parts.push(err.to_string());
        source = err.source();
    }
    parts.join(": ")
}

#[derive(Clone)]
pub struct SandboxManager {
    /// Seals the secrets a persisted record carries: brokered header values,
    /// forward tokens and Kit credentials. The record in memory stays plain,
    /// since the proxy injects from it.
    vault: Arc<burrow_common::vault::Vault>,
    config: NodeConfig,
    sandboxes: Arc<Mutex<HashMap<String, Arc<RunningSandbox>>>>,
    /// Disk promised to creates still building, and the lock that makes
    /// measuring and promising one step.
    disk_admissions: Arc<crate::diskcap::Admissions>,
    /// CPU admitted to sandboxes being created, restored or recovered, until
    /// they are registered and counted on their own.
    cpu_admitted: Arc<std::sync::Mutex<u64>>,
    /// CPU charged to standbys, which a create that needs it tears down.
    cpu_standbys: Arc<std::sync::Mutex<u64>>,
    cold_boots: Arc<crate::coldboot::ColdBoots>,
    /// Held across a CPU admission, so two cannot both fit the last slot.
    cpu_admission: Arc<Mutex<()>>,
    /// Root disks made ahead of creates, where the filesystem cannot clone.
    spares: crate::rootdisk::Spares,
    standbys: Arc<crate::standby::Standbys>,
    resizer: Arc<crate::resizer::Resizer>,
    /// Ids claimed by a create that has not finished provisioning. Held so a
    /// duplicate create is refused during the seconds a VM takes to build,
    /// rather than only before and after.
    /// Creates and adopts in flight, with the generation each is at.
    creating: Arc<Mutex<HashMap<String, u64>>>,
    /// Ids whose root disk is being replaced; see [`Self::require_settled`].
    recreating: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    /// `None` until the node is given a slice of the fleet's pool.
    ipam: Arc<Mutex<Option<Arc<Ipam>>>>,
    /// sandbox id -> published ports.
    ports: Arc<Mutex<HashMap<String, Vec<firewall::PortMap>>>>,
    /// The userspace network stacks of sandboxes without a tap, which the
    /// firewall sync drives instead of nftables.
    usernets: crate::macnode::UserNets,
    /// The node's slot caps and the VMs starting against them.
    slots: crate::slots::Slots,
    /// Tailcat servers for the sandboxes shared here.
    shares: Arc<crate::share::Shares>,
    /// Source-address -> egress policy, consulted by the proxy.
    proxy_policies: Arc<burrow_proxy::PolicyTable>,
    /// DNS pins, pruned alongside the policy table so a recycled address never
    /// inherits the previous sandbox's resolutions.
    resolutions: Arc<burrow_proxy::Resolutions>,
    /// What the proxy refuses to dial on any sandbox's behalf.
    ///
    /// The same set [`Self::denied_addresses`] renders into the ruleset, and
    /// written from the same place: the proxy runs on the host, outside the
    /// chain that denies these, so a rule the proxy did not hear about is a
    /// rule a sandbox can walk around.
    denied: Arc<burrow_proxy::DeniedAddresses>,
    /// Reported in heartbeats; the orchestrator stops placing here when set.
    draining: Arc<std::sync::atomic::AtomicBool>,
    /// Set once a lessee's sandbox is placed here; see
    /// [`Self::forgo_standbys`].
    has_lessee: Arc<std::sync::atomic::AtomicBool>,
    /// Guest addresses on other nodes that share a private network with a
    /// sandbox here. Refreshed from the orchestrator on every heartbeat.
    remote_members: Arc<Mutex<HashMap<String, Vec<burrow_proto::node::v1::NetworkMember>>>>,
    /// Private-network names, served by this node's resolver. Rebuilt from the
    /// same membership the firewall is rendered from, so what resolves and what
    /// is reachable cannot drift apart.
    directory: Arc<burrow_proxy::directory::Directory>,
    /// Durable mirror of the registry, so a restart can pick sandboxes back up.
    store: Arc<burrow_store::Store>,
    /// Snapshot objects this node holds. Outside the sandbox map deliberately:
    /// a snapshot outlives the sandbox it was taken from.
    snapshots: Arc<crate::snapshot::SnapshotStore>,
    /// Live copy of the event log, for tails that are following it. The log
    /// itself is the `events` table; this only carries what is appended.
    events: tokio::sync::broadcast::Sender<common::Event>,
    /// Pushes the log to the orchestrator and tells a lifecycle call when its
    /// event is committed there.
    delivery: Arc<crate::delivery::Delivery>,
    /// Where event and session rows are written, in order.
    journal: crate::journal::Journal,
    /// Every sandbox's totals as of the last reaper tick, for the exporter.
    metrics: crate::metrics::SandboxMetrics,
    /// Live readings, shared by every caller watching one sandbox.
    stats: Arc<stats::Hub>,
    volumes: Arc<crate::volume::VolumeStore>,
    /// Woken when this node has something the orchestrator should hear about
    /// before the next scheduled heartbeat.
    announce: Arc<tokio::sync::Notify>,
    /// Addresses of the fleet's edge routers, denied to every sandbox
    /// alongside the control plane.
    ///
    /// Learned on the heartbeat rather than configured: an edge is opt-in per
    /// node, so this node cannot know from its own flags which of its peers
    /// serves one. Its own is in here too.
    edge_addresses: Arc<std::sync::Mutex<Vec<std::net::IpAddr>>>,
    /// Sandboxes provisioned ahead of demand, ready to be handed out.
    ///
    /// A create otherwise spends its whole time restoring a VM, waiting for its
    /// agent to accept and handshaking. Doing it in advance turns a create into
    /// bookkeeping.
    /// The root handed to sandboxes that opted in to TLS inspection. Set once
    /// at startup, read on every create.
    inspection_ca: Arc<std::sync::Mutex<Option<InspectionRoot>>>,
    /// Where node-side policy events, a request rule expiring among them, are
    /// recorded beside the proxy's. Set once at startup.
    audit: Arc<std::sync::Mutex<Option<burrow_proxy::AuditLog>>>,
    /// Request rules already seen to have expired, by sandbox, position,
    /// domain and expiry, so each expiry is recorded and re-rendered once.
    expired_rules: Arc<std::sync::Mutex<std::collections::HashSet<ExpiredRule>>>,
    /// Serialises the whole of [`SandboxManager::sync_firewall`].
    ///
    /// The render is taken from a snapshot of the sandbox map, but applying it
    /// touches nftables, the proxy's policy table and the resolver's pins, none
    /// of which are under that lock. Two syncs that overlapped could therefore
    /// apply in the opposite order to the one they rendered in, leaving the
    /// node enforcing an older ruleset than it believes, including one that
    /// still names a sandbox that has been deleted. Held across snapshot,
    /// render and apply, so the last render to start is the last to land.
    firewall: Arc<tokio::sync::Mutex<()>>,
    /// Creates whose rules are in force before their sandbox is in the map;
    /// see [`SandboxManager::rule_ahead`].
    ruled_ahead: Arc<std::sync::Mutex<HashMap<String, Ruled>>>,
    /// The control plane the last full render denied, which is what an
    /// incremental add relies on being in force; `None` before one lands.
    applied_denied: Arc<std::sync::Mutex<Option<Vec<std::net::IpAddr>>>>,
    /// Each sandbox's peerings as the ruleset last applied them, by guest
    /// address, so flows a membership no longer admits can be cut.
    applied_peerings: Arc<tokio::sync::Mutex<Option<PeeringsByGuest>>>,
    /// Which sandbox each tap is, for the drops the firewall logs.
    drop_owners: Arc<crate::droplog::Owners>,
    /// What each template has been asked for, and what has been warmed.
    ///
    /// Both halves are bounded per template. The shapes come from create
    /// requests, so a caller choosing a fresh vcpu/memory pair every time would
    /// otherwise grow this for the life of the node *and* queue a full warm
    /// build, costing a boot, a snapshot and the node's one warm build lock,
    /// for every novel one.
    warm_shapes: Arc<std::sync::Mutex<HashMap<String, WarmShapes>>>,
    /// When each warm snapshot directory was last discarded for a guest that
    /// never came up.
    warm_discards: Arc<std::sync::Mutex<HashMap<PathBuf, std::time::Instant>>>,
    /// Restores of each warm snapshot the hypervisor has refused in a row.
    warm_restore_failures: Arc<std::sync::Mutex<RestoreFailures>>,
    /// A test manager's data directory, removed with its last clone.
    #[cfg(test)]
    temp: Option<Arc<tempfile::TempDir>>,
    /// Held by an automatic warm build from its admission checks to its
    /// finish, so they run one after another with the checks made against
    /// the node as it is when each starts.
    warm_queue: Arc<tokio::sync::Mutex<()>>,
    /// How long this node may go on resuming durable sandboxes without
    /// hearing from the orchestrator.
    lease: Arc<std::sync::Mutex<NodeLease>>,
    /// Sandboxes moved off this node whose teardown is still running, each
    /// gate held until it finishes. A move straight back waits on it, or the
    /// teardown would take the returning sandbox's directory and lease too.
    releasing: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Sandboxes recovery kept but could not put back in service.
    held: Arc<std::sync::Mutex<HashMap<String, Held>>>,
    /// The builds the orchestrator wants warm, by directory key: those a tag
    /// resolves to. `None` until it first says.
    warm_wanted: Arc<std::sync::Mutex<Option<std::collections::HashSet<String>>>>,
    /// The routes bringing public addresses to their taps, synced with every
    /// ruleset.
    host_routes: Arc<burrow_net::public::HostRoutes>,
    /// Which sandbox holds each public address, for waking and auditing.
    public_index: Arc<crate::publicip::PublicIndex>,
}

/// The public addresses one tapped sandbox holds, taken with the ruleset.
struct Publics {
    sandbox_id: String,
    ips: Vec<common::PublicIp>,
}

/// A sandbox recovery found on disk and could not bring back: its record,
/// failed and with the reason, and what of this node it still holds.
struct Held {
    record: common::Sandbox,
    generation: u64,
    workdir: Option<PathBuf>,
    is_leased: bool,
}

enum Recovery {
    Restored,
    Held,
    Gone,
}

/// Renewed by every heartbeat the orchestrator answers. Once it runs out the
/// orchestrator may write this node off and let another adopt its durable
/// sandboxes, so from then on this node resumes none of them on its own say.
///
/// The confirm lease is the node's own, off unless set: how long it keeps
/// sandboxes running without the orchestrator confirming it should, counted
/// from the last confirmation or, before any, from when it was set.
#[derive(Default)]
struct NodeLease {
    renewed: Option<std::time::Instant>,
    length: std::time::Duration,
    confirmed: Option<std::time::Instant>,
    confirm_length: std::time::Duration,
    is_unconfirmed: bool,
}

/// Distinct shapes of one template whose demand is counted, and whose build
/// attempts are remembered.
///
/// Only a tally, so it is cheap, but it is keyed by numbers a caller chooses
/// and therefore has to be bounded like everything else. The least-requested
/// entry makes way, which keeps the shapes that recur and drops the one-offs.
const MAX_TRACKED_SHAPES: usize = 16;

/// How long an automatic warm build waits for the node to have no create in
/// flight before giving the slot up.
const WARM_IDLE_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The pause after an automatic warm build before the next may start, so a
/// burst of new shapes does not keep the node booting warm VMs back to back.
const WARM_BUILD_GAP: std::time::Duration = std::time::Duration::from_secs(2);

/// One template's warm bookkeeping.
#[derive(Default)]
struct WarmShapes {
    /// Creates seen per shape, capped at [`MAX_TRACKED_SHAPES`].
    demand: Vec<(ShapeKey, u32)>,
    /// Shapes a build has been started for, oldest first, capped at
    /// [`MAX_TRACKED_SHAPES`].
    ///
    /// One attempt per shape while it is remembered: a build holds the node's
    /// warm build lock, and one that failed usually fails again for the same
    /// reason. A shape is forgotten when its snapshot is evicted, so asking
    /// for it again builds it again.
    attempted: Vec<(ShapeKey, Attempt)>,
}

/// Where one shape's warm build is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Attempt {
    Queued,
    Warming,
    /// Finished, its snapshot on disk or found there already.
    Done,
    /// Failed with this, and waiting out its backoff to try again.
    Retrying(String),
    Failed(String),
    /// Failed for want of room, so the next create of the shape tries again.
    Declined(String),
}

/// How many times a warm build is tried before its shape is left failed.
const WARM_TRIES: u32 = 6;

/// The wait before the first retry of a failed warm build, doubled for each
/// later one up to [`WARM_RETRY_MAX`].
const WARM_RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(30);
const WARM_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// How long to wait before trying a warm build again after its `failures`th
/// failure with `code`, or `None` to leave it failed: the cause will not pass
/// on its own, or it has been tried [`WARM_TRIES`] times.
fn warm_retry_after(code: tonic::Code, failures: u32) -> Option<std::time::Duration> {
    use tonic::Code;
    let is_lasting = matches!(
        code,
        Code::FailedPrecondition
            | Code::NotFound
            | Code::InvalidArgument
            | Code::Unimplemented
            | Code::PermissionDenied
    );
    if is_lasting || failures >= WARM_TRIES {
        return None;
    }
    Some(
        WARM_RETRY_FIRST
            .saturating_mul(1 << failures.saturating_sub(1).min(16))
            .min(WARM_RETRY_MAX),
    )
}

impl Attempt {
    fn state(&self) -> Option<(common::WarmState, &str)> {
        match self {
            Self::Queued => Some((common::WarmState::Queued, "")),
            Self::Warming => Some((common::WarmState::Warming, "")),
            Self::Retrying(error) => Some((common::WarmState::Queued, error)),
            Self::Done => None,
            Self::Failed(error) | Self::Declined(error) => Some((common::WarmState::Failed, error)),
        }
    }
}

impl WarmShapes {
    /// Counts one create of `key` and says whether it now deserves a snapshot.
    fn record_demand(&mut self, key: &ShapeKey, policy: &crate::warm::WarmPolicy) -> bool {
        // Pinned shapes, the one a create with no resource policy asks for
        // among them, are warmed on sight rather than on repetition.
        if policy.is_pinned(key.shape()) {
            return true;
        }
        if let Some(entry) = self.demand.iter_mut().find(|(shape, _)| shape == key) {
            entry.1 = entry.1.saturating_add(1);
            return entry.1 >= policy.demand;
        }
        if self.demand.len() >= MAX_TRACKED_SHAPES {
            // The least-requested entry, which is the one a burst of novel
            // shapes would otherwise be able to push the recurring ones out with.
            let (weakest, _) = self
                .demand
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, count))| *count)
                .map(|(index, entry)| (index, entry.1))
                .expect("the tally is not empty here");
            self.demand.swap_remove(weakest);
        }
        self.demand.push((key.clone(), 1));
        policy.demand <= 1
    }

    /// Claims the one attempt this shape gets, or says it is already taken.
    fn claim_attempt(&mut self, key: &ShapeKey) -> bool {
        if let Some(index) = self.attempted.iter().position(|(shape, _)| shape == key) {
            if !matches!(self.attempted[index].1, Attempt::Declined(_)) {
                return false;
            }
            self.attempted.remove(index);
        }
        self.attempted.push((key.clone(), Attempt::Queued));
        // Oldest first, so the cap forgets the shape that has gone longest
        // without being asked for rather than refusing the new one.
        if self.attempted.len() > MAX_TRACKED_SHAPES {
            self.attempted.remove(0);
        }
        true
    }

    /// Gives an attempt back, for a build the node declined to start or a
    /// snapshot it evicted.
    fn forget(&mut self, key: &ShapeKey) {
        self.attempted.retain(|(shape, _)| shape != key);
    }

    /// Moves an attempt waiting to retry back to the queue, and says whether
    /// it was still waiting: one forgotten or claimed again meanwhile is no
    /// longer the retry's.
    fn requeue(&mut self, key: &ShapeKey) -> bool {
        match self.attempted.iter_mut().find(|(shape, _)| shape == key) {
            Some((_, attempt)) if matches!(attempt, Attempt::Retrying(_)) => {
                *attempt = Attempt::Queued;
                true
            }
            _ => false,
        }
    }

    /// Moves a claimed attempt on, and says whether it was still claimed.
    fn advance(&mut self, key: &ShapeKey, attempt: Attempt) -> bool {
        let Some(entry) = self.attempted.iter_mut().find(|(shape, _)| shape == key) else {
            return false;
        };
        entry.1 = attempt;
        true
    }
}

/// The machine a warm snapshot is taken as, which is what a create has to
/// match to restore it.
///
/// Both are fixed when the VM is built and cannot be changed by a restore.
/// The disk is not part of it: a create asking for more than the snapshot's
/// restores it and grows the disk, and every snapshot is built at its
/// template's default disk.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ShapeKey {
    template: String,
    vcpus: u32,
    mem_mib: u32,
    max_mem_mib: u32,
    max_vcpus: u32,
}

impl ShapeKey {
    fn of(template: &str, resources: &common::ResourcePolicy) -> Self {
        let shape = crate::warm::Shape::wanted(resources);
        Self {
            template: template.to_string(),
            vcpus: shape.vcpus,
            mem_mib: shape.mem_mib,
            max_mem_mib: shape.max_mem_mib,
            max_vcpus: shape.max_vcpus,
        }
    }

    fn shape(&self) -> crate::warm::Shape {
        crate::warm::Shape {
            vcpus: self.vcpus,
            mem_mib: self.mem_mib,
            disk_mib: 0,
            max_mem_mib: self.max_mem_mib,
            max_vcpus: self.max_vcpus,
        }
    }
}

impl SandboxManager {
    pub fn new(
        config: NodeConfig,
        proxy_policies: Arc<burrow_proxy::PolicyTable>,
        resolutions: Arc<burrow_proxy::Resolutions>,
        denied: Arc<burrow_proxy::DeniedAddresses>,
        directory: Arc<burrow_proxy::directory::Directory>,
        store: Arc<burrow_store::Store>,
        vault: burrow_common::vault::Vault,
    ) -> Self {
        crate::keys::install(&config.data_keys);
        let slot_caps = config.slot_caps.clone();
        Self {
            vault: Arc::new(vault),
            inspection_ca: Arc::new(std::sync::Mutex::new(None)),
            audit: Arc::new(std::sync::Mutex::new(None)),
            expired_rules: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            warm_shapes: Arc::new(std::sync::Mutex::new(HashMap::new())),
            warm_discards: Arc::default(),
            warm_restore_failures: Arc::default(),
            #[cfg(test)]
            temp: None,
            warm_queue: Arc::new(tokio::sync::Mutex::new(())),
            firewall: Arc::new(tokio::sync::Mutex::new(())),
            ruled_ahead: Default::default(),
            applied_denied: Default::default(),
            applied_peerings: Default::default(),
            drop_owners: Default::default(),
            snapshots: Arc::new(crate::snapshot::SnapshotStore::new(
                &config.data_dir,
                config.object_store.clone(),
                Hypervisor::ALL
                    .into_iter()
                    .map(|h| (h, config.version(h).to_string()))
                    .collect(),
                Arc::clone(&config.data_keys),
            )),
            volumes: Arc::new(
                crate::volume::VolumeStore::new(&config.data_dir)
                    .with_object_store(config.object_store.clone(), Arc::clone(&config.data_keys)),
            ),
            events: tokio::sync::broadcast::channel(1024).0,
            delivery: Arc::new(crate::delivery::Delivery::new(config.event_delivery)),
            journal: crate::journal::Journal::spawn(),
            metrics: Default::default(),
            shares: Arc::new(crate::share::Shares::new(
                config.share.clone(),
                &config.data_dir,
            )),
            spares: crate::rootdisk::Spares::new(
                config.data_dir.join("spares"),
                config.upgrade_for(burrow_vmm::GuestOs::Linux).cloned(),
            ),
            standbys: Default::default(),
            resizer: Default::default(),
            cold_boots: Arc::new(crate::coldboot::ColdBoots::new(
                config.cold_boots,
                config.cold_boot_wait,
            )),
            config,
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            disk_admissions: Default::default(),
            cpu_admitted: Default::default(),
            cpu_standbys: Default::default(),
            cpu_admission: Default::default(),
            stats: Default::default(),
            creating: Arc::new(Mutex::new(HashMap::new())),
            recreating: Default::default(),
            ipam: Default::default(),
            ports: Arc::new(Mutex::new(HashMap::new())),
            usernets: Default::default(),
            slots: crate::slots::Slots::new(slot_caps),
            proxy_policies,
            resolutions,
            denied,
            directory,
            store,
            draining: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            has_lessee: Default::default(),
            remote_members: Arc::new(Mutex::new(HashMap::new())),
            announce: Arc::new(tokio::sync::Notify::new()),
            edge_addresses: Arc::new(std::sync::Mutex::new(Vec::new())),
            lease: Default::default(),
            releasing: Default::default(),
            held: Default::default(),
            warm_wanted: Default::default(),
            host_routes: Default::default(),
            public_index: Default::default(),
        }
    }

    /// Denies the fleet's edge routers to every sandbox on this node.
    ///
    /// An edge proxies into a published port addressed by sandbox id, so a
    /// sandbox that can reach one has reached every sandbox that edge serves,
    /// without a packet crossing a rule about private networks. Every node's
    /// edge is in here, this node's own included.
    pub async fn set_edge_addresses(&self, addresses: Vec<std::net::IpAddr>) -> Result<(), Status> {
        if let Some((pool, _)) = self.address_slice().await
            && let Some(address) = pool.overlap(addresses.iter().copied())
        {
            tracing::error!(
                %address,
                %pool,
                "a fleet address is inside the sandbox pool, so this node routes it to a sandbox"
            );
        }
        *self.edge_addresses.lock().unwrap() = addresses;
        self.sync_firewall().await
    }

    /// Records who owns each writable volume image before the jail is handed
    /// it, so the grant can be taken back when the sandbox lets go.
    ///
    /// Only the writable ones: a read-only mount is left in `shared` and never
    /// chowned at all.
    async fn remember_volume_owners(&self, mounts: &[common::VolumeMount]) {
        for mount in mounts
            .iter()
            .filter(|mount| !mount.is_tmpfs && !mount.is_read_only)
        {
            self.volumes.remember_owner(&mount.volume).await;
        }
    }

    /// Every address a sandbox is denied outright, whatever its policy says.
    fn denied_addresses(&self) -> Vec<std::net::IpAddr> {
        let mut denied = self.config.control_plane.clone();
        denied.extend(self.edge_addresses.lock().unwrap().iter().copied());
        denied.sort();
        denied.dedup();
        denied
    }

    /// Confines address allocation to this node's slice of the fleet's pool.
    ///
    /// Applied before recovery from what the node last recorded, so sandboxes
    /// reload into the same range they were created in, and again at every
    /// registration. Until then the node has no slice and creates nothing.
    ///
    /// Moving to another slice or pool once sandboxes exist would strand
    /// their addresses, and a pool holding one of the node's own addresses or
    /// the control plane's would route them into sandboxes, so both are
    /// refused and the node keeps what it had.
    pub async fn set_address_slice(&self, pool: AddressPool, index: u32) -> Result<(), String> {
        let held = self.ipam.lock().await.clone();
        if let Some(held) = &held
            && held.pool() == pool
            && held.node_index() == index
        {
            return Ok(());
        }
        let count = self.sandbox_count().await;
        if let Some(held) = &held
            && count > 0
        {
            return Err(format!(
                "this node holds {count} sandboxes addressed from slice {} of the pool {} {}; \
                 it cannot move to slice {index} of {} {} until they are deleted",
                held.node_index(),
                held.pool().cidr(),
                held.pool().cidr6(),
                pool.cidr(),
                pool.cidr6()
            ));
        }
        if let Some((address, prefix)) = burrow_net::ipam::host_networks()
            .into_iter()
            .find(|(address, prefix)| pool.overlaps(*address, *prefix))
        {
            return Err(format!(
                "the pool {} {} overlaps {address}/{prefix}, a network this node is on, which \
                 its sandboxes would take over",
                pool.cidr(),
                pool.cidr6()
            ));
        }
        if let Some(jail) = &self.config.jail
            && pool.blocks() > jail.uids.count
        {
            return Err(format!(
                "the pool {} has {} address blocks, more than --jail-uid-count {} gives VMMs \
                 uids for",
                pool.cidr(),
                pool.blocks(),
                jail.uids.count
            ));
        }
        let mut depended = self.denied_addresses();
        depended.extend(self.config.depends_on.iter().copied());
        if let Some(address) = pool.overlap(depended) {
            return Err(format!(
                "the pool {} {} holds {address}, which this node reaches for its control plane, \
                 a peer, its object store, a registry or its resolver",
                pool.cidr(),
                pool.cidr6()
            ));
        }
        let assigned = Ipam::for_node(pool, index).map_err(|err| err.to_string())?;
        tracing::info!(index, subnet = %assigned.subnet(), %pool, "address pool assigned");
        self.usernets.set_pool(pool);
        *self.ipam.lock().await = Some(Arc::new(assigned));
        Ok(())
    }

    /// Sandboxes this node holds, those recovery left out of service
    /// included: they keep the address they were recorded with.
    pub async fn sandbox_count(&self) -> usize {
        self.sandboxes.lock().await.len() + self.held.lock().unwrap().len()
    }

    /// This node's slice of the pool, once it has one.
    pub async fn address_slice(&self) -> Option<(AddressPool, u32)> {
        self.ipam
            .lock()
            .await
            .as_ref()
            .map(|ipam| (ipam.pool(), ipam.node_index()))
    }

    /// The allocator for this node's slice.
    async fn ipam(&self) -> Result<Arc<Ipam>, Status> {
        self.ipam.lock().await.clone().ok_or_else(|| {
            Status::unavailable(
                "this node has no sandbox address pool yet; the orchestrator gives it one when \
                 it registers",
            )
        })
    }

    /// Allocates `id` an address, as the status a create fails with.
    async fn allocate_lease(&self, id: &str) -> Result<Lease, Status> {
        self.ipam()
            .await?
            .allocate(id)
            .map_err(|err| Status::resource_exhausted(format!("address allocation: {err}")))
    }

    /// Moves a sandbox's files into its jail when a run with `--jailer` off
    /// left them outside it. Without this the sandbox would be found with no
    /// snapshot and discarded.
    async fn move_into_jail(&self, id: &str, hypervisor: Hypervisor, block: u32, workdir: &Path) {
        let Some(owner) = self.config.jail_owner(hypervisor, block) else {
            return;
        };
        if tokio::fs::try_exists(workdir).await.unwrap_or(true) {
            return;
        }
        let found = self.config.data_dir.join("sandboxes").join(id);
        if found == workdir || !tokio::fs::try_exists(&found).await.unwrap_or(false) {
            return;
        }
        let moved = async {
            if let Some(parent) = workdir.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::rename(&found, workdir).await?;
            grant_to_jail(workdir, owner, &crate::boot::shared()).await
        };
        match moved.await {
            Ok(()) => {
                tracing::info!(sandbox = id, %hypervisor, "moved the sandbox's files into its jail")
            }
            Err(err) => {
                tracing::error!(sandbox = id, %err, "could not move the sandbox's files into its jail")
            }
        }
    }

    /// Records which remote addresses share a private network with sandboxes
    /// here, then re-renders so mesh traffic is permitted.
    pub async fn set_remote_members(
        &self,
        members: HashMap<String, Vec<burrow_proto::node::v1::NetworkMember>>,
    ) {
        {
            let mut current = self.remote_members.lock().await;
            if *current == members {
                // Heartbeats arrive constantly; only re-render on a change.
                return;
            }
            *current = members;
        }
        if let Err(err) = self.sync_firewall().await {
            tracing::error!(%err, "could not re-render for remote membership");
        }
    }

    /// Asks the heartbeat loop to report now rather than on its own schedule.
    ///
    /// Placement is driven by the inventory a node last reported, so until the
    /// next heartbeat lands a template built or imported a moment ago is
    /// invisible and a create naming it fails.
    pub fn announce_now(&self) {
        self.announce.notify_one();
    }

    /// Waits for either the heartbeat interval or something worth announcing.
    pub async fn wait_to_report(&self, interval: std::time::Duration) {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = self.announce.notified() => {}
        }
    }

    pub fn kernels(&self) -> &crate::kernels::Kernels {
        &self.config.kernels
    }

    /// Refuses work needing a hypervisor this node does not offer.
    #[allow(clippy::result_large_err)]
    pub fn require_hypervisor(&self, hypervisor: Hypervisor) -> Result<(), Status> {
        if self.config.hypervisors.contains(&hypervisor) {
            return Ok(());
        }
        Err(Status::failed_precondition(format!(
            "this node does not run {hypervisor}; start burrowd with --hypervisors including it"
        )))
    }

    /// The fleet's object store, which every node is started with.
    #[allow(clippy::result_large_err)]
    pub fn object_store(&self) -> Result<&crate::objstore::ObjectStore, Status> {
        self.config
            .object_store
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("this node has no object store"))
    }

    /// Fetches the build in `key` from the object store unless this node
    /// holds it, refused for one this node could not run.
    #[allow(clippy::result_large_err)]
    pub async fn ensure_build(&self, key: &str) -> Result<(), Status> {
        if crate::template::read_manifest(&self.config.data_dir, key)
            .await
            .is_some()
        {
            return Ok(());
        }
        let accept = |manifest: &burrow_common::build::Manifest| {
            crate::buildstore::may_fetch(manifest, cfg!(target_os = "macos"))?;
            let environment: crate::oci::ImageEnvironment = match &manifest.config {
                serde_json::Value::Null => Default::default(),
                config => serde_json::from_value(config.clone())
                    .map_err(|err| Status::data_loss(format!("image config: {err}")))?,
            };
            let (hypervisor, _) = environment.machine()?;
            self.require_hypervisor(hypervisor)
        };
        let store = self.object_store()?.shared();
        let fetch = crate::buildstore::fetch(&store, &self.config.data_dir, key, accept);
        let fetched = match tokio::time::timeout(crate::buildstore::FETCH_TIMEOUT, fetch).await {
            Ok(fetched) => fetched,
            Err(_) => Err(Status::unavailable(format!(
                "fetching build {} from the object store took longer than {}s",
                crate::template::digest_of(key),
                crate::buildstore::FETCH_TIMEOUT.as_secs()
            ))),
        }
        .inspect_err(|err| {
            tracing::warn!(
                build = crate::template::digest_of(key),
                code = ?err.code(),
                err = err.message(),
                "could not fetch a build"
            )
        })?;
        if fetched {
            self.announce_now();
        }
        Ok(())
    }

    /// Holds the build in `key` for a create, fetching it first where this
    /// node does not hold it.
    pub(crate) async fn use_build(&self, key: &str) -> Result<crate::template::BuildUse, Status> {
        let held = crate::template::hold(key).await;
        self.ensure_build(key).await?;
        Ok(held)
    }

    /// Refuses nested virtualization where the guest could not be given it:
    /// under a hypervisor that masks the extensions, or on a node whose KVM
    /// has nesting off.
    #[allow(clippy::result_large_err)]
    fn require_nested_virt(
        &self,
        hypervisor: Hypervisor,
        resources: &common::ResourcePolicy,
    ) -> Result<(), Status> {
        if !resources.is_nested_virt_enabled {
            return Ok(());
        }
        if !hypervisor.capabilities().is_nested_virt_supported {
            return Err(Status::failed_precondition(format!(
                "{hypervisor} on {} cannot give a guest nested virtualization; it needs an \
                 x86_64 node",
                std::env::consts::ARCH
            )));
        }
        if !self.config.is_nested_virt_supported {
            return Err(Status::failed_precondition(
                "this node cannot give a guest nested virtualization: its KVM has nesting off \
                 (kvm_amd or kvm_intel nested=1)",
            ));
        }
        Ok(())
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Marks the node as draining, optionally suspending what it runs.
    ///
    /// Draining only stops *new* placement; existing sandboxes keep working
    /// unless suspended, so a drain can be used to quiesce a host before
    /// maintenance without interrupting anyone mid-command.
    pub async fn set_drain(&self, drain: bool, suspend: bool) -> u32 {
        self.draining
            .store(drain, std::sync::atomic::Ordering::Relaxed);
        self.metrics.publish_drain(drain, burrow_common::unix_now());
        tracing::info!(drain, suspend, "drain state changed");
        if !(drain && suspend) {
            return 0;
        }

        let sandboxes: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        let mut suspended = 0;
        for sandbox in sandboxes {
            if !sandbox.is_running() {
                continue;
            }
            match sandbox
                .suspend(self.config.version(sandbox.hypervisor))
                .await
            {
                Ok(()) => {
                    self.resync_public(&sandbox).await;
                    self.volumes.release_all(sandbox.id());
                    self.sample_last(&sandbox).await;
                    self.persist(&sandbox).await;
                    self.close_session(&sandbox, ENDED_SUSPENDED).await;
                    self.spawn_upload(&sandbox);
                    suspended += 1;
                }
                Err(err) => {
                    tracing::error!(sandbox = sandbox.id(), %err, "could not suspend while draining")
                }
            }
        }
        suspended
    }

    /// Writes a sandbox's current shape to the store.
    /// Persists `sandbox` while this node still holds that very copy of it,
    /// returning whether it did. Under the lock a delete takes it out with,
    /// so its row is never written back after the delete removed it.
    async fn persist_held(&self, sandbox: &Arc<RunningSandbox>) -> bool {
        let sandboxes = self.sandboxes.lock().await;
        if !sandboxes
            .get(sandbox.id())
            .is_some_and(|held| Arc::ptr_eq(held, sandbox))
        {
            return false;
        }
        self.persist(sandbox).await;
        true
    }

    async fn persist(&self, sandbox: &RunningSandbox) {
        let record = sandbox.record();
        let ports = self
            .ports
            .lock()
            .await
            .get(sandbox.id())
            .cloned()
            .unwrap_or_default();
        let mut sealed = record.clone();
        if let Err(err) = seal_secrets(&self.vault, &mut sealed) {
            tracing::error!(sandbox = record.id, %err, "could not seal the record's secrets; not persisting it");
            return;
        }
        let row = burrow_store::SandboxRow {
            id: record.id.clone(),
            template: record.template.clone(),
            record: prost::Message::encode_to_vec(&sealed),
            state: record.state,
            lease_block: sandbox.lease.block,
            tap: sandbox.tap.clone(),
            ports: ports
                .iter()
                .map(|p| burrow_store::PortRow {
                    host_port: p.host_port,
                    guest_port: p.guest_port,
                    is_udp: p.protocol == firewall::Protocol::Udp,
                })
                .collect(),
            share: self.shares.spec(sandbox.id()).await,
            suspended_at: sandbox.suspended_at(),
            generation: sandbox.generation(),
        };
        if let Err(err) = self.store.put_sandbox(&row).await {
            tracing::error!(sandbox = record.id, %err, "failed to persist sandbox");
        }
    }

    /// Appends to the event log, hands the event to anyone following it, and
    /// waits for the orchestrator to commit it.
    ///
    /// Written before it is broadcast, and with the position the store gave
    /// it, so a tail that replays and then follows sees every event exactly
    /// once. The usage figures are the sandbox's totals at this instant.
    async fn emit(&self, sandbox: &RunningSandbox, kind: common::EventKind, detail: &str) {
        let shape = (sandbox.vcpus(), sandbox.mem_mib());
        self.log_event(&sandbox.record(), shape, kind, detail).await;
    }

    /// [`Self::emit`] without waiting for it: queued behind every event
    /// already queued, and written before any emitted after it.
    fn emit_behind(&self, sandbox: &RunningSandbox, kind: common::EventKind, detail: &str) {
        let (record, shape) = (sandbox.record(), (sandbox.vcpus(), sandbox.mem_mib()));
        let (manager, detail) = (self.clone(), detail.to_string());
        self.journal
            .queue(async move { manager.append_event(&record, shape, kind, &detail).await });
    }

    /// [`Self::emit`] for a record, with the vcpus and memory its VM had.
    async fn log_event(
        &self,
        record: &common::Sandbox,
        shape: (u32, u32),
        kind: common::EventKind,
        detail: &str,
    ) {
        let (manager, record, detail) = (self.clone(), record.clone(), detail.to_string());
        self.journal
            .write(async move { manager.append_event(&record, shape, kind, &detail).await })
            .await;
    }

    async fn append_event(
        &self,
        record: &common::Sandbox,
        (vcpus, mem_mib): (u32, u32),
        kind: common::EventKind,
        detail: &str,
    ) {
        let row = burrow_store::EventRow {
            seq: 0,
            node_id: String::new(),
            node_seq: 0,
            at_unix_ms: burrow_common::unix_now_ms(),
            sandbox_id: record.id.clone(),
            kind: kind as i32,
            state: record.state,
            detail: detail.to_string(),
            template: record.template.clone(),
            metadata_json: serde_json::to_string(&record.tags).unwrap_or_else(|_| "{}".into()),
            cpu_usage_usec: record.cpu_usage_usec,
            rx_bytes: record.rx_bytes,
            tx_bytes: record.tx_bytes,
            vcpus,
            mem_mib,
            lessee: record.lessee.clone(),
        };
        let seq = match self.store.append_event(&row).await {
            Ok(seq) => seq,
            Err(err) => {
                tracing::error!(sandbox = record.id, kind = kind.label(), %err, "could not record an event");
                return;
            }
        };
        let _ = self
            .events
            .send(common::Event::from(burrow_store::EventRow { seq, ..row }));
        self.delivery.wait(seq).await;
    }

    pub fn subscribe_events(&self) -> tokio::sync::broadcast::Receiver<common::Event> {
        self.events.subscribe()
    }

    pub fn delivery(&self) -> Arc<crate::delivery::Delivery> {
        Arc::clone(&self.delivery)
    }

    pub fn metrics(&self) -> &crate::metrics::SandboxMetrics {
        &self.metrics
    }

    pub fn cold_boots(&self) -> Arc<crate::coldboot::ColdBoots> {
        Arc::clone(&self.cold_boots)
    }

    /// Refuses a lifecycle call while its events could not be delivered, if
    /// the node was told to.
    #[allow(clippy::result_large_err)]
    pub fn admit(&self) -> Result<(), Status> {
        self.delivery.admit()
    }

    /// Runs a lifecycle call to its end on a task of its own, so a caller that
    /// gives up, a cancelled RPC among them, cannot leave it half done.
    pub fn detached<T, Fut>(
        &self,
        call: impl FnOnce(Self) -> Fut,
    ) -> impl std::future::Future<Output = Result<T, Status>>
    where
        T: Send + 'static,
        Fut: std::future::Future<Output = Result<T, Status>> + Send + 'static,
    {
        use tracing::Instrument as _;
        let task = tokio::spawn(call(self.clone()).in_current_span());
        async move {
            task.await.map_err(|err| {
                Status::internal(format!("the lifecycle call did not finish: {err}"))
            })?
        }
    }

    /// Stops a running sandbox whose VMM is gone and records why, returning
    /// whether it was one.
    async fn retire_lost_vmm(&self, sandbox: &Arc<RunningSandbox>) -> bool {
        let Some(ended_by) = sandbox.retire_lost_vmm().await else {
            return false;
        };
        tracing::warn!(
            sandbox = sandbox.id(),
            ended_by = ended_by.label(),
            reason = sandbox.record().state_reason,
            "the sandbox's VMM exited while it was running; keeping it stopped on its disk"
        );
        self.resync_public(sandbox).await;
        self.forget_stored(sandbox).await;
        self.volumes.release_all(sandbox.id());
        self.persist(sandbox).await;
        self.close_session(sandbox, ended_by).await;
        self.announce_now();
        true
    }

    /// Refuses a call that needs the sandbox's VMM when it has lost it,
    /// stopping the sandbox first.
    async fn require_vmm(&self, sandbox: &Arc<RunningSandbox>) -> Result<(), Status> {
        match self.retire_lost_vmm(sandbox).await {
            true => Err(Status::failed_precondition(format!(
                "sandbox {}: {}",
                sandbox.id(),
                sandbox.record().state_reason
            ))),
            false => Ok(()),
        }
    }

    /// Refuses to restore `what`, saved by `hypervisor` reporting `written`,
    /// unless this node's VMM is the build that restores it.
    fn require_restorable(
        &self,
        what: &str,
        hypervisor: Hypervisor,
        written: &str,
    ) -> Result<(), Status> {
        let running = self.config.version(hypervisor);
        match burrow_common::hypervisor::restores_under(written, running) {
            true => Ok(()),
            false if written.is_empty() => Err(Status::failed_precondition(format!(
                "{what} was saved by Burrow 0.1, whose memory this release does not restore"
            ))),
            false => Err(Status::failed_precondition(format!(
                "{what} was saved by {hypervisor} {written}, and this node runs {hypervisor} \
                 {running}; saved memory restores only under the build that wrote it"
            ))),
        }
    }

    /// Why the saved memory `what` names is discarded and its disk booted
    /// cold rather than restored, or `None` when it restores here: what the
    /// orchestrator found, or the build of `hypervisor` that wrote it.
    #[allow(clippy::result_large_err)]
    fn memory_to_discard(
        &self,
        what: &str,
        hypervisor: Hypervisor,
        written: &str,
        memory: &SavedMemory,
    ) -> Result<Option<String>, Status> {
        if !memory.unrestorable.is_empty() {
            return memory.discard(memory.unrestorable.clone());
        }
        match self.require_restorable(what, hypervisor, written) {
            Ok(()) => Ok(None),
            Err(err) => memory.discard(err.message().to_string()),
        }
    }

    /// Records on `sandbox` and in its events that its saved memory was
    /// discarded for `reason` and its disk booted cold.
    fn note_memory_discarded(&self, sandbox: &RunningSandbox, reason: &str) {
        {
            let mut record = sandbox.base_record.lock().unwrap();
            record.is_memory_discarded = true;
            record.memory_discarded_reason = reason.to_string();
        }
        self.emit_behind(sandbox, EVENT_MEMORY_DISCARDED, reason);
    }

    /// Records that a VM has started for this sandbox.
    ///
    /// Every way a sandbox gets a VM comes through here (a cold or warm boot, a
    /// restore from a fork or a snapshot, a resume), so the list is the whole
    /// history rather than the subset one code path remembered to write.
    ///
    /// `from` is the sandbox's totals from before its VM started, for a VM
    /// that came back from a suspend or a stop: restoring or booting it is
    /// work of the interval it starts, not of the one it ends.
    async fn open_session(
        &self,
        sandbox: &RunningSandbox,
        started_by: common::SessionStart,
        from: Option<Usage>,
    ) {
        self.journal
            .write(self.session_opened(sandbox, started_by, from))
            .await;
    }

    /// [`Self::open_session`] without waiting for its rows, for a create or a
    /// resume whose caller should not wait on them. The session is the
    /// sandbox's at once, so one closed before the rows land still ends it.
    fn open_session_behind(
        &self,
        sandbox: &RunningSandbox,
        started_by: common::SessionStart,
        from: Option<Usage>,
    ) {
        self.journal
            .queue(self.session_opened(sandbox, started_by, from));
    }

    fn session_opened(
        &self,
        sandbox: &RunningSandbox,
        started_by: common::SessionStart,
        from: Option<Usage>,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        let row = burrow_store::SessionRow {
            id: burrow_common::SessionId::generate().to_string(),
            sandbox_id: sandbox.id().to_string(),
            started_at_ms: burrow_common::unix_now_ms(),
            ended_at_ms: 0,
            started_by: started_by as i32,
            ended_by: 0,
        };
        *sandbox.session.lock().unwrap() = Some(row.id.clone());
        let record = with_totals(sandbox.record(), from);
        let shape = (sandbox.vcpus(), sandbox.mem_mib());
        let manager = self.clone();
        async move {
            if let Err(err) = manager.store.put_session(&row).await {
                tracing::error!(sandbox = row.sandbox_id, %err, "could not record a session");
                return;
            }
            manager
                .append_event(&record, shape, EVENT_STARTED, started_by.label())
                .await;
            // Applied as a session lands, which is the one moment the count grows.
            if let Err(err) = manager
                .store
                .retain_recent_sessions(&row.sandbox_id, MAX_SESSIONS)
                .await
            {
                tracing::warn!(sandbox = row.sandbox_id, %err, "could not bound the session list");
            }
        }
    }

    /// Records that this sandbox's VM has stopped. A no-op when none is open.
    async fn close_session(&self, sandbox: &RunningSandbox, ended_by: common::SessionEnd) {
        let Some(id) = sandbox.session.lock().unwrap().take() else {
            return;
        };
        self.sample_last(sandbox).await;
        let (store, sandbox_id) = (self.store.clone(), sandbox.id().to_string());
        self.journal
            .write(async move {
                if let Err(err) = store
                    .end_session(&id, burrow_common::unix_now_ms(), ended_by as i32)
                    .await
                {
                    tracing::error!(sandbox = sandbox_id, %err, "could not close a session");
                }
            })
            .await;
        self.emit(sandbox, EVENT_STOPPED, ended_by.label()).await;
    }

    /// Every VM a sandbox has run, newest first.
    /// The end of a sandbox's console log, `tail_bytes` of it or 64 KiB.
    pub async fn console(
        &self,
        id: &str,
        tail_bytes: u32,
    ) -> Result<burrow_proto::api::v1::ConsoleLog, Status> {
        let sandbox = self.get(id).await?;
        let max_bytes = match u64::from(tail_bytes) {
            0 => 64 * 1024,
            bytes => bytes.min(2 * burrow_vmm::console::MAX_BYTES),
        };
        let (text, is_truncated) =
            burrow_vmm::console::tail_bytes(&sandbox.workdir, max_bytes).await;
        Ok(burrow_proto::api::v1::ConsoleLog { text, is_truncated })
    }

    pub async fn list_sessions(&self, id: &str) -> Result<Vec<common::Session>, Status> {
        // Checked first, so an unknown sandbox is a not-found rather than an
        // empty list that reads as "it never ran".
        self.get(id).await?;
        let rows = self
            .store
            .list_sessions(id)
            .await
            .map_err(|err| Status::internal(format!("reading sessions: {err}")))?;
        Ok(rows
            .into_iter()
            .map(|row| common::Session {
                id: row.id,
                sandbox_id: row.sandbox_id,
                started_at_unix_ms: row.started_at_ms,
                ended_at_unix_ms: row.ended_at_ms,
                started_by: row.started_by,
                ended_by: row.ended_by,
            })
            .collect())
    }

    /// Reads every sandbox's cgroup and byte counters into its running totals.
    ///
    /// Run on the reaper's tick, and again before any ruleset is applied: the
    /// render flushes the counter table, so a sample taken afterwards would
    /// have lost whatever was counted since the last one.
    pub async fn sample_usage(&self) {
        let traffic = match firewall::counters().await {
            Ok(traffic) => traffic,
            Err(err) => {
                tracing::debug!(%err, "could not read the byte counters");
                Default::default()
            }
        };

        let sandboxes: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        futures::future::join_all(sandboxes.iter().map(|sandbox| async {
            self.absorb_traffic(sandbox, &traffic, !sandbox.is_parked());
            // `try_lock`, because a suspend or a restore holds this slot for as
            // long as it takes to write a memory image. A sample skipped is
            // taken on the next tick; one that waited would stall the reaper.
            if let Ok(slot) = sandbox.vm.try_lock()
                && let Some(vm) = slot.as_ref()
            {
                sandbox.absorb_cpu(vm);
                let _ = tokio::time::timeout(
                    THROTTLED_TIMEOUT,
                    sandbox.absorb_throttled(vm, self.usernets.throttled(sandbox.id())),
                )
                .await;
            }
            sandbox.ensure_feed();
        }))
        .await;
    }

    /// Folds a sandbox's byte counters into its totals, or, while it has no
    /// VM, only into its baseline: what arrives for a suspended or stopped
    /// sandbox is dropped at its tap and reaches no guest.
    fn absorb_traffic(
        &self,
        sandbox: &RunningSandbox,
        traffic: &HashMap<std::net::Ipv4Addr, firewall::Traffic>,
        is_counted: bool,
    ) {
        // A sandbox on a userspace stack is counted there, not by nftables.
        let Some(counted) = self
            .usernets
            .traffic(sandbox.id())
            .or_else(|| traffic.get(&sandbox.lease.guest_ip).copied())
        else {
            return;
        };
        if is_counted {
            sandbox.absorb_traffic(counted);
        } else {
            sandbox.rebase_traffic(counted);
        }
    }

    /// The totals a VM about to start is counted from, with the byte
    /// baseline moved up to now so nothing that arrived while it had none is
    /// counted once it does.
    async fn boundary(&self, sandbox: &RunningSandbox) -> Usage {
        let traffic = firewall::counters().await.unwrap_or_default();
        self.absorb_traffic(sandbox, &traffic, false);
        sandbox.totals()
    }

    /// One sandbox's readings, taken as its VM stops, so the totals the
    /// `stopped` event carries end that interval. A VM already gone had its
    /// cpu read as it was killed.
    async fn sample_last(&self, sandbox: &RunningSandbox) {
        let traffic = firewall::counters().await.unwrap_or_default();
        self.absorb_traffic(sandbox, &traffic, true);
        if let Ok(slot) = sandbox.vm.try_lock()
            && let Some(vm) = slot.as_ref()
        {
            sandbox.absorb_cpu(vm);
        }
    }

    /// Reattaches to sandboxes recorded by a previous run of this daemon.
    ///
    /// A VMM does not survive its parent, so nothing is running at this point.
    /// Sandboxes that were snapshotted (paused explicitly, or suspended during
    /// a graceful shutdown) are restored to `SUSPENDED`, and stopped ones to
    /// `STOPPED`. One that was running when the daemon died has lost its
    /// memory but not its disk, so it comes back stopped with the reason on
    /// its record. One that cannot be put back in service keeps its row and
    /// its files and is reported failed. Only a sandbox with nothing left on
    /// disk is dropped, and its `destroyed` event says so.
    pub async fn recover(&self) {
        let rows = match self.store.list_sandboxes().await {
            Ok(rows) => self.undo_recreations(rows).await,
            Err(err) => {
                tracing::error!(%err, "cannot read sandbox store; starting empty");
                crate::health::recovery_finished();
                return;
            }
        };
        crate::health::recovery_started(rows.len());
        // A VMM does not survive its parent, so every session still open
        // belongs to a VM that is already gone. Closed here rather than left
        // open forever, and without an end time: nothing observed when those
        // VMs stopped.
        match self.store.close_open_sessions(ENDED_UNKNOWN as i32).await {
            Ok(0) => {}
            Ok(closed) => tracing::info!(closed, "closed sessions left open by the previous run"),
            Err(err) => tracing::error!(%err, "could not close open sessions"),
        }

        // Not returned early when there are no rows: a node that crashed
        // mid-create has nothing recorded and everything to clean up.
        let (mut restored, mut held, mut discarded) = (0, 0, 0);
        for row in rows {
            match self.recover_one(row).await {
                Recovery::Restored => restored += 1,
                Recovery::Held => held += 1,
                Recovery::Gone => discarded += 1,
            }
            crate::health::recovered_one();
        }

        self.collect_orphan_workdirs().await;
        if let Some(root) = self.config.cgroup_root.clone() {
            let _ =
                tokio::task::spawn_blocking(move || burrow_vmm::sweep_empty_cgroups(&root)).await;
        }
        tracing::info!(restored, held, discarded, "sandbox recovery complete");
        if self.config.object_store.is_some() {
            let (blobs, templates) = (
                crate::blobs::BlobStore::new(&self.config.data_dir),
                self.config.builds_dir(),
            );
            tokio::spawn(async move { crate::rootdisk::index_templates(&blobs, &templates).await });
        }
        if let Err(err) = self.sync_firewall().await {
            tracing::error!(%err, "recovered sandboxes have no firewall rules");
        }
        crate::health::recovery_finished();
    }

    async fn recover_one(&self, mut row: burrow_store::SandboxRow) -> Recovery {
        // Read before anything else, because it decides where the sandbox's
        // files are. Secrets are sealed field by field, so the record decodes
        // without them.
        let mut stored = match <common::Sandbox as prost::Message>::decode(&row.record[..]) {
            Ok(stored) => stored,
            Err(err) => {
                let stored = common::Sandbox {
                    template: row.template.clone(),
                    ..Default::default()
                };
                let reason = format!("its stored record does not decode: {err}");
                return self.hold(&row, stored, None, false, reason).await;
            }
        };
        // A hypervisor this build does not know (a newer build's, say) puts
        // the files somewhere this one cannot look, and not finding a
        // snapshot there is no reason to destroy the sandbox.
        let Some(hypervisor) = Hypervisor::from_record(&stored.hypervisor) else {
            let reason = format!(
                "it runs under {}, a hypervisor this build does not know",
                stored.hypervisor
            );
            return self.hold(&row, stored, None, false, reason).await;
        };
        let workdir = self.config.sandbox_dir(&row.id, hypervisor);
        // Its VMM died with the last run, and the tmpfs it sealed memory
        // through with it.
        burrow_vmm::scratch::unmount(&workdir);
        self.move_into_jail(&row.id, hypervisor, row.lease_block, &workdir)
            .await;
        crate::migrate_0_3::manifests::recover_local(&row.id, &workdir).await;
        let layout = hypervisor.layout();
        let guest_os = burrow_vmm::GuestOs::from_record(&stored.guest_os).unwrap_or_default();
        let exists = async |file: &str| {
            tokio::fs::try_exists(workdir.join(file))
                .await
                .unwrap_or(false)
        };
        let is_resumable =
            row.state == common::SandboxState::Suspended as i32 && exists(layout.state).await;

        if !exists(disk_file(guest_os)).await {
            tracing::warn!(
                sandbox = row.id,
                "nothing of the sandbox is left on disk; recording it destroyed"
            );
            stored.id = row.id.clone();
            self.log_recorded(&stored, EVENT_DESTROYED, DETAIL_LOST)
                .await;
            tap::delete(&row.tap).await;
            let _ = self.config.remove_workdir(&workdir).await;
            let _ = tokio::fs::remove_dir_all(self.config.command_logs_dir(&row.id)).await;
            let _ = self.store.delete_sandbox(&row.id).await;
            // Sessions describe a sandbox's VMs and have no owner once it is
            // gone.
            let _ = self.store.delete_sessions(&row.id).await;
            return Recovery::Gone;
        }
        if !is_resumable && row.state != common::SandboxState::Stopped as i32 {
            // Its VM died with the daemon, so the memory is gone and the
            // disk is what is left, which is what a stop leaves too. An older
            // snapshot goes with it: a boot must not come back to one.
            tracing::warn!(
                sandbox = row.id,
                "the VM did not survive the daemon; keeping the sandbox stopped on its disk"
            );
            for file in layout.files() {
                let _ = tokio::fs::remove_file(workdir.join(file)).await;
            }
            RunningSandbox::remove_stale_diffs(&workdir, true).await;
            row.state = common::SandboxState::Stopped as i32;
            row.suspended_at = 0;
            stored.id = row.id.clone();
            stored.state = row.state;
            stored.state_reason = REASON_LOST.to_string();
            row.record = prost::Message::encode_to_vec(&stored);
            if let Err(err) = self.store.put_sandbox(&row).await {
                tracing::error!(sandbox = row.id, %err, "could not record the sandbox as stopped");
            }
            self.log_recorded(&stored, EVENT_STOPPED, DETAIL_LOST).await;
        }

        let mut record = stored.clone();
        if let Err(err) = open_secrets(&self.vault, &mut record) {
            let reason = format!("its stored secrets do not open: {err}");
            return self.hold(&row, stored, Some(workdir), false, reason).await;
        }
        // Hold the recorded lease before anything else can be allocated, so a
        // recovered sandbox keeps the address baked into its snapshot. A
        // duplicate lease may name a tap the accepted sandbox owns; the orphan
        // sweep removes only taps no sandbox kept.
        let reserved = match self.ipam().await {
            Ok(ipam) => ipam
                .reserve(&row.id, row.lease_block)
                .map(|()| ipam)
                .map_err(|err| err.to_string()),
            Err(status) => Err(status.message().to_string()),
        };
        let ipam = match reserved {
            Ok(ipam) => ipam,
            Err(err) => {
                let reason = format!(
                    "its address block {} cannot be reserved: {err}",
                    row.lease_block
                );
                return self.hold(&row, stored, Some(workdir), false, reason).await;
            }
        };
        let Some(lease) = ipam.get(&row.id) else {
            ipam.release(&row.id);
            let reason = format!("its address block {} has no lease", row.lease_block);
            return self.hold(&row, stored, Some(workdir), false, reason).await;
        };
        let owner = self.config.jail_owner(hypervisor, lease.block);
        if let Some((uid, _)) = owner {
            use std::os::unix::fs::MetadataExt as _;
            if let Ok(meta) = tokio::fs::metadata(&workdir).await
                && meta.uid() != uid
            {
                let reason = format!(
                    "its files belong to uid {}, not uid {uid} its VM runs as; a node upgrading \
                     from Burrow 0.1 upgrades through 0.2 first",
                    meta.uid()
                );
                return self.hold(&row, stored, Some(workdir), true, reason).await;
            }
        }
        if hypervisor.capabilities().is_tap_networked
            && let Err(err) =
                tap::create(&lease, hypervisor.capabilities().is_tap_multi_queue, owner).await
        {
            let reason = format!("its tap {} cannot be created: {err}", row.tap);
            return self.hold(&row, stored, Some(workdir), true, reason).await;
        }

        let stored_policy = record.policy.clone().unwrap_or_default();
        let resources = stored_policy.resources.unwrap_or_default();
        // Recovery has to describe the VM exactly as it was, volumes
        // included, or a restore is refused for a drive set that does not
        // match the snapshot.
        let volumes = stored_policy.volumes.clone();
        let usage = Usage {
            cpu_usec: record.cpu_usage_usec,
            rx_bytes: record.rx_bytes,
            tx_bytes: record.tx_bytes,
            throttled: throttled_of(&record),
            ..Default::default()
        };
        let environment =
            crate::oci::sandbox_environment(&self.config.data_dir, &workdir, &build_key(&record))
                .await;
        let spec = crate::spec::sandbox(
            &self.config,
            &crate::spec::Guest {
                id: &row.id,
                workdir: &workdir,
                hypervisor,
                guest_os,
                lease: &lease,
                tap: &row.tap,
            },
            &crate::spec::Sandbox {
                resources: &resources,
                volumes: &volumes,
                systemd: environment.booted_systemd(),
                is_console_verbose: stored_policy.is_console_verbose,
                is_tpm: record.is_tpm,
                display: crate::oci::Display::of(&environment, record.display.as_ref()),
                bandwidth: crate::bandwidth::of(record.policy.as_ref()),
                disk_io: crate::diskio::of(record.policy.as_ref()),
            },
        );

        let sandbox = Arc::new(RunningSandbox {
            id: record.id.clone(),
            build: build_key(&record),
            hypervisor,
            generation: std::sync::atomic::AtomicU64::new(row.generation),
            base_record: std::sync::Mutex::new(record),
            state: std::sync::atomic::AtomicI32::new(row.state),
            vm: Mutex::new(None),
            spec: std::sync::Mutex::new(spec),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            // A sandbox that was running when the node went down never
            // recorded a suspension, so its row says 0, which read
            // literally is 1970 and would put it instantly past its
            // retention. Its suspension starts now, at recovery.
            suspended_at: std::sync::atomic::AtomicI64::new(match row.suspended_at {
                0 => burrow_common::unix_now(),
                at => at,
            }),
            agent_channel: Mutex::new(None),
            agent_features: Mutex::new(None),
            agent_timeout: self.config.agent_timeout(guest_os),
            // A recovered sandbox is suspended: it has no VM, so there is
            // no handshake in flight. The resume that starts one does its
            // own, synchronously.
            handshake: settled(),
            // Rebuilt from disk rather than persisted: the files are the
            // record, and a chain that disagreed with them would fail
            // every restore.
            memory_chain: Mutex::new(discover_memory_chain(&workdir, hypervisor.layout()).await),
            // Carried forward from the stored record: what the sandbox
            // spent before the daemon restarted is still what it spent.
            // The raw readings are not restored, because the counters they
            // came from are gone.
            usage: std::sync::Mutex::new(usage),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &self.config.command_logs_dir(&row.id),
                self.config.command_log_rotation,
            )),
            workdir,
            lease,
            tap: row.tap.clone(),
        });
        self.recover_durability(&sandbox).await;
        if !row.ports.is_empty() {
            self.ports.lock().await.insert(
                row.id.clone(),
                row.ports
                    .iter()
                    .map(|p| firewall::PortMap {
                        host_port: p.host_port,
                        guest_port: p.guest_port,
                        protocol: if p.is_udp {
                            firewall::Protocol::Udp
                        } else {
                            firewall::Protocol::Tcp
                        },
                    })
                    .collect(),
            );
        }
        self.emit(&sandbox, EVENT_RECOVERED, "").await;
        self.sandboxes.lock().await.insert(row.id.clone(), sandbox);
        // Restarted from its stored keys, so the address clients hold is
        // still the one that works. A relay that is unreachable right now
        // is not a reason to lose the share: the server keeps trying.
        if let Some(share) = row.share
            && let Err(err) = self.shares.start(self, &row.id, share).await
        {
            tracing::error!(sandbox = row.id, %err, "could not restart the sandbox's share");
        }
        Recovery::Restored
    }

    /// Keeps a sandbox recovery could not put back in service. Its row and
    /// its files stay, so the next restart tries again; until then it is
    /// listed as failed with the reason, and a delete removes it.
    async fn hold(
        &self,
        row: &burrow_store::SandboxRow,
        mut record: common::Sandbox,
        workdir: Option<PathBuf>,
        is_leased: bool,
        reason: String,
    ) -> Recovery {
        tracing::error!(
            sandbox = row.id,
            reason,
            "sandbox left out of service; its files are kept"
        );
        self.volumes.release_all(&row.id);
        record.id = row.id.clone();
        record.state = common::SandboxState::Failed as i32;
        record.state_reason = reason;
        self.log_recorded(&record, EVENT_RECOVERED, "").await;
        self.held.lock().unwrap().insert(
            row.id.clone(),
            Held {
                record,
                generation: row.generation,
                workdir,
                is_leased,
            },
        );
        Recovery::Held
    }

    /// Logs an event for a sandbox recovery has only the record of. The
    /// record is written on lifecycle calls only, so the figures of the last
    /// event the sandbox logged are taken where they are further on, and its
    /// shape with them.
    async fn log_recorded(&self, record: &common::Sandbox, kind: common::EventKind, detail: &str) {
        let mut record = record.clone();
        let resources = record
            .policy
            .as_ref()
            .and_then(|policy| policy.resources.clone())
            .unwrap_or_default();
        let mut shape = (
            resources.vcpus.max(1),
            match resources.mem_mib {
                0 => DEFAULT_MEM_MIB,
                mem_mib => mem_mib,
            },
        );
        if let Ok(Some(last)) = self.store.last_event_of(&record.id).await {
            record.cpu_usage_usec = record.cpu_usage_usec.max(last.cpu_usage_usec);
            record.rx_bytes = record.rx_bytes.max(last.rx_bytes);
            record.tx_bytes = record.tx_bytes.max(last.tx_bytes);
            if last.vcpus > 0 {
                shape = (last.vcpus, last.mem_mib);
            }
        }
        self.log_event(&record, shape, kind, detail).await;
    }

    /// Removes a sandbox recovery left out of service.
    async fn remove_held(&self, held: Held, detail: &str) {
        let id = held.record.id.clone();
        self.log_recorded(&held.record, EVENT_DESTROYED, detail)
            .await;
        if let Err(err) = self.store.delete_sandbox(&id).await {
            tracing::error!(sandbox = id, %err, "failed to remove sandbox from store");
        }
        if let Err(err) = self.store.delete_sessions(&id).await {
            tracing::error!(sandbox = id, %err, "failed to remove sessions from store");
        }
        if held.is_leased {
            self.release_lease(&id).await;
        }
        if let Some(workdir) = &held.workdir
            && let Err(err) = self.config.remove_workdir(workdir).await
        {
            tracing::warn!(sandbox = id, %err, "failed to remove sandbox directory");
        }
        let _ = tokio::fs::remove_dir_all(self.config.command_logs_dir(&id)).await;
        tracing::info!(
            sandbox = id,
            "removed a sandbox recovery had left out of service"
        );
    }

    /// Removes sandbox directories with no corresponding record.
    ///
    /// These accumulate from crashes. Each holds a root disk and possibly
    /// a memory snapshot, so left alone they quietly consume the node's disk.
    async fn collect_orphan_workdirs(&self) {
        // An import stages under build/ and removes its directory when it is
        // done; one that died mid-unpack, out of disk say, left gigabytes
        // nothing will read.
        let build = self.config.data_dir.join("build");
        if let Ok(mut entries) = tokio::fs::read_dir(&build).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                if entry.file_name().to_string_lossy().starts_with("import-") {
                    let _ = tokio::fs::remove_dir_all(entry.path()).await;
                }
            }
        }
        crate::staged::Cache::new(&self.config.data_dir).prune();
        crate::template::sweep_pending(&self.config.data_dir).await;
        let workdirs: Vec<PathBuf> = self
            .sandboxes
            .lock()
            .await
            .values()
            .map(|sandbox| sandbox.workdir.clone())
            .collect();
        let mut copies = 0;
        for workdir in &workdirs {
            copies += crate::rootdisk::sweep_shrink_copies(workdir).await;
            let _ = tokio::fs::remove_file(workdir.join(crate::resizer::HELPER_IMAGE)).await;
        }
        if copies > 0 {
            tracing::info!(
                copies,
                "removed the copies of disk shrinks a stop cut short"
            );
        }
        let mut known: std::collections::HashSet<String> =
            self.sandboxes.lock().await.keys().cloned().collect();
        known.extend(self.held.lock().unwrap().keys().cloned());

        // Both roots are scanned, not one: with `--jail` a sandbox's workdir
        // is its chroot under the jailer's base, so scanning only
        // `data_dir/sandboxes` would leave every jailed sandbox's directory
        // behind forever.
        //
        // Each root carries the *paths* its known sandboxes occupy rather than
        // their ids. The jailer names a chroot after its own sanitised id, so
        // matching directory names against ids there finds nothing and reads
        // every live sandbox as an orphan.
        let sandboxes_root = self.config.data_dir.join("sandboxes");
        let mut roots = vec![(
            sandboxes_root.clone(),
            known
                .iter()
                .map(|id| sandboxes_root.join(id))
                .collect::<std::collections::HashSet<_>>(),
        )];
        if let Some(jail) = self.config.jail.as_ref().map(|jail| &jail.layout) {
            for hypervisor in Hypervisor::ALL {
                roots.push((
                    jail.hypervisor_dir(hypervisor),
                    known
                        .iter()
                        .map(|id| jail.dir_for(hypervisor, id))
                        .collect(),
                ));
            }
        }
        let logs_root = self.config.data_dir.join("command-logs");
        roots.push((
            logs_root.clone(),
            known.iter().map(|id| logs_root.join(id)).collect(),
        ));
        roots.push((
            self.config.tpm_root(),
            known.iter().map(|id| self.config.tpm_dir(id)).collect(),
        ));

        let journaled = self.journaled_dirs().await;
        let tpm_root = self.config.tpm_root();
        let mut removed = 0;
        for (root, live) in roots {
            let Ok(mut entries) = tokio::fs::read_dir(&root).await else {
                continue;
            };
            while let Ok(Some(entry)) = entries.next_entry().await {
                if live.contains(&entry.path()) || journaled.contains(&entry.path()) {
                    continue;
                }
                // Beside the TPMs' directories are the captures copies of a
                // sandbox are made from, named after it, which a live
                // sandbox's upload or fork may be writing as this runs.
                let is_capture =
                    root == tpm_root && entry.file_type().await.is_ok_and(|kind| kind.is_file());
                if is_capture && known.contains(crate::tpm::capture_owner(&entry.file_name())) {
                    continue;
                }
                let gone = match is_capture {
                    true => tokio::fs::remove_file(entry.path()).await,
                    false => tokio::fs::remove_dir_all(entry.path()).await,
                };
                if gone.is_ok() {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            tracing::info!(removed, "removed orphaned sandbox directories");
        }
        self.collect_orphan_taps(&known).await;
    }

    /// Removes tap devices belonging to no recovered sandbox.
    ///
    /// A tap is programmed before its sandbox is recorded, so a crash in that
    /// window leaves one with no store row to reclaim it by. The host's own
    /// interface list is the only record left, so it is what recovery
    /// reconciles against.
    async fn collect_orphan_taps(&self, known: &std::collections::HashSet<String>) {
        let live: std::collections::HashSet<String> = {
            let sandboxes = self.sandboxes.lock().await;
            known
                .iter()
                .filter_map(|id| sandboxes.get(id).map(|sandbox| sandbox.tap.clone()))
                .collect()
        };

        let Ok(output) = tokio::process::Command::new("ip")
            .args(["-o", "link", "show"])
            .output()
            .await
        else {
            return;
        };
        if !output.status.success() {
            return;
        }

        let mut removed = 0;
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            // `1: lo: <LOOPBACK…`: the name is the second field, and may carry
            // an `@parent` suffix for stacked devices.
            let Some(name) = line
                .split_whitespace()
                .nth(1)
                .map(|field| field.trim_end_matches(':'))
                .map(|field| field.split('@').next().unwrap_or(field))
            else {
                continue;
            };
            // Only burrow's own taps, which are named `bt<block>`.
            if !name.starts_with("bt")
                || name.len() == 2
                || !name[2..].bytes().all(|b| b.is_ascii_digit())
            {
                continue;
            }
            if live.contains(name) {
                continue;
            }
            tap::delete(name).await;
            removed += 1;
        }
        if removed > 0 {
            tracing::info!(removed, "removed tap devices belonging to no sandbox");
        }
    }

    /// Snapshots every running sandbox so a restart can resume them.
    ///
    /// Called on shutdown. Without it, stopping the daemon destroys every
    /// sandbox on the node; with it, a restart is a pause and a resume.
    pub async fn suspend_all(&self) {
        for standby in self.standbys.drain() {
            self.discard_standby(standby).await;
        }
        let sandboxes: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        let mut suspended = 0;
        for sandbox in sandboxes {
            if !sandbox.is_running() {
                continue;
            }
            match sandbox
                .suspend(self.config.version(sandbox.hypervisor))
                .await
            {
                // Persisted before the event is sent: a stop that runs out of
                // time waiting on the control plane must not leave the store
                // saying `Running` over a snapshot that is on disk.
                Ok(()) => {
                    self.volumes.release_all(sandbox.id());
                    self.sample_last(&sandbox).await;
                    self.persist(&sandbox).await;
                    self.close_session(&sandbox, ENDED_SUSPENDED).await;
                    suspended += 1;
                }
                Err(err) => {
                    tracing::error!(sandbox = sandbox.id(), %err, "could not suspend for shutdown")
                }
            }
        }
        tracing::info!(suspended, "suspended sandboxes for shutdown");
    }

    /// Publishes a guest port on the node's address.
    pub async fn expose_port(
        &self,
        sandbox_id: &str,
        guest_port: u16,
        requested_host_port: u16,
        protocol: firewall::Protocol,
    ) -> Result<firewall::PortMap, Status> {
        if guest_port == 0 {
            return Err(Status::invalid_argument("guest_port is required"));
        }
        // Confirms the sandbox exists before any allocation happens.
        self.get(sandbox_id).await?;

        let mut ports = self.ports.lock().await;
        let taken: std::collections::HashSet<u16> =
            ports.values().flatten().map(|p| p.host_port).collect();

        let host_port = if requested_host_port != 0 {
            // A caller who names their own host port is still confined to the
            // publishing range. Without this a tenant could ask for 22, or the
            // daemon's own gRPC port, and have the node DNAT it into their
            // guest, taking over a service they do not own.
            if !HOST_PORT_RANGE.contains(&requested_host_port) {
                return Err(Status::invalid_argument(format!(
                    "host port {requested_host_port} is outside the publishable range {}-{}",
                    HOST_PORT_RANGE.start,
                    HOST_PORT_RANGE.end - 1
                )));
            }
            if taken.contains(&requested_host_port) {
                return Err(Status::already_exists(format!(
                    "host port {requested_host_port} is already published"
                )));
            }
            requested_host_port
        } else {
            HOST_PORT_RANGE
                .clone()
                .find(|p| !taken.contains(p))
                .ok_or_else(|| Status::resource_exhausted("no free host ports"))?
        };

        ports
            .entry(sandbox_id.to_string())
            .or_default()
            .push(firewall::PortMap {
                host_port,
                guest_port,
                protocol,
            });
        drop(ports);

        self.sync_firewall().await?;
        tracing::info!(
            sandbox = sandbox_id,
            host_port,
            guest_port,
            protocol = protocol.keyword(),
            "port published"
        );
        Ok(firewall::PortMap {
            host_port,
            guest_port,
            protocol,
        })
    }

    pub async fn list_ports(&self, sandbox_id: &str) -> Vec<firewall::PortMap> {
        self.ports
            .lock()
            .await
            .get(sandbox_id)
            .cloned()
            .unwrap_or_default()
    }

    pub async fn close_port(&self, sandbox_id: &str, host_port: u16) -> Result<(), Status> {
        {
            let mut ports = self.ports.lock().await;
            let entry = ports
                .get_mut(sandbox_id)
                .ok_or_else(|| Status::not_found("sandbox has no published ports"))?;
            let before = entry.len();
            entry.retain(|p| p.host_port != host_port);
            if entry.len() == before {
                return Err(Status::not_found(format!(
                    "host port {host_port} is not published for this sandbox"
                )));
            }
        }
        self.sync_firewall().await?;
        Ok(())
    }

    /// Shares a sandbox through a tailcat address, or reshapes an existing
    /// share. The keys, and so the address, are kept unless `rotate` asks for
    /// new ones.
    pub async fn share(
        &self,
        sandbox_id: &str,
        shape: crate::share::ShareShape,
        rotate: bool,
    ) -> Result<crate::share::ShareInfo, Status> {
        for key in &shape.allowed_clients {
            key.parse::<tailcat_rs::NodePublic>()
                .map_err(|_| Status::invalid_argument(format!("invalid client key {key:?}")))?;
        }
        let sandbox = self.get(sandbox_id).await?;
        let spec = match self.shares.spec(sandbox_id).await {
            Some(existing) if !rotate => shape.onto(existing),
            _ => crate::share::Shares::new_spec(shape),
        };
        let info = self.shares.start(self, sandbox_id, spec).await?;
        self.persist(&sandbox).await;
        Ok(info)
    }

    pub async fn get_share(&self, sandbox_id: &str) -> Result<crate::share::ShareInfo, Status> {
        self.get(sandbox_id).await?;
        self.shares
            .get(sandbox_id)
            .await
            .ok_or_else(|| Status::not_found("sandbox is not shared"))
    }

    pub async fn unshare(&self, sandbox_id: &str) -> Result<(), Status> {
        let sandbox = self.get(sandbox_id).await?;
        if !self.shares.stop(sandbox_id).await {
            return Err(Status::not_found("sandbox is not shared"));
        }
        self.persist(&sandbox).await;
        tracing::info!(sandbox = sandbox_id, "share revoked");
        Ok(())
    }

    /// Gives a sandbox's address block back to the pool and forgets every
    /// connection conntrack still associates with it.
    ///
    /// The ruleset stops new packets, but conntrack keeps an established
    /// flow's NAT binding for days, and the block is reissued to the very
    /// next create. Without the flush, a tenant that inherits the address
    /// also inherits the previous sandbox's live connections, whatever its
    /// own policy says.
    async fn release_lease(&self, id: &str) {
        let guest_ip = self.ipam.lock().await.clone().and_then(|ipam| {
            let lease = ipam.get(id);
            ipam.release(id);
            lease.map(|lease| (lease.guest_ip, lease.guest_ip6()))
        });
        if let Some((guest_ip, guest_ip6)) = guest_ip {
            firewall::flush_conntrack(guest_ip, guest_ip6).await;
        }
    }

    /// Rebuilds the entire nftables ruleset from the currently running
    /// sandboxes. Called after any change to the set or to a policy; a full
    /// render can never drift from what the daemon believes is running.
    ///
    /// A failure to apply is returned rather than only logged: a sandbox whose
    /// rules never landed is a sandbox whose network policy is not being
    /// enforced, and whoever asked for it has to hear about that.
    async fn sync_firewall(&self) -> Result<(), Status> {
        // Held snapshot through apply: see the field's own comment for what
        // overlapping syncs would otherwise leave the node enforcing.
        let _ordered = self.firewall.lock().await;
        self.render_firewall(None).await
    }

    /// Puts a provisioned sandbox in the map with its rules already in force.
    ///
    /// Rendered with the sandbox and applied before it is inserted, under the
    /// one firewall lock, so no other render can land in between and leave it
    /// out. A failure registers nothing: the caller still holds the only
    /// handle and tears the sandbox down, so the error it returns is true.
    /// The guest may be running already, but a tap the ruleset does not name
    /// has every packet dropped by the anti-spoofing chain, so it has had no
    /// network until now.
    async fn register(&self, sandbox: &Arc<RunningSandbox>) -> Result<(), Status> {
        let _ordered = self.firewall.lock().await;
        // Ruled ahead by [`Self::rule_ahead`]: every render since has carried
        // it, so it moves into the map with its rules already in force.
        let is_ruled = self
            .ruled_ahead
            .lock()
            .unwrap()
            .remove(sandbox.id())
            .is_some();
        if !is_ruled {
            self.render_firewall(Some(&Ruled::of(sandbox))).await?;
        }
        self.sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), Arc::clone(sandbox));
        Ok(())
    }

    /// Applies a sandbox's rules before it exists, so a create can have them
    /// land while its VM is still being made. Every render carries it until
    /// [`Self::register`] moves it into the map or [`Self::unrule`] drops it.
    ///
    /// Runs to its end on a task of its own: a caller dropped part way
    /// through must not leave an apply running behind an [`Self::unrule`]
    /// that has already withdrawn it.
    async fn rule_ahead(&self, ruled: Ruled) -> Result<(), Status> {
        let manager = self.clone();
        tokio::spawn(async move { manager.rule_ahead_now(ruled).await })
            .await
            .map_err(|err| Status::internal(format!("applying the rules did not run: {err}")))?
    }

    async fn rule_ahead_now(&self, ruled: Ruled) -> Result<(), Status> {
        let _ordered = self.firewall.lock().await;
        {
            let mut ahead = self.ruled_ahead.lock().unwrap();
            if let Rules::TakenOver(standby) = &ruled.rules {
                ahead.remove(standby);
            }
            ahead.insert(ruled.id.clone(), ruled.clone());
        }
        let rendered = self.render_firewall(Some(&ruled)).await;
        if rendered.is_err() {
            self.ruled_ahead.lock().unwrap().remove(&ruled.id);
        }
        rendered
    }

    /// Withdraws the rules of a create that failed after [`Self::rule_ahead`],
    /// if it got that far.
    async fn unrule(&self, id: &str) {
        let _ordered = self.firewall.lock().await;
        if self.ruled_ahead.lock().unwrap().remove(id).is_some()
            && let Err(err) = self.render_firewall(None).await
        {
            tracing::warn!(
                sandbox = id,
                err = err.message(),
                "could not withdraw a failed create's rules"
            );
        }
    }

    /// [`Self::register`], tearing the sandbox down when it fails. The
    /// charge the sandbox was admitted under goes either way: once
    /// registered, the sandbox is counted on its own.
    async fn register_or_discard(
        &self,
        sandbox: &Arc<RunningSandbox>,
        admitted: Admitted,
    ) -> Result<(), Status> {
        let registered = self.register(sandbox).await;
        drop(admitted);
        let Err(err) = registered else {
            return Ok(());
        };
        if let Err(teardown) = self.tear_down(Arc::clone(sandbox)).await {
            tracing::warn!(sandbox = sandbox.id(), err = %teardown, "could not release a sandbox whose rules did not apply");
        }
        Err(err)
    }

    /// Renders and applies the ruleset for every sandbox in the map, plus
    /// `pending`. The caller holds the firewall lock.
    async fn render_firewall(&self, added: Option<&Ruled>) -> Result<(), Status> {
        // A full render flushes the counter table, so what it has counted has
        // to be banked before it is rebuilt. Adding a sandbox only adds its
        // own counters and leaves the rest counting.
        if added.is_none() {
            self.sample_usage().await;
        }

        let sandboxes = self.sandboxes.lock().await;
        let mut members: Vec<Ruled> = sandboxes
            .values()
            .map(|sandbox| Ruled::of(sandbox))
            .collect();
        members.extend(self.ruled_ahead.lock().unwrap().values().cloned());
        if let Some(added) = added
            && !members.iter().any(|member| member.id == added.id)
        {
            members.push(added.clone());
        }
        let all: Vec<&Ruled> = members.iter().collect();
        // nftables is Linux's. A node elsewhere renders the same policies for
        // its sandboxes' userspace stacks and needs no ruleset so long as none
        // of them has a tap.
        let is_ruleset_needed = cfg!(target_os = "linux")
            || all
                .iter()
                .any(|sandbox| sandbox.hypervisor.capabilities().is_tap_networked);
        let untapped: std::collections::HashSet<String> = all
            .iter()
            .filter(|sandbox| !sandbox.hypervisor.capabilities().is_tap_networked)
            .map(|sandbox| sandbox.id().to_string())
            .collect();
        let ports = self.ports.lock().await;

        let remote = self.remote_members.lock().await;

        // Private-network membership, local and remote alike, with each
        // membership's rules: a flow between two members is decided by both,
        // whichever node holds either end.
        let mut members: Vec<burrow_net::policy::Member> = Vec::new();
        for sandbox in &all {
            let record = sandbox.record();
            for membership in record
                .policy
                .iter()
                .flat_map(|p| p.networks.iter())
                .filter(|m| !m.network.is_empty())
            {
                members.push(burrow_net::policy::Member {
                    address: sandbox.lease.guest_ip,
                    network: membership.network.clone(),
                    ingress_ports: membership.ingress_ports.clone(),
                    is_egress_allowed: membership.is_egress_allowed,
                    is_ingress_allowed: membership.is_ingress_allowed,
                });
            }
        }
        for (network, remote_members) in remote.iter() {
            for member in remote_members {
                let Ok(address) = member.guest_ip.parse() else {
                    continue;
                };
                members.push(burrow_net::policy::Member {
                    address,
                    network: network.clone(),
                    ingress_ports: member.ingress_ports.clone(),
                    is_egress_allowed: member.is_egress_allowed,
                    is_ingress_allowed: member.is_ingress_allowed,
                });
            }
        }

        // The directory is built from the same membership as the rules below.
        // Deriving names separately is how a name ends up resolving to
        // something the firewall then drops.
        let mut directory: std::collections::BTreeMap<
            String,
            Vec<burrow_proxy::directory::Member>,
        > = std::collections::BTreeMap::new();
        for sandbox in &all {
            let record = sandbox.record();
            for membership in record
                .policy
                .iter()
                .flat_map(|p| p.networks.iter())
                .filter(|m| !m.network.is_empty())
            {
                directory
                    .entry(membership.network.clone())
                    .or_default()
                    .push(burrow_proxy::directory::Member {
                        sandbox_id: sandbox.id().to_string(),
                        alias: if membership.alias.is_empty() {
                            sandbox.id().to_string()
                        } else {
                            membership.alias.clone()
                        },
                        address: sandbox.lease.guest_ip,
                    });
            }
        }
        for (network, remote_members) in remote.iter() {
            for member in remote_members {
                let Ok(address) = member.guest_ip.parse() else {
                    continue;
                };
                directory.entry(network.clone()).or_default().push(
                    burrow_proxy::directory::Member {
                        sandbox_id: member.sandbox_id.clone(),
                        alias: if member.alias.is_empty() {
                            member.sandbox_id.clone()
                        } else {
                            member.alias.clone()
                        },
                        address,
                    },
                );
            }
        }
        self.directory.replace(directory);
        let mut rules: Vec<firewall::SandboxRules> = all
            .iter()
            .map(|sandbox| {
                let own_ip = sandbox.lease.guest_ip;
                let record = sandbox.record();
                let peers = burrow_net::policy::peerings(own_ip, &members);

                firewall::SandboxRules {
                    sandbox_id: sandbox.id().to_string(),
                    tap: sandbox.tap.clone(),
                    host_ip: sandbox.lease.host_ip,
                    guest_ip: own_ip,
                    host_ip6: sandbox.lease.host_ip6(),
                    guest_ip6: sandbox.lease.guest_ip6(),
                    pool: sandbox.lease.pool(),
                    mode: policy_mode(&record),
                    allow_cidrs: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .map(|n| n.allow_cidrs.clone())
                        .unwrap_or_default(),
                    deny_cidrs: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .map(|n| n.deny_cidrs.clone())
                        .unwrap_or_default(),
                    allow_ports: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .map(|n| n.allow_ports.clone())
                        .unwrap_or_default(),
                    deny_ports: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .map(|n| {
                            n.deny_ports
                                .iter()
                                .map(burrow_net::policy::PortDenial::from)
                                .collect()
                        })
                        .unwrap_or_default(),
                    is_ipv6_denied: record
                        .policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref())
                        .is_some_and(|n| n.is_ipv6_denied),
                    peers,
                    ports: ports.get(sandbox.id()).cloned().unwrap_or_default(),
                    // Filled in below, from the proxy's view of the policy.
                    inspected: None,
                    public: self.public_rules(sandbox, &record),
                    is_bound: sandbox.rules != Rules::Standby,
                }
            })
            .collect();

        // The proxy identifies sandboxes by source address, so its table is
        // refreshed from the same snapshot that produced the firewall rules;
        // otherwise a sandbox could be redirected to a proxy that does not yet
        // know its policy and would deny everything.
        let sandbox_ip6: HashMap<std::net::Ipv4Addr, std::net::Ipv6Addr> = all
            .iter()
            .map(|sandbox| (sandbox.lease.guest_ip, sandbox.lease.guest_ip6()))
            .collect();
        let by_guest_ip: HashMap<std::net::Ipv4Addr, burrow_proxy::SandboxPolicy> = all
            .iter()
            .map(|sandbox| {
                let record = sandbox.record();
                let network = record.policy.as_ref().and_then(|p| p.network.as_ref());
                let egress_mark = rules
                    .iter()
                    .find(|r| r.sandbox_id == sandbox.id())
                    .map_or(0, |r| r.public.mark);
                // The stored record keeps the real values, redaction
                // happening on the way out to callers, so the proxy goes on
                // brokering across a restart and a recover.
                //
                // Patterns are compiled here, once per sync, rather than per
                // request: a policy must never make a request cost work a
                // guest can schedule. A rule that will not compile was refused
                // at the API door, so one arriving here means the policy in
                // force is not the one that was written; it becomes a refusal
                // rather than an allowance.
                let rules = std::sync::Arc::new(
                    network
                        .map(|n| {
                            n.rules
                                .iter()
                                .map(|rule| crate::nodeapi::load_rule(rule, sandbox.id()))
                                .collect()
                        })
                        .unwrap_or_default(),
                );
                (
                    sandbox.lease.guest_ip,
                    burrow_proxy::SandboxPolicy {
                        rules,
                        egress_mark,
                        ..burrow_proxy::SandboxPolicy::from_record(sandbox.id(), network)
                    },
                )
            })
            .collect();

        // Open mode's selective inspection, decided from the same compiled
        // rules the proxy will hold, expiry and binding included, so the
        // redirect and the proxy cannot disagree about which hosts it covers.
        // The addresses are the live pins for those hosts: everything the
        // resolver has redirected so far that is still owed a redirect.
        let now_ms = burrow_proxy::policy::now_unix_ms();
        for sandbox_rules in rules.iter_mut() {
            let Some(policy) = by_guest_ip.get(&sandbox_rules.guest_ip) else {
                continue;
            };
            let hosts = policy.selectively_inspected_hosts(now_ms);
            if hosts.is_empty() {
                continue;
            }
            sandbox_rules.inspected = Some(
                hosts
                    .iter()
                    .flat_map(|host| self.resolutions.live_addresses(&policy.sandbox_id, host))
                    .filter_map(|(address, left)| match address {
                        std::net::IpAddr::V4(v4) => Some((v4, left.as_secs().max(1))),
                        std::net::IpAddr::V6(_) => None,
                    })
                    .collect(),
            );
        }

        let publics: Vec<Publics> = all
            .iter()
            .filter(|sandbox| sandbox.hypervisor.capabilities().is_tap_networked)
            .map(|sandbox| Publics {
                sandbox_id: sandbox.id().to_string(),
                ips: sandbox.record.public_ips.clone(),
            })
            .collect();

        drop(remote);
        drop(ports);
        drop(sandboxes);

        // A sandbox without a tap is held to the very policy the proxy table
        // and the ruleset get, by its own stack.
        for sandbox_rules in rules.iter().filter(|r| untapped.contains(&r.sandbox_id)) {
            if let Some(proxy) = by_guest_ip.get(&sandbox_rules.guest_ip) {
                self.usernets.update(proxy, sandbox_rules).await;
            }
        }

        // Both of a sandbox's addresses map to its one policy: it is the same
        // sandbox whichever it reaches the proxy from, and an entry missing
        // for one family would read as an unknown source and deny everything.
        // So are its public addresses, which a guest sources from by default.
        let public_sources: HashMap<std::net::Ipv4Addr, Vec<std::net::IpAddr>> = rules
            .iter()
            .map(|r| {
                let mut sources: Vec<std::net::IpAddr> = r
                    .public
                    .v4
                    .iter()
                    .copied()
                    .map(std::net::IpAddr::V4)
                    .collect();
                sources.extend(
                    r.public
                        .v6
                        .iter()
                        .map(|(address, _)| std::net::IpAddr::V6(*address)),
                );
                (r.guest_ip, sources)
            })
            .collect();
        let proxy_table: HashMap<std::net::IpAddr, burrow_proxy::SandboxPolicy> = by_guest_ip
            .into_iter()
            .flat_map(|(guest_ip, policy)| {
                let guest_ip6 = sandbox_ip6.get(&guest_ip).copied();
                let public = public_sources.get(&guest_ip).cloned().unwrap_or_default();
                std::iter::once((std::net::IpAddr::V4(guest_ip), policy.clone()))
                    .chain(guest_ip6.map(|ip6| (std::net::IpAddr::V6(ip6), policy.clone())))
                    .chain(
                        public
                            .into_iter()
                            .map(move |address| (address, policy.clone())),
                    )
            })
            .collect();

        // Pins are keyed by sandbox id, so they are pruned from the same
        // snapshot that defines who exists; a deleted sandbox's promises must
        // not outlive it into whatever reuses its address.
        self.resolutions.retain_live(
            &proxy_table
                .values()
                .map(|policy| policy.sandbox_id.clone())
                .collect(),
        );
        self.proxy_policies.replace(proxy_table);
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
        let retired = self.drop_owners.replace(&rules);
        #[cfg(target_os = "linux")]
        if self.config.drop_log == firewall::DropLog::Nflog && !retired.is_empty() {
            crate::droplog::retire(self, retired).await;
        }
        let denied = self.denied_addresses();
        // The proxy is told before the ruleset is applied, not after: it is the
        // path that does not go through nftables at all, so the moment to have
        // it enforcing a wider deny list is ahead of the render, never behind.
        // Both families: the proxy dials v6 now, so a control plane reachable
        // over it has to be refused there as well as in the ruleset.
        self.denied.replace(denied.iter().copied());
        if !is_ruleset_needed {
            return Ok(());
        }
        let added = added.and_then(|ruled| {
            rules
                .iter()
                .find(|r| r.sandbox_id == ruled.id)
                .map(|added| (added, &ruled.rules))
        });
        // Added on its own to the ruleset this node last applied in full,
        // which holds everyone else already, when nothing else changes with
        // it. A failure falls back to the full render, which a half-known
        // state is no reason to skip.
        let is_current = self.applied_denied.lock().unwrap().as_ref() == Some(&denied);
        let is_added = match added.filter(|_| is_current) {
            Some((added, kind)) => match self.add_alone(added, kind).await {
                Some(Ok(())) => true,
                Some(Err(err)) => {
                    tracing::warn!(%err, "adding a sandbox's rules alone failed; rendering them all");
                    false
                }
                None => false,
            },
            None => false,
        };
        if !is_added {
            *self.applied_denied.lock().unwrap() = None;
            let ruleset = match added {
                Some((added, kind)) => firewall::render_adding(
                    &rules,
                    &denied,
                    (!matches!(kind, Rules::TakenOver(_))).then_some(added),
                    self.config.drop_log,
                ),
                None => firewall::render_with(&rules, &denied, self.config.drop_log),
            };
            firewall::apply(&ruleset).await.map_err(|err| {
                tracing::error!(%err, "failed to apply firewall ruleset");
                Status::internal(format!("applying the firewall ruleset: {err}"))
            })?;
            *self.applied_denied.lock().unwrap() = Some(denied);
        }
        self.cut_changed_peers(&rules).await;
        self.sync_public_routes(&rules, &publics).await;
        Ok(())
    }

    /// Adds one sandbox's rules to the ruleset this node applied, which holds
    /// every other's: all of its own, a standby's, or, for a sandbox that
    /// took over a standby's, its policy bound through set elements where it
    /// can be and its remaining rules where it cannot. `None` when they
    /// cannot be added alone.
    async fn add_alone(
        &self,
        added: &firewall::SandboxRules,
        kind: &Rules,
    ) -> Option<burrow_net::Result<()>> {
        let log = self.config.drop_log;
        let script = match kind {
            Rules::Own => firewall::render_added(added, log)?,
            Rules::Standby => firewall::render_premade(added, log),
            Rules::TakenOver(_) => match firewall::binding(added) {
                Some(binding) => return Some(firewall::bind(&binding).await),
                None => firewall::render_binding(added, log)?,
            },
        };
        Some(firewall::apply(&script).await)
    }

    /// Cuts the tracked flows between each sandbox and the peers whose
    /// peerings changed that the memberships no longer admit, as an update
    /// to its own policy flushes its conntrack entries, and frees the cut
    /// flows they admit again. Before the first render this run, what was in
    /// force is unknown, so every peer is judged. A flow still admitted keeps
    /// its entry.
    async fn cut_changed_peers(&self, rules: &[firewall::SandboxRules]) {
        let mut applied = self.applied_peerings.lock().await;
        let mut pairs = Vec::new();
        for sandbox in rules {
            let before = applied.as_ref().map(|by_guest| {
                by_guest
                    .get(&sandbox.guest_ip)
                    .map_or(&[][..], Vec::as_slice)
            });
            for address in burrow_net::policy::changed(before, &sandbox.peers) {
                let peering = sandbox
                    .peers
                    .iter()
                    .find(|p| p.address == address)
                    .cloned()
                    .unwrap_or(burrow_net::policy::Peering {
                        address,
                        outbound: Default::default(),
                        inbound: Default::default(),
                    });
                pairs.push((sandbox.guest_ip, peering));
            }
        }
        *applied = Some(
            rules
                .iter()
                .map(|sandbox| (sandbox.guest_ip, sandbox.peers.clone()))
                .collect(),
        );
        drop(applied);
        for (guest, peering) in pairs {
            firewall::cut_flows_with(guest, &peering).await;
        }
    }

    /// Re-renders once a sandbox with public addresses starts or stops, so
    /// what arrives for them is delivered, held to wake it, or dropped.
    async fn resync_public(&self, sandbox: &RunningSandbox) {
        let is_public = sandbox.hypervisor.capabilities().is_tap_networked
            && !sandbox.base_record.lock().unwrap().public_ips.is_empty();
        if is_public && let Err(err) = self.sync_firewall().await {
            tracing::warn!(
                sandbox = sandbox.id(),
                err = err.message(),
                "re-rendering public ingress"
            );
        }
    }

    /// Clears the routing rules a previous run left, then starts waking
    /// suspended holders on traffic and auditing public connections.
    pub async fn start_public(&self) {
        if !cfg!(target_os = "linux") {
            return;
        }
        self.host_routes.reset().await;
        #[cfg(target_os = "linux")]
        {
            crate::publicip::spawn_wake(self.clone());
            crate::publicip::spawn_audit(self.clone());
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn public_index(&self) -> &crate::publicip::PublicIndex {
        &self.public_index
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn drop_owners(&self) -> Arc<crate::droplog::Owners> {
        Arc::clone(&self.drop_owners)
    }

    /// Records what the node itself saw beside the proxy's records.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn audit(&self, event: burrow_proxy::EgressEvent) {
        if let Some(audit) = self.audit.lock().unwrap().as_ref() {
            audit.record(event);
        }
    }

    /// Routes `ip` to a sandbox here and has its guest take it up.
    ///
    /// Refused for a sandbox without a tap, which has no route for a public
    /// address to arrive on, and for an address another sandbox here holds.
    /// Undone whole when any step fails, so the record never names an address
    /// that does not reach the guest.
    pub async fn attach_public_ip(
        &self,
        sandbox_id: &str,
        ip: common::PublicIp,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(sandbox_id).await?;
        if !sandbox.hypervisor.capabilities().is_tap_networked {
            return Err(Status::failed_precondition(
                "this sandbox has no tap: a macOS node's userspace network cannot receive a \
                 routed public address",
            ));
        }
        let address: std::net::IpAddr = ip
            .address
            .parse()
            .map_err(|_| Status::invalid_argument(format!("{:?} is not an address", ip.address)))?;
        for other in self.sandboxes.lock().await.values() {
            if other.id() != sandbox_id
                && other
                    .base_record
                    .lock()
                    .unwrap()
                    .public_ips
                    .iter()
                    .any(|held| held.address == ip.address)
            {
                return Err(Status::already_exists(format!(
                    "{address} is attached to sandbox {} here",
                    other.id()
                )));
            }
        }
        let previous = {
            let mut record = sandbox.base_record.lock().unwrap();
            let previous = record.public_ips.clone();
            record.public_ips.retain(|held| held.address != ip.address);
            record.public_ips.push(ip);
            previous
        };
        let applied = async {
            self.sync_firewall().await?;
            if !self.host_routes.is_applied(address).await {
                return Err(Status::internal(format!(
                    "{address} could not be routed to the sandbox; see the node's log"
                )));
            }
            if sandbox.is_running() {
                self.push_public_addresses(&sandbox).await?;
            }
            Ok(())
        }
        .await;
        if let Err(err) = applied {
            sandbox.base_record.lock().unwrap().public_ips = previous;
            let _ = self.sync_firewall().await;
            return Err(err);
        }
        self.persist(&sandbox).await;
        self.emit(&sandbox, EVENT_IP_ATTACHED, &address.to_string())
            .await;
        Ok(sandbox.record())
    }

    pub async fn detach_public_ip(
        &self,
        sandbox_id: &str,
        address: &str,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(sandbox_id).await?;
        let is_held = {
            let mut record = sandbox.base_record.lock().unwrap();
            let before = record.public_ips.len();
            record.public_ips.retain(|held| held.address != address);
            record.public_ips.len() != before
        };
        if !is_held {
            return Ok(sandbox.record());
        }
        self.persist(&sandbox).await;
        self.sync_firewall().await?;
        if sandbox.is_running()
            && let Err(err) = self.push_public_addresses(&sandbox).await
        {
            tracing::warn!(
                sandbox = sandbox_id,
                err = err.message(),
                "guest kept a detached address"
            );
        }
        if let Ok(parsed) = address.parse::<std::net::IpAddr>() {
            firewall::flush_conntrack_address(parsed).await;
        }
        self.emit(&sandbox, EVENT_IP_DETACHED, address).await;
        Ok(sandbox.record())
    }

    /// Tells a running guest the public addresses its record holds.
    async fn push_public_addresses(&self, sandbox: &RunningSandbox) -> Result<(), Status> {
        let network = self
            .guest_network(
                &sandbox.lease,
                &sandbox.record().public_ips,
                sandbox.hypervisor.capabilities().is_tap_networked,
                true,
            )
            .expect("always given");
        if !sandbox.agent_has(PUBLIC_ADDRESSES).await? {
            return Err(Status::failed_precondition(
                "this sandbox's guest agent cannot take a public address; recreate it on a \
                 current template",
            ));
        }
        sandbox.agent().await?.set_public_addresses(network).await?;
        Ok(())
    }

    /// What the guest is told about its addresses: everything on a restore
    /// and on a Windows boot, which has no kernel command line to take them
    /// from, and otherwise only when it has public ones to configure, which
    /// the guest applies on any handshake.
    fn guest_network(
        &self,
        lease: &Lease,
        ips: &[common::PublicIp],
        is_tapped: bool,
        is_always: bool,
    ) -> Option<burrow_proto::guest::v1::NetworkConfig> {
        let public_addresses = match is_tapped {
            true => crate::publicip::guest_addresses(ips),
            false => Vec::new(),
        };
        (is_always || !public_addresses.is_empty()).then(|| {
            burrow_proto::guest::v1::NetworkConfig {
                ip: lease.guest_ip.to_string(),
                prefix_len: lease.prefix_len as u32,
                gateway: lease.host_ip.to_string(),
                dns: lease.host_ip.to_string(),
                ip6: lease.guest_ip6().to_string(),
                prefix_len6: lease.prefix_len6() as u32,
                gateway6: lease.host_ip6().to_string(),
                public_addresses,
                is_address_kept: false,
                pool: lease.pool().cidr(),
                pool6: lease.pool().cidr6(),
            }
        })
    }

    /// The sandbox's public side as the ruleset renders it.
    fn public_rules(&self, sandbox: &Ruled, record: &common::Sandbox) -> firewall::Public {
        if !sandbox.hypervisor.capabilities().is_tap_networked {
            return firewall::Public::default();
        }
        let public = &self.config.public;
        let mut out = firewall::Public {
            new_per_sec: public.new_per_sec,
            kbytes_per_sec: public.kbytes_per_sec,
            ..Default::default()
        };
        let (mut smtp4, mut smtp6) = (true, true);
        for ip in &record.public_ips {
            match ip.address.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(v4)) => {
                    out.v4.push(v4);
                    smtp4 &= ip.is_smtp_allowed;
                }
                Ok(std::net::IpAddr::V6(v6)) => {
                    out.v6.push((v6, ip.prefix_len.clamp(1, 128) as u8));
                    smtp6 &= ip.is_smtp_allowed;
                }
                Err(_) => {}
            }
        }
        out.is_smtp4_allowed = smtp4 && !out.v4.is_empty();
        out.is_smtp6_allowed = smtp6 && !out.v6.is_empty();
        out.ingress = record
            .policy
            .as_ref()
            .and_then(|p| p.network.as_ref())
            .map(|n| {
                n.ingress
                    .iter()
                    .map(burrow_net::policy::IngressRule::from)
                    .collect()
            })
            .unwrap_or_default();
        out.state = if record.state == common::SandboxState::Running as i32 {
            firewall::IngressState::Admit
        } else if record.state == common::SandboxState::Suspended as i32
            && record.public_ips.iter().any(|ip| ip.is_wake_on_traffic)
        {
            firewall::IngressState::Wake
        } else {
            firewall::IngressState::Closed
        };
        if !out.v4.is_empty() || !out.v6.is_empty() {
            out.mark = firewall::egress_mark(sandbox.lease.block);
        }
        out
    }

    /// Brings every public address in `rules` to its tap, and records who
    /// holds what for waking and auditing.
    async fn sync_public_routes(&self, rules: &[firewall::SandboxRules], publics: &[Publics]) {
        let public = &self.config.public;
        let mut routes = Vec::new();
        let mut holders = Vec::new();
        for held in publics {
            let Some(rule) = rules.iter().find(|r| r.sandbox_id == held.sandbox_id) else {
                continue;
            };
            let is_waking = rule.public.state == firewall::IngressState::Wake;
            for ip in &held.ips {
                let Ok(address) = ip.address.parse::<std::net::IpAddr>() else {
                    continue;
                };
                let prefix = match address {
                    std::net::IpAddr::V4(_) => 32,
                    std::net::IpAddr::V6(_) => ip.prefix_len.clamp(1, 128) as u8,
                };
                let gateway = ip.gateway.parse::<std::net::IpAddr>().ok();
                let uplink = public.uplink(gateway.unwrap_or(address)).await;
                routes.push(burrow_net::public::Route {
                    tap: rule.tap.clone(),
                    address,
                    prefix,
                    on_link: uplink.clone().filter(|_| ip.is_on_link),
                    egress: gateway
                        .zip(uplink)
                        .map(|(gateway, dev)| burrow_net::public::Egress {
                            gateway,
                            prefix: ip.gateway_prefix_len.clamp(1, 128) as u8,
                            dev,
                        }),
                    mark: rule.public.mark,
                });
                holders.push(crate::publicip::Holder {
                    address,
                    prefix,
                    sandbox_id: rule.sandbox_id.clone(),
                    is_waking,
                });
            }
        }
        self.public_index.replace(holders);
        if let Err(err) = self.host_routes.sync(&routes).await {
            tracing::error!(%err, "could not route every public address");
        }
    }

    /// Replaces a sandbox's network policy and re-renders the boundary.
    ///
    /// Nothing in the guest is told: the policy is enforced entirely on the
    /// host, by the ruleset and the proxy that [`Self::sync_firewall`]
    /// re-renders here. The one thing that cannot be turned on this way is
    /// `is_tls_inspected`, because the guest trusts burrow's CA only through the
    /// handshake that installed it; enabling inspection later would break every
    /// TLS connection the sandbox makes rather than inspecting it.
    ///
    /// A failed render restores the previous policy: the ruleset is applied
    /// transactionally, so leaving the record ahead of it would have the
    /// daemon report a policy the node is not enforcing.
    pub async fn update_network_policy(
        &self,
        sandbox_id: &str,
        network: common::NetworkPolicy,
    ) -> Result<common::Sandbox, Status> {
        self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;

        let previous = {
            let mut record = sandbox.base_record.lock().unwrap();
            let policy = record.policy.get_or_insert_with(Default::default);
            let previous = policy.network.take();
            if network.is_tls_inspected && !previous.as_ref().is_some_and(|n| n.is_tls_inspected) {
                policy.network = previous;
                return Err(Status::invalid_argument(
                    "inspect_tls can only be enabled at creation: the guest is given the \
                     inspection CA at handshake",
                ));
            }
            let mut network = network;
            if let Err(err) = crate::nodeapi::restore_redacted(&mut network, previous.as_ref()) {
                policy.network = previous;
                return Err(err);
            }
            policy.network = Some(network);
            previous
        };

        self.persist(&sandbox).await;
        if let Err(err) = self.sync_firewall().await {
            sandbox
                .base_record
                .lock()
                .unwrap()
                .policy
                .get_or_insert_with(Default::default)
                .network = previous;
            self.persist(&sandbox).await;
            // Best effort: the failed apply changed nothing, so the ruleset
            // already matches the restored record.
            let _ = self.sync_firewall().await;
            return Err(err);
        }
        // The new rules govern new packets; connections opened under the old
        // policy would otherwise ride their conntrack entries past it.
        firewall::flush_conntrack_except_peers(sandbox.lease.guest_ip, sandbox.lease.guest_ip6())
            .await;
        tracing::info!(sandbox = sandbox_id, "network policy updated");
        Ok(sandbox.record())
    }

    /// Replaces a sandbox's private network memberships and re-renders, which
    /// cuts the flows the new memberships deny. A failed render restores the
    /// previous memberships.
    pub async fn update_networks(
        &self,
        sandbox_id: &str,
        networks: Vec<common::NetworkMembership>,
    ) -> Result<common::Sandbox, Status> {
        self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        let previous = std::mem::replace(
            &mut sandbox
                .base_record
                .lock()
                .unwrap()
                .policy
                .get_or_insert_with(Default::default)
                .networks,
            networks,
        );
        self.persist(&sandbox).await;
        if let Err(err) = self.sync_firewall().await {
            sandbox
                .base_record
                .lock()
                .unwrap()
                .policy
                .get_or_insert_with(Default::default)
                .networks = previous;
            self.persist(&sandbox).await;
            let _ = self.sync_firewall().await;
            return Err(err);
        }
        tracing::info!(sandbox = sandbox_id, "private network memberships updated");
        Ok(sandbox.record())
    }

    /// Replaces a sandbox's tags.
    ///
    /// Nothing but the record changes: tags are labels the control plane reads
    /// back, not policy, so there is no ruleset to re-render and no reason to
    /// disturb the guest.
    pub async fn update_tags(
        &self,
        sandbox_id: &str,
        tags: HashMap<String, String>,
    ) -> Result<common::Sandbox, Status> {
        self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        sandbox.base_record.lock().unwrap().tags = tags;
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Offers a sandbox's display `display` in place of its template's
    /// resolution, and keeps it for the sandbox's next boot.
    pub async fn set_display(
        &self,
        id: &str,
        display: &common::Display,
    ) -> Result<common::Sandbox, Status> {
        let wanted = crate::oci::Display::from_proto(display)?;
        let socket = self.display_socket(id).await?;
        crate::display::resize(&socket, wanted.width, wanted.height)
            .await
            .map_err(|err| Status::unavailable(format!("{id}'s display: {err}")))?;
        self.keep_display(id, wanted).await
    }

    /// Keeps `display` for a sandbox's next boot, once its display has been
    /// offered it.
    pub async fn keep_display(
        &self,
        id: &str,
        display: crate::oci::Display,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        sandbox.base_record.lock().unwrap().display = Some(display.to_proto());
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Has a macOS sandbox's display scroll the way its guest's setting
    /// turns the wheel, before a viewer's input reaches it.
    pub async fn sync_scroll(&self, id: &str) {
        if let Ok(sandbox) = self.get(id).await {
            sandbox.sync_scroll().await;
        }
    }

    /// Where a sandbox's display is served, for a sandbox whose template
    /// gives it one.
    pub async fn display_socket(&self, id: &str) -> Result<std::path::PathBuf, Status> {
        let sandbox = self.get(id).await?;
        if sandbox.base_record.lock().unwrap().display.is_none() {
            return Err(Status::failed_precondition(format!(
                "{id}'s template has no display"
            )));
        }
        if !sandbox.is_running() {
            return Err(Status::unavailable(format!(
                "{id} is not running, so neither is its display"
            )));
        }
        Ok(sandbox.workdir.join(burrow_vmm::DISPLAY_UDS))
    }

    /// Records how a Windows sandbox activates.
    pub async fn set_activation(
        &self,
        id: &str,
        activation: common::WindowsActivation,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        sandbox.base_record.lock().unwrap().activation = Some(activation);
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Records the labels every placement of a sandbox holds to.
    pub async fn set_node_labels(
        &self,
        id: &str,
        node_labels: HashMap<String, String>,
    ) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        sandbox.base_record.lock().unwrap().node_labels = node_labels;
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Refuses a sandbox or build without a lessee on a node that requires
    /// a lease.
    pub fn require_lessee(&self, lessee: &str) -> Result<(), Status> {
        if self.config.is_lease_required && lessee.is_empty() {
            return Err(Status::failed_precondition(
                "this node requires a lease and takes only sandboxes and builds of its lessee",
            ));
        }
        Ok(())
    }

    /// Records the lessee a sandbox runs for.
    pub async fn set_lessee(&self, id: &str, lessee: String) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        sandbox.base_record.lock().unwrap().lessee = lessee;
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Has a Windows guest that carries an activation activate, installing
    /// `product_key` first when one is given, and records how it went. Off
    /// this task: activation against a KMS host that does not answer takes
    /// its time, and a create or boot does not wait on it.
    pub fn activate_in_background(&self, id: String, product_key: String) {
        let manager = self.clone();
        tokio::spawn(async move {
            let Ok(sandbox) = manager.get(&id).await else {
                return;
            };
            let kms_host = match &sandbox.base_record.lock().unwrap().activation {
                Some(activation) => activation.kms_host.clone(),
                None => return,
            };
            let outcome = tokio::time::timeout(ACTIVATION_TIMEOUT, async {
                let mut agent = sandbox.agent().await?;
                agent
                    .activate(burrow_proto::guest::v1::ActivateRequest {
                        product_key,
                        kms_host,
                    })
                    .await
                    .map(tonic::Response::into_inner)
            })
            .await;
            let (is_activated, status) = match outcome {
                Ok(Ok(done)) => (done.is_activated, done.status),
                Ok(Err(err)) => (false, format!("activation failed: {}", err.message())),
                Err(_) => (false, "activation did not finish in time".to_string()),
            };
            // The guest wrote it, and every heartbeat carries it.
            let status = crate::nodeapi::bounded(status, ACTIVATION_STATUS_MAX);
            if let Some(activation) = sandbox.base_record.lock().unwrap().activation.as_mut() {
                activation.is_activated = is_activated;
                activation.status = status.clone();
                activation.checked_at_unix_ms = burrow_common::unix_now_ms();
            }
            // Deleted, or replaced by another copy, while the guest worked.
            if !manager.persist_held(&sandbox).await {
                return;
            }
            tracing::info!(
                sandbox = id,
                is_activated,
                status,
                "windows activation attempted"
            );
        });
    }

    /// Stamps every Access token issued for a sandbox up to `at_ms` as
    /// revoked, returning the stamp in unix milliseconds.
    /// A stamp never moves back. Persisted with the record, which is what
    /// carries it to the next node when the sandbox moves.
    pub async fn revoke_access(&self, sandbox_id: &str, at_ms: i64) -> Result<i64, Status> {
        if at_ms <= 0 {
            return Err(Status::invalid_argument("a revoke needs its stamp"));
        }
        let sandbox = self.get(sandbox_id).await?;
        let stamp = {
            let mut record = sandbox.base_record.lock().unwrap();
            let stamp = at_ms.max(record.access_revoked_at_ms);
            record.access_revoked_at_ms = stamp;
            stamp
        };
        self.persist(&sandbox).await;
        Ok(stamp)
    }

    /// Replaces a sandbox's exec and file policies.
    ///
    /// A section given here replaces that section wholesale; a section left
    /// out is not touched. Absence is *not* "allow everything" on this path,
    /// unlike a create, where an unset section is what an unrestricted sandbox
    /// looks like: here it would turn tightening `fs` into a silent re-opening
    /// of `exec`.
    ///
    /// Only the record changes. Both policies are enforced by [`crate::nodeapi`]
    /// on the way in, before a command or a path reaches the guest, and the
    /// policy is read off the record on every call, so the new one governs the
    /// next call without anything having to be told.
    pub async fn update_access_policy(
        &self,
        sandbox_id: &str,
        exec: Option<common::ExecPolicy>,
        fs: Option<common::FsPolicy>,
    ) -> Result<common::Sandbox, Status> {
        self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        apply_access_policy(
            sandbox
                .base_record
                .lock()
                .unwrap()
                .policy
                .get_or_insert_with(Default::default),
            exec,
            fs,
        );
        self.persist(&sandbox).await;
        tracing::info!(sandbox = sandbox_id, "access policy updated");
        Ok(sandbox.record())
    }

    /// Moves the clocks a sandbox is measured against.
    ///
    /// Only the record changes. Nothing has to be told: the reaper reads the
    /// policy off the sandbox on every pass, so a lifetime extended here is in
    /// force at the next tick without a timer to cancel or reschedule; the
    /// snapshot retention is read when a snapshot is taken. `check` holds the
    /// result to what a create's policy is held to before it is kept.
    pub async fn update_lifetime(
        &self,
        sandbox_id: &str,
        lifetimes: Lifetimes,
        check: impl FnOnce(&common::SnapshotPolicy) -> Result<(), Status>,
    ) -> Result<common::Sandbox, Status> {
        self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        if lifetimes.checkpoint_secs.is_some_and(|secs| secs > 0) {
            self.require_checkpoint_store()?;
        }
        if lifetimes.is_memory_checkpointed == Some(true)
            && sandbox.guest_os().profile().is_disk_only_snapshot
        {
            return Err(Status::failed_precondition(MAC_MEMORY_STAYS));
        }
        {
            let mut record = sandbox.base_record.lock().unwrap();
            let policy = record.policy.get_or_insert_with(Default::default);
            let mut snapshots = policy.snapshots.unwrap_or_default();
            if let Some(secs) = lifetimes.snapshot_expiration_secs {
                snapshots.expiration_secs = secs;
            }
            if let Some(n) = lifetimes.snapshot_keep_last {
                snapshots.keep_last = n;
            }
            if let Some(kept) = lifetimes.is_evicted_snapshot_kept {
                snapshots.is_evicted_kept = kept;
            }
            check(&snapshots)?;
            policy.snapshots = Some(snapshots);
            let lifetime = policy.lifetime.get_or_insert_with(Default::default);
            if let Some(secs) = lifetimes.max_lifetime_secs {
                lifetime.max_lifetime_secs = secs;
            }
            if let Some(secs) = lifetimes.idle_suspend_secs {
                lifetime.idle_suspend_secs = secs;
            }
            if let Some(secs) = lifetimes.suspended_ttl_secs {
                lifetime.suspended_ttl_secs = secs;
            }
            if let Some(secs) = lifetimes.checkpoint_secs {
                lifetime.checkpoint_secs = secs;
            }
            if let Some(memory) = lifetimes.is_memory_checkpointed {
                lifetime.is_memory_checkpointed = memory;
            }
        }
        self.persist(&sandbox).await;
        tracing::info!(sandbox = sandbox_id, "lifetime policy updated");
        Ok(sandbox.record())
    }

    /// Changes a sandbox's network bandwidth limits: on its running VM's NIC
    /// at once, otherwise for its VM's next start or restore, which describes
    /// the NIC from the record.
    pub async fn update_bandwidth(
        &self,
        sandbox_id: &str,
        requested: common::BandwidthPolicy,
    ) -> Result<(common::Sandbox, ResourceChange), Status> {
        self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        let current = crate::bandwidth::of(sandbox.base_record.lock().unwrap().policy.as_ref());
        let resolved = self.config.bandwidth.update(&requested, current)?;
        let next = crate::bandwidth::limits(Some(&resolved));
        if next == current {
            return Ok((sandbox.record(), ResourceChange::Unchanged));
        }
        let mut slot = sandbox.vm.lock().await;
        let change = match slot.as_mut() {
            Some(_) if sandbox.hypervisor == Hypervisor::Vz => {
                self.usernets.set_bandwidth(sandbox_id, next);
                ResourceChange::Live
            }
            Some(vm) => {
                vm.set_bandwidth(&next).await.map_err(|err| {
                    Status::internal(format!("the VMM refused the new limits: {err}"))
                })?;
                ResourceChange::Live
            }
            None => ResourceChange::NextBoot,
        };
        if let Some(net) = sandbox.spec.lock().unwrap().devices.net.as_mut() {
            net.bandwidth = next;
        }
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .bandwidth = Some(resolved);
        drop(slot);
        self.persist(&sandbox).await;
        tracing::info!(
            sandbox = sandbox_id,
            egress = next.egress.bytes_per_sec,
            ingress = next.ingress.bytes_per_sec,
            change = change.as_str_name(),
            "bandwidth limits updated"
        );
        Ok((sandbox.record(), change))
    }

    /// Changes a sandbox's disk I/O limits: on every drive of its running VM
    /// at once, otherwise for its VM's next start or restore, which describes
    /// the drives from the record.
    pub async fn update_disk_io(
        &self,
        sandbox_id: &str,
        requested: common::DiskIoPolicy,
    ) -> Result<(common::Sandbox, ResourceChange), Status> {
        self.require_settled(sandbox_id)?;
        let sandbox = self.get(sandbox_id).await?;
        let current = crate::diskio::of(sandbox.base_record.lock().unwrap().policy.as_ref());
        let resolved = self
            .config
            .disk_io
            .update(&requested, current, sandbox.hypervisor)?;
        let next = crate::diskio::limits(Some(&resolved));
        if next == current {
            return Ok((sandbox.record(), ResourceChange::Unchanged));
        }
        let mut slot = sandbox.vm.lock().await;
        let change = match slot.as_mut() {
            Some(vm) => {
                vm.set_disk_io(&next).await.map_err(|err| {
                    Status::internal(format!("the VMM refused the new limits: {err}"))
                })?;
                ResourceChange::Live
            }
            None => ResourceChange::NextBoot,
        };
        sandbox.spec.lock().unwrap().devices.disk_io = next;
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .disk_io = Some(resolved);
        drop(slot);
        self.persist(&sandbox).await;
        tracing::info!(
            sandbox = sandbox_id,
            bytes_per_sec = next.bytes.per_sec,
            ops_per_sec = next.ops.per_sec,
            change = change.as_str_name(),
            "disk I/O limits updated"
        );
        Ok((sandbox.record(), change))
    }

    /// Changes a sandbox's vCPUs, memory and root disk, each as far as its
    /// state and hypervisor allow, and says per field what was done. The disk
    /// goes first: a shrink is the one change that can be refused for what
    /// the guest wrote.
    ///
    /// A sandbox that is not running is resized only if the shape it ends
    /// with fits this node, checked before anything changes. With `boot`, a
    /// suspended one is then shut down cleanly so it can take the changes;
    /// booting it on them is the caller's.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_machine(
        &self,
        id: &str,
        vcpus: Option<u32>,
        mem_mib: Option<u32>,
        disk_mib: Option<u32>,
        limits: LimitsUpdate,
        boot: bool,
    ) -> Result<(common::Sandbox, ResourcesUpdated), Status> {
        self.require_settled(id)?;
        let sandbox = self.get(id).await?;
        if !sandbox.is_running() {
            self.admit_shape(
                &sandbox,
                vcpus,
                mem_mib,
                disk_mib,
                limits.cpus,
                limits.reserved_cpus,
                boot,
            )
            .await?;
            if boot && sandbox.is_suspended() {
                self.stop(id).await?;
            }
        }
        let mut updated = ResourcesUpdated::default();
        if let Some(mib) = disk_mib {
            let current = sandbox.disk_mib();
            updated.disk_mib = Some(match self.resize_disk(&sandbox, mib).await {
                Ok((change, filesystem_bytes, reason)) => {
                    updated.filesystem_bytes = filesystem_bytes;
                    ResourceOutcome {
                        reason,
                        ..outcome(change, current, mib)
                    }
                }
                Err(err) => refused(err, current)?,
            });
        }
        if vcpus.is_some() || mem_mib.is_some() {
            let current = sandbox.spec.lock().unwrap().limits.clone();
            let cap = limits
                .cpus
                .map_or(current.cpu_max_millis, burrow_common::cpu::cap_millis);
            let reserve = limits
                .reserved_cpus
                .map_or(current.cpu_reserve_millis, burrow_common::cpu::cap_millis);
            let (vcpus, mem_mib) = self.reshape(&sandbox, vcpus, mem_mib, cap, reserve).await?;
            updated.vcpus = vcpus;
            updated.mem_mib = mem_mib;
        }
        if !limits.is_empty() {
            updated.limits = Some(self.update_limits(&sandbox, limits).await?);
        }
        Ok((sandbox.record(), updated))
    }

    /// Refuses a shape for a sandbox that is not running which this node has
    /// no room for, naming the shortfall: the memory ceiling it would boot
    /// with (on a boot, or a grow), the CPU it would be charged, and the disk
    /// it would grow by.
    #[allow(clippy::too_many_arguments)]
    async fn admit_shape(
        &self,
        sandbox: &RunningSandbox,
        vcpus: Option<u32>,
        mem_mib: Option<u32>,
        disk_mib: Option<u32>,
        cpus: Option<f64>,
        reserved_cpus: Option<f64>,
        boot: bool,
    ) -> Result<(), Status> {
        let current_mem = sandbox.mem_mib();
        let mem = mem_mib.unwrap_or(current_mem);
        if boot || mem > current_mem {
            let ceiling = self.config.memory_ceiling_mib(sandbox.hypervisor, mem);
            self.admit_memory(0, ceiling)?;
        }
        let limits = sandbox.spec.lock().unwrap().limits.clone();
        let cap = cpus.map_or(limits.cpu_max_millis, burrow_common::cpu::cap_millis);
        let reserve =
            reserved_cpus.map_or(limits.cpu_reserve_millis, burrow_common::cpu::cap_millis);
        let charge =
            burrow_common::cpu::charge_millis(vcpus.unwrap_or(sandbox.vcpus()), cap, reserve);
        self.admit_cpu(sandbox.cpu_charge_millis(), charge).await?;
        if let Some(mib) = disk_mib.filter(|mib| *mib > sandbox.disk_mib()) {
            self.admit_disk(
                &sandbox.record().node_id,
                "grow a disk",
                u64::from(mib - sandbox.disk_mib()) * burrow_common::disk::MIB,
            )
            .await?;
        }
        Ok(())
    }

    /// Moves a sandbox's host CPU and IO limits: on its running VMM's cgroup
    /// at once, otherwise for when it next runs. Refused with the reason for
    /// a cap above its vCPUs, a charge the node has no room for, or a VMM
    /// whose cgroup cannot take them.
    async fn update_limits(
        &self,
        sandbox: &Arc<RunningSandbox>,
        limits: LimitsUpdate,
    ) -> Result<LimitsOutcome, Status> {
        let refuse = |reason: String| LimitsOutcome {
            change: ResourceChange::Refused as i32,
            reason,
        };
        if sandbox.hypervisor == Hypervisor::Vz {
            return Ok(refuse(
                "a Mac node has no cgroup to hold a sandbox's host CPU or IO limits".into(),
            ));
        }
        let mut resources = sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .clone()
            .unwrap_or_default()
            .resources
            .unwrap_or_default();
        let previous = resources.clone();
        limits.apply(&mut resources);
        resources.vcpus = sandbox.vcpus();
        if let Err(reason) = burrow_common::cpu::validate(
            resources.vcpus,
            resources.cpus,
            resources.reserved_cpus,
            resources.cpu_shares,
            &resources.cpuset_cpus,
            resources.blkio_weight,
            Some(node_cpus()),
        ) {
            return Ok(refuse(reason));
        }
        let (memory_mib, current) = {
            let spec = sandbox.spec.lock().unwrap();
            (spec.limits.memory_mib, spec.limits.clone())
        };
        let next = cgroup_limits(&resources, memory_mib);
        let is_unchanged = (
            previous.cpus,
            previous.reserved_cpus,
            previous.cpu_shares,
            &previous.cpuset_cpus,
            previous.blkio_weight,
        ) == (
            resources.cpus,
            resources.reserved_cpus,
            resources.cpu_shares,
            &resources.cpuset_cpus,
            resources.blkio_weight,
        );
        if is_unchanged {
            return Ok(LimitsOutcome {
                change: ResourceChange::Unchanged as i32,
                reason: String::new(),
            });
        }
        let slot = sandbox.vm.lock().await;
        let charge = burrow_common::cpu::charge_millis(
            resources.vcpus,
            next.cpu_max_millis,
            next.cpu_reserve_millis,
        );
        if let Err(err) = self.admit_cpu(sandbox.cpu_charge_millis(), charge).await {
            return Ok(refuse(err.message().to_string()));
        }
        let change = match slot.as_ref() {
            Some(vm) => match vm.set_limits(&next) {
                Ok(()) => ResourceChange::Live,
                Err(err) => {
                    if let Err(err) = vm.set_limits(&current) {
                        tracing::warn!(sandbox = sandbox.id(), %err, "could not restore cgroup limits");
                    }
                    return Ok(refuse(format!("the VMM's cgroup refused them: {err}")));
                }
            },
            None => ResourceChange::NextBoot,
        };
        sandbox.spec.lock().unwrap().limits = next;
        {
            let mut record = sandbox.base_record.lock().unwrap();
            let stored = record
                .policy
                .get_or_insert_with(Default::default)
                .resources
                .get_or_insert_with(Default::default);
            stored.cpus = resources.cpus;
            stored.reserved_cpus = resources.reserved_cpus;
            stored.cpu_shares = resources.cpu_shares;
            stored.cpuset_cpus = resources.cpuset_cpus.clone();
            stored.blkio_weight = resources.blkio_weight;
        }
        drop(slot);
        self.persist(sandbox).await;
        tracing::info!(
            sandbox = sandbox.id(),
            cpus = resources.cpus,
            reserved_cpus = resources.reserved_cpus,
            cpu_shares = resources.cpu_shares,
            cpuset_cpus = resources.cpuset_cpus,
            blkio_weight = resources.blkio_weight,
            "moved a sandbox's host limits"
        );
        Ok(LimitsOutcome {
            change: change as i32,
            reason: String::new(),
        })
    }

    /// Resizes a sandbox's root disk to `mib`, returning what was done and
    /// the filesystem's size where a guest reported it.
    ///
    /// Growing: under a hypervisor that can announce it, a running guest is
    /// told at once and grows its filesystem online; a stopped sandbox's disk
    /// grows on the host, and its guest fills it on its next boot. Shrinking:
    /// only a stopped sandbox, through a helper VM ([`crate::resizer`]), whose
    /// tools are ext4's, so never a Windows guest's NTFS. A suspended guest
    /// holds its disk's size in memory, so its disk is not touched either
    /// way. A macOS guest's disk is resized in two halves; see
    /// [`Self::resize_mac_disk`].
    async fn resize_disk(
        &self,
        sandbox: &Arc<RunningSandbox>,
        mib: u32,
    ) -> Result<(ResourceChange, u64, String), Status> {
        let id = sandbox.id();
        let record = sandbox.record();
        let guest_os = burrow_vmm::GuestOs::from_record(&record.guest_os).unwrap_or_default();
        let current = sandbox.disk_mib();
        if mib == current {
            return Ok((ResourceChange::Unchanged, 0, String::new()));
        }
        if !guest_os.profile().can_shrink_disk && mib < current {
            return Err(Status::failed_precondition(format!(
                "a Windows guest's disk only grows: NTFS is not shrunk offline; sandbox {id} \
                 keeps at least its {current} MiB"
            )));
        }
        let slot = sandbox.vm.lock().await;
        let is_stopped = slot.is_none()
            && sandbox.state.load(std::sync::atomic::Ordering::Relaxed)
                == common::SandboxState::Stopped as i32;
        if slot.is_none() && !is_stopped {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is suspended, and its guest holds its disk's size in memory; \
                 resume it or shut it down first"
            )));
        }
        if guest_os == burrow_vmm::GuestOs::MacOs {
            return self
                .resize_mac_disk(sandbox, slot, current, mib, &record.node_id)
                .await;
        }
        let uploading = match is_stopped {
            true => Some(sandbox.durable.stop_uploading().await),
            false => None,
        };
        let applied = self
            .apply_resize(sandbox, slot, current, mib, &record.node_id)
            .await;
        if let Some(uploading) = uploading {
            if applied.is_ok() {
                sandbox.durable.invalidate();
            }
            drop(uploading);
            self.spawn_upload(sandbox);
        }
        let (change, filesystem_bytes) = applied?;
        tracing::info!(
            sandbox = id,
            from_mib = current,
            disk_mib = mib,
            change = change.as_str_name(),
            filesystem_mib = filesystem_bytes / burrow_common::disk::MIB,
            "resized a sandbox's disk"
        );
        Ok((change, filesystem_bytes, String::new()))
    }

    /// Resizes a macOS guest's disk. Virtualization.framework changes a disk
    /// only under a stopped machine and APFS resizes the guest's container
    /// only from inside, so each direction takes a boot. A grow lengthens the
    /// shut-down sandbox's image and the guest's container takes the space on
    /// its next boot; a shrink shrinks the running guest's container, and the
    /// image is cut to the size recorded on its next boot. The recovery
    /// container stays last on the disk throughout, `diskutil` moving it as
    /// the image changes size, so the guest keeps recoveryOS.
    async fn resize_mac_disk(
        &self,
        sandbox: &Arc<RunningSandbox>,
        slot: tokio::sync::MutexGuard<'_, Option<Vm>>,
        current: u32,
        mib: u32,
        node_id: &str,
    ) -> Result<(ResourceChange, u64, String), Status> {
        let id = sandbox.id();
        let bytes = u64::from(mib) * burrow_common::disk::MIB;
        let applied = if mib > current {
            if slot.is_some() {
                return Err(Status::failed_precondition(format!(
                    "Virtualization.framework cannot resize a running guest's disk; shut {id} \
                     down (`burrow shutdown {id}`), resize it, and boot it"
                )));
            }
            let _grown = self
                .admit_disk(
                    node_id,
                    "grow a disk",
                    u64::from(mib - current) * burrow_common::disk::MIB,
                )
                .await?;
            crate::macnode::resize_disk(&sandbox.workdir, mib).await?;
            crate::macnode::request_fill(&sandbox.workdir).await?;
            (ResourceChange::Offline, 0, String::new())
        } else {
            let Some(vm) = slot.as_ref() else {
                return Err(Status::failed_precondition(format!(
                    "a macOS guest's APFS container shrinks only while it runs; boot {id}, \
                     resize it, and its disk is cut on the boot after"
                )));
            };
            let shrunk = container_agent(vm.guest())
                .await?
                .root_disk(burrow_proto::guest::v1::RootDiskRequest {
                    op: burrow_proto::guest::v1::root_disk_request::Op::Shrink as i32,
                    size_bytes: bytes,
                    ..Default::default()
                })
                .await?
                .into_inner();
            if shrunk.minimum_bytes > bytes {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id}'s disk needs at least {} MiB; {mib} MiB was asked for",
                    shrunk.minimum_bytes.div_ceil(burrow_common::disk::MIB)
                )));
            }
            (
                ResourceChange::NextBoot,
                shrunk.size_bytes,
                "the guest's APFS container is shrunk now; the disk is cut on its next boot"
                    .to_string(),
            )
        };
        drop(slot);
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .resources
            .get_or_insert_with(Default::default)
            .disk_mib = mib;
        self.persist(sandbox).await;
        tracing::info!(
            sandbox = id,
            from_mib = current,
            disk_mib = mib,
            change = applied.0.as_str_name(),
            "resized a macOS sandbox's disk"
        );
        Ok(applied)
    }

    /// The resize itself, on a sandbox that is running or stopped, with its
    /// VM slot held so it cannot start or stop underneath. Records the new
    /// size once the disk has it.
    async fn apply_resize(
        &self,
        sandbox: &Arc<RunningSandbox>,
        slot: tokio::sync::MutexGuard<'_, Option<Vm>>,
        current: u32,
        mib: u32,
        node_id: &str,
    ) -> Result<(ResourceChange, u64), Status> {
        let id = sandbox.id();
        let path = sandbox.disk_path();
        let bytes = u64::from(mib) * burrow_common::disk::MIB;
        let applied = if mib > current {
            let _grown = self
                .admit_disk(
                    node_id,
                    "grow a disk",
                    u64::from(mib - current) * burrow_common::disk::MIB,
                )
                .await?;
            match slot.as_ref() {
                Some(vm) => {
                    if !sandbox
                        .hypervisor
                        .capabilities()
                        .is_live_disk_growth_supported
                    {
                        return Err(Status::failed_precondition(format!(
                            "{} grows a disk only while its sandbox is shut down; shut {id} \
                             down, resize it, and boot it",
                            sandbox.hypervisor
                        )));
                    }
                    crate::rootdisk::grow(&path, mib).await?;
                    vm.resize_disk("rootfs", bytes)
                        .await
                        .map_err(|err| Status::internal(format!("resizing the disk: {err}")))?;
                    drop(slot);
                    let grown = sandbox
                        .agent()
                        .await?
                        .root_disk(burrow_proto::guest::v1::RootDiskRequest {
                            op: burrow_proto::guest::v1::root_disk_request::Op::Grow as i32,
                            size_bytes: bytes,
                            ..Default::default()
                        })
                        .await?
                        .into_inner();
                    (ResourceChange::Live, grown.size_bytes)
                }
                None => {
                    crate::rootdisk::grow(&path, mib).await?;
                    (ResourceChange::Offline, 0)
                }
            }
        } else {
            if slot.is_some() {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id} is running, and its filesystem shrinks only unmounted; shut it \
                     down (`burrow shutdown {id}`), resize it, and boot it"
                )));
            }
            let Some(upgrade) = self.config.upgrade_for(burrow_vmm::GuestOs::Linux) else {
                return Err(Status::failed_precondition(
                    "this node has no guest agent to boot a resize helper with",
                ));
            };
            let spec = sandbox.spec.lock().unwrap().clone();
            let overhead_mib = self.config.vmm_overhead_mib(spec.hypervisor());
            let shrunk = crate::rootdisk::shrink_by_copy(
                &path,
                bytes,
                self.config.disk.reserve_mib,
                |copy| async move {
                    let name = copy.file_name().unwrap_or_default().to_string_lossy();
                    let shrunk = self
                        .resizer
                        .shrink(
                            &self.config.data_dir,
                            &upgrade.path,
                            spec,
                            &name,
                            bytes,
                            overhead_mib,
                            sandbox.agent_timeout,
                        )
                        .await?;
                    if shrunk.size_bytes > bytes {
                        return Err(Status::failed_precondition(format!(
                            "sandbox {id}'s filesystem needs at least {} MiB; {mib} MiB was \
                             asked for",
                            shrunk.minimum_bytes.div_ceil(burrow_common::disk::MIB)
                        )));
                    }
                    crate::rootdisk::cut(&copy, mib).await?;
                    Ok(shrunk)
                },
            )
            .await?;
            drop(slot);
            (ResourceChange::Offline, shrunk.size_bytes)
        };
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .resources
            .get_or_insert_with(Default::default)
            .disk_mib = mib;
        self.persist(sandbox).await;
        Ok(applied)
    }

    /// Changes a sandbox's vCPUs and memory: live where the hypervisor can
    /// hotplug them, on a shut-down sandbox for its next boot, and refused on
    /// a suspended one, whose restore needs the machine its snapshot was
    /// taken of. A running Windows guest only grows; a smaller shape is
    /// recorded as pending and taken at its next boot.
    async fn reshape(
        &self,
        sandbox: &Arc<RunningSandbox>,
        vcpus: Option<u32>,
        mem_mib: Option<u32>,
        cap_millis: u64,
        reserve_millis: u64,
    ) -> Result<(Option<ResourceOutcome>, Option<ResourceOutcome>), Status> {
        let id = sandbox.id();
        let (current_vcpus, current_mem) = (sandbox.vcpus(), sandbox.mem_mib());
        let guest_os =
            burrow_vmm::GuestOs::from_record(&sandbox.record().guest_os).unwrap_or_default();
        let (asked_vcpus, asked_mem) = (vcpus, mem_mib);
        let slot = sandbox.vm.lock().await;
        let is_stopped = slot.is_none()
            && sandbox.state.load(std::sync::atomic::Ordering::Relaxed)
                == common::SandboxState::Stopped as i32;
        let is_kept = |want: u32, current: u32| {
            !guest_os.profile().can_shrink_running && slot.is_some() && want < current
        };
        let pending = |what: &str, previous: u32, want: u32| ResourceOutcome {
            change: ResourceChange::Pending as i32,
            previous,
            value: previous,
            reason: format!(
                "{WINDOWS_KEEPS} while it runs, so sandbox {id} boots with {want} {what} next \
                 time (`burrow shutdown {id}` and `burrow boot {id}`)"
            ),
        };
        let blocked = if slot.is_none() && !is_stopped {
            Some(format!(
                "sandbox {id} is suspended, and its restore needs the machine its snapshot was \
                 taken of; resize it with boot to have it shut down cleanly, resized and booted"
            ))
        } else {
            None
        };
        let refuse = |reason: &str, previous| ResourceOutcome {
            change: ResourceChange::Refused as i32,
            previous,
            value: previous,
            reason: reason.to_string(),
        };
        let vcpus = match vcpus {
            None => None,
            Some(want) if want == current_vcpus => {
                Some(outcome(ResourceChange::Unchanged, current_vcpus, want))
            }
            Some(_) if let Some(reason) = &blocked => Some(refuse(reason, current_vcpus)),
            Some(want) if cap_millis.max(reserve_millis) > u64::from(want) * 1000 => Some(refuse(
                &format!(
                    "sandbox {id} is capped at or reserved {} cpus, more than {want} vcpus; \
                     lower its cpus or reserved_cpus with them",
                    cpus_text(cap_millis.max(reserve_millis))
                ),
                current_vcpus,
            )),
            Some(want) if is_kept(want, current_vcpus) => {
                Some(pending("vCPUs", current_vcpus, want))
            }
            Some(want) => Some(
                match self
                    .admit_vcpus(sandbox, want, cap_millis, reserve_millis)
                    .await
                {
                    Err(err) => refused(err, current_vcpus)?,
                    Ok(()) => match slot.as_ref() {
                        None => outcome(ResourceChange::NextBoot, current_vcpus, want),
                        Some(vm) => {
                            let max_vcpus = sandbox.max_vcpus();
                            if !can_resize_vcpus(sandbox.hypervisor, guest_os) {
                                refuse(
                                    &format!(
                                        "a {guest_os} guest under {} cannot change its vCPUs \
                                         while it runs; shut {id} down, update it, and boot it",
                                        sandbox.hypervisor
                                    ),
                                    current_vcpus,
                                )
                            } else if want > max_vcpus {
                                refuse(
                                    &format!(
                                        "sandbox {id} was booted able to go up to {max_vcpus} \
                                         vCPUs (its max_vcpus); shut it down, update it, and \
                                         boot it for more"
                                    ),
                                    current_vcpus,
                                )
                            } else {
                                match self.resize_vcpus(sandbox, vm, guest_os, want).await {
                                    Ok(()) => outcome(ResourceChange::Live, current_vcpus, want),
                                    Err(reason) => refuse(&reason, current_vcpus),
                                }
                            }
                        }
                    },
                },
            ),
        };
        let mem_mib = match mem_mib {
            None => None,
            Some(want) if want == current_mem => {
                Some(outcome(ResourceChange::Unchanged, current_mem, want))
            }
            Some(_) if let Some(reason) = &blocked => Some(refuse(reason, current_mem)),
            Some(want) if is_kept(want, current_mem) => Some(pending("MiB", current_mem, want)),
            Some(want) => Some(match slot.as_ref() {
                None => outcome(ResourceChange::NextBoot, current_mem, want),
                Some(vm) => self.replug(sandbox, vm, want).await?,
            }),
        };
        let applied = |outcome: &Option<ResourceOutcome>| {
            outcome.as_ref().and_then(|o| {
                matches!(
                    ResourceChange::try_from(o.change),
                    Ok(ResourceChange::Live | ResourceChange::NextBoot | ResourceChange::Partial)
                )
                .then_some(o.value)
            })
        };
        let (new_vcpus, new_mem) = (applied(&vcpus), applied(&mem_mib));
        // A field asked for again settles what was pending for it: pending
        // once more, or no longer.
        let settled = |asked: Option<u32>, outcome: &Option<ResourceOutcome>, was: u32| match (
            asked, outcome,
        ) {
            (Some(want), Some(o)) if o.change == ResourceChange::Pending as i32 => want,
            (Some(_), Some(o)) if o.change == ResourceChange::Refused as i32 => was,
            (Some(_), _) => 0,
            (None, _) => was,
        };
        let was = sandbox
            .base_record
            .lock()
            .unwrap()
            .pending_resources
            .unwrap_or_default();
        let next = common::PendingResources {
            vcpus: settled(asked_vcpus, &vcpus, was.vcpus),
            mem_mib: settled(asked_mem, &mem_mib, was.mem_mib),
        };
        let is_pending_moved = next != was;
        if is_pending_moved {
            sandbox.base_record.lock().unwrap().pending_resources =
                (next != common::PendingResources::default()).then_some(next);
        }
        if new_vcpus.is_some() || new_mem.is_some() {
            let is_live = slot.is_some();
            {
                let mut spec = sandbox.spec.lock().unwrap();
                if let Some(n) = new_vcpus {
                    spec.cpu.vcpus = n;
                }
                if let Some(mib) = new_mem {
                    match slot.is_some() {
                        true => spec.memory.plugged_mib = mib - spec.memory.mib,
                        false => (spec.memory.mib, spec.memory.plugged_mib) = (mib, 0),
                    }
                    spec.limits.memory_mib = self.config.memory_ceiling_mib(spec.hypervisor(), mib);
                }
            }
            {
                let mut record = sandbox.base_record.lock().unwrap();
                let resources = record
                    .policy
                    .get_or_insert_with(Default::default)
                    .resources
                    .get_or_insert_with(Default::default);
                if let Some(n) = new_vcpus {
                    resources.vcpus = n;
                }
                if let Some(mib) = new_mem {
                    resources.mem_mib = mib;
                }
            }
            drop(slot);
            self.persist(sandbox).await;
            if is_live {
                self.emit(sandbox, EVENT_RESIZED, "").await;
            }
            tracing::info!(
                sandbox = id,
                vcpus = new_vcpus,
                mem_mib = new_mem,
                "reshaped a sandbox"
            );
        } else if is_pending_moved {
            drop(slot);
            self.persist(sandbox).await;
        }
        Ok((vcpus, mem_mib))
    }

    /// Changes a running guest's vCPUs within its ceiling: a Linux guest's
    /// agent brings parked ones online or parks them again, with its cgroup
    /// following them, and a Windows guest is given more by ACPI hotplug.
    async fn resize_vcpus(
        &self,
        sandbox: &RunningSandbox,
        vm: &Vm,
        guest_os: burrow_vmm::GuestOs,
        want: u32,
    ) -> Result<(), String> {
        let is_acpi = guest_os.profile().vcpu_resize == Some(VcpuResize::Acpi);
        if !is_acpi {
            match sandbox.agent_has(FEATURE_SET_CPUS).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!(
                        "the agent in sandbox {} cannot bring vCPUs online; boot it again to have \
                         it upgraded",
                        sandbox.id()
                    ));
                }
                Err(err) => return Err(err.message().to_string()),
            }
        }
        let limits = sandbox.spec.lock().unwrap().limits.clone();
        let next = burrow_vmm::Limits {
            cpu_online_millis: cpu_online_millis(want, sandbox.max_vcpus()),
            ..limits.clone()
        };
        // A VMM the node runs without a cgroup has no cap to move.
        let cap = |limits: &burrow_vmm::Limits| match vm.set_limits(limits) {
            Err(burrow_vmm::Error::CgroupUnavailable { .. }) => Ok(()),
            set => set,
        };
        let is_growing = want > sandbox.vcpus();
        if is_growing && let Err(err) = cap(&next) {
            return Err(format!("could not raise the host CPU cap: {err}"));
        }
        let online = match is_acpi {
            true => vm
                .resize_vcpus(want)
                .await
                .map(|()| want)
                .map_err(|err| format!("{} refused the change: {err}", sandbox.hypervisor)),
            false => match sandbox.reach_agent().await {
                Ok(mut agent) => agent
                    .set_cpus(burrow_proto::guest::v1::SetCpusRequest { online: want })
                    .await
                    .map(|response| response.into_inner().online)
                    .map_err(|err| format!("the guest refused the change: {}", err.message())),
                Err(err) => Err(err.message().to_string()),
            },
        };
        match online {
            Ok(online) if online == want => {
                if !is_growing && let Err(err) = cap(&next) {
                    tracing::warn!(sandbox = sandbox.id(), %err, "could not lower the host CPU cap");
                }
                sandbox.spec.lock().unwrap().limits = next;
                Ok(())
            }
            outcome => {
                let _ = cap(&limits);
                if !is_acpi && let Ok(mut agent) = sandbox.reach_agent().await {
                    let current = sandbox.vcpus();
                    let _ = agent
                        .set_cpus(burrow_proto::guest::v1::SetCpusRequest { online: current })
                        .await;
                }
                Err(match outcome {
                    Ok(online) => format!("the guest has {online} vCPUs online, not {want}"),
                    Err(reason) => reason,
                })
            }
        }
    }

    /// Plugs memory into a running guest or unplugs it, as far as the guest
    /// gets, between the memory it booted with and its growth limit. The
    /// memory cap is raised before a grow and lowered to what was reached
    /// after, so it never sits below what the guest holds.
    async fn replug(
        &self,
        sandbox: &RunningSandbox,
        vm: &Vm,
        want: u32,
    ) -> Result<ResourceOutcome, Status> {
        let id = sandbox.id();
        let current = sandbox.mem_mib();
        let boot = sandbox.boot_mem_mib();
        let max = sandbox.max_mem_mib();
        let region = sandbox.spec.lock().unwrap().memory.hotplug_mib;
        let refuse = |reason: String| ResourceOutcome {
            change: ResourceChange::Refused as i32,
            previous: current,
            value: current,
            reason,
        };
        let guest_os = sandbox.guest_os();
        if !can_plug_memory(sandbox.hypervisor, guest_os) {
            return Ok(refuse(format!(
                "{} cannot change a running guest's memory; shut {id} down, update it, and \
                 boot it",
                sandbox.hypervisor
            )));
        }
        if region == 0 {
            return Ok(refuse(format!(
                "sandbox {id} booted with no room to plug memory into: its max_mem_mib is its \
                 memory; shut it down, update it, and boot it"
            )));
        }
        if want < boot {
            return Ok(refuse(format!(
                "sandbox {id} booted with {boot} MiB, and a running guest cannot go below the \
                 memory it booted with; shut it down, update it, and boot it"
            )));
        }
        if want > max {
            return Ok(refuse(format!(
                "sandbox {id} can grow to {max} MiB while it runs (its max_mem_mib); shut it \
                 down, update it, and boot it for more"
            )));
        }
        if want > current
            && guest_os.profile().memory_hotplug == Some(MemoryHotplug::VirtioMem)
            && let Some(why) = no_virtio_mem(&sandbox.workdir).await
        {
            return Ok(refuse(why));
        }
        let step = memory_step_mib(guest_os);
        if !(want - boot).is_multiple_of(step) {
            return Ok(refuse(format!(
                "a running {guest_os} guest's memory moves in steps of {step} MiB above the \
                 {boot} MiB it booted with"
            )));
        }
        let cap = |mib: u32| self.config.memory_ceiling_mib(sandbox.hypervisor, mib);
        if let Err(err) = self.admit_memory(cap(current), cap(want)) {
            return refused(err, current);
        }
        if want > current
            && let Err(err) = vm.set_memory_limit(cap(want))
        {
            return Ok(refuse(format!("could not raise the memory cap: {err}")));
        }
        let reached = match vm.resize_memory(want - boot).await {
            Ok(plugged) => boot + plugged,
            Err(err) => {
                let _ = vm.set_memory_limit(cap(current));
                return Ok(refuse(format!(
                    "{} refused the change: {err}",
                    sandbox.hypervisor
                )));
            }
        };
        if let Err(err) = vm.set_memory_limit(cap(reached)) {
            tracing::warn!(sandbox = id, %err, "could not move the memory cap");
        }
        tracing::info!(
            sandbox = id,
            from = current,
            want,
            reached,
            "replugged memory"
        );
        let reason = match (reached == want, want > current) {
            (true, _) => String::new(),
            (false, true) if reached == current => "the guest plugged none of it: its kernel \
                                                    needs memhp_default_state=online_movable to \
                                                    take memory while it runs"
                .to_string(),
            (false, true) => format!(
                "the guest plugged {} of {} MiB and stopped, likely short of the boot memory \
                 that describes what it plugs",
                reached - current,
                want - current
            ),
            (false, false) => format!(
                "the guest unplugged {} of {} MiB: it had no room for what the rest holds, or \
                 could not move it, so the rest stays plugged",
                current - reached,
                current - want
            ),
        };
        Ok(ResourceOutcome {
            change: match reached {
                r if r == want => ResourceChange::Live,
                r if r == current => ResourceChange::Refused,
                _ => ResourceChange::Partial,
            } as i32,
            previous: current,
            value: reached,
            reason,
        })
    }

    /// Refuses raising a VMM's memory ceiling from `current` to `want` MiB
    /// past the memory the node has available, as placement refuses a
    /// create.
    #[allow(clippy::result_large_err)]
    fn admit_memory(&self, current: u32, want: u32) -> Result<(), Status> {
        if want <= current {
            return Ok(());
        }
        let mut sys = sysinfo::System::new()
            .map_err(|err| Status::internal(format!("reading memory: {err}")))?;
        sys.refresh_memory();
        let available = sys.available_memory() / burrow_common::disk::MIB;
        let needed = u64::from(want - current);
        if available < needed {
            return Err(Status::resource_exhausted(format!(
                "this node has {available} MiB of memory available; {needed} MiB more do not fit"
            )));
        }
        Ok(())
    }

    /// Refuses giving `sandbox` `vcpus` where the node has no room for what
    /// that charges it under the cap and reservation it will have.
    async fn admit_vcpus(
        &self,
        sandbox: &RunningSandbox,
        vcpus: u32,
        cap_millis: u64,
        reserve_millis: u64,
    ) -> Result<(), Status> {
        let charge = burrow_common::cpu::charge_millis(vcpus, cap_millis, reserve_millis);
        self.admit_cpu(sandbox.cpu_charge_millis(), charge).await
    }

    /// Refuses a charge of more host CPU than the node has uncommitted, both
    /// in thousandths of a CPU.
    async fn admit_cpu(&self, current: u64, want: u64) -> Result<(), Status> {
        if want <= current {
            return Ok(());
        }
        let committed = self.committed_cpu_millis().await;
        cpu_fit(
            node_cpus(),
            self.config.cpu_overcommit,
            committed,
            want - current,
        )
    }

    pub async fn count(&self) -> usize {
        self.sandboxes.lock().await.len()
    }

    /// Records the root sandboxes that opt in should trust, and its
    /// fingerprint.
    pub fn set_inspection_ca(&self, pem: String, fingerprint: String) {
        *self.inspection_ca.lock().unwrap() = Some(InspectionRoot { pem, fingerprint });
    }

    /// Holds a slot of `class`, a hypervisor, for `id` while its VM starts,
    /// or for a VM that is not a sandbox while it runs, refusing one past the
    /// node's caps. Every sandbox the node holds counts, whatever its state.
    pub(crate) async fn hold_slot(
        &self,
        id: &str,
        class: &str,
    ) -> Result<crate::slots::Slot, Status> {
        match self.reserve_slot(id, class, false).await {
            Err(_) if self.make_room().await => self.reserve_slot(id, class, false).await,
            held => held,
        }
    }

    async fn reserve_slot(
        &self,
        id: &str,
        class: &str,
        is_unrecorded: bool,
    ) -> Result<crate::slots::Slot, Status> {
        let sandboxes = self.sandboxes.lock().await;
        let held = sandboxes
            .values()
            .map(|sandbox| (sandbox.id().to_string(), sandbox.hypervisor.to_string()));
        self.slots.reserve(id, class, held, is_unrecorded)
    }

    /// The slots warm builds hold, which no orchestrator row records.
    pub fn unrecorded_slots(&self) -> HashMap<String, u32> {
        self.slots.unrecorded()
    }

    /// The audit log node-side policy events are written to.
    pub fn set_audit(&self, audit: burrow_proxy::AuditLog) {
        *self.audit.lock().unwrap() = Some(audit);
    }

    /// What the resolver tells when it answers for a host an open-mode
    /// sandbox inspects: the node's half of selective inspection.
    pub fn inspection_redirect(&self) -> Arc<dyn burrow_proxy::dns::Redirect> {
        Arc::new(InspectionRedirect {
            firewall: Arc::clone(&self.firewall),
            policies: Arc::clone(&self.proxy_policies),
        })
    }

    /// Records each request rule that has expired since the last pass and
    /// re-renders the boundary once if any has.
    ///
    /// The proxy needs neither: it compares every request against the rule's
    /// expiry itself, so an expired rule has already stopped applying by the
    /// time this runs. What this adds is the record that it did, and, for an
    /// open-mode sandbox, the end of the redirect that sent its host's traffic
    /// to the proxy, so that traffic goes back to leaving the node directly.
    pub async fn sweep_expired_rules(&self) {
        let now_ms = burrow_proxy::policy::now_unix_ms();
        let candidates: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        let mut newly = Vec::new();
        {
            let mut noted = self.expired_rules.lock().unwrap();
            let mut current = std::collections::HashSet::new();
            for sandbox in &candidates {
                let record = sandbox.record();
                let Some(network) = record.policy.as_ref().and_then(|p| p.network.as_ref()) else {
                    continue;
                };
                for (index, rule) in network.rules.iter().enumerate() {
                    if rule.expires_at_unix_ms == 0 || rule.expires_at_unix_ms > now_ms {
                        continue;
                    }
                    let key = ExpiredRule {
                        sandbox_id: sandbox.id().to_string(),
                        index,
                        domain: rule.domain.clone(),
                        expires_at_unix_ms: rule.expires_at_unix_ms,
                    };
                    if noted.insert(key.clone()) {
                        newly.push((sandbox.lease.guest_ip, key.clone()));
                    }
                    current.insert(key);
                }
            }
            // Forgotten once the rule is gone, so the set is bounded by the
            // rules that exist.
            noted.retain(|key| current.contains(key));
        }
        if newly.is_empty() {
            return;
        }
        let audit = self.audit.lock().unwrap().clone();
        for (guest_ip, expired) in newly {
            tracing::info!(
                sandbox = expired.sandbox_id,
                rule = expired.index,
                domain = expired.domain,
                expires_at_unix_ms = expired.expires_at_unix_ms,
                "request rule expired"
            );
            if let Some(audit) = &audit {
                audit.record(expired.event(guest_ip));
            }
        }
        if let Err(err) = self.sync_firewall().await {
            tracing::warn!(%err, "could not re-render after a request rule expired");
        }
    }

    /// The node's egress pieces for its sandboxes' userspace network
    /// stacks, and the address their published ports listen on.
    #[cfg(target_os = "macos")]
    pub fn set_usernet_node(
        &self,
        node: burrow_net::usernet::Node,
        publish_address: std::net::IpAddr,
    ) {
        self.usernets.set_node(node, publish_address);
    }

    /// Joins the userspace stacks to the node mesh on one UDP socket.
    #[cfg(target_os = "macos")]
    pub async fn start_usernet_mesh(
        &self,
        listen: std::net::SocketAddr,
        private_key: &str,
    ) -> std::io::Result<()> {
        self.usernets.start_mesh(listen, private_key).await
    }

    /// Replaces the userspace mesh's peers, where there is one.
    pub async fn configure_usernet_mesh(&self, peers: &[burrow_net::Peer]) {
        self.usernets.configure_mesh(peers).await;
    }

    /// The CA to hand this sandbox, if its policy asked for inspection.
    fn inspection_ca_for(&self, policy: &common::Policy) -> String {
        let wants = policy
            .network
            .as_ref()
            .is_some_and(|network| network.is_tls_inspected);
        if !wants {
            return String::new();
        }
        self.inspection_ca
            .lock()
            .unwrap()
            .as_ref()
            .map(|root| root.pem.clone())
            .unwrap_or_default()
    }

    /// The fingerprint of the root this node's inspected sandboxes trust.
    fn inspection_root(&self) -> String {
        self.inspection_ca
            .lock()
            .unwrap()
            .as_ref()
            .map(|root| root.fingerprint.clone())
            .unwrap_or_default()
    }

    /// The fingerprint to record for a sandbox given `request`: the node's
    /// root when the handshake carries it, nothing otherwise.
    fn inspection_root_of(&self, request: &burrow_proto::guest::v1::HandshakeRequest) -> String {
        if request.inspection_ca_pem.is_empty() {
            return String::new();
        }
        self.inspection_root()
    }

    /// Refuses to restore a guest that trusts `wanted` here, when this node's
    /// leaves chain to another root: every inspected connection it holds
    /// would fail, and the processes holding them never reread a trust store.
    #[allow(clippy::result_large_err)]
    fn require_inspection_root(&self, id: &str, wanted: &str) -> Result<(), Status> {
        let own = self.inspection_root();
        if wanted.is_empty() || wanted == own {
            return Ok(());
        }
        Err(Status::failed_precondition(format!(
            "sandbox {id}'s guest trusts the TLS inspection root {wanted}, and this node's \
             inspection root is {own}; inspected sandboxes move only between nodes under one \
             fleet root (`burrowd ca`)"
        )))
    }

    /// Bundles this template's image names in its own environment, which the
    /// guest has to have the CA installed into as well as the system store.
    ///
    /// Read only for a sandbox being inspected: an image's environment is no
    /// reason to touch the trust stores of a sandbox that never opted in.
    async fn trust_bundles_for(
        &self,
        template: &str,
        policy: &common::Policy,
    ) -> Vec<burrow_proto::guest::v1::TrustBundle> {
        if self.inspection_ca_for(policy).is_empty() {
            return Vec::new();
        }
        crate::oci::image_environment(&self.config.data_dir, template)
            .await
            .trust_bundles()
    }

    /// The trust bundles an inspected sandbox's guest gets, from the
    /// environment it runs with.
    fn trust_bundles_in(
        &self,
        environment: &crate::oci::ImageEnvironment,
        policy: &common::Policy,
    ) -> Vec<burrow_proto::guest::v1::TrustBundle> {
        match self.inspection_ca_for(policy).is_empty() {
            true => Vec::new(),
            false => environment.trust_bundles(),
        }
    }

    /// The template environment a sandbox runs with: its own copy, kept when
    /// it was taken up from the object store, or its template's.
    pub async fn environment_of(&self, sandbox: &RunningSandbox) -> crate::oci::ImageEnvironment {
        crate::oci::sandbox_environment(&self.config.data_dir, &sandbox.workdir, sandbox.build())
            .await
    }

    /// The trust material to bake into `template`'s warm snapshot.
    ///
    /// Not gated on a policy, because a warm snapshot has no policy: it is
    /// built once and restored by every later create, inspected or not. Doing
    /// the install here is what lets those creates skip it. See
    /// [`crate::warm::Trust`] for what that trades away.
    ///
    /// Empty when the node has no authority yet, which simply means the
    /// snapshot is built the way it always was and its clones install the
    /// certificate themselves.
    async fn warm_trust(&self, template: &str) -> crate::warm::Trust {
        let ca = self
            .inspection_ca
            .lock()
            .unwrap()
            .as_ref()
            .map(|root| root.pem.clone())
            .unwrap_or_default();
        if ca.is_empty() {
            return crate::warm::Trust::default();
        }
        crate::warm::Trust {
            ca,
            bundles: crate::oci::image_environment(&self.config.data_dir, template)
                .await
                .trust_bundles(),
        }
    }

    /// Warms the exact shape a create asked for, so the next one restores.
    ///
    /// The caller that missed still cold-boots: nothing here is awaited on the
    /// create path.
    fn warm_for_demand(&self, key: &ShapeKey) {
        // Not every shape a caller can name is worth a snapshot; see
        // [`WarmShapes::record_demand`] for which ones are.
        let wanted = self
            .warm_shapes
            .lock()
            .unwrap()
            .entry(key.template.clone())
            .or_default()
            .record_demand(key, &self.config.warm);
        if !wanted {
            return;
        }
        self.warm_in_background(
            key.template.clone(),
            common::ResourcePolicy {
                vcpus: key.vcpus,
                mem_mib: key.mem_mib,
                ..Default::default()
            },
        );
    }

    /// Warms every pinned shape of a template that has just landed here.
    pub fn warm_template(&self, template: &str) {
        for shape in &self.config.warm.pinned {
            self.warm_in_background(
                template.to_string(),
                common::ResourcePolicy {
                    vcpus: shape.vcpus,
                    mem_mib: shape.mem_mib,
                    disk_mib: shape.disk_mib,
                    max_mem_mib: shape.max_mem_mib,
                    ..Default::default()
                },
            );
        }
    }

    /// Deletes a build, refused while anything on this node uses it.
    pub async fn delete_build(&self, digest: &str) -> Result<(), Status> {
        let manager = self.clone();
        crate::template::delete(&self.config.data_dir, digest, |key| async move {
            manager.build_user(&key).await
        })
        .await?;
        let key = crate::template::key_of(digest)?;
        self.forget_build_warm(&key).await;
        self.spares.forget(&key).await;
        Ok(())
    }

    /// What on this node uses the build in `key`: a sandbox, a sandbox held
    /// for an operator, or a local snapshot.
    async fn build_user(&self, key: &str) -> Option<String> {
        if let Some(sandbox) = self
            .sandboxes
            .lock()
            .await
            .values()
            .find(|sandbox| sandbox.build() == key)
        {
            return Some(format!("sandbox {}", sandbox.id()));
        }
        let digest = crate::template::digest_of(key);
        if let Some(held) = self
            .held
            .lock()
            .unwrap()
            .values()
            .find(|held| held.record.build_digest == digest)
        {
            return Some(format!("sandbox {}", held.record.id));
        }
        self.snapshots
            .list(None)
            .await
            .into_iter()
            .find(|snapshot| snapshot.build_digest == digest)
            .map(|snapshot| format!("snapshot {}", snapshot.id))
    }

    /// Discards every warm snapshot of the build `template` and what was
    /// attempted of it, for a build being deleted.
    ///
    /// Taken under the warm build lock, so a build of it already running
    /// finishes, and is discarded, before this returns rather than publishing
    /// after it.
    pub async fn forget_build_warm(&self, template: &str) {
        let _no_builds = crate::warm::hold_builds().await;
        self.warm_shapes.lock().unwrap().remove(template);
        let warm = crate::warm::warm_dir(&self.config.builds_dir(), template);
        if let Err(err) = remove_shredded(&warm).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(template, %err, "could not discard the warm snapshots");
        }
    }

    /// Builds a warm snapshot of `template` at `resources`, off this task.
    ///
    /// Every trigger comes through here: a template landing on the node, a
    /// pinned shape, and a create that found no snapshot of its shape. All
    /// take the same path, with the same validation, lock and staged swap, so
    /// nothing about the resulting snapshot depends on which asked for it.
    ///
    /// A build boots a VM, so it waits its turn behind other automatic builds
    /// and for the node to have no create in flight. It waits first for the
    /// node to know the CPU its guests are shown, which the snapshot records.
    /// One that fails for a cause that may pass is tried again after a
    /// backoff, [`WARM_TRIES`] times in all, and one the CPU baseline changed
    /// under is tried again at once. A shape given up on for want of room is
    /// tried again the next time a create asks for it.
    pub fn warm_in_background(&self, template: String, resources: common::ResourcePolicy) {
        let shape = match crate::nodeapi::warm_request(&resources) {
            Ok(request) => request,
            Err(err) => {
                tracing::warn!(template, %err, "not warming this shape");
                return;
            }
        };
        let key = ShapeKey {
            template: template.clone(),
            vcpus: shape.vcpus,
            mem_mib: shape.mem_mib,
            max_mem_mib: shape.max_mem_mib,
            max_vcpus: shape.max_vcpus,
        };
        // Claimed before the task is spawned, so a burst of creates of one
        // shape queues one build rather than one each.
        let claimed = self
            .warm_shapes
            .lock()
            .unwrap()
            .entry(template.clone())
            .or_default()
            .claim_attempt(&key);
        if !claimed {
            return;
        }
        self.announce_now();

        let manager = self.clone();
        tokio::spawn(async move {
            let mut failures = 0;
            loop {
                manager.wait_for_guest_cpu(&template).await;
                let built = {
                    let _queued = manager.warm_queue.lock().await;
                    manager.advance_warm(&key, Attempt::Warming);
                    manager.build_warm(&template, shape).await
                };
                let err = match built {
                    Ok(built) => {
                        manager.advance_warm(&key, Attempt::Done);
                        if let Some(warm) = built {
                            tracing::info!(
                                template,
                                vcpus = shape.vcpus,
                                mem_mib = shape.mem_mib,
                                disk_mib = warm.shape.disk_mib,
                                bytes = warm.bytes,
                                "warmed a template automatically"
                            );
                            manager.enforce_warm_limits(None).await;
                            // Placement prefers a node that holds the
                            // snapshot, and it only knows about one it has
                            // been told about.
                            manager.announce_now();
                            tokio::time::sleep(WARM_BUILD_GAP).await;
                        }
                        return;
                    }
                    Err(err) => err,
                };
                if err.code() == tonic::Code::Aborted {
                    tracing::info!(template, err = err.message(), "warming the template again");
                    manager.advance_warm(&key, Attempt::Queued);
                    continue;
                }
                failures += 1;
                let Some(delay) = warm_retry_after(err.code(), failures) else {
                    // Not fatal to anything: creates of this shape keep
                    // working, they just keep cold-booting.
                    tracing::warn!(template, %err, "could not warm a template");
                    manager.advance_warm(
                        &key,
                        match err.code() {
                            tonic::Code::ResourceExhausted => {
                                Attempt::Declined(err.message().to_string())
                            }
                            _ => Attempt::Failed(err.message().to_string()),
                        },
                    );
                    return;
                };
                tracing::warn!(
                    template,
                    %err,
                    retry_in = ?delay,
                    "could not warm a template; trying again"
                );
                manager.advance_warm(&key, Attempt::Retrying(err.message().to_string()));
                tokio::time::sleep(delay).await;
                let is_ours = manager
                    .warm_shapes
                    .lock()
                    .unwrap()
                    .get_mut(&key.template)
                    .is_some_and(|shapes| shapes.requeue(&key));
                if !is_ours {
                    return;
                }
                manager.announce_now();
            }
        });
    }

    /// Waits until the node knows the CPU a warm build of `template` shows
    /// its guest, which the snapshot records: the cluster's CPU baseline,
    /// unless the template is shown the host's.
    async fn wait_for_guest_cpu(&self, template: &str) {
        let environment = self.image_environment(template).await;
        let is_host = environment.host_cpu
            || environment
                .machine()
                .is_ok_and(|(hypervisor, _)| hypervisor == Hypervisor::Vz);
        if !is_host {
            crate::cpuid::wait_settled().await;
        }
    }

    /// Rebuilds every warm snapshot whose guest was shown another CPU than
    /// new guests are now, once the node learns of a new CPU baseline or
    /// first learns which it has. The snapshot stays until its replacement
    /// is swapped in; no create restores it meanwhile.
    pub fn rewarm_for_cpu(&self) {
        let manager = self.clone();
        tokio::spawn(async move {
            let builds_dir = manager.config.builds_dir();
            for (template, shape) in crate::warm::cpu_stale(&builds_dir).await {
                tracing::info!(
                    template,
                    vcpus = shape.vcpus,
                    mem_mib = shape.mem_mib,
                    "rebuilding a warm snapshot under the CPU new guests are shown"
                );
                manager.rebuild_warm(&template, shape);
            }
        });
    }

    /// One automatic build, once the node can spare it. `None` when the shape
    /// turned out to be warm already.
    async fn build_warm(
        &self,
        template: &str,
        shape: crate::warm::Shape,
    ) -> Result<Option<crate::warm::Warm>, Status> {
        let templates_dir = self.config.builds_dir();
        let environment = self.image_environment(template).await;
        let (hypervisor, guest_os) = environment.machine()?;
        if !hypervisor.capabilities().is_warm_pool_supported {
            return Ok(None);
        }
        // A pinned shape below what the guest boots on, the default 1x512 for
        // a Windows template, is not one any create of it can ask for.
        if require_min_machine(template, guest_os, shape).is_err() {
            return Ok(None);
        }
        // As a create pins it, or the snapshot is kept under a shape no
        // create of this guest asks for.
        let shape = match can_plug_memory(hypervisor, guest_os) {
            true => shape,
            false => crate::warm::Shape {
                max_mem_mib: shape.mem_mib,
                ..shape
            },
        };
        let shape = match can_resize_vcpus(hypervisor, guest_os) {
            true => shape,
            false => crate::warm::Shape {
                max_vcpus: shape.vcpus,
                ..shape
            },
        };
        let shape = crate::warm::resolve_disk(&templates_dir, template, shape).await?;
        // It may already be warm at this disk size: a pinned shape kept across
        // a restart, or one create's build finishing while another was queued.
        if crate::warm::find(&templates_dir, template, hypervisor, shape)
            .await
            .is_some_and(|warm| warm.shape.disk_mib == shape.disk_mib)
        {
            return Ok(None);
        }
        let policy = &self.config.warm;
        // The snapshot's disk is a clone of the image: free where the
        // filesystem shares blocks, and the image's data where it copies, but
        // never the image's apparent size, which for a Windows install is
        // mostly unallocated.
        let image = templates_dir.join(template).join(TEMPLATE_ROOTFS);
        let image_bytes = tokio::task::spawn_blocking({
            let (image, templates_dir) = (image.clone(), templates_dir.clone());
            move || {
                use std::os::unix::fs::MetadataExt as _;
                match crate::rootdisk::is_clone_shared(&image, &templates_dir) {
                    true => 0,
                    false => std::fs::metadata(&image).map_or(0, |meta| meta.blocks() * 512),
                }
            }
        })
        .await
        .map_err(|err| Status::internal(format!("measuring the template's image: {err}")))?;
        let estimate = u64::from(shape.mem_mib) * burrow_common::disk::MIB + image_bytes;
        if estimate > policy.per_template_bytes || estimate > policy.per_node_bytes {
            return Err(Status::failed_precondition(format!(
                "a {}x{} snapshot takes about {} MiB, more than the warm disk caps allow",
                shape.vcpus,
                shape.mem_mib,
                estimate / burrow_common::disk::MIB
            )));
        }

        let deadline = std::time::Instant::now() + WARM_IDLE_WAIT;
        while !self.creating.lock().await.is_empty() {
            if std::time::Instant::now() >= deadline {
                return Err(Status::resource_exhausted(
                    "creates kept the node busy; the warm build gave up its turn",
                ));
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        self.admit_cpu(0, u64::from(shape.vcpus) * 1000).await?;
        let available_mib = {
            let mut sys = sysinfo::System::new()
                .map_err(|err| Status::internal(format!("reading memory: {err}")))?;
            sys.refresh_memory();
            sys.available_memory() / burrow_common::disk::MIB
        };
        let needed_mib = u64::from(self.config.memory_ceiling_mib(hypervisor, shape.mem_mib));
        if available_mib < needed_mib {
            return Err(Status::resource_exhausted(format!(
                "a {}x{} warm build needs {needed_mib} MiB and the node has {available_mib} MiB \
                 available",
                shape.vcpus, shape.mem_mib
            )));
        }
        // What the caps would evict once this snapshot is in goes first, so
        // the disk it frees counts towards admitting the build.
        if !self
            .enforce_warm_limits(Some((template, hypervisor, shape, estimate)))
            .await
        {
            return Err(Status::failed_precondition(format!(
                "a {}x{} snapshot takes about {} MiB, and the pinned shapes' snapshots leave no \
                 room for it under the --warm-disk-* and --warm-shapes-per-* caps; raise them \
                 to warm it",
                shape.vcpus,
                shape.mem_mib,
                estimate / burrow_common::disk::MIB
            )));
        }
        let _charged = self.admit_disk("", "warm a template", estimate).await?;
        let _slot = self
            .reserve_slot(&format!("warm:{template}"), &hypervisor.to_string(), true)
            .await?;
        let trust = self.warm_trust(template).await;
        let pool = self.ipam().await?.pool();
        crate::warm::build_warm_snapshot(
            &self.config,
            pool,
            template,
            shape,
            &trust,
            &self.cold_boots,
        )
        .await
        .map(Some)
    }

    /// Discards `template`'s snapshot of `shape` under `hypervisor` if it is
    /// there with a file gone or of another size than it was built with, or
    /// built with another agent, and builds it again. Left in place it would
    /// send every create of its shape to a cold boot until the node
    /// restarted, since the attempt that built it is still recorded.
    async fn rebuild_if_broken(
        &self,
        template: &str,
        hypervisor: Hypervisor,
        shape: crate::warm::Shape,
    ) {
        let templates_dir = self.config.builds_dir();
        let Some(dir) = crate::warm::find_broken(&templates_dir, template, hypervisor, shape).await
        else {
            return;
        };
        match crate::warm::discard_broken(&dir).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => {
                tracing::warn!(template, %err, "could not discard a broken warm snapshot");
                return;
            }
        }
        tracing::warn!(
            template,
            vcpus = shape.vcpus,
            mem_mib = shape.mem_mib,
            "discarded a warm snapshot with a file gone, cut short or built with another agent; \
             rebuilding it"
        );
        self.rebuild_warm(template, shape);
    }

    /// Discards the warm snapshot a sandbox was restored from once the
    /// hypervisor refused to restore it or the sandbox's guest never came up,
    /// and builds it again. Left in place, every create of its shape restored
    /// the same broken snapshot and failed.
    async fn discard_failed_warm(
        &self,
        warm: &WarmOrigin,
        restored: &crate::warm::Restored,
        cause: &'static str,
    ) {
        if !may_discard_warm(
            &mut self.warm_discards.lock().unwrap(),
            &warm.dir,
            std::time::Instant::now(),
        ) {
            tracing::warn!(
                template = warm.template,
                vcpus = warm.shape.vcpus,
                mem_mib = warm.shape.mem_mib,
                cause,
                "keeping a failed warm snapshot: one of its shape was discarded within the last \
                 5 minutes"
            );
            return;
        }
        match crate::warm::discard_restored(&warm.dir, restored).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => {
                tracing::warn!(
                    template = warm.template,
                    cause,
                    %err,
                    "could not discard a failed warm snapshot"
                );
                return;
            }
        }
        tracing::warn!(
            template = warm.template,
            vcpus = warm.shape.vcpus,
            mem_mib = warm.shape.mem_mib,
            cause,
            "discarded a failed warm snapshot; rebuilding it"
        );
        self.rebuild_warm(&warm.template, warm.shape);
    }

    /// [`Self::discard_failed_warm`] for a snapshot the hypervisor has refused
    /// to restore [`WARM_RESTORE_FAILURES`] times in a row, on a task of its
    /// own so the create fails without waiting on a warm build.
    fn discard_unrestorable_warm(
        &self,
        snapshot: &crate::warm::Warm,
        template: &str,
        workdir: &Path,
        hypervisor: Hypervisor,
        err: &burrow_vmm::Error,
    ) {
        let Ok(restored) = crate::warm::Restored::of(&workdir.join(hypervisor.layout().state))
        else {
            return;
        };
        if !self
            .warm_restore_failures
            .lock()
            .unwrap()
            .record(restored.clone(), err)
        {
            return;
        }
        let warm = WarmOrigin {
            template: template.to_string(),
            dir: snapshot.dir.clone(),
            shape: snapshot.shape,
        };
        let manager = self.clone();
        tokio::spawn(async move {
            manager
                .discard_failed_warm(&warm, &restored, "the hypervisor could not restore it")
                .await
        });
    }

    /// Starts the count of refused restores over for the snapshot `workdir`
    /// was just restored from.
    fn restored_warm(&self, workdir: &Path, hypervisor: Hypervisor) {
        let mut failures = self.warm_restore_failures.lock().unwrap();
        if failures.0.is_empty() {
            return;
        }
        if let Ok(restored) = crate::warm::Restored::of(&workdir.join(hypervisor.layout().state)) {
            failures.0.remove(&restored);
        }
    }

    fn rebuild_warm(&self, template: &str, shape: crate::warm::Shape) {
        self.forget_warm(&ShapeKey {
            template: template.to_string(),
            vcpus: shape.vcpus,
            mem_mib: shape.mem_mib,
            max_mem_mib: shape.max_mem_mib,
            max_vcpus: shape.max_vcpus,
        });
        let disk_mib = self.config.warm.pinned_disk_mib(shape).unwrap_or(0);
        self.warm_in_background(
            template.to_string(),
            common::ResourcePolicy {
                vcpus: shape.vcpus,
                mem_mib: shape.mem_mib,
                disk_mib,
                max_mem_mib: shape.max_mem_mib,
                max_vcpus: shape.max_vcpus,
                ..Default::default()
            },
        );
    }

    fn rebuild_in_background_if_broken(
        &self,
        template: &str,
        hypervisor: Hypervisor,
        shape: crate::warm::Shape,
    ) {
        let (manager, template) = (self.clone(), template.to_string());
        tokio::spawn(async move {
            manager
                .rebuild_if_broken(&template, hypervisor, shape)
                .await
        });
    }

    fn forget_warm(&self, key: &ShapeKey) {
        if let Some(shapes) = self.warm_shapes.lock().unwrap().get_mut(&key.template) {
            shapes.forget(key);
        }
    }

    /// Records where a shape's warm build is and tells the orchestrator,
    /// unless the attempt was forgotten meanwhile.
    fn advance_warm(&self, key: &ShapeKey, attempt: Attempt) {
        let advanced = self
            .warm_shapes
            .lock()
            .unwrap()
            .get_mut(&key.template)
            .is_some_and(|shapes| shapes.advance(key, attempt));
        if advanced {
            self.announce_now();
        }
    }

    /// Evicts the least recently used warm snapshots past the node's caps,
    /// counting `incoming`, a snapshot about to be built, as the newest.
    /// Returns false, evicting nothing, when the caps would evict `incoming`
    /// itself: the snapshots they keep leave it no room.
    async fn enforce_warm_limits(
        &self,
        incoming: Option<(&str, Hypervisor, crate::warm::Shape, u64)>,
    ) -> bool {
        let mut entries = crate::warm::list_all(&self.config.builds_dir()).await;
        let incoming_index = if let Some((template, hypervisor, shape, bytes)) = incoming {
            // Rebuilding an existing snapshot replaces it in place rather than
            // adding a second one beside it.
            entries.retain(|(existing_template, warm)| {
                !(existing_template == template
                    && warm.hypervisor == hypervisor
                    && warm.shape.is_machine(shape))
            });
            let index = entries.len();
            entries.push((
                template.to_string(),
                crate::warm::Warm {
                    dir: PathBuf::new(),
                    hypervisor,
                    shape,
                    cpu: String::new(),
                    bytes,
                    used_at: i64::MAX,
                },
            ));
            Some(index)
        } else {
            None
        };
        let wanted = self.warm_wanted.lock().unwrap().clone();
        let evictions = self.config.warm.evictions(&entries, wanted.as_ref());
        if incoming_index.is_some_and(|incoming| evictions.contains(&incoming)) {
            return false;
        }
        for index in evictions {
            let (template, warm) = &entries[index];
            let _no_builds = crate::warm::hold_builds().await;
            if let Err(err) = remove_shredded(&warm.dir).await {
                tracing::warn!(template, %err, "could not evict a warm snapshot");
                continue;
            }
            self.forget_warm(&ShapeKey {
                template: template.clone(),
                vcpus: warm.shape.vcpus,
                mem_mib: warm.shape.mem_mib,
                max_mem_mib: warm.shape.max_mem_mib,
                max_vcpus: warm.shape.max_vcpus,
            });
            tracing::info!(
                template,
                vcpus = warm.shape.vcpus,
                mem_mib = warm.shape.mem_mib,
                bytes = warm.bytes,
                used_at = warm.used_at,
                "evicted a warm snapshot"
            );
        }
        true
    }

    /// At startup: discards warm snapshots this build cannot restore, warms
    /// the pinned shapes of every template, and applies the caps, which may
    /// have changed. Waits for the node to know the CPU its guests are
    /// shown, before which every snapshot taken under a baseline would look
    /// stale.
    pub async fn sweep_warm(&self) {
        crate::cpuid::wait_settled().await;
        let templates_dir = self.config.builds_dir();
        for build in crate::template::bootable(&self.config.data_dir).await {
            let Ok(template) = crate::template::key_of(&build.digest) else {
                continue;
            };
            let environment = self.image_environment(&template).await;
            let is_warmable = environment
                .machine()
                .is_ok_and(|(hypervisor, _)| hypervisor.capabilities().is_warm_pool_supported);
            if !is_warmable {
                continue;
            }
            for path in crate::warm::stale(&templates_dir, &template).await {
                let removed = match tokio::fs::metadata(&path).await {
                    Ok(meta) if meta.is_dir() => tokio::fs::remove_dir_all(&path).await,
                    _ => tokio::fs::remove_file(&path).await,
                };
                if let Err(err) = removed {
                    tracing::warn!(build = template, %err, "could not discard a stale warm snapshot");
                }
            }
        }
        self.enforce_warm_limits(None).await;
    }

    /// Records which builds the orchestrator wants warm, and warms the
    /// pinned shapes of each one held here that it did not want before.
    /// The pinned shapes of a build no longer wanted are evicted like any
    /// other.
    pub fn set_warm_wanted(&self, digests: &[String]) {
        let wanted: std::collections::HashSet<String> = digests
            .iter()
            .filter_map(|digest| crate::template::key_of(digest).ok())
            .collect();
        let added: Vec<String> = {
            let mut held = self.warm_wanted.lock().unwrap();
            let before = held.replace(wanted.clone()).unwrap_or_default();
            wanted.difference(&before).cloned().collect()
        };
        if added.is_empty() {
            return;
        }
        let manager = self.clone();
        tokio::spawn(async move {
            for key in added {
                if crate::template::read_manifest(&manager.config.data_dir, &key)
                    .await
                    .is_some()
                {
                    manager.warm_template(&key);
                }
            }
            manager.enforce_warm_limits(None).await;
        });
    }

    /// Every warm snapshot here, as the node reports them, and the builds
    /// queued, running or failed.
    pub async fn warm_shapes(&self) -> Vec<common::WarmShape> {
        let mut shapes: Vec<common::WarmShape> = crate::warm::list_all(&self.config.builds_dir())
            .await
            .iter()
            .map(|(template, warm)| warm.to_proto(template, &self.config.warm))
            .collect();
        let attempts = self.warm_shapes.lock().unwrap();
        for (key, attempt) in attempts.values().flat_map(|shapes| &shapes.attempted) {
            let Some((state, error)) = attempt.state() else {
                continue;
            };
            shapes.push(common::WarmShape {
                build_digest: crate::template::digest_of(&key.template),
                resources: Some(common::ResourcePolicy {
                    vcpus: key.vcpus,
                    mem_mib: key.mem_mib,
                    max_mem_mib: key.max_mem_mib,
                    max_vcpus: key.max_vcpus,
                    ..Default::default()
                }),
                is_pinned: self.config.warm.is_pinned(key.shape()),
                state: state.into(),
                error: error.to_string(),
                ..Default::default()
            });
        }
        shapes
    }

    /// Retires build layers and the blobs nothing refers to any more.
    ///
    /// Run from the reaper because it is the only thing on this node that runs
    /// regularly and holds no lock anyone waits on.
    ///
    /// The index is pruned first, so the blob sweep is told what the surviving
    /// entries still refer to. Both use the same age, because they are two
    /// halves of one retention: an entry that has just been dropped leaves a
    /// blob that is now unreferenced, and it goes on the same pass.
    async fn collect_artifacts(&self) {
        let age = self.config.artifact_retention;
        if age.is_zero() {
            return;
        }
        let data_dir = &self.config.data_dir;
        let entries = crate::template::layers::prune(data_dir, age).await;
        let (blobs, freed) = crate::blobs::BlobStore::new(data_dir)
            .collect_garbage(&Default::default(), age)
            .await;
        if entries > 0 || blobs > 0 {
            tracing::info!(
                layer_entries = entries,
                blobs,
                freed_bytes = freed,
                "collected unreferenced template artifacts"
            );
        }
    }

    /// Stops a sandbox whose guest never answered, on its disk, with the
    /// reason in its record.
    ///
    /// A warm create returns once the VM is restored, so a handshake that ends
    /// in failure has no create left to fail. The sandbox stays, stopped, so
    /// its caller sees why and can boot or delete it as any other: one that
    /// vanished instead could no longer be deleted by a caller who still held
    /// it.
    ///
    /// Idempotent, and correct from either side of registration: the handshake
    /// task calls it when it gives up, and the paths that register a sandbox
    /// call it once the sandbox is theirs, so the window between a create's
    /// provisioning and its registration is not one a failure can fall
    /// through.
    async fn stop_unconfirmed(&self, id: &str) {
        // Re-read rather than trusted from when the failure was recorded: a
        // resume handshakes for itself and clears it, and a sandbox that has
        // since come up must not be stopped over a VM that is gone.
        let Some(sandbox) = self.sandboxes.lock().await.get(id).cloned() else {
            return;
        };
        let Handshake::Failed(err) = sandbox.handshake.borrow().clone() else {
            return;
        };
        if sandbox.is_suspended() {
            return;
        }
        // One stopped already, by a cold boot in its place that failed too,
        // still has its reason recorded here.
        if sandbox.is_running() {
            tracing::error!(
                sandbox = id,
                "the guest agent never came up; stopping the sandbox on its disk"
            );
            if let Err(err) = sandbox.shutdown().await {
                tracing::warn!(
                    sandbox = id,
                    err = err.message(),
                    "could not stop a sandbox with no agent"
                );
            }
        }
        sandbox.base_record.lock().unwrap().state_reason = format!(
            "its guest agent never came up after it was created, so it was stopped on its disk; \
             `burrow boot` starts it again: {err}"
        );
        self.resync_public(&sandbox).await;
        self.volumes.release_all(id);
        self.persist(&sandbox).await;
        self.close_session(&sandbox, ENDED_FAILED).await;
        self.announce_now();
    }

    /// Boots a warm-created sandbox cold in place once the guest restored
    /// from its snapshot has failed to come up with `err`, keeping its id,
    /// address, volumes and resources, so the create still ends in a working
    /// sandbox. The snapshot is discarded and rebuilt.
    async fn boot_cold_after_warm(
        &self,
        sandbox: &Arc<RunningSandbox>,
        warm: &WarmOrigin,
        err: &anyhow::Error,
    ) -> ColdFallback {
        let id = sandbox.id();
        let is_held = self
            .sandboxes
            .lock()
            .await
            .get(id)
            .is_some_and(|held| Arc::ptr_eq(held, sandbox));
        if !is_held
            || crate::macnode::is_macos(sandbox.guest_os())
            || *sandbox.handshake.borrow() != Handshake::Pending
        {
            return ColdFallback::NotTried;
        }
        let reason = match &mut *sandbox.vm.lock().await {
            Some(vm) => no_agent_reason(vm, NoAgent::Stalled(error_chain(&**err))).await,
            None => return ColdFallback::NotTried,
        };
        tracing::warn!(
            sandbox = id,
            reason,
            "the guest restored from a warm snapshot never came up; booting the sandbox cold"
        );
        if let Ok(restored) =
            crate::warm::Restored::of(&sandbox.workdir.join(sandbox.layout().state))
        {
            self.discard_failed_warm(warm, &restored, "its restored guest never came up")
                .await;
        }
        let booted = async {
            sandbox.shutdown().await?;
            self.close_session(sandbox, ENDED_FAILED).await;
            self.volumes.release_all(id);
            self.restage_cold(sandbox).await?;
            self.start_now(id, BootKernel::Kept).await
        }
        .await;
        if let Err(cold) = booted {
            tracing::error!(
                sandbox = id,
                err = cold.message(),
                "the sandbox did not boot cold either"
            );
            return ColdFallback::Failed(format!(
                "{}; booted cold instead, it failed too: {}",
                error_chain(&**err),
                cold.message()
            ));
        }
        // Deleted while it booted: the delete took the sandbox out of the
        // registry before this VM existed, so it is this task's to stop.
        if !self
            .sandboxes
            .lock()
            .await
            .get(id)
            .is_some_and(|held| Arc::ptr_eq(held, sandbox))
        {
            let _ = sandbox.shutdown().await;
            return ColdFallback::Booted;
        }
        self.emit(sandbox, EVENT_AGENT_READY, "").await;
        tracing::info!(sandbox = id, "booted cold after its warm restore failed");
        ColdFallback::Booted
    }

    /// Readies a warm-created sandbox's directory for a cold boot: a fresh
    /// root disk from its template in place of the snapshot's, and a fresh
    /// TPM in place of the snapshot's, as a cold create gets.
    async fn restage_cold(&self, sandbox: &RunningSandbox) -> Result<(), Status> {
        let io = |err: std::io::Error| Status::internal(format!("making a fresh root disk: {err}"));
        let disk = sandbox.workdir.join(crate::rootdisk::ROOT_DISK);
        match tokio::fs::remove_file(&disk).await {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(io(err)),
            _ => {}
        }
        let disk_mib = sandbox
            .record()
            .policy
            .and_then(|policy| policy.resources)
            .unwrap_or_default()
            .disk_mib;
        self.spares
            .take(
                &self.config.builds_dir(),
                sandbox.build(),
                &disk,
                disk_wanted(sandbox.id(), sandbox.guest_os(), disk_mib),
            )
            .await?;
        let _ = tokio::fs::remove_file(sandbox.workdir.join(crate::warm::PREFETCH_PLAN)).await;
        let _ = tokio::fs::remove_dir_all(self.config.tpm_dir(sandbox.id())).await;
        Ok(())
    }

    /// Keeps every running guest's clock on the node's, which a handshake sets
    /// but nothing else would: a guest drifts when the host or the VM under it
    /// sleeps, or its paravirtual clock does not catch up. Synced every
    /// [`CLOCK_SYNC_INTERVAL`], and as soon as the node's own wall clock jumps
    /// against its monotonic one, which is what the node's host waking from
    /// sleep or having its clock stepped looks like.
    pub async fn keep_clocks(&self) {
        let mut ticker = tokio::time::interval(CLOCK_CHECK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last = None;
        loop {
            ticker.tick().await;
            let now = (std::time::Instant::now(), std::time::SystemTime::now());
            if last.is_some_and(|last| !clocks_due(last, now)) {
                continue;
            }
            let running: Vec<_> = self
                .sandboxes
                .lock()
                .await
                .values()
                .filter(|sandbox| sandbox.is_running())
                .cloned()
                .collect();
            futures::future::join_all(running.iter().map(|sandbox| async move {
                if let Err(err) = sandbox.sync_clock().await {
                    tracing::debug!(sandbox = sandbox.id(), %err, "guest clock not synced");
                }
            }))
            .await;
            last = Some(now);
        }
    }

    /// Applies `idle_suspend_secs` and `max_lifetime_secs`, returning what it
    /// did.
    ///
    /// Suspension is reversible and lifetime expiry is not, so they are
    /// deliberately different actions: an idle sandbox is parked, an expired
    /// one is destroyed.
    pub async fn reap(&self) -> Vec<(String, &'static str)> {
        self.suspend_if_unconfirmed().await;
        // The reaper's tick is also what keeps the usage figures on a read
        // fresh: nothing else runs regularly with every sandbox in hand.
        self.sample_usage().await;
        let (committed_cpu_millis, sleeping_cpu_millis) = self.cpu_ledger().await;
        self.metrics
            .publish_cpu_ledger(committed_cpu_millis, sleeping_cpu_millis);
        let candidates: Vec<_> = self.sandboxes.lock().await.values().cloned().collect();
        self.metrics.publish(
            candidates
                .iter()
                .map(|sandbox| {
                    let record = sandbox.record();
                    crate::metrics::Reading {
                        mem_mib: match sandbox.is_running() {
                            true => sandbox.mem_mib().into(),
                            false => 0,
                        },
                        mem_resident_mib: sandbox.resident_bytes() >> 20,
                        vcpus: sandbox.vcpus(),
                        cpu_percent: 0.0,
                        sandbox_id: record.id,
                        template: record.template,
                        tags: record.tags,
                        cpu_usage_usec: record.cpu_usage_usec,
                        rx_bytes: record.rx_bytes,
                        tx_bytes: record.tx_bytes,
                        egress_throttled: record.egress_throttled,
                        ingress_throttled: record.ingress_throttled,
                        disk_throttled: record.disk_throttled,
                    }
                })
                .collect(),
        );

        self.sweep_expired_rules().await;

        let mut acted = Vec::new();
        // Snapshots outlive the sandboxes they were taken from, so they are
        // swept here rather than as part of any one sandbox's retention: the
        // source may well be gone.
        for id in self.snapshots.sweep_expired().await {
            acted.push((id, "snapshot-expired"));
        }
        self.snapshots.collect_orphans().await;
        self.collect_artifacts().await;
        for sandbox in candidates {
            let lifetime = sandbox.lifetime();
            let id = sandbox.id().to_string();
            if self.retire_lost_vmm(&sandbox).await {
                acted.push((id, "vmm-exited"));
                continue;
            }
            tracing::debug!(
                sandbox = id,
                idle_secs = sandbox.idle_secs(),
                age_secs = sandbox.age_secs(),
                idle_suspend_secs = lifetime.idle_suspend_secs,
                max_lifetime_secs = lifetime.max_lifetime_secs,
                suspended_secs = sandbox.suspended_secs(),
                suspended_ttl_secs = lifetime.suspended_ttl_secs,
                "reap check"
            );

            // Checked before the lifetime cap only in the sense that both
            // destroy: whichever comes due first wins, and neither is
            // reversible.
            if lifetime.suspended_ttl_secs > 0
                && !sandbox.is_running()
                && sandbox.suspended_secs() >= lifetime.suspended_ttl_secs as i64
            {
                match self.delete(&id).await {
                    Ok(()) => {
                        tracing::info!(
                            sandbox = id,
                            suspended_ttl_secs = lifetime.suspended_ttl_secs,
                            "sandbox was suspended past its retention and was destroyed"
                        );
                        acted.push((id, "retention-expired"));
                    }
                    Err(err) => {
                        tracing::warn!(sandbox = id, %err, "could not destroy a retired sandbox")
                    }
                }
                continue;
            }

            if lifetime.max_lifetime_secs > 0
                && sandbox.age_secs() >= lifetime.max_lifetime_secs as i64
            {
                match self.delete(&id).await {
                    Ok(()) => {
                        tracing::info!(
                            sandbox = id,
                            max_lifetime_secs = lifetime.max_lifetime_secs,
                            "sandbox reached its maximum lifetime and was destroyed"
                        );
                        acted.push((id, "expired"));
                    }
                    Err(err) => {
                        tracing::warn!(sandbox = id, %err, "could not destroy an expired sandbox")
                    }
                }
                continue;
            }

            // A suspended sandbox is already idle; only a running one has
            // anything to reclaim, and one with a shared connection open is
            // in use however long ago it was last asked for anything.
            if lifetime.idle_suspend_secs > 0
                && sandbox.is_running()
                && sandbox.idle_secs() >= lifetime.idle_suspend_secs as i64
                && self.shares.open_connections(&id).await == 0
            {
                match self.pause(&id).await {
                    Ok(_) => {
                        tracing::info!(
                            sandbox = id,
                            idle_secs = sandbox.idle_secs(),
                            "sandbox idle past its policy and was suspended"
                        );
                        acted.push((id, "idle-suspended"));
                    }
                    Err(err) => {
                        tracing::warn!(sandbox = id, %err, "could not suspend an idle sandbox")
                    }
                }
            }
        }
        acted
    }

    /// This node's complete inventory, with each sandbox's generation, for
    /// the orchestrator to compare against the store.
    ///
    /// Sent whole rather than as a delta: a delta needs the two sides to agree
    /// on where they started, and a full list makes a missed heartbeat
    /// self-correcting.
    pub async fn state_reports(&self) -> Vec<burrow_proto::node::v1::SandboxStateReport> {
        self.fence_if_lapsed().await;
        let report =
            |record: common::Sandbox, generation| burrow_proto::node::v1::SandboxStateReport {
                sandbox_id: record.id,
                state: record.state,
                cpu_usage_usec: record.cpu_usage_usec,
                rx_bytes: record.rx_bytes,
                tx_bytes: record.tx_bytes,
                egress_throttled: record.egress_throttled,
                ingress_throttled: record.ingress_throttled,
                disk_throttled: record.disk_throttled,
                is_agent_unconfirmed: record.is_agent_unconfirmed,
                is_durable: record.is_durable,
                state_reason: record.state_reason,
                checkpoint_at_unix_ms: record.checkpoint_at_unix_ms,
                checkpoint_kind: record.checkpoint_kind,
                activation: record.activation,
                display: record.display,
                is_memory_discarded: record.is_memory_discarded,
                memory_discarded_reason: record.memory_discarded_reason,
                generation,
                is_in_flight: false,
            };
        let mut reports: Vec<_> = self
            .sandboxes
            .lock()
            .await
            .values()
            .filter(|sandbox| {
                !sandbox
                    .id()
                    .starts_with(crate::template::BUILD_SANDBOX_PREFIX)
            })
            .map(|sandbox| report(sandbox.record(), sandbox.generation()))
            .collect();
        reports.extend(
            self.held
                .lock()
                .unwrap()
                .values()
                .map(|held| report(held.record.clone(), held.generation)),
        );
        let listed: std::collections::HashSet<String> =
            reports.iter().map(|r| r.sandbox_id.clone()).collect();
        for (id, generation) in self.creating.lock().await.iter() {
            if !listed.contains(id) {
                reports.push(burrow_proto::node::v1::SandboxStateReport {
                    sandbox_id: id.clone(),
                    state: common::SandboxState::Creating as i32,
                    generation: *generation,
                    is_in_flight: true,
                    ..Default::default()
                });
            }
        }
        reports
    }

    /// Host CPU promised across every sandbox this node holds, in thousandths
    /// of a CPU.
    ///
    /// With `--cpu-suspend-release` off (the default), a suspended sandbox
    /// keeps its charge: it holds its address, disks and snapshot and can be
    /// resumed at any moment, so counting only running ones would let a node
    /// accept work it cannot honour when they all come back. A sandbox still
    /// being created counts too, or a heartbeat sampled mid-create would hand
    /// the orchestrator back the capacity it reserved for it.
    ///
    /// With the flag on, only creating and running sandboxes count. A resume
    /// or boot re-admits the charge before the VM starts; if the node is full
    /// it fails with RESOURCE_EXHAUSTED and the sandbox stays asleep.
    pub async fn committed_cpu_millis(&self) -> u64 {
        self.cpu_ledger().await.0
    }

    /// The node's CPU ledger as `(committed, sleeping)`, in thousandths of a
    /// CPU. Both figures are read under one lock, so a heartbeat cannot sample
    /// between a state transition and see a sandbox in neither.
    ///
    /// Standbys are left out: a create that needs their CPU tears them down,
    /// so placement must not refuse it for them.
    pub async fn cpu_ledger(&self) -> (u64, u64) {
        let (registered, sleeping) = self
            .registered_cpu_millis(self.config.cpu_suspend_release)
            .await;
        (registered + *self.cpu_admitted.lock().unwrap(), sleeping)
    }

    /// The registered sandboxes' CPU charge and sleeping charge, in
    /// thousandths. `registered` leaves sleeping sandboxes out when
    /// `--cpu-suspend-release` is on; `sleeping` always counts them.
    async fn registered_cpu_millis(&self, is_suspend_released: bool) -> (u64, u64) {
        let sandboxes = self.sandboxes.lock().await;
        let mut committed = 0;
        let mut sleeping = 0;
        for sandbox in sandboxes.values() {
            let charge = sandbox.cpu_charge_millis();
            if sandbox.is_cpu_committed() {
                committed += charge;
            } else {
                sleeping += charge;
            }
        }
        let registered = match is_suspend_released {
            true => committed,
            false => committed + sleeping,
        };
        (registered, sleeping)
    }

    /// Admits a new sandbox of `resources` to the node's CPU, held until the
    /// returned charge is dropped, once the sandbox is registered.
    async fn admit_new_cpu(
        &self,
        resources: &common::ResourcePolicy,
    ) -> Result<CpuAdmitted, Status> {
        if available_memory_mib() < crate::standby::MEMORY_FLOOR_MIB {
            self.make_room().await;
        }
        match self.hold_cpu(charge_of(resources)).await {
            Err(_) if self.make_room().await => self.hold_cpu(charge_of(resources)).await,
            held => held,
        }
    }

    /// Tears down every standby, for a create, fork or restore that has no
    /// room beside them. Returns whether there were any.
    async fn make_room(&self) -> bool {
        let standbys = self.standbys.drain();
        let had = !standbys.is_empty();
        for standby in standbys {
            self.discard_standby(standby).await;
        }
        had
    }

    /// Whether this node keeps standbys: not one that takes a lessee's
    /// sandboxes, where a standby would hold memory, CPU and a slot of the
    /// lessee's for nobody, nor one draining.
    fn is_standby_allowed(&self) -> bool {
        !self.config.is_lease_required
            && !self.has_lessee.load(std::sync::atomic::Ordering::Relaxed)
            && !self.is_draining()
    }

    /// Notes that a lessee's sandbox is placed here, which ends standbys on
    /// the node for as long as it runs.
    pub async fn forgo_standbys(&self) {
        self.has_lessee
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.make_room().await;
    }

    /// Admits `charge` more CPU to the node, held until the returned charge
    /// is dropped. The ledger it checks is the one placement sees, plus the
    /// standbys: with `--cpu-suspend-release` on, sleeping sandboxes do not
    /// count.
    async fn hold_cpu(&self, charge: u64) -> Result<CpuAdmitted, Status> {
        self.hold_cpu_in(&self.cpu_admitted, charge).await
    }

    /// [`Self::hold_cpu`] for a standby, whose charge placement is not told
    /// of.
    async fn hold_standby_cpu(&self, charge: u64) -> Result<CpuAdmitted, Status> {
        self.hold_cpu_in(&self.cpu_standbys, charge).await
    }

    async fn hold_cpu_in(
        &self,
        ledger: &Arc<std::sync::Mutex<u64>>,
        charge: u64,
    ) -> Result<CpuAdmitted, Status> {
        let _admitting = self.cpu_admission.lock().await;
        let (registered, _) = self
            .registered_cpu_millis(self.config.cpu_suspend_release)
            .await;
        let standbys = *self.cpu_standbys.lock().unwrap();
        let admitted = *self.cpu_admitted.lock().unwrap();
        cpu_fit(
            node_cpus(),
            self.config.cpu_overcommit,
            registered + admitted + standbys,
            charge,
        )?;
        *ledger.lock().unwrap() += charge;
        Ok(CpuAdmitted {
            admitted: Arc::clone(ledger),
            millis: charge,
        })
    }

    /// What this node has provisioned: every sandbox's disks and every
    /// volume, at their sizes, and the disk its warm snapshots take.
    async fn provisioned(&self) -> crate::diskcap::Provisioned {
        let disks = self
            .sandboxes
            .lock()
            .await
            .values()
            .flat_map(|sandbox| sandbox.disk_files())
            .collect();
        let volume_bytes = self
            .volumes
            .list()
            .await
            .iter()
            .map(|volume| volume.size_mib.saturating_mul(burrow_common::disk::MIB))
            .sum();
        let warm_bytes = crate::warm::list_all(&self.config.builds_dir())
            .await
            .iter()
            .map(|(_, warm)| warm.bytes)
            .sum();
        crate::diskcap::Provisioned {
            disks,
            volume_bytes,
            warm_bytes,
        }
    }

    /// This node's disk as admission sees it, logging loudly while free disk
    /// is under the reserve with sandboxes here. `None` when the data
    /// directory cannot be measured.
    pub async fn disk_status(&self) -> Option<(burrow_common::disk::DiskCapacity, bool)> {
        let capacity = self
            .disk_admissions
            .capacity(
                &self.config.disk_dir(),
                self.config.disk,
                self.provisioned().await,
            )
            .await?;
        let running = self
            .sandboxes
            .lock()
            .await
            .values()
            .filter(|sandbox| sandbox.is_running())
            .count();
        let is_low = self.disk_admissions.watch(&capacity, running);
        Some((capacity, is_low))
    }

    /// Admits `request_bytes` more disk for `what`, or refuses with
    /// `ResourceExhausted` naming `node` and the shortfall. Held until the
    /// sandbox is registered, and counted with the rest from then on.
    async fn admit_disk(
        &self,
        node: &str,
        what: &str,
        request_bytes: u64,
    ) -> Result<crate::diskcap::Admitted, Status> {
        let node = if node.is_empty() { "this node" } else { node };
        self.disk_admissions
            .admit(
                node,
                what,
                request_bytes,
                &self.config.disk_dir(),
                self.config.disk,
                self.provisioned().await,
            )
            .await
    }

    /// Refuses a call that would change a sandbox while its root disk is
    /// being replaced: the recreate holds both the old and the new instance,
    /// and puts one of them back in place when it ends.
    #[allow(clippy::result_large_err)]
    fn require_settled(&self, id: &str) -> Result<(), Status> {
        match self.recreating.lock().unwrap().contains(id) {
            true => Err(Status::aborted(format!(
                "sandbox {id} is being recreated; try again once that finishes"
            ))),
            false => Ok(()),
        }
    }

    pub async fn get(&self, id: &str) -> Result<Arc<RunningSandbox>, Status> {
        if let Some(sandbox) = self.sandboxes.lock().await.get(id) {
            return Ok(Arc::clone(sandbox));
        }
        match self.held.lock().unwrap().get(id) {
            Some(held) => Err(Status::failed_precondition(format!(
                "sandbox {id} is out of service on this node: {}",
                held.record.state_reason
            ))),
            None => Err(Status::not_found(format!("no sandbox {id} on this node"))),
        }
    }

    /// A sandbox's record, one recovery left out of service included.
    pub async fn record_of(&self, id: &str) -> Result<common::Sandbox, Status> {
        if let Some(held) = self.held.lock().unwrap().get(id) {
            return Ok(held.record.clone());
        }
        Ok(self.get(id).await?.record())
    }

    #[cfg(test)]
    pub async fn list(&self) -> Vec<common::Sandbox> {
        let mut out: Vec<_> = self
            .sandboxes
            .lock()
            .await
            .values()
            .map(|s| s.record())
            .collect();
        out.extend(
            self.held
                .lock()
                .unwrap()
                .values()
                .map(|held| held.record.clone()),
        );
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Creates a sandbox, on a task of its own: a caller that gives up does
    /// not stop it half way, holding a lease, a tap and a VMM nothing will
    /// release. The sandbox it makes is registered and reported like any
    /// other, which is how an orchestrator that stopped waiting finds it.
    // Identity, shape and policy all arrive together, which is more than seven
    // things; grouping them into a struct would only move the list.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        id: String,
        build: String,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
        template: String,
        lessee: String,
    ) -> Result<common::Sandbox, Status> {
        self.detached(move |manager| async move {
            manager
                .create_now(
                    id, build, policy, tags, node_id, name, request_id, template, lessee,
                )
                .await
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all, fields(sandbox = %id, template = %template_ref, from_warm))]
    async fn create_now(
        &self,
        id: String,
        template: String,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
        template_ref: String,
        lessee: String,
    ) -> Result<common::Sandbox, Status> {
        // A sandbox provisioned ahead of demand needs none of the work below:
        // its VM is already restored, its agent already handshaken, its
        // address already applied. What is left is stamping it with this
        // caller's policy.

        let mut policy = policy;
        let resources = policy.resources.clone().unwrap_or_default();
        let machine = self.image_environment(&template).await.machine();
        policy.bandwidth = Some(self.config.bandwidth.resolve(policy.bandwidth.as_ref())?);
        if let Ok((hypervisor, _)) = machine {
            policy.disk_io = self
                .config
                .disk_io
                .resolve(policy.disk_io.as_ref(), hypervisor)?;
        }
        if let Ok((Hypervisor::Vz, _)) = machine
            && has_host_limits(&resources)
        {
            return Err(Status::failed_precondition(
                "a Mac node has no cgroup to hold cpus, reserved_cpus, cpu_shares, cpuset_cpus or \
                 blkio_weight; leave them unset for a macOS sandbox",
            ));
        }
        // A create of a shape with no warm snapshot is exactly the signal that
        // one is worth building, so the next create of it restores. Not for a
        // backend whose restore loses to its boot.
        // Warm snapshots are taken without nested virtualization, which a
        // restore cannot add, so a nested sandbox always boots.
        let is_warmable = !resources.is_nested_virt_enabled
            && machine
                .is_ok_and(|(hypervisor, _)| hypervisor.capabilities().is_warm_pool_supported);
        if is_warmable {
            self.warm_for_demand(&ShapeKey::of(&template, &resources));
        }
        let record = self
            .create_seeded(
                id,
                template,
                policy,
                tags,
                node_id,
                None,
                name,
                request_id,
                template_ref,
                &lessee,
            )
            .await?;
        self.warn_if_root_untrusted(&record);
        Ok(record)
    }

    /// Warns when an inspected macOS guest's Security framework does not
    /// trust the inspection root: curl and OpenSSL tools there verify the
    /// proxy, while URLSession, Safari, Swift and Go reject it.
    fn warn_if_root_untrusted(&self, record: &common::Sandbox) {
        let is_macos = burrow_vmm::GuestOs::from_record(&record.guest_os)
            .is_some_and(crate::macnode::is_macos);
        if !is_macos || record.inspection_root_fingerprint.is_empty() {
            return;
        }
        let manager = self.clone();
        let (id, template) = (record.id.clone(), record.template.clone());
        tokio::spawn(async move {
            let Ok(sandbox) = manager.get(&id).await else {
                return;
            };
            if let Ok(false) = sandbox.agent_has(FEATURE_ROOT_TRUSTED).await {
                tracing::warn!(
                    sandbox = id,
                    template,
                    "this macOS guest's admin trust settings do not trust the TLS inspection \
                     root, so apps on Apple's TLS stack reject inspected connections; writing \
                     it onto the disk before boot failed (logged above)"
                );
            }
        });
    }

    /// Creates a sandbox whose root disk starts from an existing disk rather
    /// than its template's image.
    ///
    /// Only the template builder uses this: a build's disk after a step *is*
    /// the layer, so seeding it is how a rebuild resumes from a cached step
    /// instead of replaying the ones before it.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_seeded(
        &self,
        id: String,
        template: String,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        seed: Option<Seed<'_>>,
        name: String,
        request_id: String,
        template_ref: String,
        lessee: &str,
    ) -> Result<common::Sandbox, Status> {
        let began = std::time::Instant::now();
        let mut phases = burrow_vmm::Phases::start();
        // Claimed before provisioning, not merely checked: provisioning takes
        // seconds, so two creates of the same id (an orchestrator retry, say)
        // would otherwise both get past the check and then share one lease,
        // tap and workdir, with the second's `prepare_workdir` deleting the
        // first's rootfs out from under a running guest.
        {
            let sandboxes = self.sandboxes.lock().await;
            let mut creating = self.creating.lock().await;
            if sandboxes.contains_key(&id) || creating.contains_key(&id) {
                return Err(Status::already_exists(format!("sandbox {id} exists")));
            }
            creating.insert(id.clone(), FIRST_GENERATION);
        }
        // Held until the sandbox is registered, so a delete of its build
        // either refuses or happens before this create looks for it.
        let _build = match template.is_empty() {
            true => None,
            false => match self.use_build(&template).await {
                Ok(held) => Some(held),
                Err(err) => {
                    self.creating.lock().await.remove(&id);
                    return Err(err);
                }
            },
        };
        // Held until the sandbox is registered running, so a create racing
        // this one sees it either starting or running.
        let class = match self.seeded_environment(&template, seed).await.machine() {
            Ok((hypervisor, _)) => hypervisor.to_string(),
            Err(_) => String::new(),
        };
        let slot = self.hold_slot(&id, &class).await;
        let _slot = match slot {
            Ok(slot) => slot,
            Err(err) => {
                self.creating.lock().await.remove(&id);
                return Err(err);
            }
        };

        phases.mark("claim");
        let provisioned = self
            .provision_with(
                id.clone(),
                template,
                policy,
                seed,
                node_id,
                lessee,
                &mut phases,
            )
            .await;
        let (sandbox, disk, from_warm) = match provisioned {
            Ok(provisioned) => provisioned,
            Err(err) => {
                self.creating.lock().await.remove(&id);
                return Err(err);
            }
        };

        // Stamped before the record is taken, or the caller and the store are
        // handed a sandbox with none of the tags they asked for.
        {
            let mut stamped = sandbox.base_record.lock().unwrap();
            stamped.tags = tags;
            stamped.name = name;
            stamped.create_request_id = request_id;
            if !template_ref.is_empty() {
                stamped.template = template_ref;
            }
        }
        // Only now that the sandbox exists does its policy exist to render, so
        // its rules land here, before anything can reach it. The window a
        // recycled address block inheriting the previous holder's rules would
        // open is closed at the source instead, by [`Self::delete`] returning
        // the lease only after the render that stopped naming it.
        phases.mark("stamp");
        let registered = self.register_or_discard(&sandbox, disk).await;
        self.creating.lock().await.remove(&id);
        registered?;
        phases.mark("register");
        // A create is a VM starting, whether it cold-booted or restored a warm
        // template snapshot: either way the guest begins at the image's state
        // rather than at one this sandbox left behind.
        self.emit_behind(&sandbox, EVENT_CREATED, "");
        self.open_session_behind(&sandbox, STARTED_BOOT, None);
        let record = sandbox.record();
        self.persist(&sandbox).await;
        phases.mark("persist");
        // The other half of the stop: a warm create's handshake may have
        // given up while this was still registering, when there was nothing in
        // the registry to stop. A no-op in every other case.
        self.stop_unconfirmed(&id).await;
        phases.mark("unconfirmed");
        tracing::info!(
            sandbox = id,
            warm = from_warm,
            total_ms = began.elapsed().as_millis() as u64,
            %phases,
            "create timing"
        );
        Ok(record)
    }

    /// Refuses mounts of volumes this node can neither attach nor fetch: one
    /// it holds, or a read-only mount of one kept in the object store.
    #[allow(clippy::result_large_err)]
    fn require_volumes(&self, mounts: &[common::VolumeMount]) -> Result<(), Status> {
        for (_, mount) in crate::volume::block_mounts(mounts) {
            let is_reachable = self.volumes.is_local(&mount.volume)
                || (mount.is_read_only && self.volumes.is_durable());
            if !is_reachable {
                return Err(Status::not_found(format!(
                    "no volume {} on this node",
                    mount.volume
                )));
            }
        }
        Ok(())
    }

    /// The image each block mount attaches: the volume itself where this node
    /// holds it, or a read-only copy of a durable volume another node holds,
    /// whose generation is stamped on the mount. `is_pinned` keeps the
    /// generation a mount already names, for a sandbox taken up elsewhere
    /// whose guest read that one; otherwise the latest upload is fetched.
    /// Called once the claims are held, so no reader letting go here removes
    /// a copy in between.
    async fn volume_sources(
        &self,
        mounts: &mut [common::VolumeMount],
        is_pinned: bool,
    ) -> Result<Vec<PathBuf>, Status> {
        let mut sources = Vec::new();
        for mount in mounts.iter_mut().filter(|mount| !mount.is_tmpfs) {
            if self.volumes.is_local(&mount.volume) {
                mount.generation = 0;
                sources.push(self.volumes.image(&mount.volume));
                continue;
            }
            let pinned = (is_pinned && mount.generation != 0).then_some(mount.generation);
            let (copy, generation) = self.volumes.reader_copy(&mount.volume, pinned).await?;
            mount.generation = generation;
            sources.push(copy);
        }
        Ok(sources)
    }

    /// Takes one sandbox's volume claims and readies the images under them,
    /// all before anything attaches one; see [`crate::volume::VolumeStore::prepare`].
    async fn claim_volumes(
        &self,
        id: &str,
        volumes: &[common::VolumeMount],
        guest_os: burrow_vmm::GuestOs,
    ) -> Result<(), Status> {
        self.volumes.claim(id, volumes)?;
        let dormant: std::collections::HashSet<String> = self
            .sandboxes
            .lock()
            .await
            .values()
            .filter(|sandbox| sandbox.id() != id && sandbox.is_suspended())
            .flat_map(|sandbox| sandbox.record().policy.unwrap_or_default().volumes)
            .filter(|mount| !mount.is_tmpfs && !mount.is_read_only)
            .map(|mount| mount.volume)
            .collect();
        if let Err(err) = self
            .volumes
            .prepare(volumes, guest_os.as_str(), &dormant)
            .await
        {
            self.volumes.release_all(id);
            return Err(err);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn provision_with(
        &self,
        id: String,
        template: String,
        mut policy: common::Policy,
        seed: Option<Seed<'_>>,
        node_id: String,
        lessee: &str,
        phases: &mut burrow_vmm::Phases,
    ) -> Result<(Arc<RunningSandbox>, Admitted, bool), Status> {
        let began = std::time::Instant::now();
        // The last place it can be checked before it is joined onto the
        // templates directory. The API checks it too, but every create on this
        // node funnels through here, including the ones a build starts for
        // itself, so this is the one that cannot be routed around.
        // A machine's directory carries everything, so a sandbox seeded from
        // one may name no build.
        if !(template.is_empty() && seed.is_some()) {
            crate::template::validate_name(&template)?;
        }
        let templates_dir = self.config.builds_dir();
        // The template decides the hypervisor, for this sandbox and every VM
        // it will ever run.
        let environment = self.seeded_environment(&template, seed).await;
        let (hypervisor, guest_os) = environment.machine()?;
        let seed_machine = seed.map(|Seed::Machine(dir)| dir);
        if seed_machine.is_some() && !crate::macnode::is_macos(guest_os) {
            return Err(Status::failed_precondition(format!(
                "a {} guest is not created from a machine's directory",
                guest_os.as_str()
            )));
        }
        if crate::macnode::is_macos(guest_os)
            && policy
                .lifetime
                .as_ref()
                .is_some_and(|lifetime| lifetime.is_memory_checkpointed)
        {
            return Err(Status::failed_precondition(MAC_MEMORY_STAYS));
        }
        let machine_dir =
            seed_machine.map_or_else(|| templates_dir.join(&template), Path::to_path_buf);
        self.require_hypervisor(hypervisor)?;
        self.require_nested_virt(
            hypervisor,
            policy.resources.as_ref().unwrap_or(&Default::default()),
        )?;
        let (guest_cpu, cpu_template) = guest_cpu(&environment, hypervisor)?;
        let kernel =
            crate::kernels::in_dir(&templates_dir.join(&template), &environment.kernel).await?;
        require_nested_kernel(
            &template,
            guest_os,
            kernel.as_ref(),
            policy.resources.as_ref().unwrap_or(&Default::default()),
        )?;
        let capabilities = self.config.capabilities(hypervisor);
        if !capabilities.runs(guest_os) {
            return Err(Status::failed_precondition(format!(
                "template {template} is a {} guest, which {hypervisor} cannot run",
                guest_os.as_str()
            )));
        }
        let layout = hypervisor.layout();
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        let mut resources = policy.resources.clone().unwrap_or_default();
        crate::macnode::default_shape(guest_os, &machine_dir, &mut resources)?;
        require_min_machine(&template, guest_os, crate::warm::Shape::wanted(&resources))?;
        // The disk this sandbox is provisioned: its root disk at the size
        // asked for, or a macOS guest's clone of its template's disk. Charged
        // before anything is made, so a node that cannot hold it refuses
        // without a tap or a directory to give back.
        let disk_bytes = match crate::macnode::disk_file(guest_os) {
            Some(disk) => {
                let bytes = crate::rootdisk::provisioned_bytes(&machine_dir.join(disk));
                resources.disk_mib =
                    u32::try_from(bytes.div_ceil(burrow_common::disk::MIB)).unwrap_or(u32::MAX);
                bytes
            }
            None => {
                let image =
                    tokio::fs::metadata(templates_dir.join(&template).join(TEMPLATE_ROOTFS))
                        .await
                        .map_err(|err| {
                            Status::failed_precondition(format!("template {template:?}: {err}"))
                        })?;
                resources.disk_mib = crate::rootdisk::disk_mib(resources.disk_mib, image.len())?;
                u64::from(resources.disk_mib) * burrow_common::disk::MIB
            }
        };
        pin_boot_memory(&mut resources, hypervisor, guest_os)?;
        pin_boot_vcpus(&mut resources, hypervisor, guest_os)?;
        // The record says the size the disk is, not the size it defaulted to.
        policy.resources = Some(resources.clone());
        let disk = Admitted {
            _disk: self
                .admit_disk(&node_id, "create a sandbox", disk_bytes)
                .await?,
            _cpu: self.admit_new_cpu(&resources).await?,
        };
        phases.mark("checks");

        // A seeded disk has to survive into the guest untouched, and the warm
        // path stages its own disk, so it is not usable here. Nor is a warm
        // snapshot of the wrong shape: restoring it would give the caller
        // different cpu, memory or disk than they asked for, with no error to
        // say so.
        // Taken before any resource is, so a volume conflict fails the create
        // without a tap, an address or a directory to give back.
        crate::volume::validate_mounts(&policy.volumes)?;
        self.require_volumes(&policy.volumes)?;
        self.claim_volumes(&id, &policy.volumes, guest_os).await?;
        // The claims above are the first thing this create holds, so the guard
        // starts here: everything taken from now on is given back by it, and
        // every failure below answers through [`Provisioning::fail`].
        let mut guard = Provisioning::new(self, &id, &workdir);
        let mut policy = policy;
        let sources = match self.volume_sources(&mut policy.volumes, false).await {
            Ok(sources) => sources,
            Err(err) => return Err(guard.fail(err).await),
        };
        phases.mark("volumes");

        // A warm snapshot was taken without volumes, so they can only reach a
        // sandbox restored from one by being hotplugged; where they cannot
        // be, it boots cold and takes them at boot.
        //
        // A snapshot with a smaller disk than asked for is restored and its
        // disk grown, where the guest's disk can grow live; one with a larger
        // disk cannot be shrunk under the guest, so that create boots.
        let wanted = crate::warm::Shape::wanted(&resources);
        let is_warmable = !policy.is_console_verbose
            && !resources.is_nested_virt_enabled
            && capabilities.is_warm_pool_supported
            && (capabilities.is_drive_hotplug_supported
                || crate::volume::block_mounts(&policy.volumes)
                    .next()
                    .is_none());
        let found = match is_warmable {
            true => crate::warm::find(&templates_dir, &template, hypervisor, wanted).await,
            false => None,
        };
        if is_warmable && found.is_none() {
            self.rebuild_in_background_if_broken(&template, hypervisor, wanted);
        }
        let warm = found.filter(|warm| {
            (warm.shape.disk_mib == wanted.disk_mib
                || (warm.shape.disk_mib < wanted.disk_mib
                    && capabilities.is_live_disk_growth_supported))
                && warm.cpu == crate::cpuid::warm_tag(environment.host_cpu, guest_cpu.as_ref())
        });
        let from_warm = warm.is_some();
        phases.mark("warm_find");
        let is_standby_fit = capabilities.is_standby_supported
            && lessee.is_empty()
            && !crate::macnode::is_macos(guest_os)
            && !environment.tpm
            && crate::volume::block_mounts(&policy.volumes)
                .next()
                .is_none();
        let standby = match warm
            .as_ref()
            .filter(|warm| is_standby_fit && warm.shape.disk_mib == wanted.disk_mib)
        {
            Some(snapshot) => self.take_standby(snapshot, &id, &workdir).await,
            None => None,
        };
        if standby.is_some() {
            phases.mark("standby");
        }
        // Before the lease, tap and disk, so a boot waiting its turn holds none.
        if !from_warm {
            match self.cold_boots.admit(&id).await {
                Ok(slot) => guard.cold_boot = Some(slot),
                Err(err) => return Err(guard.fail(err).await),
            }
            phases.mark("cold_boot_queue");
        }

        // Networking: a private /30 on a dedicated tap. The guest configures
        // itself from the kernel command line, so no DHCP client is needed.
        // The address is taken first because the tap is named after it.
        let lease = match &standby {
            Some(standby) => standby.lease,
            None => match self.allocate_lease(&id).await {
                Ok(lease) => lease,
                Err(err) => return Err(guard.fail(err).await),
            },
        };
        phases.mark("ipam");

        // A backend without a tap gets no interface at all, and an empty name
        // that nothing tears down.
        let tap_timed = timed(async {
            match capabilities.is_tap_networked {
                true => {
                    tap::create(
                        &lease,
                        capabilities.is_tap_multi_queue,
                        self.config.jail_owner(hypervisor, lease.block),
                    )
                    .await
                }
                false => Ok(String::new()),
            }
        });
        let tap_name = match capabilities.is_tap_networked {
            true => tap::tap_name(&lease),
            false => String::new(),
        };
        let is_macos = crate::macnode::is_macos(guest_os);
        // A warm snapshot was captured with the sandbox's own disk alone, so a
        // restore must describe exactly that; the volumes are hotplugged once
        // it is running. A cold boot hotplugs them too, once its agent is up.
        let spec_for = |is_warm: bool| {
            let is_hotplugged = is_warm || (capabilities.is_drive_hotplug_supported && !is_macos);
            let boot_volumes: &[common::VolumeMount] =
                if is_hotplugged { &[] } else { &policy.volumes };
            let mut spec = crate::spec::sandbox(
                &self.config,
                &crate::spec::Guest {
                    id: &id,
                    workdir: &workdir,
                    hypervisor,
                    guest_os,
                    lease: &lease,
                    tap: &tap_name,
                },
                &crate::spec::Sandbox {
                    resources: &resources,
                    volumes: boot_volumes,
                    systemd: environment.booted_systemd(),
                    is_console_verbose: policy.is_console_verbose,
                    is_tpm: environment.tpm,
                    display: environment.display,
                    bandwidth: crate::bandwidth::of(Some(&policy)),
                    disk_io: crate::diskio::of(Some(&policy)),
                },
            );
            spec.cpu.template = cpu_template.clone();
            spec
        };

        // May come back false: a snapshot swapped out or evicted since it was
        // found, or one with a file gone, which is rebuilt. A cold boot is
        // slower, not wrong, and is a far better answer than failing the
        // create.
        let mut is_warm = from_warm;
        if let Some(snapshot) = warm.as_ref().filter(|_| standby.is_none()) {
            let mut linked = burrow_vmm::Phases::start();
            match crate::warm::link_warm(
                &templates_dir,
                &template,
                snapshot,
                &workdir,
                lessee,
                &mut linked,
            )
            .await
            {
                // A TPM template's snapshot brings the TPM every sandbox
                // made from it starts with.
                Ok(()) => {
                    if let Err(err) = crate::tpm::take(&workdir, &self.config.tpm_dir(&id)).await {
                        return Err(guard.fail(err).await);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    tracing::warn!(
                        template = %template, %err,
                        "warm snapshot is not there to stage; booting cold"
                    );
                    self.rebuild_in_background_if_broken(&template, hypervisor, wanted);
                    is_warm = false;
                    match self.cold_boots.admit(&id).await {
                        Ok(slot) => guard.cold_boot = Some(slot),
                        Err(err) => return Err(guard.fail(err).await),
                    }
                }
                Err(err) => {
                    return Err(guard
                        .fail(Status::internal(format!("staging warm snapshot: {err}")))
                        .await);
                }
            }
        }
        tracing::Span::current().record("from_warm", is_warm);

        let mut is_learning = false;
        let started_vm = if let Some(standby) = standby {
            // Everything but this sandbox's own was made for the standby:
            // what is left is its key, its limits, its rules and running it.
            is_learning = standby.is_learning;
            let mut vm = standby.vm;
            let mut spec = spec_for(true);
            if tokio::fs::try_exists(workdir.join(crate::warm::PREFETCH_PLAN))
                .await
                .unwrap_or(false)
            {
                spec.restore.memory.prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
            }
            let boot_spec = spec.clone();
            guard.tap = Some(tap_name.clone());
            let bound = async {
                crate::keys::installed().prepare(&id, &mut spec).await?;
                vm.move_to(workdir.clone(), id.clone(), spec.seal.clone())
                    .map_err(|err| Status::internal(format!("taking over a standby: {err}")))?;
                if spec.cgroup_root.is_some() {
                    vm.set_limits(&spec.limits.uncapped())
                        .map_err(|err| Status::internal(format!("limiting the vm: {err}")))?;
                }
                // The standby was restored with neither limited.
                if let Some(net) = spec
                    .devices
                    .net
                    .as_ref()
                    .filter(|net| net.bandwidth != crate::bandwidth::of(None))
                {
                    vm.set_bandwidth(&net.bandwidth)
                        .await
                        .map_err(|err| Status::internal(format!("limiting the nic: {err}")))?;
                }
                if spec.devices.disk_io != crate::diskio::of(None) {
                    vm.set_disk_io(&spec.devices.disk_io)
                        .await
                        .map_err(|err| Status::internal(format!("limiting the drives: {err}")))?;
                }
                vm.resume()
                    .await
                    .map_err(|err| Status::internal(format!("resuming the standby: {err}")))
            };
            let ruled = Ruled {
                id: id.clone(),
                tap: tap_name.clone(),
                lease,
                hypervisor,
                record: common::Sandbox {
                    id: id.clone(),
                    state: common::SandboxState::Running as i32,
                    policy: Some(policy.clone()),
                    guest_ip: lease.guest_ip.to_string(),
                    ..Default::default()
                },
                rules: Rules::TakenOver(standby.id.clone()),
            };
            let ((bound, bind_ms), (rules, rules_ms)) =
                tokio::join!(timed(bound), timed(self.rule_ahead(ruled)));
            phases.mark("stage");
            phases.add("bind", bind_ms);
            phases.add("rules", rules_ms);
            match bound.and(rules) {
                Ok(()) => Ok((vm, boot_spec, Default::default())),
                Err(err) => {
                    guard.vm = Some(vm);
                    return Err(guard.fail(err).await);
                }
            }
        } else if is_warm && !is_macos {
            // Everything but the disk is linked and handed to the jail first,
            // so the VMM starts while the disk is copied and the tap is made:
            // nothing reads the disk before the snapshot loads, and nothing is
            // chowned once the jailer is at work in the directory.
            if let Err(err) = self
                .finish_workdir(
                    &workdir,
                    hypervisor,
                    lease.block,
                    true,
                    &policy.volumes,
                    &sources,
                )
                .await
            {
                return Err(guard.fail(err).await);
            }
            let mut spec = spec_for(true);
            // Only when the template was profiled.
            if capabilities.is_lazy_memory_supported
                && tokio::fs::try_exists(workdir.join(crate::warm::PREFETCH_PLAN))
                    .await
                    .unwrap_or(false)
            {
                spec.restore.memory.prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
            }
            if let Err(err) = self.usernets.attach(&id, &lease, &mut spec) {
                return Err(guard.fail(err).await);
            }
            let boot_spec = spec.clone();
            record_working_set(&mut spec, self.config.object_store.is_some());
            let snapshot = warm.as_ref().expect("a warm create has its snapshot");
            is_learning = capabilities.is_lazy_memory_supported
                && crate::warm::is_learning(&snapshot.dir, lessee).await;
            if is_learning {
                spec.restore.memory.record_early = Some(crate::warm::EARLY_SET.to_string());
            }
            // A disk grown under the restored guest has the guest grow its
            // filesystem, which a low request rate would stretch past the
            // agent timeout, so the drives start unlimited as on a cold boot.
            let deferred = match snapshot.shape.disk_mib < wanted.disk_mib {
                true => crate::diskio::defer(&mut spec),
                false => Default::default(),
            };
            phases.mark("link");

            let owner = self.config.jail_owner(hypervisor, lease.block);
            let disk = async {
                let mut timed = burrow_vmm::Phases::start();
                crate::warm::clone_warm_disk(snapshot, &workdir, &mut timed).await?;
                if let Some((uid, gid)) = owner {
                    use std::os::unix::fs::PermissionsExt as _;
                    let disk = workdir.join(crate::rootdisk::ROOT_DISK);
                    std::os::unix::fs::chown(&disk, Some(uid), Some(gid))?;
                    std::fs::set_permissions(&disk, std::fs::Permissions::from_mode(0o600))?;
                }
                timed.mark("chown");
                Ok::<_, std::io::Error>(timed)
            };
            // The rules need only the lease, the tap's name and the policy, so
            // they are applied alongside too. A tap no rule names has every
            // packet dropped, so the guest has no network until they land,
            // and the create still waits for them.
            let ruled = Ruled {
                id: id.clone(),
                tap: tap_name.clone(),
                lease,
                hypervisor,
                record: common::Sandbox {
                    id: id.clone(),
                    state: common::SandboxState::Running as i32,
                    policy: Some(policy.clone()),
                    guest_ip: lease.guest_ip.to_string(),
                    ..Default::default()
                },
                rules: Rules::Own,
            };
            // Recorded before anything is awaited, so a create dropped part
            // way still has its tap taken down; removing one never made is a
            // no-op.
            guard.tap = Some(tap_name.clone()).filter(|name| !name.is_empty());
            // On a task of its own, as the rules are, so starting the VMM is
            // not held up by the work the others do on this one. Dropped, it
            // kills the VMM it made.
            let launch = async {
                let mut spec = spec;
                crate::keys::installed()
                    .prepare(&id, &mut spec)
                    .await
                    .map_err(|err| std::io::Error::other(err.message().to_string()))?;
                tokio::spawn(Vm::launch(spec))
                    .await
                    .map_err(|err| burrow_vmm::Error::from(std::io::Error::other(err)))?
            };
            let (disk, (tap, tap_ms), (launched, launch_ms), (rules, rules_ms)) = tokio::join!(
                disk,
                tap_timed,
                timed(launch),
                timed(self.rule_ahead(ruled))
            );
            // Recorded before anything is inspected: the tap may well have
            // come up alongside a failure, and an interface belonging to a
            // sandbox that never existed must not be left behind.
            phases.mark("stage");
            phases.add("tap", tap_ms);
            phases.add("launch", launch_ms);
            phases.add("rules", rules_ms);
            let failed = match (&disk, &tap, rules) {
                (Err(err), _, _) => Some(Status::internal(format!("staging warm snapshot: {err}"))),
                (_, Err(err), _) => Some(Status::internal(format!("tap setup: {err}"))),
                (_, _, Err(err)) => Some(err),
                _ => None,
            };
            let launched = match (launched, failed) {
                (Ok(launched), None) => launched,
                (Ok(launched), Some(err)) => {
                    launched.abandon().await;
                    return Err(guard.fail(err).await);
                }
                (Err(err), failed) => {
                    let err = failed
                        .unwrap_or_else(|| Status::internal(format!("warm restore failed: {err}")));
                    return Err(guard.fail(err).await);
                }
            };
            if let Ok(disk) = &disk {
                phases.append(disk);
            }
            // The override points the snapshotted interface at this sandbox's
            // own tap; the address inside the guest is corrected on handshake.
            launched
                .load(true)
                .await
                .map(|vm| (vm, boot_spec, deferred))
                .map_err(|err| {
                    self.discard_unrestorable_warm(snapshot, &template, &workdir, hypervisor, &err);
                    Status::internal(format!("warm restore failed: {err}"))
                })
        } else {
            // Copying a root disk is disk work and programming a tap is
            // netlink, so they run together rather than one after the other.
            let stage = async {
                let mut staged = burrow_vmm::Phases::start();
                if is_macos {
                    if let Some(snapshot) = warm.as_ref().filter(|_| is_warm) {
                        crate::warm::clone_warm_disk(snapshot, &workdir, &mut staged)
                            .await
                            .map_err(|err| {
                                Status::internal(format!("staging warm snapshot: {err}"))
                            })?;
                    }
                    let root = self.inspection_ca_for(&policy);
                    crate::macnode::prepare(&machine_dir, &workdir, &root)
                        .await
                        .map_err(|err| {
                            Status::failed_precondition(format!("template {template:?}: {err}"))
                        })?;
                    if seed_machine.is_some() {
                        crate::oci::keep_environment(&workdir, &environment)
                            .await
                            .map_err(|err| {
                                Status::internal(format!("keeping the image environment: {err}"))
                            })?;
                    }
                } else {
                    prepare_workdir(
                        &templates_dir.join(&template),
                        &workdir,
                        guest_os,
                        &self.config.cloud_hypervisor.firmware,
                    )
                    .await
                    .map_err(|err| {
                        Status::failed_precondition(format!("template {template:?}: {err}"))
                    })?;
                    self.spares
                        .take(
                            &templates_dir,
                            &template,
                            &workdir.join(crate::rootdisk::ROOT_DISK),
                            disk_wanted(&id, guest_os, resources.disk_mib),
                        )
                        .await?;
                }
                staged.mark("disk");
                self.finish_workdir(
                    &workdir,
                    hypervisor,
                    lease.block,
                    is_warm,
                    &policy.volumes,
                    &sources,
                )
                .await?;
                staged.mark("jail");
                Ok::<_, Status>(staged)
            };
            let (staged, (tap, tap_ms)) = tokio::join!(stage, tap_timed);
            guard.tap = tap.as_ref().ok().filter(|name| !name.is_empty()).cloned();
            let staged = match staged {
                Ok(staged) => staged,
                Err(err) => return Err(guard.fail(err).await),
            };
            if let Err(err) = tap {
                return Err(guard
                    .fail(Status::internal(format!("tap setup: {err}")))
                    .await);
            }
            phases.mark("stage");
            phases.add("tap", tap_ms);
            phases.append(&staged);
            let mut spec = spec_for(is_warm);
            if let Err(err) = self.usernets.attach(&id, &lease, &mut spec) {
                return Err(guard.fail(err).await);
            }
            let boot_spec = spec.clone();
            if let Err(err) = crate::keys::installed().prepare(&id, &mut spec).await {
                return Err(guard.fail(err).await);
            }
            record_working_set(&mut spec, self.config.object_store.is_some());
            phases.mark("spec");
            let deferred = match is_warm {
                true => Default::default(),
                false => crate::diskio::defer(&mut spec),
            };
            match is_warm {
                true => Vm::restore(spec, true).await.map_err(|err| {
                    if let Some(snapshot) = &warm {
                        self.discard_unrestorable_warm(
                            snapshot, &template, &workdir, hypervisor, &err,
                        );
                    }
                    Status::internal(format!("warm restore failed: {err}"))
                }),
                false => Vm::boot(spec)
                    .await
                    .map_err(|err| Status::internal(format!("boot failed: {err}"))),
            }
            .map(|vm| (vm, boot_spec, deferred))
        };
        let from_warm = is_warm;
        let started = std::time::Instant::now();
        let (boot_spec, deferred_disk_io) = match started_vm {
            Ok((vm, boot_spec, deferred)) => {
                guard.vm = Some(vm);
                if from_warm {
                    self.restored_warm(&workdir, hypervisor);
                }
                if let Some(snapshot) = warm.as_ref().filter(|_| is_learning) {
                    learn_behind(
                        snapshot.dir.clone(),
                        workdir.clone(),
                        hypervisor,
                        lessee.to_string(),
                    );
                }
                if let Some(snapshot) = warm.as_ref().filter(|_| from_warm && is_standby_fit) {
                    self.standby_behind(&template, snapshot, &environment, guest_os);
                }
                (boot_spec, deferred)
            }
            Err(err) => return Err(guard.fail(err).await),
        };
        // A warm create waits for its guest only when limits go on once the
        // guest has grown its filesystem.
        let is_awaited = !from_warm || !deferred_disk_io.is_unlimited();
        phases.mark("vmm");
        phases.append(&guard.vm().phases());
        // Dialled as soon as there is a guest to dial, so the wait for it to
        // wake runs alongside the rest of the create and its registration
        // rather than after them.
        if !is_awaited {
            guard.dialing = Some(tokio::spawn(guestconn::connect_when_ready(
                guard.vm().guest(),
                self.config.agent_timeout(guest_os),
            )));
        }

        let warm_origin = warm.as_ref().filter(|_| from_warm).map(|warm| WarmOrigin {
            template: template.clone(),
            dir: warm.dir.clone(),
            shape: warm.shape,
        });
        // A snapshot taken on a smaller disk than this sandbox asked for: the
        // disk grows under the running guest, as a live resize would, and the
        // guest grows its filesystem once it has handshaken.
        let grow_to = warm
            .filter(|warm| from_warm && warm.shape.disk_mib < wanted.disk_mib)
            .map(|_| u64::from(wanted.disk_mib) * burrow_common::disk::MIB);
        if let Some(bytes) = grow_to {
            let grown = async {
                crate::rootdisk::grow(&workdir.join(crate::rootdisk::ROOT_DISK), wanted.disk_mib)
                    .await?;
                guard
                    .vm()
                    .resize_disk("rootfs", bytes)
                    .await
                    .map_err(|err| Status::internal(format!("growing the warm disk: {err}")))
            }
            .await;
            if let Err(err) = grown {
                return Err(guard.fail(err).await);
            }
        }

        // Attached before the handshake, which is what tells the guest to rescan
        // its bus and mount them: firecracker cannot notify the guest itself.
        if from_warm && let Err(err) = attach_volumes(guard.vm(), &policy.volumes, guest_os).await {
            return Err(guard.fail(err).await);
        }

        phases.mark("attach");
        // What a guest still has to be told. Assembled before any clock starts,
        // because reading host entropy and the image's trust bundles is host
        // work and charging it to the guest would hide what the guest costs.
        let request = guestconn::handshake_full(
            from_warm,
            self.guest_network(
                &lease,
                &[],
                hypervisor.capabilities().is_tap_networked,
                from_warm || guest_os.profile().boots_firmware,
            ),
            self.inspection_ca_for(&policy),
            self.trust_bundles_for(&template, &policy).await,
            crate::volume::agent_mounts(&policy.volumes, guest_os),
            &id,
        );
        let inspected = !request.inspection_ca_pem.is_empty();
        let inspection_root = self.inspection_root_of(&request);
        phases.mark("request");

        // A warm create does not wait for the guest to answer. The round trip
        // is most of what it costs, and all of it benefits code running
        // *inside* the guest, which cannot run until someone execs; every exec
        // goes through [`RunningSandbox::agent`], which waits for the handshake
        // first.
        //
        // A cold boot still waits. It has already paid a kernel boot, so the
        // round trip is noise beside it, and its trust store is installed by
        // this handshake rather than baked into a snapshot, which makes waiting
        // the only way to know an inspected sandbox can verify the proxy. So
        // does a warm create whose disk grew and whose drives are unlimited
        // until the guest has grown its filesystem.
        let vmm_ready = std::time::Instant::now();
        let (handshake, agent_up, vsock_up, handshake_ms, guest_timing, handshook) = if !is_awaited
        {
            (
                Arc::new(tokio::sync::watch::channel(Handshake::Pending).0),
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
                burrow_proto::guest::v1::GuestResumeTiming::default(),
                None,
            )
        } else {
            // A VM that never produces a reachable agent is useless; tear it
            // down rather than leaving an unusable sandbox in the registry. The
            // first connection that succeeds is kept, rather than probing with
            // one and then dialling another.
            let connected = guestconn::connect_unless_crashed(
                guard.vm().guest(),
                &workdir,
                self.config.agent_timeout(guest_os),
            )
            .await;
            guard.cold_boot = None;
            let (agent, accepted_at) = match connected {
                Ok(ready) => ready,
                Err(err) => {
                    let failure = NoAgent::Unreachable(
                        self.config.agent_timeout(guest_os),
                        error_chain(&*err),
                    );
                    let reason = no_agent_reason(guard.vm_mut(), failure).await;
                    return Err(guard.fail(Status::internal(reason)).await);
                }
            };
            let agent_up = vmm_ready.elapsed();
            if !from_warm
                && capabilities.is_drive_hotplug_supported
                && !is_macos
                && let Err(err) = attach_volumes(guard.vm(), &policy.volumes, guest_os).await
            {
                return Err(guard.fail(err).await);
            }
            // Guest wake proper: the VM resuming far enough for the agent's
            // vsock listener to accept. What is left of `agent_up` is the
            // HTTP/2 handshake the guest's gRPC server does on top of it.
            let vsock_up = accepted_at.map_or(agent_up, |at| at.duration_since(vmm_ready));
            let handshake_began = std::time::Instant::now();
            // A failed handshake gets the same teardown as a failed connect. It
            // did not, and a template that reliably fails to handshake would
            // exhaust the node's taps and address blocks one create at a time.
            let (mut agent, response) = match guestconn::handshake_upgrading(
                agent,
                guard.vm().guest(),
                request.clone(),
                self.config.upgrade_for(guest_os),
                self.config.agent_timeout(guest_os),
            )
            .await
            {
                Ok(answered) => answered,
                Err(err) => {
                    let failure = NoAgent::Handshake(err.message().to_string());
                    let reason = no_agent_reason(guard.vm_mut(), failure).await;
                    return Err(guard.fail(Status::internal(reason)).await);
                }
            };
            if let Some(size_bytes) = grow_to {
                let grow_began = std::time::Instant::now();
                let grown = tokio::time::timeout(
                    self.config.agent_timeout(guest_os),
                    grow_root_disk(&mut agent, &id, size_bytes),
                )
                .await;
                let failed = match grown {
                    Ok(Ok(_)) => None,
                    Ok(Err(status)) => Some(status.message().to_string()),
                    Err(_) => Some("timed out".to_string()),
                };
                if let Some(reason) = failed {
                    return Err(guard
                        .fail(Status::internal(format!(
                            "growing the guest's filesystem: {reason}"
                        )))
                        .await);
                }
                phases.add("grow", grow_began.elapsed());
            }
            let (guest_timing, features) = (response.timing.unwrap_or_default(), response.features);
            if let Err(err) = crate::diskio::apply(guard.vm_mut(), &deferred_disk_io).await {
                return Err(guard.fail(err).await);
            }
            start_cpu_cap(guard.vm(), &boot_spec.limits, &id);
            (
                settled(),
                agent_up,
                vsock_up,
                handshake_began.elapsed(),
                guest_timing,
                Some((agent, features)),
            )
        };
        // The channel the handshake went over is the one the first exec
        // would otherwise dial for itself.
        let (agent_channel, features) = handshook.unzip();

        phases.mark("agent");
        // Nothing below this line can fail, so it is where the sandbox takes
        // over what the guard was holding on its behalf.
        let dialing = guard.dialing.take();
        let vm = guard.keep().expect("a create that reaches here has a vm");

        let record = common::Sandbox {
            id: id.clone(),
            node_id,
            build_digest: crate::template::record_digest(&template),
            template,
            state: common::SandboxState::Running as i32,
            policy: Some(policy),
            created_at_unix_ms: burrow_common::unix_now_ms(),
            guest_ip: lease.guest_ip.to_string(),
            hypervisor: hypervisor.to_string(),
            guest_os: guest_os.as_str().to_string(),
            inspection_root_fingerprint: inspection_root,
            kernel,
            is_tpm: environment.tpm,
            display: environment.display.map(crate::oci::Display::to_proto),
            guest_cpu,
            // Tags and name are stamped a moment later by the caller's
            // create; usage, reachability and the handshake are filled in
            // from the live sandbox on every read.
            ..Default::default()
        };

        // The one-line summary, unchanged in shape: VM, guest wake, handshake,
        // and the whole of the create including the host work before the VM.
        tracing::info!(
            sandbox = id,
            warm = from_warm,
            vmm_ms = vm.boot_latency().as_millis() as u64,
            agent_up_ms = agent_up.as_millis() as u64,
            handshake_ms = handshake_ms.as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            provision_ms = began.elapsed().as_millis() as u64,
            "sandbox running"
        );
        // The breakdown behind it. Every field is already-collected arithmetic,
        // so this costs nothing when the level is off.
        tracing::debug!(
            sandbox = id,
            warm = from_warm,
            inspected,
            // The VM, and the wait for a guest to answer on it.
            vmm_ms = vm.boot_latency().as_millis() as u64,
            agent_up_ms = agent_up.as_millis() as u64,
            vsock_up_ms = vsock_up.as_millis() as u64,
            h2_ms = (agent_up - vsock_up).as_millis() as u64,
            // Inside the guest, as the agent reported it.
            guest_parked_us = guest_timing.parked_us,
            guest_accept_to_call_us = guest_timing.accept_to_call_us,
            guest_reseed_us = guest_timing.reseed_us,
            guest_clock_us = guest_timing.clock_us,
            guest_trust_us = guest_timing.trust_us,
            guest_trust_read_us = guest_timing.trust_read_us,
            guest_trust_scan_us = guest_timing.trust_scan_us,
            guest_trust_write_us = guest_timing.trust_write_us,
            guest_network_us = guest_timing.network_us,
            guest_handshake_us = guest_timing.total_us,
            handshake_ms = handshake_ms.as_millis() as u64,
            "create breakdown"
        );
        let sandbox = Arc::new(RunningSandbox {
            id: record.id.clone(),
            build: build_key(&record),
            hypervisor,
            generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
            base_record: std::sync::Mutex::new(record.clone()),
            state: std::sync::atomic::AtomicI32::new(common::SandboxState::Running as i32),
            vm: Mutex::new(Some(vm)),
            spec: std::sync::Mutex::new(boot_spec),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            suspended_at: std::sync::atomic::AtomicI64::new(0),
            agent_channel: Mutex::new(agent_channel),
            agent_features: Mutex::new(features),
            agent_timeout: self.config.agent_timeout(guest_os),
            handshake,
            // A warm-created sandbox already restores from the template's
            // memory file, so its first suspend has a base to diff against.
            memory_chain: Mutex::new(if from_warm {
                layout.memory.map(String::from).into_iter().collect()
            } else {
                Vec::new()
            }),
            usage: std::sync::Mutex::new(Usage::default()),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &self.config.command_logs_dir(&record.id),
                self.config.command_log_rotation,
            )),
            workdir,
            lease,
            tap: tap_name,
        });
        // Started only once the sandbox exists, so the task can hand the
        // channel it handshook on to whoever needs the guest next.
        if !is_awaited {
            spawn_handshake(
                self,
                &sandbox,
                request,
                grow_to,
                dialing,
                self.config.agent_timeout(guest_os),
                warm_origin,
            );
        }
        phases.mark("record");
        Ok((sandbox, disk, from_warm))
    }

    /// Takes the standby of `snapshot` for sandbox `id`, renaming its jail to
    /// `workdir` and handing it the standby's lease. A standby of an older
    /// snapshot, one whose VMM has exited, or one that cannot be handed over,
    /// is torn down and the create goes on without.
    async fn take_standby(
        &self,
        snapshot: &crate::warm::Warm,
        id: &str,
        workdir: &Path,
    ) -> Option<crate::standby::Standby> {
        use std::os::unix::fs::MetadataExt as _;
        let memory = snapshot.hypervisor.layout().memory?;
        let inode = tokio::fs::metadata(snapshot.dir.join(memory))
            .await
            .ok()?
            .ino();
        let mut standby = self.standbys.take(&snapshot.dir)?;
        if standby.memory != inode || standby.vm.has_exited() {
            let manager = self.clone();
            tokio::spawn(async move { manager.discard_standby(standby).await });
            return None;
        }
        let ipam = self.ipam().await.ok()?;
        if ipam.transfer(&standby.id, id).is_none() {
            self.discard_standby(standby).await;
            return None;
        }
        let (from, to) = (
            self.config.tree_of(&standby.workdir).to_path_buf(),
            self.config.tree_of(workdir).to_path_buf(),
        );
        let _ = tokio::fs::remove_dir_all(&to).await;
        if let Err(err) = tokio::fs::rename(&from, &to).await {
            tracing::warn!(sandbox = id, %err, "could not take over a standby");
            ipam.transfer(id, &standby.id);
            self.discard_standby(standby).await;
            return None;
        }
        standby.workdir = workdir.to_path_buf();
        Some(standby)
    }

    /// Makes a standby of `snapshot` behind the create that just restored
    /// it, for the next create of it to take, unless it has one.
    fn standby_behind(
        &self,
        template: &str,
        snapshot: &crate::warm::Warm,
        environment: &crate::oci::ImageEnvironment,
        guest_os: burrow_vmm::GuestOs,
    ) {
        if !self.standbys.claim(&snapshot.dir) {
            return;
        }
        let (manager, template, snapshot, environment) = (
            self.clone(),
            template.to_string(),
            snapshot.clone(),
            environment.clone(),
        );
        tokio::spawn(async move {
            // Clear of the create's own handshake and first exec, which it
            // would otherwise contend with for the host.
            tokio::time::sleep(crate::standby::SETTLE).await;
            let made = manager
                .make_standby(&template, &snapshot, &environment, guest_os)
                .await;
            let made = match made {
                Ok(standby) => Some(standby),
                Err(err) => {
                    tracing::debug!(template, err = err.message(), "no standby made");
                    None
                }
            };
            let made = match made {
                Some(standby) if !manager.is_standby_allowed() => {
                    manager.discard_standby(standby).await;
                    None
                }
                made => made,
            };
            let id = made.as_ref().map(|standby| standby.id.clone());
            manager.standbys.made(&snapshot.dir, made);
            if let Some(id) = id {
                tokio::time::sleep(crate::standby::IDLE).await;
                if let Some(standby) = manager.standbys.expire(&id) {
                    manager.discard_standby(standby).await;
                }
            }
        });
    }

    /// Restores `snapshot` into a jail, tap and lease of its own, paused.
    async fn make_standby(
        &self,
        template: &str,
        snapshot: &crate::warm::Warm,
        environment: &crate::oci::ImageEnvironment,
        guest_os: burrow_vmm::GuestOs,
    ) -> Result<crate::standby::Standby, Status> {
        use std::os::unix::fs::MetadataExt as _;
        let began = std::time::Instant::now();
        let hypervisor = snapshot.hypervisor;
        let id = format!(
            "{}{}",
            crate::standby::PREFIX,
            &uuid::Uuid::new_v4().simple().to_string()[..16]
        );
        if !self.is_standby_allowed() {
            return Err(Status::failed_precondition("this node keeps no standbys"));
        }
        let available = available_memory_mib();
        let wanted = 2 * u64::from(snapshot.shape.mem_mib) + crate::standby::MEMORY_FLOOR_MIB;
        if available < wanted {
            return Err(Status::resource_exhausted(format!(
                "{available} MiB of memory available, under the {wanted} MiB a standby leaves room                  for"
            )));
        }
        // Counted against the node's caps and CPU like a sandbox, but given
        // up to a create that needs the room: see [`Self::make_room`].
        let slot = self
            .reserve_slot(&id, &hypervisor.to_string(), false)
            .await?;
        let cpu = self
            .hold_standby_cpu(charge_of(&common::ResourcePolicy {
                vcpus: snapshot.shape.vcpus,
                ..Default::default()
            }))
            .await?;
        let lease = self.allocate_lease(&id).await?;
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        let tap_name = tap::tap_name(&lease);
        let is_lazy = hypervisor.capabilities().is_lazy_memory_supported;
        let is_learning = is_lazy && crate::warm::is_learning(&snapshot.dir, "").await;
        let made = async {
            let memory = hypervisor
                .layout()
                .memory
                .ok_or_else(|| Status::internal("a standby needs a memory file"))?;
            let inode = tokio::fs::metadata(snapshot.dir.join(memory))
                .await
                .map_err(|err| Status::internal(format!("reading the warm snapshot: {err}")))?
                .ino();
            let io = |err: std::io::Error| Status::internal(format!("staging a standby: {err}"));
            let mut phases = burrow_vmm::Phases::start();
            let templates_dir = self.config.builds_dir();
            crate::warm::link_warm(
                &templates_dir,
                template,
                snapshot,
                &workdir,
                "",
                &mut phases,
            )
            .await
            .map_err(io)?;
            self.finish_workdir(&workdir, hypervisor, lease.block, true, &[], &[])
                .await?;
            crate::warm::clone_warm_disk(snapshot, &workdir, &mut phases)
                .await
                .map_err(io)?;
            let owner = self.config.jail_owner(hypervisor, lease.block);
            if let Some((uid, gid)) = owner {
                use std::os::unix::fs::PermissionsExt as _;
                let disk = workdir.join(crate::rootdisk::ROOT_DISK);
                std::os::unix::fs::chown(&disk, Some(uid), Some(gid)).map_err(io)?;
                std::fs::set_permissions(&disk, std::fs::Permissions::from_mode(0o600))
                    .map_err(io)?;
            }
            tap::create(&lease, hypervisor.capabilities().is_tap_multi_queue, owner)
                .await
                .map_err(|err| Status::internal(format!("tap setup: {err}")))?;
            self.rule_ahead(Ruled {
                id: id.clone(),
                tap: tap_name.clone(),
                lease,
                hypervisor,
                record: common::Sandbox {
                    id: id.clone(),
                    guest_ip: lease.guest_ip.to_string(),
                    ..Default::default()
                },
                rules: Rules::Standby,
            })
            .await?;
            let mut resources = common::ResourcePolicy {
                vcpus: snapshot.shape.vcpus,
                mem_mib: snapshot.shape.mem_mib,
                disk_mib: snapshot.shape.disk_mib,
                max_mem_mib: snapshot.shape.max_mem_mib,
                max_vcpus: snapshot.shape.max_vcpus,
                ..Default::default()
            };
            pin_boot_memory(&mut resources, hypervisor, guest_os)?;
            pin_boot_vcpus(&mut resources, hypervisor, guest_os)?;
            let mut spec = crate::spec::sandbox(
                &self.config,
                &crate::spec::Guest {
                    id: &id,
                    workdir: &workdir,
                    hypervisor,
                    guest_os,
                    lease: &lease,
                    tap: &tap_name,
                },
                &crate::spec::Sandbox {
                    resources: &resources,
                    volumes: &[],
                    systemd: environment.booted_systemd(),
                    is_console_verbose: false,
                    is_tpm: false,
                    display: environment.display,
                    bandwidth: crate::bandwidth::of(None),
                    disk_io: crate::diskio::of(None),
                },
            );
            spec.cpu.template = guest_cpu(environment, hypervisor)?.1;
            if is_lazy
                && tokio::fs::try_exists(workdir.join(crate::warm::PREFETCH_PLAN))
                    .await
                    .unwrap_or(false)
            {
                spec.restore.memory.prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
            }
            if is_learning {
                spec.restore.memory.record_early = Some(crate::warm::EARLY_SET.to_string());
            }
            crate::keys::installed().open_chain(&mut spec).await?;
            // Mounted before the VMM starts, for the sandbox that takes it to
            // seal its snapshots through: a jailed Cloud Hypervisor sees only
            // what is mounted in its directory when it starts.
            if spec.layout().memory.is_some() {
                let size_mib = u64::from(spec.memory.mib + spec.memory.hotplug_mib) + 64;
                burrow_vmm::scratch::mount(&workdir, owner, size_mib).map_err(|err| {
                    Status::internal(format!("mounting the snapshot scratch: {err}"))
                })?;
            }
            let vm = Vm::launch(spec)
                .await
                .map_err(|err| Status::internal(format!("starting a standby: {err}")))?
                .load(false)
                .await
                .map_err(|err| Status::internal(format!("restoring a standby: {err}")))?;
            Ok::<_, Status>((vm, inode))
        }
        .await;
        match made {
            Ok((vm, memory)) => {
                tracing::debug!(
                    standby = id,
                    took_ms = began.elapsed().as_millis() as u64,
                    "standby ready"
                );
                Ok(crate::standby::Standby {
                    id,
                    lease,
                    tap: tap_name,
                    workdir,
                    vm,
                    memory,
                    is_learning,
                    _slot: slot,
                    _cpu: cpu,
                })
            }
            Err(err) => {
                self.unrule(&id).await;
                tap::delete(&tap_name).await;
                self.release_lease(&id).await;
                let _ = self.config.remove_workdir(&workdir).await;
                Err(err)
            }
        }
    }

    /// Tears down a standby no create took.
    async fn discard_standby(&self, standby: crate::standby::Standby) {
        let _ = standby.vm.kill().await;
        self.unrule(&standby.id).await;
        tap::delete(&standby.tap).await;
        self.release_lease(&standby.id).await;
        let _ = self.config.remove_workdir(&standby.workdir).await;
    }

    /// Hard-links a sandbox's volumes into its working directory and hands
    /// the directory, and what in it is the sandbox's own, to its jail.
    ///
    /// The template's own files are always hard links; a warm boot
    /// additionally hard-links the snapshot state and memory image (and, if
    /// one exists, the prefetch plan) instead of writing fresh copies. A
    /// read-only volume mount is a hard link too, regardless of warm or cold:
    /// the many-readers side of the volume store's "many readers, one writer"
    /// rule has nothing else keeping a reader from writing back if this
    /// doesn't.
    async fn finish_workdir(
        &self,
        workdir: &Path,
        hypervisor: Hypervisor,
        block: u32,
        is_warm: bool,
        volumes: &[common::VolumeMount],
        sources: &[PathBuf],
    ) -> Result<(), Status> {
        // Hard-linked in after the template's own files, so a cold boot that
        // rebuilt the directory does not clear them again.
        for ((index, mount), source) in crate::volume::block_mounts(volumes).zip(sources) {
            let dest = workdir.join(crate::sandbox::volume_image(index));
            let _ = tokio::fs::remove_file(&dest).await;
            tokio::fs::hard_link(source, &dest).await.map_err(|err| {
                Status::internal(format!("attaching volume {}: {err}", mount.volume))
            })?;
        }
        let Some(owner) = self.config.jail_owner(hypervisor, block) else {
            return Ok(());
        };
        let mut shared = crate::boot::shared();
        if is_warm {
            shared.extend(hypervisor.layout().memory.map(String::from));
            shared.insert(crate::warm::PREFETCH_PLAN.to_string());
        }
        for (index, mount) in crate::volume::block_mounts(volumes) {
            if mount.is_read_only {
                shared.insert(crate::sandbox::volume_image(index));
            }
        }
        // A writable mount is the one shared inode that does get chowned, so
        // its owner is recorded first and put back when the claim goes.
        self.remember_volume_owners(volumes).await;
        grant_to_jail(workdir, owner, &shared)
            .await
            .map_err(|err| Status::internal(format!("preparing the jail: {err}")))
    }

    /// Snapshots a sandbox to disk and stops its VMM.
    pub async fn pause(&self, id: &str) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        let sandbox = self.get(id).await?;
        self.require_vmm(&sandbox).await?;
        sandbox
            .suspend(self.config.version(sandbox.hypervisor))
            .await?;
        self.resync_public(&sandbox).await;
        self.usernets.detach(id, false);
        // The VM is stopped, so nothing is touching the volumes; a suspended
        // sandbox holding them would make a volume unusable until deleted.
        self.volumes.release_all(id);
        self.sample_last(&sandbox).await;
        self.persist(&sandbox).await;
        self.close_session(&sandbox, ENDED_SUSPENDED).await;
        self.spawn_upload(&sandbox);
        tracing::info!(sandbox = id, "sandbox suspended");
        Ok(sandbox.record())
    }

    /// Writes a running sandbox's state without stopping it.
    ///
    /// Internal on purpose, and not a public RPC. What it produces is the
    /// guest's memory, not its disk, and the guest goes straight back to
    /// writing to `scratch.ext4`, so the pair stops agreeing the moment it
    /// resumes. Valid only to a caller that consumes it immediately, which is
    /// what `fork` and `create_snapshot` do and a "save a restore point" call
    /// could not.
    ///
    /// The record is persisted whichever way it ends, because a write that
    /// could not resume its guest leaves the sandbox suspended and a store
    /// still saying `Running` would have recovery discard it.
    ///
    /// `is_synced` is [`RunningSandbox::checkpoint`]'s.
    async fn write_state(
        &self,
        sandbox: &Arc<RunningSandbox>,
        capture: Option<&Path>,
        also: &[(PathBuf, PathBuf)],
        is_synced: bool,
    ) -> Result<std::time::Duration, Status> {
        self.require_vmm(sandbox).await?;
        let sandbox = Arc::clone(sandbox);
        let capture = capture.map(Path::to_path_buf);
        let also = also.to_vec();
        // Detached: the guest is paused while it runs, and a caller dropped
        // there would leave it paused.
        self.detached(move |manager| async move {
            let result = sandbox
                .checkpoint(capture.as_deref(), &also, is_synced)
                .await;
            // The pause ended the feed along with every other connection, and
            // a command still running has output to send.
            sandbox.ensure_feed();
            // That failure mode leaves the sandbox suspended, which ends its
            // session as surely as a suspend does.
            if result.is_err() && !sandbox.is_running() {
                manager.close_session(&sandbox, ENDED_FAILED).await;
            }
            manager.persist(&sandbox).await;
            result
        })
        .await
    }

    /// This node's snapshot store.
    pub fn snapshots(&self) -> &crate::snapshot::SnapshotStore {
        &self.snapshots
    }

    pub fn volumes(&self) -> &crate::volume::VolumeStore {
        &self.volumes
    }

    /// The data keys guest data at rest is sealed with.
    pub fn data_keys(&self) -> &Arc<crate::keys::DataKeys> {
        &self.config.data_keys
    }

    /// Takes a sandbox's state and keeps it as a snapshot object.
    ///
    /// The sandbox goes on running. A running source is checkpointed first so
    /// the snapshot holds the state the caller could observe, exactly as a fork
    /// does; the guest is paused only for that write.
    #[tracing::instrument(skip_all, fields(sandbox = %sandbox_id, snapshot = %snapshot_id))]
    pub async fn create_snapshot(
        &self,
        sandbox_id: &str,
        snapshot_id: String,
        expiration_secs: u64,
    ) -> Result<common::Snapshot, Status> {
        self.require_settled(sandbox_id)?;
        crate::snapshot::validate_id(&snapshot_id)?;
        let sandbox = self.get(sandbox_id).await?;
        let is_disk_only = sandbox.guest_os().profile().is_disk_only_snapshot;
        let capture = sandbox.workdir.join(format!(".capture-{snapshot_id}"));
        let is_captured = sandbox.is_running() && !is_disk_only;
        if is_captured {
            self.write_state(&sandbox, Some(&capture), &[], true)
                .await?;
        } else if !is_disk_only
            && sandbox.state.load(std::sync::atomic::Ordering::Relaxed)
                != common::SandboxState::Suspended as i32
        {
            return Err(Status::failed_precondition(
                "only a running or suspended sandbox can be snapshotted",
            ));
        }

        let snapshots = sandbox.snapshot_policy();
        // The request wins over the sandbox's default, and 0 in both means the
        // snapshot is kept until something deletes it.
        let expiration_secs = match expiration_secs {
            0 => snapshots.expiration_secs,
            secs => secs,
        };

        let started = std::time::Instant::now();
        let environment = self.environment_of(&sandbox).await;
        let staged = match self.snapshots.begin(&snapshot_id).await {
            Ok(dir) if is_disk_only => sandbox.stage_machine_snapshot(&dir, &environment).await,
            Ok(dir) => {
                sandbox
                    .stage_snapshot(&dir, is_captured.then_some(capture.as_path()))
                    .await
            }
            Err(err) => Err(err),
        };
        sandbox.discard_capture(&capture).await;
        self.compact_behind(&sandbox, MAX_MEMORY_CHAIN);
        let staged = match staged {
            Ok(staged) => staged,
            Err(err) => {
                self.snapshots.abandon(&snapshot_id).await;
                return Err(err);
            }
        };
        let snapshot = match self
            .snapshots
            .publish(&snapshot_id, staged, expiration_secs)
            .await
        {
            Ok(snapshot) => snapshot,
            Err(err) => {
                self.snapshots.abandon(&snapshot_id).await;
                return Err(err);
            }
        };

        // Applied as the snapshot lands rather than on a timer: this is the
        // one moment the count grows, so it is the moment to bound it.
        self.snapshots
            .retain_newest(sandbox_id, snapshots.keep_last, snapshots.is_evicted_kept)
            .await;
        self.emit(&sandbox, EVENT_SNAPSHOT_CREATED, &snapshot.id)
            .await;
        tracing::info!(
            size_bytes = snapshot.size_bytes,
            took_ms = started.elapsed().as_millis() as u64,
            "snapshot created"
        );
        Ok(snapshot)
    }

    /// Creates a sandbox by restoring a snapshot object.
    ///
    /// The template comes from the snapshot, and the machine restores at the
    /// shape it was taken with: a different shape is reached once it runs, as
    /// a fork's is, and one it cannot reach that way is refused up front.
    ///
    /// Memory this node cannot restore is discarded, as `memory` allows, and
    /// the snapshot's disk boots cold.
    ///
    /// Detached, as a create is.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_from_snapshot(
        &self,
        id: String,
        snapshot_id: String,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
        memory: SavedMemory,
    ) -> Result<common::Sandbox, Status> {
        self.detached(move |manager| async move {
            manager
                .create_from_snapshot_now(
                    id,
                    &snapshot_id,
                    policy,
                    tags,
                    node_id,
                    name,
                    request_id,
                    &memory,
                )
                .await
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all, fields(sandbox = %id, snapshot = %snapshot_id))]
    async fn create_from_snapshot_now(
        &self,
        id: String,
        snapshot_id: &str,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
        memory: &SavedMemory,
    ) -> Result<common::Sandbox, Status> {
        let manifest = self.snapshots.manifest_for_restore(snapshot_id).await?;
        let mut policy = policy;
        policy.bandwidth = Some(self.config.bandwidth.resolve(policy.bandwidth.as_ref())?);
        policy.disk_io = self
            .config
            .disk_io
            .resolve(policy.disk_io.as_ref(), manifest.hypervisor()?)?;
        if manifest.is_disk_only {
            return self
                .create_from_disk_snapshot(id, &manifest, policy, tags, node_id, name, request_id)
                .await;
        }
        let wanted = policy.resources.clone().unwrap_or_default();
        let hypervisor = manifest.hypervisor()?;
        let mut discarded = self.memory_to_discard(
            &format!("snapshot {snapshot_id}"),
            hypervisor,
            &manifest.hypervisor_version,
            memory,
        )?;
        let from = RestoredShape {
            hypervisor,
            guest_os: burrow_vmm::GuestOs::from_record(&manifest.guest_os).unwrap_or_default(),
            vcpus: manifest.vcpus,
            max_vcpus: manifest.max_vcpus.max(manifest.vcpus),
            mem_mib: manifest.mem_mib,
            boot_mem_mib: manifest.boot_mem_mib,
            max_mem_mib: manifest.max_mem_mib,
            disk_mib: manifest.disk_mib,
            cpu_floor_millis: burrow_common::cpu::cap_millis(wanted.cpus)
                .max(burrow_common::cpu::cap_millis(wanted.reserved_cpus)),
        };
        let reshape = plan_reshape(
            &format!("a sandbox created from snapshot {snapshot_id}"),
            &from,
            &wanted,
        )?;
        if reshape.mem_mib.is_some_and(|mib| mib > from.mem_mib)
            && let Some(why) = no_virtio_mem(&self.snapshots.path(snapshot_id)).await
        {
            return Err(Status::failed_precondition(why));
        }
        // Written back so the record, the cgroup and any later restore all
        // describe the machine the snapshot actually holds, until the
        // reshape below moves it.
        policy.resources = Some(manifest.resources(policy.resources.take().unwrap_or_default()));
        let shape = policy.resources.clone().unwrap_or_default();
        let growth = self
            .admit_growth(
                &node_id,
                "create a sandbox from a snapshot",
                hypervisor,
                &shape,
                &reshape.applied(shape.clone()),
            )
            .await?;
        let _slot = self.hold_slot(&id, &hypervisor.to_string()).await?;

        {
            let sandboxes = self.sandboxes.lock().await;
            let mut creating = self.creating.lock().await;
            if sandboxes.contains_key(&id) || creating.contains_key(&id) {
                return Err(Status::already_exists(format!("sandbox {id} exists")));
            }
            creating.insert(id.clone(), FIRST_GENERATION);
        }
        if discarded.is_none()
            && !self.inspection_ca_for(&policy).is_empty()
            && let Err(err) = self.require_inspection_root(&id, &manifest.inspection_root)
        {
            self.creating.lock().await.remove(&id);
            return Err(err);
        }
        let source = || RestoreSource::Snapshot {
            id: snapshot_id,
            template: manifest.template.clone(),
            build_digest: manifest.build_digest.clone(),
            hypervisor,
            disk_mib: manifest.disk_mib,
            kernel: manifest.kernel(),
            guest_cpu: crate::cpuid::guest_of(&manifest.cpu),
        };
        let provision = |discarded: Option<String>| {
            let (id, policy, tags) = (id.clone(), policy.clone(), tags.clone());
            let (node_id, name) = (node_id.clone(), name.clone());
            async move {
                self.provision_restored(
                    source(),
                    id,
                    policy,
                    tags,
                    node_id,
                    name,
                    Vec::new(),
                    discarded.as_deref(),
                )
                .await
            }
        };
        let provisioned = match provision(discarded.clone()).await {
            Err(err) if discarded.is_none() && is_unloadable(&err) => match memory.discard(format!(
                "snapshot {snapshot_id}'s memory could not be loaded by {hypervisor} {}: {}",
                self.config.version(hypervisor),
                err.message()
            )) {
                Ok(reason) => {
                    discarded = reason;
                    provision(discarded.clone()).await
                }
                Err(refused) => Err(refused),
            },
            provisioned => provisioned,
        };
        let registered = match provisioned {
            Ok((sandbox, disk)) => {
                sandbox.base_record.lock().unwrap().create_request_id = request_id;
                self.register_or_discard(&sandbox, disk)
                    .await
                    .map(|()| sandbox)
            }
            Err(err) => Err(err),
        };
        self.creating.lock().await.remove(&id);
        let sandbox = registered?;
        if discarded.is_some() {
            self.boot_discarded(&sandbox).await?;
        }
        if let Err(err) = self.apply_reshape(&sandbox, reshape, growth).await {
            self.discard_restored(&sandbox).await;
            return Err(err);
        }

        self.emit_behind(&sandbox, EVENT_CREATED, &format!("snapshot:{snapshot_id}"));
        match &discarded {
            Some(reason) => self.emit_behind(&sandbox, EVENT_MEMORY_DISCARDED, reason),
            None => self.open_session_behind(&sandbox, STARTED_RESTORE, None),
        }
        let record = sandbox.record();
        self.persist(&sandbox).await;
        // The snapshot has just proved itself worth keeping.
        self.snapshots.touch(snapshot_id).await;
        self.compact_behind(&sandbox, MAX_RESTORED_CHAIN);
        tracing::info!(
            is_memory_discarded = discarded.is_some(),
            "sandbox created from a snapshot"
        );
        Ok(record)
    }

    /// Boots a sandbox [`Self::provision_restored`] left stopped with its
    /// memory discarded, and drops it when the boot fails.
    async fn boot_discarded(&self, sandbox: &Arc<RunningSandbox>) -> Result<(), Status> {
        if let Err(err) = self.start_now(sandbox.id(), BootKernel::Kept).await {
            self.discard_restored(sandbox).await;
            return Err(err);
        }
        Ok(())
    }

    /// Creates a sandbox from a macOS machine's disk snapshot by booting it
    /// cold, as a create from a template does, at the shape it was taken
    /// with.
    #[allow(clippy::too_many_arguments)]
    async fn create_from_disk_snapshot(
        &self,
        id: String,
        manifest: &crate::snapshot::Manifest,
        policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        request_id: String,
    ) -> Result<common::Sandbox, Status> {
        let snapshot_id = &manifest.id;
        let dir = self.snapshots.machine_dir(snapshot_id).await?;
        let mut policy = policy;
        let environment =
            crate::oci::sandbox_environment(&self.config.data_dir, &dir, &manifest.template).await;
        let from = RestoredShape {
            hypervisor: manifest.hypervisor()?,
            guest_os: environment
                .machine()
                .map_or_else(|_| Default::default(), |(_, os)| os),
            vcpus: manifest.vcpus,
            max_vcpus: manifest.max_vcpus.max(manifest.vcpus),
            mem_mib: manifest.mem_mib,
            boot_mem_mib: manifest.boot_mem_mib,
            max_mem_mib: manifest.max_mem_mib,
            disk_mib: manifest.disk_mib,
            cpu_floor_millis: 0,
        };
        plan_reshape(
            &format!("a sandbox created from snapshot {snapshot_id}"),
            &from,
            &policy.resources.clone().unwrap_or_default(),
        )?;
        policy.resources = Some(manifest.resources(policy.resources.take().unwrap_or_default()));
        let record = self
            .create_seeded(
                id,
                crate::template::key_of(&manifest.build_digest).unwrap_or_default(),
                policy,
                tags,
                node_id,
                Some(Seed::Machine(&dir)),
                name,
                request_id,
                manifest.template.clone(),
                "",
            )
            .await?;
        self.snapshots.touch(snapshot_id).await;
        tracing::info!(
            snapshot = snapshot_id,
            sandbox = record.id,
            "sandbox booted from a disk snapshot"
        );
        Ok(record)
    }

    /// Creates a sandbox from another's current state.
    ///
    /// A running source is checkpointed first, so the child starts from the
    /// state the caller could observe; a suspended one is forked from the
    /// snapshot it already has. Either way the source is left as it was found.
    ///
    /// The child is built by restoring the copied snapshot rather than booting:
    /// the point of a fork is to arrive with the source's processes and memory,
    /// which a cold boot would discard. It restores at the source's shape and
    /// is resized live to the one asked for before it is handed back.
    ///
    /// Detached, as a create is: a caller that gives up mid-resize leaves no
    /// child half made.
    pub async fn fork(
        &self,
        source_id: &str,
        child_id: String,
        policy: Option<common::Policy>,
        node_id: String,
        name: String,
        memory: SavedMemory,
    ) -> Result<common::Sandbox, Status> {
        let source_id = source_id.to_string();
        self.detached(move |manager| async move {
            manager
                .fork_now(&source_id, child_id, policy, node_id, name, &memory)
                .await
        })
        .await
    }

    #[tracing::instrument(skip_all, fields(source = %source_id, sandbox = %child_id))]
    async fn fork_now(
        &self,
        source_id: &str,
        child_id: String,
        policy: Option<common::Policy>,
        node_id: String,
        name: String,
        memory: &SavedMemory,
    ) -> Result<common::Sandbox, Status> {
        let began = std::time::Instant::now();
        self.require_settled(source_id)?;
        let source = self.get(source_id).await?;
        if crate::macnode::is_macos(source.guest_os()) {
            return self
                .detached(move |manager| async move {
                    manager
                        .fork_mac(&source, child_id, policy, node_id, name)
                        .await
                })
                .await;
        }

        // Claimed the same way a create claims one, and before any state is
        // captured: two forks naming the same child would otherwise share a
        // lease, a tap and a working directory.
        {
            let sandboxes = self.sandboxes.lock().await;
            let mut creating = self.creating.lock().await;
            if sandboxes.contains_key(&child_id) || creating.contains_key(&child_id) {
                return Err(Status::already_exists(format!("sandbox {child_id} exists")));
            }
            creating.insert(child_id.clone(), FIRST_GENERATION);
        }

        let forked = self
            .fork_inner(&source, child_id.clone(), policy, node_id, name, memory)
            .await;
        // After the child has linked the chain it restores from, so a flatten
        // the capture made due stays off the fork's critical path.
        self.compact_behind(&source, MAX_MEMORY_CHAIN);
        // The child has its own address and its own policy, neither of which
        // the ruleset knows about until now.
        let registered = match forked {
            Ok((sandbox, disk, growth, reshape, discarded)) => {
                let chosen = source.base_record.lock().unwrap().chosen_kernel.clone();
                sandbox.base_record.lock().unwrap().chosen_kernel = chosen;
                self.register_or_discard(&sandbox, disk)
                    .await
                    .map(|()| (sandbox, growth, reshape, discarded))
            }
            Err(err) => Err(err),
        };
        self.creating.lock().await.remove(&child_id);
        let (sandbox, growth, reshape, discarded) = registered?;
        if discarded.is_some() {
            self.boot_discarded(&sandbox).await?;
        }
        if let Err(err) = self.apply_reshape(&sandbox, reshape, growth).await {
            self.discard_restored(&sandbox).await;
            return Err(err);
        }

        self.emit_behind(&sandbox, EVENT_CREATED, &format!("fork:{source_id}"));
        match &discarded {
            Some(reason) => self.emit_behind(&sandbox, EVENT_MEMORY_DISCARDED, reason),
            None => self.open_session_behind(&sandbox, STARTED_RESTORE, None),
        }
        let record = sandbox.record();
        // The child's chain is its source's, flattened only once it suspends
        // or forks past [`MAX_MEMORY_CHAIN`]: most children are gone before
        // then, and a flatten now would be a merge and an fsync for nothing.
        self.persist(&sandbox).await;
        tracing::info!(
            source = source_id,
            sandbox = child_id,
            total_ms = began.elapsed().as_millis() as u64,
            "sandbox forked"
        );
        Ok(record)
    }

    /// Forks a macOS sandbox by its disk: a clone of its machine with a new
    /// identity, booted cold on this Mac and counted against its guests. Its
    /// memory stays behind, since the framework restores a saved state only
    /// into the machine it was saved from, and into one at a time.
    async fn fork_mac(
        &self,
        source: &Arc<RunningSandbox>,
        child_id: String,
        policy: Option<common::Policy>,
        node_id: String,
        name: String,
    ) -> Result<common::Sandbox, Status> {
        let source_id = source.id().to_string();
        let state = source.state.load(std::sync::atomic::Ordering::Relaxed);
        if ![
            common::SandboxState::Running,
            common::SandboxState::Suspended,
            common::SandboxState::Stopped,
        ]
        .iter()
        .any(|allowed| *allowed as i32 == state)
        {
            return Err(Status::failed_precondition(
                "only a running, suspended or shut-down macOS sandbox can be forked",
            ));
        }
        let (mut policy, wanted, tags) = Self::fork_policy(source, policy);
        policy.bandwidth = Some(self.config.bandwidth.resolve(policy.bandwidth.as_ref())?);
        policy.disk_io = self
            .config
            .disk_io
            .resolve(policy.disk_io.as_ref(), source.hypervisor)?;
        if let Some(wanted) = &wanted {
            plan_reshape("a fork", &source.restored_shape(), wanted)?;
        }
        let _slot = self
            .hold_slot(&child_id, &source.hypervisor.to_string())
            .await?;
        let staged = self
            .config
            .sandbox_dir(&format!(".fork-{child_id}"), source.hypervisor);
        let _ = tokio::fs::remove_dir_all(&staged).await;
        let environment = self.environment_of(source).await;
        let created = async {
            source.capture_machine(&staged, &environment).await?;
            self.create_seeded(
                child_id.clone(),
                source.build().to_string(),
                policy,
                tags,
                node_id,
                Some(Seed::Machine(&staged)),
                name,
                String::new(),
                source.template_ref(),
                "",
            )
            .await
        }
        .await;
        let _ = tokio::fs::remove_dir_all(&staged).await;
        let record = created?;
        tracing::info!(
            source = source_id,
            sandbox = child_id,
            "macOS sandbox forked by its disk"
        );
        Ok(record)
    }

    /// The child's policy and tags: the source's, with each section an
    /// override names replaced, and the machine shape it asked for apart.
    fn fork_policy(
        source: &RunningSandbox,
        policy: Option<common::Policy>,
    ) -> (
        common::Policy,
        Option<common::ResourcePolicy>,
        HashMap<String, String>,
    ) {
        let (mut inherited, tags) = {
            let record = source.base_record.lock().unwrap();
            (
                record.policy.clone().unwrap_or_default(),
                record.tags.clone(),
            )
        };
        // A fork copies the source's own disk and memory. A volume is separate
        // storage with an identity of its own, so it is not copied and its
        // mount is not inherited: a writable volume admits one sandbox, and a
        // child that inherited the mount could only ever be refused. Mount it
        // on the child explicitly once the source has let go.
        inherited.volumes.clear();
        // Inherited unless overridden, including the network policy and the
        // tags: a fork is meant to be the same sandbox again.
        match policy {
            None => (inherited, None, tags),
            Some(mut over) => {
                let wanted = over.resources.take();
                over.resources = inherited.resources;
                // Section by section, because the sections are independent
                // policies that happen to travel together: a child given only
                // an exec policy asked to change exec, not to be stripped of
                // the egress allowlist its source was built with.
                over.network = over.network.or(inherited.network);
                over.exec = over.exec.or(inherited.exec);
                over.fs = over.fs.or(inherited.fs);
                over.lifetime = over.lifetime.or(inherited.lifetime);
                over.snapshots = over.snapshots.or(inherited.snapshots);
                over.bandwidth = match (over.bandwidth, inherited.bandwidth) {
                    (Some(asked), Some(inherited)) => Some(common::BandwidthPolicy {
                        egress: asked.egress.or(inherited.egress),
                        ingress: asked.ingress.or(inherited.ingress),
                    }),
                    (asked, inherited) => asked.or(inherited),
                };
                over.disk_io = match (over.disk_io, inherited.disk_io) {
                    (Some(asked), Some(inherited)) => {
                        let bytes =
                            match asked.bytes_per_sec.is_some() || asked.burst_bytes.is_some() {
                                true => &asked,
                                false => &inherited,
                            };
                        let ops = match asked.ops_per_sec.is_some() || asked.burst_ops.is_some() {
                            true => &asked,
                            false => &inherited,
                        };
                        Some(common::DiskIoPolicy {
                            bytes_per_sec: bytes.bytes_per_sec,
                            burst_bytes: bytes.burst_bytes,
                            ops_per_sec: ops.ops_per_sec,
                            burst_ops: ops.burst_ops,
                        })
                    }
                    (asked, inherited) => asked.or(inherited),
                };
                over.is_console_verbose |= inherited.is_console_verbose;
                if over.networks.is_empty() {
                    over.networks = inherited.networks;
                }
                (over, wanted, tags)
            }
        }
    }

    /// Holds what a restored sandbox grows by once it runs, from `from` to
    /// `to`, refusing a node without room for it before anything is restored.
    async fn admit_growth(
        &self,
        node_id: &str,
        what: &str,
        hypervisor: Hypervisor,
        from: &common::ResourcePolicy,
        to: &common::ResourcePolicy,
    ) -> Result<Admitted, Status> {
        let cap = |mib: u32| self.config.memory_ceiling_mib(hypervisor, mib);
        self.admit_memory(cap(from.mem_mib), cap(to.mem_mib))?;
        Ok(Admitted {
            _disk: self
                .admit_disk(
                    node_id,
                    what,
                    u64::from(to.disk_mib.saturating_sub(from.disk_mib)) * burrow_common::disk::MIB,
                )
                .await?,
            _cpu: self
                .hold_cpu(charge_of(to).saturating_sub(charge_of(from)))
                .await?,
        })
    }

    /// Makes a restored sandbox the shape it was asked for, through the
    /// resize a running sandbox takes. Anything short of the whole change
    /// done live is a failure.
    /// `growth` holds what it grows by until the resize takes it again.
    async fn apply_reshape(
        &self,
        sandbox: &Arc<RunningSandbox>,
        reshape: Reshape,
        growth: Admitted,
    ) -> Result<(), Status> {
        if reshape.is_empty() {
            return Ok(());
        }
        let id = sandbox.id();
        // A guest that never woke takes no memory or vCPUs, and its device
        // requests would be left waiting on it.
        sandbox.await_handshake().await?;
        drop(growth);
        if let Some(mib) = reshape.disk_mib {
            let (change, _, reason) = self.resize_disk(sandbox, mib).await?;
            if !matches!(change, ResourceChange::Live | ResourceChange::Unchanged) {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id}'s disk could not grow to {mib} MiB while it runs: {reason}"
                )));
            }
        }
        if reshape.vcpus.is_none() && reshape.mem_mib.is_none() {
            return Ok(());
        }
        let limits = sandbox.spec.lock().unwrap().limits.clone();
        let (vcpus, mem_mib) = self
            .reshape(
                sandbox,
                reshape.vcpus,
                reshape.mem_mib,
                limits.cpu_max_millis,
                limits.cpu_reserve_millis,
            )
            .await?;
        for (what, outcome) in [("vcpus", vcpus), ("memory", mem_mib)] {
            if let Some(outcome) = outcome
                && !matches!(
                    ResourceChange::try_from(outcome.change),
                    Ok(ResourceChange::Live | ResourceChange::Unchanged)
                )
            {
                return Err(Status::failed_precondition(format!(
                    "sandbox {id}'s {what} could not change from {} to the {} asked for while it \
                     runs, reaching {}: {}",
                    outcome.previous,
                    match what {
                        "vcpus" => reshape.vcpus,
                        _ => reshape.mem_mib,
                    }
                    .unwrap_or_default(),
                    outcome.value,
                    outcome.reason
                )));
            }
        }
        Ok(())
    }

    /// Drops a restored sandbox whose change of shape failed, as though it
    /// had never been made.
    async fn discard_restored(&self, sandbox: &Arc<RunningSandbox>) {
        self.sandboxes.lock().await.remove(sandbox.id());
        if let Err(err) = self.tear_down(Arc::clone(sandbox)).await {
            tracing::warn!(sandbox = sandbox.id(), %err, "could not release a sandbox whose resize failed");
        }
    }

    /// The part of a fork that runs with the child's id already claimed.
    #[allow(clippy::type_complexity)]
    async fn fork_inner(
        &self,
        source: &Arc<RunningSandbox>,
        child_id: String,
        policy: Option<common::Policy>,
        node_id: String,
        name: String,
        memory: &SavedMemory,
    ) -> Result<
        (
            Arc<RunningSandbox>,
            Admitted,
            Admitted,
            Reshape,
            Option<String>,
        ),
        Status,
    > {
        let is_captured = source.is_running();
        if !is_captured
            && source.state.load(std::sync::atomic::Ordering::Relaxed)
                != common::SandboxState::Suspended as i32
        {
            return Err(Status::failed_precondition(
                "only a running or suspended sandbox can be forked",
            ));
        }
        // A running source's memory is captured by this node's own VMM; a
        // suspended one's is whatever build last suspended it.
        let discarded = match is_captured {
            true => None,
            false => {
                let written = source
                    .base_record
                    .lock()
                    .unwrap()
                    .hypervisor_version
                    .clone();
                self.memory_to_discard(
                    &format!("sandbox {}'s memory", source.id()),
                    source.hypervisor,
                    &written,
                    memory,
                )?
            }
        };
        let (mut policy, wanted, tags) = Self::fork_policy(source, policy);
        policy.bandwidth = Some(self.config.bandwidth.resolve(policy.bandwidth.as_ref())?);
        policy.disk_io = self
            .config
            .disk_io
            .resolve(policy.disk_io.as_ref(), source.hypervisor)?;
        // The child restores at the source's shape, which Firecracker takes
        // from the snapshot, and is changed once it runs. Whatever cannot
        // change then is refused here, before the source is paused.
        let from = source.restored_shape();
        let reshape = match &wanted {
            Some(wanted) => plan_reshape("a fork", &from, wanted)?,
            None => Reshape::default(),
        };
        if reshape.mem_mib.is_some_and(|mib| mib > from.mem_mib)
            && let Some(why) = no_virtio_mem(&source.workdir).await
        {
            return Err(Status::failed_precondition(why));
        }
        if !self.inspection_ca_for(&policy).is_empty() {
            let parent = source
                .base_record
                .lock()
                .unwrap()
                .inspection_root_fingerprint
                .clone();
            self.require_inspection_root(&child_id, &parent)?;
        }
        let shape = common::ResourcePolicy {
            vcpus: from.vcpus,
            mem_mib: from.mem_mib,
            disk_mib: from.disk_mib,
            ..policy.resources.clone().unwrap_or_default()
        };
        let growth = self
            .admit_growth(
                &node_id,
                "fork a sandbox",
                source.hypervisor,
                &shape,
                &reshape.applied(shape.clone()),
            )
            .await?;

        // A running source has state in memory that its snapshot does not
        // hold; capturing it is the whole difference between forking a sandbox
        // and cloning its last suspend.
        let capture = source.workdir.join(format!(".capture-{child_id}"));
        // Not synced: the source runs on with its page cache, and the child
        // restores the memory that holds it with the disk cloned beside it,
        // so neither depends on the guest having written it back. On
        // Firecracker, whose disks are cached on the host, a sync is a host
        // fsync that waits behind every other write on the data directory.
        if is_captured {
            self.write_state(source, Some(&capture), &[], false).await?;
        }
        let restored = self
            .provision_restored(
                RestoreSource::Sandbox(source, is_captured.then(|| capture.clone())),
                child_id,
                policy,
                tags,
                node_id,
                name,
                Vec::new(),
                discarded.as_deref(),
            )
            .await;
        source.discard_capture(&capture).await;
        let (sandbox, admitted) = restored?;
        Ok((sandbox, admitted, growth, reshape, discarded))
    }

    /// Builds a VM that starts by restoring state rather than booting: its own
    /// lease, tap and working directory, with a copy of someone else's snapshot
    /// staged into it.
    ///
    /// Shared by forking a sandbox and creating from a snapshot object: the two
    /// differ only in where the bytes come from, and everything after staging
    /// is the same restore, the same re-addressing handshake and the same
    /// record.
    ///
    /// Links the template's prefetch plan into a restore's working directory,
    /// returning whether there is one to use. A plan is an optimisation, so a
    /// missing or unlinkable one costs faults rather than the restore.
    async fn link_prefetch_plan(
        &self,
        template: &str,
        hypervisor: Hypervisor,
        resources: &common::ResourcePolicy,
        workdir: &Path,
    ) -> bool {
        let dest = workdir.join(crate::warm::PREFETCH_PLAN);
        if tokio::fs::try_exists(&dest).await.unwrap_or(false) {
            return true;
        }
        let shape = crate::warm::Shape::wanted(resources);
        let Some(warm) =
            crate::warm::find(&self.config.builds_dir(), template, hypervisor, shape).await
        else {
            return false;
        };
        let plan = warm.dir.join(crate::warm::PREFETCH_PLAN);
        tokio::fs::hard_link(&plan, &dest).await.is_ok()
            || tokio::fs::copy(&plan, &dest).await.is_ok()
    }

    /// Flattens a sandbox's chain behind the call when it is longer than
    /// `depth`.
    fn compact_behind(&self, sandbox: &Arc<RunningSandbox>, depth: usize) {
        let sandbox = Arc::clone(sandbox);
        tokio::spawn(async move { sandbox.compact_past(depth).await });
    }

    /// With `discarded`, why the source's memory cannot be restored: its
    /// files are staged as for a restore, the memory is dropped, and the
    /// sandbox is left stopped on the disk for [`Self::start_now`] to boot.
    #[allow(clippy::too_many_arguments)]
    async fn provision_restored(
        &self,
        source: RestoreSource<'_>,
        id: String,
        mut policy: common::Policy,
        tags: HashMap<String, String>,
        node_id: String,
        name: String,
        public_ips: Vec<common::PublicIp>,
        discarded: Option<&str>,
    ) -> Result<(Arc<RunningSandbox>, Admitted), Status> {
        let began = std::time::Instant::now();
        let mut phases = burrow_vmm::Phases::start();
        // State restores only under the hypervisor that wrote it, so the
        // source decides, whatever the template says now.
        let hypervisor = source.hypervisor()?;
        self.require_hypervisor(hypervisor)?;
        let capabilities = self.config.capabilities(hypervisor);
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        let mut resources = policy.resources.clone().unwrap_or_default();
        self.require_nested_virt(hypervisor, &resources)?;
        // A restored sandbox gets a disk of its source's size, provisioned
        // like a created one's. An adopt is charged here too, after its claim
        // in the store, which a refusal hands back.
        resources.disk_mib = source.disk_mib();
        policy.resources = Some(resources.clone());
        let what = match source {
            RestoreSource::Sandbox(..) => "fork a sandbox",
            RestoreSource::Snapshot { .. } => "create a sandbox from a snapshot",
            RestoreSource::Stored { .. } => "adopt a sandbox",
        };
        let disk = Admitted {
            _disk: self
                .admit_disk(
                    &node_id,
                    what,
                    u64::from(resources.disk_mib) * burrow_common::disk::MIB,
                )
                .await?,
            _cpu: self.admit_new_cpu(&resources).await?,
        };
        // A sandbox's own stored state was captured with its volumes attached,
        // and restores with them. Any other was captured without, so they
        // could only arrive by hotplug.
        let is_attached = matches!(source, RestoreSource::Stored { .. });
        if !capabilities.is_drive_hotplug_supported
            && !is_attached
            && crate::volume::block_mounts(&policy.volumes)
                .next()
                .is_some()
        {
            return Err(Status::failed_precondition(format!(
                "{hypervisor} cannot attach a volume to a restored sandbox; create one from the \
                 template with the volume instead"
            )));
        }

        // A restored sandbox mounts volumes exactly as a created one does. It
        // used to take them only as far as the spec and the handshake, which
        // told the guest to mount devices no one had attached and left the
        // volume unclaimed, so a second sandbox could take it writable at the
        // same time. Claimed first, for the reason the create path gives: a
        // conflict must fail before there is a tap or an address to give back.
        crate::volume::validate_mounts(&policy.volumes)?;
        self.require_volumes(&policy.volumes)?;
        let guest_os = match &source {
            RestoreSource::Sandbox(source, _) => {
                burrow_vmm::GuestOs::from_record(&source.record().guest_os).unwrap_or_default()
            }
            RestoreSource::Stored { manifest, .. } => manifest
                .image
                .machine()
                .map_or_else(|_| Default::default(), |(_, os)| os),
            _ => self
                .image_environment(&source.build())
                .await
                .machine()
                .map_or_else(|_| Default::default(), |(_, os)| os),
        };
        self.claim_volumes(&id, &policy.volumes, guest_os).await?;
        let mut guard = Provisioning::new(self, &id, &workdir);
        let sources = match self.volume_sources(&mut policy.volumes, is_attached).await {
            Ok(sources) => sources,
            Err(err) => return Err(guard.fail(err).await),
        };

        phases.mark("checks");
        let lease = match self.allocate_lease(&id).await {
            Ok(lease) => lease,
            Err(err) => return Err(guard.fail(err).await),
        };

        let stage = async {
            if tokio::fs::try_exists(&workdir).await.unwrap_or(false) {
                tokio::fs::remove_dir_all(&workdir)
                    .await
                    .map_err(|err| Status::internal(format!("clearing the workdir: {err}")))?;
            }
            tokio::fs::create_dir_all(&workdir)
                .await
                .map_err(|err| Status::internal(format!("creating the workdir: {err}")))?;
            // Every source brings the output of the commands its guest
            // remembers.
            let logs_dir = self.config.command_logs_dir(&id);
            let _ = tokio::fs::remove_dir_all(&logs_dir).await;
            let (chain, arriving) = source
                .stage_into(&self.snapshots, &workdir, &logs_dir)
                .await?;
            // A TPM guest's copy brings its TPM, which goes to this sandbox's
            // own state directory before anything is the jail's.
            let is_tpm = crate::tpm::take(&workdir, &self.config.tpm_dir(&id)).await?;
            // Linked in the same shape as a create's, so the guest sees the
            // same devices in the same order as the handshake describes.
            for ((index, mount), source) in
                crate::volume::block_mounts(&policy.volumes).zip(&sources)
            {
                let dest = workdir.join(crate::sandbox::volume_image(index));
                let _ = tokio::fs::remove_file(&dest).await;
                tokio::fs::hard_link(source, &dest).await.map_err(|err| {
                    Status::internal(format!("attaching volume {}: {err}", mount.volume))
                })?;
            }
            if let Some(owner) = self.config.jail_owner(hypervisor, lease.block) {
                // Both a fork and a snapshot restore hard-link only the
                // template's own kernel and rootfs; the snapshot state, the
                // memory chain and the root disk are copies (or reflinks)
                // made just for this sandbox, so they still need the chown. A
                // read-only volume mount is a link into the volume store and is
                // left alone, for the reason [`grant_to_jail`] spells out.
                let mut shared = crate::boot::shared();
                // A fork links its source's memory chain rather than copying
                // it. Those inodes stay the source's, and reach this VMM
                // through the page-fault handler or a copy of its own; a
                // snapshot restore copies its chain and the copies are this
                // sandbox's to own.
                if matches!(source, RestoreSource::Sandbox(..)) {
                    shared.extend(chain.iter().cloned());
                }
                for (index, mount) in crate::volume::block_mounts(&policy.volumes) {
                    if mount.is_read_only {
                        shared.insert(crate::sandbox::volume_image(index));
                    }
                }
                self.remember_volume_owners(&policy.volumes).await;
                grant_to_jail(&workdir, owner, &shared)
                    .await
                    .map_err(|err| Status::internal(format!("preparing the jail: {err}")))?;
            }
            Ok::<_, Status>((chain, arriving, is_tpm))
        };

        phases.mark("ipam");
        // The rules need only the lease, the tap's name and the policy, so
        // they land alongside the staging; see the warm create.
        let tap_name = match capabilities.is_tap_networked {
            true => tap::tap_name(&lease),
            false => String::new(),
        };
        let ruled = Ruled {
            id: id.clone(),
            tap: tap_name.clone(),
            lease,
            hypervisor,
            record: common::Sandbox {
                id: id.clone(),
                state: common::SandboxState::Running as i32,
                policy: Some(policy.clone()),
                guest_ip: lease.guest_ip.to_string(),
                public_ips: public_ips.clone(),
                ..Default::default()
            },
            rules: Rules::Own,
        };
        guard.tap = Some(tap_name.clone()).filter(|name| !name.is_empty());
        let ((staged, stage_ms), (tap, tap_ms), (rules, rules_ms)) = tokio::join!(
            timed(stage),
            timed(tap::create(
                &lease,
                capabilities.is_tap_multi_queue,
                self.config.jail_owner(hypervisor, lease.block)
            )),
            timed(self.rule_ahead(ruled))
        );
        phases.mark("stage");
        phases.add("files", stage_ms);
        phases.add("tap", tap_ms);
        phases.add("rules", rules_ms);
        if let Err(err) = rules {
            return Err(guard.fail(err).await);
        }
        let (chain, mut arriving, is_tpm) = match staged {
            Ok(staged) => staged,
            Err(err) => return Err(guard.fail(err).await),
        };
        let kernel = match crate::kernels::require_saved(&workdir, source.kernel().as_ref()).await {
            Ok(kernel) => kernel,
            Err(err) => return Err(guard.fail(err).await),
        };
        // Without the page-fault handler the guest cannot take memory as it
        // faults, so a base still arriving is waited for in full.
        if !capabilities.is_lazy_memory_supported
            && discarded.is_none()
            && let Some(hydrator) = arriving.take()
        {
            hydrator.wait().await;
        }
        if let Err(err) = tap {
            return Err(guard
                .fail(Status::internal(format!("tap setup: {err}")))
                .await);
        }

        // No volumes in the spec, exactly as a warm create's restore describes
        // none: firecracker takes a restored VM's drives from the snapshot, and
        // the snapshot this is restoring was taken without them. They are
        // hotplugged below instead, before the handshake that tells the guest
        // to rescan for them.
        let environment = match &source {
            RestoreSource::Stored { manifest, .. } => crate::oci::ImageEnvironment {
                systemd: manifest.is_systemd,
                ..manifest.image.clone()
            },
            _ => self.image_environment(&source.build()).await,
        };
        let mut spec = crate::spec::sandbox(
            &self.config,
            &crate::spec::Guest {
                id: &id,
                workdir: &workdir,
                hypervisor,
                guest_os,
                lease: &lease,
                tap: &tap_name,
            },
            &crate::spec::Sandbox {
                resources: &resources,
                volumes: match is_attached {
                    true => &policy.volumes,
                    false => &[],
                },
                systemd: environment.booted_systemd(),
                is_console_verbose: policy.is_console_verbose,
                is_tpm,
                display: environment.display,
                bandwidth: crate::bandwidth::of(Some(&policy)),
                disk_io: crate::diskio::of(Some(&policy)),
            },
        );
        if let Some(reason) = discarded {
            guard.keep();
            let record = common::Sandbox {
                id: id.clone(),
                node_id,
                template: source.template_ref(),
                build_digest: crate::template::record_digest(&source.build()),
                state: common::SandboxState::Stopped as i32,
                policy: Some(policy),
                created_at_unix_ms: burrow_common::unix_now_ms(),
                tags,
                name,
                guest_ip: lease.guest_ip.to_string(),
                hypervisor: hypervisor.to_string(),
                guest_os: guest_os.as_str().to_string(),
                kernel,
                public_ips,
                is_tpm,
                display: environment.display.map(crate::oci::Display::to_proto),
                is_memory_discarded: true,
                memory_discarded_reason: reason.to_string(),
                ..Default::default()
            };
            let sandbox = Arc::new(RunningSandbox {
                id: id.clone(),
                build: build_key(&record),
                hypervisor,
                generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
                base_record: std::sync::Mutex::new(record),
                state: std::sync::atomic::AtomicI32::new(common::SandboxState::Stopped as i32),
                vm: Mutex::new(None),
                spec: std::sync::Mutex::new(spec),
                last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
                suspended_at: std::sync::atomic::AtomicI64::new(0),
                agent_channel: Mutex::new(None),
                agent_features: Mutex::new(None),
                agent_timeout: self.config.agent_timeout(guest_os),
                handshake: settled(),
                memory_chain: Mutex::new(chain),
                usage: std::sync::Mutex::new(Usage::default()),
                session: std::sync::Mutex::new(None),
                durable: Default::default(),
                logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                    &self.config.command_logs_dir(&id),
                    self.config.command_log_rotation,
                )),
                workdir,
                lease,
                tap: tap_name,
            });
            *sandbox.durable.hydration.lock().unwrap() = arriving;
            sandbox.discard_memory().await;
            tracing::warn!(
                sandbox = id,
                reason,
                "booting a restored sandbox on its disk; its memory cannot be restored here"
            );
            return Ok((sandbox, disk));
        }
        // The template's plan names the pages its agent touches on the way to
        // a usable handshake, which is the same code whether the guest was
        // just warmed or has been running for an hour, and the offsets hold
        // across a chain, since every layer is laid out as the base is. A
        // fork or a snapshot restore would otherwise take those pages one
        // stalled vCPU at a time.
        if capabilities.is_lazy_memory_supported {
            let linked = self
                .link_prefetch_plan(&source.build(), hypervisor, &resources, &workdir)
                .await;
            let merged = matches!(source, RestoreSource::Stored { .. })
                && crate::durable::merge_working_set(&workdir, crate::warm::PREFETCH_PLAN)
                    .await
                    .unwrap_or(false);
            if linked || merged {
                spec.restore.memory.prefetch = Some(crate::warm::PREFETCH_PLAN.to_string());
            }
        }
        let boot_spec = spec.clone();
        spec.restore.memory.chain = chain.clone();
        spec.restore.memory.source = arriving.clone().map(|h| burrow_vmm::MemorySource(h));
        record_working_set(&mut spec, self.config.object_store.is_some());
        phases.mark("spec");
        if let Err(err) = crate::keys::installed().prepare(&id, &mut spec).await {
            return Err(guard.fail(err).await);
        }

        let started = std::time::Instant::now();
        match Vm::restore(spec, true).await {
            Ok(vm) => guard.vm = Some(vm),
            Err(err) => {
                return Err(guard
                    .fail(Status::internal(format!("{RESTORE_FAILED}: {err}")))
                    .await);
            }
        }
        phases.mark("vmm");
        phases.append(&guard.vm().phases());
        // Dialled as soon as there is a guest to dial, as a warm create does.
        guard.dialing = Some(tokio::spawn(guestconn::connect_when_ready(
            guard.vm().guest(),
            self.config.agent_timeout(guest_os),
        )));

        if !is_attached
            && let Err(err) = attach_volumes(guard.vm(), &policy.volumes, guest_os).await
        {
            return Err(guard.fail(err).await);
        }

        // The guest wakes holding the address baked into the snapshot, which
        // belongs to someone else; only the host knows this sandbox's own
        // lease. Told behind the response, as a warm create does: the caller
        // has its sandbox as soon as the VM is up, and the first call into
        // the guest waits for the handshake to settle.
        let request = guestconn::handshake_full(
            true,
            self.guest_network(&lease, &[], capabilities.is_tap_networked, true),
            self.inspection_ca_for(&policy),
            match &source {
                RestoreSource::Stored { manifest, .. } => {
                    self.trust_bundles_in(&manifest.image, &policy)
                }
                _ => self.trust_bundles_for(&source.build(), &policy).await,
            },
            match is_attached {
                true => Vec::new(),
                false => crate::volume::agent_mounts(&policy.volumes, guest_os),
            },
            &id,
        );
        let inspection_root = self.inspection_root_of(&request);
        phases.mark("attach");
        // Nothing below can fail, so the sandbox takes over here.
        let dialing = guard.dialing.take();
        let vm = guard.keep().expect("a restore that reaches here has a vm");

        let record = common::Sandbox {
            id: id.clone(),
            node_id,
            template: source.template_ref(),
            build_digest: crate::template::record_digest(&source.build()),
            state: common::SandboxState::Running as i32,
            policy: Some(policy),
            created_at_unix_ms: burrow_common::unix_now_ms(),
            tags,
            // A restore does not inherit a name: names are unique, so the new
            // sandbox is named by the caller or not at all.
            name,
            guest_ip: lease.guest_ip.to_string(),
            is_agent_unconfirmed: true,
            hypervisor: hypervisor.to_string(),
            guest_os: guest_os.as_str().to_string(),
            inspection_root_fingerprint: inspection_root,
            kernel,
            public_ips,
            is_tpm,
            display: environment.display.map(crate::oci::Display::to_proto),
            guest_cpu: source.guest_cpu(),
            ..Default::default()
        };
        tracing::info!(
            sandbox = id,
            layers = chain.len(),
            restore_ms = vm.boot_latency().as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            "restored sandbox running; handshake deferred"
        );
        tracing::info!(
            sandbox = id,
            what,
            total_ms = began.elapsed().as_millis() as u64,
            %phases,
            "restore timing"
        );

        let sandbox = Arc::new(RunningSandbox {
            id: record.id.clone(),
            build: build_key(&record),
            hypervisor,
            generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
            base_record: std::sync::Mutex::new(record),
            state: std::sync::atomic::AtomicI32::new(common::SandboxState::Running as i32),
            vm: Mutex::new(Some(vm)),
            spec: std::sync::Mutex::new(boot_spec),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            suspended_at: std::sync::atomic::AtomicI64::new(0),
            agent_channel: Mutex::new(None),
            agent_features: Mutex::new(None),
            agent_timeout: self.config.agent_timeout(guest_os),
            handshake: Arc::new(tokio::sync::watch::channel(Handshake::Pending).0),
            memory_chain: Mutex::new(chain),
            // A restore copies state, not the bill for producing it: the child
            // is a new sandbox and starts from nothing.
            usage: std::sync::Mutex::new(Usage::default()),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &self.config.command_logs_dir(&id),
                self.config.command_log_rotation,
            )),
            workdir,
            lease,
            tap: tap_name,
        });
        *sandbox.durable.hydration.lock().unwrap() = arriving;
        spawn_handshake(
            self,
            &sandbox,
            request,
            None,
            dialing,
            self.config.agent_timeout(guest_os),
            None,
        );
        // A VMM that copies memory in at restore is done with the file, and
        // one fetched from the object store is sealed from now on.
        if !hypervisor.capabilities().is_lazy_memory_supported {
            let sealing = Arc::clone(&sandbox);
            tokio::spawn(async move { sealing.seal_plain_layers().await });
        }
        Ok((sandbox, disk))
    }

    /// Restores a suspended sandbox from its snapshot, or boots it on its
    /// disk when its memory was saved by a VMM build this node cannot
    /// restore.
    pub async fn resume(&self, id: &str) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        let sandbox = self.get(id).await?;
        if sandbox.is_suspended() && !sandbox.durable.is_fenced() {
            let written = sandbox
                .base_record
                .lock()
                .unwrap()
                .hypervisor_version
                .clone();
            if let Err(err) = self.require_restorable(
                &format!("sandbox {id}'s memory"),
                sandbox.hypervisor,
                &written,
            ) {
                return self.boot_unrestorable(&sandbox, err).await;
            }
        }
        self.resume_now(id).await
    }

    /// Discards a suspended sandbox's memory that `why` says cannot be
    /// restored here and boots it on the disk it was suspended with.
    async fn boot_unrestorable(
        &self,
        sandbox: &Arc<RunningSandbox>,
        why: Status,
    ) -> Result<common::Sandbox, Status> {
        let id = sandbox.id();
        tracing::warn!(
            sandbox = id,
            reason = why.message(),
            "booting a suspended sandbox on its disk; its memory cannot be restored here"
        );
        sandbox.discard_memory().await;
        sandbox.base_record.lock().unwrap().state_reason =
            format!("{REASON_MEMORY_UNRESTORABLE}: {}", why.message());
        self.note_memory_discarded(sandbox, why.message());
        self.resync_public(sandbox).await;
        self.forget_stored(sandbox).await;
        self.volumes.release_all(id);
        self.persist(sandbox).await;
        self.start_now(id, BootKernel::Default).await
    }

    async fn resume_now(&self, id: &str) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        if sandbox.state.load(std::sync::atomic::Ordering::Relaxed)
            == common::SandboxState::Stopped as i32
        {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is stopped, with no memory image to resume; boot it on its disk \
                 instead (`burrow boot {id}`, StartSandbox)"
            )));
        }
        self.require_vmm(&sandbox).await?;
        self.fence_if_lapsed().await;
        drop(sandbox.clear_stale_vmm(std::time::Duration::ZERO).await?);
        if sandbox.durable.is_fenced() {
            return Err(Status::unavailable(format!(
                "sandbox {id} is waiting for the orchestrator to confirm this node still holds \
                 it; try again shortly"
            )));
        }
        if sandbox.is_suspended() {
            let written = sandbox
                .base_record
                .lock()
                .unwrap()
                .hypervisor_version
                .clone();
            self.require_restorable(
                &format!("sandbox {id}'s memory"),
                sandbox.hypervisor,
                &written,
            )?;
        }
        let saved = sandbox.base_record.lock().unwrap().kernel.clone();
        crate::kernels::require_saved(&sandbox.workdir, saved.as_ref()).await?;
        // Its disk is already counted; what is checked is that the node is not
        // already past its reserve, where a running guest's writes may fail.
        if !sandbox.is_running() {
            self.admit_disk(&sandbox.record().node_id, "resume a sandbox", 0)
                .await?;
        }
        // A suspended sandbox was not charged while it slept when
        // --cpu-suspend-release is on. Take its charge back before the guest
        // starts; the guard is held until the state becomes Running, and
        // dropped on any failure while it is still Suspended.
        let _cpu = if self.config.cpu_suspend_release && !sandbox.is_running() {
            Some(self.hold_cpu(sandbox.cpu_charge_millis()).await?)
        } else {
            None
        };
        let record = sandbox.record();
        let guest_os = burrow_vmm::GuestOs::from_record(&record.guest_os).unwrap_or_default();
        let _slot = self.hold_slot(id, &sandbox.hypervisor.to_string()).await?;
        // Sent again, so a guest given another root before this node's
        // changed has the one its leaves now chain to. A guest that already
        // holds it has nothing to do.
        let policy = record.policy.clone().unwrap_or_default();
        let mut request = guestconn::handshake_request(true);
        request.hostname = guestconn::hostname(id);
        request.sandbox_id = id.to_string();
        request.network = self
            .guest_network(
                &sandbox.lease,
                &record.public_ips,
                sandbox.hypervisor.capabilities().is_tap_networked,
                false,
            )
            .map(|network| burrow_proto::guest::v1::NetworkConfig {
                is_address_kept: true,
                ..network
            });
        request.inspection_ca_pem = self.inspection_ca_for(&policy);
        request.extra_trust_bundles =
            self.trust_bundles_in(&self.environment_of(&sandbox).await, &policy);
        let inspection_root = self.inspection_root_of(&request);
        // Suspending gave the volumes back, so another sandbox may hold them
        // now. Taken before the VM starts, so a sandbox that cannot have them
        // stays suspended rather than resuming without its data.
        let volumes = record.policy.unwrap_or_default().volumes;
        self.claim_volumes(id, &volumes, guest_os).await?;
        self.regrant_volumes(&sandbox, &volumes).await?;
        let uploading = sandbox.durable.stop_uploading().await;
        if let Err(err) = self.mark_running(&sandbox).await {
            self.volumes.release_all(id);
            return Err(err);
        }
        sandbox.durable.invalidate();
        let from = self.boundary(&sandbox).await;
        {
            let mut spec = sandbox.spec.lock().unwrap();
            if let Err(err) = self.usernets.attach(id, &sandbox.lease, &mut spec) {
                drop(spec);
                self.volumes.release_all(id);
                return Err(err);
            }
        }
        let resumed = sandbox
            .resume(
                request,
                self.config.agent_timeout(guest_os),
                self.config.upgrade_for(guest_os),
                self.config.object_store.is_some(),
            )
            .await;
        drop(uploading);
        if let Err(err) = resumed {
            self.volumes.release_all(id);
            // Still suspended on files that did not change, so the stored
            // copy can be made current again.
            self.spawn_upload(&sandbox);
            sandbox.base_record.lock().unwrap().state_reason =
                format!("its last resume failed: {}", err.message());
            self.persist(&sandbox).await;
            return Err(err);
        }
        sandbox
            .base_record
            .lock()
            .unwrap()
            .inspection_root_fingerprint = inspection_root;
        // A fresh stack knows nothing of the sandbox's published ports until
        // a sync hands them over again.
        if !sandbox.hypervisor.capabilities().is_tap_networked
            && let Err(err) = self.sync_firewall().await
        {
            tracing::warn!(
                sandbox = id,
                err = err.message(),
                "republishing ports after resume"
            );
        }
        self.resync_public(&sandbox).await;
        self.open_session_behind(&sandbox, STARTED_RESUME, Some(from));
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Shuts a sandbox down, keeping its disks. Unlike a pause, nothing of
    /// the guest's memory survives: a start boots the image's init again.
    ///
    /// A suspended sandbox is resumed first and shut down from there, since
    /// its snapshot can hold writes its guest had not yet put on the disk.
    /// One that cannot be resumed is stopped on what its disk holds, and the
    /// reason says its memory was discarded.
    pub async fn stop(&self, id: &str) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        let sandbox = self.get(id).await?;
        self.halt(&sandbox, false).await
    }

    /// Stops a sandbox's VM with its disk as the guest last wrote it. One
    /// about to be replaced has its root filesystem frozen first, so a
    /// guest still writing leaves it whole rather than mid-write.
    async fn halt(
        &self,
        sandbox: &Arc<RunningSandbox>,
        is_replaced: bool,
    ) -> Result<common::Sandbox, Status> {
        let id = sandbox.id();
        let discarded = match sandbox.is_suspended() {
            true => self.resume_now(id).await.err(),
            false => None,
        };
        if let Some(err) = &discarded {
            tracing::warn!(
                sandbox = id,
                err = err.message(),
                "could not resume a suspended sandbox to stop it cleanly; discarding its memory"
            );
        }
        // The VMM is killed, not powered off, so the guest's page cache
        // would otherwise die with it and the disk a boot comes back to
        // would miss what was last written.
        if !is_replaced || !freeze_root(sandbox).await {
            flush_guest(sandbox).await;
        }
        sandbox.shutdown().await?;
        if let Some(err) = discarded {
            sandbox.base_record.lock().unwrap().state_reason =
                format!("{REASON_MEMORY_DISCARDED}: {}", err.message());
        }
        self.resync_public(sandbox).await;
        // Its memory is gone, so what the store holds is a guest that no
        // longer exists.
        self.forget_stored(sandbox).await;
        self.volumes.release_all(id);
        self.sample_last(sandbox).await;
        self.persist(sandbox).await;
        self.close_session(sandbox, ENDED_STOPPED).await;
        tracing::info!(sandbox = id, "sandbox stopped");
        Ok(sandbox.record())
    }

    /// Shuts a macOS sandbox's guest down from inside, so its disk is as
    /// macOS left it, and returns the directory holding the stopped machine.
    #[cfg(target_os = "macos")]
    pub async fn shut_down_from_inside(
        &self,
        id: &str,
        timeout: std::time::Duration,
    ) -> Result<PathBuf, Status> {
        let sandbox = self.get(id).await?;
        let halt = burrow_proto::guest::v1::ExecStart {
            cmd: vec!["/sbin/shutdown".into(), "-h".into(), "now".into()],
            ..Default::default()
        };
        // The agent goes down with the guest, so the command may never report
        // back.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            guestconn::run_to_completion(&sandbox, halt),
        )
        .await;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            {
                let vm = sandbox.vm.lock().await;
                let not_macos = || {
                    Status::failed_precondition(format!(
                        "sandbox {id} is not a running macOS guest"
                    ))
                };
                let Some(vm) = vm.as_ref() else {
                    return Err(not_macos());
                };
                match vm.wait_stopped(std::time::Duration::ZERO).await {
                    Ok(()) => break,
                    Err(burrow_vmm::Error::Unsupported { .. }) => return Err(not_macos()),
                    Err(_) => {}
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(Status::deadline_exceeded(format!(
                    "the guest did not shut down within {timeout:?}"
                )));
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        Ok(sandbox.workdir.clone())
    }

    /// Hands the jail its writable volume images again after a suspend,
    /// which gave their ownership back with the claims. Only those: the rest
    /// of the directory is the jail's already, or links to a template's warm
    /// files that must stay the template's.
    async fn regrant_volumes(
        &self,
        sandbox: &RunningSandbox,
        volumes: &[common::VolumeMount],
    ) -> Result<(), Status> {
        let Some((uid, gid)) = self
            .config
            .jail_owner(sandbox.hypervisor, sandbox.lease.block)
        else {
            return Ok(());
        };
        self.remember_volume_owners(volumes).await;
        for (index, mount) in crate::volume::block_mounts(volumes) {
            if mount.is_read_only {
                continue;
            }
            let image = sandbox.workdir.join(volume_image(index));
            if let Err(err) = std::os::unix::fs::chown(&image, Some(uid), Some(gid)) {
                self.volumes.release_all(sandbox.id());
                return Err(Status::internal(format!("preparing the jail: {err}")));
            }
        }
        Ok(())
    }

    /// Boots a stopped sandbox on its existing disks, and on the kernel
    /// `kernel` names.
    pub async fn start(&self, id: &str, kernel: BootKernel) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        self.start_now(id, kernel).await
    }

    async fn start_now(&self, id: &str, kernel: BootKernel) -> Result<common::Sandbox, Status> {
        let sandbox = self.get(id).await?;
        if sandbox.durable.is_fenced() {
            return Err(Status::unavailable(format!(
                "sandbox {id} is waiting for the orchestrator to confirm this node still holds \
                 it; try again shortly"
            )));
        }
        drop(sandbox.clear_stale_vmm(std::time::Duration::ZERO).await?);
        let record = sandbox.record();
        let is_held = record.state == common::SandboxState::Stopped as i32
            && self
                .kernels()
                .choose(
                    sandbox.hypervisor,
                    &record.chosen_kernel,
                    record.display.is_some(),
                )
                .is_ok();
        let take = kernel.take(&record.chosen_kernel, is_held);
        let named = match &take {
            KernelTake::Node(name) => Some(self.kernel_to_take(&sandbox, &record, name)?),
            _ => None,
        };
        if kernel == BootKernel::Build && !sandbox.build().is_empty() {
            self.ensure_build(sandbox.build()).await?;
        }
        // Refused for the reason a resume is: a node past its reserve.
        if !sandbox.is_running() {
            self.admit_disk(&record.node_id, "start a sandbox", 0)
                .await?;
        }
        // A stopped sandbox was not charged while it slept when
        // --cpu-suspend-release is on. Take its charge back before the guest
        // boots; the guard is held until the state becomes Running, and
        // dropped on any failure while it is still Stopped.
        let _cpu = if self.config.cpu_suspend_release && !sandbox.is_running() {
            Some(self.hold_cpu(sandbox.cpu_charge_millis()).await?)
        } else {
            None
        };
        let guest_os = burrow_vmm::GuestOs::from_record(&record.guest_os).unwrap_or_default();
        let _slot = self.hold_slot(id, &sandbox.hypervisor.to_string()).await?;
        match (&take, &named) {
            (KernelTake::Build, _) => self.take_template_kernel(&sandbox).await?,
            (_, Some(named)) => self.take_node_kernel(&sandbox, named).await?,
            _ => {}
        }
        sandbox.base_record.lock().unwrap().chosen_kernel =
            kernel.chosen_after(&record.chosen_kernel);
        let policy = record.policy.unwrap_or_default();
        self.claim_volumes(id, &policy.volumes, guest_os).await?;
        // A stop handed the volume images' ownership back with the claims, so
        // the jail has to be given them again before the VMM opens them.
        if let Some(owner) = self
            .config
            .jail_owner(sandbox.hypervisor, sandbox.lease.block)
        {
            let mut shared = crate::boot::shared();
            for (index, mount) in crate::volume::block_mounts(&policy.volumes) {
                if mount.is_read_only {
                    shared.insert(volume_image(index));
                }
            }
            self.remember_volume_owners(&policy.volumes).await;
            if let Err(err) = grant_to_jail(&sandbox.workdir, owner, &shared).await {
                self.volumes.release_all(id);
                return Err(Status::internal(format!("preparing the jail: {err}")));
            }
        }
        let mut resources = policy.resources.clone().unwrap_or_default();
        let pending = sandbox.base_record.lock().unwrap().pending_resources.take();
        take_pending(&mut resources, pending);
        if let Err(err) = pin_boot_memory(&mut resources, sandbox.hypervisor, guest_os)
            .and_then(|()| pin_boot_vcpus(&mut resources, sandbox.hypervisor, guest_os))
        {
            self.volumes.release_all(id);
            return Err(err);
        }
        sandbox
            .base_record
            .lock()
            .unwrap()
            .policy
            .get_or_insert_with(Default::default)
            .resources = Some(resources.clone());
        let environment = self.environment_of(&sandbox).await;
        // Hotplugged once the agent is up, as a create does.
        let is_hotplugged = self
            .config
            .capabilities(sandbox.hypervisor)
            .is_drive_hotplug_supported
            && !crate::macnode::is_macos(guest_os);
        let (boot_volumes, hotplugged): (&[common::VolumeMount], &[common::VolumeMount]) =
            match is_hotplugged {
                true => (&[], &policy.volumes),
                false => (&policy.volumes, &[]),
            };
        let (guest_cpu, cpu_template) = match guest_cpu(&environment, sandbox.hypervisor) {
            Ok(chosen) => chosen,
            Err(err) => {
                self.volumes.release_all(id);
                return Err(err);
            }
        };
        let mut spec = crate::spec::sandbox(
            &self.config,
            &crate::spec::Guest {
                id,
                workdir: &sandbox.workdir,
                hypervisor: sandbox.hypervisor,
                guest_os,
                lease: &sandbox.lease,
                tap: &sandbox.tap,
            },
            &crate::spec::Sandbox {
                resources: &resources,
                volumes: boot_volumes,
                systemd: environment.booted_systemd(),
                is_console_verbose: policy.is_console_verbose,
                is_tpm: record.is_tpm,
                display: crate::oci::Display::of(&environment, record.display.as_ref()),
                bandwidth: crate::bandwidth::of(Some(&policy)),
                disk_io: crate::diskio::of(Some(&policy)),
            },
        );
        spec.cpu.template = cpu_template;
        sandbox.base_record.lock().unwrap().guest_cpu = guest_cpu;
        let from = self.boundary(&sandbox).await;
        if let Err(err) = self.usernets.attach(id, &sandbox.lease, &mut spec) {
            self.volumes.release_all(id);
            return Err(err);
        }
        let request = guestconn::handshake_full(
            false,
            self.guest_network(
                &sandbox.lease,
                &sandbox.record().public_ips,
                sandbox.hypervisor.capabilities().is_tap_networked,
                guest_os.profile().boots_firmware,
            ),
            self.inspection_ca_for(&policy),
            self.trust_bundles_in(&environment, &policy),
            crate::volume::agent_mounts(&policy.volumes, guest_os),
            id,
        );
        let booted = match self.cold_boots.admit(id).await {
            Ok(cold_boot) => {
                sandbox
                    .boot(
                        spec,
                        request,
                        self.config.agent_timeout(guest_os),
                        self.config.upgrade_for(guest_os),
                        hotplugged,
                        cold_boot,
                    )
                    .await
            }
            Err(err) => Err(err),
        };
        if let Err(err) = booted {
            self.volumes.release_all(id);
            sandbox.base_record.lock().unwrap().state_reason =
                format!("its last boot failed: {}", err.message());
            self.persist(&sandbox).await;
            return Err(err);
        }
        if !sandbox.hypervisor.capabilities().is_tap_networked
            && let Err(err) = self.sync_firewall().await
        {
            tracing::warn!(
                sandbox = id,
                err = err.message(),
                "republishing ports after boot"
            );
        }
        self.open_session(&sandbox, STARTED_BOOT, Some(from)).await;
        self.persist(&sandbox).await;
        Ok(sandbox.record())
    }

    /// Points a stopped sandbox at its build's kernel, or a firmware guest at
    /// the node's firmware.
    async fn take_template_kernel(&self, sandbox: &RunningSandbox) -> Result<(), Status> {
        if crate::boot::file(sandbox.guest_os()) == crate::boot::FIRMWARE {
            return crate::boot::take_firmware(
                &self.config.cloud_hypervisor.firmware,
                &sandbox.workdir,
            )
            .await
            .map_err(|err| Status::internal(format!("taking the node's firmware: {err}")));
        }
        let current = sandbox.workdir.join(TEMPLATE_KERNEL);
        if tokio::fs::symlink_metadata(&current).await.is_err() {
            return Ok(());
        }
        let template = sandbox.template_ref();
        // A build never changes, so a sandbox whose build is not here already
        // has the kernel it would take.
        let source = self
            .config
            .builds_dir()
            .join(sandbox.build())
            .join(TEMPLATE_KERNEL);
        if sandbox.build().is_empty() || !tokio::fs::try_exists(&source).await.unwrap_or(false) {
            return Ok(());
        }
        let inspected = crate::kernels::inspect(&source)
            .await
            .map_err(Status::failed_precondition)?;
        if let Some(why) = inspected.detected.unbootable_under(sandbox.hypervisor) {
            return Err(Status::failed_precondition(format!(
                "template {template}'s kernel cannot boot under {}: {why}; keep the kernel the \
                 sandbox last ran (--keep-kernel)",
                sandbox.hypervisor
            )));
        }
        replace_kernel(&sandbox.workdir, &source, &inspected.digest, true)
            .await
            .map_err(|err| Status::internal(format!("taking the template's kernel: {err}")))?;
        let name = self.image_environment(sandbox.build()).await.kernel;
        sandbox.base_record.lock().unwrap().kernel =
            crate::kernels::in_dir(&sandbox.workdir, &name).await?;
        Ok(())
    }

    /// This node's kernel `name` for `sandbox` to boot, refused unless the
    /// sandbox is shut down and the kernel boots under its hypervisor, with a
    /// display's drivers if it has a display.
    fn kernel_to_take(
        &self,
        sandbox: &RunningSandbox,
        record: &common::Sandbox,
        name: &str,
    ) -> Result<crate::kernels::Kernel, Status> {
        let id = sandbox.id();
        if record.state == common::SandboxState::Suspended as i32 {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is suspended, and its memory restores only onto the kernel that \
                 wrote it; shut it down first, then boot it on kernel {name}"
            )));
        }
        if record.state != common::SandboxState::Stopped as i32 {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is not shut down, and a running guest cannot change kernel; shut \
                 it down first, then boot it on kernel {name}"
            )));
        }
        if crate::boot::file(sandbox.guest_os()) != crate::boot::KERNEL {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} boots from firmware, not from a kernel"
            )));
        }
        self.kernels()
            .choose(sandbox.hypervisor, name, record.display.is_some())
            .cloned()
    }

    /// Points a stopped sandbox at one of this node's kernels, which becomes
    /// the kernel it last ran.
    async fn take_node_kernel(
        &self,
        sandbox: &RunningSandbox,
        kernel: &crate::kernels::Kernel,
    ) -> Result<(), Status> {
        replace_kernel(&sandbox.workdir, &kernel.path, &kernel.digest, false)
            .await
            .map_err(|err| Status::internal(format!("taking kernel {}: {err}", kernel.name)))?;
        sandbox.base_record.lock().unwrap().kernel =
            crate::kernels::in_dir(&sandbox.workdir, &kernel.name).await?;
        Ok(())
    }

    /// The environment a template declared.
    pub async fn image_environment(&self, template: &str) -> crate::oci::ImageEnvironment {
        crate::oci::image_environment(&self.config.data_dir, template).await
    }

    /// The environment a create runs with: a seeding machine's own where it
    /// carries one, and its template's otherwise.
    async fn seeded_environment(
        &self,
        template: &str,
        seed: Option<Seed<'_>>,
    ) -> crate::oci::ImageEnvironment {
        match seed {
            Some(Seed::Machine(dir)) => {
                crate::oci::sandbox_environment(&self.config.data_dir, dir, template).await
            }
            _ => self.image_environment(template).await,
        }
    }

    /// Records what a Kit sandbox runs with, so execs and later boots see it.
    pub async fn set_kit(
        &self,
        id: &str,
        kit: common::KitSpec,
        env: HashMap<String, String>,
        credentials: HashMap<String, String>,
        selection: String,
    ) -> Result<(), Status> {
        let sandbox = self.get(id).await?;
        {
            let mut record = sandbox.base_record.lock().unwrap();
            record.kit = Some(kit);
            record.env = env;
            record.kit_credentials = credentials;
            record.kit_selection = selection;
        }
        self.persist(&sandbox).await;
        Ok(())
    }

    pub async fn delete(&self, id: &str) -> Result<(), Status> {
        self.destroy(id, Destroy::Deleted).await
    }

    /// Destroys a sandbox here: deleted, with its stored state, or a copy the
    /// store does not list here at the generation named, which is kept if
    /// this node holds the sandbox at another by now.
    async fn destroy(&self, id: &str, how: Destroy) -> Result<(), Status> {
        self.require_settled(id)?;
        self.config
            .data_keys
            .forget(burrow_common::datakey::Kind::Sandbox, id);
        let (detail, unlisted) = match how {
            Destroy::Deleted => ("", None),
            Destroy::Unlisted(generation) => (DETAIL_UNLISTED, Some(generation)),
        };
        let held = {
            let mut held = self.held.lock().unwrap();
            match held.get(id) {
                Some(entry) if unlisted.is_none_or(|g| entry.generation == g) => held.remove(id),
                Some(_) => return Ok(()),
                None => None,
            }
        };
        if let Some(held) = held {
            self.remove_held(held, detail).await;
            return Ok(());
        }
        let sandbox = {
            let mut sandboxes = self.sandboxes.lock().await;
            match sandboxes.get(id) {
                Some(sandbox) if unlisted.is_none_or(|g| sandbox.generation() == g) => {}
                Some(_) => return Ok(()),
                None => return Err(Status::not_found(format!("no sandbox {id} on this node"))),
            }
            sandboxes.remove(id).expect("checked above")
        };
        // A writable volume outlives the sandbox, and what the guest had not
        // written back would otherwise die with its page cache. Committed to
        // the journal, it is replayed for the next reader.
        let policy = sandbox.record().policy.unwrap_or_default();
        if sandbox.is_running()
            && crate::volume::block_mounts(&policy.volumes).any(|(_, mount)| !mount.is_read_only)
        {
            flush_guest(&sandbox).await;
        }
        match unlisted {
            // Stored state may be the only copy, handed back by another
            // node's failed adopt; the collector takes it once no row names
            // the sandbox.
            Some(_) => {
                let _uploading = sandbox.durable.stop_uploading().await;
                sandbox.durable.invalidate();
                if sandbox.durable.stored.lock().unwrap().take().is_some() {
                    crate::durable::remove_local(&sandbox.workdir).await;
                }
            }
            None => self.forget_stored(&sandbox).await,
        }
        // Closed before the rows go, so the same one function ends every
        // session and the store is never left holding an open one.
        self.close_session(&sandbox, ENDED_DELETED).await;
        self.emit(&sandbox, EVENT_DESTROYED, detail).await;
        let released = self.tear_down(sandbox).await;
        tracing::info!(sandbox = id, "sandbox deleted");
        released
    }

    /// Releases everything a sandbox held on this node once it is out of the
    /// map. What the object store holds is the caller's business.
    async fn tear_down(&self, sandbox: Arc<RunningSandbox>) -> Result<(), Status> {
        let id = &sandbox.id().to_string();
        self.usernets.detach(id, true);
        sandbox.logs.close();
        if let (Some(hydrator), Some(memory)) =
            (sandbox.durable.arriving(), sandbox.layout().memory)
        {
            hydrator.detach(&sandbox.workdir.join(memory));
        }
        let tap_name = sandbox.tap.clone();
        // Taken from the sandbox rather than derived from its id: a sandbox
        // handed out from the pool was provisioned under a different one.
        let workdir = sandbox.workdir.clone();

        // The VMM is taken out of the sandbox rather than out of an unwrapped
        // `Arc`: an in-flight request holding a clone is ordinary (a warm
        // create's handshake task is one), and leaving the stop to the drop of
        // the last handle kills the process but skips the cgroup removal that
        // `kill` does, so the sandbox's cgroup outlives it.
        //
        // A suspended sandbox has no VMM process left to stop.
        if let Some(vm) = sandbox.vm.lock().await.take()
            && let Err(err) = vm.kill().await
        {
            tracing::warn!(sandbox = id, %err, "kill failed");
        }
        drop(sandbox);

        // Order matters: the VM must be gone before its tap is removed, and
        // the lease must not be reissued while the old rules still reference
        // it, so the firewall is re-rendered before the address goes back to
        // the pool. Releasing first left a window in which a create could take
        // the recycled block and inherit this sandbox's rules.
        tap::delete(&tap_name).await;
        self.volumes.release_all(id);
        self.ports.lock().await.remove(id);
        self.shares.stop(id).await;
        if let Err(err) = self.store.delete_sandbox(id).await {
            tracing::error!(sandbox = id, %err, "failed to remove sandbox from store");
        }
        // A session list describes one sandbox's VMs and has no owner once the
        // sandbox is gone, so it goes with it rather than accumulating on the
        // node for every sandbox ever created here.
        if let Err(err) = self.store.delete_sessions(id).await {
            tracing::error!(sandbox = id, %err, "failed to remove sessions from store");
        }
        // Reported, but only after the directory is gone: a ruleset that would
        // not apply must not also leave a root disk behind.
        // A sandbox torn down before it was registered, a failed adopt's, is
        // still carried as ruled ahead, and would be rendered on.
        self.ruled_ahead.lock().unwrap().remove(id);
        let rendered = self.sync_firewall().await;
        // Only now, once the render that stopped naming this address has been
        // applied. Held back rather than skipped when that render fails: the
        // lease has to come back either way, since a node that could not reach
        // nftables would otherwise leak a block per delete forever, and the
        // failure is already being returned to the caller and logged, which is
        // the part someone can act on.
        self.release_lease(id).await;

        if let Err(err) = self.config.remove_workdir(&workdir).await {
            tracing::warn!(sandbox = id, %err, "failed to remove sandbox directory");
        }
        let _ = tokio::fs::remove_dir_all(self.config.tpm_dir(id)).await;
        let _ = tokio::fs::remove_dir_all(self.config.command_logs_dir(id)).await;
        rendered
    }
}

/// Keeping suspended sandboxes in the object store, and taking them over.
impl SandboxManager {
    /// Whether a sandbox can live in the object store at all: one mounting
    /// volumes only where they are kept there too.
    fn is_movable(&self, sandbox: &RunningSandbox) -> bool {
        self.volumes.is_durable()
            || crate::volume::block_mounts(&sandbox.record().policy.unwrap_or_default().volumes)
                .next()
                .is_none()
    }

    /// Brings every volume a suspended sandbox mounts up to date in the
    /// store, so the sandbox and its volumes move together.
    async fn sync_volumes(&self, sandbox: &RunningSandbox) -> Result<(), Status> {
        let policy = sandbox.record().policy.unwrap_or_default();
        for (_, mount) in crate::volume::block_mounts(&policy.volumes)
            .filter(|(_, mount)| self.volumes.is_local(&mount.volume))
        {
            self.volumes.sync(&mount.volume).await?;
        }
        Ok(())
    }

    /// Uploads the volumes running sandboxes write, every `every`, and keeps
    /// this node's copies in step with who the store says holds them.
    pub async fn upload_volumes(&self, every: std::time::Duration) {
        if !self.volumes.is_durable() {
            return;
        }
        let tick = match every.is_zero() {
            true => std::time::Duration::from_secs(60),
            false => every.min(std::time::Duration::from_secs(60)),
        };
        let mut last = std::time::Instant::now();
        loop {
            tokio::time::sleep(tick).await;
            if every.is_zero() || last.elapsed() < every {
                continue;
            }
            last = std::time::Instant::now();
            let running: Vec<Arc<RunningSandbox>> = self
                .sandboxes
                .lock()
                .await
                .values()
                .filter(|sandbox| sandbox.is_running())
                .cloned()
                .collect();
            for sandbox in running {
                // Its checkpoints carry its volumes, at the instant they carry
                // its memory, and an upload between them would be newer.
                let lifetime = sandbox.lifetime();
                if lifetime.checkpoint_secs > 0 && lifetime.is_memory_checkpointed {
                    continue;
                }
                self.upload_live_volumes(&sandbox).await;
            }
        }
    }

    /// The writable volumes a running sandbox holds, with where its guest
    /// mounts each.
    fn written_volumes(&self, sandbox: &RunningSandbox) -> Vec<(String, String)> {
        let policy = sandbox.record().policy.unwrap_or_default();
        crate::volume::block_mounts(&policy.volumes)
            .filter(|(_, mount)| !mount.is_read_only)
            .filter(|(_, mount)| {
                self.volumes.writer(&mount.volume).as_deref() == Some(sandbox.id())
            })
            .map(|(_, mount)| (mount.volume.clone(), mount.path.clone()))
            .collect()
    }

    /// Captures the volumes a running sandbox writes, those that changed and
    /// are not already uploading, with its guest's filesystems frozen for
    /// the clones, and uploads them behind it.
    async fn upload_live_volumes(&self, sandbox: &Arc<RunningSandbox>) {
        let mut held = Vec::new();
        for (name, path) in self.written_volumes(sandbox) {
            if !self.volumes.is_changed(&name).await {
                continue;
            }
            if let Some(guard) = self.volumes.try_lock_upload(&name) {
                held.push((name, path, guard));
            }
        }
        if held.is_empty() {
            return;
        }
        let paths = held.iter().map(|(_, path, _)| path.clone()).collect();
        let (captures, frozen_for, is_frozen) = with_frozen(sandbox, paths, async {
            let mut captures = Vec::new();
            for (name, _, _) in &held {
                captures.push(self.volumes.capture(name).await);
            }
            captures
        })
        .await;
        tracing::info!(
            sandbox = sandbox.id(),
            volumes = held.len(),
            frozen_ms = frozen_for.as_millis() as u64,
            is_frozen,
            "captured the volumes a running sandbox writes"
        );
        for ((name, _, guard), captured) in held.into_iter().zip(captures) {
            let volumes = Arc::clone(&self.volumes);
            tokio::spawn(async move {
                let uploaded = match captured {
                    Ok((capture, stamp)) => volumes.upload_capture(&name, &capture, stamp).await,
                    Err(err) => Err(err),
                };
                drop(guard);
                if let Err(err) = uploaded {
                    tracing::warn!(
                        volume = name,
                        err = err.message(),
                        "could not upload the volume"
                    );
                }
            });
        }
    }

    /// Uploads a suspended sandbox's state behind whatever suspended it, and
    /// tries again with backoff until it is stored or the sandbox moves on: a
    /// resume, stop or delete cancels it.
    fn spawn_upload(&self, sandbox: &Arc<RunningSandbox>) {
        let Some(store) = self.config.object_store.clone() else {
            return;
        };
        if !self.is_movable(sandbox) {
            return;
        }
        let manager = self.clone();
        let sandbox = Arc::clone(sandbox);
        tokio::spawn(async move {
            for attempt in 1.. {
                let token = sandbox.durable.cancel.lock().unwrap().clone();
                let err = match manager.make_durable(&sandbox).await {
                    Ok(_) => return,
                    Err(err) => err,
                };
                // Refused for good: another node holds it, or it cannot be
                // stored at all.
                if matches!(
                    err.code(),
                    tonic::Code::Aborted | tonic::Code::FailedPrecondition
                ) || !sandbox.is_suspended()
                {
                    tracing::warn!(
                        sandbox = sandbox.id(),
                        %err,
                        "could not store the suspended sandbox; it stays on this node until its \
                         next suspend"
                    );
                    return;
                }
                let wait = store.requeue_delay(attempt);
                tracing::warn!(
                    sandbox = sandbox.id(),
                    %err,
                    attempt,
                    retry_in_secs = wait.as_secs(),
                    "could not store the suspended sandbox yet; it is on this node only until a \
                     retry lands"
                );
                tokio::select! {
                    () = token.cancelled() => return,
                    () = tokio::time::sleep(wait) => {}
                }
            }
        });
    }

    /// Brings the stored copy of a suspended sandbox up to date, returning
    /// whether it is. A resume cancels this, so it only ever reads a guest
    /// that is not running.
    async fn make_durable(&self, sandbox: &Arc<RunningSandbox>) -> Result<bool, Status> {
        let Some(store) = &self.config.object_store else {
            return Ok(false);
        };
        if !self.is_movable(sandbox) {
            return Ok(false);
        }
        let token = sandbox.durable.cancel.lock().unwrap().clone();
        let _uploading = sandbox.durable.upload.lock().await;
        if token.is_cancelled() || !sandbox.is_suspended() {
            return Ok(false);
        }
        let synced = tokio::select! {
            () = token.cancelled() => return Ok(false),
            synced = self.sync_volumes(sandbox) => synced,
        };
        if let Err(err) = synced {
            tracing::warn!(
                sandbox = sandbox.id(),
                err = err.message(),
                "a volume the sandbox mounts could not be uploaded; it stays on this node"
            );
            return Ok(false);
        }
        let chain = sandbox.memory_chain.lock().await.clone();
        let previous = sandbox.durable.stored.lock().unwrap().clone();
        if previous
            .as_ref()
            .is_some_and(|stored| stored.is_current(&sandbox.workdir, &chain))
        {
            sandbox
                .durable
                .is_current
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(true);
        }
        let Some(mut draft) = self.draft_manifest(sandbox, previous.as_ref()).await? else {
            return Ok(false);
        };
        let store = &store.sealed(
            self.config
                .data_keys
                .get(burrow_common::datakey::Kind::Sandbox, sandbox.id())
                .await?,
        );
        draft.tpm_digest = self.store_tpm(store, sandbox, None).await?;
        let uploaded = tokio::select! {
            () = token.cancelled() => return Ok(false),
            uploaded = async {
                // The base of a chain that arrived from the store is read
                // directly here, so it has to have arrived.
                sandbox.durable.settle_memory().await;
                crate::durable::upload(
                    store,
                    &crate::blobs::BlobStore::new(&self.config.data_dir),
                    &sandbox.workdir,
                    sandbox.logs.dir(),
                    &chain,
                    draft,
                    previous.as_ref(),
                )
                    .await
            } => uploaded?,
        };
        *sandbox.durable.stored.lock().unwrap() = Some(uploaded);
        sandbox
            .durable
            .is_current
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.announce_now();
        Ok(true)
    }

    /// Stores a shut-down macOS sandbox's machine, its disk and identity, as
    /// a disk checkpoint marked suspended: what another Mac boots it from.
    async fn make_machine_durable(&self, sandbox: &Arc<RunningSandbox>) -> Result<(), Status> {
        let Some(store) = &self.config.object_store else {
            return Err(Status::failed_precondition("this node has no object store"));
        };
        let _uploading = sandbox.durable.upload.lock().await;
        let previous = sandbox.durable.stored.lock().unwrap().clone();
        let Some(mut draft) = self.draft_manifest(sandbox, previous.as_ref()).await? else {
            return Err(Status::failed_precondition(format!(
                "sandbox {} holds brokered credentials and this node has no \
                 --object-store-key-file to store them with",
                sandbox.id()
            )));
        };
        draft.state = crate::durable::STATE_SUSPENDED.to_string();
        let capture = sandbox.workdir.join(".release.img");
        crate::rootdisk::clone(&sandbox.disk_path(), &capture)
            .await
            .map_err(|err| Status::internal(format!("capturing the disk: {err}")))?;
        let stamp = crate::durable::Stamp::of(&sandbox.disk_path())
            .map_err(|err| Status::internal(format!("reading the disk: {err}")))?;
        let store = &store.sealed(
            self.config
                .data_keys
                .get(burrow_common::datakey::Kind::Sandbox, sandbox.id())
                .await?,
        );
        let image = self.disk_image_of(sandbox).await;
        let uploaded = crate::durable::upload_disk_checkpoint(
            store,
            &crate::blobs::BlobStore::new(&self.config.data_dir),
            &sandbox.workdir,
            &capture,
            image.as_deref(),
            stamp,
            draft,
            previous.as_ref(),
        )
        .await;
        let _ = tokio::fs::remove_file(&capture).await;
        *sandbox.durable.stored.lock().unwrap() = Some(uploaded?);
        sandbox
            .durable
            .is_current
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// What a manifest says about a sandbox, before an upload fills in its
    /// generation and digests. `None` when its brokered credentials cannot be
    /// sealed for the store.
    async fn draft_manifest(
        &self,
        sandbox: &RunningSandbox,
        previous: Option<&crate::durable::LocalState>,
    ) -> Result<Option<crate::durable::Manifest>, Status> {
        let record = sandbox.record();
        let Some(secrets) = self.seal_for_store(&record)? else {
            tracing::warn!(
                sandbox = sandbox.id(),
                "sandbox holds brokered credentials and this node has no \
                 --object-store-key-file; it stays on this node"
            );
            return Ok(None);
        };
        let image = self.environment_of(sandbox).await;
        let is_systemd = match previous {
            Some(previous) => previous.manifest.is_systemd,
            None => image.systemd,
        };
        Ok(Some(crate::durable::Manifest {
            format: 0,
            id: sandbox.id().to_string(),
            generation: 0,
            node_id: record.node_id.clone(),
            placement: sandbox.generation(),
            state: String::new(),
            template: sandbox.template_ref(),
            build_digest: crate::template::record_digest(sandbox.build()),
            vcpus: sandbox.vcpus(),
            mem_mib: sandbox.mem_mib(),
            boot_mem_mib: sandbox.boot_mem_mib(),
            max_mem_mib: sandbox.max_mem_mib(),
            max_vcpus: sandbox.recorded_max_vcpus(),
            is_nested_virt_enabled: sandbox.is_nested_virt_enabled(),
            disk_mib: size_mib(&sandbox.disk_path()),
            is_systemd,
            arch: std::env::consts::ARCH.to_string(),
            hypervisor_version: self.config.version(sandbox.hypervisor).to_string(),
            hypervisor: sandbox.hypervisor.to_string(),
            cpu: sandbox.recorded_cpu(),
            kernel: record
                .kernel
                .as_ref()
                .map(|k| k.name.clone())
                .unwrap_or_default(),
            kernel_digest: String::new(),
            firmware_digest: String::new(),
            tpm_digest: String::new(),
            rootfs_digest: String::new(),
            cpu_usage_usec: record.cpu_usage_usec,
            rx_bytes: record.rx_bytes,
            tx_bytes: record.tx_bytes,
            secrets,
            inspection_root: record.inspection_root_fingerprint.clone(),
            checkpoint: String::new(),
            checkpoint_at_ms: 0,
            volumes: Default::default(),
            image,
        }))
    }

    /// Puts a TPM guest's packed state in the store and returns its digest,
    /// or nothing for a guest without one. `packed` is a capture taken with
    /// the guest paused; without one the state is packed from the TPM's own
    /// directory: a suspended guest's whole, a running guest's permanent
    /// state for a cold boot.
    async fn store_tpm(
        &self,
        store: &crate::objstore::ObjectStore,
        sandbox: &RunningSandbox,
        packed: Option<&Path>,
    ) -> Result<String, Status> {
        if !sandbox.has_tpm() {
            return Ok(String::new());
        }
        if let Some(packed) = packed {
            return crate::snapshot::put_blob(store, packed).await;
        }
        let dir = sandbox
            .tpm_dir()
            .ok_or_else(|| Status::internal("the sandbox's TPM has no directory"))?;
        let temp = self
            .config
            .tpm_root()
            .join(format!("{}.store.tpm", sandbox.id()));
        crate::tpm::pack(&dir, &temp).await?;
        let digest = crate::snapshot::put_blob(store, &temp).await;
        let _ = tokio::fs::remove_file(&temp).await;
        digest
    }

    /// The record's brokered credentials sealed for the store, or `None` when
    /// it has some and there is no key to seal them with.
    #[allow(clippy::result_large_err)]
    fn seal_for_store(
        &self,
        record: &common::Sandbox,
    ) -> Result<Option<std::collections::BTreeMap<String, String>>, Status> {
        let found = std::cell::RefCell::new(Vec::new());
        let mut copy = record.clone();
        map_secrets(&mut copy, |context, value| {
            found
                .borrow_mut()
                .push((context.to_string(), value.to_string()));
            Ok(value.to_string())
        })
        .map_err(|err| Status::internal(format!("reading the record's secrets: {err}")))?;
        let found = found.into_inner();
        if found.is_empty() {
            return Ok(Some(Default::default()));
        }
        let Some(vault) = &self.config.store_vault else {
            return Ok(None);
        };
        found
            .into_iter()
            .map(|(context, value)| {
                vault
                    .seal(&context, &value)
                    .map(|sealed| (context, sealed))
                    .map_err(|err| Status::internal(format!("sealing a secret: {err}")))
            })
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// Puts the brokered credentials stored with a sandbox back into the
    /// redacted record the orchestrator holds.
    #[allow(clippy::result_large_err)]
    fn unseal_from_store(
        &self,
        record: &mut common::Sandbox,
        sealed: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), Status> {
        map_secrets(record, |context, _| {
            let value = sealed.get(context).ok_or_else(|| {
                burrow_common::vault::Error::Open(format!(
                    "{context}, which the stored state does not carry"
                ))
            })?;
            match &self.config.store_vault {
                Some(vault) => vault.unseal(context, value),
                None => Err(burrow_common::vault::Error::Key(
                    "this node has no --object-store-key-file".into(),
                )),
            }
        })
        .map_err(|err| {
            Status::failed_precondition(format!(
                "sandbox {}'s brokered credentials cannot be restored here: {err}",
                record.id
            ))
        })
    }

    /// Records in the store that a sandbox with stored state is about to run
    /// here. Refused rather than skipped when the store cannot be reached: a
    /// node that adopted the sandbox after this one was written off would
    /// otherwise resume the same stored state alongside it. Refused for good,
    /// as `Aborted`, when the store names another node: that node took the
    /// sandbox while this one was not looking.
    async fn mark_running(&self, sandbox: &Arc<RunningSandbox>) -> Result<(), Status> {
        let Some(store) = &self.config.object_store else {
            return Ok(());
        };
        let stored = sandbox.durable.stored.lock().unwrap().clone();
        let Some(mut stored) = stored else {
            return Ok(());
        };
        if stored.manifest.state == crate::durable::STATE_RUNNING {
            return Ok(());
        }
        let node_id = sandbox.record().node_id;
        crate::durable::mark_running(store, &sandbox.workdir, &mut stored, &node_id)
            .await
            .map_err(|err| {
                if err.code() == tonic::Code::Aborted {
                    return err;
                }
                Status::unavailable(format!(
                    "sandbox {} is kept in the object store and cannot resume until the store \
                     records it as running here: {}",
                    sandbox.id(),
                    err.message()
                ))
            })?;
        *sandbox.durable.stored.lock().unwrap() = Some(stored);
        Ok(())
    }

    /// Removes a sandbox's stored state, for a sandbox whose guest is gone.
    async fn forget_stored(&self, sandbox: &RunningSandbox) {
        let _uploading = sandbox.durable.stop_uploading().await;
        sandbox.durable.invalidate();
        let Some(store) = &self.config.object_store else {
            return;
        };
        if sandbox.durable.stored.lock().unwrap().take().is_none() {
            return;
        }
        crate::durable::remove_local(&sandbox.workdir).await;
        let holder = sandbox.record().node_id;
        let placement = sandbox.generation();
        if let Err(err) =
            crate::durable::purge(store, sandbox.id(), Some((&holder, placement))).await
        {
            tracing::warn!(sandbox = sandbox.id(), %err, "could not remove the sandbox's stored state");
        }
    }

    /// Reads back what a recovered sandbox has in the store. Every sandbox
    /// with stored state comes back fenced: while this node was down another
    /// may have adopted it, and only the orchestrator can say.
    async fn recover_durability(&self, sandbox: &Arc<RunningSandbox>) {
        let Some(store) = &self.config.object_store else {
            return;
        };
        let workdir = &sandbox.workdir;
        let Some(memory) = sandbox.layout().memory else {
            return;
        };
        let path = workdir.join(memory);
        let is_filling = crate::chunks::marker_path(&path).exists();
        let resumed = match is_filling {
            false => None,
            true => match self
                .config
                .data_keys
                .get(burrow_common::datakey::Kind::Sandbox, sandbox.id())
                .await
            {
                Ok(key) => match store
                    .for_object(burrow_common::datakey::Kind::Sandbox, sandbox.id())
                    .await
                {
                    Ok(source) => crate::chunks::Hydrator::resume(
                        source.sealed(key),
                        &path,
                        &crate::durable::load_local(workdir)
                            .await
                            .and_then(|local| local.memory_index_key())
                            .unwrap_or_default(),
                    ),
                    Err(err) => Some(Err(std::io::Error::other(err.message().to_string()))),
                },
                Err(err) => Some(Err(std::io::Error::other(err.message().to_string()))),
            },
        };
        match resumed {
            Some(Ok(hydrator)) => {
                hydrator.start();
                *sandbox.durable.hydration.lock().unwrap() = Some(hydrator);
            }
            Some(Err(err)) => {
                tracing::error!(sandbox = sandbox.id(), %err, "cannot resume filling guest memory")
            }
            None => {}
        }
        let Some(stored) = crate::durable::load_local(workdir).await else {
            if sandbox.is_suspended() {
                self.spawn_upload(sandbox);
            }
            return;
        };
        let chain = sandbox.memory_chain.lock().await.clone();
        let is_current = sandbox.is_suspended() && stored.is_current(workdir, &chain);
        sandbox
            .durable
            .is_current
            .store(is_current, std::sync::atomic::Ordering::Relaxed);
        sandbox.durable.set_fenced(true);
        *sandbox.durable.stored.lock().unwrap() = Some(stored);
        if sandbox.is_suspended() && !is_current {
            self.spawn_upload(sandbox);
        }
    }

    pub fn renew_lease(&self, secs: u32) {
        let mut lease = self.lease.lock().unwrap();
        lease.renewed = Some(std::time::Instant::now());
        lease.length = std::time::Duration::from_secs(secs.into());
    }

    /// Fences every sandbox with stored state once the lease has run out.
    async fn fence_if_lapsed(&self) {
        let lapsed = {
            let lease = self.lease.lock().unwrap();
            !lease.length.is_zero() && lease.renewed.is_none_or(|at| at.elapsed() >= lease.length)
        };
        if !lapsed {
            return;
        }
        let mut checkpointed = Vec::new();
        for sandbox in self.sandboxes.lock().await.values() {
            if sandbox.is_running() && sandbox.record().checkpoint_at_unix_ms > 0 {
                checkpointed.push(sandbox.id().to_string());
                continue;
            }
            if sandbox.durable.has_stored() && !sandbox.is_running() && !sandbox.durable.is_fenced()
            {
                tracing::warn!(
                    sandbox = sandbox.id(),
                    "lost the orchestrator's lease; not resuming this sandbox until it confirms \
                     this node still holds it"
                );
                sandbox.durable.set_fenced(true);
            }
        }
        // Another node may be handed its checkpoint once this one is written
        // off, so it stops here first, suspending into the store if it can.
        for id in checkpointed {
            tracing::warn!(
                sandbox = id,
                "lost the orchestrator's lease; suspending this checkpointed sandbox so it does \
                 not run here while another node recovers it"
            );
            let manager = self.clone();
            tokio::spawn(async move {
                let Ok(sandbox) = manager.get(&id).await else {
                    return;
                };
                match manager.pause(&id).await {
                    Ok(_) => sandbox.durable.set_fenced(true),
                    Err(err) if sandbox.is_running() => {
                        tracing::error!(sandbox = id, %err, "could not suspend")
                    }
                    Err(_) => {}
                }
            });
        }
    }

    /// Deletes snapshots and volumes no row in the store names, as a delete
    /// through the orchestrator would have: deleted while this node was away,
    /// or never made through it. A volume a sandbox has attached is refused
    /// and asked about again at the next heartbeat.
    pub fn destroy_unnamed(&self, snapshots: &[String], volumes: &[String]) {
        for id in snapshots {
            let manager = self.clone();
            let id = id.clone();
            tokio::spawn(async move {
                match manager.snapshots().delete(&id).await {
                    Ok(()) => {
                        tracing::warn!(snapshot = id, "no row names this snapshot; deleted it")
                    }
                    Err(err) => {
                        tracing::warn!(snapshot = id, %err, "could not delete a snapshot no row names")
                    }
                }
            });
        }
        for name in volumes {
            let manager = self.clone();
            let name = name.clone();
            tokio::spawn(async move {
                match manager.volumes().delete(&name).await {
                    Ok(()) => tracing::warn!(volume = name, "no row names this volume; deleted it"),
                    Err(err) => {
                        tracing::warn!(volume = name, %err, "could not delete a volume no row names")
                    }
                }
            });
        }
    }

    pub fn set_confirm_lease(&self, length: std::time::Duration) {
        let mut lease = self.lease.lock().unwrap();
        lease.confirm_length = length;
        lease.confirmed = Some(std::time::Instant::now());
    }

    /// Suspends every running sandbox once the confirm lease has run out, and
    /// fences each so nothing resumes it until the orchestrator confirms it.
    async fn suspend_if_unconfirmed(&self) {
        {
            let mut lease = self.lease.lock().unwrap();
            let lapsed = !lease.confirm_length.is_zero()
                && lease
                    .confirmed
                    .is_some_and(|at| at.elapsed() >= lease.confirm_length);
            if !lapsed {
                return;
            }
            if !lease.is_unconfirmed {
                tracing::warn!(
                    lease_secs = lease.confirm_length.as_secs(),
                    "the orchestrator has not confirmed this node's sandboxes within the lease; \
                     suspending them until it does"
                );
            }
            lease.is_unconfirmed = true;
        }
        let running: Vec<Arc<RunningSandbox>> = self
            .sandboxes
            .lock()
            .await
            .values()
            .filter(|sandbox| sandbox.is_running() && !sandbox.durable.is_fenced())
            .cloned()
            .collect();
        for sandbox in running {
            sandbox.durable.set_fenced(true);
            let id = sandbox.id().to_string();
            match self.pause(&id).await {
                Ok(_) => tracing::warn!(sandbox = id, "suspended: not confirmed within the lease"),
                Err(err) => {
                    tracing::error!(sandbox = id, %err, "could not suspend an unconfirmed sandbox")
                }
            }
        }
    }

    /// Unfences sandboxes the store still lists here, at the generation this
    /// node holds them at, and renews the confirm lease.
    pub fn confirm(&self, ids: &[String]) {
        {
            let mut lease = self.lease.lock().unwrap();
            lease.confirmed = Some(std::time::Instant::now());
            lease.is_unconfirmed = false;
        }
        if ids.is_empty() {
            return;
        }
        let sandboxes = self.sandboxes.clone();
        let ids = ids.to_vec();
        tokio::spawn(async move {
            let sandboxes = sandboxes.lock().await;
            for id in ids {
                if let Some(sandbox) = sandboxes.get(&id) {
                    sandbox.durable.set_fenced(false);
                }
            }
        });
    }

    /// The generation this node holds a sandbox at, if it holds one.
    async fn generation_of(&self, id: &str) -> Option<u64> {
        if let Some(sandbox) = self.sandboxes.lock().await.get(id) {
            return Some(sandbox.generation());
        }
        self.held
            .lock()
            .unwrap()
            .get(id)
            .map(|held| held.generation)
    }

    /// Destroys copies the store does not list for this node at the
    /// generation this node reported them at: deleted, placed elsewhere, or
    /// placed here again since. One this node has taken up again at a newer
    /// generation in the meantime is kept.
    pub fn destroy_unlisted(&self, unlisted: &[burrow_proto::node::v1::SandboxGeneration]) {
        for entry in unlisted {
            let manager = self.clone();
            let id = entry.sandbox_id.clone();
            let generation = entry.generation;
            tokio::spawn(async move {
                if manager.generation_of(&id).await != Some(generation) {
                    return;
                }
                let is_kit = manager.record_of(&id).await.is_ok_and(|r| r.kit.is_some());
                match manager.destroy(&id, Destroy::Unlisted(generation)).await {
                    Ok(()) => tracing::warn!(
                        sandbox = id,
                        generation,
                        "the store does not list this sandbox here at this generation; destroyed it"
                    ),
                    Err(err) => {
                        tracing::warn!(sandbox = id, %err, "could not destroy a sandbox the store does not list here");
                        return;
                    }
                }
                if is_kit {
                    crate::kit::remove_volumes(&manager, &id).await;
                }
            });
        }
    }

    /// Suspends a sandbox, makes sure its state is in the store, and lets go
    /// of it here.
    pub async fn release(&self, id: &str) -> Result<common::Sandbox, Status> {
        self.require_settled(id)?;
        if self.config.object_store.is_none() {
            return Err(Status::failed_precondition(
                "this node has no object store to move sandboxes through",
            ));
        }
        let sandbox = self.get(id).await?;
        let is_machine = crate::macnode::is_macos(sandbox.guest_os());
        if is_machine && sandbox.is_suspended() {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} is suspended, and a macOS guest's saved memory restores only on \
                 this Mac; resume it, or shut it down (`burrow shutdown {id}`), and move its disk"
            )));
        }
        if !self.is_movable(&sandbox) {
            return Err(Status::failed_precondition(
                "a sandbox with volumes moves only with an object store to carry them",
            ));
        }
        // The volumes it writes move with it. One it only reads stays where it
        // is, and the new node reads a copy of it.
        let mounted: Vec<String> =
            crate::volume::block_mounts(&sandbox.record().policy.unwrap_or_default().volumes)
                .filter(|(_, mount)| !mount.is_read_only && self.volumes.is_local(&mount.volume))
                .map(|(_, mount)| mount.volume.clone())
                .collect();
        for other in self.sandboxes.lock().await.values() {
            if other.id() == id {
                continue;
            }
            let policy = other.record().policy.unwrap_or_default();
            if let Some((_, shared)) = crate::volume::block_mounts(&policy.volumes)
                .find(|(_, mount)| mounted.contains(&mount.volume))
            {
                return Err(Status::failed_precondition(format!(
                    "volume {} is also mounted by sandbox {}, which stays on this node",
                    shared.volume,
                    other.id()
                )));
            }
        }
        if is_machine {
            let was_running = sandbox.is_running();
            if was_running {
                self.halt(&sandbox, false).await?;
            }
            if let Err(err) = self.make_machine_durable(&sandbox).await {
                if !was_running {
                    return Err(err);
                }
                return Err(match self.start(id, BootKernel::Kept).await {
                    Ok(_) => err,
                    Err(boot) => Status::new(
                        err.code(),
                        format!(
                            "{}; sandbox {id} was shut down for the move and did not boot again \
                             ({}), so it is stopped on its disk",
                            err.message(),
                            boot.message()
                        ),
                    ),
                });
            }
        } else if sandbox.is_running() {
            self.pause(id).await?;
        }
        if !is_machine && !self.make_durable(&sandbox).await? {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} could not be stored: it must be suspended, and one holding \
                 brokered credentials needs --object-store-key-file on every node"
            )));
        }
        // Out of the map before anything else, so nothing can resume it here
        // while it is let go.
        let sandbox = {
            let mut sandboxes = self.sandboxes.lock().await;
            if !sandbox.durable.is_current() {
                return Err(Status::aborted(format!(
                    "sandbox {id} was resumed while moving"
                )));
            }
            sandboxes
                .remove(id)
                .ok_or_else(|| Status::not_found(format!("no sandbox {id} on this node")))?
        };
        let record = sandbox.record();
        self.volumes.release_all(id);
        for name in &mounted {
            if let Err(err) = self.volumes.release(name).await {
                tracing::warn!(
                    sandbox = id,
                    volume = name,
                    err = err.message(),
                    "could not release a volume the moving sandbox mounts; it stays here"
                );
            }
        }
        self.emit(&sandbox, EVENT_STOPPED, "released").await;
        // Behind the response: the sandbox is out of the map and its state is
        // in the store, so the node adopting it has nothing to wait for here.
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let held = Arc::clone(&gate)
            .try_lock_owned()
            .expect("a new gate is free");
        self.releasing
            .lock()
            .unwrap()
            .insert(id.to_string(), Arc::clone(&gate));
        let manager = self.clone();
        let released = id.to_string();
        tokio::spawn(async move {
            if let Err(err) = manager.tear_down(sandbox).await {
                tracing::warn!(sandbox = released, %err, "could not fully release a moved sandbox");
            }
            drop(held);
            let mut releasing = manager.releasing.lock().unwrap();
            if releasing
                .get(&released)
                .is_some_and(|held| Arc::ptr_eq(held, &gate))
            {
                releasing.remove(&released);
            }
        });
        tracing::info!(sandbox = id, "sandbox released to the object store");
        Ok(record)
    }

    /// The ids of every sandbox the object store holds state for.
    pub async fn stored_ids(&self) -> Result<Vec<String>, Status> {
        let store = self
            .config
            .object_store
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("this node has no object store"))?;
        crate::durable::stored_ids(store).await
    }

    /// Deletes a stored sandbox no row references.
    pub async fn purge(&self, id: &str) -> Result<(), Status> {
        let store = self
            .config
            .object_store
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("this node has no object store"))?;
        crate::durable::purge(store, id, None).await
    }

    /// Takes over a sandbox from the object store and resumes it here.
    ///
    /// `record` is the orchestrator's: its id, name, policy, tags and
    /// tags are the sandbox's, and only its secrets come from the store.
    #[tracing::instrument(skip_all, fields(sandbox = %record.id))]
    pub async fn adopt(
        &self,
        record: common::Sandbox,
        node_id: String,
        generation: u64,
    ) -> Result<common::Sandbox, Status> {
        let store = self.config.object_store.as_ref().ok_or_else(|| {
            Status::failed_precondition("this node has no object store to adopt sandboxes from")
        })?;
        let id = record.id.clone();
        let key = self
            .config
            .data_keys
            .get(burrow_common::datakey::Kind::Sandbox, &id)
            .await?;
        let store = &store.sealed(key);
        let source = &store
            .for_object(burrow_common::datakey::Kind::Sandbox, &id)
            .await?;
        let releasing = self.releasing.lock().unwrap().get(&id).cloned();
        if let Some(gate) = releasing {
            drop(gate.lock().await);
        }
        // A copy from an older placement, kept from before the sandbox moved
        // away, or recovered after a restart, is stale: the store has handed
        // the sandbox to this node again since.
        if let Some(stale) = self
            .generation_of(&id)
            .await
            .filter(|held| *held < generation)
        {
            tracing::warn!(
                sandbox = id,
                generation,
                "replacing a stale copy of a sandbox placed here again"
            );
            self.destroy(&id, Destroy::Unlisted(stale)).await?;
        }
        let started = std::time::Instant::now();
        let held = crate::durable::read_manifest(source, &id)
            .await?
            .ok_or_else(|| {
                Status::not_found(format!("sandbox {id} has no state in the object store"))
            })?;
        let manifest = &held.manifest;
        for claimant in store
            .for_claimants(burrow_common::datakey::Kind::Sandbox, &id)
            .await?
        {
            let claimed = crate::durable::read_manifest(&claimant, &id).await?;
            crate::durable::refuse_superseded(
                manifest,
                claimed.as_ref().map(|held| &held.manifest),
            )?;
        }
        if manifest.placement > generation {
            return Err(Status::aborted(format!(
                "sandbox {id} was placed again since, at generation {}; this adopt at {generation} \
                 is stale",
                manifest.placement
            )));
        }
        if !manifest.is_adoptable() {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} was running on {} when it was last heard of, with no checkpoint; \
                 what the object store holds is from before that, and is not resumed in its place",
                manifest.node_id
            )));
        }
        let hypervisor = manifest.hypervisor()?;
        self.require_hypervisor(hypervisor)?;
        let mut boots = manifest.checkpoint == crate::durable::CHECKPOINT_DISK;
        let mut discarded = None;
        if manifest.checkpoint == crate::durable::CHECKPOINT_MEMORY {
            for (name, generation) in &manifest.volumes {
                if self.volumes.generation(name).await != Some(*generation) {
                    tracing::warn!(
                        sandbox = id,
                        volume = name,
                        "volume moved on since the memory checkpoint; booting on its disk instead"
                    );
                    boots = true;
                    discarded = Some(format!(
                        "volume {name} moved on since sandbox {id}'s memory checkpoint"
                    ));
                }
            }
        }
        if manifest.arch != std::env::consts::ARCH {
            return Err(Status::failed_precondition(format!(
                "sandbox {id} was stored on {} and cannot restore on this {} node",
                manifest.arch,
                std::env::consts::ARCH,
            )));
        }
        if !boots
            && let Err(err) = self.require_restorable(
                &format!("sandbox {id}'s stored memory"),
                hypervisor,
                &manifest.hypervisor_version,
            )
        {
            tracing::warn!(
                sandbox = id,
                reason = err.message(),
                "stored memory cannot be restored here; booting on its disk instead"
            );
            boots = true;
            discarded = Some(err.message().to_string());
        }
        if !self
            .inspection_ca_for(&record.policy.clone().unwrap_or_default())
            .is_empty()
        {
            self.require_inspection_root(&id, &manifest.inspection_root)?;
        }
        let mut record = record;
        self.unseal_from_store(&mut record, &manifest.secrets)?;
        let _slot = self.hold_slot(&id, &hypervisor.to_string()).await?;
        {
            let sandboxes = self.sandboxes.lock().await;
            let mut creating = self.creating.lock().await;
            if sandboxes.contains_key(&id) || creating.contains_key(&id) {
                return Err(Status::already_exists(format!("sandbox {id} exists")));
            }
            creating.insert(id.clone(), generation);
        }
        let read = started.elapsed();
        if boots {
            let booted = self
                .adopt_booting(
                    store,
                    source,
                    &held,
                    record,
                    node_id,
                    generation,
                    discarded.as_deref(),
                )
                .await;
            self.creating.lock().await.remove(&id);
            return booted;
        }
        let adopted = self
            .adopt_inner(store, source, &held, record, node_id.clone(), generation)
            .await;
        let (sandbox, from, _disk) = match adopted {
            Ok(adopted) => adopted,
            Err(err) => {
                self.creating.lock().await.remove(&id);
                return Err(err);
            }
        };
        // Read before the sandbox is in the map, so no sample can have
        // counted the restore yet.
        let totals = Some(sandbox.totals());
        let restored = started.elapsed();
        // Waited for here, unlike a create: a sandbox whose guest never
        // answers would otherwise be reclaimed as a failed create, and its
        // stored state is the only copy there is. Its rules are applied
        // before it is registered, so a node that cannot apply them has not
        // let the sandbox run either. Either failure stops the guest and
        // hands the state back untouched for another attempt.
        let registered = match sandbox.await_handshake().await {
            Ok(()) => self.register(&sandbox).await,
            Err(err) => Err(err),
        };
        self.creating.lock().await.remove(&id);
        if let Err(err) = registered {
            if let Err(err) = self.tear_down(Arc::clone(&sandbox)).await {
                tracing::warn!(sandbox = id, %err, "could not release a failed adopt");
            }
            self.hand_back(store, source, &node_id, manifest, generation)
                .await;
            return Err(err);
        }
        let handshaken = started.elapsed();

        let shape = (sandbox.vcpus(), sandbox.mem_mib());
        self.log_event(
            &with_totals(sandbox.record(), totals),
            shape,
            EVENT_STARTED,
            &format!("adopted:{from}"),
        )
        .await;
        self.open_session(&sandbox, STARTED_RESUME, totals).await;
        let record = sandbox.record();
        self.persist(&sandbox).await;
        tracing::info!(
            from,
            manifest_ms = read.as_millis() as u64,
            restore_ms = (restored - read).as_millis() as u64,
            handshake_ms = (handshaken - restored).as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            "sandbox adopted from the object store"
        );
        Ok(record)
    }

    async fn adopt_inner(
        &self,
        store: &crate::objstore::ObjectStore,
        source: &crate::objstore::ObjectStore,
        held: &crate::durable::Held,
        record: common::Sandbox,
        node_id: String,
        generation: u64,
    ) -> Result<(Arc<RunningSandbox>, String, Admitted), Status> {
        let manifest = &held.manifest;
        let from = manifest.node_id.clone();
        let mut claimed = manifest.clone();
        claimed.state = crate::durable::STATE_RUNNING.to_string();
        claimed.node_id = node_id.clone();
        claimed.placement = generation;
        let mut policy = record.policy.clone().unwrap_or_default();
        policy.resources = Some(manifest.resources(policy.resources.take().unwrap_or_default()));
        // Claimed in the store before the guest starts, the rule a resume
        // follows too, and handed back if it never does. Conditional on the
        // manifest read above, so a node that lost the race to another stops
        // here.
        crate::durable::claim(store, source, held, &claimed).await?;
        let provisioned = self
            .provision_restored(
                RestoreSource::Stored {
                    store: source,
                    manifest: &claimed,
                },
                record.id.clone(),
                policy,
                record.tags.clone(),
                node_id.clone(),
                record.name.clone(),
                record.public_ips.clone(),
                None,
            )
            .await;
        let (sandbox, disk) = match provisioned {
            Ok(provisioned) => provisioned,
            Err(err) => {
                self.hand_back(store, source, &node_id, manifest, generation)
                    .await;
                return Err(err);
            }
        };
        sandbox
            .generation
            .store(generation, std::sync::atomic::Ordering::Relaxed);
        *sandbox.durable.stored.lock().unwrap() =
            crate::durable::load_local(&sandbox.workdir).await;
        {
            let mut base = sandbox.base_record.lock().unwrap();
            base.created_at_unix_ms = record.created_at_unix_ms;
            base.env = record.env.clone();
            base.kit = record.kit.clone();
            base.kit_credentials = record.kit_credentials.clone();
            base.kit_selection = record.kit_selection.clone();
            base.access_revoked_at_ms = record.access_revoked_at_ms;
            base.chosen_kernel = record.chosen_kernel.clone();
            base.node_labels = record.node_labels.clone();
        }
        *sandbox.usage.lock().unwrap() = Usage {
            cpu_usec: record.cpu_usage_usec.max(manifest.cpu_usage_usec),
            rx_bytes: record.rx_bytes.max(manifest.rx_bytes),
            tx_bytes: record.tx_bytes.max(manifest.tx_bytes),
            throttled: throttled_of(&record),
            ..Default::default()
        };
        Ok((sandbox, from, disk))
    }

    /// Takes over a sandbox from a disk checkpoint by booting on it: what
    /// its guest had in memory is gone, and its disk is as the checkpoint
    /// left it.
    /// `discarded` is why a memory checkpoint's memory was dropped for it.
    #[allow(clippy::too_many_arguments)]
    async fn adopt_booting(
        &self,
        store: &crate::objstore::ObjectStore,
        source: &crate::objstore::ObjectStore,
        held: &crate::durable::Held,
        record: common::Sandbox,
        node_id: String,
        generation: u64,
        discarded: Option<&str>,
    ) -> Result<common::Sandbox, Status> {
        let manifest = &held.manifest;
        let id = record.id.clone();
        let from = manifest.node_id.clone();
        let mut claimed = manifest.clone();
        claimed.state = crate::durable::STATE_RUNNING.to_string();
        claimed.node_id = node_id.clone();
        claimed.placement = generation;
        crate::durable::claim(store, source, held, &claimed).await?;
        let sandbox = match self
            .provision_from_checkpoint(source, &claimed, record, node_id.clone())
            .await
        {
            Ok(sandbox) => sandbox,
            Err(err) => {
                self.hand_back(store, source, &node_id, manifest, generation)
                    .await;
                return Err(err);
            }
        };
        sandbox
            .generation
            .store(generation, std::sync::atomic::Ordering::Relaxed);
        if let Err(err) = self.start(&id, BootKernel::Kept).await {
            self.sandboxes.lock().await.remove(&id);
            if let Err(err) = self.tear_down(sandbox).await {
                tracing::warn!(sandbox = id, %err, "could not release a failed adopt");
            }
            self.hand_back(store, source, &node_id, manifest, generation)
                .await;
            return Err(err);
        }
        if let Some(reason) = discarded {
            self.note_memory_discarded(&sandbox, reason);
            self.persist(&sandbox).await;
        }
        tracing::info!(
            sandbox = id,
            from,
            checkpoint_at_ms = manifest.checkpoint_at_ms,
            "sandbox booted on its checkpointed disk"
        );
        Ok(sandbox.record())
    }

    /// Builds a stopped sandbox on a checkpoint's disk, in the map and ready
    /// for [`Self::start`].
    async fn provision_from_checkpoint(
        &self,
        store: &crate::objstore::ObjectStore,
        manifest: &crate::durable::Manifest,
        record: common::Sandbox,
        node_id: String,
    ) -> Result<Arc<RunningSandbox>, Status> {
        let id = record.id.clone();
        let hypervisor = manifest.hypervisor()?;
        let workdir = self.config.sandbox_dir(&id, hypervisor);
        let mut policy = record.policy.clone().unwrap_or_default();
        let resources = manifest.resources(policy.resources.take().unwrap_or_default());
        policy.resources = Some(resources.clone());
        let _disk = self
            .admit_disk(
                &node_id,
                "recover a sandbox",
                u64::from(resources.disk_mib) * burrow_common::disk::MIB,
            )
            .await?;
        let _cpu = self.admit_new_cpu(&resources).await?;
        crate::volume::validate_mounts(&policy.volumes)?;
        self.require_volumes(&policy.volumes)?;
        let guest_os = burrow_vmm::GuestOs::from_record(&record.guest_os).unwrap_or_default();
        let mut guard = Provisioning::new(self, &id, &workdir);
        let sources = match self.volume_sources(&mut policy.volumes, true).await {
            Ok(sources) => sources,
            Err(err) => return Err(guard.fail(err).await),
        };
        let lease = match self.allocate_lease(&id).await {
            Ok(lease) => lease,
            Err(err) => return Err(guard.fail(err).await),
        };
        let stage = async {
            let _ = tokio::fs::remove_dir_all(&workdir).await;
            tokio::fs::create_dir_all(&workdir)
                .await
                .map_err(|err| Status::internal(format!("creating the workdir: {err}")))?;
            let local =
                crate::durable::stage_disk(store, &self.snapshots, manifest, &workdir).await?;
            let is_tpm = crate::tpm::take(&workdir, &self.config.tpm_dir(&id)).await?;
            for ((index, mount), source) in
                crate::volume::block_mounts(&policy.volumes).zip(&sources)
            {
                tokio::fs::hard_link(source, workdir.join(volume_image(index)))
                    .await
                    .map_err(|err| {
                        Status::internal(format!("attaching volume {}: {err}", mount.volume))
                    })?;
            }
            Ok::<_, Status>((local, is_tpm))
        };
        let capabilities = hypervisor.capabilities();
        let tapped = async {
            match capabilities.is_tap_networked {
                true => {
                    tap::create(
                        &lease,
                        capabilities.is_tap_multi_queue,
                        self.config.jail_owner(hypervisor, lease.block),
                    )
                    .await
                }
                false => Ok(String::new()),
            }
        };
        let (staged, tap) = tokio::join!(stage, tapped);
        guard.tap = tap.as_ref().ok().filter(|name| !name.is_empty()).cloned();
        let (local, is_tpm) = match staged {
            Ok(staged) => staged,
            Err(err) => return Err(guard.fail(err).await),
        };
        let tap_name = match tap {
            Ok(name) => name,
            Err(err) => {
                return Err(guard
                    .fail(Status::internal(format!("tap setup: {err}")))
                    .await);
            }
        };
        let spec = crate::spec::sandbox(
            &self.config,
            &crate::spec::Guest {
                id: &id,
                workdir: &workdir,
                hypervisor,
                guest_os,
                lease: &lease,
                tap: &tap_name,
            },
            &crate::spec::Sandbox {
                resources: &resources,
                volumes: &policy.volumes,
                systemd: manifest.is_systemd.then_some(&manifest.image.systemd_boot),
                is_console_verbose: policy.is_console_verbose,
                is_tpm,
                display: crate::oci::Display::of(&manifest.image, record.display.as_ref()),
                bandwidth: crate::bandwidth::of(Some(&policy)),
                disk_io: crate::diskio::of(Some(&policy)),
            },
        );
        let record = common::Sandbox {
            id: id.clone(),
            node_id,
            template: manifest.template.clone(),
            build_digest: manifest.build_digest.clone(),
            state: common::SandboxState::Stopped as i32,
            policy: Some(policy),
            guest_ip: lease.guest_ip.to_string(),
            hypervisor: hypervisor.to_string(),
            guest_os: guest_os.as_str().to_string(),
            state_reason: String::new(),
            kernel: match crate::kernels::in_dir(&workdir, &manifest.kernel).await {
                Ok(kernel) => kernel,
                Err(err) => return Err(guard.fail(err).await),
            },
            is_tpm,
            ..record
        };
        guard.keep();
        let sandbox = Arc::new(RunningSandbox {
            id: id.clone(),
            build: build_key(&record),
            hypervisor,
            generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
            base_record: std::sync::Mutex::new(record.clone()),
            state: std::sync::atomic::AtomicI32::new(common::SandboxState::Stopped as i32),
            vm: Mutex::new(None),
            spec: std::sync::Mutex::new(spec),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            suspended_at: std::sync::atomic::AtomicI64::new(0),
            agent_channel: Mutex::new(None),
            agent_features: Mutex::new(None),
            agent_timeout: self.config.agent_timeout(guest_os),
            handshake: settled(),
            memory_chain: Mutex::new(Vec::new()),
            usage: std::sync::Mutex::new(Usage {
                cpu_usec: record.cpu_usage_usec.max(manifest.cpu_usage_usec),
                rx_bytes: record.rx_bytes.max(manifest.rx_bytes),
                tx_bytes: record.tx_bytes.max(manifest.tx_bytes),
                throttled: throttled_of(&record),
                ..Default::default()
            }),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &self.config.command_logs_dir(&id),
                self.config.command_log_rotation,
            )),
            workdir,
            lease,
            tap: tap_name,
        });
        *sandbox.durable.stored.lock().unwrap() = Some(local);
        if let Err(err) = self.register(&sandbox).await {
            let _ = self.tear_down(Arc::clone(&sandbox)).await;
            return Err(err);
        }
        self.persist(&sandbox).await;
        Ok(sandbox)
    }

    /// Puts back the manifest a failed adopt claimed over at `generation`,
    /// provided the store still names this node: the guest never ran, or was
    /// stopped, so the state is exactly as it was read.
    async fn hand_back(
        &self,
        store: &crate::objstore::ObjectStore,
        source: &crate::objstore::ObjectStore,
        node_id: &str,
        manifest: &crate::durable::Manifest,
        generation: u64,
    ) {
        if let Err(err) =
            crate::durable::release_claim(store, source, node_id, manifest, generation).await
        {
            tracing::error!(
                sandbox = manifest.id,
                %err,
                "adopt failed and the store still says the sandbox runs here; it cannot be \
                 adopted again until that is corrected"
            );
        }
    }

    /// Collects stored state nothing references, every few hours, with
    /// jitter so a fleet started together does not list the bucket together.
    /// A failed pass is retried, and warned about, every hour until one
    /// succeeds.
    pub async fn collect_stored_garbage(&self) {
        let Some(store) = self.config.object_store.clone() else {
            return;
        };
        let mut is_stalled = false;
        loop {
            let jitter = std::time::Duration::from_secs(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::from(d.subsec_nanos()) % 3600),
            );
            let interval = match is_stalled {
                true => std::time::Duration::from_secs(3600),
                false => std::time::Duration::from_secs(6 * 3600),
            };
            tokio::time::sleep(interval + jitter).await;
            is_stalled = !self.collect_stored_garbage_once(&store).await;
        }
    }

    /// One collection pass, recorded for the metrics and the heartbeat. Says
    /// whether it finished.
    async fn collect_stored_garbage_once(&self, store: &crate::objstore::ObjectStore) -> bool {
        let collector = &self.metrics.collector;
        match crate::durable::collect_garbage(store, &self.snapshots).await {
            Ok(()) => {
                if collector.error().is_some() {
                    tracing::info!("the object-store collector finished a pass again");
                }
                collector.succeeded(burrow_common::unix_now());
                true
            }
            Err(err) => {
                let failures = collector.failed(err.message().to_string());
                tracing::warn!(
                    %err,
                    failures,
                    succeeded_at = collector.succeeded_at(),
                    "the object-store collector could not finish a pass; nothing unreferenced \
                     is deleted until one does"
                );
                false
            }
        }
    }
}

/// When a sandbox was last checkpointed, and what it had done by then.
struct CheckpointClock {
    at: std::time::Instant,
    cpu_usec: u64,
    activity: i64,
}

/// How many sandboxes a node checkpoints at once.
const CHECKPOINTS_AT_ONCE: usize = 2;

/// Checkpointing running sandboxes into the object store.
impl SandboxManager {
    /// Refuses checkpoints on a node with nowhere to keep them.
    #[allow(clippy::result_large_err)]
    pub fn require_checkpoint_store(&self) -> Result<(), Status> {
        match self.config.object_store {
            Some(_) => Ok(()),
            None => Err(Status::failed_precondition(
                "checkpoints need an object store; this node has no --object-store",
            )),
        }
    }

    /// Refuses a policy asking for checkpoints on a node that cannot keep them.
    #[allow(clippy::result_large_err)]
    pub fn require_checkpointable(&self, policy: &common::Policy) -> Result<(), Status> {
        match policy.lifetime.is_some_and(|l| l.checkpoint_secs > 0) {
            true => self.require_checkpoint_store(),
            false => Ok(()),
        }
    }

    /// Checkpoints every running sandbox whose policy asks for it, once its
    /// interval, raised to the node's floor, has passed since the last.
    pub async fn checkpoint_running(&self) {
        if self.config.object_store.is_none() {
            return;
        }
        let floor = self.config.checkpoint_min_secs.max(1);
        let limit = Arc::new(tokio::sync::Semaphore::new(CHECKPOINTS_AT_ONCE));
        let clocks: Arc<std::sync::Mutex<HashMap<String, CheckpointClock>>> = Arc::default();
        let busy: Arc<std::sync::Mutex<std::collections::HashSet<String>>> = Arc::default();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let running: Vec<Arc<RunningSandbox>> = self
                .sandboxes
                .lock()
                .await
                .values()
                .filter(|sandbox| {
                    sandbox.is_running()
                        && sandbox.lifetime().checkpoint_secs > 0
                        && self.require_settled(sandbox.id()).is_ok()
                })
                .cloned()
                .collect();
            {
                let ids: std::collections::HashSet<&str> =
                    running.iter().map(|sandbox| sandbox.id()).collect();
                clocks
                    .lock()
                    .unwrap()
                    .retain(|id, _| ids.contains(id.as_str()));
            }
            for sandbox in running {
                let every =
                    std::time::Duration::from_secs(sandbox.lifetime().checkpoint_secs.max(floor));
                let id = sandbox.id().to_string();
                let is_due = clocks
                    .lock()
                    .unwrap()
                    .get(&id)
                    .is_none_or(|clock| clock.at.elapsed() >= every);
                if !is_due || !busy.lock().unwrap().insert(id.clone()) {
                    continue;
                }
                let (manager, limit, clocks, busy) = (
                    self.clone(),
                    Arc::clone(&limit),
                    Arc::clone(&clocks),
                    Arc::clone(&busy),
                );
                tokio::spawn(async move {
                    let _slot = limit.acquire().await;
                    let since = clocks.lock().unwrap().remove(&id);
                    let clock = CheckpointClock {
                        at: std::time::Instant::now(),
                        cpu_usec: sandbox.record().cpu_usage_usec,
                        activity: sandbox
                            .last_activity
                            .load(std::sync::atomic::Ordering::Relaxed),
                    };
                    if let Err(err) = manager.checkpoint_sandbox(&sandbox, since.as_ref()).await {
                        tracing::warn!(sandbox = id, err = err.message(), "checkpoint failed");
                    }
                    clocks.lock().unwrap().insert(id.clone(), clock);
                    busy.lock().unwrap().remove(&id);
                });
            }
        }
    }

    /// Whether a sandbox's disks are as its last checkpoint left them and,
    /// for a memory checkpoint, its guest has been idle since: nobody called
    /// into it and it spent under 1% of a CPU.
    async fn is_unchanged_since(
        &self,
        sandbox: &RunningSandbox,
        since: Option<&CheckpointClock>,
        is_memory: bool,
    ) -> bool {
        let Some(stored) = sandbox.durable.stored.lock().unwrap().clone() else {
            return false;
        };
        let kind = match is_memory {
            true => crate::durable::CHECKPOINT_MEMORY,
            false => crate::durable::CHECKPOINT_DISK,
        };
        if !stored.is_published || stored.manifest.checkpoint != kind {
            return false;
        }
        if crate::durable::Stamp::of(&sandbox.disk_path()).ok() != Some(stored.disk) {
            // A freeze and thaw rewrite the superblock alone, which the clone
            // the last disk checkpoint kept tells apart from a guest's writes.
            let (disk, base) = (
                sandbox.disk_path(),
                sandbox.workdir.join(crate::durable::CHECKPOINT_BASE),
            );
            let is_changed = is_memory
                || tokio::task::spawn_blocking(move || {
                    crate::rootdisk::changed_since(&disk, &base).unwrap_or(true)
                })
                .await
                .unwrap_or(true);
            if is_changed {
                return false;
            }
        }
        for (name, _) in self.written_volumes(sandbox) {
            if self.volumes.is_changed(&name).await {
                return false;
            }
        }
        if !is_memory {
            return true;
        }
        let Some(since) = since else {
            return false;
        };
        let spent = sandbox
            .record()
            .cpu_usage_usec
            .saturating_sub(since.cpu_usec);
        sandbox
            .last_activity
            .load(std::sync::atomic::Ordering::Relaxed)
            <= since.activity
            && u128::from(spent) * 100 < since.at.elapsed().as_micros()
    }

    /// The image a sandbox's disk is stored as a diff against: its own link
    /// to its template's image, or for a macOS machine its template's disk
    /// while this node has the template.
    async fn disk_image_of(&self, sandbox: &RunningSandbox) -> Option<PathBuf> {
        let path = match crate::macnode::is_macos(sandbox.guest_os()) {
            true => self
                .config
                .builds_dir()
                .join(sandbox.build())
                .join(burrow_vmm::VZ_DISK_FILE),
            false => sandbox.workdir.join(TEMPLATE_ROOTFS),
        };
        tokio::fs::try_exists(&path)
            .await
            .unwrap_or(false)
            .then_some(path)
    }

    /// Takes one checkpoint of a running sandbox, skipping it when nothing
    /// changed since the last.
    async fn checkpoint_sandbox(
        &self,
        sandbox: &Arc<RunningSandbox>,
        since: Option<&CheckpointClock>,
    ) -> Result<(), Status> {
        let Some(store) = self.config.object_store.clone() else {
            return Ok(());
        };
        let store = store.sealed(
            self.config
                .data_keys
                .get(burrow_common::datakey::Kind::Sandbox, sandbox.id())
                .await?,
        );
        self.require_vmm(sandbox).await?;
        let is_memory = sandbox.lifetime().is_memory_checkpointed
            && sandbox.layout().memory.is_some()
            && !burrow_vmm::GuestOs::from_record(&sandbox.record().guest_os)
                .unwrap_or_default()
                .profile()
                .is_disk_only_snapshot;
        if self.is_unchanged_since(sandbox, since, is_memory).await {
            tracing::debug!(
                sandbox = sandbox.id(),
                "nothing changed; checkpoint skipped"
            );
            return Ok(());
        }
        let previous = sandbox.durable.stored.lock().unwrap().clone();
        let Some(mut draft) = self.draft_manifest(sandbox, previous.as_ref()).await? else {
            return Ok(());
        };
        draft.checkpoint_at_ms = burrow_common::unix_now_ms();
        let token = sandbox.durable.cancel.lock().unwrap().clone();
        // Taken before the guest is touched, so the freeze or pause never
        // waits on an upload still running.
        let mut volumes = Vec::new();
        for (name, path) in self.written_volumes(sandbox) {
            let guard = self.volumes.lock_upload(&name).await;
            volumes.push((name, path, guard));
        }
        let capture = sandbox.workdir.join(".checkpoint.ext4");
        let started = std::time::Instant::now();
        // Read before each clone, with the disks still: a later read that
        // matches means nothing was written since the clone either.
        let stamps = || {
            std::iter::once(sandbox.disk_path())
                .chain(volumes.iter().map(|(name, _, _)| self.volumes.image(name)))
                .map(|path| crate::durable::Stamp::of(&path))
                .collect::<std::io::Result<Vec<_>>>()
        };
        let volume_captures: Vec<(PathBuf, PathBuf)> = volumes
            .iter()
            .map(|(name, _, _)| {
                (
                    self.volumes.image(name),
                    sandbox.workdir.join(format!(".checkpoint-{name}.img")),
                )
            })
            .collect();
        let (paused_for, is_frozen, stamps) = match is_memory {
            true => {
                let stamps = stamps()
                    .map_err(|err| Status::internal(format!("reading the disks: {err}")))?;
                let paused_for = self
                    .write_state(sandbox, Some(&capture), &volume_captures, true)
                    .await?;
                sandbox.compact_past(MAX_MEMORY_CHAIN).await;
                (paused_for, false, stamps)
            }
            false => {
                let mut paths: Vec<String> =
                    volumes.iter().map(|(_, path, _)| path.clone()).collect();
                paths.insert(0, "/".to_string());
                let disk = sandbox.disk_path();
                let (captured, frozen_for, is_frozen) = with_frozen(sandbox, paths, async {
                    let stamps = stamps()?;
                    crate::rootdisk::clone(&disk, &capture).await?;
                    for (image, dest) in &volume_captures {
                        crate::rootdisk::clone(image, dest).await?;
                    }
                    Ok::<_, std::io::Error>(stamps)
                })
                .await;
                let stamps = captured
                    .map_err(|err| Status::internal(format!("capturing the disks: {err}")))?;
                (frozen_for, is_frozen, stamps)
            }
        };
        let mut stamps = stamps.into_iter();
        let stamp = stamps.next().unwrap_or_default();
        tracing::info!(
            sandbox = sandbox.id(),
            kind = if is_memory { "memory" } else { "disk" },
            paused_ms = paused_for.as_millis() as u64,
            is_frozen,
            "checkpoint captured"
        );

        let _uploading = sandbox.durable.upload.lock().await;
        let uploaded = tokio::select! {
            () = token.cancelled() => Err(Status::aborted("the sandbox suspended or stopped")),
            uploaded = async {
                for (((name, _, _), (_, dest)), stamp) in
                    volumes.iter().zip(&volume_captures).zip(stamps)
                {
                    self.volumes.upload_capture(name, dest, stamp).await?;
                    if let Some(generation) = self.volumes.generation(name).await {
                        draft.volumes.insert(name.clone(), generation);
                    }
                }
                let blobs = crate::blobs::BlobStore::new(&self.config.data_dir);
                match is_memory {
                    true => {
                        let staged = sandbox.workdir.join(".checkpoint");
                        let _ = tokio::fs::remove_dir_all(&staged).await;
                        tokio::fs::create_dir_all(&staged)
                            .await
                            .map_err(|err| Status::internal(format!("staging: {err}")))?;
                        draft.checkpoint = crate::durable::CHECKPOINT_MEMORY.to_string();
                        let chain = sandbox.stage_fork(&staged, None, Some(&capture)).await?;
                        let packed = staged.join(crate::tpm::FILE);
                        draft.tpm_digest = self
                            .store_tpm(&store, sandbox, Some(&packed))
                            .await?;
                        let mut uploaded = crate::durable::upload(
                            &store,
                            &blobs,
                            &staged,
                            sandbox.logs.dir(),
                            &chain,
                            draft,
                            previous.as_ref(),
                        )
                        .await;
                        if let Ok(local) = &mut uploaded {
                            local.disk = stamp;
                        }
                        let _ = tokio::fs::remove_dir_all(&staged).await;
                        uploaded
                    }
                    false => {
                        let image = self.disk_image_of(sandbox).await;
                        draft.tpm_digest = self.store_tpm(&store, sandbox, None).await?;
                        crate::durable::upload_disk_checkpoint(
                            &store,
                            &blobs,
                            &sandbox.workdir,
                            &capture,
                            image.as_deref(),
                            stamp,
                            draft,
                            previous.as_ref(),
                        )
                        .await
                    }
                }
            } => uploaded,
        };
        drop(volumes);
        for (_, dest) in &volume_captures {
            let _ = tokio::fs::remove_file(dest).await;
        }
        sandbox.discard_capture(&capture).await;
        let local = uploaded?;
        // Kept in the working directory as a suspend's record is, so a
        // restarted node knows what the store holds.
        crate::durable::save_local(&sandbox.workdir, &local).await?;
        *sandbox.durable.stored.lock().unwrap() = Some(local);
        self.announce_now();
        tracing::info!(
            sandbox = sandbox.id(),
            took_ms = started.elapsed().as_millis() as u64,
            "checkpoint is in the object store"
        );
        Ok(())
    }
}

/// The memory the host has available, in MiB.
fn available_memory_mib() -> u64 {
    sysinfo::System::new().map_or(u64::MAX, |mut sys| {
        sys.refresh_memory();
        sys.available_memory() / burrow_common::disk::MIB
    })
}

/// Folds what a warm-created guest faults on in its first moments into its
/// snapshot's plan, once they are over.
fn learn_behind(dir: PathBuf, workdir: PathBuf, hypervisor: Hypervisor, lessee: String) {
    tokio::spawn(async move {
        tokio::time::sleep(burrow_vmm::EARLY_WINDOW + std::time::Duration::from_secs(1)).await;
        match crate::warm::learn(&dir, &workdir, hypervisor, &lessee).await {
            Ok(added) => tracing::debug!(dir = %dir.display(), added, "prefetch plan learned"),
            Err(err) => tracing::debug!(dir = %dir.display(), %err, "prefetch plan not learned"),
        }
    });
}

/// Has the page-fault handler record what the guest touches, for a sandbox
/// whose state goes to the object store. Only where the handler serves memory
/// anyway: asking for a recording turns it on, and for a single snapshot file
/// the kernel serves memory more cheaply.
fn record_working_set(spec: &mut MachineSpec, is_stored: bool) {
    let is_served = spec.restore.memory.is_lazy
        || spec.restore.memory.chain.len() > 1
        || spec.restore.memory.prefetch.is_some()
        || spec.restore.memory.source.is_some();
    if is_stored && is_served {
        spec.restore.memory.record_prefetch = Some(crate::durable::WORKING_SET.to_string());
    }
}

/// Replaces every secret on a record with its sealed form, keyed by the
/// sandbox and the place the value sits, for the row on disk.
fn seal_secrets(
    vault: &burrow_common::vault::Vault,
    record: &mut common::Sandbox,
) -> Result<(), burrow_common::vault::Error> {
    map_secrets(record, |context, value| vault.seal(context, value))
}

fn open_secrets(
    vault: &burrow_common::vault::Vault,
    record: &mut common::Sandbox,
) -> Result<(), burrow_common::vault::Error> {
    map_secrets(record, |context, value| vault.unseal(context, value))
}

/// Rewrites each secret on a record in place, passing `f` the value and a
/// context naming the sandbox and where the value sits.
fn map_secrets(
    record: &mut common::Sandbox,
    f: impl Fn(&str, &str) -> Result<String, burrow_common::vault::Error>,
) -> Result<(), burrow_common::vault::Error> {
    let id = &record.id;
    let apply = |place: String, value: &mut String| -> Result<(), burrow_common::vault::Error> {
        *value = f(&format!("{id}/{place}"), value)?;
        Ok(())
    };
    if let Some(network) = record.policy.as_mut().and_then(|p| p.network.as_mut()) {
        for (i, rule) in network.rules.iter_mut().enumerate() {
            match rule.action.as_mut() {
                Some(common::request_rule::Action::SetHeaders(set)) => {
                    for (j, header) in set.headers.iter_mut().enumerate() {
                        apply(format!("rules/{i}/headers/{j}"), &mut header.value)?;
                    }
                }
                Some(common::request_rule::Action::Forward(forward))
                    if !forward.secret.is_empty() =>
                {
                    apply(format!("rules/{i}/forward"), &mut forward.secret)?;
                }
                _ => {}
            }
        }
    }
    for (service, value) in record.kit_credentials.iter_mut() {
        apply(format!("credentials/{service}"), value)?;
    }
    Ok(())
}

/// Writes the sections a caller named onto a sandbox's policy.
///
/// Present replaces, absent leaves. Written out rather than assigned from a
/// whole `Policy` because `None` here means "the caller said nothing about
/// this", not "the caller wants no restriction": the two are the same value on
/// a create and must not be on an update.
fn apply_access_policy(
    policy: &mut common::Policy,
    exec: Option<common::ExecPolicy>,
    fs: Option<common::FsPolicy>,
) {
    if let Some(exec) = exec {
        policy.exec = Some(exec);
    }
    if let Some(fs) = fs {
        policy.fs = Some(fs);
    }
}

type PeeringsByGuest = HashMap<std::net::Ipv4Addr, Vec<burrow_net::policy::Peering>>;

/// A sandbox's declared egress mode. An unset policy means no egress: a
/// sandbox that never stated what it needs gets nothing, rather than
/// inheriting whatever the default happens to be.
fn policy_mode(record: &common::Sandbox) -> firewall::Mode {
    record
        .policy
        .as_ref()
        .and_then(|p| p.network.as_ref())
        .and_then(|n| firewall::Mode::try_from(n.mode).ok())
        .unwrap_or_default()
}

/// A Mac's auxiliary storage, which its machine writes like a disk and its
/// restore reads back as the save left it.
fn aux_storage(boot: &burrow_vmm::Boot) -> Option<String> {
    match boot {
        #[cfg(target_os = "macos")]
        burrow_vmm::Boot::MacOs(boot) => Some(boot.aux.clone()),
        _ => None,
    }
}

/// Hotplugs a sandbox's volumes onto its running VM, in the order the
/// handshake names their devices.
async fn attach_volumes(
    vm: &Vm,
    mounts: &[common::VolumeMount],
    guest_os: burrow_vmm::GuestOs,
) -> Result<(), Status> {
    for (index, mount) in crate::volume::block_mounts(mounts) {
        let drive = DriveSpec {
            id: crate::volume::drive_id(index, guest_os),
            path: volume_image(index),
            is_root: false,
            is_read_only: mount.is_read_only,
        };
        vm.attach_drive(&drive)
            .await
            .map_err(|err| Status::internal(format!("attaching volume {}: {err}", mount.volume)))?;
    }
    Ok(())
}

/// The node's extra kernel arguments, made verbose for a sandbox debugging
/// its template: `quiet` and any `loglevel` dropped for `loglevel=7`, so the
/// kernel's whole boot reaches the console.
pub(crate) fn guest_boot_args(extra: &str, is_verbose: bool) -> String {
    if !is_verbose {
        return extra.to_string();
    }
    extra
        .split_whitespace()
        .filter(|arg| *arg != "quiet" && !arg.starts_with("loglevel="))
        .chain(["loglevel=7"])
        .collect::<Vec<_>>()
        .join(" ")
}

/// Tells the agent to run the template's systemd under it, and how, and the
/// hypervisor, which decides how a power-off ends the VM.
///
/// A warm build always waits for systemd to finish starting, whatever the
/// template accepts for a cold boot: its clones restore with it up.
pub(crate) fn guest_mode_arg(
    systemd: Option<&crate::oci::SystemdBoot>,
    hypervisor: Hypervisor,
    is_warm: bool,
) -> String {
    let Some(systemd) = systemd else {
        return String::new();
    };
    let mut args = format!("burrow.systemd=1 burrow.hypervisor={hypervisor}");
    if systemd.is_ready_at_agent && !is_warm {
        args.push_str(" burrow.systemd.ready=agent");
    }
    if !systemd.unmask.is_empty() {
        args.push_str(" burrow.systemd.unmask=");
        args.push_str(&systemd.unmask.join(","));
    }
    args
}

/// Hands a sandbox's staged files to the uid and gid its VMM drops to, which
/// no other VM on the node has: the directory becomes theirs alone, 0700, and
/// every file in it the VMM uses theirs alone, 0600.
///
/// `shared` names the entries in `workdir` that are hard links into a
/// directory this sandbox does not own alone (the template's kernel and
/// rootfs, a warm snapshot's files, a read-only volume mount), and those are
/// left untouched: a shared inode cannot carry one sandbox's owner, and
/// handing it to one VMM would let a guest that escapes it write what every
/// other sandbox restores from. The warm snapshot's files are root's alone and
/// reach the VMM without its opening them, its memory through the page-fault
/// handler. What is not in `shared` is this sandbox's alone, a copy rather
/// than a link.
///
/// The one shared inode that is *not* in `shared` is a writable volume mount,
/// which has to be writable by the VMM and cannot be a copy without ceasing to
/// be the volume. That grant is therefore made temporary rather than avoided:
/// the image's owner is recorded before this runs (see
/// [`crate::volume::VolumeStore::remember_owner`]) and put back the moment the
/// sandbox's claim is released, so it lasts as long as the mount and not the
/// life of the volume.
///
/// What only burrowd reads (the TPM's state, the console log) stays root's.
pub(crate) async fn grant_to_jail(
    workdir: &Path,
    (uid, gid): (u32, u32),
    shared: &std::collections::HashSet<String>,
) -> std::io::Result<()> {
    let workdir = workdir.to_path_buf();
    let shared = shared.clone();
    tokio::task::spawn_blocking(move || own_tree(&workdir, (uid, gid), &shared))
        .await
        .map_err(|err| std::io::Error::other(format!("chown did not run: {err}")))?
}

/// [`grant_to_jail`]'s work, blocking.
pub(crate) fn own_tree(
    workdir: &Path,
    (uid, gid): (u32, u32),
    shared: &std::collections::HashSet<String>,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let own = |path: &Path, mode: u32| {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    };
    own(workdir, 0o700)?;
    // What Firecracker's jailer makes in the chroot, its copy of the binary
    // and the device and mount points, is the jailer's to own.
    const JAILER_MADE: [&str; 5] = ["firecracker", "firecracker.pid", "dev", "run", "sys"];
    for entry in std::fs::read_dir(workdir)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if shared.contains(&name) || JAILER_MADE.contains(&name.as_str()) {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if name == crate::tpm::FILE
            || name == burrow_vmm::console::LOG
            || name == burrow_vmm::console::ROTATED
        {
            std::os::unix::fs::lchown(entry.path(), Some(0), Some(0))?;
            std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o600))?;
            continue;
        }
        let mode = match kind.is_dir() {
            true => 0o700,
            false => 0o600,
        };
        own(&entry.path(), mode)?;
    }
    Ok(())
}

/// Removes a directory holding guest memory, shredding the memory first:
/// see [`burrow_vmm::memfile::shred`].
pub(crate) async fn remove_shredded(dir: &Path) -> std::io::Result<()> {
    let tree = dir.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || burrow_vmm::memfile::shred_memory(&tree)).await;
    tokio::fs::remove_dir_all(dir).await
}

/// Refuses nested virtualization from a template whose kernel could not
/// give the guest a usable /dev/kvm. A firmware-booted guest brings its own
/// hypervisor, so only a kernel-booted one is judged.
#[allow(clippy::result_large_err)]
fn require_nested_kernel(
    template: &str,
    guest_os: burrow_vmm::GuestOs,
    kernel: Option<&common::Kernel>,
    resources: &common::ResourcePolicy,
) -> Result<(), Status> {
    if !resources.is_nested_virt_enabled || guest_os.profile().boots_firmware {
        return Ok(());
    }
    let is_kvm = kernel
        .and_then(|k| k.capabilities)
        .is_some_and(|caps| caps.is_kvm_built_in);
    if is_kvm {
        return Ok(());
    }
    Err(Status::failed_precondition(format!(
        "template {template}'s kernel {} has no KVM built in, so its guest could not run VMs; \
         rebuild the template with --kernel naming one that has (Cloud Hypervisor's own kernel \
         does)",
        kernel.map_or("", |k| k.name.as_str())
    )))
}

/// Why the guest booted on the kernel in `workdir` cannot take memory while
/// it runs, if it cannot.
async fn no_virtio_mem(workdir: &Path) -> Option<String> {
    let inspected = crate::kernels::inspect(&workdir.join(TEMPLATE_KERNEL))
        .await
        .ok()?;
    (!inspected.detected.capabilities.is_virtio_mem_built_in).then(|| {
        format!(
            "the guest's kernel ({} {}) has no virtio-mem built in, so it cannot take memory \
             while it runs; shut it down, update it, and boot it, or rebuild its template with \
             a kernel that has CONFIG_VIRTIO_MEM",
            inspected.detected.version,
            crate::kernels::short(&inspected.digest)
        )
    })
}

/// Creates a sandbox working directory with the template's image linked in
/// beside the guest's boot file: the template's kernel, linked, or for a
/// Windows guest the node's `firmware`, copied. Hard links keep creation
/// cheap; the root disk cloned from the image is the sandbox's own, and the
/// guest never sees the image itself.
async fn prepare_workdir(
    template_dir: &Path,
    workdir: &Path,
    guest_os: burrow_vmm::GuestOs,
    firmware: &Path,
) -> std::io::Result<()> {
    if tokio::fs::try_exists(workdir).await.unwrap_or(false) {
        tokio::fs::remove_dir_all(workdir).await?;
    }
    tokio::fs::create_dir_all(workdir).await?;
    let mut linked = vec![TEMPLATE_ROOTFS];
    match crate::boot::file(guest_os) {
        crate::boot::FIRMWARE => crate::boot::take_firmware(firmware, workdir).await?,
        kernel => linked.push(kernel),
    }
    for file in linked {
        let source = template_dir.join(file);
        if !tokio::fs::try_exists(&source).await.unwrap_or(false) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("missing {}", source.display()),
            ));
        }
        crate::rootdisk::link_or_clone(&source, &workdir.join(file)).await?;
    }
    Ok(())
}

/// A request rule seen to have expired.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ExpiredRule {
    sandbox_id: String,
    /// Position in the policy, which is how the proxy's audit records name a
    /// rule too.
    index: usize,
    domain: String,
    expires_at_unix_ms: u64,
}

impl ExpiredRule {
    /// The audit record saying the rule stopped applying.
    ///
    /// Filed with the refusals: it is a grant withdrawn, and the refusal
    /// queue is the one the audit log does not shed under load.
    fn event(&self, guest_ip: std::net::Ipv4Addr) -> burrow_proxy::EgressEvent {
        burrow_proxy::EgressEvent {
            at_ms: burrow_proxy::unix_now_ms(),
            sandbox_id: self.sandbox_id.clone(),
            source_ip: guest_ip.to_string(),
            destination: "policy".into(),
            host: Some(self.domain.clone()),
            port: 0,
            is_allowed: false,
            reason: format!(
                "request rule {} for {} expired at unix ms {}; it no longer applies",
                self.index, self.domain, self.expires_at_unix_ms
            ),
            bytes_sent: 0,
            bytes_received: 0,
            dropped_records: 0,
        }
    }
}

/// Redirects an open-mode sandbox's HTTPS to an inspected host's addresses,
/// as the resolver hands them out. See [`burrow_proxy::dns::Redirect`].
struct InspectionRedirect {
    /// The same lock every render holds, so an element added here is never
    /// added in the middle of a render that would flush it.
    firewall: Arc<tokio::sync::Mutex<()>>,
    policies: Arc<burrow_proxy::PolicyTable>,
}

impl burrow_proxy::dns::Redirect for InspectionRedirect {
    fn redirect<'a>(
        &'a self,
        source: std::net::IpAddr,
        addresses: &'a [std::net::IpAddr],
        lifetime: std::time::Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            // The ruleset names sandboxes by their v4 address; a query that
            // arrived over v6 is the same sandbox.
            let guest = match burrow_proxy::policy::unmap(source) {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => self
                    .policies
                    .get(source)
                    .and_then(|policy| self.policies.ipv4_of(&policy.sandbox_id)),
            };
            let Some(guest) = guest else {
                return;
            };
            let v4: Vec<std::net::Ipv4Addr> = addresses
                .iter()
                .filter_map(|address| match burrow_proxy::policy::unmap(*address) {
                    std::net::IpAddr::V4(v4) => Some(v4),
                    std::net::IpAddr::V6(_) => None,
                })
                .collect();
            let commands = firewall::redirect_inspected(guest, &v4, lifetime.as_secs());
            if commands.is_empty() {
                return;
            }
            let _ordered = self.firewall.lock().await;
            // Failing here costs the brokering, never the secret: the
            // connection leaves the node directly, as open mode's always
            // does, with no credential set on it.
            if let Err(err) = firewall::apply(&commands).await {
                tracing::warn!(%guest, %err, "could not redirect an inspected host's addresses");
            }
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A boot keeps the kernel it last ran, names one, or takes its build's,
    /// one of them at most.
    #[test]
    fn a_boot_names_one_kernel_at_most() {
        assert_eq!(
            BootKernel::of(false, String::new(), false).unwrap(),
            BootKernel::Default
        );
        assert_eq!(
            BootKernel::of(true, String::new(), false).unwrap(),
            BootKernel::Kept
        );
        assert_eq!(
            BootKernel::of(false, "burrow-linux".into(), false).unwrap(),
            BootKernel::Named("burrow-linux".into())
        );
        assert_eq!(
            BootKernel::of(false, String::new(), true).unwrap(),
            BootKernel::Build
        );
        for (is_kept, kernel, is_build) in [
            (true, "burrow-linux", false),
            (true, "", true),
            (false, "burrow-linux", true),
        ] {
            let both = BootKernel::of(is_kept, kernel.into(), is_build).unwrap_err();
            assert_eq!(both.code(), tonic::Code::InvalidArgument);
        }
    }

    /// A kernel a boot names sticks: plain boots run it again, from this
    /// node's image of it where there is one and as last run elsewhere,
    /// until a boot names another or takes the build's.
    #[test]
    fn a_named_kernel_sticks_until_changed() {
        let named = BootKernel::Named("burrow-linux".into());
        assert_eq!(
            named.take("", false),
            KernelTake::Node("burrow-linux".into())
        );
        let chosen = named.chosen_after("");
        assert_eq!(chosen, "burrow-linux");

        assert_eq!(
            BootKernel::Default.take(&chosen, true),
            KernelTake::Node("burrow-linux".into())
        );
        assert_eq!(BootKernel::Default.take(&chosen, false), KernelTake::Last);
        assert_eq!(BootKernel::Default.chosen_after(&chosen), chosen);
        assert_eq!(BootKernel::Kept.take(&chosen, true), KernelTake::Last);
        assert_eq!(BootKernel::Kept.chosen_after(&chosen), chosen);

        assert_eq!(BootKernel::Build.take(&chosen, true), KernelTake::Build);
        let cleared = BootKernel::Build.chosen_after(&chosen);
        assert_eq!(cleared, "");
        assert_eq!(BootKernel::Default.take(&cleared, true), KernelTake::Build);
        assert_eq!(BootKernel::Kept.take(&cleared, true), KernelTake::Last);
    }

    /// Overcommit raises what a node admits to its cores times the ratio, and
    /// a refusal says what it ran into.
    #[test]
    fn cpu_admission_allows_the_overcommitted_capacity() {
        assert!(cpu_fit(4, 1.0, 3000, 1000).is_ok());
        assert_eq!(
            cpu_fit(4, 1.0, 4000, 500).unwrap_err().message(),
            "this node has 4 CPUs and 4 committed; 0.5 more do not fit"
        );
        assert!(cpu_fit(4, 4.0, 15_000, 1000).is_ok());
        assert_eq!(
            cpu_fit(4, 4.0, 15_000, 2000).unwrap_err().message(),
            "this node has 4 CPUs overcommitted to 16 and 15 committed; 2 more do not fit"
        );
    }

    /// Memory another VMM build saved is refused by name, and memory saved
    /// with no version, as Burrow 0.1 left it, is refused.
    #[tokio::test]
    async fn memory_restores_only_under_the_build_that_wrote_it() {
        let mut manager = manager().await;
        let fc = Hypervisor::Firecracker;
        manager.config.firecracker_version = "v1.16.2-burrow.1+4567cdef".into();
        assert!(
            manager
                .require_restorable("it", fc, "v1.16.2-burrow.1+4567cdef")
                .is_ok()
        );
        let err = manager.require_restorable("it", fc, "").unwrap_err();
        assert!(err.message().contains("Burrow 0.1"), "{}", err.message());
        let err = manager
            .require_restorable("sandbox sbx_1's memory", fc, "v1.16.1-burrow.1+0123abcd")
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(
            err.message()
                .contains("firecracker v1.16.1-burrow.1+0123abcd")
                && err
                    .message()
                    .contains("firecracker v1.16.2-burrow.1+4567cdef"),
            "{}",
            err.message()
        );
    }

    /// Memory saved by a VMM build the node no longer runs, as a Firecracker
    /// upgrade that changes the snapshot format leaves every suspended
    /// sandbox's, is discarded on resume and the sandbox boots on its disk.
    #[tokio::test]
    async fn a_suspended_sandbox_with_unrestorable_memory_boots_on_its_disk() {
        let mut manager = manager().await;
        manager.config.firecracker_version = "v1.16.2-burrow.1+4567cdef".into();
        let workdir = std::env::temp_dir().join(format!(
            "burrow-resume-unrestorable-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&workdir).unwrap();
        for file in ["snapshot.vmstate", "snapshot.mem"] {
            std::fs::write(workdir.join(file), b"x").unwrap();
        }
        let sandbox = Arc::new(sandbox_in(workdir.clone()));
        sandbox.base_record.lock().unwrap().hypervisor_version = "v1.16.1-burrow.1+0123abcd".into();
        sandbox.enter_suspended();
        *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), Arc::clone(&sandbox));

        // The test has no VMM, so the boot it falls back to fails at launch,
        // for whichever reason the host gives first.
        let err = manager.resume("sbx_a").await.unwrap_err();
        assert!(
            err.message().starts_with("boot failed"),
            "{}",
            err.message()
        );
        assert!(!workdir.join("snapshot.mem").exists());
        assert!(!workdir.join("snapshot.vmstate").exists());
        assert!(sandbox.memory_chain.lock().await.is_empty());
        let record = sandbox.record();
        assert_eq!(record.state, common::SandboxState::Stopped as i32);
        assert!(record.is_memory_discarded);
        assert!(
            record
                .memory_discarded_reason
                .contains("firecracker v1.16.1-burrow.1+0123abcd"),
            "{}",
            record.memory_discarded_reason
        );
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// Staging a snapshot reads the record more than once; holding it across
    /// those reads used to deadlock the node.
    #[tokio::test]
    async fn staging_a_snapshot_lets_go_of_the_record() {
        let workdir =
            std::env::temp_dir().join(format!("burrow-stage-{}", uuid::Uuid::new_v4().simple()));
        let dest = workdir.join("staged");
        std::fs::create_dir_all(&dest).unwrap();
        let sandbox = sandbox_in(workdir.clone());
        let layout = sandbox.layout();
        for file in [
            crate::boot::file(sandbox.guest_os()),
            TEMPLATE_ROOTFS,
            layout.state,
            crate::rootdisk::ROOT_DISK,
            "snapshot.mem",
        ] {
            std::fs::write(workdir.join(file), b"x").unwrap();
        }
        *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
        let staged = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sandbox.stage_snapshot(&dest, None),
        )
        .await
        .expect("staging finished")
        .unwrap();
        assert_eq!(staged.chain, vec!["snapshot.mem".to_string()]);
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// Memory saved under another build, by Burrow 0.1, or on a CPU the
    /// orchestrator found this node cannot show is discarded for a cold boot
    /// of its disk, and refused, naming why, when the caller requires it.
    #[tokio::test]
    async fn unrestorable_memory_is_discarded_unless_required() {
        let mut manager = manager().await;
        let fc = Hypervisor::Firecracker;
        let running = "v1.16.2-burrow.1+4567cdef";
        manager.config.firecracker_version = running.into();
        let lenient = SavedMemory::default();
        let strict = SavedMemory {
            is_required: true,
            ..Default::default()
        };
        assert_eq!(
            manager
                .memory_to_discard("snapshot snap_a", fc, running, &strict)
                .unwrap(),
            None
        );

        let old = "v1.16.1-burrow.1+0123abcd";
        let reason = manager
            .memory_to_discard("snapshot snap_a", fc, old, &lenient)
            .unwrap()
            .expect("discarded");
        assert!(reason.contains(old) && reason.contains(running), "{reason}");
        let refused = manager
            .memory_to_discard("snapshot snap_a", fc, old, &strict)
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert_eq!(refused.message(), reason);

        let reason = manager
            .memory_to_discard("snapshot snap_a", fc, "", &lenient)
            .unwrap()
            .expect("discarded");
        assert!(reason.contains("Burrow 0.1"), "{reason}");

        let cpu = "node n2 cannot restore snapshot snap_a's memory on its CPU: it lacks avx512f";
        let found = SavedMemory {
            unrestorable: cpu.into(),
            ..Default::default()
        };
        assert_eq!(
            manager
                .memory_to_discard("snapshot snap_a", fc, running, &found)
                .unwrap()
                .as_deref(),
            Some(cpu)
        );
        let refused = manager
            .memory_to_discard(
                "snapshot snap_a",
                fc,
                running,
                &SavedMemory {
                    is_required: true,
                    ..found
                },
            )
            .unwrap_err();
        assert_eq!(refused.message(), cpu);
    }

    /// A create from a snapshot of another build's memory goes on to a cold
    /// boot of its disk rather than being refused, unless the caller requires
    /// the memory; a disk-only snapshot never asks.
    #[tokio::test]
    async fn a_create_from_unrestorable_memory_boots_its_disk_unless_required() {
        let mut manager = manager().await;
        manager.config.firecracker_version = "v1.16.2-burrow.1+4567cdef".into();
        let old = "v1.16.1-burrow.1+0123abcd";
        let mut manifest =
            crate::snapshot::tests::manifest("snap_old", "sbx_src", "2026-11-01T00:00:00Z");
        manifest.hypervisor_version = old.into();
        manager.snapshots.hold_for_tests(&manifest).await;
        let mut disk =
            crate::snapshot::tests::manifest("snap_disk", "sbx_src", "2026-11-01T00:00:00Z");
        disk.is_disk_only = true;
        disk.hypervisor_version = old.into();
        manager.snapshots.hold_for_tests(&disk).await;
        let create = |snapshot: &str, memory: SavedMemory| {
            manager.create_from_snapshot(
                "sbx_new".into(),
                snapshot.into(),
                common::Policy::default(),
                HashMap::new(),
                "node1".into(),
                String::new(),
                String::new(),
                memory,
            )
        };
        let strict = SavedMemory {
            is_required: true,
            ..Default::default()
        };
        let refused = create("snap_old", strict.clone()).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains(&format!("firecracker {old}")),
            "{}",
            refused.message()
        );
        // The test has no VMM or tap, so the cold boot fails further on.
        let booting = create("snap_old", SavedMemory::default())
            .await
            .unwrap_err();
        assert!(!booting.message().contains(old), "{}", booting.message());
        assert!(manager.creating.lock().await.is_empty());

        let err = create("snap_disk", strict).await.unwrap_err();
        assert!(!err.message().contains(old), "{}", err.message());
    }

    /// A snapshot from before the vCPU ceiling restores its memory as the VM
    /// it was taken of, with no vCPUs above its own, and the sandbox takes
    /// the node's default ceiling at its next fresh boot.
    #[tokio::test]
    async fn a_snapshot_from_before_the_vcpu_ceiling_restores_its_memory() {
        let mut manager = manager().await;
        let old: serde_json::Value =
            serde_json::from_str(crate::migrate_0_3::vcpus::tests::SNAPSHOT).unwrap();
        let id = old["id"].as_str().unwrap();
        manager.config.firecracker_version = old["hypervisor_version"].as_str().unwrap().into();
        let dir = manager.snapshots.path(id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            crate::migrate_0_3::vcpus::tests::SNAPSHOT,
        )
        .unwrap();
        let manifest = manager.snapshots.manifest_for_restore(id).await.unwrap();
        let strict = SavedMemory {
            is_required: true,
            ..Default::default()
        };
        let hypervisor = manifest.hypervisor().unwrap();
        assert_eq!(
            manager
                .memory_to_discard(id, hypervisor, &manifest.hypervisor_version, &strict)
                .unwrap(),
            None
        );
        let from = RestoredShape {
            hypervisor,
            guest_os: manifest.guest_os(),
            vcpus: manifest.vcpus,
            max_vcpus: manifest.max_vcpus.max(manifest.vcpus),
            mem_mib: manifest.mem_mib,
            boot_mem_mib: manifest.boot_mem_mib,
            max_mem_mib: manifest.max_mem_mib,
            disk_mib: manifest.disk_mib,
            cpu_floor_millis: 0,
        };
        assert!(
            plan_reshape(id, &from, &Default::default())
                .unwrap()
                .is_empty()
        );
        let resources = manifest.resources(Default::default());
        let cpu = burrow_vmm::CpuSpec {
            vcpus: resources.vcpus,
            max_vcpus: resources.max_vcpus,
            template: Default::default(),
        };
        assert_eq!((cpu.ceiling(), cpu.boot_arg()), (2, None));
        assert_eq!(cpu_online_millis(resources.vcpus, resources.max_vcpus), 0);

        let mut booted = resources.clone();
        pin_boot_vcpus(&mut booted, hypervisor, from.guest_os).unwrap();
        assert_eq!(booted.max_vcpus, max_vcpus(2, 0));
    }

    /// A suspended source whose memory another build saved forks by its
    /// disk, unless the caller requires the memory.
    #[tokio::test]
    async fn a_fork_of_unrestorable_memory_boots_its_disk_unless_required() {
        let mut manager = manager().await;
        manager.config.firecracker_version = "v1.16.2-burrow.1+4567cdef".into();
        let workdir = std::env::temp_dir().join(format!(
            "burrow-fork-unrestorable-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&workdir).unwrap();
        let sandbox = Arc::new(sandbox_in(workdir.clone()));
        sandbox.base_record.lock().unwrap().hypervisor_version = "v1.16.1-burrow.1+0123abcd".into();
        sandbox.enter_suspended();
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), Arc::clone(&sandbox));
        let fork = |memory: SavedMemory| {
            manager.fork(
                "sbx_a",
                "sbx_child".into(),
                None,
                "node1".into(),
                String::new(),
                memory,
            )
        };
        let refused = fork(SavedMemory {
            is_required: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(
            refused.message().contains("sandbox sbx_a's memory"),
            "{}",
            refused.message()
        );
        let booting = fork(SavedMemory::default()).await.unwrap_err();
        assert!(
            !booting.message().contains("v1.16.1-burrow.1+0123abcd"),
            "{}",
            booting.message()
        );
        assert!(manager.creating.lock().await.is_empty());
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// Creates still in flight hold their CPU, so a node refuses the one
    /// that would overfill it before any of them registers, and reports them
    /// as committed meanwhile.
    #[tokio::test]
    async fn creates_in_flight_hold_their_cpu() {
        let mut manager = manager().await;
        manager.config.cpu_overcommit = 2.0;
        let one = common::ResourcePolicy {
            vcpus: 1,
            ..Default::default()
        };
        let mut held = Vec::new();
        for _ in 0..node_cpus() * 2 {
            held.push(manager.admit_new_cpu(&one).await.unwrap());
        }
        let refused = manager.admit_new_cpu(&one).await.err().unwrap();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            manager.committed_cpu_millis().await,
            u64::from(node_cpus()) * 2000
        );
        held.pop();
        manager.admit_new_cpu(&one).await.unwrap();
        drop(held);
        assert_eq!(manager.committed_cpu_millis().await, 0);
    }

    /// What create, fork, restore and adopt provision comes back with the CPU
    /// still charged, and the charge outlives the sandbox's registration
    /// rather than leaving a window where it is counted nowhere.
    #[tokio::test]
    async fn a_new_sandbox_stays_charged_until_it_is_registered() {
        let manager = manager().await;
        let one = common::ResourcePolicy {
            vcpus: 1,
            ..Default::default()
        };
        let admitted = Admitted {
            _disk: manager.admit_disk("", "create a sandbox", 0).await.unwrap(),
            _cpu: manager.admit_new_cpu(&one).await.unwrap(),
        };
        assert_eq!(manager.committed_cpu_millis().await, 1000);
        manager
            .sandboxes
            .lock()
            .await
            .insert("sbx_a".into(), running("sbx_a"));
        assert_eq!(manager.committed_cpu_millis().await, 2000);
        drop(admitted);
        assert_eq!(manager.committed_cpu_millis().await, 1000);
    }

    /// A standby's CPU fills the node for the node's own admissions, which
    /// tear standbys down for room, but placement is never told of it, so it
    /// keeps sending the creates that would.
    #[tokio::test]
    async fn a_standby_is_charged_on_the_node_but_not_to_placement() {
        let manager = manager().await;
        let capacity =
            burrow_common::cpu::capacity_millis(node_cpus(), manager.config.cpu_overcommit);
        let standby = manager.hold_standby_cpu(1000).await.unwrap();
        assert_eq!(manager.committed_cpu_millis().await, 0);
        let _rest = manager.hold_cpu(capacity - 1000).await.unwrap();
        let refused = manager.hold_cpu(1000).await.err().unwrap();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        assert_eq!(manager.committed_cpu_millis().await, capacity - 1000);
        drop(standby);
        manager.hold_cpu(1000).await.unwrap();
    }

    /// A Mac's two vz slots are held by whatever VMs it runs: a template
    /// build and a warm build leave no room for a sandbox, and the node
    /// reports the warm build's slot, which no orchestrator row records.
    #[tokio::test]
    async fn builds_and_warm_builds_hold_the_nodes_slots() {
        let mut manager = manager().await;
        manager.slots =
            crate::slots::Slots::new(crate::slots::SlotCaps::default().offering(&[Hypervisor::Vz]));
        let _build = manager.hold_slot("bld_mac", "vz").await.unwrap();
        let warm = manager.reserve_slot("warm:t", "vz", true).await.unwrap();
        assert_eq!(manager.unrecorded_slots()["vz"], 1);
        let refused = manager.hold_slot("sbx_a", "vz").await.err().unwrap();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        drop(warm);
        assert!(manager.hold_slot("sbx_a", "vz").await.is_ok());
    }

    /// A node requiring a lease refuses anything without a lessee.
    #[tokio::test]
    async fn a_node_requiring_a_lease_refuses_what_has_no_lessee() {
        let mut manager = manager().await;
        assert!(manager.require_lessee("").is_ok());
        manager.config.is_lease_required = true;
        let refused = manager.require_lessee("").unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(manager.require_lessee("acme").is_ok());
    }

    /// With --cpu-suspend-release on, a sleeping sandbox leaves the placement
    /// ledger, and a resume has to take its charge back before it runs.
    #[tokio::test]
    async fn suspend_release_frees_the_charge_and_resume_re_admits_it() {
        let mut manager = manager().await;
        let suspended = running("sbx_sleeping");
        suspended.set_state(common::SandboxState::Suspended);
        manager
            .sandboxes
            .lock()
            .await
            .insert("sbx_sleeping".into(), suspended);

        // Off: the old guarantee, a sleeping sandbox keeps its core.
        assert_eq!(manager.committed_cpu_millis().await, 1000);
        assert_eq!(manager.cpu_ledger().await.1, 1000);

        // On: it leaves the placement ledger but is still reported asleep.
        manager.config.cpu_suspend_release = true;
        assert_eq!(manager.committed_cpu_millis().await, 0);
        assert_eq!(manager.cpu_ledger().await.1, 1000);

        // A resume takes the charge back; dropping the guard while still
        // suspended gives it up again.
        let resumed = manager.hold_cpu(1000).await.unwrap();
        assert_eq!(manager.committed_cpu_millis().await, 1000);
        drop(resumed);
        assert_eq!(manager.committed_cpu_millis().await, 0);

        // A full node refuses the re-admission, leaving the sandbox asleep.
        let one = common::ResourcePolicy {
            vcpus: 1,
            ..Default::default()
        };
        let mut held = Vec::new();
        for _ in 0..node_cpus() {
            held.push(manager.admit_new_cpu(&one).await.unwrap());
        }
        let refused = match manager.hold_cpu(1000).await {
            Ok(_) => panic!("a full node admitted the resume charge"),
            Err(err) => err,
        };
        assert!(burrow_common::cpu::is_cpu_refusal(&refused));
        assert_eq!(
            manager.committed_cpu_millis().await,
            u64::from(node_cpus()) * 1000
        );
        drop(held);
        assert_eq!(manager.committed_cpu_millis().await, 0);
    }

    /// A suspended sandbox has any VMM handle left in its slot cleared, and
    /// its charge counted as sleeping.
    #[tokio::test]
    async fn a_suspended_sandbox_drops_a_stale_vmm() {
        let mut manager = manager().await;
        manager.config.cpu_suspend_release = true;
        let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
        sandbox.set_state(common::SandboxState::Suspended);
        let charge = sandbox.cpu_charge_millis();

        let zero = std::time::Duration::ZERO;
        assert!(sandbox.clear_stale_vmm(zero).await.unwrap().is_none());
        assert_eq!(manager.committed_cpu_millis().await, 0);
        assert_eq!(manager.cpu_ledger().await.1, charge);

        let _ = std::fs::remove_dir_all(workdir);
    }

    /// A running sandbox has its handle to a VMM that has exited cleared.
    #[tokio::test]
    async fn a_running_sandbox_drops_a_vmm_that_has_exited() {
        let manager = manager().await;
        let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
        reset_fake_vmm(&workdir);
        for _ in 0..500 {
            if sandbox.vm.lock().await.as_mut().is_some_and(Vm::has_exited) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let zero = std::time::Duration::ZERO;
        assert!(sandbox.clear_stale_vmm(zero).await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(workdir);
    }

    /// A resume that cannot take the VMM slot is refused before it takes the
    /// wake charge.
    #[tokio::test]
    async fn a_resume_with_a_busy_vmm_slot_does_not_take_the_wake_charge() {
        let mut manager = manager().await;
        manager.config.cpu_suspend_release = true;
        let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
        sandbox.set_state(common::SandboxState::Suspended);
        sandbox.base_record.lock().unwrap().hypervisor_version =
            manager.config.version(Hypervisor::Firecracker).to_string();

        let guard = sandbox.vm.lock().await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            manager.resume_now(sandbox.id()),
        )
        .await;
        assert!(result.is_ok(), "a resume waited on a busy VMM slot");
        let err = result.unwrap().unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        assert_eq!(manager.committed_cpu_millis().await, 0);
        drop(guard);

        drop(sandbox.clear_stale_vmm(std::time::Duration::ZERO).await);
        let _ = std::fs::remove_dir_all(workdir);
    }

    /// A sandbox with no VM — stopped or failed — also leaves the ledger when
    /// the flag is on. The FC sleep path can end here rather than Suspended.
    #[tokio::test]
    async fn suspend_release_covers_stopped_and_failed_sandboxes() {
        let mut manager = manager().await;
        manager.config.cpu_suspend_release = true;
        let stopped = running("sbx_stopped");
        stopped.set_state(common::SandboxState::Stopped);
        let failed = running("sbx_failed");
        failed.set_state(common::SandboxState::Failed);
        let creating = running("sbx_creating");
        creating.set_state(common::SandboxState::Creating);
        {
            let mut sandboxes = manager.sandboxes.lock().await;
            sandboxes.insert("sbx_stopped".into(), stopped);
            sandboxes.insert("sbx_failed".into(), failed);
            sandboxes.insert("sbx_creating".into(), creating);
        }
        // A creating sandbox is about to take a CPU, so it stays committed.
        assert_eq!(manager.committed_cpu_millis().await, 1000);
        // Stopped and failed have no VM and are reported asleep.
        assert_eq!(manager.cpu_ledger().await.1, 2000);
    }

    #[tokio::test]
    async fn a_windows_workdir_boots_the_nodes_firmware() {
        let template = std::env::temp_dir().join(format!("burrow-winwork-{}", std::process::id()));
        std::fs::create_dir_all(&template).unwrap();
        std::fs::write(template.join(TEMPLATE_ROOTFS), b"disk").unwrap();
        let firmware = template.join("CLOUDHV.fd");
        std::fs::write(&firmware, b"edk2").unwrap();
        let workdir = template.join("work");
        prepare_workdir(&template, &workdir, burrow_vmm::GuestOs::Windows, &firmware)
            .await
            .unwrap();
        assert!(workdir.join(TEMPLATE_ROOTFS).exists());
        assert!(!workdir.join(TEMPLATE_KERNEL).exists());
        assert_eq!(
            std::fs::read(workdir.join(crate::boot::FIRMWARE)).unwrap(),
            b"edk2"
        );
        let missing = prepare_workdir(&template, &workdir, burrow_vmm::GuestOs::Linux, &firmware)
            .await
            .unwrap_err();
        assert!(missing.to_string().contains(TEMPLATE_KERNEL));
        std::fs::remove_dir_all(&template).unwrap();
    }

    #[test]
    fn a_windows_template_refuses_a_machine_below_its_minimum() {
        use burrow_vmm::GuestOs;
        let shape = |resources| crate::warm::Shape::wanted(&resources);
        let default = shape(common::ResourcePolicy::default());
        assert!(require_min_machine("alpine", GuestOs::Linux, default).is_ok());
        assert!(require_min_machine("win", GuestOs::Windows, default).is_err());
        let small = shape(common::ResourcePolicy {
            vcpus: 4,
            mem_mib: 2048,
            ..Default::default()
        });
        assert!(require_min_machine("win", GuestOs::Windows, small).is_err());
        let enough = shape(common::ResourcePolicy {
            vcpus: 2,
            mem_mib: 4096,
            ..Default::default()
        });
        assert!(require_min_machine("win", GuestOs::Windows, enough).is_ok());
    }

    /// A sandbox's limits become its cgroup's the way runc makes Docker's:
    /// a cap as cpu.max, shares as cpu.weight, Docker's default shares for
    /// each CPU charged when none are named, blkio weight as io.weight.
    #[test]
    fn a_policy_maps_to_cgroup_limits_as_docker_does() {
        let limits = cgroup_limits(
            &common::ResourcePolicy {
                vcpus: 2,
                cpus: 0.5,
                cpuset_cpus: "0-1".into(),
                blkio_weight: 500,
                ..Default::default()
            },
            640,
        );
        assert_eq!(limits.cpu_max_millis, 500);
        assert_eq!(limits.cpu_weight, burrow_common::cpu::shares_to_weight(512));
        assert_eq!(limits.cpuset_cpus, "0-1");
        assert_eq!(limits.io_weight, 4950);
        assert_eq!(limits.memory_mib, 640);

        let uncapped = cgroup_limits(
            &common::ResourcePolicy {
                vcpus: 2,
                cpu_shares: 100,
                ..Default::default()
            },
            640,
        );
        assert_eq!(uncapped.cpu_max_millis, 0);

        let reserved = cgroup_limits(
            &common::ResourcePolicy {
                vcpus: 8,
                reserved_cpus: 4.0,
                ..Default::default()
            },
            640,
        );
        assert_eq!(reserved.cpu_max_millis, 0, "a reservation is no cap");
        assert_eq!(reserved.cpu_reserve_millis, 4000);
        assert_eq!(
            reserved.cpu_weight,
            burrow_common::cpu::shares_to_weight(4096),
            "weighted by the four CPUs reserved, not the eight it may burst to"
        );
        assert_eq!(
            uncapped.cpu_weight,
            burrow_common::cpu::shares_to_weight(100)
        );
        assert_eq!(uncapped.io_weight, 0);
        assert_eq!(
            cgroup_limits(&common::ResourcePolicy::default(), 640).cpu_weight,
            burrow_common::cpu::shares_to_weight(1024)
        );
    }

    fn restored(hypervisor: Hypervisor) -> RestoredShape {
        RestoredShape {
            hypervisor,
            guest_os: burrow_vmm::GuestOs::Linux,
            vcpus: 1,
            max_vcpus: 4,
            mem_mib: 512,
            boot_mem_mib: 512,
            max_mem_mib: 8192,
            disk_mib: 2048,
            cpu_floor_millis: 0,
        }
    }

    fn wanted(vcpus: u32, mem_mib: u32, disk_mib: u32) -> common::ResourcePolicy {
        common::ResourcePolicy {
            vcpus,
            mem_mib,
            disk_mib,
            ..Default::default()
        }
    }

    /// A restored guest is resized to what it can take while it runs: more
    /// memory within its region, a bigger disk, and vCPUs where they hotplug.
    #[test]
    fn a_restore_reshapes_what_a_running_guest_can_take() {
        let fc = restored(Hypervisor::Firecracker);
        assert_eq!(
            plan_reshape("a fork", &fc, &wanted(0, 0, 0)).unwrap(),
            Reshape::default()
        );
        assert_eq!(
            plan_reshape("a fork", &fc, &wanted(1, 512, 2048)).unwrap(),
            Reshape::default()
        );
        assert_eq!(
            plan_reshape("a fork", &fc, &wanted(0, 2048, 4096)).unwrap(),
            Reshape {
                mem_mib: Some(2048),
                disk_mib: Some(4096),
                ..Default::default()
            }
        );
        let plugged = RestoredShape {
            mem_mib: 2048,
            ..fc
        };
        assert_eq!(
            plan_reshape("a fork", &plugged, &wanted(0, 1024, 0)).unwrap(),
            Reshape {
                mem_mib: Some(1024),
                ..Default::default()
            }
        );
        for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
            let vcpus = plan_reshape("a fork", &restored(hypervisor), &wanted(4, 0, 0));
            assert_eq!(vcpus.unwrap().vcpus, Some(4));
        }
    }

    /// What only a boot could give is refused before anything is restored.
    #[test]
    fn a_restore_refuses_what_a_running_guest_cannot_take() {
        let fc = restored(Hypervisor::Firecracker);
        let refused = |from: &RestoredShape, want: common::ResourcePolicy| {
            plan_reshape("a fork", from, &want).unwrap_err().code()
        };
        let precondition = tonic::Code::FailedPrecondition;
        assert_eq!(refused(&fc, wanted(5, 0, 0)), precondition);
        assert_eq!(refused(&fc, wanted(0, 8194, 0)), precondition);
        assert_eq!(refused(&fc, wanted(0, 256, 0)), precondition);
        assert_eq!(refused(&fc, wanted(0, 0, 1024)), precondition);
        assert_eq!(
            refused(&fc, wanted(0, 513, 0)),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            refused(
                &fc,
                common::ResourcePolicy {
                    max_mem_mib: 4096,
                    ..Default::default()
                }
            ),
            tonic::Code::InvalidArgument
        );
        let unplugged = RestoredShape {
            max_mem_mib: 512,
            ..fc
        };
        assert_eq!(refused(&unplugged, wanted(0, 1024, 0)), precondition);
        let ch = RestoredShape {
            max_vcpus: 2,
            ..restored(Hypervisor::CloudHypervisor)
        };
        assert_eq!(refused(&ch, wanted(4, 0, 0)), precondition);
        let capped = RestoredShape {
            vcpus: 4,
            cpu_floor_millis: 3000,
            ..restored(Hypervisor::CloudHypervisor)
        };
        assert_eq!(refused(&capped, wanted(2, 0, 0)), precondition);
        let mac = RestoredShape {
            guest_os: burrow_vmm::GuestOs::MacOs,
            ..fc
        };
        assert_eq!(refused(&mac, wanted(0, 1024, 0)), precondition);
        assert_eq!(refused(&mac, wanted(0, 0, 4096)), precondition);
        assert_eq!(
            plan_reshape("a fork", &mac, &wanted(1, 512, 2048)).unwrap(),
            Reshape::default()
        );
    }

    /// A restored Windows guest grows its vCPUs, its memory in ACPI steps
    /// and its disk, and gives up none of them while it runs.
    #[test]
    fn a_windows_restore_only_grows() {
        let windows = RestoredShape {
            guest_os: burrow_vmm::GuestOs::Windows,
            vcpus: 2,
            mem_mib: 4096,
            boot_mem_mib: 4096,
            max_mem_mib: 16384,
            disk_mib: 24576,
            ..restored(Hypervisor::CloudHypervisor)
        };
        let refused = |want: common::ResourcePolicy| {
            plan_reshape("a fork", &windows, &want).unwrap_err().code()
        };
        let precondition = tonic::Code::FailedPrecondition;
        assert_eq!(refused(wanted(0, 0, 16384)), precondition);
        assert_eq!(refused(wanted(0, 2048, 0)), precondition);
        let capabilities = Hypervisor::CloudHypervisor.capabilities();
        if !capabilities.is_acpi_memory_hotplug_supported {
            assert_eq!(refused(wanted(0, 6144, 32768)), precondition);
            return;
        }
        assert_eq!(
            refused(wanted(0, 4096 + 64, 0)),
            tonic::Code::InvalidArgument
        );
        assert_eq!(refused(wanted(1, 0, 0)), precondition);
        assert_eq!(
            plan_reshape("a fork", &windows, &wanted(4, 6144, 32768)).unwrap(),
            Reshape {
                vcpus: Some(4),
                mem_mib: Some(6144),
                disk_mib: Some(32768),
            }
        );
    }

    /// A smaller shape a running guest could not take is what it boots with.
    #[test]
    fn a_boot_takes_the_shape_left_pending() {
        let mut resources = common::ResourcePolicy {
            vcpus: 4,
            mem_mib: 8192,
            ..Default::default()
        };
        take_pending(&mut resources, None);
        assert_eq!((resources.vcpus, resources.mem_mib), (4, 8192));
        take_pending(
            &mut resources,
            Some(common::PendingResources {
                vcpus: 2,
                mem_mib: 0,
            }),
        );
        assert_eq!((resources.vcpus, resources.mem_mib), (2, 8192));
        take_pending(
            &mut resources,
            Some(common::PendingResources {
                vcpus: 0,
                mem_mib: 4096,
            }),
        );
        assert_eq!((resources.vcpus, resources.mem_mib), (2, 4096));
    }

    /// A sandbox grows to 16 times its memory by default, within the node's
    /// cap, and its region is rounded up to what both backends size one in.
    /// A sandbox can go up to twice its vCPUs within the node's CPUs,
    /// and is held to those online while any are parked.
    #[test]
    fn vcpus_go_up_to_the_default_ceiling() {
        use burrow_vmm::GuestOs;
        let node = node_cpus();
        assert_eq!(max_vcpus(1, 0), 2.min(node).max(1));
        assert_eq!(max_vcpus(64, 0), 64);
        assert_eq!(max_vcpus(2, 6), 6);
        assert_eq!(max_vcpus(4, 2), 4);
        assert_eq!(cpu_online_millis(2, 8), 3000);
        assert_eq!(cpu_online_millis(2, 2), 0);

        let mut linux = common::ResourcePolicy {
            vcpus: 2,
            max_vcpus: 8,
            ..Default::default()
        };
        pin_boot_vcpus(&mut linux, Hypervisor::Firecracker, GuestOs::Linux).unwrap();
        assert_eq!(linux.max_vcpus, 8);
        linux.max_vcpus = 33;
        assert!(pin_boot_vcpus(&mut linux, Hypervisor::Firecracker, GuestOs::Linux).is_err());
        let mut mac = common::ResourcePolicy {
            vcpus: 4,
            ..Default::default()
        };
        pin_boot_vcpus(&mut mac, Hypervisor::Vz, GuestOs::MacOs).unwrap();
        assert_eq!(mac.max_vcpus, 4);
        mac.max_vcpus = 8;
        assert!(pin_boot_vcpus(&mut mac, Hypervisor::Vz, GuestOs::MacOs).is_err());
    }

    #[test]
    fn memory_grows_to_the_default_limit_through_a_rounded_region() {
        use burrow_vmm::GuestOs;
        assert_eq!(max_mem_mib(1024, 0), 16384);
        assert_eq!(max_mem_mib(512, 0), 8192);
        assert_eq!(max_mem_mib(4096, 0), 16384);
        assert_eq!(max_mem_mib(32768, 0), 32768);
        assert_eq!(max_mem_mib(1024, 3072), 3072);
        assert_eq!(max_mem_mib(4096, 1024), 4096);

        let fc = Hypervisor::Firecracker;
        assert_eq!(hotplug_region(fc, GuestOs::Linux, 1024, 16384), 15360);
        assert_eq!(hotplug_region(fc, GuestOs::Linux, 1000, 3000), 2048);
        assert_eq!(hotplug_region(fc, GuestOs::Linux, 1024, 1024), 0);
        assert_eq!(hotplug_region(fc, GuestOs::Linux, 1024, 0), 0);
        let ch = Hypervisor::CloudHypervisor;
        assert_eq!(hotplug_region(ch, GuestOs::Linux, 1024, 8192), 7168);
        let is_acpi = ch.capabilities().is_acpi_memory_hotplug_supported;
        assert_eq!(
            hotplug_region(ch, GuestOs::Windows, 4096, 8192),
            if is_acpi { 4096 } else { 0 }
        );
        assert_eq!(
            hotplug_region(Hypervisor::Vz, GuestOs::MacOs, 4096, 8192),
            0
        );
    }

    /// A VM about to boot starts with all of its memory as boot memory and
    /// its limit resolved, and a guest that cannot take memory live is held
    /// to the memory it has.
    #[test]
    fn a_booting_vm_pins_its_memory() {
        use burrow_vmm::GuestOs;
        let mut resources = common::ResourcePolicy {
            mem_mib: 3072,
            boot_mem_mib: 1024,
            ..Default::default()
        };
        pin_boot_memory(&mut resources, Hypervisor::Firecracker, GuestOs::Linux).unwrap();
        assert_eq!(
            (
                resources.mem_mib,
                resources.boot_mem_mib,
                resources.max_mem_mib
            ),
            (3072, 3072, 16384)
        );

        let mut shrunk = common::ResourcePolicy {
            mem_mib: 8192,
            max_mem_mib: 4096,
            ..Default::default()
        };
        pin_boot_memory(&mut shrunk, Hypervisor::CloudHypervisor, GuestOs::Linux).unwrap();
        assert_eq!(shrunk.max_mem_mib, 8192);

        let mut windows = common::ResourcePolicy::default();
        pin_boot_memory(&mut windows, Hypervisor::CloudHypervisor, GuestOs::Windows).unwrap();
        let windows_max = match Hypervisor::CloudHypervisor
            .capabilities()
            .is_acpi_memory_hotplug_supported
        {
            true => max_mem_mib(512, 0),
            false => 512,
        };
        assert_eq!((windows.mem_mib, windows.max_mem_mib), (512, windows_max));
        let mut grown = common::ResourcePolicy {
            mem_mib: 4096,
            max_mem_mib: 8192,
            ..Default::default()
        };
        assert!(pin_boot_memory(&mut grown, Hypervisor::Vz, GuestOs::MacOs).is_err());
    }

    #[test]
    fn a_verbose_console_drops_quiet_and_raises_the_log_level() {
        assert_eq!(
            guest_boot_args("quiet loglevel=0 foo=1", false),
            "quiet loglevel=0 foo=1"
        );
        assert_eq!(
            guest_boot_args("quiet loglevel=0 foo=1", true),
            "foo=1 loglevel=7"
        );
        assert_eq!(guest_boot_args("", true), "loglevel=7");
    }

    #[test]
    fn guest_clocks_sync_on_the_interval_or_a_node_clock_jump() {
        use std::time::{Duration, Instant, SystemTime};
        let at = (Instant::now(), SystemTime::now());
        let after = |steady: u64, wall: Duration| (at.0 + Duration::from_secs(steady), at.1 + wall);
        assert!(!clocks_due(at, after(5, Duration::from_secs(5))));
        assert!(!clocks_due(at, after(5, Duration::from_millis(5_900))));
        assert!(clocks_due(at, after(60, Duration::from_secs(60))));
        // The node's host slept for three days.
        assert!(clocks_due(at, after(5, Duration::from_secs(3 * 86_400))));
        assert!(clocks_due(
            at,
            (
                at.0 + Duration::from_secs(5),
                at.1 - Duration::from_secs(10)
            )
        ));
    }

    #[test]
    fn port_rules_reach_the_firewall_whole_and_the_proxy_as_tcp() {
        let rule =
            |protocol: common::PortProtocol, port, port_end, cidrs: &[&str]| common::PortRule {
                protocol: protocol as i32,
                port,
                port_end,
                cidrs: cidrs.iter().map(|c| (*c).to_string()).collect(),
            };
        let tcp = rule(common::PortProtocol::Tcp, 465, 587, &["10.0.0.0/8"]);
        let both = rule(common::PortProtocol::Unspecified, 25, 0, &[]);
        let udp = rule(common::PortProtocol::Udp, 53, 0, &[]);

        let denial = burrow_net::policy::PortDenial::from(&tcp);
        assert_eq!(denial.protocol, Some(firewall::Protocol::Tcp));
        assert_eq!((denial.first, denial.last), (465, 587));
        assert_eq!(denial.cidrs, vec!["10.0.0.0/8".to_string()]);
        assert_eq!(burrow_net::policy::PortDenial::from(&both).protocol, None);
        assert_eq!(
            burrow_net::policy::PortDenial::from(&udp).protocol,
            Some(firewall::Protocol::Udp)
        );
        // An unknown protocol is the broader reading, both.
        let mut unknown = tcp.clone();
        unknown.protocol = 9;
        assert_eq!(
            burrow_net::policy::PortDenial::from(&unknown).protocol,
            None
        );

        // UDP never reaches the proxy, so it is not handed one.
        assert!(burrow_proxy::policy::DeniedPorts::from_rule(&udp).is_none());
        let proxied = burrow_proxy::policy::DeniedPorts::from_rule(&both).unwrap();
        assert_eq!((proxied.first, proxied.last), (25, 25));
        let proxied = burrow_proxy::policy::DeniedPorts::from_rule(&tcp).unwrap();
        assert_eq!((proxied.first, proxied.last), (465, 587));
        // A range that is not one reads as every port.
        let backwards = rule(common::PortProtocol::Tcp, 600, 599, &[]);
        let proxied = burrow_proxy::policy::DeniedPorts::from_rule(&backwards).unwrap();
        assert_eq!((proxied.first, proxied.last), (0, u16::MAX));
    }

    /// A manager with no VMs behind it. Shared with the node edge's tests,
    /// which need a sandbox map to miss in.
    /// What sends a node's first heartbeat as soon as it registers.
    #[tokio::test]
    async fn a_report_announced_before_the_wait_is_sent_at_once() {
        let manager = manager().await;
        manager.announce_now();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            manager.wait_to_report(std::time::Duration::from_secs(3600)),
        )
        .await
        .expect("the wait returned at once");
    }

    pub(crate) async fn manager() -> SandboxManager {
        let temp = tempfile::tempdir().unwrap();
        let mut manager = SandboxManager::new(
            NodeConfig {
                bandwidth: Default::default(),
                disk_io: Default::default(),
                data_dir: temp.path().join("data"),
                firecracker_bin: "/nonexistent/firecracker".into(),
                firecracker_io_engine: Default::default(),
                is_firecracker_huge_page_fill_enabled: true,
                is_firecracker_mmio: false,
                extra_boot_args: String::new(),
                is_console_verbose: false,
                min_agent_timeout: std::time::Duration::from_millis(1),
                command_log_rotation: Default::default(),
                cgroup_root: None,
                is_resource_limits_required: false,
                is_memory_lazy: false,
                jail: None,
                cloud_hypervisor: burrow_vmm::CloudHypervisorConfig {
                    bin: "/nonexistent/cloud-hypervisor".into(),
                    firmware: burrow_vmm::cloud_hypervisor::DEFAULT_FIRMWARE.into(),
                    jail: None,
                },
                qemu: burrow_vmm::QemuConfig::new("/nonexistent/qemu"),
                swtpm: "swtpm".into(),
                tpm_state_dir: None,
                tpm_uid_base: 300_000,
                hypervisors: vec![Hypervisor::Firecracker],
                kernels: Default::default(),
                is_nested_virt_supported: false,
                vmm_memory_overhead_mib: HashMap::new(),
                artifact_retention: std::time::Duration::from_secs(7 * 24 * 60 * 60),
                control_plane: Vec::new(),
                drop_log: firewall::DropLog::Off,
                share: crate::share::ShareOptions {
                    is_enabled: false,
                    is_transparent: false,
                    region: None,
                    derp_map_url: None,
                },
                object_store: None,
                store_vault: None,
                data_keys: crate::keys::DataKeys::for_tests(),
                firecracker_version: "v1.16.1-burrow.1+0123abcd".into(),
                cloud_hypervisor_version: "v54.1.0-burrow.6+0123abcd".into(),
                qemu_version: "v11.1.4-burrow.0+0123abcd.q35-0123abcd".into(),
                guest_upgrades: Vec::new(),
                event_delivery: Default::default(),
                disk: crate::diskcap::DiskPolicy {
                    reserve_mib: Some(0),
                    ..Default::default()
                },
                cpu_overcommit: 1.0,
                cpu_suspend_release: false,
                slot_caps: Default::default(),
                is_lease_required: false,
                cold_boots: 0,
                cold_boot_wait: std::time::Duration::ZERO,
                depends_on: Vec::new(),
                public: Default::default(),
                warm: Default::default(),
                checkpoint_min_secs: 60,
            },
            Arc::new(burrow_proxy::PolicyTable::default()),
            Arc::new(burrow_proxy::Resolutions::default()),
            Arc::new(burrow_proxy::DeniedAddresses::default()),
            Arc::new(burrow_proxy::directory::Directory::default()),
            Arc::new(burrow_store::Store::open_in_memory().await.unwrap()),
            burrow_common::vault::Vault::open(&temp.path().join("secrets.key")).unwrap(),
        );
        manager.temp = Some(Arc::new(temp));
        manager
            .set_address_slice(AddressPool::default(), 0)
            .await
            .unwrap();
        manager
    }

    /// A node creates nothing until it has a slice, and once it holds
    /// sandboxes it keeps the slice it has rather than strand them.
    #[tokio::test]
    async fn the_address_slice_is_taken_once_and_kept_while_sandboxes_exist() {
        let mut manager = manager().await;
        *manager.ipam.lock().await = None;
        let refused = manager.allocate_lease("sbx_a").await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Unavailable);

        let pool = AddressPool::new("100.64.0.0/16", "fd00:b070::/48", 1024).unwrap();
        manager.set_address_slice(pool, 1).await.unwrap();
        assert_eq!(manager.address_slice().await, Some((pool, 1)));
        let lease = manager.allocate_lease("sbx_a").await.unwrap();
        assert_eq!(lease.guest_ip, std::net::Ipv4Addr::new(100, 64, 16, 2));
        assert_eq!(lease.pool(), pool);

        manager
            .sandboxes
            .lock()
            .await
            .insert("sbx_a".into(), running("sbx_a"));
        let err = manager
            .set_address_slice(AddressPool::default(), 1)
            .await
            .unwrap_err();
        assert!(err.contains("cannot move"), "{err}");
        manager.set_address_slice(pool, 1).await.unwrap();
        assert_eq!(manager.address_slice().await, Some((pool, 1)));

        manager.sandboxes.lock().await.clear();
        manager.config.control_plane = vec!["100.64.200.1".parse().unwrap()];
        let err = manager.set_address_slice(pool, 0).await.unwrap_err();
        assert!(err.contains("100.64.200.1"), "{err}");
        manager.config.control_plane.clear();
        manager.config.depends_on = vec!["100.64.9.9".parse().unwrap()];
        let err = manager.set_address_slice(pool, 0).await.unwrap_err();
        assert!(err.contains("100.64.9.9"), "{err}");
        assert_eq!(manager.address_slice().await, Some((pool, 1)));
    }

    /// A manager whose data directory is its own, for recovery tests.
    /// Firecracker and Cloud Hypervisor show a guest SVM or VMX only on
    /// x86_64, where the node's KVM nests.
    #[tokio::test]
    async fn nested_virtualization_is_refused_where_it_cannot_be_given() {
        let mut manager = manager().await;
        let nested = common::ResourcePolicy {
            is_nested_virt_enabled: true,
            ..Default::default()
        };
        let why = match cfg!(target_arch = "x86_64") {
            true => "nesting off",
            false => "needs an x86_64 node",
        };
        for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
            assert!(
                manager
                    .require_nested_virt(hypervisor, &Default::default())
                    .is_ok()
            );
            let err = manager
                .require_nested_virt(hypervisor, &nested)
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::FailedPrecondition);
            assert!(err.message().contains(why), "{}", err.message());
        }
        manager.config.is_nested_virt_supported = true;
        for hypervisor in [Hypervisor::Firecracker, Hypervisor::CloudHypervisor] {
            let supported = manager.require_nested_virt(hypervisor, &nested);
            assert_eq!(supported.is_ok(), cfg!(target_arch = "x86_64"));
        }
    }

    /// Nested virtualization needs KVM in the template's own kernel, which
    /// the Firecracker CI kernels leave out.
    #[test]
    fn nested_virtualization_needs_a_kernel_with_kvm() {
        let nested = common::ResourcePolicy {
            is_nested_virt_enabled: true,
            ..Default::default()
        };
        let kernel = |kvm| common::Kernel {
            name: "k".into(),
            capabilities: Some(common::KernelCapabilities {
                is_kvm_built_in: kvm,
                ..Default::default()
            }),
            ..Default::default()
        };
        let linux = burrow_vmm::GuestOs::Linux;
        assert!(
            require_nested_kernel("t", linux, Some(&kernel(false)), &Default::default()).is_ok()
        );
        assert!(require_nested_kernel("t", linux, Some(&kernel(true)), &nested).is_ok());
        let err = require_nested_kernel("t", linux, Some(&kernel(false)), &nested).unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(
            err.message().contains("has no KVM built in"),
            "{}",
            err.message()
        );
        assert!(require_nested_kernel("t", linux, None, &nested).is_err());
    }

    /// A Windows guest boots firmware and runs Hyper-V itself, so its
    /// template has no kernel to judge.
    #[test]
    fn a_nested_windows_guest_needs_no_kernel() {
        let nested = common::ResourcePolicy {
            is_nested_virt_enabled: true,
            ..Default::default()
        };
        assert!(require_nested_kernel("w", burrow_vmm::GuestOs::Windows, None, &nested).is_ok());
    }

    /// A grow on a kernel without virtio-mem is refused for that reason,
    /// rather than plugging nothing.
    #[tokio::test]
    async fn a_grow_is_refused_on_a_kernel_without_virtio_mem() {
        let dir = std::env::temp_dir().join(format!("burrow-virtio-mem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut image = vec![0u8; 64];
        image[56..60].copy_from_slice(b"ARM\x64");
        image.extend_from_slice(b"Linux version 6.1.141 #1\0\0vmw_vsock_virtio_transport\0");
        std::fs::write(dir.join(TEMPLATE_KERNEL), &image).unwrap();
        let why = no_virtio_mem(&dir).await.unwrap();
        assert!(why.contains("no virtio-mem built in"), "{why}");
        image.extend_from_slice(b"\0virtio_mem\0");
        std::fs::write(dir.join(TEMPLATE_KERNEL), &image).unwrap();
        assert_eq!(no_virtio_mem(&dir).await, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    pub(super) async fn recovering(name: &str) -> (SandboxManager, PathBuf) {
        let data_dir =
            std::env::temp_dir().join(format!("burrow-recovery-{name}-{}", std::process::id()));
        tokio::fs::remove_dir_all(&data_dir).await.ok();
        let mut manager = manager().await;
        manager.config.data_dir.clone_from(&data_dir);
        (manager, data_dir)
    }

    pub(super) fn row(
        id: &str,
        state: common::SandboxState,
        lease_block: u32,
    ) -> burrow_store::SandboxRow {
        let record = common::Sandbox {
            id: id.into(),
            template: "default".into(),
            hypervisor: Hypervisor::Firecracker.as_str().into(),
            ..Default::default()
        };
        burrow_store::SandboxRow {
            suspended_at: 1,
            id: id.into(),
            template: "default".into(),
            record: prost::Message::encode_to_vec(&record),
            state: state as i32,
            lease_block,
            tap: format!("bt{lease_block}"),
            ports: vec![],
            share: Default::default(),
            generation: 3,
        }
    }

    async fn events_of(manager: &SandboxManager, id: &str) -> Vec<burrow_store::EventRow> {
        manager.store.list_events(0, Some(id), 100).await.unwrap()
    }

    /// A node killed before it could suspend left a sandbox recorded as
    /// running with no snapshot of that VM. Recovery used to discard it and
    /// its disk without an event. It is kept stopped on its disk, with the
    /// reason, and a `stopped` event closes the running interval.
    #[tokio::test]
    async fn a_sandbox_whose_vm_died_with_the_node_is_kept_stopped() {
        let id = "ghost-lost-vm";
        let (manager, data_dir) = recovering("lost").await;
        let workdir = manager.config.sandbox_dir(id, Hypervisor::Firecracker);
        std::fs::create_dir_all(&workdir).unwrap();
        let layout = Hypervisor::Firecracker.layout();
        // A snapshot from an earlier suspend, older than the disk.
        for file in [layout.state, crate::rootdisk::ROOT_DISK] {
            tokio::fs::write(workdir.join(file), b"old").await.unwrap();
        }
        let stale = row(id, common::SandboxState::Running, 3);
        manager.store.put_sandbox(&stale).await.unwrap();
        let started = burrow_store::EventRow {
            sandbox_id: id.to_string(),
            kind: EVENT_STARTED.into(),
            cpu_usage_usec: 7_000,
            vcpus: 2,
            mem_mib: 1024,
            ..Default::default()
        };
        manager.store.append_event(&started).await.unwrap();

        manager.recover().await;

        let rows = manager.store.list_sandboxes().await.unwrap();
        assert_eq!(rows[0].state, common::SandboxState::Stopped as i32);
        let stored: common::Sandbox = prost::Message::decode(&rows[0].record[..]).unwrap();
        assert_eq!(stored.state_reason, REASON_LOST);
        assert!(workdir.join(crate::rootdisk::ROOT_DISK).exists());
        assert!(!workdir.join(layout.state).exists());
        let events = events_of(&manager, id).await;
        let stopped = &events[1];
        assert_eq!(
            (stopped.kind, stopped.detail.as_str()),
            (EVENT_STOPPED as i32, DETAIL_LOST)
        );
        assert_eq!(stopped.state, common::SandboxState::Stopped as i32);
        assert_eq!(
            (stopped.cpu_usage_usec, stopped.vcpus, stopped.mem_mib),
            (7_000, 2, 1024)
        );
        assert_eq!(events.last().unwrap().kind, EVENT_RECOVERED as i32);
        // Here the tap cannot be made, so it is held rather than restored;
        // either way it is listed.
        assert_eq!(manager.list().await.len(), 1);
        tokio::fs::remove_dir_all(&data_dir).await.ok();
    }

    /// A recorded lease the node cannot hold, here one from the next node's
    /// slice, must not cost the sandbox its snapshot. It is kept out of
    /// service with the reason, and can still be deleted.
    #[tokio::test]
    async fn a_sandbox_whose_lease_cannot_be_reserved_is_held() {
        let id = "ghost-foreign-lease";
        let (manager, data_dir) = recovering("foreign-lease").await;
        let workdir = manager.config.sandbox_dir(id, Hypervisor::Firecracker);
        std::fs::create_dir_all(&workdir).unwrap();
        let layout = Hypervisor::Firecracker.layout();
        for file in [layout.state, crate::rootdisk::ROOT_DISK] {
            tokio::fs::write(workdir.join(file), b"kept").await.unwrap();
        }
        let orphan = data_dir.join("sandboxes").join("ghost-nobody");
        std::fs::create_dir_all(&orphan).unwrap();
        let (tpm, orphan_tpm) = (
            manager.config.tpm_dir(id),
            manager.config.tpm_dir("ghost-nobody"),
        );
        std::fs::create_dir_all(&tpm).unwrap();
        std::fs::create_dir_all(&orphan_tpm).unwrap();
        let capture =
            crate::tpm::capture_path(tpm.parent().unwrap(), id, Path::new(".capture-sbx_child"));
        std::fs::write(&capture, b"captured").unwrap();
        let orphan_capture = crate::tpm::capture_path(
            tpm.parent().unwrap(),
            "ghost-nobody",
            Path::new(".capture-sbx_child"),
        );
        std::fs::write(&orphan_capture, b"captured").unwrap();
        let foreign = row(
            id,
            common::SandboxState::Suspended,
            burrow_net::ipam::DEFAULT_BLOCKS_PER_NODE,
        );
        manager.store.put_sandbox(&foreign).await.unwrap();

        manager.recover().await;

        assert_eq!(manager.store.list_sandboxes().await.unwrap().len(), 1);
        assert!(workdir.join(layout.state).exists());
        assert!(!orphan.exists());
        assert!(tpm.exists());
        assert!(!orphan_tpm.exists());
        assert!(capture.exists());
        assert!(!orphan_capture.exists());
        let listed = manager.list().await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].state, common::SandboxState::Failed as i32);
        assert!(
            listed[0].state_reason.contains("address block"),
            "{}",
            listed[0].state_reason
        );
        let reports = manager.state_reports().await;
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].state, common::SandboxState::Failed as i32);
        assert_eq!(reports[0].generation, 3);
        let err = manager.get(id).await.err().unwrap();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            manager.record_of(id).await.unwrap().state,
            common::SandboxState::Failed as i32
        );
        let kinds: Vec<_> = events_of(&manager, id)
            .await
            .iter()
            .map(|event| event.kind)
            .collect();
        assert_eq!(kinds, [EVENT_RECOVERED as i32]);

        manager.delete(id).await.unwrap();
        assert!(manager.store.list_sandboxes().await.unwrap().is_empty());
        assert!(manager.list().await.is_empty());
        assert!(!workdir.exists());
        let last = events_of(&manager, id).await.pop().unwrap();
        assert_eq!(last.kind, EVENT_DESTROYED as i32);
        tokio::fs::remove_dir_all(&data_dir).await.ok();
    }

    /// The orchestrator names a copy the store does not list here with the
    /// generation the node reported it at. One the node holds at another
    /// generation by the time the answer arrives is kept; the one it named is
    /// destroyed, and recorded as unlisted rather than deleted.
    #[tokio::test]
    async fn a_copy_the_store_does_not_list_is_destroyed_only_at_the_generation_reported() {
        let id = "ghost-unlisted";
        let (manager, data_dir) = recovering("unlisted").await;
        let workdir = manager.config.sandbox_dir(id, Hypervisor::Firecracker);
        std::fs::create_dir_all(&workdir).unwrap();
        let layout = Hypervisor::Firecracker.layout();
        for file in [layout.state, crate::rootdisk::ROOT_DISK] {
            tokio::fs::write(workdir.join(file), b"kept").await.unwrap();
        }
        let foreign = row(
            id,
            common::SandboxState::Suspended,
            burrow_net::ipam::DEFAULT_BLOCKS_PER_NODE,
        );
        manager.store.put_sandbox(&foreign).await.unwrap();
        manager.recover().await;
        assert_eq!(manager.generation_of(id).await, Some(3));

        let unlisted = |generation| burrow_proto::node::v1::SandboxGeneration {
            sandbox_id: id.into(),
            generation,
        };
        manager.destroy_unlisted(&[unlisted(2)]);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(manager.list().await.len(), 1);

        manager.destroy_unlisted(&[unlisted(3)]);
        for _ in 0..100 {
            if manager.list().await.is_empty()
                && manager.store.list_sandboxes().await.unwrap().is_empty()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(manager.list().await.is_empty());
        assert!(manager.store.list_sandboxes().await.unwrap().is_empty());
        let last = events_of(&manager, id).await.pop().unwrap();
        assert_eq!(
            (last.kind, last.detail.as_str()),
            (EVENT_DESTROYED as i32, DETAIL_UNLISTED)
        );
        tokio::fs::remove_dir_all(&data_dir).await.ok();
    }

    /// A copy the store no longer lists here, or lists at a newer
    /// generation, is destroyed here only. The stored state may be the only
    /// copy of the sandbox, the manifest still naming this node at this
    /// generation: another node's adopt failed and handed it back, or is
    /// still in flight. Only the collector removes stored state, once no row
    /// names the sandbox.
    #[tokio::test]
    async fn an_unlisted_copy_is_destroyed_without_touching_stored_state() {
        let mut manager = manager().await;
        let store = crate::objstore::fake::store(true).await;
        manager.config.object_store = Some(store.clone());
        let sandbox = running("sbx_1");
        sandbox.base_record.lock().unwrap().node_id = "node-a".into();
        let manifest = crate::durable::tests::manifest("node-a", crate::durable::STATE_SUSPENDED);
        crate::durable::replace_manifest(&store, None, &manifest)
            .await
            .unwrap();
        *sandbox.durable.stored.lock().unwrap() = Some(crate::durable::LocalState {
            manifest,
            is_published: true,
            layers: Vec::new(),
            vmstate: Default::default(),
            disk: Default::default(),
            kernel: Default::default(),
            rootfs: Default::default(),
            memory: Default::default(),
            disk_index: Default::default(),
            logs: Default::default(),
            store_node: "test".into(),
        });
        manager
            .sandboxes
            .lock()
            .await
            .insert("sbx_1".into(), Arc::clone(&sandbox));
        let unlisted = |generation| burrow_proto::node::v1::SandboxGeneration {
            sandbox_id: "sbx_1".into(),
            generation,
        };
        manager.destroy_unlisted(&[unlisted(FIRST_GENERATION)]);
        for _ in 0..100 {
            if manager.sandboxes.lock().await.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(manager.sandboxes.lock().await.is_empty());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            crate::durable::read_manifest(&store, "sbx_1")
                .await
                .unwrap()
                .is_some(),
            "the stored state was purged"
        );
    }

    /// A create or adopt still running is listed, at its generation and
    /// marked in flight, so its placement is kept however long it takes.
    #[tokio::test]
    async fn a_create_in_flight_is_listed() {
        let manager = manager().await;
        manager.creating.lock().await.insert("sbx_slow".into(), 3);
        let reports = manager.state_reports().await;
        let listed = reports.iter().find(|r| r.sandbox_id == "sbx_slow").unwrap();
        assert!(listed.is_in_flight);
        assert_eq!(listed.generation, 3);
    }

    /// Asked to destroy a copy at one generation, a node now holding the
    /// sandbox at another keeps it, however the two calls interleave.
    #[tokio::test]
    async fn a_destroy_names_the_generation_it_destroys() {
        let manager = manager().await;
        let sandbox = running("sbx_1");
        sandbox
            .generation
            .store(2, std::sync::atomic::Ordering::Relaxed);
        manager
            .sandboxes
            .lock()
            .await
            .insert("sbx_1".into(), Arc::clone(&sandbox));
        manager
            .destroy("sbx_1", Destroy::Unlisted(FIRST_GENERATION))
            .await
            .unwrap();
        assert!(manager.sandboxes.lock().await.contains_key("sbx_1"));
    }

    /// With the confirm lease set, a node the orchestrator has not confirmed
    /// within it fences every running sandbox, so none resumes on its own
    /// say, and tries to suspend each; the next confirmation lifts it.
    #[tokio::test]
    async fn an_unconfirmed_node_fences_its_running_sandboxes() {
        let manager = manager().await;
        let sandbox = running("sbx_unconfirmed");
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), Arc::clone(&sandbox));
        manager.suspend_if_unconfirmed().await;
        assert!(!sandbox.durable.is_fenced(), "off unless set");

        manager.set_confirm_lease(std::time::Duration::from_secs(3600));
        manager.suspend_if_unconfirmed().await;
        assert!(!sandbox.durable.is_fenced(), "within the lease");

        manager.set_confirm_lease(std::time::Duration::from_millis(1));
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        manager.suspend_if_unconfirmed().await;
        assert!(sandbox.durable.is_fenced());
        assert!(manager.lease.lock().unwrap().is_unconfirmed);

        manager.confirm(&[sandbox.id().to_string()]);
        for _ in 0..100 {
            if !sandbox.durable.is_fenced() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!sandbox.durable.is_fenced());
        assert!(!manager.lease.lock().unwrap().is_unconfirmed);
    }

    /// A sandbox with neither memory nor disk left is the one thing recovery
    /// drops, and it says so with the last figures the node had.
    #[tokio::test]
    async fn a_sandbox_with_nothing_on_disk_is_recorded_destroyed() {
        let id = "ghost-empty";
        let (manager, data_dir) = recovering("empty").await;
        let stale = row(id, common::SandboxState::Running, 4);
        manager.store.put_sandbox(&stale).await.unwrap();
        let started = burrow_store::EventRow {
            sandbox_id: id.to_string(),
            kind: EVENT_STARTED.into(),
            cpu_usage_usec: 9_000,
            rx_bytes: 40,
            vcpus: 1,
            mem_mib: 512,
            ..Default::default()
        };
        manager.store.append_event(&started).await.unwrap();

        manager.recover().await;

        assert!(manager.store.list_sandboxes().await.unwrap().is_empty());
        assert!(manager.list().await.is_empty());
        let last = events_of(&manager, id).await.pop().unwrap();
        assert_eq!(
            (last.kind, last.detail.as_str()),
            (EVENT_DESTROYED as i32, DETAIL_LOST)
        );
        assert_eq!((last.cpu_usage_usec, last.rx_bytes), (9_000, 40));
        tokio::fs::remove_dir_all(&data_dir).await.ok();
    }

    /// A sandbox under a hypervisor this build does not know used to be read
    /// as a Firecracker one, found without a snapshot, and deleted along with
    /// its files. It stays recorded and on disk, out of service.
    #[tokio::test]
    async fn an_unknown_hypervisor_keeps_the_sandbox_on_recovery() {
        let id = "ghost-unknown-hypervisor";
        let data_dir =
            std::env::temp_dir().join(format!("burrow-recovery-unknown-{}", std::process::id()));
        tokio::fs::remove_dir_all(&data_dir).await.ok();
        let mut manager = manager().await;
        manager.config.data_dir.clone_from(&data_dir);
        let workdir = data_dir.join("sandboxes").join(id);
        std::fs::create_dir_all(&workdir).unwrap();
        tokio::fs::write(workdir.join("snapshot.future"), b"snapshot")
            .await
            .unwrap();
        let record = common::Sandbox {
            id: id.into(),
            hypervisor: "future-vmm".into(),
            ..Default::default()
        };
        let persisted = burrow_store::SandboxRow {
            suspended_at: 1,
            id: id.into(),
            template: "default".into(),
            record: prost::Message::encode_to_vec(&record),
            state: common::SandboxState::Suspended.into(),
            lease_block: 0,
            tap: "bt0".into(),
            ports: vec![],
            share: Default::default(),
            generation: 0,
        };
        manager.store.put_sandbox(&persisted).await.unwrap();

        manager.recover().await;

        assert_eq!(manager.store.list_sandboxes().await.unwrap().len(), 1);
        assert_eq!(manager.sandboxes.lock().await.len(), 0);
        assert!(workdir.join("snapshot.future").exists());
        tokio::fs::remove_dir_all(&data_dir).await.ok();
    }

    #[tokio::test]
    async fn a_persisted_record_carries_its_secrets_sealed() {
        let manager = manager().await;
        let mut record = common::Sandbox {
            id: "sbx_a".into(),
            policy: Some(common::Policy {
                network: Some(common::NetworkPolicy {
                    rules: vec![common::RequestRule {
                        domain: "api.example.com".into(),
                        r#match: None,
                        action: Some(common::request_rule::Action::SetHeaders(
                            common::SetHeaders {
                                headers: vec![common::HeaderValue {
                                    name: "Authorization".into(),
                                    value: "Bearer token".into(),
                                }],
                            },
                        )),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            kit_credentials: [("github".to_string(), "ghp_x".to_string())].into(),
            ..Default::default()
        };
        seal_secrets(&manager.vault, &mut record).unwrap();
        let encoded = prost::Message::encode_to_vec(&record);
        assert!(!String::from_utf8_lossy(&encoded).contains("Bearer token"));
        assert!(!String::from_utf8_lossy(&encoded).contains("ghp_x"));
        open_secrets(&manager.vault, &mut record).unwrap();
        assert_eq!(record.kit_credentials["github"], "ghp_x");
        let mut moved = record.clone();
        moved.id = "sbx_b".into();
        seal_secrets(&manager.vault, &mut moved).unwrap();
        moved.id = "sbx_a".into();
        assert!(open_secrets(&manager.vault, &mut moved).is_err());
    }

    /// A fork of a sandbox this node does not hold must fail before it claims
    /// an id, or a mistyped source would reserve a child id nothing releases.
    #[tokio::test]
    async fn forking_an_unknown_sandbox_reserves_nothing() {
        let manager = manager().await;
        let err = manager
            .fork(
                "sbx_missing",
                "sbx_child".into(),
                None,
                "node1".into(),
                String::new(),
                SavedMemory::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        assert!(
            manager.creating.lock().await.is_empty(),
            "the child id was left claimed"
        );
    }

    /// Every shape a warm build has been started for, across templates.
    fn attempted(manager: &SandboxManager) -> Vec<ShapeKey> {
        manager
            .warm_shapes
            .lock()
            .unwrap()
            .values()
            .flat_map(|shapes| shapes.attempted.iter().map(|(key, _)| key.clone()))
            .collect()
    }

    fn shape(vcpus: u32, mem_mib: u32) -> common::ResourcePolicy {
        common::ResourcePolicy {
            vcpus,
            mem_mib,
            ..Default::default()
        }
    }

    /// A warm build costs a boot and blocks every other one, so a burst of
    /// creates of one shape must queue a single build, not one each.
    #[tokio::test]
    async fn a_shape_is_warmed_at_most_once() {
        let manager = manager().await;
        for _ in 0..5 {
            manager.warm_in_background("app".into(), shape(2, 1024));
        }
        assert_eq!(attempted(&manager).len(), 1);

        // A different shape is a different snapshot, so it gets its own
        // attempt; the same shape spelled as defaults does not, and neither
        // does the same machine with another disk.
        manager.warm_in_background("app".into(), shape(4, 1024));
        manager.warm_in_background("app".into(), common::ResourcePolicy::default());
        manager.warm_in_background("app".into(), shape(1, 512));
        manager.warm_in_background(
            "app".into(),
            common::ResourcePolicy {
                disk_mib: 4096,
                ..shape(4, 1024)
            },
        );
        assert_eq!(attempted(&manager).len(), 3);

        // And a template of its own, however alike its shape.
        manager.warm_in_background("other".into(), shape(2, 1024));
        assert_eq!(attempted(&manager).len(), 4);
    }

    /// Deleting a build discards every shape of its warm snapshots and what
    /// was attempted of it, and nothing of any other build.
    #[tokio::test]
    async fn deleting_a_build_discards_its_warm_snapshots() {
        let manager = manager().await;
        manager.warm_in_background("app".into(), shape(2, 1024));
        manager.warm_in_background("app".into(), shape(4, 2048));
        manager.warm_in_background("other".into(), shape(2, 1024));

        let warm = crate::warm::warm_dir(&manager.config.builds_dir(), "app");
        for name in ["firecracker-2x1024", "firecracker-4x2048"] {
            tokio::fs::create_dir_all(warm.join(name)).await.unwrap();
            tokio::fs::write(
                warm.join(name)
                    .join(burrow_vmm::firecracker::SNAPSHOT_MEM_FILE),
                b"stale",
            )
            .await
            .unwrap();
        }

        manager.forget_build_warm("app").await;

        assert!(!tokio::fs::try_exists(&warm).await.unwrap());
        // Every shape of that template, and nothing of any other.
        let attempts = attempted(&manager);
        assert!(attempts.iter().all(|key| key.template == "other"));
        assert_eq!(attempts.len(), 1);
    }

    /// The shapes come from create requests, so a caller naming a fresh one
    /// every time must not be able to grow this for the life of the node.
    #[tokio::test]
    async fn demand_and_attempts_stay_bounded() {
        let manager = manager().await;
        for mem in 0..1000u32 {
            manager.warm_for_demand(&ShapeKey::of("app", &shape(2, 1000 + mem)));
        }
        let shapes = manager.warm_shapes.lock().unwrap();
        assert!(shapes["app"].demand.len() <= MAX_TRACKED_SHAPES);
        assert_eq!(shapes["app"].attempted.len(), MAX_TRACKED_SHAPES);
        // Oldest first: the earliest shapes are the ones forgotten.
        assert_eq!(shapes["app"].attempted[0].0.mem_mib, 1984);
    }

    /// Past one create, a shape has to recur `--warm-demand` times before it
    /// is worth a boot; pinned shapes are warmed on sight whatever it is.
    #[test]
    fn demand_is_counted_against_the_threshold() {
        let policy = crate::warm::WarmPolicy {
            demand: 3,
            ..Default::default()
        };
        let mut shapes = WarmShapes::default();
        let key = ShapeKey::of("app", &shape(4, 2048));
        assert!(!shapes.record_demand(&key, &policy));
        assert!(!shapes.record_demand(&key, &policy));
        assert!(shapes.record_demand(&key, &policy));
        let default = ShapeKey::of("app", &common::ResourcePolicy::default());
        assert!(shapes.record_demand(&default, &policy));
        // The default, 1, warms a shape on its first use.
        let mut shapes = WarmShapes::default();
        assert!(shapes.record_demand(&key, &Default::default()));
    }

    /// A shape firecracker would refuse is not worth an attempt, and must not
    /// be recorded as one either.
    #[tokio::test]
    async fn an_unbuildable_shape_is_not_attempted() {
        let manager = manager().await;
        manager.warm_in_background("app".into(), shape(1, u32::MAX));
        assert!(attempted(&manager).is_empty());
    }

    /// The demand path warms the shape that was asked for, not the default:
    /// a snapshot of the wrong shape is one no create can restore from.
    #[tokio::test]
    async fn demand_warms_the_shape_that_was_asked_for() {
        let manager = manager().await;
        manager.warm_for_demand(&ShapeKey::of("app", &shape(4, 2048)));
        let attempts = attempted(&manager);
        let key = attempts.first().expect("an attempt was recorded");
        assert_eq!((key.vcpus, key.mem_mib), (4, 2048));
        assert_eq!(key.template, "app");
    }

    /// A snapshot with a file gone used to stay, its shape still recorded as
    /// attempted, so every create of it booted cold until a restart. It
    /// goes, and its shape is built again.
    #[tokio::test]
    async fn a_broken_warm_snapshot_is_discarded_and_rebuilt() {
        let manager = manager().await;
        let dir = crate::warm::warm_dir(&manager.config.builds_dir(), "app").join(match max_vcpus(
            2, 0,
        ) {
            2 => "firecracker-2x2048-16384".to_string(),
            ceiling => format!("firecracker-2x2048-16384-c{ceiling}"),
        });
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let layout = Hypervisor::Firecracker.layout();
        for file in layout.files() {
            tokio::fs::write(dir.join(file), b"x").await.unwrap();
        }
        for (file, text) in [
            ("hypervisor", "firecracker"),
            ("shape", "2 2048 1324 16384"),
            ("cpu", "none"),
            ("format", "7"),
        ] {
            tokio::fs::write(dir.join(file), text).await.unwrap();
        }

        let wanted = crate::warm::Shape::wanted(&shape(2, 2048));
        manager
            .rebuild_if_broken("app", Hypervisor::Firecracker, wanted)
            .await;

        assert!(!tokio::fs::try_exists(&dir).await.unwrap());
        assert_eq!(
            attempted(&manager),
            vec![ShapeKey::of("app", &shape(2, 2048))]
        );
    }

    /// A pass that cannot finish leaves the collector stalled, for the
    /// metrics and the heartbeat, until one does.
    #[tokio::test]
    async fn a_failed_collection_is_reported_until_one_finishes() {
        let manager = manager().await;
        let (store, faults, _) = crate::objstore::fake::controlled().await;
        let manifest = "sandboxes/sbx_1/manifest.json";
        store.put_bytes(manifest, b"{}".to_vec()).await.unwrap();
        *faults.failing_gets.lock().unwrap() = Some(manifest.into());
        assert!(!manager.collect_stored_garbage_once(&store).await);
        let collector = &manager.metrics.collector;
        assert!(collector.error().is_some());
        assert_eq!(collector.succeeded_at(), 0);

        *faults.failing_gets.lock().unwrap() = None;
        store.delete(manifest).await.unwrap();
        assert!(manager.collect_stored_garbage_once(&store).await);
        assert_eq!(collector.error(), None);
        assert!(collector.succeeded_at() > 0);
    }

    /// A snapshot the hypervisor refuses to restore, its state cut short or
    /// failing its checksum, fails every create of its shape until it goes.
    #[tokio::test]
    async fn a_warm_snapshot_that_will_not_restore_is_discarded_and_rebuilt() {
        let manager = manager().await;
        let dir = crate::warm::warm_dir(&manager.config.builds_dir(), "app")
            .join("firecracker-2x2048-16384");
        let workdir = manager.config.data_dir.join("sbx_unrestorable");
        tokio::fs::create_dir_all(&dir).await.unwrap();
        tokio::fs::create_dir_all(&workdir).await.unwrap();
        let layout = Hypervisor::Firecracker.layout();
        for file in layout.files() {
            tokio::fs::write(dir.join(file), b"x").await.unwrap();
        }
        tokio::fs::hard_link(dir.join(layout.state), workdir.join(layout.state))
            .await
            .unwrap();
        let snapshot = crate::warm::Warm {
            dir: dir.clone(),
            hypervisor: Hypervisor::Firecracker,
            shape: crate::warm::Shape::wanted(&shape(2, 2048)),
            cpu: "none".into(),
            bytes: 0,
            used_at: 0,
        };

        let refused = || burrow_vmm::Error::Snapshot("vmstate checksum mismatch".into());
        for _ in 1..WARM_RESTORE_FAILURES {
            manager.discard_unrestorable_warm(
                &snapshot,
                "app",
                &workdir,
                Hypervisor::Firecracker,
                &refused(),
            );
        }
        assert!(attempted(&manager).is_empty());
        assert!(tokio::fs::try_exists(&dir).await.unwrap());
        manager.discard_unrestorable_warm(
            &snapshot,
            "app",
            &workdir,
            Hypervisor::Firecracker,
            &refused(),
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while attempted(&manager).is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        assert!(!tokio::fs::try_exists(&dir).await.unwrap());
        assert_eq!(
            attempted(&manager),
            vec![ShapeKey::of("app", &shape(2, 2048))]
        );
    }

    /// Only the hypervisor refusing the same snapshot again and again
    /// condemns it: the host failing to run a VM, or a restore that works in
    /// between, does not.
    #[test]
    fn only_refusals_in_a_row_condemn_a_warm_snapshot() {
        let dir = std::env::temp_dir().join(format!("bwr-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("snapshot.vmstate"), b"x").unwrap();
        let restored = crate::warm::Restored::of(&dir.join("snapshot.vmstate")).unwrap();
        let refused = burrow_vmm::Error::Api {
            method: "PUT".into(),
            path: "/snapshot/load".into(),
            status: 400,
            body: "Load snapshot error".into(),
        };
        let host = burrow_vmm::Error::SocketTimeout {
            path: dir.join("api.sock"),
            timeout_ms: 5000,
        };

        let mut failures = RestoreFailures::default();
        for _ in 0..10 {
            assert!(!failures.record(restored.clone(), &host));
        }
        assert!(!failures.record(restored.clone(), &refused));
        assert!(!failures.record(restored.clone(), &refused));
        failures.0.remove(&restored);
        assert!(!failures.record(restored.clone(), &refused));
        assert!(!failures.record(restored.clone(), &refused));
        assert!(failures.record(restored.clone(), &refused));
        assert!(failures.0.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An evicted shape, and one the node declined to build, are given back
    /// so the next create asking for them builds them again.
    #[tokio::test]
    async fn a_forgotten_shape_can_be_warmed_again() {
        let manager = manager().await;
        manager.warm_in_background("app".into(), shape(2, 2048));
        let key = ShapeKey::of("app", &shape(2, 2048));
        manager.forget_warm(&key);
        assert!(attempted(&manager).is_empty());
        manager.warm_in_background("app".into(), shape(2, 2048));
        assert_eq!(attempted(&manager), vec![key]);
    }

    /// An attempt is queued when claimed and moves through warming to done or
    /// failed. A failure blocks the next attempt unless it was for want of
    /// room, and a forgotten shape takes no update from a build still running.
    #[test]
    fn an_attempt_moves_through_its_states() {
        let mut shapes = WarmShapes::default();
        let key = ShapeKey::of("app", &shape(2, 2048));
        assert!(shapes.claim_attempt(&key));
        assert_eq!(shapes.attempted, vec![(key.clone(), Attempt::Queued)]);
        assert!(shapes.advance(&key, Attempt::Warming));
        assert!(shapes.advance(&key, Attempt::Failed("no kernel".into())));
        assert!(!shapes.claim_attempt(&key));
        assert_eq!(shapes.attempted[0].1, Attempt::Failed("no kernel".into()));

        assert!(shapes.advance(&key, Attempt::Declined("no memory".into())));
        assert!(shapes.claim_attempt(&key));
        assert_eq!(shapes.attempted, vec![(key.clone(), Attempt::Queued)]);

        shapes.forget(&key);
        assert!(!shapes.advance(&key, Attempt::Done));
        assert!(shapes.attempted.is_empty());
    }

    /// A failed build waiting out its backoff holds its shape, goes back to
    /// the queue when the wait is over, and gives up to anything that
    /// forgot or claimed the shape again meanwhile.
    #[test]
    fn a_retry_holds_its_shape_until_it_runs() {
        let mut shapes = WarmShapes::default();
        let key = ShapeKey::of("app", &shape(2, 2048));
        assert!(shapes.claim_attempt(&key));
        assert!(shapes.advance(&key, Attempt::Retrying("boot timed out".into())));
        assert!(!shapes.claim_attempt(&key));
        assert!(shapes.requeue(&key));
        assert_eq!(shapes.attempted, vec![(key.clone(), Attempt::Queued)]);
        assert!(!shapes.requeue(&key));

        assert!(shapes.advance(&key, Attempt::Retrying("boot timed out".into())));
        shapes.forget(&key);
        assert!(shapes.claim_attempt(&key));
        assert!(!shapes.requeue(&key));
    }

    /// A cause that may pass is retried with a doubling wait, a fixed number
    /// of times; one that will not is never retried.
    #[test]
    fn warm_retries_back_off_and_end() {
        let waits: Vec<_> = (1..=WARM_TRIES)
            .map(|failures| warm_retry_after(tonic::Code::Internal, failures))
            .collect();
        let secs = |secs| Some(std::time::Duration::from_secs(secs));
        assert_eq!(
            waits,
            vec![secs(30), secs(60), secs(120), secs(240), secs(480), None]
        );
        assert_eq!(
            warm_retry_after(tonic::Code::ResourceExhausted, 1),
            secs(30)
        );
        for code in [tonic::Code::FailedPrecondition, tonic::Code::NotFound] {
            assert_eq!(warm_retry_after(code, 1), None);
        }
        assert!((1..64).all(|failures| {
            warm_retry_after(tonic::Code::Unavailable, failures)
                .is_none_or(|wait| wait <= WARM_RETRY_MAX)
        }));
    }

    /// The node reports queued, warming and failed builds beside its ready
    /// snapshots, and nothing for one that finished.
    #[tokio::test]
    async fn unfinished_and_failed_builds_are_reported() {
        let manager = manager().await;
        let digest = format!("sha256:{}", "a".repeat(64));
        let template = crate::template::key_of(&digest).unwrap();
        let key = |vcpus| ShapeKey::of(&template, &shape(vcpus, 2048));
        manager.warm_shapes.lock().unwrap().insert(
            template.clone(),
            WarmShapes {
                demand: Vec::new(),
                attempted: vec![
                    (key(1), Attempt::Queued),
                    (key(2), Attempt::Warming),
                    (key(3), Attempt::Failed("boot timed out".into())),
                    (key(4), Attempt::Declined("no memory".into())),
                    (key(5), Attempt::Done),
                    (key(6), Attempt::Retrying("agent timed out".into())),
                ],
            },
        );
        let reported: Vec<_> = manager
            .warm_shapes()
            .await
            .into_iter()
            .map(|shape| {
                assert_eq!(shape.build_digest, digest);
                (shape.state(), shape.resources.unwrap().vcpus, shape.error)
            })
            .collect();
        assert_eq!(
            reported,
            vec![
                (common::WarmState::Queued, 1, String::new()),
                (common::WarmState::Warming, 2, String::new()),
                (common::WarmState::Failed, 3, "boot timed out".into()),
                (common::WarmState::Failed, 4, "no memory".into()),
                (common::WarmState::Queued, 6, "agent timed out".into()),
            ]
        );
    }

    /// A chain longer than the cap is what a failed compaction leaves behind,
    /// and it is still valid: flattening happens *after* the diff that exceeds
    /// the cap is written.
    #[tokio::test]
    async fn a_memory_chain_past_the_cap_is_discovered_whole() {
        let dir = std::env::temp_dir().join(format!("burrow-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Nothing at all until there is a base image to build a chain on.
        assert!(
            discover_memory_chain(&dir, Hypervisor::Firecracker.layout())
                .await
                .is_empty()
        );

        std::fs::write(
            dir.join(burrow_vmm::firecracker::SNAPSHOT_MEM_FILE),
            b"base",
        )
        .unwrap();
        // Two past the cap, and written out of order so nothing can be reading
        // the directory's order as the chain's.
        for index in [3usize, 1, 6, 2, 5, 4] {
            std::fs::write(dir.join(format!("snapshot.diff{index}.mem")), b"diff").unwrap();
        }
        // Names that are nearly a diff but are not one.
        std::fs::write(dir.join("snapshot.diff.mem"), b"no index").unwrap();
        std::fs::write(dir.join("snapshot.diffx.mem"), b"not a number").unwrap();
        std::fs::write(dir.join("scratch.ext4"), b"unrelated").unwrap();

        assert_eq!(
            discover_memory_chain(&dir, Hypervisor::Firecracker.layout()).await,
            vec![
                burrow_vmm::firecracker::SNAPSHOT_MEM_FILE.to_string(),
                "snapshot.diff1.mem".to_string(),
                "snapshot.diff2.mem".to_string(),
                "snapshot.diff3.mem".to_string(),
                "snapshot.diff4.mem".to_string(),
                "snapshot.diff5.mem".to_string(),
                "snapshot.diff6.mem".to_string(),
            ]
        );

        // A gap means a diff is missing, and everything past it describes
        // memory that is no longer on disk.
        std::fs::remove_file(dir.join("snapshot.diff3.mem")).unwrap();
        assert_eq!(
            discover_memory_chain(&dir, Hypervisor::Firecracker.layout()).await,
            vec![
                burrow_vmm::firecracker::SNAPSHOT_MEM_FILE.to_string(),
                "snapshot.diff1.mem".to_string(),
                "snapshot.diff2.mem".to_string(),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tagging_a_sandbox_this_node_does_not_hold_is_refused() {
        let err = manager()
            .await
            .update_tags("sbx_missing", HashMap::new())
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    fn inspected() -> common::Policy {
        common::Policy {
            network: Some(common::NetworkPolicy {
                is_tls_inspected: true,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Records an image config in a build's manifest, the way an import does.
    async fn with_image_config(manager: &SandboxManager, template: &str, config: &str) {
        let dir = manager.config.builds_dir().join(template);
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let manifest = burrow_common::build::Manifest {
            rootfs: burrow_common::build::Artifact {
                file: crate::rootdisk::IMAGE.into(),
                ..Default::default()
            },
            config: serde_json::from_str(config).unwrap(),
            ..Default::default()
        };
        tokio::fs::write(dir.join(crate::rootdisk::IMAGE), b"")
            .await
            .unwrap();
        tokio::fs::write(dir.join(crate::template::MANIFEST), manifest.canonical())
            .await
            .unwrap();
    }

    /// The bundles an image names in its own environment are the whole point
    /// of the feature: an image like `curlimages/curl` sets
    /// `CURL_CA_BUNDLE=/cacert.pem` and never reads the system store, so an
    /// inspected sandbox that is handed no bundles verifies nothing.
    ///
    /// This is also the regression test for a template that reached the node
    /// by distribution: `image.json` used not to travel with it, so this
    /// returned empty on every node except the one the image was imported on.
    #[tokio::test]
    async fn an_inspected_sandbox_gets_the_bundles_its_image_names() {
        let manager = manager().await;
        with_image_config(
            &manager,
            "curl-image",
            r#"{"env":["PATH=/usr/bin","CURL_CA_BUNDLE=/cacert.pem"],"working_dir":"/"}"#,
        )
        .await;
        manager.set_inspection_ca("-----BEGIN CERTIFICATE-----\n".into(), "ab".into());

        let bundles = manager.trust_bundles_for("curl-image", &inspected()).await;
        assert_eq!(bundles.len(), 1, "the image's bundle was lost: {bundles:?}");
        assert_eq!(bundles[0].path, "/cacert.pem");
        assert!(
            !bundles[0].is_created_if_missing,
            "a full bundle that is absent must not be invented"
        );
    }

    /// An image's environment is no reason to touch the trust stores of a
    /// sandbox that never asked for inspection.
    #[tokio::test]
    async fn a_sandbox_that_did_not_opt_in_gets_no_bundles() {
        let manager = manager().await;
        with_image_config(
            &manager,
            "curl-image-2",
            r#"{"env":["CURL_CA_BUNDLE=/cacert.pem"],"working_dir":"/"}"#,
        )
        .await;
        manager.set_inspection_ca("-----BEGIN CERTIFICATE-----\n".into(), "ab".into());

        assert!(
            manager
                .trust_bundles_for("curl-image-2", &common::Policy::default())
                .await
                .is_empty()
        );
    }

    /// A registered, running sandbox, for tests about what happens after one
    /// exists rather than about how it was built.
    pub(super) fn running(id: &str) -> Arc<RunningSandbox> {
        let lease = Ipam::for_node(AddressPool::default(), 0)
            .unwrap()
            .allocate(id)
            .unwrap();
        let workdir = std::env::temp_dir().join(format!("burrow-test-{id}"));
        Arc::new(RunningSandbox {
            id: id.into(),
            build: "default".into(),
            hypervisor: Hypervisor::Firecracker,
            generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
            base_record: std::sync::Mutex::new(common::Sandbox::default()),
            state: std::sync::atomic::AtomicI32::new(common::SandboxState::Running as i32),
            vm: Mutex::new(None),
            spec: std::sync::Mutex::new(MachineSpec::new(
                id,
                &workdir,
                burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
                    bin: "/nonexistent/firecracker".into(),
                    jail: None,
                    io_engine: Default::default(),
                    is_huge_page_fill_enabled: true,
                    is_pci_enabled: false,
                }),
            )),
            agent_channel: Mutex::new(None),
            agent_features: Mutex::new(None),
            agent_timeout: std::time::Duration::from_millis(1),
            handshake: settled(),
            memory_chain: Mutex::new(Vec::new()),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            suspended_at: std::sync::atomic::AtomicI64::new(0),
            usage: std::sync::Mutex::new(Usage::default()),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &workdir,
                Default::default(),
            )),
            workdir,
            tap: tap::tap_name(&lease),
            lease,
        })
    }

    /// A create, fork or adopt whose rules would not apply used to leave the
    /// sandbox registered and running while telling the caller it failed. It
    /// is now never registered, and is torn down. macOS has no nftables, so
    /// the apply always fails here.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_sandbox_whose_rules_do_not_apply_is_not_left_running() {
        let manager = manager().await;
        let sandbox = running("sbx_unruled");
        tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();

        let admitted = Admitted {
            _disk: manager.admit_disk("", "create a sandbox", 0).await.unwrap(),
            _cpu: manager.hold_cpu(1000).await.unwrap(),
        };
        let err = manager
            .register_or_discard(&sandbox, admitted)
            .await
            .unwrap_err();
        assert!(err.message().contains("firewall"), "{}", err.message());
        assert_eq!(manager.sandboxes.lock().await.len(), 0);
        assert!(!sandbox.workdir.exists());
        assert_eq!(manager.committed_cpu_millis().await, 0);
    }

    /// A registered sandbox is counted once: the charge it was admitted
    /// under goes as it is registered, not once its create has finished
    /// writing its record, while heartbeats would report it twice.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_registered_sandbox_is_charged_once() {
        let manager = manager().await;
        let mut untapped = Arc::into_inner(running("sbx_untapped")).unwrap();
        untapped.hypervisor = Hypervisor::Vz;
        let sandbox = Arc::new(untapped);
        let admitted = Admitted {
            _disk: manager.admit_disk("", "create a sandbox", 0).await.unwrap(),
            _cpu: manager.hold_cpu(sandbox.cpu_charge_millis()).await.unwrap(),
        };
        let charge = manager.committed_cpu_millis().await;
        assert!(charge > 0);
        manager
            .register_or_discard(&sandbox, admitted)
            .await
            .unwrap();
        assert_eq!(manager.committed_cpu_millis().await, charge);
    }

    #[cfg(target_os = "macos")]
    fn team(alias: &str) -> common::NetworkMembership {
        common::NetworkMembership {
            network: "team".into(),
            alias: alias.into(),
            is_egress_allowed: true,
            is_ingress_allowed: true,
            ..Default::default()
        }
    }

    /// Joining a network puts a sandbox in its peers' directory and leaving
    /// takes it out, without the sandbox restarting.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_joined_network_resolves_and_a_left_one_does_not() {
        let manager = manager().await;
        let ipam = Ipam::for_node(AddressPool::default(), 0).unwrap();
        let mut members = Vec::new();
        for (id, networks) in [("sbx_api", vec![team("api")]), ("sbx_w", vec![])] {
            let mut sandbox = Arc::try_unwrap(running(id)).ok().unwrap();
            sandbox.hypervisor = Hypervisor::Vz;
            sandbox.lease = ipam.allocate(id).unwrap();
            sandbox.base_record.lock().unwrap().policy = Some(common::Policy {
                networks,
                ..Default::default()
            });
            let sandbox = Arc::new(sandbox);
            manager
                .sandboxes
                .lock()
                .await
                .insert(id.to_string(), Arc::clone(&sandbox));
            members.push(sandbox);
        }
        let api = members[0].lease.guest_ip;
        let worker = members[1].lease.guest_ip;
        manager.sync_firewall().await.unwrap();
        assert_eq!(manager.directory.resolve(worker, "api.team.internal"), None);

        let record = manager
            .update_networks("sbx_w", vec![team("w")])
            .await
            .unwrap();
        assert_eq!(record.policy.unwrap().networks, vec![team("w")]);
        assert_eq!(
            manager.directory.resolve(worker, "api.team.internal"),
            Some(api)
        );
        assert_eq!(
            manager.directory.resolve(api, "w.team.internal"),
            Some(worker)
        );

        manager.update_networks("sbx_w", Vec::new()).await.unwrap();
        assert_eq!(manager.directory.resolve(worker, "api.team.internal"), None);
        assert_eq!(manager.directory.resolve(api, "w.team.internal"), None);
    }

    /// A membership change whose rules do not apply leaves the sandbox on the
    /// memberships it had. macOS has no nftables, so the apply always fails
    /// here for a tapped sandbox.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_membership_change_that_does_not_apply_is_undone() {
        let manager = manager().await;
        let sandbox = running("sbx_tapped");
        sandbox.base_record.lock().unwrap().policy = Some(common::Policy {
            networks: vec![team("before")],
            ..Default::default()
        });
        manager
            .sandboxes
            .lock()
            .await
            .insert("sbx_tapped".into(), Arc::clone(&sandbox));
        assert!(
            manager
                .update_networks("sbx_tapped", vec![team("after")])
                .await
                .is_err()
        );
        let networks = sandbox.record().policy.unwrap().networks;
        assert_eq!(networks, vec![team("before")]);
    }

    /// A sandbox ruled ahead, its rules in force as a create's would be when
    /// its caller went away, and the address they name.
    async fn ruled_ahead_of(
        manager: &SandboxManager,
        id: &str,
    ) -> (Arc<RunningSandbox>, std::net::IpAddr) {
        let sandbox = running(id);
        tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();
        manager
            .ruled_ahead
            .lock()
            .unwrap()
            .insert(id.to_string(), Ruled::of(&sandbox));
        // The apply fails without nftables; the proxy's table is replaced
        // before it either way.
        let _ = manager.sync_firewall().await;
        let ip = std::net::IpAddr::V4(sandbox.lease.guest_ip);
        assert!(manager.proxy_policies.get(ip).is_some());
        (sandbox, ip)
    }

    /// A create dropped mid-provisioning, a client gone or a deadline passed,
    /// left its rules carried as ruled ahead, so the next sandbox on the
    /// recycled address inherited them.
    #[tokio::test]
    async fn a_dropped_create_withdraws_the_rules_it_ruled_ahead() {
        let manager = manager().await;
        let (sandbox, ip) = ruled_ahead_of(&manager, "sbx_dropped").await;

        drop(Provisioning::new(&manager, sandbox.id(), &sandbox.workdir));
        for _ in 0..200 {
            if manager.ruled_ahead.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(manager.ruled_ahead.lock().unwrap().is_empty());
        assert!(manager.proxy_policies.get(ip).is_none());
    }

    /// An adopt whose handshake failed tore the sandbox down without
    /// withdrawing what it had ruled ahead.
    #[tokio::test]
    async fn a_failed_adopt_withdraws_the_rules_it_ruled_ahead() {
        let manager = manager().await;
        let (sandbox, ip) = ruled_ahead_of(&manager, "sbx_unadopted").await;

        let _ = manager.tear_down(sandbox).await;
        assert!(manager.ruled_ahead.lock().unwrap().is_empty());
        assert!(manager.proxy_policies.get(ip).is_none());
    }

    /// What a warm create gave up when it stopped waiting for the guest: a
    /// sandbox whose agent never comes up is no longer a failed create, so it
    /// has to become a clear error on the first call that needed the guest.
    #[tokio::test]
    async fn a_guest_that_never_answered_is_named_on_the_call_that_needed_it() {
        let sandbox = running("sbx_never_up");
        sandbox
            .handshake
            .send_replace(Handshake::Failed("no answer within 10s".into()));

        let err = sandbox
            .agent()
            .await
            .expect_err("a sandbox with no agent must not hand back a channel");
        let text = err.to_string();
        assert!(
            text.contains("sbx_never_up"),
            "must name the sandbox: {text}"
        );
        assert!(
            text.contains("guest agent never came up"),
            "must blame the agent rather than the network: {text}"
        );
        // And the record says as much on its own, for a reader who never calls.
        assert!(sandbox.record().is_agent_unconfirmed);
    }

    /// The other half: while the handshake is still in flight the call waits
    /// for it rather than reaching a guest that has not been fixed up yet.
    #[tokio::test]
    async fn a_caller_waits_for_a_handshake_that_has_not_landed() {
        let sandbox = running("sbx_pending");
        sandbox.handshake.send_replace(Handshake::Pending);
        assert!(
            sandbox.record().is_agent_unconfirmed,
            "a create that has not been confirmed must not read as plain running"
        );

        let mut waiting = tokio::spawn({
            let sandbox = sandbox.clone();
            async move { sandbox.await_handshake().await }
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut waiting)
                .await
                .is_err(),
            "the wait must not resolve while the guest is still waking"
        );

        sandbox.handshake.send_replace(Handshake::Done);
        waiting
            .await
            .expect("the waiter must not panic")
            .expect("a landed handshake releases the wait");
        assert!(!sandbox.record().is_agent_unconfirmed);
    }

    /// A warm create booting cold after its restore failed is stopped while
    /// it boots. A call into it then waits for that boot, rather than being
    /// told the sandbox is suspended.
    #[tokio::test]
    async fn a_call_waits_for_a_cold_boot_in_place() {
        let sandbox = running("sbx_booting_cold");
        sandbox.handshake.send_replace(Handshake::Pending);
        sandbox.set_state(common::SandboxState::Stopped);
        let mut calling = tokio::spawn({
            let sandbox = sandbox.clone();
            async move { sandbox.agent().await.map(drop) }
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut calling)
                .await
                .is_err()
        );
        sandbox.set_state(common::SandboxState::Running);
        sandbox.handshake.send_replace(Handshake::Done);
        let err = calling.await.unwrap().unwrap_err();
        assert!(
            err.message().contains("agent unreachable"),
            "{}",
            err.message()
        );
    }

    /// A move right after a warm create used to snapshot the guest while its
    /// handshake was in flight. The task driving it outlived the VM, retrying
    /// the vsock path, and handshook the sandbox's next VM on this node at the
    /// same time as that VM's own handshake did: the guest's second address add
    /// answered EEXIST and the move back failed.
    #[tokio::test]
    async fn a_suspend_waits_for_a_handshake_in_flight() {
        let sandbox = running("sbx_waking");
        sandbox.handshake.send_replace(Handshake::Pending);

        let mut suspending = tokio::spawn({
            let sandbox = sandbox.clone();
            async move { sandbox.suspend("").await }
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut suspending)
                .await
                .is_err(),
            "a guest still being handshaken must not be snapshotted"
        );

        sandbox.handshake.send_replace(Handshake::Done);
        // The fixture has no VM, so the suspend gets as far as finding none.
        let err = suspending
            .await
            .expect("the suspend must not panic")
            .expect_err("there is no VM to snapshot");
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    }

    /// Firecracker's API as far as a boot, a pause and a snapshot need it,
    /// served when the tests run this binary as their VMM. The snapshot lands
    /// after `BURROW_FAKE_FIRECRACKER_SNAPSHOT_MS`.
    #[tokio::test]
    #[ignore = "run by other tests as a fake VMM"]
    async fn fake_firecracker() {
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
        let Ok(delay) = std::env::var("BURROW_FAKE_FIRECRACKER_SNAPSHOT_MS") else {
            return;
        };
        let delay = std::time::Duration::from_millis(delay.parse().unwrap());
        let listener = tokio::net::UnixListener::bind(burrow_vmm::firecracker::API_SOCK).unwrap();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut stream = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    stream.read_line(&mut header).await.unwrap();
                    let header = header.trim_end().to_ascii_lowercase();
                    if header.is_empty() {
                        break;
                    }
                    if let Some(value) = header.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).await.unwrap();
                // A guest resetting the machine, which Firecracker exits 0 on.
                if line.starts_with("PUT /actions ") && body.ends_with(b"SendCtrlAltDel\"}") {
                    std::process::exit(0);
                }
                if line.starts_with("PUT /snapshot/create ") {
                    let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    tokio::time::sleep(delay).await;
                    for path in ["snapshot_path", "mem_file_path"] {
                        std::fs::write(request[path].as_str().unwrap(), b"snapshot").unwrap();
                    }
                }
                let _ = stream
                    .get_mut()
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await;
            });
        }
    }

    /// A registered sandbox running under [`fake_firecracker`], whose
    /// snapshots take `snapshot_ms`.
    /// Has the fake VMM in `workdir` exit as a guest reset makes it.
    fn reset_fake_vmm(workdir: &Path) {
        use std::io::Write as _;
        let mut api = std::os::unix::net::UnixStream::connect(
            workdir.join(burrow_vmm::firecracker::API_SOCK),
        )
        .unwrap();
        let body = r#"{"action_type":"SendCtrlAltDel"}"#;
        api.write_all(
            format!(
                "PUT /actions HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    }

    pub(super) async fn under_fake_vmm(
        manager: &SandboxManager,
        snapshot_ms: u64,
    ) -> (Arc<RunningSandbox>, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        // Short, since the API socket's path has to fit a socket address.
        let workdir = PathBuf::from(format!(
            "/tmp/burrow-vmm-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        std::fs::create_dir_all(&workdir).unwrap();
        let bin = workdir.join("firecracker");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nBURROW_FAKE_FIRECRACKER_SNAPSHOT_MS={snapshot_ms} exec '{}' --exact \
                 sandbox::tests::fake_firecracker --ignored --test-threads=1\n",
                std::env::current_exe().unwrap().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sandbox = Arc::new(sandbox_in(workdir.clone()));
        let spec = {
            let mut spec = sandbox.spec.lock().unwrap();
            spec.backend = burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
                bin,
                jail: None,
                io_engine: Default::default(),
                is_huge_page_fill_enabled: true,
                is_pci_enabled: false,
            });
            spec.cgroup_root = None;
            spec.clone()
        };
        *sandbox.vm.lock().await = Some(Vm::boot(spec).await.unwrap());
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), Arc::clone(&sandbox));
        (sandbox, workdir)
    }

    /// A pause whose caller gave up mid-snapshot used to drop the VM it had
    /// taken out of its slot, leaving a sandbox marked running with no VMM
    /// that every later pause called already suspended. The suspend now runs
    /// to its end without the caller, and the sandbox lands suspended.
    #[tokio::test]
    async fn a_pause_whose_caller_gives_up_mid_snapshot_still_lands() {
        let manager = manager().await;
        let (sandbox, workdir) = under_fake_vmm(&manager, 300).await;

        let id = sandbox.id().to_string();
        let paused = manager.detached(move |manager| async move { manager.pause(&id).await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), paused)
                .await
                .is_err(),
            "the caller must give up while the snapshot is still being written"
        );
        assert!(sandbox.is_running(), "the snapshot had not landed yet");

        for _ in 0..500 {
            if !sandbox.is_running() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(sandbox.is_suspended());
        assert!(sandbox.vm.lock().await.is_none());
        assert_eq!(*sandbox.memory_chain.lock().await, vec!["snapshot.mem"]);
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// A sandbox whose VMM went away under it is not "already suspended": it
    /// is stopped on its disk with the reason, and the pause says so.
    #[tokio::test]
    async fn a_pause_of_a_sandbox_that_lost_its_vmm_stops_it_with_the_reason() {
        let manager = manager().await;
        let sandbox = running("sbx_vmm_gone");
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), Arc::clone(&sandbox));

        let err = manager.pause("sbx_vmm_gone").await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(
            err.message().contains(REASON_VMM_EXITED),
            "{}",
            err.message()
        );
        let record = sandbox.record();
        assert_eq!(record.state, common::SandboxState::Stopped as i32);
        assert_eq!(record.state_reason, REASON_VMM_EXITED);
    }

    /// Retires `sandbox` once its VMM has exited, returning how its session
    /// ended.
    async fn retired(manager: &SandboxManager, sandbox: &Arc<RunningSandbox>) -> i32 {
        let mut retired = false;
        for _ in 0..500 {
            retired = manager.retire_lost_vmm(sandbox).await;
            if retired {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(retired);
        assert_eq!(sandbox.record().state, common::SandboxState::Stopped as i32);
        assert!(sandbox.vm.lock().await.is_none());
        manager.list_sessions(sandbox.id()).await.unwrap()[0].ended_by
    }

    /// A VMM process that dies is noticed, and its sandbox is stopped with
    /// the reason rather than left running with nothing behind it.
    #[tokio::test]
    async fn a_vmm_that_dies_is_noticed_as_crashed() {
        let manager = manager().await;
        let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
        manager.open_session(&sandbox, STARTED_BOOT, None).await;
        assert!(!manager.retire_lost_vmm(&sandbox).await);

        let pid = sandbox.vm.lock().await.as_ref().unwrap().pid().unwrap();
        std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .unwrap();
        assert_eq!(retired(&manager, &sandbox).await, ENDED_CRASHED as i32);
        let reason = sandbox.record().state_reason;
        assert!(reason.starts_with("its VMM died (signal: 9"), "{reason}");
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// A VMM that exits cleanly does so because its guest reset the machine,
    /// which is not a crash.
    #[tokio::test]
    async fn a_vmm_whose_guest_reset_it_is_noticed_as_guest_exited() {
        let manager = manager().await;
        let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
        manager.open_session(&sandbox, STARTED_BOOT, None).await;

        reset_fake_vmm(&workdir);
        assert_eq!(retired(&manager, &sandbox).await, ENDED_GUEST_EXITED as i32);
        assert_eq!(sandbox.record().state_reason, REASON_GUEST_EXITED);
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// A boot that never reached its agent used to say only that it timed
    /// out. It names what happened: the guest kernel's panic, the VMM's exit,
    /// or which step ran out of time, with the console's last lines.
    #[tokio::test]
    async fn an_agent_that_never_came_says_why() {
        let manager = manager().await;
        let (sandbox, workdir) = under_fake_vmm(&manager, 0).await;
        let mut slot = sandbox.vm.lock().await;
        let vm = slot.as_mut().unwrap();
        let timeout = std::time::Duration::from_secs(30);

        let reason = no_agent_reason(vm, NoAgent::Unreachable(timeout, "refused".into())).await;
        assert!(
            reason.starts_with("the guest agent made no vsock connection within 30s: refused"),
            "{reason}"
        );
        // The fake VMM is this test binary, whose own output reached the log.
        assert!(reason.contains("running 1 test"), "{reason}");

        let reason = no_agent_reason(vm, NoAgent::Handshake("bad network".into())).await;
        assert!(
            reason.contains("its handshake failed: bad network"),
            "{reason}"
        );

        std::fs::write(
            workdir.join(burrow_vmm::console::LOG),
            "booting\n[ 0.9] Kernel panic - not syncing: No working init found.\n",
        )
        .unwrap();
        let reason = no_agent_reason(vm, NoAgent::Unreachable(timeout, "refused".into())).await;
        assert!(
            reason.starts_with("the guest kernel panicked: [ 0.9] Kernel panic - not syncing: No working init found."),
            "{reason}"
        );
        assert!(
            reason.contains("console, last 30 lines:\nbooting"),
            "{reason}"
        );

        std::fs::write(workdir.join(burrow_vmm::console::LOG), "unknown option\n").unwrap();
        let pid = vm.pid().unwrap();
        std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .unwrap();
        for _ in 0..500 {
            if vm.has_exited() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let reason = no_agent_reason(vm, NoAgent::Unreachable(timeout, "refused".into())).await;
        assert!(reason.starts_with("the VMM exited ("), "{reason}");
        assert!(reason.contains("unknown option"), "{reason}");
        drop(slot);
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// A sandbox that is not running used to be resized, and a suspended
    /// one shut down for it, before anything asked whether the new shape fit
    /// the node. A shape that does not fit is refused with the shortfall, and
    /// the sandbox is left exactly as it was.
    #[tokio::test]
    async fn a_shape_the_node_has_no_room_for_changes_nothing() {
        let manager = manager().await;
        let stopped = running("sbx_stopped");
        stopped.set_state(common::SandboxState::Stopped);
        let suspended = running("sbx_suspended");
        suspended.enter_suspended();
        for sandbox in [&stopped, &suspended] {
            manager
                .sandboxes
                .lock()
                .await
                .insert(sandbox.id().to_string(), Arc::clone(sandbox));
        }
        let before = (stopped.vcpus(), stopped.mem_mib());

        let err = manager
            .update_machine(
                "sbx_stopped",
                None,
                Some(64 << 20),
                None,
                LimitsUpdate::default(),
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        assert!(
            err.message().contains("MiB more do not fit"),
            "{}",
            err.message()
        );

        let err = manager
            .update_machine(
                "sbx_stopped",
                Some(node_cpus() * 64),
                None,
                None,
                LimitsUpdate::default(),
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        assert!(
            err.message().contains("more do not fit"),
            "{}",
            err.message()
        );
        assert_eq!((stopped.vcpus(), stopped.mem_mib()), before);

        let err = manager
            .update_machine(
                "sbx_suspended",
                None,
                Some(64 << 20),
                None,
                LimitsUpdate::default(),
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        assert!(
            suspended.is_suspended(),
            "nothing may be discarded for a shape that does not fit"
        );
    }

    /// A stop used to discard a suspended sandbox's snapshot outright, and
    /// with it whatever its guest had not written back. It resumes the guest
    /// to shut it down; one that cannot be resumed is still stopped on its
    /// disk, and the reason says its memory went and why.
    #[tokio::test]
    async fn a_suspended_sandbox_that_cannot_resume_is_stopped_with_the_reason() {
        let manager = manager().await;
        let workdir = std::env::temp_dir().join(format!(
            "burrow-stop-suspended-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&workdir).unwrap();
        for file in ["snapshot.vmstate", "snapshot.mem"] {
            std::fs::write(workdir.join(file), b"x").unwrap();
        }
        let sandbox = Arc::new(sandbox_in(workdir.clone()));
        sandbox.base_record.lock().unwrap().hypervisor_version = "v1.16.1-burrow.1+0123abcd".into();
        sandbox.enter_suspended();
        *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), Arc::clone(&sandbox));

        let record = manager.stop("sbx_a").await.unwrap();
        assert_eq!(record.state, common::SandboxState::Stopped as i32);
        assert!(
            record.state_reason.starts_with(REASON_MEMORY_DISCARDED),
            "{}",
            record.state_reason
        );
        assert!(
            record.state_reason.contains("restore failed"),
            "the resume must have been tried first: {}",
            record.state_reason
        );
        assert!(!workdir.join("snapshot.mem").exists());
        assert!(sandbox.memory_chain.lock().await.is_empty());
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// A suspend whose upload failed whole, the store throttling every try,
    /// used to stay on its node until its next suspend. The upload is tried
    /// again behind it until it lands.
    #[tokio::test]
    async fn a_failed_upload_is_retried_in_the_background_until_it_lands() {
        use std::sync::atomic::Ordering;
        let mut manager = manager().await;
        let (store, faults) =
            crate::objstore::fake::faulty(crate::objstore::fake::options(1, 32, 8)).await;
        manager.config.object_store = Some(store);
        let workdir =
            std::env::temp_dir().join(format!("burrow-requeue-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&workdir).unwrap();
        for file in [
            TEMPLATE_KERNEL,
            TEMPLATE_ROOTFS,
            "snapshot.vmstate",
            "snapshot.mem",
            crate::rootdisk::ROOT_DISK,
        ] {
            std::fs::write(workdir.join(file), vec![7u8; 8192]).unwrap();
        }
        let sandbox = Arc::new(sandbox_in(workdir.clone()));
        sandbox.enter_suspended();
        *sandbox.memory_chain.lock().await = vec!["snapshot.mem".into()];
        faults.slow_downs.store(usize::MAX, Ordering::Relaxed);

        manager.spawn_upload(&sandbox);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!sandbox.durable.is_current());

        faults.slow_downs.store(0, Ordering::Relaxed);
        for _ in 0..500 {
            if sandbox.durable.is_current() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(sandbox.durable.is_current());
        assert!(sandbox.record().is_durable);
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// A resume ends the retries: the guest is running again, and what it was
    /// is no longer worth storing.
    #[tokio::test]
    async fn a_resume_cancels_the_upload_retries() {
        use std::sync::atomic::Ordering;
        let mut manager = manager().await;
        let (store, faults) =
            crate::objstore::fake::faulty(crate::objstore::fake::options(1, 32, 8)).await;
        manager.config.object_store = Some(store);
        let workdir =
            std::env::temp_dir().join(format!("burrow-requeue-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&workdir).unwrap();
        let sandbox = Arc::new(sandbox_in(workdir.clone()));
        sandbox.enter_suspended();
        faults.slow_downs.store(usize::MAX, Ordering::Relaxed);

        manager.spawn_upload(&sandbox);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let uploading = sandbox.durable.stop_uploading().await;
        sandbox.set_state(common::SandboxState::Running);
        drop(uploading);
        faults.slow_downs.store(0, Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!sandbox.durable.is_current());
        assert!(!sandbox.durable.has_stored());
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// A warm create returns before its guest has answered, so the handshake
    /// task is the only thing left that learns the guest never came. It used to
    /// delete the sandbox, which its caller then could not delete: the node
    /// and the store no longer knew it. It is stopped on its disk instead,
    /// with the reason in its record, and a delete of it takes it out of the
    /// registry and gives back its address lease.
    #[tokio::test]
    async fn a_sandbox_whose_agent_never_came_up_is_stopped_and_deletable() {
        let manager = manager().await;
        let sandbox = running("sbx_no_agent");
        let (id, block) = (sandbox.id(), sandbox.lease.block);
        manager.ipam().await.unwrap().reserve(id, block).unwrap();
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), sandbox.clone());
        sandbox.handshake.send_replace(Handshake::Pending);

        // There is no guest behind that working directory, so the handshake can
        // only end one way.
        spawn_handshake(
            &manager,
            &sandbox,
            burrow_proto::guest::v1::HandshakeRequest::default(),
            None,
            None,
            std::time::Duration::from_millis(1),
            None,
        );
        for _ in 0..200 {
            if !sandbox.is_running() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(sandbox.record().state, common::SandboxState::Stopped as i32);
        assert!(
            sandbox
                .record()
                .state_reason
                .contains("its guest agent never came up"),
            "{}",
            sandbox.record().state_reason
        );
        assert!(manager.sandboxes.lock().await.contains_key("sbx_no_agent"));
        drop(sandbox);

        // A host without nftables fails the delete's re-render, after the
        // teardown it reports on.
        if let Err(err) = manager.delete("sbx_no_agent").await {
            assert!(err.message().contains("firewall"), "{}", err.message());
        }
        assert!(manager.sandboxes.lock().await.is_empty());
        assert!(
            manager.ipam().await.unwrap().get("sbx_no_agent").is_none(),
            "its address lease was not released"
        );
    }

    /// A guest whose kernel crashed is given up on as soon as its console
    /// says so, long before the handshake's deadline.
    #[tokio::test]
    async fn a_handshake_ends_at_a_guest_kernel_crash() {
        let manager = manager().await;
        let sandbox = running("sbx_oops");
        tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();
        tokio::fs::write(
            sandbox.workdir.join(burrow_vmm::console::LOG),
            "[13230.244114] BUG: kernel NULL pointer dereference, address: 0000000000000059\n",
        )
        .await
        .unwrap();
        sandbox.handshake.send_replace(Handshake::Pending);
        let began = std::time::Instant::now();
        spawn_handshake(
            &manager,
            &sandbox,
            burrow_proto::guest::v1::HandshakeRequest::default(),
            None,
            None,
            std::time::Duration::from_secs(60),
            None,
        );
        let mut verdict = sandbox.handshake.subscribe();
        let failed = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            verdict.wait_for(|state| *state != Handshake::Pending),
        )
        .await
        .unwrap()
        .unwrap()
        .clone();
        assert!(began.elapsed() < std::time::Duration::from_secs(10));
        let Handshake::Failed(err) = failed else {
            panic!("{failed:?}");
        };
        assert!(err.contains("the guest kernel crashed"), "{err}");
        let _ = tokio::fs::remove_dir_all(&sandbox.workdir).await;
    }

    /// A cold boot after a failed warm restore takes a fresh root disk from
    /// the template, at the size the sandbox asked for, and a fresh TPM, as a
    /// cold create does, rather than booting what the snapshot left.
    #[tokio::test]
    async fn a_cold_boot_after_a_warm_restore_starts_from_the_template() {
        let manager = manager().await;
        let sandbox = running("sbx_restage");
        tokio::fs::create_dir_all(&sandbox.workdir).await.unwrap();
        let template = manager.config.builds_dir().join("default");
        tokio::fs::create_dir_all(&template).await.unwrap();
        let image = vec![7u8; burrow_common::disk::MIB as usize];
        tokio::fs::write(template.join(TEMPLATE_ROOTFS), &image)
            .await
            .unwrap();
        let disk = sandbox.workdir.join(crate::rootdisk::ROOT_DISK);
        tokio::fs::write(&disk, b"the snapshot's disk")
            .await
            .unwrap();
        tokio::fs::write(sandbox.workdir.join(crate::warm::PREFETCH_PLAN), b"plan")
            .await
            .unwrap();
        let tpm = manager.config.tpm_dir(sandbox.id());
        tokio::fs::create_dir_all(&tpm).await.unwrap();
        tokio::fs::write(tpm.join("tpm2-00.permall"), b"the snapshot's tpm")
            .await
            .unwrap();
        sandbox.base_record.lock().unwrap().policy = Some(common::Policy {
            resources: Some(common::ResourcePolicy {
                disk_mib: 2,
                ..Default::default()
            }),
            ..Default::default()
        });

        manager.restage_cold(&sandbox).await.unwrap();
        let made = tokio::fs::read(&disk).await.unwrap();
        assert_eq!(made.len() as u64, 2 * burrow_common::disk::MIB);
        assert_eq!(&made[..image.len()], &image[..]);
        assert!(!sandbox.workdir.join(crate::warm::PREFETCH_PLAN).exists());
        assert!(!tpm.exists());
        let _ = tokio::fs::remove_dir_all(&sandbox.workdir).await;
    }

    /// Only a sandbox still registered under its VM is booted cold: one
    /// deleted under its handshake, or left with no VM, is not.
    #[tokio::test]
    async fn a_cold_boot_is_not_tried_for_a_sandbox_gone_or_without_a_vm() {
        let manager = manager().await;
        let sandbox = running("sbx_cold_gone");
        sandbox.handshake.send_replace(Handshake::Pending);
        let warm = WarmOrigin {
            template: "default".into(),
            dir: std::env::temp_dir().join("burrow-warm-unused"),
            shape: crate::warm::Shape {
                vcpus: 1,
                mem_mib: 512,
                disk_mib: 0,
                max_mem_mib: 0,
                max_vcpus: 0,
            },
        };
        let err = anyhow::anyhow!("agent did not accept");
        assert_eq!(
            manager.boot_cold_after_warm(&sandbox, &warm, &err).await,
            ColdFallback::NotTried
        );
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), sandbox.clone());
        assert_eq!(
            manager.boot_cold_after_warm(&sandbox, &warm, &err).await,
            ColdFallback::NotTried
        );
        assert!(sandbox.is_running());
    }

    /// A warm sandbox whose handshake failed because it had no VM, as one
    /// deleted under its handshake has not, is stopped without its snapshot
    /// being blamed.
    #[tokio::test]
    async fn a_failed_handshake_without_a_vm_keeps_the_warm_snapshot() {
        let manager = manager().await;
        let sandbox = running("sbx_warm_gone");
        let (id, block) = (sandbox.id(), sandbox.lease.block);
        manager.ipam().await.unwrap().reserve(id, block).unwrap();
        manager
            .sandboxes
            .lock()
            .await
            .insert(sandbox.id().to_string(), sandbox.clone());
        sandbox.handshake.send_replace(Handshake::Pending);
        let warm_dir = std::env::temp_dir().join(format!(
            "burrow-warm-kept-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let state = sandbox.layout().state;
        std::fs::create_dir_all(&warm_dir).unwrap();
        std::fs::create_dir_all(&sandbox.workdir).unwrap();
        std::fs::write(warm_dir.join(state), b"x").unwrap();
        let _ = std::fs::remove_file(sandbox.workdir.join(state));
        std::fs::hard_link(warm_dir.join(state), sandbox.workdir.join(state)).unwrap();

        spawn_handshake(
            &manager,
            &sandbox,
            burrow_proto::guest::v1::HandshakeRequest::default(),
            None,
            None,
            std::time::Duration::from_millis(1),
            Some(WarmOrigin {
                template: "default".into(),
                dir: warm_dir.clone(),
                shape: crate::warm::Shape {
                    vcpus: 1,
                    mem_mib: 512,
                    disk_mib: 0,
                    max_mem_mib: 0,
                    max_vcpus: 0,
                },
            }),
        );
        for _ in 0..200 {
            if !sandbox.is_running() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(sandbox.record().state, common::SandboxState::Stopped as i32);
        assert!(warm_dir.join(state).exists(), "the snapshot was blamed");
        let _ = std::fs::remove_dir_all(&warm_dir);
    }

    /// Only a guest that never came up blames its snapshot: one whose vsock
    /// never accepted, or whose connection failed before the agent answered.
    #[test]
    fn only_a_guest_that_never_answered_blames_its_snapshot() {
        let transport = || {
            anyhow::Error::from(tonic::Status::from_error(Box::new(std::io::Error::other(
                "connection reset",
            ))))
        };
        let refused = || anyhow::Error::from(tonic::Status::internal("mounting /data failed"));
        let stalled = || anyhow::anyhow!("stalled waiting for the agent to answer the handshake");

        assert!(is_snapshot_suspect(
            Reached::Nothing,
            &anyhow::anyhow!("no vsock")
        ));
        assert!(is_snapshot_suspect(Reached::Accepted, &transport()));
        assert!(!is_snapshot_suspect(Reached::Accepted, &refused()));
        assert!(!is_snapshot_suspect(Reached::Accepted, &stalled()));
        assert!(!is_snapshot_suspect(Reached::Answered, &transport()));
        assert!(!is_snapshot_suspect(Reached::Answered, &refused()));
        let crashed = || anyhow::Error::from(guestconn::KernelCrashed("Oops".into()));
        assert!(is_snapshot_suspect(Reached::Accepted, &crashed()));
        assert!(is_snapshot_suspect(Reached::Answered, &crashed()));
    }

    #[test]
    fn a_shape_is_discarded_at_most_once_per_cooldown() {
        let mut discards = HashMap::new();
        let (dir, other) = (Path::new("/w/a"), Path::new("/w/b"));
        let now = std::time::Instant::now();
        assert!(may_discard_warm(&mut discards, dir, now));
        assert!(!may_discard_warm(
            &mut discards,
            dir,
            now + WARM_DISCARD_COOLDOWN / 2
        ));
        assert!(may_discard_warm(&mut discards, other, now));
        assert!(may_discard_warm(
            &mut discards,
            dir,
            now + WARM_DISCARD_COOLDOWN
        ));
    }

    fn suspended_sandbox() -> RunningSandbox {
        sandbox_in(std::path::PathBuf::from("/tmp/burrow-test"))
    }

    fn sandbox_in(workdir: std::path::PathBuf) -> RunningSandbox {
        let lease = Ipam::for_node(AddressPool::default(), 0)
            .unwrap()
            .allocate("sbx_a")
            .unwrap();
        RunningSandbox {
            id: "sbx_a".into(),
            build: "default".into(),
            hypervisor: Hypervisor::Firecracker,
            generation: std::sync::atomic::AtomicU64::new(FIRST_GENERATION),
            base_record: std::sync::Mutex::new(common::Sandbox::default()),
            state: std::sync::atomic::AtomicI32::new(common::SandboxState::Running as i32),
            vm: Mutex::new(None),
            spec: std::sync::Mutex::new(MachineSpec::new(
                "sbx_a",
                &workdir,
                burrow_vmm::Backend::Firecracker(burrow_vmm::FirecrackerConfig {
                    bin: "/nonexistent/firecracker".into(),
                    jail: None,
                    io_engine: Default::default(),
                    is_huge_page_fill_enabled: true,
                    is_pci_enabled: false,
                }),
            )),
            agent_channel: Mutex::new(None),
            agent_features: Mutex::new(None),
            agent_timeout: std::time::Duration::from_millis(1),
            handshake: settled(),
            memory_chain: Mutex::new(Vec::new()),
            last_activity: std::sync::atomic::AtomicI64::new(burrow_common::unix_now()),
            suspended_at: std::sync::atomic::AtomicI64::new(0),
            usage: std::sync::Mutex::new(Usage::default()),
            session: std::sync::Mutex::new(None),
            durable: Default::default(),
            logs: Arc::new(crate::cmdlogs::CommandLogs::new(
                &workdir,
                Default::default(),
            )),
            workdir,
            tap: tap::tap_name(&lease),
            lease,
        }
    }

    /// A suspend syncs the state, then the memory it wrote, then every disk
    /// the guest can write, then the directory, and only then reports. Disks
    /// the guest cannot write are not synced: nothing of the guest's is in them.
    #[tokio::test]
    async fn a_suspend_syncs_state_memory_and_writable_disks_then_the_directory() {
        let workdir = std::env::temp_dir().join(format!(
            "burrow-suspend-sync-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&workdir).unwrap();
        let sandbox = sandbox_in(workdir.clone());
        sandbox.spec.lock().unwrap().devices.drives = vec![
            DriveSpec::root_rw(crate::rootdisk::ROOT_DISK),
            DriveSpec {
                id: "volume0".into(),
                path: volume_image(0),
                is_root: false,
                is_read_only: false,
            },
            DriveSpec {
                id: "volume1".into(),
                path: volume_image(1),
                is_root: false,
                is_read_only: true,
            },
        ];
        let diff = Layout::diff(1);
        for name in [
            "snapshot.vmstate",
            diff.as_str(),
            TEMPLATE_ROOTFS,
            crate::rootdisk::ROOT_DISK,
            &volume_image(0),
            &volume_image(1),
        ] {
            std::fs::write(workdir.join(name), b"x").unwrap();
        }

        sandbox.sync_snapshot(Some(&diff)).await.unwrap();

        use crate::fsync::Synced;
        assert_eq!(
            crate::fsync::record::under(&workdir),
            vec![
                Synced::File(workdir.join("snapshot.vmstate")),
                Synced::File(workdir.join(&diff)),
                Synced::File(workdir.join(crate::rootdisk::ROOT_DISK)),
                Synced::File(workdir.join(volume_image(0))),
                Synced::Dir(workdir.clone()),
            ]
        );
        let _ = std::fs::remove_dir_all(&workdir);
    }

    /// A suspend whose files cannot be synced fails rather than reporting a
    /// state that may not be on the disk.
    #[tokio::test]
    async fn a_suspend_that_cannot_sync_fails() {
        let workdir = std::env::temp_dir().join(format!(
            "burrow-suspend-nosync-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&workdir).unwrap();
        let sandbox = sandbox_in(workdir.clone());
        sandbox.spec.lock().unwrap().devices.drives =
            vec![DriveSpec::scratch_rw(crate::rootdisk::ROOT_DISK)];
        std::fs::write(workdir.join("snapshot.vmstate"), b"x").unwrap();
        // No memory file: the snapshot did not land, so the suspend must not.
        let err = sandbox
            .sync_snapshot(Some("snapshot.mem"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
        assert!(
            !crate::fsync::record::under(&workdir)
                .contains(&crate::fsync::Synced::Dir(workdir.clone()))
        );
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[test]
    fn a_full_suspend_of_a_macos_style_layout_syncs_its_state_disk_and_aux() {
        let layout = Layout {
            state: "save.vzvmsave",
            memory: None,
        };
        assert_eq!(
            suspend_sync_order(
                layout,
                layout.memory,
                vec!["disk.img".into(), "aux.img".into()]
            ),
            ["save.vzvmsave", "disk.img", "aux.img"]
        );
    }

    /// A resume builds a new cgroup and a firewall re-render rebuilds the byte
    /// counters, so both restart at zero while the sandbox has not. A total
    /// that followed the counters would fall.
    #[test]
    fn usage_totals_survive_the_counters_being_replaced() {
        let mut usage = Usage::default();
        usage.advance(
            Some(1_000),
            Some(firewall::Traffic {
                rx_bytes: 100,
                tx_bytes: 200,
            }),
        );
        usage.advance(
            Some(1_500),
            Some(firewall::Traffic {
                rx_bytes: 150,
                tx_bytes: 200,
            }),
        );
        assert_eq!(
            (usage.cpu_usec, usage.rx_bytes, usage.tx_bytes),
            (1_500, 150, 200)
        );

        // Both counters are replaced and start again from a smaller value.
        usage.advance(
            Some(40),
            Some(firewall::Traffic {
                rx_bytes: 10,
                tx_bytes: 5,
            }),
        );
        assert_eq!(
            (usage.cpu_usec, usage.rx_bytes, usage.tx_bytes),
            (1_540, 160, 205)
        );

        // A sample with nothing to read leaves the totals where they were.
        usage.advance(None, None);
        assert_eq!(usage.cpu_usec, 1_540);
    }

    /// What reaches a suspended sandbox's tap reaches no guest, so it moves
    /// the baseline and not the total.
    #[test]
    fn bytes_reaching_a_parked_sandbox_are_not_counted() {
        let traffic = |rx_bytes, tx_bytes| firewall::Traffic { rx_bytes, tx_bytes };
        let mut usage = Usage::default();
        usage.advance(None, Some(traffic(100, 50)));
        usage.rebase(traffic(400, 60));
        usage.advance(None, Some(traffic(450, 70)));
        assert_eq!((usage.rx_bytes, usage.tx_bytes), (150, 60));
    }

    /// The work of restoring a VM used to land in the suspended interval its
    /// `started` event ended. That event now carries the totals from before
    /// the restore, so the running interval it starts has it.
    #[tokio::test]
    async fn a_started_event_is_bounded_by_the_totals_before_the_vm() {
        let manager = manager().await;
        let sandbox = running("sbx_resumed");
        sandbox.base_record.lock().unwrap().id = "sbx_resumed".into();
        sandbox.usage.lock().unwrap().cpu_usec = 1_000;
        let before = sandbox.totals();
        sandbox.usage.lock().unwrap().advance(Some(5_300_000), None);
        manager
            .open_session(&sandbox, STARTED_RESUME, Some(before))
            .await;
        let started = events_of(&manager, "sbx_resumed").await.pop().unwrap();
        assert_eq!(started.kind, EVENT_STARTED as i32);
        assert_eq!(started.cpu_usage_usec, 1_000);
        assert_eq!(sandbox.record().cpu_usage_usec, 5_301_000);
    }

    /// A sandbox reports what it has spent, not what its current VM has: the
    /// figures are read off the record and have to include the VMs it already
    /// ran.
    #[test]
    fn a_record_carries_the_running_totals() {
        let sandbox = suspended_sandbox();
        sandbox.usage.lock().unwrap().advance(
            Some(2_000),
            Some(firewall::Traffic {
                rx_bytes: 42,
                tx_bytes: 7,
            }),
        );
        let record = sandbox.record();
        assert_eq!(record.cpu_usage_usec, 2_000);
        assert_eq!((record.rx_bytes, record.tx_bytes), (42, 7));
    }

    /// Retention is measured from the moment a sandbox was parked, not from
    /// the last time anyone used it: a resume restarts the clock, and a
    /// sandbox that was never suspended has no clock at all.
    #[test]
    fn the_retention_clock_runs_only_while_suspended() {
        let sandbox = suspended_sandbox();
        assert_eq!(sandbox.suspended_secs(), 0);
        assert_eq!(sandbox.suspended_at(), 0);

        sandbox.enter_suspended();
        assert!(sandbox.suspended_at() > 0);
        // Backdated, because a test cannot wait out a real TTL.
        sandbox.suspended_at.store(
            burrow_common::unix_now() - 120,
            std::sync::atomic::Ordering::Relaxed,
        );
        assert!(sandbox.suspended_secs() >= 120);

        sandbox
            .suspended_at
            .store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(sandbox.suspended_secs(), 0);
    }

    /// The semantics that would be easiest to get wrong: a caller tightening
    /// files must not re-open exec on the way past.
    #[test]
    fn an_absent_section_leaves_that_policy_alone() {
        let mut policy = common::Policy {
            exec: Some(common::ExecPolicy {
                is_exec_allowed: false,
            }),
            fs: Some(common::FsPolicy {
                is_upload_allowed: true,
                is_download_allowed: true,
                path_scopes: vec!["/work".into()],
                max_upload_bytes: 0,
            }),
            ..Default::default()
        };

        apply_access_policy(
            &mut policy,
            None,
            Some(common::FsPolicy {
                is_upload_allowed: false,
                is_download_allowed: true,
                path_scopes: vec!["/data".into()],
                max_upload_bytes: 64,
            }),
        );

        assert!(
            !policy.exec.as_ref().unwrap().is_exec_allowed,
            "an untouched exec policy was re-opened"
        );
        let fs = policy.fs.as_ref().unwrap();
        assert!(!fs.is_upload_allowed);
        assert_eq!(fs.path_scopes, vec!["/data".to_string()]);
        assert_eq!(fs.max_upload_bytes, 64);
    }

    /// And the other way: exec moves without disturbing the fs scopes.
    #[test]
    fn a_present_section_replaces_that_policy_wholesale() {
        let mut policy = common::Policy {
            exec: Some(common::ExecPolicy {
                is_exec_allowed: false,
            }),
            fs: Some(common::FsPolicy {
                is_upload_allowed: false,
                is_download_allowed: false,
                path_scopes: vec!["/work".into()],
                max_upload_bytes: 8,
            }),
            ..Default::default()
        };

        apply_access_policy(
            &mut policy,
            Some(common::ExecPolicy {
                is_exec_allowed: true,
            }),
            None,
        );

        assert!(policy.exec.as_ref().unwrap().is_exec_allowed);
        let fs = policy.fs.as_ref().unwrap();
        assert!(!fs.is_upload_allowed, "the fs policy was not left alone");
        assert_eq!(fs.path_scopes, vec!["/work".to_string()]);
        assert_eq!(fs.max_upload_bytes, 8);
    }

    /// A sandbox created without either section can still be tightened, and
    /// gains only the section that was named.
    #[test]
    fn an_unrestricted_sandbox_gains_only_the_named_section() {
        let mut policy = common::Policy::default();
        apply_access_policy(
            &mut policy,
            Some(common::ExecPolicy {
                is_exec_allowed: false,
            }),
            None,
        );
        assert!(!policy.exec.as_ref().unwrap().is_exec_allowed);
        assert!(
            policy.fs.is_none(),
            "an unnamed section must stay absent rather than become permissive"
        );
    }

    /// A pinned shape given a larger disk is built again over a snapshot at
    /// the template's default disk, and one already at its disk is kept.
    #[tokio::test]
    async fn build_warm_rebuilds_only_when_existing_snapshot_disk_differs() {
        let manager = manager().await;
        let template = "app";
        let template_dir = manager.config.builds_dir().join(template);
        tokio::fs::create_dir_all(&template_dir).await.unwrap();
        // A 1 MiB image, so a disk left to default is 1025 MiB.
        tokio::fs::write(template_dir.join(TEMPLATE_ROOTFS), vec![0u8; 1 << 20])
            .await
            .unwrap();

        let existing = crate::warm::Shape {
            vcpus: 3,
            mem_mib: 3072,
            disk_mib: 1025,
            max_mem_mib: 0,
            max_vcpus: 0,
        }
        .resolved();
        let dir = crate::warm::warm_dir(&manager.config.builds_dir(), template)
            .join(existing.dir_name(Hypervisor::Firecracker));
        crate::warm::shape_tests::write_snapshot(
            &dir,
            "11",
            &format!(
                "{} {} {} {} {}",
                existing.vcpus,
                existing.mem_mib,
                existing.disk_mib,
                existing.max_mem_mib,
                existing.max_vcpus
            ),
        );

        // The default disk resolves to the snapshot's 1025 MiB.
        let default_shape = crate::warm::Shape {
            disk_mib: 0,
            ..existing
        };
        assert!(
            manager
                .build_warm(template, default_shape)
                .await
                .unwrap()
                .is_none()
        );

        // 30720 MiB is not the snapshot's disk, so the build goes past the
        // check and fails later, on what this test manager lacks.
        let larger = crate::warm::Shape {
            disk_mib: 30720,
            ..existing
        };
        let err = manager.build_warm(template, larger).await.unwrap_err();
        assert_ne!(err.code(), tonic::Code::InvalidArgument, "{err}");
        assert_ne!(err.code(), tonic::Code::NotFound, "{err}");
    }

    /// A snapshot built again at a new disk size is counted once against the
    /// caps, so it evicts no other snapshot.
    #[tokio::test]
    async fn replacing_a_warm_snapshot_does_not_double_count_against_caps() {
        let mut manager = manager().await;
        let pinned = crate::warm::Shape {
            vcpus: 3,
            mem_mib: 3072,
            disk_mib: 30720,
            max_mem_mib: 0,
            max_vcpus: 0,
        }
        .resolved();
        let unpinned = crate::warm::Shape {
            vcpus: 2,
            mem_mib: 2048,
            disk_mib: 1025,
            max_mem_mib: 0,
            max_vcpus: 0,
        }
        .resolved();
        manager.config.warm = crate::warm::WarmPolicy {
            per_template: 2,
            per_node: 2,
            pinned: vec![pinned],
            ..Default::default()
        };

        let warm_root = crate::warm::warm_dir(&manager.config.builds_dir(), "app");
        let pinned_dir = warm_root.join(pinned.dir_name(Hypervisor::Firecracker));
        let unpinned_dir = warm_root.join(unpinned.dir_name(Hypervisor::Firecracker));
        crate::warm::shape_tests::write_snapshot(
            &pinned_dir,
            "11",
            &format!(
                "{} {} {} {} {}",
                pinned.vcpus, pinned.mem_mib, 1025, pinned.max_mem_mib, pinned.max_vcpus
            ),
        );
        crate::warm::shape_tests::write_snapshot(
            &unpinned_dir,
            "11",
            &format!(
                "{} {} {} {} {}",
                unpinned.vcpus,
                unpinned.mem_mib,
                unpinned.disk_mib,
                unpinned.max_mem_mib,
                unpinned.max_vcpus
            ),
        );

        assert!(
            manager
                .enforce_warm_limits(Some(("app", Hypervisor::Firecracker, pinned, 1)))
                .await
        );
        assert!(
            tokio::fs::try_exists(&unpinned_dir).await.unwrap(),
            "replacing the pinned snapshot evicted the unpinned one"
        );
    }
}
