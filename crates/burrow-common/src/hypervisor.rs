//! The hypervisors and guest operating systems burrow names, as every
//! component spells them: records, templates, placement and the API all
//! carry these names, so one definition serves them all. Which of them a
//! node can actually run is the node's to say.

/// A hypervisor burrow can run a guest under.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Hypervisor {
    /// What a Linux sandbox gets when nothing says otherwise.
    #[default]
    Firecracker,
    CloudHypervisor,
    /// Apple's Virtualization.framework, for macOS guests on a Mac node.
    Vz,
    /// QEMU, driven over QMP: the broadest guest support, at the cost of
    /// a larger VMM.
    Qemu,
}

impl Hypervisor {
    pub const ALL: [Hypervisor; 4] = [
        Hypervisor::Firecracker,
        Hypervisor::CloudHypervisor,
        Hypervisor::Vz,
        Hypervisor::Qemu,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::CloudHypervisor => "cloud-hypervisor",
            Self::Vz => "vz",
            Self::Qemu => "qemu",
        }
    }

    /// The name a record carries. Every record names one.
    pub fn from_record(name: &str) -> Option<Self> {
        name.parse().ok()
    }
}

/// The most macOS guests a Mac runs at once under vz: Apple's licence allows
/// two macOS virtual machines per Mac.
pub const VZ_MAX_SANDBOXES: u32 = 2;

/// Whether a VMM reporting version `running` restores a snapshot that one
/// reporting `written` took. Burrow builds each VMM from an upstream release
/// with its own patch series, `<release>-burrow.<patches>+<digest>`, and
/// only the build that wrote a snapshot is known to read it back.
pub fn restores_under(written: &str, running: &str) -> bool {
    written == running
}

/// Host page tables over guest memory, per GiB of guest: KVM's stage-2
/// tables and the VMM's own mapping of it, 8 bytes per 4 KiB page each.
/// Measured 4 MiB per GiB under Firecracker, which tracks dirty pages and so
/// maps 4 KiB pages, and 2.3 under Cloud Hypervisor.
const PAGE_TABLE_MIB_PER_GIB: u32 = 4;

impl Hypervisor {
    /// Host memory this hypervisor's VMM holds beyond its guest and the page
    /// tables over it: the VMM's own heap and device buffers, slab and kernel
    /// stacks. A node can set its own (`--vmm-memory-overhead-mib`).
    ///
    /// Measured on the arm64 dev harness (2026-11-12) as what a 512 MiB
    /// guest's cgroup holds beyond guest RAM once the guest has touched all
    /// of it. Cloud Hypervisor v54.0 holds about 49 MiB: 6 MiB of its own,
    /// 9 MiB of kernel memory and 33 MiB of page cache for its binary and the
    /// guest kernel. A warm restore touches all guest memory at once, so a
    /// tighter ceiling is hit before the guest runs. Its default is that with
    /// room for more vCPUs and queues. Firecracker v1.16.2 holds less of its
    /// own, but its disks go through host page cache.
    pub fn default_vmm_overhead_mib(self) -> u32 {
        match self {
            Self::Firecracker => 64,
            Self::CloudHypervisor => 64,
            Self::Qemu => 96,
            Self::Vz => 0,
        }
    }

    /// The host memory a guest of `guest_mib` may hold under this hypervisor
    /// with a VMM needing `overhead_mib` beyond it: its cgroup's
    /// `memory.high`, and what placement charges a node for it. Page cache
    /// the VMM fills past it, from its snapshot writes or its guest's disk
    /// I/O, is reclaimed as it is written back, under a `memory.max` that
    /// only a runaway VMM reaches.
    pub fn memory_ceiling_mib(self, guest_mib: u32, overhead_mib: u32) -> u32 {
        match self {
            Self::Firecracker | Self::CloudHypervisor | Self::Qemu => {
                guest_mib + overhead_mib + guest_mib.div_ceil(1024) * PAGE_TABLE_MIB_PER_GIB
            }
            // No cgroup on a Mac node, and the framework's own footprint is
            // the host's to absorb.
            Self::Vz => guest_mib,
        }
    }
}

impl std::fmt::Display for Hypervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Hypervisor {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|h| h.as_str() == name)
            .ok_or_else(|| {
                let names: Vec<_> = Self::ALL.iter().map(|h| h.as_str()).collect();
                format!(
                    "unknown hypervisor {name:?}: expected one of {}",
                    names.join(", ")
                )
            })
    }
}

/// The operating system a guest runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum GuestOs {
    #[default]
    Linux,
    Windows,
    MacOs,
}

impl GuestOs {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::MacOs => "macos",
        }
    }

    /// Empty is Linux, which is how an imported Linux template records it.
    pub fn from_record(name: &str) -> Option<Self> {
        match name {
            "" | "linux" => Some(Self::Linux),
            "windows" => Some(Self::Windows),
            "macos" => Some(Self::MacOs),
            _ => None,
        }
    }

    /// The smallest machine, as vCPUs and MiB of memory, a guest of this OS
    /// boots on. Windows 11's Setup and OOBE refuse less.
    pub fn min_machine(self) -> (u32, u32) {
        match self {
            Self::Windows => (2, 4096),
            Self::Linux | Self::MacOs => (1, 0),
        }
    }

    /// How long a sandbox of this OS gets for its agent to answer after its
    /// VMM starts. Windows Server 2022 under Cloud Hypervisor answered 11 s
    /// in at 4 vCPUs and 25-30 s at 2 vCPUs with its image in the page cache,
    /// and later than 30 s without it, so it gets four times the worst seen.
    /// macOS 27 under Virtualization.framework answered 8-17 s in on an idle
    /// Mac and up to 117 s on one swapping heavily, so it gets twice that.
    pub fn agent_timeout(self) -> std::time::Duration {
        match self {
            Self::Windows => std::time::Duration::from_secs(120),
            Self::MacOs => std::time::Duration::from_secs(240),
            Self::Linux => std::time::Duration::from_secs(30),
        }
    }

    /// [`Self::agent_timeout`], raised to `at_least` where that is longer: what
    /// an operator's override can do to it.
    pub fn agent_timeout_at_least(self, at_least: std::time::Duration) -> std::time::Duration {
        at_least.max(self.agent_timeout())
    }

    /// How the node treats a guest of this OS.
    pub fn profile(self) -> GuestProfile {
        match self {
            Self::Linux => GuestProfile {
                flush_command: &["sync"],
                warm_command: &["sh", "-c", "true"],
                boots_firmware: false,
                is_root_freezable: true,
                memory_hotplug: Some(MemoryHotplug::VirtioMem),
                vcpu_resize: Some(VcpuResize::Online),
                can_shrink_running: true,
                can_shrink_disk: true,
                can_reshape_restored: true,
                restarts_for_name: false,
                settles_after_boot: false,
                is_network_clearable: true,
                is_disk_only_snapshot: false,
            },
            Self::Windows => GuestProfile {
                flush_command: &[
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-Volume | Where-Object FileSystem -eq NTFS | Write-VolumeCache -ErrorAction SilentlyContinue",
                ],
                warm_command: &["cmd.exe", "/c", "rem"],
                boots_firmware: true,
                is_root_freezable: false,
                memory_hotplug: Some(MemoryHotplug::Acpi),
                vcpu_resize: Some(VcpuResize::Acpi),
                can_shrink_running: false,
                can_shrink_disk: false,
                can_reshape_restored: true,
                restarts_for_name: true,
                settles_after_boot: true,
                is_network_clearable: false,
                is_disk_only_snapshot: false,
            },
            Self::MacOs => GuestProfile {
                flush_command: &["sync"],
                warm_command: &["sh", "-c", "true"],
                boots_firmware: false,
                is_root_freezable: false,
                memory_hotplug: None,
                vcpu_resize: None,
                can_shrink_running: true,
                can_shrink_disk: true,
                can_reshape_restored: false,
                restarts_for_name: false,
                settles_after_boot: false,
                is_network_clearable: false,
                is_disk_only_snapshot: true,
            },
        }
    }

    /// The hypervisor a template of this OS gets when its build names none.
    pub fn default_hypervisor(self) -> Hypervisor {
        match self {
            Self::Linux => Hypervisor::Firecracker,
            Self::Windows => Hypervisor::CloudHypervisor,
            Self::MacOs => Hypervisor::Vz,
        }
    }
}

/// How the node treats a guest of one OS, beyond what its hypervisor can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestProfile {
    /// What has the guest write what it holds in memory back to its disks.
    pub flush_command: &'static [&'static str],
    /// What a warm build runs once, so a clone's first exec does not fault
    /// in the agent's spawn path one page at a time.
    pub warm_command: &'static [&'static str],
    /// Boots UEFI firmware rather than the template's kernel, so no kernel
    /// command line carries its address: the handshake always does.
    pub boots_firmware: bool,
    /// The root filesystem can be frozen through the agent.
    pub is_root_freezable: bool,
    /// How memory reaches the running guest, if it can.
    pub memory_hotplug: Option<MemoryHotplug>,
    /// How the running guest's vCPUs change, if they can.
    pub vcpu_resize: Option<VcpuResize>,
    /// vCPUs and memory can be taken from the running guest.
    pub can_shrink_running: bool,
    /// The disk can be shrunk while the guest is shut down.
    pub can_shrink_disk: bool,
    /// A fork or restore can take a shape other than its source's.
    pub can_reshape_restored: bool,
    /// The guest restarts to take its name, which boots it again inside the
    /// first handshake.
    pub restarts_for_name: bool,
    /// The guest is busy for minutes after a boot, which a warm snapshot
    /// waits out.
    pub settles_after_boot: bool,
    /// The agent can drop the guest's address before a warm snapshot.
    pub is_network_clearable: bool,
    /// A snapshot holds the disk alone: the guest's memory stays with the
    /// machine.
    pub is_disk_only_snapshot: bool,
}

/// How memory is plugged into a running guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryHotplug {
    /// Into a virtio-mem region, and out of it again.
    VirtioMem,
    /// As ACPI DIMMs, which the guest never gives back.
    Acpi,
}

/// How a running guest's vCPUs change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuResize {
    /// The guest boots with every vCPU up to its ceiling and those above its
    /// count offline, and its agent brings them online and offline.
    Online,
    /// The VMM hotplugs them through ACPI, and the guest never gives one
    /// back.
    Acpi,
}

impl std::fmt::Display for GuestOs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_build_that_wrote_a_snapshot_restores_it() {
        let built = "v54.1.0-burrow.6+0123abcd";
        assert!(restores_under(built, built));
        assert!(!restores_under(built, "v54.1.0-burrow.6+4567cdef"));
        assert!(!restores_under(built, "v54.1.0-burrow.7+0123abcd"));
        assert!(!restores_under("v54.1.0", built));
    }

    #[test]
    fn an_override_only_raises_a_guests_agent_timeout() {
        use std::time::Duration;
        let linux = GuestOs::Linux;
        assert_eq!(
            linux.agent_timeout_at_least(Duration::ZERO),
            Duration::from_secs(30)
        );
        assert_eq!(
            linux.agent_timeout_at_least(Duration::from_secs(5)),
            Duration::from_secs(30)
        );
        assert_eq!(
            linux.agent_timeout_at_least(Duration::from_secs(90)),
            Duration::from_secs(90)
        );
        assert_eq!(
            GuestOs::Windows.agent_timeout_at_least(Duration::from_secs(90)),
            Duration::from_secs(120)
        );
    }

    #[test]
    fn a_ceiling_is_the_guest_its_vmm_and_the_page_tables_over_it() {
        let fc = Hypervisor::Firecracker;
        assert_eq!(fc.memory_ceiling_mib(512, 40), 512 + 40 + 4);
        assert_eq!(fc.memory_ceiling_mib(8192, 40), 8192 + 40 + 32);
        assert_eq!(fc.memory_ceiling_mib(1025, 40), 1025 + 40 + 8);
        assert_eq!(Hypervisor::Vz.memory_ceiling_mib(8192, 40), 8192);
    }
}
