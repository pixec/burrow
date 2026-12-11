//! The machine QEMU is started as, and its command line.
//!
//! [`Machine`] is what a VM is: its shape, its devices in the order and at the
//! addresses the guest finds them, and the CPU it is shown. It is written
//! into every snapshot, and a restore starts QEMU from it again, with the
//! devices hotplugged since added on the command line where they were
//! plugged, so the machine that loads the migration stream is the one that
//! wrote it. [`Launch`] is what belongs to the sandbox instead: its tap and
//! vhost descriptors, its vsock CID, its TPM and its limits.
//!
//! On x86_64 the machine is `q35` with nothing QEMU adds unasked
//! (`-nodefaults`, no USB, SATA, SMBus, HPET or vmport) and every device on a
//! fixed slot of the root bus. `microvm` boots a few milliseconds sooner, but
//! it has no PCI hotplug, no virtio-mem and no vCPU hotplug, which
//! volumes, memory and vCPU resizes need. The drives hotplugged later go onto
//! root ports made for them at boot, which ACPI hotplug serves. On aarch64
//! it is `virt` with the same devices.
//!
//! Every path is relative to the VM's working directory, which is QEMU's own
//! cwd, except the firmware and keymaps in [`super::QemuConfig::data_dir`],
//! which a jail binds in at the same path.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::{GuestOs, Hypervisor, MachineSpec, Register};

/// The monitor socket, in the working directory.
pub(crate) const QMP_SOCK: &str = "qmp.sock";
/// The VNC server's socket, which the display reads.
pub(crate) const VNC_SOCK: &str = "vnc.sock";
/// A firmware-booted guest's UEFI variables, its own copy.
pub(crate) const EFI_VARS: &str = "efivars.fd";
/// The drives a running guest can be given: one per root port, as many as a
/// sandbox mounts volumes.
pub(crate) const HOTPLUG_PORTS: u32 = 8;
const MIB: u64 = 1024 * 1024;

/// The first slot a boot drive takes; the rest follow in order.
const DRIVE_SLOT: u32 = 0x10;
/// The slot whose functions are the hotplug root ports.
const PORT_SLOT: u32 = 0x18;
const NET_SLOT: u32 = 0x2;
const VSOCK_SLOT: u32 = 0x3;
const MEMORY_SLOT: u32 = 0x4;
const GPU_SLOT: u32 = 0x5;
const KEYBOARD_SLOT: u32 = 0x6;
const TABLET_SLOT: u32 = 0x7;
const CONSOLE_SLOT: u32 = 0x8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub fn host() -> Result<Self> {
        match std::env::consts::ARCH {
            "x86_64" => Ok(Self::X86_64),
            "aarch64" => Ok(Self::Aarch64),
            _ => Err(unsupported("run on this architecture")),
        }
    }

    pub fn machine_type(self) -> &'static str {
        match self {
            Self::X86_64 => "q35",
            Self::Aarch64 => "virt",
        }
    }
}

/// How QEMU runs the guest's code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Accel {
    /// KVM, as every other backend runs.
    #[default]
    Kvm,
    /// QEMU's own translator, on a host without KVM: tens of times slower,
    /// with no nested virtualization.
    Tcg,
}

impl Accel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Tcg => "tcg",
        }
    }
}

impl std::str::FromStr for Accel {
    type Err = String;

    fn from_str(name: &str) -> std::result::Result<Self, String> {
        match name {
            "kvm" => Ok(Self::Kvm),
            "tcg" => Ok(Self::Tcg),
            _ => Err(format!("unknown accelerator {name:?}: expected kvm or tcg")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Boot {
    Kernel { kernel: String, cmdline: String },
    Firmware { code: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Drive {
    pub id: String,
    pub path: String,
    pub is_read_only: bool,
    /// Opened `O_DIRECT`, past the host's page cache.
    pub is_direct: bool,
    /// The root port a hotplugged drive went onto; `None` at boot.
    pub port: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Nic {
    pub mac: Option<String>,
    pub queue_pairs: u32,
}

/// A vCPU that is a device of its own, as `-device` or `device_add` was
/// given it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HotCpu {
    pub id: String,
    pub driver: String,
    pub props: serde_json::Map<String, Value>,
}

impl HotCpu {
    /// vCPU `index`, on core `index` of the one socket `-smp` lays out.
    pub fn new(index: u32, accel: Accel) -> Self {
        let model = match accel {
            Accel::Kvm => "host",
            Accel::Tcg => "max",
        };
        let props = json!({ "socket-id": 0, "core-id": index, "thread-id": 0 });
        Self {
            id: format!("cpu{index}"),
            driver: format!("{model}-x86_64-cpu"),
            props: props.as_object().cloned().unwrap_or_default(),
        }
    }

    /// The device's `device_add` arguments.
    pub fn device(&self) -> Value {
        let mut device = self.props.clone();
        device.insert("driver".into(), json!(self.driver));
        device.insert("id".into(), json!(self.id));
        Value::Object(device)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Machine {
    pub arch: Arch,
    pub accel: Accel,
    pub is_windows: bool,
    pub boot: Boot,
    /// The vCPUs `-smp` makes, which cannot be taken away.
    pub vcpus: u32,
    pub max_vcpus: u32,
    pub hot_cpus: Vec<HotCpu>,
    pub memory_mib: u32,
    pub hotplug_mib: u32,
    /// `-cpu` properties after the model: features turned off and the
    /// address width.
    pub cpu: Vec<String>,
    pub is_nested: bool,
    pub drives: Vec<Drive>,
    pub net: Option<Nic>,
    pub has_vsock: bool,
    pub display: Option<(u32, u32)>,
    pub has_tpm: bool,
}

/// What a start of a [`Machine`] takes from the sandbox it runs for.
pub(crate) struct Launch<'a> {
    pub data_dir: &'a Path,
    /// The tap's descriptors, one per queue pair, and as many vhost-net
    /// descriptors beside them; no vhost ones runs the NIC in QEMU.
    pub tap_fds: &'a [i32],
    pub vhost_fds: &'a [i32],
    /// The guest's CID and its vhost-vsock descriptor.
    pub vsock: Option<(u32, i32)>,
    pub tpm_socket: Option<PathBuf>,
    pub console: crate::ConsoleSpec,
    pub disk_io: burrow_common::diskio::DiskIo,
    /// How much of the virtio-mem region is plugged.
    pub plugged_mib: u32,
    /// Waits for a migration stream instead of booting.
    pub is_incoming: bool,
}

impl Machine {
    pub fn of(spec: &MachineSpec, accel: Accel, firmware: &Path) -> Result<Self> {
        let arch = Arch::host()?;
        let is_windows = match spec.guest_os {
            GuestOs::Linux => false,
            GuestOs::Windows => true,
            GuestOs::MacOs => return Err(unsupported("boot macos")),
        };
        if is_windows && arch != Arch::X86_64 {
            return Err(unsupported("boot windows on this architecture"));
        }
        let boot = match (&spec.boot, is_windows) {
            (crate::Boot::Kernel { kernel, cmdline }, false) => Boot::Kernel {
                kernel: kernel.clone(),
                // q35's MMCONFIG spans 256 buses, which the kernel probes one
                // by one for host bridges it already found through ACPI,
                // through port I/O: a quarter of a second of exits. The root
                // ports' buses are still found behind them.
                cmdline: match arch {
                    Arch::X86_64 => format!("{cmdline} pci=lastbus=0"),
                    Arch::Aarch64 => format!("{cmdline} console=hvc0"),
                },
            },
            (
                crate::Boot::Firmware {
                    firmware: Some(code),
                },
                _,
            ) => Boot::Firmware { code: code.clone() },
            (crate::Boot::Firmware { firmware: None } | crate::Boot::Kernel { .. }, _) => {
                Boot::Firmware {
                    code: firmware.to_path_buf(),
                }
            }
            #[cfg(target_os = "macos")]
            (crate::Boot::MacOs(_), _) => return Err(unsupported("boot macos")),
        };
        if is_windows {
            let (min_vcpus, min_mem_mib) = GuestOs::Windows.min_machine();
            if spec.cpu.vcpus < min_vcpus || spec.memory.mib < min_mem_mib {
                return Err(unsupported(
                    "boot windows with fewer than 2 vcpus or 4096 MiB",
                ));
            }
        }
        if spec.is_nested_virt_enabled && (arch != Arch::X86_64 || accel == Accel::Tcg) {
            return Err(unsupported("give a guest nested virtualization here"));
        }
        if !spec.cpu.template.is_empty() && arch != Arch::X86_64 {
            return Err(unsupported("change a guest's CPU on this architecture"));
        }
        let queue_pairs = match is_windows {
            true => 1,
            false => spec.cpu.vcpus,
        };
        // On x86_64 every vCPU but the first is a device, so that any of
        // them can be taken away again.
        let (vcpus, hot_cpus) = match arch {
            Arch::X86_64 => (
                1,
                (1..spec.cpu.vcpus)
                    .map(|index| HotCpu::new(index, accel))
                    .collect(),
            ),
            Arch::Aarch64 => (spec.cpu.vcpus, Vec::new()),
        };
        Ok(Self {
            arch,
            accel,
            is_windows,
            boot,
            vcpus,
            max_vcpus: spec.cpu.max_vcpus.max(spec.cpu.vcpus),
            hot_cpus,
            memory_mib: spec.memory.mib,
            hotplug_mib: spec.memory.hotplug_mib,
            cpu: cpu_properties(&spec.cpu.template, spec.is_nested_virt_enabled, arch)?,
            is_nested: spec.is_nested_virt_enabled,
            drives: spec
                .devices
                .drives
                .iter()
                .map(|drive| Drive {
                    id: drive.id.clone(),
                    path: drive.path.clone(),
                    is_read_only: drive.is_read_only,
                    is_direct: !is_windows,
                    port: None,
                })
                .collect(),
            net: spec.devices.net.as_ref().map(|net| Nic {
                mac: net.guest_mac.clone(),
                queue_pairs,
            }),
            has_vsock: spec.devices.is_vsock_enabled,
            display: spec
                .devices
                .display
                .map(|display| (display.width, display.height)),
            has_tpm: spec.devices.tpm.is_some(),
        })
    }

    /// The vCPUs the guest has now, cold and hot.
    pub fn current_vcpus(&self) -> u32 {
        self.vcpus + self.hot_cpus.len() as u32
    }

    /// The first root port no drive is on.
    pub fn free_port(&self) -> Option<String> {
        (0..HOTPLUG_PORTS)
            .map(port_id)
            .find(|port| !self.drives.iter().any(|d| d.port.as_ref() == Some(port)))
    }

    /// The host files outside the working directory QEMU opens, which a
    /// jail binds in read-only at the same path.
    pub fn host_files(&self, data_dir: &Path) -> Vec<PathBuf> {
        let mut files = vec![data_dir.to_path_buf()];
        if let Boot::Firmware { code } = &self.boot
            && !code.starts_with(data_dir)
        {
            files.push(code.clone());
        }
        files
    }

    /// Refuses a restore of this machine as a spec of another shape.
    pub fn check_restore(&self, spec: &MachineSpec) -> Result<()> {
        if (self.current_vcpus(), self.memory_mib, self.hotplug_mib)
            != (spec.cpu.vcpus, spec.memory.mib, spec.memory.hotplug_mib)
        {
            return Err(Error::Snapshot(format!(
                "the snapshot is of {} vcpu / {} MiB with {} MiB to plug and this VM is {} vcpu \
                 / {} MiB with {} MiB to plug",
                self.current_vcpus(),
                self.memory_mib,
                self.hotplug_mib,
                spec.cpu.vcpus,
                spec.memory.mib,
                spec.memory.hotplug_mib
            )));
        }
        for (what, has, wants) in [
            ("a TPM", self.has_tpm, spec.devices.tpm.is_some()),
            (
                "a display",
                self.display.is_some(),
                spec.devices.display.is_some(),
            ),
            ("a NIC", self.net.is_some(), spec.devices.net.is_some()),
            (
                "nested virtualization",
                self.is_nested,
                spec.is_nested_virt_enabled,
            ),
        ] {
            if has != wants {
                return Err(Error::Snapshot(format!(
                    "the snapshot's guest {} {what} and this VM {}",
                    if has { "has" } else { "does not have" },
                    if has { "does not" } else { "asks for it" }
                )));
            }
        }
        Ok(())
    }

    /// QEMU's arguments for this machine started for `launch`.
    pub fn args(&self, launch: &Launch<'_>) -> Vec<String> {
        let mut args = Args(Vec::new());
        let mut machine = vec![
            self.arch.machine_type().to_string(),
            format!("accel={}", self.accel.as_str()),
            "dump-guest-core=off".into(),
            "memory-backend=ram".into(),
        ];
        match self.arch {
            Arch::X86_64 => machine.extend(
                ["usb=off", "vmport=off", "smbus=off", "sata=off", "hpet=off"].map(String::from),
            ),
            Arch::Aarch64 => machine.push(match self.accel {
                Accel::Kvm => "gic-version=host".into(),
                Accel::Tcg => "gic-version=max".into(),
            }),
        }
        if let Boot::Firmware { .. } = self.boot {
            machine.extend(["pflash0=fw-code", "pflash1=fw-vars"].map(String::from));
        }
        args.pair("-machine", machine.join(","));
        args.pair(
            "-object",
            json!({
                "qom-type": "memory-backend-ram",
                "id": "ram",
                "size": u64::from(self.memory_mib) * MIB,
            }),
        );
        args.pair(
            "-m",
            match self.hotplug_mib {
                0 => format!("{}M", self.memory_mib),
                hotplug => format!("{}M,maxmem={}M", self.memory_mib, self.memory_mib + hotplug),
            },
        );
        args.pair(
            "-smp",
            format!(
                "{},maxcpus={max},sockets=1,cores={max},threads=1",
                self.vcpus,
                max = self.max_vcpus
            ),
        );
        let model = match self.accel {
            Accel::Kvm => "host",
            Accel::Tcg => "max",
        };
        args.pair(
            "-cpu",
            std::iter::once(model.to_string())
                .chain(self.cpu.iter().cloned())
                .chain(self.is_windows.then(|| HYPERV.join(",")))
                .collect::<Vec<_>>()
                .join(","),
        );
        args.pair("-L", launch.data_dir.display().to_string());
        match &self.boot {
            Boot::Kernel { kernel, cmdline } => {
                if self.arch == Arch::X86_64 {
                    args.pair(
                        "-bios",
                        launch.data_dir.join(X86_BIOS).display().to_string(),
                    );
                }
                args.pair("-kernel", kernel.clone());
                args.pair("-append", cmdline.clone());
                args.flag("-no-reboot");
            }
            Boot::Firmware { code } => {
                args.pair(
                    "-blockdev",
                    json!({
                        "driver": "file",
                        "node-name": "fw-code",
                        "filename": code,
                        "read-only": true,
                    }),
                );
                args.pair(
                    "-blockdev",
                    json!({ "driver": "file", "node-name": "fw-vars", "filename": EFI_VARS }),
                );
            }
        }
        args.pair(
            "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        );
        args.pair("-qmp", format!("unix:{QMP_SOCK},server=on,wait=off"));
        args.pair("-display", "none");
        args.pair(
            "-chardev",
            match launch.console {
                crate::ConsoleSpec::Captured => {
                    format!("file,id=console,path={}", super::CONSOLE_PIPE)
                }
                crate::ConsoleSpec::Interactive => format!(
                    "socket,id=console,path={},server=on,wait=off",
                    super::CONSOLE_SOCK
                ),
            },
        );
        match self.arch {
            Arch::X86_64 => args.pair("-serial", "chardev:console"),
            Arch::Aarch64 => {
                args.pair(
                    "-device",
                    device("virtio-serial-pci", "console-bus", CONSOLE_SLOT),
                );
                args.pair(
                    "-device",
                    json!({ "driver": "virtconsole", "chardev": "console" }),
                );
            }
        }
        // Root ports announce a drive through ACPI, which only a full-ACPI
        // guest takes.
        if self.is_windows {
            for index in 0..HOTPLUG_PORTS {
                let mut port = device("pcie-root-port", &port_id(index), PORT_SLOT);
                port["addr"] = json!(format!("{PORT_SLOT:#x}.{index}"));
                port["chassis"] = json!(index + 1);
                if index == 0 {
                    port["multifunction"] = json!(true);
                }
                args.pair("-device", port);
            }
        }
        for (index, drive) in self.drives.iter().enumerate() {
            args.pair("-object", throttle_group(&drive.id, &launch.disk_io));
            args.pair("-blockdev", drive_blockdev(drive));
            let mut disk = drive_device(drive, self.drive_queues());
            match &drive.port {
                Some(port) => disk["bus"] = json!(port),
                None => {
                    disk["bus"] = json!("pcie.0");
                    disk["addr"] = json!(format!("{:#x}", DRIVE_SLOT + index as u32));
                }
            }
            args.pair("-device", disk);
        }
        if let Some(nic) = &self.net {
            let join = |fds: &[i32]| fds.iter().map(i32::to_string).collect::<Vec<_>>().join(":");
            let mut netdev = json!({ "type": "tap", "id": "net0", "fds": join(launch.tap_fds) });
            if !launch.vhost_fds.is_empty() {
                netdev["vhost"] = json!(true);
                netdev["vhostfds"] = json!(join(launch.vhost_fds));
            }
            args.pair("-netdev", netdev);
            let mut dev = device("virtio-net-pci", "nic", NET_SLOT);
            dev["netdev"] = json!("net0");
            dev["romfile"] = json!("");
            if let Some(mac) = &nic.mac {
                dev["mac"] = json!(mac);
            }
            if nic.queue_pairs > 1 {
                dev["mq"] = json!(true);
                dev["vectors"] = json!(2 * nic.queue_pairs + 2);
            }
            args.pair("-device", dev);
        }
        if let (true, Some((cid, fd))) = (self.has_vsock, launch.vsock) {
            let mut dev = device("vhost-vsock-pci", "vsock", VSOCK_SLOT);
            dev["guest-cid"] = json!(cid);
            dev["vhostfd"] = json!(fd.to_string());
            args.pair("-device", dev);
        }
        if self.hotplug_mib > 0 {
            args.pair(
                "-object",
                json!({
                    "qom-type": "memory-backend-ram",
                    "id": "hotplug",
                    "size": u64::from(self.hotplug_mib) * MIB,
                }),
            );
            let mut dev = device("virtio-mem-pci", "vmem", MEMORY_SLOT);
            dev["memdev"] = json!("hotplug");
            dev["block-size"] = json!(u64::from(crate::MEMORY_BLOCK_MIB) * MIB);
            dev["requested-size"] = json!(u64::from(launch.plugged_mib) * MIB);
            args.pair("-device", dev);
        }
        if let Some((width, height)) = self.display {
            let mut gpu = device("virtio-gpu-pci", "gpu", GPU_SLOT);
            gpu["xres"] = json!(width);
            gpu["yres"] = json!(height);
            args.pair("-device", gpu);
            args.pair(
                "-device",
                device("virtio-keyboard-pci", "keyboard", KEYBOARD_SLOT),
            );
            args.pair(
                "-device",
                device("virtio-tablet-pci", "tablet", TABLET_SLOT),
            );
            args.pair("-vnc", format!("unix:{VNC_SOCK}"));
        }
        if let (true, Some(socket)) = (self.has_tpm, &launch.tpm_socket) {
            args.pair(
                "-chardev",
                format!("socket,id=tpm-socket,path={}", socket.display()),
            );
            args.pair("-tpmdev", "emulator,id=tpm,chardev=tpm-socket");
            args.pair("-device", json!({ "driver": "tpm-crb", "tpmdev": "tpm" }));
        }
        for cpu in &self.hot_cpus {
            args.pair("-device", cpu.device());
        }
        if launch.is_incoming {
            args.flag("-S");
            args.pair("-incoming", "defer");
        }
        args.flag("-nodefaults");
        args.flag("-no-user-config");
        args.0
    }

    /// A Linux guest's disks have a queue per vCPU, each served by a QEMU
    /// thread of its own.
    pub fn drive_queues(&self) -> u32 {
        match self.is_windows {
            true => 1,
            false => self.vcpus,
        }
    }
}

/// x86_64 firmware for a guest that boots its own kernel: qboot, which only
/// loads it, where SeaBIOS would first look for disks to boot.
const X86_BIOS: &str = "qboot.rom";

/// The Hyper-V enlightenments a Windows guest is shown, as Cloud Hypervisor's
/// `kvm_hyperv` gives them. All migratable.
const HYPERV: [&str; 11] = [
    "hv-relaxed",
    "hv-vapic",
    "hv-spinlocks=0x1fff",
    "hv-vpindex",
    "hv-runtime",
    "hv-time",
    "hv-synic",
    "hv-stimer",
    "hv-frequencies",
    "hv-tlbflush",
    "hv-ipi",
];

struct Args(Vec<String>);

impl Args {
    fn flag(&mut self, flag: &str) {
        self.0.push(flag.to_string());
    }

    fn pair(&mut self, flag: &str, value: impl std::fmt::Display) {
        self.0.push(flag.to_string());
        self.0.push(value.to_string());
    }
}

pub(crate) fn port_id(index: u32) -> String {
    format!("port{index}")
}

/// A device on the root bus at `slot`.
fn device(driver: &str, id: &str, slot: u32) -> Value {
    json!({ "driver": driver, "id": id, "bus": "pcie.0", "addr": format!("{slot:#x}") })
}

/// The throttle group a drive's I/O passes through, alone in it.
pub(crate) fn throttle_group(id: &str, disk_io: &burrow_common::diskio::DiskIo) -> Value {
    json!({
        "qom-type": "throttle-group",
        "id": format!("throttle-{id}"),
        "limits": throttle_limits(disk_io),
    })
}

/// A drive's chain as one `-blockdev`: the image file, read as raw, through
/// its throttle group.
///
/// No write cache is given up: `cache.direct` opens the image `O_DIRECT`, and
/// `cache.no-flush` stays off, so the device offers the guest a write cache
/// and every guest flush is an `fdatasync` on the image, as under the other
/// backends. A Linux guest's image is opened `O_DIRECT` so the page cache of
/// what it reads and writes is not charged to its VMM's cgroup; the guest
/// caches its own disk. A guest's discard punches its range out of the
/// image, as under Cloud Hypervisor.
pub(crate) fn drive_blockdev(drive: &Drive) -> Value {
    json!({
        "driver": "throttle",
        "node-name": drive.id,
        "throttle-group": format!("throttle-{}", drive.id),
        "file": {
            "driver": "raw",
            "node-name": format!("{}-raw", drive.id),
            "read-only": drive.is_read_only,
            "discard": "unmap",
            "file": {
                "driver": "file",
                "node-name": format!("{}-file", drive.id),
                "filename": drive.path,
                "aio": "threads",
                "read-only": drive.is_read_only,
                "cache": { "direct": drive.is_direct, "no-flush": false },
                "discard": "unmap",
            },
        },
        "read-only": drive.is_read_only,
        "discard": "unmap",
    })
}

/// The virtio-blk device on a drive's chain. Its serial is its id, which a
/// Windows guest finds a volume's disk by.
pub(crate) fn drive_device(drive: &Drive, queues: u32) -> Value {
    json!({
        "driver": "virtio-blk-pci",
        "id": format!("{}-disk", drive.id),
        "drive": drive.id,
        "serial": drive.id,
        "num-queues": queues,
    })
}

/// A throttle group's limits: total bytes and requests a second, each with
/// its burst allowed for a second. Zero is unlimited.
pub(crate) fn throttle_limits(disk_io: &burrow_common::diskio::DiskIo) -> Value {
    let mut limits = serde_json::Map::new();
    for (name, limit) in [("bps-total", &disk_io.bytes), ("iops-total", &disk_io.ops)] {
        limits.insert(name.into(), json!(limit.per_sec));
        if limit.per_sec > 0 && limit.burst > limit.per_sec {
            limits.insert(format!("{name}-max"), json!(limit.burst));
            limits.insert(format!("{name}-max-length"), json!(1));
        } else {
            limits.insert(format!("{name}-max"), json!(0));
        }
    }
    Value::Object(limits)
}

/// The `-cpu` properties that show the guest `template` of the host: each
/// cleared bit turned off by QEMU's name for it, and the address width, with
/// the virtualization extensions hidden unless the guest is to nest.
fn cpu_properties(
    template: &crate::CpuTemplate,
    is_nested: bool,
    arch: Arch,
) -> Result<Vec<String>> {
    if arch != Arch::X86_64 {
        return Ok(Vec::new());
    }
    let mut off: Vec<&str> = Vec::new();
    let mut unnamed = Vec::new();
    for (leaf, subleaf, register, bits) in template.cleared() {
        for bit in (0..32).filter(|bit| bits & (1 << bit) != 0) {
            if is_derived(leaf, subleaf) {
                continue;
            }
            match feature_name(leaf, subleaf, register, bit) {
                Some(name) => off.push(name),
                None => unnamed.push(format!(
                    "cpuid.{leaf:#x}.{subleaf}.{}.{bit}",
                    register.as_str()
                )),
            }
        }
    }
    if !unnamed.is_empty() {
        return Err(Error::CpuTemplate(format!(
            "QEMU has no name to hide {} by",
            unnamed.join(" ")
        )));
    }
    if !is_nested {
        off.extend(["vmx", "svm"]);
    }
    off.sort_unstable();
    off.dedup();
    let mut properties: Vec<String> = off.into_iter().map(|name| format!("{name}=off")).collect();
    if let Some(bits) = template.physical_address_bits() {
        properties.push(format!("host-phys-bits-limit={bits}"));
    }
    Ok(properties)
}

/// Registers QEMU computes from the features it shows rather than taking
/// bits for: the XSAVE state components follow the features that use them.
fn is_derived(leaf: u32, subleaf: u32) -> bool {
    (leaf, subleaf) == (0xd, 0)
}

/// QEMU's name for a CPUID feature bit, from its `feature_word_info`.
fn feature_name(leaf: u32, subleaf: u32, register: Register, bit: u32) -> Option<&'static str> {
    let names: &[Option<&'static str>; 32] = match (leaf, subleaf, register) {
        (0x1, 0, Register::Edx) => &LEAF_1_EDX,
        (0x1, 0, Register::Ecx) => &LEAF_1_ECX,
        (0x7, 0, Register::Ebx) => &LEAF_7_0_EBX,
        (0x7, 0, Register::Ecx) => &LEAF_7_0_ECX,
        (0x7, 0, Register::Edx) => &LEAF_7_0_EDX,
        (0x7, 1, Register::Eax) => &LEAF_7_1_EAX,
        (0xd, 1, Register::Eax) => &LEAF_D_1_EAX,
        // AMD repeats leaf 1's EDX features here, which QEMU sets from
        // leaf 1's names.
        (0x8000_0001, 0, Register::Edx) => {
            return LEAF_8000_0001_EDX[bit as usize].or(LEAF_1_EDX[bit as usize]);
        }
        (0x8000_0001, 0, Register::Ecx) => &LEAF_8000_0001_ECX,
        (0x8000_0008, 0, Register::Ebx) => &LEAF_8000_0008_EBX,
        _ => return None,
    };
    names[bit as usize]
}

macro_rules! names {
    ($($name:tt),* $(,)?) => { [$(names!(@one $name)),*] };
    (@one _) => { None };
    (@one $name:literal) => { Some($name) };
}

const LEAF_1_EDX: [Option<&str>; 32] = names![
    "fpu", "vme", "de", "pse", "tsc", "msr", "pae", "mce", "cx8", "apic", _, "sep", "mtrr", "pge",
    "mca", "cmov", "pat", "pse36", "pn", "clflush", _, "ds", "acpi", "mmx", "fxsr", "sse", "sse2",
    "ss", "ht", "tm", "ia64", "pbe",
];
const LEAF_1_ECX: [Option<&str>; 32] = names![
    "pni",
    "pclmulqdq",
    "dtes64",
    "monitor",
    "ds-cpl",
    "vmx",
    "smx",
    "est",
    "tm2",
    "ssse3",
    "cid",
    _,
    "fma",
    "cx16",
    "xtpr",
    "pdcm",
    _,
    "pcid",
    "dca",
    "sse4.1",
    "sse4.2",
    "x2apic",
    "movbe",
    "popcnt",
    "tsc-deadline",
    "aes",
    "xsave",
    _,
    "avx",
    "f16c",
    "rdrand",
    "hypervisor",
];
const LEAF_7_0_EBX: [Option<&str>; 32] = names![
    "fsgsbase",
    "tsc-adjust",
    "sgx",
    "bmi1",
    "hle",
    "avx2",
    "fdp-excptn-only",
    "smep",
    "bmi2",
    "erms",
    "invpcid",
    "rtm",
    _,
    "zero-fcs-fds",
    "mpx",
    _,
    "avx512f",
    "avx512dq",
    "rdseed",
    "adx",
    "smap",
    "avx512ifma",
    "pcommit",
    "clflushopt",
    "clwb",
    "intel-pt",
    "avx512pf",
    "avx512er",
    "avx512cd",
    "sha-ni",
    "avx512bw",
    "avx512vl",
];
const LEAF_7_0_ECX: [Option<&str>; 32] = names![
    _,
    "avx512vbmi",
    "umip",
    "pku",
    _,
    "waitpkg",
    "avx512vbmi2",
    "cet-ss",
    "gfni",
    "vaes",
    "vpclmulqdq",
    "avx512vnni",
    "avx512bitalg",
    _,
    "avx512-vpopcntdq",
    _,
    "la57",
    _,
    _,
    _,
    _,
    _,
    "rdpid",
    _,
    "bus-lock-detect",
    "cldemote",
    _,
    "movdiri",
    "movdir64b",
    _,
    "sgxlc",
    "pks",
];
const LEAF_7_0_EDX: [Option<&str>; 32] = names![
    _,
    _,
    "avx512-4vnniw",
    "avx512-4fmaps",
    "fsrm",
    _,
    _,
    _,
    "avx512-vp2intersect",
    _,
    "md-clear",
    _,
    _,
    _,
    "serialize",
    _,
    "tsx-ldtrk",
    _,
    _,
    "arch-lbr",
    "cet-ibt",
    _,
    "amx-bf16",
    "avx512-fp16",
    "amx-tile",
    "amx-int8",
    "spec-ctrl",
    "stibp",
    "flush-l1d",
    "arch-capabilities",
    "core-capability",
    "ssbd",
];
const LEAF_7_1_EAX: [Option<&str>; 32] = names![
    "sha512",
    "sm3",
    "sm4",
    _,
    "avx-vnni",
    "avx512-bf16",
    _,
    "cmpccxadd",
    _,
    _,
    "fzrm",
    "fsrs",
    "fsrc",
    _,
    _,
    _,
    _,
    "fred",
    "lkgs",
    "wrmsrns",
    _,
    "amx-fp16",
    _,
    "avx-ifma",
    _,
    _,
    "lam",
    _,
    _,
    _,
    _,
    "movrs",
];
const LEAF_D_1_EAX: [Option<&str>; 32] = names![
    "xsaveopt", "xsavec", "xgetbv1", "xsaves", "xfd", _, _, _, _, _, _, _, _, _, _, _, _, _, _, _,
    _, _, _, _, _, _, _, _, _, _, _, _,
];
const LEAF_8000_0001_EDX: [Option<&str>; 32] = names![
    _, _, _, _, _, _, _, _, _, _, _, "syscall", _, _, _, _, _, _, _, _, "nx", _, "mmxext", _, _,
    "fxsr-opt", "pdpe1gb", "rdtscp", _, "lm", "3dnowext", "3dnow",
];
const LEAF_8000_0001_ECX: [Option<&str>; 32] = names![
    "lahf-lm",
    "cmp-legacy",
    "svm",
    "extapic",
    "cr8legacy",
    "abm",
    "sse4a",
    "misalignsse",
    "3dnowprefetch",
    "osvw",
    "ibs",
    "xop",
    "skinit",
    "wdt",
    _,
    "lwp",
    "fma4",
    "tce",
    _,
    "nodeid-msr",
    _,
    "tbm",
    "topoext",
    "perfctr-core",
    "perfctr-nb",
    _,
    _,
    _,
    _,
    _,
    _,
    _,
];
const LEAF_8000_0008_EBX: [Option<&str>; 32] = names![
    "clzero",
    _,
    "xsaveerptr",
    _,
    _,
    _,
    _,
    _,
    _,
    "wbnoinvd",
    _,
    _,
    "ibpb",
    _,
    "ibrs",
    "amd-stibp",
    _,
    "stibp-always-on",
    _,
    _,
    _,
    _,
    _,
    _,
    "amd-ssbd",
    "virt-ssbd",
    "amd-no-ssb",
    _,
    "amd-psfd",
    _,
    _,
    _,
];

fn unsupported(what: &'static str) -> Error {
    Error::Unsupported {
        hypervisor: Hypervisor::Qemu,
        what,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Backend, DriveSpec, NetSpec};

    fn spec() -> MachineSpec {
        let mut spec = MachineSpec::new(
            "sbx_1",
            "/var/lib/burrow/sandboxes/sbx_1",
            Backend::Qemu(super::super::QemuConfig::new(
                "/usr/local/bin/qemu-system-x86_64",
            )),
        );
        spec.cpu.vcpus = 2;
        spec.cpu.max_vcpus = 4;
        spec.memory.mib = 1024;
        spec.memory.hotplug_mib = 2048;
        spec.devices.drives = vec![
            DriveSpec::root_rw("rootfs.ext4"),
            DriveSpec::scratch_rw("scratch,1.ext4"),
        ];
        spec.devices.net = Some(NetSpec {
            tap: "bt7".into(),
            guest_mac: Some("06:00:0a:00:00:1e".into()),
            bandwidth: Default::default(),
        });
        spec.devices.is_vsock_enabled = true;
        spec
    }

    fn launch() -> Launch<'static> {
        Launch {
            data_dir: Path::new("/usr/local/share/qemu"),
            tap_fds: &[3, 4],
            vhost_fds: &[5, 6],
            vsock: Some((1234, 7)),
            tpm_socket: None,
            console: crate::ConsoleSpec::Captured,
            disk_io: Default::default(),
            plugged_mib: 0,
            is_incoming: false,
        }
    }

    fn arg<'a>(args: &'a [String], flag: &str) -> Vec<&'a str> {
        args.windows(2)
            .filter(|pair| pair[0] == flag)
            .map(|pair| pair[1].as_str())
            .collect()
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_linux_guest_is_q35_with_its_devices_on_fixed_slots() {
        let machine = Machine::of(&spec(), Accel::Kvm, Path::new("/fw.fd")).unwrap();
        let args = machine.args(&launch());
        assert_eq!(
            arg(&args, "-machine"),
            [
                "q35,accel=kvm,dump-guest-core=off,memory-backend=ram,usb=off,vmport=off,smbus=off,sata=off,hpet=off"
            ]
        );
        assert_eq!(arg(&args, "-m"), ["1024M,maxmem=3072M"]);
        assert_eq!(
            arg(&args, "-smp"),
            ["1,maxcpus=4,sockets=1,cores=4,threads=1"]
        );
        assert_eq!(machine.current_vcpus(), 2);
        assert_eq!(
            arg(&args, "-device")
                .iter()
                .filter(|d| d.contains("host-x86_64-cpu"))
                .count(),
            1
        );
        assert_eq!(arg(&args, "-cpu"), ["host,svm=off,vmx=off"]);
        assert_eq!(arg(&args, "-kernel"), ["vmlinux"]);
        assert!(arg(&args, "-append")[0].ends_with(" pci=lastbus=0"));
        assert!(args.iter().any(|arg| arg == "-no-reboot"));
        assert!(args.ends_with(&["-nodefaults".into(), "-no-user-config".into()]));
        let devices = arg(&args, "-device");
        let drive: Value =
            serde_json::from_str(devices.iter().find(|d| d.contains("scratch-disk")).unwrap())
                .unwrap();
        assert_eq!(drive["addr"], "0x11");
        assert_eq!(drive["num-queues"], 2);
        let blockdevs = arg(&args, "-blockdev");
        let scratch: Value = serde_json::from_str(blockdevs[1]).unwrap();
        assert_eq!(scratch["file"]["file"]["filename"], "scratch,1.ext4");
        assert_eq!(scratch["file"]["file"]["cache"]["direct"], true);
        assert_eq!(scratch["file"]["file"]["cache"]["no-flush"], false);
        let netdev: Value = serde_json::from_str(arg(&args, "-netdev")[0]).unwrap();
        assert_eq!(
            netdev,
            json!({ "type": "tap", "id": "net0", "fds": "3:4", "vhost": true, "vhostfds": "5:6" })
        );
        let vsock: Value =
            serde_json::from_str(devices.iter().find(|d| d.contains("vhost-vsock")).unwrap())
                .unwrap();
        assert_eq!(vsock["guest-cid"], 1234);
        assert_eq!(vsock["vhostfd"], "7");
        assert!(!devices.iter().any(|d| d.contains("pcie-root-port")));
    }

    /// A restore starts the machine the snapshot recorded, with what was
    /// hotplugged into it on the command line where it went.
    #[test]
    fn a_restore_brings_back_what_was_hotplugged() {
        let mut machine = Machine::of(&spec(), Accel::Kvm, Path::new("/fw.fd")).unwrap();
        machine.drives.push(Drive {
            id: "volume0".into(),
            path: "volume0.img".into(),
            is_read_only: false,
            is_direct: true,
            port: machine.free_port(),
        });
        assert_eq!(machine.free_port(), Some("port1".into()));
        machine.hot_cpus.push(HotCpu::new(2, Accel::Kvm));
        let saved: Machine =
            serde_json::from_str(&serde_json::to_string(&machine).unwrap()).unwrap();
        assert_eq!(saved, machine);
        let mut incoming = launch();
        incoming.is_incoming = true;
        let args = saved.args(&incoming);
        let devices = arg(&args, "-device");
        let volume: Value =
            serde_json::from_str(devices.iter().find(|d| d.contains("volume0-disk")).unwrap())
                .unwrap();
        assert_eq!(volume["bus"], "port0");
        assert!(volume.get("addr").is_none());
        assert!(devices.iter().any(|d| d.contains("\"id\":\"cpu2\"")));
        assert!(args.windows(2).any(|w| w == ["-incoming", "defer"]));
        let mut grown = spec();
        grown.cpu.vcpus = saved.current_vcpus();
        saved.check_restore(&grown).unwrap();
        grown.cpu.vcpus += 1;
        assert!(saved.check_restore(&grown).is_err());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_cpu_template_turns_features_off_by_name() {
        let mut spec = spec();
        spec.cpu
            .template
            .clear(0x7, 0, Register::Ebx, 1 << 16)
            .clear(0x8000_0001, 0, Register::Edx, 1 << 27)
            .clear(0xd, 0, Register::Eax, 1 << 5)
            .set_physical_address_bits(40);
        let machine = Machine::of(&spec, Accel::Kvm, Path::new("/fw.fd")).unwrap();
        assert_eq!(
            machine.cpu,
            [
                "avx512f=off",
                "rdtscp=off",
                "svm=off",
                "vmx=off",
                "host-phys-bits-limit=40"
            ]
        );
        spec.is_nested_virt_enabled = true;
        let nested = Machine::of(&spec, Accel::Kvm, Path::new("/fw.fd")).unwrap();
        assert!(!nested.cpu.iter().any(|p| p == "svm=off"));
        spec.cpu.template.clear(0x7, 0, Register::Ebx, 1 << 12);
        assert!(matches!(
            Machine::of(&spec, Accel::Kvm, Path::new("/fw.fd")),
            Err(Error::CpuTemplate(_))
        ));
    }

    #[test]
    fn disk_limits_become_throttle_group_limits() {
        use burrow_common::diskio::{DiskIo, Limit};
        assert_eq!(
            throttle_limits(&DiskIo::default()),
            json!({ "bps-total": 0, "bps-total-max": 0, "iops-total": 0, "iops-total-max": 0 })
        );
        let limited = DiskIo {
            bytes: Limit {
                per_sec: 1 << 20,
                burst: 4 << 20,
            },
            ops: Limit {
                per_sec: 100,
                burst: 100,
            },
        };
        assert_eq!(
            throttle_limits(&limited),
            json!({
                "bps-total": 1 << 20,
                "bps-total-max": 4 << 20,
                "bps-total-max-length": 1,
                "iops-total": 100,
                "iops-total-max": 0,
            })
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn windows_boots_its_firmware_with_hyperv_and_a_tpm() {
        let mut windows = spec();
        windows.guest_os = GuestOs::Windows;
        windows.cpu.vcpus = 4;
        windows.memory.mib = 4096;
        windows.devices.tpm = Some(crate::TpmSpec {
            swtpm: "/usr/bin/swtpm".into(),
            dir: "/var/lib/burrow/tpm/sbx_1".into(),
            uid: 7000001,
        });
        let machine = Machine::of(&windows, Accel::Kvm, Path::new("/fw/code.fd")).unwrap();
        assert_eq!(
            machine.boot,
            Boot::Firmware {
                code: "/fw/code.fd".into()
            }
        );
        let mut launch = launch();
        launch.tpm_socket = Some("/var/lib/burrow/tpm/sbx_1/swtpm.sock".into());
        let args = machine.args(&launch);
        assert!(arg(&args, "-machine")[0].ends_with("pflash0=fw-code,pflash1=fw-vars"));
        assert!(arg(&args, "-cpu")[0].contains("hv-synic"));
        assert!(arg(&args, "-tpmdev")[0].starts_with("emulator"));
        assert!(!args.iter().any(|arg| arg == "-no-reboot"));
        assert_eq!(machine.net.as_ref().unwrap().queue_pairs, 1);
        assert_eq!(
            machine.host_files(Path::new("/usr/local/share/qemu")),
            [PathBuf::from("/usr/local/share/qemu"), "/fw/code.fd".into()]
        );
    }
}
