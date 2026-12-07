//! The `VmConfig` Cloud Hypervisor is created with, built from a [`MachineSpec`].
//!
//! Every path in it is relative and resolved against the VM's working
//! directory, which is the VMM's own cwd. Cloud Hypervisor writes the config
//! into every snapshot verbatim and restores from it, so relative paths are
//! what let a snapshot taken in one sandbox's directory restore in another's.

use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::{Boot, GUEST_CID, GuestOs, Hypervisor, MachineSpec, VSOCK_UDS};

use super::{CONSOLE_PIPE, CloudHypervisorConfig};

/// The id the NIC is created under, so a restore can find it to retarget it.
pub(crate) const NET_ID: &str = "net0";
const MIB: u64 = 1024 * 1024;

/// One disk as Cloud Hypervisor is given it, at boot and on hotplug alike.
///
/// Flushes are not configured because there is nothing to configure: Cloud
/// Hypervisor (checked against v54.0, `virtio-devices/src/block.rs` and
/// `block/src/io/request.rs`) always offers `VIRTIO_BLK_F_FLUSH` and
/// `VIRTIO_BLK_F_CONFIG_WCE`, starts every disk in writeback mode, and answers
/// a guest flush with `fsync` on the backing file under each of its I/O
/// engines (sync, AIO and io_uring). A guest `fsync` therefore reaches the
/// host disk, as Firecracker's `Writeback` makes it. Nothing here may turn
/// that off; the test below pins the keys sent.
///
/// `direct` opens the image `O_DIRECT`. Buffered, the host page cache of
/// everything the guest read or wrote was charged to the VMM's cgroup, whose
/// ceiling is the guest's memory plus a little: reclaim inside it stalled the
/// guest. The guest caches its own disk. Not for Windows: Cloud Hypervisor
/// then gives the disk 4096-byte logical blocks, and neither its firmware nor
/// Windows finds the GPT of a disk installed with 512-byte sectors.
///
/// A Linux guest's disk has a queue per vCPU, each served by a VMM thread
/// of its own, so I/O from several vCPUs is not serialised on one. The
/// disk's limiter is one group across its queues.
///
/// `sparse` offers `VIRTIO_BLK_F_DISCARD` where the image's filesystem can
/// punch holes, and leaves the image unallocated where the guest has not
/// written: a discard punches the range out of the file, so blocks the guest
/// frees go back to the host. A discard counts one operation against the
/// limiter and no bytes. Punching a hole in a reflinked image releases only
/// that file's share of the blocks.
pub(crate) fn disk(
    drive: &crate::DriveSpec,
    guest_os: GuestOs,
    vcpus: u32,
    disk_io: &burrow_common::diskio::DiskIo,
) -> Value {
    let mut disk = json!({
        "id": drive.id,
        "path": drive.path,
        "readonly": drive.is_read_only,
        "direct": guest_os == GuestOs::Linux,
        "image_type": "Raw",
        "sparse": true,
        // What a Windows guest finds a volume's disk by.
        "serial": drive.id,
    });
    if guest_os == GuestOs::Linux {
        disk["num_queues"] = json!(vcpus);
    }
    limit_disk(&mut disk, disk_io);
    disk
}

/// Gives a disk its own limiter, which Cloud Hypervisor builds into a rate
/// limit group of that disk alone: each drive is limited apart, as under
/// Firecracker. An unlimited disk takes one with no buckets, which
/// [`rate_limiter`] can fill while the guest runs.
fn limit_disk(disk: &mut Value, disk_io: &burrow_common::diskio::DiskIo) {
    if let Some(disk) = disk.as_object_mut() {
        disk.insert("rate_limiter_config".into(), rate_limiter(disk_io));
    }
}

/// A disk's `rate_limiter_config`: a bucket for each limited unit.
pub(crate) fn rate_limiter(disk_io: &burrow_common::diskio::DiskIo) -> Value {
    use burrow_common::diskio::Unit;
    let mut config = serde_json::Map::new();
    for (key, limit, unit) in [
        ("bandwidth", &disk_io.bytes, Unit::Bytes),
        ("ops", &disk_io.ops, Unit::Ops),
    ] {
        if let Some((size, refill_time)) = limit.bucket(unit) {
            config.insert(
                key.into(),
                json!({ "size": size, "refill_time": refill_time }),
            );
        }
    }
    Value::Object(config)
}

/// The NIC on the sandbox's tap, with checksum and segmentation offload and,
/// for a Linux guest, a queue pair per vCPU.
///
/// Cloud Hypervisor's API and command line both default every offload off,
/// and without them each guest TCP segment crosses the tap at MTU size with
/// its checksum computed in software: guest to host TCP ran at 2 to 6 Gbit/s
/// against Firecracker's 30 to 37 on the same host. The guest negotiates the
/// features at boot and a restore keeps them, so this applies to VMs booted
/// since.
///
/// Each queue pair is served by a VMM thread of its own and the guest
/// spreads its flows over them, where one pair put every flow on one thread.
/// The NIC's limiters are shared by its queue pairs (Burrow's build), so its
/// limits hold whatever the number of pairs.
fn nic(net: &crate::NetSpec, pairs: u32) -> Value {
    let mut nic = json!({
        "id": NET_ID,
        "tap": net.tap,
        "num_queues": 2 * pairs,
        "offload_csum": true,
        "offload_tso": true,
        "offload_ufo": true,
    });
    if let Some(mac) = &net.guest_mac {
        nic["mac"] = json!(mac);
    }
    limit(&mut nic, &net.bandwidth);
    nic
}

/// Gives the NIC its limiters, the receive queue the guest's ingress and the
/// transmit queue its egress, under keys the node's build of Cloud Hypervisor
/// reads (deploy/cloud-hypervisor), its own `rate_limiter_config` putting one
/// limit on both. An unlimited direction takes a limiter with no bucket,
/// which [`net_rate_limiter`] can fill while the guest runs.
fn limit(nic: &mut Value, bandwidth: &burrow_common::bandwidth::Bandwidth) {
    if let Some(nic) = nic.as_object_mut() {
        nic.insert(
            "rx_rate_limiter_config".into(),
            net_rate_limiter(&bandwidth.ingress),
        );
        nic.insert(
            "tx_rate_limiter_config".into(),
            net_rate_limiter(&bandwidth.egress),
        );
    }
}

/// One direction's `rate_limiter_config`: a bucket where it is limited.
pub(crate) fn net_rate_limiter(limit: &burrow_common::bandwidth::Limit) -> Value {
    match limit.bucket() {
        Some((size, refill_time)) => {
            json!({ "bandwidth": { "size": size, "refill_time": refill_time } })
        }
        None => json!({}),
    }
}

/// Where the guest's console goes, per architecture.
///
/// On aarch64 Cloud Hypervisor's UART is a PL011, which a kernel built for
/// Firecracker has no driver for, so the console is virtio-console (`hvc0`)
/// there. On x86_64 its UART is the 16550 that is `ttyS0` to the guest, as
/// Firecracker's is.
fn console(arch: &str) -> Result<(Value, Value, &'static str)> {
    let file = json!({ "mode": "File", "file": CONSOLE_PIPE });
    let off = json!({ "mode": "Off" });
    match arch {
        "x86_64" => Ok((file, off, "")),
        "aarch64" => Ok((off, file, " console=hvc0")),
        _ => Err(Error::Unsupported {
            hypervisor: Hypervisor::CloudHypervisor,
            what: "run on this architecture",
        }),
    }
}

/// The firmware a [`Boot::Firmware`] names, or the node's edk2 build.
fn firmware(boot: &Boot, config: &CloudHypervisorConfig) -> String {
    match boot {
        Boot::Firmware {
            firmware: Some(firmware),
        } => firmware.display().to_string(),
        _ => config.firmware.display().to_string(),
    }
}

/// The `vm.create` body for `spec` on `arch`.
pub(crate) fn vm_config(
    spec: &MachineSpec,
    config: &CloudHypervisorConfig,
    arch: &str,
) -> Result<Value> {
    let (mut serial, mut console, console_arg) = console(arch)?;
    let payload = match (&spec.boot, spec.guest_os) {
        (Boot::Kernel { kernel, cmdline }, GuestOs::Linux) => json!({
            "kernel": kernel,
            "cmdline": match spec.cpu.boot_arg() {
                Some(arg) => format!("{cmdline} {arg}{console_arg}"),
                None => format!("{cmdline}{console_arg}"),
            },
        }),
        (Boot::Firmware { .. }, GuestOs::Linux) => {
            json!({ "firmware": firmware(&spec.boot, config) })
        }
        // UEFI firmware boots Windows from the first disk. The firmware,
        // bootmgr and EMS all write to the UART (a PL011 on aarch64), and
        // Windows has no virtio-console driver.
        (Boot::Kernel { .. } | Boot::Firmware { .. }, GuestOs::Windows) => {
            let (min_vcpus, min_mem_mib) = GuestOs::Windows.min_machine();
            if spec.cpu.vcpus < min_vcpus || spec.memory.mib < min_mem_mib {
                return Err(Error::Unsupported {
                    hypervisor: Hypervisor::CloudHypervisor,
                    what: "boot windows with fewer than 2 vcpus or 4096 MiB",
                });
            }
            serial = json!({ "mode": "File", "file": CONSOLE_PIPE });
            console = json!({ "mode": "Off" });
            json!({ "firmware": firmware(&spec.boot, config) })
        }
        #[cfg(target_os = "macos")]
        (Boot::MacOs(_), _) => {
            return Err(Error::Unsupported {
                hypervisor: Hypervisor::CloudHypervisor,
                what: "boot macos",
            });
        }
        (_, GuestOs::MacOs) => {
            return Err(Error::Unsupported {
                hypervisor: Hypervisor::CloudHypervisor,
                what: "boot macos",
            });
        }
    };
    let disks: Vec<Value> = spec
        .devices
        .drives
        .iter()
        .map(|drive| disk(drive, spec.guest_os, spec.cpu.vcpus, &spec.devices.disk_io))
        .collect();
    let mut vm = json!({
        "cpus": { "boot_vcpus": boot_vcpus(spec), "max_vcpus": spec.cpu.ceiling() },
        "memory": memory(spec),
        "payload": payload,
        // In the order given, which is the order the guest probes and names
        // them in.
        "disks": disks,
        "serial": serial,
        "console": console,
    });
    if spec.devices.console == crate::ConsoleSpec::Interactive {
        let socket = super::jail::vmm_workdir(&spec.workdir, config.jail.as_ref())?
            .join(super::CONSOLE_SOCK);
        for device in ["serial", "console"] {
            if vm[device]["mode"] == "File" {
                vm[device] = json!({ "mode": "Socket", "socket": socket });
            }
        }
    }
    if spec.is_nested_virt_enabled {
        if arch != "x86_64" {
            return Err(Error::Unsupported {
                hypervisor: Hypervisor::CloudHypervisor,
                what: "give a guest nested virtualization on this architecture",
            });
        }
        vm["cpus"]["nested"] = json!(true);
    }
    cpu_template(&mut vm, &spec.cpu.template, arch)?;
    if spec.guest_os == GuestOs::Windows && arch == "x86_64" {
        vm["cpus"]["kvm_hyperv"] = json!(true);
    }
    if let Some(net) = &spec.devices.net {
        let pairs = match spec.guest_os {
            GuestOs::Linux => spec.cpu.vcpus,
            _ => 1,
        };
        vm["net"] = json!([nic(net, pairs)]);
    }
    if spec.devices.is_vsock_enabled {
        vm["vsock"] = json!({ "id": "vsock", "cid": GUEST_CID, "socket": VSOCK_UDS });
    }
    if let Some(tpm) = &spec.devices.tpm {
        vm["tpm"] = json!({ "socket": crate::swtpm::socket(tpm) });
    }
    if let Some(display) = &spec.devices.display {
        vm["display"] = json!({
            "width": display.width,
            "height": display.height,
            "socket": crate::DISPLAY_UDS,
        });
    }
    Ok(vm)
}

/// Boot memory, and the hotplug region above it when there is one: a
/// virtio-mem device for Linux, and ACPI DIMM slots for Windows, which has no
/// virtio-mem driver.
fn memory(spec: &MachineSpec) -> Value {
    let mut memory = json!({ "size": u64::from(spec.memory.mib) * MIB });
    if spec.memory.hotplug_mib > 0 {
        memory["hotplug_method"] = json!(match spec.guest_os {
            GuestOs::Windows => "Acpi",
            _ => "VirtioMem",
        });
        memory["hotplug_size"] = json!(u64::from(spec.memory.hotplug_mib) * MIB);
    }
    memory
}

/// The CPU the guest is shown: the bits hidden from it as `cpuid_masks`, a
/// patch of Burrow's (deploy/cloud-hypervisor), and the address width as
/// `max_phys_bits`, which also bounds where devices are laid out. No MSR is
/// set: Cloud Hypervisor shows the guest the host's IA32_ARCH_CAPABILITIES
/// whatever value the template gives, unless it hides CPUID 7.EDX[29].
fn cpu_template(vm: &mut Value, template: &crate::CpuTemplate, arch: &str) -> Result<()> {
    if template.is_empty() {
        return Ok(());
    }
    if arch != "x86_64" {
        return Err(Error::Unsupported {
            hypervisor: Hypervisor::CloudHypervisor,
            what: "change a guest's CPU on this architecture",
        });
    }
    let mut masks: std::collections::BTreeMap<(u32, u32), Value> = Default::default();
    for (leaf, subleaf, register, bits) in template.cleared() {
        masks
            .entry((leaf, subleaf))
            .or_insert_with(|| json!({ "function": leaf, "index": subleaf }))[register.as_str()] =
            json!(bits);
    }
    if !masks.is_empty() {
        vm["cpus"]["features"] = json!({ "cpuid_masks": masks.into_values().collect::<Vec<_>>() });
    }
    if let Some(bits) = template.physical_address_bits() {
        vm["cpus"]["max_phys_bits"] = json!(bits.min(MAX_PHYS_BITS));
    }
    Ok(())
}

/// Cloud Hypervisor's own default width. Wider, it lays devices out just under
/// the top of the address space, where a nested host may not back them.
const MAX_PHYS_BITS: u8 = 46;

/// Points a snapshot's recorded config at the sandbox restoring it.
///
/// The config is the snapshotted VM's, whose NIC was another sandbox's tap
/// and whose TPM was another sandbox's emulator. Everything else in it is
/// relative and already right. The machine's shape cannot change across a
/// restore, so a spec asking for another one is refused here, with both
/// shapes named, rather than deep inside the VMM. An ACPI hotplug counts
/// what it added in the recorded memory size, which virtio-mem does not.
/// The vCPUs the VMM creates at boot: every one up to the ceiling for a
/// Linux guest, which keeps those above its count offline, and its count for
/// a Windows guest, which is given the rest by ACPI hotplug.
fn boot_vcpus(spec: &MachineSpec) -> u32 {
    match spec.guest_os {
        GuestOs::Linux => spec.cpu.ceiling(),
        _ => spec.cpu.vcpus,
    }
}

pub(crate) fn retarget(snapshot: &mut Value, spec: &MachineSpec) -> Result<()> {
    let vcpus = snapshot["cpus"]["boot_vcpus"].as_u64().unwrap_or(0);
    let memory = snapshot["memory"]["size"].as_u64().unwrap_or(0) / MIB;
    let region = snapshot["memory"]["hotplug_size"].as_u64().unwrap_or(0) / MIB;
    let expected = match snapshot["memory"]["hotplug_method"].as_str() {
        Some("Acpi") => spec.memory.mib + spec.memory.plugged_mib,
        _ => spec.memory.mib,
    };
    let boot_vcpus = boot_vcpus(spec);
    if (vcpus, memory, region)
        != (
            u64::from(boot_vcpus),
            u64::from(expected),
            u64::from(spec.memory.hotplug_mib),
        )
    {
        return Err(Error::Snapshot(format!(
            "the snapshot is of {vcpus} vcpu / {memory} MiB with {region} MiB to plug and this \
             VM is {boot_vcpus} vcpu / {expected} MiB with {} MiB to plug",
            spec.memory.hotplug_mib
        )));
    }
    match (
        &spec.devices.tpm,
        snapshot.get("tpm").is_some_and(|tpm| !tpm.is_null()),
    ) {
        (Some(tpm), true) => snapshot["tpm"]["socket"] = json!(crate::swtpm::socket(tpm)),
        (None, false) => {}
        (_, has_tpm) => {
            return Err(Error::Snapshot(format!(
                "the snapshot's guest {} a TPM and this VM {}",
                if has_tpm { "has" } else { "does not have" },
                if has_tpm { "does not" } else { "asks for one" }
            )));
        }
    }
    let has_display = snapshot.get("display").is_some_and(|d| !d.is_null());
    if has_display != spec.devices.display.is_some() {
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
    for device in ["serial", "console"] {
        if snapshot[device]["mode"] == "File" && snapshot[device]["file"] != CONSOLE_PIPE {
            return Err(Error::Snapshot(format!(
                "the snapshot writes its {device} to {}, not {CONSOLE_PIPE}: it was taken by a \
                 build before the console pipe",
                snapshot[device]["file"]
            )));
        }
    }
    // The guest's CPUID is in the snapshot: it was shown SVM or VMX or it
    // was not, whatever the restoring VM asks for.
    let is_nested = snapshot["cpus"]["nested"].as_bool().unwrap_or(false);
    if is_nested != spec.is_nested_virt_enabled {
        return Err(Error::Snapshot(format!(
            "the snapshot's guest {} nested virtualization and this VM {}",
            if is_nested { "has" } else { "does not have" },
            if spec.is_nested_virt_enabled {
                "asks for it"
            } else {
                "does not"
            }
        )));
    }
    if let (Some(net), Some(nics)) = (&spec.devices.net, snapshot["net"].as_array_mut()) {
        for nic in nics.iter_mut().filter(|nic| nic["id"] == NET_ID) {
            nic["tap"] = json!(net.tap);
            limit(nic, &net.bandwidth);
        }
    }
    for disk in snapshot["disks"].as_array_mut().into_iter().flatten() {
        limit_disk(disk, &spec.devices.disk_io);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_hypervisor::DEFAULT_FIRMWARE;
    use crate::{Backend, DriveSpec, NetSpec};

    fn config() -> CloudHypervisorConfig {
        CloudHypervisorConfig {
            bin: "/usr/local/bin/cloud-hypervisor".into(),
            firmware: DEFAULT_FIRMWARE.into(),
            jail: None,
        }
    }

    fn spec() -> MachineSpec {
        let mut spec = MachineSpec::new(
            "sbx_1",
            "/var/lib/burrow/sandboxes/sbx_1",
            Backend::CloudHypervisor(config()),
        );
        spec.cpu.vcpus = 2;
        spec.memory.mib = 1024;
        spec.boot = Boot::Kernel {
            kernel: "vmlinux".into(),
            cmdline: "console=ttyS0 root=/dev/vda ro".into(),
        };
        spec.devices.drives = vec![
            DriveSpec::root_ro("rootfs.ext4"),
            DriveSpec::scratch_rw("scratch.ext4"),
            DriveSpec {
                id: "volume0".into(),
                path: "volume0.ext4".into(),
                is_root: false,
                is_read_only: true,
            },
        ];
        spec.devices.net = Some(NetSpec {
            tap: "bt7".into(),
            guest_mac: Some("06:00:0a:00:00:1e".into()),
            bandwidth: Default::default(),
        });
        spec.devices.is_vsock_enabled = true;
        spec
    }

    #[test]
    fn the_machine_is_the_spec_with_relative_paths() {
        let vm = vm_config(&spec(), &config(), "aarch64").unwrap();
        assert_eq!(vm["cpus"], json!({ "boot_vcpus": 2, "max_vcpus": 2 }));
        let mut parked = spec();
        parked.cpu.max_vcpus = 8;
        let vm = vm_config(&parked, &config(), "x86_64").unwrap();
        assert_eq!(vm["cpus"], json!({ "boot_vcpus": 8, "max_vcpus": 8 }));
        assert_eq!(
            vm["payload"]["cmdline"],
            "console=ttyS0 root=/dev/vda ro maxcpus=2"
        );
        let vm = vm_config(&spec(), &config(), "aarch64").unwrap();
        assert_eq!(vm["memory"]["size"], 1024 * 1024 * 1024u64);
        assert_eq!(vm["payload"]["kernel"], "vmlinux");
        assert_eq!(
            vm["net"],
            json!([{
                "id": "net0",
                "tap": "bt7",
                "num_queues": 4,
                "mac": "06:00:0a:00:00:1e",
                "offload_csum": true,
                "offload_tso": true,
                "offload_ufo": true,
                "rx_rate_limiter_config": {},
                "tx_rate_limiter_config": {},
            }])
        );
        assert_eq!(
            vm["vsock"],
            json!({ "id": "vsock", "cid": 3, "socket": "vsock.sock" })
        );
    }

    /// A disk carries only these keys. Cloud Hypervisor advertises a write
    /// cache and fsyncs on every guest flush by default, so the test is that
    /// nothing is sent that could change it.
    #[test]
    fn a_hotplug_region_is_a_virtio_mem_device_above_boot_memory() {
        assert_eq!(
            vm_config(&spec(), &config(), "aarch64").unwrap()["memory"],
            json!({ "size": 1024 * MIB })
        );
        let mut grown = spec();
        grown.memory.hotplug_mib = 15 * 1024;
        let vm = vm_config(&grown, &config(), "aarch64").unwrap();
        assert_eq!(
            vm["memory"],
            json!({
                "size": 1024 * MIB,
                "hotplug_method": "VirtioMem",
                "hotplug_size": 15 * 1024 * MIB,
            })
        );
        let mut snapshot = vm.clone();
        retarget(&mut snapshot, &grown).unwrap();
        assert!(retarget(&mut snapshot, &spec()).is_err());
    }

    #[test]
    fn a_disk_is_rendered_with_flushes_left_on() {
        let vm = vm_config(&spec(), &config(), "aarch64").unwrap();
        for disk in vm["disks"].as_array().unwrap() {
            let mut keys: Vec<&str> = disk
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                [
                    "direct",
                    "id",
                    "image_type",
                    "num_queues",
                    "path",
                    "rate_limiter_config",
                    "readonly",
                    "serial",
                    "sparse"
                ]
            );
        }
        let hotplugged = disk(
            &crate::DriveSpec::scratch_rw("volume1.ext4"),
            GuestOs::Linux,
            2,
            &Default::default(),
        );
        assert_eq!(hotplugged["image_type"], "Raw");
        assert_eq!(hotplugged["serial"], "scratch");
        assert_eq!(hotplugged["direct"], true);
        assert_eq!(hotplugged["num_queues"], 2);
        assert_eq!(hotplugged["sparse"], true);
        assert_eq!(hotplugged.as_object().unwrap().len(), 9);
    }

    /// A Linux guest finds its disks by order, so the order is the spec's; a
    /// Windows guest has no stable order, and finds them by serial.
    #[test]
    fn disks_keep_the_order_given() {
        let vm = vm_config(&spec(), &config(), "aarch64").unwrap();
        let disks = vm["disks"].as_array().unwrap();
        let ids: Vec<&str> = disks.iter().map(|d| d["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["rootfs", "scratch", "volume0"]);
        assert_eq!(disks[0]["readonly"], true);
        assert_eq!(disks[1]["readonly"], false);
        assert_eq!(disks[1]["path"], "scratch.ext4");
        assert_eq!(disks[2]["serial"], "volume0");
    }

    #[test]
    fn the_console_is_one_the_guest_kernel_can_drive() {
        let arm = vm_config(&spec(), &config(), "aarch64").unwrap();
        assert_eq!(arm["serial"]["mode"], "Off");
        assert_eq!(arm["console"]["file"], "console.pipe");
        assert!(
            arm["payload"]["cmdline"]
                .as_str()
                .unwrap()
                .ends_with(" console=hvc0")
        );

        let x86 = vm_config(&spec(), &config(), "x86_64").unwrap();
        assert_eq!(x86["serial"]["file"], "console.pipe");
        assert_eq!(x86["console"]["mode"], "Off");
        assert_eq!(x86["payload"]["cmdline"], "console=ttyS0 root=/dev/vda ro");
    }

    /// The dev harness types into the console, which a file cannot take.
    /// The socket is named as the VMM sees it, inside the jail or not.
    #[test]
    fn an_interactive_console_listens_where_the_vmm_can_bind() {
        let mut spec = spec();
        spec.devices.console = crate::ConsoleSpec::Interactive;
        let arm = vm_config(&spec, &config(), "aarch64").unwrap();
        assert_eq!(arm["serial"]["mode"], "Off");
        assert_eq!(
            arm["console"],
            json!({ "mode": "Socket", "socket": "/var/lib/burrow/sandboxes/sbx_1/console.sock" })
        );
        let mut jailed = config();
        jailed.jail = Some(crate::ChJail {
            helper: "/proc/self/exe".into(),
            uid: 65534,
            gid: 65534,
        });
        let x86 = vm_config(&spec, &jailed, "x86_64").unwrap();
        assert_eq!(x86["serial"]["socket"], "/work/console.sock");
        assert_eq!(x86["console"]["mode"], "Off");
    }

    #[test]
    fn windows_boots_firmware_on_the_uart() {
        let mut windows = spec();
        windows.guest_os = GuestOs::Windows;
        windows.cpu.vcpus = 4;
        windows.memory.mib = 8192;
        let vm = vm_config(&windows, &config(), "aarch64").unwrap();
        assert_eq!(vm["payload"], json!({ "firmware": DEFAULT_FIRMWARE }));
        assert_eq!(vm["cpus"], json!({ "boot_vcpus": 4, "max_vcpus": 4 }));
        assert_eq!(vm["memory"]["size"], 8192 * 1024 * 1024u64);
        assert_eq!(vm.get("tpm"), None);
        assert!(
            vm["disks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|disk| disk["direct"] == false && disk.get("num_queues").is_none())
        );
        assert_eq!(vm["net"][0]["num_queues"], 2);
        assert_eq!(vm["serial"]["file"], "console.pipe");
        assert_eq!(vm["console"]["mode"], "Off");

        let x86 = vm_config(&windows, &config(), "x86_64").unwrap();
        assert_eq!(x86["cpus"]["kvm_hyperv"], true);
    }

    /// Cloud Hypervisor masks SVM and VMX unless told otherwise, and a
    /// restore cannot change what the guest was shown.
    #[test]
    fn a_cpu_template_hides_bits_and_caps_the_address_width() {
        let mut masked = spec();
        masked
            .cpu
            .template
            .clear(0x7, 0, crate::Register::Ebx, 1 << 16)
            .clear(0x7, 0, crate::Register::Edx, 1 << 24)
            .clear(0x1, 0, crate::Register::Ecx, 1 << 12)
            .set_physical_address_bits(40)
            .set_arch_capabilities(1);
        let vm = vm_config(&masked, &config(), "x86_64").unwrap();
        assert_eq!(
            vm["cpus"]["features"]["cpuid_masks"],
            json!([
                { "function": 1, "index": 0, "ecx": 1 << 12 },
                { "function": 7, "index": 0, "ebx": 1 << 16, "edx": 1 << 24 },
            ])
        );
        assert_eq!(vm["cpus"]["max_phys_bits"], 40);
        masked.cpu.template.set_physical_address_bits(48);
        let wide = vm_config(&masked, &config(), "x86_64").unwrap();
        assert_eq!(wide["cpus"]["max_phys_bits"], 46);
        assert!(vm_config(&masked, &config(), "aarch64").is_err());
        let plain = vm_config(&spec(), &config(), "x86_64").unwrap();
        assert!(plain["cpus"].get("features").is_none());
        assert!(plain["cpus"].get("max_phys_bits").is_none());
    }

    #[test]
    fn nested_virtualization_is_asked_for_and_kept_across_a_restore() {
        assert_eq!(
            vm_config(&spec(), &config(), "x86_64").unwrap()["cpus"].get("nested"),
            None
        );
        let mut nested = spec();
        nested.is_nested_virt_enabled = true;
        let mut snapshot = vm_config(&nested, &config(), "x86_64").unwrap();
        assert_eq!(snapshot["cpus"]["nested"], true);
        assert!(vm_config(&nested, &config(), "aarch64").is_err());
        retarget(&mut snapshot, &nested).unwrap();
        assert!(matches!(
            retarget(&mut snapshot, &spec()),
            Err(Error::Snapshot(_))
        ));
        let mut plain = vm_config(&spec(), &config(), "x86_64").unwrap();
        assert!(retarget(&mut plain, &nested).is_err());
    }

    #[test]
    fn a_named_firmware_replaces_the_nodes() {
        let mut uefi = spec();
        uefi.boot = Boot::Firmware {
            firmware: Some("/opt/OVMF.fd".into()),
        };
        let vm = vm_config(&uefi, &config(), "aarch64").unwrap();
        assert_eq!(vm["payload"], json!({ "firmware": "/opt/OVMF.fd" }));
    }

    #[test]
    fn what_it_cannot_run_is_refused_by_name() {
        let mut windows = spec();
        windows.guest_os = GuestOs::Windows;
        windows.memory.mib = 4095;
        assert!(matches!(
            vm_config(&windows, &config(), "aarch64"),
            Err(Error::Unsupported { .. })
        ));
        windows.memory.mib = 4096;
        windows.cpu.vcpus = 1;
        assert!(vm_config(&windows, &config(), "aarch64").is_err());
        assert!(vm_config(&spec(), &config(), "riscv64").is_err());
    }

    /// A warm snapshot is restored by every sandbox of its template, each on
    /// its own tap.
    #[test]
    fn a_restore_takes_its_own_tap_and_refuses_another_shape() {
        let mut snapshot = vm_config(&spec(), &config(), "aarch64").unwrap();
        snapshot["net"][0]["tap"] = json!("btwarm");
        let mut mine = spec();
        mine.devices.net.as_mut().unwrap().tap = "bt12".into();
        retarget(&mut snapshot, &mine).unwrap();
        assert_eq!(snapshot["net"][0]["tap"], "bt12");
        // The guest keeps the MAC it was snapshotted with.
        assert_eq!(snapshot["net"][0]["mac"], "06:00:0a:00:00:1e");

        mine.memory.mib = 2048;
        assert!(matches!(
            retarget(&mut snapshot, &mine),
            Err(Error::Snapshot(_))
        ));
    }

    fn limited() -> burrow_common::bandwidth::Bandwidth {
        burrow_common::bandwidth::Bandwidth {
            egress: burrow_common::bandwidth::Limit {
                bytes_per_sec: 12_500_000,
                burst_bytes: 1_250_000,
            },
            ingress: burrow_common::bandwidth::Limit {
                bytes_per_sec: 1_000_000,
                burst_bytes: 100_000,
            },
        }
    }

    /// Ingress limits what the guest receives, Cloud Hypervisor's rx queue,
    /// and egress what it transmits.
    #[test]
    fn each_direction_limits_its_own_queue() {
        let mut limited_spec = spec();
        limited_spec.devices.net.as_mut().unwrap().bandwidth = limited();
        let vm = vm_config(&limited_spec, &config(), "aarch64").unwrap();
        assert_eq!(
            vm["net"][0]["tx_rate_limiter_config"],
            json!({ "bandwidth": { "size": 1_250_000, "refill_time": 100 } })
        );
        assert_eq!(
            vm["net"][0]["rx_rate_limiter_config"],
            json!({ "bandwidth": { "size": 100_000, "refill_time": 100 } })
        );
        assert!(vm["net"][0].get("rate_limiter_config").is_none());
    }

    /// A restore takes the restoring sandbox's limits, whatever the snapshot
    /// was taken with: a warm snapshot has none, and a fork's source may have
    /// had others. An unlimited NIC keeps limiters with no bucket, to fill
    /// while it runs.
    #[test]
    fn a_restore_takes_its_own_limits() {
        let mut snapshot = vm_config(&spec(), &config(), "aarch64").unwrap();
        let mut mine = spec();
        mine.devices.net.as_mut().unwrap().bandwidth = limited();
        retarget(&mut snapshot, &mine).unwrap();
        assert_eq!(
            snapshot["net"][0]["rx_rate_limiter_config"]["bandwidth"]["size"],
            100_000
        );
        let unlimited = spec();
        retarget(&mut snapshot, &unlimited).unwrap();
        assert_eq!(snapshot["net"][0]["rx_rate_limiter_config"], json!({}));
        assert_eq!(snapshot["net"][0]["tx_rate_limiter_config"], json!({}));
    }

    fn disk_limited() -> burrow_common::diskio::DiskIo {
        burrow_common::diskio::DiskIo {
            bytes: burrow_common::diskio::Limit {
                per_sec: 50_000_000,
                burst: 25_000_000,
            },
            ops: burrow_common::diskio::Limit::default(),
        }
    }

    /// Every disk takes a limiter of its own, an unlimited one with no
    /// buckets to fill later, and a restore takes the restoring sandbox's
    /// limits over the snapshot's.
    #[test]
    fn each_disk_is_limited_apart() {
        let mut limited_spec = spec();
        limited_spec.devices.disk_io = disk_limited();
        let mut snapshot = vm_config(&limited_spec, &config(), "aarch64").unwrap();
        for disk in snapshot["disks"].as_array().unwrap() {
            assert_eq!(
                disk["rate_limiter_config"],
                json!({ "bandwidth": { "size": 25_000_000, "refill_time": 500 } })
            );
            assert!(disk.get("rate_limit_group").is_none());
        }
        retarget(&mut snapshot, &spec()).unwrap();
        for disk in snapshot["disks"].as_array().unwrap() {
            assert_eq!(disk["rate_limiter_config"], json!({}));
        }
        retarget(&mut snapshot, &limited_spec).unwrap();
        assert_eq!(
            snapshot["disks"][1]["rate_limiter_config"]["bandwidth"]["size"],
            25_000_000
        );
    }

    /// A snapshot from before the console pipe names a console file a jailed
    /// VMM cannot open.
    #[test]
    fn a_restore_refuses_a_console_written_to_a_file() {
        let mut snapshot = vm_config(&spec(), &config(), "x86_64").unwrap();
        snapshot["serial"]["file"] = json!("console.log");
        assert!(matches!(
            retarget(&mut snapshot, &spec()),
            Err(Error::Snapshot(_))
        ));
    }

    /// A Windows guest's hotplug region is ACPI DIMM slots, whose additions
    /// a snapshot records in its memory size.
    #[test]
    fn windows_memory_plugs_over_acpi() {
        let mut windows = spec();
        windows.guest_os = GuestOs::Windows;
        windows.cpu.vcpus = 2;
        windows.memory.mib = 4096;
        windows.memory.hotplug_mib = 4096;
        let mut snapshot = vm_config(&windows, &config(), "x86_64").unwrap();
        assert_eq!(snapshot["memory"]["hotplug_method"], "Acpi");
        assert_eq!(snapshot["memory"]["hotplug_size"], 4096 * MIB);
        snapshot["memory"]["size"] = json!(6144 * MIB);
        assert!(retarget(&mut snapshot.clone(), &windows).is_err());
        windows.memory.plugged_mib = 2048;
        retarget(&mut snapshot, &windows).unwrap();
    }

    /// A restore talks to its own sandbox's TPM, and only a guest that had
    /// one is given one.
    #[test]
    fn a_restore_takes_its_own_tpm() {
        let tpm = |dir: &str| crate::TpmSpec {
            swtpm: "swtpm".into(),
            dir: dir.into(),
            uid: 300_000,
        };
        let mut windows = spec();
        windows.guest_os = GuestOs::Windows;
        windows.cpu.vcpus = 2;
        windows.memory.mib = 4096;
        windows.devices.tpm = Some(tpm("/var/lib/burrow/tpm/sbx_a"));
        let mut snapshot = vm_config(&windows, &config(), "x86_64").unwrap();
        windows.devices.tpm = Some(tpm("/var/lib/burrow/tpm/sbx_b"));
        retarget(&mut snapshot, &windows).unwrap();
        assert_eq!(
            snapshot["tpm"]["socket"],
            "/var/lib/burrow/tpm/sbx_b/swtpm.sock"
        );
        windows.devices.tpm = None;
        assert!(retarget(&mut snapshot.clone(), &windows).is_err());
        let mut plain = vm_config(&windows, &config(), "x86_64").unwrap();
        windows.devices.tpm = Some(tpm("/var/lib/burrow/tpm/sbx_b"));
        assert!(retarget(&mut plain, &windows).is_err());
    }

    /// The display listens in the working directory, so a restore in another
    /// sandbox's directory serves its own, and only a guest that had one is
    /// given one.
    #[test]
    fn a_display_is_relative_and_kept_across_a_restore() {
        let mut windows = spec();
        windows.guest_os = GuestOs::Windows;
        windows.cpu.vcpus = 2;
        windows.memory.mib = 4096;
        assert_eq!(
            vm_config(&windows, &config(), "x86_64")
                .unwrap()
                .get("display"),
            None
        );
        windows.devices.display = Some(crate::DisplaySpec {
            width: 1280,
            height: 800,
        });
        let mut snapshot = vm_config(&windows, &config(), "x86_64").unwrap();
        assert_eq!(
            snapshot["display"],
            json!({ "width": 1280, "height": 800, "socket": "display.sock" })
        );
        retarget(&mut snapshot, &windows).unwrap();
        let mut headless = windows.clone();
        headless.devices.display = None;
        assert!(matches!(
            retarget(&mut snapshot.clone(), &headless),
            Err(Error::Snapshot(_))
        ));
        let mut plain = vm_config(&headless, &config(), "x86_64").unwrap();
        assert!(retarget(&mut plain, &windows).is_err());
    }

    /// The TPM socket is named by its absolute path, which a jail binds in.
    #[test]
    fn a_tpm_socket_is_named_by_its_path() {
        let mut windows = spec();
        windows.guest_os = GuestOs::Windows;
        windows.cpu.vcpus = 2;
        windows.memory.mib = 4096;
        windows.devices.tpm = Some(crate::TpmSpec {
            swtpm: "swtpm".into(),
            dir: "/var/lib/burrow/tpm/sbx_a".into(),
            uid: 300_000,
        });
        let vm = vm_config(&windows, &config(), "x86_64").unwrap();
        assert_eq!(
            vm["tpm"],
            json!({ "socket": "/var/lib/burrow/tpm/sbx_a/swtpm.sock" })
        );
        assert_eq!(
            vm_config(&spec(), &config(), "x86_64").unwrap().get("tpm"),
            None
        );
    }
}
