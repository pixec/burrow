//! QEMU as a [`crate::Vm`] backend, driven over QMP.
//!
//! QEMU is started with the whole machine on its command line
//! ([`machine::Machine`]) and a QMP monitor socket, and everything after that
//! is QMP: pause, resume, snapshots, hotplug and limits. It boots the same
//! Linux template the other backends do, its kernel and its disks in the
//! same order, and Windows from QEMU's edk2 build with a TPM from swtpm.
//!
//! A snapshot is a migration to a file, in QEMU's `mapped-ram` layout: every
//! RAM page at a fixed offset, zero pages left as holes, and the device
//! state after them. It is the memory half of the [`crate::Layout`], sealed
//! and uploaded like any other backend's; the state half is the machine,
//! from which a restore starts QEMU again to load the file. QEMU reads the
//! whole file in before the guest runs: no chains and no memory served on
//! demand.
//!
//! QEMU opens nothing the node has to grant it: its tap, vhost-net and
//! vhost-vsock descriptors are inherited, and its snapshot files are passed
//! over QMP. With a [`ChJail`] it runs confined as Cloud Hypervisor does,
//! under its own seccomp filter (`-sandbox`) as well.

pub mod machine;
mod qmp;
mod shape;
mod vsock;

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::cgroup::Cgroup;
use crate::cloud_hypervisor::{ChJail, jail};
use crate::error::{Error, Result};
use crate::machine::Machine as _;
use crate::process::{Output, VmmProcess};
use crate::{DriveSpec, Hypervisor, MachineSpec, VSOCK_UDS};

pub use machine::Accel;
use machine::{Arch, Drive, HotCpu, Launch, Machine, QMP_SOCK, VNC_SOCK};
use qmp::Qmp;

/// The machine a snapshot is of, as JSON.
pub const STATE_FILE: &str = "snapshot.qemu-state";
/// The migration stream: guest memory and device state.
pub const MEMORY_FILE: &str = "snapshot.qemu-memory";
/// Where the node image installs QEMU's firmware and keymaps.
pub const DEFAULT_DATA_DIR: &str = "/usr/local/share/qemu";
const CONSOLE_PIPE: &str = "console.pipe";
const CONSOLE_SOCK: &str = "console.sock";
const VMM_LOG: &str = "vmm.log";
/// Where a sealed snapshot's stream is written to and unsealed from, in the
/// tmpfs.
const STREAM: &str = "qemu-stream";
/// The fd set a snapshot's file is passed to QEMU in.
const FDSET: u64 = 1;
const POLL: Duration = Duration::from_millis(2);
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a migration to or from a file may take: a large guest's memory
/// through the disk.
const MIGRATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How long a guest gets to give back a vCPU it is asked to.
const UNPLUG_TIMEOUT: Duration = Duration::from_secs(10);

/// How this node runs QEMU.
#[derive(Debug, Clone)]
pub struct QemuConfig {
    pub bin: PathBuf,
    /// QEMU's firmware and keymaps: `-L`.
    pub data_dir: PathBuf,
    pub accel: Accel,
    /// Confines QEMU. `None` runs it as the daemon runs.
    pub jail: Option<ChJail>,
}

impl QemuConfig {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self {
            bin: bin.into(),
            data_dir: DEFAULT_DATA_DIR.into(),
            accel: Accel::Kvm,
            jail: None,
        }
    }

    /// The edk2 build a guest without a kernel boots.
    pub fn firmware(&self) -> PathBuf {
        self.data_dir.join(match std::env::consts::ARCH {
            "aarch64" => "edk2-aarch64-code.fd",
            _ => "edk2-x86_64-code.fd",
        })
    }

    /// The UEFI variable store a firmware-booted guest starts from.
    fn vars_template(&self) -> PathBuf {
        self.data_dir.join(match std::env::consts::ARCH {
            "aarch64" => "edk2-arm-vars.fd",
            _ => "edk2-i386-vars.fd",
        })
    }
}

/// What QEMU `--version` printed, as Burrow names a VMM build, with the
/// machine burrowd builds and how it runs it: a snapshot restores only into
/// the machine that wrote it, so a change to either changes the version.
/// `QEMU emulator version 11.1.4 (burrow.0+b914dd72)` is
/// `v11.1.4-burrow.0+b914dd72.q35-<digest>`.
pub fn version(output: &str, accel: Accel) -> String {
    let line = output.lines().next().unwrap_or_default();
    let Some(release) = line
        .strip_prefix("QEMU emulator version ")
        .and_then(|rest| rest.split_whitespace().next())
    else {
        return String::new();
    };
    let build = line
        .rsplit_once('(')
        .and_then(|(_, build)| build.strip_suffix(')'))
        .unwrap_or("upstream");
    let Ok(arch) = Arch::host() else {
        return String::new();
    };
    let mut version = format!(
        "v{release}-{build}.{}-{}",
        arch.machine_type(),
        machine_digest()
    );
    if accel == Accel::Tcg {
        version.push_str(".tcg");
    }
    version
}

/// A digest of the command line burrowd builds for a reference machine with
/// every kind of device, which changes with any change to how a machine is
/// built.
fn machine_digest() -> String {
    let mut spec = MachineSpec::new("digest", "/", crate::Backend::Qemu(QemuConfig::new("qemu")));
    spec.cpu.vcpus = 2;
    spec.cpu.max_vcpus = 4;
    spec.memory.hotplug_mib = 1024;
    spec.devices.drives = vec![DriveSpec::root_rw("rootfs.ext4")];
    spec.devices.net = Some(crate::NetSpec {
        tap: "tap".into(),
        guest_mac: Some("06:00:00:00:00:01".into()),
        bandwidth: Default::default(),
    });
    spec.devices.is_vsock_enabled = true;
    spec.devices.display = Some(crate::DisplaySpec {
        width: 1280,
        height: 800,
    });
    let launch = Launch {
        data_dir: Path::new(DEFAULT_DATA_DIR),
        tap_fds: &[3, 4],
        vhost_fds: &[5, 6],
        vsock: Some((3, 7)),
        tpm_socket: Some("tpm.sock".into()),
        console: crate::ConsoleSpec::Captured,
        disk_io: Default::default(),
        plugged_mib: 0,
        is_incoming: true,
    };
    let args = Machine::of(&spec, Accel::Kvm, Path::new("firmware.fd"))
        .map(|machine| machine.args(&launch).join(" "))
        .unwrap_or_default();
    let hash = args.bytes().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{:08x}", hash as u32 ^ (hash >> 32) as u32)
}

/// What a snapshot's state half holds.
#[derive(Serialize, Deserialize)]
struct Saved {
    machine: Machine,
}

/// A running (or paused) QEMU VM.
pub struct QemuVm {
    process: VmmProcess,
    qmp: Qmp,
    workdir: PathBuf,
    jail: Option<ChJail>,
    machine: std::sync::Mutex<Machine>,
    boot_latency: Duration,
    phases: crate::Phases,
    console_in: Option<tokio::net::unix::OwnedWriteHalf>,
    console: Option<crate::console::Capture>,
    tpm: Option<crate::TpmSpec>,
    vsock: Option<JoinHandle<()>>,
    display: Option<crate::rfb::display::Display>,
    disk_io: burrow_common::diskio::DiskIo,
    tap: Option<String>,
    seal: Option<crate::sealed::Sealer>,
    /// The most memory a snapshot of it holds, in MiB.
    snapshot_mib: u32,
}

impl Drop for QemuVm {
    fn drop(&mut self) {
        if let Some(console) = &self.console {
            console.abort();
        }
        if let Some(vsock) = &self.vsock {
            vsock.abort();
        }
    }
}

impl QemuVm {
    pub(crate) async fn boot(spec: MachineSpec, config: QemuConfig) -> Result<Self> {
        let started = Instant::now();
        let mut phases = crate::Phases::start();
        mount_scratch(&spec, &config)?;
        let machine = Machine::of(&spec, config.accel, &config.firmware())?;
        if let machine::Boot::Firmware { .. } = machine.boot {
            vars(&spec.workdir, &config).await?;
        }
        if let Some(tpm) = &spec.devices.tpm {
            crate::swtpm::start(tpm, true).await?;
        }
        let spawned = Self::spawn(&spec, &config, machine, false, &mut phases).await;
        let mut vm = without_tpm_on_error(&spec, spawned).await?;
        if let Err(err) = vm.attach(&spec).await {
            vm.stop().await;
            return Err(err);
        }
        phases.mark("attach");
        vm.boot_latency = started.elapsed();
        vm.phases = phases;
        tracing::info!(
            vm_id = spec.vm_id,
            pid = vm.pid(),
            latency_ms = vm.boot_latency.as_millis() as u64,
            "qemu vm started"
        );
        Ok(vm)
    }

    pub(crate) async fn restore(
        spec: MachineSpec,
        config: QemuConfig,
        resume: bool,
    ) -> Result<Self> {
        let started = Instant::now();
        let mut phases = crate::Phases::start();
        mount_scratch(&spec, &config)?;
        let saved: Saved =
            serde_json::from_slice(&tokio::fs::read(spec.workdir.join(STATE_FILE)).await?)?;
        let machine = saved.machine;
        if machine.accel != config.accel {
            return Err(Error::Snapshot(format!(
                "the snapshot was taken under {} and this node runs QEMU under {}",
                machine.accel.as_str(),
                config.accel.as_str()
            )));
        }
        machine.check_restore(&spec)?;
        if let machine::Boot::Firmware { .. } = machine.boot {
            vars(&spec.workdir, &config).await?;
        }
        let stream = open_stream(&spec).await?;
        phases.mark("unseal");
        if let Some(tpm) = &spec.devices.tpm {
            crate::swtpm::start(tpm, false).await?;
        }
        let spawned = Self::spawn(&spec, &config, machine, true, &mut phases).await;
        let mut vm = without_tpm_on_error(&spec, spawned).await?;
        let loaded = async {
            vm.migrate_in(stream.file).await?;
            phases.mark("load");
            vm.attach(&spec).await?;
            if resume {
                vm.resume().await?;
            }
            Ok::<_, Error>(())
        }
        .await;
        if let Some(unsealed) = stream.unsealed {
            let _ = tokio::fs::remove_file(unsealed).await;
        }
        if let Err(err) = loaded {
            vm.stop().await;
            return Err(err);
        }
        vm.boot_latency = started.elapsed();
        vm.phases = phases;
        tracing::info!(
            vm_id = spec.vm_id,
            latency_ms = vm.boot_latency.as_millis() as u64,
            "qemu vm restored from snapshot"
        );
        Ok(vm)
    }

    /// Starts QEMU inside the VM's cgroup, jailed where the node jails it,
    /// with the machine's descriptors open in it, and connects to its
    /// monitor.
    async fn spawn(
        spec: &MachineSpec,
        config: &QemuConfig,
        machine: Machine,
        is_incoming: bool,
        phases: &mut crate::Phases,
    ) -> Result<Self> {
        if !config.bin.exists() {
            return Err(Error::BinaryNotFound(config.bin.clone()));
        }
        tokio::fs::create_dir_all(&spec.workdir).await?;
        crate::guest::clear_stale_sockets(&spec.workdir).await?;
        for socket in [QMP_SOCK, VNC_SOCK, CONSOLE_SOCK] {
            crate::cloud_hypervisor::remove_if_present(&spec.workdir.join(socket)).await?;
        }
        let console =
            crate::cloud_hypervisor::capture_console(&spec.workdir, config.jail.as_ref()).await?;
        let fds = Fds::open(spec, &machine, config)?;
        let tpm_socket = spec.devices.tpm.as_ref().map(crate::swtpm::socket);
        let launch = Launch {
            data_dir: &config.data_dir,
            tap_fds: &raw(&fds.taps),
            vhost_fds: &raw(&fds.vhosts),
            vsock: fds
                .vsock
                .as_ref()
                .map(|vsock| (vsock.cid, vsock.device.as_raw_fd())),
            tpm_socket: tpm_socket.clone(),
            console: spec.devices.console,
            disk_io: spec.devices.disk_io,
            plugged_mib: spec.memory.plugged_mib,
            is_incoming,
        };
        let qemu_args = machine.args(&launch);
        let mut read_only = machine.host_files(&config.data_dir);
        read_only.extend(tpm_socket);
        let (program, args): (&Path, Vec<std::ffi::OsString>) = match &config.jail {
            None => (&config.bin, qemu_args.into_iter().map(Into::into).collect()),
            Some(jail) => (
                &jail.helper,
                jail::Plan {
                    workdir: std::path::absolute(&spec.workdir)?,
                    uid: jail.uid,
                    gid: jail.gid,
                    read_only,
                    program: config.bin.clone(),
                    args: qemu_args,
                }
                .helper_args(),
            ),
        };
        let cgroup = Cgroup::for_vm(
            spec.cgroup_root.as_deref(),
            &spec.vm_id,
            &spec.limits,
            spec.is_limits_required,
        )?;
        let log = spec.workdir.join(VMM_LOG);
        phases.mark("prespawn");
        let child = crate::child::spawn_logged_keeping(
            program,
            &args,
            &spec.workdir,
            cgroup.as_ref().map(Cgroup::path),
            &log,
            &fds.all(),
        )
        .await;
        let cid = fds.vsock.as_ref().map(|vsock| vsock.cid);
        drop(fds);
        let mut process = VmmProcess::new(child?, Output::Log(log), cgroup);
        phases.mark("spawn");
        let socket = spec.workdir.join(QMP_SOCK);
        let qmp = async {
            process.wait_for_socket(&socket).await?;
            Qmp::connect(&socket).await
        }
        .await;
        let qmp = match qmp {
            Ok(qmp) => qmp,
            Err(err) => {
                let _ = process.kill().await;
                return Err(explain(&process, err).await);
            }
        };
        phases.mark("qmp_ready");
        let vsock = match cid {
            Some(cid) => match vsock::serve(&spec.workdir.join(VSOCK_UDS), cid) {
                Ok(bridge) => Some(bridge),
                Err(err) => {
                    let _ = process.kill().await;
                    return Err(err);
                }
            },
            None => None,
        };
        Ok(Self {
            process,
            qmp,
            workdir: spec.workdir.clone(),
            jail: config.jail.clone(),
            machine: std::sync::Mutex::new(machine),
            boot_latency: Duration::ZERO,
            phases: crate::Phases::default(),
            console_in: None,
            console,
            tpm: spec.devices.tpm.clone(),
            vsock,
            display: None,
            disk_io: spec.devices.disk_io,
            tap: spec.devices.net.as_ref().map(|net| net.tap.clone()),
            seal: spec.seal.clone(),
            snapshot_mib: spec.memory.mib + spec.memory.hotplug_mib,
        })
    }

    /// Connects what the node serves of a started VM: its display, its
    /// interactive console and its NIC's limits.
    async fn attach(&mut self, spec: &MachineSpec) -> Result<()> {
        if let Some(display) = spec.devices.display {
            self.display = Some(crate::rfb::display::Display::open(
                Box::new(VncSource(self.workdir.join(VNC_SOCK))),
                display,
                &self.workdir.join(crate::DISPLAY_UDS),
                &spec.vm_id,
            )?);
        }
        if spec.devices.console == crate::ConsoleSpec::Interactive {
            self.attach_console().await?;
        }
        if let Some(net) = &spec.devices.net
            && !net.bandwidth.is_unlimited()
        {
            shape::apply(&net.tap, &net.bandwidth).await?;
        }
        Ok(())
    }

    /// Loads the migration stream in `file` into a QEMU started to wait for
    /// one, and waits for it to arrive whole.
    async fn migrate_in(&self, file: std::fs::File) -> Result<()> {
        self.set_capabilities().await?;
        self.qmp
            .execute_with_fds(
                "add-fd",
                Some(json!({ "fdset-id": FDSET })),
                &[file.as_raw_fd()],
            )
            .await?;
        drop(file);
        self.qmp
            .run(
                "migrate-incoming",
                json!({ "uri": format!("file:/dev/fdset/{FDSET}") }),
            )
            .await?;
        let finished = self.wait_for_migration().await;
        let _ = self
            .qmp
            .run("remove-fd", json!({ "fdset-id": FDSET }))
            .await;
        finished
    }

    async fn set_capabilities(&self) -> Result<()> {
        self.qmp
            .run(
                "migrate-set-capabilities",
                json!({ "capabilities": [{ "capability": "mapped-ram", "state": true }] }),
            )
            .await
    }

    async fn wait_for_migration(&self) -> Result<()> {
        let deadline = Instant::now() + MIGRATION_TIMEOUT;
        loop {
            let status = self.qmp.execute("query-migrate", None).await?;
            match status["status"].as_str() {
                Some("completed") => return Ok(()),
                Some("failed" | "cancelled") => {
                    return Err(Error::Snapshot(format!(
                        "the migration {}: {}",
                        status["status"].as_str().unwrap_or_default(),
                        status["error-desc"].as_str().unwrap_or("no reason given")
                    )));
                }
                _ if Instant::now() >= deadline => {
                    return Err(Error::Timeout {
                        what: "QEMU's migration to finish".into(),
                        timeout_ms: MIGRATION_TIMEOUT.as_millis() as u64,
                    });
                }
                _ => tokio::time::sleep(POLL).await,
            }
        }
    }

    /// Kills QEMU and reaps it, stopping what the node served for it. A
    /// jailed one is asked through its helper, as Cloud Hypervisor's is.
    async fn stop(&mut self) {
        if let Some(console) = &self.console {
            console.abort();
        }
        if let Some(vsock) = &self.vsock {
            vsock.abort();
        }
        self.display = None;
        match (&self.jail, self.process.pid()) {
            (Some(_), Some(pid)) => {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid as i32),
                    nix::sys::signal::Signal::SIGTERM,
                );
                let _ = self.process.wait().await;
            }
            _ => {
                let _ = self.process.kill().await;
            }
        }
        if let Some(tpm) = &self.tpm {
            crate::swtpm::stop(tpm, true).await;
        }
        if self.seal.is_some() {
            crate::scratch::unmount(&self.workdir);
        }
    }

    /// Hands this VM, restored to wait paused, to the sandbox whose working
    /// directory its own was just renamed to. Its sockets moved with the
    /// directory, and QEMU addresses nothing by the old name.
    pub fn move_to(&mut self, workdir: PathBuf, seal: Option<crate::sealed::Sealer>) {
        self.process.move_console(&workdir);
        if let Some(console) = &self.console {
            console.move_to(&workdir);
        }
        self.workdir = workdir;
        self.seal = seal;
    }

    async fn attach_console(&mut self) -> Result<()> {
        let path = self.workdir.join(CONSOLE_SOCK);
        let deadline = Instant::now() + SOCKET_TIMEOUT;
        let stream = loop {
            match tokio::net::UnixStream::connect(&path).await {
                Ok(stream) => break stream,
                Err(_) if Instant::now() < deadline => tokio::time::sleep(POLL).await,
                Err(err) => return Err(err.into()),
            }
        };
        let (output, input) = stream.into_split();
        if let Some(console) = self.console.take() {
            console.abort();
        }
        self.console = Some(crate::console::capture(&self.workdir, vec![output])?);
        self.console_in = Some(input);
        Ok(())
    }

    /// Plugs vCPUs in until the guest has `vcpus`.
    async fn plug_vcpus(&self, vcpus: u32) -> Result<()> {
        let (current, accel) = {
            let machine = self.machine.lock().unwrap();
            (machine.current_vcpus(), machine.accel)
        };
        for index in current..vcpus {
            let cpu = HotCpu::new(index, accel);
            self.qmp.run("device_add", cpu.device()).await?;
            self.machine.lock().unwrap().hot_cpus.push(cpu);
        }
        Ok(())
    }

    /// Asks the guest to give back vCPUs, the last plugged first, until it
    /// has `vcpus`, and waits for each to go.
    async fn unplug_vcpus(&self, vcpus: u32) -> Result<()> {
        loop {
            let last = {
                let machine = self.machine.lock().unwrap();
                if machine.current_vcpus() <= vcpus {
                    return Ok(());
                }
                match machine.hot_cpus.last() {
                    Some(cpu) => cpu.id.clone(),
                    None => {
                        return Err(self.unsupported("take away the vcpus a guest booted with"));
                    }
                }
            };
            self.qmp.run("device_del", json!({ "id": last })).await?;
            let deadline = Instant::now() + UNPLUG_TIMEOUT;
            while self.has_device(&last).await? {
                if Instant::now() >= deadline {
                    return Err(Error::Timeout {
                        what: format!("the guest to give back {last}"),
                        timeout_ms: UNPLUG_TIMEOUT.as_millis() as u64,
                    });
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            self.machine.lock().unwrap().hot_cpus.pop();
        }
    }

    async fn has_device(&self, id: &str) -> Result<bool> {
        let cpus = self.qmp.execute("query-hotpluggable-cpus", None).await?;
        Ok(cpus.as_array().into_iter().flatten().any(|cpu| {
            cpu["qom-path"]
                .as_str()
                .is_some_and(|path| path.ends_with(&format!("/{id}")))
        }))
    }
}

/// Where QEMU's VNC server is, for the display to read.
struct VncSource(PathBuf);

impl crate::rfb::display::Source for VncSource {
    fn connect(
        &self,
    ) -> std::io::Result<(
        crate::rfb::client::Reader,
        crate::rfb::client::Writer,
        (u32, u32),
    )> {
        let stream = std::os::unix::net::UnixStream::connect(&self.0)?;
        crate::rfb::client::connect(
            crate::rfb::client::Stream::Unix(stream),
            &crate::rfb::client::Login::Open,
            true,
        )
    }

    fn needs_keeper(&self) -> bool {
        false
    }

    /// QEMU passes a size a client asks for to the guest's GPU as its
    /// preferred mode.
    fn reconfigure(&self, (width, height): (u32, u32), writer: &mut crate::rfb::client::Writer) {
        if let Err(err) = writer.set_size(width, height) {
            tracing::debug!(%err, width, height, "the guest's display was not resized");
        }
    }
}

/// The descriptors QEMU is started with: its tap's queues, vhost-net for
/// each, and the vhost-vsock device its CID is set on.
struct Fds {
    taps: Vec<OwnedFd>,
    vhosts: Vec<OwnedFd>,
    vsock: Option<vsock::Reserved>,
}

impl Fds {
    fn open(spec: &MachineSpec, machine: &Machine, config: &QemuConfig) -> Result<Self> {
        let (taps, vhosts) = match (&spec.devices.net, &machine.net) {
            (Some(net), Some(nic)) => {
                let taps = open_taps(&net.tap, nic.queue_pairs as usize)?;
                let vhosts = match config.accel {
                    Accel::Kvm => open_vhosts(taps.len())?,
                    Accel::Tcg => Vec::new(),
                };
                (taps, vhosts)
            }
            _ => (Vec::new(), Vec::new()),
        };
        let vsock = match machine.has_vsock {
            true => Some(vsock::reserve()?),
            false => None,
        };
        Ok(Self {
            taps,
            vhosts,
            vsock,
        })
    }

    fn all(&self) -> Vec<i32> {
        let mut all = raw(&self.taps);
        all.extend(raw(&self.vhosts));
        all.extend(self.vsock.as_ref().map(|vsock| vsock.device.as_raw_fd()));
        all
    }
}

fn raw(fds: &[OwnedFd]) -> Vec<i32> {
    fds.iter().map(|fd| fd.as_raw_fd()).collect()
}

#[cfg(target_os = "linux")]
fn open_taps(tap: &str, pairs: usize) -> Result<Vec<OwnedFd>> {
    Ok(jail::open_tap(tap, pairs)?)
}

#[cfg(not(target_os = "linux"))]
fn open_taps(_tap: &str, _pairs: usize) -> Result<Vec<OwnedFd>> {
    Err(Error::Unsupported {
        hypervisor: Hypervisor::Qemu,
        what: "attach a tap off Linux",
    })
}

/// A vhost-net device per queue pair, so the kernel moves the NIC's packets;
/// none where the host has no vhost-net, and QEMU moves them itself.
fn open_vhosts(pairs: usize) -> Result<Vec<OwnedFd>> {
    if !Path::new("/dev/vhost-net").exists() {
        return Ok(Vec::new());
    }
    (0..pairs)
        .map(|_| {
            Ok(std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/vhost-net")?
                .into())
        })
        .collect()
}

/// A migration stream to load, and the unsealed copy of it to remove once
/// loaded.
struct Stream {
    file: std::fs::File,
    unsealed: Option<PathBuf>,
}

/// Opens the snapshot's stream for QEMU to read. Sealed memory is opened
/// into the tmpfs first, so it reaches no disk in the clear.
async fn open_stream(spec: &MachineSpec) -> Result<Stream> {
    let memory = spec.workdir.join(MEMORY_FILE);
    if !crate::sealed::is_sealed(&memory)? {
        return Ok(Stream {
            file: std::fs::File::open(&memory)?,
            unsealed: None,
        });
    }
    if spec.seal.is_none() {
        return Err(Error::Io(std::io::Error::other(
            "the memory is sealed and the restore was given no key for it",
        )));
    }
    let unsealed = crate::scratch::path(&spec.workdir).join(STREAM);
    let (from, to, keys) = (
        memory.clone(),
        unsealed.clone(),
        spec.restore.memory.keys.clone(),
    );
    tokio::task::spawn_blocking(move || crate::sealed::unseal(&from, &keys, &to))
        .await
        .map_err(std::io::Error::other)??;
    Ok(Stream {
        file: std::fs::File::open(&unsealed)?,
        unsealed: Some(unsealed),
    })
}

/// Mounts the tmpfs a VM sealing its memory snapshots through.
fn mount_scratch(spec: &MachineSpec, config: &QemuConfig) -> Result<()> {
    if spec.seal.is_some() {
        crate::scratch::mount(
            &spec.workdir,
            config.jail.as_ref().map(|jail| (jail.uid, jail.gid)),
            u64::from(spec.memory.mib + spec.memory.hotplug_mib) + 64,
        )?;
    }
    Ok(())
}

/// Gives a firmware-booted guest its UEFI variable store, from edk2's empty
/// one, the first time it boots here.
async fn vars(workdir: &Path, config: &QemuConfig) -> Result<()> {
    let path = workdir.join(machine::EFI_VARS);
    if !tokio::fs::try_exists(&path).await? {
        tokio::fs::copy(config.vars_template(), &path).await?;
    }
    if let Some(jail) = &config.jail {
        std::os::unix::fs::chown(&path, Some(jail.uid), Some(jail.gid))?;
    }
    Ok(())
}

/// Stops the TPM emulator started for a QEMU that did not start, and moves
/// it into the cgroup of one that did.
async fn without_tpm_on_error(spec: &MachineSpec, spawned: Result<QemuVm>) -> Result<QemuVm> {
    let Some(tpm) = &spec.devices.tpm else {
        return spawned;
    };
    match &spawned {
        Err(_) => crate::swtpm::stop(tpm, false).await,
        Ok(vm) => {
            if let (Some(cgroup), Some(pid)) = (vm.process.cgroup(), crate::swtpm::pid(tpm))
                && let Err(err) = cgroup.add(pid)
            {
                tracing::warn!(%err, pid, "could not move swtpm into the VM's cgroup");
            }
        }
    }
    spawned
}

/// An error with what QEMU logged about it, which is where QEMU says why.
async fn explain(process: &VmmProcess, err: Error) -> Error {
    let tail = process.output_tail(10).await;
    if tail.trim().is_empty() {
        return err;
    }
    match err {
        Error::Api {
            method,
            path,
            status,
            body,
        } => Error::Api {
            method,
            path,
            status,
            body: format!("{body}\n{tail}"),
        },
        Error::Io(io) => Error::Io(std::io::Error::new(io.kind(), format!("{io}\n{tail}"))),
        err => err,
    }
}

impl crate::machine::Machine for QemuVm {
    fn hypervisor(&self) -> Hypervisor {
        Hypervisor::Qemu
    }

    fn workdir(&self) -> &Path {
        &self.workdir
    }

    fn display(&self) -> Option<PathBuf> {
        self.display
            .as_ref()
            .map(|_| self.workdir.join(crate::DISPLAY_UDS))
    }

    fn set_scroll_inverted(&self, is_inverted: bool) {
        if let Some(display) = &self.display {
            display.set_scroll_inverted(is_inverted);
        }
    }

    fn boot_latency(&self) -> Duration {
        self.boot_latency
    }

    fn phases(&self) -> crate::Phases {
        self.phases.clone()
    }

    async fn pause(&self) -> Result<()> {
        self.qmp.run("stop", json!({})).await
    }

    async fn resume(&self) -> Result<()> {
        self.qmp.run("cont", json!({})).await
    }

    /// Migrates the **paused** VM into its layout: the stream to the memory
    /// file and the machine to the state file, each replaced by rename, so a
    /// sandbox restored from a warm snapshot never writes through a link to
    /// the template's (see [`crate::snapfile`]).
    ///
    /// A VM that seals its memory writes the stream to its tmpfs, under a
    /// memory ceiling raised by the guest's size for the while, and seals it
    /// from there into the working directory.
    async fn snapshot(&self) -> Result<()> {
        let memory = self.workdir.join(MEMORY_FILE);
        let stream = match self.seal {
            Some(_) => crate::scratch::path(&self.workdir).join(STREAM),
            None => self.workdir.join(format!("{MEMORY_FILE}.next")),
        };
        let raised = self
            .seal
            .as_ref()
            .and_then(|_| self.process.cgroup())
            .and_then(|cgroup| cgroup.raise_memory(self.snapshot_mib));
        let written = async {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&stream)?;
            self.set_capabilities().await?;
            self.qmp
                .execute_with_fds(
                    "add-fd",
                    Some(json!({ "fdset-id": FDSET })),
                    &[file.as_raw_fd()],
                )
                .await?;
            drop(file);
            let migrated = async {
                self.qmp
                    .run(
                        "migrate",
                        json!({ "uri": format!("file:/dev/fdset/{FDSET}") }),
                    )
                    .await?;
                self.wait_for_migration().await
            }
            .await;
            let _ = self
                .qmp
                .run("remove-fd", json!({ "fdset-id": FDSET }))
                .await;
            migrated?;
            let saved = Saved {
                machine: self.machine.lock().unwrap().clone(),
            };
            let state = self.workdir.join(format!("{STATE_FILE}.next"));
            tokio::fs::write(&state, serde_json::to_vec(&saved)?).await?;
            tokio::fs::rename(&state, self.workdir.join(STATE_FILE)).await?;
            match &self.seal {
                Some(sealer) => {
                    let (stream, memory, sealer) = (stream.clone(), memory.clone(), sealer.clone());
                    tokio::task::spawn_blocking(move || {
                        let map = crate::sealed::full_map(&stream)?;
                        crate::sealed::seal(
                            &stream,
                            &map,
                            &memory,
                            &sealer,
                            &crate::sealed::Zeroes::All,
                        )
                    })
                    .await
                    .map_err(std::io::Error::other)??;
                }
                None => tokio::fs::rename(&stream, &memory).await?,
            }
            for name in [STATE_FILE, MEMORY_FILE] {
                crate::snapfile::restrict(&self.workdir.join(name)).await?;
            }
            Ok::<_, Error>(())
        }
        .await;
        let _ = tokio::fs::remove_file(&stream).await;
        drop(raised);
        written
    }

    async fn kill(mut self) -> Result<()> {
        self.stop().await;
        let _ = tokio::fs::remove_file(self.workdir.join(QMP_SOCK)).await;
        self.process.release_cgroup();
        Ok(())
    }

    async fn console_tail(&self, lines: usize) -> String {
        crate::console::tail(&self.workdir, lines).await
    }

    async fn console_write(&mut self, input: &str) -> Result<()> {
        use tokio::io::AsyncWriteExt as _;
        let console = self.console_in.as_mut().ok_or(Error::ConsoleUnavailable)?;
        Ok(console.write_all(input.as_bytes()).await?)
    }

    /// Plugs a drive into a free root port, which the guest is told of
    /// through ACPI.
    async fn attach_drive(&self, drive: &DriveSpec) -> Result<()> {
        let (added, queues) = {
            let machine = self.machine.lock().unwrap();
            let Some(port) = machine.free_port() else {
                return Err(self.unsupported("attach more drives to a running guest"));
            };
            (
                Drive {
                    id: drive.id.clone(),
                    path: drive.path.clone(),
                    is_read_only: drive.is_read_only,
                    is_direct: !machine.is_windows,
                    port: Some(port),
                },
                machine.drive_queues(),
            )
        };
        self.qmp
            .run(
                "object-add",
                machine::throttle_group(&added.id, &self.disk_io),
            )
            .await?;
        self.qmp
            .run("blockdev-add", machine::drive_blockdev(&added))
            .await?;
        let mut device = machine::drive_device(&added, queues);
        device["bus"] = json!(added.port);
        self.qmp.run("device_add", device).await?;
        self.machine.lock().unwrap().drives.push(added);
        Ok(())
    }

    /// Sets a drive's length, which QEMU tells the guest of.
    async fn resize_disk(&self, id: &str, bytes: u64) -> Result<()> {
        self.qmp
            .run("block_resize", json!({ "node-name": id, "size": bytes }))
            .await
    }

    async fn resize_vcpus(&self, vcpus: u32) -> Result<()> {
        let current = self.machine.lock().unwrap().current_vcpus();
        match vcpus.cmp(&current) {
            std::cmp::Ordering::Greater => self.plug_vcpus(vcpus).await,
            std::cmp::Ordering::Less => self.unplug_vcpus(vcpus).await,
            std::cmp::Ordering::Equal => Ok(()),
        }
    }

    /// Asks the virtio-mem device for `plugged_mib`, which the guest's
    /// driver then works towards.
    async fn request_memory(&self, plugged_mib: u32) -> Result<()> {
        self.qmp
            .run(
                "qom-set",
                json!({
                    "path": "vmem",
                    "property": "requested-size",
                    "value": u64::from(plugged_mib) * 1024 * 1024,
                }),
            )
            .await
    }

    /// What the virtio-mem device has plugged, not what it was asked for.
    async fn plugged_memory(&self) -> Result<u32> {
        if self.machine.lock().unwrap().hotplug_mib == 0 {
            return Ok(0);
        }
        let size = self
            .qmp
            .execute(
                "qom-get",
                Some(json!({ "path": "vmem", "property": "size" })),
            )
            .await?;
        Ok((size.as_u64().unwrap_or(0) / (1024 * 1024)) as u32)
    }

    async fn set_bandwidth(
        &mut self,
        bandwidth: &burrow_common::bandwidth::Bandwidth,
    ) -> Result<()> {
        match &self.tap {
            Some(tap) => shape::apply(tap, bandwidth).await,
            None => Ok(()),
        }
    }

    /// Gives every drive's throttle group new limits.
    async fn set_disk_io(&mut self, disk_io: &burrow_common::diskio::DiskIo) -> Result<()> {
        let ids: Vec<String> = {
            let machine = self.machine.lock().unwrap();
            machine
                .drives
                .iter()
                .map(|drive| drive.id.clone())
                .collect()
        };
        let limits = machine::throttle_limits(disk_io);
        for id in ids {
            self.qmp
                .run(
                    "qom-set",
                    json!({
                        "path": format!("throttle-{id}"),
                        "property": "limits",
                        "value": limits,
                    }),
                )
                .await?;
        }
        self.disk_io = *disk_io;
        Ok(())
    }

    /// Each drive's counts as QEMU's block layer keeps them, on the host.
    async fn drive_io(&self) -> Option<Vec<crate::DriveIo>> {
        let stats = self.qmp.execute("query-blockstats", None).await.ok()?;
        Some(drives_of(&stats))
    }

    fn process(&self) -> Option<&VmmProcess> {
        Some(&self.process)
    }

    fn process_mut(&mut self) -> Option<&mut VmmProcess> {
        Some(&mut self.process)
    }
}

/// The drives in `query-blockstats`: each device's root node, named for the
/// drive.
fn drives_of(stats: &Value) -> Vec<crate::DriveIo> {
    stats
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|device| {
            let id = device["node-name"].as_str()?;
            if id.starts_with("fw-") {
                return None;
            }
            let count = |name: &str| device["stats"][name].as_u64().unwrap_or(0);
            Some(crate::DriveIo {
                id: id.to_string(),
                read_bytes: count("rd_bytes"),
                write_bytes: count("wr_bytes"),
                reads: count("rd_operations"),
                writes: count("wr_operations"),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_names_the_build_and_the_machine() {
        let reported = "QEMU emulator version 11.1.4 (burrow.0+b914dd72)\nCopyright (c) 2003-2026";
        let kvm = version(reported, Accel::Kvm);
        let prefix = match std::env::consts::ARCH {
            "aarch64" => "v11.1.4-burrow.0+b914dd72.virt-",
            _ => "v11.1.4-burrow.0+b914dd72.q35-",
        };
        assert!(kvm.starts_with(prefix), "{kvm}");
        assert_eq!(kvm.len(), prefix.len() + 8);
        assert_eq!(version(reported, Accel::Tcg), format!("{kvm}.tcg"));
        assert_eq!(version("", Accel::Kvm), "");
    }

    #[test]
    fn the_drives_are_the_nodes_the_devices_read() {
        let stats = json!([
            { "node-name": "rootfs", "qdev": "/machine/peripheral/rootfs-disk/virtio-backend",
              "stats": { "rd_bytes": 4096, "wr_bytes": 512, "rd_operations": 1, "wr_operations": 2 } },
            { "node-name": "fw-vars", "stats": { "rd_bytes": 1 } },
        ]);
        assert_eq!(
            drives_of(&stats),
            [crate::DriveIo {
                id: "rootfs".into(),
                read_bytes: 4096,
                write_bytes: 512,
                reads: 1,
                writes: 2,
            }]
        );
    }
}
