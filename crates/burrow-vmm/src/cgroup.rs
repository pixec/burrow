//! Per-sandbox resource limits via cgroup v2.
//!
//! Firecracker already bounds a guest's *memory*: it allocates what the
//! machine config asks for and the guest cannot exceed it. Its vCPU count
//! bounds the guest's CPU too, since each vCPU is one thread, but not the
//! VMM's own threads, and not how host CPU is shared when the node is busy.
//! `cpu.weight` shares it in proportion to what each sandbox was charged, so
//! a busy neighbour cannot starve one of what placement promised it.
//! `cpu.max` is set only for a sandbox that asked for a cap: one at the vCPU
//! count throttled the VMM's device threads along with the vCPUs, stalling a
//! busy guest for the rest of each period, and kept no neighbour safer than
//! the weight does. A guest booted with vCPUs parked offline is held to
//! those it has online plus room for the device threads, which its vCPUs
//! never use up unless it brings parked ones online behind the host's back.
//! A VMM starts without either: a cap below its vCPUs stalls a
//! kernel boot past the agent's deadline, so its owner writes the cap with
//! [`Cgroup::set_limits`] once the guest has answered.
//!
//! Memory is held at its ceiling by `memory.high`, which reclaims and
//! throttles but never kills, and bounded by a `memory.max` well above it.
//! Page cache the VMM fills is charged to it: its snapshot writes, a
//! Firecracker guest's disk I/O, and on a buffered loop device even the
//! backing file's pages for `O_DIRECT` I/O, charged from a `GFP_NOIO` loop
//! worker that cannot write them back. At a hard limit those dirty and
//! writeback pages got the VMM killed; over `memory.high` they are throttled
//! and reclaimed as they are written back.
//!
//! A snapshot is the exception: it writes the whole guest, or every page it
//! dirtied, through the page cache at once. Charged against a ceiling sized to
//! the guest, that write was held to the disk's writeback speed and reclaimed
//! the running guest into swap to make room, so a paused guest stayed paused
//! for seconds. The VMM writes it from a cgroup of its own beside the VM's
//! instead, which has no limits, and its pages are reclaimed as ordinary page
//! cache. The CPU it spends there is still the VM's.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Controllers burrow delegates where it can. `cpuset` and `io` are needed
/// only by a sandbox that pins CPUs or weighs its IO.
const CONTROLLERS: [&str; 5] = ["cpu", "memory", "pids", "cpuset", "io"];
/// The kernel's `cpu.weight` and `io.weight` default.
const DEFAULT_WEIGHT: u64 = 100;
/// cgroup v2 CPU accounting period, in microseconds.
const CPU_PERIOD_US: u64 = 100_000;
/// What `memory.max` allows past the ceiling, at least: room for page cache
/// under writeback to drain in, so only a runaway VMM reaches the hard limit.
const MEMORY_BOUND_MIN_MIB: u32 = 512;
/// Prefixes the name of the cgroup beside a VMM's that it writes a snapshot
/// from.
const SNAPSHOT_PREFIX: &str = "_snapshot-";
/// How long a dropped VM's cgroup is waited on to empty once its processes
/// are killed.
const REMOVE_ATTEMPTS: usize = 50;
const REMOVE_RETRY: std::time::Duration = std::time::Duration::from_millis(100);
/// Times the processes are moved out before delegation is given up on. A
/// process spawned just before the move is still in the cgroup, so one pass is
/// not always enough.
const EVACUATE_ATTEMPTS: usize = 5;

#[derive(Debug, Clone, Default)]
pub struct Limits {
    /// Host CPU the VMM may consume, in thousandths of a CPU (`cpu.max`). 0
    /// means unlimited.
    pub cpu_max_millis: u64,
    /// For a guest with vCPUs parked that it could bring online itself: its
    /// vCPUs online and room for the VMM's own threads, in thousandths of a
    /// CPU. `cpu.max` takes the lower of it and `cpu_max_millis`. 0 means
    /// none.
    pub cpu_online_millis: u64,
    /// Host CPU reserved for the VM, in thousandths of a CPU: what its node
    /// is charged and what `cpu_weight` was derived from. Not a cgroup file of
    /// its own. 0 means none.
    pub cpu_reserve_millis: u64,
    /// `cpu.weight`, 1 to 10000. 0 is the kernel's default.
    pub cpu_weight: u64,
    /// `cpuset.cpus`, in its list syntax such as "0-3,6". Empty is any CPU.
    pub cpuset_cpus: String,
    /// `io.weight`, 1 to 10000. 0 is the kernel's default.
    pub io_weight: u64,
    /// Memory ceiling for the VMM process, in MiB (`memory.high`), with its
    /// hard bound above it ([`memory_bound_mib`]). 0 means unlimited.
    pub memory_mib: u32,
    /// Cap on process count, which bounds fork bombs inside the VMM.
    pub pids_max: u32,
}

impl Limits {
    /// These limits without the `cpu.max` cap, which a VMM boots or restores
    /// under.
    pub fn uncapped(&self) -> Self {
        Self {
            cpu_max_millis: 0,
            cpu_online_millis: 0,
            ..self.clone()
        }
    }

    /// What `cpu.max` holds the VMM to, in thousandths of a CPU. 0 means
    /// unlimited.
    pub fn cpu_cap_millis(&self) -> u64 {
        match (self.cpu_max_millis, self.cpu_online_millis) {
            (0, online) => online,
            (cap, 0) => cap,
            (cap, online) => cap.min(online),
        }
    }
}

/// What [`Cgroup::raise_memory`] raised, put back on drop.
pub struct MemoryRaise {
    path: PathBuf,
    high: String,
    max: String,
}

impl Drop for MemoryRaise {
    fn drop(&mut self) {
        let _ = write(&self.path.join("memory.high"), &self.high);
        let _ = write(&self.path.join("memory.max"), &self.max);
    }
}

pub struct Cgroup {
    path: PathBuf,
    /// CPU the VMM spent in its snapshot cgroups, in microseconds.
    snapshot_usec: std::sync::atomic::AtomicU64,
    cpu_stat: Counter,
    memory_current: Counter,
}

/// A cgroup file read once a second for as long as its VM runs, held open
/// and read from the start into a buffer on the stack each time.
#[derive(Default)]
struct Counter(std::sync::Mutex<Option<std::fs::File>>);

impl Counter {
    /// The file `name` in `dir`, read whole, handed to `parse`.
    fn read<T>(&self, dir: &Path, name: &str, parse: impl FnOnce(&[u8]) -> Option<T>) -> Option<T> {
        use std::os::unix::fs::FileExt;
        let mut file = self.0.lock().unwrap();
        if file.is_none() {
            *file = Some(std::fs::File::open(dir.join(name)).ok()?);
        }
        let mut buf = [0u8; 1024];
        match file.as_ref()?.read_at(&mut buf, 0) {
            Ok(len) => parse(&buf[..len]),
            Err(_) => {
                *file = None;
                None
            }
        }
    }
}

/// The number after `key` and a space at the start of a line of `stat`.
fn stat_field(stat: &[u8], key: &[u8]) -> Option<u64> {
    stat.split(|byte| *byte == b'\n').find_map(|line| {
        let value = line.strip_prefix(key)?.strip_prefix(b" ")?;
        number(value)
    })
}

fn number(text: &[u8]) -> Option<u64> {
    std::str::from_utf8(text).ok()?.trim().parse().ok()
}

impl Cgroup {
    /// Creates `<root>/burrow/<name>` with the given limits, all but the
    /// `cpu.max` cap.
    pub fn create(root: &Path, name: &str, limits: &Limits) -> Result<Self> {
        let parent = root.join("burrow");
        prepare_parent(root, &parent)?;

        let path = parent.join(name);
        let is_new = !path.exists();
        if is_new {
            std::fs::create_dir_all(&path)?;
        }

        let cgroup = Self {
            path,
            snapshot_usec: Default::default(),
            cpu_stat: Default::default(),
            memory_current: Default::default(),
        };
        let limited = cgroup.limit(limits);
        if limited.is_err() && is_new {
            let _ = std::fs::remove_dir(&cgroup.path);
        }
        limited.map(|()| cgroup)
    }

    fn limit(&self, limits: &Limits) -> Result<()> {
        self.set_limits(&limits.uncapped())?;
        if limits.memory_mib > 0 {
            self.set_memory(limits.memory_mib)?;
        }
        if limits.pids_max > 0 {
            write(&self.path.join("pids.max"), &limits.pids_max.to_string())?;
        }
        Ok(())
    }

    /// Whether VMs can be capped under `root`: a cgroup made there with CPU,
    /// memory and process limits, and removed again.
    pub fn check(root: &Path) -> Result<()> {
        let probe = format!("_probe-{}", std::process::id());
        let limits = Limits {
            memory_mib: 64,
            pids_max: 16,
            ..Default::default()
        };
        let cgroup = Self::create(root, &probe, &limits)?;
        let _ = std::fs::remove_dir(&cgroup.path);
        Ok(())
    }

    /// The cgroup a VM's VMM is to join, made before the VMM is spawned. One
    /// that cannot be made refuses the VM where its limits are required, and
    /// otherwise leaves it unlimited, loudly.
    pub(crate) fn for_vm(
        root: Option<&Path>,
        vm_id: &str,
        limits: &Limits,
        is_required: bool,
    ) -> Result<Option<Self>> {
        let Some(root) = root else {
            return Ok(None);
        };
        match Self::create(root, vm_id, limits) {
            Ok(cgroup) => Ok(Some(cgroup)),
            // A pin or an IO weight is never dropped quietly: the caller
            // asked for it by name.
            Err(err) if !is_required && limits.cpuset_cpus.is_empty() && limits.io_weight == 0 => {
                // Loud, because the sandbox is about to run without the CPU
                // cap its policy asked for.
                tracing::error!(
                    vm_id, %err,
                    "resource limits NOT enforced; sandbox can consume unbounded host cpu"
                );
                Ok(None)
            }
            Err(Error::CgroupUnavailable { reason })
                if is_required && limits.cpuset_cpus.is_empty() && limits.io_weight == 0 =>
            {
                Err(Error::CgroupUnavailable {
                    reason: format!(
                        "{reason}; a node started with --allow-unlimited-resources runs it uncapped"
                    ),
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Writes the CPU and IO limits, on a new cgroup or a running VMM's. One
    /// left at 0 or empty is put back to the kernel's default.
    pub fn set_limits(&self, limits: &Limits) -> Result<()> {
        write(
            &self.path.join("cpu.max"),
            &cpu_max(limits.cpu_cap_millis()),
        )?;
        let weight = match limits.cpu_weight {
            0 => DEFAULT_WEIGHT,
            weight => weight,
        };
        write(&self.path.join("cpu.weight"), &weight.to_string())?;
        let cpuset = self.path.join("cpuset.cpus");
        if !limits.cpuset_cpus.is_empty() || cpuset.exists() {
            write_controlled(&cpuset, &limits.cpuset_cpus, "cpuset_cpus")?;
        }
        let io = self.path.join("io.weight");
        if limits.io_weight > 0 || io.exists() {
            let weight = match limits.io_weight {
                0 => DEFAULT_WEIGHT,
                weight => weight,
            };
            write_controlled(&io, &format!("default {weight}"), "blkio_weight")?;
        }
        Ok(())
    }

    /// Moves the memory ceiling and its hard bound, for a new VMM or a guest
    /// given memory or relieved of it.
    pub fn set_memory(&self, mib: u32) -> Result<()> {
        let bytes = |mib: u32| (u64::from(mib) << 20).to_string();
        write(&self.path.join("memory.max"), &bytes(memory_bound_mib(mib)))?;
        write(&self.path.join("memory.high"), &bytes(mib))
    }

    /// Raises the memory ceiling and its bound by `mib` for as long as the
    /// returned guard lives, then puts back what they were: a snapshot written
    /// to a tmpfs is charged to the VMM writing it, beside the guest it holds.
    /// `None` where neither is set.
    pub fn raise_memory(&self, mib: u32) -> Option<MemoryRaise> {
        let read = |name: &str| std::fs::read_to_string(self.path.join(name)).ok();
        let (high, max) = (read("memory.high")?, read("memory.max")?);
        let raised = |value: &str| {
            value
                .trim()
                .parse::<u64>()
                .ok()
                .map(|bytes| (bytes + (u64::from(mib) << 20)).to_string())
        };
        let (Some(new_high), Some(new_max)) = (raised(&high), raised(&max)) else {
            return None;
        };
        write(&self.path.join("memory.max"), &new_max).ok()?;
        if write(&self.path.join("memory.high"), &new_high).is_err() {
            let _ = write(&self.path.join("memory.max"), max.trim());
            return None;
        }
        Some(MemoryRaise {
            path: self.path.clone(),
            high: high.trim().to_string(),
            max: max.trim().to_string(),
        })
    }

    /// Keeps the VM's memory out of swap. Firecracker finds the pages a diff
    /// snapshot holds with mincore, which counts a page swapped out as
    /// absent, so a guest page written since the last snapshot and swapped
    /// out before the next would be left out of its diff, and a restore
    /// would read an older layer's contents for it. Reclaim under the ceiling
    /// takes page cache instead; the guest's memory fits within it. A kernel
    /// without swap has no such file.
    pub fn forbid_swap(&self) -> Result<()> {
        let path = self.path.join("memory.swap.max");
        if !path.exists() {
            return Ok(());
        }
        write(&path, "0")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Moves a process the VM depends on into this cgroup, to be counted
    /// and capped with it.
    pub(crate) fn add(&self, pid: u32) -> Result<()> {
        write(&self.path.join("cgroup.procs"), &pid.to_string())
    }

    /// Moves the VMM to a cgroup of its own beside this one until the
    /// returned guard drops, for the length of a snapshot. Only for a paused
    /// guest: its vCPUs run without the cgroup's CPU limits until then.
    pub(crate) fn snapshotting(&self) -> Result<Snapshotting<'_>> {
        let name = self.path.file_name().unwrap_or_default().to_string_lossy();
        let parent = self.path.parent().unwrap_or(&self.path);
        let outside = parent.join(format!("{SNAPSHOT_PREFIX}{name}"));
        std::fs::create_dir_all(&outside)?;
        let pids = std::fs::read_to_string(self.path.join("cgroup.procs"))?;
        let guard = Snapshotting {
            home: self,
            outside,
            pids: pids.split_whitespace().map(String::from).collect(),
        };
        for pid in &guard.pids {
            write(&guard.outside.join("cgroup.procs"), pid)?;
        }
        Ok(guard)
    }

    /// Host CPU this cgroup has consumed, in microseconds.
    ///
    /// The same `cpu` controller that enforces `cpu.max` also accounts for it,
    /// so this covers the whole VMM, the guest's vCPU threads and
    /// Firecracker's own work on their behalf, and needs nothing from inside
    /// the guest. `None` where the controller is not delegated, which is the
    /// same condition that leaves the cap unenforced.
    ///
    /// The CPU it spent writing snapshots, outside this cgroup, is included.
    pub fn cpu_usage_usec(&self) -> Option<u64> {
        let snapshots = self
            .snapshot_usec
            .load(std::sync::atomic::Ordering::Relaxed);
        let usage = self.cpu_stat.read(&self.path, "cpu.stat", |stat| {
            stat_field(stat, b"usage_usec")
        })?;
        Some(usage + snapshots)
    }

    /// Memory charged to the VMM, in bytes: the guest memory it has touched,
    /// its own, and the page cache its I/O filled. `None` where the memory
    /// controller is not delegated.
    pub fn memory_current(&self) -> Option<u64> {
        self.memory_current
            .read(&self.path, "memory.current", number)
    }
}

/// Removes the cgroup with its handle, which every way a VM ends drops. A VMM
/// dropped on a path that never killed and reaped it is killed here first, and
/// the cgroup is removed once its processes have gone: a failed boot or
/// restore used to leave both behind.
impl Drop for Cgroup {
    fn drop(&mut self) {
        let kill = self.path.join("cgroup.kill");
        if std::fs::remove_dir(&self.path).is_ok() || !kill.exists() {
            return;
        }
        let _ = std::fs::write(&kill, "1");
        let path = self.path.clone();
        std::thread::spawn(move || {
            for _ in 0..REMOVE_ATTEMPTS {
                std::thread::sleep(REMOVE_RETRY);
                match std::fs::remove_dir(&path) {
                    Ok(()) => return,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
                    Err(_) => {}
                }
            }
            tracing::warn!(path = %path.display(), "a vm's cgroup still holds processes after they were killed");
        });
    }
}

/// Removes every VM cgroup under `root` that holds no processes, left by a
/// previous run that ended without tearing them down. Only for a node that
/// is not yet running VMs: a cgroup made for a VMM about to spawn is empty
/// too.
pub fn sweep_empty_cgroups(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root.join("burrow")) else {
        return;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && std::fs::remove_dir(&path).is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        tracing::info!(removed, "removed empty vm cgroups left by a previous run");
    }
}

/// `usage_usec` from a cgroup's `cpu.stat`.
fn usage_usec(cgroup: &Path) -> Option<u64> {
    stat_field(&std::fs::read(cgroup.join("cpu.stat")).ok()?, b"usage_usec")
}

/// A VMM moved out of its cgroup for a snapshot. On drop it rejoins its own,
/// which is credited the CPU it spent outside, and the snapshot cgroup goes.
pub(crate) struct Snapshotting<'a> {
    home: &'a Cgroup,
    outside: PathBuf,
    pids: Vec<String>,
}

impl Drop for Snapshotting<'_> {
    fn drop(&mut self) {
        let procs = self.home.path.join("cgroup.procs");
        for pid in &self.pids {
            if let Err(err) = write(&procs, pid) {
                tracing::warn!(
                    cgroup = %self.home.path.display(),
                    pid,
                    %err,
                    "could not return a vmm to its cgroup after a snapshot"
                );
            }
        }
        let spent = usage_usec(&self.outside).unwrap_or(0);
        self.home
            .snapshot_usec
            .fetch_add(spent, std::sync::atomic::Ordering::Relaxed);
        let _ = std::fs::remove_dir(&self.outside);
    }
}

/// Whether VMs under `root` can be given an io.weight: the io controller is
/// delegated to burrow's cgroups and the kernel exposes io.weight there.
pub fn is_io_weight_supported(root: &Path) -> bool {
    let parent = root.join("burrow");
    prepare_parent(root, &parent).is_ok() && parent.join("io.weight").exists()
}

/// Ensures the burrow parent cgroup exists and has the controllers it needs
/// delegated to it.
fn prepare_parent(root: &Path, parent: &Path) -> Result<()> {
    // Held across both levels: two VMs started together each found the root
    // busy, and the one whose evacuation lost the race was left with no limits.
    static PREPARING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _held = PREPARING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    enable_controllers(root)?;
    if !parent.exists() {
        std::fs::create_dir_all(parent)?;
    }
    // Controllers must be delegated again at each level before children can
    // use them.
    enable_controllers(parent)?;
    Ok(())
}

fn enable_controllers(dir: &Path) -> Result<()> {
    let available = std::fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
    let wanted: Vec<&str> = CONTROLLERS
        .iter()
        .copied()
        .filter(|c| available.split_whitespace().any(|a| a == *c))
        .collect();
    if wanted.is_empty() {
        return Err(Error::CgroupUnavailable {
            reason: format!("none of {CONTROLLERS:?} are delegated to {}", dir.display()),
        });
    }

    let directive = wanted
        .iter()
        .map(|c| format!("+{c}"))
        .collect::<Vec<_>>()
        .join(" ");
    let target = dir.join("cgroup.subtree_control");
    match write(&target, &directive) {
        Ok(()) => Ok(()),
        // A cgroup cannot enable controllers for its children while it still
        // holds processes of its own. Inside a container that is the normal
        // state: the container's own processes live in this cgroup. Moving
        // them into a leaf makes this level an inner node, which is allowed.
        Err(Error::Io(err)) if err.raw_os_error() == Some(nix::libc::EBUSY) => {
            let mut outcome = Err(Error::Io(err));
            for _ in 0..EVACUATE_ATTEMPTS {
                evacuate_processes(dir)?;
                outcome = write(&target, &directive);
                match &outcome {
                    Err(Error::Io(err)) if err.raw_os_error() == Some(nix::libc::EBUSY) => {}
                    _ => break,
                }
            }
            outcome
        }
        Err(err) => Err(err),
    }
}

/// Moves every process in `dir` into a `<dir>/_main` leaf.
fn evacuate_processes(dir: &Path) -> Result<()> {
    let leaf = dir.join("_main");
    if !leaf.exists() {
        std::fs::create_dir_all(&leaf)?;
    }
    let procs = std::fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default();
    let target = leaf.join("cgroup.procs");
    let mut moved = 0;
    for pid in procs.split_whitespace() {
        // Kernel threads and processes that exit mid-migration cannot be
        // moved; neither is a reason to abort the whole migration.
        if write(&target, pid).is_ok() {
            moved += 1;
        }
    }
    tracing::info!(
        cgroup = %dir.display(),
        moved,
        "moved existing processes into a leaf so controllers can be delegated"
    );
    Ok(())
}

/// The `memory.max` over a ceiling of `mib`: a quarter more, and never less
/// than [`MEMORY_BOUND_MIN_MIB`] more.
fn memory_bound_mib(mib: u32) -> u32 {
    mib + (mib / 4).max(MEMORY_BOUND_MIN_MIB)
}

/// `cpu.max` for a cap in thousandths of a CPU, or no cap.
fn cpu_max(millis: u64) -> String {
    match millis {
        0 => format!("max {CPU_PERIOD_US}"),
        millis => format!("{} {CPU_PERIOD_US}", CPU_PERIOD_US * millis / 1000),
    }
}

/// Writes a file only a controller burrow may not have been delegated
/// provides, naming the limit that needs it when it is missing.
fn write_controlled(path: &Path, value: &str, limit: &str) -> Result<()> {
    if !path.exists() {
        return Err(Error::CgroupUnavailable {
            reason: format!(
                "{limit} needs {}, which this node's cgroup does not have: its controller is \
                 not delegated to burrowd or the kernel lacks it",
                path.display()
            ),
        });
    }
    write(path, value)
}

fn write(path: &Path, value: &str) -> Result<()> {
    std::fs::write(path, value).map_err(|err| {
        tracing::debug!(path = %path.display(), value, %err, "cgroup write failed");
        Error::Io(err)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hard_bound_leaves_room_above_the_ceiling() {
        assert_eq!(memory_bound_mib(580), 580 + 512);
        assert_eq!(memory_bound_mib(2120), 2120 + 530);
        assert_eq!(memory_bound_mib(8228), 8228 + 2057);
    }

    #[test]
    fn cpu_quota_is_scaled_by_the_accounting_period() {
        assert_eq!(cpu_max(2000), "200000 100000");
        assert_eq!(cpu_max(500), "50000 100000");
        assert_eq!(cpu_max(10), "1000 100000");
        assert_eq!(cpu_max(0), "max 100000");
    }

    /// The files a cgroup holds, for a test standing in for one.
    fn fake(name: &str, files: &[&str]) -> Cgroup {
        let path = std::env::temp_dir().join(format!("burrow-cg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        for file in files {
            std::fs::write(path.join(file), "").unwrap();
        }
        at(path)
    }

    fn at(path: PathBuf) -> Cgroup {
        Cgroup {
            path,
            snapshot_usec: Default::default(),
            cpu_stat: Default::default(),
            memory_current: Default::default(),
        }
    }

    /// A held file is read again from its start, so a counter rewritten in
    /// place reads its new value.
    #[test]
    fn counters_are_read_from_held_files() {
        let root = std::env::temp_dir().join(format!("burrow-cg-held-{}", std::process::id()));
        let cgroup = at(root.join("vm"));
        std::fs::create_dir_all(&cgroup.path).unwrap();
        let stat = |usage: u64| format!("usage_usec {usage}\nuser_usec 1\nsystem_usec 2\n");
        std::fs::write(cgroup.path.join("cpu.stat"), stat(1_500)).unwrap();
        std::fs::write(cgroup.path.join("memory.current"), "4096\n").unwrap();
        assert_eq!(cgroup.cpu_usage_usec(), Some(1_500));
        assert_eq!(cgroup.memory_current(), Some(4096));
        std::fs::write(cgroup.path.join("cpu.stat"), stat(2_750_000)).unwrap();
        std::fs::write(cgroup.path.join("memory.current"), "8192\n").unwrap();
        assert_eq!(cgroup.cpu_usage_usec(), Some(2_750_000));
        assert_eq!(cgroup.memory_current(), Some(8192));
        assert_eq!(
            stat_field(b"user_usec 1\nusage_usec 9", b"usage_usec"),
            Some(9)
        );
        assert_eq!(stat_field(b"usage_usec_x 9\n", b"usage_usec"), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A snapshot is written from outside the VMM's cgroup, and the VMM is
    /// back in its own once the snapshot ends, credited what it spent.
    #[test]
    fn a_snapshot_is_written_outside_the_vmm_cgroup() {
        let root = std::env::temp_dir().join(format!("burrow-cg-snap-{}", std::process::id()));
        let cgroup = at(root.join("vm"));
        std::fs::create_dir_all(&cgroup.path).unwrap();
        std::fs::write(cgroup.path.join("cgroup.procs"), "41\n").unwrap();
        std::fs::write(cgroup.path.join("cpu.stat"), "usage_usec 1000\n").unwrap();
        let outside = root.join("_snapshot-vm");
        let guard = cgroup.snapshotting().unwrap();
        assert_eq!(
            std::fs::read_to_string(outside.join("cgroup.procs")).unwrap(),
            "41"
        );
        std::fs::write(cgroup.path.join("cgroup.procs"), "").unwrap();
        std::fs::write(outside.join("cpu.stat"), "usage_usec 250\nuser_usec 0\n").unwrap();
        drop(guard);
        assert_eq!(
            std::fs::read_to_string(cgroup.path.join("cgroup.procs")).unwrap(),
            "41"
        );
        // The CPU the snapshot spent outside is still the VM's.
        assert_eq!(cgroup.cpu_usage_usec(), Some(1250));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A dropped handle takes its empty cgroup with it, and a sweep removes
    /// the empty ones a previous run left, never one with processes.
    #[test]
    fn empty_cgroups_are_removed() {
        let root = std::env::temp_dir().join(format!("burrow-cg-sweep-{}", std::process::id()));
        let parent = root.join("burrow");
        for dir in ["dropped", "left", "_snapshot-left", "busy"] {
            std::fs::create_dir_all(parent.join(dir)).unwrap();
        }
        std::fs::write(parent.join("busy").join("cgroup.procs"), "41\n").unwrap();
        drop(at(parent.join("dropped")));
        assert!(!parent.join("dropped").exists());
        sweep_empty_cgroups(&root);
        assert!(!parent.join("left").exists());
        assert!(!parent.join("_snapshot-left").exists());
        assert!(parent.join("busy").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn limits_are_written_and_cleared() {
        let cgroup = fake(
            "limits",
            &["cpu.max", "cpu.weight", "cpuset.cpus", "io.weight"],
        );
        let read = |file: &str| std::fs::read_to_string(cgroup.path.join(file)).unwrap();
        cgroup
            .set_limits(&Limits {
                cpu_max_millis: 500,
                cpu_weight: 20,
                cpuset_cpus: "0-1".into(),
                io_weight: 4950,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(read("cpu.max"), "50000 100000");
        assert_eq!(read("cpu.weight"), "20");
        assert_eq!(read("cpuset.cpus"), "0-1");
        assert_eq!(read("io.weight"), "default 4950");
        for (cap, online, written) in [
            (0, 2000, "200000 100000"),
            (1500, 2000, "150000 100000"),
            (3000, 2000, "200000 100000"),
        ] {
            cgroup
                .set_limits(&Limits {
                    cpu_max_millis: cap,
                    cpu_online_millis: online,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(read("cpu.max"), written);
        }
        cgroup.set_limits(&Limits::default()).unwrap();
        assert_eq!(read("cpu.max"), "max 100000");
        assert_eq!(read("cpu.weight"), "100");
        assert_eq!(read("cpuset.cpus"), "");
        assert_eq!(read("io.weight"), "default 100");
        let _ = std::fs::remove_dir_all(&cgroup.path);
    }

    /// io.weight is offered only where the io controller reaches burrow's
    /// cgroups and the kernel gives them the file.
    #[test]
    fn io_weight_is_offered_only_where_the_kernel_gives_it() {
        let root = std::env::temp_dir().join(format!("burrow-cg-io-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in [root.clone(), root.join("burrow")] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("cgroup.controllers"), "cpu io").unwrap();
        }
        assert!(!is_io_weight_supported(&root));
        std::fs::write(root.join("burrow").join("io.weight"), "default 100").unwrap();
        assert!(is_io_weight_supported(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A VMM's cgroup is made without its `cpus` cap, so a kernel boot or a
    /// restore is not throttled past the agent's deadline, and with every
    /// other limit. The cap is written once the guest has answered.
    #[test]
    fn a_new_cgroup_starts_without_its_cpu_cap() {
        let root = std::env::temp_dir().join(format!("burrow-cg-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in [root.clone(), root.join("burrow")] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("cgroup.controllers"), "cpu memory").unwrap();
        }
        let limits = Limits {
            cpu_max_millis: 500,
            cpu_weight: 20,
            memory_mib: 580,
            ..Default::default()
        };
        let cgroup = Cgroup::create(&root, "vm", &limits).unwrap();
        let read = |file: &str| std::fs::read_to_string(cgroup.path.join(file)).unwrap();
        assert_eq!(read("cpu.max"), "max 100000");
        assert_eq!(read("cpu.weight"), "20");
        assert_eq!(read("memory.high"), (580u64 << 20).to_string());
        assert_eq!(read("memory.max"), (1092u64 << 20).to_string());
        cgroup.set_limits(&limits).unwrap();
        assert_eq!(read("cpu.max"), "50000 100000");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swap_is_forbidden_where_the_kernel_has_it() {
        let cgroup = fake("swap", &["memory.swap.max"]);
        cgroup.forbid_swap().unwrap();
        assert_eq!(
            std::fs::read_to_string(cgroup.path.join("memory.swap.max")).unwrap(),
            "0"
        );
        let _ = std::fs::remove_dir_all(&cgroup.path);
        let cgroup = fake("noswap", &[]);
        cgroup.forbid_swap().unwrap();
        assert!(!cgroup.path.join("memory.swap.max").exists());
        let _ = std::fs::remove_dir_all(&cgroup.path);
    }

    /// A pin or an IO weight on a node without the controller is refused by
    /// name, not dropped.
    #[test]
    fn a_missing_controller_is_named() {
        let cgroup = fake("nocontroller", &["cpu.max", "cpu.weight"]);
        cgroup.set_limits(&Limits::default()).unwrap();
        let err = cgroup
            .set_limits(&Limits {
                io_weight: 100,
                ..Default::default()
            })
            .unwrap_err();
        assert!(err.to_string().contains("blkio_weight"), "{err}");
        let err = cgroup
            .set_limits(&Limits {
                cpuset_cpus: "0".into(),
                ..Default::default()
            })
            .unwrap_err();
        assert!(err.to_string().contains("cpuset_cpus"), "{err}");
        let _ = std::fs::remove_dir_all(&cgroup.path);
    }

    #[test]
    fn unavailable_controllers_are_reported_rather_than_silently_skipped() {
        let dir = std::env::temp_dir().join(format!("burrow-cg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.controllers"), "rdma hugetlb").unwrap();
        let err = enable_controllers(&dir).unwrap_err();
        assert!(matches!(err, Error::CgroupUnavailable { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A root standing in for a cgroup2 mount with every controller burrow
    /// asks for delegated to it and to its `burrow` child.
    fn fake_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("burrow-cg-root-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in [root.clone(), root.join("burrow")] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("cgroup.controllers"), CONTROLLERS.join(" ")).unwrap();
        }
        root
    }

    #[test]
    fn a_root_is_checked_by_limiting_a_cgroup_under_it() {
        let root = fake_root("check");
        Cgroup::check(&root).unwrap();
        let bare = std::env::temp_dir().join(format!("burrow-cg-unchecked-{}", std::process::id()));
        std::fs::create_dir_all(&bare).unwrap();
        assert!(matches!(
            Cgroup::check(&bare),
            Err(Error::CgroupUnavailable { .. })
        ));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&bare);
    }

    /// The way out is named only where it would let the VM run: a pin or an
    /// IO weight is refused with or without it.
    #[test]
    fn a_refusal_names_the_opt_out_only_where_it_applies() {
        let root = std::env::temp_dir().join(format!("burrow-cg-bare-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let hint = "--allow-unlimited-resources";
        let err = Cgroup::for_vm(Some(&root), "vm", &Limits::default(), true)
            .err()
            .unwrap();
        assert!(matches!(err, Error::CgroupUnavailable { .. }));
        assert!(err.to_string().contains(hint), "{err}");
        let pinned = Limits {
            cpuset_cpus: "0".into(),
            ..Default::default()
        };
        for is_required in [true, false] {
            let err = Cgroup::for_vm(Some(&root), "vm", &pinned, is_required)
                .err()
                .unwrap();
            assert!(!err.to_string().contains(hint), "{err}");
        }
        assert!(
            Cgroup::for_vm(Some(&root), "vm", &Limits::default(), false)
                .unwrap()
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
