//! The root filesystem as a disk of its own.
//!
//! The guest boots from one writable ext4 disk mounted as
//! `/`. The host makes it bigger by growing the file, and asks the guest to
//! flush, trim or freeze it before it captures the disk without the guest's
//! memory. Everything here acts on `/` through the kernel; nothing reads or
//! rewrites the filesystem from outside it.

use std::os::fd::AsRawFd as _;

use nix::libc;

const EXT4_SUPER_MAGIC: libc::c_long = 0xEF53;

/// How long a grow waits for the guest to see the size the host set.
const DEVICE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// `struct fstrim_range`.
#[repr(C)]
struct TrimRange {
    start: u64,
    len: u64,
    minlen: u64,
}

nix::ioctl_readwrite!(fitrim, b'X', 121, TrimRange);
nix::ioctl_readwrite!(fifreeze, b'X', 119, libc::c_int);
nix::ioctl_readwrite!(fithaw, b'X', 120, libc::c_int);
nix::ioctl_write_ptr!(ext4_resize_fs, b'f', 16, u64);

fn root() -> std::io::Result<std::fs::File> {
    std::fs::File::open("/")
}

/// The root filesystem's block size and size in bytes.
fn statfs() -> std::io::Result<(u64, u64, libc::c_long)> {
    let root = root()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open and `stat` is a valid out-pointer.
    if unsafe { libc::fstatfs(root.as_raw_fd(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let block = stat.f_bsize as u64;
    Ok((
        block,
        stat.f_blocks as u64 * block,
        stat.f_type as libc::c_long,
    ))
}

pub fn size_bytes() -> std::io::Result<u64> {
    statfs().map(|(_, size, _)| size)
}

pub fn sync() {
    nix::unistd::sync();
}

pub fn trim() -> std::io::Result<()> {
    let root = root()?;
    let mut range = TrimRange {
        start: 0,
        len: u64::MAX,
        minlen: 0,
    };
    // SAFETY: the descriptor is open and `range` lives across the call.
    unsafe { fitrim(root.as_raw_fd(), &mut range) }?;
    Ok(())
}

/// Held across a scheduled trim and a freeze, so neither runs under the
/// other; set while the guest's filesystems are frozen.
static FROZEN: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

/// The trim interval the host last gave, which [`trim_periodically`] follows.
static TRIM_INTERVAL: std::sync::OnceLock<tokio::sync::watch::Sender<u32>> =
    std::sync::OnceLock::new();

/// Trims the guest's mounted filesystems every `secs` seconds from now, or
/// never for zero, in place of whatever the host asked before.
pub fn schedule_trim(secs: u32) {
    TRIM_INTERVAL
        .get_or_init(|| {
            let (interval, watched) = tokio::sync::watch::channel(0);
            tokio::spawn(trim_periodically(watched));
            interval
        })
        .send_replace(secs);
}

async fn trim_periodically(mut interval: tokio::sync::watch::Receiver<u32>) {
    loop {
        let secs = *interval.borrow_and_update();
        if secs == 0 {
            if interval.changed().await.is_err() {
                return;
            }
            continue;
        }
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(u64::from(secs))) => {
                let (done, trimmed) = tokio::sync::oneshot::channel();
                std::thread::spawn(move || {
                    let _ = done.send(trim_mounted());
                });
                if let Ok(bytes) = trimmed.await {
                    tracing::debug!(bytes, "trimmed the mounted filesystems");
                }
            }
            changed = interval.changed() => if changed.is_err() {
                return;
            },
        }
    }
}

/// Trims every writable filesystem mounted from a disk that takes discards,
/// at idle I/O priority on a thread of its own, and returns the bytes the
/// filesystems reported trimming. Nothing is trimmed while frozen.
fn trim_mounted() -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    const IOPRIO_WHO_PROCESS: libc::c_long = 1;
    const IOPRIO_IDLE: libc::c_long = 3 << 13;
    // SAFETY: sets this thread's own I/O priority.
    unsafe { libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0, IOPRIO_IDLE) };
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let mut devices = Vec::new();
    let mut trimmed = 0;
    for point in writable_mounts(&mounts) {
        let Ok(dev) = std::fs::metadata(point).map(|meta| meta.dev()) else {
            continue;
        };
        if devices.contains(&dev) || !takes_discards(dev) {
            continue;
        }
        devices.push(dev);
        let frozen = FROZEN.lock().unwrap();
        if *frozen {
            return trimmed;
        }
        let mut range = TrimRange {
            start: 0,
            len: u64::MAX,
            minlen: 0,
        };
        let done = std::fs::File::open(point).and_then(|dir| {
            // SAFETY: the descriptor is open and `range` lives across the call.
            unsafe { fitrim(dir.as_raw_fd(), &mut range) }.map_err(std::io::Error::from)
        });
        drop(frozen);
        match done {
            Ok(_) => trimmed += range.len,
            Err(err) => tracing::debug!(point, %err, "could not trim"),
        }
    }
    trimmed
}

/// The mount points in `mounts`, as `/proc/self/mounts` lists them, of
/// filesystems mounted writable from a device.
fn writable_mounts(mounts: &str) -> Vec<&str> {
    mounts
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [device, point, _, options, ..] = fields[..] else {
                return None;
            };
            (device.starts_with("/dev/") && !options.split(',').any(|option| option == "ro"))
                .then_some(point)
        })
        .collect()
}

/// Whether the block device `dev`, or the disk it is a partition of, takes
/// discards.
fn takes_discards(dev: u64) -> bool {
    let sys = format!("/sys/dev/block/{}:{}", libc::major(dev), libc::minor(dev));
    ["queue", "../queue"].iter().any(|queue| {
        std::fs::read_to_string(format!("{sys}/{queue}/discard_max_bytes"))
            .is_ok_and(|max| max.trim().parse::<u64>().is_ok_and(|max| max > 0))
    })
}

fn mount_points(paths: &[String]) -> Vec<&str> {
    match paths.is_empty() {
        true => vec!["/"],
        false => paths.iter().map(String::as_str).collect(),
    }
}

/// Syncs, then freezes each mount point in turn. One that fails thaws the
/// ones already frozen, so a failed freeze leaves nothing still. A scheduled
/// trim under way finishes first, and none starts until the thaw.
pub fn freeze(paths: &[String]) -> std::io::Result<()> {
    let mut is_frozen = FROZEN.lock().unwrap();
    sync();
    let points = mount_points(paths);
    for (done, point) in points.iter().enumerate() {
        let frozen = std::fs::File::open(point).and_then(|dir| {
            let mut unused = 0;
            // SAFETY: the descriptor is open and `unused` lives across the call.
            match unsafe { fifreeze(dir.as_raw_fd(), &mut unused) } {
                Ok(_) | Err(nix::errno::Errno::EBUSY) => Ok(()),
                Err(err) => Err(std::io::Error::from(err)),
            }
        });
        if let Err(err) = frozen {
            let _ = thaw_points(&points[..done]);
            return Err(std::io::Error::other(format!("freezing {point}: {err}")));
        }
    }
    *is_frozen = true;
    Ok(())
}

pub fn thaw(paths: &[String]) -> std::io::Result<()> {
    let mut is_frozen = FROZEN.lock().unwrap();
    *is_frozen = false;
    thaw_points(&mount_points(paths))
}

fn thaw_points(points: &[&str]) -> std::io::Result<()> {
    let mut first = None;
    for point in points {
        let thawed = std::fs::File::open(point).and_then(|dir| {
            let mut unused = 0;
            // SAFETY: as above.
            match unsafe { fithaw(dir.as_raw_fd(), &mut unused) } {
                // Not frozen, which a thaw after a failed freeze finds.
                Ok(_) | Err(nix::errno::Errno::EINVAL) => Ok(()),
                Err(err) => Err(std::io::Error::from(err)),
            }
        });
        if let Err(err) = thawed {
            first.get_or_insert(err);
        }
    }
    first.map_or(Ok(()), Err)
}

/// The sysfs directory of the block device `/` is mounted from.
fn root_device() -> std::io::Result<String> {
    use std::os::unix::fs::MetadataExt as _;
    let dev = std::fs::metadata("/")?.dev();
    Ok(format!(
        "/sys/dev/block/{}:{}",
        libc::major(dev),
        libc::minor(dev)
    ))
}

/// Bytes of the block device `/` is mounted from, from sysfs.
fn device_bytes() -> std::io::Result<u64> {
    let sectors = std::fs::read_to_string(format!("{}/size", root_device()?))?;
    sectors
        .trim()
        .parse::<u64>()
        .map(|sectors| sectors * 512)
        .map_err(std::io::Error::other)
}

/// The root filesystem's size in bytes, from its superblock on the device.
fn root_size() -> std::io::Result<u64> {
    use std::os::unix::fs::FileExt as _;
    let uevent = std::fs::read_to_string(format!("{}/uevent", root_device()?))?;
    let name = uevent
        .lines()
        .find_map(|line| line.strip_prefix("DEVNAME="))
        .ok_or_else(|| std::io::Error::other("the root device has no name"))?;
    let mut superblock = [0u8; 1024];
    std::fs::File::open(format!("/dev/{name}"))?.read_exact_at(&mut superblock, 1024)?;
    superblock_size(&superblock).map(|(_, size)| size)
}

/// The device size the root was last grown to. Kept across a snapshot, so a
/// restored guest whose disk did not change skips the resize.
static GROWN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Grows an ext4 root to fill its device, online. A root that is not ext4 is
/// left alone, and so is one whose superblock already fills this device: the
/// kernel changes nothing for a root that fills its device, but still flushes
/// the whole journal to disk, which is most of a handshake.
///
/// `expected` is the device size the host set. The guest hears of it through
/// a config interrupt handled on a workqueue, so the call that follows the
/// host's can arrive first; it waits until the device is that big.
pub fn grow(expected: u64) -> std::io::Result<()> {
    let (block, _, kind) = statfs()?;
    if kind != EXT4_SUPER_MAGIC {
        return Ok(());
    }
    let deadline = std::time::Instant::now() + DEVICE_WAIT;
    let mut device = device_bytes()?;
    while device < expected {
        if std::time::Instant::now() >= deadline {
            return Err(std::io::Error::other(format!(
                "the disk is still {device} bytes, not the {expected} the host set"
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        device = device_bytes()?;
    }
    if GROWN.load(std::sync::atomic::Ordering::Relaxed) == device {
        return Ok(());
    }
    let blocks = device / block;
    if root_size()? / block == blocks {
        GROWN.store(device, std::sync::atomic::Ordering::Relaxed);
        return Ok(());
    }
    let root = root()?;
    // SAFETY: the descriptor is open and `blocks` lives across the call.
    unsafe { ext4_resize_fs(root.as_raw_fd(), &blocks) }?;
    GROWN.store(device, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// The disk a resize helper is given, after its own root.
const HELPER_DISK: &str = "/dev/vdb";
/// Where the node puts the e2fsprogs tools in a resize helper's root.
const E2FSCK: &str = "/usr/sbin/e2fsck";
const RESIZE2FS: &str = "/usr/sbin/resize2fs";

/// Whether the host booted this agent as a resize helper rather than a
/// sandbox's guest.
pub fn is_helper() -> bool {
    std::fs::read_to_string("/proc/cmdline").is_ok_and(|cmdline| {
        cmdline
            .split_whitespace()
            .any(|arg| arg == "burrow.mode=resize-disk")
    })
}

/// The block size and the filesystem's size in bytes, from an ext4
/// superblock.
fn superblock_size(superblock: &[u8; 1024]) -> std::io::Result<(u64, u64)> {
    let u32_at = |at: usize| u32::from_le_bytes(superblock[at..at + 4].try_into().unwrap());
    if u16::from_le_bytes([superblock[0x38], superblock[0x39]]) as libc::c_long != EXT4_SUPER_MAGIC
    {
        return Err(std::io::Error::other("the disk holds no ext4 filesystem"));
    }
    let block = 1024u64 << u32_at(0x18);
    let mut blocks = u64::from(u32_at(0x04));
    // INCOMPAT_64BIT.
    if u32_at(0x60) & 0x80 != 0 {
        blocks |= u64::from(u32_at(0x150)) << 32;
    }
    Ok((block, blocks * block))
}

fn helper_size() -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::FileExt as _;
    let mut superblock = [0u8; 1024];
    std::fs::File::open(HELPER_DISK)?.read_exact_at(&mut superblock, 1024)?;
    superblock_size(&superblock)
}

/// e2fsck's exit codes 0 and 1 are a clean filesystem and one it fixed.
async fn check(args: &[&str]) -> Result<(), tonic::Status> {
    let (code, output) = crate::linux::users::run(std::path::Path::new(E2FSCK), args).await?;
    match code {
        0 | 1 => Ok(()),
        code => Err(tonic::Status::failed_precondition(format!(
            "e2fsck exited {code}; the filesystem needs repair before it can shrink: {}",
            output.trim()
        ))),
    }
}

/// Shrinks the unmounted filesystem on the helper's disk to `target` bytes:
/// a forced check, the filesystem's own estimate of its minimum, the shrink,
/// and a read-only check after. Returns its size and the minimum; a target
/// below the minimum changes nothing.
pub async fn shrink(target: u64) -> Result<(u64, u64), tonic::Status> {
    let internal = |err: std::io::Error| tonic::Status::internal(format!("{HELPER_DISK}: {err}"));
    check(&["-f", "-p", HELPER_DISK]).await?;
    let (code, output) =
        crate::linux::users::run(std::path::Path::new(RESIZE2FS), &["-P", HELPER_DISK]).await?;
    let estimate = output
        .lines()
        .find_map(|line| line.strip_prefix("Estimated minimum size of the filesystem: "))
        .and_then(|blocks| blocks.trim().parse::<u64>().ok());
    let Some(estimate) = estimate.filter(|_| code == 0) else {
        return Err(tonic::Status::internal(format!(
            "resize2fs -P exited {code}: {}",
            output.trim()
        )));
    };
    let (block, size) = helper_size().map_err(internal)?;
    let minimum = crate::unix::rootdisk::minimum(estimate * block);
    if target < minimum || target >= size {
        return Ok((size, minimum));
    }
    let blocks = (target / block).to_string();
    let (code, output) =
        crate::linux::users::run(std::path::Path::new(RESIZE2FS), &[HELPER_DISK, &blocks]).await?;
    if code != 0 {
        return Err(tonic::Status::internal(format!(
            "resize2fs exited {code}: {}",
            output.trim()
        )));
    }
    check(&["-f", "-n", HELPER_DISK]).await?;
    sync();
    std::fs::OpenOptions::new()
        .write(true)
        .open(HELPER_DISK)
        .and_then(|disk| disk.sync_all())
        .map_err(internal)?;
    let (_, size) = helper_size().map_err(internal)?;
    Ok((size, minimum))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_filesystems_mounted_writable_from_a_device_are_trimmed() {
        let mounts = "/dev/root / ext4 rw,relatime 0 0
proc /proc proc rw,nosuid 0 0
tmpfs /run tmpfs rw,nosuid 0 0
/dev/vdb /data ext4 rw,relatime 0 0
/dev/vdc /ro ext4 ro,relatime 0 0
/dev/vdd1 /part xfs rw 0 0
";
        assert_eq!(writable_mounts(mounts), ["/", "/data", "/part"]);
    }

    #[test]
    fn a_superblock_gives_the_filesystem_size() {
        let mut superblock = [0u8; 1024];
        superblock[0x38..0x3a].copy_from_slice(&0xEF53u16.to_le_bytes());
        superblock[0x18..0x1c].copy_from_slice(&2u32.to_le_bytes());
        superblock[0x04..0x08].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(superblock_size(&superblock).unwrap(), (4096, 4096 * 1000));
        superblock[0x60..0x64].copy_from_slice(&0x80u32.to_le_bytes());
        superblock[0x150..0x154].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            superblock_size(&superblock).unwrap().1,
            4096 * ((1u64 << 32) + 1000)
        );
        superblock[0x38] = 0;
        assert!(superblock_size(&superblock).is_err());
    }
}
