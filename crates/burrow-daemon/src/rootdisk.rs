//! A sandbox's own root disk, made from its template's image.
//!
//! A Linux guest boots from one writable disk, mounted as
//! `/`, which is a copy-on-write clone of the template's `rootfs.ext4`: a
//! `FICLONE` reflink where the filesystem shares extents (XFS, btrfs), APFS's
//! `clonefile` on a Mac, and a sparse copy of the image's data elsewhere. The
//! image itself stays in the sandbox's directory as `rootfs.ext4`, a hard link
//! the guest never sees, so the disk can always be compared with the image it
//! was cloned from.
//!
//! The host kernel never mounts a disk. A disk no guest has booted yet, a
//! clone of its template's image, is edited with e2fsprogs: `resize2fs` fills
//! it to its size and `debugfs` puts the node's agent in it. Once a guest has
//! run on a disk, it grows as a file and the guest grows its filesystem from
//! inside.

#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tonic::Status;

use burrow_common::disk::MIB;

use crate::chunks::{CHUNK_SIZE, ImageIndex};

/// A sandbox's disk, in its working directory and its snapshots.
pub const ROOT_DISK: &str = "root.ext4";
/// The template's image, as a sandbox's directory and a snapshot hold it.
pub const IMAGE: &str = "rootfs.ext4";

/// What a root disk gets beyond its image when the create names no size.
pub const DEFAULT_HEADROOM_MIB: u32 = 1024;

/// The kernel arguments that mount the root disk.
///
/// `noinit_itable` because a grown disk's new block groups otherwise have
/// their inode tables zeroed in the background, a pass a warm snapshot catches
/// part way and every clone then resumes, writing to its own disk on the
/// guest's only vCPU while its first handshake and exec wait.
pub const BOOT_ARGS: &str = "root=/dev/vda rw rootflags=noinit_itable";

/// The first guest device a volume lands on, after the root disk.
pub const FIRST_VOLUME_DEVICE: u8 = b'b';

/// The drives the guest boots with, before any volume.
pub fn drives() -> Vec<burrow_vmm::DriveSpec> {
    vec![burrow_vmm::DriveSpec::root_rw(ROOT_DISK)]
}

/// A root disk's size for a create asking for `requested` MiB of an image of
/// `image_bytes`: the image plus [`DEFAULT_HEADROOM_MIB`] when it names none,
/// and never smaller than the image.
pub fn disk_mib(requested: u32, image_bytes: u64) -> Result<u32, Status> {
    let image_mib = u32::try_from(image_bytes.div_ceil(MIB)).unwrap_or(u32::MAX);
    match requested {
        0 => Ok(image_mib.saturating_add(DEFAULT_HEADROOM_MIB)),
        mib if mib < image_mib => Err(Status::invalid_argument(format!(
            "a {mib} MiB disk is smaller than its template's {image_mib} MiB image"
        ))),
        mib => Ok(mib),
    }
}

/// How a disk was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// Sharing every block with its source until either is written.
    Clone,
    /// The source's data copied, holes left as holes.
    Copy,
}

/// Directories whose filesystem was found unable to clone, so the attempt is
/// not made, and the warning not given, on every disk.
static UNCLONABLE: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// Directories a disk has been cloned into, sharing its source's blocks.
static CLONABLE: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

fn device_of(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(std::fs::metadata(path)?.dev())
}

/// Makes `dest` a copy of `source` that shares its blocks where the
/// filesystem can, and a sparse copy where it cannot.
pub fn clone_blocking(source: &Path, dest: &Path) -> std::io::Result<Made> {
    clone_created(source, dest, 0o666)
}

/// [`clone_blocking`], creating `dest` with `mode` less the umask.
fn clone_created(source: &Path, dest: &Path, mode: u32) -> std::io::Result<Made> {
    let _ = std::fs::remove_file(dest);
    let pair = (
        device_of(source)?,
        device_of(dest.parent().unwrap_or(Path::new(".")))?,
    );
    if !UNCLONABLE.lock().unwrap().contains(&pair) {
        match reflink(source, dest, mode) {
            Ok(()) => {
                let mut known = CLONABLE.lock().unwrap();
                if !known.contains(&pair) {
                    known.push(pair);
                }
                return Ok(Made::Clone);
            }
            Err(err) if is_unclonable(&err) => {
                let dir = dest.parent().unwrap_or(Path::new("."));
                match is_cross_filesystem(pair, &err) {
                    true => tracing::debug!(
                        source = %source.display(),
                        dest = %dir.display(),
                        "copying a file from another filesystem, which cannot share its blocks"
                    ),
                    false => tracing::warn!(
                        source = %source.display(),
                        dest = %dir.display(),
                        %err,
                        "this filesystem cannot clone disks, so every one is copied: put the data \
                         directory on XFS or btrfs, with images and sandboxes on one filesystem"
                    ),
                }
                UNCLONABLE.lock().unwrap().push(pair);
                let _ = std::fs::remove_file(dest);
            }
            Err(err) => return Err(err),
        }
    }
    sparse_copy(source, dest, mode)?;
    Ok(Made::Copy)
}

pub async fn clone(source: &Path, dest: &Path) -> std::io::Result<Made> {
    let (source, dest) = (source.to_path_buf(), dest.to_path_buf());
    tokio::task::spawn_blocking(move || clone_blocking(&source, &dest))
        .await
        .map_err(std::io::Error::other)?
}

/// Gives `source` a second name at `dest`: a hard link, or where the two are
/// on different mounts a clone owned and permissioned as `source` is, less
/// any ACL grant, so it reaches no one the link would not.
fn link_or_clone_blocking(source: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(source, dest) {
        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => clone_as(source, dest),
        linked => linked,
    }
}

pub async fn link_or_clone(source: &Path, dest: &Path) -> std::io::Result<()> {
    let (source, dest) = (source.to_path_buf(), dest.to_path_buf());
    tokio::task::spawn_blocking(move || link_or_clone_blocking(&source, &dest))
        .await
        .map_err(std::io::Error::other)?
}

/// Renames `source` to `dest`, or clones it there as [`link_or_clone`] does
/// and removes it, across mounts.
pub async fn move_file(source: &Path, dest: &Path) -> std::io::Result<()> {
    match tokio::fs::rename(source, dest).await {
        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
            let (from, to) = (source.to_path_buf(), dest.to_path_buf());
            tokio::task::spawn_blocking(move || clone_as(&from, &to))
                .await
                .map_err(std::io::Error::other)??;
            tokio::fs::remove_file(source).await
        }
        moved => moved,
    }
}

fn clone_as(source: &Path, dest: &Path) -> std::io::Result<()> {
    clone_owned(source, dest).map(drop)
}

/// [`clone_blocking`], owned and permissioned as `source` is, less any ACL
/// grant.
fn clone_owned(source: &Path, dest: &Path) -> std::io::Result<Made> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let meta = std::fs::metadata(source)?;
    let mode = burrow_vmm::plain_mode(source)?;
    let made = clone_created(source, dest, 0o600)?;
    std::os::unix::fs::chown(dest, Some(meta.uid()), Some(meta.gid()))?;
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(mode))?;
    Ok(made)
}

/// Whether disks cloned from `source` into `dir` share blocks with it.
pub fn is_clonable(source: &Path, dir: &Path) -> bool {
    match (device_of(source), device_of(dir)) {
        (Ok(a), Ok(b)) => !UNCLONABLE.lock().unwrap().contains(&(a, b)),
        _ => false,
    }
}

/// Whether a disk cloned from `source` into `dir` will share its blocks, by
/// a clone between the two that has worked, or else by cloning a small file
/// in `dir` now. Two filesystems never share blocks.
pub fn is_clone_shared(source: &Path, dir: &Path) -> bool {
    let (Ok(from), Ok(into)) = (device_of(source), device_of(dir)) else {
        return false;
    };
    if CLONABLE.lock().unwrap().contains(&(from, into)) {
        return true;
    }
    if from != into || UNCLONABLE.lock().unwrap().contains(&(from, into)) {
        return false;
    }
    let probe = dir.join(format!(".burrow-clone-probe-{}", std::process::id()));
    let copy = probe.with_extension("copy");
    let made = std::fs::write(&probe, [0u8; 4096]).and_then(|()| clone_blocking(&probe, &copy));
    let _ = std::fs::remove_file(&probe);
    let _ = std::fs::remove_file(&copy);
    matches!(made, Ok(Made::Clone))
}

/// Whether a clone between the `(source, dest)` devices failed only because
/// the two are different filesystems, which never share blocks, rather than
/// because the destination's filesystem cannot clone.
fn is_cross_filesystem(pair: (u64, u64), err: &std::io::Error) -> bool {
    pair.0 != pair.1 || err.raw_os_error() == Some(libc::EXDEV)
}

fn is_unclonable(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EOPNOTSUPP)
            | Some(libc::EXDEV)
            | Some(libc::EINVAL)
            | Some(libc::ENOTTY)
            | Some(libc::ENOSYS)
    ) || err.kind() == std::io::ErrorKind::Unsupported
}

#[cfg(target_os = "linux")]
fn reflink(source: &Path, dest: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    /// `_IOW(0x94, 9, int)`.
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let from = std::fs::File::open(source)?;
    let to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(dest)?;
    // SAFETY: both descriptors are open for the call.
    if unsafe { libc::ioctl(to.as_raw_fd(), FICLONE as _, from.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn reflink(source: &Path, dest: &Path, _mode: u32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let cstr = |path: &Path| {
        std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::other("a path holds a NUL"))
    };
    let (from, to) = (cstr(source)?, cstr(dest)?);
    // SAFETY: both are NUL-terminated paths.
    if unsafe { libc::clonefile(from.as_ptr(), to.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn reflink(_source: &Path, _dest: &Path, _mode: u32) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Copies `source`'s data to a new `dest` of the same size, leaving holes.
fn sparse_copy(source: &Path, dest: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let from = std::fs::File::open(source)?;
    let to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(dest)?;
    let size = from.metadata()?.len();
    to.set_len(size)?;
    let mut buf = vec![0u8; CHUNK_SIZE as usize];
    for (start, end) in burrow_vmm::data_extents(&from)? {
        let mut at = start;
        while at < end {
            let len = ((end - at) as usize).min(buf.len());
            from.read_exact_at(&mut buf[..len], at)?;
            if buf[..len].iter().any(|&b| b != 0) {
                to.write_all_at(&buf[..len], at)?;
            }
            at += len as u64;
        }
    }
    to.sync_all()
}

/// The magic an Apple sparse image (ASIF), a macOS guest's disk, starts with.
const ASIF_MAGIC: &[u8; 4] = b"shdw";
/// Where an ASIF header holds the disk's size, in 512-byte sectors, big-endian.
const ASIF_SECTORS_AT: u64 = 0x30;

/// The size a disk presents to its guest: an ASIF image's from its header,
/// since its length is only the space it has allocated, and any other disk's
/// its length.
pub fn provisioned_bytes(path: &Path) -> u64 {
    let Ok(file) = std::fs::File::open(path) else {
        return 0;
    };
    let len = file.metadata().map_or(0, |meta| meta.len());
    let mut magic = [0u8; 4];
    let mut sectors = [0u8; 8];
    match file.read_exact_at(&mut magic, 0).is_ok()
        && &magic == ASIF_MAGIC
        && file.read_exact_at(&mut sectors, ASIF_SECTORS_AT).is_ok()
    {
        true => u64::from_be_bytes(sectors).saturating_mul(512),
        false => len,
    }
}

/// Grows a disk file to `mib`. Disks only grow: a smaller size is refused,
/// since the filesystem on it already reaches past it.
pub async fn grow(path: &Path, mib: u32) -> Result<bool, Status> {
    let wanted = u64::from(mib) * MIB;
    let len = tokio::fs::metadata(path)
        .await
        .map_err(|err| Status::internal(format!("reading {}: {err}", path.display())))?
        .len();
    if wanted < len {
        return Err(Status::invalid_argument(format!(
            "disks only grow: this one is {} MiB and {mib} MiB was asked for",
            len.div_ceil(MIB)
        )));
    }
    if wanted == len {
        return Ok(false);
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|err| Status::internal(format!("opening {}: {err}", path.display())))?;
    file.set_len(wanted)
        .and_then(|()| file.sync_all())
        .map_err(|err| Status::internal(format!("growing {}: {err}", path.display())))?;
    Ok(true)
}

/// Grows the filesystem on a disk no guest has booted yet to fill it, here
/// rather than in the guest: offline it is a few writes, where the guest's
/// online resize ends in a journal flush that held a cold boot's handshake
/// for a fifth of a second. A filesystem resize2fs will not touch unchecked,
/// or a node without it, leaves the guest to grow it on its first boot as
/// before.
pub async fn fill(path: &Path) {
    let resized = tokio::process::Command::new("resize2fs")
        .arg(path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .await;
    match resized {
        Ok(output) if output.status.success() => {}
        Ok(output) => tracing::debug!(
            disk = %path.display(),
            err = %String::from_utf8_lossy(&output.stderr).trim(),
            "resize2fs left the disk for the guest to grow"
        ),
        Err(err) => tracing::debug!(%err, "no resize2fs; the guest grows its disk"),
    }
}

/// Grows a disk no guest has booted yet to `mib` and, for an ext4 one,
/// [`fill`]s its filesystem to it.
pub async fn grow_filled(path: &Path, mib: u32, is_ext4: bool) -> Result<(), Status> {
    if grow(path, mib).await? && is_ext4 {
        fill(path).await;
    }
    Ok(())
}

/// Cuts a disk to `mib`, once its guest has shrunk the filesystem on it to
/// fit.
pub async fn cut(path: &Path, mib: u32) -> Result<(), Status> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|err| Status::internal(format!("opening {}: {err}", path.display())))?;
    file.set_len(u64::from(mib) * MIB)
        .and_then(|()| file.sync_all())
        .map_err(|err| Status::internal(format!("shrinking {}: {err}", path.display())))
}

/// What a shrink's working copy of a disk is named after, beside it.
const SHRINKING: &str = ".shrinking";

/// The most a disk may have allocated for a shrink to copy it where its
/// filesystem cannot clone. A larger one is refused rather than copied.
pub const SHRINK_COPY_MAX_BYTES: u64 = 4 << 30;

/// The working copy of `disk` a shrink runs on.
pub fn shrink_copy_path(disk: &Path) -> PathBuf {
    let mut name = disk.file_name().unwrap_or_default().to_os_string();
    name.push(SHRINKING);
    disk.with_file_name(name)
}

/// Shrinks `disk` all or nothing. `shrink` is given a clone of the disk
/// beside it, and works on that alone; once it returns, the clone is synced
/// and renamed over the disk. Until that rename the disk is untouched, and
/// a failure, or a node that stops part way, leaves it as it was, the clone
/// removed then or by [`sweep_shrink_copies`] on the next start.
///
/// A clone shares the disk's blocks until the shrink writes, so the free
/// disk it needs is at most what the shrink can write: the disk's data, or
/// the target size where that is less. Where the filesystem cannot clone,
/// the copy is all the disk's data as well, and a disk with more than
/// [`SHRINK_COPY_MAX_BYTES`] allocated is refused. `reserve_mib` is the
/// node's reserve, which the shrink leaves free.
pub async fn shrink_by_copy<T, F, Fut>(
    disk: &Path,
    target_bytes: u64,
    reserve_mib: Option<u64>,
    shrink: F,
) -> Result<T, Status>
where
    F: FnOnce(PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<T, Status>>,
{
    let copy = {
        let disk = disk.to_path_buf();
        tokio::task::spawn_blocking(move || ShrinkCopy::make(&disk, target_bytes, reserve_mib))
            .await
            .map_err(|err| Status::internal(format!("copying the disk: {err}")))??
    };
    let shrunk = shrink(copy.path.clone()).await?;
    copy.replace().await?;
    Ok(shrunk)
}

/// A shrink's copy of a disk, removed when dropped unless it has replaced
/// the disk.
struct ShrinkCopy {
    disk: PathBuf,
    path: PathBuf,
    is_placed: bool,
}

impl ShrinkCopy {
    fn make(disk: &Path, target_bytes: u64, reserve_mib: Option<u64>) -> Result<Self, Status> {
        use std::os::unix::fs::MetadataExt as _;
        let dir = disk.parent().unwrap_or(Path::new("."));
        let path = shrink_copy_path(disk);
        let allocated = std::fs::metadata(disk)
            .map_err(|err| Status::internal(format!("reading {}: {err}", disk.display())))?
            .blocks()
            * 512;
        let needed = shrink_room(dir, allocated, target_bytes, is_clone_shared(disk, dir))?;
        let (free, total) = crate::diskcap::filesystem_space(dir)
            .map_err(|err| Status::internal(format!("measuring {}: {err}", dir.display())))?;
        let reserve = burrow_common::disk::reserve_bytes(reserve_mib, total);
        if free < needed.saturating_add(reserve) {
            return Err(Status::resource_exhausted(format!(
                "a disk shrinks on a copy of itself, which needs up to {} MiB free beyond the \
                 node's {} MiB reserve, and {} MiB is free",
                needed.div_ceil(MIB),
                reserve / MIB,
                free / MIB,
            )));
        }
        let copy = Self {
            disk: disk.to_path_buf(),
            path,
            is_placed: false,
        };
        clone_owned(disk, &copy.path)
            .map_err(|err| Status::internal(format!("copying {}: {err}", disk.display())))?;
        Ok(copy)
    }

    /// Syncs the copy and its directory, renames it over the disk, and syncs
    /// the directory again.
    async fn replace(mut self) -> Result<(), Status> {
        let dir = self.disk.parent().unwrap_or(Path::new(".")).to_path_buf();
        let name = self.path.file_name().unwrap_or_default();
        crate::fsync::files_then_dir(&dir, vec![name.to_string_lossy().into_owned()])
            .await
            .map_err(|err| Status::internal(format!("syncing the shrunk disk: {err}")))?;
        tokio::fs::rename(&self.path, &self.disk)
            .await
            .map_err(|err| Status::internal(format!("replacing the disk: {err}")))?;
        self.is_placed = true;
        if let Err(err) = crate::fsync::dir(&dir).await {
            tracing::warn!(dir = %dir.display(), %err, "could not sync a shrunk disk's directory");
        }
        Ok(())
    }
}

/// The free disk a shrink's copy in `dir` of a disk with `allocated` bytes
/// may take, or the refusal where the copy would be a full one too large to
/// make.
fn shrink_room(
    dir: &Path,
    allocated: u64,
    target_bytes: u64,
    is_clonable: bool,
) -> Result<u64, Status> {
    let written = allocated.min(target_bytes);
    match is_clonable {
        true => Ok(written),
        false if allocated <= SHRINK_COPY_MAX_BYTES => Ok(allocated + written),
        false => Err(Status::failed_precondition(format!(
            "a disk shrinks on a copy of itself, and the filesystem under {} cannot clone one: \
             this disk holds {} MiB, over the {} MiB a node copies; put the data directory on \
             XFS or btrfs to shrink it",
            dir.display(),
            allocated.div_ceil(MIB),
            SHRINK_COPY_MAX_BYTES / MIB,
        ))),
    }
}

impl Drop for ShrinkCopy {
    fn drop(&mut self) {
        if !self.is_placed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Removes the working copies of shrinks a stopped node left in `dir`,
/// returning how many there were.
pub async fn sweep_shrink_copies(dir: &Path) -> usize {
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return 0;
    };
    let mut removed = 0;
    while let Ok(Some(entry)) = entries.next_entry().await {
        if entry.file_name().to_string_lossy().ends_with(SHRINKING)
            && tokio::fs::remove_file(entry.path()).await.is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// One extent as `FIEMAP` reports it: where a run of the file sits on the
/// device, or `None` where that is not known yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mapped {
    logical: u64,
    end: u64,
    physical: Option<u64>,
    /// Its blocks are shared with another file, as a reflinked clone's are
    /// with what it was cloned from.
    is_shared: bool,
}

#[cfg(target_os = "linux")]
fn fiemap(file: &std::fs::File) -> std::io::Result<Vec<Mapped>> {
    use std::os::fd::AsRawFd as _;
    /// `_IOWR('f', 11, struct fiemap)`.
    const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
    const FLAG_SYNC: u32 = 0x1;
    const EXTENT_LAST: u32 = 0x1;
    const EXTENT_UNKNOWN: u32 = 0x2;
    const EXTENT_DELALLOC: u32 = 0x4;
    const EXTENT_NOT_ALIGNED: u32 = 0x100;
    const EXTENT_DATA_INLINE: u32 = 0x200;
    const EXTENT_SHARED: u32 = 0x2000;
    const COUNT: usize = 256;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Extent {
        logical: u64,
        physical: u64,
        length: u64,
        reserved64: [u64; 2],
        flags: u32,
        reserved: [u32; 3],
    }
    #[repr(C)]
    struct Request {
        start: u64,
        length: u64,
        flags: u32,
        mapped: u32,
        count: u32,
        reserved: u32,
        extents: [Extent; COUNT],
    }

    let size = file.metadata()?.len();
    let mut out = Vec::new();
    let mut start = 0u64;
    while start < size {
        let mut request = Request {
            start,
            length: u64::MAX - start,
            flags: FLAG_SYNC,
            mapped: 0,
            count: COUNT as u32,
            reserved: 0,
            extents: [Extent::default(); COUNT],
        };
        // SAFETY: the descriptor is open and `request` is laid out as the
        // kernel's `struct fiemap` with room for `count` extents after it.
        if unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP as _, &mut request) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if request.mapped == 0 {
            break;
        }
        let mut last = false;
        for extent in &request.extents[..request.mapped as usize] {
            let unknown =
                EXTENT_UNKNOWN | EXTENT_DELALLOC | EXTENT_NOT_ALIGNED | EXTENT_DATA_INLINE;
            out.push(Mapped {
                logical: extent.logical,
                end: extent.logical + extent.length,
                // Block 0 is never file data. A filesystem reporting it for
                // everything is not saying where anything is, and taken at its
                // word would make every chunk look shared with the image.
                physical: (extent.flags & unknown == 0 && extent.physical != 0)
                    .then_some(extent.physical),
                is_shared: extent.flags & EXTENT_SHARED != 0,
            });
            start = extent.logical + extent.length;
            last |= extent.flags & EXTENT_LAST != 0;
        }
        if last {
            break;
        }
    }
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
fn fiemap(_file: &std::fs::File) -> std::io::Result<Vec<Mapped>> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// `extents` cut to `[start, end)`, with runs that continue on the device
/// joined, so two files mapping a range to the same blocks compare equal.
fn mapping_within(extents: &[Mapped], start: u64, end: u64) -> Vec<Mapped> {
    let first = extents.partition_point(|extent| extent.end <= start);
    let mut out: Vec<Mapped> = Vec::new();
    for extent in extents[first..].iter().take_while(|e| e.logical < end) {
        let from = extent.logical.max(start);
        let to = extent.end.min(end);
        let piece = Mapped {
            logical: from,
            end: to,
            physical: extent.physical.map(|p| p + (from - extent.logical)),
            is_shared: false,
        };
        match out.last_mut() {
            Some(prev)
                if prev.end == piece.logical
                    && matches!((prev.physical, piece.physical),
                        (Some(a), Some(b)) if a + (prev.end - prev.logical) == b) =>
            {
                prev.end = piece.end;
            }
            _ => out.push(piece),
        }
    }
    out
}

/// Bytes of `path` on blocks of its own, shared with no other file: what a
/// reflinked clone costs beyond what it was cloned from. All its allocated
/// blocks where the filesystem cannot say.
pub fn unshared_bytes(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt as _;
    let file = std::fs::File::open(path)?;
    match fiemap(&file) {
        Ok(extents) => Ok(extents
            .iter()
            .filter(|extent| !extent.is_shared)
            .map(|extent| extent.end - extent.logical)
            .sum()),
        Err(_) => Ok(file.metadata()?.blocks() * 512),
    }
}

/// The chunks of `disk` that are still exactly `image`'s: every byte of them
/// sits on the same device blocks in both files, or in a hole in both. On a
/// filesystem that reflinks, those are the chunks the guest never wrote,
/// found without reading either file. `None` where the filesystem cannot
/// say, as ZFS cannot (it has no `FIEMAP`), and then every chunk with data is
/// read.
pub fn unchanged_chunks(
    disk: &std::fs::File,
    image: &std::fs::File,
) -> Option<std::collections::BTreeSet<u64>> {
    let (Ok(disk_map), Ok(image_map)) = (fiemap(disk), fiemap(image)) else {
        return None;
    };
    let size = disk.metadata().ok()?.len();
    let mut unchanged = std::collections::BTreeSet::new();
    for n in 0..size.div_ceil(CHUNK_SIZE) {
        let (start, end) = (n * CHUNK_SIZE, ((n + 1) * CHUNK_SIZE).min(size));
        let a = mapping_within(&disk_map, start, end);
        if a.iter().any(|m| m.physical.is_none()) {
            continue;
        }
        if a == mapping_within(&image_map, start, end) {
            unchanged.insert(n);
        }
    }
    Some(unchanged)
}

/// Where an ext4 superblock sits. A freeze and a thaw each rewrite it, with
/// a fresh write time and a counter, and nothing else.
const SUPERBLOCK: std::ops::Range<usize> = 1024..2048;

/// Whether `disk` holds anything `base`, a clone of it taken earlier, does
/// not, other than the ext4 superblock a freeze and thaw rewrite. `None`
/// where the filesystem cannot say without reading both whole.
pub fn changed_since(disk: &Path, base: &Path) -> Option<bool> {
    let (disk, base) = (
        std::fs::File::open(disk).ok()?,
        std::fs::File::open(base).ok()?,
    );
    let size = disk.metadata().ok()?.len();
    if size != base.metadata().ok()?.len() {
        return Some(true);
    }
    let unchanged = unchanged_chunks(&disk, &base)?;
    let mut changed = (0..size.div_ceil(CHUNK_SIZE)).filter(|n| !unchanged.contains(n));
    match (changed.next(), changed.next()) {
        (None, _) => Some(false),
        (Some(0), None) => {
            let len = CHUNK_SIZE.min(size) as usize;
            let (mut a, mut b) = (vec![0u8; len], vec![0u8; len]);
            disk.read_exact_at(&mut a, 0).ok()?;
            base.read_exact_at(&mut b, 0).ok()?;
            let outside = |buf: &[u8]| {
                let end = SUPERBLOCK.end.min(buf.len());
                let start = SUPERBLOCK.start.min(end);
                [buf[..start].to_vec(), buf[end..].to_vec()]
            };
            Some(outside(&a) != outside(&b))
        }
        _ => Some(true),
    }
}

/// What a create wants its root disk to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    pub mib: u32,
    /// An ext4 root, which the host fills to the disk with `resize2fs`, and
    /// whose baked agent is replaced with the node's where it differs.
    pub is_linux: bool,
    /// Keep the image's own agent: a build's disk becomes an image whose
    /// manifest names the agent it was built on.
    pub is_agent_kept: bool,
}

/// What a base was made as: from which version of the image, at what size,
/// and whether the node's agent replaced the image's.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BaseKey {
    version: String,
    mib: u32,
    is_agent_installed: bool,
}

/// Root disks made ahead of the creates that need them, one per template:
/// the image at the size the last create asked for, its filesystem filled
/// to it and, for an image built with another agent than the node's, with
/// the node's agent in place of its own.
///
/// A create whose disk a base can serve clones it, or renames it into place
/// on a filesystem that cannot clone, and its guest boots with nothing left
/// to grow and no agent to upload. One it cannot serve is made as before,
/// and the base is made again for it in the background. A base serves any
/// create at least its size, so alternating sizes settle on the smaller.
///
/// A base never leaves this node: the image and its digest are untouched, and
/// a disk cloned from a base differs from the image only in blocks a guest's
/// own writes would differ in.
#[derive(Clone)]
pub struct Spares {
    dir: PathBuf,
    /// The agent this node boots Linux guests with.
    agent: Option<crate::guestconn::GuestUpgrade>,
    held: std::sync::Arc<Mutex<HashMap<String, (BaseKey, PathBuf)>>>,
    filling: std::sync::Arc<Mutex<std::collections::HashSet<String>>>,
}

impl Spares {
    /// Bases are cheap to make again, so whatever a previous run left is
    /// dropped rather than trusted.
    pub fn new(dir: PathBuf, agent: Option<crate::guestconn::GuestUpgrade>) -> Self {
        let _ = std::fs::remove_dir_all(&dir);
        Self {
            dir,
            agent,
            held: Default::default(),
            filling: Default::default(),
        }
    }

    /// Makes `dest` a root disk of `wanted` from `template`'s image.
    pub async fn take(
        &self,
        templates_dir: &Path,
        template: &str,
        dest: &Path,
        wanted: Wanted,
    ) -> Result<(), Status> {
        let io = |err: std::io::Error| Status::internal(format!("making the root disk: {err}"));
        let image = templates_dir.join(template).join(IMAGE);
        let dir = dest.parent().unwrap_or(Path::new("."));
        let version = image_version(&image).map_err(io)?;
        let is_agent_installed = match &self.agent {
            Some(agent) if wanted.is_linux && !wanted.is_agent_kept => {
                crate::template::baked_agent(templates_dir, template).await != agent.digest
            }
            _ => false,
        };
        let held = self.held.lock().unwrap().get(template).cloned();
        let base = held.filter(|(made, _)| {
            made.version == version
                && made.mib <= wanted.mib
                && made.is_agent_installed == is_agent_installed
        });
        let (made_mib, refill) = match base {
            Some((made, base)) if is_clonable(&base, dir) => {
                clone(&base, dest).await.map_err(io)?;
                (Some(made.mib), None)
            }
            Some((made, base)) if tokio::fs::rename(&base, dest).await.is_ok() => {
                self.held.lock().unwrap().remove(template);
                (Some(made.mib), Some(made))
            }
            _ => {
                clone(&image, dest).await.map_err(io)?;
                let made = BaseKey {
                    version,
                    mib: wanted.mib,
                    is_agent_installed,
                };
                (None, Some(made))
            }
        };
        if made_mib != Some(wanted.mib) {
            grow_filled(dest, wanted.mib, wanted.is_linux).await?;
        }
        if let Some(made) = refill {
            self.refill(template.to_string(), made, image);
        }
        Ok(())
    }

    /// Makes a template's base behind whatever took or missed the last.
    fn refill(&self, template: String, made: BaseKey, image: PathBuf) {
        if !self.filling.lock().unwrap().insert(template.clone()) {
            return;
        }
        let spares = self.clone();
        tokio::spawn(async move {
            let path = spares.dir.join(format!(
                "{template}-{}-{}{}.ext4",
                made.version,
                made.mib,
                if made.is_agent_installed {
                    "-agent"
                } else {
                    ""
                }
            ));
            let made = async {
                tokio::fs::create_dir_all(&spares.dir).await?;
                let temp = path.with_extension("tmp");
                clone(&image, &temp).await?;
                let mut made = made;
                if made.is_agent_installed
                    && let Some(agent) = &spares.agent
                    && let Err(err) = install_agent(&temp, &agent.path).await
                {
                    tracing::warn!(base = template, %err, "could not put the node's agent in a base disk");
                    made.is_agent_installed = false;
                }
                grow_filled(&temp, made.mib, true)
                    .await
                    .map_err(|err| std::io::Error::other(err.message().to_string()))?;
                tokio::fs::rename(&temp, &path).await?;
                Ok::<_, std::io::Error>(made)
            }
            .await;
            match made {
                // A template deleted while its base was made keeps none.
                Ok(_) if !tokio::fs::try_exists(&image).await.unwrap_or(false) => {
                    let _ = tokio::fs::remove_file(&path).await;
                }
                Ok(made) => {
                    let stale = spares
                        .held
                        .lock()
                        .unwrap()
                        .insert(template.clone(), (made, path.clone()));
                    if let Some((_, stale)) = stale.filter(|(_, stale)| *stale != path) {
                        let _ = tokio::fs::remove_file(stale).await;
                    }
                }
                Err(err) => tracing::warn!(base = template, %err, "could not make a base disk"),
            }
            spares.filling.lock().unwrap().remove(&template);
        });
    }

    /// Drops a deleted template's base.
    pub async fn forget(&self, template: &str) {
        let spare = self.held.lock().unwrap().remove(template);
        if let Some((_, spare)) = spare {
            let _ = tokio::fs::remove_file(spare).await;
        }
    }
}

/// Replaces `/usr/bin/burrow-guest` in an image no guest has booted with
/// `agent`, by debugfs, which edits the filesystem without mounting it, and
/// reads it back to be sure.
async fn install_agent(image: &Path, agent: &Path) -> std::io::Result<()> {
    const AT: &str = "/usr/bin/burrow-guest";
    let debugfs = |args: &[&str], commands: Option<String>| {
        let mut command = tokio::process::Command::new("debugfs");
        command
            .args(args)
            .arg(image)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        async move {
            let mut child = command.spawn()?;
            let mut stdin = child.stdin.take().expect("piped");
            if let Some(commands) = commands {
                tokio::io::AsyncWriteExt::write_all(&mut stdin, commands.as_bytes()).await?;
            }
            drop(stdin);
            match child.wait().await? {
                status if status.success() => Ok(()),
                status => Err(std::io::Error::other(format!("debugfs {status}"))),
            }
        }
    };
    // debugfs splits its commands' arguments on whitespace.
    let argument = |path: &Path| {
        path.to_str()
            .filter(|path| !path.contains(char::is_whitespace))
            .map(str::to_owned)
            .ok_or_else(|| std::io::Error::other(format!("debugfs cannot name {}", path.display())))
    };
    debugfs(
        &["-w", "-f", "-"],
        Some(format!(
            "cd /usr/bin\nrm burrow-guest\nwrite {} burrow-guest\n\
             sif burrow-guest mode 0100755\nsif burrow-guest uid 0\nsif burrow-guest gid 0\n",
            argument(agent)?
        )),
    )
    .await?;
    let back = image.with_extension("agent");
    let dumped = debugfs(&["-R", &format!("dump {AT} {}", argument(&back)?)], None).await;
    let same = match dumped {
        Ok(()) => tokio::fs::read(&back).await? == tokio::fs::read(agent).await?,
        Err(_) => false,
    };
    let _ = tokio::fs::remove_file(&back).await;
    match same {
        true => Ok(()),
        false => Err(std::io::Error::other(format!(
            "{AT} does not read back as the node's agent"
        ))),
    }
}

/// Which version of a template's image a base copies. Linux hands a freed
/// inode to the next file at once, so an image replaced within a second keeps
/// its inode and whole-second times; the change time in nanoseconds and the
/// size tell the two apart.
fn image_version(image: &Path) -> std::io::Result<String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(image)?;
    Ok(format!(
        "{}-{}-{}-{}.{}-{}.{}",
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec()
    ))
}

/// An image a root disk was cloned from: the file, its digest, and the
/// digest of each chunk of it.
#[derive(Debug, Clone)]
pub struct Image {
    pub digest: String,
    pub path: PathBuf,
    pub index: ImageIndex,
}

/// What [`image_of`] remembers about a file so that it reads it once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    digest: String,
}

/// The image at `path`: its digest and chunk index, computed in one read the
/// first time and remembered by inode after. The file is adopted into the
/// blob store under its digest, by a hard link, so a node looking for the
/// image by digest finds it there while anything still links it.
pub async fn image_of(blobs: &crate::blobs::BlobStore, path: &Path) -> Result<Image, Status> {
    let io =
        |err: std::io::Error| Status::internal(format!("reading image {}: {err}", path.display()));
    let stamp = {
        use std::os::unix::fs::MetadataExt as _;
        let meta = tokio::fs::metadata(path).await.map_err(io)?;
        Known {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_ns: meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128,
            digest: String::new(),
        }
    };
    let known_path = blobs.inode_record(stamp.dev, stamp.ino);
    if let Ok(bytes) = tokio::fs::read(&known_path).await
        && let Ok(known) = serde_json::from_slice::<Known>(&bytes)
        && (Known {
            digest: String::new(),
            ..known.clone()
        }) == stamp
        && let Some(digest) = crate::blobs::Digest::parse(&known.digest)
        && let Ok(bytes) = tokio::fs::read(blobs.index_path(&digest)).await
        && let Ok(index) = serde_json::from_slice::<ImageIndex>(&bytes)
    {
        return Ok(Image {
            digest: known.digest,
            path: path.to_path_buf(),
            index,
        });
    }

    let file = path.to_path_buf();
    let (digest, index) = tokio::task::spawn_blocking(move || index_file(&file))
        .await
        .map_err(|err| Status::internal(format!("indexing did not run: {err}")))?
        .map_err(io)?;
    let parsed = crate::blobs::Digest::parse(&digest).expect("a sha-256 in hex");
    blobs.adopt(path, &parsed).await.map_err(io)?;
    let json = serde_json::to_vec(&index)
        .map_err(std::io::Error::other)
        .map_err(io)?;
    let index_file = blobs.index_path(&parsed);
    crate::fsync::replace(&index_file, &index_file.with_extension("tmp"), json)
        .await
        .map_err(io)?;
    if let Some(parent) = known_path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let known = Known {
        digest: digest.clone(),
        ..stamp
    };
    let _ = tokio::fs::write(&known_path, serde_json::to_vec(&known).unwrap_or_default()).await;
    Ok(Image {
        digest,
        path: path.to_path_buf(),
        index,
    })
}

/// Records `index` as the chunk index of the image at `path`, whose digest
/// is `digest`, as [`image_of`] would after reading it, so neither it nor a
/// build fetch taking chunks from the file reads it again.
pub async fn remember(
    blobs: &crate::blobs::BlobStore,
    path: &Path,
    digest: &str,
    index: &ImageIndex,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let parsed = crate::blobs::Digest::parse(digest)
        .ok_or_else(|| std::io::Error::other(format!("{digest:?} is not a sha-256 digest")))?;
    let meta = tokio::fs::metadata(path).await?;
    let index_file = blobs.index_path(&parsed);
    let known_path = blobs.inode_record(meta.dev(), meta.ino());
    if let Some(parent) = known_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let json = serde_json::to_vec(index).map_err(std::io::Error::other)?;
    crate::fsync::replace(&index_file, &index_file.with_extension("tmp"), json).await?;
    let known = Known {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.len(),
        mtime_ns: meta.mtime() as i128 * 1_000_000_000 + meta.mtime_nsec() as i128,
        digest: digest.to_string(),
    };
    tokio::fs::write(
        &known_path,
        serde_json::to_vec(&known).map_err(std::io::Error::other)?,
    )
    .await
}

/// The chunk index recorded for the image with `digest`, if one is.
pub async fn remembered(blobs: &crate::blobs::BlobStore, digest: &str) -> Option<ImageIndex> {
    let parsed = crate::blobs::Digest::parse(digest)?;
    let bytes = tokio::fs::read(blobs.index_path(&parsed)).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// A file's SHA-256 and its chunk index, from one sequential read.
fn index_file(path: &Path) -> std::io::Result<(String, ImageIndex)> {
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    let mut whole = Sha256::new();
    let mut chunks = BTreeMap::new();
    let mut buf = vec![0u8; CHUNK_SIZE as usize];
    let mut n = 0u64;
    while n * CHUNK_SIZE < size {
        let len = (size - n * CHUNK_SIZE).min(CHUNK_SIZE) as usize;
        file.read_exact_at(&mut buf[..len], n * CHUNK_SIZE)?;
        whole.update(&buf[..len]);
        if buf[..len].iter().any(|&b| b != 0) {
            chunks.insert(n, hex::encode(Sha256::digest(&buf[..len])));
        }
        n += 1;
    }
    Ok((
        hex::encode(whole.finalize()),
        ImageIndex {
            size,
            chunk_size: CHUNK_SIZE,
            chunks,
        },
    ))
}

/// The image with `digest` on this node: in the blob store, or as one of its
/// templates' images, a macOS template's disk among them. A template's is
/// indexed the first time it is looked at and found by inode after, so the
/// search reads each image once.
pub async fn local_image(
    blobs: &crate::blobs::BlobStore,
    templates_dir: &Path,
    digest: &str,
) -> Option<Image> {
    let parsed = crate::blobs::Digest::parse(digest)?;
    if blobs.has(&parsed).await {
        return image_of(blobs, &blobs.path(&parsed)).await.ok();
    }
    let mut entries = tokio::fs::read_dir(templates_dir).await.ok()?;
    while let Ok(Some(entry)) = entries.next_entry().await {
        for name in [IMAGE, burrow_vmm::VZ_DISK_FILE] {
            let path = entry.path().join(name);
            if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
                continue;
            }
            if let Ok(image) = image_of(blobs, &path).await
                && image.digest == digest
            {
                return Some(image);
            }
        }
    }
    None
}

/// Indexes every template's image behind the node's start, so the first
/// restore that looks for one does not read it on its own critical path.
pub async fn index_templates(blobs: &crate::blobs::BlobStore, templates_dir: &Path) {
    let Ok(mut entries) = tokio::fs::read_dir(templates_dir).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path().join(IMAGE);
        if tokio::fs::try_exists(&path).await.unwrap_or(false)
            && let Err(err) = image_of(blobs, &path).await
        {
            tracing::debug!(image = %path.display(), err = err.message(), "could not index an image");
        }
    }
}

/// Object key of an image's index in the store.
pub fn remote_index_key(digest: &str) -> String {
    format!("images/{digest}.caibx")
}

/// Puts an image into the object store once: its chunks, then the index that
/// names them. A store that already has the index has the chunks.
pub async fn upload_image(
    store: &crate::objstore::ObjectStore,
    image: &Image,
) -> Result<(), Status> {
    // An image is a template's, shared by every disk made from it.
    let store = &store.plain();
    let key = remote_index_key(&image.digest);
    // Put again when it is there, which refreshes its age: the collector
    // takes the index of an image no manifest names once it is past the
    // grace, and the manifest of the upload this is for is still to come.
    if let Some(bytes) = store.get_bytes(&key).await? {
        return store.put_bytes(&key, bytes).await;
    }
    let dir = image.path.parent().unwrap_or(Path::new("/"));
    let name = image
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let index = crate::chunks::put_image(store, dir, &[name], None, &Default::default()).await?;
    if index.chunks != image.index.chunks {
        return Err(Status::internal(format!(
            "image {} changed while it was uploaded",
            image.digest
        )));
    }
    crate::chunks::put_index(store, &key, &index).await
}

/// Puts the image back if the collector took its index while an upload
/// naming it was in flight. Called once that upload's manifest is written,
/// after which the collector wants the image.
pub async fn confirm_image(
    store: &crate::objstore::ObjectStore,
    image: &Image,
) -> Result<(), Status> {
    if store.exists(&remote_index_key(&image.digest)).await? {
        return Ok(());
    }
    tracing::warn!(
        image = image.digest,
        "the collector took an image an upload names; putting it back"
    );
    upload_image(store, image).await
}

/// Brings the image with `digest` onto this node from the object store,
/// verified whole against its digest before it is adopted.
pub async fn fetch_image(
    store: &crate::objstore::ObjectStore,
    blobs: &crate::blobs::BlobStore,
    templates_dir: &Path,
    digest: &str,
) -> Result<Image, Status> {
    let store = &store.plain();
    if let Some(image) = local_image(blobs, templates_dir, digest).await {
        return Ok(image);
    }
    let parsed = crate::blobs::Digest::parse(digest)
        .ok_or_else(|| Status::data_loss(format!("{digest:?} is not an image digest")))?;
    let index = crate::chunks::read_index(store, &remote_index_key(digest))
        .await?
        .ok_or_else(|| Status::not_found(format!("image {digest} is not in the object store")))?;
    let incoming = blobs.incoming_path(&parsed);
    let started = std::time::Instant::now();
    crate::chunks::get_image(store, &index, &incoming).await?;
    let actual = crate::blobs::hash_file(&incoming)
        .await
        .map_err(|err| Status::internal(format!("hashing fetched image {digest}: {err}")))?;
    if actual != parsed {
        let _ = tokio::fs::remove_file(&incoming).await;
        return Err(Status::data_loss(format!(
            "image {digest} from the object store hashed as {actual}"
        )));
    }
    tokio::fs::rename(&incoming, blobs.path(&parsed))
        .await
        .map_err(|err| Status::internal(format!("adopting image {digest}: {err}")))?;
    tracing::info!(
        image = digest,
        bytes = index.stored_bytes(),
        took_ms = started.elapsed().as_millis() as u64,
        "image fetched from the object store"
    );
    image_of(blobs, &blobs.path(&parsed)).await
}

/// The chunk digests every image index in the store names, and the digests
/// of the images themselves, for the collector. Indexes of images no manifest
/// names any more and older than `grace` are removed instead.
pub async fn remote_image_refs(
    store: &crate::objstore::ObjectStore,
    wanted: &std::collections::HashSet<String>,
    grace: std::time::Duration,
    out: &mut std::collections::HashSet<String>,
) -> Result<usize, Status> {
    let store = &store.plain();
    let cutoff = std::time::SystemTime::now() - grace;
    let mut removed = 0;
    for (key, modified) in store.list_aged("images/").await? {
        let Some(digest) = key
            .strip_prefix("images/")
            .and_then(|rest| rest.strip_suffix(".caibx"))
        else {
            continue;
        };
        if !wanted.contains(digest) && modified.is_some_and(|at| at <= cutoff) {
            // Its chunks still count for this pass, and its age is read
            // again just before the delete: an upload naming the image may
            // have just put its index again, its manifest still to come.
            if let Some(index) = crate::chunks::read_index(store, &key).await? {
                out.extend(index.digests());
            }
            if store.modified(&key).await?.is_some_and(|at| at <= cutoff) {
                store.delete(&key).await?;
                removed += 1;
            }
            continue;
        }
        if let Some(index) = crate::chunks::read_index(store, &key).await? {
            out.extend(index.digests());
        }
    }
    Ok(removed)
}

/// Builds `dest` from a disk index: a clone of `image` where one is given,
/// with only the chunks that differ from it fetched, or every chunk fetched
/// where none is. Returns the bytes fetched.
pub async fn materialise(
    store: &crate::objstore::ObjectStore,
    index: &ImageIndex,
    image: Option<&Image>,
    dest: &Path,
) -> Result<u64, Status> {
    let Some(image) = image else {
        crate::chunks::get_image(store, index, dest).await?;
        return Ok(index.stored_bytes());
    };
    if index.chunk_size != image.index.chunk_size {
        return Err(Status::data_loss(
            "a disk index and its image are cut in different chunk sizes",
        ));
    }
    clone(&image.path, dest)
        .await
        .map_err(|err| Status::internal(format!("cloning image {}: {err}", image.digest)))?;
    let differing: HashMap<u64, Option<String>> = index
        .chunks
        .keys()
        .chain(image.index.chunks.keys())
        .copied()
        .filter(|n| index.chunks.get(n) != image.index.chunks.get(n))
        .map(|n| (n, index.chunks.get(&n).cloned()))
        .collect();
    crate::chunks::patch(store, dest, index.size, index.chunk_size, differing).await
}

#[cfg(test)]
mod tests {
    /// A file copied in from another filesystem cannot share blocks however
    /// capable the data directory is, so only a clone within one filesystem
    /// that fails says the filesystem cannot clone.
    #[test]
    fn only_a_clone_within_one_filesystem_blames_it() {
        let exdev = std::io::Error::from_raw_os_error(libc::EXDEV);
        let unsupported = std::io::Error::from_raw_os_error(libc::EOPNOTSUPP);
        assert!(super::is_cross_filesystem((1, 2), &unsupported));
        assert!(super::is_cross_filesystem((1, 1), &exdev));
        assert!(!super::is_cross_filesystem((1, 1), &unsupported));
    }

    /// A template keeps one base, which serves a create of its size or more,
    /// is replaced by a new version of its image, and goes with the template.
    #[tokio::test]
    async fn a_template_keeps_one_base_and_loses_it_when_deleted() {
        let root = std::env::temp_dir().join(format!("burrow-spares-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let builds = root.join("builds");
        let image = builds.join("t").join(IMAGE);
        std::fs::create_dir_all(image.parent().unwrap()).unwrap();
        let spares = Spares::new(root.join("spares"), None);
        let filled = |spares: &Spares| {
            let spares = spares.clone();
            async move {
                while !spares.filling.lock().unwrap().is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                std::fs::read_dir(&spares.dir).map_or(0, |dir| dir.count())
            }
        };
        let wanted = |mib| Wanted {
            mib,
            is_linux: false,
            is_agent_kept: false,
        };
        let disk = root.join("disk");
        for bytes in [b"one".as_slice(), b"two"] {
            let _ = std::fs::remove_file(&image);
            std::fs::write(&image, bytes).unwrap();
            for mib in [1, 2] {
                spares.take(&builds, "t", &disk, wanted(mib)).await.unwrap();
                assert_eq!(
                    std::fs::metadata(&disk).unwrap().len(),
                    u64::from(mib) * MIB
                );
                assert_eq!(&std::fs::read(&disk).unwrap()[..3], bytes);
                assert_eq!(filled(&spares).await, 1);
            }
        }
        spares.forget("t").await;
        assert_eq!(filled(&spares).await, 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "burrow-rootdisk-{name}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A sparse file of `mode` with one page of data in its middle.
    fn sparse_source(dir: &Path, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join("warm.mem");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(8 * MIB).unwrap();
        file.write_all_at(&[7; 4096], 4 * MIB).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn assert_reads_as(copy: &Path, source: &Path) {
        use std::os::unix::fs::MetadataExt as _;
        let (from, to) = (
            std::fs::metadata(source).unwrap(),
            std::fs::metadata(copy).unwrap(),
        );
        assert_ne!(from.ino(), to.ino());
        assert_eq!(
            (to.uid(), to.gid(), to.mode() & 0o7777),
            (from.uid(), from.gid(), from.mode() & 0o7777)
        );
        assert_eq!(std::fs::read(copy).unwrap(), std::fs::read(source).unwrap());
        #[cfg(target_os = "linux")]
        assert!(to.blocks() * 512 < MIB, "the holes were filled in");
    }

    #[test]
    fn a_clone_in_place_of_a_link_is_owned_and_permissioned_as_its_source() {
        let dir = scratch("clone-as");
        let source = sparse_source(&dir, 0o600);
        clone_as(&source, &dir.join("copy")).unwrap();
        assert_reads_as(&dir.join("copy"), &source);
        std::fs::create_dir(dir.join("template")).unwrap();
        let kernel = sparse_source(&dir.join("template"), 0o644);
        clone_as(&kernel, &dir.join("kernel-copy")).unwrap();
        assert_reads_as(&dir.join("kernel-copy"), &kernel);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_link_on_one_mount_stays_a_link() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = scratch("link");
        let source = sparse_source(&dir, 0o600);
        link_or_clone_blocking(&source, &dir.join("linked")).unwrap();
        assert_eq!(
            std::fs::metadata(dir.join("linked")).unwrap().ino(),
            std::fs::metadata(&source).unwrap().ino()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Between the temporary directory and `/dev/shm`, where the two are
    /// different mounts.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn across_mounts_a_link_is_a_clone_and_a_move_a_clone_and_remove() {
        let (dir, shm) = (
            scratch("cross"),
            Path::new("/dev/shm").join(format!(
                "burrow-rootdisk-cross-{}",
                uuid::Uuid::new_v4().simple()
            )),
        );
        let source = sparse_source(&dir, 0o600);
        if std::fs::create_dir(&shm).is_err() {
            std::fs::remove_dir_all(&dir).unwrap();
            return;
        }
        let probe = std::fs::hard_link(&source, shm.join("probe"));
        if probe.is_ok() || probe.unwrap_err().raw_os_error() != Some(libc::EXDEV) {
            std::fs::remove_dir_all(&dir).unwrap();
            std::fs::remove_dir_all(&shm).unwrap();
            return;
        }
        link_or_clone(&source, &shm.join("linked")).await.unwrap();
        assert_reads_as(&shm.join("linked"), &source);
        let kept = std::fs::read(&source).unwrap();
        move_file(&shm.join("linked"), &dir.join("moved"))
            .await
            .unwrap();
        assert!(!shm.join("linked").exists());
        assert_eq!(std::fs::read(dir.join("moved")).unwrap(), kept);
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&shm).unwrap();
    }

    #[test]
    fn the_root_disk_boots_writable() {
        assert!(BOOT_ARGS.contains(" rw"));
        let drives = drives();
        assert_eq!(drives.len(), 1);
        assert!(drives[0].is_root && !drives[0].is_read_only);
    }

    #[test]
    fn an_asif_image_is_its_header_size_and_a_raw_disk_its_length() {
        let dir = scratch("asif");
        let raw = dir.join("raw");
        std::fs::write(&raw, vec![0u8; 4096]).unwrap();
        assert_eq!(provisioned_bytes(&raw), 4096);
        // The header of a 64 GiB image as `diskutil image create` wrote it.
        let mut header = vec![0u8; 512];
        header[..8].copy_from_slice(b"shdw\0\0\0\x01");
        header[0x30..0x38].copy_from_slice(&0x0800_0000u64.to_be_bytes());
        let asif = dir.join("disk.img");
        std::fs::write(&asif, &header).unwrap();
        assert_eq!(provisioned_bytes(&asif), 64 << 30);
        assert_eq!(provisioned_bytes(&dir.join("missing")), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_disk_is_the_image_plus_headroom_and_never_smaller() {
        assert_eq!(disk_mib(0, 300 * MIB).unwrap(), 300 + DEFAULT_HEADROOM_MIB);
        assert_eq!(
            disk_mib(0, 300 * MIB + 1).unwrap(),
            301 + DEFAULT_HEADROOM_MIB
        );
        assert_eq!(disk_mib(4096, 300 * MIB).unwrap(), 4096);
        assert_eq!(disk_mib(300, 300 * MIB).unwrap(), 300);
        assert_eq!(
            disk_mib(299, 300 * MIB).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn a_clone_has_the_image_bytes_and_holes() {
        let dir = scratch("clone");
        let image = dir.join("image");
        let file = std::fs::File::create(&image).unwrap();
        file.set_len(8 * MIB).unwrap();
        file.write_all_at(b"burrow", 3 * MIB).unwrap();
        drop(file);
        let disk = dir.join("disk");
        clone_blocking(&image, &disk).unwrap();
        assert_eq!(
            std::fs::read(&disk).unwrap(),
            std::fs::read(&image).unwrap()
        );
        // A second clone over the first replaces it.
        clone_blocking(&image, &disk).unwrap();
        assert_eq!(std::fs::metadata(&disk).unwrap().len(), 8 * MIB);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sparse_copy_keeps_the_size_and_the_data() {
        let dir = scratch("sparse");
        let image = dir.join("image");
        let file = std::fs::File::create(&image).unwrap();
        file.set_len(4 * MIB + 17).unwrap();
        file.write_all_at(&[7u8; 4096], MIB).unwrap();
        file.write_all_at(b"end", 4 * MIB + 14).unwrap();
        drop(file);
        let copy = dir.join("copy");
        sparse_copy(&image, &copy, 0o600).unwrap();
        assert_eq!(
            std::fs::read(&copy).unwrap(),
            std::fs::read(&image).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_disk_grows_and_never_shrinks() {
        let dir = scratch("grow");
        let disk = dir.join("disk");
        std::fs::File::create(&disk)
            .unwrap()
            .set_len(2 * MIB)
            .unwrap();
        assert!(grow(&disk, 4).await.unwrap());
        assert_eq!(std::fs::metadata(&disk).unwrap().len(), 4 * MIB);
        assert!(!grow(&disk, 4).await.unwrap());
        assert_eq!(
            grow(&disk, 3).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A freeze and thaw rewrite the superblock and nothing else, which is
    /// not a change worth a checkpoint; a write anywhere else is.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_rewritten_superblock_is_not_a_change() {
        let dir = scratch("changed");
        let disk = dir.join("disk");
        let file = std::fs::File::create(&disk).unwrap();
        file.set_len(4 * MIB).unwrap();
        file.write_all_at(&[1; 8192], 0).unwrap();
        file.write_all_at(&[2; 8192], 2 * MIB).unwrap();
        file.sync_all().unwrap();
        let base = dir.join("base");
        if clone_blocking(&disk, &base).unwrap() != Made::Clone {
            return;
        }
        assert_eq!(changed_since(&disk, &base), Some(false));
        file.write_all_at(&[9; 1024], 1024).unwrap();
        file.sync_all().unwrap();
        assert_eq!(changed_since(&disk, &base), Some(false));
        file.write_all_at(&[9; 16], 4096).unwrap();
        file.sync_all().unwrap();
        assert_eq!(changed_since(&disk, &base), Some(true));
        clone_blocking(&disk, &base).unwrap();
        file.write_all_at(&[7; 4096], 3 * MIB).unwrap();
        file.sync_all().unwrap();
        assert_eq!(changed_since(&disk, &base), Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mappings_compare_by_where_the_bytes_sit() {
        let image = vec![
            Mapped {
                logical: 0,
                end: 4096,
                physical: Some(1 << 20),
                is_shared: false,
            },
            Mapped {
                logical: 4096,
                end: 8192,
                physical: Some((1 << 20) + 4096),
                is_shared: false,
            },
        ];
        // The same blocks, reported as one extent.
        let disk = vec![Mapped {
            logical: 0,
            end: 8192,
            physical: Some(1 << 20),
            is_shared: false,
        }];
        assert_eq!(
            mapping_within(&image, 0, 8192),
            mapping_within(&disk, 0, 8192)
        );
        // Rewritten in the middle: elsewhere on the device.
        let rewritten = vec![
            Mapped {
                logical: 0,
                end: 4096,
                physical: Some(1 << 20),
                is_shared: false,
            },
            Mapped {
                logical: 4096,
                end: 8192,
                physical: Some(9 << 20),
                is_shared: false,
            },
        ];
        assert_ne!(
            mapping_within(&image, 0, 8192),
            mapping_within(&rewritten, 0, 8192)
        );
        assert_eq!(
            mapping_within(&image, 0, 4096),
            mapping_within(&rewritten, 0, 4096)
        );
    }

    #[tokio::test]
    async fn an_image_is_indexed_once_and_adopted_by_digest() {
        let dir = scratch("image");
        let blobs = crate::blobs::BlobStore::new(&dir);
        let path = dir.join("rootfs.ext4");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(3 * MIB).unwrap();
        file.write_all_at(b"x", 2 * MIB + 5).unwrap();
        drop(file);
        let image = image_of(&blobs, &path).await.unwrap();
        assert_eq!(image.index.size, 3 * MIB);
        assert_eq!(
            image.index.chunks.keys().copied().collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(
            image.digest,
            crate::blobs::hash_file(&path).await.unwrap().to_string()
        );
        let found = local_image(&blobs, &dir, &image.digest).await.unwrap();
        assert_eq!(found.index.chunks, image.index.chunks);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An upload relying on an image already in the store refreshes its
    /// index, so the collector does not take it before the upload's manifest
    /// names it; one that took it anyway still counts its chunks for that
    /// pass, and the upload puts it back once its manifest is written.
    #[tokio::test]
    async fn an_image_an_upload_relies_on_outlives_the_collector() {
        let dir = scratch("image-race");
        let (store, _, objects) = crate::objstore::fake::controlled().await;
        let blobs = crate::blobs::BlobStore::new(&dir);
        let image_path = dir.join(IMAGE);
        let file = std::fs::File::create(&image_path).unwrap();
        file.set_len(2 * MIB).unwrap();
        file.write_all_at(&[1; 4096], 0).unwrap();
        drop(file);
        let image = image_of(&blobs, &image_path).await.unwrap();
        upload_image(&store, &image).await.unwrap();
        let day = std::time::Duration::from_secs(24 * 3600);
        let collect = || async {
            let mut refs = std::collections::HashSet::new();
            let removed = remote_image_refs(&store, &Default::default(), day, &mut refs)
                .await
                .unwrap();
            (removed, refs)
        };

        objects.lock().unwrap().age("images/", 2 * day);
        upload_image(&store, &image).await.unwrap();
        assert_eq!(collect().await.0, 0, "refreshed by the upload");

        objects.lock().unwrap().age("images/", 2 * day);
        let (removed, refs) = collect().await;
        assert_eq!(removed, 1);
        assert!(image.index.digests().all(|digest| refs.contains(&digest)));
        let key = remote_index_key(&image.digest);
        assert!(!store.exists(&key).await.unwrap());
        confirm_image(&store, &image).await.unwrap();
        assert!(store.exists(&key).await.unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A disk goes to the store as its image plus the chunks it changed, and
    /// comes back from a clone of the image with only those fetched.
    #[tokio::test]
    async fn a_disk_round_trips_as_its_image_and_its_changes() {
        let dir = scratch("roundtrip");
        let store = crate::objstore::fake::store(true).await;
        let blobs = crate::blobs::BlobStore::new(&dir);
        let image_path = dir.join(IMAGE);
        let file = std::fs::File::create(&image_path).unwrap();
        file.set_len(4 * MIB).unwrap();
        for n in 0..4 {
            file.write_all_at(&[n as u8 + 1; 4096], n * MIB).unwrap();
        }
        drop(file);
        let image = image_of(&blobs, &image_path).await.unwrap();
        upload_image(&store, &image).await.unwrap();

        // Grown by a chunk, one chunk rewritten, one emptied.
        let disk = dir.join(ROOT_DISK);
        clone_blocking(&image_path, &disk).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&disk).unwrap();
        file.set_len(5 * MIB).unwrap();
        file.write_all_at(&[9u8; 4096], MIB).unwrap();
        file.write_all_at(&[0u8; 4096], 2 * MIB).unwrap();
        file.write_all_at(b"new", 4 * MIB).unwrap();
        drop(file);
        let index = crate::chunks::put_disk(&store, &disk, Some(&image), &Default::default())
            .await
            .unwrap();
        assert_eq!(index.size, 5 * MIB);
        assert_eq!(index.chunks.get(&0), image.index.chunks.get(&0));
        assert_ne!(index.chunks.get(&1), image.index.chunks.get(&1));
        assert!(!index.chunks.contains_key(&2));

        let restored = dir.join("restored.ext4");
        let fetched = materialise(&store, &index, Some(&image), &restored)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&restored).unwrap(),
            std::fs::read(&disk).unwrap()
        );
        assert_eq!(fetched, 2 * MIB);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shrink that fails once it has written its copy, before the copy
    /// replaces the disk, leaves the disk byte for byte as it was and no copy.
    #[tokio::test]
    async fn a_failed_shrink_leaves_the_disk_as_it_was() {
        let dir = scratch("shrink-fails");
        let disk = sparse_source(&dir, 0o600);
        let before = std::fs::read(&disk).unwrap();
        let failed = shrink_by_copy(&disk, 4 * MIB, Some(0), |copy| async move {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&copy)
                .unwrap()
                .write_all_at(&[9; 4096], 0)
                .unwrap();
            cut(&copy, 4).await?;
            Err::<(), _>(Status::internal("the check failed"))
        })
        .await;
        assert_eq!(failed.unwrap_err().message(), "the check failed");
        assert_eq!(std::fs::read(&disk).unwrap(), before);
        assert!(!shrink_copy_path(&disk).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The disk is untouched while the shrink and its check run on the copy,
    /// and replaced by the copy, synced first, only once they have passed.
    #[tokio::test]
    async fn the_copy_replaces_the_disk_only_after_the_check() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = scratch("shrink-swaps");
        let disk = sparse_source(&dir, 0o640);
        let before = std::fs::read(&disk).unwrap();
        let original = disk.clone();
        let shrunk = shrink_by_copy(&disk, 4 * MIB, Some(0), |copy| async move {
            assert_eq!(copy, shrink_copy_path(&original));
            assert_eq!(
                std::fs::metadata(&copy).unwrap().mode() & 0o7777,
                0o640,
                "the copy is permissioned as the disk"
            );
            cut(&copy, 4).await?;
            assert_eq!(std::fs::read(&original).unwrap(), before);
            Ok("checked")
        })
        .await
        .unwrap();
        assert_eq!(shrunk, "checked");
        assert_eq!(std::fs::metadata(&disk).unwrap().len(), 4 * MIB);
        assert!(!shrink_copy_path(&disk).exists());
        let copy = shrink_copy_path(&disk);
        assert_eq!(
            crate::fsync::record::under(&dir),
            [
                crate::fsync::Synced::File(copy),
                crate::fsync::Synced::Dir(dir.clone()),
                crate::fsync::Synced::Dir(dir.clone()),
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A start removes the copies shrinks left behind, and nothing else.
    #[tokio::test]
    async fn a_start_sweeps_the_copies_shrinks_left() {
        let dir = scratch("shrink-sweep");
        let disk = sparse_source(&dir, 0o600);
        std::fs::write(shrink_copy_path(&disk), b"half shrunk").unwrap();
        std::fs::write(dir.join("disk.img.shrinking"), b"half cut").unwrap();
        assert_eq!(sweep_shrink_copies(&dir).await, 2);
        let mut left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, [disk.file_name().unwrap()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A shrink copies a disk whose filesystem cannot clone only while the
    /// copy is small, and asks for room for the copy and what it writes; a
    /// clone needs room only for what the shrink writes.
    #[test]
    fn an_unclonable_disk_is_copied_only_while_small() {
        let dir = Path::new("/data");
        assert_eq!(shrink_room(dir, 6 << 30, 2 << 30, true).unwrap(), 2 << 30);
        assert_eq!(shrink_room(dir, MIB, 2 << 30, true).unwrap(), MIB);
        assert_eq!(shrink_room(dir, 3 << 30, 2 << 30, false).unwrap(), 5 << 30);
        assert_eq!(
            shrink_room(dir, SHRINK_COPY_MAX_BYTES + 1, 2 << 30, false)
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
    }
}
