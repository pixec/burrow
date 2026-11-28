//! A tmpfs in a VM's working directory, which a sealed snapshot is written to
//! and a sealed restore read from, so guest memory reaches persistent disk
//! only sealed ([`crate::sealed`]).
//!
//! It is mounted before the VMM starts, so a jail made from the working
//! directory takes it along, and unmounted once the VMM is gone. Pages
//! written to it count against the memory cgroup of whoever writes them: the
//! VMM's for a snapshot, which is raised for the snapshot's length, and
//! burrowd's for a restore it decrypts.

use std::io;
use std::path::{Path, PathBuf};

/// The tmpfs, in the working directory.
pub const DIR: &str = "mem";

pub fn path(workdir: &Path) -> PathBuf {
    workdir.join(DIR)
}

/// Mounts a fresh tmpfs of at most `size_mib` at [`DIR`], owned by `owner` or
/// root, 0700. One left mounted by a VMM that died with burrowd is replaced.
#[cfg(target_os = "linux")]
pub fn mount(workdir: &Path, owner: Option<(u32, u32)>, size_mib: u64) -> io::Result<()> {
    use nix::mount::{MsFlags, mount};
    let dir = path(workdir);
    unmount(workdir);
    std::fs::create_dir_all(&dir)?;
    let (uid, gid) = owner.unwrap_or((0, 0));
    let options = format!("mode=0700,uid={uid},gid={gid},size={size_mib}m");
    mount(
        Some("tmpfs"),
        &dir,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some(options.as_str()),
    )?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn mount(workdir: &Path, _owner: Option<(u32, u32)>, _size_mib: u64) -> io::Result<()> {
    std::fs::create_dir_all(path(workdir))
}

/// Unmounts the tmpfs, if one is there, and removes its mount point.
pub fn unmount(workdir: &Path) {
    let dir = path(workdir);
    #[cfg(target_os = "linux")]
    while is_mounted(&dir) {
        if nix::mount::umount2(&dir, nix::mount::MntFlags::MNT_DETACH).is_err() {
            break;
        }
    }
    let _ = std::fs::remove_dir(&dir);
}

/// The tmpfs in `workdir`, open, when one is mounted there: for a jail to
/// bind in beside the working directory.
#[cfg(target_os = "linux")]
pub(crate) fn open_mounted(workdir: &Path) -> io::Result<Option<std::fs::File>> {
    let dir = path(workdir);
    match is_mounted(&dir) {
        true => std::fs::File::open(dir).map(Some),
        false => Ok(None),
    }
}

#[cfg(target_os = "linux")]
fn is_mounted(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (
        std::fs::symlink_metadata(dir),
        dir.parent().map(std::fs::metadata),
    ) {
        (Ok(own), Some(Ok(parent))) => own.is_dir() && own.dev() != parent.dev(),
        _ => false,
    }
}
