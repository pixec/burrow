//! PID 1 duties.
//!
//! The agent runs as init inside the guest: no udev, no getty, and no systemd
//! unless the template asks for one under it (see [`crate::linux::systemd`]).
//! This module brings up the filesystems: the root, and the pseudo-filesystems.
//! Reaping, init's other duty, lives in [`crate::unix::reaper`].
//!
//! The root is the sandbox's own disk, which the kernel mounts read-write.

use std::path::Path;

use nix::mount::{MsFlags, mount};

/// Mounts the pseudo-filesystems userspace expects. Missing ones are created;
/// already-mounted ones are ignored, so this is safe to call more than once.
///
/// Order matters: `/dev` must be a mounted devtmpfs before `/dev/pts` can be
/// created inside it, and without devpts `openpty` fails, so interactive exec
/// depends on this list staying in sequence.
pub fn mount_essentials() -> anyhow::Result<()> {
    // (source, target, fstype, flags, options)
    let mounts: &[(&str, &str, &str, MsFlags)] = &[
        (
            "proc",
            "/proc",
            "proc",
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC | MsFlags::MS_NODEV,
        ),
        (
            "sysfs",
            "/sys",
            "sysfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC | MsFlags::MS_NODEV,
        ),
        ("devtmpfs", "/dev", "devtmpfs", MsFlags::MS_NOSUID),
        (
            "tmpfs",
            "/tmp",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        ),
        (
            "tmpfs",
            "/run",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        ),
    ];

    for (source, target, fstype, flags) in mounts {
        mount_one(source, target, fstype, *flags, None);
    }

    // devpts needs /dev mounted first, and needs explicit options: gid=5 is
    // the conventional `tty` group and ptmxmode makes /dev/pts/ptmx usable.
    mount_one(
        "devpts",
        "/dev/pts",
        "devpts",
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("mode=0620,gid=5,ptmxmode=0666"),
    );
    Ok(())
}

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Mounts the cgroup2 hierarchy and enables every controller it offers for
/// the root's children, where Docker and the like, or systemd, make their
/// own. The agent and the commands it runs stay in the root, which is exempt
/// from the rule that a cgroup with controllers enabled holds no processes.
pub fn mount_cgroup2() -> anyhow::Result<()> {
    std::fs::create_dir_all(CGROUP_ROOT)?;
    match mount(
        Some("cgroup2"),
        CGROUP_ROOT,
        Some("cgroup2"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC | MsFlags::MS_NODEV,
        None::<&str>,
    ) {
        Ok(()) | Err(nix::errno::Errno::EBUSY) => {}
        Err(err) => anyhow::bail!("mounting cgroup2: {err}"),
    }
    let controllers = std::fs::read_to_string(format!("{CGROUP_ROOT}/cgroup.controllers"))?;
    for controller in controllers.split_whitespace() {
        if let Err(err) = std::fs::write(
            format!("{CGROUP_ROOT}/cgroup.subtree_control"),
            format!("+{controller}"),
        ) {
            tracing::debug!(controller, %err, "controller not enabled");
        }
    }
    Ok(())
}

/// Writes `/etc/resolv.conf` from the `burrow.dns=` kernel argument.
///
/// The guest has no DHCP client, so without this a sandbox has working IP
/// connectivity and no working name resolution, which looks like a network
/// failure to anything running inside it.
///
/// Requires a writable root.
pub fn write_resolv_conf() {
    let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") else {
        return;
    };
    let Some(dns) = cmdline
        .split_whitespace()
        .find_map(|arg| arg.strip_prefix("burrow.dns="))
    else {
        return;
    };
    if dns.is_empty() {
        return;
    }
    if let Err(err) = set_resolver(dns) {
        tracing::warn!(dns, %err, "could not write /etc/resolv.conf");
    } else {
        tracing::debug!(dns, "resolver configured");
    }
}

/// Points `/etc/resolv.conf` at `dns`, leaving a file that already does alone.
///
/// Images built for systemd-resolved link it into /run, which is empty here;
/// writing through the link would fail on the missing directory. A warm boot
/// has no `burrow.dns=` argument, so the link is still there when its
/// handshake writes the resolver.
pub fn set_resolver(dns: &str) -> std::io::Result<()> {
    const PATH: &str = "/etc/resolv.conf";
    let resolv = format!("nameserver {dns}\n");
    if std::fs::symlink_metadata(PATH).is_ok_and(|meta| meta.is_symlink()) {
        std::fs::remove_file(PATH)?;
    } else if std::fs::read_to_string(PATH).ok().as_deref() == Some(resolv.as_str()) {
        return Ok(());
    }
    // Overwritten and then cut to length, never truncated to nothing first:
    // ext4 flushes a file emptied by truncation when it is closed, which
    // put a block allocation and a disk write on every clone's handshake.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(PATH)?;
    std::io::Write::write_all(&mut file, resolv.as_bytes())?;
    file.set_len(resolv.len() as u64)
}

/// The guest's addresses and gateways as the kernel command line names them:
/// `burrow.ip4=<address>/<prefix>` and `burrow.ip4gw=`, and the same for v6.
///
/// A warm start is told over the handshake instead, which is why this
/// returns `None` rather than failing when they are absent.
pub fn boot_network() -> Option<crate::linux::netconf::Network> {
    parse_boot_network(&std::fs::read_to_string("/proc/cmdline").ok()?)
}

fn parse_boot_network(cmdline: &str) -> Option<crate::linux::netconf::Network> {
    let arg = |key: &str| {
        cmdline
            .split_whitespace()
            .find_map(|arg| arg.strip_prefix(key))
    };
    let (ip, prefix_len) = cidr(arg("burrow.ip4=")?)?;
    Some(crate::linux::netconf::Network {
        ip,
        prefix_len,
        gateway: arg("burrow.ip4gw=").and_then(|gateway| gateway.parse().ok()),
        ip6: arg("burrow.ip6=").and_then(cidr),
        gateway6: arg("burrow.ip6gw=").and_then(|gateway| gateway.parse().ok()),
        public: Vec::new(),
        pool: None,
        pool6: None,
    })
}

fn cidr<T: std::str::FromStr>(value: &str) -> Option<(T, u8)> {
    let (address, prefix) = value.split_once('/')?;
    Some((address.parse().ok()?, prefix.parse().ok()?))
}

fn mount_one(source: &str, target: &str, fstype: &str, flags: MsFlags, options: Option<&str>) {
    if !Path::new(target).exists()
        && let Err(err) = std::fs::create_dir_all(target)
    {
        tracing::warn!(target, %err, "cannot create mount point");
        return;
    }
    match mount(Some(source), target, Some(fstype), flags, options) {
        Ok(()) => tracing::debug!(target, fstype, "mounted"),
        // EBUSY means it is already mounted, which is fine.
        Err(nix::errno::Errno::EBUSY) => {}
        Err(err) => tracing::warn!(target, fstype, %err, "mount failed"),
    }
}

/// Mounts the volumes the host attached, at the paths it named.
///
/// Called on every handshake rather than only at boot: a mount does not
/// survive the VM it was made in, so a resumed guest has the block devices but
/// an empty mount point until this runs again.
///
/// A failure here is reported to the host. A sandbox whose volume is missing
/// would otherwise write to the underlying directory instead, and the caller
/// would find the data gone rather than be told the mount never happened.
pub fn mount_volumes(volumes: &[burrow_proto::guest::v1::VolumeMount]) -> anyhow::Result<()> {
    for volume in volumes {
        // Checked again here, not only on the host: the path arrived over the
        // wire, and this is the code that turns it into a mount.
        if !volume.path.starts_with('/')
            || volume.path.split('/').any(|part| part == "..")
            || (!volume.is_tmpfs && !volume.device.starts_with("/dev/"))
        {
            anyhow::bail!(
                "refusing volume mount {:?} at {:?}",
                volume.device,
                volume.path
            );
        }
        let mode = match volume.mode.as_str() {
            "" => None,
            mode => Some(
                u32::from_str_radix(mode, 8)
                    .map_err(|_| anyhow::anyhow!("mount mode {mode:?} is not octal"))?,
            ),
        };
        if volume.is_tmpfs {
            mount_tmpfs(volume, mode)?;
            continue;
        }
        // A hotplugged device does not exist until the bus is rescanned:
        // firecracker has no way to tell the guest one arrived. Only done when
        // the device is missing, so a cold boot, where the drive was there
        // from the start, pays nothing.
        if !Path::new(&volume.device).exists() {
            rescan_pci_bus();
            wait_for_device(&volume.device)?;
        }
        std::fs::create_dir_all(&volume.path)?;

        let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
        if volume.is_read_only {
            flags |= MsFlags::MS_RDONLY;
        }
        // `norecovery` for a read-only mount: the device is read-only at the
        // hypervisor, so ext4 cannot replay a journal even to mount, and a
        // volume last used by a writer has one. Without this the mount fails
        // with EROFS rather than coming up.
        let data = volume.is_read_only.then_some("norecovery");
        match mount(
            Some(volume.device.as_str()),
            volume.path.as_str(),
            Some("ext4"),
            flags,
            data,
        ) {
            Ok(()) => {
                tracing::debug!(
                    device = volume.device,
                    path = volume.path,
                    read_only = volume.is_read_only,
                    "volume mounted"
                );
                // Only a filesystem nobody has written to yet: the mode is a
                // default for a new volume, not an instruction to reset one
                // that has data and permissions of its own.
                if let Some(mode) = mode
                    && !volume.is_read_only
                    && is_fresh(&volume.path)?
                {
                    set_mode(&volume.path, mode)?;
                }
            }
            // Already mounted, which a second handshake on one boot would hit.
            Err(nix::errno::Errno::EBUSY) => {}
            Err(err) => {
                anyhow::bail!("mounting {} at {}: {err}", volume.device, volume.path)
            }
        }
    }
    Ok(())
}

/// RAM-backed scratch space at `path`: nothing to wait for and nothing that
/// outlives the VM, so every boot starts it empty.
fn mount_tmpfs(
    volume: &burrow_proto::guest::v1::VolumeMount,
    mode: Option<u32>,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(&volume.path)?;
    let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    if volume.is_read_only {
        flags |= MsFlags::MS_RDONLY;
    }
    let data = (volume.size_mib > 0).then(|| format!("size={}m", volume.size_mib));
    match mount(
        Some("tmpfs"),
        volume.path.as_str(),
        Some("tmpfs"),
        flags,
        data.as_deref(),
    ) {
        Ok(()) => tracing::debug!(
            path = volume.path,
            size_mib = volume.size_mib,
            "tmpfs mounted"
        ),
        Err(nix::errno::Errno::EBUSY) => return Ok(()),
        Err(err) => anyhow::bail!("mounting tmpfs at {}: {err}", volume.path),
    }
    if let Some(mode) = mode {
        set_mode(&volume.path, mode)?;
    }
    Ok(())
}

/// Whether a just-mounted filesystem has never been written to. A new ext4
/// holds only `lost+found`.
fn is_fresh(path: &str) -> anyhow::Result<bool> {
    for entry in std::fs::read_dir(path)? {
        if entry?.file_name() != "lost+found" {
            return Ok(false);
        }
    }
    Ok(true)
}

fn set_mode(path: &str, mode: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|err| anyhow::anyhow!("chmod {path} to {mode:o}: {err}"))
}

/// Asks the kernel to look for devices that appeared since boot.
fn rescan_pci_bus() {
    match std::fs::write("/sys/bus/pci/rescan", "1") {
        Ok(()) => tracing::debug!("rescanned the pci bus"),
        // Not fatal on its own: the caller reports the missing device, which
        // is the more useful error than one about a sysfs path.
        Err(err) => tracing::warn!(%err, "could not rescan the pci bus"),
    }
}

/// Waits for a device node to appear after a rescan.
///
/// Enumeration and the devtmpfs node that follows it are asynchronous, so the
/// device is not there the instant the write returns.
fn wait_for_device(device: &str) -> anyhow::Result<()> {
    const WAIT: std::time::Duration = std::time::Duration::from_secs(5);
    let deadline = std::time::Instant::now() + WAIT;
    while std::time::Instant::now() < deadline {
        if Path::new(device).exists() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    anyhow::bail!("volume device {device} did not appear within {WAIT:?} of a bus rescan")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_boot_network_is_read_from_the_command_line() {
        let network = parse_boot_network(
            "console=ttyS0 burrow.ip4=10.99.1.2/30 burrow.ip4gw=10.99.1.1 \
             burrow.ip6=fd99::2/64 burrow.ip6gw=fd99::1 burrow.dns=10.99.1.1",
        )
        .unwrap();
        assert_eq!(network.ip, std::net::Ipv4Addr::new(10, 99, 1, 2));
        assert_eq!(network.prefix_len, 30);
        assert_eq!(network.gateway, Some(std::net::Ipv4Addr::new(10, 99, 1, 1)));
        assert_eq!(network.ip6, Some(("fd99::2".parse().unwrap(), 64)));
        assert_eq!(network.gateway6, Some("fd99::1".parse().unwrap()));
        assert!(parse_boot_network("console=ttyS0 burrow.ip6=fd99::2/64").is_none());
    }
}
