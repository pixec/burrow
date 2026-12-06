//! Host tap devices, one per sandbox.
//!
//! Made with the tun ioctls and rtnetlink directly: the `ip` and `sysctl`
//! processes this once ran cost a millisecond or more each, on every create.

use crate::error::Result;
use crate::ipam::Lease;

/// Interface names are capped at 15 characters, so the name is derived from
/// the compact block index rather than the sandbox id. It is stable for the
/// lifetime of a lease, which snapshot restore depends on: Firecracker
/// requires the same host device name it was snapshotted with.
pub fn tap_name(lease: &Lease) -> String {
    format!("bt{}", lease.block)
}

/// Creates the tap and gives the host side of the /30 to it. A multi-queue
/// tap takes a descriptor per queue pair, and only a VMM that opens it with
/// `IFF_MULTI_QUEUE` can attach to it.
///
/// Any pre-existing device with the same name is removed first: a leftover
/// from an unclean shutdown would otherwise fail creation and, worse, might
/// carry stale addressing.
///
/// `owner` is the uid and gid of the jailed VMM that opens the tap: a kernel
/// refuses an unprivileged attach to a tap with no owner.
pub async fn create(
    lease: &Lease,
    is_multi_queue: bool,
    owner: Option<(u32, u32)>,
) -> Result<String> {
    create_named(&tap_name(lease), lease, is_multi_queue, owner).await
}

/// Creates a tap under an explicit name, for interfaces that are not tied to
/// a sandbox's lease.
#[cfg(target_os = "linux")]
pub async fn create_named(
    name: &str,
    lease: &Lease,
    is_multi_queue: bool,
    owner: Option<(u32, u32)>,
) -> Result<String> {
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let connection = tokio::spawn(connection);
    let made = linux::configure(&handle, name, lease, is_multi_queue, owner).await;
    connection.abort();
    made?;
    tracing::debug!(tap = name, "tap device up");
    Ok(name.to_string())
}

#[cfg(not(target_os = "linux"))]
pub async fn create_named(_: &str, _: &Lease, _: bool, _: Option<(u32, u32)>) -> Result<String> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported).into())
}

/// Removes a tap device. Absent devices are not an error: teardown runs on
/// paths where the device may never have been created.
#[cfg(target_os = "linux")]
pub async fn delete(name: &str) {
    let removed = async {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        let connection = tokio::spawn(connection);
        let removed = match linux::link_index(&handle, name).await {
            Some(index) => handle.link().del(index).execute().await.map(|()| true),
            None => Ok(false),
        };
        connection.abort();
        removed.map_err(std::io::Error::other)
    };
    match removed.await {
        Ok(true) => tracing::debug!(tap = name, "tap device removed"),
        Ok(false) => {}
        Err(err) => tracing::warn!(tap = name, %err, "could not remove a tap device"),
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn delete(_: &str) {}

#[cfg(any(target_os = "linux", test))]
mod ifreq {
    pub(super) const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
    pub(super) const TUNSETOWNER: libc::c_ulong = 0x4004_54cc;
    pub(super) const TUNSETGROUP: libc::c_ulong = 0x4004_54ce;
    const IFF_TAP: libc::c_short = 0x0002;
    const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const IFF_TUN_EXCL: libc::c_short = 0x8000_u16 as libc::c_short;

    /// `struct ifreq` with its union read as the flags.
    #[repr(C)]
    pub(super) struct IfReq {
        pub(super) name: [u8; libc::IFNAMSIZ],
        pub(super) flags: libc::c_short,
        _union: [u8; 22],
    }

    /// The request that makes a new tap called `name`, refused rather than
    /// attached when a device of that name already exists.
    pub(super) fn new_tap(name: &str, is_multi_queue: bool) -> std::io::Result<IfReq> {
        if name.len() >= libc::IFNAMSIZ {
            return Err(std::io::Error::other(format!(
                "tap name {name} is too long"
            )));
        }
        let queues = if is_multi_queue { IFF_MULTI_QUEUE } else { 0 };
        let mut request = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL | queues,
            _union: [0; 22],
        };
        request.name[..name.len()].copy_from_slice(name.as_bytes());
        Ok(request)
    }

    /// The ioctls, each with its argument, that hand a tap just made to
    /// `owner` and then keep it past its descriptor.
    pub(super) fn settle(owner: Option<(u32, u32)>) -> Vec<(libc::c_ulong, libc::c_ulong)> {
        let mut ops = Vec::new();
        if let Some((uid, gid)) = owner {
            ops.push((TUNSETOWNER, libc::c_ulong::from(uid)));
            ops.push((TUNSETGROUP, libc::c_ulong::from(gid)));
        }
        ops.push((TUNSETPERSIST, 1));
        ops
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::net::IpAddr;
    use std::os::fd::AsRawFd as _;

    use rtnetlink::{Handle, LinkUnspec};

    use super::ifreq::{new_tap, settle};
    use crate::error::Result;
    use crate::ipam::Lease;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    /// The index of a device that exists. Asked about a name that does
    /// not, the kernel runs modprobe for a module of that name, which cost a
    /// create 6 ms; [`link_index`] asks without.
    fn index_of(name: &str) -> Option<u32> {
        let name = std::ffi::CString::new(name).ok()?;
        // SAFETY: a NUL-terminated name.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        (index != 0).then_some(index)
    }

    /// The index of the device called `name`, if there is one.
    pub(super) async fn link_index(handle: &Handle, name: &str) -> Option<u32> {
        use futures::TryStreamExt as _;
        let mut links = handle.link().get().match_name(name.to_string()).execute();
        match links.try_next().await {
            Ok(Some(link)) => Some(link.header.index),
            _ => None,
        }
    }

    fn netlink(err: rtnetlink::Error) -> std::io::Error {
        std::io::Error::other(err)
    }

    /// A persistent tap called `name` owned by `owner`, as `ip tuntap add
    /// mode tap user <uid> group <gid>` makes. Until it is persisted the
    /// device goes with the descriptor, so a failure leaves nothing behind.
    fn add_tap(name: &str, is_multi_queue: bool, owner: Option<(u32, u32)>) -> std::io::Result<()> {
        let mut request = new_tap(name, is_multi_queue)?;
        let tun = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        // SAFETY: every ioctl takes the descriptor just opened, the first a
        // `struct ifreq` that outlives the call and the rest an integer.
        unsafe {
            if libc::ioctl(tun.as_raw_fd(), TUNSETIFF as _, &mut request) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for (op, arg) in settle(owner) {
                if libc::ioctl(tun.as_raw_fd(), op as _, arg) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }

    /// Turns off autoconfiguration on one tap.
    ///
    /// Best effort, and per interface rather than globally: burrow has no
    /// business changing a host-wide sysctl, and a host with IPv6 disabled
    /// outright has no such knob to write.
    fn quiet_ipv6(tap: &str) {
        for key in ["accept_ra", "autoconf", "accept_dad"] {
            let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{tap}/{key}"), "0");
        }
    }

    pub(super) async fn configure(
        handle: &Handle,
        name: &str,
        lease: &Lease,
        is_multi_queue: bool,
        owner: Option<(u32, u32)>,
    ) -> Result<()> {
        if let Some(stale) = link_index(handle, name).await {
            let _ = handle.link().del(stale).execute().await;
        }
        // Off the caller's task: registering a device is the slow part of
        // making one, and a create stages its disk and VMM alongside.
        let owned = name.to_string();
        let index = tokio::task::spawn_blocking(move || {
            add_tap(&owned, is_multi_queue, owner)?;
            // Router advertisements are refused before the interface is up,
            // so the guest never learns an address from anything but us.
            // Burrow assigns both families itself, and a tap that
            // autoconfigured from a neighbouring router would carry an
            // address no rule names. Duplicate detection is off too: the
            // link has one other end, and the gateway address would
            // otherwise be unusable for the first second.
            quiet_ipv6(&owned);
            index_of(&owned)
                .ok_or_else(|| std::io::Error::other(format!("tap {owned} vanished once made")))
        })
        .await
        .map_err(std::io::Error::other)??;
        // The tap is persistent, so one left half made by a failure below
        // would outlive the create that made it.
        let made = address(handle, name, index, lease).await;
        if made.is_err() {
            let _ = handle.link().del(index).execute().await;
        }
        made
    }

    async fn address(handle: &Handle, name: &str, index: u32, lease: &Lease) -> Result<()> {
        handle
            .address()
            .add(index, IpAddr::V4(lease.host_ip), lease.prefix_len)
            .execute()
            .await
            .map_err(netlink)?;

        // Non-fatal: a host with IPv6 compiled out still runs sandboxes, they
        // just have no v6 link. Failing the create would take the v4 sandbox
        // with it for the sake of an address nothing yet routes.
        let host_ip6 = lease.host_ip6();
        if let Err(err) = handle
            .address()
            .add(index, IpAddr::V6(host_ip6), lease.prefix_len6())
            .execute()
            .await
        {
            tracing::warn!(tap = name, %host_ip6, %err, "tap has no IPv6 address");
        }

        handle
            .link()
            .set(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await
            .map_err(netlink)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ifreq::{TUNSETGROUP, TUNSETOWNER, TUNSETPERSIST, new_tap, settle};

    #[test]
    fn a_new_tap_is_exclusive() {
        let single = new_tap("bt7", false).unwrap();
        assert_eq!(&single.name[..4], b"bt7\0");
        assert_eq!(single.flags as u16, 0x0002 | 0x1000 | 0x8000);
        let multi = new_tap("bt7", true).unwrap();
        assert_eq!(multi.flags as u16, 0x0002 | 0x0100 | 0x1000 | 0x8000);
        assert!(new_tap("bt0123456789abcd", false).is_err());
    }

    #[test]
    fn a_tap_is_owned_before_it_persists() {
        assert_eq!(
            settle(Some((1_400_007, 1_400_008))),
            [
                (TUNSETOWNER, 1_400_007),
                (TUNSETGROUP, 1_400_008),
                (TUNSETPERSIST, 1)
            ]
        );
        assert_eq!(settle(None), [(TUNSETPERSIST, 1)]);
    }
}
