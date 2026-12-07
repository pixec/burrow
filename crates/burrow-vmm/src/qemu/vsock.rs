//! A QEMU guest's vsock, reached the way every other guest's is.
//!
//! QEMU's guest has a vhost-vsock device, which the host kernel serves: the
//! guest's ports are `AF_VSOCK` ports on its CID, and CIDs are the host's to
//! hand out. burrowd reserves one by opening `/dev/vhost-vsock` and setting
//! it there, and hands QEMU that descriptor, so the CID is held exactly as
//! long as QEMU holds the device. The node reaches the guest through the
//! hybrid socket the other backends expose ([`crate::VSOCK_UDS`]), served
//! here: each connection's `CONNECT <port>` becomes an `AF_VSOCK` connect to
//! the guest's port.
//!
//! A restore reserves a CID of its own, which the guest reads again when the
//! restored device resets its transport.

use std::os::fd::OwnedFd;
use std::path::Path;

use tokio::task::JoinHandle;

use crate::error::Result;

/// Where CIDs are drawn from: above every fixed one, and below the top bit,
/// which some guests' drivers treat as signed.
#[cfg(target_os = "linux")]
const CIDS: std::ops::Range<u32> = 0x1_0000..0x7fff_0000;
#[cfg(target_os = "linux")]
const ATTEMPTS: usize = 32;

/// A CID reserved on this host, and the vhost-vsock descriptor it is set
/// on, which QEMU takes.
pub(crate) struct Reserved {
    pub cid: u32,
    pub device: OwnedFd,
}

#[cfg(target_os = "linux")]
pub(crate) fn reserve() -> Result<Reserved> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    const VHOST_VSOCK_SET_GUEST_CID: libc::Ioctl = 0x4008_af60_u32 as libc::Ioctl;
    let mut last = None;
    for _ in 0..ATTEMPTS {
        let device: OwnedFd = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/dev/vhost-vsock")?
            .into();
        let cid = CIDS.start + random()? % (CIDS.end - CIDS.start);
        let wanted = u64::from(cid);
        // SAFETY: the ioctl reads a u64 CID through the pointer.
        if unsafe { libc::ioctl(device.as_raw_fd(), VHOST_VSOCK_SET_GUEST_CID, &wanted) } == 0 {
            return Ok(Reserved { cid, device });
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EADDRINUSE) {
            return Err(err.into());
        }
        last = Some(err);
    }
    Err(last
        .unwrap_or_else(|| std::io::Error::other("no free vsock CID"))
        .into())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn reserve() -> Result<Reserved> {
    Err(crate::Error::Unsupported {
        hypervisor: crate::Hypervisor::Qemu,
        what: "reserve a vsock CID off Linux",
    })
}

#[cfg(target_os = "linux")]
fn random() -> std::io::Result<u32> {
    let mut bytes = [0u8; 4];
    // SAFETY: getrandom writes at most the buffer's length.
    if unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) } != 4 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(u32::from_ne_bytes(bytes))
}

/// Serves `uds` for the guest at `cid` until the handle is aborted.
#[cfg(target_os = "linux")]
pub(crate) fn serve(uds: &Path, cid: u32) -> Result<JoinHandle<()>> {
    let _ = std::fs::remove_file(uds);
    let listener = tokio::net::UnixListener::bind(uds)?;
    Ok(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Err(err) = bridge(stream, cid).await {
                    tracing::debug!(%err, "vsock bridge connection ended");
                }
            });
        }
    }))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn serve(_uds: &Path, _cid: u32) -> Result<JoinHandle<()>> {
    reserve().map(|_| tokio::spawn(async {}))
}

/// A refused connect closes the socket without a reply, as the other
/// backends do when nothing in the guest listens.
#[cfg(target_os = "linux")]
async fn bridge(mut host: tokio::net::UnixStream, cid: u32) -> Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let port = crate::vsock::read_connect(&mut host).await?;
    let mut guest =
        tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(cid, port)).await?;
    let local = guest.local_addr()?.port();
    host.write_all(format!("OK {local}\n").as_bytes()).await?;
    tokio::io::copy_bidirectional(&mut host, &mut guest).await?;
    Ok(())
}
