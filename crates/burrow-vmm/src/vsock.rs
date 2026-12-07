//! Host side of the "hybrid" vsock Firecracker and Cloud Hypervisor expose.
//!
//! Neither VMM exposes a real `AF_VSOCK` socket to the host. Instead the host
//! connects to a Unix socket and speaks a short text handshake to say which
//! guest port it wants:
//!
//! ```text
//! host -> "CONNECT 1024\n"
//! guest <- "OK <assigned_host_port>\n"
//! ```
//!
//! After the `OK` line the stream is a plain byte pipe to the guest listener,
//! which is what gRPC runs over.
//!
//! Note that these connections do not survive a pause/snapshot cycle: always
//! reconnect after a resume rather than holding a channel across it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::error::{Error, Result};

/// Generous bound on the `OK <port>` line; anything longer means the peer is
/// not speaking the handshake protocol.
const MAX_HANDSHAKE_LEN: usize = 64;

/// How long the guest gets to answer `CONNECT`.
///
/// The VMM accepts the Unix socket the moment the VM is up, whether or not
/// anything inside the guest is listening, so a connect that succeeds proves
/// nothing until the reply arrives. A guest that accepts and then goes quiet
/// would otherwise park the caller on this read forever.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// How many of a fresh VMM's first host ports a restore skips when the
/// snapshotted VMM used them.
const STALE_PORT_WINDOW: u32 = 64;
const STALE_PORT_TIMEOUT: Duration = Duration::from_secs(2);
/// A guest port nothing listens on, which the guest refuses at once, so a
/// skipped host port costs a round trip and never reaches the agent.
const UNLISTENED_PORT: u32 = u32::MAX - 1;

/// The highest host port each tracked socket's VMM has handed out, from the
/// `OK <port>` replies. Only sockets [`track_ports`] registered are recorded.
static HOST_PORTS: LazyLock<Mutex<HashMap<PathBuf, u32>>> = LazyLock::new(Default::default);

/// Starts recording the host ports handed out through `uds`, from `from`: the
/// highest one its VMM has already used, or 0.
pub fn track_ports(uds: &Path, from: u32) {
    HOST_PORTS.lock().unwrap().insert(uds.to_path_buf(), from);
}

pub fn untrack_ports(uds: &Path) {
    HOST_PORTS.lock().unwrap().remove(uds);
}

/// The highest host port handed out through `uds` since [`track_ports`], or 0.
pub fn highest_port(uds: &Path) -> u32 {
    HOST_PORTS.lock().unwrap().get(uds).copied().unwrap_or(0)
}

/// Raises the highest host port recorded for a tracked `uds` to `port`.
pub fn note_port(uds: &Path, port: u32) {
    if let Some(highest) = HOST_PORTS.lock().unwrap().get_mut(uds) {
        *highest = (*highest).max(port);
    }
}

/// Connects through the hybrid vsock UDS to `port` inside the guest.
pub async fn connect(uds_path: &Path, port: u32) -> Result<UnixStream> {
    connect_within(uds_path, port, HANDSHAKE_TIMEOUT).await
}

/// [`connect`], with the handshake bounded by `timeout` rather than by
/// [`HANDSHAKE_TIMEOUT`].
pub async fn connect_within(uds_path: &Path, port: u32, timeout: Duration) -> Result<UnixStream> {
    tokio::time::timeout(timeout, handshake(uds_path, port))
        .await
        .map_err(|_| Error::Timeout {
            what: format!("guest vsock port {port} handshake"),
            timeout_ms: timeout.as_millis() as u64,
        })?
}

async fn handshake(uds_path: &Path, port: u32) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(uds_path).await?;
    stream
        .write_all(format!("CONNECT {port}\n").as_bytes())
        .await?;
    stream.flush().await?;

    // Read the reply one byte at a time rather than through a BufReader.
    // The guest speaks first on this connection (a gRPC server emits its
    // HTTP/2 SETTINGS frame immediately), so any buffered read would swallow
    // the first frame of the real protocol and desynchronise the stream.
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        if line.len() > MAX_HANDSHAKE_LEN {
            return Err(Error::VsockRejected {
                port,
                response: "handshake reply had no newline".into(),
            });
        }
    }

    let response = String::from_utf8_lossy(&line);
    let response = response.trim_end_matches('\r');
    let Some(host_port) = response.strip_prefix("OK ") else {
        return Err(Error::VsockRejected {
            port,
            response: response.to_string(),
        });
    };
    if let Ok(host_port) = host_port.trim().parse() {
        note_port(uds_path, host_port);
    }
    Ok(stream)
}

/// Reads the `CONNECT <port>` line a host side opens with, for a backend
/// that serves the handshake itself.
pub(crate) async fn read_connect(stream: &mut UnixStream) -> Result<u32> {
    // Byte at a time: whatever follows the line belongs to the guest.
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < MAX_HANDSHAKE_LEN {
        stream.read_exact(&mut byte).await?;
        if byte[0] == b'\n' {
            let line = String::from_utf8_lossy(&line);
            return line
                .strip_prefix("CONNECT ")
                .and_then(|port| port.trim().parse().ok())
                .ok_or_else(|| invalid("expected CONNECT <port>"));
        }
        line.push(byte[0]);
    }
    Err(invalid("handshake line too long"))
}

fn invalid(what: &str) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, what))
}

/// Uses up the host ports the snapshotted VMM handed out, from the VMM's
/// `first` up to `last`, so no new connection is given one of them.
///
/// The restored guest still holds a socket for each connection it had not
/// yet closed, and Linux sends one more RST for such a socket when its owner
/// closes it, even one the host has already seen reset. A fresh VMM hands out
/// its first ports again, so that RST tore down whichever new connection had
/// the same port, and a resume's handshake failed as "transport error" right
/// after connecting. Connections the host had already closed are not in the
/// snapshot's vsock state, so the ports are those the VMM was seen to give
/// out, not only those it still held. Cloud Hypervisor itself carries the
/// port it reached across a snapshot only from cloud-hypervisor#9318, which
/// v54 predates.
///
/// Only the first ports matter, so the skip stops at the window: the guest
/// closes its stale sockets soon after it resumes, long before a fresh VMM
/// counts up to ports further on. The
/// connections are made at once, since the VMM gives out a port for each in
/// whatever order it takes them.
pub(crate) async fn skip_stale_ports(uds: &Path, first: u32, last: u32) {
    if last < first {
        return;
    }
    let last = last.min(first + STALE_PORT_WINDOW - 1);
    let mut skipping = tokio::task::JoinSet::new();
    for _ in first..=last {
        let uds = uds.to_path_buf();
        skipping.spawn(async move {
            let _ = connect(&uds, UNLISTENED_PORT).await;
        });
    }
    if tokio::time::timeout(STALE_PORT_TIMEOUT, skipping.join_all())
        .await
        .is_err()
    {
        tracing::warn!(
            uds = %uds.display(),
            ports = last - first + 1,
            "the guest did not refuse every skipped vsock port in time; a new connection may \
             still be given a port the restored guest holds"
        );
    }
    note_port(uds, last);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Firecracker's UDS accepts before anything in the guest is listening, so
    /// a peer that accepts and then says nothing is the shape of a wedged
    /// guest. Without a bound on the reply this read never returns.
    #[tokio::test]
    async fn a_peer_that_never_speaks_does_not_wedge_the_caller() {
        let dir = std::env::temp_dir().join(format!("burrow-vsock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("silent.sock");
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let _accepting = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let err = connect_within(&path, 1024, Duration::from_millis(50))
            .await
            .expect_err("a silent peer has to time out");
        assert!(
            matches!(err, Error::Timeout { .. }),
            "expected a timeout, got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The stream is left positioned right after the `OK` line rather than
    /// having swallowed the guest's first protocol bytes.
    #[tokio::test]
    async fn a_handshake_that_answers_yields_the_stream() {
        let dir = std::env::temp_dir().join(format!("burrow-vsock-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ok.sock");
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 13];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(b"OK 4242\nPAYLOAD").await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        track_ports(&path, 7);
        let mut stream = connect_within(&path, 1024, Duration::from_secs(5))
            .await
            .expect("the peer answered");
        let mut rest = [0u8; 7];
        stream.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"PAYLOAD");
        assert_eq!(highest_port(&path), 4242);
        untrack_ports(&path);
        assert_eq!(highest_port(&path), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A resumed guest's agent closed the socket of the connection the host
    /// had closed just before the suspend, and its RST reset the handshake of
    /// the restored VMM's first connection, given the same port. Every port
    /// the snapshotted VMM used is skipped, each against a port the guest
    /// refuses, up to the end of the window, and a restore of a VMM that used
    /// none skips nothing. A skip never lowers the highest port recorded.
    #[tokio::test]
    async fn a_restore_skips_every_host_port_the_snapshotted_vmm_used() {
        const FIRST: u32 = 1 << 30;
        let dir = std::env::temp_dir().join(format!("burrow-vsock-ports-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let uds = dir.join(crate::VSOCK_UDS);
        let _ = tokio::fs::remove_file(&uds).await;
        let listener = tokio::net::UnixListener::bind(&uds).unwrap();
        let refused = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let requests = refused.clone();
        let _serving = tokio::spawn(async move {
            use tokio::io::AsyncReadExt as _;
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut line = vec![0u8; "CONNECT 4294967294\n".len()];
                let _ = stream.read_exact(&mut line).await;
                requests
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&line).into_owned());
            }
        });
        track_ports(&uds, 0);
        skip_stale_ports(&uds, FIRST, 0).await;
        assert!(refused.lock().unwrap().is_empty());

        skip_stale_ports(&uds, FIRST, FIRST + 2).await;
        assert_eq!(
            *refused.lock().unwrap(),
            vec![format!("CONNECT {UNLISTENED_PORT}\n"); 3]
        );
        assert_eq!(highest_port(&uds), FIRST + 2);

        note_port(&uds, FIRST + 10);
        skip_stale_ports(&uds, FIRST, FIRST + 2).await;
        assert_eq!(highest_port(&uds), FIRST + 10);

        refused.lock().unwrap().clear();
        skip_stale_ports(&uds, FIRST, FIRST + STALE_PORT_WINDOW + 5).await;
        assert_eq!(refused.lock().unwrap().len(), STALE_PORT_WINDOW as usize);
        assert_eq!(highest_port(&uds), FIRST + STALE_PORT_WINDOW - 1);
        untrack_ports(&uds);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
