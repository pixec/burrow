//! The Linux agent.
//!
//! Runs as PID 1 inside the microVM and serves the node daemon over vsock,
//! alone or with the template's systemd under it (see [`systemd`]).

mod cpus;
mod identity;
mod init;
mod netconf;
pub mod oom;
mod resume;
mod rootdisk;
pub mod systemd;
pub mod users;
pub mod vsock;

pub use crate::unix::{exec, files, fs, reaper};
pub use resume::{is_clock_disciplined, set_clock};
pub use systemd::Namespaces;
pub use vsock::Arrival;

use std::os::unix::fs::PermissionsExt as _;
use tonic::{Status, transport::Server};

use burrow_proto::guest::v1 as guestpb;

use crate::commands;

/// What this agent does beyond the original protocol, for the health response.
pub fn features() -> Vec<String> {
    vec![
        files::FEATURE_FILES_AS_USER.to_string(),
        "attach-input".to_string(),
        "output-feed".to_string(),
        fs::FEATURE_FS.to_string(),
        "public-addresses".to_string(),
        crate::unix::untar::FEATURE_EXTRACT_TAR.to_string(),
        "set-password".to_string(),
        cpus::FEATURE_SET_CPUS.to_string(),
    ]
}

/// vsock port the node daemon dials.
const AGENT_PORT: u32 = 1024;

/// The only peer the agent will talk to.
///
/// The listener has to bind `VMADDR_CID_ANY`, because a guest cannot bind its
/// own cid before the hypervisor assigns one, so the check belongs after accept.
/// Firecracker's hybrid vsock terminates the host side itself and presents
/// every host-originated connection to the guest as coming from
/// `VMADDR_CID_HOST` (2); a process inside the guest dialling the local cid
/// (its own, or `VMADDR_CID_LOCAL`) arrives as something else, which is
/// exactly what this rejects.
const HOST_CID: u32 = tokio_vsock::VMADDR_CID_HOST;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Set in the environment of an agent that replaced itself, so the new
/// process skips the one-time init a fresh PID 1 does: the root is already
/// pivoted and the pseudo-filesystems are mounted, and mounting a second tmpfs
/// over `/run` would hide the very binary it is running from.
const REEXEC_MARK: &str = "BURROW_GUEST_REEXEC";

/// Where an upgraded agent binary is written. tmpfs, so it costs memory
/// rather than the read-only root, and survives a snapshot with the rest of
/// the guest's memory.
const UPGRADE_PATH: &str = "/run/burrow-guest";
/// Where the finished-command table is handed across the re-exec.
const COMMANDS_STATE: &str = "/run/burrow-guest.commands";
/// Where open file handles are handed across the re-exec.
const FS_STATE: &str = "/run/burrow-guest.fs";
/// How long a handshake waits for systemd to finish booting. Under the host's
/// default 30s bound on the call, so a slow systemd delays the handshake
/// rather than failing it.
const SYSTEMD_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// SHA-256 of the binary this process is running, as the host compares it.
pub fn self_digest() -> &'static str {
    static DIGEST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DIGEST.get_or_init(|| {
        use sha2::Digest as _;
        std::fs::read("/proc/self/exe")
            .map(|bytes| hex_lower(&sha2::Sha256::digest(&bytes)))
            .unwrap_or_default()
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub async fn set_public_addresses(network: guestpb::NetworkConfig) -> Result<(), Status> {
    resume::apply_network(&network, false)
        .await
        .map_err(|err| Status::internal(format!("applying public addresses: {err}")))
}

pub async fn clear_network() -> Result<(), Status> {
    netconf::clear()
        .await
        .map_err(|err| Status::internal(format!("clearing the network: {err}")))
}

pub async fn set_cpus(online: u32) -> Result<u32, Status> {
    cpus::set(online).await
}

pub async fn root_disk(req: guestpb::RootDiskRequest) -> Result<guestpb::RootDiskResponse, Status> {
    use guestpb::root_disk_request::Op;
    let op = Op::try_from(req.op).unwrap_or(Op::Unspecified);
    let is_helper = rootdisk::is_helper();
    if op == Op::Shrink || is_helper {
        if op != Op::Shrink || !is_helper {
            return Err(Status::failed_precondition(
                "a filesystem shrinks only offline, in a resize helper, and a resize helper only \
                 shrinks",
            ));
        }
        let (size_bytes, minimum_bytes) = rootdisk::shrink(req.size_bytes).await?;
        return Ok(guestpb::RootDiskResponse {
            size_bytes,
            minimum_bytes,
        });
    }
    let expected = req.size_bytes;
    let paths = req.paths;
    let result = tokio::task::spawn_blocking(move || match op {
        Op::Sync => {
            rootdisk::sync();
            Ok(())
        }
        Op::Trim => rootdisk::trim(),
        Op::Freeze => rootdisk::freeze(&paths),
        Op::Thaw => rootdisk::thaw(&paths),
        Op::Grow => rootdisk::grow(expected),
        Op::Unspecified | Op::Shrink => Err(std::io::Error::other("no operation named")),
    })
    .await
    .map_err(|err| Status::internal(format!("root disk: {err}")))?;
    result.map_err(|err| Status::internal(format!("root disk {}: {err}", op.as_str_name())))?;
    let size_bytes =
        rootdisk::size_bytes().map_err(|err| Status::internal(format!("root disk size: {err}")))?;
    Ok(guestpb::RootDiskResponse {
        size_bytes,
        ..Default::default()
    })
}

/// Names the guest, and makes the name resolve without DNS as an image's own
/// name would.
fn set_hostname(hostname: &str) -> std::io::Result<()> {
    const PATH: &str = "/etc/hosts";
    nix::unistd::sethostname(hostname)?;
    let current = std::fs::read_to_string(PATH).unwrap_or_default();
    let entry = format!("127.0.1.1\t{hostname}");
    if current.lines().any(|line| line == entry) {
        return Ok(());
    }
    let mut hosts: String = current
        .lines()
        .filter(|line| !line.starts_with("127.0.1.1"))
        .map(|line| format!("{line}\n"))
        .collect();
    if hosts.is_empty() {
        hosts.push_str("127.0.0.1\tlocalhost\n::1\tlocalhost\n");
    }
    hosts.push_str(&entry);
    hosts.push('\n');
    // Not truncated first, for the reason resolv.conf is not.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(PATH)?;
    std::io::Write::write_all(&mut file, hosts.as_bytes())?;
    file.set_len(hosts.len() as u64)
}

pub async fn handshake(
    arrival: Option<vsock::Arrival>,
    req: guestpb::HandshakeRequest,
) -> Result<guestpb::HandshakeResponse, Status> {
    tracing::debug!(restored = req.is_restored, "handshake from host");
    let started = std::time::Instant::now();

    // Best-effort: a guest that cannot reseed is still usable, but it is
    // a real weakness after a restore, so it is logged loudly.
    if let Err(err) = resume::reseed_rng(&req.entropy) {
        tracing::error!(%err, "failed to reseed rng");
    }
    let reseeded = started.elapsed();
    if let Err(err) = set_clock(req.host_time_unix_nanos) {
        tracing::error!(%err, "failed to set guest clock");
    }
    let clocked = started.elapsed();

    // Installed before anything in the sandbox can make a request, so the
    // first HTTPS call already sees a trust store it can verify against.
    //
    // Fatal, unlike the two above: a sandbox told to trust a CA and unable
    // to would fail every HTTPS request against a proxy it cannot verify,
    // and the host has to hear that rather than be told the handshake
    // worked.
    let trust =
        match resume::install_inspection_ca(&req.inspection_ca_pem, &req.extra_trust_bundles) {
            Ok(timing) => timing,
            Err(err) => {
                tracing::error!(%err, "failed to install the inspection ca");
                return Err(Status::internal(format!(
                    "installing the inspection ca: {err}"
                )));
            }
        };
    let trusted = started.elapsed();

    // Public addresses on every handshake, a cold boot's included: the kernel
    // command line knows only the private one. The private address only
    // after a restore the host says moved it; a cold boot got its own from
    // the kernel command line.
    //
    // Fatal, like the CA install above and unlike the reseed/clock steps:
    // a guest that fails this keeps the source's address and MAC for
    // whatever it does next, and the host needs to know the handshake
    // did not really succeed.
    if let Some(network) = &req.network
        && let Err(err) =
            resume::apply_network(network, req.is_restored && !network.is_address_kept).await
    {
        tracing::error!(%err, "failed to apply the network");
        return Err(Status::internal(format!("applying the network: {err}")));
    }
    if !req.hostname.is_empty() {
        match set_hostname(&req.hostname) {
            Ok(()) => systemd::named(),
            Err(err) => tracing::warn!(%err, "could not set the hostname"),
        }
    }
    // A root disk the host grew while the guest was down is filled here,
    // online, on the boot that first sees it. Only a boot: a restored guest
    // keeps the disk size its memory holds, and one grown under it since is
    // grown by a call of its own.
    if !req.is_restored
        && let Err(err) = rootdisk::grow(0)
    {
        tracing::warn!(%err, "could not grow the root filesystem");
    }
    // After the network, because a mount is local work and nothing above
    // depends on it, and before the response, because a caller that gets a
    // successful handshake is entitled to find its volumes mounted.
    if let Err(err) = init::mount_volumes(&req.volumes) {
        tracing::error!(%err, "failed to mount volumes");
        return Err(Status::internal(format!("mounting volumes: {err}")));
    }
    rootdisk::schedule_trim(req.trim_interval_secs);
    // A clone, a sandbox made from a snapshot or a first boot is another
    // machine than the one this guest last answered as. After the volumes, so
    // a restore hook finds them, and before systemd starts on a cold boot.
    identity::assume(&req.sandbox_id).await;
    // Last, so systemd boots with the guest's clock, name and volumes in
    // place, and because waiting for it can take as long as its boot. A warm
    // snapshot is taken when this returns, so its clones restore with systemd
    // up. A host shipping another agent upgrades this one first.
    if req.agent_digest.is_empty() || req.agent_digest == self_digest() {
        systemd::start_held();
        systemd::wait_ready(SYSTEMD_READY_TIMEOUT).await;
    }

    let total = started.elapsed();
    let timing = guestpb::GuestResumeTiming {
        parked_us: arrival.map_or(0, |a| a.parked.as_micros() as u64),
        accept_to_call_us: arrival.map_or(0, |a| {
            a.accepted_at.elapsed().saturating_sub(total).as_micros() as u64
        }),
        reseed_us: reseeded.as_micros() as u64,
        clock_us: (clocked - reseeded).as_micros() as u64,
        trust_us: (trusted - clocked).as_micros() as u64,
        trust_read_us: trust.read.as_micros() as u64,
        trust_scan_us: trust.scan.as_micros() as u64,
        trust_write_us: trust.write.as_micros() as u64,
        network_us: (total - trusted).as_micros() as u64,
        total_us: total.as_micros() as u64,
    };
    // Debug, not warn: the agent's stdout is the emulated serial console
    // and every line costs guest time on the create path this measures.
    // The host gets the same numbers in the response, which is where they
    // are actually read from.
    tracing::debug!(
        parked_us = timing.parked_us,
        accept_to_call_us = timing.accept_to_call_us,
        reseed_us = timing.reseed_us,
        clock_us = timing.clock_us,
        trust_us = timing.trust_us,
        network_us = timing.network_us,
        total_us = timing.total_us,
        "handshake timing"
    );

    Ok(guestpb::HandshakeResponse {
        agent_version: VERSION.into(),
        timing: Some(timing),
        agent_digest: self_digest().to_string(),
        features: features(),
        is_systemd_held: systemd::is_held(),
        is_restarting: false,
    })
}

/// Replaces this agent with the binary streamed in.
///
/// Written to tmpfs and verified against the digest before anything
/// changes, then the process re-executes itself: PID 1 survives an
/// `execve`, so the kernel sees the same init, and the host reconnects to
/// the listener the new process binds. The caller has refused it while a
/// command is running.
pub async fn upgrade(
    mut stream: tonic::Streaming<guestpb::UpgradeChunk>,
) -> Result<guestpb::UpgradeResponse, Status> {
    use sha2::Digest as _;
    use tokio::io::AsyncWriteExt as _;
    let temp = format!("{UPGRADE_PATH}.{}.new", std::process::id());
    let mut file = tokio::fs::File::create(&temp)
        .await
        .map_err(|err| Status::internal(format!("creating {temp}: {err}")))?;
    let mut hasher = sha2::Sha256::new();
    let mut expected = String::new();
    let mut written = 0usize;
    while let Some(chunk) = stream.message().await? {
        if !chunk.digest.is_empty() {
            expected = chunk.digest;
        }
        hasher.update(&chunk.data);
        file.write_all(&chunk.data)
            .await
            .map_err(|err| Status::internal(format!("writing {temp}: {err}")))?;
        written += chunk.data.len();
    }
    file.sync_all()
        .await
        .map_err(|err| Status::internal(format!("syncing {temp}: {err}")))?;
    drop(file);
    let actual = hex_lower(&hasher.finalize());
    if written == 0 || expected.is_empty() || actual != expected {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(Status::invalid_argument(format!(
            "upgrade binary hashed as {actual}, expected {expected}"
        )));
    }
    if actual == self_digest() {
        let _ = tokio::fs::remove_file(&temp).await;
        return Ok(guestpb::UpgradeResponse {
            is_restarting: false,
        });
    }
    tokio::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o755))
        .await
        .map_err(|err| Status::internal(format!("chmod {temp}: {err}")))?;
    tokio::fs::rename(&temp, UPGRADE_PATH)
        .await
        .map_err(|err| Status::internal(format!("installing {UPGRADE_PATH}: {err}")))?;
    if let Err(err) = commands::save(COMMANDS_STATE) {
        tracing::warn!(%err, "command history will not survive the upgrade");
    }
    tracing::warn!(digest = actual, "agent upgrading; re-executing");
    // After the response has gone out, from a plain thread: `execve`
    // replaces the whole process and must not run under the runtime that
    // is still writing the reply.
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let path = std::ffi::CString::new(UPGRADE_PATH).expect("static path");
        // SAFETY: setting an environment variable before exec, from a
        // thread that does nothing else.
        unsafe {
            std::env::set_var(REEXEC_MARK, "1");
            if let Some(pid) = systemd::pid() {
                std::env::set_var(systemd::PID_MARK, pid.to_string());
            }
        };
        if let Err(err) = fs::save(FS_STATE) {
            tracing::warn!(%err, "open file handles will not survive the upgrade");
        }
        let Err(err) = nix::unistd::execv(&path, &[path.as_c_str()]);
        tracing::error!(%err, "re-exec failed; the old agent keeps serving");
    });
    Ok(guestpb::UpgradeResponse {
        is_restarting: true,
    })
}

async fn serve() -> anyhow::Result<()> {
    let listener = tokio_vsock::VsockListener::bind(tokio_vsock::VsockAddr::new(
        tokio_vsock::VMADDR_CID_ANY,
        AGENT_PORT,
    ))?;
    tracing::debug!(
        port = AGENT_PORT,
        version = VERSION,
        "burrow-guest listening on vsock"
    );

    let incoming = async_stream::stream! {
        loop {
            // Taken before the await, so the first connection after a restore
            // reports how long the guest was parked here. The guest's
            // monotonic clock is frozen while the VM is paused, so what this
            // measures is guest wake, not the wall time the host waited.
            let parked_since = std::time::Instant::now();
            match listener.accept().await {
                Ok((stream, addr)) if addr.cid() == HOST_CID => {
                    yield Ok::<_, std::io::Error>(vsock::VsockConn {
                        stream,
                        arrival: vsock::Arrival {
                            accepted_at: std::time::Instant::now(),
                            parked: parked_since.elapsed(),
                        },
                    })
                }
                // Anything else is a process inside this guest dialling the
                // agent over vsock loopback. The agent's API is unauthenticated
                // because only the host is supposed to reach it: Handshake
                // installs a CA into the guest's trust stores as root, and Exec
                // runs commands. A guest-originated connection is dropped.
                Ok((_, addr)) => {
                    tracing::warn!(
                        cid = addr.cid(),
                        "refusing a vsock connection that did not come from the host"
                    );
                }
                Err(err) => {
                    tracing::warn!(%err, "vsock accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    };

    Server::builder()
        .add_service(crate::agent::service())
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}

#[tokio::main]
pub async fn main() {
    let is_init = std::process::id() == 1;
    let is_reexec = std::env::var_os(REEXEC_MARK).is_some();

    // The agent's stdout is the guest's serial console, which Firecracker
    // emulates a byte at a time: every log line costs milliseconds of guest
    // time and shows up directly in boot and resume latency. Default to
    // `warn`; `RUST_LOG=info` turns the detail back on when debugging.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    if is_init && rootdisk::is_helper() {
        // A resize helper boots read-only from the node's own small image and
        // serves the one call that shrinks the disk it was given.
        if let Err(err) = init::mount_essentials() {
            tracing::error!(%err, "failed to mount essential filesystems");
        }
        reaper::spawn();
        if let Err(err) = serve().await {
            tracing::error!(%err, "agent server exited");
        }
        std::future::pending::<()>().await;
    }
    if is_init && !is_reexec {
        if let Err(err) = init::mount_essentials() {
            tracing::error!(%err, "failed to mount essential filesystems");
        }
        if let Err(err) = init::mount_cgroup2() {
            tracing::warn!(%err, "no cgroup2 hierarchy; running without one");
        }
        init::write_resolv_conf();
    }
    // Established before any snapshot is taken, so a restored clone does not
    // pay for it on the critical path of a warm create.
    netconf::prepare().await;
    // The network comes up here rather than from the kernel's `ip=`, whose
    // autoconfiguration sleeps on every boot. An agent that replaced an older
    // one does it too: that one's boot may have left the interface down.
    if is_init && let Err(err) = netconf::boot(init::boot_network().as_ref(), !is_reexec).await {
        tracing::warn!(%err, "could not bring the network up");
    }
    oom::protect();
    let is_systemd = is_init && systemd::is_requested();
    if is_systemd && is_reexec {
        systemd::adopt();
    }
    // Exec depends on the reaper for exit statuses, so it runs even when the
    // agent is not PID 1 (development outside a microVM).
    reaper::spawn();

    if is_reexec {
        commands::restore(COMMANDS_STATE, exec::process_group);
        fs::restore(FS_STATE);
        tracing::warn!(
            version = VERSION,
            digest = self_digest(),
            "agent upgraded in place"
        );
    }
    if is_systemd && systemd::pid().is_none() {
        systemd::hold();
    }

    tokio::spawn(fs::close_idle());
    // Off the handshake, which answers with the digest, and the first exec,
    // which would otherwise fault in the agent's own code and the account
    // files from disk: hashing the binary reads all of it.
    std::thread::spawn(|| {
        self_digest();
        let _ = std::fs::read("/etc/passwd");
        let _ = std::fs::read("/etc/group");
    });
    if let Err(err) = serve().await {
        tracing::error!(%err, "agent server exited");
    }

    // As PID 1, exiting would panic the kernel and take the sandbox with it.
    // Park instead so the VM stays alive and inspectable (and snapshottable).
    if is_init {
        tracing::error!("agent is pid 1 and cannot exit; parking");
        std::future::pending::<()>().await;
    }
}

/// Linux scrolls the way the wheel turns.
pub fn is_scroll_inverted() -> bool {
    false
}

/// Remote Desktop is a Windows guest's.
pub async fn enable_remote_desktop(_user: String) -> Result<(), tonic::Status> {
    Err(tonic::Status::unimplemented(
        "remote desktop is for windows guests",
    ))
}

/// Activation is a Windows guest's.
pub async fn activate(
    _req: burrow_proto::guest::v1::ActivateRequest,
) -> Result<burrow_proto::guest::v1::ActivateResponse, tonic::Status> {
    Err(tonic::Status::unimplemented(
        "activation is for windows guests",
    ))
}
