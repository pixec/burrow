//! Connecting to a sandbox's guest agent.
//!
//! The agent speaks gRPC over vsock, so the tonic channel is built on a custom
//! connector that dials the guest's vsock, whichever transport its hypervisor
//! gives it, instead of TCP. The URI is a required placeholder that nothing
//! ever resolves.

use hyper_util::rt::TokioIo;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use burrow_proto::guest::v1 as guestpb;
use burrow_proto::guest::v1::guest_client::GuestClient;
use burrow_vmm::GuestAddr;
use tokio_stream::StreamExt;
use tonic::Status;

use crate::sandbox::RunningSandbox;

/// vsock port the agent listens on inside the guest.
pub const AGENT_PORT: u32 = 1024;

/// Builds an agent client for the guest at `guest`.
///
/// Channels must not be held across a pause/resume: the underlying vsock
/// connection dies with the snapshot. Reconnect after every resume.
///
/// `timeout` bounds every unary call the client makes, which is what keeps a
/// guest that accepts the connection and then goes quiet from parking the task
/// that called it for the life of the node. See [`connect_timed`] for why it
/// does not bound the streaming ones.
pub async fn connect(
    guest: GuestAddr,
    timeout: std::time::Duration,
) -> anyhow::Result<GuestClient<Channel>> {
    connect_timed(guest, timeout)
        .await
        .map(|(client, _)| client)
}

/// Connects, and says when the guest's vsock listener accepted.
///
/// That instant is guest wake; the gRPC HTTP/2 handshake that follows it is
/// not, and conflating the two hides whether a slow create is the hypervisor's
/// fault or the agent's.
///
/// The deadline is tonic's per-request one, which bounds the wait for a
/// response *head* rather than the body that follows it. That is the boundary
/// we want: a handshake or a health check that never answers fails, while an
/// exec, a log watch or a download goes on streaming for as long as the caller
/// wants it to. Streams need their own deadline where the daemon, rather than
/// a caller, is waiting on one.
///
/// What a stream does get is a check that the guest is still there: HTTP/2
/// pings while any call is open, failing the call when one goes unanswered for
/// `timeout`. A vsock connection can die without either end hearing of it,
/// when the VM under it is replaced or its VMM wedges, and an exec on one would
/// otherwise wait for output that can never come. Idle channels are not
/// pinged, so a guest nobody is using is not woken to answer.
async fn connect_timed(
    guest: GuestAddr,
    timeout: std::time::Duration,
) -> anyhow::Result<(GuestClient<Channel>, Option<std::time::Instant>)> {
    let accepted: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>> =
        std::sync::Arc::default();
    let recorder = accepted.clone();
    let channel = Endpoint::try_from("http://vsock.invalid")?
        .timeout(timeout)
        .http2_keep_alive_interval(timeout)
        .keep_alive_timeout(timeout)
        .connect_with_connector(service_fn(move |_: Uri| {
            let guest = guest.clone();
            let recorder = recorder.clone();
            async move {
                let stream = guest.connect(AGENT_PORT).await?;
                *recorder.lock().unwrap() = Some(std::time::Instant::now());
                tokio::time::timeout(timeout, greeted(&stream))
                    .await
                    .map_err(std::io::Error::from)??;
                Ok::<_, burrow_vmm::Error>(TokioIo::new(stream))
            }
        }))
        .await?;
    let at = *accepted.lock().unwrap();
    Ok((
        GuestClient::new(channel)
            .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
            .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES),
        at,
    ))
}

/// Waits for the agent to speak first, as an HTTP/2 server does with its
/// settings the moment it accepts.
///
/// A connection the guest closes before then never reached the agent: a
/// guest restored moments ago drops every connection made before it has
/// reset its vsock, without a word, and a call sent on one is cut off. Such
/// a connection fails here instead, and is dialled again.
async fn greeted(stream: &tokio::net::UnixStream) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    loop {
        stream.readable().await?;
        let peeked = stream.try_io(tokio::io::Interest::READABLE, || {
            let mut byte = 0u8;
            // SAFETY: a one-byte peek into `byte` on a socket the stream owns.
            let n = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    (&raw mut byte).cast(),
                    1,
                    libc::MSG_PEEK,
                )
            };
            match n {
                n if n < 0 => Err(std::io::Error::last_os_error()),
                n => Ok(n),
            }
        });
        match peeked {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "the guest closed the connection before its agent answered",
                ));
            }
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
    }
}

/// A [`connect_when_ready`] already under way, on a task of its own.
pub type Dialing =
    tokio::task::JoinHandle<anyhow::Result<(GuestClient<Channel>, Option<std::time::Instant>)>>;

/// Connects as soon as the guest's agent accepts, or gives up.
///
/// The successful attempt *is* the connection, so a warm create pays one vsock
/// handshake rather than probing with a throwaway one first. The poll interval
/// is short because a guest waking from a snapshot takes tens of milliseconds.
pub async fn connect_when_ready(
    guest: GuestAddr,
    timeout: std::time::Duration,
) -> anyhow::Result<(GuestClient<Channel>, Option<std::time::Instant>)> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match connect_timed(guest.clone(), timeout).await {
            Ok(ready) => return Ok(ready),
            Err(err) if std::time::Instant::now() >= deadline => {
                return Err(err.context(format!("agent did not accept within {timeout:?}")));
            }
            Err(_) => {}
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
}

/// The guest's kernel crashed, so its agent will never come up.
#[derive(Debug)]
pub struct KernelCrashed(pub String);

impl std::fmt::Display for KernelCrashed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the guest kernel crashed: {}", self.0)
    }
}

impl std::error::Error for KernelCrashed {}

/// Resolves once the console in `workdir` shows the guest's kernel crashed.
pub async fn kernel_crashed(workdir: &std::path::Path) -> anyhow::Error {
    KernelCrashed(burrow_vmm::console::wait_for_kernel_crash(workdir).await).into()
}

/// [`connect_when_ready`], giving up as soon as the guest's kernel crashes
/// rather than at the timeout.
pub async fn connect_unless_crashed(
    guest: GuestAddr,
    workdir: &std::path::Path,
    timeout: std::time::Duration,
) -> anyhow::Result<(GuestClient<Channel>, Option<std::time::Instant>)> {
    tokio::select! {
        connected = connect_when_ready(guest, timeout) => connected,
        crashed = kernel_crashed(workdir) => Err(crashed),
    }
}

pub const DEFAULT_TRIM_INTERVAL_SECS: u32 = 3600;

/// Seconds between a guest's trims of its filesystems, from
/// `--guest-trim-interval-secs`.
static TRIM_INTERVAL_SECS: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(DEFAULT_TRIM_INTERVAL_SECS);

pub fn set_trim_interval(secs: u32) {
    TRIM_INTERVAL_SECS.store(secs, std::sync::atomic::Ordering::Relaxed);
}

/// Fresh entropy and the host clock, for the guest to apply on handshake.
pub fn handshake_request(restored: bool) -> burrow_proto::guest::v1::HandshakeRequest {
    handshake_with_network(restored, None)
}

/// Handshake carrying the address the guest should adopt.
///
/// Required for a sandbox restored from a shared warm snapshot: it wakes with
/// the snapshot's address, which belongs to no one, and only the host knows
/// which lease is actually its own.
pub fn handshake_with_network(
    restored: bool,
    network: Option<burrow_proto::guest::v1::NetworkConfig>,
) -> burrow_proto::guest::v1::HandshakeRequest {
    handshake_full(restored, network, String::new(), Vec::new(), Vec::new(), "")
}

/// Handshake carrying the inspection CA as well.
///
/// Sent only to a sandbox that opted in: installing it elsewhere would let the
/// proxy impersonate any host to a sandbox that never agreed to that. The
/// bundles are the ones the image names in its environment; the guest installs
/// into the system store either way.
pub fn handshake_full(
    restored: bool,
    network: Option<burrow_proto::guest::v1::NetworkConfig>,
    inspection_ca_pem: String,
    extra_trust_bundles: Vec<burrow_proto::guest::v1::TrustBundle>,
    volumes: Vec<burrow_proto::guest::v1::VolumeMount>,
    sandbox_id: &str,
) -> burrow_proto::guest::v1::HandshakeRequest {
    burrow_proto::guest::v1::HandshakeRequest {
        inspection_ca_pem,
        extra_trust_bundles,
        entropy: fresh_entropy(),
        host_time_unix_nanos: unix_nanos_now(),
        is_restored: restored,
        network,
        volumes,
        hostname: hostname(sandbox_id),
        agent_digest: String::new(),
        sandbox_id: sandbox_id.to_string(),
        trim_interval_secs: TRIM_INTERVAL_SECS.load(std::sync::atomic::Ordering::Relaxed),
    }
}

/// The hostname a sandbox's guest runs under: its id, made a valid host name.
pub fn hostname(sandbox_id: &str) -> String {
    sandbox_id.replace('_', "-")
}

/// The request with the host clock read now, as it goes out: the guest steps
/// to it, and a request assembled before a slow boot would set it back.
fn stamped(request: &guestpb::HandshakeRequest) -> guestpb::HandshakeRequest {
    guestpb::HandshakeRequest {
        host_time_unix_nanos: unix_nanos_now(),
        ..request.clone()
    }
}

/// The host clock as it goes out, and a step for the guest to take.
pub fn clock_request(step_nanos: i64) -> guestpb::SyncClockRequest {
    guestpb::SyncClockRequest {
        host_time_unix_nanos: unix_nanos_now(),
        step_nanos,
    }
}

/// How far apart the clocks must be for a step: a guest with a time daemon
/// keeping its clock synchronised is left the smaller errors to slew away,
/// since stepping under the daemon would only argue with it. Past the larger
/// threshold one of the two clocks missed a sleep, and a daemon that slews
/// would take days to make that up.
const STEP_THRESHOLD_NANOS: i64 = 1_000_000_000;
const DISCIPLINED_STEP_THRESHOLD_NANOS: i64 = 60 * 1_000_000_000;

/// The step that brings a guest's clock to the host's, from a measurement
/// that took `round_trip`: `None` while they are close enough.
///
/// The guest read its clock at some point in the round trip, so the offset
/// is taken from its middle, and is out by at most half of it. A step is
/// taken only when the clocks are apart past the threshold even at that
/// error, so a request held up on its way never reads as drift.
pub fn clock_step(
    measured_nanos: i64,
    round_trip: std::time::Duration,
    is_disciplined: bool,
) -> Option<i64> {
    let half = i64::try_from(round_trip.as_nanos() / 2).unwrap_or(i64::MAX);
    let offset = measured_nanos.saturating_sub(half);
    let threshold = match is_disciplined {
        true => DISCIPLINED_STEP_THRESHOLD_NANOS,
        false => STEP_THRESHOLD_NANOS,
    };
    (offset.unsigned_abs().saturating_sub(half.unsigned_abs()) > threshold as u64)
        .then(|| offset.saturating_neg())
}

fn unix_nanos_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// 32 bytes from the host CSPRNG. Every restored clone must get a *different*
/// seed, otherwise they all inherit the snapshot's RNG state.
fn fresh_entropy() -> Vec<u8> {
    use std::io::Read;
    let mut buf = vec![0u8; 32];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)) {
        Ok(()) => buf,
        Err(err) => {
            tracing::error!(%err, "cannot read host entropy; guest rng will not diverge");
            Vec::new()
        }
    }
}

/// A password for a guest account, as four dash-joined groups of five from
/// an alphabet without look-alikes: about 113 bits, and every class Windows'
/// complexity rule counts.
pub fn generate_password() -> std::io::Result<String> {
    use std::io::Read;
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    loop {
        let mut bytes = [0u8; 20];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        // Below the largest multiple of the alphabet, so no character is
        // likelier than another; a draw with any byte above it starts over.
        let limit = (256 / CHARS.len() * CHARS.len()) as u8;
        if bytes.iter().any(|b| *b >= limit) {
            continue;
        }
        let chars: Vec<char> = bytes
            .iter()
            .map(|b| char::from(CHARS[usize::from(*b) % CHARS.len()]))
            .collect();
        let has = |class: fn(&char) -> bool| chars.iter().any(class);
        if !(has(char::is_ascii_uppercase)
            && has(char::is_ascii_lowercase)
            && has(char::is_ascii_digit))
        {
            continue;
        }
        return Ok(chars
            .chunks(5)
            .map(|group| group.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("-"));
    }
}

/// What a command run to completion left behind.
pub struct Finished {
    pub exit_code: i32,
    /// stdout and stderr interleaved as they arrived.
    pub output: Vec<u8>,
}

/// Runs a command in a sandbox and waits for it, as the node's own lifecycle
/// work does for Kit hooks.
pub async fn run_to_completion(
    sandbox: &RunningSandbox,
    start: guestpb::ExecStart,
) -> Result<Finished, Status> {
    let mut agent = sandbox.agent().await?;
    let begin = guestpb::ExecInput {
        input: Some(guestpb::exec_input::Input::Start(start)),
    };
    let mut stream = agent
        .exec(tokio_stream::iter(vec![begin]))
        .await?
        .into_inner();
    let mut finished = Finished {
        exit_code: -1,
        output: Vec::new(),
    };
    while let Some(msg) = stream.next().await {
        match msg?.output {
            Some(guestpb::exec_output::Output::Stdout(bytes))
            | Some(guestpb::exec_output::Output::Stderr(bytes)) => finished.output.extend(bytes),
            Some(guestpb::exec_output::Output::ExitCode(code)) => finished.exit_code = code,
            _ => {}
        }
    }
    Ok(finished)
}

/// Starts a command and returns once the agent has registered it, leaving it
/// to run. The agent keeps a command alive after the stream that started it
/// is gone, which is what makes a workload's entrypoint survive this call.
pub async fn spawn_detached(
    sandbox: &RunningSandbox,
    start: guestpb::ExecStart,
) -> Result<String, Status> {
    let mut agent = sandbox.agent().await?;
    let begin = guestpb::ExecInput {
        input: Some(guestpb::exec_input::Input::Start(start)),
    };
    // The sender side stays open and parked, so the agent sees no stdin EOF
    // and no hangup until this task is dropped along with the stream.
    let (tx, rx) = tokio::sync::mpsc::channel::<guestpb::ExecInput>(1);
    tx.send(begin)
        .await
        .map_err(|_| Status::internal("exec stream closed"))?;
    let mut stream = agent
        .exec(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await?
        .into_inner();
    let mut command_id = String::new();
    while let Some(msg) = stream.next().await {
        match msg?.output {
            Some(guestpb::exec_output::Output::CommandId(id)) => {
                command_id = id;
                break;
            }
            Some(guestpb::exec_output::Output::ExitCode(code)) => {
                return Err(Status::internal(format!(
                    "command exited with status {code} before it was registered"
                )));
            }
            _ => {}
        }
    }
    tokio::spawn(async move {
        let _keep = tx;
        while let Some(Ok(_)) = stream.next().await {}
    });
    Ok(command_id)
}

/// Writes a small file into a sandbox.
pub async fn upload(
    sandbox: &RunningSandbox,
    path: &str,
    content: &[u8],
    mode: u32,
    owner: &str,
    skip_existing: bool,
) -> Result<(), Status> {
    let mut agent = sandbox.agent().await?;
    let first = guestpb::FileChunk {
        path: path.to_string(),
        mode,
        owner: owner.to_string(),
        is_existing_skipped: skip_existing,
        ..Default::default()
    };
    let chunks =
        std::iter::once(first).chain(content.chunks(burrow_proto::MAX_FILE_CHUNK).map(|data| {
            guestpb::FileChunk {
                data: data.to_vec(),
                ..Default::default()
            }
        }));
    agent
        .upload_file(tokio_stream::iter(chunks.collect::<Vec<_>>()))
        .await?;
    Ok(())
}

/// The agent binary this node ships, for upgrading guests that run another.
#[derive(Debug, Clone)]
pub struct GuestUpgrade {
    pub path: std::path::PathBuf,
    /// The guest it runs on; another guest's agent is never replaced with it.
    pub guest_os: burrow_vmm::GuestOs,
    /// SHA-256 of `path`, lowercase hex.
    pub digest: String,
}

/// How long an upgraded agent gets to come back, apart from the agent
/// timeout: a macOS guest assesses a binary it has not run before on its
/// first launch, which on its own can take most of that.
pub const UPGRADE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// How long a guest that said it is restarting gets to stop answering: a
/// Windows shutdown. Coming back up is then bound by the agent timeout, so a
/// caller bounding a whole handshake allows both on top of its own.
pub const RESTART_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// How long one reconnect to an upgrading agent may take. A connection the
/// old process accepts as it goes is never answered, and waiting it out to the
/// agent timeout is most of what an upgrade used to cost.
const RECONNECT_ATTEMPT: std::time::Duration = std::time::Duration::from_secs(3);
/// How long after answering an upgrade the old agent may still be the one
/// answering. A Linux agent re-executes 100 ms after its answer, so one still
/// answering well past that failed to. A macOS or Windows guest checks the new
/// binary as it launches, which can keep the old process serving for most of
/// [`UPGRADE_TIMEOUT`].
fn restart_grace(guest_os: burrow_vmm::GuestOs) -> std::time::Duration {
    match guest_os {
        burrow_vmm::GuestOs::Linux => std::time::Duration::from_secs(10),
        _ => UPGRADE_TIMEOUT,
    }
}

/// Whether the VMM behind `guest` is gone: its vsock socket is not there, or
/// on Linux nothing listens on it any more, so no agent will ever answer there
/// again. macOS refuses a connection to a listener whose backlog is full too,
/// so there only a missing socket counts.
async fn is_vmm_gone(guest: &GuestAddr) -> bool {
    let connect = tokio::net::UnixStream::connect(guest.socket_path());
    let Ok(Err(err)) = tokio::time::timeout(std::time::Duration::from_millis(500), connect).await
    else {
        return false;
    };
    err.kind() == std::io::ErrorKind::NotFound
        || (cfg!(target_os = "linux") && err.kind() == std::io::ErrorKind::ConnectionRefused)
}

/// Why an upgrade that has not come back as `new` never will, if that is
/// already certain: the VMM is gone, the agent answered as a build that is
/// neither, or the old one is still answering past its `grace`.
fn upgrade_failure(
    running: Option<&str>,
    old: &str,
    new: &str,
    since_answer: std::time::Duration,
    grace: std::time::Duration,
    is_vmm_gone: bool,
) -> Option<String> {
    match running {
        None if is_vmm_gone => Some("the guest's VM exited during its agent upgrade".into()),
        None => None,
        Some("") => None,
        Some(running) if running == new => None,
        Some(running) if running != old => Some(format!(
            "the guest agent came back as {running}, not the new build {new}"
        )),
        Some(_) if since_answer >= grace => Some(format!(
            "the guest agent did not re-execute: it still runs {old} {}s after accepting the upgrade",
            since_answer.as_secs()
        )),
        Some(_) => None,
    }
}

/// Handshakes, and brings the guest's agent up to this node's if it differs.
///
/// A guest reports the digest of the agent it runs. One that matches is left
/// alone. One that differs is sent the node's
/// binary; it re-executes itself as PID 1, so the connection drops and this
/// reconnects and handshakes the new agent, which is the client handed back.
/// A guest that cannot upgrade right now, because a command is running, is
/// logged and left on the old agent until its next handshake.
///
/// Each handshake names the agent it expects, and a systemd guest booting
/// under another holds its systemd back until it is upgraded. One left on its
/// own agent is handshaken again naming that one, which starts it.
///
/// A guest that restarts to take the name it was given, as a Windows guest
/// does on its first boot, is waited out and handshaken again once, and only
/// then upgraded: an agent replaced mid-restart could be cut off by the
/// restart, or leave one pending under the caller's first call.
#[allow(clippy::result_large_err)]
pub async fn handshake_upgrading(
    agent: GuestClient<Channel>,
    guest: GuestAddr,
    request: guestpb::HandshakeRequest,
    upgrade: Option<&GuestUpgrade>,
    timeout: std::time::Duration,
) -> Result<(GuestClient<Channel>, guestpb::HandshakeResponse), tonic::Status> {
    let (agent, response) =
        handshake_upgrading_once(agent, guest.clone(), request.clone(), upgrade, timeout).await?;
    if !response.is_restarting {
        return Ok((agent, response));
    }
    let started = std::time::Instant::now();
    wait_until_gone(agent).await?;
    let (agent, _) = connect_when_ready(guest.clone(), timeout)
        .await
        .map_err(|err| tonic::Status::internal(format!("the restarted guest: {err}")))?;
    let (agent, response) =
        handshake_upgrading_once(agent, guest, request, upgrade, timeout).await?;
    tracing::info!(
        took_ms = started.elapsed().as_millis() as u64,
        "guest restarted to take its name"
    );
    if response.is_restarting {
        return Err(tonic::Status::internal(
            "the guest asked to restart again after restarting to take its name",
        ));
    }
    Ok((agent, response))
}

/// Polls an agent that said it is restarting until it stops answering.
async fn wait_until_gone(mut agent: GuestClient<Channel>) -> Result<(), tonic::Status> {
    let deadline = std::time::Instant::now() + RESTART_TIMEOUT;
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let health = agent.health(guestpb::GuestHealthRequest {});
        match tokio::time::timeout(RECONNECT_ATTEMPT, health).await {
            Ok(Ok(_)) => continue,
            Ok(Err(_)) | Err(_) => return Ok(()),
        }
    }
    Err(tonic::Status::deadline_exceeded(
        "the guest said it was restarting and kept answering",
    ))
}

#[allow(clippy::result_large_err)]
async fn handshake_upgrading_once(
    mut agent: GuestClient<Channel>,
    guest: GuestAddr,
    request: guestpb::HandshakeRequest,
    upgrade: Option<&GuestUpgrade>,
    timeout: std::time::Duration,
) -> Result<(GuestClient<Channel>, guestpb::HandshakeResponse), tonic::Status> {
    let Some(upgrade) = upgrade else {
        let response = agent.handshake(stamped(&request)).await?.into_inner();
        return Ok((agent, response));
    };
    let expecting = |digest: &str| guestpb::HandshakeRequest {
        agent_digest: digest.to_string(),
        ..request.clone()
    };
    let response = agent
        .handshake(stamped(&expecting(&upgrade.digest)))
        .await?
        .into_inner();
    if response.agent_digest == upgrade.digest || response.is_restarting {
        return Ok((agent, response));
    }
    // The digest sent is of the bytes read now, not the one hashed at
    // startup: the binary on disk may have been replaced since, and the guest
    // verifies what it receives against what it is told.
    let bytes = tokio::fs::read(&upgrade.path).await.map_err(|err| {
        tonic::Status::internal(format!("reading {}: {err}", upgrade.path.display()))
    })?;
    let digest = {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(&bytes))
    };
    let kept = async |mut agent: GuestClient<Channel>, response: guestpb::HandshakeResponse| {
        if !response.is_systemd_held {
            return Ok((agent, response));
        }
        let response = agent
            .handshake(stamped(&expecting(&response.agent_digest)))
            .await?
            .into_inner();
        Ok((agent, response))
    };
    if digest == response.agent_digest {
        return kept(agent, response).await;
    }
    tracing::info!(
        from = response.agent_version,
        "guest runs another agent build; upgrading it"
    );
    let chunks = bytes
        .chunks(256 * 1024)
        .map(|chunk| guestpb::UpgradeChunk {
            data: chunk.to_vec(),
            digest: digest.clone(),
        })
        .collect::<Vec<_>>();
    let started = std::time::Instant::now();
    // A guest with a command running cannot be upgraded until it is idle,
    // because the command's pipes live in the agent's process; that guest is
    // upgraded on its next handshake. Any other refusal is an error.
    let restarting = match agent.upgrade(tokio_stream::iter(chunks)).await {
        Ok(resp) => resp.into_inner().is_restarting,
        Err(err) if err.code() == tonic::Code::FailedPrecondition => {
            tracing::warn!(%err, "guest agent busy; upgrading it on its next handshake");
            return kept(agent, response).await;
        }
        // The agent answers and then re-executes, and a loaded guest can be
        // replaced before its answer is out. Whether it upgraded is what the
        // reconnect below finds out.
        Err(err) if matches!(err.code(), tonic::Code::Unknown | tonic::Code::Unavailable) => {
            tracing::debug!(%err, "the upgrade's answer was cut off; reconnecting");
            true
        }
        Err(err) => return Err(err),
    };
    if !restarting {
        return kept(agent, response).await;
    }
    let answered = std::time::Instant::now();
    let grace = restart_grace(upgrade.guest_os);
    drop(agent);
    // The old agent answers and then re-executes, and how long that takes
    // is the guest's business, so a reconnect can still land on the old
    // process and be cut off as it is replaced. The new agent is the one
    // reporting the digest it was sent, so connecting and asking is repeated
    // until that is who answers.
    let deadline = std::time::Instant::now() + UPGRADE_TIMEOUT;
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let attempt = async {
            let (mut agent, _) = connect_when_ready(guest.clone(), timeout)
                .await
                .map_err(|err| tonic::Status::internal(format!("upgraded agent: {err}")))?;
            let health = agent
                .health(guestpb::GuestHealthRequest {})
                .await?
                .into_inner();
            Ok::<_, tonic::Status>((agent, health.agent_digest))
        };
        let attempt = match tokio::time::timeout(RECONNECT_ATTEMPT, attempt).await {
            Ok(attempt) => attempt,
            Err(_) => Err(tonic::Status::deadline_exceeded(
                "the upgraded agent did not answer",
            )),
        };
        match attempt {
            Ok((mut agent, running)) if running == digest => {
                // Outside the attempt's bound: the handshake mounts volumes
                // and waits for systemd, either of which can take longer.
                let response = agent
                    .handshake(stamped(&expecting(&digest)))
                    .await?
                    .into_inner();
                tracing::info!(
                    version = response.agent_version,
                    took_ms = started.elapsed().as_millis() as u64,
                    "guest agent upgraded"
                );
                return Ok((agent, response));
            }
            attempt => {
                let running = attempt.as_ref().ok().map(|(_, running)| running.as_str());
                let is_gone = running.is_none() && is_vmm_gone(&guest).await;
                if let Some(failure) = upgrade_failure(
                    running,
                    &response.agent_digest,
                    &digest,
                    answered.elapsed(),
                    grace,
                    is_gone,
                ) {
                    return Err(tonic::Status::internal(failure));
                }
                if std::time::Instant::now() < deadline {
                    continue;
                }
                return Err(match attempt {
                    Ok((_, running)) => tonic::Status::internal(format!(
                        "the guest agent did not come back as the new build: it reports {running}"
                    )),
                    Err(err) => err,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const SEC: i64 = 1_000_000_000;

    #[test]
    fn a_clock_steps_only_past_the_threshold() {
        let quick = Duration::from_millis(2);
        assert_eq!(clock_step(0, quick, false), None);
        assert_eq!(clock_step(SEC / 2, quick, false), None);
        assert_eq!(
            clock_step(-3 * SEC, quick, false),
            Some(3 * SEC + 1_000_000)
        );
        assert_eq!(clock_step(5 * SEC, quick, true), None);
        assert_eq!(
            clock_step(-900 * SEC, quick, true),
            Some(900 * SEC + 1_000_000)
        );
    }

    /// A request held up on its way reads as the guest running ahead by as
    /// long; that is not drift.
    #[test]
    fn a_slow_request_is_not_drift() {
        assert_eq!(clock_step(10 * SEC, Duration::from_secs(11), false), None);
        assert_eq!(
            clock_step(2 * SEC, Duration::from_millis(2500), false),
            None
        );
        assert_eq!(
            clock_step(-5 * SEC, Duration::from_secs(2), false),
            Some(6 * SEC)
        );
    }

    #[test]
    fn extreme_offsets_do_not_overflow() {
        assert_eq!(clock_step(i64::MIN, Duration::ZERO, false), Some(i64::MAX));
        assert_eq!(clock_step(i64::MAX, Duration::ZERO, true), Some(-i64::MAX));
        assert_eq!(clock_step(i64::MIN, Duration::MAX, false), None);
    }

    #[test]
    fn a_generated_password_is_four_groups_with_every_class() {
        for _ in 0..50 {
            let password = generate_password().unwrap();
            let groups: Vec<&str> = password.split('-').collect();
            assert_eq!(groups.len(), 4, "{password}");
            assert!(groups.iter().all(|group| group.len() == 5), "{password}");
            assert!(
                password.chars().any(|c| c.is_ascii_uppercase()),
                "{password}"
            );
            assert!(
                password.chars().any(|c| c.is_ascii_lowercase()),
                "{password}"
            );
            assert!(password.chars().any(|c| c.is_ascii_digit()), "{password}");
            assert!(!password.contains(['0', 'O', 'l', '1', 'I']), "{password}");
        }
        assert_ne!(generate_password().unwrap(), generate_password().unwrap());
    }

    const GRACE: Duration = Duration::from_secs(10);

    #[test]
    fn an_upgrade_is_given_up_on_once_its_failure_is_certain() {
        let judge = |running, since, gone| {
            upgrade_failure(
                running,
                "old",
                "new",
                Duration::from_secs(since),
                GRACE,
                gone,
            )
        };
        assert_eq!(judge(Some("new"), 0, false), None);
        assert_eq!(judge(Some("new"), 60, false), None);
        assert_eq!(judge(Some("old"), 1, false), None);
        assert_eq!(judge(None, 1, false), None);
        assert_eq!(judge(None, 60, false), None);
        assert!(
            judge(Some("old"), 10, false)
                .unwrap()
                .contains("did not re-execute")
        );
        assert!(
            judge(Some("other"), 0, false)
                .unwrap()
                .contains("came back as other")
        );
        assert!(judge(None, 0, true).unwrap().contains("VM exited"));
        assert_eq!(judge(Some(""), 60, false), None);
    }

    #[test]
    fn only_a_linux_agent_is_expected_to_be_replaced_at_once() {
        assert_eq!(restart_grace(burrow_vmm::GuestOs::MacOs), UPGRADE_TIMEOUT);
        assert_eq!(restart_grace(burrow_vmm::GuestOs::Windows), UPGRADE_TIMEOUT);
        assert!(restart_grace(burrow_vmm::GuestOs::Linux) < UPGRADE_TIMEOUT);
    }

    #[tokio::test]
    async fn a_vmm_is_gone_once_nothing_listens_on_its_socket() {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let dir = std::env::temp_dir().join(format!("bvg-{}", &id[..12]));
        std::fs::create_dir_all(&dir).unwrap();
        let guest = GuestAddr::in_workdir(&dir);
        assert!(is_vmm_gone(&guest).await);
        let listener = std::os::unix::net::UnixListener::bind(guest.socket_path()).unwrap();
        assert!(!is_vmm_gone(&guest).await);
        drop(listener);
        assert_eq!(is_vmm_gone(&guest).await, cfg!(target_os = "linux"));
        std::fs::remove_file(guest.socket_path()).unwrap();
        assert!(is_vmm_gone(&guest).await);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
