//! The Access service: exec, files and the display for sandboxes on this
//! node, called by clients directly with a token from the orchestrator's
//! IssueAccess.
//!
//! The traffic skips the orchestrator, but nothing else does. Each call is
//! checked against the token here, and then runs through the same handler
//! the orchestrator's relay reaches, so the sandbox's exec and file policies
//! hold either way. The node token never enters into it: an Access token
//! reaches these calls and nothing else the node serves.
//!
//! Revocation works like a lock: RevokeAccess stamps the sandbox, to the
//! millisecond, every token issued at or before the stamp is refused from then
//! on, the sessions such tokens opened here are ended on the spot, and the
//! commands they started or typed into are killed. A token issued after the
//! stamp, within the same second included, is untouched. A node that has
//! stopped hearing from the orchestrator cannot know whether a revoke is
//! waiting for it, so it refuses every token until it hears again.

#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use burrow_common::access::{
    Claims, OP_DISPLAY_CONTROL, OP_DISPLAY_VIEW, OP_EXEC, OP_FILES_READ, OP_FILES_WRITE, Verifier,
};
use burrow_proto::api::v1 as api;
use burrow_proto::api::v1::access_server::{Access, AccessServer};
use burrow_proto::node::v1::node_service_server::NodeService;
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};

use crate::nodeapi::{BoxStream, NodeApi};

/// How long the node goes on accepting tokens without hearing from the
/// orchestrator. Six heartbeats: long enough to ride out one slow beat, short
/// enough that a revoke the node never received stops mattering soon.
const STALE_AFTER: Duration = Duration::from_secs(30);

/// The orchestrator's keys, and when it last confirmed them.
#[derive(Default)]
pub struct Keys {
    verifier: Verifier,
    heard: Option<Instant>,
}

pub type SharedKeys = Arc<RwLock<Keys>>;

/// Puts the orchestrator's announced keys in force, and notes that it was
/// heard from. Called on every registration and every heartbeat.
pub fn apply_keys(keys: &RwLock<Keys>, announced: &[burrow_proto::node::v1::AccessKey]) {
    let fresh = Verifier::new(
        announced
            .iter()
            .map(|key| (key.kid.clone(), key.public_key.clone())),
    );
    let mut held = keys.write().unwrap();
    if !held.verifier.same_keys(&fresh) {
        tracing::info!(keys = announced.len(), "access keys updated");
        held.verifier = fresh;
    }
    held.heard = Some(Instant::now());
}

/// Direct sessions open on this node, by sandbox, so a revoke can end them,
/// and the commands tokens drove, so it can kill those too.
#[derive(Default)]
pub struct Sessions {
    open: Mutex<HashMap<String, Vec<Arc<Session>>>>,
    /// Commands a token started, or typed into over Attach, with when the
    /// earliest such token was issued. Kept past the session: a command
    /// outlives the stream that started it.
    commands: Mutex<HashMap<String, HashMap<String, i64>>>,
}

pub struct Session {
    ended: CancellationToken,
    /// When the token that opened it was issued, in unix milliseconds.
    issued_ms: i64,
}

/// Holds a session open for as long as the call it belongs to runs.
struct Held {
    sessions: Arc<Sessions>,
    sandbox: String,
    session: Arc<Session>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut open = self.sessions.open.lock().unwrap();
        if let Some(list) = open.get_mut(&self.sandbox) {
            list.retain(|held| !Arc::ptr_eq(held, &self.session));
            if list.is_empty() {
                open.remove(&self.sandbox);
            }
        }
    }
}

impl Sessions {
    fn open(self: &Arc<Self>, sandbox: &str, issued_ms: i64) -> Held {
        let session = Arc::new(Session {
            ended: CancellationToken::new(),
            issued_ms,
        });
        self.open
            .lock()
            .unwrap()
            .entry(sandbox.to_string())
            .or_default()
            .push(Arc::clone(&session));
        Held {
            sessions: Arc::clone(self),
            sandbox: sandbox.to_string(),
            session,
        }
    }

    /// Ends every session on `sandbox` whose token was issued at or before
    /// `revoked_ms`, returning how many there were.
    pub fn end_revoked(&self, sandbox: &str, revoked_ms: i64) -> usize {
        let mut open = self.open.lock().unwrap();
        let Some(list) = open.get_mut(sandbox) else {
            return 0;
        };
        let (ended, kept): (Vec<_>, Vec<_>) = list
            .drain(..)
            .partition(|session| session.issued_ms <= revoked_ms);
        if kept.is_empty() {
            open.remove(sandbox);
        } else {
            *list = kept;
        }
        for session in &ended {
            session.ended.cancel();
        }
        ended.len()
    }

    /// Notes that `session`'s token drove `command`. Returns whether the
    /// command is to be killed now: a revoke that ended the session before
    /// this could be noted did not know of it.
    fn own(&self, sandbox: &str, command: &str, session: &Session) -> bool {
        let mut commands = self.commands.lock().unwrap();
        let issued = commands
            .entry(sandbox.to_string())
            .or_default()
            .entry(command.to_string())
            .or_insert(session.issued_ms);
        *issued = (*issued).min(session.issued_ms);
        session.ended.is_cancelled()
    }

    /// Takes the commands on `sandbox` that a token issued at or before
    /// `revoked_ms` drove.
    pub fn take_revoked(&self, sandbox: &str, revoked_ms: i64) -> Vec<String> {
        let mut commands = self.commands.lock().unwrap();
        let Some(held) = commands.get_mut(sandbox) else {
            return Vec::new();
        };
        let mut revoked: Vec<String> = held
            .iter()
            .filter(|(_, issued)| **issued <= revoked_ms)
            .map(|(id, _)| id.clone())
            .collect();
        revoked.sort();
        held.retain(|_, issued| *issued > revoked_ms);
        if held.is_empty() {
            commands.remove(sandbox);
        }
        revoked
    }

    /// Forgets a sandbox that has left this node.
    pub fn forget(&self, sandbox: &str) {
        self.commands.lock().unwrap().remove(sandbox);
    }
}

/// Kills a command a revoked token drove, and everything in its process group.
pub async fn kill(api: &NodeApi, sandbox_id: &str, command_id: &str) {
    let req = Request::new(api::SignalCommandRequest {
        sandbox_id: sandbox_id.to_string(),
        command_id: command_id.to_string(),
        signal: 0,
    });
    match NodeService::signal_command(api, req).await {
        Ok(_) => {}
        // Already over, or pruned.
        Err(err)
            if matches!(
                err.code(),
                tonic::Code::FailedPrecondition | tonic::Code::NotFound
            ) => {}
        Err(err) => {
            tracing::warn!(command = command_id, %err, "could not kill a command started under a revoked token");
        }
    }
}

pub(crate) fn revoked() -> Status {
    Status::unauthenticated("this access token was revoked")
}

pub struct AccessApi {
    pub api: Arc<NodeApi>,
    pub keys: SharedKeys,
    pub sessions: Arc<Sessions>,
    pub encoders: Arc<crate::h264::Encoders>,
    pub recordings: Arc<crate::record::Recordings>,
}

impl AccessApi {
    fn claims<T>(&self, req: &Request<T>) -> Result<Claims, Status> {
        let token = req
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or_else(|| Status::unauthenticated("expected a Bearer access token"))?;
        let keys = self.keys.read().unwrap();
        if keys.verifier.is_empty() {
            return Err(Status::unavailable(
                "this node has not been given the orchestrator's access keys yet",
            ));
        }
        if keys.heard.is_none_or(|at| at.elapsed() > STALE_AFTER) {
            return Err(Status::unavailable(format!(
                "this node has not heard from the orchestrator in {}s, so it cannot tell \
                 which access tokens are revoked",
                STALE_AFTER.as_secs()
            )));
        }
        keys.verifier
            .verify(token, &self.api.node_id())
            .map_err(|err| Status::unauthenticated(err.to_string()))
    }

    /// Checks a call against its token and opens a session for it.
    ///
    /// The session is registered before the revocation stamp is read. A revoke
    /// writes the stamp before ending sessions, so a call racing one either
    /// sees the stamp or is already registered to be ended.
    async fn admit(&self, claims: &Claims, sandbox_id: &str, op: &str) -> Result<Held, Status> {
        permit(claims, sandbox_id, op)?;
        let held = self.sessions.open(sandbox_id, claims.issued_ms());
        let record = self.api.sandboxes.get(sandbox_id).await?.record();
        if claims.issued_ms() <= record.access_revoked_at_ms {
            return Err(revoked());
        }
        tracing::info!(
            sandbox = sandbox_id,
            op,
            jti = claims.jti,
            user = claims.user,
            "direct access"
        );
        Ok(held)
    }
}

/// The display op a token holds: control, which includes viewing, or else
/// view, which `admit` refuses if the token lacks it too.
fn display_op(claims: &Claims) -> &'static str {
    match claims.allows(OP_DISPLAY_CONTROL) {
        true => OP_DISPLAY_CONTROL,
        false => OP_DISPLAY_VIEW,
    }
}

/// The longest a WaitForSettle call waits.
const MAX_SETTLE: Duration = Duration::from_secs(600);

fn region(region: Option<api::DisplayRegion>) -> Option<burrow_display::Rect> {
    region.map(|r| burrow_display::Rect::new(r.x, r.y, r.width, r.height))
}

fn screenshot(
    settled: &crate::display::Settled,
    region: Option<burrow_display::Rect>,
) -> Result<api::ScreenshotResponse, Status> {
    let (png, width, height) = settled
        .screenshot(region)
        .map_err(Status::invalid_argument)?;
    Ok(api::ScreenshotResponse { png, width, height })
}

/// The size of the screen `viewer` shows, once it shows one, and the
/// display's preferred mode while the guest has switched its screen off.
async fn screen_size(
    viewer: &mut crate::display::Viewer,
    sandbox_id: &str,
) -> Result<(u32, u32), Status> {
    use tokio::sync::broadcast::error::RecvError;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut frame = viewer.frame.clone();
    let mut is_off = viewer.is_off;
    loop {
        if let Some(frame) = &frame {
            return Ok((frame.mode().width, frame.mode().height));
        }
        if is_off {
            return Ok(viewer.preferred);
        }
        match tokio::time::timeout_at(deadline, viewer.events.recv()).await {
            Err(_) => {
                return Err(Status::unavailable(format!(
                    "{sandbox_id}'s display did not answer"
                )));
            }
            Ok(Ok(crate::display::Event::Frame(new))) => {
                is_off = new.is_none();
                frame = new;
            }
            Ok(Ok(_) | Err(RecvError::Lagged(_))) => {}
            Ok(Err(RecvError::Closed)) => {
                return Err(Status::unavailable(format!(
                    "{sandbox_id}'s display went away"
                )));
            }
        }
    }
}

impl AccessApi {
    async fn viewer(&self, sandbox_id: &str) -> Result<crate::display::Viewer, Status> {
        let socket = self.api.sandboxes.display_socket(sandbox_id).await?;
        self.api.sandboxes.sync_scroll(sandbox_id).await;
        crate::display::watch(&socket)
            .await
            .map_err(|err| Status::unavailable(format!("{sandbox_id}'s display: {err}")))
    }

    async fn own(&self, sandbox_id: &str, command_id: &str, held: &Held) {
        if self.sessions.own(sandbox_id, command_id, &held.session) {
            kill(&self.api, sandbox_id, command_id).await;
        }
    }
}

/// What notes an attacher's command as typed into by its token.
struct Typer {
    sessions: Arc<Sessions>,
    api: Arc<NodeApi>,
    session: Arc<Session>,
    sandbox_id: String,
    command_id: String,
}

impl Typer {
    fn own(&self) {
        if self
            .sessions
            .own(&self.sandbox_id, &self.command_id, &self.session)
        {
            let (api, sandbox_id, command_id) = (
                Arc::clone(&self.api),
                self.sandbox_id.clone(),
                self.command_id.clone(),
            );
            tokio::spawn(async move { kill(&api, &sandbox_id, &command_id).await });
        }
    }
}

fn permit(claims: &Claims, sandbox_id: &str, op: &str) -> Result<(), Status> {
    if claims.sub != sandbox_id {
        return Err(Status::permission_denied(
            "this access token is for another sandbox",
        ));
    }
    if !claims.allows(op) {
        return Err(Status::permission_denied(format!(
            "this access token does not allow {op}"
        )));
    }
    Ok(())
}

/// Passes `stream` on until its session is ended, then fails it.
fn until_ended<T: Send + 'static>(
    stream: impl Stream<Item = Result<T, Status>> + Send + 'static,
    held: Held,
) -> impl Stream<Item = Result<T, Status>> + Send + 'static {
    async_stream::stream! {
        let ended = held.session.ended.clone();
        tokio::pin!(stream);
        loop {
            tokio::select! {
                _ = ended.cancelled() => {
                    yield Err(revoked());
                    break;
                }
                item = stream.next() => match item {
                    Some(item) => yield item,
                    None => break,
                },
            }
        }
        drop(held);
    }
}

/// The service as the node serves it, with room for a full file chunk.
pub fn service<T: Access>(access: T) -> AccessServer<T> {
    AccessServer::new(access)
        .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
        .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
}

#[tonic::async_trait]
impl Access for AccessApi {
    type ExecStream = BoxStream<api::ExecOutput>;

    #[tracing::instrument(skip_all)]
    async fn exec(
        &self,
        req: Request<tonic::Streaming<api::ExecInput>>,
    ) -> Result<Response<Self::ExecStream>, Status> {
        let claims = self.claims(&req)?;
        let mut inbound = req.into_inner();
        let mut first = inbound
            .next()
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("Exec stream closed before Start"))?;
        let Some(api::exec_input::Input::Start(start)) = first.input.as_mut() else {
            return Err(Status::invalid_argument("first Exec message must be Start"));
        };
        // A token naming a user confines every command to it. One that names
        // none is root's, and root may run a command as anyone.
        if !claims.user.is_empty() {
            if start.user.is_empty() {
                start.user = claims.user.clone();
            } else if start.user != claims.user {
                return Err(Status::permission_denied(format!(
                    "this access token runs commands as {}",
                    claims.user
                )));
            }
        }
        let sandbox_id = start.sandbox_id.clone();
        let held = self.admit(&claims, &sandbox_id, OP_EXEC).await?;
        let inbound = tokio_stream::once(Ok(first)).chain(inbound);
        let mut output = self.api.exec_stream(Box::pin(inbound)).await?;

        // A command outlives the stream that started it, so ending the
        // session alone would leave whatever the revoked token ran still
        // running. Its id comes first, and is noted before the caller hears
        // of it, so a revoke kills it however long ago its stream went.
        let first = output.next().await;
        if let Some(Ok(api::ExecOutput {
            output: Some(api::exec_output::Output::CommandId(id)),
        })) = &first
        {
            self.own(&sandbox_id, id, &held).await;
        }
        let output = tokio_stream::iter(first).chain(output);
        Ok(Response::new(Box::pin(until_ended(output, held))))
    }

    type AttachStream = BoxStream<api::ExecOutput>;

    #[tracing::instrument(skip_all)]
    async fn attach(
        &self,
        req: Request<tonic::Streaming<api::AttachInput>>,
    ) -> Result<Response<Self::AttachStream>, Status> {
        let claims = self.claims(&req)?;
        let mut inbound = req.into_inner();
        let first = inbound
            .next()
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("Attach stream closed before Start"))?;
        let Some(api::attach_input::Input::Start(start)) = first.input.as_ref() else {
            return Err(Status::invalid_argument(
                "first Attach message must be Start",
            ));
        };
        let (sandbox_id, command_id) = (start.sandbox_id.clone(), start.command_id.clone());
        let held = self.admit(&claims, &sandbox_id, OP_EXEC).await?;
        // Typing into a command is as good as starting one: a shell runs what
        // it is told, so what the token typed is the token's to answer for.
        let typer = Typer {
            sessions: Arc::clone(&self.sessions),
            api: Arc::clone(&self.api),
            session: Arc::clone(&held.session),
            sandbox_id,
            command_id,
        };
        let mut noted = false;
        let inbound = inbound.map(move |msg| {
            if !noted && msg.as_ref().is_ok_and(|msg| msg.input.is_some()) {
                noted = true;
                typer.own();
            }
            msg
        });
        let inbound = tokio_stream::once(Ok(first)).chain(inbound);
        let output = self
            .api
            .attach_stream(Box::pin(inbound), claims.user)
            .await?;
        Ok(Response::new(Box::pin(until_ended(output, held))))
    }

    #[tracing::instrument(skip_all)]
    async fn fs(&self, req: Request<api::FsRequest>) -> Result<Response<api::FsResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let op = if crate::nodeapi::fs_is_write(&req) {
            OP_FILES_WRITE
        } else {
            OP_FILES_READ
        };
        let _held = self.admit(&claims, &req.sandbox_id, op).await?;
        self.api.fs_as(req, claims.user).await.map(Response::new)
    }

    type WatchStream = BoxStream<api::WatchEvent>;

    #[tracing::instrument(skip_all)]
    async fn watch(
        &self,
        req: Request<api::WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let held = self.admit(&claims, &req.sandbox_id, OP_FILES_READ).await?;
        let stream = self.api.watch_as(req, claims.user).await?;
        Ok(Response::new(Box::pin(until_ended(stream, held))))
    }

    type DisplayStream = BoxStream<api::DisplayOutput>;

    #[tracing::instrument(skip_all)]
    async fn display(
        &self,
        req: Request<tonic::Streaming<api::DisplayInput>>,
    ) -> Result<Response<Self::DisplayStream>, Status> {
        let claims = self.claims(&req)?;
        let mut inbound = req.into_inner();
        let first = inbound
            .next()
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("Display stream closed before Start"))?;
        let Some(api::display_input::Input::Start(start)) = first.input else {
            return Err(Status::invalid_argument(
                "first Display message must be Start",
            ));
        };
        let op = display_op(&claims);
        let access = match op {
            OP_DISPLAY_CONTROL => crate::rfb::Access::Control,
            _ => crate::rfb::Access::View,
        };
        let held = self.admit(&claims, &start.sandbox_id, op).await?;
        let helper = match start.protocol() {
            api::DisplayProtocol::H264 => Some(self.encoders.start().await?),
            api::DisplayProtocol::Unspecified | api::DisplayProtocol::Rfb => None,
        };
        let viewer = self.viewer(&start.sandbox_id).await?;
        let (sandboxes, id) = (self.api.sandboxes.clone(), start.sandbox_id.clone());
        let viewer = viewer.on_resize(Box::new(move |width, height| {
            let (sandboxes, id) = (sandboxes.clone(), id.clone());
            Box::pin(async move {
                let display = crate::oci::Display { width, height };
                if let Err(err) = sandboxes.keep_display(&id, display).await {
                    tracing::warn!(
                        sandbox = id,
                        err = err.message(),
                        "keeping a display's resolution"
                    );
                }
            })
        }));
        if let Some(helper) = helper {
            return Ok(Response::new(Box::pin(until_ended(
                relay_h264(inbound, viewer, access, helper),
                held,
            ))));
        }
        let name = self
            .api
            .sandboxes
            .get(&start.sandbox_id)
            .await?
            .record()
            .name;
        let name = match name.is_empty() {
            true => start.sandbox_id.clone(),
            false => name,
        };
        Ok(Response::new(Box::pin(until_ended(
            relay_rfb(inbound, viewer, access, name),
            held,
        ))))
    }

    #[tracing::instrument(skip_all)]
    async fn screenshot(
        &self,
        req: Request<api::ScreenshotRequest>,
    ) -> Result<Response<api::ScreenshotResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let _held = self
            .admit(&claims, &req.sandbox_id, display_op(&claims))
            .await?;
        let viewer = self.viewer(&req.sandbox_id).await?;
        let settled = crate::display::settle(viewer, Duration::ZERO, Duration::from_secs(10))
            .await
            .map_err(|err| Status::unavailable(format!("{}'s display: {err}", req.sandbox_id)))?;
        if !settled.is_quiet {
            return Err(Status::unavailable(format!(
                "{}'s display did not answer",
                req.sandbox_id
            )));
        }
        screenshot(&settled, region(req.region)).map(Response::new)
    }

    #[tracing::instrument(skip_all)]
    async fn wait_for_settle(
        &self,
        req: Request<api::WaitForSettleRequest>,
    ) -> Result<Response<api::WaitForSettleResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let held = self
            .admit(&claims, &req.sandbox_id, display_op(&claims))
            .await?;
        let quiet = match req.quiet_ms {
            0 => Duration::from_millis(500),
            ms => Duration::from_millis(ms.into()),
        };
        let timeout = match req.timeout_ms {
            0 => Duration::from_secs(30),
            ms => Duration::from_millis(ms.into()),
        };
        if timeout > MAX_SETTLE {
            return Err(Status::invalid_argument("timeout_ms is at most 600000"));
        }
        let region = region(req.region);
        let viewer = self.viewer(&req.sandbox_id).await?;
        let started = Instant::now();
        let settled = tokio::select! {
            settled = crate::display::settle(viewer, quiet, timeout) => settled,
            _ = held.session.ended.cancelled() => return Err(revoked()),
        }
        .map_err(|err| Status::unavailable(format!("{}'s display: {err}", req.sandbox_id)))?;
        if !settled.is_quiet {
            return Err(Status::deadline_exceeded(format!(
                "{}'s display did not settle in {} ms",
                req.sandbox_id,
                timeout.as_millis()
            )));
        }
        let screenshot = match req.screenshot {
            true => Some(screenshot(&settled, region)?),
            false => None,
        };
        Ok(Response::new(api::WaitForSettleResponse {
            waited_ms: started.elapsed().as_millis() as u32,
            screenshot,
        }))
    }

    #[tracing::instrument(skip_all)]
    async fn input(
        &self,
        req: Request<api::InputRequest>,
    ) -> Result<Response<api::InputResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let held = self
            .admit(&claims, &req.sandbox_id, OP_DISPLAY_CONTROL)
            .await?;
        let action = req
            .action
            .ok_or_else(|| Status::invalid_argument("Input needs an action"))?;
        let mut viewer = self.viewer(&req.sandbox_id).await?;
        let size = match crate::input::has_point(&action) {
            true => screen_size(&mut viewer, &req.sandbox_id).await?,
            false => (0, 0),
        };
        let steps = crate::input::plan(&action, size).map_err(Status::invalid_argument)?;
        // Spawned, so a caller that goes away leaves no key held down.
        tokio::spawn(async move {
            let ended = held.session.ended.clone();
            crate::input::run(&viewer, steps, &ended).await
        })
        .await
        .map_err(|err| Status::internal(err.to_string()))??;
        Ok(Response::new(api::InputResponse {}))
    }

    #[tracing::instrument(skip_all)]
    async fn start_recording(
        &self,
        req: Request<api::StartRecordingRequest>,
    ) -> Result<Response<api::StartRecordingResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        // The recording is a file the token's user writes in the sandbox.
        permit(&claims, &req.sandbox_id, OP_FILES_WRITE)?;
        let held = self
            .admit(&claims, &req.sandbox_id, display_op(&claims))
            .await?;
        let max_fps = match req.max_fps {
            0 => crate::record::DEFAULT_FPS,
            fps if fps <= crate::record::MAX_FPS => fps,
            _ => return Err(Status::invalid_argument("max_fps is at most 60")),
        };
        let start = crate::record::Start {
            sandbox_id: req.sandbox_id,
            path: req.path,
            user: claims.user.clone(),
            max_fps,
            bitrate: req.bitrate_kbps.saturating_mul(1000),
        };
        let ended = held.session.ended.clone();
        let (recording_id, path) = self
            .recordings
            .start(&self.api, &self.encoders, start, ended, held)
            .await?;
        Ok(Response::new(api::StartRecordingResponse {
            recording_id,
            path,
        }))
    }

    #[tracing::instrument(skip_all)]
    async fn stop_recording(
        &self,
        req: Request<api::StopRecordingRequest>,
    ) -> Result<Response<api::StopRecordingResponse>, Status> {
        let claims = self.claims(&req)?;
        let req = req.into_inner();
        let _held = self
            .admit(&claims, &req.sandbox_id, display_op(&claims))
            .await?;
        let summary = self
            .recordings
            .stop(&req.sandbox_id, &req.recording_id)
            .await?;
        Ok(Response::new(api::StopRecordingResponse {
            path: summary.path,
            bytes: summary.bytes,
            duration_ms: summary.duration_ms,
            frames: summary.frames,
        }))
    }
}

/// Serves `viewer` as H.264 over a Display call, a message each way per
/// stream message.
fn relay_h264(
    mut inbound: tonic::Streaming<api::DisplayInput>,
    viewer: crate::display::Viewer,
    access: crate::rfb::Access,
    helper: crate::h264::Helper,
) -> impl Stream<Item = Result<api::DisplayOutput, Status>> + Send + 'static {
    let (to_session, from_client) = tokio::sync::mpsc::channel(256);
    let (to_client, from_session) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(Ok(api::DisplayInput {
            input: Some(api::display_input::Input::Data(data)),
        })) = inbound.next().await
        {
            if to_session.send(data).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        if let Err(err) = crate::h264::serve(viewer, access, helper, from_client, to_client).await {
            tracing::debug!(%err, "display session ended");
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(from_session)
        .map(|data| Ok(api::DisplayOutput { data }))
}

/// Runs an RFB server for `viewer` over a Display call's byte stream.
fn relay_rfb(
    mut inbound: tonic::Streaming<api::DisplayInput>,
    viewer: crate::display::Viewer,
    access: crate::rfb::Access,
    name: String,
) -> impl Stream<Item = Result<api::DisplayOutput, Status>> + Send + 'static {
    use tokio::io::AsyncWriteExt as _;

    // What the client sends is small and goes through a pipe; each server
    // message goes out whole as one stream message.
    let (from_client, mut to_server) = tokio::io::duplex(64 * 1024);
    let (to_client, from_session) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        if let Err(err) = crate::rfb::serve(from_client, to_client, viewer, access, &name).await {
            tracing::debug!(%err, "display session ended");
        }
    });
    tokio::spawn(async move {
        while let Some(Ok(api::DisplayInput {
            input: Some(api::display_input::Input::Data(data)),
        })) = inbound.next().await
        {
            if to_server.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = to_server.shutdown().await;
    });
    tokio_stream::wrappers::ReceiverStream::new(from_session)
        .map(|data| Ok(api::DisplayOutput { data }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers Fs as a guest would, so the service's message limits are what
    /// a test meets.
    struct Echo;

    #[tonic::async_trait]
    impl Access for Echo {
        type ExecStream = BoxStream<api::ExecOutput>;
        async fn exec(
            &self,
            _: Request<tonic::Streaming<api::ExecInput>>,
        ) -> Result<Response<Self::ExecStream>, Status> {
            Err(Status::unimplemented("exec"))
        }
        type AttachStream = BoxStream<api::ExecOutput>;
        async fn attach(
            &self,
            _: Request<tonic::Streaming<api::AttachInput>>,
        ) -> Result<Response<Self::AttachStream>, Status> {
            Err(Status::unimplemented("attach"))
        }
        type WatchStream = BoxStream<api::WatchEvent>;
        async fn watch(
            &self,
            _: Request<api::WatchRequest>,
        ) -> Result<Response<Self::WatchStream>, Status> {
            Err(Status::unimplemented("watch"))
        }
        type DisplayStream = BoxStream<api::DisplayOutput>;
        async fn display(
            &self,
            _: Request<tonic::Streaming<api::DisplayInput>>,
        ) -> Result<Response<Self::DisplayStream>, Status> {
            Err(Status::unimplemented("display"))
        }
        async fn screenshot(
            &self,
            _: Request<api::ScreenshotRequest>,
        ) -> Result<Response<api::ScreenshotResponse>, Status> {
            Err(Status::unimplemented("screenshot"))
        }
        async fn wait_for_settle(
            &self,
            _: Request<api::WaitForSettleRequest>,
        ) -> Result<Response<api::WaitForSettleResponse>, Status> {
            Err(Status::unimplemented("wait_for_settle"))
        }
        async fn input(
            &self,
            _: Request<api::InputRequest>,
        ) -> Result<Response<api::InputResponse>, Status> {
            Err(Status::unimplemented("input"))
        }
        async fn start_recording(
            &self,
            _: Request<api::StartRecordingRequest>,
        ) -> Result<Response<api::StartRecordingResponse>, Status> {
            Err(Status::unimplemented("start_recording"))
        }
        async fn stop_recording(
            &self,
            _: Request<api::StopRecordingRequest>,
        ) -> Result<Response<api::StopRecordingResponse>, Status> {
            Err(Status::unimplemented("stop_recording"))
        }
        async fn fs(
            &self,
            req: Request<api::FsRequest>,
        ) -> Result<Response<api::FsResponse>, Status> {
            use api::fs_request::Op;
            use api::fs_response::Result as Outcome;
            let result = match req.into_inner().op {
                Some(Op::Write(write)) => Outcome::Written(write.data.len() as u64),
                Some(Op::Read(read)) => Outcome::Data(vec![1; read.length as usize]),
                _ => return Err(Status::unimplemented("fs")),
            };
            Ok(Response::new(api::FsResponse {
                result: Some(result),
            }))
        }
    }

    /// A full chunk goes to the node and comes back from it in one call.
    #[tokio::test]
    async fn a_full_chunk_crosses_the_access_service() {
        use api::fs_request::Op;
        use api::fs_response::Result as Outcome;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(service(Echo))
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        let mut client = api::access_client::AccessClient::connect(format!("http://{addr}"))
            .await
            .unwrap()
            .max_decoding_message_size(burrow_proto::MAX_MESSAGE_BYTES)
            .max_encoding_message_size(burrow_proto::MAX_MESSAGE_BYTES);
        let chunk = burrow_proto::MAX_FILE_CHUNK;
        let call = |op| api::FsRequest {
            sandbox_id: "sbx_a".into(),
            op: Some(op),
            ..Default::default()
        };
        let written = client
            .fs(call(Op::Write(api::FsWrite {
                data: vec![0; chunk],
                ..Default::default()
            })))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(written.result, Some(Outcome::Written(chunk as u64)));
        let read = client
            .fs(call(Op::Read(api::FsRead {
                length: chunk as u32,
                ..Default::default()
            })))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(read.result, Some(Outcome::Data(data)) if data.len() == chunk));
    }

    fn claims(ops: &[&str]) -> Claims {
        Claims::new(
            "node_a",
            "sbx_a",
            ops.iter().map(|op| op.to_string()).collect(),
            String::new(),
            300,
        )
    }

    #[test]
    fn a_token_reaches_its_own_sandbox_only() {
        let held = claims(&[OP_EXEC]);
        assert!(permit(&held, "sbx_a", OP_EXEC).is_ok());
        assert_eq!(
            permit(&held, "sbx_b", OP_EXEC).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn a_token_does_only_what_it_names() {
        let held = claims(&[OP_FILES_READ]);
        assert!(permit(&held, "sbx_a", OP_FILES_READ).is_ok());
        assert!(permit(&held, "sbx_a", OP_FILES_WRITE).is_err());
        assert!(permit(&held, "sbx_a", OP_EXEC).is_err());
        assert!(permit(&held, "sbx_a", OP_DISPLAY_VIEW).is_err());
        let view = claims(&[OP_DISPLAY_VIEW]);
        assert!(permit(&view, "sbx_a", OP_DISPLAY_VIEW).is_ok());
        assert!(permit(&view, "sbx_a", OP_DISPLAY_CONTROL).is_err());
    }

    #[test]
    fn a_view_token_opens_a_view_only_display() {
        assert_eq!(display_op(&claims(&[OP_DISPLAY_VIEW])), OP_DISPLAY_VIEW);
        assert_eq!(
            display_op(&claims(&[OP_DISPLAY_VIEW, OP_DISPLAY_CONTROL])),
            OP_DISPLAY_CONTROL
        );
    }

    #[tokio::test]
    async fn ending_a_sandbox_s_sessions_fails_their_streams() {
        let sessions = Arc::new(Sessions::default());
        let held = sessions.open("sbx_a", 1_000);
        let other = sessions.open("sbx_b", 1_000);
        let pending = tokio_stream::pending::<Result<u32, Status>>();
        let mut stream = Box::pin(until_ended(pending, held));
        assert_eq!(sessions.end_revoked("sbx_a", 1_000), 1);
        let item = stream.next().await.unwrap();
        assert_eq!(item.unwrap_err().code(), tonic::Code::Unauthenticated);
        assert!(stream.next().await.is_none());
        assert!(!other.session.ended.is_cancelled());
    }

    #[tokio::test]
    async fn a_finished_session_leaves_the_registry() {
        let sessions = Arc::new(Sessions::default());
        drop(sessions.open("sbx_a", 1_000));
        assert_eq!(sessions.end_revoked("sbx_a", 1_000), 0);
    }

    /// A token reissued a moment after a revoke, in the same second, keeps
    /// its session.
    #[tokio::test]
    async fn a_session_from_a_token_issued_after_the_revoke_is_kept() {
        let sessions = Arc::new(Sessions::default());
        let before = sessions.open("sbx_a", 1_793_000_000_400);
        let after = sessions.open("sbx_a", 1_793_000_000_600);
        assert_eq!(sessions.end_revoked("sbx_a", 1_793_000_000_500), 1);
        assert!(before.session.ended.is_cancelled());
        assert!(!after.session.ended.is_cancelled());
    }

    /// A command a revoked token started or typed into is killed however long
    /// ago its stream ended; one only a later token drove, or one on another
    /// sandbox, is left alone.
    #[tokio::test]
    async fn a_revoke_takes_every_command_its_tokens_drove() {
        let sessions = Arc::new(Sessions::default());
        let old = sessions.open("sbx_a", 400);
        let new = sessions.open("sbx_a", 600);
        let elsewhere = sessions.open("sbx_b", 400);
        assert!(!sessions.own("sbx_a", "cmd_1", &old.session));
        assert!(!sessions.own("sbx_a", "cmd_2", &new.session));
        assert!(!sessions.own("sbx_a", "cmd_3", &new.session));
        assert!(!sessions.own("sbx_a", "cmd_3", &old.session));
        assert!(!sessions.own("sbx_b", "cmd_1", &elsewhere.session));
        drop((old, new, elsewhere));
        assert_eq!(sessions.take_revoked("sbx_a", 500), ["cmd_1", "cmd_3"]);
        assert!(sessions.take_revoked("sbx_a", 500).is_empty());
        assert_eq!(sessions.take_revoked("sbx_a", 700), ["cmd_2"]);
        assert_eq!(sessions.take_revoked("sbx_b", 500), ["cmd_1"]);
    }

    /// A command whose id arrives after a revoke has already ended its
    /// session is killed on the spot rather than missed.
    #[tokio::test]
    async fn a_command_noted_after_its_session_was_ended_is_killed() {
        let sessions = Arc::new(Sessions::default());
        let held = sessions.open("sbx_a", 400);
        sessions.end_revoked("sbx_a", 500);
        assert!(sessions.take_revoked("sbx_a", 500).is_empty());
        assert!(sessions.own("sbx_a", "cmd_1", &held.session));
    }
}
