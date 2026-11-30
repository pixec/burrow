//! Display recordings: a sandbox's display encoded as H.264 by the node's
//! encoder helper and written as fragmented MP4 into a file in the sandbox,
//! through the guest agent like any other file write. The file lives with the
//! sandbox, so it is fetched, forked and snapshotted as any of its files are,
//! and the node keeps nothing once the recording ends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use burrow_display::Rect;
use burrow_display::client::Frame;
use burrow_proto::api::v1 as api;
use tokio::sync::{broadcast, oneshot};
use tokio::time::Instant;
use tonic::Status;

use crate::display::{Event, Viewer};
use crate::h264::{Encoders, Helper};
use crate::nodeapi::NodeApi;

const O_WRONLY: u32 = 0o1;
const O_CREAT: u32 = 0o100;
const O_TRUNC: u32 = 0o1000;
/// The most one guest write carries.
const MAX_WRITE: usize = 4 << 20;
/// A keyframe at least this often, so a player can seek.
const KEYFRAME_EVERY: Duration = Duration::from_secs(10);
pub const DEFAULT_FPS: u32 = 30;
pub const MAX_FPS: u32 = 60;

pub struct Summary {
    pub path: String,
    pub bytes: u64,
    pub duration_ms: u64,
    pub frames: u32,
}

struct Running {
    sandbox_id: String,
    stop: oneshot::Sender<()>,
    done: tokio::task::JoinHandle<Result<Summary, Status>>,
}

/// The node's running recordings, by id.
#[derive(Default)]
pub struct Recordings(Mutex<HashMap<String, Running>>);

/// What a recording is made from and where it goes.
pub struct Start {
    pub sandbox_id: String,
    pub path: String,
    pub user: String,
    pub max_fps: u32,
    pub bitrate: u32,
}

impl Recordings {
    /// Opens the file and the display and starts recording, until
    /// [`Recordings::stop`] or `ended` fires. Returns the recording's id and
    /// path.
    pub async fn start(
        &self,
        api: &Arc<NodeApi>,
        encoders: &Encoders,
        start: Start,
        ended: tokio_util::sync::CancellationToken,
        held: impl Send + 'static,
    ) -> Result<(String, String), Status> {
        let id = format!("rec_{}", uuid::Uuid::new_v4().simple());
        let path = match start.path.is_empty() {
            true => format!("/tmp/burrow-recording-{id}.mp4"),
            false => start.path,
        };
        let socket = api.sandboxes.display_socket(&start.sandbox_id).await?;
        let helper = encoders.start().await?;
        let viewer = crate::display::watch(&socket)
            .await
            .map_err(|err| Status::unavailable(format!("{}'s display: {err}", start.sandbox_id)))?;
        let file = GuestFile::create(api, &start.sandbox_id, &path, start.user).await?;
        let (stop, stopped) = oneshot::channel();
        let recording = Recording {
            viewer,
            helper,
            file,
            interval: Duration::from_secs(1) / start.max_fps,
            bitrate: start.bitrate,
        };
        let done = tokio::spawn(async move {
            let summary = recording.run(stopped, ended).await;
            drop(held);
            summary
        });
        self.0.lock().unwrap().insert(
            id.clone(),
            Running {
                sandbox_id: start.sandbox_id,
                stop,
                done,
            },
        );
        Ok((id, path))
    }

    /// Ends a recording and waits for its file to be complete.
    pub async fn stop(&self, sandbox_id: &str, id: &str) -> Result<Summary, Status> {
        let running = {
            let mut running = self.0.lock().unwrap();
            match running.get(id) {
                Some(found) if found.sandbox_id == sandbox_id => running.remove(id),
                _ => None,
            }
        };
        let running = running
            .ok_or_else(|| Status::not_found(format!("{sandbox_id} has no recording {id}")))?;
        let _ = running.stop.send(());
        running
            .done
            .await
            .map_err(|err| Status::internal(err.to_string()))?
    }
}

/// A file being written in the sandbox, through its agent.
struct GuestFile {
    api: Arc<NodeApi>,
    sandbox_id: String,
    user: String,
    path: String,
    handle: u64,
    written: u64,
}

impl GuestFile {
    async fn create(
        api: &Arc<NodeApi>,
        sandbox_id: &str,
        path: &str,
        user: String,
    ) -> Result<Self, Status> {
        let mut file = Self {
            api: Arc::clone(api),
            sandbox_id: sandbox_id.to_string(),
            user,
            path: path.to_string(),
            handle: 0,
            written: 0,
        };
        let opened = file
            .call(api::fs_request::Op::Open(api::FsOpen {
                path: path.to_string(),
                flags: O_WRONLY | O_CREAT | O_TRUNC,
                mode: 0o644,
            }))
            .await?;
        let Some(api::fs_response::Result::Handle(handle)) = opened else {
            return Err(Status::internal("opening the recording gave no handle"));
        };
        file.handle = handle;
        Ok(file)
    }

    async fn call(
        &self,
        op: api::fs_request::Op,
    ) -> Result<Option<api::fs_response::Result>, Status> {
        let response = self
            .api
            .fs_as(
                api::FsRequest {
                    sandbox_id: self.sandbox_id.clone(),
                    user: String::new(),
                    op: Some(op),
                },
                self.user.clone(),
            )
            .await?;
        match response.result {
            Some(api::fs_response::Result::Error(err)) => Err(Status::failed_precondition(
                format!("{} {}: {}", err.syscall, self.path, err.code),
            )),
            other => Ok(other),
        }
    }

    async fn append(&mut self, bytes: &[u8]) -> Result<(), Status> {
        for chunk in bytes.chunks(MAX_WRITE) {
            self.call(api::fs_request::Op::Write(api::FsWrite {
                handle: self.handle,
                position: self.written as i64,
                data: chunk.to_vec(),
            }))
            .await?;
            self.written += chunk.len() as u64;
        }
        Ok(())
    }

    async fn close(&self) -> Result<(), Status> {
        self.call(api::fs_request::Op::Close(api::FsHandle {
            handle: self.handle,
        }))
        .await
        .map(drop)
    }
}

struct Recording {
    viewer: Viewer,
    helper: Helper,
    file: GuestFile,
    interval: Duration,
    bitrate: u32,
}

impl Recording {
    async fn run(
        mut self,
        mut stopped: oneshot::Receiver<()>,
        ended: tokio_util::sync::CancellationToken,
    ) -> Result<Summary, Status> {
        let started = Instant::now();
        let mut frame: Option<Arc<Frame>> = None;
        let mut writer: Option<crate::mp4::Writer> = None;
        let mut dirty: Vec<Rect> = Vec::new();
        let mut wants_key = true;
        let mut is_retry = false;
        let mut last_key = started;
        let mut last_encode = started;
        let mut frames = 0u32;
        let mut bitrate = self.bitrate;
        let mut result = Ok(());
        if let Some(first) = self.viewer.frame.take() {
            self.set_frame(&first, &mut writer, &mut bitrate).await?;
            dirty = vec![whole(&first)];
            frame = Some(first);
        }
        loop {
            let has_work = frame.is_some() && (!dirty.is_empty() || wants_key || is_retry);
            tokio::select! {
                _ = &mut stopped => break,
                _ = ended.cancelled() => break,
                event = self.viewer.events.recv() => match event {
                    Ok(Event::Frame(Some(new))) => {
                        self.set_frame(&new, &mut writer, &mut bitrate).await?;
                        dirty = vec![whole(&new)];
                        wants_key = true;
                        frame = Some(new);
                    }
                    Ok(Event::Frame(None)) => frame = None,
                    Ok(Event::Damage(rects)) => {
                        for rect in rects.iter() {
                            burrow_display::add_damage(&mut dirty, *rect, burrow_h264::MAX_DAMAGE);
                        }
                    }
                    Ok(Event::Cursor(_) | Event::CursorImage(_)) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if let Some(frame) = &frame {
                            dirty = vec![whole(frame)];
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = tokio::time::sleep_until(last_encode + self.interval), if has_work => {
                    let now = Instant::now();
                    let want_key = std::mem::take(&mut wants_key) || now - last_key >= KEYFRAME_EVERY;
                    last_encode = now;
                    let damage = std::mem::take(&mut dirty);
                    let encoded = match self.helper.encode(want_key, bitrate, damage).await {
                        Ok(encoded) => encoded,
                        Err(err) => {
                            result = Err(Status::internal(format!("the encoder failed: {err}")));
                            break;
                        }
                    };
                    // Rate control skipped it: the picture goes again next time.
                    is_retry = encoded.data.is_empty();
                    if is_retry {
                        wants_key |= want_key;
                        continue;
                    }
                    if encoded.is_key {
                        last_key = now;
                    }
                    let at = (now - started).as_millis() as u64;
                    if let Some(writer) = writer.as_mut() {
                        let bytes = writer.push(at, encoded.is_key, &encoded.data);
                        frames += 1;
                        if let Err(err) = self.file.append(&bytes).await {
                            result = Err(err);
                            break;
                        }
                    }
                }
            }
        }
        let duration_ms = started.elapsed().as_millis() as u64;
        if let Some(writer) = writer.as_mut() {
            let last = writer.finish(duration_ms);
            if result.is_ok() {
                result = self.file.append(&last).await;
            }
        }
        let closed = self.file.close().await;
        result.and(closed)?;
        Ok(Summary {
            path: self.file.path.clone(),
            bytes: self.file.written,
            duration_ms,
            frames,
        })
    }

    /// Hands the encoder a new frame. The file's header takes the first
    /// frame's size; a later size goes into the stream alone.
    async fn set_frame(
        &mut self,
        frame: &Arc<Frame>,
        writer: &mut Option<crate::mp4::Writer>,
        bitrate: &mut u32,
    ) -> Result<(), Status> {
        let mode = frame.mode();
        if writer.is_none() {
            *writer = Some(crate::mp4::Writer::new(
                mode.width.next_multiple_of(2),
                mode.height.next_multiple_of(2),
            ));
        }
        if *bitrate == 0 {
            *bitrate = (mode.width * mode.height * 3).clamp(1_000_000, 20_000_000);
        }
        self.helper
            .frame(Arc::clone(frame))
            .await
            .map_err(|err| Status::internal(format!("the encoder failed: {err}")))
    }
}

fn whole(frame: &Frame) -> Rect {
    Rect::new(0, 0, frame.mode().width, frame.mode().height)
}
