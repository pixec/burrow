//! A sandbox's display as H.264, for browsers that decode it with WebCodecs.
//!
//! Each message of the stream is one Display call message, and one WebSocket
//! binary message at a relay such as `burrow display`. The first byte is the
//! message type, and numbers are big-endian.
//!
//! From the node:
//! - `0x01` mode: width u16, height u16, flags u8 (bit 0: input is accepted).
//!   Sent first and whenever the frame changes size; 0 x 0 when the display
//!   is off.
//! - `0x02` video: flags u8 (bit 0: keyframe), frame u32, then one H.264
//!   access unit in Annex B form, constrained baseline. The coded size is
//!   the mode's, rounded up to even.
//! - `0x03` cursor: width u16, height u16, hot x u16, hot y u16, then RGBA.
//!   0 x 0 hides the cursor.
//! - `0x04` cursor position: x u16, y u16, visible u8.
//!
//! From the browser:
//! - `0x81` key: Linux input code u16, down u8.
//! - `0x82` pointer: x u16, y u16 in frame pixels, buttons u8 (bit 0 left,
//!   bit 1 middle, bit 2 right).
//! - `0x83` wheel: horizontal i16, vertical i16, in detents, positive right
//!   and up.
//! - `0x84` resize: width u16, height u16.
//! - `0x85` keyframe request.
//! - `0x86` ack: the last frame u32 shown.
//! - `0x87` bitrate: kilobits per second u32, 0 to adapt.
//!
//! Frames are encoded only when part of the display changed, at most 60 a
//! second, and only while few enough are unacknowledged, so a slow link or a
//! hidden page gets fewer frames rather than a queue. The bitrate backs off
//! when acknowledgements fall behind and recovers when they keep up, and the
//! encoder skips a frame rather than overshoot it. A short while after the
//! screen goes still, one more frame refines it, and carries any change a
//! skipped frame left out.

use std::collections::{HashSet, VecDeque};
use std::io;
#[cfg(not(target_os = "macos"))]
use std::os::fd::OwnedFd;
#[cfg(not(target_os = "macos"))]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
#[cfg(not(target_os = "macos"))]
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use burrow_display::Rect;
use burrow_display::client::Frame;
use burrow_display::gpu::{CursorImage, CursorPosition, Format};
use burrow_display::input::{
    ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_ABS, EV_KEY, EV_REL, InputEvent, REL_HWHEEL,
    REL_WHEEL, tablet_axis,
};
use burrow_h264::{Channel, Layout, Reply, Request};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc};
use tokio::time::Instant;
use tonic::Status;

use crate::display::{Event, Viewer};
use crate::rfb::Access;

const MODE: u8 = 0x01;
const VIDEO: u8 = 0x02;
const CURSOR: u8 = 0x03;
const CURSOR_AT: u8 = 0x04;
const KEY: u8 = 0x81;
const POINTER: u8 = 0x82;
const WHEEL: u8 = 0x83;
const RESIZE: u8 = 0x84;
const KEYFRAME: u8 = 0x85;
const ACK: u8 = 0x86;
const BITRATE: u8 = 0x87;

const FRAME_INTERVAL: Duration = Duration::from_micros(16_667);
/// Frames sent and not yet shown before encoding waits.
const MAX_IN_FLIGHT: usize = 3;
/// How long the screen stays still before the refining frame.
const REFINE_AFTER: Duration = Duration::from_millis(300);
const MIN_BITRATE: u32 = 250_000;
const MAX_DIRTY: usize = burrow_h264::MAX_DAMAGE;

/// The node's H.264 encoder, and how many encodes may run at once: the
/// helper process on Linux, VideoToolbox in this process on a Mac.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub struct Encoders {
    program: PathBuf,
    library: PathBuf,
    choice: burrow_h264::Choice,
    permits: Arc<Semaphore>,
}

impl Encoders {
    pub fn new(program: PathBuf, library: PathBuf, choice: burrow_h264::Choice) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self {
            program,
            library,
            choice,
            permits: Arc::new(Semaphore::new((cores / 2).max(1))),
        }
    }

    /// Starts an encoder for one stream, failing with FAILED_PRECONDITION
    /// when the node cannot encode H.264.
    #[cfg(not(target_os = "macos"))]
    pub async fn start(&self) -> Result<Helper, Status> {
        let unavailable = |why: String| {
            Status::failed_precondition(format!(
                "H.264 is unavailable on this node: {why}. RFB is unaffected"
            ))
        };
        let (ours, theirs) = UnixStream::pair().map_err(|err| Status::internal(err.to_string()))?;
        let child = tokio::process::Command::new(&self.program)
            .arg("--library")
            .arg(&self.library)
            .arg("--encoder")
            .arg(self.choice.as_str())
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .env_clear()
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| {
                unavailable(format!(
                    "the encoder {} did not start: {err}",
                    self.program.display()
                ))
            })?;
        let mut channel = Channel::new(ours);
        let (channel, first) = tokio::task::spawn_blocking(move || {
            let first = channel
                .set_read_timeout(Some(Duration::from_secs(10)))
                .and_then(|()| channel.recv_reply());
            (channel, first)
        })
        .await
        .map_err(|err| Status::internal(err.to_string()))?;
        match first {
            Ok(Reply::Ready(encoder)) => tracing::info!(encoder, "H.264 encoder ready"),
            Ok(Reply::Failed(why)) => return Err(unavailable(why)),
            Ok(other) => return Err(unavailable(format!("the encoder opened with {other:?}"))),
            Err(err) => return Err(unavailable(format!("the encoder did not answer: {err}"))),
        }
        channel
            .set_read_timeout(None)
            .map_err(|err| Status::internal(err.to_string()))?;
        let mut helper = self.spawn(channel)?;
        helper._child = Some(child);
        Ok(helper)
    }

    #[cfg(target_os = "macos")]
    pub async fn start(&self) -> Result<Helper, Status> {
        self.spawn(crate::vtenc::Encoder::default())
    }

    /// Runs `encoder` on a thread of its own, taking the stream's jobs.
    fn spawn(&self, encoder: impl Encode + Send + 'static) -> Result<Helper, Status> {
        let (jobs, received) = mpsc::channel(4);
        let (finished, done) = mpsc::channel(1);
        std::thread::Builder::new()
            .name("display-h264".into())
            .spawn(move || work(encoder, received, finished))
            .map_err(|err| Status::internal(err.to_string()))?;
        Ok(Helper {
            jobs,
            done,
            permits: Arc::clone(&self.permits),
            _child: None,
        })
    }
}

/// One stream's encoder.
pub struct Helper {
    jobs: mpsc::Sender<Job>,
    done: mpsc::Receiver<io::Result<Encoded>>,
    permits: Arc<Semaphore>,
    /// The helper process, on a node that runs one.
    _child: Option<tokio::process::Child>,
}

enum Job {
    Frame(Arc<Frame>),
    Encode(Request, OwnedSemaphorePermit),
}

pub struct Encoded {
    pub is_key: bool,
    /// Annex B; empty when rate control skipped the frame.
    pub data: Vec<u8>,
}

impl Helper {
    /// Hands the encoder a new frame, which its next encode reads.
    pub async fn frame(&self, frame: Arc<Frame>) -> io::Result<()> {
        self.jobs
            .send(Job::Frame(frame))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    /// Encodes the frame with `damage` changed since the last encode, once
    /// the node has an encode to spare.
    pub async fn encode(
        &mut self,
        is_key: bool,
        bitrate: u32,
        damage: Vec<Rect>,
    ) -> io::Result<Encoded> {
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let request = Request::Encode {
            is_key,
            bitrate,
            damage,
        };
        self.jobs
            .send(Job::Encode(request, permit))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        self.done
            .recv()
            .await
            .unwrap_or_else(|| Err(io::ErrorKind::BrokenPipe.into()))
    }
}

/// What turns a stream's frames into H.264.
trait Encode {
    fn frame(&mut self, frame: Arc<Frame>) -> io::Result<()>;
    fn encode(&mut self, request: &Request) -> io::Result<Encoded>;
}

impl Encode for Channel {
    fn frame(&mut self, frame: Arc<Frame>) -> io::Result<()> {
        let mode = frame.mode();
        let layout = Layout {
            width: mode.width,
            height: mode.height,
            stride: mode.stride,
            offset: mode.offset,
            rgb: mode.format.rgb_offsets().map(|at| at as u8),
        };
        self.send_request(&Request::Frame(layout), Some(frame.fd()))
    }

    fn encode(&mut self, request: &Request) -> io::Result<Encoded> {
        self.send_request(request, None)?;
        match self.recv_reply()? {
            Reply::Encoded { is_key, data } => Ok(Encoded { is_key, data }),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the encoder answered {other:?}"),
            )),
        }
    }
}

#[cfg(target_os = "macos")]
impl Encode for crate::vtenc::Encoder {
    fn frame(&mut self, frame: Arc<Frame>) -> io::Result<()> {
        self.set_frame(frame);
        Ok(())
    }

    fn encode(&mut self, request: &Request) -> io::Result<Encoded> {
        let Request::Encode {
            is_key, bitrate, ..
        } = request
        else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        self.encode_frame(*is_key, *bitrate)
    }
}

fn work(
    mut encoder: impl Encode,
    mut jobs: mpsc::Receiver<Job>,
    done: mpsc::Sender<io::Result<Encoded>>,
) {
    while let Some(job) = jobs.blocking_recv() {
        let result = match job {
            Job::Frame(frame) => match encoder.frame(frame) {
                Ok(()) => continue,
                Err(err) => Err(err),
            },
            Job::Encode(request, _permit) => encoder.encode(&request),
        };
        let is_end = result.is_err();
        if done.blocking_send(result).is_err() || is_end {
            return;
        }
    }
}

/// Serves `viewer` as an H.264 stream: messages from the browser arrive on
/// `inbound`, and the node's go out on `outbound`.
pub async fn serve(
    viewer: Viewer,
    access: Access,
    helper: Helper,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut session = Session::new(viewer, access, helper, outbound);
    let result = session.run(&mut inbound).await;
    session.release().await;
    result
}

struct Session {
    viewer: Viewer,
    access: Access,
    helper: Helper,
    out: mpsc::Sender<Vec<u8>>,
    frame: Option<Arc<Frame>>,
    size: (u32, u32),
    dirty: Vec<Rect>,
    wants_key: bool,
    is_encoding: bool,
    /// Whether the last frame sent had damage, so a still screen is refined.
    wants_refine: bool,
    last_encode: Instant,
    seq: u32,
    in_flight: VecDeque<(u32, Instant)>,
    rate: Rate,
    cursor_visible: bool,
    buttons: u8,
    pressed: HashSet<u16>,
    is_input_dropped: bool,
}

impl Session {
    fn new(viewer: Viewer, access: Access, helper: Helper, out: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            frame: None,
            size: (u32::MAX, u32::MAX),
            dirty: Vec::new(),
            wants_key: true,
            is_encoding: false,
            wants_refine: false,
            last_encode: Instant::now(),
            seq: 0,
            in_flight: VecDeque::new(),
            rate: Rate::new(0, 0),
            cursor_visible: viewer.cursor.is_none_or(|c| c.is_visible),
            buttons: 0,
            pressed: HashSet::new(),
            is_input_dropped: false,
            viewer,
            access,
            helper,
            out,
        }
    }

    async fn send(&self, message: Vec<u8>) -> io::Result<()> {
        self.out
            .send(message)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    async fn run(&mut self, inbound: &mut mpsc::Receiver<Vec<u8>>) -> io::Result<()> {
        let frame = self.viewer.frame.clone();
        self.set_frame(frame).await?;
        if self.viewer.cursor_image.is_some() {
            self.send_cursor().await?;
        }
        loop {
            let has_work = !self.dirty.is_empty() || self.wants_key;
            let can_encode =
                !self.is_encoding && self.frame.is_some() && self.in_flight.len() < MAX_IN_FLIGHT;
            let encode_at = self.last_encode + FRAME_INTERVAL;
            let refine_at = self.last_encode + REFINE_AFTER;
            tokio::select! {
                message = inbound.recv() => match message {
                    Some(message) => self.handle(&message).await?,
                    None => return Ok(()),
                },
                event = self.viewer.events.recv() => match event {
                    Ok(event) => self.on_event(event).await?,
                    Err(broadcast::error::RecvError::Lagged(_)) => self.dirty_all(),
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                },
                done = self.helper.done.recv(), if self.is_encoding => {
                    self.is_encoding = false;
                    let encoded = done.unwrap_or_else(|| Err(io::ErrorKind::BrokenPipe.into()))?;
                    self.sent(encoded).await?;
                }
                _ = tokio::time::sleep_until(encode_at), if can_encode && has_work => {
                    self.encode(false);
                }
                _ = tokio::time::sleep_until(refine_at), if can_encode && !has_work && self.wants_refine => {
                    self.encode(true);
                }
            }
        }
    }

    fn encode(&mut self, is_refine: bool) {
        let Ok(permit) = Arc::clone(&self.helper.permits).try_acquire_owned() else {
            self.last_encode = Instant::now();
            return;
        };
        let now = Instant::now();
        self.rate
            .adapt(now, self.in_flight.len() + 1 >= MAX_IN_FLIGHT);
        let request = Request::Encode {
            is_key: std::mem::take(&mut self.wants_key),
            bitrate: self.rate.current,
            damage: std::mem::take(&mut self.dirty),
        };
        if self
            .helper
            .jobs
            .try_send(Job::Encode(request, permit))
            .is_ok()
        {
            self.is_encoding = true;
            self.wants_refine = !is_refine;
            self.last_encode = now;
        }
    }

    async fn sent(&mut self, encoded: Encoded) -> io::Result<()> {
        if encoded.data.is_empty() {
            // Rate control skipped the frame: what changed still has to go out.
            self.wants_refine = true;
            return Ok(());
        }
        self.seq = self.seq.wrapping_add(1);
        let mut message = Vec::with_capacity(encoded.data.len() + 6);
        message.push(VIDEO);
        message.push(u8::from(encoded.is_key));
        message.extend_from_slice(&self.seq.to_be_bytes());
        message.extend_from_slice(&encoded.data);
        self.in_flight.push_back((self.seq, Instant::now()));
        self.send(message).await
    }

    fn dirty_all(&mut self) {
        self.dirty = vec![Rect::new(0, 0, self.size.0, self.size.1)];
    }

    fn add_dirty(&mut self, rect: Rect) {
        burrow_display::add_damage(&mut self.dirty, rect, MAX_DIRTY);
    }

    async fn set_frame(&mut self, frame: Option<Arc<Frame>>) -> io::Result<()> {
        let size = frame
            .as_ref()
            .map_or((0, 0), |f| (f.mode().width, f.mode().height));
        if let Some(frame) = &frame {
            self.helper.frame(Arc::clone(frame)).await?;
        }
        self.frame = frame;
        if size != self.size {
            self.size = size;
            self.rate = Rate::new(size.0, size.1).keep(&self.rate);
            let mut message = vec![MODE];
            message.extend_from_slice(&(size.0 as u16).to_be_bytes());
            message.extend_from_slice(&(size.1 as u16).to_be_bytes());
            message.push(u8::from(self.access == Access::Control));
            self.send(message).await?;
        }
        self.wants_key = true;
        self.dirty_all();
        Ok(())
    }

    async fn on_event(&mut self, event: Event) -> io::Result<()> {
        match event {
            Event::Frame(frame) => self.set_frame(frame).await?,
            Event::Damage(rects) => {
                for rect in rects.iter() {
                    self.add_dirty(*rect);
                }
            }
            Event::CursorImage(image) => {
                self.viewer.cursor_image = Some(image);
                self.send_cursor().await?;
            }
            Event::Cursor(position) => {
                self.viewer.cursor = Some(position);
                if position.is_visible != self.cursor_visible {
                    self.cursor_visible = position.is_visible;
                    self.send_cursor().await?;
                }
                if self.access == Access::View {
                    self.send(cursor_at(position)).await?;
                }
            }
        }
        Ok(())
    }

    async fn send_cursor(&self) -> io::Result<()> {
        let image = self
            .viewer
            .cursor_image
            .as_deref()
            .filter(|_| self.cursor_visible);
        self.send(cursor(image)).await?;
        if let Some(position) = self.viewer.cursor.filter(|_| self.access == Access::View) {
            self.send(cursor_at(position)).await?;
        }
        Ok(())
    }

    async fn handle(&mut self, message: &[u8]) -> io::Result<()> {
        let Some((&kind, body)) = message.split_first() else {
            return Ok(());
        };
        let u16_at = |at: usize| {
            body.get(at..at + 2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]))
        };
        let u32_at = |at: usize| {
            body.get(at..at + 4)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        };
        match kind {
            KEY => {
                if let (Some(code), Some(&down)) = (u16_at(0), body.get(2)) {
                    self.key(code, down != 0).await;
                }
            }
            POINTER => {
                if let (Some(x), Some(y), Some(&buttons)) = (u16_at(0), u16_at(2), body.get(4)) {
                    self.pointer(x, y, buttons).await;
                }
            }
            WHEEL => {
                if let (Some(dx), Some(dy)) = (u16_at(0), u16_at(2)) {
                    self.wheel(dx as i16, dy as i16).await;
                }
            }
            RESIZE => {
                if let (Some(width), Some(height)) = (u16_at(0), u16_at(2)) {
                    let (width, height) = (u32::from(width), u32::from(height));
                    if self.may_input()
                        && burrow_display::is_valid_mode(width, height)
                        && (width, height) != self.size
                    {
                        self.viewer.resize(width, height).await;
                    }
                }
            }
            KEYFRAME => self.wants_key = true,
            ACK => {
                if let Some(seq) = u32_at(0) {
                    let now = Instant::now();
                    while let Some(&(sent, at)) = self.in_flight.front() {
                        if seq.wrapping_sub(sent) > u32::MAX / 2 {
                            break;
                        }
                        self.in_flight.pop_front();
                        self.rate.acked(now - at);
                    }
                }
            }
            BITRATE => {
                if let Some(kbps) = u32_at(0) {
                    self.rate.fixed =
                        (kbps > 0).then(|| kbps.saturating_mul(1000).max(MIN_BITRATE));
                    if let Some(fixed) = self.rate.fixed {
                        self.rate.current = fixed;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn may_input(&mut self) -> bool {
        if self.access == Access::Control {
            return true;
        }
        if !self.is_input_dropped {
            self.is_input_dropped = true;
            tracing::info!("dropping input from a view-only display session");
        }
        false
    }

    async fn key(&mut self, code: u16, is_down: bool) {
        if !self.may_input() || code == 0 || code >= BTN_LEFT {
            return;
        }
        if !is_down && !self.pressed.remove(&code) {
            return;
        }
        if is_down {
            self.pressed.insert(code);
        }
        self.viewer
            .input(vec![InputEvent::new(EV_KEY, code, i32::from(is_down))])
            .await;
    }

    async fn pointer(&mut self, x: u16, y: u16, buttons: u8) {
        if !self.may_input() || self.size.0 == 0 {
            return;
        }
        let mut events = vec![
            InputEvent::new(EV_ABS, ABS_X, tablet_axis(x.into(), self.size.0)),
            InputEvent::new(EV_ABS, ABS_Y, tablet_axis(y.into(), self.size.1)),
        ];
        let changed = (buttons ^ self.buttons) & 0b111;
        for (bit, code) in [(0, BTN_LEFT), (1, BTN_MIDDLE), (2, BTN_RIGHT)] {
            if changed & (1 << bit) != 0 {
                events.push(InputEvent::new(EV_KEY, code, i32::from(buttons >> bit & 1)));
            }
        }
        self.buttons = buttons & 0b111;
        self.viewer.input(events).await;
    }

    async fn wheel(&mut self, dx: i16, dy: i16) {
        if !self.may_input() {
            return;
        }
        let mut events = Vec::new();
        if dy != 0 {
            events.push(InputEvent::new(
                EV_REL,
                REL_WHEEL,
                i32::from(dy.clamp(-10, 10)),
            ));
        }
        if dx != 0 {
            events.push(InputEvent::new(
                EV_REL,
                REL_HWHEEL,
                i32::from(dx.clamp(-10, 10)),
            ));
        }
        if !events.is_empty() {
            self.viewer.input(events).await;
        }
    }

    /// Lets go of whatever this session held down, so a closed page leaves
    /// no key or button stuck in the guest.
    async fn release(&mut self) {
        let mut events: Vec<InputEvent> = self
            .pressed
            .drain()
            .map(|code| InputEvent::new(EV_KEY, code, 0))
            .collect();
        for (bit, code) in [(0, BTN_LEFT), (1, BTN_MIDDLE), (2, BTN_RIGHT)] {
            if self.buttons & (1 << bit) != 0 {
                events.push(InputEvent::new(EV_KEY, code, 0));
            }
        }
        if !events.is_empty() {
            self.viewer.input(events).await;
        }
    }
}

fn cursor_at(position: CursorPosition) -> Vec<u8> {
    let mut message = vec![CURSOR_AT];
    message.extend_from_slice(&(position.x.min(0xffff) as u16).to_be_bytes());
    message.extend_from_slice(&(position.y.min(0xffff) as u16).to_be_bytes());
    message.push(u8::from(position.is_visible));
    message
}

/// The cursor message for `image`, or for a hidden cursor.
fn cursor(image: Option<&CursorImage>) -> Vec<u8> {
    let mut message = vec![CURSOR];
    let Some(image) = image else {
        message.extend_from_slice(&[0; 8]);
        return message;
    };
    let side = 64u16;
    for value in [
        side,
        side,
        image.hot_x.min(63) as u16,
        image.hot_y.min(63) as u16,
    ] {
        message.extend_from_slice(&value.to_be_bytes());
    }
    let [r, g, b] = image.format.rgb_offsets();
    let alpha = 6 - r - g - b;
    let has_alpha = matches!(
        image.format,
        Format::B8G8R8A8 | Format::A8R8G8B8 | Format::R8G8B8A8 | Format::A8B8G8R8
    );
    let pixels = image.pixels.as_chunks::<4>().0;
    for i in 0..usize::from(side) * usize::from(side) {
        let px = pixels.get(i).copied().unwrap_or([0; 4]);
        let a = if has_alpha { px[alpha] } else { 255 };
        message.extend_from_slice(&[px[r], px[g], px[b], a]);
    }
    message
}

/// The stream's bitrate: fixed when the viewer asks for one, otherwise
/// lowered when acknowledgements lag and raised again while they keep up.
struct Rate {
    current: u32,
    max: u32,
    fixed: Option<u32>,
    min_rtt: Duration,
    last_rtt: Duration,
    changed: Instant,
}

impl Rate {
    fn new(width: u32, height: u32) -> Self {
        let max = (width * height)
            .saturating_mul(12)
            .clamp(2_000_000, 40_000_000);
        Self {
            current: max / 2,
            max,
            fixed: None,
            min_rtt: Duration::MAX,
            last_rtt: Duration::ZERO,
            changed: Instant::now(),
        }
    }

    /// Carries a viewer's chosen bitrate across a size change.
    fn keep(mut self, old: &Rate) -> Self {
        self.fixed = old.fixed;
        if let Some(fixed) = self.fixed {
            self.current = fixed;
        }
        self
    }

    fn acked(&mut self, rtt: Duration) {
        self.min_rtt = self.min_rtt.min(rtt);
        self.last_rtt = rtt;
    }

    fn adapt(&mut self, now: Instant, is_full: bool) {
        if self.fixed.is_some() {
            return;
        }
        let since = now - self.changed;
        let is_lagging = is_full
            || (self.min_rtt != Duration::MAX
                && self.last_rtt > self.min_rtt * 2 + Duration::from_millis(50));
        if is_lagging && since >= Duration::from_millis(500) {
            self.current = (self.current / 4 * 3).max(MIN_BITRATE);
            self.changed = now;
        } else if !is_lagging && since >= Duration::from_secs(1) && self.current < self.max {
            self.current = (self.current / 4 * 5).min(self.max);
            self.changed = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_goes_out_as_rgba() {
        assert_eq!(cursor(None), [CURSOR, 0, 0, 0, 0, 0, 0, 0, 0]);
        let image = CursorImage {
            hot_x: 3,
            hot_y: 70,
            pixels: [10u8, 20, 30, 40].repeat(64 * 64),
            format: Format::B8G8R8A8,
        };
        let message = cursor(Some(&image));
        assert_eq!(&message[..9], &[CURSOR, 0, 64, 0, 64, 0, 3, 0, 63]);
        assert_eq!(&message[9..13], &[30, 20, 10, 40]);
        assert_eq!(message.len(), 9 + 64 * 64 * 4);
    }

    #[test]
    fn the_bitrate_backs_off_and_recovers() {
        let mut rate = Rate::new(1920, 1080);
        let start = rate.current;
        let later = rate.changed + Duration::from_secs(1);
        rate.adapt(later, true);
        assert!(rate.current < start);
        let low = rate.current;
        rate.adapt(later + Duration::from_secs(2), false);
        assert!(rate.current > low);
        rate.fixed = Some(2_000_000);
        rate.current = 2_000_000;
        rate.adapt(later + Duration::from_secs(10), true);
        assert_eq!(rate.current, 2_000_000);
    }
}
