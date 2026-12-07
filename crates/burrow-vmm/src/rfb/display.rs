//! A macOS guest's display, read through Virtualization.framework's own VNC
//! server ([`super::vnc`]).
//!
//! Frames are served on the display socket ([`crate::DISPLAY_UDS`]) as a
//! Linux guest's display device serves them, so the node reads every display
//! one way. The server runs for the machine's life, but is asked for frames,
//! and the frames compared and passed on, only while a client is connected
//! to the socket, and a little longer in case another follows. Input
//! arriving on the socket becomes RFB pointer and key events, and a new
//! resolution reconfigures the machine's display, which the guest follows.
//! None of it draws on the host's screen, so it works with the screen locked
//! and needs no Screen Recording permission.

use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use burrow_display::Rect;
use burrow_display::gpu::{Format, Mode};
use burrow_display::input::{
    ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_ABS, EV_KEY, EV_REL, InputEvent, REL_HWHEEL,
    REL_WHEEL, TABLET_MAX,
};
use burrow_display::wire::{self, Decoder, DeviceMessage, HostMessage};
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::msg_send;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2_foundation::{NSError, NSSize};
use objc2_virtualization::VZVirtualMachine;

use super::vnc::{self, Piece};
use super::{OnQueue, keys};
use crate::DisplaySpec;
use crate::error::Result;

/// How long a client may leave the device's messages unread before it is
/// dropped, as with the Linux display device.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// How long capture goes on once the last client has gone.
const LINGER: Duration = Duration::from_secs(3);
/// Rows compared and reported together, and the most rectangles one damage
/// notice carries.
const BAND: u32 = 16;
const MAX_DAMAGE: usize = 32;
/// The least time between two batches of key events. The guest drops keys
/// that arrive faster than a keyboard sends them.
const KEY_GAP: Duration = Duration::from_millis(8);
/// How long a new capture waits for the guest's frame, asking for it again
/// this often, before it takes the server's frame as it is.
const WARM_UP: Duration = Duration::from_secs(15);
const WARM_UP_POLL: Duration = Duration::from_millis(200);
/// RFB's wheel buttons: up, down, left and right.
const WHEEL_UP: u8 = 1 << 3;
const WHEEL_DOWN: u8 = 1 << 4;
const WHEEL_LEFT: u8 = 1 << 5;
const WHEEL_RIGHT: u8 = 1 << 6;

/// The display of one running machine.
pub(super) struct Display {
    shared: Arc<Shared>,
    socket: PathBuf,
    accept: tokio::task::JoinHandle<()>,
}

impl Display {
    /// Serves the display of `vm`, a machine on `queue`, on `socket`, at
    /// `display`'s size until a client asks for another.
    pub fn open(
        vm: OnQueue<Retained<VZVirtualMachine>>,
        queue: DispatchRetained<DispatchQueue>,
        display: DisplaySpec,
        socket: &Path,
        vm_id: &str,
    ) -> Result<Self> {
        let server = vnc::Server::start(&vm, &queue)?;
        let (mut keeper, _, _) = vnc::connect(&server)?;
        let shared = Arc::new(Shared {
            vm_id: vm_id.to_string(),
            keeper: keeper.connection()?,
            server,
            vm,
            queue,
            is_scroll_inverted: AtomicBool::new(true),
            generation: AtomicU64::new(0),
            state: Mutex::new(State {
                size: (display.width, display.height),
                frame: None,
                client: None,
                next_client: 0,
                capture: None,
                pointer: Pointer::default(),
                last_key: Instant::now(),
            }),
        });
        std::thread::Builder::new()
            .name("vz-display-keeper".into())
            .spawn(move || while keeper.next(|_| {}).is_ok() {})?;
        let _ = std::fs::remove_file(socket);
        let listener = tokio::net::UnixListener::bind(socket)?;
        let accept = {
            let shared = Arc::clone(&shared);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let connected = stream
                        .into_std()
                        .and_then(|stream| stream.set_nonblocking(false).map(|()| stream))
                        .and_then(|stream| shared.connect(stream));
                    if let Err(err) = connected {
                        tracing::debug!(vm_id = shared.vm_id, %err, "display client refused");
                    }
                }
            })
        };
        Ok(Self {
            shared,
            socket: socket.to_path_buf(),
            accept,
        })
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub fn set_scroll_inverted(&self, is_inverted: bool) {
        self.shared
            .is_scroll_inverted
            .store(is_inverted, Ordering::Release);
    }
}

impl Drop for Display {
    fn drop(&mut self) {
        self.accept.abort();
        let _ = self.shared.keeper.shutdown(std::net::Shutdown::Both);
        let mut state = self.shared.state.lock().unwrap();
        if let Some(client) = state.client.take() {
            let _ = client.stream.shutdown(std::net::Shutdown::Both);
        }
        state.capture = None;
        drop(state);
        let _ = std::fs::remove_file(&self.socket);
    }
}

struct Shared {
    vm_id: String,
    /// A connection held for the machine's life, which asks for nothing:
    /// the server keeps the guest's frame only while a client is connected,
    /// and a server the guest's frame has not reached shows a stand-in.
    keeper: std::net::TcpStream,
    server: vnc::Server,
    vm: OnQueue<Retained<VZVirtualMachine>>,
    queue: DispatchRetained<DispatchQueue>,
    /// Whether the guest turns the wheel around, as macOS's natural
    /// scrolling does, which is on unless the guest's user turned it off.
    is_scroll_inverted: AtomicBool,
    /// Counts clients, so that a late stop leaves a newer capture alone.
    generation: AtomicU64,
    state: Mutex<State>,
}

struct State {
    /// The resolution the guest was last offered.
    size: (u32, u32),
    frame: Option<Shm>,
    client: Option<Client>,
    next_client: u64,
    capture: Option<Capture>,
    pointer: Pointer,
    last_key: Instant,
}

struct Client {
    stream: UnixStream,
    id: u64,
    is_subscribed: bool,
}

/// A connection to the server that asks for frames, while the display is
/// watched.
struct Capture {
    writer: vnc::Writer,
    /// The server's framebuffer size.
    size: (u32, u32),
    since: Instant,
    /// Whether clients are told of the frame yet. A frame of a size other
    /// than the guest was offered may be the server's stand-in, and is
    /// waited past for a while.
    is_ready: bool,
    connection: std::net::TcpStream,
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = self.connection.shutdown(std::net::Shutdown::Both);
    }
}

#[derive(Default, Clone, Copy)]
struct Pointer {
    /// In tablet units.
    x: i32,
    y: i32,
    buttons: u8,
}

impl Shared {
    /// Takes a new client in place of the last, which the device serves one
    /// of at a time, and captures for it.
    fn connect(self: &Arc<Self>, stream: UnixStream) -> std::io::Result<()> {
        stream.set_write_timeout(Some(SEND_TIMEOUT))?;
        let reader = stream.try_clone()?;
        let id = {
            let mut state = self.state.lock().unwrap();
            let (width, height) = state.size;
            let hello = DeviceMessage::Hello {
                version: wire::VERSION,
                width,
                height,
            };
            burrow_display::fdpass::send(&stream, &wire::encode(&hello), None)?;
            state.next_client += 1;
            let id = state.next_client;
            if let Some(old) = state.client.replace(Client {
                stream,
                id,
                is_subscribed: false,
            }) {
                let _ = old.stream.shutdown(std::net::Shutdown::Both);
            }
            self.generation.fetch_add(1, Ordering::AcqRel);
            if state.capture.is_none() {
                self.start_capture(&mut state)?;
            }
            id
        };
        let shared = Arc::clone(self);
        std::thread::Builder::new()
            .name("vz-display-client".into())
            .spawn(move || {
                if let Err(err) = shared.serve(reader, id) {
                    tracing::debug!(vm_id = shared.vm_id, %err, "display client left");
                }
                let mut state = shared.state.lock().unwrap();
                if state.client.as_ref().is_some_and(|client| client.id == id) {
                    state.client = None;
                    drop(state);
                    shared.stop_capture_later();
                }
            })?;
        Ok(())
    }

    fn serve(self: &Arc<Self>, mut stream: UnixStream, id: u64) -> std::io::Result<()> {
        use std::io::Read as _;

        let mut decoder = Decoder::default();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut buf)?;
            if n == 0 {
                return Ok(());
            }
            decoder.feed(&buf[..n]);
            while let Some(message) = decoder
                .decode::<HostMessage>()
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?
            {
                match message {
                    HostMessage::Subscribe => self.subscribe(id, true),
                    HostMessage::Unsubscribe => self.subscribe(id, false),
                    HostMessage::Resize { width, height } => {
                        if burrow_display::is_valid_mode(width, height) {
                            self.state.lock().unwrap().size = (width, height);
                            self.reconfigure((width, height));
                        }
                    }
                    HostMessage::Input(events) => self.input(&events),
                }
            }
        }
    }

    /// Starts or stops sending client `id` frames, starting from the whole
    /// of the current one once there is one.
    fn subscribe(&self, id: u64, is_subscribed: bool) {
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        let is_ready = state
            .capture
            .as_ref()
            .is_some_and(|capture| capture.is_ready);
        let Some(client) = state.client.as_mut().filter(|client| client.id == id) else {
            return;
        };
        client.is_subscribed = is_subscribed;
        if let (true, true, Some(frame)) = (is_subscribed, is_ready, &state.frame)
            && frame.send_mode(&client.stream).is_err()
        {
            state.client = None;
        }
    }

    /// Asks the machine's display for a new resolution, which the guest
    /// adopts.
    fn reconfigure(&self, (width, height): (u32, u32)) {
        let vm = OnQueue(self.vm.get().clone());
        let vm_id = self.vm_id.clone();
        self.queue.exec_async(move || unsafe {
            let devices: Retained<AnyObject> = msg_send![&**vm.get(), graphicsDevices];
            let Some(device): Option<Retained<AnyObject>> = msg_send![&devices, firstObject]
            else {
                return;
            };
            let displays: Retained<AnyObject> = msg_send![&device, displays];
            let Some(display): Option<Retained<AnyObject>> = msg_send![&displays, firstObject]
            else {
                return;
            };
            let size = NSSize::new(f64::from(width), f64::from(height));
            let done: std::result::Result<(), Retained<NSError>> =
                msg_send![&display, reconfigureWithSizeInPixels: size, error: _];
            if let Err(err) = done {
                tracing::warn!(vm_id, err = %err.localizedDescription(), width, height, "the guest's display was not resized");
            }
        });
    }

    /// Connects for frames, asks for the whole of one, and reads them on a
    /// thread of its own until the capture is dropped.
    fn start_capture(self: &Arc<Self>, state: &mut State) -> std::io::Result<()> {
        let (reader, mut writer, size) = vnc::connect(&self.server)?;
        writer.request(false, size)?;
        state.capture = Some(Capture {
            writer,
            size,
            since: Instant::now(),
            is_ready: false,
            connection: reader.connection()?,
        });
        tracing::debug!(vm_id = self.vm_id, "display capture started");
        let shared = Arc::clone(self);
        std::thread::Builder::new()
            .name("vz-display-capture".into())
            .spawn(move || {
                if let Err(err) = shared.capture(reader) {
                    tracing::debug!(vm_id = shared.vm_id, %err, "display capture ended");
                }
            })?;
        Ok(())
    }

    /// Keeps the frame current from the server and tells the client what
    /// changed, asking for more after each update.
    fn capture(self: &Arc<Self>, mut reader: vnc::Reader) -> std::io::Result<()> {
        loop {
            let is_warming = {
                let state = self.state.lock().unwrap();
                state
                    .capture
                    .as_ref()
                    .is_some_and(|capture| !capture.is_ready)
            };
            reader.set_timeout(is_warming.then_some(WARM_UP_POLL));
            let mut damage = Vec::new();
            let mut is_new = false;
            let read = reader.next(|piece| {
                let mut state = self.state.lock().unwrap();
                let state = &mut *state;
                let Some(capture) = state.capture.as_mut() else {
                    return;
                };
                if let Piece::Size(width, height) = piece {
                    capture.size = (width, height);
                }
                let (width, height) = capture.size;
                if state
                    .frame
                    .as_ref()
                    .is_none_or(|frame| (frame.mode.width, frame.mode.height) != (width, height))
                {
                    is_new = true;
                    match Shm::new(width, height) {
                        Ok(frame) => state.frame = Some(frame),
                        Err(err) => {
                            tracing::warn!(%err, "cannot hold the display's frame");
                            state.frame = None;
                        }
                    }
                }
                if let (Piece::Pixels(rect, pixels), Some(frame)) = (piece, state.frame.as_mut()) {
                    for changed in frame.update(rect, pixels) {
                        burrow_display::add_damage(&mut damage, changed, MAX_DAMAGE);
                    }
                }
            });
            let is_update = match read {
                Ok(is_update) => is_update,
                Err(err) if is_warming && is_timeout(&err) => false,
                Err(err) => return Err(err),
            };
            let mut state = self.state.lock().unwrap();
            let state = &mut *state;
            let wanted = state.size;
            let Some(capture) = state.capture.as_mut() else {
                return Ok(());
            };
            if !capture.is_ready {
                if capture.size != wanted && capture.since.elapsed() < WARM_UP {
                    capture.writer.request(false, capture.size)?;
                    continue;
                }
                tracing::debug!(
                    vm_id = self.vm_id,
                    waited_ms = capture.since.elapsed().as_millis() as u64,
                    width = capture.size.0,
                    height = capture.size.1,
                    "the display's capture has the guest's frame"
                );
                capture.is_ready = true;
                is_new = true;
                if capture.size != wanted {
                    self.reconfigure(wanted);
                }
            }
            if !is_update && !is_new {
                continue;
            }
            capture.writer.request(true, capture.size)?;
            let (Some(frame), Some(client)) = (
                state.frame.as_ref(),
                state.client.as_ref().filter(|client| client.is_subscribed),
            ) else {
                continue;
            };
            let sent = match is_new {
                true => frame.send_mode(&client.stream),
                false if damage.is_empty() => Ok(()),
                false => send(&client.stream, &DeviceMessage::Damage(damage)),
            };
            if sent.is_err() {
                state.client = None;
            }
        }
    }

    /// Stops capturing a while after the last client went, unless another
    /// came meanwhile.
    fn stop_capture_later(self: &Arc<Self>) {
        let generation = self.generation.load(Ordering::Acquire);
        let shared = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("vz-display-linger".into())
            .spawn(move || {
                std::thread::sleep(LINGER);
                if shared.generation.load(Ordering::Acquire) != generation {
                    return;
                }
                let mut state = shared.state.lock().unwrap();
                if state.client.is_none() && state.capture.take().is_some() {
                    tracing::debug!(vm_id = shared.vm_id, "display capture stopped");
                }
            });
    }

    /// Sends `events` to the guest as RFB input, turning the wheel around
    /// for a guest that turns it around itself, so that it scrolls as a
    /// Linux guest would.
    fn input(&self, events: &[InputEvent]) {
        let is_inverted = self.is_scroll_inverted.load(Ordering::Acquire);
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        let Some(capture) = state.capture.as_mut() else {
            return;
        };
        if events.iter().any(|event| event.kind == EV_KEY) {
            std::thread::sleep(KEY_GAP.saturating_sub(state.last_key.elapsed()));
            state.last_key = Instant::now();
        }
        if let Err(err) = send_input(capture, &mut state.pointer, events, is_inverted) {
            tracing::debug!(vm_id = self.vm_id, %err, "display input was not sent");
        }
    }
}

fn send_input(
    capture: &mut Capture,
    pointer: &mut Pointer,
    events: &[InputEvent],
    is_inverted: bool,
) -> std::io::Result<()> {
    let (width, height) = capture.size;
    let writer = &mut capture.writer;
    let along = |at: i32, size: u32| {
        (i64::from(at.clamp(0, TABLET_MAX)) * i64::from(size.saturating_sub(1))
            / i64::from(TABLET_MAX)) as u16
    };
    let mut moved = false;
    for event in events {
        let held = *pointer;
        let (x, y) = (along(held.x, width), along(held.y, height));
        match (event.kind, event.code) {
            (EV_ABS, ABS_X) => {
                pointer.x = event.value;
                moved = true;
            }
            (EV_ABS, ABS_Y) => {
                pointer.y = event.value;
                moved = true;
            }
            (EV_KEY, BTN_LEFT | BTN_MIDDLE | BTN_RIGHT) => {
                let bit = match event.code {
                    BTN_LEFT => 1,
                    BTN_MIDDLE => 2,
                    _ => 4,
                };
                match event.value != 0 {
                    true => pointer.buttons |= bit,
                    false => pointer.buttons &= !bit,
                }
                writer.pointer(pointer.buttons, x, y)?;
                moved = false;
            }
            (EV_KEY, code) => {
                if let Some(keysym) = keys::keysym(code) {
                    writer.key(event.value != 0, keysym)?;
                }
            }
            (EV_REL, REL_WHEEL | REL_HWHEEL) => {
                let value = match is_inverted {
                    true => -event.value,
                    false => event.value,
                };
                let button = match (event.code, value > 0) {
                    (REL_WHEEL, true) => WHEEL_UP,
                    (REL_WHEEL, false) => WHEEL_DOWN,
                    (_, true) => WHEEL_RIGHT,
                    (_, false) => WHEEL_LEFT,
                };
                for _ in 0..value.unsigned_abs() {
                    writer.pointer(held.buttons | button, x, y)?;
                    writer.pointer(held.buttons, x, y)?;
                }
            }
            _ => {}
        }
    }
    if moved {
        let held = *pointer;
        writer.pointer(held.buttons, along(held.x, width), along(held.y, height))?;
    }
    Ok(())
}

fn is_timeout(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

fn send(stream: &UnixStream, message: &DeviceMessage) -> std::io::Result<()> {
    burrow_display::fdpass::send(stream, &wire::encode(message), None)
}

/// The frame a client maps: shared memory it reads after each damage
/// notice, replaced whenever the size changes.
struct Shm {
    fd: OwnedFd,
    ptr: *mut u8,
    len: usize,
    mode: Mode,
}

// SAFETY: the mapping belongs to this value alone, and is written under the
// state's lock.
unsafe impl Send for Shm {}

impl Shm {
    fn new(width: u32, height: u32) -> std::io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let len = width as usize * height as usize * 4;
        // macOS shared memory names are at most 31 bytes.
        let name = std::ffi::CString::new(format!(
            "/burrow.{}.{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
        .expect("no NUL");
        // SAFETY: plain calls on a name we own; the object is unlinked at
        // once, so only descriptors keep it.
        let fd = unsafe {
            let raw = libc::shm_open(
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600,
            );
            if raw < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::shm_unlink(name.as_ptr());
            OwnedFd::from_raw_fd(raw)
        };
        // SAFETY: sizing and mapping a descriptor we own; checked below.
        let ptr = unsafe {
            if libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            ptr: ptr.cast(),
            len,
            mode: Mode {
                width,
                height,
                stride: width * 4,
                offset: 0,
                format: Format::B8G8R8X8,
            },
        })
    }

    fn pixels(&mut self) -> &mut [u8] {
        // SAFETY: the mapping is `len` bytes and lives as long as self.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    /// Copies in the rows of `rect`, whose pixels are `src`, that differ
    /// from the frame, and returns where they differ.
    fn update(&mut self, rect: Rect, src: &[u8]) -> Vec<Rect> {
        let Mode { width, height, .. } = self.mode;
        let mut damage = Vec::new();
        if rect.x >= width || rect.y >= height {
            return damage;
        }
        let (left, right) = (rect.x, (rect.x + rect.width).min(width));
        let bottom_edge = (rect.y + rect.height).min(height);
        let (stride, row) = (width as usize * 4, rect.width as usize * 4);
        let span_bytes = (right - left) as usize * 4;
        let dst = self.pixels();
        let mut top = rect.y;
        while top < bottom_edge {
            let bottom = (top + BAND).min(bottom_edge);
            let mut span: Option<(usize, usize)> = None;
            for y in top..bottom {
                let from = &src[(y - rect.y) as usize * row..][..span_bytes];
                let to = &mut dst[y as usize * stride + left as usize * 4..][..span_bytes];
                if from == to {
                    continue;
                }
                let first = from.iter().zip(&*to).position(|(a, b)| a != b).unwrap_or(0);
                let last = span_bytes
                    - from
                        .iter()
                        .rev()
                        .zip(to.iter().rev())
                        .position(|(a, b)| a != b)
                        .unwrap_or(0);
                span = Some(match span {
                    Some((l, r)) => (l.min(first), r.max(last)),
                    None => (first, last),
                });
                to.copy_from_slice(from);
            }
            if let Some((l, r)) = span {
                let (l, r) = (l as u32 / 4, (r as u32).div_ceil(4));
                burrow_display::add_damage(
                    &mut damage,
                    Rect::new(left + l, top, r - l, bottom - top),
                    MAX_DAMAGE,
                );
            }
            top = bottom;
        }
        damage
    }

    /// The mode with its memory, then the whole frame as damage.
    fn send_mode(&self, stream: &UnixStream) -> std::io::Result<()> {
        let mode = DeviceMessage::Mode(self.mode);
        burrow_display::fdpass::send(stream, &wire::encode(&mode), Some(self.fd.as_fd()))?;
        let whole = Rect::new(0, 0, self.mode.width, self.mode.height);
        send(stream, &DeviceMessage::Damage(vec![whole]))
    }
}

impl Drop for Shm {
    fn drop(&mut self) {
        // SAFETY: unmapping exactly what `new` mapped.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the rows and columns of a rectangle that differ from the frame
    /// are damage, and a rectangle sent again unchanged is none.
    #[test]
    fn a_rectangle_damages_only_what_changed() {
        let mut frame = Shm::new(64, 64).unwrap();
        let mut pixels = vec![0u8; 32 * 32 * 4];
        assert!(frame.update(Rect::new(8, 8, 32, 32), &pixels).is_empty());
        pixels[(5 * 32 + 3) * 4] = 7;
        assert_eq!(
            frame.update(Rect::new(8, 8, 32, 32), &pixels),
            [Rect::new(11, 8, 1, 16)]
        );
        assert!(frame.update(Rect::new(8, 8, 32, 32), &pixels).is_empty());
    }
}
