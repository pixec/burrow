//! A macOS guest's display, the way UTM shows one: the framework's own
//! `VZVirtualMachineView` of the machine, in a window burrowd owns.
//!
//! Frames are read back from that window with ScreenCaptureKit and served on
//! the display socket ([`crate::DISPLAY_UDS`]) as a Linux guest's display
//! device serves them, so the node reads every display one way. Input
//! arriving there becomes the AppKit events the view takes from a person,
//! and a new resolution resizes the view, which the guest follows.
//!
//! The window sits below the desktop picture in every space: drawn, so it can
//! be captured, but never seen. A process may capture its own windows without
//! the Screen Recording permission, but only from a GUI session, where
//! [`run_app`] gives AppKit the main thread. Capture stops while that
//! session's screen is asleep or locked, as WindowServer then draws nothing.

use std::cell::RefCell;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use block2::RcBlock;
use burrow_display::Rect;
use burrow_display::gpu::{Format, Mode};
use burrow_display::input::{
    ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_ABS, EV_KEY, EV_REL, InputEvent, REL_HWHEEL,
    REL_WHEEL, TABLET_MAX,
};
use burrow_display::wire::{self, Decoder, DeviceMessage, HostMessage};
use dispatch2::{DispatchQueue, DispatchRetained, MainThreadBound};
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{
    AllocAnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSEvent,
    NSEventModifierFlags, NSEventType, NSScreen, NSWindow, NSWindowCollectionBehavior,
    NSWindowStyleMask,
};
use objc2_core_foundation::CGPoint;
use objc2_core_graphics::{CGEvent, CGScrollEventUnit, kCGDesktopWindowLevel};
use objc2_core_media::CMSampleBuffer;
use objc2_core_media::CMTime;
use objc2_core_video::{
    CVPixelBufferGetBaseAddress, CVPixelBufferGetBytesPerRow, CVPixelBufferGetHeight,
    CVPixelBufferGetWidth, CVPixelBufferLockBaseAddress, CVPixelBufferLockFlags,
    CVPixelBufferUnlockBaseAddress, kCVPixelFormatType_32BGRA,
};
use objc2_foundation::{
    NSError, NSObject, NSObjectProtocol, NSPoint, NSProcessInfo, NSRect, NSSize, NSString,
};
use objc2_screen_capture_kit::{
    SCContentFilter, SCFrameStatus, SCShareableContent, SCStream, SCStreamConfiguration,
    SCStreamFrameInfoStatus, SCStreamOutput, SCStreamOutputType, SCWindow,
};
use objc2_virtualization::{VZVirtualMachine, VZVirtualMachineView};

use super::keys::{self, KEY_CAPSLOCK, Modifier};
use super::{OnQueue, dropped, invalid};
use crate::DisplaySpec;
use crate::error::Result;

/// Set once AppKit runs on the main thread, which a display needs.
static APP: AtomicBool = AtomicBool::new(false);

/// How long a client may leave the device's messages unread before it is
/// dropped, as with the Linux display device.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// How long capture may deliver nothing, not even word that nothing
/// changed, before it is started again.
const STALL: Duration = Duration::from_secs(3);
const FRAMES_PER_SECOND: i32 = 60;
/// Rows compared and reported together, and the most rectangles one damage
/// notice carries.
const BAND: u32 = 16;
const MAX_DAMAGE: usize = 32;
/// The least time between two batches of key events. The guest drops keys
/// that arrive faster than a keyboard sends them.
const KEY_GAP: Duration = Duration::from_millis(8);

/// Runs `daemon` on a thread of its own and AppKit on the main thread, when
/// this process is in a GUI session; otherwise runs `daemon` alone, and a
/// macOS guest can have no display. Exits with `daemon`'s code.
pub fn run_app(daemon: impl FnOnce() -> i32 + Send + 'static) -> ! {
    let Some(mtm) = MainThreadMarker::new().filter(|_| has_gui_session()) else {
        std::process::exit(daemon())
    };
    // The daemon's futures were laid out for the main thread's stack.
    let spawned = std::thread::Builder::new()
        .name("burrowd".into())
        .stack_size(16 << 20)
        .spawn(move || std::process::exit(daemon()));
    if let Err(err) = spawned {
        eprintln!("cannot start the daemon's thread: {err}");
        std::process::exit(1);
    }
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    APP.store(true, Ordering::Release);
    app.run();
    std::process::exit(0)
}

/// Whether this process can reach a WindowServer session, as a LaunchAgent
/// or a Terminal in a logged-in user's session can and a LaunchDaemon
/// cannot.
fn has_gui_session() -> bool {
    objc2_core_graphics::CGSessionCopyCurrentDictionary().is_some()
}

/// A running capture, and the sink it delivers frames to. Both take calls
/// from any thread.
struct Capture {
    stream: Retained<SCStream>,
    _sink: Retained<Sink>,
}

// SAFETY: see above.
unsafe impl Send for Capture {}

/// The display of one running machine.
pub(super) struct Display {
    shared: Arc<Shared>,
    /// Goes with its last holder, on the main thread.
    _screen: Arc<MainThreadBound<Screen>>,
    socket: PathBuf,
    accept: tokio::task::JoinHandle<()>,
}

impl Display {
    /// Shows `vm` in a window of `display`'s size, captures it and serves it
    /// on `socket`.
    pub async fn open(
        vm: OnQueue<Retained<VZVirtualMachine>>,
        display: DisplaySpec,
        socket: &Path,
        vm_id: &str,
    ) -> Result<Self> {
        if !APP.load(Ordering::Acquire) {
            return Err(invalid(
                "a macOS guest's display needs burrowd running in a logged-in user's GUI session",
            ));
        }
        let size = (display.width, display.height);
        let (screen, window_id) = on_main(move |mtm| {
            let screen = Screen::new(mtm, vm.get(), size);
            let window_id = screen.window.windowNumber() as u32;
            (Arc::new(MainThreadBound::new(screen, mtm)), window_id)
        })
        .await?;
        let shared = Arc::new(Shared {
            vm_id: vm_id.to_string(),
            window_id,
            started: Instant::now(),
            last_sample: AtomicU64::new(0),
            is_stalled: AtomicBool::new(false),
            is_closed: AtomicBool::new(false),
            is_scroll_inverted: AtomicBool::new(true),
            state: Mutex::new(State {
                size,
                frame: None,
                client: None,
                next_client: 0,
            }),
            capture: Mutex::new(None),
            queue: DispatchQueue::new(&format!("burrow.vz.display.{vm_id}"), None),
        });
        let _ = std::fs::remove_file(socket);
        let listener = tokio::net::UnixListener::bind(socket)?;
        let accept = {
            let shared = Arc::clone(&shared);
            let screen = Arc::clone(&screen);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let connected = stream
                        .into_std()
                        .and_then(|stream| stream.set_nonblocking(false).map(|()| stream))
                        .and_then(|stream| shared.connect(stream, &screen));
                    if let Err(err) = connected {
                        tracing::debug!(vm_id = shared.vm_id, %err, "display client refused");
                    }
                }
            })
        };
        shared.start_capture();
        let watched = Arc::downgrade(&shared);
        std::thread::Builder::new()
            .name("vz-display-watch".into())
            .spawn(move || watch(watched))?;
        Ok(Self {
            shared,
            _screen: screen,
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
        self.shared.is_closed.store(true, Ordering::Release);
        self.accept.abort();
        self.shared.stop_capture();
        if let Some(client) = self.shared.state.lock().unwrap().client.take() {
            let _ = client.stream.shutdown(std::net::Shutdown::Both);
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Runs `f` on the main thread and waits for it.
async fn on_main<R: Send + 'static>(
    f: impl FnOnce(MainThreadMarker) -> R + Send + 'static,
) -> Result<R> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    DispatchQueue::main().exec_async(move || {
        // SAFETY: the main queue runs on the main thread.
        let _ = tx.send(f(unsafe { MainThreadMarker::new_unchecked() }));
    });
    rx.await.map_err(|_| dropped())
}

/// Starts capture again whenever it has delivered nothing for [`STALL`],
/// until the display closes.
fn watch(shared: Weak<Shared>) {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let Some(shared) = shared.upgrade() else {
            return;
        };
        if shared.is_closed.load(Ordering::Acquire) {
            return;
        }
        let quiet = shared.now_ms() - shared.last_sample.load(Ordering::Acquire);
        if quiet < STALL.as_millis() as u64 {
            continue;
        }
        if !shared.is_stalled.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                vm_id = shared.vm_id,
                "the display's capture delivers nothing; is the screen asleep or locked? \
                 restarting it until it does"
            );
        }
        shared.last_sample.store(shared.now_ms(), Ordering::Release);
        shared.stop_capture();
        shared.start_capture();
    }
}

struct Shared {
    vm_id: String,
    window_id: u32,
    started: Instant,
    /// When capture last delivered anything, in ms since `started`.
    last_sample: AtomicU64,
    is_stalled: AtomicBool,
    is_closed: AtomicBool,
    /// Whether the guest turns the wheel around, as macOS's natural
    /// scrolling does, which is on unless the guest's user turned it off.
    is_scroll_inverted: AtomicBool,
    state: Mutex<State>,
    capture: Mutex<Option<Capture>>,
    /// Where frames arrive.
    queue: DispatchRetained<DispatchQueue>,
}

struct State {
    /// The resolution the view was last given.
    size: (u32, u32),
    frame: Option<Shm>,
    client: Option<Client>,
    next_client: u64,
}

struct Client {
    stream: UnixStream,
    id: u64,
    is_subscribed: bool,
}

impl Shared {
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Takes a new client in place of the last, which the device serves one
    /// of at a time.
    fn connect(
        self: &Arc<Self>,
        stream: UnixStream,
        screen: &Arc<MainThreadBound<Screen>>,
    ) -> std::io::Result<()> {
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
            id
        };
        let shared = Arc::clone(self);
        let screen = Arc::clone(screen);
        std::thread::Builder::new()
            .name("vz-display-client".into())
            .spawn(move || {
                if let Err(err) = shared.serve(reader, id, &screen) {
                    tracing::debug!(vm_id = shared.vm_id, %err, "display client left");
                }
                let mut state = shared.state.lock().unwrap();
                if state.client.as_ref().is_some_and(|client| client.id == id) {
                    state.client = None;
                }
            })?;
        Ok(())
    }

    fn serve(
        self: &Arc<Self>,
        mut stream: UnixStream,
        id: u64,
        screen: &Arc<MainThreadBound<Screen>>,
    ) -> std::io::Result<()> {
        use std::io::Read as _;

        let mut decoder = Decoder::default();
        let mut buf = [0u8; 16 * 1024];
        let mut last_key = Instant::now();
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
                    HostMessage::Resize { width, height } => self.resize(width, height, screen),
                    HostMessage::Input(events) => {
                        if events.iter().any(|event| event.kind == EV_KEY) {
                            std::thread::sleep(KEY_GAP.saturating_sub(last_key.elapsed()));
                            last_key = Instant::now();
                        }
                        let screen = Arc::clone(screen);
                        let is_inverted = self.is_scroll_inverted.load(Ordering::Acquire);
                        DispatchQueue::main().exec_async(move || {
                            // SAFETY: the main queue runs on the main thread.
                            let mtm = unsafe { MainThreadMarker::new_unchecked() };
                            screen.get(mtm).input(&events, is_inverted);
                        });
                    }
                }
            }
        }
    }

    /// Starts or stops sending client `id` frames, starting from the whole
    /// of the current one.
    fn subscribe(&self, id: u64, is_subscribed: bool) {
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        let Some(client) = state.client.as_mut().filter(|client| client.id == id) else {
            return;
        };
        client.is_subscribed = is_subscribed;
        if let (true, Some(frame)) = (is_subscribed, &state.frame)
            && frame.send_mode(&client.stream).is_err()
        {
            state.client = None;
        }
    }

    /// Gives the view, and so the guest, a new resolution, and captures at it.
    fn resize(self: &Arc<Self>, width: u32, height: u32, screen: &Arc<MainThreadBound<Screen>>) {
        if !burrow_display::is_valid_mode(width, height) {
            return;
        }
        self.state.lock().unwrap().size = (width, height);
        let screen = Arc::clone(screen);
        let shared = Arc::clone(self);
        DispatchQueue::main().exec_async(move || {
            // SAFETY: the main queue runs on the main thread.
            let mtm = unsafe { MainThreadMarker::new_unchecked() };
            screen.get(mtm).resize((width, height));
            if let Some(capture) = shared.capture.lock().unwrap().as_ref() {
                let config = configuration((width, height));
                unsafe {
                    capture
                        .stream
                        .updateConfiguration_completionHandler(&config, None)
                };
            }
        });
    }

    /// Finds the window among this process's own and starts capturing it.
    fn start_capture(self: &Arc<Self>) {
        let shared = Arc::downgrade(self);
        let found = RcBlock::new(move |content: *mut SCShareableContent, err: *mut NSError| {
            let Some(shared) = shared.upgrade() else {
                return;
            };
            let Some(content) = (unsafe { content.as_ref() }) else {
                let err = unsafe { err.as_ref() }.map(|err| err.localizedDescription().to_string());
                tracing::warn!(
                    vm_id = shared.vm_id,
                    ?err,
                    "cannot list this process's windows"
                );
                return;
            };
            let windows = unsafe { content.windows() };
            match windows
                .iter()
                .find(|window| unsafe { window.windowID() } == shared.window_id)
            {
                Some(window) => shared.capture(&window),
                None => tracing::warn!(
                    vm_id = shared.vm_id,
                    "the display's window is not among this process's capturable windows"
                ),
            }
        });
        unsafe {
            SCShareableContent::getCurrentProcessShareableContentWithCompletionHandler(&found)
        };
    }

    fn capture(self: &Arc<Self>, window: &SCWindow) {
        if self.is_closed.load(Ordering::Acquire) {
            return;
        }
        let size = self.state.lock().unwrap().size;
        let sink = Sink::new(Arc::downgrade(self));
        let started = unsafe {
            let filter =
                SCContentFilter::initWithDesktopIndependentWindow(SCContentFilter::alloc(), window);
            let stream = SCStream::initWithFilter_configuration_delegate(
                SCStream::alloc(),
                &filter,
                &configuration(size),
                None,
            );
            stream
                .addStreamOutput_type_sampleHandlerQueue_error(
                    ProtocolObject::from_ref(&*sink),
                    SCStreamOutputType::Screen,
                    Some(&self.queue),
                )
                .map(|()| stream)
        };
        let stream = match started {
            Ok(stream) => stream,
            Err(err) => {
                tracing::warn!(vm_id = self.vm_id, err = %err.localizedDescription(), "cannot capture the display");
                return;
            }
        };
        let vm_id = self.vm_id.clone();
        let done = RcBlock::new(move |err: *mut NSError| {
            if let Some(err) = unsafe { err.as_ref() } {
                tracing::warn!(vm_id, err = %err.localizedDescription(), "the display's capture did not start");
            }
        });
        unsafe { stream.startCaptureWithCompletionHandler(Some(&done)) };
        let old = self.capture.lock().unwrap().replace(Capture {
            stream,
            _sink: sink,
        });
        if let Some(old) = old {
            unsafe { old.stream.stopCaptureWithCompletionHandler(None) };
        }
        if self.is_closed.load(Ordering::Acquire) {
            self.stop_capture();
        }
    }

    fn stop_capture(&self) {
        if let Some(capture) = self.capture.lock().unwrap().take() {
            unsafe { capture.stream.stopCaptureWithCompletionHandler(None) };
        }
    }

    /// One delivery from capture: a frame, or word that nothing changed.
    fn sample(&self, buffer: &CMSampleBuffer) {
        self.last_sample.store(self.now_ms(), Ordering::Release);
        if self.is_stalled.swap(false, Ordering::AcqRel) {
            tracing::info!(vm_id = self.vm_id, "the display's capture delivers again");
        }
        if frame_status(buffer) != Some(SCFrameStatus::Complete) {
            return;
        }
        let Some(pixels) = (unsafe { buffer.image_buffer() }) else {
            return;
        };
        let flags = CVPixelBufferLockFlags::ReadOnly;
        if unsafe { CVPixelBufferLockBaseAddress(&pixels, flags) } != 0 {
            return;
        }
        let base = CVPixelBufferGetBaseAddress(&pixels)
            .cast::<u8>()
            .cast_const();
        if !base.is_null() {
            self.take(
                base,
                CVPixelBufferGetBytesPerRow(&pixels),
                CVPixelBufferGetWidth(&pixels) as u32,
                CVPixelBufferGetHeight(&pixels) as u32,
            );
        }
        unsafe { CVPixelBufferUnlockBaseAddress(&pixels, flags) };
    }

    /// Copies a captured frame of `width` x `height` pixels, `row` bytes
    /// apart from `base`, and tells the client what changed.
    fn take(&self, base: *const u8, row: usize, width: u32, height: u32) {
        if width == 0 || height == 0 || row < width as usize * 4 {
            return;
        }
        // SAFETY: the locked pixel buffer holds `height` rows of `row` bytes.
        let pixels = unsafe { std::slice::from_raw_parts(base, row * height as usize) };
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        let is_new = state
            .frame
            .as_ref()
            .is_none_or(|frame| (frame.mode.width, frame.mode.height) != (width, height));
        if is_new {
            match Shm::new(width, height) {
                Ok(frame) => state.frame = Some(frame),
                Err(err) => {
                    tracing::warn!(vm_id = self.vm_id, %err, "cannot hold the display's frame");
                    return;
                }
            }
        }
        let frame = state.frame.as_mut().expect("set above");
        let damage = frame.update(pixels, row);
        let Some(client) = state.client.as_ref().filter(|client| client.is_subscribed) else {
            return;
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

fn send(stream: &UnixStream, message: &DeviceMessage) -> std::io::Result<()> {
    burrow_display::fdpass::send(stream, &wire::encode(message), None)
}

/// What capture is asked for: frames of the view at `size` pixels, as BGRA,
/// without the host's cursor; the guest draws its own into the frame.
fn configuration((width, height): (u32, u32)) -> Retained<SCStreamConfiguration> {
    unsafe {
        let config = SCStreamConfiguration::new();
        config.setWidth(width as usize);
        config.setHeight(height as usize);
        config.setPixelFormat(kCVPixelFormatType_32BGRA);
        config.setMinimumFrameInterval(CMTime::new(1, FRAMES_PER_SECOND));
        config.setShowsCursor(false);
        config.setQueueDepth(4);
        config
    }
}

/// The frame's `SCFrameStatus`, from its attachments.
fn frame_status(buffer: &CMSampleBuffer) -> Option<SCFrameStatus> {
    let attachments = unsafe { buffer.sample_attachments_array(false) }?;
    // SAFETY: a CFArray of CFDictionary is toll-free bridged to NSArray of
    // NSDictionary.
    unsafe {
        let array: *const AnyObject =
            (&*attachments as *const objc2_core_foundation::CFArray).cast();
        let first: Option<Retained<AnyObject>> = msg_send![&*array, firstObject];
        let status: Option<Retained<AnyObject>> =
            msg_send![&*first?, objectForKey: SCStreamFrameInfoStatus];
        let status: isize = msg_send![&*status?, integerValue];
        Some(SCFrameStatus(status))
    }
}

struct SinkIvars {
    shared: Weak<Shared>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and Sink has no Drop.
    #[unsafe(super(NSObject))]
    #[name = "BurrowVzDisplayFrames"]
    #[ivars = SinkIvars]
    struct Sink;

    unsafe impl NSObjectProtocol for Sink {}

    unsafe impl SCStreamOutput for Sink {
        #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
        unsafe fn did_output(
            &self,
            _stream: &SCStream,
            buffer: &CMSampleBuffer,
            kind: SCStreamOutputType,
        ) {
            if kind != SCStreamOutputType::Screen {
                return;
            }
            if let Some(shared) = self.ivars().shared.upgrade() {
                shared.sample(buffer);
            }
        }
    }
);

impl Sink {
    fn new(shared: Weak<Shared>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(SinkIvars { shared });
        unsafe { msg_send![super(this), init] }
    }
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

    /// Copies in the rows of `src`, `row` bytes apart, that differ from the
    /// frame, and returns where they differ.
    fn update(&mut self, src: &[u8], row: usize) -> Vec<Rect> {
        let Mode { width, height, .. } = self.mode;
        let stride = width as usize * 4;
        let dst = self.pixels();
        let mut damage = Vec::new();
        for top in (0..height).step_by(BAND as usize) {
            let bottom = (top + BAND).min(height);
            let mut span: Option<(usize, usize)> = None;
            for y in top..bottom {
                let from = &src[y as usize * row..][..stride];
                let to = &mut dst[y as usize * stride..][..stride];
                if from == to {
                    continue;
                }
                let first = from.iter().zip(&*to).position(|(a, b)| a != b).unwrap_or(0);
                let last = stride
                    - from
                        .iter()
                        .rev()
                        .zip(to.iter().rev())
                        .position(|(a, b)| a != b)
                        .unwrap_or(0);
                span = Some(match span {
                    Some((left, right)) => (left.min(first), right.max(last)),
                    None => (first, last),
                });
                to.copy_from_slice(from);
            }
            if let Some((left, right)) = span {
                let (left, right) = (left / 4, right.div_ceil(4));
                burrow_display::add_damage(
                    &mut damage,
                    Rect::new(left as u32, top, (right - left) as u32, bottom - top),
                    MAX_DAMAGE,
                );
            }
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

/// The window and view, on the main thread, and the input held down in it.
struct Screen {
    window: Retained<NSWindow>,
    view: Retained<VZVirtualMachineView>,
    input: RefCell<Held>,
}

#[derive(Default)]
struct Held {
    /// The pointer, in tablet units.
    x: i32,
    y: i32,
    /// Left, right and middle, by bit.
    buttons: u8,
    modifiers: Vec<Modifier>,
    is_caps_locked: bool,
}

impl Screen {
    fn new(mtm: MainThreadMarker, vm: &VZVirtualMachine, size: (u32, u32)) -> Self {
        let window = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                NSWindow::alloc(mtm),
                NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(640.0, 480.0)),
                NSWindowStyleMask::Borderless,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        unsafe { window.setReleasedWhenClosed(false) };
        window.setLevel(kCGDesktopWindowLevel as isize - 1);
        window.setIgnoresMouseEvents(true);
        window.setHasShadow(false);
        window.setExcludedFromWindowsMenu(true);
        window.setCollectionBehavior(
            NSWindowCollectionBehavior::CanJoinAllSpaces
                | NSWindowCollectionBehavior::Stationary
                | NSWindowCollectionBehavior::IgnoresCycle
                | NSWindowCollectionBehavior::FullScreenNone,
        );
        let view = unsafe { VZVirtualMachineView::new(mtm) };
        unsafe {
            view.setCapturesSystemKeys(true);
            view.setAutomaticallyReconfiguresDisplay(true);
            view.setVirtualMachine(Some(vm));
        }
        window.setContentView(Some(&view));
        window.makeFirstResponder(Some(&view));
        let screen = Self {
            window,
            view,
            input: RefCell::default(),
        };
        screen.resize(size);
        screen.window.orderFrontRegardless();
        // The view passes the wheel on only while it holds the pointer,
        // which a person's pointer gives it by entering.
        let entered = unsafe {
            NSEvent::enterExitEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_trackingNumber_userData(
                NSEventType::MouseEntered,
                screen.location(),
                screen.flags(),
                uptime(),
                screen.window.windowNumber(),
                None,
                0,
                0,
                std::ptr::null_mut(),
            )
        };
        if let Some(entered) = entered {
            screen.view.mouseEntered(&entered);
        }
        screen
    }

    /// Sizes the view so that it is `size` pixels on the screen it is on.
    fn resize(&self, (width, height): (u32, u32)) {
        let scale = self.window.backingScaleFactor().max(1.0);
        self.window.setContentSize(NSSize::new(
            f64::from(width) / scale,
            f64::from(height) / scale,
        ));
        self.window.setFrameOrigin(NSPoint::new(0.0, 0.0));
    }

    /// Takes `events`, turning the wheel around for a guest that turns it
    /// around itself, so that it scrolls as a Linux guest would.
    fn input(&self, events: &[InputEvent], is_scroll_inverted: bool) {
        let wheel = match is_scroll_inverted {
            true => -1,
            false => 1,
        };
        let mut moved = false;
        for event in events {
            match (event.kind, event.code) {
                (EV_ABS, ABS_X) => {
                    self.input.borrow_mut().x = event.value;
                    moved = true;
                }
                (EV_ABS, ABS_Y) => {
                    self.input.borrow_mut().y = event.value;
                    moved = true;
                }
                (EV_KEY, BTN_LEFT | BTN_RIGHT | BTN_MIDDLE) => {
                    if std::mem::take(&mut moved) {
                        self.pointer_moved();
                    }
                    self.button(event.code, event.value != 0);
                }
                (EV_KEY, code) => self.key(code, event.value != 0),
                (EV_REL, REL_WHEEL) => self.scroll(event.value * wheel, 0),
                (EV_REL, REL_HWHEEL) => self.scroll(0, event.value * wheel),
                _ => {}
            }
        }
        if moved {
            self.pointer_moved();
        }
    }

    /// The pointer's place in the window, which the view fills.
    fn location(&self) -> NSPoint {
        let held = self.input.borrow();
        let bounds = self.view.bounds();
        let along =
            |at: i32, size: f64| f64::from(at.clamp(0, TABLET_MAX)) / f64::from(TABLET_MAX) * size;
        NSPoint::new(
            along(held.x, bounds.size.width).min(bounds.size.width - 0.5),
            (bounds.size.height - along(held.y, bounds.size.height)).max(0.5),
        )
    }

    fn mouse(&self, kind: NSEventType) -> Option<Retained<NSEvent>> {
        let pressure = match kind {
            NSEventType::LeftMouseUp | NSEventType::RightMouseUp | NSEventType::OtherMouseUp => 0.0,
            _ => 1.0,
        };
        NSEvent::mouseEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_clickCount_pressure(
            kind,
            self.location(),
            self.flags(),
            uptime(),
            self.window.windowNumber(),
            None,
            0,
            1,
            pressure,
        )
    }

    fn pointer_moved(&self) {
        let buttons = self.input.borrow().buttons;
        let kind = match buttons {
            b if b & 1 != 0 => NSEventType::LeftMouseDragged,
            b if b & 2 != 0 => NSEventType::RightMouseDragged,
            b if b & 4 != 0 => NSEventType::OtherMouseDragged,
            _ => NSEventType::MouseMoved,
        };
        let Some(event) = self.mouse(kind) else {
            return;
        };
        let view = &self.view;
        match kind {
            NSEventType::LeftMouseDragged => view.mouseDragged(&event),
            NSEventType::RightMouseDragged => view.rightMouseDragged(&event),
            NSEventType::OtherMouseDragged => view.otherMouseDragged(&event),
            _ => view.mouseMoved(&event),
        }
    }

    fn button(&self, code: u16, is_down: bool) {
        let bit = match code {
            BTN_LEFT => 1,
            BTN_RIGHT => 2,
            _ => 4,
        };
        {
            let mut held = self.input.borrow_mut();
            if (held.buttons & bit != 0) == is_down {
                return;
            }
            held.buttons ^= bit;
        }
        let kind = match (bit, is_down) {
            (1, true) => NSEventType::LeftMouseDown,
            (1, false) => NSEventType::LeftMouseUp,
            (2, true) => NSEventType::RightMouseDown,
            (2, false) => NSEventType::RightMouseUp,
            (_, true) => NSEventType::OtherMouseDown,
            (_, false) => NSEventType::OtherMouseUp,
        };
        let Some(event) = self.mouse(kind) else {
            return;
        };
        let view = &self.view;
        match kind {
            NSEventType::LeftMouseDown => view.mouseDown(&event),
            NSEventType::LeftMouseUp => view.mouseUp(&event),
            NSEventType::RightMouseDown => view.rightMouseDown(&event),
            NSEventType::RightMouseUp => view.rightMouseUp(&event),
            NSEventType::OtherMouseDown => view.otherMouseDown(&event),
            _ => view.otherMouseUp(&event),
        }
    }

    /// Turns the wheel by `vertical` detents up and `horizontal` right.
    fn scroll(&self, vertical: i32, horizontal: i32) {
        let Some(scroll) = CGEvent::new_scroll_wheel_event2(
            None,
            CGScrollEventUnit::Line,
            2,
            vertical,
            -horizontal,
            0,
        ) else {
            return;
        };
        // The view scrolls only where the event says the pointer is, in
        // global coordinates: from the top of the primary screen, down.
        let at = self.window.convertPointToScreen(self.location());
        let top = NSScreen::screens(self.mtm())
            .firstObject()
            .map_or(0.0, |primary| primary.frame().size.height);
        CGEvent::set_location(Some(&scroll), CGPoint::new(at.x, top - at.y));
        if let Some(event) = NSEvent::eventWithCGEvent(&scroll) {
            self.view.scrollWheel(&event);
        }
    }

    fn mtm(&self) -> MainThreadMarker {
        MainThreadMarker::from(&*self.window)
    }

    fn flags(&self) -> NSEventModifierFlags {
        let held = self.input.borrow();
        NSEventModifierFlags(keys::flags(
            held.modifiers.iter().copied(),
            held.is_caps_locked,
        ))
    }

    fn key(&self, code: u16, is_down: bool) {
        if let Some(modifier) = keys::modifier(code) {
            {
                let mut held = self.input.borrow_mut();
                let at = held.modifiers.iter().position(|m| *m == modifier);
                match (at, is_down) {
                    (None, true) => held.modifiers.push(modifier),
                    (Some(at), false) => drop(held.modifiers.remove(at)),
                    _ => return,
                }
            }
            self.flags_changed(modifier.key);
            return;
        }
        if code == KEY_CAPSLOCK {
            if is_down {
                let mut held = self.input.borrow_mut();
                held.is_caps_locked = !held.is_caps_locked;
                drop(held);
                self.flags_changed(57);
            }
            return;
        }
        let Some(key) = keys::key(code) else {
            return;
        };
        let kind = match is_down {
            true => NSEventType::KeyDown,
            false => NSEventType::KeyUp,
        };
        let Some(event) = self.key_event(kind, key) else {
            return;
        };
        match is_down {
            true => self.view.keyDown(&event),
            false => self.view.keyUp(&event),
        }
    }

    fn flags_changed(&self, key: u16) {
        if let Some(event) = self.key_event(NSEventType::FlagsChanged, key) {
            self.view.flagsChanged(&event);
        }
    }

    fn key_event(&self, kind: NSEventType, key: u16) -> Option<Retained<NSEvent>> {
        let none = NSString::new();
        NSEvent::keyEventWithType_location_modifierFlags_timestamp_windowNumber_context_characters_charactersIgnoringModifiers_isARepeat_keyCode(
            kind,
            NSPoint::new(0.0, 0.0),
            self.flags(),
            uptime(),
            self.window.windowNumber(),
            None,
            &none,
            &none,
            false,
            key,
        )
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        unsafe { self.view.setVirtualMachine(None) };
        self.window.close();
    }
}

/// Seconds since boot, an event's timestamp.
fn uptime() -> f64 {
    NSProcessInfo::processInfo().systemUptime()
}
