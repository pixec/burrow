//! A sandbox's display, read the same way whatever VMM runs it.
//!
//! A VM given a display serves it on [`burrow_vmm::DISPLAY_UDS`] in its
//! working directory: frames as a memfd and damage notices, input and
//! resolution changes the other way ([`burrow_display::wire`]).
//! [`FrameSource`] is what the rest of the node reads a display through, and
//! [`watch`] shares one connection among every viewer of a display, since the
//! device serves one client at a time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use burrow_display::Rect;
use burrow_display::client::{Client, Frame, Received, Sender};
use burrow_display::gpu::{CursorImage, CursorPosition, Mode};
use burrow_display::input::InputEvent;
use burrow_display::wire::{DeviceMessage, HostMessage};
use tokio::sync::{broadcast, mpsc, oneshot};

/// What a display's frames and input go through.
pub trait FrameSource {
    /// How the frame is laid out, once the guest scans one out.
    fn mode(&self) -> Option<Mode>;
    /// The parts of the frame that changed since the last call, coalesced.
    /// Empty when the display was switched off or the mode changed.
    async fn next_damage(&mut self) -> std::io::Result<Vec<Rect>>;
    /// The visible frame as packed 8-bit RGB.
    fn rgb(&self) -> Option<Vec<u8>>;
    async fn input(&self, events: Vec<InputEvent>) -> std::io::Result<()>;
    async fn resize(&self, width: u32, height: u32) -> std::io::Result<()>;
}

/// A display read through its VM's socket.
pub struct SocketSource {
    sender: Sender,
    received: mpsc::UnboundedReceiver<std::io::Result<Received>>,
    frame: Option<Arc<Frame>>,
    preferred: (u32, u32),
}

impl SocketSource {
    /// Connects to the display at `socket`.
    pub async fn connect(socket: &Path) -> std::io::Result<Self> {
        let socket = socket.to_path_buf();
        let mut client = tokio::task::spawn_blocking(move || Client::connect(&socket))
            .await
            .map_err(std::io::Error::other)??;
        let sender = client.sender()?;
        let preferred = client.preferred_mode();
        let (tx, received) = mpsc::unbounded_channel();
        std::thread::Builder::new()
            .name("display-reader".into())
            .spawn(move || {
                loop {
                    let message = client.recv();
                    let is_end = message.is_err();
                    if tx.send(message).is_err() || is_end {
                        return;
                    }
                }
            })?;
        Ok(Self {
            sender,
            received,
            frame: None,
            preferred,
        })
    }

    /// Asks for the display's frames, which arrive as damage.
    pub fn subscribe(&self) -> std::io::Result<()> {
        self.sender.send(&HostMessage::Subscribe)
    }

    /// Waits for the frame, then for the guest to stop drawing for `quiet`,
    /// at most `timeout` in all.
    pub async fn settle(&mut self, quiet: Duration, timeout: Duration) -> std::io::Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        while self.frame.is_none() {
            tokio::time::timeout_at(deadline, self.next_damage())
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "the guest shows no frame")
                })??;
        }
        loop {
            let wait = quiet.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            match tokio::time::timeout(wait, self.next_damage()).await {
                Ok(damage) => damage?,
                Err(_) => return Ok(()),
            };
        }
    }

    /// The next message from the device, with the frame kept current.
    async fn recv(&mut self) -> std::io::Result<Event> {
        loop {
            let message = self
                .received
                .recv()
                .await
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))??;
            return Ok(match message {
                Received::Mode(frame) => {
                    let frame = Arc::new(frame);
                    self.frame = Some(Arc::clone(&frame));
                    Event::Frame(Some(frame))
                }
                Received::Other(DeviceMessage::Disabled) => {
                    self.frame = None;
                    Event::Frame(None)
                }
                Received::Other(DeviceMessage::Damage(rects)) => Event::Damage(rects.into()),
                Received::Other(DeviceMessage::Cursor(position)) => Event::Cursor(position),
                Received::Other(DeviceMessage::CursorImage(image)) => {
                    Event::CursorImage(Arc::new(image))
                }
                Received::Other(_) => continue,
            });
        }
    }
}

impl Drop for SocketSource {
    fn drop(&mut self) {
        let _ = self.sender.shutdown();
    }
}

impl FrameSource for SocketSource {
    fn mode(&self) -> Option<Mode> {
        self.frame.as_ref().map(|frame| frame.mode())
    }

    async fn next_damage(&mut self) -> std::io::Result<Vec<Rect>> {
        let mut damage: Vec<Rect> = Vec::new();
        loop {
            let message = match damage.is_empty() {
                true => self.received.recv().await,
                false => match self.received.try_recv() {
                    Ok(message) => Some(message),
                    Err(_) => return Ok(damage),
                },
            };
            let message =
                message.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
            match message? {
                Received::Mode(frame) => {
                    self.frame = Some(Arc::new(frame));
                    return Ok(Vec::new());
                }
                Received::Other(DeviceMessage::Disabled) => {
                    self.frame = None;
                    return Ok(Vec::new());
                }
                Received::Other(DeviceMessage::Damage(rects)) => damage.extend(rects),
                Received::Other(_) => {}
            }
        }
    }

    fn rgb(&self) -> Option<Vec<u8>> {
        self.frame.as_ref().map(|frame| frame.to_rgb())
    }

    async fn input(&self, events: Vec<InputEvent>) -> std::io::Result<()> {
        self.sender.send(&HostMessage::Input(events))
    }

    async fn resize(&self, width: u32, height: u32) -> std::io::Result<()> {
        self.sender.send(&HostMessage::Resize { width, height })
    }
}

/// What a display's viewers are told, in the order it happened.
#[derive(Clone)]
pub enum Event {
    /// The frame was replaced, or switched off.
    Frame(Option<Arc<Frame>>),
    Damage(Arc<[Rect]>),
    Cursor(CursorPosition),
    CursorImage(Arc<CursorImage>),
}

enum Command {
    /// With a sender, answered once the events are written to the device.
    Input(Vec<InputEvent>, Option<oneshot::Sender<()>>),
    Resize(u32, u32),
}

/// One viewer's share of a display.
pub struct Viewer {
    pub events: broadcast::Receiver<Event>,
    /// The frame when the viewer joined; later frames arrive as events.
    pub frame: Option<Arc<Frame>>,
    /// The guest had switched its screen off when the viewer joined.
    pub is_off: bool,
    pub cursor: Option<CursorPosition>,
    pub cursor_image: Option<Arc<CursorImage>>,
    /// The display's preferred mode when it was first watched.
    pub preferred: (u32, u32),
    commands: mpsc::Sender<Command>,
    resized: Option<Resized>,
}

type Resized = Box<dyn Fn(u32, u32) -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

impl Viewer {
    pub async fn input(&self, events: Vec<InputEvent>) {
        let _ = self.commands.send(Command::Input(events, None)).await;
    }

    /// Sends `events` and waits until they have reached the device.
    pub async fn deliver(&self, events: Vec<InputEvent>) -> std::io::Result<()> {
        let (sent, delivered) = oneshot::channel();
        let ended = || std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        self.commands
            .send(Command::Input(events, Some(sent)))
            .await
            .map_err(|_| ended())?;
        delivered.await.map_err(|_| ended())
    }

    pub async fn resize(&self, width: u32, height: u32) {
        let _ = self.commands.send(Command::Resize(width, height)).await;
        if let Some(resized) = &self.resized {
            resized(width, height).await;
        }
    }

    /// Has `resized` run after each resize this viewer asks for, once the
    /// device has been told of it.
    pub fn on_resize(mut self, resized: Resized) -> Self {
        self.resized = Some(resized);
        self
    }
}

#[derive(Default)]
struct Current {
    frame: Option<Arc<Frame>>,
    is_off: bool,
    cursor: Option<CursorPosition>,
    cursor_image: Option<Arc<CursorImage>>,
}

/// A display being watched: what a new viewer starts from, and where it
/// hears what changes. Both are updated under one lock, so a viewer joins
/// between two events and misses neither.
struct Shared {
    current: Mutex<Current>,
    events: broadcast::Sender<Event>,
    preferred: (u32, u32),
}

struct Hub {
    shared: Weak<Shared>,
    commands: mpsc::WeakSender<Command>,
}

static HUBS: LazyLock<Mutex<HashMap<PathBuf, Hub>>> = LazyLock::new(Mutex::default);
/// Held while a display is connected to for its first viewer: the device
/// takes each new connection in place of the last, so two at once would cut
/// one viewer's connection off.
static CONNECTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Events a slow viewer may fall behind by before it is sent a whole frame.
const BACKLOG: usize = 1024;

/// Joins the viewers of the display at `socket`, connecting to it and asking
/// for its frames if nobody watches it yet. The connection ends when the last
/// viewer goes, or the VM does.
pub async fn watch(socket: &Path) -> std::io::Result<Viewer> {
    let _connecting = CONNECTING.lock().await;
    if let Some(viewer) = join(socket) {
        return Ok(viewer);
    }
    let source = SocketSource::connect(socket).await?;
    source.subscribe()?;
    let (events, _) = broadcast::channel(BACKLOG);
    let shared = Arc::new(Shared {
        current: Mutex::default(),
        events,
        preferred: source.preferred,
    });
    let (commands, received) = mpsc::channel(64);
    HUBS.lock().unwrap().insert(
        socket.to_path_buf(),
        Hub {
            shared: Arc::downgrade(&shared),
            commands: commands.downgrade(),
        },
    );
    let viewer = viewer_of(&shared, commands);
    tokio::spawn(relay(socket.to_path_buf(), source, received, shared));
    Ok(viewer)
}

/// Offers the display at `socket` a new resolution, through its viewers'
/// connection when it has one.
pub async fn resize(socket: &Path, width: u32, height: u32) -> std::io::Result<()> {
    if let Some(viewer) = join(socket) {
        viewer.resize(width, height).await;
        return Ok(());
    }
    SocketSource::connect(socket)
        .await?
        .resize(width, height)
        .await
}

fn join(socket: &Path) -> Option<Viewer> {
    let hubs = HUBS.lock().unwrap();
    let hub = hubs.get(socket)?;
    let shared = hub.shared.upgrade()?;
    let commands = hub.commands.upgrade()?;
    Some(viewer_of(&shared, commands))
}

fn viewer_of(shared: &Shared, commands: mpsc::Sender<Command>) -> Viewer {
    let current = shared.current.lock().unwrap();
    Viewer {
        events: shared.events.subscribe(),
        frame: current.frame.clone(),
        is_off: current.is_off,
        cursor: current.cursor,
        cursor_image: current.cursor_image.clone(),
        preferred: shared.preferred,
        commands,
        resized: None,
    }
}

async fn relay(
    socket: PathBuf,
    mut source: SocketSource,
    mut commands: mpsc::Receiver<Command>,
    shared: Arc<Shared>,
) {
    loop {
        tokio::select! {
            command = commands.recv() => {
                let sent = match command {
                    None => break,
                    Some(Command::Input(events, delivered)) => {
                        let sent = source.input(events).await;
                        if let (Ok(()), Some(delivered)) = (&sent, delivered) {
                            let _ = delivered.send(());
                        }
                        sent
                    }
                    Some(Command::Resize(width, height)) => source.resize(width, height).await,
                };
                if let Err(err) = sent {
                    tracing::debug!(socket = %socket.display(), %err, "display connection ended");
                    break;
                }
            }
            event = source.recv() => {
                let event = match event {
                    Ok(event) => event,
                    Err(err) => {
                        tracing::debug!(socket = %socket.display(), %err, "display connection ended");
                        break;
                    }
                };
                let mut current = shared.current.lock().unwrap();
                match &event {
                    Event::Frame(frame) => {
                        current.frame = frame.clone();
                        current.is_off = frame.is_none();
                    }
                    Event::Cursor(position) => current.cursor = Some(*position),
                    Event::CursorImage(image) => current.cursor_image = Some(Arc::clone(image)),
                    Event::Damage(_) => {}
                }
                let _ = shared.events.send(event);
            }
        }
    }
    let mut hubs = HUBS.lock().unwrap();
    if hubs
        .get(&socket)
        .is_some_and(|hub| std::ptr::eq(hub.shared.as_ptr(), Arc::as_ptr(&shared)))
    {
        hubs.remove(&socket);
    }
}

/// The running burrowd's display control socket, in its data directory.
/// `burrowd display` goes through it, so it shares the display's connection
/// with every viewer rather than taking the device from them.
pub const CONTROL_SOCKET: &str = "control.sock";

#[derive(serde::Serialize, serde::Deserialize)]
enum Request {
    Screenshot {
        sandbox: String,
    },
    Resize {
        sandbox: String,
        width: u32,
        height: u32,
    },
    Keys {
        sandbox: String,
        codes: Vec<u16>,
    },
}

/// A reply, one JSON line; a PNG's bytes follow its line.
#[derive(serde::Serialize, serde::Deserialize)]
enum Reply {
    Done,
    Png { width: u32, height: u32, len: usize },
    Failed(String),
}

/// What the control socket reaches displays through: the node's sandboxes.
pub trait Displays: Clone + Send + Sync + 'static {
    fn socket(
        &self,
        id: &str,
    ) -> impl std::future::Future<Output = Result<PathBuf, tonic::Status>> + Send;
    /// Offers a display a resolution and keeps it for the next boot.
    fn resize(
        &self,
        id: &str,
        width: u32,
        height: u32,
    ) -> impl std::future::Future<Output = Result<(), tonic::Status>> + Send;
}

impl Displays for crate::sandbox::SandboxManager {
    async fn socket(&self, id: &str) -> Result<PathBuf, tonic::Status> {
        self.display_socket(id).await
    }

    async fn resize(&self, id: &str, width: u32, height: u32) -> Result<(), tonic::Status> {
        let display = burrow_proto::common::v1::Display { width, height };
        self.set_display(id, &display).await.map(drop)
    }
}

/// Serves `burrowd display` on `path`, for root alone.
pub async fn serve_control(path: PathBuf, displays: impl Displays) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    match std::fs::remove_file(&path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let listener = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    loop {
        let (stream, _) = listener.accept().await?;
        let displays = displays.clone();
        tokio::spawn(async move {
            if let Err(err) = answer(stream, displays).await {
                tracing::debug!(%err, "display control connection ended");
            }
        });
    }
}

async fn answer(stream: tokio::net::UnixStream, displays: impl Displays) -> std::io::Result<()> {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    let (reader, mut writer) = stream.into_split();
    let mut line = String::new();
    tokio::io::BufReader::new(reader)
        .read_line(&mut line)
        .await?;
    let request = serde_json::from_str(&line).map_err(std::io::Error::other)?;
    let (reply, png) = match carry_out(request, &displays).await {
        Ok(done) => done,
        Err(err) => (Reply::Failed(err.to_string()), Vec::new()),
    };
    let mut out = serde_json::to_vec(&reply).map_err(std::io::Error::other)?;
    out.push(b'\n');
    out.extend_from_slice(&png);
    writer.write_all(&out).await?;
    writer.shutdown().await
}

async fn carry_out(request: Request, displays: &impl Displays) -> anyhow::Result<(Reply, Vec<u8>)> {
    let unavailable = |id: &str| {
        let id = id.to_string();
        move |err: tonic::Status| anyhow::anyhow!("{id}'s display: {}", err.message())
    };
    match request {
        Request::Screenshot { sandbox } => {
            let socket = displays
                .socket(&sandbox)
                .await
                .map_err(unavailable(&sandbox))?;
            let viewer = watch(&socket).await?;
            let settled =
                settle(viewer, Duration::from_millis(500), Duration::from_secs(10)).await?;
            let (png, width, height) = settled.screenshot(None).map_err(anyhow::Error::msg)?;
            let reply = Reply::Png {
                width,
                height,
                len: png.len(),
            };
            Ok((reply, png))
        }
        Request::Resize {
            sandbox,
            width,
            height,
        } => {
            displays
                .resize(&sandbox, width, height)
                .await
                .map_err(unavailable(&sandbox))?;
            Ok((Reply::Done, Vec::new()))
        }
        Request::Keys { sandbox, codes } => {
            let socket = displays
                .socket(&sandbox)
                .await
                .map_err(unavailable(&sandbox))?;
            let viewer = watch(&socket).await?;
            for events in chord(&codes) {
                viewer.input(events).await;
            }
            Ok((Reply::Done, Vec::new()))
        }
    }
}

/// How a wait for a display to settle ended: the frame it then showed, and
/// whether it went quiet before the wait ran out. No frame and quiet is a
/// guest that switched its screen off, as a desktop does when idle.
pub struct Settled {
    pub frame: Option<Arc<Frame>>,
    pub is_quiet: bool,
    /// The display's preferred mode, which a screen switched off is shown at.
    pub preferred: (u32, u32),
}

impl Settled {
    /// What the screen shows, or `region` of it, as a PNG with its width and
    /// height: black at the preferred mode while the screen is off.
    pub fn screenshot(&self, region: Option<Rect>) -> Result<(Vec<u8>, u32, u32), String> {
        match (&self.frame, self.is_quiet) {
            (Some(frame), _) => screenshot(frame, region),
            (None, true) => blank(self.preferred, region),
            (None, false) => Err("the display showed nothing before the wait ran out".into()),
        }
    }
}

/// Waits for the guest to show a frame, or switch its screen off, and then
/// draw nothing for `quiet`, counted from the call at the earliest, and
/// `timeout` at most.
pub async fn settle(
    mut viewer: Viewer,
    quiet: Duration,
    timeout: Duration,
) -> std::io::Result<Settled> {
    use tokio::sync::broadcast::error::RecvError;
    use tokio::time::Instant;

    let deadline = Instant::now() + timeout;
    let preferred = viewer.preferred;
    let mut frame = viewer.frame.take();
    let mut is_off = viewer.is_off;
    let mut changed = Instant::now();
    loop {
        let now = Instant::now();
        let is_answered = frame.is_some() || is_off;
        if is_answered && now >= changed + quiet {
            return Ok(Settled {
                frame,
                is_quiet: true,
                preferred,
            });
        }
        if now >= deadline {
            return Ok(Settled {
                frame,
                is_quiet: false,
                preferred,
            });
        }
        let until = match is_answered {
            true => (changed + quiet).min(deadline),
            false => deadline,
        };
        match tokio::time::timeout_at(until, viewer.events.recv()).await {
            Err(_) => {}
            Ok(Ok(Event::Frame(new))) => {
                is_off = new.is_none();
                frame = new;
                changed = Instant::now();
            }
            Ok(Ok(Event::Damage(_)) | Err(RecvError::Lagged(_))) => changed = Instant::now(),
            Ok(Ok(Event::Cursor(_) | Event::CursorImage(_))) => {}
            Ok(Err(RecvError::Closed)) => {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

/// A black screen of `size`, or `region` of it, as a PNG with its width and
/// height.
fn blank(size: (u32, u32), region: Option<Rect>) -> Result<(Vec<u8>, u32, u32), String> {
    let region = region.unwrap_or(Rect::new(0, 0, size.0, size.1));
    check_region(region, size)?;
    let rgb = vec![0u8; region.width as usize * region.height as usize * 3];
    Ok((
        png(region.width, region.height, &rgb),
        region.width,
        region.height,
    ))
}

fn check_region(region: Rect, (width, height): (u32, u32)) -> Result<(), String> {
    if region.is_empty() || !region.fits(width, height) {
        return Err(format!(
            "the region {}x{} at {},{} does not lie inside the {width}x{height} display",
            region.width, region.height, region.x, region.y
        ));
    }
    Ok(())
}

/// `frame`, or `region` of it, as a PNG with its width and height.
pub fn screenshot(frame: &Frame, region: Option<Rect>) -> Result<(Vec<u8>, u32, u32), String> {
    let mode = frame.mode();
    let Some(region) = region else {
        return Ok((
            png(mode.width, mode.height, &frame.to_rgb()),
            mode.width,
            mode.height,
        ));
    };
    check_region(region, (mode.width, mode.height))?;
    let mut raw = Vec::new();
    frame.copy_rect(region, &mut raw);
    let [r, g, b] = mode.format.rgb_offsets();
    let rgb: Vec<u8> = raw
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|px| [px[r], px[g], px[b]])
        .collect();
    Ok((
        png(region.width, region.height, &rgb),
        region.width,
        region.height,
    ))
}

/// Each key pressed in order, then released in reverse.
fn chord(codes: &[u16]) -> Vec<Vec<InputEvent>> {
    let key = |code, value| vec![InputEvent::new(burrow_display::input::EV_KEY, code, value)];
    let presses = codes.iter().map(|code| key(*code, 1));
    presses
        .chain(codes.iter().rev().map(|code| key(*code, 0)))
        .collect()
}

/// Asks the running burrowd, if there is one, to carry out `request`.
async fn ask(data_dir: &Path, request: &Request) -> anyhow::Result<Option<(Reply, Vec<u8>)>> {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

    let mut stream = match tokio::net::UnixStream::connect(data_dir.join(CONTROL_SOCKET)).await {
        Ok(stream) => stream,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    };
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    let mut reader = tokio::io::BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let reply = serde_json::from_str(&line)?;
    let mut png = Vec::new();
    if let Reply::Png { len, .. } = &reply {
        png.resize(*len, 0);
        reader.read_exact(&mut png).await?;
    }
    Ok(Some((reply, png)))
}

/// `width` x `height` packed RGB as a PNG.
pub fn png(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    use std::io::Write as _;

    let row = width as usize * 3;
    let mut raw = Vec::with_capacity((row + 1) * height as usize);
    for line in rgb.chunks(row) {
        raw.push(0);
        raw.extend_from_slice(line);
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(&raw).expect("writing to memory");
    let idat = z.finish().expect("writing to memory");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    for (kind, data) in [
        (b"IHDR", &ihdr[..]),
        (b"IDAT", &idat[..]),
        (b"IEND", &[][..]),
    ] {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }
    out
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// `burrowd display`: the node's own look at a sandbox's display.
#[derive(clap::Subcommand)]
pub enum DisplayCommand {
    /// Write a sandbox's screen to a PNG.
    Screenshot {
        sandbox: String,
        /// Where the PNG goes.
        #[arg(short, long)]
        out: PathBuf,
        /// The node's data directory, as `burrowd serve --data-dir`.
        #[arg(long, default_value = "/var/lib/burrow")]
        data_dir: PathBuf,
        /// The jail's base, as `burrowd serve --chroot-base`.
        #[arg(long, default_value = "/var/lib/burrow/jail")]
        chroot_base: PathBuf,
    },
    /// Offer a sandbox's display a new resolution.
    Resize {
        sandbox: String,
        width: u32,
        height: u32,
        #[arg(long, default_value = "/var/lib/burrow")]
        data_dir: PathBuf,
        #[arg(long, default_value = "/var/lib/burrow/jail")]
        chroot_base: PathBuf,
    },
    /// Press keys together and release them, by Linux input code: `29 56 111`
    /// is Ctrl+Alt+Delete.
    Keys {
        sandbox: String,
        #[arg(required = true)]
        codes: Vec<u16>,
        #[arg(long, default_value = "/var/lib/burrow")]
        data_dir: PathBuf,
        #[arg(long, default_value = "/var/lib/burrow/jail")]
        chroot_base: PathBuf,
    },
}

pub async fn run(command: DisplayCommand) -> anyhow::Result<()> {
    let (request, data_dir, chroot_base, out) = match command {
        DisplayCommand::Screenshot {
            sandbox,
            out,
            data_dir,
            chroot_base,
        } => (
            Request::Screenshot { sandbox },
            data_dir,
            chroot_base,
            Some(out),
        ),
        DisplayCommand::Resize {
            sandbox,
            width,
            height,
            data_dir,
            chroot_base,
        } => {
            if !burrow_display::is_valid_mode(width, height) {
                anyhow::bail!("{width}x{height} is not a resolution a display may have");
            }
            let request = Request::Resize {
                sandbox,
                width,
                height,
            };
            (request, data_dir, chroot_base, None)
        }
        DisplayCommand::Keys {
            sandbox,
            codes,
            data_dir,
            chroot_base,
        } => (
            Request::Keys { sandbox, codes },
            data_dir,
            chroot_base,
            None,
        ),
    };
    let (reply, png) = match ask(&data_dir, &request).await? {
        Some(answered) => answered,
        None => directly(&request, &data_dir, &chroot_base).await?,
    };
    match reply {
        Reply::Done => Ok(()),
        Reply::Failed(err) => anyhow::bail!(err),
        Reply::Png { width, height, .. } => {
            let out = out.expect("a PNG answers a screenshot");
            std::fs::write(&out, png)?;
            println!("{width}x{height} {}", out.display());
            Ok(())
        }
    }
}

/// Carries out `request` on the display socket itself, for a node whose
/// burrowd is not running.
async fn directly(
    request: &Request,
    data_dir: &Path,
    chroot_base: &Path,
) -> anyhow::Result<(Reply, Vec<u8>)> {
    let (Request::Screenshot { sandbox }
    | Request::Resize { sandbox, .. }
    | Request::Keys { sandbox, .. }) = request;
    let socket = find_socket(sandbox, data_dir, chroot_base)?;
    let mut source = SocketSource::connect(&socket).await?;
    match request {
        Request::Screenshot { sandbox } => {
            source.subscribe()?;
            source
                .settle(Duration::from_millis(500), Duration::from_secs(10))
                .await?;
            let (Some(mode), Some(rgb)) = (source.mode(), source.rgb()) else {
                anyhow::bail!("{sandbox} shows nothing");
            };
            let png = png(mode.width, mode.height, &rgb);
            let reply = Reply::Png {
                width: mode.width,
                height: mode.height,
                len: png.len(),
            };
            Ok((reply, png))
        }
        Request::Resize { width, height, .. } => {
            source.resize(*width, *height).await?;
            Ok((Reply::Done, Vec::new()))
        }
        Request::Keys { codes, .. } => {
            for events in chord(codes) {
                source.input(events).await?;
            }
            Ok((Reply::Done, Vec::new()))
        }
    }
}

/// The display socket of the sandbox `id`, jailed or not.
fn find_socket(id: &str, data_dir: &Path, chroot_base: &Path) -> anyhow::Result<PathBuf> {
    crate::nodeapi::validate_sandbox_id("sandbox", id)
        .map_err(|err| anyhow::anyhow!("{}", err.message()))?;
    let jail = burrow_vmm::JailLayout {
        chroot_base: chroot_base.to_path_buf(),
    };
    [
        jail.chroot_for(burrow_vmm::Hypervisor::CloudHypervisor, id),
        jail.chroot_for(burrow_vmm::Hypervisor::Qemu, id),
        jail.chroot_for(burrow_vmm::Hypervisor::Firecracker, id),
        data_dir.join("sandboxes").join(id),
    ]
    .into_iter()
    .map(|dir| dir.join(burrow_vmm::DISPLAY_UDS))
    .find(|socket| socket.exists())
    .ok_or_else(|| anyhow::anyhow!("{id} has no display on this node"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_png_has_its_chunks_and_checksums() {
        assert_eq!(crc32(b"IEND"), 0xae42_6082);
        let png = png(2, 1, &[255, 0, 0, 0, 255, 0]);
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[16..24], &[0, 0, 0, 2, 0, 0, 0, 1]);
        assert_eq!(&png[png.len() - 12..], b"\0\0\0\0IEND\xae\x42\x60\x82");
    }

    /// A display device that greets each connection and records what the
    /// host sends it, by connection.
    pub(crate) fn fake_device(socket: &Path) -> Arc<Mutex<Vec<Vec<HostMessage>>>> {
        use std::io::{Read as _, Write as _};

        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::clone(&received);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let hello = DeviceMessage::Hello {
                    version: burrow_display::wire::VERSION,
                    width: 1280,
                    height: 800,
                };
                stream
                    .write_all(&burrow_display::wire::encode(&hello))
                    .unwrap();
                let connections = Arc::clone(&connections);
                std::thread::spawn(move || {
                    let index = {
                        let mut connections = connections.lock().unwrap();
                        connections.push(Vec::new());
                        connections.len() - 1
                    };
                    let mut decoder = burrow_display::wire::Decoder::default();
                    let mut buf = [0; 4096];
                    while let Ok(n @ 1..) = stream.read(&mut buf) {
                        decoder.feed(&buf[..n]);
                        while let Ok(Some(message)) = decoder.decode::<HostMessage>() {
                            connections.lock().unwrap()[index].push(message);
                        }
                    }
                });
            }
        });
        received
    }

    #[tokio::test]
    async fn a_screen_switched_off_settles_and_shows_black() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join(burrow_vmm::DISPLAY_UDS);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let hello = DeviceMessage::Hello {
                version: burrow_display::wire::VERSION,
                width: 1280,
                height: 800,
            };
            stream
                .write_all(&burrow_display::wire::encode(&hello))
                .unwrap();
            stream
                .write_all(&burrow_display::wire::encode(&DeviceMessage::Disabled))
                .unwrap();
            std::thread::sleep(Duration::from_secs(5));
        });

        let _kept = watch(&socket).await.unwrap();
        let viewer = watch(&socket).await.unwrap();
        let settled = settle(viewer, Duration::ZERO, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(settled.frame.is_none());
        assert!(settled.is_quiet);
        let (png, width, height) = settled.screenshot(None).unwrap();
        assert_eq!((width, height), (1280, 800));
        assert_eq!(&png[16..24], &[0, 0, 5, 0, 0, 0, 3, 32]);
        assert_eq!(
            settled.screenshot(Some(Rect::new(0, 0, 64, 32))).unwrap().1,
            64
        );
        assert!(
            settled
                .screenshot(Some(Rect::new(1270, 0, 64, 32)))
                .is_err()
        );

        let joined = watch(&socket).await.unwrap();
        assert!(joined.is_off);
    }

    #[derive(Clone)]
    struct Stub {
        socket: PathBuf,
        resized: Arc<Mutex<Vec<(String, u32, u32)>>>,
    }

    impl Displays for Stub {
        async fn socket(&self, _: &str) -> Result<PathBuf, tonic::Status> {
            Ok(self.socket.clone())
        }

        async fn resize(&self, id: &str, width: u32, height: u32) -> Result<(), tonic::Status> {
            self.resized
                .lock()
                .unwrap()
                .push((id.to_string(), width, height));
            Ok(())
        }
    }

    #[tokio::test]
    async fn display_commands_share_the_running_viewers_connection() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join(burrow_vmm::DISPLAY_UDS);
        let received = fake_device(&socket);
        let stub = Stub {
            socket: socket.clone(),
            resized: Arc::default(),
        };
        tokio::spawn(serve_control(dir.path().join(CONTROL_SOCKET), stub.clone()));
        let viewer = watch(&socket).await.unwrap();

        let keys = Request::Keys {
            sandbox: "sbx_1".into(),
            codes: vec![29, 56, 111],
        };
        let mut answered = None;
        for _ in 0..100 {
            answered = ask(dir.path(), &keys).await.unwrap();
            if answered.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(matches!(answered, Some((Reply::Done, _))));
        let resize = Request::Resize {
            sandbox: "sbx_1".into(),
            width: 1920,
            height: 1080,
        };
        assert!(matches!(
            ask(dir.path(), &resize).await.unwrap(),
            Some((Reply::Done, _))
        ));
        assert_eq!(
            *stub.resized.lock().unwrap(),
            [("sbx_1".to_string(), 1920, 1080)]
        );

        let pressed: Vec<_> = chord(&[29, 56, 111])
            .into_iter()
            .map(HostMessage::Input)
            .collect();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let connections = received.lock().unwrap().clone();
            assert_eq!(connections.len(), 1, "the viewer's connection was replaced");
            if connections[0].ends_with(&pressed) {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "{connections:?}");
            drop(connections);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(join(&socket).is_some());
        drop(viewer);
    }

    #[tokio::test]
    async fn display_commands_find_no_burrowd_without_its_socket() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Request::Keys {
            sandbox: "sbx_1".into(),
            codes: vec![1],
        };
        assert!(ask(dir.path(), &keys).await.unwrap().is_none());
    }

    #[test]
    fn a_sandbox_id_is_never_a_path() {
        let base = Path::new("/nonexistent");
        assert!(find_socket("../etc", base, base).is_err());
        assert!(find_socket("sbx_1", base, base).is_err());
    }
}
