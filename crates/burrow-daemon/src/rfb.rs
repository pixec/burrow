//! An RFB (VNC) server over one viewer of a sandbox's display.
//!
//! Updates are driven by the guest's damage: a client's incremental request
//! waits until part of the frame changes, and is answered with only what
//! changed. The first request is always answered with the whole frame,
//! whatever it asks for, since some clients ask incrementally from the start
//! and would otherwise show black until the guest next draws. Rectangles go
//! out as Tight or ZRLE, whichever the client lists first, with raw as the
//! fallback; a resolution change goes out as ExtendedDesktopSize or
//! DesktopSize, and the guest's cursor as a cursor pseudo-rectangle.
//!
//! Keyboard and pointer events become evdev events on the display's keyboard
//! and tablet, and a client's SetDesktopSize becomes a resolution offer, but
//! only for a session with control. A view-only session reads them and drops
//! them.

use std::io;
use std::sync::Arc;

use burrow_display::Rect;
use burrow_display::client::Frame;
use burrow_display::gpu::{CursorImage, Format};
use burrow_display::input::{
    ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_ABS, EV_KEY, EV_REL, InputEvent, REL_HWHEEL,
    REL_WHEEL, TABLET_MAX,
};
use flate2::{Compress, Compression, FlushCompress};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};

use crate::display::{Event, Viewer};

const ENC_RAW: i32 = 0;
const ENC_TIGHT: i32 = 7;
const ENC_ZRLE: i32 = 16;
const ENC_CURSOR: i32 = -239;
const ENC_DESKTOP_SIZE: i32 = -223;
const ENC_EXTENDED_DESKTOP_SIZE: i32 = -308;
const ENC_QEMU_KEY: i32 = -258;
const ENC_COMPRESS_0: i32 = -256;
const ENC_COMPRESS_9: i32 = -247;

/// Tight's limits on one rectangle.
const TIGHT_MAX_WIDTH: u32 = 2048;
const TIGHT_MAX_PIXELS: u32 = 65536;
/// Damage rectangles kept apart before they are merged into their bounds.
const MAX_DIRTY: usize = 32;
/// The largest clipboard text read from a client, which is then dropped.
const MAX_CUT_TEXT: usize = 1 << 20;

/// What a session may do besides watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    View,
    Control,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PixelFormat {
    bits: u8,
    depth: u8,
    is_big_endian: bool,
    is_true_colour: bool,
    max: [u16; 3],
    shift: [u8; 3],
}

impl PixelFormat {
    /// 32-bit little-endian xRGB, which the server offers first.
    const SERVER: PixelFormat = PixelFormat {
        bits: 32,
        depth: 24,
        is_big_endian: false,
        is_true_colour: true,
        max: [255, 255, 255],
        shift: [16, 8, 0],
    };

    fn parse(b: &[u8; 16]) -> PixelFormat {
        PixelFormat {
            bits: b[0],
            depth: b[1],
            is_big_endian: b[2] != 0,
            is_true_colour: b[3] != 0,
            max: [
                u16::from_be_bytes([b[4], b[5]]),
                u16::from_be_bytes([b[6], b[7]]),
                u16::from_be_bytes([b[8], b[9]]),
            ],
            shift: [b[10], b[11], b[12]],
        }
    }

    fn to_bytes(self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.bits;
        b[1] = self.depth;
        b[2] = u8::from(self.is_big_endian);
        b[3] = u8::from(self.is_true_colour);
        for i in 0..3 {
            b[4 + i * 2..6 + i * 2].copy_from_slice(&self.max[i].to_be_bytes());
            b[10 + i] = self.shift[i];
        }
        b
    }

    fn is_valid(&self) -> bool {
        self.is_true_colour
            && matches!(self.bits, 8 | 16 | 32)
            && (0..3).all(|i| self.shift[i] < self.bits && self.max[i] > 0)
    }

    fn value(&self, rgb: [u8; 3]) -> u32 {
        (0..3).fold(0, |value, i| {
            let c = u32::from(rgb[i]) * u32::from(self.max[i]) / 255;
            value | (c << self.shift[i])
        })
    }

    fn put(&self, rgb: [u8; 3], out: &mut Vec<u8>) {
        let value = self.value(rgb);
        match (self.bits, self.is_big_endian) {
            (8, _) => out.push(value as u8),
            (16, false) => out.extend_from_slice(&(value as u16).to_le_bytes()),
            (16, true) => out.extend_from_slice(&(value as u16).to_be_bytes()),
            (_, false) => out.extend_from_slice(&value.to_le_bytes()),
            (_, true) => out.extend_from_slice(&value.to_be_bytes()),
        }
    }

    /// Whether Tight's TPIXEL is three bytes, red then green then blue.
    fn is_tight_compact(&self) -> bool {
        self.bits == 32 && self.depth == 24 && self.max == [255, 255, 255]
    }

    fn put_tight(&self, rgb: [u8; 3], out: &mut Vec<u8>) {
        match self.is_tight_compact() {
            true => out.extend_from_slice(&rgb),
            false => self.put(rgb, out),
        }
    }

    /// Which three bytes of a 32-bit pixel ZRLE's CPIXEL keeps, if it is
    /// compact: the low three or the high three, in pixel byte order.
    fn zrle_compact(&self) -> Option<bool> {
        if self.bits != 32 || self.depth > 24 {
            return None;
        }
        let used = (0..3).fold(0u32, |used, i| {
            used | (u32::from(self.max[i]) << self.shift[i])
        });
        match (used & 0xff00_0000 == 0, used & 0xff == 0) {
            (true, _) => Some(true),
            (_, true) => Some(false),
            _ => None,
        }
    }

    fn put_zrle(&self, rgb: [u8; 3], out: &mut Vec<u8>) {
        let Some(is_low) = self.zrle_compact() else {
            return self.put(rgb, out);
        };
        let bytes = match self.is_big_endian {
            true => self.value(rgb).to_be_bytes(),
            false => self.value(rgb).to_le_bytes(),
        };
        // Little-endian keeps the low bytes first; big-endian last.
        let at = match (is_low, self.is_big_endian) {
            (true, false) | (false, true) => 0,
            (true, true) | (false, false) => 1,
        };
        out.extend_from_slice(&bytes[at..at + 3]);
    }
}

/// The parts of the frame a client has not been sent since they changed.
#[derive(Default)]
struct Dirty(Vec<Rect>);

impl Dirty {
    fn add(&mut self, rect: Rect) {
        if rect.is_empty() || self.0.iter().any(|held| held.union(&rect) == *held) {
            return;
        }
        self.0.retain(|held| rect.union(held) != rect);
        self.0.push(rect);
        if self.0.len() > MAX_DIRTY {
            let bounds = self.0.iter().skip(1).fold(self.0[0], |a, b| a.union(b));
            self.0 = vec![bounds];
        }
    }

    fn take(&mut self, width: u32, height: u32) -> Vec<Rect> {
        let whole = Rect::new(0, 0, width, height);
        std::mem::take(&mut self.0)
            .iter()
            .filter_map(|rect| rect.intersect(&whole))
            .collect()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

enum ClientMessage {
    SetPixelFormat(PixelFormat),
    SetEncodings(Vec<i32>),
    UpdateRequest {
        is_incremental: bool,
        rect: Rect,
    },
    Key {
        is_down: bool,
        keysym: u32,
    },
    QemuKey {
        is_down: bool,
        keysym: u32,
        keycode: u32,
    },
    Pointer {
        buttons: u8,
        x: u16,
        y: u16,
    },
    SetDesktopSize {
        width: u16,
        height: u16,
    },
}

async fn read_client<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<ClientMessage> {
    loop {
        let kind = r.read_u8().await?;
        return Ok(match kind {
            0 => {
                let mut b = [0u8; 19];
                r.read_exact(&mut b).await?;
                ClientMessage::SetPixelFormat(PixelFormat::parse(b[3..].try_into().unwrap()))
            }
            2 => {
                r.read_u8().await?;
                let count = r.read_u16().await?;
                let mut encodings = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    encodings.push(r.read_i32().await?);
                }
                ClientMessage::SetEncodings(encodings)
            }
            3 => {
                let is_incremental = r.read_u8().await? != 0;
                let x = r.read_u16().await?;
                let y = r.read_u16().await?;
                let w = r.read_u16().await?;
                let h = r.read_u16().await?;
                ClientMessage::UpdateRequest {
                    is_incremental,
                    rect: Rect::new(x.into(), y.into(), w.into(), h.into()),
                }
            }
            4 => {
                let is_down = r.read_u8().await? != 0;
                r.read_u16().await?;
                ClientMessage::Key {
                    is_down,
                    keysym: r.read_u32().await?,
                }
            }
            5 => ClientMessage::Pointer {
                buttons: r.read_u8().await?,
                x: r.read_u16().await?,
                y: r.read_u16().await?,
            },
            6 => {
                let mut pad = [0u8; 3];
                r.read_exact(&mut pad).await?;
                // A negative length is the extended clipboard's.
                let len = r.read_i32().await?.unsigned_abs() as usize;
                if len > MAX_CUT_TEXT {
                    return Err(invalid("clipboard text too long"));
                }
                let mut text = vec![0u8; len];
                r.read_exact(&mut text).await?;
                continue;
            }
            251 => {
                r.read_u8().await?;
                let width = r.read_u16().await?;
                let height = r.read_u16().await?;
                let screens = r.read_u8().await?;
                r.read_u8().await?;
                let mut layout = vec![0u8; usize::from(screens) * 16];
                r.read_exact(&mut layout).await?;
                ClientMessage::SetDesktopSize { width, height }
            }
            255 => {
                let subtype = r.read_u8().await?;
                if subtype != 0 {
                    return Err(invalid("unknown QEMU client message"));
                }
                let is_down = r.read_u16().await? != 0;
                ClientMessage::QemuKey {
                    is_down,
                    keysym: r.read_u32().await?,
                    keycode: r.read_u32().await?,
                }
            }
            other => return Err(invalid(&format!("unknown client message {other}"))),
        });
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// Runs the RFB protocol for one client on `stream`, until either side ends.
pub async fn serve<S>(stream: S, viewer: Viewer, access: Access, name: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let version = handshake(&mut reader, &mut writer).await?;
    tracing::debug!(version, "rfb client connected");
    reader.read_u8().await?;

    let mut session = Session::new(viewer, access);
    let (width, height) = session.size;
    let mut init = Vec::new();
    init.extend_from_slice(&(width as u16).to_be_bytes());
    init.extend_from_slice(&(height as u16).to_be_bytes());
    init.extend_from_slice(&PixelFormat::SERVER.to_bytes());
    init.extend_from_slice(&(name.len() as u32).to_be_bytes());
    init.extend_from_slice(name.as_bytes());
    writer.write_all(&init).await?;

    let (tx, mut messages) = mpsc::channel(256);
    let reading = tokio::spawn(async move {
        loop {
            let message = read_client(&mut reader).await;
            let is_end = message.is_err();
            if tx.send(message).await.is_err() || is_end {
                return;
            }
        }
    });
    let result = session.run(&mut messages, &mut writer).await;
    reading.abort();
    result
}

async fn handshake<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u8>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    writer.write_all(b"RFB 003.008\n").await?;
    let mut version = [0u8; 12];
    reader.read_exact(&mut version).await?;
    let minor = match &version {
        b"RFB 003.003\n" => 3,
        b"RFB 003.007\n" => 7,
        v if v.starts_with(b"RFB 003.") => 8,
        _ => return Err(invalid("not an RFB client")),
    };
    // The Access token has admitted the caller: no RFB authentication.
    if minor == 3 {
        writer.write_all(&1u32.to_be_bytes()).await?;
        return Ok(minor);
    }
    writer.write_all(&[1, 1]).await?;
    if reader.read_u8().await? != 1 {
        return Err(invalid(
            "the client chose a security type it was not offered",
        ));
    }
    if minor == 8 {
        writer.write_all(&0u32.to_be_bytes()).await?;
    }
    Ok(minor)
}

struct Session {
    viewer: Viewer,
    access: Access,
    frame: Option<Arc<Frame>>,
    /// The framebuffer size the client knows.
    size: (u32, u32),
    format: PixelFormat,
    encoding: i32,
    compression: u32,
    can_resize: bool,
    can_extended_resize: bool,
    can_cursor: bool,
    can_qemu_key: bool,
    dirty: Dirty,
    is_requested: bool,
    is_first_served: bool,
    /// A size change the client has yet to be told of, and why: 0 the guest's
    /// own, 1 the client's request; with the status for that request.
    resize: Option<(u16, u16)>,
    is_cursor_stale: bool,
    is_qemu_key_acked: bool,
    buttons: u8,
    pressed: std::collections::HashSet<u16>,
    tight: Option<[Compress; 2]>,
    zrle: Option<Compress>,
    is_input_dropped: bool,
}

impl Session {
    fn new(viewer: Viewer, access: Access) -> Self {
        let frame = viewer.frame.clone();
        let size = frame
            .as_ref()
            .map(|f| (f.mode().width, f.mode().height))
            .unwrap_or(viewer.preferred);
        let is_cursor_stale = viewer.cursor_image.is_some();
        Self {
            viewer,
            access,
            frame,
            size,
            format: PixelFormat::SERVER,
            encoding: ENC_RAW,
            compression: 6,
            can_resize: false,
            can_extended_resize: false,
            can_cursor: false,
            can_qemu_key: false,
            dirty: Dirty::default(),
            is_requested: false,
            is_first_served: false,
            resize: None,
            is_cursor_stale,
            is_qemu_key_acked: false,
            buttons: 0,
            pressed: Default::default(),
            tight: None,
            zrle: None,
            is_input_dropped: false,
        }
    }

    async fn run<W: AsyncWrite + Unpin>(
        &mut self,
        messages: &mut mpsc::Receiver<io::Result<ClientMessage>>,
        writer: &mut W,
    ) -> io::Result<()> {
        loop {
            if self.is_requested && self.has_update() {
                let update = self.update();
                writer.write_all(&update).await?;
                writer.flush().await?;
            }
            tokio::select! {
                message = messages.recv() => match message {
                    Some(message) => self.handle(message?).await?,
                    None => return Ok(()),
                },
                event = self.viewer.events.recv() => match event {
                    Ok(event) => self.on_event(event),
                    Err(broadcast::error::RecvError::Lagged(_)) => self.dirty_all(),
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                },
            }
        }
    }

    fn has_update(&self) -> bool {
        !self.dirty.is_empty()
            || self.resize.is_some()
            || (self.is_cursor_stale && self.can_cursor)
            || (self.can_qemu_key && !self.is_qemu_key_acked)
    }

    fn dirty_all(&mut self) {
        self.dirty.add(Rect::new(0, 0, self.size.0, self.size.1));
    }

    fn on_event(&mut self, event: Event) {
        match event {
            Event::Frame(frame) => {
                if let Some(frame) = &frame {
                    let mode = frame.mode();
                    if (mode.width, mode.height) != self.size
                        && (self.can_resize || self.can_extended_resize)
                    {
                        self.size = (mode.width, mode.height);
                        self.resize = Some((0, 0));
                    }
                }
                self.frame = frame;
                self.dirty_all();
            }
            Event::Damage(rects) => {
                for rect in rects.iter() {
                    self.dirty.add(*rect);
                }
            }
            Event::CursorImage(image) => {
                self.viewer.cursor_image = Some(image);
                self.is_cursor_stale = true;
            }
            Event::Cursor(position) => {
                let was_visible = self.viewer.cursor.is_some_and(|c| c.is_visible);
                if was_visible != position.is_visible {
                    self.is_cursor_stale = true;
                }
                self.viewer.cursor = Some(position);
            }
        }
    }

    async fn handle(&mut self, message: ClientMessage) -> io::Result<()> {
        match message {
            ClientMessage::SetPixelFormat(format) => {
                if !format.is_valid() {
                    return Err(invalid("only true-colour pixel formats are served"));
                }
                self.format = format;
                self.dirty_all();
                self.is_cursor_stale = self.viewer.cursor_image.is_some();
            }
            ClientMessage::SetEncodings(encodings) => {
                self.encoding = encodings
                    .iter()
                    .copied()
                    .find(|e| [ENC_TIGHT, ENC_ZRLE, ENC_RAW].contains(e))
                    .unwrap_or(ENC_RAW);
                if let Some(level) = encodings
                    .iter()
                    .find(|e| (ENC_COMPRESS_0..=ENC_COMPRESS_9).contains(*e))
                {
                    self.compression = (level - ENC_COMPRESS_0) as u32;
                }
                self.can_resize = encodings.contains(&ENC_DESKTOP_SIZE);
                self.can_extended_resize = encodings.contains(&ENC_EXTENDED_DESKTOP_SIZE);
                self.can_cursor = encodings.contains(&ENC_CURSOR);
                self.can_qemu_key = encodings.contains(&ENC_QEMU_KEY);
                // Tell a client that can follow resizes the screen it has.
                if self.can_extended_resize && !self.is_first_served {
                    self.resize = Some((0, 0));
                }
            }
            ClientMessage::UpdateRequest {
                is_incremental,
                rect,
            } => {
                if !self.is_first_served {
                    self.dirty_all();
                } else if !is_incremental {
                    self.dirty.add(rect);
                }
                self.is_requested = true;
            }
            ClientMessage::Key { is_down, keysym } => {
                if let Some(code) = keysym_to_key(keysym) {
                    self.key(code, is_down).await;
                }
            }
            ClientMessage::QemuKey {
                is_down,
                keysym,
                keycode,
            } => {
                if let Some(code) = xt_to_key(keycode).or_else(|| keysym_to_key(keysym)) {
                    self.key(code, is_down).await;
                }
            }
            ClientMessage::Pointer { buttons, x, y } => self.pointer(buttons, x, y).await,
            ClientMessage::SetDesktopSize { width, height } => {
                let (width, height) = (u32::from(width), u32::from(height));
                let status = if self.access != Access::Control {
                    1
                } else if !burrow_display::is_valid_mode(width, height) {
                    3
                } else {
                    self.viewer.resize(width, height).await;
                    0
                };
                if self.can_extended_resize {
                    self.resize = Some((1, status));
                }
            }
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
        if !self.may_input() {
            return;
        }
        // A release for a key never pressed here, as after a client's own
        // focus change, would reach the guest as noise.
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

    async fn pointer(&mut self, buttons: u8, x: u16, y: u16) {
        if !self.may_input() {
            return;
        }
        let scale = |at: u16, size: u32| {
            let at = u32::from(at).min(size.saturating_sub(1));
            (u64::from(at) * TABLET_MAX as u64 / u64::from(size.saturating_sub(1).max(1))) as i32
        };
        let mut events = vec![
            InputEvent::new(EV_ABS, ABS_X, scale(x, self.size.0)),
            InputEvent::new(EV_ABS, ABS_Y, scale(y, self.size.1)),
        ];
        let changed = buttons ^ self.buttons;
        for (bit, code) in [(0, BTN_LEFT), (1, BTN_MIDDLE), (2, BTN_RIGHT)] {
            if changed & (1 << bit) != 0 {
                events.push(InputEvent::new(EV_KEY, code, i32::from(buttons >> bit & 1)));
            }
        }
        let pressed = changed & buttons;
        for (bit, code, value) in [
            (3, REL_WHEEL, 1),
            (4, REL_WHEEL, -1),
            (5, REL_HWHEEL, -1),
            (6, REL_HWHEEL, 1),
        ] {
            if pressed & (1 << bit) != 0 {
                events.push(InputEvent::new(EV_REL, code, value));
            }
        }
        self.buttons = buttons;
        self.viewer.input(events).await;
    }

    /// One FramebufferUpdate with everything the client is owed.
    fn update(&mut self) -> Vec<u8> {
        self.is_requested = false;
        let mut rects: Vec<Vec<u8>> = Vec::new();
        if self.can_qemu_key && !self.is_qemu_key_acked {
            self.is_qemu_key_acked = true;
            rects.push(header(Rect::default(), ENC_QEMU_KEY));
        }
        if self.is_cursor_stale && self.can_cursor {
            self.is_cursor_stale = false;
            rects.push(self.cursor());
        }
        // A size change ends its update: the client resizes, and the whole
        // frame follows in the next.
        if let Some((reason, status)) = self.resize.take() {
            rects.push(self.size_rect(reason, status));
            self.dirty_all();
            self.is_requested = true;
            return finish(rects);
        }
        self.is_first_served = true;
        let (width, height) = self.size;
        for rect in self.dirty.take(width, height) {
            self.encode(rect, &mut rects);
        }
        finish(rects)
    }

    fn size_rect(&self, reason: u16, status: u16) -> Vec<u8> {
        let (width, height) = self.size;
        let whole = Rect::new(0, 0, width, height);
        if !self.can_extended_resize {
            return header(whole, ENC_DESKTOP_SIZE);
        }
        let mut out = header(
            Rect::new(reason.into(), status.into(), width, height),
            ENC_EXTENDED_DESKTOP_SIZE,
        );
        out.extend_from_slice(&[1, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(width as u16).to_be_bytes());
        out.extend_from_slice(&(height as u16).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out
    }

    fn cursor(&self) -> Vec<u8> {
        let visible = self.viewer.cursor.is_none_or(|c| c.is_visible);
        let image = self.viewer.cursor_image.as_deref().filter(|_| visible);
        let Some(CursorImage {
            hot_x,
            hot_y,
            pixels,
            format,
        }) = image
        else {
            // Hidden: one transparent pixel.
            let mut out = header(Rect::new(0, 0, 1, 1), ENC_CURSOR);
            self.format.put([0, 0, 0], &mut out);
            out.push(0);
            return out;
        };
        let side = 64u32;
        let [r, g, b] = format.rgb_offsets();
        let alpha = 6 - r - g - b;
        let mut out = header(
            Rect::new((*hot_x).min(side - 1), (*hot_y).min(side - 1), side, side),
            ENC_CURSOR,
        );
        let mut mask = vec![0u8; (side as usize).div_ceil(8) * side as usize];
        let has_alpha = matches!(
            format,
            Format::B8G8R8A8 | Format::A8R8G8B8 | Format::R8G8B8A8 | Format::A8B8G8R8
        );
        for (i, px) in pixels
            .as_chunks::<4>()
            .0
            .iter()
            .take((side * side) as usize)
            .enumerate()
        {
            self.format.put([px[r], px[g], px[b]], &mut out);
            let is_opaque = if has_alpha { px[alpha] >= 0x80 } else { true };
            if is_opaque {
                let (x, y) = (i % side as usize, i / side as usize);
                mask[y * (side as usize).div_ceil(8) + x / 8] |= 0x80 >> (x % 8);
            }
        }
        out.extend_from_slice(&mask);
        out
    }

    fn pixels(&self, rect: Rect) -> Vec<[u8; 3]> {
        let Some(frame) = &self.frame else {
            return vec![[0, 0, 0]; (rect.width * rect.height) as usize];
        };
        let mut raw = Vec::new();
        frame.copy_rect(rect, &mut raw);
        if raw.is_empty() {
            return vec![[0, 0, 0]; (rect.width * rect.height) as usize];
        }
        let [r, g, b] = frame.mode().format.rgb_offsets();
        raw.as_chunks::<4>()
            .0
            .iter()
            .map(|px| [px[r], px[g], px[b]])
            .collect()
    }

    fn encode(&mut self, rect: Rect, rects: &mut Vec<Vec<u8>>) {
        match self.encoding {
            ENC_TIGHT => {
                let rows = (TIGHT_MAX_PIXELS / rect.width.min(TIGHT_MAX_WIDTH)).max(1);
                for part in split(rect, TIGHT_MAX_WIDTH, rows) {
                    let pixels = self.pixels(part);
                    rects.push(self.tight(part, &pixels));
                }
            }
            ENC_ZRLE => {
                for part in split(rect, 1024, 1024) {
                    let pixels = self.pixels(part);
                    rects.push(self.zrle(part, &pixels));
                }
            }
            _ => {
                for part in split(rect, 1024, 64) {
                    let pixels = self.pixels(part);
                    let mut out = header(part, ENC_RAW);
                    for px in pixels {
                        self.format.put(px, &mut out);
                    }
                    rects.push(out);
                }
            }
        }
    }

    fn tight(&mut self, rect: Rect, pixels: &[[u8; 3]]) -> Vec<u8> {
        let mut out = header(rect, ENC_TIGHT);
        let format = self.format;
        let level = self.compression;
        if pixels.iter().all(|px| *px == pixels[0]) {
            out.push(0x80);
            format.put_tight(pixels[0], &mut out);
            return out;
        }
        let streams = self.tight.get_or_insert_with(|| {
            [
                Compress::new(Compression::new(level), true),
                Compress::new(Compression::new(level), true),
            ]
        });
        let mut data = Vec::new();
        let stream = match palette(pixels, 256) {
            Some((colours, indices)) => {
                out.push(0x40 | (1 << 4));
                out.push(1);
                out.push((colours.len() - 1) as u8);
                for colour in &colours {
                    format.put_tight(*colour, &mut out);
                }
                if colours.len() == 2 {
                    for row in indices.chunks(rect.width as usize) {
                        for bits in row.chunks(8) {
                            data.push(
                                bits.iter()
                                    .enumerate()
                                    .fold(0u8, |byte, (i, bit)| byte | (bit << (7 - i))),
                            );
                        }
                    }
                } else {
                    data = indices;
                }
                1
            }
            None => {
                out.push(0);
                for px in pixels {
                    format.put_tight(*px, &mut data);
                }
                0
            }
        };
        if data.len() < 12 {
            out.extend_from_slice(&data);
            return out;
        }
        let compressed = deflate(&mut streams[stream], &data);
        let len = compressed.len();
        out.push((len & 0x7f) as u8 | if len > 0x7f { 0x80 } else { 0 });
        if len > 0x7f {
            out.push(((len >> 7) & 0x7f) as u8 | if len > 0x3fff { 0x80 } else { 0 });
            if len > 0x3fff {
                out.push((len >> 14) as u8);
            }
        }
        out.extend_from_slice(&compressed);
        out
    }

    fn zrle(&mut self, rect: Rect, pixels: &[[u8; 3]]) -> Vec<u8> {
        let format = self.format;
        let level = self.compression;
        let width = rect.width as usize;
        let mut data = Vec::new();
        for ty in (0..rect.height as usize).step_by(64) {
            for tx in (0..width).step_by(64) {
                let tw = 64.min(width - tx);
                let th = 64.min(rect.height as usize - ty);
                let tile: Vec<[u8; 3]> = (ty..ty + th)
                    .flat_map(|y| pixels[y * width + tx..y * width + tx + tw].iter().copied())
                    .collect();
                match palette(&tile, 16) {
                    Some((colours, _)) if colours.len() == 1 => {
                        data.push(1);
                        format.put_zrle(colours[0], &mut data);
                    }
                    Some((colours, indices)) => {
                        data.push(colours.len() as u8);
                        for colour in &colours {
                            format.put_zrle(*colour, &mut data);
                        }
                        let bits = match colours.len() {
                            2 => 1,
                            3..=4 => 2,
                            _ => 4,
                        };
                        for row in indices.chunks(tw) {
                            let mut byte = 0u8;
                            let mut used = 0;
                            for index in row {
                                byte |= index << (8 - bits - used);
                                used += bits;
                                if used == 8 {
                                    data.push(byte);
                                    byte = 0;
                                    used = 0;
                                }
                            }
                            if used > 0 {
                                data.push(byte);
                            }
                        }
                    }
                    None => {
                        data.push(0);
                        for px in tile {
                            format.put_zrle(px, &mut data);
                        }
                    }
                }
            }
        }
        let stream = self
            .zrle
            .get_or_insert_with(|| Compress::new(Compression::new(level), true));
        let compressed = deflate(stream, &data);
        let mut out = header(rect, ENC_ZRLE);
        out.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        out.extend_from_slice(&compressed);
        out
    }
}

fn header(rect: Rect, encoding: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    for v in [rect.x, rect.y, rect.width, rect.height] {
        out.extend_from_slice(&(v as u16).to_be_bytes());
    }
    out.extend_from_slice(&encoding.to_be_bytes());
    out
}

fn finish(rects: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend_from_slice(&(rects.len() as u16).to_be_bytes());
    for rect in rects {
        out.extend_from_slice(&rect);
    }
    out
}

fn split(rect: Rect, max_width: u32, max_height: u32) -> Vec<Rect> {
    let mut parts = Vec::new();
    for y in (rect.y..rect.y + rect.height).step_by(max_height as usize) {
        for x in (rect.x..rect.x + rect.width).step_by(max_width as usize) {
            parts.push(Rect::new(
                x,
                y,
                max_width.min(rect.x + rect.width - x),
                max_height.min(rect.y + rect.height - y),
            ));
        }
    }
    parts
}

/// The distinct colours of `pixels` in order of appearance and each pixel's
/// index among them, if there are at most `max`.
fn palette(pixels: &[[u8; 3]], max: usize) -> Option<(Vec<[u8; 3]>, Vec<u8>)> {
    let mut colours: Vec<[u8; 3]> = Vec::new();
    let mut indices = Vec::with_capacity(pixels.len());
    let mut last = None;
    for px in pixels {
        let index = match last {
            Some((colour, index)) if colour == *px => index,
            _ => match colours.iter().position(|c| c == px) {
                Some(index) => index,
                None if colours.len() < max => {
                    colours.push(*px);
                    colours.len() - 1
                }
                None => return None,
            },
        };
        last = Some((*px, index));
        indices.push(index as u8);
    }
    Some((colours, indices))
}

fn deflate(stream: &mut Compress, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    let start = stream.total_in();
    loop {
        let consumed = (stream.total_in() - start) as usize;
        if out.capacity() - out.len() < 64 {
            out.reserve(out.capacity().max(4096));
        }
        stream
            .compress_vec(&data[consumed..], &mut out, FlushCompress::Sync)
            .expect("deflating to memory");
        if (stream.total_in() - start) as usize == data.len() && out.capacity() > out.len() {
            return out;
        }
    }
}

/// The evdev key for an X keysym, on a US layout. Shifted symbols map to the
/// key that types them, with the client's own Shift event doing the rest.
fn keysym_to_key(keysym: u32) -> Option<u16> {
    const ROW: &[(u8, u8, u16)] = &[
        (b'1', b'!', 2),
        (b'2', b'@', 3),
        (b'3', b'#', 4),
        (b'4', b'$', 5),
        (b'5', b'%', 6),
        (b'6', b'^', 7),
        (b'7', b'&', 8),
        (b'8', b'*', 9),
        (b'9', b'(', 10),
        (b'0', b')', 11),
        (b'-', b'_', 12),
        (b'=', b'+', 13),
        (b'[', b'{', 26),
        (b']', b'}', 27),
        (b';', b':', 39),
        (b'\'', b'"', 40),
        (b'`', b'~', 41),
        (b'\\', b'|', 43),
        (b',', b'<', 51),
        (b'.', b'>', 52),
        (b'/', b'?', 53),
        (b' ', b' ', 57),
    ];
    const LETTERS: &[u8; 26] = b"qwertyuiopasdfghjklzxcvbnm";
    const LETTER_KEYS: [u16; 26] = [
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 30, 31, 32, 33, 34, 35, 36, 37, 38, 44, 45, 46, 47,
        48, 49, 50,
    ];
    if let Ok(c) = u8::try_from(keysym) {
        let lower = c.to_ascii_lowercase();
        if let Some(i) = LETTERS.iter().position(|l| *l == lower) {
            return Some(LETTER_KEYS[i]);
        }
        return ROW
            .iter()
            .find(|(plain, shifted, _)| *plain == c || *shifted == c)
            .map(|(_, _, key)| *key);
    }
    Some(match keysym {
        0xff08 => 14,
        0xff09 | 0xfe20 => 15,
        0xff0d => 28,
        0xff13 => 119,
        0xff14 => 70,
        0xff1b => 1,
        0xff50 => 102,
        0xff51 => 105,
        0xff52 => 103,
        0xff53 => 106,
        0xff54 => 108,
        0xff55 => 104,
        0xff56 => 109,
        0xff57 => 107,
        0xff61 => 99,
        0xff63 => 110,
        0xff67 => 127,
        0xff7f => 69,
        0xff8d => 96,
        0xffaa => 55,
        0xffab => 78,
        0xffad => 74,
        0xffae => 83,
        0xffaf => 98,
        0xffb0 => 82,
        0xffb1 => 79,
        0xffb2 => 80,
        0xffb3 => 81,
        0xffb4 => 75,
        0xffb5 => 76,
        0xffb6 => 77,
        0xffb7 => 71,
        0xffb8 => 72,
        0xffb9 => 73,
        k @ 0xffbe..=0xffc7 => 59 + (k - 0xffbe) as u16,
        0xffc8 => 87,
        0xffc9 => 88,
        0xffe1 => 42,
        0xffe2 => 54,
        0xffe3 => 29,
        0xffe4 => 97,
        0xffe5 => 58,
        0xffe7 | 0xffeb => 125,
        0xffe8 | 0xffec => 126,
        0xffe9 => 56,
        0xffea | 0xfe03 => 100,
        0xffff => 111,
        _ => return None,
    })
}

/// The evdev key for a QEMU extended key event's code: an XT scancode, with
/// 0x80 set for the 0xe0-prefixed ones.
fn xt_to_key(code: u32) -> Option<u16> {
    match code {
        1..=0x58 => Some(code as u16),
        0x9c => Some(96),
        0x9d => Some(97),
        0xb5 => Some(98),
        0xb7 => Some(99),
        0xb8 => Some(100),
        0xc6 => Some(119),
        0xc7 => Some(102),
        0xc8 => Some(103),
        0xc9 => Some(104),
        0xcb => Some(105),
        0xcd => Some(106),
        0xcf => Some(107),
        0xd0 => Some(108),
        0xd1 => Some(109),
        0xd2 => Some(110),
        0xd3 => Some(111),
        0xdb => Some(125),
        0xdc => Some(126),
        0xdd => Some(127),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damage_is_kept_apart_until_there_is_too_much_of_it() {
        let mut dirty = Dirty::default();
        dirty.add(Rect::new(0, 0, 10, 10));
        dirty.add(Rect::new(2, 2, 3, 3));
        dirty.add(Rect::new(50, 50, 10, 10));
        assert_eq!(dirty.0.len(), 2);
        dirty.add(Rect::new(0, 0, 100, 100));
        assert_eq!(dirty.0, [Rect::new(0, 0, 100, 100)]);
        for i in 0..MAX_DIRTY as u32 {
            dirty.add(Rect::new(200 + i * 2, 0, 1, 1));
        }
        assert_eq!(dirty.0.len(), 1);
        assert_eq!(dirty.take(150, 150), [Rect::new(0, 0, 150, 100)]);
        assert!(dirty.is_empty());
    }

    #[test]
    fn pixels_are_written_in_the_client_s_format() {
        let mut out = Vec::new();
        PixelFormat::SERVER.put([1, 2, 3], &mut out);
        assert_eq!(out, [3, 2, 1, 0]);
        let rgb565 = PixelFormat {
            bits: 16,
            depth: 16,
            is_big_endian: true,
            is_true_colour: true,
            max: [31, 63, 31],
            shift: [11, 5, 0],
        };
        out.clear();
        rgb565.put([255, 0, 255], &mut out);
        assert_eq!(out, [0xf8, 0x1f]);
        out.clear();
        PixelFormat::SERVER.put_tight([1, 2, 3], &mut out);
        PixelFormat::SERVER.put_zrle([1, 2, 3], &mut out);
        assert_eq!(out, [1, 2, 3, 3, 2, 1]);
        assert_eq!(
            PixelFormat::parse(&PixelFormat::SERVER.to_bytes()),
            PixelFormat::SERVER
        );
    }

    #[test]
    fn keys_map_to_a_us_layout() {
        assert_eq!(keysym_to_key(u32::from(b'a')), Some(30));
        assert_eq!(keysym_to_key(u32::from(b'A')), Some(30));
        assert_eq!(keysym_to_key(u32::from(b'!')), Some(2));
        assert_eq!(keysym_to_key(0xff0d), Some(28));
        assert_eq!(keysym_to_key(0xffc9), Some(88));
        assert_eq!(keysym_to_key(0x20ac), None);
        assert_eq!(xt_to_key(0x1e), Some(30));
        assert_eq!(xt_to_key(0xc8), Some(103));
    }

    #[test]
    fn a_palette_holds_only_so_many_colours() {
        let pixels = [[0, 0, 0], [1, 1, 1], [0, 0, 0]];
        assert_eq!(
            palette(&pixels, 2),
            Some((vec![[0, 0, 0], [1, 1, 1]], vec![0, 1, 0]))
        );
        assert_eq!(palette(&pixels, 1), None);
    }

    #[test]
    fn rectangles_split_within_limits() {
        let parts = split(Rect::new(10, 10, 3000, 30), 2048, 21);
        assert_eq!(
            parts,
            [
                Rect::new(10, 10, 2048, 21),
                Rect::new(2058, 10, 952, 21),
                Rect::new(10, 31, 2048, 9),
                Rect::new(2058, 31, 952, 9),
            ]
        );
    }

    #[test]
    fn deflate_output_inflates_back() {
        use std::io::Read as _;
        let mut stream = Compress::new(Compression::new(6), true);
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut joined = deflate(&mut stream, &data);
        joined.extend(deflate(&mut stream, &data[..1000]));
        let mut inflated = Vec::new();
        flate2::read::ZlibDecoder::new(&joined[..])
            .read_to_end(&mut inflated)
            .ok();
        assert_eq!(inflated.len(), data.len() + 1000);
        assert_eq!(&inflated[..data.len()], &data[..]);
    }
}
