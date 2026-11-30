//! `burrow-h264 [--library PATH] [--encoder auto|openh264|vaapi|nvenc]`:
//! encodes a display's frames as H.264 for burrowd, over the socket on stdin.
//! See the library for the protocol.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Instant;

use backend::{Backend, Planes};
use burrow_h264::{Channel, Choice, Layout, Rect, Reply, Request};
use openh264_sys2::DynamicAPI;

mod backend;
mod encoder;
mod nvenc;
mod nvenc_sys;
mod va_sys;
mod vaapi;

fn main() -> ExitCode {
    let mut library = burrow_h264::LIBRARY.to_string();
    let mut choice = Choice::Auto;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.next()) {
            ("--library", Some(path)) => library = path,
            ("--encoder", Some(name)) => match name.parse() {
                Ok(named) => choice = named,
                Err(err) => {
                    eprintln!("burrow-h264: {err}");
                    return ExitCode::from(2);
                }
            },
            _ => {
                eprintln!(
                    "usage: burrow-h264 [--library PATH] [--encoder auto|openh264|vaapi|nvenc]"
                );
                return ExitCode::from(2);
            }
        }
    }
    // SAFETY: burrowd starts the helper with its socket as stdin, which
    // nothing else in this process reads.
    let stream = unsafe { UnixStream::from_raw_fd(0) };
    let mut channel = Channel::new(stream);
    let (encoder, described) = match open(choice, &library) {
        Ok(opened) => opened,
        Err(why) => {
            let _ = channel.send_reply(&Reply::Failed(why));
            return ExitCode::FAILURE;
        }
    };
    if channel.send_reply(&Reply::Ready(described)).is_err() {
        return ExitCode::FAILURE;
    }
    match serve(&mut channel, encoder, &library) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("burrow-h264: {err}");
            ExitCode::FAILURE
        }
    }
}

/// The encoder `choice` names, falling back to OpenH264, and a description
/// of it for burrowd's log.
fn open(choice: Choice, library: &str) -> Result<(Box<dyn Backend>, String), String> {
    let mut passed = Vec::new();
    if matches!(choice, Choice::Auto | Choice::Nvenc) {
        match nvenc::Nvenc::open() {
            Ok(nvenc) => return Ok((Box::new(nvenc), "nvenc".into())),
            Err(err) => passed.push(format!("nvenc: {err}")),
        }
    }
    if matches!(choice, Choice::Auto | Choice::Vaapi) {
        match vaapi::Vaapi::open(None) {
            Ok(vaapi) => return Ok((Box::new(vaapi), "vaapi".into())),
            Err(err) => passed.push(format!("vaapi: {err}")),
        }
    }
    let openh264 = openh264(library).map_err(|err| {
        passed.push(format!("openh264: {err}"));
        format!("no encoder opened ({})", passed.join("; "))
    })?;
    let described = match passed.is_empty() {
        true => "openh264".to_string(),
        false => format!("openh264, since {}", passed.join("; ")),
    };
    Ok((openh264, described))
}

fn openh264(library: &str) -> Result<Box<dyn Backend>, String> {
    let api = DynamicAPI::from_blob_path(library)
        .map_err(|err| format!("Cisco's OpenH264 binary did not load from {library}: {err}"))?;
    let encoder = encoder::Encoder::new(api).map_err(|err| err.to_string())?;
    Ok(Box::new(encoder))
}

fn serve(
    channel: &mut Channel,
    mut encoder: Box<dyn Backend>,
    library: &str,
) -> std::io::Result<()> {
    let mut picture: Option<Picture> = None;
    let started = Instant::now();
    loop {
        match channel.recv_request()? {
            (Request::Frame(layout), Some(fd)) => {
                picture = Some(Picture::new(Mapping::new(fd, layout)?));
            }
            (Request::Frame(_), None) => unreachable!("recv_request pairs a frame with its fd"),
            (
                Request::Encode {
                    is_key,
                    bitrate,
                    damage,
                },
                _,
            ) => {
                let Some(picture) = picture.as_mut() else {
                    channel.send_reply(&Reply::Encoded {
                        is_key: false,
                        data: Vec::new(),
                    })?;
                    continue;
                };
                picture.update(&damage);
                let planes = Planes {
                    width: picture.width,
                    height: picture.height,
                    y: &picture.y,
                    u: &picture.u,
                    v: &picture.v,
                };
                let at = started.elapsed().as_millis() as i64;
                let is_key = is_key || picture.is_new;
                let encoded = match encoder.encode(&planes, at, is_key, bitrate) {
                    Ok(encoded) => encoded,
                    // A GPU encoder that fails hands over to OpenH264, which
                    // starts again with a keyframe.
                    Err(err) if encoder.name() != "openh264" => {
                        eprintln!(
                            "burrow-h264: {} failed, using openh264: {err}",
                            encoder.name()
                        );
                        encoder = openh264(library).map_err(std::io::Error::other)?;
                        encoder.encode(&planes, at, true, bitrate)?
                    }
                    Err(err) => return Err(err),
                };
                if encoded.is_key {
                    picture.is_new = false;
                }
                channel.send_reply(&Reply::Encoded {
                    is_key: encoded.is_key,
                    data: encoded.data,
                })?;
            }
        }
    }
}

/// A frame's memfd, mapped read-only.
struct Mapping {
    ptr: *const u8,
    len: usize,
    layout: Layout,
    _fd: OwnedFd,
}

impl Mapping {
    fn new(fd: OwnedFd, layout: Layout) -> std::io::Result<Self> {
        // SAFETY: fstat fills a plain struct.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is a live descriptor and stat a valid out-pointer.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let len = usize::try_from(stat.st_size).unwrap_or(0);
        let needed = u64::from(layout.offset)
            + u64::from(layout.stride) * u64::from(layout.height.saturating_sub(1))
            + u64::from(layout.width) * 4;
        if !burrow_display::is_valid_mode(layout.width, layout.height)
            || u64::from(layout.width) * 4 > u64::from(layout.stride)
            || needed > len as u64
            || layout.rgb.iter().any(|at| *at > 3)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("a {len}-byte frame cannot hold {layout:?}"),
            ));
        }
        // SAFETY: mapping a descriptor read-only and shared; the result is
        // checked before use.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            ptr: ptr.cast(),
            len,
            layout,
            _fd: fd,
        })
    }

    /// Row `y` of the visible frame, `width` pixels of four bytes.
    fn row(&self, y: u32) -> &[u8] {
        let start = self.layout.offset as usize + y as usize * self.layout.stride as usize;
        // SAFETY: `new` checked that every visible row lies inside the
        // mapping. The device may write the bytes as they are read, which
        // can tear a frame but never reads outside it.
        unsafe { std::slice::from_raw_parts(self.ptr.add(start), self.layout.width as usize * 4) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: unmapping exactly the mapping `new` made.
        unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len) };
    }
}

/// The frame as I420 at even dimensions, the odd last row or column
/// repeated, kept up to date from damage.
struct Picture {
    source: Mapping,
    width: usize,
    height: usize,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
    is_new: bool,
}

impl Picture {
    fn new(source: Mapping) -> Self {
        let width = source.layout.width.next_multiple_of(2) as usize;
        let height = source.layout.height.next_multiple_of(2) as usize;
        let mut picture = Self {
            source,
            width,
            height,
            y: vec![0; width * height],
            u: vec![128; width * height / 4],
            v: vec![128; width * height / 4],
            is_new: true,
        };
        let (w, h) = (picture.source.layout.width, picture.source.layout.height);
        picture.convert(Rect::new(0, 0, w, h));
        picture
    }

    fn update(&mut self, damage: &[Rect]) {
        let (w, h) = (self.source.layout.width, self.source.layout.height);
        let whole = Rect::new(0, 0, w, h);
        for rect in damage.iter().filter_map(|rect| rect.intersect(&whole)) {
            self.convert(rect);
        }
    }

    /// Converts `rect`, widened to whole 2x2 blocks, with BT.709 limited
    /// range coefficients, as the stream's VUI says.
    fn convert(&mut self, rect: Rect) {
        let layout = self.source.layout;
        let x0 = (rect.x & !1) as usize;
        let y0 = (rect.y & !1) as usize;
        let x1 = ((rect.x + rect.width) as usize)
            .next_multiple_of(2)
            .min(self.width);
        let y1 = ((rect.y + rect.height) as usize)
            .next_multiple_of(2)
            .min(self.height);
        let [r, g, b] = layout.rgb.map(usize::from);
        let last_x = layout.width as usize - 1;
        let last_y = layout.height - 1;
        let chroma_width = self.width / 2;
        for by in (y0..y1).step_by(2) {
            let rows = [
                self.source.row((by as u32).min(last_y)),
                self.source.row((by as u32 + 1).min(last_y)),
            ];
            for bx in (x0..x1).step_by(2) {
                let (mut sr, mut sg, mut sb) = (0i32, 0i32, 0i32);
                for (dy, row) in rows.iter().enumerate() {
                    for dx in 0..2 {
                        let at = (bx + dx).min(last_x) * 4;
                        let px = &row[at..at + 4];
                        let (pr, pg, pb) = (i32::from(px[r]), i32::from(px[g]), i32::from(px[b]));
                        self.y[(by + dy) * self.width + bx + dx] =
                            (((47 * pr + 157 * pg + 16 * pb + 128) >> 8) + 16) as u8;
                        sr += pr;
                        sg += pg;
                        sb += pb;
                    }
                }
                let at = (by / 2) * chroma_width + bx / 2;
                self.u[at] = (((-26 * sr - 87 * sg + 112 * sb + 512) >> 10) + 128) as u8;
                self.v[at] = (((112 * sr - 102 * sg - 10 * sb + 512) >> 10) + 128) as u8;
            }
        }
    }
}
