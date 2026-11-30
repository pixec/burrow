//! The protocol between burrowd and `burrow-h264`, its H.264 encoder helper.
//!
//! burrowd is a static binary and cannot load a shared library, so encoding
//! runs in this helper, which loads an encoder at start: NVENC or VA-API on a
//! GPU when one is usable, and Cisco's prebuilt OpenH264 otherwise. The
//! two talk over a Unix stream socket on the helper's stdin. burrowd passes
//! the display's frame memfd once per mode, and asks for one encode at a
//! time with the parts of the frame that changed; the helper reads the
//! pixels from its own read-only mapping and answers with an H.264 access
//! unit in Annex B form.
//!
//! Each message is a little-endian u32 length, then a tag byte and its body.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

pub use burrow_display::Rect;

/// Where the node image installs Cisco's OpenH264 binary.
pub const LIBRARY: &str = "/usr/local/lib/burrow/libopenh264.so";

/// Which encoder the helper uses. Whatever is chosen, OpenH264 takes over
/// when it fails to open or to encode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Choice {
    /// NVENC, else VA-API, else OpenH264.
    #[default]
    Auto,
    OpenH264,
    Vaapi,
    Nvenc,
}

impl Choice {
    pub fn as_str(self) -> &'static str {
        match self {
            Choice::Auto => "auto",
            Choice::OpenH264 => "openh264",
            Choice::Vaapi => "vaapi",
            Choice::Nvenc => "nvenc",
        }
    }
}

impl std::str::FromStr for Choice {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        [Choice::Auto, Choice::OpenH264, Choice::Vaapi, Choice::Nvenc]
            .into_iter()
            .find(|choice| choice.as_str() == s)
            .ok_or_else(|| format!("{s:?} is not auto, openh264, vaapi or nvenc"))
    }
}

/// The largest message either side accepts.
const MAX_MESSAGE: usize = 64 << 20;
/// The most damage rectangles one encode carries.
pub const MAX_DAMAGE: usize = 64;

/// How a frame lies in its memfd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub offset: u32,
    /// The byte offsets of red, green and blue within a four-byte pixel.
    pub rgb: [u8; 3],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A new frame, sent with its memfd. Its first encode is a keyframe.
    Frame(Layout),
    Encode {
        is_key: bool,
        /// Target bits per second.
        bitrate: u32,
        damage: Vec<Rect>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// An encoder opened and the helper is ready for frames. Says which,
    /// and why any preferred to it did not open.
    Ready(String),
    /// The helper cannot encode, and why.
    Failed(String),
    Encoded {
        is_key: bool,
        data: Vec<u8>,
    },
}

const REQ_FRAME: u8 = 1;
const REQ_ENCODE: u8 = 2;
const REP_READY: u8 = 1;
const REP_FAILED: u8 = 2;
const REP_ENCODED: u8 = 3;

impl Request {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![0; 4];
        match self {
            Request::Frame(layout) => {
                out.push(REQ_FRAME);
                for value in [layout.width, layout.height, layout.stride, layout.offset] {
                    out.extend_from_slice(&value.to_le_bytes());
                }
                out.extend_from_slice(&layout.rgb);
            }
            Request::Encode {
                is_key,
                bitrate,
                damage,
            } => {
                out.push(REQ_ENCODE);
                out.push(u8::from(*is_key));
                out.extend_from_slice(&bitrate.to_le_bytes());
                let damage = &damage[..damage.len().min(MAX_DAMAGE)];
                out.push(damage.len() as u8);
                for rect in damage {
                    for value in [rect.x, rect.y, rect.width, rect.height] {
                        out.extend_from_slice(&value.to_le_bytes());
                    }
                }
            }
        }
        finish(out)
    }

    fn decode(body: &[u8]) -> io::Result<Self> {
        let mut r = Reader(body);
        Ok(match r.u8()? {
            REQ_FRAME => Request::Frame(Layout {
                width: r.u32()?,
                height: r.u32()?,
                stride: r.u32()?,
                offset: r.u32()?,
                rgb: [r.u8()?, r.u8()?, r.u8()?],
            }),
            REQ_ENCODE => {
                let is_key = r.u8()? != 0;
                let bitrate = r.u32()?;
                let count = usize::from(r.u8()?);
                if count > MAX_DAMAGE {
                    return Err(invalid("too much damage in one encode"));
                }
                let mut damage = Vec::with_capacity(count);
                for _ in 0..count {
                    damage.push(Rect::new(r.u32()?, r.u32()?, r.u32()?, r.u32()?));
                }
                Request::Encode {
                    is_key,
                    bitrate,
                    damage,
                }
            }
            tag => return Err(invalid(&format!("unknown request {tag}"))),
        })
    }
}

impl Reply {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![0; 4];
        match self {
            Reply::Ready(encoder) => {
                out.push(REP_READY);
                out.extend_from_slice(encoder.as_bytes());
            }
            Reply::Failed(why) => {
                out.push(REP_FAILED);
                out.extend_from_slice(why.as_bytes());
            }
            Reply::Encoded { is_key, data } => {
                out.push(REP_ENCODED);
                out.push(u8::from(*is_key));
                out.extend_from_slice(data);
            }
        }
        finish(out)
    }

    fn decode(body: &[u8]) -> io::Result<Self> {
        let mut r = Reader(body);
        Ok(match r.u8()? {
            REP_READY => Reply::Ready(String::from_utf8_lossy(r.0).into_owned()),
            REP_FAILED => Reply::Failed(String::from_utf8_lossy(r.0).into_owned()),
            REP_ENCODED => Reply::Encoded {
                is_key: r.u8()? != 0,
                data: r.0.to_vec(),
            },
            tag => return Err(invalid(&format!("unknown reply {tag}"))),
        })
    }
}

fn finish(mut out: Vec<u8>) -> Vec<u8> {
    let len = (out.len() - 4) as u32;
    out[..4].copy_from_slice(&len.to_le_bytes());
    out
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or_else(|| invalid("a message ended early"))?;
        self.0 = rest;
        Ok(*head)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take::<1>()?[0])
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take()?))
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// One end of the socket between burrowd and the helper.
pub struct Channel {
    stream: UnixStream,
    buf: Vec<u8>,
    fds: VecDeque<OwnedFd>,
}

impl Channel {
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            fds: VecDeque::new(),
        }
    }

    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    pub fn send_request(&self, request: &Request, fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
        burrow_display::fdpass::send(&self.stream, &request.encode(), fd)
    }

    pub fn send_reply(&self, reply: &Reply) -> io::Result<()> {
        burrow_display::fdpass::send(&self.stream, &reply.encode(), None)
    }

    /// The next request, with the descriptor a frame came with.
    pub fn recv_request(&mut self) -> io::Result<(Request, Option<OwnedFd>)> {
        let body = self.next()?;
        let request = Request::decode(&body)?;
        let fd = match request {
            Request::Frame(_) => Some(
                self.fds
                    .pop_front()
                    .ok_or_else(|| invalid("a frame came without its memfd"))?,
            ),
            Request::Encode { .. } => None,
        };
        Ok((request, fd))
    }

    pub fn recv_reply(&mut self) -> io::Result<Reply> {
        Reply::decode(&self.next()?)
    }

    fn next(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(len) = self.buf.first_chunk::<4>().map(|b| u32::from_le_bytes(*b)) {
                let len = len as usize;
                if len > MAX_MESSAGE {
                    return Err(invalid("a message too large to accept"));
                }
                if self.buf.len() >= 4 + len {
                    let body = self.buf[4..4 + len].to_vec();
                    self.buf.drain(..4 + len);
                    return Ok(body);
                }
            }
            let mut chunk = [0u8; 64 * 1024];
            let n = burrow_display::fdpass::recv(&self.stream, &mut chunk, &mut self.fds)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_survive_the_socket() {
        let (a, b) = UnixStream::pair().unwrap();
        let (a, mut b) = (Channel::new(a), Channel::new(b));
        let layout = Layout {
            width: 1280,
            height: 800,
            stride: 5120,
            offset: 0,
            rgb: [2, 1, 0],
        };
        let file = std::fs::File::open("/dev/null").unwrap();
        a.send_request(
            &Request::Frame(layout),
            Some(std::os::fd::AsFd::as_fd(&file)),
        )
        .unwrap();
        let encode = Request::Encode {
            is_key: true,
            bitrate: 4_000_000,
            damage: vec![Rect::new(1, 2, 3, 4)],
        };
        a.send_request(&encode, None).unwrap();
        let (got, fd) = b.recv_request().unwrap();
        assert_eq!(got, Request::Frame(layout));
        assert!(fd.is_some());
        let (got, fd) = b.recv_request().unwrap();
        assert_eq!(got, encode);
        assert!(fd.is_none());

        let encoded = Reply::Encoded {
            is_key: false,
            data: vec![0, 0, 0, 1, 0x65],
        };
        b.send_reply(&Reply::Ready("vaapi".into())).unwrap();
        b.send_reply(&encoded).unwrap();
        b.send_reply(&Reply::Failed("no library".into())).unwrap();
        let mut a = a;
        assert_eq!(a.recv_reply().unwrap(), Reply::Ready("vaapi".into()));
        assert_eq!(a.recv_reply().unwrap(), encoded);
        assert_eq!(a.recv_reply().unwrap(), Reply::Failed("no library".into()));
    }

    #[test]
    fn encoder_choices_read_back() {
        for choice in [Choice::Auto, Choice::OpenH264, Choice::Vaapi, Choice::Nvenc] {
            assert_eq!(choice.as_str().parse(), Ok(choice));
        }
        assert!("x264".parse::<Choice>().is_err());
    }

    #[test]
    fn a_truncated_message_is_refused() {
        assert!(Request::decode(&[REQ_FRAME, 1, 2]).is_err());
        assert!(Request::decode(&[REQ_ENCODE, 0, 0, 0, 0, 0, 200]).is_err());
        assert!(Reply::decode(&[9]).is_err());
    }
}
