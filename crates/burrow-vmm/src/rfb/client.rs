//! The RFB client a display reads a VNC server through: Virtualization.framework's
//! over TCP for a macOS guest, QEMU's over a Unix socket.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use burrow_display::Rect;

const NO_AUTHENTICATION: u8 = 1;
#[cfg(target_os = "macos")]
const VNC_AUTHENTICATION: u8 = 2;
const RAW: i32 = 0;
const DESKTOP_SIZE: i32 = -223;
const EXTENDED_DESKTOP_SIZE: i32 = -308;

/// A connection to a VNC server.
pub(crate) enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Stream {
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(match self {
            Self::Tcp(stream) => Self::Tcp(stream.try_clone()?),
            Self::Unix(stream) => Self::Unix(stream.try_clone()?),
        })
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.shutdown(how),
            Self::Unix(stream) => stream.shutdown(how),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_read_timeout(timeout),
            Self::Unix(stream) => stream.set_read_timeout(timeout),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            Self::Unix(stream) => stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            Self::Unix(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Unix(stream) => stream.flush(),
        }
    }
}

/// How a server is logged in to.
pub(crate) enum Login {
    /// No authentication, for a server only this node can reach.
    Open,
    /// VNC authentication with a password made for this node alone, which
    /// only a macOS guest's server asks for.
    #[cfg(target_os = "macos")]
    Password([u8; 8]),
}

/// One message's worth of what the server sent.
pub(crate) enum Piece<'a> {
    /// The framebuffer is now this size; its pixels follow as rectangles.
    Size(u32, u32),
    /// The pixels of a rectangle, four bytes each, blue first.
    Pixels(Rect, &'a [u8]),
}

/// The reading half of a connection to the server.
pub(crate) struct Reader {
    stream: Stream,
    buf: Vec<u8>,
    timeout: Option<Duration>,
}

/// The writing half: update requests and input.
pub(crate) struct Writer(Stream);

/// Logs in to the server on `stream`, taking frames as 32-bit pixels laid
/// out as the display device's B8G8R8X8. `is_resizable` asks for the
/// extended desktop size, through which [`Writer::set_size`] reaches the
/// guest. Nothing is sent until asked for.
pub(crate) fn connect(
    mut stream: Stream,
    login: &Login,
    is_resizable: bool,
) -> io::Result<(Reader, Writer, (u32, u32))> {
    let mut version = [0u8; 12];
    stream.read_exact(&mut version)?;
    if !version.starts_with(b"RFB 003.") {
        return Err(invalid("the VNC server speaks no RFB 3"));
    }
    stream.write_all(b"RFB 003.008\n")?;
    let count = read_u8(&mut stream)?;
    if count == 0 {
        return Err(io::Error::other(format!(
            "the VNC server refused the connection: {}",
            read_reason(&mut stream)?
        )));
    }
    let mut types = vec![0u8; usize::from(count)];
    stream.read_exact(&mut types)?;
    match login {
        Login::Open => {
            if !types.contains(&NO_AUTHENTICATION) {
                return Err(invalid("the VNC server asks for authentication"));
            }
            stream.write_all(&[NO_AUTHENTICATION])?;
        }
        #[cfg(target_os = "macos")]
        Login::Password(password) => {
            if !types.contains(&VNC_AUTHENTICATION) {
                return Err(invalid("the VNC server offers no password authentication"));
            }
            stream.write_all(&[VNC_AUTHENTICATION])?;
            let mut challenge = [0u8; 16];
            stream.read_exact(&mut challenge)?;
            stream.write_all(&respond(password, challenge))?;
        }
    }
    if read_u32(&mut stream)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the VNC server refused the login: {}",
                read_reason(&mut stream)?
            ),
        ));
    }
    stream.write_all(&[1])?;
    let mut init = [0u8; 24];
    stream.read_exact(&mut init)?;
    let size = (
        u32::from(u16::from_be_bytes([init[0], init[1]])),
        u32::from(u16::from_be_bytes([init[2], init[3]])),
    );
    let name_len = u32::from_be_bytes([init[20], init[21], init[22], init[23]]);
    io::copy(
        &mut (&mut stream).take(u64::from(name_len)),
        &mut io::sink(),
    )?;
    let mut encodings = vec![RAW, DESKTOP_SIZE];
    if is_resizable {
        encodings.push(EXTENDED_DESKTOP_SIZE);
    }
    let mut setup = vec![
        0u8, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
    ];
    setup.extend_from_slice(&[2, 0]);
    setup.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
    for encoding in encodings {
        setup.extend_from_slice(&encoding.to_be_bytes());
    }
    stream.write_all(&setup)?;
    let writer = Writer(stream.try_clone()?);
    Ok((
        Reader {
            stream,
            buf: Vec::new(),
            timeout: None,
        },
        writer,
        size,
    ))
}

impl Reader {
    /// Reads the server's next message, handing each part of a framebuffer
    /// update to `each`. Says whether it was an update.
    pub fn next(&mut self, mut each: impl FnMut(Piece<'_>)) -> io::Result<bool> {
        let stream = &mut self.stream;
        stream.set_read_timeout(self.timeout)?;
        let kind = read_u8(stream);
        stream.set_read_timeout(None)?;
        match kind? {
            0 => {
                let mut header = [0u8; 3];
                stream.read_exact(&mut header)?;
                for _ in 0..u16::from_be_bytes([header[1], header[2]]) {
                    let mut rect = [0u8; 12];
                    stream.read_exact(&mut rect)?;
                    let at = |i: usize| u32::from(u16::from_be_bytes([rect[i], rect[i + 1]]));
                    let (x, y, width, height) = (at(0), at(2), at(4), at(6));
                    match i32::from_be_bytes([rect[8], rect[9], rect[10], rect[11]]) {
                        RAW => {
                            self.buf.resize(width as usize * height as usize * 4, 0);
                            stream.read_exact(&mut self.buf)?;
                            each(Piece::Pixels(Rect::new(x, y, width, height), &self.buf));
                        }
                        DESKTOP_SIZE => each(Piece::Size(width, height)),
                        EXTENDED_DESKTOP_SIZE => {
                            let mut screens = [0u8; 4];
                            stream.read_exact(&mut screens)?;
                            io::copy(
                                &mut (&mut *stream).take(u64::from(screens[0]) * 16),
                                &mut io::sink(),
                            )?;
                            // A refused or failed request from this client
                            // carries the size unchanged.
                            each(Piece::Size(width, height));
                        }
                        other => {
                            return Err(invalid(&format!(
                                "the VNC server sent encoding {other}, which was not asked for"
                            )));
                        }
                    }
                }
                Ok(true)
            }
            1 => {
                let mut header = [0u8; 5];
                stream.read_exact(&mut header)?;
                let colours = u16::from_be_bytes([header[3], header[4]]);
                io::copy(
                    &mut (&mut *stream).take(u64::from(colours) * 6),
                    &mut io::sink(),
                )?;
                Ok(false)
            }
            2 => Ok(false),
            3 => {
                let mut header = [0u8; 7];
                stream.read_exact(&mut header)?;
                let len = u32::from_be_bytes([header[3], header[4], header[5], header[6]]);
                io::copy(&mut (&mut *stream).take(u64::from(len)), &mut io::sink())?;
                Ok(false)
            }
            other => Err(invalid(&format!("unknown VNC server message {other}"))),
        }
    }

    /// How long [`Self::next`] waits for a message to begin; once one has,
    /// it is read whole.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout;
    }

    /// The connection, for shutting it down from elsewhere.
    pub fn connection(&self) -> io::Result<Stream> {
        self.stream.try_clone()
    }
}

impl Writer {
    /// Asks for the parts of a framebuffer of `size` that change from now
    /// on, or for all of it.
    pub fn request(&mut self, is_incremental: bool, (width, height): (u32, u32)) -> io::Result<()> {
        let mut message = vec![3, u8::from(is_incremental), 0, 0, 0, 0];
        message.extend_from_slice(&(width as u16).to_be_bytes());
        message.extend_from_slice(&(height as u16).to_be_bytes());
        self.0.write_all(&message)
    }

    pub fn key(&mut self, is_down: bool, keysym: u32) -> io::Result<()> {
        let mut message = vec![4, u8::from(is_down), 0, 0];
        message.extend_from_slice(&keysym.to_be_bytes());
        self.0.write_all(&message)
    }

    /// The pointer at `x`, `y` in framebuffer pixels with the buttons in
    /// `mask` held, bit 0 the left.
    pub fn pointer(&mut self, mask: u8, x: u16, y: u16) -> io::Result<()> {
        let mut message = vec![5, mask];
        message.extend_from_slice(&x.to_be_bytes());
        message.extend_from_slice(&y.to_be_bytes());
        self.0.write_all(&message)
    }

    /// Asks the server for a framebuffer of `width` x `height` on one
    /// screen, which a server that can passes to the guest's display.
    pub fn set_size(&mut self, width: u32, height: u32) -> io::Result<()> {
        let mut message = vec![251, 0];
        message.extend_from_slice(&(width as u16).to_be_bytes());
        message.extend_from_slice(&(height as u16).to_be_bytes());
        message.extend_from_slice(&[1, 0]);
        message.extend_from_slice(&0u32.to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0]);
        message.extend_from_slice(&(width as u16).to_be_bytes());
        message.extend_from_slice(&(height as u16).to_be_bytes());
        message.extend_from_slice(&0u32.to_be_bytes());
        self.0.write_all(&message)
    }
}

/// The challenge encrypted with DES under the password, each key byte's bits
/// reversed, as VNC authentication has it.
#[cfg(target_os = "macos")]
fn respond(password: &[u8; 8], mut challenge: [u8; 16]) -> [u8; 16] {
    use des::cipher::{BlockEncrypt, KeyInit};
    let key = password.map(u8::reverse_bits);
    let cipher = des::Des::new_from_slice(&key).expect("an eight-byte key");
    for block in challenge.as_chunks_mut::<8>().0 {
        cipher.encrypt_block(block.into());
    }
    challenge
}

fn read_u8(stream: &mut Stream) -> io::Result<u8> {
    let mut byte = [0u8];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn read_u32(stream: &mut Stream) -> io::Result<u32> {
    let mut word = [0u8; 4];
    stream.read_exact(&mut word)?;
    Ok(u32::from_be_bytes(word))
}

fn read_reason(stream: &mut Stream) -> io::Result<String> {
    let len = read_u32(stream)?.min(4096);
    let mut reason = vec![0u8; len as usize];
    stream.read_exact(&mut reason)?;
    Ok(String::from_utf8_lossy(&reason).into_owned())
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An open server is logged in to, asked for raw pixels and both
    /// desktop size encodings, and its size changes are read back as sizes.
    #[test]
    fn an_open_server_is_logged_in_to_and_its_size_changes_read() {
        let (mut server, client) = UnixStream::pair().unwrap();
        let serving = std::thread::spawn(move || {
            server.write_all(b"RFB 003.008\n").unwrap();
            let mut version = [0u8; 12];
            server.read_exact(&mut version).unwrap();
            server.write_all(&[1, NO_AUTHENTICATION]).unwrap();
            let mut chosen = [0u8; 1];
            server.read_exact(&mut chosen).unwrap();
            assert_eq!(chosen[0], NO_AUTHENTICATION);
            server.write_all(&0u32.to_be_bytes()).unwrap();
            let mut shared = [0u8; 1];
            server.read_exact(&mut shared).unwrap();
            let mut init = vec![0u8; 24];
            init[..4].copy_from_slice(&[2, 128, 1, 224]);
            init[20..24].copy_from_slice(&4u32.to_be_bytes());
            server.write_all(&init).unwrap();
            server.write_all(b"QEMU").unwrap();
            let mut setup = [0u8; 20 + 4 + 12];
            server.read_exact(&mut setup).unwrap();
            assert_eq!(&setup[20..24], &[2, 0, 0, 3]);
            assert_eq!(&setup[32..36], &EXTENDED_DESKTOP_SIZE.to_be_bytes());
            let mut update = vec![0u8, 0, 0, 1];
            update.extend_from_slice(&[0, 0, 0, 0, 3, 32, 2, 88]);
            update.extend_from_slice(&EXTENDED_DESKTOP_SIZE.to_be_bytes());
            update.extend_from_slice(&[1, 0, 0, 0]);
            update.extend_from_slice(&[0u8; 16]);
            server.write_all(&update).unwrap();
            // Held open until the client is done: macOS refuses a read
            // timeout on a socket whose peer has gone.
            let _ = server.read(&mut [0u8; 1]);
        });
        let (mut reader, writer, size) = connect(Stream::Unix(client), &Login::Open, true).unwrap();
        assert_eq!(size, (640, 480));
        let mut sizes = Vec::new();
        let is_update = reader
            .next(|piece| {
                if let Piece::Size(width, height) = piece {
                    sizes.push((width, height));
                }
            })
            .unwrap();
        assert!(is_update);
        assert_eq!(sizes, [(800, 600)]);
        drop((reader, writer));
        serving.join().unwrap();
    }
}
