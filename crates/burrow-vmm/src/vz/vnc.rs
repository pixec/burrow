//! Virtualization.framework's own VNC server for a machine, `_VZVNCServer`,
//! as `tart --vnc-experimental` runs it, and the RFB client a display reads
//! it through.
//!
//! The server is private API reached by name. It listens on every address
//! and takes no address to bind to, so once it listens its socket is bound to
//! the loopback interface, which drops a connection arriving on any other,
//! and it asks every client for a password made for it alone.

use std::io::{self, Read as _, Write as _};
use std::net::TcpStream;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use burrow_display::Rect;
use des::cipher::{BlockEncrypt, KeyInit};
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::msg_send;
use objc2::rc::{Allocated, Retained};
use objc2::runtime::{AnyClass, AnyObject};
use objc2_foundation::NSString;
use objc2_virtualization::VZVirtualMachine;

use super::OnQueue;

const IP_BOUND_IF: libc::c_int = 25;
const IPV6_BOUND_IF: libc::c_int = 125;
/// How long the server may take to say which port it took.
const LISTEN_TIMEOUT: Duration = Duration::from_secs(5);
const VNC_AUTHENTICATION: u8 = 2;

/// A running server for one machine. Stopped when dropped.
pub(super) struct Server {
    object: OnQueue<Retained<AnyObject>>,
    pub port: u16,
    pub password: [u8; 8],
    _queue: DispatchRetained<DispatchQueue>,
}

impl Server {
    /// Serves `vm`, a machine on `machine_queue`.
    pub fn start(
        vm: &OnQueue<Retained<VZVirtualMachine>>,
        machine_queue: &DispatchQueue,
    ) -> io::Result<Self> {
        let password = password()?;
        let queue = DispatchQueue::new("burrow.vz.vnc", None);
        let (tx, rx) = std::sync::mpsc::channel();
        let vm = OnQueue(vm.get().clone());
        let server_queue = OnQueue(queue.clone());
        let text = String::from_utf8_lossy(&password).into_owned();
        machine_queue.exec_async(move || {
            let made = (|| unsafe {
                let security = AnyClass::get(c"_VZVNCAuthenticationSecurityConfiguration")?;
                let security: Allocated<AnyObject> = msg_send![security, alloc];
                let security: Retained<AnyObject> =
                    msg_send![security, initWithPassword: &*NSString::from_str(&text)];
                let class = AnyClass::get(c"_VZVNCServer")?;
                let server: Allocated<AnyObject> = msg_send![class, alloc];
                let server: Retained<AnyObject> = msg_send![
                    server,
                    initWithPort: 0u16,
                    queue: &**server_queue.get(),
                    securityConfiguration: &*security
                ];
                let _: () = msg_send![&server, setVirtualMachine: &**vm.get()];
                let _: () = msg_send![&server, start];
                Some(server)
            })();
            let _ = tx.send(made.map(OnQueue));
        });
        let object = rx
            .recv()
            .map_err(|_| io::Error::other("the machine's queue dropped the VNC server"))?
            .ok_or_else(|| {
                io::Error::other("this macOS has no VNC server in Virtualization.framework")
            })?;
        let deadline = Instant::now() + LISTEN_TIMEOUT;
        let port = loop {
            let port: u16 = unsafe { msg_send![&**object.get(), port] };
            if port != 0 {
                break port;
            }
            if Instant::now() >= deadline {
                stop(&object);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the VNC server did not start listening",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let server = Self {
            object,
            port,
            password,
            _queue: queue,
        };
        if bind_to_loopback(port)? == 0 {
            return Err(io::Error::other(
                "the VNC server's listening socket was not found to bind to loopback",
            ));
        }
        Ok(server)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        stop(&self.object);
    }
}

fn stop(object: &OnQueue<Retained<AnyObject>>) {
    let _: () = unsafe { msg_send![&**object.get(), stop] };
}

/// Eight printable characters from the kernel's generator: as much of a
/// password as VNC authentication reads.
fn password() -> io::Result<[u8; 8]> {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.map(|b| CHARS[usize::from(b) % CHARS.len()]))
}

/// Binds every socket of this process listening on `port` to the loopback
/// interface, and says how many there were.
fn bind_to_loopback(port: u16) -> io::Result<usize> {
    let loopback = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    if loopback == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut bound = 0;
    let most = unsafe { libc::getdtablesize() };
    for fd in 0..most {
        let Some(family) = listening_family(fd, port) else {
            continue;
        };
        let (level, option) = match family {
            libc::AF_INET => (libc::IPPROTO_IP, IP_BOUND_IF),
            _ => (libc::IPPROTO_IPV6, IPV6_BOUND_IF),
        };
        let set = unsafe {
            libc::setsockopt(
                fd,
                level,
                option,
                (&raw const loopback).cast(),
                std::mem::size_of_val(&loopback) as libc::socklen_t,
            )
        };
        if set != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut held: libc::c_uint = 0;
        let mut len = std::mem::size_of_val(&held) as libc::socklen_t;
        let read = unsafe { libc::getsockopt(fd, level, option, (&raw mut held).cast(), &mut len) };
        if read != 0 || held != loopback {
            return Err(io::Error::other(
                "the VNC server's socket did not stay bound to loopback",
            ));
        }
        bound += 1;
    }
    Ok(bound)
}

/// The address family of `fd` if it is an IP socket bound to `port`.
fn listening_family(fd: RawFd, port: u16) -> Option<libc::c_int> {
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&address) as libc::socklen_t;
    if unsafe { libc::getsockname(fd, (&raw mut address).cast(), &mut len) } != 0 {
        return None;
    }
    let (family, bound) = match libc::c_int::from(address.ss_family) {
        libc::AF_INET => {
            let v4 = unsafe { &*(&raw const address).cast::<libc::sockaddr_in>() };
            (libc::AF_INET, u16::from_be(v4.sin_port))
        }
        libc::AF_INET6 => {
            let v6 = unsafe { &*(&raw const address).cast::<libc::sockaddr_in6>() };
            (libc::AF_INET6, u16::from_be(v6.sin6_port))
        }
        _ => return None,
    };
    (bound == port).then_some(family)
}

/// One message's worth of what the server sent.
pub(super) enum Piece<'a> {
    /// The framebuffer is now this size; its pixels follow as rectangles.
    Size(u32, u32),
    /// The pixels of a rectangle, four bytes each, blue first.
    Pixels(Rect, &'a [u8]),
}

/// The reading half of a connection to the server.
pub(super) struct Reader {
    stream: TcpStream,
    buf: Vec<u8>,
    timeout: Option<Duration>,
}

/// The writing half: update requests and input.
pub(super) struct Writer(TcpStream);

/// Connects to the server and authenticates, taking frames as 32-bit pixels
/// laid out as the display device's B8G8R8X8. Nothing is sent until asked
/// for.
pub(super) fn connect(server: &Server) -> io::Result<(Reader, Writer, (u32, u32))> {
    let mut stream = TcpStream::connect(("127.0.0.1", server.port))?;
    stream.set_nodelay(true)?;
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
    if !types.contains(&VNC_AUTHENTICATION) {
        return Err(invalid("the VNC server offers no password authentication"));
    }
    stream.write_all(&[VNC_AUTHENTICATION])?;
    let mut challenge = [0u8; 16];
    stream.read_exact(&mut challenge)?;
    stream.write_all(&respond(&server.password, challenge))?;
    if read_u32(&mut stream)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the VNC server refused its password: {}",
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
    let mut setup = vec![
        0u8, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
    ];
    setup.extend_from_slice(&[2, 0, 0, 2]);
    setup.extend_from_slice(&0i32.to_be_bytes());
    setup.extend_from_slice(&(-223i32).to_be_bytes());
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
                        0 => {
                            self.buf.resize(width as usize * height as usize * 4, 0);
                            stream.read_exact(&mut self.buf)?;
                            each(Piece::Pixels(Rect::new(x, y, width, height), &self.buf));
                        }
                        -223 => each(Piece::Size(width, height)),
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
    pub fn connection(&self) -> io::Result<TcpStream> {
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
}

/// The challenge encrypted with DES under the password, each key byte's bits
/// reversed, as VNC authentication has it.
fn respond(password: &[u8; 8], mut challenge: [u8; 16]) -> [u8; 16] {
    let key = password.map(u8::reverse_bits);
    let cipher = des::Des::new_from_slice(&key).expect("an eight-byte key");
    for block in challenge.as_chunks_mut::<8>().0 {
        cipher.encrypt_block(block.into());
    }
    challenge
}

fn read_u8(stream: &mut TcpStream) -> io::Result<u8> {
    let mut byte = [0u8];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn read_u32(stream: &mut TcpStream) -> io::Result<u32> {
    let mut word = [0u8; 4];
    stream.read_exact(&mut word)?;
    Ok(u32::from_be_bytes(word))
}

fn read_reason(stream: &mut TcpStream) -> io::Result<String> {
    let len = read_u32(stream)?.min(4096);
    let mut reason = vec![0u8; len as usize];
    stream.read_exact(&mut reason)?;
    Ok(String::from_utf8_lossy(&reason).into_owned())
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}
