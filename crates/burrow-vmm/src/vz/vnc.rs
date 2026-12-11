//! Virtualization.framework's own VNC server for a machine, `_VZVNCServer`,
//! as `tart --vnc-experimental` runs it, as the source of its display.
//!
//! The server is private API reached by name. It listens on every address
//! and takes no address to bind to, so once it listens its socket is bound to
//! the loopback interface, which drops a connection arriving on any other,
//! and it asks every client for a password made for it alone.

use std::io::{self, Read as _};
use std::net::TcpStream;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::msg_send;
use objc2::rc::{Allocated, Retained};
use objc2::runtime::{AnyClass, AnyObject};
use objc2_foundation::{NSError, NSSize, NSString};
use objc2_virtualization::VZVirtualMachine;

use super::OnQueue;
use crate::rfb::client::{self, Reader, Writer};

const IP_BOUND_IF: libc::c_int = 25;
const IPV6_BOUND_IF: libc::c_int = 125;
/// How long the server may take to say which port it took.
const LISTEN_TIMEOUT: Duration = Duration::from_secs(5);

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

/// Connects to the server and authenticates, taking frames as the display
/// device's pixels. Nothing is sent until asked for.
pub(super) fn connect(server: &Server) -> io::Result<(Reader, Writer, (u32, u32))> {
    let stream = TcpStream::connect(("127.0.0.1", server.port))?;
    stream.set_nodelay(true)?;
    client::connect(
        client::Stream::Tcp(stream),
        &client::Login::Password(server.password),
        false,
    )
}

/// A machine's display as [`crate::rfb::display`] reads it: its server, and
/// the machine whose display a new resolution reconfigures.
pub(super) struct Source {
    pub server: Server,
    pub vm: OnQueue<Retained<VZVirtualMachine>>,
    pub queue: DispatchRetained<DispatchQueue>,
}

impl crate::rfb::display::Source for Source {
    fn connect(&self) -> io::Result<(Reader, Writer, (u32, u32))> {
        connect(&self.server)
    }

    /// The server keeps the guest's frame only while a client is connected,
    /// and one the guest's frame has not reached shows a stand-in.
    fn needs_keeper(&self) -> bool {
        true
    }

    /// Reconfigures the machine's display, which the guest adopts.
    fn reconfigure(&self, (width, height): (u32, u32), _writer: &mut Writer) {
        let vm = OnQueue(self.vm.get().clone());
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
                tracing::warn!(err = %err.localizedDescription(), width, height, "the guest's display was not resized");
            }
        });
    }
}
