//! The console's resolution, kept at the one the host offers.
//!
//! viogpudo takes a resolution the host offers as its custom mode and adds
//! it to the display's list, but Windows stays at the mode it has until
//! something sets another, and only a process on the interactive window
//! station's input desktop can. The agent is a service in session 0. So it
//! watches the custom mode through the driver's escape, and when it changes
//! starts itself in the console session as LocalSystem, on `winsta0`, where
//! that process attaches to whichever desktop has input, the lock screen's
//! or a signed-in user's, and sets the mode there.

#![allow(clippy::result_large_err)]

use std::io::Read as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::time::{Duration, Instant};

use tonic::Status;
use windows_sys::Wdk::Graphics::Direct3D::{
    D3DKMT_ADAPTERINFO, D3DKMT_CLOSEADAPTER, D3DKMT_ENUMADAPTERS2, D3DKMT_ESCAPE,
    D3DKMT_ESCAPE_DRIVERPRIVATE, D3DKMTCloseAdapter, D3DKMTEnumAdapters2, D3DKMTEscape,
};
use windows_sys::Win32::Devices::Display::{
    DISPLAYCONFIG_MODE_INFO, DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE, DISPLAYCONFIG_PATH_INFO,
    GetDisplayConfigBufferSizes, QDC_ONLY_ACTIVE_PATHS, QueryDisplayConfig, SDC_ALLOW_CHANGES,
    SDC_APPLY, SDC_SAVE_TO_DATABASE, SDC_USE_SUPPLIED_DISPLAY_CONFIG, SetDisplayConfig,
};
use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::Graphics::Gdi::{
    CDS_GLOBAL, CDS_UPDATEREGISTRY, ChangeDisplaySettingsExW, DEVMODEW, DISP_CHANGE_SUCCESSFUL,
    DM_PELSHEIGHT, DM_PELSWIDTH, ENUM_CURRENT_SETTINGS, EnumDisplaySettingsW,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SECURITY_ATTRIBUTES, SecurityImpersonation, SetTokenInformation,
    TOKEN_ALL_ACCESS, TokenPrimary, TokenSessionId,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, OpenInputDesktop, SetThreadDesktop,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

use crate::windows::{process, win};

/// The subcommand the agent starts in the console session.
pub const HELPER: &str = "display-mode";

/// How long the helper waits for the display to list the mode, which it
/// does once viogpudo has handled the host's display event.
const LISTED_WITHIN: Duration = Duration::from_secs(15);

/// How often the agent reads the driver's custom mode.
const POLL: Duration = Duration::from_secs(1);

/// Tries at setting one mode before the agent waits for the next.
const TRIES: u32 = 10;

/// viogpudo's escapes: the adapter's index, and the custom mode.
const VIOGPU_GET_DEVICE_ID: u16 = 0;
const VIOGPU_GET_CUSTOM_RESOLUTION: u16 = 1;

#[repr(C, packed)]
#[derive(Default)]
struct VioGpuEscape {
    kind: u16,
    length: u16,
    data: u32,
}

/// Keeps the console at the resolution the host offers, on a thread of its
/// own, for a guest with Burrow's display.
pub fn follow() {
    let spawned = std::thread::Builder::new()
        .name("display".into())
        .spawn(|| {
            let Some(adapter) = Adapter::find() else {
                return;
            };
            let (mut wanted, mut tries) = (None, 0);
            loop {
                let offered = adapter.custom_mode();
                if offered != wanted {
                    (wanted, tries) = (offered, 0);
                }
                if let Some((width, height)) = wanted
                    && tries < TRIES
                {
                    tries += 1;
                    match launch(width, height) {
                        Ok(()) => tries = TRIES,
                        Err(status) => tracing::warn!(
                            width,
                            height,
                            err = status.message(),
                            "could not set the display's resolution"
                        ),
                    }
                }
                std::thread::sleep(POLL);
            }
        });
    if let Err(err) = spawned {
        tracing::warn!(%err, "no display thread");
    }
}

/// The viogpudo adapter, opened through the kernel thunks, which work from
/// session 0 where GDI does not.
struct Adapter(u32);

impl Adapter {
    fn find() -> Option<Self> {
        let mut adapters = [D3DKMT_ADAPTERINFO::default(); 16];
        let mut list = D3DKMT_ENUMADAPTERS2 {
            NumAdapters: adapters.len() as u32,
            pAdapters: adapters.as_mut_ptr(),
        };
        // SAFETY: `list` points at room for the count it gives.
        if unsafe { D3DKMTEnumAdapters2(&mut list) } < 0 {
            return None;
        }
        let mut found = None;
        for info in &adapters[..list.NumAdapters as usize] {
            let adapter = Self(info.hAdapter);
            if found.is_none() && adapter.escape(VIOGPU_GET_DEVICE_ID).is_some() {
                found = Some(adapter);
            }
        }
        found
    }

    fn escape(&self, kind: u16) -> Option<u32> {
        let mut data = VioGpuEscape {
            kind,
            length: 4,
            data: 0,
        };
        let escape = D3DKMT_ESCAPE {
            hAdapter: self.0,
            Type: D3DKMT_ESCAPE_DRIVERPRIVATE,
            pPrivateDriverData: (&raw mut data).cast(),
            PrivateDriverDataSize: std::mem::size_of::<VioGpuEscape>() as u32,
            ..Default::default()
        };
        // SAFETY: the private data outlives the call.
        (unsafe { D3DKMTEscape(&escape) } >= 0).then_some(data.data)
    }

    fn custom_mode(&self) -> Option<(u32, u32)> {
        let mode = self.escape(VIOGPU_GET_CUSTOM_RESOLUTION)?;
        Some((mode & 0xffff, mode >> 16))
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: the handle came from D3DKMTEnumAdapters2.
        unsafe { D3DKMTCloseAdapter(&D3DKMT_CLOSEADAPTER { hAdapter: self.0 }) };
    }
}

/// Runs the helper in the console session and waits for it.
fn launch(width: u32, height: u32) -> Result<(), Status> {
    let internal = |what: &str, err: std::io::Error| Status::internal(format!("{what}: {err}"));
    // SAFETY: no arguments.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return Err(Status::unavailable("no session is attached to the console"));
    }
    let token = console_token(session).map_err(|err| internal("console token", err))?;
    let exe = std::env::current_exe().map_err(|err| internal("current_exe", err))?;
    let mut command_line = win::wide(&format!("\"{}\" {HELPER} {width} {height}", exe.display()));
    let (output, child_output) = pipe().map_err(|err| internal("pipe", err))?;
    let mut desktop = win::wide("winsta0\\default");
    // SAFETY: zeroed is a valid STARTUPINFOW.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    startup.lpDesktop = desktop.as_mut_ptr();
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = child_output.as_raw_handle();
    startup.hStdError = child_output.as_raw_handle();
    // SAFETY: zeroed is a valid PROCESS_INFORMATION.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer is to a live local that outlives the call.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            std::ptr::null(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_NO_WINDOW,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(internal(
            "starting the display helper",
            win::last_io_error(),
        ));
    }
    drop(child_output);
    // SAFETY: handles CreateProcessAsUserW returned to us.
    let (child, _thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    let mut said = String::new();
    let _ = std::fs::File::from(output).read_to_string(&mut said);
    match process::wait(&child) {
        0 => Ok(()),
        _ => Err(Status::failed_precondition(format!(
            "the display stays as it is: {}",
            said.trim()
        ))),
    }
}

/// The agent's own token, as a primary token in `session`.
fn console_token(session: u32) -> std::io::Result<OwnedHandle> {
    let mut own = std::ptr::null_mut();
    // SAFETY: the pseudo handle needs no closing; `own` is written.
    win::check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) })?;
    // SAFETY: OpenProcessToken returned an open handle.
    let own = unsafe { OwnedHandle::from_raw_handle(own) };
    let mut primary = std::ptr::null_mut();
    // SAFETY: `own` is open; `primary` is written.
    win::check(unsafe {
        DuplicateTokenEx(
            own.as_raw_handle(),
            TOKEN_ALL_ACCESS,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
    })?;
    // SAFETY: DuplicateTokenEx returned an open handle.
    let primary = unsafe { OwnedHandle::from_raw_handle(primary) };
    // SAFETY: the session id is a u32, as TokenSessionId takes.
    win::check(unsafe {
        SetTokenInformation(
            primary.as_raw_handle(),
            TokenSessionId,
            (&session as *const u32).cast(),
            4,
        )
    })?;
    Ok(primary)
}

/// A pipe whose write end the child inherits.
fn pipe() -> std::io::Result<(OwnedHandle, OwnedHandle)> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let (mut read, mut write) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: the outputs are written.
    win::check(unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) })?;
    // SAFETY: CreatePipe returned two open handles.
    let (read, write) = unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    };
    // SAFETY: `read` is open.
    win::check(unsafe { SetHandleInformation(read.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) })?;
    Ok((read, write))
}

/// The helper: `display-mode WIDTH HEIGHT`, in the console session.
pub fn helper(args: &[String]) -> i32 {
    let (Some(width), Some(height)) = (
        args.first().and_then(|w| w.parse().ok()),
        args.get(1).and_then(|h| h.parse().ok()),
    ) else {
        eprintln!("usage: burrow-guest {HELPER} WIDTH HEIGHT");
        return 2;
    };
    match apply(width, height) {
        Ok(()) => 0,
        Err(err) => {
            println!("{err}");
            1
        }
    }
}

fn apply(width: u32, height: u32) -> Result<(), String> {
    attach_to_input_desktop()?;
    let deadline = Instant::now() + LISTED_WITHIN;
    while !is_listed(width, height) {
        if Instant::now() >= deadline {
            return Err(format!("the display does not list {width}x{height}"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if current() == Some((width, height)) {
        return Ok(());
    }
    let configured = set_display_config(width, height);
    if current() == Some((width, height)) {
        return Ok(());
    }
    let changed = change_display_settings(width, height);
    match current() {
        Some(now) if now == (width, height) => Ok(()),
        now => Err(format!(
            "SetDisplayConfig: {configured:?}, ChangeDisplaySettingsEx: {changed:?}, now {now:?}"
        )),
    }
}

/// Moves this thread to the desktop that has input. Display changes from
/// any other desktop fail.
fn attach_to_input_desktop() -> Result<(), String> {
    const GENERIC_ALL: u32 = 0x1000_0000;
    // SAFETY: plain flags.
    let desktop = unsafe { OpenInputDesktop(0, 0, GENERIC_ALL) };
    if desktop.is_null() {
        return Err(format!("OpenInputDesktop: {}", win::last_io_error()));
    }
    // SAFETY: `desktop` is open, and this thread has no windows yet.
    if unsafe { SetThreadDesktop(desktop) } == 0 {
        let err = win::last_io_error();
        // SAFETY: as above.
        unsafe { CloseDesktop(desktop) };
        return Err(format!("SetThreadDesktop: {err}"));
    }
    Ok(())
}

fn devmode() -> DEVMODEW {
    DEVMODEW {
        dmSize: std::mem::size_of::<DEVMODEW>() as u16,
        ..Default::default()
    }
}

fn is_listed(width: u32, height: u32) -> bool {
    (0..).map_while(mode).any(|m| m == (width, height))
}

fn mode(index: u32) -> Option<(u32, u32)> {
    let mut mode = devmode();
    // SAFETY: `mode` is a sized DEVMODEW; a null name is the primary display.
    (unsafe { EnumDisplaySettingsW(std::ptr::null(), index, &mut mode) } != 0)
        .then_some((mode.dmPelsWidth, mode.dmPelsHeight))
}

fn current() -> Option<(u32, u32)> {
    mode(ENUM_CURRENT_SETTINGS)
}

/// Sets the source mode of every active path and keeps it in the display
/// database, as the Settings app does.
fn set_display_config(width: u32, height: u32) -> Result<(), u32> {
    let (mut path_count, mut mode_count) = (0u32, 0u32);
    // SAFETY: the counts are written.
    let err = unsafe {
        GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut path_count, &mut mode_count)
    };
    if err != 0 {
        return Err(err);
    }
    let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
    let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
    // SAFETY: the buffers hold the counts given.
    let err = unsafe {
        QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &mut path_count,
            paths.as_mut_ptr(),
            &mut mode_count,
            modes.as_mut_ptr(),
            std::ptr::null_mut(),
        )
    };
    if err != 0 {
        return Err(err);
    }
    for mode in &mut modes[..mode_count as usize] {
        if mode.infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE {
            // SAFETY: a source mode, as its type says.
            let source = unsafe { &mut mode.Anonymous.sourceMode };
            source.width = width;
            source.height = height;
        }
    }
    // SAFETY: the buffers hold the counts QueryDisplayConfig returned.
    let err = unsafe {
        SetDisplayConfig(
            path_count,
            paths.as_ptr(),
            mode_count,
            modes.as_ptr(),
            SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_SAVE_TO_DATABASE | SDC_ALLOW_CHANGES,
        )
    };
    match err {
        0 => Ok(()),
        err => Err(err as u32),
    }
}

fn change_display_settings(width: u32, height: u32) -> Result<(), i32> {
    let mut mode = devmode();
    mode.dmPelsWidth = width;
    mode.dmPelsHeight = height;
    mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    // SAFETY: `mode` is a sized DEVMODEW; a null name is the primary display.
    let result = unsafe {
        ChangeDisplaySettingsExW(
            std::ptr::null(),
            &mode,
            std::ptr::null_mut(),
            CDS_UPDATEREGISTRY | CDS_GLOBAL,
            std::ptr::null(),
        )
    };
    match result {
        DISP_CHANGE_SUCCESSFUL => Ok(()),
        err => Err(err),
    }
}
