//! A sandbox's own identity.
//!
//! Every sandbox restored from one warm snapshot wakes as a copy of the same
//! machine, and every sandbox booted from one template starts from the same
//! disk. A guest that answers as another sandbox than the one it last
//! answered as takes an identity of its own: a fresh machine ID, systemd told
//! of it, then the template's restore hooks. A resume of the same sandbox
//! keeps the identity it had.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use super::systemd::Namespaces;
use crate::unix::reaper;

/// The sandbox the identity on this disk was made for. On the disk as well as
/// in memory, so a cold boot of a stopped sandbox keeps its identity.
const MARK: &str = "/var/lib/burrow/sandbox-id";
const MACHINE_ID: &str = "/etc/machine-id";
const DBUS_MACHINE_ID: &str = "/var/lib/dbus/machine-id";
/// Executables a template runs when a guest takes a new identity, in name
/// order, such as one regenerating SSH host keys.
const HOOKS: &str = "/etc/burrow/restore.d";
const HOOK_TIMEOUT: Duration = Duration::from_secs(30);
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(10);
const REEXEC_POLL: Duration = Duration::from_millis(25);

static CURRENT: Mutex<String> = Mutex::new(String::new());

/// Makes this guest `sandbox_id`'s, unless it already is.
pub async fn assume(sandbox_id: &str) {
    if sandbox_id.is_empty() || *CURRENT.lock().unwrap() == sandbox_id {
        return;
    }
    if std::fs::read_to_string(MARK).is_ok_and(|mark| mark.trim() == sandbox_id) {
        *CURRENT.lock().unwrap() = sandbox_id.to_string();
        return;
    }
    match write_machine_id() {
        // Awaited, so the handshake ends with systemd back: while it
        // re-executes, its private socket refuses `systemctl` outright, from
        // the caller's first command and from the restore hooks below.
        Ok(()) => {
            if let Err(err) = refresh_systemd().await {
                tracing::warn!(%err, "systemd did not take the new machine ID");
            }
        }
        Err(err) => tracing::error!(%err, "could not write a machine ID"),
    }
    run_hooks(sandbox_id).await;
    if let Err(err) = std::fs::create_dir_all("/var/lib/burrow")
        .and_then(|()| std::fs::write(MARK, format!("{sandbox_id}\n")))
    {
        tracing::warn!(%err, "could not record the sandbox identity on disk");
    }
    *CURRENT.lock().unwrap() = sandbox_id.to_string();
    tracing::debug!(sandbox_id, "took a new identity");
}

/// Writes a random machine ID, and the D-Bus copy where it is a file of its
/// own rather than a link to it.
pub fn write_machine_id() -> std::io::Result<()> {
    let mut id = [0u8; 16];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut id)?;
    // A version 4 UUID, as systemd generates them.
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let line: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    let line = format!("{line}\n");
    // In place rather than renamed over: systemd bind-mounts a transient ID
    // over a read-only /etc.
    std::fs::write(MACHINE_ID, &line)?;
    if std::fs::symlink_metadata(DBUS_MACHINE_ID).is_ok_and(|meta| meta.is_file()) {
        std::fs::write(DBUS_MACHINE_ID, &line)?;
    }
    Ok(())
}

/// Has a running systemd and its journal read the new machine ID.
async fn refresh_systemd() -> std::io::Result<()> {
    let Some(namespaces) = Namespaces::current()? else {
        return Ok(());
    };
    let mut command = Command::new("systemctl");
    command.arg("daemon-reexec");
    let code = run(&mut command, Some(&namespaces), SYSTEMCTL_TIMEOUT).await?;
    if code != Some(0) {
        return Err(std::io::Error::other(format!(
            "systemctl daemon-reexec exited with {code:?}"
        )));
    }
    // systemctl returns once the old systemd drops its connection, before the
    // new one listens, so the journal restart is also what waits for it.
    let deadline = std::time::Instant::now() + SYSTEMCTL_TIMEOUT;
    loop {
        let mut command = Command::new("systemctl");
        command.args(["--no-block", "try-restart", "systemd-journald.service"]);
        let code = run(&mut command, Some(&namespaces), SYSTEMCTL_TIMEOUT).await?;
        if code == Some(0) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(std::io::Error::other(format!(
                "systemctl try-restart systemd-journald.service exited with {code:?}"
            )));
        }
        tokio::time::sleep(REEXEC_POLL).await;
    }
}

async fn run_hooks(sandbox_id: &str) {
    let Ok(entries) = std::fs::read_dir(HOOKS) else {
        return;
    };
    let mut hooks: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| is_executable(path))
        .collect();
    hooks.sort();
    let namespaces = Namespaces::current().ok().flatten();
    for hook in hooks {
        let mut command = Command::new(&hook);
        command.env("BURROW_SANDBOX_ID", sandbox_id);
        match run(&mut command, namespaces.as_ref(), HOOK_TIMEOUT).await {
            Ok(Some(0)) => tracing::debug!(hook = %hook.display(), "restore hook ran"),
            Ok(code) => tracing::warn!(hook = %hook.display(), ?code, "restore hook failed"),
            Err(err) => tracing::warn!(hook = %hook.display(), %err, "restore hook did not run"),
        }
    }
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Runs `command` to its end, in systemd's namespaces when there are any,
/// killing it past `timeout`. `None` is a command ended by a signal.
async fn run(
    command: &mut Command,
    namespaces: Option<&Namespaces>,
    timeout: Duration,
) -> std::io::Result<Option<i32>> {
    command
        .env("PATH", PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(namespaces) = namespaces {
        namespaces.enter(command, Some("/"))?;
    }
    super::oom::unprotect(command);
    let gate = reaper::hold();
    let child = match namespaces {
        Some(namespaces) => namespaces.spawn(command)?,
        None => command.spawn()?,
    };
    let pid = child.id() as i32;
    let exit = reaper::watch(pid);
    drop(gate);
    drop(child);
    match tokio::time::timeout(timeout, exit).await {
        Ok(Ok(exit)) => Ok((exit.signal == 0).then_some(exit.code)),
        Ok(Err(_)) => Err(std::io::Error::other("lost track of the process")),
        Err(_) => {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGKILL,
            );
            Err(std::io::Error::other(format!(
                "still running after {timeout:?}"
            )))
        }
    }
}
