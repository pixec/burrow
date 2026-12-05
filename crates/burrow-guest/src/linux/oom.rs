//! Keeps the kernel's OOM killer off the agent and on the workloads.
//!
//! As PID 1 the agent is never chosen; as anything else it would be one more
//! candidate, and a guest without its agent is lost to the host. Children
//! inherit the setting, so every process the agent starts is put back to the
//! kernel's default and stays a candidate, its systemd included.

use std::os::unix::process::CommandExt as _;

pub fn protect() {
    if let Err(err) = std::fs::write("/proc/self/oom_score_adj", "-1000") {
        tracing::warn!(%err, "could not exempt the agent from the oom killer");
    }
}

/// Puts the process `command` starts back to the default score.
pub fn unprotect(command: &mut std::process::Command) {
    // SAFETY: runs between fork and exec, so only async-signal-safe calls:
    // bare syscalls on static strings.
    unsafe {
        command.pre_exec(|| {
            let fd = nix::libc::open(
                c"/proc/self/oom_score_adj".as_ptr(),
                nix::libc::O_WRONLY | nix::libc::O_CLOEXEC,
            );
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let written = nix::libc::write(fd, c"0".as_ptr().cast(), 1);
            nix::libc::close(fd);
            if written < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
