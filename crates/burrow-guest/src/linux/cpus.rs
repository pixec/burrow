//! The vCPUs a guest has online.
//!
//! A guest boots with every vCPU its sandbox can grow to, and `maxcpus=`
//! keeps those above its count offline from boot. The host has the agent
//! bring them online and take them offline again. An offline vCPU stays
//! parked in the hypervisor, in wait-for-SIPI or halted on x86 and powered
//! off through PSCI on arm64, and costs the host nothing.

use std::sync::atomic::{AtomicU32, Ordering};

use tonic::Status;

pub const FEATURE_SET_CPUS: &str = "set-cpus";

const CPUS: &str = "/sys/devices/system/cpu";

/// The count the host last asked for, which a systemd boot's udev coldplug
/// may undo by bringing every present vCPU online; 0 for none yet.
static WANTED: AtomicU32 = AtomicU32::new(0);

/// Brings the lowest `online` vCPUs online and the rest offline, and answers
/// how many are online afterwards.
pub async fn set(online: u32) -> Result<u32, Status> {
    WANTED.store(online, Ordering::Release);
    tokio::task::spawn_blocking(move || apply(online))
        .await
        .map_err(|err| Status::internal(format!("onlining did not run: {err}")))?
}

/// Remembers the vCPUs online now as the count to keep, for a guest whose
/// systemd is about to start.
pub fn keep_current() {
    if let Ok(online) = read_list("online") {
        let _ =
            WANTED.compare_exchange(0, online.len() as u32, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// Puts back the count last asked for, after systemd has started.
pub fn reassert() {
    let online = WANTED.load(Ordering::Acquire);
    if online == 0 {
        return;
    }
    tokio::task::spawn_blocking(move || {
        if let Err(err) = apply(online) {
            tracing::warn!(
                online,
                err = err.message(),
                "could not keep the vCPUs online"
            );
        }
    });
}

fn apply(online: u32) -> Result<u32, Status> {
    let present = read_list("present").map_err(|err| Status::internal(err.to_string()))?;
    let total = present.iter().max().map_or(1, |cpu| cpu + 1);
    if online == 0 || online > total {
        return Err(Status::invalid_argument(format!(
            "the guest has {total} vCPUs; {online} cannot be online"
        )));
    }
    let set = |cpu: u32, on: bool| {
        std::fs::write(
            format!("{CPUS}/cpu{cpu}/online"),
            if on { "1" } else { "0" },
        )
        .map_err(|err| {
            Status::internal(format!(
                "bringing vCPU {cpu} {}: {err}",
                if on { "online" } else { "offline" }
            ))
        })
    };
    let is_online = read_list("online").map_err(|err| Status::internal(err.to_string()))?;
    for cpu in 1..online {
        if !is_online.contains(&cpu) {
            set(cpu, true)?;
        }
    }
    for cpu in (online..total).rev() {
        if is_online.contains(&cpu) {
            set(cpu, false)?;
        }
    }
    let after = read_list("online").map_err(|err| Status::internal(err.to_string()))?;
    Ok(after.len() as u32)
}

fn read_list(name: &str) -> std::io::Result<Vec<u32>> {
    let text = std::fs::read_to_string(format!("{CPUS}/{name}"))?;
    parse_list(&text).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{CPUS}/{name} reads {text:?}"),
        )
    })
}

/// A kernel CPU list, such as "0-2,5".
fn parse_list(text: &str) -> Option<Vec<u32>> {
    let mut cpus = Vec::new();
    for part in text.trim().split(',').filter(|part| !part.is_empty()) {
        match part.split_once('-') {
            Some((from, to)) => cpus.extend(from.parse::<u32>().ok()?..=to.parse().ok()?),
            None => cpus.push(part.parse().ok()?),
        }
    }
    Some(cpus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_kernel_cpu_list() {
        assert_eq!(parse_list("0\n"), Some(vec![0]));
        assert_eq!(parse_list("0-2,5\n"), Some(vec![0, 1, 2, 5]));
        assert_eq!(parse_list("\n"), Some(vec![]));
        assert_eq!(parse_list("0-x"), None);
    }
}
