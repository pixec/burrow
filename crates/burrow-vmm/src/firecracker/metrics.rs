//! Firecracker's metrics, read off a FIFO in the VM's working directory.
//!
//! Firecracker writes one JSON line on each flush, its own every minute and
//! one whenever it is asked, and each counter in it is what changed since the
//! line before. Only the NIC's and the drives' limiter counts are kept.

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Mutex;

use crate::error::Result;

/// The FIFO, relative to the working directory.
pub const METRICS_FIFO: &str = "metrics.fifo";

/// How often a VM's NIC limiters have held traffic back since it started,
/// and how often its drives' limiters held requests back.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Throttled {
    pub egress: u64,
    pub ingress: u64,
    pub disk: u64,
}

pub(crate) struct MetricsPipe {
    state: Mutex<State>,
}

struct State {
    file: std::fs::File,
    partial: Vec<u8>,
    totals: Throttled,
}

impl MetricsPipe {
    /// Makes the FIFO, owned by `owner` so a jailed VMM can open it, and
    /// holds its read end open, so Firecracker's writes have a reader.
    pub fn create(workdir: &Path, owner: Option<(u32, u32)>) -> Result<Self> {
        let path = workdir.join(METRICS_FIFO);
        match std::fs::remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
            _ => {}
        }
        nix::unistd::mkfifo(
            &path,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .map_err(std::io::Error::from)?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::chown(&path, Some(uid), Some(gid))?;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)?;
        Ok(Self {
            state: Mutex::new(State {
                file,
                partial: Vec::new(),
                totals: Throttled::default(),
            }),
        })
    }

    /// Folds every whole line written since the last read into the totals.
    pub fn read(&self) -> Throttled {
        let mut state = self.state.lock().unwrap();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match state.file.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => state.partial.extend_from_slice(&chunk[..n]),
            }
        }
        while let Some(end) = state.partial.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = state.partial.drain(..=end).collect();
            let added = throttled(&line);
            state.totals.egress += added.egress;
            state.totals.ingress += added.ingress;
            state.totals.disk += added.disk;
        }
        state.totals
    }
}

/// The limiter counts in one metrics line: the guest's egress is the NIC's
/// transmit queue, its ingress the receive queue, and its disk every drive's,
/// which Firecracker adds up under `block`.
fn throttled(line: &[u8]) -> Throttled {
    let Ok(metrics) = serde_json::from_slice::<serde_json::Value>(line) else {
        return Throttled::default();
    };
    let net = &metrics["net"];
    Throttled {
        egress: net["tx_rate_limiter_throttled"].as_u64().unwrap_or(0),
        ingress: net["rx_rate_limiter_throttled"].as_u64().unwrap_or(0),
        disk: metrics["block"]["rate_limiter_throttled_events"]
            .as_u64()
            .unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_add_up_and_a_partial_one_waits() {
        let dir = std::env::temp_dir().join(format!("burrow-metrics-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pipe = MetricsPipe::create(&dir, None).unwrap();
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join(METRICS_FIFO))
            .unwrap();
        use std::io::Write as _;
        writer
            .write_all(
                b"{\"net\":{\"tx_rate_limiter_throttled\":3,\"rx_rate_limiter_throttled\":1}}\n\
                  {\"net\":{\"tx_rate_limiter_throttled\":2},\"block\":{\"rate_limiter_throttled_events\":7}}\n\
                  {\"net\":{\"rx_rate",
            )
            .unwrap();
        assert_eq!(
            pipe.read(),
            Throttled {
                egress: 5,
                ingress: 1,
                disk: 7
            }
        );
        writer
            .write_all(b"_limiter_throttled\":4}}\nnot json\n")
            .unwrap();
        assert_eq!(
            pipe.read(),
            Throttled {
                egress: 5,
                ingress: 5,
                disk: 7
            }
        );
        drop(writer);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
