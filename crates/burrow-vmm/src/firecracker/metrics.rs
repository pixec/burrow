//! Firecracker's metrics, read off a FIFO in the VM's working directory.
//!
//! Firecracker writes one JSON line on each flush, its own every minute and
//! one whenever it is asked, and each counter in it is what changed since the
//! line before. The NIC's and the drives' limiter counts are kept, and each
//! drive's bytes and requests.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::DriveIo;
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
    is_flushing: Arc<AtomicBool>,
}

struct State {
    file: std::fs::File,
    partial: Vec<u8>,
    totals: Throttled,
    drives: BTreeMap<String, DriveIo>,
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
                drives: BTreeMap::new(),
            }),
            is_flushing: Default::default(),
        })
    }

    /// The flag of the one flush a read may leave running, if none is: it is
    /// cleared once the flush is answered.
    pub fn claim_flush(&self) -> Option<Arc<AtomicBool>> {
        (!self.is_flushing.swap(true, Ordering::AcqRel)).then(|| Arc::clone(&self.is_flushing))
    }

    /// Folds every whole line written since the last read into the totals.
    pub fn read(&self) -> Throttled {
        let mut state = self.state.lock().unwrap();
        state.fold();
        state.totals
    }

    /// Each drive's bytes and requests since the VM started.
    pub fn drives(&self) -> Vec<DriveIo> {
        let mut state = self.state.lock().unwrap();
        state.fold();
        state.drives.values().cloned().collect()
    }
}

impl State {
    fn fold(&mut self) {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match self.file.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => self.partial.extend_from_slice(&chunk[..n]),
            }
        }
        while let Some(end) = self.partial.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            let Ok(metrics) = serde_json::from_slice::<Value>(&line) else {
                continue;
            };
            let added = throttled(&metrics);
            self.totals.egress = self.totals.egress.saturating_add(added.egress);
            self.totals.ingress = self.totals.ingress.saturating_add(added.ingress);
            self.totals.disk = self.totals.disk.saturating_add(added.disk);
            for added in drives(&metrics) {
                let drive = self
                    .drives
                    .entry(added.id.clone())
                    .or_insert_with(|| DriveIo {
                        id: added.id.clone(),
                        ..Default::default()
                    });
                drive.read_bytes = drive.read_bytes.saturating_add(added.read_bytes);
                drive.write_bytes = drive.write_bytes.saturating_add(added.write_bytes);
                drive.reads = drive.reads.saturating_add(added.reads);
                drive.writes = drive.writes.saturating_add(added.writes);
            }
        }
    }
}

/// The limiter counts in one metrics line: the guest's egress is the NIC's
/// transmit queue, its ingress the receive queue, and its disk every drive's,
/// which Firecracker adds up under `block`.
fn throttled(metrics: &Value) -> Throttled {
    let net = &metrics["net"];
    Throttled {
        egress: net["tx_rate_limiter_throttled"].as_u64().unwrap_or(0),
        ingress: net["rx_rate_limiter_throttled"].as_u64().unwrap_or(0),
        disk: metrics["block"]["rate_limiter_throttled_events"]
            .as_u64()
            .unwrap_or(0),
    }
}

/// Each drive's counts in one metrics line, which Firecracker keys
/// `block_<drive id>`.
fn drives(metrics: &Value) -> Vec<DriveIo> {
    let Some(fields) = metrics.as_object() else {
        return Vec::new();
    };
    fields
        .iter()
        .filter_map(|(key, block)| {
            let id = key.strip_prefix("block_")?;
            let count = |name: &str| block[name].as_u64().unwrap_or(0);
            Some(DriveIo {
                id: id.to_string(),
                read_bytes: count("read_bytes"),
                write_bytes: count("write_bytes"),
                reads: count("read_count"),
                writes: count("write_count"),
            })
        })
        .collect()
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

    #[test]
    fn each_drives_counts_add_up_across_lines() {
        let dir = std::env::temp_dir().join(format!("burrow-drives-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pipe = MetricsPipe::create(&dir, None).unwrap();
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join(METRICS_FIFO))
            .unwrap();
        use std::io::Write as _;
        writer
            .write_all(
                b"{\"block\":{\"read_bytes\":9},\"block_rootfs\":{\"read_bytes\":4096,\"read_count\":1,\"write_bytes\":512,\"write_count\":2}}\n\
                  {\"block_rootfs\":{\"read_bytes\":4096,\"read_count\":1},\"block_vol0\":{\"write_bytes\":8,\"write_count\":1}}\n",
            )
            .unwrap();
        assert_eq!(
            pipe.drives(),
            vec![
                DriveIo {
                    id: "rootfs".into(),
                    read_bytes: 8192,
                    write_bytes: 512,
                    reads: 2,
                    writes: 2,
                },
                DriveIo {
                    id: "vol0".into(),
                    write_bytes: 8,
                    writes: 1,
                    ..Default::default()
                },
            ]
        );
        assert_eq!(pipe.read(), Throttled::default());
        drop(writer);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
