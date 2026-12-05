//! Live usage of one sandbox, read from the host side only: its cgroup or
//! VMM process, the node's byte counters and the VMM's drive counters.
//! Nothing the guest says is read, so nothing here is the guest's to set.
//!
//! A watched sandbox has one sampler that every watcher and every one-off
//! read of it shares: it starts with the first and stops with the last, so
//! any number of them cost one reading a second. One timer on the node reads
//! every sampled sandbox together, after one listing of the byte counters
//! for them all, and stops once nothing is sampled.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use burrow_proto::api::v1 as api;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tonic::Status;

use super::{RunningSandbox, SandboxManager};

/// The sampler's period, and the shortest interval a watch is given.
pub const PERIOD: Duration = Duration::from_secs(1);
const MAX_INTERVAL: Duration = Duration::from_secs(3600);
const DRIVE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_WATCHERS_PER_SANDBOX: usize = 16;
const MAX_WATCHERS: usize = 256;

/// The latest reading, or why there will be no more.
type Latest = Option<Result<Arc<Raw>, Status>>;

type Counters = Arc<HashMap<std::net::Ipv4Addr, burrow_net::firewall::Traffic>>;

pub struct Hub {
    sampled: std::sync::Mutex<Sampled>,
    watchers: Arc<Semaphore>,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            sampled: Default::default(),
            watchers: Arc::new(Semaphore::new(MAX_WATCHERS)),
        }
    }
}

/// Every sandbox being sampled, and whether the timer that reads them runs.
#[derive(Default)]
struct Sampled {
    entries: HashMap<String, Entry>,
    is_ticking: bool,
}

/// One sampled sandbox: who holds its sampler, where its readings go, and
/// its last reading, which the next one's rates are measured from.
struct Entry {
    sampler: Weak<Sampler>,
    tx: watch::Sender<Latest>,
    previous: Option<Arc<Raw>>,
}

/// Held by every watcher and read of one sandbox; once the last lets go,
/// the next tick stops reading it.
struct Sampler {
    latest: watch::Receiver<Latest>,
    watchers: Arc<Semaphore>,
}

/// One reading of the counters, and the figures it produced with the
/// reading before it.
#[derive(Clone)]
struct Raw {
    at: Instant,
    /// Whether the VM was there to read.
    is_live: bool,
    cpu_usec: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    resident_bytes: u64,
    drives: Vec<burrow_vmm::DriveIo>,
    stats: api::SandboxStats,
}

/// A watch's hold on its sandbox's sampler and on the caps.
pub struct Watch {
    sampler: Arc<Sampler>,
    _node: OwnedSemaphorePermit,
    _sandbox: OwnedSemaphorePermit,
}

/// The interval a watch asked for, within bounds.
pub fn interval(requested_ms: u32) -> Duration {
    Duration::from_millis(requested_ms.into()).clamp(PERIOD, MAX_INTERVAL)
}

impl SandboxManager {
    /// The sampler for `id`, or a new one, starting the timer if it is not
    /// running.
    fn sampler(&self, id: &str) -> Arc<Sampler> {
        let mut sampled = self.stats.sampled.lock().unwrap();
        if let Some(sampler) = sampled.entries.get(id).and_then(|e| e.sampler.upgrade()) {
            return sampler;
        }
        let (tx, latest) = watch::channel(None);
        let sampler = Arc::new(Sampler {
            latest,
            watchers: Arc::new(Semaphore::new(MAX_WATCHERS_PER_SANDBOX)),
        });
        sampled.entries.insert(
            id.to_string(),
            Entry {
                sampler: Arc::downgrade(&sampler),
                tx,
                previous: None,
            },
        );
        if !sampled.is_ticking {
            sampled.is_ticking = true;
            let manager = self.clone();
            tokio::spawn(async move { manager.sample_all().await });
        }
        sampler
    }

    /// Reads every sampled sandbox each [`PERIOD`], until none is.
    async fn sample_all(&self) {
        let mut ticks = tokio::time::interval(PERIOD);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let due: Vec<(String, Option<Arc<Raw>>)> = {
                let mut sampled = self.stats.sampled.lock().unwrap();
                sampled
                    .entries
                    .retain(|_, entry| entry.sampler.strong_count() > 0);
                if sampled.entries.is_empty() {
                    sampled.is_ticking = false;
                    return;
                }
                sampled
                    .entries
                    .iter()
                    .map(|(id, entry)| (id.clone(), entry.previous.clone()))
                    .collect()
            };
            let started = Instant::now();
            let counters: Counters =
                Arc::new(burrow_net::firewall::counters().await.unwrap_or_default());
            let listed = started.elapsed();
            let readings = futures::future::join_all(due.iter().map(|(id, previous)| async {
                let sandbox = self.get(id).await?;
                Ok(Arc::new(
                    self.read_raw(&sandbox, previous.as_deref(), &counters)
                        .await,
                ))
            }))
            .await;
            tracing::debug!(
                sandboxes = due.len(),
                counters_us = listed.as_micros() as u64,
                cost_us = started.elapsed().as_micros() as u64,
                "read the sampled sandboxes' stats"
            );
            let mut sampled = self.stats.sampled.lock().unwrap();
            for ((id, _), reading) in due.into_iter().zip(readings) {
                let Some(entry) = sampled.entries.get_mut(&id) else {
                    continue;
                };
                let is_gone = reading.is_err();
                if let Ok(raw) = &reading {
                    entry.previous = Some(Arc::clone(raw));
                }
                let _ = entry.tx.send(Some(reading));
                if is_gone {
                    sampled.entries.remove(&id);
                }
            }
        }
    }

    /// A slot for one more watch of `id`, within the node's and the
    /// sandbox's caps.
    pub fn watch_stats(&self, id: &str) -> Result<Watch, Status> {
        let exhausted = || {
            Status::resource_exhausted(format!(
                "too many stats watches open on sandbox {id} or its node; end one first"
            ))
        };
        let node = Arc::clone(&self.stats.watchers)
            .try_acquire_owned()
            .map_err(|_| exhausted())?;
        let sampler = self.sampler(id);
        let sandbox = Arc::clone(&sampler.watchers)
            .try_acquire_owned()
            .map_err(|_| exhausted())?;
        Ok(Watch {
            sampler,
            _node: node,
            _sandbox: sandbox,
        })
    }

    /// The sandbox's usage now: the sampler's latest reading, or, with no
    /// sampler running, the first reading a fresh one takes with rates.
    pub async fn sandbox_stats(&self, id: &str) -> Result<api::SandboxStats, Status> {
        self.get(id).await?;
        let sampler = self.sampler(id);
        let mut latest = sampler.latest.clone();
        loop {
            if let Some(reading) = latest.borrow_and_update().clone() {
                let raw = reading?;
                if is_complete(&raw) {
                    return Ok(raw.stats.clone());
                }
            }
            latest
                .changed()
                .await
                .map_err(|_| Status::unavailable("the stats sampler stopped"))?;
        }
    }

    /// Takes a reading. Folding the counters in here is what the reaper's
    /// sample does, so the sandbox's totals stay one series.
    async fn read_raw(
        &self,
        sandbox: &RunningSandbox,
        previous: Option<&Raw>,
        counters: &HashMap<std::net::Ipv4Addr, burrow_net::firewall::Traffic>,
    ) -> Raw {
        let at = Instant::now();
        let sampled_at_unix_ms = burrow_proxy::policy::now_unix_ms() as i64;
        let is_running = sandbox.is_running();
        if is_running {
            self.absorb_traffic(sandbox, counters, !sandbox.is_parked());
        }
        let mut is_live = false;
        let mut resident_bytes = previous.map_or(0, |prev| prev.resident_bytes);
        let mut drives = previous.map(|prev| prev.drives.clone()).unwrap_or_default();
        // `try_lock`, as the reaper's sample does: a suspend holds the slot
        // for as long as it writes memory, and a reading must not wait on it.
        match sandbox.vm.try_lock() {
            Ok(slot) => match slot.as_ref() {
                Some(vm) if is_running => {
                    is_live = true;
                    sandbox.absorb_cpu(vm);
                    resident_bytes = vm.resident_bytes().unwrap_or(0);
                    drives = tokio::time::timeout(DRIVE_TIMEOUT, vm.drive_io())
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                }
                _ => {
                    resident_bytes = 0;
                    drives.clear();
                }
            },
            Err(_) => is_live = is_running && previous.is_some_and(|prev| prev.is_live),
        }
        let totals = sandbox.totals();
        let (cpu_max_millis, cpu_reserve_millis) = {
            let spec = sandbox.spec.lock().unwrap();
            (spec.limits.cpu_max_millis, spec.limits.cpu_reserve_millis)
        };
        let mut raw = Raw {
            at,
            is_live,
            cpu_usec: totals.cpu_usec,
            rx_bytes: totals.rx_bytes,
            tx_bytes: totals.tx_bytes,
            resident_bytes,
            drives,
            stats: api::SandboxStats {
                sandbox_id: sandbox.id().to_string(),
                state: sandbox.state.load(std::sync::atomic::Ordering::Relaxed),
                sampled_at_unix_ms,
                cpu_usage_usec: totals.cpu_usec,
                vcpus: sandbox.vcpus(),
                cpu_max_millis,
                cpu_reserve_millis,
                mem_limit_bytes: u64::from(sandbox.mem_mib()) << 20,
                mem_resident_bytes: resident_bytes,
                rx_bytes: totals.rx_bytes,
                tx_bytes: totals.tx_bytes,
                ..Default::default()
            },
        };
        raw.stats.drives = raw
            .drives
            .iter()
            .map(|drive| api::DriveStats {
                id: drive.id.clone(),
                read_bytes: drive.read_bytes,
                write_bytes: drive.write_bytes,
                reads: drive.reads,
                writes: drive.writes,
                ..Default::default()
            })
            .collect();
        if let Some(prev) = previous {
            let mut stats = raw.stats.clone();
            rates(prev, &raw, &mut stats);
            raw.stats = stats;
        }
        raw
    }
}

impl Watch {
    /// Readings `every` apart, each with its rates over the time since the
    /// one before it. Ends with the sandbox's not-found once it leaves this
    /// node.
    pub fn stream(
        self,
        every: Duration,
    ) -> impl futures::Stream<Item = Result<api::SandboxStats, Status>> {
        async_stream::try_stream! {
            // Bound whole, so the permits live as long as the stream.
            let Watch { sampler, _node, _sandbox } = self;
            let mut latest = sampler.latest.clone();
            let mut sent: Option<Arc<Raw>> = None;
            loop {
                let reading = latest.borrow_and_update().clone();
                if let Some(reading) = reading {
                    let raw = reading?;
                    let is_due = match &sent {
                        None => is_complete(&raw),
                        Some(prev) => raw.at.saturating_duration_since(prev.at) + PERIOD / 2 >= every,
                    };
                    if is_due {
                        let mut stats = raw.stats.clone();
                        if let Some(prev) = sent.as_ref().filter(|_| every > PERIOD) {
                            rates(prev, &raw, &mut stats);
                        }
                        sent = Some(raw);
                        yield stats;
                    }
                }
                if latest.changed().await.is_err() {
                    Err(Status::unavailable("the stats sampler stopped"))?;
                }
            }
        }
    }
}

/// Whether a reading is one to hand out: rates measured, or none to measure.
fn is_complete(raw: &Raw) -> bool {
    !raw.is_live || raw.stats.interval_ms > 0
}

/// Fills in `stats`' rates between two readings, over the time that actually
/// passed between them. Left at 0 unless the VM was there for both. A counter
/// below its last reading was replaced, by a new VM or a re-rendered ruleset,
/// and reads as no change.
fn rates(prev: &Raw, now: &Raw, stats: &mut api::SandboxStats) {
    let elapsed = now.at.saturating_duration_since(prev.at);
    if elapsed.is_zero() || !prev.is_live || !now.is_live {
        return;
    }
    let secs = elapsed.as_secs_f64();
    let per_sec = |now: u64, then: u64| now.saturating_sub(then) as f64 / secs;
    stats.interval_ms = u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX);
    stats.cpu_percent = cpu_percent(
        now.cpu_usec.saturating_sub(prev.cpu_usec),
        elapsed,
        stats.vcpus,
    );
    stats.rx_bytes_per_sec = per_sec(now.rx_bytes, prev.rx_bytes);
    stats.tx_bytes_per_sec = per_sec(now.tx_bytes, prev.tx_bytes);
    for drive in &mut stats.drives {
        let Some(then) = prev.drives.iter().find(|then| then.id == drive.id) else {
            continue;
        };
        drive.read_bytes_per_sec = per_sec(drive.read_bytes, then.read_bytes);
        drive.write_bytes_per_sec = per_sec(drive.write_bytes, then.write_bytes);
        drive.reads_per_sec = per_sec(drive.reads, then.reads);
        drive.writes_per_sec = per_sec(drive.writes, then.writes);
    }
}

/// CPU time spent over `elapsed` as a percentage of `vcpus` busy throughout.
pub fn cpu_percent(spent_usec: u64, elapsed: Duration, vcpus: u32) -> f64 {
    let available = elapsed.as_secs_f64() * 1e6 * f64::from(vcpus.max(1));
    if available <= 0.0 {
        return 0.0;
    }
    spent_usec as f64 / available * 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(at: Instant, cpu_usec: u64, rx: u64, drive_reads: u64) -> Raw {
        let drive = burrow_vmm::DriveIo {
            id: "rootfs".into(),
            reads: drive_reads,
            read_bytes: drive_reads * 4096,
            ..Default::default()
        };
        Raw {
            at,
            is_live: true,
            cpu_usec,
            rx_bytes: rx,
            tx_bytes: 0,
            resident_bytes: 0,
            drives: vec![drive],
            stats: api::SandboxStats {
                vcpus: 2,
                drives: vec![api::DriveStats {
                    id: "rootfs".into(),
                    reads: drive_reads,
                    read_bytes: drive_reads * 4096,
                    ..Default::default()
                }],
                ..Default::default()
            },
        }
    }

    #[test]
    fn cpu_percent_is_of_every_vcpu() {
        let second = Duration::from_secs(1);
        assert_eq!(cpu_percent(1_000_000, second, 2), 50.0);
        assert_eq!(cpu_percent(2_000_000, second, 2), 100.0);
        assert_eq!(cpu_percent(500_000, second, 0), 50.0);
        assert_eq!(cpu_percent(1, Duration::ZERO, 1), 0.0);
    }

    #[test]
    fn rates_are_over_the_time_that_passed_not_the_period() {
        let start = Instant::now();
        let prev = raw(start, 1_000_000, 1000, 10);
        let now = raw(start + Duration::from_millis(1250), 3_500_000, 6000, 35);
        let mut stats = now.stats.clone();
        rates(&prev, &now, &mut stats);
        assert_eq!(stats.interval_ms, 1250);
        assert_eq!(stats.cpu_percent, 100.0);
        assert_eq!(stats.rx_bytes_per_sec, 4000.0);
        assert_eq!(stats.drives[0].reads_per_sec, 20.0);
        assert_eq!(stats.drives[0].read_bytes_per_sec, 81920.0);
    }

    #[test]
    fn a_counter_that_went_back_reads_as_no_change() {
        let start = Instant::now();
        let prev = raw(start, 5_000_000, 1000, 30);
        let now = raw(start + Duration::from_secs(1), 1_000_000, 10, 2);
        let mut stats = now.stats.clone();
        rates(&prev, &now, &mut stats);
        assert_eq!(stats.cpu_percent, 0.0);
        assert_eq!(stats.rx_bytes_per_sec, 0.0);
        assert_eq!(stats.drives[0].reads_per_sec, 0.0);
    }

    #[test]
    fn no_rates_span_a_reading_without_the_vm() {
        let start = Instant::now();
        let mut prev = raw(start, 0, 0, 0);
        prev.is_live = false;
        let now = raw(start + Duration::from_secs(1), 1_000_000, 10, 2);
        let mut stats = now.stats.clone();
        rates(&prev, &now, &mut stats);
        assert_eq!((stats.interval_ms, stats.cpu_percent), (0, 0.0));
        assert!(!is_complete(&now));
    }

    #[test]
    fn an_interval_is_held_between_a_second_and_an_hour() {
        assert_eq!(interval(0), PERIOD);
        assert_eq!(interval(10), PERIOD);
        assert_eq!(interval(5000), Duration::from_secs(5));
        assert_eq!(interval(u32::MAX), MAX_INTERVAL);
    }
}
