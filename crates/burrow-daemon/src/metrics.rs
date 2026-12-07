//! Per-sandbox usage as OpenTelemetry metrics, for charts.
//!
//! The reaper publishes every sandbox's totals on its tick and the exporter
//! reads the latest of them on the same period, so each sandbox gets one point
//! per tick. The counters are the same totals the events and the ledger carry,
//! so a chart and the ledger cannot disagree about what was counted, only
//! about when it was read. The names carry their units, so a Prometheus
//! export reads `burrow_sandbox_cpu_usec_total` rather than growing a suffix.
//! Every figure is the host's: nothing the guest reports is exported.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use opentelemetry::KeyValue;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reading {
    pub sandbox_id: String,
    pub template: String,
    pub tags: HashMap<String, String>,
    pub cpu_usage_usec: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub egress_throttled: u64,
    pub ingress_throttled: u64,
    pub disk_throttled: u64,
    /// Memory the running VM was given, its limit; 0 while it is suspended
    /// or stopped.
    pub mem_mib: u64,
    /// Host memory the VMM holds, as its cgroup or process reads.
    pub mem_resident_mib: u64,
    pub vcpus: u32,
    /// Over the time since the last publish; filled in by
    /// [`SandboxMetrics::publish`].
    pub cpu_percent: f64,
}

impl Reading {
    /// Every tag as an attribute of its own, so a collector can group by it,
    /// then the fixed ones, which a tag of the same name does not replace.
    fn attributes(&self, node_id: &str) -> Vec<KeyValue> {
        let mut attributes: Vec<KeyValue> = self
            .tags
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "sandbox_id" | "template" | "node_id"))
            .map(|(key, value)| KeyValue::new(key.clone(), value.clone()))
            .collect();
        attributes.push(KeyValue::new("sandbox_id", self.sandbox_id.clone()));
        attributes.push(KeyValue::new("template", self.template.clone()));
        attributes.push(KeyValue::new("node_id", node_id.to_string()));
        attributes
    }
}

/// How the node's object-store collector is faring. A collector that cannot
/// finish a pass deletes nothing, so the store grows until it can.
const MAX_ERROR_BYTES: usize = 512;

#[derive(Debug, Default)]
pub struct Collector {
    state: Mutex<CollectorState>,
}

#[derive(Debug, Default, Clone)]
struct CollectorState {
    /// Unix seconds; 0 before the first pass here succeeds.
    succeeded_at: i64,
    error: Option<String>,
    failures: u32,
}

impl Collector {
    pub fn succeeded(&self, at: i64) {
        *self.state.lock().unwrap() = CollectorState {
            succeeded_at: at,
            error: None,
            failures: 0,
        };
    }

    /// Records a failed pass and says how many have failed in a row. The
    /// error is cut to [`MAX_ERROR_BYTES`], since it rides every heartbeat.
    pub fn failed(&self, mut err: String) -> u32 {
        if err.len() > MAX_ERROR_BYTES {
            let mut end = MAX_ERROR_BYTES;
            while !err.is_char_boundary(end) {
                end -= 1;
            }
            err.truncate(end);
        }
        let mut state = self.state.lock().unwrap();
        state.error = Some(err);
        state.failures += 1;
        state.failures
    }

    pub fn succeeded_at(&self) -> i64 {
        self.state.lock().unwrap().succeeded_at
    }

    /// Why the latest pass failed, while it is the latest.
    pub fn error(&self) -> Option<String> {
        self.state.lock().unwrap().error.clone()
    }
}

#[derive(Clone, Default)]
pub struct SandboxMetrics {
    readings: Arc<Mutex<Vec<Reading>>>,
    /// Each sandbox's CPU total at the last publish, and when.
    cpu_marks: Arc<Mutex<HashMap<String, (u64, std::time::Instant)>>>,
    /// The node's CPU ledger at the last reaper tick: (committed, sleeping) millis.
    cpu_ledger: Arc<Mutex<(u64, u64)>>,
    /// Unix seconds the current drain began, or 0 when the node is not draining.
    drain_started: Arc<std::sync::atomic::AtomicI64>,
    pub collector: Arc<Collector>,
}

impl SandboxMetrics {
    /// Records the node's CPU ledger, which the heartbeat also carries, so an
    /// operator can see a suspended sandbox still holding committed CPU.
    pub fn publish_cpu_ledger(&self, committed_millis: u64, sleeping_millis: u64) {
        *self.cpu_ledger.lock().unwrap() = (committed_millis, sleeping_millis);
    }

    /// Records a drain transition. The first second of a drain is kept until it
    /// ends, so repeated `set_drain(true)` calls do not restart the clock.
    pub fn publish_drain(&self, draining: bool, at_unix_s: i64) {
        use std::sync::atomic::Ordering;
        if draining {
            let _ = self.drain_started.compare_exchange(
                0,
                at_unix_s,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        } else {
            self.drain_started.store(0, Ordering::Relaxed);
        }
    }
    pub fn publish(&self, mut readings: Vec<Reading>) {
        let now = std::time::Instant::now();
        let mut marks = self.cpu_marks.lock().unwrap();
        for reading in &mut readings {
            if let Some((usec, at)) = marks.get(&reading.sandbox_id) {
                reading.cpu_percent = crate::sandbox::stats::cpu_percent(
                    reading.cpu_usage_usec.saturating_sub(*usec),
                    now.saturating_duration_since(*at),
                    reading.vcpus,
                );
            }
        }
        *marks = readings
            .iter()
            .map(|reading| (reading.sandbox_id.clone(), (reading.cpu_usage_usec, now)))
            .collect();
        *self.readings.lock().unwrap() = readings;
    }

    /// Registers the instruments on the global meter. Without an exporter the
    /// global meter is a no-op and nothing is read.
    pub fn register(
        &self,
        node_id: Arc<Mutex<String>>,
        cold_boots: Arc<crate::coldboot::ColdBoots>,
    ) {
        let meter = opentelemetry::global::meter("burrowd");
        let observe = |pick: fn(&Reading) -> u64| {
            let readings = Arc::clone(&self.readings);
            let node_id = Arc::clone(&node_id);
            move |observer: &dyn opentelemetry::metrics::AsyncInstrument<u64>| {
                let node_id = node_id.lock().unwrap().clone();
                for reading in readings.lock().unwrap().iter() {
                    observer.observe(pick(reading), &reading.attributes(&node_id));
                }
            }
        };
        meter
            .u64_observable_counter("burrow.sandbox.cpu_usec")
            .with_description("Host CPU time the sandbox's VM has used")
            .with_callback(observe(|r| r.cpu_usage_usec))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.rx_bytes")
            .with_description("Bytes the sandbox has received")
            .with_callback(observe(|r| r.rx_bytes))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.tx_bytes")
            .with_description("Bytes the sandbox has sent, allowed or not")
            .with_callback(observe(|r| r.tx_bytes))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.egress_throttled")
            .with_description("Times the sandbox's egress limit held back what it sent")
            .with_callback(observe(|r| r.egress_throttled))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.ingress_throttled")
            .with_description("Times the sandbox's ingress limit held back what it received")
            .with_callback(observe(|r| r.ingress_throttled))
            .build();
        meter
            .u64_observable_counter("burrow.sandbox.disk_throttled")
            .with_description("Times the sandbox's disk limit held back its drives' requests")
            .with_callback(observe(|r| r.disk_throttled))
            .build();
        meter
            .u64_observable_gauge("burrow.sandbox.mem_mib")
            .with_description("Memory the sandbox's running VM was given: its limit")
            .with_callback(observe(|r| r.mem_mib))
            .build();
        meter
            .u64_observable_gauge("burrow.sandbox.mem_resident_mib")
            .with_description("Host memory the sandbox's running VM holds")
            .with_callback(observe(|r| r.mem_resident_mib))
            .build();
        {
            let readings = Arc::clone(&self.readings);
            let node_id = Arc::clone(&node_id);
            meter
                .f64_observable_gauge("burrow.sandbox.cpu_percent")
                .with_description(
                    "Host CPU the sandbox's VM used since the last reading, as a percentage of its vCPUs",
                )
                .with_callback(move |observer| {
                    let node_id = node_id.lock().unwrap().clone();
                    for reading in readings.lock().unwrap().iter() {
                        observer.observe(reading.cpu_percent, &reading.attributes(&node_id));
                    }
                })
                .build();
        }

        let node = |pick: fn(&Collector) -> u64| {
            let collector = Arc::clone(&self.collector);
            let node_id = Arc::clone(&node_id);
            move |observer: &dyn opentelemetry::metrics::AsyncInstrument<u64>| {
                let node_id = node_id.lock().unwrap().clone();
                observer.observe(pick(&collector), &[KeyValue::new("node_id", node_id)]);
            }
        };
        meter
            .u64_observable_gauge("burrow.node.gc_succeeded_unix_s")
            .with_description(
                "When the node's object-store collector last finished a pass; 0 before the first",
            )
            .with_callback(node(|c| c.succeeded_at().max(0) as u64))
            .build();
        meter
            .u64_observable_gauge("burrow.node.gc_stalled")
            .with_description("1 while the node's latest object-store collection failed")
            .with_callback(node(|c| u64::from(c.error().is_some())))
            .build();

        let boots = |pick: fn(&crate::coldboot::ColdBoots) -> u64| {
            let cold_boots = Arc::clone(&cold_boots);
            let node_id = Arc::clone(&node_id);
            move |observer: &dyn opentelemetry::metrics::AsyncInstrument<u64>| {
                let node_id = node_id.lock().unwrap().clone();
                observer.observe(pick(&cold_boots), &[KeyValue::new("node_id", node_id)]);
            }
        };
        meter
            .u64_observable_gauge("burrow.node.cold_boots_waiting")
            .with_description("Cold boots waiting for a --cold-boots slot")
            .with_callback(boots(crate::coldboot::ColdBoots::waiting))
            .build();
        meter
            .u64_observable_gauge("burrow.node.cold_boots_running")
            .with_description("Cold boots holding a --cold-boots slot")
            .with_callback(boots(crate::coldboot::ColdBoots::running))
            .build();

        let ledger = Arc::clone(&self.cpu_ledger);
        let ledger_node = Arc::clone(&node_id);
        meter
            .u64_observable_gauge("burrow.node.committed_cpu_millis")
            .with_description(
                "Host CPU promised to this node's sandboxes, running or suspended, in millicores",
            )
            .with_callback(move |observer| {
                let (committed, _) = *ledger.lock().unwrap();
                let node_id = ledger_node.lock().unwrap().clone();
                observer.observe(committed, &[KeyValue::new("node_id", node_id)]);
            })
            .build();
        let ledger = Arc::clone(&self.cpu_ledger);
        let ledger_node = Arc::clone(&node_id);
        meter
            .u64_observable_gauge("burrow.node.sleeping_cpu_millis")
            .with_description(
                "Host CPU this node's suspended sandboxes would need if they all woke, in millicores",
            )
            .with_callback(move |observer| {
                let (_, sleeping) = *ledger.lock().unwrap();
                let node_id = ledger_node.lock().unwrap().clone();
                observer.observe(sleeping, &[KeyValue::new("node_id", node_id)]);
            })
            .build();
        let drain = Arc::clone(&self.drain_started);
        let drain_node = Arc::clone(&node_id);
        meter
            .u64_observable_gauge("burrow.node.drain_started_unix_s")
            .with_description("When the node's current drain began; 0 when it is not draining")
            .with_callback(move |observer| {
                let started = drain.load(std::sync::atomic::Ordering::Relaxed).max(0) as u64;
                let node_id = drain_node.lock().unwrap().clone();
                observer.observe(started, &[KeyValue::new("node_id", node_id)]);
            })
            .build();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_collector_is_stalled_from_a_failed_pass_until_one_succeeds() {
        let collector = Collector::default();
        assert_eq!((collector.succeeded_at(), collector.error()), (0, None));
        collector.succeeded(100);
        assert_eq!(collector.failed("unreadable manifest".into()), 1);
        assert_eq!(collector.failed("unreadable manifest".into()), 2);
        assert_eq!(collector.succeeded_at(), 100);
        assert_eq!(collector.error().as_deref(), Some("unreadable manifest"));
        collector.succeeded(200);
        assert_eq!((collector.succeeded_at(), collector.error()), (200, None));
        assert_eq!(collector.failed("again".into()), 1);
    }

    #[test]
    fn a_collector_error_is_cut_on_a_character_boundary() {
        let collector = Collector::default();
        collector.failed(format!("x{}", "é".repeat(600)));
        let error = collector.error().unwrap();
        assert_eq!(error.len(), 511);
        assert!(error.ends_with('é'));
    }

    #[test]
    fn cpu_percent_is_over_the_time_between_publishes() {
        let metrics = SandboxMetrics::default();
        let reading = |cpu_usage_usec| Reading {
            sandbox_id: "sbx_1".into(),
            vcpus: 2,
            cpu_usage_usec,
            ..Default::default()
        };
        metrics.publish(vec![reading(0)]);
        assert_eq!(metrics.readings.lock().unwrap()[0].cpu_percent, 0.0);
        std::thread::sleep(std::time::Duration::from_millis(50));
        metrics.publish(vec![reading(100_000)]);
        let percent = metrics.readings.lock().unwrap()[0].cpu_percent;
        assert!(percent > 0.0 && percent <= 100.0, "{percent}");
    }

    #[test]
    fn a_drain_keeps_its_first_start_until_it_ends() {
        let metrics = SandboxMetrics::default();
        metrics.publish_drain(true, 100);
        assert_eq!(
            metrics
                .drain_started
                .load(std::sync::atomic::Ordering::Relaxed),
            100
        );
        metrics.publish_drain(true, 200);
        assert_eq!(
            metrics
                .drain_started
                .load(std::sync::atomic::Ordering::Relaxed),
            100
        );
        metrics.publish_drain(false, 300);
        assert_eq!(
            metrics
                .drain_started
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn the_cpu_ledger_keeps_committed_and_sleeping_apart() {
        let metrics = SandboxMetrics::default();
        metrics.publish_cpu_ledger(4_000, 1_500);
        assert_eq!(*metrics.cpu_ledger.lock().unwrap(), (4_000, 1_500));
    }

    #[test]
    fn tags_become_attributes_and_cannot_replace_the_fixed_ones() {
        let reading = Reading {
            sandbox_id: "sbx_1".into(),
            template: "alpine".into(),
            tags: HashMap::from([
                ("customer".into(), "acme".into()),
                ("template".into(), "spoofed".into()),
            ]),
            ..Default::default()
        };
        let attributes: HashMap<String, String> = reading
            .attributes("node_a")
            .into_iter()
            .map(|kv| (kv.key.to_string(), kv.value.to_string()))
            .collect();
        assert_eq!(attributes["customer"], "acme");
        assert_eq!(attributes["template"], "alpine");
        assert_eq!(attributes["node_id"], "node_a");
        assert_eq!(attributes["sandbox_id"], "sbx_1");
        assert_eq!(attributes.len(), 4);
    }
}
