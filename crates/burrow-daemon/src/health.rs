//! Whether this node can take new sandboxes: its readiness checks, served on
//! `--health-listen` and carried in every heartbeat.
//!
//! The checks that look outside the process (the device, the binaries, the
//! data directory and the object store) run in the background every
//! [`PROBE_INTERVAL`], so a probe reads only memory.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use burrow_common::health::{Check, Report};
use burrow_proto::common::v1 as common;

const PROBE_INTERVAL: Duration = Duration::from_secs(15);
/// How long one look at the object store may take before it counts as
/// unreachable.
const STORE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct State {
    /// The last registration or heartbeat the orchestrator applied.
    heard_at: Mutex<Option<Instant>>,
    interval_secs: AtomicU64,
    recovery_total: AtomicUsize,
    recovery_done: AtomicUsize,
    is_recovered: AtomicBool,
    probed: Mutex<Option<Probes>>,
}

static STATE: LazyLock<State> = LazyLock::new(State::default);

/// What the background checks last found: `Err` with why for a failure.
#[derive(Debug, Clone)]
pub struct Probes {
    /// `None` where no offered hypervisor needs KVM.
    pub kvm: Option<Result<(), String>>,
    pub binaries: Vec<(String, Result<(), String>)>,
    pub data_dir: Result<(), String>,
    pub object_store: Result<(), String>,
}

/// Everything the checks are decided from.
#[derive(Debug, Clone, Default)]
pub struct Inputs {
    pub has_credential: bool,
    pub heard_ago: Option<Duration>,
    pub interval: Duration,
    pub recovery_left: Option<usize>,
    pub probes: Option<Probes>,
    pub is_cpu_baseline_pending: bool,
}

pub fn heard_from_orchestrator(interval: Duration) {
    *STATE.heard_at.lock().unwrap() = Some(Instant::now());
    STATE
        .interval_secs
        .store(interval.as_secs(), Ordering::Relaxed);
}

pub fn recovery_started(total: usize) {
    STATE.recovery_total.store(total, Ordering::Relaxed);
}

pub fn recovered_one() {
    STATE.recovery_done.fetch_add(1, Ordering::Relaxed);
}

pub fn recovery_finished() {
    STATE.is_recovered.store(true, Ordering::Release);
}

fn inputs(credentials: &crate::credential::Credentials) -> Inputs {
    let left = STATE.recovery_total.load(Ordering::Relaxed)
        - STATE
            .recovery_done
            .load(Ordering::Relaxed)
            .min(STATE.recovery_total.load(Ordering::Relaxed));
    Inputs {
        has_credential: credentials.is_own(),
        heard_ago: STATE.heard_at.lock().unwrap().map(|at| at.elapsed()),
        interval: Duration::from_secs(STATE.interval_secs.load(Ordering::Relaxed)),
        recovery_left: match STATE.is_recovered.load(Ordering::Acquire) {
            true => None,
            false => Some(left),
        },
        probes: STATE.probed.lock().unwrap().clone(),
        is_cpu_baseline_pending: !crate::cpuid::is_settled(),
    }
}

/// How long the node may go without the orchestrator applying a heartbeat
/// before it counts as unregistered: three beats, and never under 15 s.
fn heard_within(interval: Duration) -> Duration {
    (interval * 3).max(Duration::from_secs(15))
}

/// The readiness checks, in the order they are listed.
pub fn checks(inputs: &Inputs) -> Vec<Check> {
    let mut checks = Vec::new();
    checks.push(match (inputs.has_credential, inputs.heard_ago) {
        (false, _) | (_, None) => Check::fail("registered", "not registered with the orchestrator"),
        (true, Some(ago)) if ago >= heard_within(inputs.interval) => Check::fail(
            "registered",
            format!("no heartbeat applied for {}s", ago.as_secs()),
        ),
        (true, Some(_)) => Check::pass("registered"),
    });
    checks.push(match inputs.recovery_left {
        None => Check::pass("recovery"),
        Some(0) => Check::fail("recovery", "not started"),
        Some(1) => Check::fail("recovery", "1 sandbox left"),
        Some(left) => Check::fail("recovery", format!("{left} sandboxes left")),
    });
    match &inputs.probes {
        None => checks.push(Check::fail("probes", "not run yet")),
        Some(probes) => {
            if let Some(kvm) = &probes.kvm {
                checks.push(as_check("kvm", kvm));
            }
            for (name, binary) in &probes.binaries {
                checks.push(as_check(&format!("binary:{name}"), binary));
            }
            checks.push(as_check("data_dir", &probes.data_dir));
            checks.push(as_check("object_store", &probes.object_store));
        }
    }
    checks.push(match inputs.is_cpu_baseline_pending {
        true => Check::fail(
            "cpu_baseline",
            "waiting for the orchestrator to say which CPU new guests are shown",
        ),
        false => Check::pass("cpu_baseline"),
    });
    checks
}

fn as_check(name: &str, result: &Result<(), String>) -> Check {
    match result {
        Ok(()) => Check::pass(name),
        Err(why) => Check::fail(name, why.clone()),
    }
}

/// The node's report, with its migration passes as notes.
pub fn report(credentials: &crate::credential::Credentials) -> Report {
    Report {
        checks: checks(&inputs(credentials)),
        notes: crate::migrate_0_3::migrations()
            .into_iter()
            .map(|m| (format!("migration {}", m.name), m.detail))
            .collect(),
    }
}

/// The checks as a heartbeat carries them.
pub fn readiness(credentials: &crate::credential::Credentials) -> Vec<common::ReadinessCheck> {
    checks(&inputs(credentials))
        .into_iter()
        .map(|check| common::ReadinessCheck {
            is_passing: check.is_passing(),
            reason: check.failure.unwrap_or_default(),
            name: check.name,
        })
        .collect()
}

/// What the background checks look at.
pub struct Prober {
    pub data_dir: PathBuf,
    pub binaries: Vec<(String, PathBuf)>,
    pub is_kvm_needed: bool,
    pub object_store: crate::objstore::ObjectStore,
}

impl Prober {
    /// Runs the checks now and every [`PROBE_INTERVAL`] after.
    pub fn spawn(self) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(PROBE_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let probes = self.probe().await;
                *STATE.probed.lock().unwrap() = Some(probes);
            }
        });
    }

    async fn probe(&self) -> Probes {
        let kvm = self.is_kvm_needed.then(kvm);
        let binaries = self
            .binaries
            .iter()
            .map(|(name, path)| (name.clone(), executable(path)))
            .collect();
        let data_dir = writable(&self.data_dir).await;
        let object_store =
            match tokio::time::timeout(STORE_TIMEOUT, self.object_store.exists(".readyz")).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(err)) => Err(format!("unreachable: {}", err.message())),
                Err(_) => Err(format!("no answer within {}s", STORE_TIMEOUT.as_secs())),
            };
        Probes {
            kvm,
            binaries,
            data_dir,
            object_store,
        }
    }
}

fn kvm() -> Result<(), String> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map(drop)
        .map_err(|err| format!("/dev/kvm: {err}"))
}

fn executable(path: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() && meta.permissions().mode() & 0o111 != 0 => Ok(()),
        Ok(_) => Err(format!("{} is not an executable file", path.display())),
        Err(err) => Err(format!("{}: {err}", path.display())),
    }
}

async fn writable(dir: &std::path::Path) -> Result<(), String> {
    let probe = dir.join(".readyz");
    tokio::fs::write(&probe, b"")
        .await
        .map_err(|err| format!("{} is not writable: {err}", dir.display()))?;
    tokio::fs::remove_file(&probe)
        .await
        .map_err(|err| format!("{}: {err}", probe.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> Inputs {
        Inputs {
            has_credential: true,
            heard_ago: Some(Duration::from_secs(1)),
            interval: Duration::from_secs(5),
            recovery_left: None,
            probes: Some(Probes {
                kvm: Some(Ok(())),
                binaries: vec![("firecracker".into(), Ok(()))],
                data_dir: Ok(()),
                object_store: Ok(()),
            }),
            is_cpu_baseline_pending: false,
        }
    }

    fn failing(inputs: &Inputs) -> Vec<(String, String)> {
        checks(inputs)
            .into_iter()
            .filter_map(|check| Some((check.name, check.failure?)))
            .collect()
    }

    #[test]
    fn a_registered_recovered_node_with_every_probe_passing_is_ready() {
        assert_eq!(failing(&ready()), Vec::<(String, String)>::new());
    }

    #[test]
    fn a_node_is_unregistered_without_a_credential_or_a_recent_heartbeat() {
        let never = Inputs {
            heard_ago: None,
            ..ready()
        };
        let silent = Inputs {
            heard_ago: Some(Duration::from_secs(20)),
            ..ready()
        };
        let joining = Inputs {
            has_credential: false,
            ..ready()
        };
        assert_eq!(
            failing(&never),
            [(
                "registered".into(),
                "not registered with the orchestrator".into()
            )]
        );
        assert_eq!(
            failing(&silent),
            [("registered".into(), "no heartbeat applied for 20s".into())]
        );
        assert_eq!(failing(&joining)[0].0, "registered");
    }

    #[test]
    fn recovery_names_the_sandboxes_left() {
        let recovering = Inputs {
            recovery_left: Some(12),
            ..ready()
        };
        assert_eq!(
            failing(&recovering),
            [("recovery".into(), "12 sandboxes left".into())]
        );
    }

    #[test]
    fn each_probe_fails_on_its_own() {
        let mut inputs = ready();
        inputs.probes = Some(Probes {
            kvm: Some(Err("/dev/kvm: No such file or directory".into())),
            binaries: vec![
                ("firecracker".into(), Ok(())),
                (
                    "cloud-hypervisor".into(),
                    Err("/usr/local/bin/cloud-hypervisor: not found".into()),
                ),
            ],
            data_dir: Err("/var/lib/burrow is not writable".into()),
            object_store: Err("unreachable: connection refused".into()),
        });
        let names: Vec<_> = failing(&inputs).into_iter().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            ["kvm", "binary:cloud-hypervisor", "data_dir", "object_store"]
        );
        inputs.probes = None;
        assert_eq!(failing(&inputs), [("probes".into(), "not run yet".into())]);
    }

    #[test]
    fn a_pending_cpu_baseline_holds_the_node_back() {
        let pending = Inputs {
            is_cpu_baseline_pending: true,
            ..ready()
        };
        assert_eq!(failing(&pending)[0].0, "cpu_baseline");
    }

    #[tokio::test]
    async fn the_probes_find_a_missing_binary_and_an_unwritable_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(writable(dir.path()).await, Ok(()));
        assert!(writable(&dir.path().join("missing")).await.is_err());
        let script = dir.path().join("vmm");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        assert!(executable(&script).is_err());
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(executable(&script), Ok(()));
        assert!(executable(&dir.path().join("nothing")).is_err());
    }
}
