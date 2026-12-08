//! CPU baselines: the CPU every new x86_64 guest in a pool of nodes is
//! shown, so that its saved memory restores on any node of the pool.
//!
//! A pool is the nodes of one CPU vendor, divided further by the value of
//! one label under `--cpu-baseline-pool`. Its baseline is the features every
//! node had, the narrowest physical address width among them and the
//! IA32_ARCH_CAPABILITIES all of them can stand behind. A node lists
//! `arch_capabilities` only where it can set the MSR in a guest, which is
//! never on AMD, so a baseline has the MSR only where every node of an
//! Intel pool can set it, and otherwise hides it. It is computed
//! when the pool is first seen and pinned in the store: a node joining
//! later does not narrow it, since memory saved under it would then no
//! longer restore where it did, and a node that cannot show all of it is
//! given no guest under it. An operator recomputes it with
//! SetCpuBaseline. aarch64 nodes have none, and show guests their own CPU.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use burrow_proto::api::v1 as api;
use burrow_proto::common::v1::{CpuFingerprint, NodeInfo};
use sha2::Digest as _;

/// Whether new guests boot under their pool's baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Mode {
    #[default]
    Auto,
    Off,
}

/// SVM and VMX, which nested virtualization decides about, not the baseline:
/// left out of every baseline, and never hidden by one.
pub const VIRTUALIZATION: [&str; 2] = ["cpuid.0x1.0.ecx.5", "cpuid.0x80000001.0.ecx.2"];

/// Features guest kernels rely on for speed, by fingerprint name and the
/// name /proc/cpuinfo gives them. TSC-deadline and the invariant TSC are in
/// leaves a baseline never narrows.
pub const KERNEL_FEATURES: [(&str, &str); 3] = [
    ("cpuid.0x1.0.ecx.17", "pcid"),
    ("invpcid", "invpcid"),
    ("x2apic", "x2apic"),
];

/// IA32_ARCH_CAPABILITIES bits that admit a weakness (RSBA, RRSBA): kept
/// where any node has them. Every other bit says the CPU is free of one or
/// offers a control, and is kept only where every node has it.
pub const ARCH_CAPABILITIES_WEAK: u64 = (1 << 2) | (1 << 19);

/// Whether CPUs of `vendor` can be given a baseline.
pub fn is_maskable(vendor: &str) -> bool {
    !vendor.is_empty() && !vendor.starts_with("0x")
}

/// The baseline of `cpus`, all of `vendor`.
pub fn compute(vendor: &str, cpus: &[&CpuFingerprint]) -> CpuFingerprint {
    let mut features: Option<BTreeSet<&str>> = None;
    let mut bits = u32::MAX;
    let mut strong = u64::MAX;
    let mut weak = 0;
    for cpu in cpus {
        let own: BTreeSet<&str> = cpu
            .features
            .iter()
            .map(String::as_str)
            .filter(|f| !VIRTUALIZATION.contains(f))
            .collect();
        features = Some(match features {
            Some(all) => all.intersection(&own).copied().collect(),
            None => own,
        });
        bits = bits.min(cpu.physical_address_bits);
        strong &= cpu.arch_capabilities;
        weak |= cpu.arch_capabilities;
    }
    let features: Vec<String> = features
        .unwrap_or_default()
        .into_iter()
        .map(str::to_string)
        .collect();
    let arch_capabilities = match has_arch_capabilities(&features) {
        true => (strong & !ARCH_CAPABILITIES_WEAK) | (weak & ARCH_CAPABILITIES_WEAK),
        false => 0,
    };
    let mut baseline = CpuFingerprint {
        vendor: vendor.to_string(),
        features,
        physical_address_bits: if cpus.is_empty() { 0 } else { bits },
        arch_capabilities,
        ..Default::default()
    };
    baseline.baseline = id(&baseline);
    baseline
}

fn has_arch_capabilities(features: &[String]) -> bool {
    features.iter().any(|f| f == "arch_capabilities")
}

/// `cb1-` and 16 hex digits of the SHA-256 of what the baseline shows, so
/// the same baseline computed twice has the same id.
pub fn id(cpu: &CpuFingerprint) -> String {
    let mut hash = sha2::Sha256::new();
    hash.update(format!(
        "{}\n{}\n{:x}\n{}",
        cpu.vendor,
        cpu.physical_address_bits,
        cpu.arch_capabilities,
        cpu.features.join(" ")
    ));
    format!("cb1-{}", &hex::encode(hash.finalize())[..16])
}

/// How `host` falls short of showing a guest `baseline`; empty when it
/// does not. The rule a guest saved under a baseline restores by.
pub fn lacking(baseline: &CpuFingerprint, host: Option<&CpuFingerprint>) -> Vec<String> {
    let Some(host) = host else {
        return vec!["reports no CPU fingerprint".into()];
    };
    let mut out = Vec::new();
    if host.vendor != baseline.vendor {
        out.push(format!(
            "has vendor {}, not {}",
            host.vendor, baseline.vendor
        ));
        return out;
    }
    if host.physical_address_bits < baseline.physical_address_bits {
        out.push(format!(
            "has {}-bit physical addresses, fewer than {}",
            host.physical_address_bits, baseline.physical_address_bits
        ));
    }
    let missing: Vec<&str> = baseline
        .features
        .iter()
        .filter(|f| !host.features.contains(f))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        out.push(format!("lacks {}", missing.join(" ")));
    }
    let strong = baseline.arch_capabilities & !ARCH_CAPABILITIES_WEAK & !host.arch_capabilities;
    let weak = host.arch_capabilities & ARCH_CAPABILITIES_WEAK & !baseline.arch_capabilities;
    if has_arch_capabilities(&baseline.features) && (strong != 0 || weak != 0) {
        out.push(format!(
            "differs from IA32_ARCH_CAPABILITIES {:#x} in bits {:#x}",
            baseline.arch_capabilities,
            strong | weak
        ));
    }
    out
}

/// What `host` has that `baseline` hides from guests.
pub fn hidden(baseline: &CpuFingerprint, host: &CpuFingerprint) -> Vec<String> {
    host.features
        .iter()
        .filter(|f| !baseline.features.contains(f) && !VIRTUALIZATION.contains(&f.as_str()))
        .cloned()
        .collect()
}

/// [`KERNEL_FEATURES`] some of `cpus` has and `baseline` does not.
pub fn missing_kernel_features(baseline: &CpuFingerprint, cpus: &[&CpuFingerprint]) -> Vec<String> {
    KERNEL_FEATURES
        .iter()
        .filter(|(name, _)| {
            !baseline.features.iter().any(|f| f == name)
                && cpus
                    .iter()
                    .any(|cpu| cpu.features.iter().any(|f| f == name))
        })
        .map(|(_, shown)| shown.to_string())
        .collect()
}

/// A pool's key in the store: the vendor, and `label=value` or empty.
pub type Pool = (String, String);

/// Pinned baselines by pool, with when each was pinned.
pub type Pinned = HashMap<Pool, (CpuFingerprint, i64)>;

/// What the orchestrator knows of the fleet's baselines.
pub struct CpuBaselines {
    pub mode: Mode,
    /// The label dividing nodes into pools, if any.
    pub label: Option<String>,
    /// The pinned baselines by pool, with when they were pinned, as last
    /// read from the store.
    pinned: std::sync::Mutex<Option<(Instant, Pinned)>>,
    /// No pool is pinned before this, so the nodes already running when
    /// the orchestrator starts have all registered by the first pin.
    pins_from: Instant,
}

/// How long after startup the first baselines are pinned.
const PIN_AFTER: Duration = Duration::from_secs(15);

/// How long a read of the store's baselines stands, so a baseline another
/// replica pinned or an operator set reaches this one soon after.
const PINNED_FOR: Duration = Duration::from_secs(10);

impl CpuBaselines {
    pub fn new(mode: Mode, label: Option<String>) -> Self {
        Self {
            mode,
            label: label.filter(|label| !label.is_empty()),
            pinned: Default::default(),
            pins_from: Instant::now() + PIN_AFTER,
        }
    }

    /// The pool `info` is in, `None` for a node given no baseline.
    pub fn pool_of(&self, info: &NodeInfo) -> Option<Pool> {
        let cpu = info.cpu.as_ref()?;
        if self.mode == Mode::Off || !is_maskable(&cpu.vendor) {
            return None;
        }
        let pool = match &self.label {
            Some(label) => format!(
                "{label}={}",
                info.labels.get(label).map_or("", String::as_str)
            ),
            None => String::new(),
        };
        Some((cpu.vendor.clone(), pool))
    }

    /// `pool` as an operator names it: the label's value.
    pub fn pool_value<'a>(&self, pool: &'a str) -> &'a str {
        pool.split_once('=').map_or(pool, |(_, value)| value)
    }

    /// The store's pool key for the value an operator names.
    pub fn pool_key(&self, value: &str) -> String {
        match &self.label {
            Some(label) => format!("{label}={value}"),
            None => String::new(),
        }
    }

    /// The last read, and whether it is recent enough to stand.
    fn cached(&self) -> (bool, Pinned) {
        match &*self.pinned.lock().unwrap() {
            Some((at, pinned)) => (at.elapsed() < PINNED_FOR, pinned.clone()),
            None => (false, HashMap::new()),
        }
    }

    fn remember(&self, pinned: Pinned) {
        *self.pinned.lock().unwrap() = Some((Instant::now(), pinned));
    }

    /// `pinned`'s baseline for `info`'s pool, if `info`'s CPU has all of
    /// it; otherwise why not.
    pub fn for_node(
        &self,
        pinned: &Pinned,
        info: &NodeInfo,
    ) -> Result<Option<CpuFingerprint>, String> {
        let Some(pool) = self.pool_of(info) else {
            return Ok(None);
        };
        let Some((baseline, _)) = pinned.get(&pool) else {
            return Ok(None);
        };
        let lacking = lacking(baseline, info.cpu.as_ref());
        match lacking.is_empty() {
            true => Ok(Some(baseline.clone())),
            false => Err(format!(
                "cannot show guests CPU baseline {}: {}",
                baseline.baseline,
                lacking.join(", ")
            )),
        }
    }

    /// Whether `info`'s pool is one `pinned` has no baseline for yet, so the
    /// node does not know what it will boot new guests under. A node given
    /// no baseline at all knows: it shows them its own CPU.
    pub fn is_pending(&self, pinned: &Pinned, info: &NodeInfo) -> bool {
        self.pool_of(info)
            .is_some_and(|pool| !pinned.contains_key(&pool))
    }

    /// The pools `nodes` are in that `pinned` has no baseline for yet, each
    /// with the baseline their nodes make.
    pub fn unpinned<'a>(
        &self,
        pinned: &Pinned,
        nodes: impl Iterator<Item = &'a NodeInfo>,
    ) -> Vec<(Pool, CpuFingerprint)> {
        let mut pools: HashMap<Pool, Vec<&CpuFingerprint>> = HashMap::new();
        for info in nodes {
            if let (Some(pool), Some(cpu)) = (self.pool_of(info), info.cpu.as_ref())
                && !pinned.contains_key(&pool)
            {
                pools.entry(pool).or_default().push(cpu);
            }
        }
        let mut out: Vec<_> = pools
            .into_iter()
            .map(|(pool, cpus)| {
                let baseline = compute(&pool.0, &cpus);
                (pool, baseline)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The baselines as ListCpuBaselines reports them, against `nodes`.
    pub fn report<'a>(
        &self,
        pinned: &Pinned,
        nodes: impl Iterator<Item = &'a NodeInfo> + Clone,
    ) -> api::ListCpuBaselinesResponse {
        let mut baselines: Vec<api::CpuBaseline> = pinned
            .iter()
            .filter(|((_, pool), _)| match &self.label {
                Some(label) => pool
                    .split_once('=')
                    .is_some_and(|(key, _)| key == label.as_str()),
                None => pool.is_empty(),
            })
            .map(|((vendor, pool), (baseline, at))| {
                let members: Vec<&NodeInfo> = nodes
                    .clone()
                    .filter(|info| {
                        self.pool_of(info).as_ref() == Some(&(vendor.clone(), pool.clone()))
                    })
                    .collect();
                let cpus: Vec<&CpuFingerprint> = members
                    .iter()
                    .filter_map(|info| info.cpu.as_ref())
                    .collect();
                api::CpuBaseline {
                    vendor: vendor.clone(),
                    pool: self.pool_value(pool).to_string(),
                    cpu: Some(baseline.clone()),
                    pinned_at_unix_ms: *at,
                    nodes: members
                        .iter()
                        .map(|info| api::CpuBaselineNode {
                            node_id: info.id.clone(),
                            lacking: lacking(baseline, info.cpu.as_ref()),
                            hidden: info
                                .cpu
                                .as_ref()
                                .map(|cpu| hidden(baseline, cpu))
                                .unwrap_or_default(),
                        })
                        .collect(),
                    missing_kernel_features: missing_kernel_features(baseline, &cpus),
                }
            })
            .collect();
        baselines.sort_by(|a, b| (&a.pool, &a.vendor).cmp(&(&b.pool, &b.vendor)));
        api::ListCpuBaselinesResponse {
            baselines,
            is_enabled: self.mode == Mode::Auto,
            pool_label: self.label.clone().unwrap_or_default(),
        }
    }
}

fn row(pool: &Pool, baseline: &CpuFingerprint, at: i64) -> burrow_store::CpuBaselineRow {
    burrow_store::CpuBaselineRow {
        vendor: pool.0.clone(),
        pool: pool.1.clone(),
        cpu: prost::Message::encode_to_vec(baseline),
        pinned_at_ms: at,
    }
}

async fn read(store: &burrow_store::Store) -> burrow_store::Result<Pinned> {
    let mut out = HashMap::new();
    for row in store.cpu_baselines().await? {
        match <CpuFingerprint as prost::Message>::decode(row.cpu.as_slice()) {
            Ok(cpu) => {
                out.insert((row.vendor, row.pool), (cpu, row.pinned_at_ms));
            }
            Err(err) => {
                tracing::warn!(vendor = row.vendor, pool = row.pool, %err, "an unreadable CPU baseline")
            }
        }
    }
    Ok(out)
}

/// The pinned baselines, read from the store again once the last read is
/// old. A pool the fleet's nodes are in that has none is pinned now, from
/// the nodes in it.
pub async fn pinned(state: &crate::OrchestratorState) -> Pinned {
    let baselines = &state.cpu_baselines;
    if baselines.mode == Mode::Off {
        return HashMap::new();
    }
    let (is_fresh, mut pinned) = baselines.cached();
    if !is_fresh && let Some(store) = &state.store {
        match read(store).await {
            Ok(read) => pinned = read,
            Err(err) => {
                tracing::warn!(%err, "could not read the CPU baselines; keeping the last read")
            }
        }
    }
    let fresh = match Instant::now() >= baselines.pins_from {
        true => baselines.unpinned(&pinned, state.nodes.infos().iter()),
        false => Vec::new(),
    };
    let mut is_contended = false;
    for (pool, baseline) in fresh {
        let at = burrow_common::unix_now_ms();
        let is_pinned = match &state.store {
            Some(store) => store.pin_cpu_baseline(&row(&pool, &baseline, at)).await,
            None => Ok(true),
        };
        match is_pinned {
            Ok(true) => {
                tracing::info!(
                    vendor = pool.0,
                    pool = pool.1,
                    baseline = baseline.baseline,
                    features = baseline.features.len(),
                    physical_address_bits = baseline.physical_address_bits,
                    "pinned a CPU baseline for a pool seen for the first time"
                );
                pinned.insert(pool, (baseline, at));
            }
            Ok(false) => is_contended = true,
            Err(err) => {
                tracing::warn!(vendor = pool.0, pool = pool.1, %err, "could not pin a CPU baseline")
            }
        }
    }
    if is_contended
        && let Some(store) = &state.store
        && let Ok(read) = read(store).await
    {
        pinned = read;
    }
    baselines.remember(pinned.clone());
    pinned
}

/// What `node_id` is told of the baseline it boots new guests under.
#[derive(Debug, Default)]
pub struct ForNode {
    pub baseline: Option<CpuFingerprint>,
    /// Its pool has no baseline pinned yet.
    pub is_pending: bool,
}

/// The baseline `node_id` is to boot new guests under, noting in the
/// registry whether it can show its pool's.
pub async fn for_node(state: &crate::OrchestratorState, node_id: &str) -> ForNode {
    let Some(info) = state.nodes.info(node_id) else {
        return ForNode {
            baseline: None,
            is_pending: true,
        };
    };
    let pinned = pinned(state).await;
    let is_pending = state.cpu_baselines.is_pending(&pinned, &info);
    let (baseline, gap) = match state.cpu_baselines.for_node(&pinned, &info) {
        Ok(baseline) => (baseline, None),
        Err(gap) => (None, Some(gap)),
    };
    if state.nodes.set_cpu_baseline_gap(node_id, gap.clone())
        && let Some(gap) = gap
    {
        tracing::warn!(
            node_id,
            gap,
            "node is given no sandbox that boots under its pool's CPU baseline"
        );
    }
    ForNode {
        baseline,
        is_pending,
    }
}

/// Recomputes the baselines of the pool an operator names from its nodes
/// now, one vendor's or every vendor's.
pub async fn set(
    state: &crate::OrchestratorState,
    pool_value: &str,
    vendor: &str,
) -> Result<(), tonic::Status> {
    let baselines = &state.cpu_baselines;
    if baselines.mode == Mode::Off {
        return Err(tonic::Status::failed_precondition(
            "CPU baselines are off (burrow-orchestrator --cpu-baseline off)",
        ));
    }
    let key = baselines.pool_key(pool_value);
    let infos = state.nodes.infos();
    let recomputed: Vec<(Pool, CpuFingerprint)> = baselines
        .unpinned(&HashMap::new(), infos.iter())
        .into_iter()
        .filter(|((v, pool), _)| *pool == key && (vendor.is_empty() || v == vendor))
        .collect();
    if recomputed.is_empty() {
        return Err(tonic::Status::not_found(match vendor {
            "" => format!("no node reporting an x86_64 CPU is in pool {pool_value:?}"),
            vendor => format!("no node reporting a {vendor} CPU is in pool {pool_value:?}"),
        }));
    }
    let Some(store) = &state.store else {
        return Err(tonic::Status::unavailable("the orchestrator has no store"));
    };
    for (pool, baseline) in recomputed {
        store
            .set_cpu_baseline(&row(&pool, &baseline, burrow_common::unix_now_ms()))
            .await
            .map_err(|err| tonic::Status::unavailable(format!("recording the baseline: {err}")))?;
        tracing::warn!(
            vendor = pool.0,
            pool = pool.1,
            baseline = baseline.baseline,
            features = baseline.features.len(),
            physical_address_bits = baseline.physical_address_bits,
            "an operator recomputed a CPU baseline; guests already booted keep the CPU they were shown"
        );
    }
    *baselines.pinned.lock().unwrap() = None;
    for info in infos {
        for_node(state, &info.id).await;
    }
    Ok(())
}

/// Logs each pool's baseline, and what it hides from or lacks on each of
/// its nodes, once the nodes running at startup have had time to register.
pub async fn log_at_startup(state: std::sync::Arc<crate::OrchestratorState>) {
    if state.cpu_baselines.mode == Mode::Off {
        tracing::info!("CPU baselines are off: guests are shown their node's own CPU");
        return;
    }
    tokio::time::sleep_until((state.cpu_baselines.pins_from + Duration::from_secs(1)).into()).await;
    let pinned = pinned(&state).await;
    let infos = state.nodes.infos();
    let report = state.cpu_baselines.report(&pinned, infos.iter());
    for baseline in report.baselines {
        let cpu = baseline.cpu.unwrap_or_default();
        tracing::info!(
            vendor = baseline.vendor,
            pool = baseline.pool,
            baseline = cpu.baseline,
            features = cpu.features.join(" "),
            physical_address_bits = cpu.physical_address_bits,
            arch_capabilities = format!("{:#x}", cpu.arch_capabilities),
            "CPU baseline"
        );
        if !baseline.missing_kernel_features.is_empty() {
            tracing::warn!(
                vendor = baseline.vendor,
                pool = baseline.pool,
                missing = baseline.missing_kernel_features.join(" "),
                "the CPU baseline lacks features guest kernels rely on for speed, which a node of the pool has"
            );
        }
        for node in baseline.nodes {
            match node.lacking.is_empty() {
                true => tracing::info!(
                    node_id = node.node_id,
                    baseline = cpu.baseline,
                    hidden = node.hidden.join(" "),
                    "CPU baseline hides from this node's guests"
                ),
                false => tracing::warn!(
                    node_id = node.node_id,
                    baseline = cpu.baseline,
                    lacking = node.lacking.join(", "),
                    "node cannot show guests its pool's CPU baseline"
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpu(vendor: &str, features: &[&str], bits: u32, arch: u64) -> CpuFingerprint {
        CpuFingerprint {
            vendor: vendor.into(),
            family: 6,
            model: 0x55,
            features: features.iter().map(|f| f.to_string()).collect(),
            physical_address_bits: bits,
            arch_capabilities: arch,
            baseline: String::new(),
        }
    }

    const INTEL: &str = "GenuineIntel";

    #[test]
    fn a_baseline_is_what_every_node_shares() {
        let skylake = cpu(
            INTEL,
            &[
                "arch_capabilities",
                "avx2",
                "avx512f",
                "invpcid",
                "cpuid.0x1.0.ecx.5",
            ],
            46,
            0b1110_1011,
        );
        let sapphire = cpu(
            INTEL,
            &[
                "amx_tile",
                "arch_capabilities",
                "avx2",
                "avx512f",
                "invpcid",
                "x2apic",
                "cpuid.0x1.0.ecx.5",
            ],
            52,
            (1 << 19) | 0b1010_1001,
        );
        let baseline = compute(INTEL, &[&skylake, &sapphire]);
        assert_eq!(
            baseline.features,
            ["arch_capabilities", "avx2", "avx512f", "invpcid"]
        );
        assert_eq!(baseline.physical_address_bits, 46);
        assert_eq!(baseline.arch_capabilities, (1 << 19) | 0b1010_1001);
        assert!(baseline.baseline.starts_with("cb1-"));
        assert_eq!(
            baseline.baseline,
            compute(INTEL, &[&sapphire, &skylake]).baseline
        );
        assert_eq!((baseline.family, baseline.model), (0, 0));
        assert_eq!(hidden(&baseline, &sapphire), ["amx_tile", "x2apic"]);
        assert_eq!(
            missing_kernel_features(&baseline, &[&skylake, &sapphire]),
            ["x2apic"]
        );
    }

    #[test]
    fn one_node_or_identical_nodes_lose_nothing() {
        let host = cpu(
            INTEL,
            &["avx2", "avx512f", "cpuid.0x1.0.ecx.17", "x2apic"],
            46,
            0b1000,
        );
        let baseline = compute(INTEL, &[&host, &host.clone()]);
        assert_eq!(baseline.features, host.features);
        assert!(hidden(&baseline, &host).is_empty());
        assert!(lacking(&baseline, Some(&host)).is_empty());
        assert!(missing_kernel_features(&baseline, &[&host]).is_empty());
    }

    #[test]
    fn a_host_shows_a_baseline_it_has_all_of() {
        let baseline = compute(
            INTEL,
            &[&cpu(
                INTEL,
                &["arch_capabilities", "avx2", "avx512f"],
                46,
                0b1000,
            )],
        );
        let wider = cpu(
            INTEL,
            &["arch_capabilities", "avx2", "avx512f", "amx_tile"],
            52,
            0b1000 | (1 << 3),
        );
        assert!(lacking(&baseline, Some(&wider)).is_empty());
        let older = cpu(INTEL, &["arch_capabilities", "avx2"], 39, 0);
        assert_eq!(
            lacking(&baseline, Some(&older)),
            [
                "has 39-bit physical addresses, fewer than 46",
                "lacks avx512f",
                "differs from IA32_ARCH_CAPABILITIES 0x8 in bits 0x8",
            ]
        );
        let weaker = cpu(
            INTEL,
            &["arch_capabilities", "avx2", "avx512f"],
            46,
            0b1000 | (1 << 2),
        );
        assert_eq!(lacking(&baseline, Some(&weaker)).len(), 1);
        let unsettable = cpu(INTEL, &["avx2", "avx512f"], 46, 0);
        assert_eq!(
            lacking(&baseline, Some(&unsettable)),
            [
                "lacks arch_capabilities",
                "differs from IA32_ARCH_CAPABILITIES 0x8 in bits 0x8",
            ]
        );
        let amd = cpu("AuthenticAMD", &["avx2", "avx512f"], 48, 0);
        assert_eq!(
            lacking(&baseline, Some(&amd)),
            ["has vendor AuthenticAMD, not GenuineIntel"]
        );
        assert_eq!(lacking(&baseline, None), ["reports no CPU fingerprint"]);
    }

    #[test]
    fn a_node_that_cannot_set_arch_capabilities_keeps_them_out_of_its_pool() {
        let settable = cpu(INTEL, &["arch_capabilities", "avx2"], 46, (1 << 2) | 0b1000);
        let nested = cpu(INTEL, &["avx2"], 46, 0);
        let baseline = compute(INTEL, &[&settable, &nested]);
        assert_eq!(baseline.features, ["avx2"]);
        assert_eq!(baseline.arch_capabilities, 0);
        assert!(lacking(&baseline, Some(&settable)).is_empty());
        assert!(lacking(&baseline, Some(&nested)).is_empty());
        assert_eq!(hidden(&baseline, &settable), ["arch_capabilities"]);

        let zen4 = cpu("AuthenticAMD", &["avx2", "avx512f"], 48, 0);
        let amd = compute("AuthenticAMD", &[&zen4]);
        assert_eq!(amd.arch_capabilities, 0);
        assert!(lacking(&amd, Some(&zen4)).is_empty());
    }

    fn node(id: &str, cpu: CpuFingerprint, rack: Option<&str>) -> NodeInfo {
        NodeInfo {
            id: id.into(),
            cpu: Some(cpu),
            labels: rack
                .map(|rack| [("rack".to_string(), rack.to_string())].into())
                .unwrap_or_default(),
            ..Default::default()
        }
    }

    /// A node waits on a baseline only while its pool has none pinned: one
    /// whose CPU takes none, or with baselines off, has nothing to wait for.
    #[test]
    fn a_node_waits_only_for_its_own_pools_pin() {
        let auto = CpuBaselines::new(Mode::Auto, None);
        let intel = node("a", cpu(INTEL, &["avx2"], 46, 0), None);
        let arm = node("b", cpu("0x41", &["asimd"], 40, 0), None);
        let mut pinned = HashMap::new();
        assert!(auto.is_pending(&pinned, &intel));
        assert!(!auto.is_pending(&pinned, &arm));
        assert!(!CpuBaselines::new(Mode::Off, None).is_pending(&pinned, &intel));
        for (pool, baseline) in auto.unpinned(&pinned, [&intel].into_iter()) {
            pinned.insert(pool, (baseline, 1));
        }
        assert!(!auto.is_pending(&pinned, &intel));
    }

    #[test]
    fn pools_divide_by_vendor_and_label_and_stay_pinned() {
        let baselines = CpuBaselines::new(Mode::Auto, Some("rack".into()));
        let nodes = [
            node("a", cpu(INTEL, &["avx2", "avx512f"], 46, 0), Some("1")),
            node("b", cpu(INTEL, &["avx2"], 46, 0), Some("2")),
            node(
                "c",
                cpu("AuthenticAMD", &["avx2", "sse4a"], 48, 0),
                Some("1"),
            ),
            node("d", cpu("0x41", &["asimd"], 40, 0), Some("1")),
        ];
        let mut pinned = HashMap::new();
        for (pool, baseline) in baselines.unpinned(&pinned, nodes.iter()) {
            pinned.insert(pool, (baseline, 1));
        }
        let mut pools: Vec<_> = pinned.keys().cloned().collect();
        pools.sort();
        assert_eq!(
            pools,
            [
                ("AuthenticAMD".to_string(), "rack=1".to_string()),
                (INTEL.to_string(), "rack=1".to_string()),
                (INTEL.to_string(), "rack=2".to_string()),
            ]
        );
        assert_eq!(baselines.for_node(&pinned, &nodes[3]), Ok(None));
        let joining = node("e", cpu(INTEL, &["avx2"], 46, 0), Some("1"));
        assert!(
            baselines
                .unpinned(&pinned, [&joining].into_iter())
                .is_empty()
        );
        let refused = baselines.for_node(&pinned, &joining).unwrap_err();
        assert!(refused.ends_with("lacks avx512f"), "{refused}");
        let report = baselines.report(&pinned, nodes.iter().chain([&joining]));
        let rack1 = report
            .baselines
            .iter()
            .find(|b| b.vendor == INTEL && b.pool == "1")
            .unwrap();
        assert_eq!(rack1.nodes.len(), 2);
        assert_eq!(rack1.nodes[1].lacking, ["lacks avx512f"]);
        let off = CpuBaselines::new(Mode::Off, None);
        assert_eq!(off.pool_of(&nodes[0]), None);
        let whole = CpuBaselines::new(Mode::Auto, None);
        assert_eq!(
            whole.pool_of(&nodes[0]),
            Some((INTEL.to_string(), String::new()))
        );
    }
}
