//! The CPU this node's guests see, recorded on the memory state they save so
//! the orchestrator restores it only on a compatible CPU.
//!
//! On x86_64 the features are what KVM can give a guest
//! (`KVM_GET_SUPPORTED_CPUID`), the set both Firecracker and Cloud Hypervisor
//! build a guest's CPUID from, which also takes in what the host kernel
//! hides. On aarch64 they are the host's hwcaps.
//!
//! A guest booted under the cluster's CPU baseline for this node's pool is
//! shown only the baseline's features and address width ([`template`]),
//! and what it saves records the baseline in place of the host.

use std::sync::{OnceLock, RwLock};

use burrow_proto::common::v1::CpuFingerprint;
use burrow_vmm::{CpuTemplate, Hypervisor, Register};
use serde::{Deserialize, Serialize};

/// [`CpuFingerprint`] as a manifest stores it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Cpu {
    pub vendor: String,
    pub family: u32,
    pub model: u32,
    pub features: Vec<String>,
    pub physical_address_bits: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub arch_capabilities: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub baseline: String,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl Cpu {
    /// As a record carries it: none for an empty one, from a node that could
    /// not read its own.
    pub fn fingerprint(&self) -> Option<CpuFingerprint> {
        (!self.vendor.is_empty()).then(|| CpuFingerprint {
            vendor: self.vendor.clone(),
            family: self.family,
            model: self.model,
            features: self.features.clone(),
            physical_address_bits: self.physical_address_bits,
            arch_capabilities: self.arch_capabilities,
            baseline: self.baseline.clone(),
        })
    }

    pub fn of(cpu: &CpuFingerprint) -> Self {
        Self {
            vendor: cpu.vendor.clone(),
            family: cpu.family,
            model: cpu.model,
            features: cpu.features.clone(),
            physical_address_bits: cpu.physical_address_bits,
            arch_capabilities: cpu.arch_capabilities,
            baseline: cpu.baseline.clone(),
        }
    }
}

/// The CPU baseline this node boots new guests under, as the orchestrator
/// last said; `None` shows them the host's CPU.
static BASELINE: RwLock<Option<CpuFingerprint>> = RwLock::new(None);

/// Whether the node knows the CPU it shows new guests: false until the
/// orchestrator first answers with a baseline it is not still waiting to pin.
fn settled() -> &'static tokio::sync::watch::Sender<bool> {
    static SETTLED: OnceLock<tokio::sync::watch::Sender<bool>> = OnceLock::new();
    SETTLED.get_or_init(|| tokio::sync::watch::Sender::new(false))
}

/// Whether the node knows the CPU it shows new guests.
pub fn is_settled() -> bool {
    *settled().borrow()
}

/// Waits until the node knows the CPU it shows new guests.
pub async fn wait_settled() {
    let _ = settled().subscribe().wait_for(|settled| *settled).await;
}

/// Takes the baseline the orchestrator gives the node, unless it is still
/// `pending`, and says whether the CPU new guests are shown is now another
/// than warm snapshots were built under: changed, or known for the first
/// time.
pub fn set_baseline(baseline: Option<&CpuFingerprint>, is_pending: bool) -> bool {
    if is_pending {
        return false;
    }
    let baseline = baseline.filter(|b| !b.baseline.is_empty());
    let is_changed = {
        let mut current = BASELINE.write().unwrap();
        let is_changed = current.as_ref() != baseline;
        if is_changed {
            match baseline {
                Some(baseline) => tracing::info!(
                    baseline = baseline.baseline,
                    hidden = baseline_hides(baseline).join(" "),
                    "new guests boot under the cluster's CPU baseline"
                ),
                None => tracing::info!("new guests are shown this node's own CPU"),
            }
            *current = baseline.cloned();
        }
        is_changed
    };
    let was_settled = settled().send_replace(true);
    is_changed || !was_settled
}

fn baseline_hides(baseline: &CpuFingerprint) -> Vec<String> {
    host()
        .features
        .iter()
        .filter(|f| !baseline.features.contains(f) && !VIRTUALIZATION.contains(&f.as_str()))
        .cloned()
        .collect()
}

/// The CPU a guest booted now is shown: the node's baseline, unless its
/// build opts out with `host_cpu`. `None` is the host's.
pub fn guest_cpu(is_host_cpu: bool) -> Option<CpuFingerprint> {
    match is_host_cpu {
        true => None,
        false => BASELINE.read().unwrap().clone(),
    }
}

/// What a warm snapshot records of the CPU its guest, booted as
/// [`guest_cpu`] chose, is shown: `host` for a build that opts out, the
/// baseline's id, or `none` for the host's CPU where the node has none.
pub fn warm_tag(is_host_cpu: bool, guest: Option<&CpuFingerprint>) -> String {
    match (is_host_cpu, guest) {
        (true, _) => "host".into(),
        (false, Some(baseline)) => baseline.baseline.clone(),
        (false, None) => "none".into(),
    }
}

/// Whether a warm snapshot tagged `tag` shows its guest the CPU a create
/// would boot one with now.
pub fn is_warm_current(tag: &str) -> bool {
    tag == "host" || tag == warm_tag(false, guest_cpu(false).as_ref())
}

/// The baseline a guest whose memory recorded `cpu` booted under, if any.
pub fn guest_of(cpu: &Cpu) -> Option<CpuFingerprint> {
    cpu.fingerprint().filter(|cpu| !cpu.baseline.is_empty())
}

/// What memory a guest saves records of its CPU: the host's, or for a guest
/// booted under `guest` the baseline, with the IA32_ARCH_CAPABILITIES it
/// was in fact shown, which Cloud Hypervisor and QEMU take from the host
/// where the baseline shows the MSR at all.
pub fn recorded(guest: Option<&CpuFingerprint>, hypervisor: Hypervisor) -> Cpu {
    match guest {
        None => host().clone(),
        Some(guest) => {
            let mut cpu = Cpu::of(guest);
            if matches!(hypervisor, Hypervisor::CloudHypervisor | Hypervisor::Qemu)
                && has_arch_capabilities(&cpu.features)
            {
                cpu.arch_capabilities = host().arch_capabilities;
            }
            cpu
        }
    }
}

/// SVM and VMX: nested virtualization's to show or hide, never a baseline's.
const VIRTUALIZATION: [&str; 2] = ["cpuid.0x1.0.ecx.5", "cpuid.0x80000001.0.ecx.2"];

/// What a guest booted under `baseline` is to be shown differently from
/// this host: every feature the host has that the baseline does not, hidden,
/// the baseline's address width and its IA32_ARCH_CAPABILITIES, or with
/// CPUID 7.EDX[29] hidden where the baseline has none.
/// Refused when the host cannot show all of the baseline.
pub fn template(baseline: &CpuFingerprint) -> Result<CpuTemplate, String> {
    template_on(host(), baseline)
}

fn template_on(host: &Cpu, baseline: &CpuFingerprint) -> Result<CpuTemplate, String> {
    if host.vendor != baseline.vendor {
        return Err(format!(
            "this node's CPU is {}, and CPU baseline {} is {}",
            host.vendor, baseline.baseline, baseline.vendor
        ));
    }
    let lacking: Vec<&str> = baseline
        .features
        .iter()
        .filter(|f| !host.features.contains(f))
        .map(String::as_str)
        .collect();
    if !lacking.is_empty() || host.physical_address_bits < baseline.physical_address_bits {
        return Err(format!(
            "this node's CPU cannot show CPU baseline {}: it lacks {} and has {}-bit physical \
             addresses of {}",
            baseline.baseline,
            lacking.join(" "),
            host.physical_address_bits,
            baseline.physical_address_bits
        ));
    }
    let mut template = CpuTemplate::default();
    for feature in &host.features {
        if baseline.features.contains(feature) || VIRTUALIZATION.contains(&feature.as_str()) {
            continue;
        }
        let (leaf, subleaf, register, bit) = bit_of(feature)
            .ok_or_else(|| format!("this node reports a feature it cannot place, {feature}"))?;
        template.clear(leaf, subleaf, REGISTERS[register], 1 << bit);
    }
    template.set_physical_address_bits(baseline.physical_address_bits as u8);
    match has_arch_capabilities(&baseline.features) {
        true => template.set_arch_capabilities(baseline.arch_capabilities),
        // KVM offers the bit even where the MSR cannot be set, as on AMD.
        false => {
            let (leaf, subleaf, register, bit) = burrow_vmm::ARCH_CAPABILITIES_BIT;
            template.clear(leaf, subleaf, register, bit)
        }
    };
    Ok(template)
}

fn has_arch_capabilities(features: &[String]) -> bool {
    features.iter().any(|f| f == ARCH_CAPABILITIES)
}

/// The feature naming CPUID 7.EDX[29], which a fingerprint lists only where
/// guests can be set IA32_ARCH_CAPABILITIES ([`burrow_vmm::host_arch_capabilities`]).
const ARCH_CAPABILITIES: &str = "arch_capabilities";

const REGISTERS: [Register; 4] = [Register::Eax, Register::Ebx, Register::Ecx, Register::Edx];

/// Where the feature a fingerprint names lives in CPUID, as `(leaf,
/// subleaf, register, bit)`.
fn bit_of(name: &str) -> Option<(u32, u32, usize, u32)> {
    if let Some(&(leaf, subleaf, register, bit, _)) = NAMES.iter().find(|n| n.4 == name) {
        return Some((leaf, subleaf, register, bit));
    }
    let mut parts = name.strip_prefix("cpuid.")?.split('.');
    let leaf = u32::from_str_radix(parts.next()?.strip_prefix("0x")?, 16).ok()?;
    let subleaf = parts.next()?.parse().ok()?;
    let register = parts.next()?;
    let register = ["eax", "ebx", "ecx", "edx"]
        .iter()
        .position(|r| *r == register)?;
    let bit = parts.next()?.parse().ok().filter(|bit| *bit < 32)?;
    parts
        .next()
        .is_none()
        .then_some((leaf, subleaf, register, bit))
}

/// This host's, read once. Empty where it cannot be read, which the
/// orchestrator places no memory restore on.
pub fn host() -> &'static Cpu {
    static HOST: OnceLock<Cpu> = OnceLock::new();
    HOST.get_or_init(|| match read() {
        Ok(cpu) => cpu,
        Err(err) => {
            tracing::warn!(%err, "cannot read the CPU fingerprint; no saved memory restores here");
            Cpu::default()
        }
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read() -> std::io::Result<Cpu> {
    use std::arch::x86_64::__cpuid_count;
    let leaf0 = __cpuid_count(0, 0);
    let leaf1 = __cpuid_count(1, 0);
    let extended = __cpuid_count(0x8000_0000, 0).eax;
    let address = match extended >= 0x8000_0008 {
        true => __cpuid_count(0x8000_0008, 0).eax,
        false => 36,
    };
    Ok(x86(
        [leaf0.ebx, leaf0.edx, leaf0.ecx],
        leaf1.eax,
        address,
        &kvm::supported_cpuid()?,
        burrow_vmm::host_arch_capabilities(),
    ))
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn read() -> std::io::Result<Cpu> {
    let midr =
        std::fs::read_to_string("/sys/devices/system/cpu/cpu0/regs/identification/midr_el1")?;
    let midr = u64::from_str_radix(midr.trim().trim_start_matches("0x"), 16)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")?;
    Ok(aarch64(midr, &cpuinfo, kvm::ipa_bits()?))
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn read() -> std::io::Result<Cpu> {
    Err(std::io::Error::other("no CPU fingerprint on this platform"))
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod kvm {
    use std::os::fd::AsRawFd as _;

    fn open() -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
    }

    /// `KVM_GET_SUPPORTED_CPUID`, as `(function, index, [eax, ebx, ecx, edx])`.
    #[cfg(target_arch = "x86_64")]
    pub fn supported_cpuid() -> std::io::Result<Vec<(u32, u32, [u32; 4])>> {
        const MAX_ENTRIES: usize = 256;
        const KVM_GET_SUPPORTED_CPUID: libc::Ioctl = 0xc008_ae05_u32 as libc::Ioctl;
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct Entry {
            function: u32,
            index: u32,
            flags: u32,
            registers: [u32; 4],
            padding: [u32; 3],
        }
        #[repr(C)]
        struct Cpuid {
            nent: u32,
            padding: u32,
            entries: [Entry; MAX_ENTRIES],
        }
        let kvm = open()?;
        let mut cpuid = Cpuid {
            nent: MAX_ENTRIES as u32,
            padding: 0,
            entries: [Entry::default(); MAX_ENTRIES],
        };
        // SAFETY: the buffer holds `nent` entries, which KVM writes at most.
        let done = unsafe { libc::ioctl(kvm.as_raw_fd(), KVM_GET_SUPPORTED_CPUID, &mut cpuid) };
        if done < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(cpuid.entries[..cpuid.nent as usize]
            .iter()
            .map(|e| (e.function, e.index, e.registers))
            .collect())
    }

    /// The largest guest physical address width KVM offers.
    #[cfg(target_arch = "aarch64")]
    pub fn ipa_bits() -> std::io::Result<u32> {
        const KVM_CHECK_EXTENSION: libc::Ioctl = 0xae03 as libc::Ioctl;
        const KVM_CAP_ARM_VM_IPA_SIZE: libc::c_ulong = 165;
        let kvm = open()?;
        // SAFETY: KVM_CHECK_EXTENSION takes its argument by value.
        let bits = unsafe {
            libc::ioctl(
                kvm.as_raw_fd(),
                KVM_CHECK_EXTENSION,
                KVM_CAP_ARM_VM_IPA_SIZE,
            )
        };
        match bits {
            ..0 => Err(std::io::Error::last_os_error()),
            // Without the capability a guest gets KVM's fixed 40 bits.
            0 => Ok(40),
            bits => Ok(bits as u32),
        }
    }
}

const EAX: usize = 0;
const EBX: usize = 1;
const ECX: usize = 2;
const EDX: usize = 3;

/// The feature registers compared, as `(leaf, subleaf, register)`.
const FEATURE_REGISTERS: &[(u32, u32, usize)] = &[
    (0x1, 0, ECX),
    (0x1, 0, EDX),
    (0x7, 0, EBX),
    (0x7, 0, ECX),
    (0x7, 0, EDX),
    (0x7, 1, EAX),
    (0xd, 0, EAX),
    (0xd, 1, EAX),
    (0x8000_0001, 0, ECX),
    (0x8000_0001, 0, EDX),
    (0x8000_0008, 0, EBX),
];

/// Bits that are not something a guest can use: set by the guest's own
/// kernel (OSXSAVE, OSPKE), by the hypervisor, or meaning a feature is gone
/// (FDP_EXCPTN_ONLY, ZERO_FCS_FDS).
const IGNORED: &[(u32, u32, usize, u32)] = &[
    (0x1, 0, ECX, 27),
    (0x1, 0, ECX, 31),
    (0x7, 0, ECX, 4),
    (0x7, 0, EBX, 6),
    (0x7, 0, EBX, 13),
];

const NAMES: &[(u32, u32, usize, u32, &str)] = &[
    (0x1, 0, ECX, 0, "sse3"),
    (0x1, 0, ECX, 1, "pclmulqdq"),
    (0x1, 0, ECX, 9, "ssse3"),
    (0x1, 0, ECX, 12, "fma"),
    (0x1, 0, ECX, 13, "cx16"),
    (0x1, 0, ECX, 19, "sse4_1"),
    (0x1, 0, ECX, 20, "sse4_2"),
    (0x1, 0, ECX, 21, "x2apic"),
    (0x1, 0, ECX, 22, "movbe"),
    (0x1, 0, ECX, 23, "popcnt"),
    (0x1, 0, ECX, 25, "aes"),
    (0x1, 0, ECX, 26, "xsave"),
    (0x1, 0, ECX, 28, "avx"),
    (0x1, 0, ECX, 29, "f16c"),
    (0x1, 0, ECX, 30, "rdrand"),
    (0x1, 0, EDX, 0, "fpu"),
    (0x1, 0, EDX, 4, "tsc"),
    (0x1, 0, EDX, 8, "cx8"),
    (0x1, 0, EDX, 15, "cmov"),
    (0x1, 0, EDX, 19, "clflush"),
    (0x1, 0, EDX, 23, "mmx"),
    (0x1, 0, EDX, 24, "fxsr"),
    (0x1, 0, EDX, 25, "sse"),
    (0x1, 0, EDX, 26, "sse2"),
    (0x7, 0, EBX, 0, "fsgsbase"),
    (0x7, 0, EBX, 3, "bmi1"),
    (0x7, 0, EBX, 4, "hle"),
    (0x7, 0, EBX, 5, "avx2"),
    (0x7, 0, EBX, 7, "smep"),
    (0x7, 0, EBX, 8, "bmi2"),
    (0x7, 0, EBX, 9, "erms"),
    (0x7, 0, EBX, 10, "invpcid"),
    (0x7, 0, EBX, 11, "rtm"),
    (0x7, 0, EBX, 16, "avx512f"),
    (0x7, 0, EBX, 17, "avx512dq"),
    (0x7, 0, EBX, 18, "rdseed"),
    (0x7, 0, EBX, 19, "adx"),
    (0x7, 0, EBX, 20, "smap"),
    (0x7, 0, EBX, 21, "avx512ifma"),
    (0x7, 0, EBX, 23, "clflushopt"),
    (0x7, 0, EBX, 24, "clwb"),
    (0x7, 0, EBX, 28, "avx512cd"),
    (0x7, 0, EBX, 29, "sha_ni"),
    (0x7, 0, EBX, 30, "avx512bw"),
    (0x7, 0, EBX, 31, "avx512vl"),
    (0x7, 0, ECX, 1, "avx512vbmi"),
    (0x7, 0, ECX, 2, "umip"),
    (0x7, 0, ECX, 3, "pku"),
    (0x7, 0, ECX, 5, "waitpkg"),
    (0x7, 0, ECX, 6, "avx512_vbmi2"),
    (0x7, 0, ECX, 8, "gfni"),
    (0x7, 0, ECX, 9, "vaes"),
    (0x7, 0, ECX, 10, "vpclmulqdq"),
    (0x7, 0, ECX, 11, "avx512_vnni"),
    (0x7, 0, ECX, 12, "avx512_bitalg"),
    (0x7, 0, ECX, 14, "avx512_vpopcntdq"),
    (0x7, 0, ECX, 16, "la57"),
    (0x7, 0, ECX, 22, "rdpid"),
    (0x7, 0, ECX, 25, "cldemote"),
    (0x7, 0, ECX, 27, "movdiri"),
    (0x7, 0, ECX, 28, "movdir64b"),
    (0x7, 0, EDX, 4, "fsrm"),
    (0x7, 0, EDX, 8, "avx512_vp2intersect"),
    (0x7, 0, EDX, 10, "md_clear"),
    (0x7, 0, EDX, 14, "serialize"),
    (0x7, 0, EDX, 22, "amx_bf16"),
    (0x7, 0, EDX, 23, "avx512_fp16"),
    (0x7, 0, EDX, 24, "amx_tile"),
    (0x7, 0, EDX, 25, "amx_int8"),
    (0x7, 0, EDX, 26, "spec_ctrl"),
    (0x7, 0, EDX, 27, "stibp"),
    (0x7, 0, EDX, 29, "arch_capabilities"),
    (0x7, 0, EDX, 31, "ssbd"),
    (0x7, 1, EAX, 4, "avx_vnni"),
    (0x7, 1, EAX, 5, "avx512_bf16"),
    (0xd, 1, EAX, 0, "xsaveopt"),
    (0xd, 1, EAX, 1, "xsavec"),
    (0xd, 1, EAX, 2, "xgetbv1"),
    (0xd, 1, EAX, 3, "xsaves"),
    (0x8000_0001, 0, ECX, 0, "lahf_lm"),
    (0x8000_0001, 0, ECX, 5, "abm"),
    (0x8000_0001, 0, ECX, 6, "sse4a"),
    (0x8000_0001, 0, ECX, 8, "3dnowprefetch"),
    (0x8000_0001, 0, EDX, 11, "syscall"),
    (0x8000_0001, 0, EDX, 20, "nx"),
    (0x8000_0001, 0, EDX, 26, "pdpe1gb"),
    (0x8000_0001, 0, EDX, 27, "rdtscp"),
    (0x8000_0001, 0, EDX, 29, "lm"),
    (0x8000_0008, 0, EBX, 0, "clzero"),
    (0x8000_0008, 0, EBX, 9, "wbnoinvd"),
];

#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
/// A fingerprint from the host's vendor registers (CPUID 0 EBX, EDX, ECX),
/// its CPUID 1 EAX and 0x80000008 EAX, what KVM supports, and the
/// IA32_ARCH_CAPABILITIES guests can be set, without which the fingerprint
/// leaves out `arch_capabilities`.
fn x86(
    vendor: [u32; 3],
    signature: u32,
    address: u32,
    supported: &[(u32, u32, [u32; 4])],
    arch_capabilities: Option<u64>,
) -> Cpu {
    let vendor: Vec<u8> = vendor.iter().flat_map(|r| r.to_le_bytes()).collect();
    let base_family = (signature >> 8) & 0xf;
    let family = match base_family {
        0xf => base_family + ((signature >> 20) & 0xff),
        _ => base_family,
    };
    let model = match base_family {
        0x6 | 0xf => ((signature >> 12) & 0xf0) | ((signature >> 4) & 0xf),
        _ => (signature >> 4) & 0xf,
    };
    let mut features = Vec::new();
    for &(leaf, subleaf, register) in FEATURE_REGISTERS {
        let Some((_, _, registers)) = supported
            .iter()
            .find(|(function, index, _)| *function == leaf && *index == subleaf)
        else {
            continue;
        };
        for bit in 0..32 {
            if registers[register] & (1 << bit) == 0
                || IGNORED.contains(&(leaf, subleaf, register, bit))
            {
                continue;
            }
            features.push(
                NAMES
                    .iter()
                    .find(|n| (n.0, n.1, n.2, n.3) == (leaf, subleaf, register, bit))
                    .map_or_else(
                        || {
                            let name = ["eax", "ebx", "ecx", "edx"][register];
                            format!("cpuid.{leaf:#x}.{subleaf}.{name}.{bit}")
                        },
                        |n| n.4.to_string(),
                    ),
            );
        }
    }
    features.sort();
    let arch_capabilities = match arch_capabilities {
        Some(value) if has_arch_capabilities(&features) => value,
        _ => {
            features.retain(|f| f != ARCH_CAPABILITIES);
            0
        }
    };
    Cpu {
        vendor: String::from_utf8_lossy(&vendor).into_owned(),
        family,
        model,
        features,
        physical_address_bits: address & 0xff,
        arch_capabilities,
        ..Default::default()
    }
}

/// A fingerprint from MIDR_EL1, `/proc/cpuinfo` and KVM's IPA limit.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64")),
    allow(dead_code)
)]
fn aarch64(midr: u64, cpuinfo: &str, ipa_bits: u32) -> Cpu {
    let mut features: Vec<String> = cpuinfo
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == "Features").then_some(value)
        })
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    features.sort();
    Cpu {
        vendor: format!("{:#04x}", (midr >> 24) & 0xff),
        family: ((midr >> 20) & 0xf) as u32,
        model: ((midr >> 4) & 0xfff) as u32,
        features,
        physical_address_bits: ipa_bits,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn x86_features_are_named_and_kernel_bits_left_out() {
        // "GenuineIntel", family 6 model 0x55 (Skylake-SP).
        let vendor = [0x756e_6547, 0x4965_6e69, 0x6c65_746e];
        let supported = [
            (0x1, 0, [0, 0, (1 << 28) | (1 << 27) | (1 << 31), 1 << 26]),
            (0x7, 0, [0, (1 << 5) | (1 << 16) | (1 << 12), 0, 0]),
        ];
        let cpu = super::x86(vendor, 0x0005_0654, 0x302e, &supported, None);
        assert_eq!(cpu.vendor, "GenuineIntel");
        assert_eq!((cpu.family, cpu.model), (6, 0x55));
        assert_eq!(cpu.physical_address_bits, 46);
        assert_eq!(
            cpu.features,
            ["avx", "avx2", "avx512f", "cpuid.0x7.0.ebx.12", "sse2"]
        );
    }

    #[test]
    fn a_baseline_hides_what_the_host_has_beyond_it() {
        let host = super::Cpu {
            vendor: "GenuineIntel".into(),
            family: 6,
            model: 0x8f,
            features: [
                "amx_tile",
                "avx2",
                "avx512f",
                "cpuid.0x1.0.ecx.5",
                "cpuid.0x7.0.ecx.13",
                "arch_capabilities",
            ]
            .map(String::from)
            .to_vec(),
            physical_address_bits: 52,
            arch_capabilities: 0xff,
            baseline: String::new(),
        };
        let baseline = burrow_proto::common::v1::CpuFingerprint {
            vendor: "GenuineIntel".into(),
            features: ["arch_capabilities", "avx2"].map(String::from).to_vec(),
            physical_address_bits: 46,
            arch_capabilities: 0x0b,
            baseline: "cb1-test".into(),
            ..Default::default()
        };
        let template = super::template_on(&host, &baseline).unwrap();
        use burrow_vmm::Register::*;
        assert_eq!(
            template.cleared().collect::<Vec<_>>(),
            [
                (0x7, 0, Ebx, 1 << 16),
                (0x7, 0, Ecx, 1 << 13),
                (0x7, 0, Edx, 1 << 24)
            ]
        );
        assert_eq!(template.physical_address_bits(), Some(46));
        assert_eq!(template.arch_capabilities(), Some(0x0b));

        let wider = burrow_proto::common::v1::CpuFingerprint {
            features: ["avx2", "avx512_fp16"].map(String::from).to_vec(),
            ..baseline.clone()
        };
        assert!(
            super::template_on(&host, &wider)
                .unwrap_err()
                .contains("lacks avx512_fp16")
        );
        let amd = burrow_proto::common::v1::CpuFingerprint {
            vendor: "AuthenticAMD".into(),
            ..baseline
        };
        assert!(super::template_on(&host, &amd).is_err());
        assert_eq!(
            super::bit_of("cpuid.0x80000001.0.ecx.2"),
            Some((0x8000_0001, 0, 2, 2))
        );
        assert_eq!(super::bit_of("cpuid.0x7.0.ecx.32"), None);
        assert_eq!(super::bit_of("avx512f"), Some((0x7, 0, 1, 16)));
    }

    fn baseline_of(cpu: &super::Cpu) -> burrow_proto::common::v1::CpuFingerprint {
        burrow_proto::common::v1::CpuFingerprint {
            baseline: "cb1-test".into(),
            ..cpu.fingerprint().unwrap()
        }
    }

    #[test]
    fn a_host_that_cannot_set_arch_capabilities_hides_the_bit_and_sets_no_msr() {
        // "AuthenticAMD", family 0x19 model 0x61 (Zen 4), whose KVM offers
        // CPUID 7.EDX[29] with no IA32_ARCH_CAPABILITIES a guest can be set.
        let vendor = [0x6874_7541, 0x6974_6e65, 0x444d_4163];
        let supported = [(0x7, 0, [0, 1 << 5, 0, (1 << 29) | (1 << 4)])];
        let cpu = super::x86(vendor, 0x00a6_0f12, 0x3030, &supported, None);
        assert_eq!((cpu.vendor.as_str(), cpu.family), ("AuthenticAMD", 0x19));
        assert_eq!(cpu.features, ["avx2", "fsrm"]);
        assert_eq!(cpu.arch_capabilities, 0);
        let template = super::template_on(&cpu, &baseline_of(&cpu)).unwrap();
        assert_eq!(template.msrs().count(), 0);
        assert_eq!(
            template.cleared().collect::<Vec<_>>(),
            [(0x7, 0, burrow_vmm::Register::Edx, 1 << 29)]
        );

        let mut wants_msr = baseline_of(&cpu);
        wants_msr.features.push("arch_capabilities".into());
        assert!(
            super::template_on(&cpu, &wants_msr)
                .unwrap_err()
                .contains("lacks arch_capabilities")
        );
    }

    #[test]
    fn an_intel_host_that_can_set_arch_capabilities_keeps_them() {
        let vendor = [0x756e_6547, 0x4965_6e69, 0x6c65_746e];
        let supported = [(0x7, 0, [0, 1 << 5, 0, (1 << 29) | (1 << 4)])];
        let cpu = super::x86(vendor, 0x0005_0654, 0x302e, &supported, Some(0x0b));
        assert_eq!(cpu.features, ["arch_capabilities", "avx2", "fsrm"]);
        assert_eq!(cpu.arch_capabilities, 0x0b);
        let template = super::template_on(&cpu, &baseline_of(&cpu)).unwrap();
        assert_eq!(
            template.msrs().collect::<Vec<_>>(),
            [(burrow_vmm::ARCH_CAPABILITIES_MSR, 0x0b)]
        );
        assert_eq!(template.cleared().count(), 0);
    }

    #[test]
    fn aarch64_is_its_midr_hwcaps_and_ipa_size() {
        let cpuinfo = "processor\t: 0\nBogoMIPS\t: 50.00\nFeatures\t: fp asimd aes atomics\n";
        let cpu = super::aarch64(0x413f_d0c1, cpuinfo, 44);
        assert_eq!(cpu.vendor, "0x41");
        assert_eq!((cpu.family, cpu.model), (3, 0xd0c));
        assert_eq!(cpu.features, ["aes", "asimd", "atomics", "fp"]);
        assert_eq!(cpu.physical_address_bits, 44);
    }
}
