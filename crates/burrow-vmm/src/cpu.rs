//! The CPU an x86_64 guest is shown, as changes to what the hypervisor
//! would give it from the host: CPUID bits cleared, a physical address width
//! and an IA32_ARCH_CAPABILITIES value, set only where
//! [`host_arch_capabilities`] reads one. Each layer that hides something adds
//! to one [`CpuTemplate`], and the backend applies them all at boot. A
//! restore keeps the CPU of the guest it restores.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Register {
    Eax,
    Ebx,
    Ecx,
    Edx,
}

impl Register {
    pub fn as_str(self) -> &'static str {
        match self {
            Register::Eax => "eax",
            Register::Ebx => "ebx",
            Register::Ecx => "ecx",
            Register::Edx => "edx",
        }
    }
}

/// CPUID leaf 0x80000008, whose EAX holds the physical address width.
pub const ADDRESS_LEAF: u32 = 0x8000_0008;
/// IA32_ARCH_CAPABILITIES.
pub const ARCH_CAPABILITIES_MSR: u32 = 0x10a;
/// CPUID 7.0 EDX bit 29, which tells a guest IA32_ARCH_CAPABILITIES exists.
pub const ARCH_CAPABILITIES_BIT: (u32, u32, Register, u32) = (0x7, 0, Register::Edx, 1 << 29);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuTemplate {
    cleared: BTreeMap<(u32, u32, Register), u32>,
    physical_address_bits: Option<u8>,
    arch_capabilities: Option<u64>,
}

impl CpuTemplate {
    pub fn is_empty(&self) -> bool {
        self.cleared.is_empty()
            && self.physical_address_bits.is_none()
            && self.arch_capabilities.is_none()
    }

    /// Hides `bits` of `register` in CPUID `leaf`.`subleaf`, with whatever
    /// else is hidden there already.
    pub fn clear(&mut self, leaf: u32, subleaf: u32, register: Register, bits: u32) -> &mut Self {
        if bits != 0 {
            *self.cleared.entry((leaf, subleaf, register)).or_default() |= bits;
        }
        self
    }

    pub fn set_physical_address_bits(&mut self, bits: u8) -> &mut Self {
        self.physical_address_bits = Some(bits);
        self
    }

    pub fn set_arch_capabilities(&mut self, value: u64) -> &mut Self {
        self.arch_capabilities = Some(value);
        self
    }

    /// Hides VMX (CPUID 1, ECX bit 5) and SVM (CPUID 0x80000001, ECX bit
    /// 2). Firecracker passes on whichever the host's KVM offers, but saves
    /// no nested state in a snapshot, so a guest that ran a VM of its own
    /// restores into a triple fault. Each bit is reserved on the other
    /// vendor's CPUs, so both are cleared on either.
    pub fn hide_virtualization(&mut self) -> &mut Self {
        self.clear(0x1, 0, Register::Ecx, 1 << 5)
            .clear(0x8000_0001, 0, Register::Ecx, 1 << 2)
    }

    /// Every register with bits hidden, as `(leaf, subleaf, register, bits)`.
    pub fn cleared(&self) -> impl Iterator<Item = (u32, u32, Register, u32)> + '_ {
        self.cleared
            .iter()
            .map(|(&(leaf, subleaf, register), &bits)| (leaf, subleaf, register, bits))
    }

    pub fn physical_address_bits(&self) -> Option<u8> {
        self.physical_address_bits
    }

    pub fn arch_capabilities(&self) -> Option<u64> {
        self.arch_capabilities
    }

    /// Every MSR the template sets, as `(index, value)`.
    pub fn msrs(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.arch_capabilities
            .map(|value| (ARCH_CAPABILITIES_MSR, value))
            .into_iter()
    }
}

/// The IA32_ARCH_CAPABILITIES a guest on this host can be set, read once
/// from KVM's feature MSRs. `None` unless the CPU is Intel's, since
/// Firecracker hides the MSR from guests on AMD and KVM then refuses to set
/// it, and unless KVM lists the MSR both for vCPUs and as a feature MSR.
pub fn host_arch_capabilities() -> Option<u64> {
    static HOST: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *HOST.get_or_init(|| {
        let value = kvm::arch_capabilities();
        if let Err(err) = &value {
            tracing::info!(%err, "guests are not set IA32_ARCH_CAPABILITIES on this host");
        }
        value.ok()
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod kvm {
    use std::io::{Error, Result};
    use std::os::fd::AsRawFd as _;

    const KVM_GET_MSR_INDEX_LIST: libc::Ioctl = 0xc004_ae02_u32 as libc::Ioctl;
    const KVM_GET_MSR_FEATURE_INDEX_LIST: libc::Ioctl = 0xc004_ae0a_u32 as libc::Ioctl;
    const KVM_GET_MSRS: libc::Ioctl = 0xc008_ae88_u32 as libc::Ioctl;

    pub fn arch_capabilities() -> Result<u64> {
        let leaf0 = std::arch::x86_64::__cpuid(0);
        let vendor: Vec<u8> = [leaf0.ebx, leaf0.edx, leaf0.ecx]
            .iter()
            .flat_map(|r| r.to_le_bytes())
            .collect();
        if vendor != b"GenuineIntel" {
            return Err(Error::other(format!(
                "the CPU is {}, not Intel's",
                String::from_utf8_lossy(&vendor)
            )));
        }
        let kvm = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")?;
        for (ioctl, list) in [
            (KVM_GET_MSR_INDEX_LIST, "MSRs"),
            (KVM_GET_MSR_FEATURE_INDEX_LIST, "feature MSRs"),
        ] {
            if !msr_list(&kvm, ioctl)?.contains(&super::ARCH_CAPABILITIES_MSR) {
                return Err(Error::other(format!(
                    "KVM does not list MSR {:#x} among its {list}",
                    super::ARCH_CAPABILITIES_MSR
                )));
            }
        }
        #[repr(C)]
        struct Msrs {
            nmsrs: u32,
            padding: u32,
            index: u32,
            reserved: u32,
            data: u64,
        }
        let mut msrs = Msrs {
            nmsrs: 1,
            padding: 0,
            index: super::ARCH_CAPABILITIES_MSR,
            reserved: 0,
            data: 0,
        };
        // SAFETY: the buffer holds the one entry `nmsrs` says it does.
        match unsafe { libc::ioctl(kvm.as_raw_fd(), KVM_GET_MSRS, &mut msrs) } {
            1 => Ok(msrs.data),
            0 => Err(Error::other("KVM reads no IA32_ARCH_CAPABILITIES")),
            _ => Err(Error::last_os_error()),
        }
    }

    fn msr_list(kvm: &std::fs::File, ioctl: libc::Ioctl) -> Result<Vec<u32>> {
        const MAX: usize = 1024;
        #[repr(C)]
        struct List {
            nmsrs: u32,
            indices: [u32; MAX],
        }
        let mut list = List {
            nmsrs: MAX as u32,
            indices: [0; MAX],
        };
        // SAFETY: the buffer holds the `nmsrs` indices KVM writes at most.
        if unsafe { libc::ioctl(kvm.as_raw_fd(), ioctl, &mut list) } < 0 {
            return Err(Error::last_os_error());
        }
        Ok(list.indices[..(list.nmsrs as usize).min(MAX)].to_vec())
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod kvm {
    pub fn arch_capabilities() -> std::io::Result<u64> {
        Err(std::io::Error::other("no KVM on this platform"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layers_hiding_bits_of_one_register_add_up() {
        let mut template = CpuTemplate::default();
        assert!(template.is_empty());
        template
            .clear(0x7, 0, Register::Ebx, 1 << 16)
            .clear(0x1, 0, Register::Ecx, 1 << 5)
            .clear(0x7, 0, Register::Ebx, 1 << 30)
            .clear(0x7, 0, Register::Ecx, 0);
        assert_eq!(
            template.cleared().collect::<Vec<_>>(),
            [
                (0x1, 0, Register::Ecx, 1 << 5),
                (0x7, 0, Register::Ebx, (1 << 16) | (1 << 30)),
            ]
        );
        assert!(!template.is_empty());
    }
}
