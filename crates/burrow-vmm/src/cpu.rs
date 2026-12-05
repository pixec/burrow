//! The CPU an x86_64 guest is shown, as changes to what the hypervisor
//! would give it from the host: CPUID bits cleared, a physical address width
//! and an IA32_ARCH_CAPABILITIES value. Each layer that hides something adds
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
