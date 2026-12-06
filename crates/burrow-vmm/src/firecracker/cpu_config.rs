//! A [`CpuTemplate`] as a Firecracker custom CPU template (`PUT /cpu-config`).
//!
//! Firecracker builds the guest's CPUID from what KVM supports, applies the
//! template, then normalizes it (vendor, topology, the hypervisor and
//! TSC-deadline bits), so the template only ever narrows what the host
//! offers. A snapshot carries the CPUID its guest booted with, and a restore
//! sets that again whatever host it lands on.

use serde::Serialize;

use crate::{ADDRESS_LEAF, ARCH_CAPABILITIES_BIT, ARCH_CAPABILITIES_MSR, CpuTemplate, Register};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CpuConfig {
    pub cpuid_modifiers: Vec<CpuidLeafModifier>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub msr_modifiers: Vec<MsrModifier>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CpuidLeafModifier {
    pub leaf: String,
    pub subleaf: String,
    /// KVM_CPUID_FLAG_SIGNIFCANT_INDEX for a leaf with subleaves; Firecracker
    /// writes it onto the entry.
    pub flags: u32,
    pub modifiers: Vec<CpuidRegisterModifier>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CpuidRegisterModifier {
    pub register: &'static str,
    pub bitmap: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MsrModifier {
    pub addr: String,
    pub bitmap: String,
}

/// Leaves whose subleaf selects what they report.
const INDEXED_LEAVES: &[u32] = &[
    0x4, 0x7, 0xb, 0xd, 0xf, 0x10, 0x12, 0x14, 0x17, 0x18, 0x1d, 0x1f,
];

/// `template` for `PUT /cpu-config`; `None` when it changes nothing.
pub fn of(template: &CpuTemplate) -> Option<CpuConfig> {
    if template.is_empty() {
        return None;
    }
    // (cleared, set) per register; a bit in neither is left as it is.
    let mut registers: std::collections::BTreeMap<(u32, u32, Register), (u32, u32)> =
        Default::default();
    for (leaf, subleaf, register, bits) in template.cleared() {
        registers.entry((leaf, subleaf, register)).or_default().0 |= bits;
    }
    if let Some(bits) = template.physical_address_bits() {
        // Bits 7:0 are the width; 23:16, the guest width a nested hypervisor
        // reads, is cleared to mean the same.
        let (cleared, set) = registers
            .entry((ADDRESS_LEAF, 0, Register::Eax))
            .or_default();
        *cleared |= 0x00ff_00ff & !u32::from(bits);
        *set = (*set & !0x00ff_00ff) | u32::from(bits);
    }
    let mut cpuid_modifiers: Vec<CpuidLeafModifier> = Vec::new();
    for ((leaf, subleaf, register), (cleared, set)) in registers {
        let modifier = CpuidRegisterModifier {
            register: register.as_str(),
            bitmap: bitmap(32, u64::from(cleared), u64::from(set)),
        };
        match cpuid_modifiers.last_mut() {
            Some(last) if last.leaf == hex(leaf) && last.subleaf == hex(subleaf) => {
                last.modifiers.push(modifier)
            }
            _ => cpuid_modifiers.push(CpuidLeafModifier {
                leaf: hex(leaf),
                subleaf: hex(subleaf),
                flags: u32::from(INDEXED_LEAVES.contains(&leaf)),
                modifiers: vec![modifier],
            }),
        }
    }
    let msr_modifiers = template
        .msrs()
        .map(|(index, value)| MsrModifier {
            addr: hex(index),
            bitmap: bitmap(64, !value, value),
        })
        .collect();
    Some(CpuConfig {
        cpuid_modifiers,
        msr_modifiers,
    })
}

/// Refuses a template setting an MSR KVM would refuse to set at boot:
/// IA32_ARCH_CAPABILITIES on a host `host_arch_capabilities` reads none
/// on, or with the CPUID bit that tells the guest it exists hidden.
pub fn check(template: &CpuTemplate, host_arch_capabilities: Option<u64>) -> crate::Result<()> {
    let (leaf, subleaf, register, bit) = ARCH_CAPABILITIES_BIT;
    for (index, _) in template.msrs() {
        let reason = match index {
            ARCH_CAPABILITIES_MSR if host_arch_capabilities.is_none() => {
                "this host's KVM cannot set it in a Firecracker guest"
            }
            ARCH_CAPABILITIES_MSR
                if template
                    .cleared()
                    .any(|c| (c.0, c.1, c.2) == (leaf, subleaf, register) && c.3 & bit != 0) =>
            {
                "the template hides CPUID 7.EDX[29], which KVM sets it under"
            }
            ARCH_CAPABILITIES_MSR => continue,
            _ => "Burrow has no way to tell whether this host's KVM can set it",
        };
        return Err(crate::Error::CpuTemplate(format!(
            "it sets MSR {index:#x} ({}), and {reason}",
            msr_name(index)
        )));
    }
    Ok(())
}

/// `err` from `InstanceStart`, naming the MSRs `template` sets where
/// Firecracker says KVM refused MSRs.
pub fn name_refused_msrs(err: crate::Error, template: &CpuTemplate) -> crate::Error {
    let msrs: Vec<String> = template
        .msrs()
        .map(|(index, value)| format!("MSR {index:#x} ({}) = {value:#x}", msr_name(index)))
        .collect();
    match &err {
        crate::Error::Api { body, .. } if body.contains("MSR") && !msrs.is_empty() => {
            crate::Error::CpuTemplate(format!(
                "KVM refused the MSRs the guest's CPU template sets, {}: {err}",
                msrs.join(", ")
            ))
        }
        _ => err,
    }
}

fn msr_name(index: u32) -> &'static str {
    match index {
        ARCH_CAPABILITIES_MSR => "IA32_ARCH_CAPABILITIES",
        _ => "unknown",
    }
}

fn hex(value: u32) -> String {
    format!("{value:#x}")
}

/// Firecracker's bitmap, most significant bit first: `0` clears a bit, `1`
/// sets it and `x` leaves it.
fn bitmap(width: u32, cleared: u64, set: u64) -> String {
    let mut out = String::from("0b");
    for bit in (0..width).rev() {
        out.push(match (set >> bit & 1, cleared >> bit & 1) {
            (1, _) => '1',
            (_, 1) => '0',
            _ => 'x',
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_hidden_sends_no_config() {
        assert_eq!(of(&CpuTemplate::default()), None);
    }

    #[test]
    fn cleared_bits_and_the_address_width_become_bitmaps() {
        let mut template = CpuTemplate::default();
        template
            .clear(0x7, 0, Register::Ebx, (1 << 16) | (1 << 30))
            .clear(0x7, 0, Register::Edx, 1 << 24)
            .clear(0x1, 0, Register::Ecx, 1 << 5)
            .set_physical_address_bits(46);
        let config = of(&template).unwrap();
        let json = serde_json::to_value(&config).unwrap();
        assert_eq!(json["cpuid_modifiers"][0]["leaf"], "0x1");
        assert_eq!(json["cpuid_modifiers"][0]["flags"], 0);
        assert_eq!(
            json["cpuid_modifiers"][0]["modifiers"][0]["bitmap"],
            format!("0b{}0{}", "x".repeat(26), "x".repeat(5))
        );
        assert_eq!(json["cpuid_modifiers"][1]["leaf"], "0x7");
        assert_eq!(json["cpuid_modifiers"][1]["subleaf"], "0x0");
        assert_eq!(json["cpuid_modifiers"][1]["flags"], 1);
        let leaf7 = &json["cpuid_modifiers"][1]["modifiers"];
        assert_eq!(leaf7[0]["register"], "ebx");
        assert_eq!(
            leaf7[0]["bitmap"],
            format!("0bx0{}0{}", "x".repeat(13), "x".repeat(16))
        );
        assert_eq!(leaf7[1]["register"], "edx");
        assert_eq!(json["cpuid_modifiers"][2]["leaf"], "0x80000008");
        assert_eq!(
            json["cpuid_modifiers"][2]["modifiers"][0]["bitmap"],
            format!("0b{}00000000{}00101110", "x".repeat(8), "x".repeat(8))
        );
        assert!(json.get("msr_modifiers").is_none());
    }

    #[test]
    fn hiding_virtualization_clears_only_vmx_and_svm() {
        let mut template = CpuTemplate::default();
        template.hide_virtualization();
        assert_eq!(
            serde_json::to_value(of(&template).unwrap()).unwrap(),
            serde_json::json!({"cpuid_modifiers": [
                {"leaf": "0x1", "subleaf": "0x0", "flags": 0, "modifiers": [
                    {"register": "ecx", "bitmap": "0bxxxxxxxxxxxxxxxxxxxxxxxxxx0xxxxx"}
                ]},
                {"leaf": "0x80000001", "subleaf": "0x0", "flags": 0, "modifiers": [
                    {"register": "ecx", "bitmap": "0bxxxxxxxxxxxxxxxxxxxxxxxxxxxxx0xx"}
                ]}
            ]})
        );
    }

    #[test]
    fn a_baseline_and_hidden_virtualization_share_one_bitmap() {
        let mut template = CpuTemplate::default();
        template
            .clear(0x1, 0, Register::Ecx, 1 << 12)
            .hide_virtualization();
        let config = of(&template).unwrap();
        assert_eq!(config.cpuid_modifiers.len(), 2);
        assert_eq!(
            config.cpuid_modifiers[0].modifiers[0].bitmap,
            format!("0b{}0xxxxxx0xxxxx", "x".repeat(19))
        );
    }

    #[test]
    fn arch_capabilities_are_set_whole() {
        let mut template = CpuTemplate::default();
        template.set_arch_capabilities(0b1010_0001);
        let config = of(&template).unwrap();
        assert!(config.cpuid_modifiers.is_empty());
        assert_eq!(config.msr_modifiers[0].addr, "0x10a");
        assert_eq!(
            config.msr_modifiers[0].bitmap,
            format!("0b{}10100001", "0".repeat(56))
        );
    }

    #[test]
    fn an_msr_the_host_cannot_set_is_refused_by_name() {
        let mut template = CpuTemplate::default();
        template.hide_virtualization();
        assert!(check(&template, None).is_ok());
        template.set_arch_capabilities(0x0b);
        assert!(check(&template, Some(0xff)).is_ok());
        let refused = check(&template, None).unwrap_err().to_string();
        assert!(
            refused.contains("MSR 0x10a (IA32_ARCH_CAPABILITIES)"),
            "{refused}"
        );
        let (leaf, subleaf, register, bit) = ARCH_CAPABILITIES_BIT;
        template.clear(leaf, subleaf, register, bit);
        assert!(
            check(&template, Some(0xff))
                .unwrap_err()
                .to_string()
                .contains("7.EDX[29]")
        );

        let api = || crate::Error::Api {
            method: "PUT".into(),
            path: "/actions".into(),
            status: 400,
            body: "Failed to set MSRs: Not all given MSRs were set".into(),
        };
        let named = name_refused_msrs(api(), &template).to_string();
        assert!(
            named.contains("MSR 0x10a (IA32_ARCH_CAPABILITIES) = 0xb"),
            "{named}"
        );
        assert!(matches!(
            name_refused_msrs(api(), &CpuTemplate::default()),
            crate::Error::Api { .. }
        ));
    }
}
