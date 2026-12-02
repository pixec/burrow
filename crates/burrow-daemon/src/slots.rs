//! The node's own slot caps (`--max-sandboxes`), the backstop behind the
//! orchestrator's.
//!
//! Every sandbox the node holds takes a slot, in any state, and so does every
//! VM it runs that is not one: a template build's, a warm build's. A VM
//! counts from the moment its create, restore, fork, adoption or build is
//! admitted, so two that start together cannot both see a free slot. A node
//! offering vz caps vz at Apple's licence, two macOS guests, whatever it is
//! told.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use burrow_common::hypervisor::VZ_MAX_SANDBOXES;
use tonic::Status;

const VZ: &str = "vz";

/// The most the node holds at once: `total` across everything, 0 for no cap,
/// and each hypervisor named in `by_hypervisor`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlotCaps {
    pub total: u32,
    pub by_hypervisor: BTreeMap<String, u32>,
}

impl SlotCaps {
    /// Reads `--max-sandboxes`, each value a total (`10`) or a hypervisor's
    /// cap (`vz=2`).
    pub fn parse(values: &[String]) -> Result<Self, String> {
        let mut caps = Self::default();
        for value in values.iter().map(|v| v.trim()).filter(|v| !v.is_empty()) {
            match value.split_once('=') {
                None => {
                    caps.total = value
                        .parse()
                        .map_err(|_| format!("{value:?}: expected N or HYPERVISOR=N"))?;
                }
                Some((hypervisor, max)) => {
                    let hypervisor: burrow_vmm::Hypervisor = hypervisor.parse()?;
                    let max: u32 = max
                        .parse()
                        .map_err(|_| format!("{value:?}: expected HYPERVISOR=N"))?;
                    caps.by_hypervisor.insert(hypervisor.to_string(), max);
                }
            }
        }
        if caps
            .by_hypervisor
            .get(VZ)
            .is_some_and(|max| *max > VZ_MAX_SANDBOXES)
        {
            return Err(format!(
                "vz={}: Apple's licence allows at most {VZ_MAX_SANDBOXES} macOS guests on a Mac",
                caps.by_hypervisor[VZ]
            ));
        }
        Ok(caps)
    }

    /// The caps on a node offering `offered`: vz at the licence's two unless
    /// set lower.
    pub fn offering(mut self, offered: &[burrow_vmm::Hypervisor]) -> Self {
        if offered.iter().any(|h| h.to_string() == VZ) {
            self.by_hypervisor
                .entry(VZ.to_string())
                .or_insert(VZ_MAX_SANDBOXES);
        }
        self
    }

    /// Why one more of `class` does not fit beside `held`, the class of
    /// everything held now.
    fn refusal<'a>(
        &self,
        held: impl Iterator<Item = &'a str> + Clone,
        class: &str,
    ) -> Option<String> {
        let all = held.clone().count() as u32;
        if self.total > 0 && all >= self.total {
            return Some(format!(
                "this node holds {all} of its {} sandboxes (--max-sandboxes)",
                self.total
            ));
        }
        let max = *self.by_hypervisor.get(class)?;
        let of_class = held.filter(|held| *held == class).count() as u32;
        (of_class >= max).then(|| match class {
            VZ => format!(
                "this Mac holds {of_class} of its {max} macOS guests; Apple's licence allows at \
                 most {VZ_MAX_SANDBOXES}"
            ),
            class => format!(
                "this node holds {of_class} of its {max} {class} sandboxes (--max-sandboxes)"
            ),
        })
    }
}

#[derive(Clone, Default)]
pub struct Slots {
    caps: Arc<SlotCaps>,
    /// VMs admitted and not yet held as sandboxes, by id: their class, and
    /// whether they are a VM no orchestrator row records, a warm build's.
    starting: Arc<Mutex<HashMap<String, (String, bool)>>>,
}

/// One slot, held while its VM starts, or for a VM that is not a sandbox
/// while it runs, and given back when dropped.
pub struct Slot {
    starting: Arc<Mutex<HashMap<String, (String, bool)>>>,
    id: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.starting.lock().unwrap().remove(&self.id);
    }
}

impl Slots {
    pub fn new(caps: SlotCaps) -> Self {
        Self {
            caps: Arc::new(caps),
            starting: Default::default(),
        }
    }

    /// Takes a slot of `class` for `id`, refusing one past a cap. `held` is
    /// every sandbox the node holds, with its class, read under the lock its
    /// sandboxes are registered under, which the caller holds until this
    /// returns: a VM cannot stop counting as starting before it counts as
    /// held. `id` itself is not counted twice.
    #[allow(clippy::result_large_err)]
    pub fn reserve(
        &self,
        id: &str,
        class: &str,
        held: impl IntoIterator<Item = (String, String)>,
        is_unrecorded: bool,
    ) -> Result<Slot, Status> {
        let mut starting = self.starting.lock().unwrap();
        let mut all: HashMap<String, String> = held.into_iter().collect();
        all.extend(
            starting
                .iter()
                .map(|(id, (class, _))| (id.clone(), class.clone())),
        );
        all.remove(id);
        if let Some(why) = self.caps.refusal(all.values().map(String::as_str), class) {
            return Err(Status::resource_exhausted(why));
        }
        starting.insert(id.to_string(), (class.to_string(), is_unrecorded));
        Ok(Slot {
            starting: Arc::clone(&self.starting),
            id: id.to_string(),
        })
    }

    /// The slots VMs no orchestrator row records hold, by class.
    pub fn unrecorded(&self) -> HashMap<String, u32> {
        let mut out = HashMap::new();
        for (class, is_unrecorded) in self.starting.lock().unwrap().values() {
            if *is_unrecorded {
                *out.entry(class.clone()).or_default() += 1;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(values: &[&str]) -> Result<SlotCaps, String> {
        SlotCaps::parse(&values.iter().map(|v| v.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn caps_are_a_total_or_per_hypervisor() {
        assert_eq!(caps(&["10"]).unwrap().total, 10);
        let parsed = caps(&["vz=1", "firecracker=4", "12"]).unwrap();
        assert_eq!(parsed.total, 12);
        assert_eq!(parsed.by_hypervisor["vz"], 1);
        assert_eq!(parsed.by_hypervisor["firecracker"], 4);
        assert!(caps(&["vz=3"]).unwrap_err().contains("licence"));
        assert!(caps(&["qemu=1"]).is_err());
        assert!(caps(&["many"]).is_err());
    }

    #[test]
    fn a_mac_caps_vz_at_two_unless_told_lower() {
        let offered = [burrow_vmm::Hypervisor::Vz];
        assert_eq!(
            SlotCaps::default().offering(&offered).by_hypervisor["vz"],
            VZ_MAX_SANDBOXES
        );
        assert_eq!(
            caps(&["vz=1"]).unwrap().offering(&offered).by_hypervisor["vz"],
            1
        );
        assert!(
            SlotCaps::default()
                .offering(&[burrow_vmm::Hypervisor::Firecracker])
                .by_hypervisor
                .is_empty()
        );
    }

    /// Everything held counts, whatever its state, and so do VMs that are
    /// not sandboxes, such as builds and warm builds.
    #[test]
    fn every_vm_counts_against_the_cap() {
        let slots = Slots::new(SlotCaps::default().offering(&[burrow_vmm::Hypervisor::Vz]));
        let none = || std::iter::empty::<(String, String)>();
        let build = slots.reserve("bld_a", "vz", none(), false).unwrap();
        let held = [("sbx_paused".to_string(), "vz".to_string())];
        let refused = slots
            .reserve("sbx_b", "vz", held.clone(), false)
            .err()
            .unwrap();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        assert!(refused.message().contains("licence"));
        drop(build);
        let _restore = slots.reserve("sbx_b", "vz", held.clone(), false).unwrap();
        assert!(slots.reserve("sbx_c", "vz", held, false).is_err());
    }

    #[test]
    fn warm_builds_are_reported_as_unrecorded() {
        let slots = Slots::new(caps(&["firecracker=2"]).unwrap());
        let none = || std::iter::empty::<(String, String)>();
        let warm = slots
            .reserve("warm:t", "firecracker", none(), true)
            .unwrap();
        let _create = slots
            .reserve("sbx_a", "firecracker", none(), false)
            .unwrap();
        assert_eq!(slots.unrecorded()["firecracker"], 1);
        assert!(
            slots
                .reserve("sbx_b", "firecracker", none(), false)
                .is_err()
        );
        drop(warm);
        assert!(slots.unrecorded().is_empty());
        assert!(slots.reserve("sbx_b", "firecracker", none(), false).is_ok());
    }

    /// Creates racing for the last slot: exactly as many win as the cap.
    #[test]
    fn concurrent_reservations_never_exceed_the_cap() {
        let slots = Slots::new(SlotCaps::default().offering(&[burrow_vmm::Hypervisor::Vz]));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let won: Vec<_> = (0..8)
            .map(|i| {
                let (slots, barrier) = (slots.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    slots
                        .reserve(&format!("sbx_{i}"), "vz", std::iter::empty(), false)
                        .ok()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(won.len(), VZ_MAX_SANDBOXES as usize);
    }
}
