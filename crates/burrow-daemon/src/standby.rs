//! Standbys: a warm snapshot restored ahead of the create that takes it.
//!
//! A warm create spends most of its time on work that does not depend on
//! who is creating: an address block and the tap named after it, the jail
//! with the snapshot linked and its disk cloned into it, the VMM spawned
//! into its cgroup and the snapshot loaded, and the firewall rules that hold
//! whatever the policy. A standby is all of that done behind the previous
//! create, with the guest left paused before it has run an instruction. The
//! create that takes it renames the jail to its own sandbox's, gives the VM
//! its policy's limits, rules and key, and resumes it.
//!
//! Nothing of one sandbox reaches another. A standby is made for no one and
//! carries no policy: its rules drop, return, translate or count, so its tap
//! has every packet dropped until the create that takes it binds its own. It
//! is taken once, and one never taken is torn down whole, its rules, address
//! block and uid going back like any sandbox's.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use burrow_net::ipam::Lease;
use burrow_vmm::Vm;

/// How long a standby waits to be taken before it is torn down, giving
/// back the memory its VMM holds.
pub const IDLE: Duration = Duration::from_secs(600);

/// How long after the create it follows a standby is made.
pub const SETTLE: Duration = Duration::from_secs(1);

/// The most standbys a node keeps, one per warm snapshot at most.
pub const MAX: usize = 4;

/// Memory a node keeps available beside its standbys, in MiB. A node with
/// less tears its standbys down, and one that would have less makes none.
pub const MEMORY_FLOOR_MIB: u64 = 1024;

/// The prefix of a standby's id, which no sandbox's has.
pub const PREFIX: &str = "standby-";

/// A warm snapshot restored and paused, waiting for a create.
pub struct Standby {
    pub id: String,
    pub lease: Lease,
    pub tap: String,
    pub workdir: PathBuf,
    pub vm: Vm,
    /// The inode of the snapshot's memory file it restored, which the
    /// snapshot must still have for a create of it to take this.
    pub memory: u64,
    /// Whether it records its first moments for the snapshot's plan.
    pub is_learning: bool,
    /// Its slot under the node's caps and its CPU charge, given back with it.
    pub _slot: crate::slots::Slot,
    pub _cpu: crate::sandbox::CpuAdmitted,
}

/// The standbys a node keeps, by the warm snapshot directory each restored.
#[derive(Default)]
pub struct Standbys {
    ready: std::sync::Mutex<HashMap<PathBuf, Standby>>,
    making: std::sync::Mutex<std::collections::HashSet<PathBuf>>,
}

impl Standbys {
    /// Claims the making of a standby of the snapshot in `dir`, when it has
    /// none ready or on the way and the node has room.
    pub fn claim(&self, dir: &Path) -> bool {
        let ready = self.ready.lock().unwrap();
        let mut making = self.making.lock().unwrap();
        if ready.contains_key(dir) || making.contains(dir) || ready.len() + making.len() >= MAX {
            return false;
        }
        making.insert(dir.to_path_buf())
    }

    /// Ends a claim, keeping `made` when there is one.
    pub fn made(&self, dir: &Path, made: Option<Standby>) {
        let mut ready = self.ready.lock().unwrap();
        self.making.lock().unwrap().remove(dir);
        if let Some(standby) = made {
            ready.insert(dir.to_path_buf(), standby);
        }
    }

    /// Takes the standby of the snapshot in `dir`.
    pub fn take(&self, dir: &Path) -> Option<Standby> {
        self.ready.lock().unwrap().remove(dir)
    }

    /// Takes the standby `id` if it is still waiting.
    pub fn expire(&self, id: &str) -> Option<Standby> {
        let mut ready = self.ready.lock().unwrap();
        let dir = ready
            .iter()
            .find(|(_, standby)| standby.id == id)
            .map(|(dir, _)| dir.clone())?;
        ready.remove(&dir)
    }

    /// Takes every standby, for a node stopping.
    pub fn drain(&self) -> Vec<Standby> {
        self.ready.lock().unwrap().drain().map(|(_, s)| s).collect()
    }
}
