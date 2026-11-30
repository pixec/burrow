//! Restores of state 0.1.0 saved. Removed in the release after this one.

use crate::hypervisor::Hypervisor;

/// Whether Burrow's VMM at `running` restores a snapshot the stock VMM 0.1.0
/// shipped took at `written`. 0.1.0 ran stock Firecracker v1.16.1, whose
/// snapshots are laid out as Burrow's build of the same release lays one
/// without a display, and stock Cloud Hypervisor v54.0, whose snapshots
/// v54.1 reads and Burrow's patches only add defaulted fields to.
pub fn restores_under(written: &str, running: &str) -> bool {
    match written {
        "v1.16.1" => running.starts_with("v1.16.1-burrow."),
        "v54.0" => running.starts_with("v54.1.0-burrow."),
        _ => false,
    }
}

/// The version of `hypervisor` that wrote a sandbox's suspended memory, as
/// `recorded`. 0.1.0 recorded none for a sandbox suspended on its node, and
/// ran stock Firecracker v1.16.1 and Cloud Hypervisor v54.0.
pub fn recorded_version(hypervisor: Hypervisor, recorded: &str) -> &str {
    match (hypervisor, recorded) {
        (Hypervisor::Firecracker, "") => "v1.16.1",
        (Hypervisor::CloudHypervisor, "") => "v54.0",
        _ => recorded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burrows_builds_restore_the_stock_releases_0_1_0_ran_and_not_the_reverse() {
        assert!(restores_under("v1.16.1", "v1.16.1-burrow.1+0123abcd"));
        assert!(restores_under("v54.0", "v54.1.0-burrow.6+0123abcd"));
        assert!(!restores_under("v1.16.1-burrow.1+0123abcd", "v1.16.1"));
        assert!(!restores_under("v1.15.0", "v1.16.1-burrow.1+0123abcd"));
        assert!(!restores_under("v54.0", "v55.0.0-burrow.1+0123abcd"));
    }

    #[test]
    fn memory_0_1_0_suspended_restores_as_the_stock_release_wrote_it() {
        let written = recorded_version(Hypervisor::Firecracker, "");
        assert!(crate::hypervisor::restores_under(
            written,
            "v1.16.1-burrow.1+0123abcd"
        ));
        let written = recorded_version(Hypervisor::CloudHypervisor, "");
        assert!(crate::hypervisor::restores_under(
            written,
            "v54.1.0-burrow.6+0123abcd"
        ));
        assert_eq!(recorded_version(Hypervisor::Firecracker, "v2"), "v2");
    }
}
