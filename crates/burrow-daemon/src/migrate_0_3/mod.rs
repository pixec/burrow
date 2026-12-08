//! Bridges from 0.3 for a node. Removed in the release after this one.
//!
//! - [`vcpus`]: snapshot and durable manifests were written without the
//!   vCPU ceiling; each now records `max_vcpus`.
//! - [`reseal`]: a snapshot's lone captured memory layer was sealed under
//!   its source sandbox's key; each is sealed again under the snapshot's.

pub mod reseal;
pub mod vcpus;
