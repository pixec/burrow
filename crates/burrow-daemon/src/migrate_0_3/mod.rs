//! Bridges from 0.3 for a node. Removed in the release after this one.
//!
//! - [`vcpus`]: snapshot and durable manifests were written without the
//!   vCPU ceiling; each now records `max_vcpus`.

pub mod vcpus;
