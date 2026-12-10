//! Bridges from 0.3 for a node. Removed in the release after this one.
//!
//! - [`vcpus`]: snapshot and durable manifests were written without the
//!   vCPU ceiling; each now records `max_vcpus`.
//! - [`manifests`]: each of those manifests is written again in the current
//!   format.
//! - [`reseal`]: a snapshot's lone captured memory layer was sealed under
//!   its source sandbox's key; each is sealed again under the snapshot's.
//! - [`layout`]: stored state kept at the root of the store's prefix, from
//!   before node prefixes, is copied into a node's prefix.

pub mod layout;
pub mod manifests;
pub mod reseal;
pub mod vcpus;

/// The one-time passes this node runs, as its heartbeat reports them.
pub fn migrations() -> Vec<burrow_proto::common::v1::Migration> {
    vec![reseal::status(), manifests::status()]
}
