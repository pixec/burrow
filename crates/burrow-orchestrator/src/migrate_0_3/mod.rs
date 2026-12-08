//! Bridges from 0.3 for the orchestrator. Removed in the release after this
//! one.
//!
//! - [`reseal`]: a snapshot's lone captured memory layer was sealed under
//!   its source sandbox's key; the node holding it is handed that key until
//!   it reports the snapshot sealed again under its own.
//! - [`layout`]: stored state kept at the root of the store's prefix, from
//!   before node prefixes, is moved into a node's prefix.

pub mod layout;
pub mod reseal;
