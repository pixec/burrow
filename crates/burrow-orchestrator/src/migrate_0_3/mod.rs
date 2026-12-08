//! Bridges from 0.3 for the orchestrator. Removed in the release after this
//! one.
//!
//! - [`reseal`]: a snapshot's lone captured memory layer was sealed under
//!   its source sandbox's key; the node holding it is handed that key until
//!   it reports the snapshot sealed again under its own.

pub mod reseal;
