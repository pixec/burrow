//! Bridges from 0.2 for a node. Removed in the release after this one.
//!
//! - [`layout`]: stored state was kept at the root of the store's prefix;
//!   each node now keeps its own under `nodes/<node>/`.

pub mod layout;
