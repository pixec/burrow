//! Sandbox networking: address allocation, tap devices, and firewall policy,
//! with [`usernet`] enforcing the same policy where there is no nftables.
//!
//! The topology is one routed /30 per sandbox on its own tap, with no shared
//! bridge; see [`ipam`] for why.

mod error;
pub mod firewall;
pub mod ipam;
pub mod mesh;
#[cfg(target_os = "linux")]
mod nfcounter;
#[cfg(not(target_os = "linux"))]
mod nfcounter {
    pub async fn counters(_table: &str) -> std::io::Result<Vec<(String, u64)>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}
pub mod nflog;
mod nfset;
pub mod pinning;
pub mod policy;
pub mod public;
pub mod tap;
pub mod transparent;
#[cfg(feature = "usernet")]
pub mod usernet;

pub use error::{NetError, Result};
pub use firewall::{IngressState, Mode, PortMap, Protocol, Public, SandboxRules};
pub use ipam::{Ipam, Lease};
pub use mesh::{MESH_INTERFACE, Peer};
