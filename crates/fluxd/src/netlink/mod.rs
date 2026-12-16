//! Typed rtnetlink, sock_diag and generic-netlink boundaries.
//!
//! Raw message construction, sequence/ACK handling and TLV parsing stay in
//! this module. Callers work with typed facts and writes only. See blueprint
//! §8.6, §8.9 and §10.4.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

mod genl;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod route;
mod wire;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod sock_diag;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use genl::{GenlEvents, GenlRequest, Nl80211Family, NL80211_IFTYPE_STATION};
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[allow(unused_imports)]
pub use route::Answer;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use route::{Egress, EventSocket, Link, Rtnl};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use wire::DrainResult;
