//! Unique dataplane: LOCAL_OUT `fluxrs.ko`, leftover veth cleanup, Phase 6 arm.
//!
//! Capture is the GKI-line module (`kmod/`). This module still speaks typed
//! rtnetlink so a cold start can delete leftover `flxrs*` / pref-100 objects
//! from the previous dataplane. It does not construct raw netlink; it does not
//! create veth or attach physical TC. The reactor sees load / publish / arm /
//! disarm / status — not a TC attachment state machine.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "dataplane/platform.rs"]
mod platform;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use platform::{DataplaneError, DesiredPolicy, Manager};
