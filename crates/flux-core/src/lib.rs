//! Pure logic for Flux-rs.
//!
//! This crate holds everything that needs no syscall: configuration parsing,
//! app selector resolution, CIDR canonicalisation, the admission planner and
//! its transition order, the steering program and the assembler that builds
//! it, uplink classification, dump completeness, the control-protocol wire
//! types, the §26 desired-mode lifecycle (`runtime::DesiredMode`, `Phase::observe`), and version arithmetic.
//! It therefore compiles and tests on any host, including Windows.
//!
//! Boundaries that must not erode (blueprint §5):
//!
//! * `flux-core` depends on no other workspace crate. `fluxd` and `xtask`
//!   depend on it, never the reverse.
//! * No `libc`, no `unsafe`, no I/O. `unsafe_code` is `forbid`den above.
//! * No trait abstraction layers for a single implementation.
//!
//! The design contract is `docs/spec/blueprint.md`. Section references in these
//! modules point at it and are load-bearing: do not implement a module without
//! reading the section it cites.

pub mod admission;
pub mod android;
pub mod bpf;
pub mod cidr;
pub mod config;
pub mod control_wire;
pub mod egress;
pub mod elf;
pub mod engine_config;
pub mod migration;
pub mod runtime;
pub mod selector;
pub mod sha256;
pub mod snapshot;
pub mod ssid;
pub mod steer;
pub mod subscription;
pub mod version;
pub mod zip;

/// Product version, kept in lockstep with the workspace manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
