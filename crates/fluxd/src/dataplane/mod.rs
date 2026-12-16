//! The data plane: three kernel objects and one reconciliation.
//!
//! * **Admission** — policy-routing rules and one table of `throw`, `local`
//!   and `unreachable` routes, planned by `flux_core::admission`.
//! * **The anchor** ([`anchor`]) — a TAP netdev that exists only while this
//!   process holds its descriptor. Every `local` route hangs on it, so the
//!   capture routes cannot outlive the process that can serve them. What is
//!   left when they go is the floor, which hangs on nothing.
//! * **Steering** ([`steer`]) — the `sk_lookup` program of `flux_core::steer`,
//!   its maps and its link, likewise held only by descriptors.
//!
//! A policy is put in force with [`Manager::enforce`] and stays in force
//! until [`Manager::withdraw`]. In between, a flow the policy sends to the
//! proxy is delivered to this device or has no route.
//!
//! [`Manager`] has one writer, `reconcile`: it dumps what the kernel holds
//! under Flux's tag, plans what should exist, and applies the difference.
//! Cold start, a policy edit, a network change, withdrawal and repairing
//! after a foreign flush are all that one function.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

#[cfg(any(target_os = "linux", target_os = "android"))]
mod anchor;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod probe;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod steer;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use flux_core::admission::Policy;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use platform::{sweep, DataplaneError, Manager};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use platform::{errno_name, op_name};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use std::collections::BTreeMap;
    #[cfg(test)]
    use std::collections::BTreeSet;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::fd::{OwnedFd, RawFd};

    use flux_core::admission::{
        self, admits, LookupIndex, Network, Observed, Op, Plan, Policy, Route, Rule, RuleAction,
        Uplink, Verdict, PUBLIC_V4, PUBLIC_V6, SKIP_RULE_PRIORITY,
    };
    use flux_core::config::{ListMode, NetworkPolicy};
    use flux_core::control_wire::{Counters, UplinkStatus};
    use flux_core::egress::{self, EgressClass};
    use flux_core::selector::AppSelectionSummary;

    use crate::netlink::{self, sock_diag, DrainResult, EventSocket, GenlRequest, Link, Rtnl};

    use super::anchor::{Anchor, AnchorHealth};
    use super::probe::{probe_in_isolated_netns, probe_pidfd_getfd_cross_process, ProbeReport};
    use super::steer::{RegisterError, Steer};

    /// Maximum homogeneous RTNL operations pipelined per slab ACK drain
    /// (`128 * 512 B = 64 KiB` fits inside `RequestSocket`'s initial receive
    /// buffer and stays well under default `rmem_max`).
    const RTNL_BATCH_SIZE: usize = 128;
    /// Drain self-echoes from `EventSocket` every N ops during very large
    /// transitions so `SO_RCVBUF` never fills up with our own writes even on
    /// kernels with default `rmem_max`.
    const ECHO_DRAIN_STRIDE: usize = 256;

    /// A failure with a stable token for `status` and a sentence for a human.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DataplaneError {
        pub code: String,
        pub detail: String,
    }

    impl DataplaneError {
        pub(super) fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
            Self {
                code: code.into(),
                detail: detail.into(),
            }
        }

        pub(super) fn io(operation: &str, error: io::Error) -> Self {
            let errno = error
                .raw_os_error()
                .map(errno_name)
                .unwrap_or_else(|| format!("{:?}", error.kind()));
            Self::new(
                format!("{operation}:{errno}"),
                format!("{operation} failed: {error}"),
            )
        }
    }

    impl std::fmt::Display for DataplaneError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{} ({})", self.code, self.detail)
        }
    }

    /// What `status` reports about the data plane: a projection of the last
    /// reconciliation, never a second source of truth.
    #[derive(Debug, Clone)]
    pub struct DataplaneStatus {
        /// A policy is in force: the kernel is being held to its rules and
        /// its floor.
        pub in_force: bool,
        /// The steering program is attached and the anchor exists, so
        /// capture routes hang on it.
        pub armed: bool,
        /// Human-facing app selection summary in force.
        pub selection: AppSelectionSummary,
        /// Selected UID slots covered by the active ranges in force.
        pub selected: u32,
        /// Canonical kernel UID ranges in force.
        pub uid_ranges: u32,
        /// Direction of the destination list in force.
        pub cidr_mode: ListMode,
        /// The user's IPv4 prefixes.
        pub cidrs_v4: u32,
        /// The user's IPv6 prefixes.
        pub cidrs_v6: u32,
        /// Addresses of this device the steering program knows.
        pub self_addresses: u32,
        /// `[network]` roles in force.
        pub network: NetworkPolicy,
        /// The engine's uplink per family.
        pub uplinks: Vec<UplinkStatus>,
        pub warnings: Vec<String>,
    }

    impl Default for DataplaneStatus {
        fn default() -> Self {
            Self {
                in_force: false,
                armed: false,
                selection: AppSelectionSummary::default(),
                selected: 0,
                uid_ranges: 0,
                cidr_mode: ListMode::Blacklist,
                cidrs_v4: 0,
                cidrs_v6: 0,
                self_addresses: 0,
                network: NetworkPolicy::default(),
                uplinks: Vec::new(),
                warnings: Vec::new(),
            }
        }
    }

    enum KernelArm {
        Bare,
        SteerOnly {
            steer: Steer,
            addrs_ok: bool,
        },
        Attached {
            // Declared before `steer` so `anchor` (and its `RTN_LOCAL` routes)
            // drops before `sk_lookup` detaches.
            anchor: Anchor,
            steer: Steer,
            addrs_ok: bool,
        },
    }

    impl KernelArm {
        fn steer(&self) -> Option<&Steer> {
            match self {
                Self::Bare => None,
                Self::SteerOnly { steer, .. } | Self::Attached { steer, .. } => Some(steer),
            }
        }

        fn steer_mut(&mut self) -> Option<&mut Steer> {
            match self {
                Self::Bare => None,
                Self::SteerOnly { steer, .. } | Self::Attached { steer, .. } => Some(steer),
            }
        }

        fn anchor_ifindex(&self) -> Option<u32> {
            match self {
                Self::Attached { anchor, .. } => Some(anchor.ifindex),
                Self::Bare | Self::SteerOnly { .. } => None,
            }
        }

        fn addrs_ok(&self) -> bool {
            match self {
                Self::Bare => false,
                Self::SteerOnly { addrs_ok, .. } | Self::Attached { addrs_ok, .. } => *addrs_ok,
            }
        }

        fn set_addrs_ok(&mut self, ok: bool) {
            match self {
                Self::Bare => {}
                Self::SteerOnly { addrs_ok, .. } | Self::Attached { addrs_ok, .. } => {
                    *addrs_ok = ok;
                }
            }
        }
    }

    enum PlaneState {
        Disarmed,
        Enforcing {
            desired: Policy,
            committed: Option<Policy>,
            network_ok: bool,
            routes_ok: bool,
            arm: KernelArm,
        },
        Withdrawing {
            retained_selection: AppSelectionSummary,
            retained_selected: u32,
            arm: KernelArm,
        },
    }

    impl PlaneState {
        fn arm_ref(&self) -> Option<&KernelArm> {
            match self {
                Self::Disarmed => None,
                Self::Enforcing { arm, .. } | Self::Withdrawing { arm, .. } => Some(arm),
            }
        }

        fn arm_mut(&mut self) -> Option<&mut KernelArm> {
            match self {
                Self::Disarmed => None,
                Self::Enforcing { arm, .. } | Self::Withdrawing { arm, .. } => Some(arm),
            }
        }

        fn steer(&self) -> Option<&Steer> {
            self.arm_ref().and_then(KernelArm::steer)
        }

        fn steer_mut(&mut self) -> Option<&mut Steer> {
            self.arm_mut().and_then(KernelArm::steer_mut)
        }

        fn desired_policy(&self) -> Option<&Policy> {
            match self {
                Self::Enforcing { desired, .. } => Some(desired),
                Self::Disarmed | Self::Withdrawing { .. } => None,
            }
        }
    }

    struct ReconcileOutcome {
        saw_foreign: bool,
        reset_report: sock_diag::DestroyReport,
        reset_error: Option<io::Error>,
    }

    struct StatusProjection {
        in_force: bool,
        armed: bool,
        selection: AppSelectionSummary,
        selected: u32,
        uid_ranges: u32,
        cidr_mode: ListMode,
        cidrs_v4: u32,
        cidrs_v6: u32,
        network: NetworkPolicy,
        has_committed: bool,
        show_uplinks: bool,
        withdraw_pending: bool,
        self_addresses: u32,
    }

    pub struct Manager {
        rtnl: Rtnl,
        events: EventSocket,
        state: PlaneState,
        network: Network,
        /// What the last flow reset reported, if it reported anything.
        reset_note: Option<String>,
        /// Set when a mid-burst self-echo drain during `reconcile` observed a
        /// foreign RTNL notification (or drain error), so higher-level callers
        /// (such as `reactor.rs` route-change / subscription retry) never lose
        /// a network-change signal even if `EventSocket` was already drained.
        pending_foreign_event: bool,
        status: DataplaneStatus,
        capability_ok: bool,
        test_bypass: bool,
        #[cfg(test)]
        fail_next_read_network: Option<DataplaneError>,
    }

    impl Manager {
        /// Opens the event socket before anything is read, so no change can
        /// fall between the first dump and the subscription (§10.4.1).
        pub fn open() -> io::Result<Self> {
            let events = EventSocket::open()?;
            let rtnl = Rtnl::open()?;
            Ok(Self {
                rtnl,
                events,
                state: PlaneState::Disarmed,
                network: Network::default(),
                reset_note: None,
                pending_foreign_event: false,
                status: DataplaneStatus::default(),
                capability_ok: false,
                // The daemon E2E exercises engine transactions without root.
                // Release builds cannot enable this seam; the real lifecycle
                // has its own root-only suite.
                test_bypass: cfg!(debug_assertions)
                    && std::env::var_os("FLUX_TEST_SKIP_DATAPLANE").as_deref()
                        == Some(std::ffi::OsStr::new("1")),
                #[cfg(test)]
                fail_next_read_network: None,
            })
        }

        /// Proves this kernel accepts the full data plane without mutating the
        /// host network namespace (Decisions 1A & B1+, blueprint §12 / §15).
        pub fn probe() -> Result<ProbeReport, DataplaneError> {
            let mut report = probe_in_isolated_netns()?;
            probe_pidfd_getfd_cross_process()?;
            report.warnings.sort();
            report.warnings.dedup();
            Ok(report)
        }

        /// Runs [`Self::probe`] once per capability verification and caches
        /// success (Decision 1A). Returns immediately in debug E2E test-bypass
        /// mode. Failed probes are never cached so subsequent reloads retry.
        pub fn ensure_capable(&mut self) -> Result<Vec<String>, DataplaneError> {
            if self.test_bypass || self.capability_ok {
                return Ok(Vec::new());
            }
            let report = Self::probe()?;
            self.capability_ok = true;
            Ok(report.warnings)
        }

        pub fn event_fd(&self) -> RawFd {
            self.events.as_raw_fd()
        }

        pub fn status(&self) -> &DataplaneStatus {
            &self.status
        }

        /// Whether a requested withdrawal has not yet been confirmed empty in
        /// the kernel (orphan rules or floor routes still pending cleanup).
        pub fn withdraw_pending(&self) -> bool {
            matches!(self.state, PlaneState::Withdrawing { .. })
        }

        /// Whether the `sk_lookup` steering program is currently loaded/attached.
        pub fn is_steer_attached(&self) -> bool {
            self.state.steer().is_some()
        }

        /// Returns and clears whether a mid-burst drain during an earlier
        /// `enforce()` observed a foreign RTNL notification.
        pub fn take_pending_foreign_event(&mut self) -> bool {
            std::mem::take(&mut self.pending_foreign_event)
        }

        /// Puts `policy` in force and holds the kernel to it.
        pub fn enforce(&mut self, policy: &Policy) -> Result<(), DataplaneError> {
            let cold_start = matches!(self.state, PlaneState::Disarmed);
            let (committed, arm, prior_withdrawing) =
                match std::mem::replace(&mut self.state, PlaneState::Disarmed) {
                    PlaneState::Disarmed => (None, KernelArm::Bare, None),
                    PlaneState::Enforcing { committed, arm, .. } => (committed, arm, None),
                    PlaneState::Withdrawing {
                        retained_selection,
                        retained_selected,
                        arm,
                    } => (None, arm, Some((retained_selection, retained_selected))),
                };
            if self.test_bypass {
                self.network = Network {
                    v4: Some(Uplink {
                        source: Ipv4Addr::new(192, 0, 2, 2),
                        ifindex: 1,
                        ifname: "test0".to_string(),
                        class: EgressClass::Other,
                    }),
                    v6: None,
                };
                self.state = PlaneState::Enforcing {
                    desired: policy.clone(),
                    committed: Some(policy.clone()),
                    network_ok: true,
                    routes_ok: true,
                    arm,
                };
                self.project();
                return Ok(());
            }
            self.state = PlaneState::Enforcing {
                desired: policy.clone(),
                committed,
                network_ok: false,
                routes_ok: false,
                arm,
            };
            let result = self.sync_with_cold_guard(cold_start);
            if result.is_err() {
                if let Some((retained_selection, retained_selected)) = prior_withdrawing {
                    if matches!(
                        self.state,
                        PlaneState::Enforcing {
                            committed: None,
                            ..
                        }
                    ) {
                        if let PlaneState::Enforcing { arm, .. } =
                            std::mem::replace(&mut self.state, PlaneState::Disarmed)
                        {
                            self.state = PlaneState::Withdrawing {
                                retained_selection,
                                retained_selected,
                                arm,
                            };
                            self.project();
                        }
                    }
                }
            }
            result
        }

        /// Takes Flux out of the kernel: no rule, no route, no anchor and no
        /// program remain, and every flow is Android's again.
        pub fn withdraw(&mut self) -> Result<(), DataplaneError> {
            let (retained_selection, retained_selected, arm) =
                match std::mem::replace(&mut self.state, PlaneState::Disarmed) {
                    PlaneState::Disarmed => (AppSelectionSummary::default(), 0, KernelArm::Bare),
                    PlaneState::Enforcing {
                        desired,
                        committed,
                        arm,
                        ..
                    } => {
                        let selection = committed
                            .as_ref()
                            .map_or(desired.selection, |policy| policy.selection);
                        (selection, selection.uid_slots(), arm)
                    }
                    PlaneState::Withdrawing {
                        retained_selection,
                        retained_selected,
                        arm,
                    } => (retained_selection, retained_selected, arm),
                };
            if self.test_bypass {
                self.network = Network::default();
                self.reset_note = None;
                self.project();
                return Ok(());
            }
            self.state = PlaneState::Withdrawing {
                retained_selection,
                retained_selected,
                arm,
            };
            let result = self.finish_withdraw();
            self.project();
            result
        }

        fn finish_withdraw(&mut self) -> Result<(), DataplaneError> {
            let rec = self.reconcile(None, false).map(|_| ());
            let (retained_selection, fallback_selected, arm) =
                match std::mem::replace(&mut self.state, PlaneState::Disarmed) {
                    PlaneState::Withdrawing {
                        retained_selection,
                        retained_selected,
                        arm,
                    } => (retained_selection, retained_selected, arm),
                    other => {
                        debug_assert!(matches!(other, PlaneState::Disarmed));
                        (AppSelectionSummary::default(), 0, KernelArm::Bare)
                    }
                };
            match self.rtnl.observed_with_foreign() {
                Ok(dump)
                    if dump.observed.rules.is_empty()
                        && dump.observed.routes.is_empty()
                        && dump.foreign_rules.is_empty() =>
                {
                    drop(arm);
                    self.network = Network::default();
                    self.reset_note = None;
                    rec
                }
                Ok(dump) => {
                    let has_foreign_rules = !dump.foreign_rules.is_empty();
                    let arm = if dump.observed.rules.is_empty() && !has_foreign_rules {
                        // Only tear down anchor/steer once rules are gone; if rules
                        // still exist in the kernel, dropping the anchor early
                        // forces a harsher blackhole while teardown is retried.
                        drop(arm);
                        self.network = Network::default();
                        KernelArm::Bare
                    } else {
                        arm
                    };
                    let retained_selected = compute_withdraw_pending_selected(
                        &dump.observed,
                        has_foreign_rules,
                        fallback_selected,
                    );
                    self.state = PlaneState::Withdrawing {
                        retained_selection,
                        retained_selected,
                        arm,
                    };
                    let detail = if has_foreign_rules {
                        format!(
                            "kernel still holds {} rule(s), {} foreign rule(s) and {} route(s) under Flux's tag",
                            dump.observed.rules.len(),
                            dump.foreign_rules.len(),
                            dump.observed.routes.len()
                        )
                    } else {
                        format!(
                            "kernel still holds {} rule(s) and {} route(s) under Flux's tag",
                            dump.observed.rules.len(),
                            dump.observed.routes.len()
                        )
                    };
                    rec.and_then(|()| Err(DataplaneError::new("withdraw_incomplete", detail)))
                }
                Err(error) => {
                    self.state = PlaneState::Withdrawing {
                        retained_selection,
                        retained_selected: fallback_selected.max(1),
                        arm,
                    };
                    rec.and_then(|()| Err(DataplaneError::io("admission_dump", error)))
                }
            }
        }

        /// Atomically hands the engine's four pre-verified listener descriptors
        /// to the steering program's `SOCKMAP` in slot order (`tcp4, udp4, tcp6,
        /// udp6`). On cold start, partial failure deletes earlier slots.
        pub fn register_listeners(
            &mut self,
            listeners: &[OwnedFd; 4],
        ) -> Result<(), DataplaneError> {
            self.replace_listeners(listeners, None)
        }

        /// Replaces the four `SOCKMAP` listener slots; when `fallback` is
        /// `Some(previous)` (hot switch over a still-running generation),
        /// partial failure restores `previous`'s slots instead of deleting them.
        ///
        /// If rollback itself fails, returns error code
        /// `"listener_rollback_failed"` so the caller transitions into recovery
        /// rather than staying `Active` with empty slots.
        pub fn replace_listeners(
            &mut self,
            listeners: &[OwnedFd; 4],
            fallback: Option<&[OwnedFd; 4]>,
        ) -> Result<(), DataplaneError> {
            if self.test_bypass {
                return Ok(());
            }
            let steer = self.state.steer().ok_or_else(steer_missing)?;
            steer.register_all(listeners, fallback).map_err(|err| match err {
                RegisterError::Failed { slot, error } => {
                    DataplaneError::io(&format!("listener_register:{}", slot.as_str()), error)
                }
                RegisterError::RollbackFailed {
                    slot,
                    error,
                    rollback_slot,
                    rollback_error,
                } => DataplaneError::new(
                    "listener_rollback_failed",
                    format!(
                        "listener_register:{} failed ({error}) and restoring {} also failed ({rollback_error})",
                        slot.as_str(),
                        rollback_slot.as_str()
                    ),
                ),
            })
        }

        /// Reacts to rtnetlink. Returns whether any non-echo change occurred.
        pub fn on_network_event(&mut self) -> Result<bool, DataplaneError> {
            let pending = std::mem::take(&mut self.pending_foreign_event);
            let drained = match self.events.drain_ignoring(Some(self.rtnl.port_id())) {
                Ok(DrainResult::Quiet) => false,
                Ok(DrainResult::Changed | DrainResult::Resync) => true,
                Err(error) => {
                    self.pending_foreign_event = pending;
                    return Err(DataplaneError::io("rtnetlink_events", error));
                }
            };
            let changed = pending || drained;
            if changed && !self.test_bypass {
                match self.state {
                    PlaneState::Enforcing { .. } => {
                        self.sync_with_cold_guard(false)?;
                        // Pass 1 already converged without draining `EventSocket`,
                        // and returning `Ok(true)` surfaces the route change now.
                        self.pending_foreign_event = false;
                    }
                    PlaneState::Withdrawing { .. } => {
                        let result = self.finish_withdraw();
                        self.project();
                        result?;
                        self.pending_foreign_event = false;
                    }
                    PlaneState::Disarmed => {}
                }
            }
            Ok(changed)
        }

        /// Whether the kernel has a way out for uid 0 in either family: the
        /// fact subscription retry waits for (blueprint §29.4).
        pub fn refresh_default_route_ready(&mut self) -> Result<bool, DataplaneError> {
            if self.test_bypass {
                return Ok(true);
            }
            for destination in [IpAddr::V4(PUBLIC_V4), IpAddr::V6(PUBLIC_V6)] {
                let egress = self
                    .rtnl
                    .egress(destination, 0)
                    .map_err(|error| DataplaneError::io("route_query", error))?;
                if egress.is_some() {
                    return Ok(true);
                }
            }
            Ok(false)
        }

        /// Reads the steering program's per-CPU counters. Zero when not armed.
        pub fn counters(&self) -> Result<Counters, DataplaneError> {
            if self.test_bypass {
                return Ok(Counters::default());
            }
            match self.state.steer() {
                Some(steer) => steer
                    .counters()
                    .map_err(|error| DataplaneError::io("counters", error)),
                None => Ok(Counters::default()),
            }
        }

        /// Re-reads addresses and uplinks, reconciles the tables, and updates
        /// `status`.
        ///
        /// 3-step self-address update order:
        /// 1. `add_addresses` inserts newly arrived local IPs into `self4`/`self6`
        ///    *before* `reconcile` writes routes naming them as `src`.
        /// 2. `reconcile` writes FIB rules and routes (gating `anchor` on BOTH
        ///    `addrs_ok` AND `net_res.is_ok()` so stale `self.network`
        ///    sources are never paired with pruned `self4`/`self6`!).
        /// 3. Once `reconcile` succeeds cleanly, any connected UDP sockets still
        ///    bound to a vanished uplink IP are reset, and `prune_known`
        ///    removes vanished IPs (unless the UDP reset dump failed retryably
        ///    and the map is below `SELF_CAPACITY`) while preserving every
        ///    source still referenced in `self.network`.
        fn sync_with_cold_guard(&mut self, cold_start: bool) -> Result<(), DataplaneError> {
            for pass in 0..2 {
                // Only drain self-echoes mid-burst on pass 0; pass 1 leaves
                // `EventSocket` untouched so any new foreign RTNL event stays
                // readable in epoll and is never swallowed.
                let (result, saw_foreign) = self.sync_once(cold_start && pass == 0, pass == 0);
                if result.is_err() || !saw_foreign {
                    return result;
                }
            }
            Ok(())
        }

        fn sync_once(
            &mut self,
            cold_start: bool,
            drain_echoes: bool,
        ) -> (Result<(), DataplaneError>, bool) {
            let armed = self.arm();
            if cold_start && armed.is_err() {
                self.state = PlaneState::Disarmed;
                self.network = Network::default();
                self.project();
                return (armed, false);
            }

            let old_sources = self.network_sources();
            let mut addr_res: Result<(), DataplaneError> = Ok(());
            let mut observed_addresses: Option<Vec<IpAddr>> = None;
            if self.state.steer().is_some() {
                match self
                    .rtnl
                    .addresses()
                    .map_err(|error| DataplaneError::io("address_dump", error))
                {
                    Ok(addresses) => {
                        let initial = self
                            .state
                            .steer_mut()
                            .expect("steer checked Some")
                            .add_addresses(&addresses);
                        addr_res = match initial {
                            Ok(()) => Ok(()),
                            Err(error)
                                if matches!(
                                    error.raw_os_error(),
                                    Some(libc::E2BIG | libc::ENOSPC)
                                ) =>
                            {
                                // First prune only addresses NOT referenced by
                                // live `self.network` routes.
                                let protected_retry = {
                                    let steer = self.state.steer_mut().expect("steer checked Some");
                                    steer
                                        .prune_addresses(&addresses, &old_sources)
                                        .and_then(|()| steer.add_addresses(&addresses))
                                };
                                match protected_retry {
                                    Ok(()) => Ok(()),
                                    Err(err)
                                        if !cold_start
                                            && matches!(
                                                err.raw_os_error(),
                                                Some(libc::E2BIG | libc::ENOSPC)
                                            ) =>
                                    {
                                        // Still full: withhold capture routes
                                        // first so no live `RTN_LOCAL` names an
                                        // old source. Only perform a full prune
                                        // if withholding actually succeeded.
                                        match self.reconcile(None, false) {
                                            Ok(_) => {
                                                let steer = self
                                                    .state
                                                    .steer_mut()
                                                    .expect("steer checked Some");
                                                steer
                                                    .prune_addresses(&addresses, &[])
                                                    .and_then(|()| steer.add_addresses(&addresses))
                                                    .map_err(|e| {
                                                        DataplaneError::io("self_addresses", e)
                                                    })
                                            }
                                            Err(reconcile_err) => Err(reconcile_err),
                                        }
                                    }
                                    Err(err) => Err(DataplaneError::io("self_addresses", err)),
                                }
                            }
                            Err(error) => Err(DataplaneError::io("self_addresses", error)),
                        };
                        observed_addresses = Some(addresses);
                    }
                    Err(error) => addr_res = Err(error),
                }
            }

            if cold_start && addr_res.is_err() {
                self.state = PlaneState::Disarmed;
                self.network = Network::default();
                self.project();
                return (addr_res, false);
            }
            if let Some(arm) = self.state.arm_mut() {
                let ok = arm.steer().is_some() && addr_res.is_ok();
                arm.set_addrs_ok(ok);
            }
            let addrs_ok = self.state.arm_ref().is_some_and(KernelArm::addrs_ok);

            let require_iftypes = self
                .state
                .desired_policy()
                .is_none_or(|policy| !policy.network.wifi || !policy.network.cellular);
            let net_res = match self.read_network(require_iftypes) {
                Ok(network) => {
                    self.network = network;
                    Ok(())
                }
                Err(error) => {
                    // Clear stale network classification before reconciling so
                    // `admission::plan()` cannot honor a stale `[network]`
                    // exclusion (e.g. `Wifi`) and drop C15 floors (fail-open)
                    // while `project()` reports `uplinks: []` / `Held`.
                    self.network = Network::default();
                    Err(error)
                }
            };
            if let PlaneState::Enforcing { network_ok, .. } = &mut self.state {
                *network_ok = net_res.is_ok();
            }
            if cold_start && net_res.is_err() {
                self.state = PlaneState::Disarmed;
                self.network = Network::default();
                self.project();
                return (net_res, false);
            }

            // Never hang RTN_LOCAL capture routes when self4/self6 could not
            // be populated completely OR when `read_network()` failed (leaving
            // `self.network` stale). Withhold the anchor so the C15 floor holds
            // fail-closed instead.
            let anchor = if addrs_ok && net_res.is_ok() {
                self.state.arm_ref().and_then(KernelArm::anchor_ifindex)
            } else {
                None
            };
            let (written, mut rec_outcome) = match self.reconcile(anchor, drain_echoes) {
                Ok(outcome) => (Ok(()), Some(outcome)),
                Err(err) => (Err(err), None),
            };

            if cold_start && written.is_err() {
                let (retained_selection, retained_selected, arm) =
                    match std::mem::replace(&mut self.state, PlaneState::Disarmed) {
                        PlaneState::Enforcing { desired, arm, .. } => {
                            (desired.selection, desired.selection.uid_slots(), arm)
                        }
                        other => {
                            debug_assert!(matches!(other, PlaneState::Disarmed));
                            (AppSelectionSummary::default(), 0, KernelArm::Bare)
                        }
                    };
                self.state = PlaneState::Withdrawing {
                    retained_selection,
                    retained_selected,
                    arm,
                };
                let _ = self.finish_withdraw();
                self.project();
                return (written, false);
            }

            if let PlaneState::Enforcing {
                desired,
                committed,
                routes_ok,
                ..
            } = &mut self.state
            {
                if written.is_ok() {
                    *committed = Some(desired.clone());
                    *routes_ok = true;
                } else {
                    *routes_ok = false;
                }
            }

            let mut prune_res: Result<(), DataplaneError> = Ok(());
            if written.is_ok() && addrs_ok && net_res.is_ok() {
                if let Some(addresses) = observed_addresses.as_deref() {
                    let live_sources = self.network_sources();
                    let vanished_sources = self
                        .state
                        .steer()
                        .map(|steer| steer.stale_addresses(addresses, &live_sources))
                        .unwrap_or_default();
                    let mut skip_prune = false;
                    if !vanished_sources.is_empty() {
                        // Reset ONLY selected apps' connected UDP sockets still
                        // stamped with a vanished source about to be pruned
                        // from `self4`/`self6`, preventing post-handover
                        // `SK_PASS` without disturbing unselected apps.
                        let selected_ranges = self
                            .state
                            .desired_policy()
                            .map(Policy::effective_uid_ranges)
                            .unwrap_or_default();
                        if !selected_ranges.is_empty() {
                            let udp_res =
                                sock_diag::destroy_connected_udp_from(&vanished_sources, |uid| {
                                    let idx = selected_ranges.partition_point(|r| r.last < uid);
                                    selected_ranges
                                        .get(idx)
                                        .is_some_and(|r| r.first <= uid && uid <= r.last)
                                });
                            if let Some(outcome) = rec_outcome.as_mut() {
                                match udp_res {
                                    Ok(udp_outcome) => {
                                        outcome.reset_report.merge(udp_outcome.report);
                                        if let Some(err) = udp_outcome.dump_error {
                                            if sock_diag::dump_retryable(&err) {
                                                skip_prune = true;
                                            }
                                            if outcome.reset_error.is_none() {
                                                outcome.reset_error = Some(err);
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        skip_prune = true;
                                        if outcome.reset_error.is_none() {
                                            outcome.reset_error = Some(err);
                                        }
                                    }
                                }
                                self.reset_note = format_reset_note(
                                    outcome.reset_report,
                                    outcome.reset_error.as_ref(),
                                );
                            }
                        }
                        if let Some(steer) = self.state.steer_mut() {
                            if !skip_prune || steer.is_family_at_capacity() {
                                prune_res = steer
                                    .prune_known(&vanished_sources)
                                    .map_err(|error| DataplaneError::io("self_addresses", error));
                            }
                        }
                    }
                }
            }

            let saw_foreign = rec_outcome
                .as_ref()
                .is_some_and(|outcome| outcome.saw_foreign);
            self.project();
            (
                armed.and(addr_res).and(net_res).and(written).and(prune_res),
                saw_foreign,
            )
        }

        fn network_sources(&self) -> Vec<IpAddr> {
            let mut sources = Vec::with_capacity(2);
            if let Some(v4) = &self.network.v4 {
                sources.push(IpAddr::V4(v4.source));
            }
            if let Some(v6) = &self.network.v6 {
                sources.push(IpAddr::V6(v6.source));
            }
            sources
        }

        /// What must exist before a capture route may: the steering program,
        /// attached, and then the anchor (checked both for existence and
        /// `IFF_UP`).
        fn arm(&mut self) -> Result<(), DataplaneError> {
            let Some(arm_slot) = self.state.arm_mut() else {
                return Err(steer_missing());
            };
            let current = std::mem::replace(arm_slot, KernelArm::Bare);
            let (steer, existing_anchor, addrs_ok) = match current {
                KernelArm::Bare => (Steer::start()?, None, false),
                KernelArm::SteerOnly { steer, addrs_ok } => (steer, None, addrs_ok),
                KernelArm::Attached {
                    anchor,
                    steer,
                    addrs_ok,
                } => (steer, Some(anchor), addrs_ok),
            };
            let mut anchor_upped: Option<u32> = None;
            let existing_anchor = match existing_anchor {
                Some(anchor) => match anchor.ensure_alive_and_up() {
                    AnchorHealth::Up => Some(anchor),
                    AnchorHealth::ReUpped => {
                        anchor_upped = Some(anchor.ifindex);
                        Some(anchor)
                    }
                    AnchorHealth::Gone => None,
                },
                None => None,
            };
            let anchor = match existing_anchor {
                Some(anchor) => anchor,
                None => match Anchor::open() {
                    Ok(anchor) => {
                        anchor_upped = Some(anchor.ifindex);
                        anchor
                    }
                    Err(error) => {
                        *arm_slot = KernelArm::SteerOnly { steer, addrs_ok };
                        return Err(DataplaneError::io("anchor_unavailable", error));
                    }
                },
            };
            *arm_slot = KernelArm::Attached {
                anchor,
                steer,
                addrs_ok,
            };
            if let Some(ifindex) = anchor_upped {
                // Creating or re-upping `flux0` synchronously emits kernel
                // (`pid == 0`) `RTM_NEWLINK` and IPv6 `addrconf_add_mroute`
                // (`ff00::/8 table local proto kernel`) notifications for
                // `ifindex`. Drain those now so cold-start bursts do not
                // falsely trigger a redundant 2nd full reconciliation pass,
                // while preserving any real foreign RTNL event in
                // `pending_foreign_event`.
                match self
                    .events
                    .drain_ignoring_anchor(Some(self.rtnl.port_id()), ifindex)
                {
                    Ok(DrainResult::Quiet) => {}
                    Ok(DrainResult::Changed | DrainResult::Resync) | Err(_) => {
                        self.pending_foreign_event = true;
                    }
                }
            }
            Ok(())
        }

        /// One reconciliation: dump what carries Flux's tag, plan what should
        /// exist, and apply the difference in homogeneous pipelined batches.
        ///
        /// When `drain_echoes` is true, self-echoes are drained every
        /// `ECHO_DRAIN_STRIDE` ops until a foreign RTNL notification (or drain
        /// error) is observed; once observed, draining stops immediately so any
        /// subsequent foreign events remain unread in `EventSocket` and
        /// `pending_foreign_event` records the change.
        fn reconcile(
            &mut self,
            anchor: Option<u32>,
            drain_echoes: bool,
        ) -> Result<ReconcileOutcome, DataplaneError> {
            let desired = match &self.state {
                PlaneState::Enforcing { desired, .. } => {
                    admission::plan(desired, &self.network, anchor)
                }
                PlaneState::Disarmed | PlaneState::Withdrawing { .. } => Plan::default(),
            };
            let dump = self
                .rtnl
                .observed_with_foreign()
                .map_err(|error| DataplaneError::io("admission_dump", error))?;
            let observed = dump.observed;
            let ops = admission::transition(&observed, &desired);
            let known_withdrawal = admission::has_possible_withdrawal(&observed, &desired, &ops);
            let had_foreign = !dump.foreign_rules.is_empty();
            let had_withdrawal = known_withdrawal || had_foreign;
            let mut reset_report = sock_diag::DestroyReport::default();
            let mut reset_error: Option<io::Error> = None;

            let indices = if had_withdrawal {
                let before_idx = observed.index();
                let after_idx = desired.index();
                if known_withdrawal {
                    match reset_leaving_flows(&before_idx, &after_idx, false, false) {
                        Ok(outcome) => {
                            reset_report.merge(outcome.report);
                            if outcome.dump_error.is_some() {
                                reset_error = outcome.dump_error;
                            }
                        }
                        Err(error) => reset_error = Some(error),
                    }
                }
                Some((before_idx, after_idx))
            } else {
                self.reset_note = None;
                None
            };

            let mut refused = None;
            let mut apply_err = None;
            let mut saw_foreign = false;
            let mut ops_since_drain = 0usize;

            for batch in homogeneous_batches(&ops, RTNL_BATCH_SIZE) {
                match apply_homogeneous_batch(&mut self.rtnl, batch) {
                    BatchOutcome::Ok => {}
                    BatchOutcome::Refused(err) => {
                        refused.get_or_insert(err);
                    }
                    BatchOutcome::Fatal(err) => {
                        apply_err = Some(err);
                        break;
                    }
                }
                if drain_echoes && !saw_foreign {
                    ops_since_drain += batch.len();
                    if ops_since_drain >= ECHO_DRAIN_STRIDE {
                        ops_since_drain = 0;
                        match self.events.drain_ignoring(Some(self.rtnl.port_id())) {
                            Ok(DrainResult::Quiet) => {}
                            Ok(DrainResult::Changed | DrainResult::Resync) | Err(_) => {
                                saw_foreign = true;
                            }
                        }
                    }
                }
            }
            if apply_err.is_none() {
                for raw in &dump.foreign_rules {
                    if let Err(error) = self.rtnl.delete_raw_rule(raw) {
                        apply_err.get_or_insert_with(|| DataplaneError::io("rule_del", error));
                    }
                }
            }
            if saw_foreign {
                self.pending_foreign_event = true;
            }

            if had_withdrawal {
                if apply_err.is_none() {
                    if let Some((before_idx, after_idx)) = indices.as_ref() {
                        // Post-apply sweep closes the pre-DelRule race window;
                        // TCP targets require a live UID-0 accepted mirror so
                        // brand-new Direct TCP reconnects are never killed.
                        // When foreign `proto 202` rules were deleted, also
                        // include mirror-verified TCP flows outside `after`
                        // without touching unrelated direct UDP sockets.
                        match reset_leaving_flows(before_idx, after_idx, true, had_foreign) {
                            Ok(outcome) => {
                                reset_report.merge(outcome.report);
                                if reset_error.is_none() && outcome.dump_error.is_some() {
                                    reset_error = outcome.dump_error;
                                }
                            }
                            Err(error) => {
                                if reset_error.is_none() {
                                    reset_error = Some(error);
                                }
                            }
                        }
                    }
                }
                self.reset_note = format_reset_note(reset_report, reset_error.as_ref());
            }
            if let Some(error) = apply_err {
                return Err(error);
            }
            if let Some(error) = refused {
                return Err(error);
            }
            Ok(ReconcileOutcome {
                saw_foreign,
                reset_report,
                reset_error,
            })
        }

        /// Asks the kernel how uid 0 — the engine — would reach a public
        /// address in each family.
        fn read_network(&mut self, require_iftypes: bool) -> Result<Network, DataplaneError> {
            #[cfg(test)]
            if let Some(error) = self.fail_next_read_network.take() {
                return Err(error);
            }
            let mut query = |destination| {
                self.rtnl
                    .egress(destination, 0)
                    .map_err(|error| DataplaneError::io("route_query", error))
            };
            let v4 = query(IpAddr::V4(PUBLIC_V4))?;
            let v6 = query(IpAddr::V6(PUBLIC_V6))?;
            if v4.is_none() && v6.is_none() {
                return Ok(Network::default());
            }
            let links = self
                .rtnl
                .links()
                .map_err(|error| DataplaneError::io("link_dump", error))?;
            // When `[network]` excludes Wi-Fi or cellular, propagate real
            // nl80211 errors (ENOENT = no cfg80211 returns empty) so a
            // transient dump error never misclassifies Wi-Fi as Other under
            // `[network] wifi = false`. When both are enabled, classification
            // is diagnostic only.
            let iftypes = if require_iftypes {
                wireless_iftypes().map_err(|error| DataplaneError::io("wireless_iftypes", error))?
            } else {
                wireless_iftypes().unwrap_or_default()
            };
            let mut network = Network::default();
            if let Some(netlink::Egress {
                ifindex,
                source: IpAddr::V4(source),
            }) = v4
            {
                let (ifname, class) = classify_uplink(ifindex, &links, &iftypes);
                network.v4 = Some(Uplink {
                    source,
                    ifindex,
                    ifname,
                    class,
                });
            }
            if let Some(netlink::Egress {
                ifindex,
                source: IpAddr::V6(source),
            }) = v6
            {
                let (ifname, class) = classify_uplink(ifindex, &links, &iftypes);
                network.v6 = Some(Uplink {
                    source,
                    ifindex,
                    ifname,
                    class,
                });
            }
            Ok(network)
        }

        /// Rebuilds `status` from the state it describes.
        fn project(&mut self) {
            let proj = match &self.state {
                PlaneState::Disarmed => StatusProjection {
                    in_force: false,
                    armed: false,
                    selection: AppSelectionSummary::default(),
                    selected: 0,
                    uid_ranges: 0,
                    cidr_mode: ListMode::Blacklist,
                    cidrs_v4: 0,
                    cidrs_v6: 0,
                    network: NetworkPolicy::default(),
                    has_committed: false,
                    show_uplinks: false,
                    withdraw_pending: false,
                    self_addresses: 0,
                },
                PlaneState::Enforcing {
                    committed,
                    network_ok,
                    routes_ok,
                    arm,
                    ..
                } => {
                    let armed = if self.test_bypass {
                        committed.is_some()
                    } else {
                        matches!(arm, KernelArm::Attached { addrs_ok: true, .. })
                            && *network_ok
                            && *routes_ok
                    };
                    let (selection, selected, uid_ranges, cidr_mode, cidrs_v4, cidrs_v6, network) =
                        match committed.as_ref() {
                            Some(policy) => {
                                let ranges = policy.effective_uid_ranges();
                                let selection = policy.selection;
                                (
                                    selection,
                                    selection.uid_slots(),
                                    ranges.len() as u32,
                                    policy.cidr_mode,
                                    policy.cidrs_v4.len() as u32,
                                    policy.cidrs_v6.len() as u32,
                                    policy.network,
                                )
                            }
                            None => (
                                AppSelectionSummary::default(),
                                0,
                                0,
                                ListMode::Blacklist,
                                0,
                                0,
                                NetworkPolicy::default(),
                            ),
                        };
                    StatusProjection {
                        in_force: true,
                        armed,
                        selection,
                        selected,
                        uid_ranges,
                        cidr_mode,
                        cidrs_v4,
                        cidrs_v6,
                        network,
                        has_committed: committed.is_some(),
                        show_uplinks: *network_ok,
                        withdraw_pending: false,
                        self_addresses: arm.steer().map_or(0, |steer| steer.known_len() as u32),
                    }
                }
                PlaneState::Withdrawing {
                    retained_selection,
                    retained_selected,
                    arm,
                } => StatusProjection {
                    in_force: true,
                    armed: false,
                    selection: *retained_selection,
                    selected: *retained_selected,
                    uid_ranges: 0,
                    cidr_mode: ListMode::Blacklist,
                    cidrs_v4: 0,
                    cidrs_v6: 0,
                    network: NetworkPolicy::default(),
                    has_committed: false,
                    show_uplinks: false,
                    withdraw_pending: true,
                    self_addresses: arm.steer().map_or(0, |steer| steer.known_len() as u32),
                },
            };

            let uplinks: Vec<UplinkStatus> =
                if proj.show_uplinks {
                    let row =
                        |family: &str, ifindex: u32, name: &str, class: EgressClass| UplinkStatus {
                            family: family.to_string(),
                            ifindex,
                            name: name.to_string(),
                            class: class.as_str().to_string(),
                            admitted: admits(proj.network, class),
                        };
                    self.network
                        .v4
                        .iter()
                        .map(|uplink| row("ipv4", uplink.ifindex, &uplink.ifname, uplink.class))
                        .chain(self.network.v6.iter().map(|uplink| {
                            row("ipv6", uplink.ifindex, &uplink.ifname, uplink.class)
                        }))
                        .collect()
                } else {
                    Vec::new()
                };

            let mut warnings = Vec::new();
            if self.test_bypass {
                warnings
                    .push("no data plane: debug-only daemon integration-test bypass".to_string());
            }
            if proj.has_committed {
                for uplink in uplinks.iter().filter(|uplink| !uplink.admitted) {
                    warnings.push(format!(
                        "network_off: the {} default network is {} and [network] {} is false; selected apps are not proxied there",
                        uplink.family, uplink.class, uplink.class
                    ));
                }
                if proj.cidr_mode == ListMode::Whitelist && proj.cidrs_v4 == 0 && proj.cidrs_v6 == 0
                {
                    warnings.push(
                        "cidr_whitelist_empty: [cidr] mode is whitelist with no entries; traffic is direct while port 53 DNS is still routed to the engine"
                            .to_string(),
                    );
                }
            }
            if proj.withdraw_pending {
                warnings.push(
                    "withdraw_pending: kernel rules or floor routes could not be cleared yet; retrying"
                        .to_string(),
                );
            }
            warnings.extend(self.reset_note.clone());

            self.status = DataplaneStatus {
                in_force: proj.in_force,
                armed: proj.armed,
                selection: proj.selection,
                selected: proj.selected,
                uid_ranges: proj.uid_ranges,
                cidr_mode: proj.cidr_mode,
                cidrs_v4: proj.cidrs_v4,
                cidrs_v6: proj.cidrs_v6,
                self_addresses: proj.self_addresses,
                network: proj.network,
                uplinks,
                warnings,
            };
        }
    }

    /// Removes every rule and route carrying Flux's tag, whoever wrote them,
    /// and says how many writes that took.
    pub fn sweep() -> Result<usize, DataplaneError> {
        let mut rtnl = Rtnl::open().map_err(|error| DataplaneError::io("rtnetlink", error))?;
        let dump = rtnl
            .observed_with_foreign()
            .map_err(|error| DataplaneError::io("admission_dump", error))?;
        let ops = admission::transition(&dump.observed, &Plan::default());
        for batch in homogeneous_batches(&ops, RTNL_BATCH_SIZE) {
            match apply_homogeneous_batch(&mut rtnl, batch) {
                BatchOutcome::Ok => {}
                BatchOutcome::Refused(err) | BatchOutcome::Fatal(err) => return Err(err),
            }
        }
        let mut first_err = None;
        for raw in &dump.foreign_rules {
            if let Err(error) = rtnl.delete_raw_rule(raw) {
                first_err.get_or_insert_with(|| DataplaneError::io("rule_del", error));
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(ops.len() + dump.foreign_rules.len())
    }

    /// Seams for the device suites, which compile this module into their own
    /// binaries by path.
    #[cfg(test)]
    #[allow(dead_code)]
    impl Manager {
        pub fn observed_for_test(&mut self) -> io::Result<Observed> {
            self.rtnl.observed()
        }

        pub fn anchor_ifindex_for_test(&self) -> Option<u32> {
            self.state.arm_ref().and_then(KernelArm::anchor_ifindex)
        }

        pub fn network_for_test(&self) -> &Network {
            &self.network
        }

        pub fn self_addresses_for_test(&self) -> BTreeSet<IpAddr> {
            self.state
                .steer()
                .map(Steer::known_clone)
                .unwrap_or_default()
        }

        pub fn register_own_listeners_for_test(&mut self, sockets: [RawFd; 4]) -> io::Result<()> {
            let steer = self
                .state
                .steer()
                .ok_or_else(|| io::Error::other("steer not loaded"))?;
            steer.register_raw_for_test(sockets)
        }

        pub fn inject_read_network_error(&mut self, error: DataplaneError) {
            self.fail_next_read_network = Some(error);
        }
    }

    fn steer_missing() -> DataplaneError {
        DataplaneError::new("steer_not_loaded", "the steering program is not attached")
    }

    fn compute_withdraw_pending_selected(
        observed: &Observed,
        has_foreign_rules: bool,
        fallback_selected: u32,
    ) -> u32 {
        if !observed.rules.is_empty() {
            let union = admission::union_uid_count(&observed.rules);
            if union > 0 {
                union
            } else {
                fallback_selected.max(1)
            }
        } else if has_foreign_rules || !observed.routes.is_empty() {
            // Foreign rules or orphan floor routes still remain in the kernel;
            // keep selected >= 1 so status projection reports `held` instead of
            // falsely `direct`.
            fallback_selected.max(1)
        } else {
            0
        }
    }

    /// Resets live TCP and connected UDP flows that `before` delivers to the
    /// engine and `after` would not, using pre-indexed `LookupIndex` (`O(log U)`
    /// fast reject for unselected UIDs, `O(R + W)` for selected UIDs).
    fn reset_leaving_flows(
        before: &LookupIndex,
        after: &LookupIndex,
        require_tcp_uid0_mirror: bool,
        include_foreign_tcp: bool,
    ) -> io::Result<sock_diag::DestroyOutcome> {
        let leaving = |uid: u32, protocol: u8, destination: IpAddr, port: u16| {
            if after.admits(uid, protocol, port, destination) {
                return false;
            }
            before.admits(uid, protocol, port, destination)
                || (include_foreign_tcp && uid != 0 && protocol == libc::IPPROTO_TCP as u8)
        };
        sock_diag::destroy_flows_where(leaving, require_tcp_uid0_mirror)
    }

    fn format_reset_note(
        report: sock_diag::DestroyReport,
        error: Option<&io::Error>,
    ) -> Option<String> {
        if let Some(error) = error {
            if sock_diag::dump_retryable(error) {
                return Some(
                    "sock_destroy_incomplete: live flows leaving the proxy were not all reset"
                        .to_string(),
                );
            }
            return Some(format!("sock_destroy_failed:{error}"));
        }
        if report.incomplete() {
            return Some(format!(
                "sock_destroy_incomplete: destroyed={} gone={} truncated={} failed={}",
                report.destroyed, report.already_gone, report.truncated, report.failed
            ));
        }
        if report.destroyed + report.already_gone > 0 {
            Some(format!(
                "sock_destroy: destroyed={} gone={}",
                report.destroyed, report.already_gone
            ))
        } else {
            None
        }
    }

    /// Name and class of the interface `ifindex`. A CLAT interface is
    /// classified as the interface it translates for.
    fn classify_uplink(
        ifindex: u32,
        links: &[Link],
        iftypes: &BTreeMap<u32, u32>,
    ) -> (String, EgressClass) {
        let Some(link) = links.iter().find(|link| link.ifindex == ifindex) else {
            return (format!("if{ifindex}"), EgressClass::Other);
        };
        let (subject, name, kind) = match egress::clat_base(&link.name) {
            Some(base) => match links.iter().find(|other| other.name == base) {
                Some(parent) => (parent.ifindex, parent.name.as_str(), parent.kind.as_deref()),
                None => (link.ifindex, base, link.kind.as_deref()),
            },
            None => (link.ifindex, link.name.as_str(), link.kind.as_deref()),
        };
        let iftype = iftypes.get(&subject).copied();
        (link.name.clone(), egress::classify(name, kind, iftype))
    }

    /// Whether a write hangs a capture route.
    fn captures(op: &Op) -> bool {
        matches!(
            op,
            Op::PutRoute(Route {
                verdict: Verdict::Local { .. },
                ..
            })
        )
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RuleStage {
        Nop,
        Skip,
        ToTable,
        UidGoto,
    }

    fn rule_stage(rule: &Rule) -> RuleStage {
        match rule.action {
            RuleAction::Nop => RuleStage::Nop,
            RuleAction::Goto(_) if rule.priority == SKIP_RULE_PRIORITY && rule.uids.is_none() => {
                RuleStage::Skip
            }
            RuleAction::ToTable(_) | RuleAction::Other(_) => RuleStage::ToTable,
            RuleAction::Goto(_) => RuleStage::UidGoto,
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BatchKind {
        AddRule(RuleStage),
        DelRule(RuleStage),
        PutThrow,
        PutLocal,
        PutFloor,
        DelFloor,
        DelLocal,
        DelThrow,
    }

    fn batch_kind(op: &Op) -> BatchKind {
        match op {
            Op::AddRule(rule) => BatchKind::AddRule(rule_stage(rule)),
            Op::DelRule(rule) => BatchKind::DelRule(rule_stage(rule)),
            Op::PutRoute(route) => match route.verdict {
                Verdict::Throw => BatchKind::PutThrow,
                Verdict::Local { .. } => BatchKind::PutLocal,
                Verdict::Unreachable | Verdict::Other(_) => BatchKind::PutFloor,
            },
            Op::DelRoute(route) => match route.verdict {
                Verdict::Throw => BatchKind::DelThrow,
                Verdict::Local { .. } => BatchKind::DelLocal,
                Verdict::Unreachable | Verdict::Other(_) => BatchKind::DelFloor,
            },
        }
    }

    /// Splits `ops` into consecutive homogeneous runs of at most `max_len` ops
    /// so pipelined batches never cross an admission transition rank boundary.
    fn homogeneous_batches(ops: &[Op], max_len: usize) -> Vec<&[Op]> {
        let mut out = Vec::new();
        let mut start = 0;
        while start < ops.len() {
            let kind = batch_kind(&ops[start]);
            let mut end = start + 1;
            while end < ops.len() && end - start < max_len && batch_kind(&ops[end]) == kind {
                end += 1;
            }
            out.push(&ops[start..end]);
            start = end;
        }
        out
    }

    enum BatchOutcome {
        Ok,
        Refused(DataplaneError),
        Fatal(DataplaneError),
    }

    fn apply_homogeneous_batch(rtnl: &mut Rtnl, batch: &[Op]) -> BatchOutcome {
        if batch.len() == 1 {
            let op = batch[0];
            return match rtnl.apply(op) {
                Ok(()) => BatchOutcome::Ok,
                Err(error) if captures(&op) => {
                    BatchOutcome::Refused(DataplaneError::io(op_name(&op), error))
                }
                Err(error) => BatchOutcome::Fatal(DataplaneError::io(op_name(&op), error)),
            };
        }
        let results = match rtnl.apply_batch(batch) {
            Ok(results) => results,
            Err(error) => {
                return BatchOutcome::Fatal(DataplaneError::io(op_name(&batch[0]), error));
            }
        };
        let mut refused = None;
        for (&op, result) in batch.iter().zip(results) {
            match result {
                Ok(()) => {}
                Err(error) if captures(&op) => {
                    refused.get_or_insert_with(|| DataplaneError::io(op_name(&op), error));
                }
                Err(error) => {
                    return BatchOutcome::Fatal(DataplaneError::io(op_name(&op), error));
                }
            }
        }
        refused.map_or(BatchOutcome::Ok, BatchOutcome::Refused)
    }

    pub(crate) fn op_name(op: &Op) -> &'static str {
        match op {
            Op::PutRoute(_) => "route_put",
            Op::DelRoute(_) => "route_del",
            Op::AddRule(_) => "rule_add",
            Op::DelRule(_) => "rule_del",
        }
    }

    /// nl80211's interface types by ifindex.
    ///
    /// Returns `Ok(empty)` ONLY when `nl80211` / `cfg80211` is absent on this
    /// kernel (`ENOENT`, `EAFNOSUPPORT`, `EPROTONOSUPPORT`). Real dump errors
    /// propagate so `read_network()` can fail closed instead of silently
    /// misclassifying Wi-Fi as `EgressClass::Other` under `[network] wifi = false`.
    fn wireless_iftypes() -> io::Result<BTreeMap<u32, u32>> {
        let mut socket = match GenlRequest::open() {
            Ok(socket) => socket,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENOENT)
                ) =>
            {
                return Ok(BTreeMap::new());
            }
            Err(error) => return Err(error),
        };
        let Some(family) = socket.resolve_nl80211()? else {
            return Ok(BTreeMap::new());
        };
        let interfaces = socket.dump_interfaces(family.id)?;
        Ok(interfaces
            .into_iter()
            .filter_map(|interface| interface.ifindex.map(|idx| (idx, interface.iftype)))
            .collect())
    }

    pub(crate) fn errno_name(errno: i32) -> String {
        match errno {
            libc::E2BIG => "E2BIG".to_string(),
            libc::EACCES => "EACCES".to_string(),
            libc::EBUSY => "EBUSY".to_string(),
            libc::EEXIST => "EEXIST".to_string(),
            libc::EINVAL => "EINVAL".to_string(),
            libc::ENETDOWN => "ENETDOWN".to_string(),
            libc::ENODEV => "ENODEV".to_string(),
            libc::ENOENT => "ENOENT".to_string(),
            libc::ENOSPC => "ENOSPC".to_string(),
            libc::EOPNOTSUPP => "EOPNOTSUPP".to_string(),
            libc::EPERM => "EPERM".to_string(),
            other => other.to_string(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use flux_core::admission::{
            Family, Prefix, Rule, RuleAction, UidRange, ANSWER_METRIC, END_RULE_PRIORITY,
            FLOOR_METRIC, LOOKUP_TCP_PRIORITY, TABLE, TCP, TRAFFIC_TCP_PRIORITY, UID_RULE_PRIORITY,
        };

        #[test]
        fn only_writes_that_can_strand_a_flow_ask_for_a_reset() {
            let rule = Rule {
                family: Family::V4,
                priority: TRAFFIC_TCP_PRIORITY,
                action: RuleAction::ToTable(TABLE),
                uids: Some(UidRange {
                    first: 10_100,
                    last: 10_100,
                }),
                transport: Some(TCP),
                dport: None,
            };
            let local = Route {
                table: TABLE,
                dst: Prefix::default_of(Family::V4),
                metric: ANSWER_METRIC,
                verdict: Verdict::Local {
                    dev: 7,
                    source: None,
                },
            };
            let throw = Route {
                verdict: Verdict::Throw,
                ..local
            };
            let floor = Route {
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
                ..local
            };
            let observed = Observed {
                rules: vec![rule],
                routes: vec![local],
            };
            let empty_plan = Plan::default();
            assert!(admission::has_possible_withdrawal(
                &observed,
                &empty_plan,
                &[Op::DelRule(rule)]
            ));
            assert!(admission::has_possible_withdrawal(
                &observed,
                &empty_plan,
                &[Op::DelRoute(local)]
            ));
            assert!(admission::has_possible_withdrawal(
                &observed,
                &empty_plan,
                &[Op::PutRoute(throw)]
            ));
            assert!(!admission::has_possible_withdrawal(
                &observed,
                &empty_plan,
                &[Op::AddRule(rule)]
            ));
            assert!(!admission::has_possible_withdrawal(
                &observed,
                &empty_plan,
                &[Op::PutRoute(local)]
            ));
            assert!(!admission::has_possible_withdrawal(
                &observed,
                &empty_plan,
                &[Op::DelRoute(throw)]
            ));
            assert!(!admission::has_possible_withdrawal(
                &observed,
                &empty_plan,
                &[Op::PutRoute(floor)]
            ));
            assert!(!admission::has_possible_withdrawal(
                &observed,
                &empty_plan,
                &[Op::DelRoute(floor)]
            ));
        }

        #[test]
        fn only_a_capture_route_may_be_refused_without_ending_the_transition() {
            let local = Route {
                table: TABLE,
                dst: Prefix::default_of(Family::V4),
                metric: ANSWER_METRIC,
                verdict: Verdict::Local {
                    dev: 7,
                    source: None,
                },
            };
            let throw = Route {
                verdict: Verdict::Throw,
                ..local
            };
            let floor = Route {
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
                ..local
            };
            assert!(captures(&Op::PutRoute(local)));
            for op in [
                Op::DelRoute(local),
                Op::PutRoute(throw),
                Op::PutRoute(floor),
                Op::DelRoute(floor),
            ] {
                assert!(!captures(&op), "{op:?}");
            }
        }

        #[test]
        fn withdraw_pending_selected_uses_uid_union_and_never_zero_with_orphan_routes() {
            let r1 = Rule {
                family: Family::V4,
                priority: TRAFFIC_TCP_PRIORITY,
                action: RuleAction::ToTable(TABLE),
                uids: Some(UidRange {
                    first: 10_000,
                    last: 10_009,
                }),
                transport: Some(TCP),
                dport: None,
            };
            let r2 = Rule {
                uids: Some(UidRange {
                    first: 10_100,
                    last: 10_119,
                }),
                ..r1
            };
            let multi = Observed {
                rules: vec![r1, r2],
                routes: Vec::new(),
            };
            // Union = 10 + 20 = 30 (previously `.max()` under-counted as 20).
            assert_eq!(compute_withdraw_pending_selected(&multi, false, 5), 30);

            // Rules empty, orphan floor route still present -> must stay >= 1.
            let orphan_floor = Observed {
                rules: Vec::new(),
                routes: vec![Route {
                    table: TABLE,
                    dst: Prefix::default_of(Family::V4),
                    metric: FLOOR_METRIC,
                    verdict: Verdict::Unreachable,
                }],
            };
            assert_eq!(
                compute_withdraw_pending_selected(&orphan_floor, false, 0),
                1
            );
            assert_eq!(
                compute_withdraw_pending_selected(&orphan_floor, false, 42),
                42
            );
            // Foreign `proto 202` rule still present -> must stay >= 1.
            assert_eq!(
                compute_withdraw_pending_selected(&Observed::default(), true, 0),
                1
            );
            assert_eq!(
                compute_withdraw_pending_selected(&Observed::default(), false, 42),
                0
            );
        }

        #[test]
        fn format_reset_note_surfaces_truncation_and_per_socket_failures() {
            let trunc = format_reset_note(
                sock_diag::DestroyReport {
                    destroyed: 32_768,
                    already_gone: 0,
                    truncated: 12,
                    failed: 0,
                },
                None,
            )
            .expect("must warn on truncation");
            assert!(trunc.starts_with("sock_destroy_incomplete:"), "{trunc}");
            assert!(trunc.contains("truncated=12"), "{trunc}");

            let failed = format_reset_note(
                sock_diag::DestroyReport {
                    destroyed: 4,
                    already_gone: 1,
                    truncated: 0,
                    failed: 2,
                },
                None,
            )
            .expect("must warn on per-socket failure");
            assert!(failed.starts_with("sock_destroy_incomplete:"), "{failed}");
            assert!(failed.contains("failed=2"), "{failed}");
        }

        #[test]
        fn homogeneous_batches_never_cross_rank_boundaries() {
            let local = Route {
                table: TABLE,
                dst: Prefix::default_of(Family::V4),
                metric: ANSWER_METRIC,
                verdict: Verdict::Local {
                    dev: 7,
                    source: None,
                },
            };
            let throw = Route {
                verdict: Verdict::Throw,
                ..local
            };
            let floor = Route {
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
                ..local
            };
            let ops = vec![
                Op::PutRoute(throw),
                Op::PutRoute(throw),
                Op::PutRoute(throw),
                Op::PutRoute(local),
                Op::PutRoute(floor),
                Op::DelRoute(floor),
            ];
            let batches = homogeneous_batches(&ops, 2);
            let lens: Vec<usize> = batches.iter().map(|b| b.len()).collect();
            assert_eq!(lens, vec![2, 1, 1, 1, 1]);
        }

        #[test]
        fn homogeneous_batches_split_goto_rule_stages() {
            let nop = Rule {
                family: Family::V4,
                priority: END_RULE_PRIORITY,
                action: RuleAction::Nop,
                uids: None,
                transport: None,
                dport: None,
            };
            let skip = Rule {
                priority: SKIP_RULE_PRIORITY,
                action: RuleAction::Goto(END_RULE_PRIORITY),
                ..nop
            };
            let to_table = Rule {
                priority: TRAFFIC_TCP_PRIORITY,
                action: RuleAction::ToTable(TABLE),
                transport: Some(TCP),
                ..nop
            };
            let uid_goto = Rule {
                priority: UID_RULE_PRIORITY,
                action: RuleAction::Goto(LOOKUP_TCP_PRIORITY),
                uids: Some(UidRange {
                    first: 10_100,
                    last: 10_100,
                }),
                ..nop
            };
            let uid_goto_2 = Rule {
                uids: Some(UidRange {
                    first: 10_200,
                    last: 10_200,
                }),
                ..uid_goto
            };
            let ops = vec![
                Op::AddRule(nop),
                Op::AddRule(skip),
                Op::AddRule(to_table),
                Op::AddRule(uid_goto),
                Op::AddRule(uid_goto_2),
                Op::DelRule(uid_goto),
                Op::DelRule(uid_goto_2),
                Op::DelRule(to_table),
                Op::DelRule(skip),
                Op::DelRule(nop),
            ];
            let lens: Vec<usize> = homogeneous_batches(&ops, 16)
                .iter()
                .map(|b| b.len())
                .collect();
            assert_eq!(lens, vec![1, 1, 1, 2, 2, 1, 1, 1]);
        }
    }
}
