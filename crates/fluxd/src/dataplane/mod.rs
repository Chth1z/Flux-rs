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
    use std::net::IpAddr;
    #[cfg(debug_assertions)]
    use std::net::Ipv4Addr;
    use std::os::fd::{OwnedFd, RawFd};

    use flux_core::admission::{
        self, admits, LookupIndex, Network, Observed, Op, Plan, Policy, Route, Rule, RuleAction,
        UidRange, Uplink, Verdict, PUBLIC_V4, PUBLIC_V6, SKIP_RULE_PRIORITY,
    };
    use flux_core::config::{ListMode, NetworkPolicy};
    use flux_core::control_wire::{Counters, UplinkStatus};
    use flux_core::egress::{self, EgressClass};
    use flux_core::selector::AppSelectionSummary;

    use crate::netlink::{self, sock_diag, DrainResult, EventSocket, GenlRequest, Link, Rtnl};

    use super::anchor::{Anchor, AnchorHealth};
    use super::probe::{probe_in_isolated_netns, probe_pidfd_getfd_cross_process, ProbeReport};
    use super::steer::Steer;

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

    /// Result of a data-plane reconciliation or network sync.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct SyncOutcome {
        /// Whether a mid-burst or anchor-up self-echo drain observed a foreign
        /// RTNL notification (or drain error), signaling higher layers such as
        /// `[ssid]` tracking to re-evaluate network state.
        pub saw_foreign: bool,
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
        /// Whether [`Self::selection`] reflects verified kernel coverage.
        /// `false` when rules/routes are orphaned, partially withdrawn, or
        /// unverified after a read/reconcile error.
        pub coverage_known: bool,
        /// Human-facing app selection summary in force.
        pub selection: AppSelectionSummary,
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

    impl DataplaneStatus {
        /// Known selected UID count in force, or `None` when kernel coverage
        /// is orphaned or unverified (`Traffic::of` treats `None` as `Held`).
        pub fn selected_coverage(&self) -> Option<u32> {
            self.coverage_known.then_some(self.selection.uid_slots())
        }
    }

    impl Default for DataplaneStatus {
        fn default() -> Self {
            Self {
                in_force: false,
                armed: false,
                coverage_known: true,
                selection: AppSelectionSummary::default(),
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
        /// Flux-tagged rules or floor routes exist in the kernel (e.g. adopted
        /// after `SIGKILL` or remaining after an incomplete `withdraw()`), with
        /// no actively committed policy. Kept fail-closed (`in_force = true`,
        /// `coverage_known = false`) until `enforce()` commits or `withdraw()`
        /// verifies the kernel clean.
        Orphaned {
            retained_selection: AppSelectionSummary,
            arm: KernelArm,
        },
        /// A committed policy is in force and tracked across network changes.
        Enforcing {
            policy: Policy,
            network_ok: bool,
            routes_ok: bool,
            arm: KernelArm,
        },
    }

    enum PriorState {
        Orphaned(AppSelectionSummary),
        Enforcing(Policy),
    }

    impl PlaneState {
        fn in_force(&self) -> bool {
            !matches!(self, Self::Disarmed)
        }

        fn arm_ref(&self) -> Option<&KernelArm> {
            match self {
                Self::Disarmed => None,
                Self::Orphaned { arm, .. } | Self::Enforcing { arm, .. } => Some(arm),
            }
        }

        fn steer(&self) -> Option<&Steer> {
            self.arm_ref().and_then(KernelArm::steer)
        }
    }

    struct LinkCache {
        links: Vec<Link>,
        /// Populated once `nl80211` succeeds (including empty when `cfg80211`
        /// is absent). Left `None` if an optional (`!require_iftypes`) dump
        /// failed so enabling strict `[network]` filtering retries cleanly.
        iftypes: Option<BTreeMap<u32, u32>>,
    }

    struct ReconcileOutcome {
        saw_foreign: bool,
        reset_report: sock_diag::DestroyReport,
        reset_error: Option<io::Error>,
    }

    struct SyncStep {
        saw_foreign: bool,
        rec_saw_foreign: bool,
        net_ok: bool,
        written_ok: bool,
        wrote_to_fib: bool,
        result: Result<(), DataplaneError>,
    }

    struct StatusProjection {
        in_force: bool,
        armed: bool,
        coverage_known: bool,
        selection: AppSelectionSummary,
        uid_ranges: u32,
        cidr_mode: ListMode,
        cidrs_v4: u32,
        cidrs_v6: u32,
        network: NetworkPolicy,
        has_committed: bool,
        show_uplinks: bool,
        self_addresses: u32,
    }

    impl Default for StatusProjection {
        fn default() -> Self {
            Self {
                in_force: false,
                armed: false,
                coverage_known: true,
                selection: AppSelectionSummary::default(),
                uid_ranges: 0,
                cidr_mode: ListMode::Blacklist,
                cidrs_v4: 0,
                cidrs_v6: 0,
                network: NetworkPolicy::default(),
                has_committed: false,
                show_uplinks: false,
                self_addresses: 0,
            }
        }
    }

    #[cfg(debug_assertions)]
    fn test_bypass_enabled() -> bool {
        std::env::var_os("FLUX_TEST_SKIP_DATAPLANE").as_deref() == Some(std::ffi::OsStr::new("1"))
    }

    enum ManagerInner {
        Real(Box<RealManager>),
        #[cfg(debug_assertions)]
        Bypass(BypassManager),
    }

    /// Physical kernel data-plane controller.
    ///
    /// In debug builds only, `FLUX_TEST_SKIP_DATAPLANE=1` selects an isolated
    /// [`BypassManager`] for unprivileged daemon E2E tests; [`RealManager`]
    /// carries zero test-bypass branches.
    pub struct Manager {
        inner: ManagerInner,
    }

    #[cfg(debug_assertions)]
    struct BypassManager {
        events: EventSocket,
        status: DataplaneStatus,
    }

    #[cfg(debug_assertions)]
    impl BypassManager {
        const BYPASS_WARNING: &'static str =
            "no data plane: debug-only daemon integration-test bypass";

        fn open() -> io::Result<Self> {
            let events = EventSocket::open()?;
            let mut manager = Self {
                events,
                status: DataplaneStatus::default(),
            };
            manager.project(None, &Network::default());
            Ok(manager)
        }

        fn event_fd(&self) -> RawFd {
            self.events.as_raw_fd()
        }

        fn status(&self) -> &DataplaneStatus {
            &self.status
        }

        fn in_force(&self) -> bool {
            self.status.in_force
        }

        fn enforce(&mut self, policy: &Policy) -> Result<SyncOutcome, DataplaneError> {
            let network = Network {
                v4: Some(Uplink {
                    source: Ipv4Addr::new(192, 0, 2, 2),
                    ifindex: 1,
                    ifname: "test0".to_string(),
                    class: EgressClass::Other,
                }),
                v6: None,
            };
            self.project(Some(policy), &network);
            Ok(SyncOutcome::default())
        }

        fn withdraw(&mut self) -> Result<(), DataplaneError> {
            self.project(None, &Network::default());
            Ok(())
        }

        fn drain_network_events(&mut self) -> Result<bool, DataplaneError> {
            match self.events.drain_ignoring(None) {
                Ok(DrainResult::Quiet) => Ok(false),
                Ok(DrainResult::Changed | DrainResult::Resync) => Ok(true),
                Err(error) => Err(DataplaneError::io("rtnetlink_events", error)),
            }
        }

        fn project(&mut self, policy: Option<&Policy>, network: &Network) {
            let mut warnings = vec![Self::BYPASS_WARNING.to_string()];
            self.status = match policy {
                Some(policy) => {
                    let ranges = policy.effective_uid_ranges();
                    let cidrs_v4 = policy.cidrs_v4.len() as u32;
                    let cidrs_v6 = policy.cidrs_v6.len() as u32;
                    let uplinks = build_uplink_statuses(network, policy.network);
                    push_policy_warnings(
                        &mut warnings,
                        &uplinks,
                        policy.cidr_mode,
                        cidrs_v4,
                        cidrs_v6,
                    );
                    DataplaneStatus {
                        in_force: true,
                        armed: true,
                        coverage_known: true,
                        selection: policy.selection,
                        uid_ranges: ranges.len() as u32,
                        cidr_mode: policy.cidr_mode,
                        cidrs_v4,
                        cidrs_v6,
                        self_addresses: 0,
                        network: policy.network,
                        uplinks,
                        warnings,
                    }
                }
                None => DataplaneStatus {
                    warnings,
                    ..DataplaneStatus::default()
                },
            };
        }
    }

    struct RealManager {
        rtnl: Rtnl,
        events: EventSocket,
        state: PlaneState,
        network: Network,
        /// What the last flow reset reported, if it reported anything.
        reset_note: Option<String>,
        status: DataplaneStatus,
        probe_warnings: Option<Vec<String>>,
        /// Positive cache only: `None` means unresolved or absent, so loading
        /// `wlan.ko`/`cfg80211` after boot resolves cleanly on the next link
        /// cache miss.
        nl80211_family: Option<u16>,
        link_cache: Option<LinkCache>,
        prune_pending: bool,
        #[cfg(test)]
        fail_next_read_network: Option<DataplaneError>,
        #[cfg(test)]
        fail_next_prune_diag: Option<io::Error>,
    }

    impl Manager {
        /// Opens the event socket before anything is read, so no change can
        /// fall between the first dump and the subscription (`docs/spec/control.md`).
        pub fn open() -> io::Result<Self> {
            #[cfg(debug_assertions)]
            if test_bypass_enabled() {
                return BypassManager::open().map(|bypass| Self {
                    inner: ManagerInner::Bypass(bypass),
                });
            }
            RealManager::open().map(|real| Self {
                inner: ManagerInner::Real(Box::new(real)),
            })
        }

        /// Proves this kernel accepts the full data plane without mutating the
        /// host network namespace (`docs/spec/dataplane.md`).
        pub fn probe() -> Result<ProbeReport, DataplaneError> {
            let mut report = probe_in_isolated_netns()?;
            probe_pidfd_getfd_cross_process()?;
            report.warnings.sort();
            report.warnings.dedup();
            Ok(report)
        }

        /// Runs [`Self::probe`] once per capability verification and caches
        /// its warnings. Returns immediately in debug E2E test-bypass mode.
        /// Failed probes are never cached so subsequent reloads retry.
        pub fn ensure_capable(&mut self) -> Result<Vec<String>, DataplaneError> {
            match &mut self.inner {
                ManagerInner::Real(real) => real.ensure_capable(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => Ok(Vec::new()),
            }
        }

        /// Returns cached warnings from the last successful
        /// [`Self::ensure_capable`], or `None` before capability is verified.
        pub fn cached_probe_warnings(&self) -> Option<&[String]> {
            match &self.inner {
                ManagerInner::Real(real) => real.cached_probe_warnings(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => Some(&[]),
            }
        }

        pub fn event_fd(&self) -> RawFd {
            match &self.inner {
                ManagerInner::Real(real) => real.event_fd(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(bypass) => bypass.event_fd(),
            }
        }

        pub fn status(&self) -> &DataplaneStatus {
            match &self.inner {
                ManagerInner::Real(real) => real.status(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(bypass) => bypass.status(),
            }
        }

        /// Whether any Flux policy or orphan floor is physically in force in
        /// the kernel.
        pub fn in_force(&self) -> bool {
            match &self.inner {
                ManagerInner::Real(real) => real.in_force(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(bypass) => bypass.in_force(),
            }
        }

        /// Whether the `sk_lookup` steering program is currently loaded/attached.
        pub fn is_steer_attached(&self) -> bool {
            match &self.inner {
                ManagerInner::Real(real) => real.is_steer_attached(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => false,
            }
        }

        /// Puts `policy` in force and holds the kernel to it.
        pub fn enforce(&mut self, policy: &Policy) -> Result<SyncOutcome, DataplaneError> {
            match &mut self.inner {
                ManagerInner::Real(real) => real.enforce(policy),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(bypass) => bypass.enforce(policy),
            }
        }

        /// Takes Flux out of the kernel: no rule, no route, no anchor and no
        /// program remain, and every flow is Android's again.
        pub fn withdraw(&mut self) -> Result<(), DataplaneError> {
            match &mut self.inner {
                ManagerInner::Real(real) => real.withdraw(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(bypass) => bypass.withdraw(),
            }
        }

        /// Drains pending RTNL notifications ignoring self-echoes, invalidating
        /// the link cache on any foreign change or socket error.
        pub fn drain_network_events(&mut self) -> Result<bool, DataplaneError> {
            match &mut self.inner {
                ManagerInner::Real(real) => real.drain_network_events(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(bypass) => bypass.drain_network_events(),
            }
        }

        /// Re-reads addresses and uplinks and reconciles the committed policy
        /// if one is actively enforced; keeps orphan floors untouched.
        pub fn sync_network(&mut self) -> Result<SyncOutcome, DataplaneError> {
            match &mut self.inner {
                ManagerInner::Real(real) => real.sync_network(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => Ok(SyncOutcome::default()),
            }
        }

        /// Whether deferred BPF self-address pruning is waiting on a retryable
        /// `sock_diag` UDP reset.
        pub fn needs_prune(&self) -> bool {
            match &self.inner {
                ManagerInner::Real(real) => real.needs_prune(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => false,
            }
        }

        /// Targeted retry of address dump + connected-UDP reset + BPF
        /// self-address pruning without re-running full FIB reconciliation.
        /// Returns `Ok(true)` once no prune remains pending.
        pub fn retry_prune_vanished(&mut self) -> Result<bool, DataplaneError> {
            match &mut self.inner {
                ManagerInner::Real(real) => real.retry_prune_vanished(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => Ok(true),
            }
        }

        /// Hands the engine's four pre-verified listener descriptors to the
        /// steering program's `SOCKMAP` in slot order (`tcp4, udp4, tcp6,
        /// udp6`). Partial failure deletes earlier slots so half-registered
        /// state is never exposed.
        pub fn register_listeners(
            &mut self,
            listeners: &[OwnedFd; 4],
        ) -> Result<(), DataplaneError> {
            match &mut self.inner {
                ManagerInner::Real(real) => real.register_listeners(listeners),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => Ok(()),
            }
        }

        /// Reads the steering program's per-CPU counters. Zero when not armed.
        pub fn counters(&self) -> Result<Counters, DataplaneError> {
            match &self.inner {
                ManagerInner::Real(real) => real.counters(),
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => Ok(Counters::default()),
            }
        }
    }

    impl RealManager {
        fn open() -> io::Result<Self> {
            let events = EventSocket::open()?;
            let mut rtnl = Rtnl::open()?;
            let state = match rtnl.observed_with_foreign() {
                Ok(dump) => {
                    if dump.observed.rules.is_empty()
                        && dump.observed.routes.is_empty()
                        && dump.foreign_rules.is_empty()
                    {
                        PlaneState::Disarmed
                    } else {
                        PlaneState::Orphaned {
                            retained_selection: AppSelectionSummary::default(),
                            arm: KernelArm::Bare,
                        }
                    }
                }
                Err(error) if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => {
                    PlaneState::Disarmed
                }
                Err(error) => return Err(error),
            };
            let mut manager = Self {
                rtnl,
                events,
                state,
                network: Network::default(),
                reset_note: None,
                status: DataplaneStatus::default(),
                probe_warnings: None,
                nl80211_family: None,
                link_cache: None,
                prune_pending: false,
                #[cfg(test)]
                fail_next_read_network: None,
                #[cfg(test)]
                fail_next_prune_diag: None,
            };
            manager.project();
            Ok(manager)
        }

        fn ensure_capable(&mut self) -> Result<Vec<String>, DataplaneError> {
            if let Some(warnings) = &self.probe_warnings {
                return Ok(warnings.clone());
            }
            let report = Manager::probe()?;
            self.probe_warnings = Some(report.warnings.clone());
            Ok(report.warnings)
        }

        fn cached_probe_warnings(&self) -> Option<&[String]> {
            self.probe_warnings.as_deref()
        }

        fn event_fd(&self) -> RawFd {
            self.events.as_raw_fd()
        }

        fn status(&self) -> &DataplaneStatus {
            &self.status
        }

        fn in_force(&self) -> bool {
            self.state.in_force()
        }

        fn is_steer_attached(&self) -> bool {
            self.state.steer().is_some()
        }

        fn needs_prune(&self) -> bool {
            self.prune_pending
        }

        fn enforce(&mut self, policy: &Policy) -> Result<SyncOutcome, DataplaneError> {
            let prev = std::mem::replace(&mut self.state, PlaneState::Disarmed);
            let (mut cold_start, had_arm, mut arm, mut prior) = match prev {
                PlaneState::Disarmed => (true, false, KernelArm::Bare, None),
                PlaneState::Orphaned {
                    retained_selection,
                    arm,
                } => (
                    false,
                    !matches!(arm, KernelArm::Bare),
                    arm,
                    Some(PriorState::Orphaned(retained_selection)),
                ),
                PlaneState::Enforcing {
                    policy: committed,
                    arm,
                    ..
                } => (false, true, arm, Some(PriorState::Enforcing(committed))),
            };

            let mut step = self.sync_once_with_arm(policy, &mut arm, cold_start, true);
            let mut saw_foreign = step.saw_foreign;
            if step.result.is_ok() && step.rec_saw_foreign {
                // Pass 0 already committed the policy in the kernel, so pass 1
                // runs as post-arm with `drain_echoes = false` (leaving any new
                // foreign RTNL events unread in `EventSocket`).
                cold_start = false;
                prior = Some(PriorState::Enforcing(policy.clone()));
                let follow = self.sync_once_with_arm(policy, &mut arm, false, false);
                saw_foreign |= follow.saw_foreign;
                step = follow;
            }

            if cold_start && step.result.is_err() {
                if step.wrote_to_fib {
                    let _ = self.finish_withdraw(policy.selection, arm);
                } else {
                    drop(arm);
                    self.network = Network::default();
                    self.state = PlaneState::Disarmed;
                }
                self.project();
                return step.result.map(|()| SyncOutcome { saw_foreign: false });
            }

            self.state = if step.written_ok {
                PlaneState::Enforcing {
                    policy: policy.clone(),
                    network_ok: step.net_ok,
                    routes_ok: true,
                    arm,
                }
            } else {
                match prior {
                    Some(PriorState::Enforcing(committed)) => PlaneState::Enforcing {
                        policy: committed,
                        network_ok: step.net_ok,
                        routes_ok: false,
                        arm,
                    },
                    Some(PriorState::Orphaned(retained_selection)) => {
                        let kept_arm = if had_arm {
                            arm
                        } else {
                            drop(arm);
                            KernelArm::Bare
                        };
                        PlaneState::Orphaned {
                            retained_selection,
                            arm: kept_arm,
                        }
                    }
                    None => PlaneState::Disarmed,
                }
            };
            self.project();
            step.result.map(|()| SyncOutcome { saw_foreign })
        }

        fn withdraw(&mut self) -> Result<(), DataplaneError> {
            let (retained_selection, arm) =
                match std::mem::replace(&mut self.state, PlaneState::Disarmed) {
                    PlaneState::Disarmed => (AppSelectionSummary::default(), KernelArm::Bare),
                    PlaneState::Orphaned {
                        retained_selection,
                        arm,
                    } => (retained_selection, arm),
                    PlaneState::Enforcing { policy, arm, .. } => (policy.selection, arm),
                };
            let result = self.finish_withdraw(retained_selection, arm);
            self.project();
            result
        }

        fn finish_withdraw(
            &mut self,
            retained_selection: AppSelectionSummary,
            arm: KernelArm,
        ) -> Result<(), DataplaneError> {
            let mut diag = None;
            let rec = self
                .reconcile_plan(&Plan::default(), false, &mut diag)
                .map(|_| ());
            match self.rtnl.observed_with_foreign() {
                Ok(dump)
                    if dump.observed.rules.is_empty()
                        && dump.observed.routes.is_empty()
                        && dump.foreign_rules.is_empty() =>
                {
                    drop(arm);
                    self.network = Network::default();
                    self.reset_note = None;
                    self.prune_pending = false;
                    self.state = PlaneState::Disarmed;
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
                    self.state = PlaneState::Orphaned {
                        retained_selection,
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
                    self.state = PlaneState::Orphaned {
                        retained_selection,
                        arm,
                    };
                    rec.and_then(|()| Err(DataplaneError::io("admission_dump", error)))
                }
            }
        }

        fn register_listeners(&mut self, listeners: &[OwnedFd; 4]) -> Result<(), DataplaneError> {
            let steer = self.state.steer().ok_or_else(steer_missing)?;
            steer.register_all(listeners).map_err(|err| {
                DataplaneError::io(
                    &format!("listener_register:{}", err.slot.as_str()),
                    err.error,
                )
            })
        }

        fn drain_network_events(&mut self) -> Result<bool, DataplaneError> {
            match self.events.drain_ignoring(Some(self.rtnl.port_id())) {
                Ok(DrainResult::Quiet) => Ok(false),
                Ok(DrainResult::Changed | DrainResult::Resync) => {
                    self.link_cache = None;
                    Ok(true)
                }
                Err(error) => {
                    self.link_cache = None;
                    Err(DataplaneError::io("rtnetlink_events", error))
                }
            }
        }

        fn sync_network(&mut self) -> Result<SyncOutcome, DataplaneError> {
            let policy = match &self.state {
                PlaneState::Enforcing { policy, .. } => policy.clone(),
                PlaneState::Disarmed | PlaneState::Orphaned { .. } => {
                    return Ok(SyncOutcome::default());
                }
            };
            self.enforce(&policy)
        }

        fn retry_prune_vanished(&mut self) -> Result<bool, DataplaneError> {
            if !self.prune_pending {
                return Ok(true);
            }
            let ready = match &self.state {
                PlaneState::Enforcing {
                    network_ok,
                    routes_ok,
                    arm,
                    ..
                } => *network_ok && *routes_ok && arm.addrs_ok() && arm.steer().is_some(),
                PlaneState::Disarmed | PlaneState::Orphaned { .. } => {
                    self.prune_pending = false;
                    return Ok(true);
                }
            };
            if !ready {
                return Ok(false);
            }
            let addresses = self
                .rtnl
                .addresses()
                .map_err(|error| DataplaneError::io("address_dump", error))?;
            let live_sources = self.network_sources();
            let mut diag = None;
            if let PlaneState::Enforcing { policy, arm, .. } = &mut self.state {
                if let Some(steer) = arm.steer_mut() {
                    let selected_ranges = policy.effective_uid_ranges();
                    prune_vanished_addresses(
                        &selected_ranges,
                        steer,
                        &mut self.prune_pending,
                        &mut self.reset_note,
                        &addresses,
                        &live_sources,
                        false,
                        &mut diag,
                        None,
                        #[cfg(test)]
                        &mut self.fail_next_prune_diag,
                    )?;
                }
            }
            self.project();
            Ok(!self.prune_pending)
        }

        fn counters(&self) -> Result<Counters, DataplaneError> {
            match self.state.steer() {
                Some(steer) => steer
                    .counters()
                    .map_err(|error| DataplaneError::io("counters", error)),
                None => Ok(Counters::default()),
            }
        }

        /// Re-reads addresses and uplinks, reconciles the tables for `target`,
        /// and performs the 3-step self-address update order:
        /// 1. `add_addresses` inserts newly arrived local IPs into `self4`/`self6`
        ///    *before* `reconcile_plan` writes routes naming them as `src`.
        /// 2. `reconcile_plan` writes FIB rules and routes (gating `anchor` on
        ///    BOTH `addrs_ok` AND `net_res.is_ok()` so stale `self.network`
        ///    sources are never paired with pruned `self4`/`self6`).
        /// 3. Once `reconcile_plan` succeeds cleanly, any connected UDP sockets
        ///    still bound to a vanished uplink IP are reset, and `prune_known`
        ///    removes vanished IPs (unless the UDP reset dump failed retryably
        ///    and the map is below `SELF_CAPACITY`) while preserving every
        ///    source still referenced in `self.network`.
        fn sync_once_with_arm(
            &mut self,
            target: &Policy,
            arm: &mut KernelArm,
            cold_start: bool,
            drain_echoes: bool,
        ) -> SyncStep {
            let (armed, arm_saw_foreign) = match self.ensure_arm(arm) {
                Ok(saw) => (Ok(()), saw),
                Err(err) => (Err(err), false),
            };
            if cold_start && armed.is_err() {
                return SyncStep {
                    saw_foreign: arm_saw_foreign,
                    rec_saw_foreign: false,
                    net_ok: false,
                    written_ok: false,
                    wrote_to_fib: false,
                    result: armed,
                };
            }

            let old_sources = self.network_sources();
            let prev_classes = (
                self.network.v4.as_ref().map(|u| u.class),
                self.network.v6.as_ref().map(|u| u.class),
            );
            let selected_ranges = target.effective_uid_ranges();
            let mut diag: Option<sock_diag::Session> = None;
            let mut withheld_outcome: Option<ReconcileOutcome> = None;
            let mut addr_res: Result<(), DataplaneError> = Ok(());
            let mut observed_addresses: Option<Vec<IpAddr>> = None;
            if arm.steer().is_some() {
                match self
                    .rtnl
                    .addresses()
                    .map_err(|error| DataplaneError::io("address_dump", error))
                {
                    Ok(addresses) => {
                        let initial = arm
                            .steer_mut()
                            .map_or(Ok(()), |steer| steer.add_addresses(&addresses));
                        addr_res = match initial {
                            Ok(()) => Ok(()),
                            Err(error)
                                if matches!(
                                    error.raw_os_error(),
                                    Some(libc::E2BIG | libc::ENOSPC)
                                ) =>
                            {
                                // First reset UDP and prune only addresses NOT
                                // referenced by live `self.network` routes.
                                let first_prune = match arm.steer_mut() {
                                    Some(steer) => prune_vanished_addresses(
                                        &selected_ranges,
                                        steer,
                                        &mut self.prune_pending,
                                        &mut self.reset_note,
                                        &addresses,
                                        &old_sources,
                                        true,
                                        &mut diag,
                                        None,
                                        #[cfg(test)]
                                        &mut self.fail_next_prune_diag,
                                    ),
                                    None => Ok(()),
                                };
                                match first_prune {
                                    Err(err) => Err(err),
                                    Ok(()) => {
                                        let retry = arm.steer_mut().map_or(Ok(()), |steer| {
                                            steer.add_addresses(&addresses)
                                        });
                                        match retry {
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
                                                let withheld_plan =
                                                    admission::plan(target, &self.network, None);
                                                match self.reconcile_plan(
                                                    &withheld_plan,
                                                    drain_echoes,
                                                    &mut diag,
                                                ) {
                                                    Ok(outcome) => {
                                                        withheld_outcome = Some(outcome);
                                                        match arm.steer_mut() {
                                                            Some(steer) => {
                                                                prune_vanished_addresses(
                                                                    &selected_ranges,
                                                                    steer,
                                                                    &mut self.prune_pending,
                                                                    &mut self.reset_note,
                                                                    &addresses,
                                                                    &[],
                                                                    true,
                                                                    &mut diag,
                                                                    withheld_outcome.as_mut(),
                                                                    #[cfg(test)]
                                                                    &mut self.fail_next_prune_diag,
                                                                )
                                                                .and_then(|()| {
                                                                    steer
                                                                        .add_addresses(&addresses)
                                                                        .map_err(|e| {
                                                                            DataplaneError::io(
                                                                                "self_addresses",
                                                                                e,
                                                                            )
                                                                        })
                                                                })
                                                            }
                                                            None => Ok(()),
                                                        }
                                                    }
                                                    Err(reconcile_err) => Err(reconcile_err),
                                                }
                                            }
                                            Err(err) => {
                                                Err(DataplaneError::io("self_addresses", err))
                                            }
                                        }
                                    }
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
                return SyncStep {
                    saw_foreign: arm_saw_foreign,
                    rec_saw_foreign: false,
                    net_ok: false,
                    written_ok: false,
                    wrote_to_fib: false,
                    result: addr_res,
                };
            }
            arm.set_addrs_ok(arm.steer().is_some() && addr_res.is_ok());
            let addrs_ok = arm.addrs_ok();

            let require_iftypes = !target.network.wifi || !target.network.cellular;
            let net_res = match self.read_network(require_iftypes) {
                Ok(network) => {
                    self.network = network;
                    Ok(())
                }
                Err(error) => {
                    // Clear stale network classification before reconciling so
                    // `admission::plan()` cannot honor a stale `[network]`
                    // exclusion (e.g. `Wifi`) and drop `RTN_UNREACHABLE` floors
                    // (fail-open) while `project()` reports `uplinks: []` / `Held`.
                    self.network = Network::default();
                    Err(error)
                }
            };
            if cold_start && net_res.is_err() {
                return SyncStep {
                    saw_foreign: arm_saw_foreign,
                    rec_saw_foreign: false,
                    net_ok: false,
                    written_ok: false,
                    wrote_to_fib: false,
                    result: net_res,
                };
            }

            // Never hang RTN_LOCAL capture routes when self4/self6 could not
            // be populated completely OR when `read_network()` failed (leaving
            // `self.network` stale). Withhold the anchor so the floor holds
            // fail-closed instead.
            let anchor = if addrs_ok && net_res.is_ok() {
                arm.anchor_ifindex()
            } else {
                None
            };
            let new_classes = (
                self.network.v4.as_ref().map(|u| u.class),
                self.network.v6.as_ref().map(|u| u.class),
            );
            let withheld_saw_foreign = withheld_outcome
                .as_ref()
                .is_some_and(|outcome| outcome.saw_foreign);
            let reused = withheld_outcome
                .take()
                .filter(|_| anchor.is_none() && new_classes == prev_classes);
            let (written, mut rec_outcome) = match reused {
                Some(outcome) => (Ok(()), Some(outcome)),
                None => {
                    let desired = admission::plan(target, &self.network, anchor);
                    match self.reconcile_plan(&desired, drain_echoes, &mut diag) {
                        Ok(outcome) => (Ok(()), Some(outcome)),
                        Err(err) => (Err(err), None),
                    }
                }
            };

            let mut prune_res: Result<(), DataplaneError> = Ok(());
            if written.is_ok() && addrs_ok && net_res.is_ok() {
                if let (Some(addresses), Some(steer)) =
                    (observed_addresses.as_deref(), arm.steer_mut())
                {
                    let live_sources = self.network_sources();
                    prune_res = prune_vanished_addresses(
                        &selected_ranges,
                        steer,
                        &mut self.prune_pending,
                        &mut self.reset_note,
                        addresses,
                        &live_sources,
                        false,
                        &mut diag,
                        rec_outcome.as_mut(),
                        #[cfg(test)]
                        &mut self.fail_next_prune_diag,
                    );
                }
            }

            let rec_saw_foreign = withheld_saw_foreign
                || rec_outcome
                    .as_ref()
                    .is_some_and(|outcome| outcome.saw_foreign);
            let net_ok = net_res.is_ok();
            let written_ok = written.is_ok();
            SyncStep {
                saw_foreign: arm_saw_foreign || rec_saw_foreign,
                rec_saw_foreign,
                net_ok,
                written_ok,
                wrote_to_fib: true,
                result: armed.and(addr_res).and(net_res).and(written).and(prune_res),
            }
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
        /// `IFF_UP`). Returns whether draining the anchor's own up-notification
        /// observed a foreign RTNL event.
        fn ensure_arm(&mut self, arm_slot: &mut KernelArm) -> Result<bool, DataplaneError> {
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
            let mut saw_foreign = false;
            if let Some(ifindex) = anchor_upped {
                // Creating or re-upping `flux0` synchronously emits kernel
                // (`pid == 0`) `RTM_NEWLINK` and IPv6 `addrconf_add_mroute`
                // (`ff00::/8 table local proto kernel`) notifications for
                // `ifindex`. Drain those now so cold-start bursts stay quiet,
                // while returning any real foreign RTNL event via `saw_foreign`.
                match self
                    .events
                    .drain_ignoring_anchor(Some(self.rtnl.port_id()), ifindex)
                {
                    Ok(DrainResult::Quiet) => {}
                    Ok(DrainResult::Changed | DrainResult::Resync) | Err(_) => {
                        saw_foreign = true;
                        self.link_cache = None;
                    }
                }
            }
            Ok(saw_foreign)
        }

        /// Drains self-echoes from `EventSocket`; returns `true` if a foreign
        /// RTNL notification or drain error was observed.
        fn drain_self_echoes(&mut self) -> bool {
            !matches!(
                self.events.drain_ignoring(Some(self.rtnl.port_id())),
                Ok(DrainResult::Quiet)
            )
        }

        /// One reconciliation: dump what carries Flux's tag, diff against
        /// `desired`, and apply the difference in homogeneous pipelined batches.
        ///
        /// When `drain_echoes` is true, self-echoes are drained every
        /// `ECHO_DRAIN_STRIDE` ops until a foreign RTNL notification (or drain
        /// error) is observed; once observed, draining stops immediately so any
        /// subsequent foreign events remain unread in `EventSocket` and
        /// `ReconcileOutcome::saw_foreign` reports the change.
        fn reconcile_plan(
            &mut self,
            desired: &Plan,
            drain_echoes: bool,
            diag: &mut Option<sock_diag::Session>,
        ) -> Result<ReconcileOutcome, DataplaneError> {
            let dump = self
                .rtnl
                .observed_with_foreign()
                .map_err(|error| DataplaneError::io("admission_dump", error))?;
            let observed = dump.observed;
            let ops = admission::transition(&observed, desired);
            let known_withdrawal = admission::has_possible_withdrawal(&observed, desired, &ops);
            let had_foreign = !dump.foreign_rules.is_empty();
            let had_withdrawal = known_withdrawal || had_foreign;
            let mut reset_report = sock_diag::DestroyReport::default();
            let mut reset_error: Option<io::Error> = None;
            let mut indices: Option<(LookupIndex, LookupIndex)> = None;

            if had_withdrawal {
                if known_withdrawal {
                    match reset_leaving_flows(&observed, desired, &mut indices, diag, false, false)
                    {
                        Ok(outcome) => {
                            reset_report.merge(outcome.report);
                            if outcome.dump_error.is_some() {
                                reset_error = outcome.dump_error;
                            }
                        }
                        Err(error) => reset_error = Some(error),
                    }
                }
            } else {
                self.reset_note = None;
            }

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
                        saw_foreign = self.drain_self_echoes();
                    }
                }
            }
            if apply_err.is_none() {
                for raw in &dump.foreign_rules {
                    ops_since_drain += 1;
                    if let Err(error) = self.rtnl.delete_raw_rule(raw) {
                        apply_err.get_or_insert_with(|| DataplaneError::io("rule_del", error));
                    }
                }
            }
            if drain_echoes && !saw_foreign && ops_since_drain > 0 {
                saw_foreign = self.drain_self_echoes();
            }
            if saw_foreign {
                self.link_cache = None;
            }

            if had_withdrawal {
                if apply_err.is_none() {
                    // Post-apply sweep closes the pre-DelRule race window;
                    // TCP targets require a live UID-0 accepted mirror so
                    // brand-new Direct TCP reconnects are never killed.
                    // When foreign `proto 202` rules were deleted, also
                    // include mirror-verified non-reserved TCP flows outside
                    // `after` without touching unrelated direct UDP sockets.
                    match reset_leaving_flows(
                        &observed,
                        desired,
                        &mut indices,
                        diag,
                        true,
                        had_foreign,
                    ) {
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
            let cache_miss = self.link_cache.as_ref().is_none_or(|cache| {
                [v4.as_ref(), v6.as_ref()]
                    .into_iter()
                    .flatten()
                    .any(|egress| {
                        !cache
                            .links
                            .iter()
                            .any(|link| link.ifindex == egress.ifindex)
                    })
            });
            if cache_miss {
                let links = self
                    .rtnl
                    .links()
                    .map_err(|error| DataplaneError::io("link_dump", error))?;
                self.link_cache = Some(LinkCache {
                    links,
                    iftypes: None,
                });
            }
            // Populate `nl80211` iftypes into the cache even when both Wi-Fi
            // and cellular are enabled so `status.uplinks` and `[ssid]`
            // primary-Wi-Fi tracking keep accurate `Wifi` classification across
            // policy-only `enforce()` calls (zero extra dumps on cache hit).
            // Propagate real `nl80211` errors only when `[network]` excludes
            // Wi-Fi or cellular; otherwise leave `iftypes` uncached to retry
            // if a later policy enables strict filtering.
            if self
                .link_cache
                .as_ref()
                .is_some_and(|cache| cache.iftypes.is_none())
            {
                match self.wireless_iftypes() {
                    Ok(iftypes) => {
                        if let Some(cache) = self.link_cache.as_mut() {
                            cache.iftypes = Some(iftypes);
                        }
                    }
                    Err(error) if require_iftypes => {
                        return Err(DataplaneError::io("wireless_iftypes", error));
                    }
                    Err(_) => {}
                }
            }
            let empty_iftypes = BTreeMap::new();
            let cache = self.link_cache.get_or_insert_with(|| LinkCache {
                links: Vec::new(),
                iftypes: None,
            });
            let iftypes = cache.iftypes.as_ref().unwrap_or(&empty_iftypes);
            let mut network = Network::default();
            if let Some(netlink::Egress {
                ifindex,
                source: IpAddr::V4(source),
            }) = v4
            {
                let (ifname, class) = classify_uplink(ifindex, &cache.links, iftypes);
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
                let (ifname, class) = classify_uplink(ifindex, &cache.links, iftypes);
                network.v6 = Some(Uplink {
                    source,
                    ifindex,
                    ifname,
                    class,
                });
            }
            Ok(network)
        }

        /// `nl80211` interface types by ifindex, caching only resolved positive
        /// family IDs so late-loaded `wlan.ko`/`cfg80211` modules are never
        /// permanently suppressed.
        ///
        /// Returns `Ok(empty)` only when `nl80211` / `cfg80211` is absent
        /// (`ENOENT`, `EAFNOSUPPORT`, `EPROTONOSUPPORT`).
        fn wireless_iftypes(&mut self) -> io::Result<BTreeMap<u32, u32>> {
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
            if let Some(family_id) = self.nl80211_family {
                match socket.dump_interfaces(family_id) {
                    Ok(interfaces) => {
                        return Ok(interfaces
                            .into_iter()
                            .filter_map(|iface| iface.ifindex.map(|idx| (idx, iface.iftype)))
                            .collect());
                    }
                    Err(error)
                        if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EINVAL)) =>
                    {
                        self.nl80211_family = None;
                    }
                    Err(error) => return Err(error),
                }
            }
            let Some(family) = socket.resolve_nl80211()? else {
                return Ok(BTreeMap::new());
            };
            self.nl80211_family = Some(family.id);
            let interfaces = socket.dump_interfaces(family.id)?;
            Ok(interfaces
                .into_iter()
                .filter_map(|iface| iface.ifindex.map(|idx| (idx, iface.iftype)))
                .collect())
        }

        /// Rebuilds `status` from the state it describes.
        fn project(&mut self) {
            let proj = match &self.state {
                PlaneState::Disarmed => StatusProjection::default(),
                PlaneState::Orphaned {
                    retained_selection,
                    arm,
                } => StatusProjection {
                    in_force: true,
                    coverage_known: false,
                    selection: *retained_selection,
                    self_addresses: arm.steer().map_or(0, |steer| steer.known_len() as u32),
                    ..StatusProjection::default()
                },
                PlaneState::Enforcing {
                    policy,
                    network_ok,
                    routes_ok,
                    arm,
                } => {
                    let armed = matches!(arm, KernelArm::Attached { addrs_ok: true, .. })
                        && *network_ok
                        && *routes_ok;
                    let ranges = policy.effective_uid_ranges();
                    StatusProjection {
                        in_force: true,
                        armed,
                        coverage_known: *network_ok && *routes_ok,
                        selection: policy.selection,
                        uid_ranges: ranges.len() as u32,
                        cidr_mode: policy.cidr_mode,
                        cidrs_v4: policy.cidrs_v4.len() as u32,
                        cidrs_v6: policy.cidrs_v6.len() as u32,
                        network: policy.network,
                        has_committed: true,
                        show_uplinks: *network_ok,
                        self_addresses: arm.steer().map_or(0, |steer| steer.known_len() as u32),
                    }
                }
            };

            let uplinks = if proj.show_uplinks {
                build_uplink_statuses(&self.network, proj.network)
            } else {
                Vec::new()
            };

            let mut warnings = Vec::new();
            if proj.has_committed {
                push_policy_warnings(
                    &mut warnings,
                    &uplinks,
                    proj.cidr_mode,
                    proj.cidrs_v4,
                    proj.cidrs_v6,
                );
            }
            warnings.extend(self.reset_note.clone());

            self.status = DataplaneStatus {
                in_force: proj.in_force,
                armed: proj.armed,
                coverage_known: proj.coverage_known,
                selection: proj.selection,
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

    fn build_uplink_statuses(network: &Network, policy: NetworkPolicy) -> Vec<UplinkStatus> {
        let row = |family: &str, ifindex: u32, name: &str, class: EgressClass| UplinkStatus {
            family: family.to_string(),
            ifindex,
            name: name.to_string(),
            class: class.as_str().to_string(),
            admitted: admits(policy, class),
        };
        network
            .v4
            .iter()
            .map(|uplink| row("ipv4", uplink.ifindex, &uplink.ifname, uplink.class))
            .chain(
                network
                    .v6
                    .iter()
                    .map(|uplink| row("ipv6", uplink.ifindex, &uplink.ifname, uplink.class)),
            )
            .collect()
    }

    fn push_policy_warnings(
        warnings: &mut Vec<String>,
        uplinks: &[UplinkStatus],
        cidr_mode: ListMode,
        cidrs_v4: u32,
        cidrs_v6: u32,
    ) {
        for uplink in uplinks.iter().filter(|uplink| !uplink.admitted) {
            warnings.push(format!(
                "network_off: the {} default network is {} and [network] {} is false; selected apps are not proxied there",
                uplink.family, uplink.class, uplink.class
            ));
        }
        if cidr_mode == ListMode::Whitelist && cidrs_v4 == 0 && cidrs_v6 == 0 {
            warnings.push(
                "cidr_whitelist_empty: [cidr] mode is whitelist with no entries; traffic is direct while port 53 DNS is still routed to the engine"
                    .to_string(),
            );
        }
    }

    /// Resets selected apps' connected UDP sockets stamped with any vanished
    /// source before pruning those entries from `self4`/`self6`, preventing
    /// post-handover `SK_PASS` without disturbing unselected apps. Defers
    /// pruning via `prune_pending` when `sock_diag` fails retryably and the
    /// map is below capacity (unless `force` is set for `E2BIG`/`ENOSPC`
    /// recovery).
    #[allow(clippy::too_many_arguments)]
    fn prune_vanished_addresses(
        selected_ranges: &[UidRange],
        steer: &mut Steer,
        prune_pending: &mut bool,
        reset_note: &mut Option<String>,
        addresses: &[IpAddr],
        protected: &[IpAddr],
        force: bool,
        diag: &mut Option<sock_diag::Session>,
        outcome: Option<&mut ReconcileOutcome>,
        #[cfg(test)] fail_next_prune_diag: &mut Option<io::Error>,
    ) -> Result<(), DataplaneError> {
        let vanished = steer.stale_addresses(addresses, protected);
        if vanished.is_empty() {
            if !force {
                *prune_pending = false;
            }
            return Ok(());
        }
        let mut skip_prune = false;
        if !selected_ranges.is_empty() {
            let mut run_udp_reset = || {
                open_diag(diag).and_then(|session| {
                    session.destroy_connected_udp_from(&vanished, |uid| {
                        let idx = selected_ranges.partition_point(|r| r.last < uid);
                        selected_ranges
                            .get(idx)
                            .is_some_and(|r| r.first <= uid && uid <= r.last)
                    })
                })
            };
            #[cfg(test)]
            let udp_res = match fail_next_prune_diag.take() {
                Some(err) => Ok(sock_diag::DestroyOutcome {
                    report: sock_diag::DestroyReport::default(),
                    dump_error: Some(err),
                }),
                None => run_udp_reset(),
            };
            #[cfg(not(test))]
            let udp_res = run_udp_reset();
            let (udp_report, udp_err) = match udp_res {
                Ok(udp_outcome) => {
                    skip_prune = udp_outcome
                        .dump_error
                        .as_ref()
                        .is_some_and(sock_diag::dump_retryable);
                    (Some(udp_outcome.report), udp_outcome.dump_error)
                }
                Err(err) => {
                    skip_prune = true;
                    (None, Some(err))
                }
            };
            if let Some(outcome) = outcome {
                if let Some(report) = udp_report {
                    outcome.reset_report.merge(report);
                }
                if outcome.reset_error.is_none() {
                    outcome.reset_error = udp_err;
                }
                *reset_note = format_reset_note(outcome.reset_report, outcome.reset_error.as_ref());
            } else if !force {
                *reset_note = format_reset_note(udp_report.unwrap_or_default(), udp_err.as_ref());
            }
        }
        let should_prune = force || !skip_prune || steer.is_family_at_capacity();
        if should_prune {
            *prune_pending = false;
            steer
                .prune_known(&vanished)
                .map_err(|error| DataplaneError::io("self_addresses", error))?;
        } else {
            *prune_pending = true;
        }
        Ok(())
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
        fn real_ref(&self) -> &RealManager {
            match &self.inner {
                ManagerInner::Real(real) => real,
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => panic!("test seam requires real dataplane Manager"),
            }
        }

        fn real_mut(&mut self) -> &mut RealManager {
            match &mut self.inner {
                ManagerInner::Real(real) => real,
                #[cfg(debug_assertions)]
                ManagerInner::Bypass(_) => panic!("test seam requires real dataplane Manager"),
            }
        }

        pub fn observed_for_test(&mut self) -> io::Result<Observed> {
            self.real_mut().rtnl.observed()
        }

        pub fn anchor_ifindex_for_test(&self) -> Option<u32> {
            self.real_ref()
                .state
                .arm_ref()
                .and_then(KernelArm::anchor_ifindex)
        }

        pub fn network_for_test(&self) -> &Network {
            &self.real_ref().network
        }

        pub fn self_addresses_for_test(&self) -> BTreeSet<IpAddr> {
            self.real_ref()
                .state
                .steer()
                .map(Steer::known_clone)
                .unwrap_or_default()
        }

        pub fn register_own_listeners_for_test(&mut self, sockets: [RawFd; 4]) -> io::Result<()> {
            let steer = self
                .real_ref()
                .state
                .steer()
                .ok_or_else(|| io::Error::other("steer not loaded"))?;
            steer.register_raw_for_test(sockets)
        }

        pub fn inject_read_network_error(&mut self, error: DataplaneError) {
            self.real_mut().fail_next_read_network = Some(error);
        }

        pub fn inject_prune_diag_error(&mut self, error: io::Error) {
            self.real_mut().fail_next_prune_diag = Some(error);
        }
    }

    fn steer_missing() -> DataplaneError {
        DataplaneError::new("steer_not_loaded", "the steering program is not attached")
    }

    fn is_reserved_destination(destination: IpAddr) -> bool {
        match destination {
            IpAddr::V4(v4) => flux_core::cidr::reserved_v4()
                .iter()
                .any(|cidr| cidr.contains(v4)),
            IpAddr::V6(v6) => flux_core::cidr::reserved_v6()
                .iter()
                .any(|cidr| cidr.contains(v6)),
        }
    }

    fn open_diag(diag: &mut Option<sock_diag::Session>) -> io::Result<&mut sock_diag::Session> {
        match diag {
            Some(session) => Ok(session),
            None => Ok(diag.insert(sock_diag::Session::open()?)),
        }
    }

    /// Resets live TCP and connected UDP flows that `observed` delivers to the
    /// engine and `desired` would not, building `LookupIndex` lazily on the
    /// first resettable candidate socket.
    fn reset_leaving_flows(
        observed: &Observed,
        desired: &Plan,
        indices: &mut Option<(LookupIndex, LookupIndex)>,
        diag: &mut Option<sock_diag::Session>,
        require_tcp_uid0_mirror: bool,
        include_foreign_tcp: bool,
    ) -> io::Result<sock_diag::DestroyOutcome> {
        let session = open_diag(diag)?;
        let leaving = |uid: u32, protocol: u8, destination: IpAddr, port: u16| {
            let (before, after) =
                indices.get_or_insert_with(|| (observed.index(), desired.index()));
            if after.admits(uid, protocol, port, destination) {
                return false;
            }
            before.admits(uid, protocol, port, destination)
                || (include_foreign_tcp
                    && uid != 0
                    && protocol == libc::IPPROTO_TCP as u8
                    && !is_reserved_destination(destination))
        };
        session.destroy_flows_where(leaving, require_tcp_uid0_mirror)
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

    struct HomogeneousBatches<'a> {
        ops: &'a [Op],
        max_len: usize,
    }

    impl<'a> Iterator for HomogeneousBatches<'a> {
        type Item = &'a [Op];

        fn next(&mut self) -> Option<Self::Item> {
            let first = self.ops.first()?;
            let kind = batch_kind(first);
            let limit = self.ops.len().min(self.max_len.max(1));
            let mut end = 1;
            while end < limit && batch_kind(&self.ops[end]) == kind {
                end += 1;
            }
            let (batch, rest) = self.ops.split_at(end);
            self.ops = rest;
            Some(batch)
        }
    }

    /// Splits `ops` into consecutive homogeneous runs of at most `max_len` ops
    /// so pipelined batches never cross an admission transition rank boundary.
    fn homogeneous_batches(ops: &[Op], max_len: usize) -> HomogeneousBatches<'_> {
        HomogeneousBatches { ops, max_len }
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
        fn reserved_destinations_are_excluded_from_foreign_tcp_reset() {
            for reserved in [
                "127.0.0.1",
                "127.255.255.254",
                "0.0.0.1",
                "169.254.1.2",
                "224.0.0.251",
                "198.51.100.1",
                "::1",
                "::",
                "fe80::1",
                "ff02::1",
                "2001:db8:0:1::2",
            ] {
                assert!(
                    is_reserved_destination(reserved.parse().unwrap()),
                    "{reserved} must be excluded from foreign TCP reset"
                );
            }
            for routable in ["1.1.1.1", "203.0.113.10", "10.0.0.1", "2001:db8:2::10"] {
                assert!(
                    !is_reserved_destination(routable.parse().unwrap()),
                    "{routable} should remain eligible for foreign TCP reset"
                );
            }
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
            let lens: Vec<usize> = homogeneous_batches(&ops, 2).map(<[Op]>::len).collect();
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
            let lens: Vec<usize> = homogeneous_batches(&ops, 16).map(<[Op]>::len).collect();
            assert_eq!(lens, vec![1, 1, 1, 2, 2, 1, 1, 1]);
        }

        #[test]
        fn orphaned_and_partial_states_mark_coverage_unknown_and_cache_probe_warnings() {
            use flux_core::control_wire::{State, Traffic};

            let mut manager = RealManager::open().expect("open real manager");

            assert_eq!(manager.cached_probe_warnings(), None);
            let cached = vec!["probe_unshare_denied: test".to_string()];
            manager.probe_warnings = Some(cached.clone());
            assert_eq!(manager.cached_probe_warnings(), Some(cached.as_slice()));
            assert_eq!(manager.ensure_capable().expect("cached probe"), cached);

            // `Orphaned` stays in force with `coverage_known = false`, so
            // `Traffic::of` reports `Held` without forging `selected = 1`.
            manager.state = PlaneState::Orphaned {
                retained_selection: AppSelectionSummary::default(),
                arm: KernelArm::Bare,
            };
            manager.project();
            assert!(manager.in_force());
            assert!(manager.status().in_force && !manager.status().armed);
            assert!(!manager.status().coverage_known);
            assert_eq!(manager.status().selected_coverage(), None);
            assert_eq!(
                Traffic::of(
                    State::Inactive,
                    manager.in_force(),
                    manager.status().selected_coverage(),
                    &manager.status().uplinks,
                ),
                Traffic::Held
            );

            // `Enforcing` with `network_ok = false` or `routes_ok = false`
            // marks `coverage_known = false`, while a converged policy exposes
            // its exact UID slot count.
            let policy = Policy {
                selection: AppSelectionSummary::Whitelist {
                    matched_apps: 1,
                    uid_slots: 2,
                },
                ..Policy::default()
            };
            manager.state = PlaneState::Enforcing {
                policy: policy.clone(),
                network_ok: false,
                routes_ok: true,
                arm: KernelArm::Bare,
            };
            manager.project();
            assert!(!manager.status().coverage_known);
            assert_eq!(manager.status().selected_coverage(), None);

            manager.state = PlaneState::Enforcing {
                policy,
                network_ok: true,
                routes_ok: true,
                arm: KernelArm::Bare,
            };
            manager.project();
            assert!(manager.status().coverage_known);
            assert_eq!(manager.status().selected_coverage(), Some(2));

            // Deferred prune clears trivially when not enforcing.
            manager.prune_pending = true;
            assert!(manager.needs_prune());
            manager.state = PlaneState::Disarmed;
            manager.project();
            assert!(!manager.in_force());
            assert!(manager.retry_prune_vanished().expect("retry disarmed"));
            assert!(!manager.needs_prune());
        }
    }
}
