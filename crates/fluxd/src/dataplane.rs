//! The data plane: three kernel objects and one reconciliation.
//!
//! * **Admission** — policy-routing rules and one table of `throw`, `local`
//!   and `unreachable` routes, planned by `flux_core::admission`.
//! * **The anchor** — a TAP netdev that exists only while this process holds
//!   its descriptor. Every `local` route hangs on it, so the capture routes
//!   cannot outlive the process that can serve them. What is left when they
//!   go is the floor, which hangs on nothing.
//! * **Steering** — the `sk_lookup` program of `flux_core::steer`, its maps
//!   and its link, likewise held only by descriptors.
//!
//! A policy is put in force with [`Manager::enforce`] and stays in force
//! until [`Manager::withdraw`]. In between, a flow the policy sends to the
//! proxy is delivered to this device or has no route. Whether an engine is
//! there to receive it is not this module's business and changes nothing
//! here: an engine that is starting, being replaced or dead finds the same
//! rules, the same routes and the same anchor.
//!
//! [`Manager`] has one writer, `reconcile`: it dumps what the kernel holds
//! under Flux's tag, plans what should exist, and applies the difference.
//! Cold start, a policy edit, a network change, withdrawal and repairing
//! after a foreign flush are all that one function.
//!
//! One invariant spans transitions: **a flow never changes path mid-life.**
//! Before capture is withdrawn from anything, live TCP and connected UDP flows
//! that would be stranded half-way between the engine and the network are reset.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use flux_core::admission::Policy;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use platform::{sweep, DataplaneError, Manager};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io;
    use std::net::IpAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use flux_core::admission::{
        self, admits, Family, Network, Observed, Op, Plan, Policy, PortRange, Prefix, Route, Rule,
        UidRange, Uplink, Verdict, ANCHOR, ANSWER_METRIC, DNS_PORT, FLOOR_METRIC,
        LOOKUP_RULE_PRIORITY, LOOKUP_TABLE, PUBLIC_V4, PUBLIC_V6, TABLE, UDP,
    };
    use flux_core::config::{CaptureConfig, ListMode};
    use flux_core::control_wire::{Counters, UplinkStatus};
    use flux_core::egress::{self, EgressClass};
    use flux_core::steer::{self, Slot};

    use crate::bpf;
    use crate::listeners::SYS_PIDFD_GETFD;
    use crate::netlink::{self, sock_diag, DrainResult, EventSocket, Link, Rtnl};

    /// A failure with a stable token for `status` and a sentence for a human.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DataplaneError {
        pub code: String,
        pub detail: String,
    }

    impl DataplaneError {
        fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
            Self {
                code: code.into(),
                detail: detail.into(),
            }
        }

        fn io(operation: &str, error: io::Error) -> Self {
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

    /// Non-fatal diagnostics returned by [`Manager::probe`].
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct ProbeReport {
        pub warnings: Vec<String>,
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
        /// Selected UIDs covered by the active ranges in force.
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
        /// `[capture]` roles in force.
        pub capture: CaptureConfig,
        /// The engine's uplink per family.
        pub uplinks: Vec<UplinkStatus>,
        pub warnings: Vec<String>,
    }

    impl Default for DataplaneStatus {
        fn default() -> Self {
            Self {
                in_force: false,
                armed: false,
                selected: 0,
                uid_ranges: 0,
                cidr_mode: ListMode::Blacklist,
                cidrs_v4: 0,
                cidrs_v6: 0,
                self_addresses: 0,
                capture: CaptureConfig::default(),
                uplinks: Vec::new(),
                warnings: Vec::new(),
            }
        }
    }

    pub struct Manager {
        rtnl: Rtnl,
        events: EventSocket,
        steer: Option<Steer>,
        anchor: Option<Anchor>,
        policy: Option<Policy>,
        network: Network,
        /// True when a withdrawal was requested (`policy == None`) but the
        /// kernel could not yet be verified empty of Flux-tagged rules/routes.
        /// While set, `in_force` stays true and `on_network_event` retries.
        withdraw_pending: bool,
        /// Retained selected-UID count while `withdraw_pending` holds so
        /// `Traffic::of` reports `held` instead of falsely reporting `direct`.
        withdraw_pending_selected: u32,
        /// Whether `self_v4`/`self_v6` were populated cleanly on the last sync.
        /// When false, `RTN_LOCAL` capture routes are withheld fail-closed.
        addresses_valid: bool,
        /// What the last flow reset reported, if it reported anything.
        reset_note: Option<String>,
        status: DataplaneStatus,
        capability_ok: bool,
        test_bypass: bool,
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
                steer: None,
                anchor: None,
                policy: None,
                network: Network::default(),
                withdraw_pending: false,
                withdraw_pending_selected: 0,
                addresses_valid: false,
                reset_note: None,
                status: DataplaneStatus::default(),
                capability_ok: false,
                // The daemon E2E exercises engine transactions without root.
                // Release builds cannot enable this seam; the real lifecycle
                // has its own root-only suite.
                test_bypass: cfg!(debug_assertions)
                    && std::env::var_os("FLUX_TEST_SKIP_DATAPLANE").as_deref()
                        == Some(std::ffi::OsStr::new("1")),
            })
        }

        /// Proves this kernel accepts the full data plane without mutating the
        /// host network namespace (Decisions 1A & B1+, blueprint §12 / §15):
        ///
        /// 1. Spawns a dedicated thread and calls `unshare(CLONE_NEWNET)` so
        ///    BPF map creation, `BPF_PROG_TYPE_SK_LOOKUP` load and
        ///    `BPF_LINK_CREATE(BPF_SK_LOOKUP)` attach, `/dev/tun` TAP anchor
        ///    creation (`IFF_TAP | IFF_NO_PI` + `IFF_UP`, default MTU 1500),
        ///    and rtnetlink `RTN_UNREACHABLE`/`RTN_LOCAL`/`FRA_UID_RANGE`+
        ///    `FRA_IP_PROTO`+`FRA_DPORT_RANGE` writes all run in a disposable
        ///    network namespace. If `unshare` is refused, falls back cleanly
        ///    to unattached `Steer::load()` + `/dev/tun` openability with a
        ///    non-fatal warning.
        /// 2. Forks a minimal async-signal-safe child that opens a socket so
        ///    the parent exercises cross-process `pidfd_open(2)` +
        ///    `pidfd_getfd(2)` across distinct thread groups (actually hitting
        ///    `security_ptrace_access_check()` / SELinux / KNOX LSM).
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
            self.withdraw_pending
        }

        /// Puts `policy` in force and holds the kernel to it.
        ///
        /// **Decision 1A cold-start guard:** If no policy was previously in
        /// force (`!in_force`) and arming the steering program or TAP anchor
        /// fails (hard incapability such as `bpf_denied` or
        /// `anchor_unavailable`), no floor or policy rules are written and the
        /// manager stays Direct (`in_force == false`).
        ///
        /// Once a policy is in force, every subsequent call until
        /// [`Self::withdraw`] upholds C15 strictly: a flow the policy sends to
        /// the proxy is delivered to this device or has no route, even across
        /// transient anchor/network errors.
        pub fn enforce(&mut self, policy: &Policy) -> Result<(), DataplaneError> {
            let cold_start = self.policy.is_none() && !self.withdraw_pending;
            self.policy = Some(policy.clone());
            self.withdraw_pending = false;
            self.withdraw_pending_selected = 0;
            if self.test_bypass {
                self.project();
                return Ok(());
            }
            self.sync_with_cold_guard(cold_start)
        }

        /// Takes Flux out of the kernel: no rule, no route, no anchor and no
        /// program remain, and every flow is Android's again.
        ///
        /// This is the only way a policy stops being in force while this
        /// process lives. Nothing that goes wrong calls it; only a reason the
        /// configuration gives does. If the kernel cannot be verified empty of
        /// Flux-tagged objects yet, `withdraw_pending` stays set so `status`
        /// keeps reporting `in_force = true` (`held`) instead of lying `direct`.
        pub fn withdraw(&mut self) -> Result<(), DataplaneError> {
            let previous_selected = self
                .policy
                .as_ref()
                .map_or(self.withdraw_pending_selected, Policy::selected_uid_count);
            self.policy = None;
            if self.test_bypass {
                self.withdraw_pending = false;
                self.withdraw_pending_selected = 0;
                self.addresses_valid = false;
                self.reset_note = None;
                self.project();
                return Ok(());
            }
            let result = self.finish_withdraw(previous_selected);
            self.project();
            result
        }

        fn finish_withdraw(&mut self, fallback_selected: u32) -> Result<(), DataplaneError> {
            let rec = self.reconcile(None);
            self.anchor = None;
            self.steer = None;
            self.network = Network::default();
            self.addresses_valid = false;
            match self.rtnl.observed() {
                Ok(observed) if observed.rules.is_empty() && observed.routes.is_empty() => {
                    self.withdraw_pending = false;
                    self.withdraw_pending_selected = 0;
                    rec
                }
                Ok(observed) => {
                    self.withdraw_pending = true;
                    let remaining = if observed.rules.is_empty() {
                        0
                    } else {
                        observed
                            .rules
                            .iter()
                            .filter_map(|rule| rule.uids)
                            .map(|range| range.last.saturating_sub(range.first).saturating_add(1))
                            .max()
                            .unwrap_or(fallback_selected.max(1))
                    };
                    self.withdraw_pending_selected = remaining;
                    rec.and_then(|()| {
                        Err(DataplaneError::new(
                            "withdraw_incomplete",
                            format!(
                                "kernel still holds {} rule(s) and {} route(s) under Flux's tag",
                                observed.rules.len(),
                                observed.routes.len()
                            ),
                        ))
                    })
                }
                Err(error) => {
                    self.withdraw_pending = true;
                    self.withdraw_pending_selected = fallback_selected.max(1);
                    rec.and_then(|()| Err(DataplaneError::io("admission_dump", error)))
                }
            }
        }

        /// Atomically hands the engine's four pre-verified listener descriptors
        /// to the steering program's `SOCKMAP` in slot order (`tcp4, udp4, tcp6,
        /// udp6`), rolling back partial slots on failure.
        ///
        /// The caller drops its duplicated descriptors right after this call so
        /// the engine stays the sole owner of its sockets and each slot clears
        /// itself when the engine closes a socket or exits.
        pub fn register_listeners(
            &mut self,
            listeners: &[OwnedFd; 4],
        ) -> Result<(), DataplaneError> {
            if self.test_bypass {
                return Ok(());
            }
            let steer = self.steer.as_ref().ok_or_else(steer_missing)?;
            steer.register_all(listeners).map_err(|(slot, error)| {
                DataplaneError::io(&format!("listener_register:{}", slot.as_str()), error)
            })
        }

        /// Reacts to rtnetlink. Returns whether anything changed.
        ///
        /// Network facts are synchronised at once, not on a debounce: a
        /// capture route names the source address of the uplink it was
        /// written for, and the kernel refuses to send from an address the
        /// device no longer has. The time between a network changing and
        /// this call is time a selected app spends with no route.
        pub fn on_network_event(&mut self) -> Result<bool, DataplaneError> {
            let changed = match self.events.drain() {
                Ok(DrainResult::Quiet) => false,
                Ok(DrainResult::Changed | DrainResult::Resync) => true,
                Err(error) => return Err(DataplaneError::io("rtnetlink_events", error)),
            };
            if changed && !self.test_bypass {
                if self.policy.is_some() {
                    self.sync_with_cold_guard(false)?;
                } else if self.withdraw_pending {
                    let result = self.finish_withdraw(self.withdraw_pending_selected);
                    self.project();
                    result?;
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

        pub fn counters(&self) -> Result<Counters, DataplaneError> {
            match &self.steer {
                Some(steer) => steer
                    .counters()
                    .map_err(|error| DataplaneError::io("counters", error)),
                None => Ok(Counters::default()),
            }
        }

        /// Arms, updates self-addresses in 3 atomic steps around FIB
        /// reconciliation, and projects committed status:
        ///
        /// 1. **Add** any newly observed local addresses to `self_v4`/`self_v6`
        ///    *before* `reconcile` writes routes naming them as `src`.
        /// 2. **Reconcile** FIB routes and policy rules.
        /// 3. **Prune** vanished addresses from `self_v4`/`self_v6` *after*
        ///    `reconcile` succeeds, eliminating the SLAAC/handoff race where an
        ///    old address could disappear from `self_addr` while an old route
        ///    still references it.
        ///
        /// On `cold_start` (no policy previously in force), an `arm()` failure
        /// aborts before writing any floor or rules (Decision 1A). Once in
        /// force, runtime errors never weaken the C15 floor.
        fn sync_with_cold_guard(&mut self, cold_start: bool) -> Result<(), DataplaneError> {
            let armed = self.arm();
            if cold_start && armed.is_err() {
                self.anchor = None;
                self.steer = None;
                self.policy = None;
                self.network = Network::default();
                self.addresses_valid = false;
                self.project();
                return armed;
            }
            if armed.is_ok() {
                self.capability_ok = true;
            }

            let mut addr_res: Result<(), DataplaneError> = Ok(());
            let mut observed_addresses: Option<Vec<IpAddr>> = None;
            if self.steer.is_some() {
                match self
                    .rtnl
                    .addresses()
                    .map_err(|error| DataplaneError::io("address_dump", error))
                {
                    Ok(addresses) => {
                        if let Some(steer) = self.steer.as_mut() {
                            addr_res = match steer.add_addresses(&addresses) {
                                Ok(()) => Ok(()),
                                Err(error)
                                    if matches!(
                                        error.raw_os_error(),
                                        Some(libc::E2BIG | libc::ENOSPC)
                                    ) =>
                                {
                                    // Hash map hit capacity due to accumulated vanished
                                    // addresses: prune vanished entries first, then retry.
                                    steer
                                        .prune_addresses(&addresses)
                                        .and_then(|()| steer.add_addresses(&addresses))
                                        .map_err(|error| {
                                            DataplaneError::io("self_addresses", error)
                                        })
                                }
                                Err(error) => Err(DataplaneError::io("self_addresses", error)),
                            };
                        }
                        observed_addresses = Some(addresses);
                    }
                    Err(error) => addr_res = Err(error),
                }
            }

            if cold_start && addr_res.is_err() {
                self.anchor = None;
                self.steer = None;
                self.policy = None;
                self.network = Network::default();
                self.addresses_valid = false;
                self.project();
                return addr_res;
            }
            self.addresses_valid = self.steer.is_some() && addr_res.is_ok();

            let net_res = match self.read_network() {
                Ok(network) => {
                    self.network = network;
                    Ok(())
                }
                Err(error) => Err(error),
            };

            // Never hang RTN_LOCAL capture routes when self_v4/self_v6 could
            // not be populated completely: withhold the anchor so the C15
            // RTN_UNREACHABLE floor holds fail-closed instead.
            let anchor = if self.addresses_valid {
                self.anchor.as_ref().map(|anchor| anchor.ifindex)
            } else {
                None
            };
            let written = self.reconcile(anchor);

            let mut prune_res: Result<(), DataplaneError> = Ok(());
            if written.is_ok() && self.addresses_valid {
                if let (Some(steer), Some(addresses)) =
                    (self.steer.as_mut(), observed_addresses.as_deref())
                {
                    prune_res = steer
                        .prune_addresses(addresses)
                        .map_err(|error| DataplaneError::io("self_addresses", error));
                }
            }

            self.project();
            armed.and(addr_res).and(net_res).and(written).and(prune_res)
        }

        /// What must exist before a capture route may: the steering program,
        /// attached, and then the anchor.
        ///
        /// In that order, because a `local` route without the program would
        /// hand a captured flow to whatever is bound to its port.
        fn arm(&mut self) -> Result<(), DataplaneError> {
            if self.steer.is_none() {
                self.steer = Some(Steer::start()?);
            }
            // A netdev can be deleted by someone else. A descriptor for one
            // that is gone holds nothing.
            if self.anchor.as_ref().is_some_and(|anchor| !anchor.alive()) {
                self.anchor = None;
            }
            if self.anchor.is_none() {
                self.anchor =
                    Some(Anchor::open().map_err(|error| DataplaneError::io("anchor", error))?);
            }
            Ok(())
        }

        /// Takes the kernel from what it holds to the plan for the policy in
        /// force, the facts last read, and the given anchor. `None` plans
        /// without capture routes.
        ///
        /// A write the kernel refuses ends the transition where it stands,
        /// which is a state every flow has an old or a new outcome in — with
        /// one exception. A capture route that is refused does not stop the
        /// writes after it: they are the floor under that destination and the
        /// rules that select it, and without them a flow that should have
        /// been proxied would leave instead of being held.
        fn reconcile(&mut self, anchor: Option<u32>) -> Result<(), DataplaneError> {
            let desired = match &self.policy {
                Some(policy) => admission::plan(policy, &self.network, anchor),
                None => Plan::default(),
            };
            let observed = self
                .rtnl
                .observed()
                .map_err(|error| DataplaneError::io("admission_dump", error))?;
            let ops = admission::transition(&observed, &desired);
            let had_withdrawal = ops.iter().any(withdraws);
            let mut reset_report = sock_diag::DestroyReport::default();
            let mut reset_error: Option<io::Error> = None;
            if had_withdrawal {
                match reset_leaving_flows(&observed, &desired) {
                    Ok(report) => reset_report.merge(report),
                    Err(error) => reset_error = Some(error),
                }
            } else {
                self.reset_note = None;
            }
            let mut refused = None;
            let mut apply_err = None;
            for op in ops {
                match self.rtnl.apply(op) {
                    Ok(()) => {}
                    Err(error) if captures(&op) => {
                        refused.get_or_insert(DataplaneError::io(op_name(&op), error));
                    }
                    Err(error) => {
                        apply_err = Some(DataplaneError::io(op_name(&op), error));
                        break;
                    }
                }
            }
            if had_withdrawal {
                if apply_err.is_none() {
                    // Post-apply sweep closes the race where an app reconnected
                    // during a multi-op FIB rewrite before its route changed.
                    match reset_leaving_flows(&observed, &desired) {
                        Ok(report) => reset_report.merge(report),
                        Err(error) => {
                            if reset_error.is_none() {
                                reset_error = Some(error);
                            }
                        }
                    }
                }
                self.reset_note = format_reset_note(reset_report, reset_error);
            }
            if let Some(error) = apply_err {
                return Err(error);
            }
            refused.map_or(Ok(()), Err)
        }

        /// Asks the kernel how uid 0 — the engine — would reach a public
        /// address in each family.
        fn read_network(&mut self) -> Result<Network, DataplaneError> {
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
            // Query nl80211 fresh per network change instead of caching forever
            // so a transient dump interruption can never poison [capture] wifi.
            let iftypes = wireless_iftypes();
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
            let policy = self.policy.as_ref();
            let capture = policy.map_or_else(CaptureConfig::default, |policy| policy.capture);
            let row = |family: &str, ifindex: u32, name: &str, class: EgressClass| UplinkStatus {
                family: family.to_string(),
                ifindex,
                name: name.to_string(),
                class: class.as_str().to_string(),
                admitted: admits(capture, class),
            };
            let uplinks: Vec<UplinkStatus> =
                self.network
                    .v4
                    .iter()
                    .map(|uplink| row("ipv4", uplink.ifindex, &uplink.ifname, uplink.class))
                    .chain(
                        self.network.v6.iter().map(|uplink| {
                            row("ipv6", uplink.ifindex, &uplink.ifname, uplink.class)
                        }),
                    )
                    .collect();

            let mut warnings = Vec::new();
            if self.test_bypass {
                warnings
                    .push("no data plane: debug-only daemon integration-test bypass".to_string());
            }
            if policy.is_some() {
                for uplink in uplinks.iter().filter(|uplink| !uplink.admitted) {
                    warnings.push(format!(
                        "capture_off: the {} default network is {} and [capture] {} is false; selected apps are not proxied there",
                        uplink.family, uplink.class, uplink.class
                    ));
                }
            }
            if self.withdraw_pending {
                warnings.push(
                    "withdraw_pending: kernel rules or floor routes could not be cleared yet; retrying"
                        .to_string(),
                );
            }
            warnings.extend(self.reset_note.clone());

            self.status = DataplaneStatus {
                in_force: policy.is_some() || self.withdraw_pending,
                // The daemon E2E has no kernel to arm; there a policy in
                // force stands for one.
                armed: if self.test_bypass {
                    policy.is_some()
                } else {
                    self.steer.is_some() && self.anchor.is_some() && self.addresses_valid
                },
                selected: policy.map_or(self.withdraw_pending_selected, Policy::selected_uid_count),
                uid_ranges: policy.map_or(0, Policy::uid_range_count),
                cidr_mode: policy.map_or(ListMode::Blacklist, |policy| policy.cidr_mode),
                cidrs_v4: policy.map_or(0, |policy| policy.cidrs_v4.len() as u32),
                cidrs_v6: policy.map_or(0, |policy| policy.cidrs_v6.len() as u32),
                self_addresses: self
                    .steer
                    .as_ref()
                    .map_or(0, |steer| steer.known.len() as u32),
                capture,
                uplinks,
                warnings,
            };
        }
    }

    /// Removes every rule and route carrying Flux's tag, whoever wrote them,
    /// and says how many writes that took.
    ///
    /// This is what `stop` and `disable` fall back on when there is no daemon
    /// to ask. A daemon that was killed leaves its floor behind on purpose,
    /// and a user who then says "off" must still get "off".
    pub fn sweep() -> Result<usize, DataplaneError> {
        let mut rtnl = Rtnl::open().map_err(|error| DataplaneError::io("rtnetlink", error))?;
        let observed = rtnl
            .observed()
            .map_err(|error| DataplaneError::io("admission_dump", error))?;
        let ops = admission::transition(&observed, &Plan::default());
        for op in &ops {
            rtnl.apply(*op)
                .map_err(|error| DataplaneError::io(op_name(op), error))?;
        }
        Ok(ops.len())
    }

    /// Seams for the device suites, which compile this module into their own
    /// binaries by path.
    #[cfg(test)]
    #[allow(dead_code)]
    impl Manager {
        /// What the kernel holds under Flux's owner tag right now.
        pub fn observed_for_test(&mut self) -> io::Result<Observed> {
            self.rtnl.observed()
        }

        pub fn anchor_ifindex_for_test(&self) -> Option<u32> {
            self.anchor.as_ref().map(|anchor| anchor.ifindex)
        }

        pub fn network_for_test(&self) -> &Network {
            &self.network
        }

        pub fn self_addresses_for_test(&self) -> BTreeSet<IpAddr> {
            self.steer
                .as_ref()
                .map(|steer| steer.known.clone())
                .unwrap_or_default()
        }

        /// Registers sockets this process owns, for suites that stand in for
        /// the engine.
        pub fn register_own_listeners_for_test(&mut self, sockets: [RawFd; 4]) -> io::Result<()> {
            let steer = self
                .steer
                .as_ref()
                .ok_or_else(|| io::Error::other("steer not loaded"))?;
            for (slot, socket) in Slot::ALL.into_iter().zip(sockets) {
                steer
                    .listeners
                    .update(&(slot as u32).to_ne_bytes(), &(socket as u64).to_ne_bytes())?;
            }
            Ok(())
        }
    }

    fn steer_missing() -> DataplaneError {
        DataplaneError::new("steer_not_loaded", "the steering program is not attached")
    }

    /// Resets live TCP and connected UDP flows that `observed` delivers to the
    /// engine and `desired` would not.
    fn reset_leaving_flows(
        observed: &Observed,
        desired: &Plan,
    ) -> io::Result<sock_diag::DestroyReport> {
        let after = desired.observed();
        let leaving = |uid: u32, protocol: u8, destination: IpAddr, port: u16| {
            observed.admits(uid, protocol, port, destination)
                && !after.admits(uid, protocol, port, destination)
        };
        sock_diag::destroy_flows_where(leaving)
    }

    fn format_reset_note(
        report: sock_diag::DestroyReport,
        error: Option<io::Error>,
    ) -> Option<String> {
        if let Some(error) = error {
            if sock_diag::dump_retryable(&error) {
                return Some(
                    "sock_destroy_incomplete: live flows leaving the proxy were not all reset"
                        .to_string(),
                );
            }
            return Some(format!("sock_destroy_failed:{error}"));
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

    /// Whether a write can take capture away from a flow.
    fn withdraws(op: &Op) -> bool {
        match op {
            Op::DelRule(_) => true,
            Op::DelRoute(route) => matches!(route.verdict, Verdict::Local { .. }),
            Op::PutRoute(route) => route.verdict == Verdict::Throw,
            Op::AddRule(_) => false,
        }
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

    fn op_name(op: &Op) -> &'static str {
        match op {
            Op::PutRoute(_) => "route_put",
            Op::DelRoute(_) => "route_del",
            Op::AddRule(_) => "rule_add",
            Op::DelRule(_) => "rule_del",
        }
    }

    // ------------------------------------------------------------- anchor

    /// The netdev capture routes hang on. It exists while `_device` is open,
    /// and the kernel removes every route on it when it goes.
    struct Anchor {
        _device: OwnedFd,
        /// An ordinary socket, for asking about the netdev by name.
        control: OwnedFd,
        ifindex: u32,
    }

    /// `struct ifreq`: a name and a 24-byte union.
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        data: [u8; 24],
    }

    impl IfReq {
        fn named(name: &str) -> Self {
            let mut request = Self {
                name: [0; 16],
                data: [0; 24],
            };
            request.name[..name.len()].copy_from_slice(name.as_bytes());
            request
        }
    }

    const TUNSETIFF: u32 = 0x4004_54ca;
    const IFF_TAP: i16 = 0x0002;
    const IFF_NO_PI: i16 = 0x1000;
    const SIOCGIFFLAGS: u32 = 0x8913;
    const SIOCSIFFLAGS: u32 = 0x8914;
    const SIOCGIFINDEX: u32 = 0x8933;

    impl Anchor {
        fn open() -> io::Result<Self> {
            let clone_device =
                |path: &str| fs::OpenOptions::new().read(true).write(true).open(path);
            // Android keeps the clone device at /dev/tun.
            let device =
                OwnedFd::from(clone_device("/dev/tun").or_else(|_| clone_device("/dev/net/tun"))?);

            // Not persistent: the netdev is unregistered when this
            // descriptor closes, whoever closes it.
            let mut request = IfReq::named(ANCHOR);
            request.data[..2].copy_from_slice(&(IFF_TAP | IFF_NO_PI).to_ne_bytes());
            ioctl(device.as_raw_fd(), TUNSETIFF, &mut request)?;

            // No link-local address, so the kernel never has a reason to
            // send anything on a device nobody reads. A kernel without IPv6
            // has no such file.
            match fs::write(
                format!("/proc/sys/net/ipv6/conf/{ANCHOR}/addr_gen_mode"),
                "1",
            ) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }

            // SAFETY: plain socket(2); the descriptor is owned at once.
            let raw =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: just returned by the kernel and owned by nothing else.
            let control = unsafe { OwnedFd::from_raw_fd(raw) };

            let mut request = IfReq::named(ANCHOR);
            ioctl(control.as_raw_fd(), SIOCGIFFLAGS, &mut request)?;
            let flags = i16::from_ne_bytes([request.data[0], request.data[1]]);
            request.data[..2].copy_from_slice(&(flags | libc::IFF_UP as i16).to_ne_bytes());
            ioctl(control.as_raw_fd(), SIOCSIFFLAGS, &mut request)?;

            let ifindex = index_of_anchor(&control)?;
            Ok(Self {
                _device: device,
                control,
                ifindex,
            })
        }

        /// Whether the netdev this descriptor created is still the one that
        /// carries the name.
        fn alive(&self) -> bool {
            index_of_anchor(&self.control).is_ok_and(|ifindex| ifindex == self.ifindex)
        }
    }

    fn index_of_anchor(control: &OwnedFd) -> io::Result<u32> {
        let mut request = IfReq::named(ANCHOR);
        ioctl(control.as_raw_fd(), SIOCGIFINDEX, &mut request)?;
        let ifindex = i32::from_ne_bytes(request.data[..4].try_into().expect("four bytes"));
        u32::try_from(ifindex).map_err(|_| io::Error::other("anchor has no interface index"))
    }

    fn ioctl(fd: RawFd, request: u32, argument: &mut IfReq) -> io::Result<()> {
        // SAFETY: `argument` is a live `struct ifreq`; each request used here
        // reads or writes at most that many bytes. The request type differs
        // between libcs, hence the inferred cast.
        let rc = unsafe { libc::ioctl(fd, request as _, argument as *mut IfReq) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // -------------------------------------------------------------- steer

    /// The loaded steering program with its maps and its attachment.
    struct Steer {
        self4: bpf::Map,
        self6: bpf::Map,
        listeners: bpf::Map,
        counters: bpf::Map,
        program: OwnedFd,
        /// The attachment to this network namespace. `None` only for a probe.
        _link: Option<OwnedFd>,
        /// What the two address maps hold. This process is their only writer.
        known: BTreeSet<IpAddr>,
        cpus: usize,
    }

    impl Steer {
        /// Loads and attaches.
        fn start() -> Result<Self, DataplaneError> {
            let mut steer = Self::load()?;
            steer._link = Some(
                bpf::attach_netns(&steer.program)
                    .map_err(|error| DataplaneError::io("steer_attach", error))?,
            );
            Ok(steer)
        }

        /// Creates the maps and has the kernel verify the program.
        fn load() -> Result<Self, DataplaneError> {
            let map = |spec: steer::MapSpec| {
                bpf::Map::create(spec).map_err(|error| {
                    if matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                        DataplaneError::new(
                            "bpf_denied",
                            format!("creating {} was refused: {error}", spec.name),
                        )
                    } else {
                        DataplaneError::io(&format!("map_create:{}", spec.name), error)
                    }
                })
            };
            let self4 = map(steer::SELF4)?;
            let self6 = map(steer::SELF6)?;
            let listeners = map(steer::LISTENERS)?;
            let counters = map(steer::COUNTERS)?;
            let program = steer::program(steer::Maps {
                self4: self4.as_raw_fd(),
                self6: self6.as_raw_fd(),
                listeners: listeners.as_raw_fd(),
                counters: counters.as_raw_fd(),
            });
            let program = bpf::load_sk_lookup(steer::PROGRAM_NAME, &program).map_err(|error| {
                let errno = error
                    .error
                    .raw_os_error()
                    .map(errno_name)
                    .unwrap_or_else(|| "unknown".to_string());
                DataplaneError::new(format!("steer_load:{errno}"), error.to_string())
            })?;
            let cpus =
                bpf::possible_cpus().map_err(|error| DataplaneError::io("cpu_count", error))?;
            Ok(Self {
                self4,
                self6,
                listeners,
                counters,
                program,
                _link: None,
                known: BTreeSet::new(),
                cpus,
            })
        }

        /// Inserts any address in `addresses` that is not yet in `self_v4`/`self_v6`.
        /// Must run *before* FIB reconciliation writes routes naming those addresses.
        fn add_addresses(&mut self, addresses: &[IpAddr]) -> io::Result<()> {
            for &address in addresses {
                if self.known.contains(&address) {
                    continue;
                }
                match address {
                    IpAddr::V4(v4) => self.self4.update(&v4.octets(), &[1])?,
                    IpAddr::V6(v6) => self.self6.update(&v6.octets(), &[1])?,
                }
                self.known.insert(address);
            }
            Ok(())
        }

        /// Removes addresses no longer in `addresses` from `self_v4`/`self_v6`.
        /// Runs *after* FIB reconciliation succeeds so no live capture route
        /// can ever point at an address absent from the map.
        fn prune_addresses(&mut self, addresses: &[IpAddr]) -> io::Result<()> {
            let wanted: BTreeSet<IpAddr> = addresses.iter().copied().collect();
            let stale: Vec<IpAddr> = self.known.difference(&wanted).copied().collect();
            for address in stale {
                match address {
                    IpAddr::V4(v4) => self.self4.delete(&v4.octets())?,
                    IpAddr::V6(v6) => self.self6.delete(&v6.octets())?,
                }
                self.known.remove(&address);
            }
            Ok(())
        }

        /// Puts `socket` in `slot`, replacing what was there in one step.
        fn register(&self, slot: Slot, socket: &OwnedFd) -> io::Result<()> {
            self.listeners.update(
                &(slot as u32).to_ne_bytes(),
                &(socket.as_raw_fd() as u64).to_ne_bytes(),
            )
        }

        /// Registers all four pre-verified listener descriptors, rolling back
        /// earlier slots if a later slot update fails.
        fn register_all(&self, sockets: &[OwnedFd; 4]) -> Result<(), (Slot, io::Error)> {
            for (idx, (slot, socket)) in Slot::ALL.into_iter().zip(sockets.iter()).enumerate() {
                if let Err(error) = self.register(slot, socket) {
                    for rollback in &Slot::ALL[..idx] {
                        let _ = self.listeners.delete(&(*rollback as u32).to_ne_bytes());
                    }
                    return Err((slot, error));
                }
            }
            Ok(())
        }

        fn counters(&self) -> io::Result<Counters> {
            let mut sums = Vec::with_capacity(steer::COUNTERS.max_entries as usize);
            let mut cells = vec![0u8; self.cpus * 8];
            for index in 0..steer::COUNTERS.max_entries {
                self.counters.lookup(&index.to_ne_bytes(), &mut cells)?;
                sums.push(
                    cells
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|&cell| u64::from_ne_bytes(cell))
                        .fold(0u64, u64::wrapping_add),
                );
            }
            Ok(Counters::from_sums(&sums))
        }
    }

    /// Runs the BPF + TAP anchor + rtnetlink capability probe inside a private
    /// thread network namespace (`unshare(CLONE_NEWNET)`), falling back cleanly
    /// without mutating `init_net` when `unshare` is refused.
    fn probe_in_isolated_netns() -> Result<ProbeReport, DataplaneError> {
        let handle = std::thread::Builder::new()
            .name("flux-probe".to_string())
            .spawn(|| -> Result<ProbeReport, DataplaneError> {
                // SAFETY: `unshare(CLONE_NEWNET)` detaches only this spawned
                // thread's network namespace; the thread exits immediately on
                // return, letting the kernel destroy the private netns.
                if unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0 {
                    let _steer = Steer::start()?;
                    let anchor = Anchor::open()
                        .map_err(|error| DataplaneError::io("anchor_unavailable", error))?;
                    let mut rtnl =
                        Rtnl::open().map_err(|error| DataplaneError::io("rtnetlink", error))?;
                    let floor = Route {
                        table: TABLE,
                        dst: Prefix::default_of(Family::V4),
                        metric: FLOOR_METRIC,
                        verdict: Verdict::Unreachable,
                    };
                    let capture = Route {
                        table: TABLE,
                        dst: Prefix::default_of(Family::V4),
                        metric: ANSWER_METRIC,
                        verdict: Verdict::Local {
                            dev: anchor.ifindex,
                            source: None,
                        },
                    };
                    let rule = Rule {
                        family: Family::V4,
                        priority: LOOKUP_RULE_PRIORITY,
                        table: LOOKUP_TABLE,
                        uids: Some(UidRange::single(19_990)),
                        transport: Some(UDP),
                        dport: Some(PortRange::only(DNS_PORT)),
                    };
                    for op in [
                        Op::PutRoute(floor),
                        Op::PutRoute(capture),
                        Op::AddRule(rule),
                    ] {
                        rtnl.apply(op)
                            .map_err(|error| DataplaneError::io(op_name(&op), error))?;
                    }
                    // Best-effort dual-stack IPv6 FIB + fib6_rules probe; ignore
                    // EAFNOSUPPORT on kernels built without IPv6.
                    let floor_v6 = Route {
                        table: TABLE,
                        dst: Prefix::default_of(Family::V6),
                        metric: FLOOR_METRIC,
                        verdict: Verdict::Unreachable,
                    };
                    let capture_v6 = Route {
                        table: TABLE,
                        dst: Prefix::default_of(Family::V6),
                        metric: ANSWER_METRIC,
                        verdict: Verdict::Local {
                            dev: anchor.ifindex,
                            source: None,
                        },
                    };
                    let rule_v6 = Rule {
                        family: Family::V6,
                        priority: LOOKUP_RULE_PRIORITY,
                        table: LOOKUP_TABLE,
                        uids: Some(UidRange::single(19_990)),
                        transport: Some(UDP),
                        dport: Some(PortRange::only(DNS_PORT)),
                    };
                    for op in [
                        Op::PutRoute(floor_v6),
                        Op::PutRoute(capture_v6),
                        Op::AddRule(rule_v6),
                    ] {
                        match rtnl.apply(op) {
                            Ok(()) => {}
                            Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
                                break;
                            }
                            Err(error) => {
                                return Err(DataplaneError::io(op_name(&op), error));
                            }
                        }
                    }
                    return Ok(ProbeReport::default());
                }

                let unshare_err = io::Error::last_os_error();
                let errno = unshare_err
                    .raw_os_error()
                    .map(errno_name)
                    .unwrap_or_else(|| format!("{:?}", unshare_err.kind()));
                Steer::load().map(drop)?;
                probe_tun_device_openable()?;
                Ok(ProbeReport {
                    warnings: vec![format!(
                        "probe_unshare_denied: unshare(CLONE_NEWNET) refused ({errno}); \
                         skipped isolated attach, anchor ioctl, and policy-rule checks"
                    )],
                })
            })
            .map_err(|error| DataplaneError::io("probe_thread", error))?;

        handle.join().unwrap_or_else(|_| {
            Err(DataplaneError::new(
                "probe_panic",
                "isolated dataplane probe thread panicked",
            ))
        })
    }

    fn probe_tun_device_openable() -> Result<(), DataplaneError> {
        let mut last_error: Option<io::Error> = None;
        for path in ["/dev/tun", "/dev/net/tun"] {
            match fs::OpenOptions::new().read(true).write(true).open(path) {
                Ok(_) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
        }
        match last_error {
            Some(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(DataplaneError::io("anchor_unavailable", error))
            }
            _ => Err(DataplaneError::new(
                "anchor_unavailable",
                "neither /dev/tun nor /dev/net/tun exists; the kernel has no TUN/TAP driver",
            )),
        }
    }

    fn pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a valid 2-element array for `pipe2`.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both descriptors were just created by the kernel.
        unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
    }

    struct ChildReaper {
        pid: libc::pid_t,
        reaped: bool,
    }

    impl ChildReaper {
        fn wait(&mut self) {
            if self.reaped {
                return;
            }
            let mut status: libc::c_int = 0;
            loop {
                // SAFETY: `self.pid` is a child created by this process.
                let rc = unsafe { libc::waitpid(self.pid, &mut status, 0) };
                if rc >= 0 {
                    self.reaped = true;
                    return;
                }
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    self.reaped = true;
                    return;
                }
            }
        }
    }

    impl Drop for ChildReaper {
        fn drop(&mut self) {
            if !self.reaped {
                // SAFETY: `self.pid` is still an unreaped child of this process.
                unsafe {
                    libc::kill(self.pid, libc::SIGKILL);
                }
                self.wait();
            }
        }
    }

    /// Exercises `pidfd_open(2)` + `pidfd_getfd(2)` across two distinct
    /// processes so `same_thread_group()` is false and the kernel's
    /// `security_ptrace_access_check()` / SELinux / OEM LSM hooks actually run.
    ///
    /// The forked child uses only async-signal-safe raw syscalls and `_exit`
    /// (zero heap allocations or locks), so this is safe even in a
    /// multi-threaded daemon.
    fn probe_pidfd_getfd_cross_process() -> Result<(), DataplaneError> {
        let (ready_read, ready_write) =
            pipe_cloexec().map_err(|error| DataplaneError::io("pidfd_probe_pipe", error))?;
        let (hold_read, hold_write) =
            pipe_cloexec().map_err(|error| DataplaneError::io("pidfd_probe_pipe", error))?;

        let rr = ready_read.as_raw_fd();
        let rw = ready_write.as_raw_fd();
        let hr = hold_read.as_raw_fd();
        let hw = hold_write.as_raw_fd();

        // SAFETY: the child branch performs only async-signal-safe syscalls
        // (`close`, `socket`, `write`, `read`, `_exit`) and never returns into
        // Rust destructors or the allocator.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(DataplaneError::io(
                "pidfd_probe_fork",
                io::Error::last_os_error(),
            ));
        }
        if pid == 0 {
            // SAFETY: inside the freshly forked child; every call below is an
            // async-signal-safe raw syscall ending in `_exit(0)`.
            unsafe {
                libc::close(rr);
                libc::close(hw);
                let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
                let msg: i32 = if sock >= 0 {
                    sock
                } else {
                    -io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO)
                };
                let bytes = msg.to_ne_bytes();
                let mut written = 0usize;
                while written < bytes.len() {
                    let n =
                        libc::write(rw, bytes[written..].as_ptr().cast(), bytes.len() - written);
                    if n > 0 {
                        written += n as usize;
                    } else if n < 0
                        && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                    {
                        continue;
                    } else {
                        break;
                    }
                }
                let mut byte = 0u8;
                loop {
                    let n = libc::read(hr, (&mut byte as *mut u8).cast(), 1);
                    if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if sock >= 0 {
                    libc::close(sock);
                }
                libc::close(rw);
                libc::close(hr);
                libc::_exit(0);
            }
        }

        // Parent: drop child-only pipe ends right away.
        drop(ready_write);
        drop(hold_read);
        let mut reaper = ChildReaper { pid, reaped: false };

        let mut buf = [0u8; 4];
        let mut read_len = 0usize;
        while read_len < buf.len() {
            // SAFETY: valid fd and writable slice.
            let n = unsafe {
                libc::read(
                    ready_read.as_raw_fd(),
                    buf[read_len..].as_mut_ptr().cast(),
                    buf.len() - read_len,
                )
            };
            if n > 0 {
                read_len += n as usize;
            } else if n == 0 {
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(DataplaneError::io("pidfd_probe_read", err));
            }
        }
        if read_len != buf.len() {
            return Err(DataplaneError::new(
                "pidfd_probe_eof",
                "cross-process pidfd_getfd probe child exited before reporting its socket fd",
            ));
        }
        let child_fd = i32::from_ne_bytes(buf);
        if child_fd < 0 {
            return Err(DataplaneError::io(
                "pidfd_probe_socket",
                io::Error::from_raw_os_error(-child_fd),
            ));
        }

        // SAFETY: `pid` is a live child held open by `hold_write`.
        let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        if raw_pidfd < 0 {
            return Err(DataplaneError::io("pidfd_open", io::Error::last_os_error()));
        }
        // SAFETY: kernel just returned a new owned pidfd.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as RawFd) };

        // SAFETY: `pidfd` refers to a distinct child process; exercises
        // `security_ptrace_access_check()` / SELinux / OEM LSM.
        let raw_dup = unsafe { libc::syscall(SYS_PIDFD_GETFD, pidfd.as_raw_fd(), child_fd, 0u32) };
        if raw_dup < 0 {
            return Err(DataplaneError::io(
                "pidfd_getfd",
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: kernel just returned a duplicated fd owned by this process.
        let dup = unsafe { OwnedFd::from_raw_fd(raw_dup as RawFd) };
        socket_inode(&dup).map_err(|error| DataplaneError::io("pidfd_getfd_stat", error))?;

        drop(dup);
        drop(pidfd);
        // Write an explicit release byte instead of relying on pipe EOF: in a
        // multi-threaded process, a concurrent `fork()` on another thread can
        // inherit `hold_write` and prevent EOF (ABBA pipe deadlock).
        let release: u8 = 1;
        // SAFETY: `hold_write` is a live pipe write end and `release` is 1 byte.
        let _ = unsafe { libc::write(hold_write.as_raw_fd(), (&release as *const u8).cast(), 1) };
        drop(hold_write);
        reaper.wait();
        Ok(())
    }

    fn socket_inode(socket: &OwnedFd) -> io::Result<u64> {
        // SAFETY: an all-zero `stat` is a valid buffer for fstat to fill.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid descriptor and a writable `stat`.
        if unsafe { libc::fstat(socket.as_raw_fd(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(stat.st_ino as u64)
    }

    /// nl80211's interface types by ifindex. Empty when there is no wireless
    /// stack to ask; an interface it does not list is simply not Wi-Fi.
    fn wireless_iftypes() -> BTreeMap<u32, u32> {
        let Ok(mut socket) = netlink::GenlSocket::open() else {
            return BTreeMap::new();
        };
        let Ok(Some(family)) = socket.resolve_nl80211() else {
            return BTreeMap::new();
        };
        socket
            .dump_interfaces(family.id)
            .map(|interfaces| {
                interfaces
                    .into_iter()
                    .map(|interface| (interface.ifindex, interface.iftype))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn errno_name(errno: i32) -> String {
        match errno {
            libc::E2BIG => "E2BIG".to_string(),
            libc::EACCES => "EACCES".to_string(),
            libc::EBUSY => "EBUSY".to_string(),
            libc::EEXIST => "EEXIST".to_string(),
            libc::EINVAL => "EINVAL".to_string(),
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
        use flux_core::admission::{RULE_PRIORITY, TCP};

        #[test]
        fn only_writes_that_can_strand_a_flow_ask_for_a_reset() {
            let rule = Rule {
                family: Family::V4,
                priority: RULE_PRIORITY,
                table: TABLE,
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
            assert!(withdraws(&Op::DelRule(rule)));
            assert!(withdraws(&Op::DelRoute(local)));
            assert!(withdraws(&Op::PutRoute(throw)));
            // Widening never strands anything, and a floor is never written
            // over an answer or removed from under one.
            assert!(!withdraws(&Op::AddRule(rule)));
            assert!(!withdraws(&Op::PutRoute(local)));
            assert!(!withdraws(&Op::DelRoute(throw)));
            assert!(!withdraws(&Op::PutRoute(floor)));
            assert!(!withdraws(&Op::DelRoute(floor)));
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
        fn an_interface_request_carries_its_name_nul_terminated() {
            let request = IfReq::named(ANCHOR);
            assert_eq!(&request.name[..ANCHOR.len()], ANCHOR.as_bytes());
            assert!(request.name[ANCHOR.len()..].iter().all(|byte| *byte == 0));
            assert!(ANCHOR.len() < 16);
            assert_eq!(std::mem::size_of::<IfReq>(), 40);
        }
    }
}
