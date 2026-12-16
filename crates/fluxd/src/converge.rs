//! Pure configuration planning, cross-domain diagnostics, dirty-flag tracking,
//! and shutdown-drain timing for [`crate::reactor`].
//!
//! Kept strictly free of epoll, sockets, and subprocess supervision so policy
//! compilation, FakeIP/bypass validation, and lifecycle helper invariants can
//! be reasoned about and unit-tested independently.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use flux_core::config::FluxConfig;
use flux_core::control_wire::NodesStatus;
use flux_core::engine_config::{self, GeneratedConfig};
use flux_core::subscription::RemoteSource;

use crate::checks;
use crate::layout::Layout;
use crate::ssid::SsidPolicy;

/// Resolved policy candidate ready for adoption into memory and kernel enforcement.
#[derive(Debug, Clone)]
pub(crate) struct PolicyCandidate {
    pub flux: FluxConfig,
    pub desired: crate::dataplane::Policy,
    pub warnings: Vec<String>,
}

/// Precedence-ordered error domain slots inside [`DomainDiagnostics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum ErrorSlot {
    Capability = 0,
    Policy = 1,
    Dataplane = 2,
    Subscription = 3,
    Engine = 4,
}

impl ErrorSlot {
    pub const ALL: [Self; 5] = [
        Self::Capability,
        Self::Policy,
        Self::Dataplane,
        Self::Subscription,
        Self::Engine,
    ];
}

/// Unified per-domain diagnostics replacing scattered error/warning fields.
#[derive(Debug, Default)]
pub(crate) struct DomainDiagnostics {
    pub capability_error: Option<(String, Option<String>)>,
    pub policy_error: Option<(String, Option<String>)>,
    pub dataplane_error: Option<(String, Option<String>)>,
    pub subscription_error: Option<(String, Option<String>)>,
    pub engine_error: Option<(String, Option<String>)>,
    pub probe_warnings: Vec<String>,
    pub config_warnings: Vec<String>,
    pub source_warnings: Vec<String>,
}

impl DomainDiagnostics {
    pub fn slot(&self, slot: ErrorSlot) -> &Option<(String, Option<String>)> {
        match slot {
            ErrorSlot::Capability => &self.capability_error,
            ErrorSlot::Policy => &self.policy_error,
            ErrorSlot::Dataplane => &self.dataplane_error,
            ErrorSlot::Subscription => &self.subscription_error,
            ErrorSlot::Engine => &self.engine_error,
        }
    }

    pub fn status_error(&self) -> Option<&str> {
        ErrorSlot::ALL
            .into_iter()
            .find_map(|slot| self.slot(slot).as_ref().map(|(token, _)| token.as_str()))
    }

    pub fn overall_ok(&self) -> bool {
        self.status_error().is_none()
    }

    pub fn clear_on_disable(&mut self, preserve_dataplane: bool) {
        self.capability_error = None;
        self.policy_error = None;
        if !preserve_dataplane {
            self.dataplane_error = None;
        }
        self.subscription_error = None;
        self.engine_error = None;
        self.config_warnings.clear();
        self.source_warnings.clear();
    }

    pub fn clear_on_ssid_pause(&mut self, preserve_dataplane: bool) {
        if !preserve_dataplane {
            self.dataplane_error = None;
        }
        self.engine_error = None;
    }

    pub fn push_error_details(&self, out: &mut Vec<String>) {
        for slot in ErrorSlot::ALL {
            if let Some((_, Some(detail))) = self.slot(slot) {
                if !out.iter().any(|existing| existing == detail) {
                    out.push(detail.clone());
                }
            }
        }
    }

    pub fn clear_engine_compile_errors(&mut self) {
        if self
            .subscription_error
            .as_ref()
            .is_some_and(|(t, _)| t == "flux_config_invalid" || t == "subscription_cache_missing")
        {
            self.subscription_error = None;
        }
        if self.engine_error.as_ref().is_some_and(|(t, _)| {
            matches!(
                t.as_str(),
                "flux_config_invalid"
                    | "engine_config_invalid"
                    | "engine_config_unfilled"
                    | "engine_config_missing"
                    | "engine_config_too_large"
                    | "fakeip_bypass_overlap"
            ) || t.starts_with("engine_config_unreadable:")
        }) {
            self.engine_error = None;
        }
    }
}

/// Consolidated change/retry triggers driving level-triggered reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirtyFlags {
    pub reload: bool,
    pub policy: bool,
    pub engine_config: bool,
    pub route: bool,
    pub policy_retry_available: bool,
}

impl Default for DirtyFlags {
    fn default() -> Self {
        Self {
            reload: false,
            policy: false,
            engine_config: false,
            route: false,
            policy_retry_available: true,
        }
    }
}

impl DirtyFlags {
    pub fn mark_disable_reset(&mut self) {
        self.reload = true;
        self.policy = true;
        self.engine_config = true;
    }

    pub fn clear_for_ssid_pause(&mut self) {
        self.reload = false;
        self.policy = false;
        self.engine_config = false;
    }

    pub fn clear_engine_triggers(&mut self) {
        self.reload = false;
        self.engine_config = false;
    }

    pub fn has_reconcile_work(&self, wifi_changed: bool) -> bool {
        self.policy || self.engine_config || self.reload || wifi_changed
    }

    pub fn has_queued_convergence(&self) -> bool {
        self.reload || self.policy || self.engine_config
    }
}

/// Bounded graceful-shutdown state replacing an unbounded `shutdown_requested: bool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ShutdownPhase {
    #[default]
    Running,
    /// Draining engine exit, pending kernel policy withdrawal, and stopping
    /// control replies up to `deadline` before forcing a non-zero exit.
    Draining { deadline: Instant },
}

impl ShutdownPhase {
    pub fn is_shutting_down(&self) -> bool {
        matches!(self, Self::Draining { .. })
    }

    /// Enters [`Self::Draining`] idempotently without extending an active deadline.
    /// Returns `true` on the first transition into shutdown.
    pub fn begin(&mut self, budget: Duration) -> bool {
        if self.is_shutting_down() {
            return false;
        }
        *self = Self::Draining {
            deadline: Instant::now() + budget,
        };
        true
    }

    pub fn deadline(&self) -> Option<Instant> {
        match *self {
            Self::Running => None,
            Self::Draining { deadline } => Some(deadline),
        }
    }

    pub fn is_expired(&self) -> bool {
        self.deadline().is_some_and(|d| Instant::now() >= d)
    }

    pub fn remaining(&self) -> Duration {
        self.deadline().map_or(Duration::ZERO, |d| {
            d.saturating_duration_since(Instant::now())
        })
    }
}

/// Loads `flux.toml` and resolves multi-user application UID ranges into a
/// policy candidate using the reactor's stat-cached [`crate::packages::PackagesCache`].
pub(crate) fn read_policy_config(
    layout: &Layout,
    packages: &mut crate::packages::PackagesCache,
) -> Result<PolicyCandidate, (String, Option<String>)> {
    let flux = crate::configuration::load(layout)?;
    let (uid_ranges, selection, mut warnings) =
        checks::resolve_app_policy_with_cache(&flux, packages)?;
    if !flux.network.wifi && !flux.network.cellular {
        warnings.push(
            "capture_all_off: [network] wifi and cellular are both false; selected apps are never proxied"
                .to_string(),
        );
    }
    let desired = crate::dataplane::Policy {
        uid_ranges,
        selection,
        cidr_mode: flux.cidr_mode,
        cidrs_v4: flux.bypass_v4.clone(),
        cidrs_v6: flux.bypass_v6.clone(),
        network: flux.network,
    };
    Ok(PolicyCandidate {
        flux,
        desired,
        warnings,
    })
}

/// Compiles the engine configuration candidate, returning the generated config
/// and node-source summary while synchronizing source warnings on `diag`.
pub(crate) fn compile_engine_config(
    layout: &Layout,
    flux: &FluxConfig,
    pending_raw: Option<&BTreeMap<RemoteSource, Vec<u8>>>,
    diag: &mut DomainDiagnostics,
) -> Result<(GeneratedConfig, NodesStatus), (String, Option<String>)> {
    match checks::compile_engine_candidate(layout, Some(flux), pending_raw) {
        Ok(compiled) => {
            diag.source_warnings = compiled.source_warnings;
            Ok((compiled.generated, compiled.nodes))
        }
        Err(err) => {
            diag.source_warnings = err.source_warnings;
            Err((err.token, err.detail))
        }
    }
}

/// Single canonical FakeIP/bypass cross-domain guard against the active engine
/// configuration (preventing a policy-only reload from silently routing the
/// running engine's FakeIP range Direct, §10.5).
pub(crate) fn guard_policy_against_active_engine(
    candidate_policy: &mut Option<PolicyCandidate>,
    active_engine_user: Option<&serde_json::Value>,
    diag: &mut DomainDiagnostics,
    log: &mut dyn FnMut(&str),
) {
    let (Some(policy), Some(user)) = (candidate_policy.as_ref(), active_engine_user) else {
        return;
    };
    if let Err(error) = checks::validate_fakeip_bypass(&policy.flux, user) {
        log(&format!("policy candidate rejected: {error}"));
        diag.policy_error = Some(("fakeip_bypass_overlap".to_string(), Some(error)));
        *candidate_policy = None;
    }
}

/// Extracts the effective `[ssid]` policy snapshot from either the pending
/// candidate or the last adopted policy.
pub(crate) fn current_ssid_policy(
    candidate: Option<&PolicyCandidate>,
    current: Option<&PolicyCandidate>,
) -> Option<SsidPolicy> {
    candidate
        .map(|policy| &policy.flux)
        .or_else(|| current.map(|policy| &policy.flux))
        .map(|flux| SsidPolicy {
            mode: flux.ssid_mode,
            entries: flux.ssids.clone(),
        })
}

/// Recomputes steady-state configuration warnings from the adopted policy and
/// committed engine user config.
pub(crate) fn refresh_config_warnings(
    diag: &mut DomainDiagnostics,
    current_policy: Option<&PolicyCandidate>,
    current_user: Option<&serde_json::Value>,
    empty_groups: &[String],
) {
    diag.config_warnings = current_policy
        .map(|policy| policy.warnings.clone())
        .unwrap_or_default();
    for tag in empty_groups {
        diag.config_warnings.push(format!(
            "region_empty:{tag}: no nodes matched regional group `{tag}`; pruned from parent selectors or bound to block"
        ));
    }
    if let Some(user) = current_user {
        diag.config_warnings.extend(checks::sing_box_warnings(user));
        if !engine_config::has_dns_hijack_rule(user) {
            diag.config_warnings
                .push(checks::NO_HIJACK_DNS_WARNING.to_string());
        }
        let insecure_count = engine_config::count_insecure_tls_outbounds(user);
        if insecure_count > 0 {
            diag.config_warnings
                .push(checks::insecure_tls_warning(insecure_count));
        }
        if let Some(policy) = current_policy {
            diag.config_warnings
                .extend(checks::private_space_warning(&policy.flux, user));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_phase_begin_is_idempotent_and_preserves_original_deadline() {
        let mut phase = ShutdownPhase::Running;
        assert!(!phase.is_shutting_down());
        assert!(phase.begin(Duration::from_secs(5)));
        assert!(phase.is_shutting_down());
        let first = phase.deadline().expect("draining deadline");

        std::thread::sleep(Duration::from_millis(5));
        assert!(
            !phase.begin(Duration::from_secs(60)),
            "second begin must not extend the shutdown drain deadline"
        );
        assert_eq!(phase.deadline(), Some(first));
    }

    #[test]
    fn domain_diagnostics_preserve_dataplane_error_on_incomplete_disable() {
        let mut diag = DomainDiagnostics {
            capability_error: Some(("cap".into(), None)),
            policy_error: Some(("flux_config_invalid".into(), Some("typo".into()))),
            dataplane_error: Some(("withdraw_incomplete".into(), Some("floors held".into()))),
            subscription_error: Some(("subscription_fetch_failed:dns".into(), None)),
            engine_error: Some(("engine_exited:1".into(), None)),
            config_warnings: vec!["w1".into()],
            source_warnings: vec!["w2".into()],
            ..DomainDiagnostics::default()
        };
        diag.clear_on_disable(true);
        assert!(diag.capability_error.is_none());
        assert!(diag.policy_error.is_none());
        assert!(diag.subscription_error.is_none());
        assert!(diag.engine_error.is_none());
        assert!(diag.config_warnings.is_empty());
        assert!(diag.source_warnings.is_empty());
        assert_eq!(diag.status_error(), Some("withdraw_incomplete"));
        assert!(!diag.overall_ok());

        diag.clear_on_disable(false);
        assert!(diag.overall_ok());

        let mut paused_diag = DomainDiagnostics {
            policy_error: Some(("flux_config_invalid".into(), None)),
            dataplane_error: Some(("withdraw_incomplete".into(), None)),
            engine_error: Some(("engine_exited:1".into(), None)),
            ..DomainDiagnostics::default()
        };
        paused_diag.clear_on_ssid_pause(true);
        assert!(paused_diag.engine_error.is_none());
        assert!(paused_diag.policy_error.is_some());
        assert!(paused_diag.dataplane_error.is_some());
        paused_diag.clear_on_ssid_pause(false);
        assert!(paused_diag.dataplane_error.is_none());
    }

    #[test]
    fn seeded_event_interleaving_preserves_all_five_runtime_invariants_across_1000_traces() {
        use flux_core::control_wire::State;
        use flux_core::runtime::{project, ArmDecision, ArmGate, DesiredMode, Observation, Phase};

        use crate::supervisor::SHUTDOWN_INCOMPLETE_EXIT_CODE;

        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn coin(&mut self) -> bool {
                (self.next_u64() & 1) == 1
            }
            fn range(&mut self, upper: usize) -> usize {
                (self.next_u64() as usize) % upper
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum Ev {
            Enable,
            Disable,
            SsidPause,
            SsidResume,
            ConfigEdit(bool),
            EngineCheck(bool),
            EngineReady,
            EngineCrash,
            Withdraw(bool),
            DebounceTick,
            Shutdown,
            DrainTick,
        }

        struct Model {
            disabled: bool,
            ssid_blacklisted: bool,
            ever_armed: bool,
            in_force: bool,
            withdraw_pending: bool,
            withdraw_calls: usize,
            engine_checking: bool,
            engine_present: bool,
            steering: bool,
            awaiting_commit: bool,
            stopping_to_idle: bool,
            policy_valid: bool,
            engine_candidate_ready: bool,
            dataplane_capable: bool,
            dirty: DirtyFlags,
            diag: DomainDiagnostics,
            shutdown: ShutdownPhase,
            drain_ticks_left: usize,
            exit_code: Option<u8>,
        }

        impl Model {
            fn new(rng: &mut Rng) -> Self {
                Self {
                    disabled: rng.coin(),
                    ssid_blacklisted: rng.coin(),
                    ever_armed: false,
                    in_force: false,
                    withdraw_pending: false,
                    withdraw_calls: 0,
                    engine_checking: false,
                    engine_present: false,
                    steering: false,
                    awaiting_commit: false,
                    stopping_to_idle: false,
                    policy_valid: rng.coin(),
                    engine_candidate_ready: rng.coin(),
                    dataplane_capable: true,
                    dirty: DirtyFlags::default(),
                    diag: DomainDiagnostics::default(),
                    shutdown: ShutdownPhase::Running,
                    drain_ticks_left: 0,
                    exit_code: None,
                }
            }

            fn desired_mode(&self) -> DesiredMode {
                DesiredMode::of(
                    self.shutdown.is_shutting_down(),
                    self.disabled,
                    self.ssid_blacklisted,
                )
            }

            fn engine_busy(&self) -> bool {
                self.engine_checking || self.awaiting_commit || self.stopping_to_idle
            }

            fn engine_idle(&self) -> bool {
                !self.engine_present && !self.engine_busy()
            }

            fn observation(&self) -> Observation {
                Observation {
                    disable_present: self.disabled,
                    shutdown: self.shutdown.is_shutting_down(),
                    ssid_paused: self.ssid_blacklisted,
                    stopping: self.stopping_to_idle,
                    withdraw_pending: self.withdraw_pending,
                    engine_present: self.engine_present,
                    steering: self.steering,
                    awaiting_commit: self.awaiting_commit,
                    convergence_busy: self.engine_busy(),
                }
            }

            fn withdraw(&mut self, succeed: bool) {
                self.withdraw_calls += 1;
                if succeed {
                    self.in_force = false;
                    self.withdraw_pending = false;
                    self.ever_armed = false;
                    self.diag.dataplane_error = None;
                } else {
                    self.in_force = true;
                    self.withdraw_pending = true;
                    self.diag.dataplane_error = Some(("withdraw_failed".into(), None));
                }
                self.steering = false;
            }

            fn begin_teardown(&mut self, withdraw_ok: bool) {
                if self.in_force || self.withdraw_pending {
                    self.withdraw(withdraw_ok);
                }
                if !self.withdraw_pending {
                    self.ever_armed = false;
                }
                self.steering = false;
                self.engine_checking = false;
                self.awaiting_commit = false;
                if self.engine_present {
                    self.stopping_to_idle = true;
                }
            }

            fn reconcile(&mut self, withdraw_ok: bool) {
                match self.desired_mode() {
                    DesiredMode::Shutdown => {
                        self.begin_teardown(withdraw_ok);
                    }
                    DesiredMode::Disabled => {
                        self.begin_teardown(withdraw_ok);
                        self.dirty.mark_disable_reset();
                        if self.engine_idle() {
                            self.diag.clear_on_disable(self.withdraw_pending);
                        }
                    }
                    DesiredMode::SsidPaused => {
                        // Adopt validated candidate policy BEFORE teardown (W2.1).
                        if self.dirty.policy && self.policy_valid {
                            self.diag.policy_error = None;
                        }
                        self.begin_teardown(withdraw_ok);
                        self.dirty.clear_for_ssid_pause();
                    }
                    DesiredMode::Run => {
                        if self.stopping_to_idle {
                            return;
                        }
                        self.dirty.policy = false;
                        if self.policy_valid {
                            self.diag.policy_error = None;
                        } else {
                            self.diag.policy_error = Some(("config_invalid".into(), None));
                        }
                        let gate = ArmGate {
                            ever_armed: self.ever_armed,
                            in_init_netns: true,
                            policy_valid: self.policy_valid,
                            engine_binary_ready: true,
                            engine_candidate_ready: self.engine_candidate_ready,
                            dataplane_capable: self.dataplane_capable,
                        };
                        match gate.decide() {
                            ArmDecision::EnforcePolicy => {
                                self.in_force = true;
                                self.ever_armed = true;
                                self.withdraw_pending = false;
                                self.diag.dataplane_error = None;
                                if self.engine_candidate_ready && !self.engine_busy() {
                                    self.engine_checking = true;
                                    self.dirty.clear_engine_triggers();
                                }
                            }
                            ArmDecision::HoldExistingPolicy => {
                                assert!(self.ever_armed && self.in_force);
                            }
                            ArmDecision::StayDirect => {
                                assert!(!self.ever_armed);
                                assert!(!self.in_force);
                            }
                        }
                    }
                }
            }

            fn step(&mut self, ev: Ev, withdraw_ok: bool) {
                if self.exit_code.is_some() {
                    return;
                }
                let prev_armed = self.ever_armed;
                let prev_in_force = self.in_force;
                let prev_withdraws = self.withdraw_calls;
                let prev_mode = self.desired_mode();

                match ev {
                    Ev::Enable => {
                        self.disabled = false;
                        self.dirty.reload = true;
                        self.dirty.policy = true;
                        self.reconcile(withdraw_ok);
                    }
                    Ev::Disable => {
                        self.disabled = true;
                        self.reconcile(withdraw_ok);
                    }
                    Ev::SsidPause => {
                        self.ssid_blacklisted = true;
                        self.reconcile(withdraw_ok);
                    }
                    Ev::SsidResume => {
                        self.ssid_blacklisted = false;
                        self.dirty.policy = true;
                        self.dirty.reload = true;
                        self.reconcile(withdraw_ok);
                    }
                    Ev::ConfigEdit(ok) => {
                        self.policy_valid = ok;
                        self.engine_candidate_ready = ok;
                        self.dirty.policy = true;
                        self.dirty.engine_config = true;
                        if !ok {
                            self.diag.policy_error = Some(("config_invalid".into(), None));
                        }
                        self.reconcile(withdraw_ok);
                        // W2.1 invariant: valid ConfigEdit while SsidPaused clears stale policy_error.
                        if ok && self.desired_mode() == DesiredMode::SsidPaused {
                            assert!(
                                self.diag.policy_error.is_none(),
                                "valid ConfigEdit while SsidPaused must clear stale policy_error"
                            );
                        }
                    }
                    Ev::EngineCheck(ok) => {
                        if self.engine_checking {
                            self.engine_checking = false;
                            if ok && self.desired_mode() == DesiredMode::Run {
                                self.engine_present = true;
                                self.awaiting_commit = true;
                                self.diag.engine_error = None;
                            } else if !ok {
                                self.diag.engine_error = Some(("engine_check_failed".into(), None));
                            }
                        }
                    }
                    Ev::EngineReady => {
                        if self.awaiting_commit {
                            self.awaiting_commit = false;
                            if self.desired_mode() == DesiredMode::Run && self.in_force {
                                self.steering = true;
                                self.diag.engine_error = None;
                            } else {
                                self.steering = false;
                            }
                        }
                    }
                    Ev::EngineCrash => {
                        if self.engine_present || self.stopping_to_idle {
                            self.engine_present = false;
                            self.steering = false;
                            self.awaiting_commit = false;
                            let was_stopping = self.stopping_to_idle;
                            self.stopping_to_idle = false;
                            if !was_stopping && self.desired_mode() == DesiredMode::Run {
                                self.diag.engine_error = Some(("engine_exited".into(), None));
                            }
                            if self.desired_mode() == DesiredMode::Disabled && self.engine_idle() {
                                self.diag.clear_on_disable(self.withdraw_pending);
                            }
                            // After stop finishes, reconcile must respect SsidPaused/Disabled/Shutdown.
                            if !self.shutdown.is_shutting_down() {
                                self.reconcile(withdraw_ok);
                            }
                        }
                    }
                    Ev::Withdraw(ok) => {
                        if self.withdraw_pending && self.desired_mode().withdraws_policy() {
                            self.withdraw(ok);
                            if self.disabled && self.engine_idle() && !self.withdraw_pending {
                                self.diag.clear_on_disable(false);
                            }
                        }
                    }
                    Ev::DebounceTick => {
                        if self.shutdown.is_shutting_down() {
                            if self.withdraw_pending {
                                self.withdraw(withdraw_ok);
                            }
                        } else {
                            let ran_reconcile = self.dirty.has_reconcile_work(false);
                            if ran_reconcile {
                                self.reconcile(withdraw_ok);
                            }
                            if !ran_reconcile
                                && self.withdraw_pending
                                && self.desired_mode().withdraws_policy()
                            {
                                self.withdraw(withdraw_ok);
                            }
                        }
                        // Invariant 4: Debounce in Run MUST NEVER withdraw policy.
                        if prev_mode == DesiredMode::Run && self.desired_mode() == DesiredMode::Run
                        {
                            assert_eq!(
                                self.withdraw_calls, prev_withdraws,
                                "DebounceTick in DesiredMode::Run must never call withdraw"
                            );
                        }
                    }
                    Ev::Shutdown => {
                        if self.shutdown.begin(Duration::from_secs(5)) {
                            self.drain_ticks_left = 4;
                        }
                        self.reconcile(withdraw_ok);
                    }
                    Ev::DrainTick => {
                        if self.shutdown.is_shutting_down() {
                            if self.withdraw_pending {
                                self.withdraw(withdraw_ok);
                            }
                            if self.stopping_to_idle && withdraw_ok {
                                self.stopping_to_idle = false;
                                self.engine_present = false;
                                self.steering = false;
                            }
                            if self.engine_idle() && !self.withdraw_pending {
                                self.exit_code = Some(0);
                            } else if self.drain_ticks_left == 0 {
                                // Simulate drain deadline elapsed cleanly without sleeping.
                                self.shutdown = ShutdownPhase::Draining {
                                    deadline: Instant::now() - Duration::from_secs(1),
                                };
                                assert!(self.shutdown.is_expired());
                                self.exit_code = Some(SHUTDOWN_INCOMPLETE_EXIT_CODE);
                            } else {
                                self.drain_ticks_left -= 1;
                            }
                        }
                    }
                }

                // Invariant 1: Disabled/Paused never reported while engine_present || withdraw_pending.
                let phase = Phase::observe(self.observation());
                let view = project(phase, self.diag.status_error());
                if matches!(phase, Phase::Disabled | Phase::Paused) {
                    assert!(
                        !self.engine_present && !self.withdraw_pending && !self.engine_busy(),
                        "honesty violation: {phase:?} while engine/withdraw still pending"
                    );
                }
                if view.state == State::Active {
                    assert!(self.steering && self.engine_present && !self.withdraw_pending);
                }

                // Invariant 2: Once armed in Run, engine failure / bad config NEVER withdraws policy (C15).
                if prev_armed
                    && prev_mode == DesiredMode::Run
                    && matches!(
                        ev,
                        Ev::ConfigEdit(_) | Ev::EngineCheck(_) | Ev::EngineCrash | Ev::DebounceTick
                    )
                {
                    assert!(
                        self.ever_armed && self.in_force && prev_in_force,
                        "C15 violation on {ev:?}: armed Run must never withdraw policy"
                    );
                    assert_eq!(self.withdraw_calls, prev_withdraws);
                }

                // Invariant 3: SsidPaused never unpauses or steers while SSID stays blacklisted;
                // once teardown confirms clean (`!withdraw_pending`), `ever_armed` is also false.
                if self.ssid_blacklisted && !self.disabled && !self.shutdown.is_shutting_down() {
                    assert_eq!(self.desired_mode(), DesiredMode::SsidPaused);
                    assert!(!self.steering);
                    if !self.withdraw_pending {
                        assert!(!self.ever_armed && !self.in_force);
                    }
                }
            }
        }

        let mut rng = Rng(0xC2_CAFE_BEEF_1216);
        for trace in 0..1_000 {
            let mut m = Model::new(&mut rng);
            // Drive 32 randomized runtime events before testing bounded shutdown drain.
            for _ in 0..32 {
                let ev = match rng.range(10) {
                    0 => Ev::Enable,
                    1 => Ev::Disable,
                    2 => Ev::SsidPause,
                    3 => Ev::SsidResume,
                    4 => Ev::ConfigEdit(rng.coin()),
                    5 => Ev::EngineCheck(rng.coin()),
                    6 => Ev::EngineReady,
                    7 => Ev::EngineCrash,
                    8 => Ev::Withdraw(rng.coin()),
                    _ => Ev::DebounceTick,
                };
                let withdraw_ok = rng.coin();
                m.step(ev, withdraw_ok);
            }

            // Invariant 5: Shutdown always completes within drain budget cleanly (0)
            // or with SHUTDOWN_INCOMPLETE_EXIT_CODE (never 0 with withdraw_pending, never hangs).
            let allow_clean_drain = (trace % 3) != 0;
            m.step(Ev::Shutdown, allow_clean_drain);
            let saved_deadline = m.shutdown.deadline();
            // Second Shutdown must be idempotent and never extend the deadline.
            m.step(Ev::Shutdown, allow_clean_drain);
            assert_eq!(m.shutdown.deadline(), saved_deadline);

            let mut ticks = 0;
            while m.exit_code.is_none() {
                ticks += 1;
                assert!(
                    ticks <= 8,
                    "trace={trace}: shutdown failed to terminate within drain budget"
                );
                m.step(Ev::DrainTick, allow_clean_drain);
            }
            match m.exit_code.unwrap() {
                0 => {
                    assert!(
                        m.engine_idle() && !m.withdraw_pending,
                        "trace={trace}: exit 0 reported while engine or withdraw still pending"
                    );
                }
                code if code == SHUTDOWN_INCOMPLETE_EXIT_CODE => {
                    assert!(
                        !m.engine_idle() || m.withdraw_pending,
                        "trace={trace}: incomplete shutdown code returned despite clean state"
                    );
                }
                other => panic!("trace={trace}: unexpected shutdown exit code {other}"),
            }
        }
    }
}
