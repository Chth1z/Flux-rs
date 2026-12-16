//! Pure configuration planning, cross-domain diagnostics, dirty-flag tracking,
//! and shutdown-drain timing for [`crate::reactor`].
//!
//! Kept strictly free of epoll, sockets, and subprocess supervision so policy
//! compilation, FakeIP/bypass validation, and lifecycle helper invariants can
//! be reasoned about and unit-tested independently.

use std::time::{Duration, Instant};

use flux_core::config::FluxConfig;
use flux_core::engine_config::{self, Value};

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
    Engine = 3,
}

impl ErrorSlot {
    pub const ALL: [Self; 4] = [
        Self::Capability,
        Self::Policy,
        Self::Dataplane,
        Self::Engine,
    ];
}

/// Unified per-domain diagnostics replacing scattered error/warning fields.
#[derive(Debug, Default)]
pub(crate) struct DomainDiagnostics {
    pub capability_error: Option<(String, Option<String>)>,
    pub policy_error: Option<(String, Option<String>)>,
    pub dataplane_error: Option<(String, Option<String>)>,
    pub engine_error: Option<(String, Option<String>)>,
    pub probe_warnings: Vec<String>,
    pub config_warnings: Vec<String>,
}

impl DomainDiagnostics {
    pub fn slot(&self, slot: ErrorSlot) -> &Option<(String, Option<String>)> {
        match slot {
            ErrorSlot::Capability => &self.capability_error,
            ErrorSlot::Policy => &self.policy_error,
            ErrorSlot::Dataplane => &self.dataplane_error,
            ErrorSlot::Engine => &self.engine_error,
        }
    }

    pub fn status_error(&self) -> Option<&str> {
        ErrorSlot::ALL
            .into_iter()
            .find_map(|slot| self.slot(slot).as_ref().map(|(token, _)| token.as_str()))
    }

    pub fn clear_on_disable(&mut self, preserve_dataplane: bool) {
        self.capability_error = None;
        self.policy_error = None;
        if !preserve_dataplane {
            self.dataplane_error = None;
        }
        self.engine_error = None;
        self.config_warnings.clear();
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
        if self.engine_error.as_ref().is_some_and(|(t, _)| {
            matches!(
                t.as_str(),
                "flux_config_invalid"
                    | "engine_config_invalid"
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
    pub policy_retry_available: bool,
}

impl Default for DirtyFlags {
    fn default() -> Self {
        Self {
            reload: false,
            policy: false,
            engine_config: false,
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
            "capture_all_off: [network] wifi and cellular are both false; selected apps bypass Wi-Fi and cellular (other/downstream uplinks remain proxied)"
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

/// Compiles and validates `config/sing-box.json` against `flux`.
pub(crate) fn compile_engine_config(
    layout: &Layout,
    flux: &FluxConfig,
) -> Result<Value, (String, Option<String>)> {
    checks::compile_engine_candidate(layout, Some(flux))
}

/// Single canonical FakeIP/bypass cross-domain guard against the active engine
/// configuration (preventing a policy-only reload from silently routing the
/// running engine's FakeIP range Direct, `docs/spec/control.md`).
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
) {
    diag.config_warnings = current_policy
        .map(|policy| policy.warnings.clone())
        .unwrap_or_default();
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
            engine_error: Some(("engine_exited:1".into(), None)),
            config_warnings: vec!["w1".into()],
            ..DomainDiagnostics::default()
        };
        diag.clear_on_disable(true);
        assert!(diag.capability_error.is_none());
        assert!(diag.policy_error.is_none());
        assert!(diag.engine_error.is_none());
        assert!(diag.config_warnings.is_empty());
        assert_eq!(diag.status_error(), Some("withdraw_incomplete"));

        diag.clear_on_disable(false);
        assert_eq!(diag.status_error(), None);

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
}
