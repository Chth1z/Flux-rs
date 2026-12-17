//! Strictly read-only status projection and `module.prop` rendering (`docs/spec/interaction.md`).
//!
//! Separated from [`crate::reactor`] so status formatting, root-manager
//! metadata sanitization, and atomic `module.prop` updates stay isolated from
//! epoll event mutation and reconciliation state.

use flux_core::config::NetworkPolicy;
use flux_core::control_wire::{
    counter_hints, Counters, EngineStatus, PolicyCounts, Response, RootManagerStatus, Traffic,
    UplinkStatus,
};
use flux_core::runtime::{CommittedView, DisplayKind};
use flux_core::selector::AppSelectionSummary;
use flux_core::snapshot::Presence;

use crate::converge::DomainDiagnostics;
use crate::engine_fsm::EngineSupervisor;
use crate::layout::{self, Layout};
use crate::packages::PrivateDnsCache;
use crate::ssid::SsidMonitor;

/// Why the daemon is currently in [`DisplayKind::Stopping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoppingReason {
    Disabling,
    Pausing,
    ShuttingDown,
    Reloading,
}

impl StoppingReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Disabling => "disabling",
            Self::Pausing => "pausing",
            Self::ShuttingDown => "shutting down",
            Self::Reloading => "stopping engine",
        }
    }
}

/// Borrowed immutable runtime snapshot consumed by [`build_status`].
pub(crate) struct StatusInputs<'a> {
    pub layout: &'a Layout,
    pub disable_presence: Presence,
    pub engine: &'a EngineSupervisor,
    pub dataplane: &'a crate::dataplane::Manager,
    pub ssid: &'a SsidMonitor,
    pub diag: &'a DomainDiagnostics,
    pub root_manager: &'a RootManagerStatus,
    pub view: CommittedView,
    pub traffic: Traffic,
    pub counter_baseline: Counters,
    pub backoff_seconds: u64,
    pub withdraw_pending: bool,
}

fn traffic_word(traffic: Traffic) -> &'static str {
    match traffic {
        Traffic::Proxied => "proxied",
        Traffic::Held => "held",
        Traffic::Direct => "direct",
    }
}

/// Warning emitted whenever kernel policy withdrawal could not finish cleanly
/// (`docs/spec/failures.md`).
const WITHDRAW_PENDING_WARNING: &str =
    "withdraw_pending: kernel rules or floor routes could not be cleared yet; retrying";

fn human_error(token: &str) -> std::borrow::Cow<'static, str> {
    use std::borrow::Cow;
    match token {
        "flux_config_invalid" => Cow::Borrowed("invalid config"),
        "flux_config_unreadable" => Cow::Borrowed("config unreadable"),
        "engine_config_missing" => Cow::Borrowed("missing sing-box.json"),
        "engine_config_invalid" => Cow::Borrowed("invalid sing-box.json"),
        "engine_check_failed" => Cow::Borrowed("engine check failed"),
        "engine_check_timeout" => Cow::Borrowed("engine check timed out"),
        "engine_spawn_failed" => Cow::Borrowed("engine start failed"),
        "withdraw_incomplete" => Cow::Borrowed("teardown incomplete"),
        "capability_missing" => Cow::Borrowed("unsupported kernel"),
        "fakeip_bypass_overlap" => Cow::Borrowed("FakeIP bypass conflict"),
        "selector_empty_after_resolve" => Cow::Borrowed("no apps matched"),
        "netns_mismatch" => Cow::Borrowed("wrong network namespace"),
        t if t.starts_with("unsupported_page_size:") => Cow::Borrowed("unsupported page size"),
        t if t == "engine_not_ready" || t.starts_with("engine_not_ready:") => {
            Cow::Borrowed("engine not ready")
        }
        t if t == "engine_exited" || t.starts_with("engine_exited:") => {
            Cow::Borrowed("engine exited")
        }
        other => Cow::Owned(other.replace('_', " ")),
    }
}

/// Counts user-visible warnings for `module.prop` (excluding `disabled:` info
/// notices and error details).
pub(crate) fn active_warning_count(
    disabled: bool,
    dataplane_warnings: usize,
    diag: &DomainDiagnostics,
    ssid_warnings: usize,
    private_dns_warning: bool,
) -> usize {
    if disabled {
        return 0;
    }
    dataplane_warnings
        + diag.probe_warnings.len()
        + diag.config_warnings.len()
        + ssid_warnings
        + usize::from(private_dns_warning)
}

/// Renders the `module.prop` `description=` live status suffix (`docs/spec/interaction.md`).
///
/// Strict invariant grammar on every state:
/// `<emoji> [<STATE>] <traffic> · <detail>` (plus optional trailing
/// ` · <note>` on `RUNNING`). `<traffic>` is always `proxied`, `held`, or
/// `direct` in slot 1.
#[allow(clippy::too_many_arguments)]
pub(crate) fn module_prop_line(
    view: CommittedView,
    traffic: Traffic,
    disable_presence: Presence,
    stopping_reason: StoppingReason,
    ssid_whitelist: bool,
    withdraw_pending: bool,
    unconfigured: bool,
    diag: &DomainDiagnostics,
    selection: AppSelectionSummary,
    network: NetworkPolicy,
    uplinks: &[UplinkStatus],
    warning_count: usize,
) -> String {
    let t = traffic_word(traffic);
    let error = diag.status_error();
    match view.display {
        DisplayKind::Stopping => {
            if withdraw_pending && traffic == Traffic::Held {
                let token = error.unwrap_or("withdraw_incomplete");
                format!("🤯 [ERROR] held · {} (apps offline)", human_error(token))
            } else {
                format!("🤔 [STOPPING] {t} · {}", stopping_reason.as_str())
            }
        }
        DisplayKind::Disabled => {
            if disable_presence == Presence::Unreadable {
                format!("🤯 [ERROR] {t} · switch unreadable")
            } else {
                format!("😴 [DISABLED] {t} · module disabled")
            }
        }
        DisplayKind::Stopped => format!("😴 [STOPPED] {t} · daemon stopped"),
        DisplayKind::Paused => {
            if ssid_whitelist {
                format!("😴 [PAUSED] {t} · Wi-Fi not in whitelist")
            } else {
                format!("😴 [PAUSED] {t} · Wi-Fi excluded")
            }
        }
        DisplayKind::Failed => {
            let token = error.unwrap_or("unknown_error");
            if traffic == Traffic::Held {
                format!("🤯 [ERROR] held · {} (apps offline)", human_error(token))
            } else {
                format!("🤯 [ERROR] {t} · {}", human_error(token))
            }
        }
        DisplayKind::Starting => {
            if unconfigured && traffic == Traffic::Direct {
                "🥱 [IDLE] direct · not configured".into()
            } else if traffic == Traffic::Held {
                "🤔 [STARTING] held · reloading".into()
            } else {
                format!("🤔 [STARTING] {t} · applying config")
            }
        }
        DisplayKind::Running => {
            if !uplinks.is_empty() && uplinks.iter().all(|u| !u.admitted) {
                let reason = if !network.wifi && !network.cellular {
                    "network disabled"
                } else if uplinks.iter().all(|u| u.class == "wifi") && !network.wifi {
                    "Wi-Fi disabled"
                } else if uplinks.iter().all(|u| u.class == "cellular") && !network.cellular {
                    "cellular disabled"
                } else {
                    "network excluded"
                };
                return format!("😴 [PAUSED] {t} · {reason}");
            }
            if uplinks.is_empty() {
                return format!("🥱 [IDLE] {t} · no active uplink");
            }
            if selection.uid_slots() == 0 && traffic == Traffic::Direct {
                return "🥱 [IDLE] direct · no apps selected".into();
            }
            let selection_text = match selection {
                AppSelectionSummary::Whitelist {
                    matched_apps: 1, ..
                } => "whitelist (1 app)".to_string(),
                AppSelectionSummary::Whitelist { matched_apps, .. } => {
                    format!("whitelist ({matched_apps} apps)")
                }
                AppSelectionSummary::Blacklist {
                    excluded_apps: 0, ..
                } => "blacklist (all apps)".to_string(),
                AppSelectionSummary::Blacklist { excluded_apps, .. } => {
                    format!("blacklist ({excluded_apps} excluded)")
                }
            };
            let mut line = format!("🥰 [RUNNING] {t} · {selection_text}");
            if let Some(error) = error {
                line.push_str(&format!(" · reload failed: {}", human_error(error)));
            } else if warning_count > 0 {
                let word = if warning_count == 1 {
                    "warning"
                } else {
                    "warnings"
                };
                line.push_str(&format!(" · {warning_count} {word}"));
            }
            line
        }
    }
}

/// Atomically mirrors `status` into `module.prop`'s `description=` line when
/// it changed since the last write (`docs/spec/interaction.md`).
pub(crate) fn sync_module_prop(layout: &Layout, cache: &mut Option<String>, status: String) {
    if cache.as_deref() == Some(status.as_str()) {
        return;
    }
    let path = layout.module_prop();
    let Ok(bytes) = layout::read_capped(&path, 64 * 1024) else {
        return;
    };
    let Ok(current) = String::from_utf8(bytes) else {
        return;
    };
    let updated = flux_core::version::module_prop_with_status(&current, &status);
    if updated != current && layout::write_atomic(&path, updated.as_bytes(), 0o644, true).is_err() {
        return;
    }
    *cache = Some(status);
}

/// Builds the structured status response from committed runtime facts (`docs/spec/interaction.md`).
pub(crate) fn build_status(
    inputs: StatusInputs<'_>,
    private_dns: &mut PrivateDnsCache,
    ok: bool,
) -> Response {
    let disable_presence = inputs.disable_presence;
    let disabled = !matches!(disable_presence, Presence::Absent);
    let state = inputs.view.state;
    let engine_status = match (inputs.view.engine_running, inputs.engine.child()) {
        (true, Some(child)) => EngineStatus::Running {
            pid: child.pid as u32,
            sockets_verified: child.sockets_verified,
        },
        _ => EngineStatus::Stopped,
    };

    let dataplane = inputs.dataplane.status();
    let mut warnings = Vec::new();
    match disable_presence {
        Presence::Present => {
            warnings.push(format!(
                "disabled: the switch file {} exists; `fluxd enable` removes it",
                inputs.layout.disable_file().display()
            ));
            if !inputs.engine.is_idle() {
                warnings.push(
                    "disable is pending: the engine has not confirmed termination".to_string(),
                );
            }
            if inputs.withdraw_pending {
                warnings.extend(dataplane.warnings.iter().cloned());
            }
        }
        Presence::Unreadable => {
            warnings.push(format!(
                "switch unreadable: {} could not be observed; capture is not enabled",
                inputs.layout.disable_file().display()
            ));
            if !inputs.engine.is_idle() {
                warnings.push(
                    "disable is pending: the engine has not confirmed termination".to_string(),
                );
            }
            if inputs.withdraw_pending {
                warnings.extend(dataplane.warnings.iter().cloned());
            }
        }
        Presence::Absent => {
            warnings.extend(dataplane.warnings.iter().cloned());
            warnings.extend(inputs.diag.probe_warnings.iter().cloned());
        }
    }
    if inputs.withdraw_pending && !warnings.iter().any(|w| w == WITHDRAW_PENDING_WARNING) {
        warnings.push(WITHDRAW_PENDING_WARNING.to_string());
    }

    let suppress_errors = (disabled || inputs.ssid.is_paused()) && !inputs.withdraw_pending;
    if !suppress_errors {
        if disabled || inputs.ssid.is_paused() {
            if let Some((_, Some(detail))) = &inputs.diag.dataplane_error {
                if !warnings.iter().any(|existing| existing == detail) {
                    warnings.push(detail.clone());
                }
            }
        } else {
            inputs.diag.push_error_details(&mut warnings);
        }
    }
    warnings.extend(inputs.ssid.warnings(disabled));
    if !disabled {
        warnings.extend(inputs.diag.config_warnings.iter().cloned());
        if let Some(warning) = private_dns.warning() {
            warnings.push(warning);
        }
    }

    let counters = match inputs.dataplane.counters() {
        Ok(counters) => counters,
        Err(error) => {
            warnings.push(format!("counter read failed: {error}"));
            Counters::default()
        }
    };
    let delta = counters.saturating_sub(inputs.counter_baseline);
    let hints = counter_hints(inputs.traffic, &delta);

    let policy = PolicyCounts {
        selection: dataplane.selection,
        cidr_mode: dataplane.cidr_mode,
        uid_ranges: dataplane.uid_ranges,
        cidrs_v4: dataplane.cidrs_v4,
        cidrs_v6: dataplane.cidrs_v6,
        self_addresses: dataplane.self_addresses,
    };

    let last_error = if suppress_errors {
        None
    } else if disabled || inputs.ssid.is_paused() {
        inputs
            .diag
            .dataplane_error
            .as_ref()
            .map(|(token, _)| token.clone())
            .or_else(|| Some("withdraw_incomplete".to_string()))
    } else {
        inputs.diag.status_error().map(str::to_string)
    };

    let ui_available = matches!(engine_status, EngineStatus::Running { .. })
        && inputs
            .engine
            .current_user()
            .is_some_and(crate::checks::has_loopback_clash_api);

    Response {
        ok,
        version: flux_core::VERSION.to_string(),
        state,
        traffic: inputs.traffic,
        generation: inputs.engine.generations.committed(),
        backoff_seconds: inputs.backoff_seconds,
        root_manager: inputs.root_manager.clone(),
        engine: engine_status,
        ui_available,
        policy,
        ssid: inputs.ssid.status(),
        network: dataplane.network,
        uplinks: dataplane.uplinks.clone(),
        counters,
        warnings,
        hints,
        last_error,
    }
}

pub(crate) fn root_manager_from_env() -> RootManagerStatus {
    let name = clean_manager_value(std::env::var("FLUX_ROOT_MANAGER").ok(), "unknown");
    let name = match name.as_str() {
        "magisk" | "kernelsu" | "apatch" => name,
        _ => "unknown".to_string(),
    };
    let version = clean_manager_value(std::env::var("FLUX_ROOT_MANAGER_VERSION").ok(), "unknown");
    let runtime_mode = if name == "kernelsu" {
        let mode = clean_manager_value(std::env::var("FLUX_ROOT_MANAGER_MODE").ok(), "unknown");
        match mode.as_str() {
            "built-in" | "lkm" | "late-load" => mode,
            _ => "unknown".to_string(),
        }
    } else {
        "n/a".to_string()
    };
    RootManagerStatus {
        name,
        version,
        runtime_mode,
    }
}

fn clean_manager_value(value: Option<String>, fallback: &str) -> String {
    value
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 64
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
                })
        })
        .unwrap_or_else(|| fallback.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manager_metadata_rejects_control_characters_and_unbounded_values() {
        assert_eq!(
            clean_manager_value(Some("1.2.3".into()), "unknown"),
            "1.2.3"
        );
        assert_eq!(
            clean_manager_value(Some("bad\nvalue".into()), "unknown"),
            "unknown"
        );
        assert_eq!(
            clean_manager_value(Some("x".repeat(65)), "unknown"),
            "unknown"
        );
    }

    #[test]
    fn module_prop_line_follows_strict_grammar_across_all_states() {
        use flux_core::control_wire::State;

        let view = |display| CommittedView {
            state: match display {
                DisplayKind::Running => State::Active,
                DisplayKind::Disabled => State::Disabled,
                _ => State::Inactive,
            },
            display,
            engine_running: matches!(display, DisplayKind::Running),
        };
        let uplink = |class: &str, admitted: bool| UplinkStatus {
            family: "ipv4".into(),
            ifindex: 1,
            name: "wlan0".into(),
            class: class.into(),
            admitted,
        };
        let diag = DomainDiagnostics::default();
        let on = NetworkPolicy {
            wifi: true,
            cellular: true,
        };
        let active_wifi = [uplink("wifi", true)];
        let bl_all = AppSelectionSummary::Blacklist {
            excluded_apps: 0,
            uid_slots: 20_000,
        };
        let bl_one = AppSelectionSummary::Blacklist {
            excluded_apps: 1,
            uid_slots: 19_998,
        };
        let wl_zero = AppSelectionSummary::Whitelist {
            matched_apps: 0,
            uid_slots: 0,
        };
        let wl_one = AppSelectionSummary::Whitelist {
            matched_apps: 1,
            uid_slots: 2,
        };
        let wl_seventeen = AppSelectionSummary::Whitelist {
            matched_apps: 17,
            uid_slots: 34,
        };

        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                bl_all,
                on,
                &active_wifi,
                0,
            ),
            "🥰 [RUNNING] proxied · blacklist (all apps)"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                bl_one,
                on,
                &active_wifi,
                0,
            ),
            "🥰 [RUNNING] proxied · blacklist (1 excluded)"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_one,
                on,
                &active_wifi,
                1,
            ),
            "🥰 [RUNNING] proxied · whitelist (1 app) · 1 warning"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_seventeen,
                on,
                &active_wifi,
                3,
            ),
            "🥰 [RUNNING] proxied · whitelist (17 apps) · 3 warnings"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Held,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_seventeen,
                on,
                &[],
                0,
            ),
            "🥱 [IDLE] held · no active uplink"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_zero,
                on,
                &active_wifi,
                1,
            ),
            "🥱 [IDLE] direct · no apps selected"
        );

        let diag_err = DomainDiagnostics {
            policy_error: Some(("flux_config_invalid".into(), None)),
            ..Default::default()
        };
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag_err,
                wl_seventeen,
                on,
                &active_wifi,
                2,
            ),
            "🥰 [RUNNING] proxied · whitelist (17 apps) · reload failed: invalid config"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_seventeen,
                NetworkPolicy {
                    wifi: false,
                    cellular: false,
                },
                &[uplink("wifi", false)],
                0,
            ),
            "😴 [PAUSED] direct · network disabled"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_seventeen,
                NetworkPolicy {
                    wifi: false,
                    cellular: true,
                },
                &[uplink("wifi", false)],
                0,
            ),
            "😴 [PAUSED] direct · Wi-Fi disabled"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_seventeen,
                NetworkPolicy {
                    wifi: true,
                    cellular: false,
                },
                &[uplink("cellular", false)],
                0,
            ),
            "😴 [PAUSED] direct · cellular disabled"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_seventeen,
                on,
                &[uplink("other", false)],
                0,
            ),
            "😴 [PAUSED] direct · network excluded"
        );

        assert_eq!(
            module_prop_line(
                view(DisplayKind::Starting),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                true,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "🥱 [IDLE] direct · not configured"
        );
        let diag_missing = DomainDiagnostics {
            engine_compile_error: Some(("engine_config_missing".into(), None)),
            ..Default::default()
        };
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Failed),
                Traffic::Held,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag_missing,
                bl_all,
                on,
                &[],
                0,
            ),
            "🤯 [ERROR] held · missing sing-box.json (apps offline)"
        );
        let diag_exit = DomainDiagnostics {
            engine_runtime_error: Some(("engine_exited:signal=9".into(), None)),
            ..Default::default()
        };
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Failed),
                Traffic::Held,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag_exit,
                bl_all,
                on,
                &[],
                0,
            ),
            "🤯 [ERROR] held · engine exited (apps offline)"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Failed),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag_err,
                bl_all,
                on,
                &[],
                0,
            ),
            "🤯 [ERROR] direct · invalid config"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Starting),
                Traffic::Held,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "🤔 [STARTING] held · reloading"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Starting),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "🤔 [STARTING] direct · applying config"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Paused),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Pausing,
                false,
                false,
                false,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "😴 [PAUSED] direct · Wi-Fi excluded"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Paused),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::Pausing,
                true,
                false,
                false,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "😴 [PAUSED] direct · Wi-Fi not in whitelist"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Stopping),
                Traffic::Held,
                Presence::Present,
                StoppingReason::Disabling,
                false,
                true,
                false,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "🤯 [ERROR] held · teardown incomplete (apps offline)"
        );
        for (reason, expected) in [
            (
                StoppingReason::Disabling,
                "🤔 [STOPPING] direct · disabling",
            ),
            (StoppingReason::Pausing, "🤔 [STOPPING] direct · pausing"),
            (
                StoppingReason::ShuttingDown,
                "🤔 [STOPPING] direct · shutting down",
            ),
            (
                StoppingReason::Reloading,
                "🤔 [STOPPING] direct · stopping engine",
            ),
        ] {
            assert_eq!(
                module_prop_line(
                    view(DisplayKind::Stopping),
                    Traffic::Direct,
                    Presence::Absent,
                    reason,
                    false,
                    false,
                    false,
                    &diag,
                    bl_all,
                    on,
                    &[],
                    0,
                ),
                expected
            );
        }
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Disabled),
                Traffic::Direct,
                Presence::Present,
                StoppingReason::Disabling,
                false,
                false,
                false,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "😴 [DISABLED] direct · module disabled"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Disabled),
                Traffic::Direct,
                Presence::Unreadable,
                StoppingReason::Disabling,
                false,
                false,
                false,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "🤯 [ERROR] direct · switch unreadable"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Stopped),
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::ShuttingDown,
                false,
                false,
                false,
                &diag,
                bl_all,
                on,
                &[],
                0,
            ),
            "😴 [STOPPED] direct · daemon stopped"
        );
        assert_eq!(
            human_error("engine_check_timeout"),
            "engine check timed out"
        );
        assert_eq!(human_error("engine_spawn_failed"), "engine start failed");
        assert_eq!(
            human_error("engine_not_ready:2/4 sockets"),
            "engine not ready"
        );
        assert_eq!(
            human_error("engine_config_missing"),
            "missing sing-box.json"
        );
        assert_eq!(
            human_error("engine_config_invalid"),
            "invalid sing-box.json"
        );
        assert_eq!(human_error("some_custom_token"), "some custom token");
    }

    #[test]
    fn real_producer_resolution_and_edge_states_render_honest_module_prop() {
        use flux_core::config::FluxConfig;
        use flux_core::runtime::{project, Observation, Phase};
        use flux_core::selector::PackageIndex;
        use std::fmt::Write as _;

        let mut pkg_text = String::from("android 1000 0 /data/system default none 0\n");
        let mut wl_entries = Vec::new();
        for i in 0..17u32 {
            let pkg = format!("com.example.app{i}");
            let app_id = 10_100 + i;
            let _ = writeln!(
                pkg_text,
                "{pkg} {app_id} 0 /data/user/0/{pkg} default none 0"
            );
            wl_entries.push(format!("\"{pkg}\""));
        }
        let index = PackageIndex::parse(&pkg_text);
        let active_wifi = [UplinkStatus {
            family: "ipv4".into(),
            ifindex: 1,
            name: "wlan0".into(),
            class: "wifi".into(),
            admitted: true,
        }];
        let diag = DomainDiagnostics::default();
        let active_view = project(
            Phase::observe(Observation {
                disable_present: false,
                shutdown: false,
                ssid_paused: false,
                stopping: false,
                withdraw_pending: false,
                engine_present: true,
                steering: true,
                awaiting_commit: false,
                convergence_busy: false,
            }),
            None,
        );

        // 17-package whitelist across user 0 + 95 -> 17 apps, 68 UID slots (incl. SDK sandboxes).
        let wl_toml = format!(
            "[apps]\nmode = \"whitelist\"\nlist = [{}]\n",
            wl_entries.join(", ")
        );
        let wl_cfg = FluxConfig::parse(wl_toml.as_bytes()).unwrap();
        let wl_resolved = wl_cfg.resolve_apps(&index, &[0, 95]).unwrap();
        assert_eq!(wl_resolved.summary.uid_slots(), 68);
        assert_eq!(wl_resolved.summary.app_count(), 17);
        let wl_policy = crate::dataplane::Policy {
            uid_ranges: wl_resolved.ranges,
            selection: wl_resolved.summary,
            cidr_mode: wl_cfg.cidr_mode,
            cidrs_v4: wl_cfg.bypass_v4,
            cidrs_v6: wl_cfg.bypass_v6,
            network: wl_cfg.network,
        };
        assert_eq!(wl_policy.selected_uid_count(), 68);
        let wl_traffic = Traffic::of(
            active_view.state,
            true,
            Some(wl_policy.selected_uid_count()),
            &active_wifi,
        );
        assert_eq!(wl_traffic, Traffic::Proxied);
        assert_eq!(
            module_prop_line(
                active_view,
                wl_traffic,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_policy.selection,
                wl_policy.network,
                &active_wifi,
                0,
            ),
            "🥰 [RUNNING] proxied · whitelist (17 apps)"
        );

        // Blacklist: 2 valid + 1 uninstalled + duplicate pkg + 0:pkg + inactive 99:pkg + system 1000.
        let bl_toml = b"[apps]\nmode = \"blacklist\"\nlist = [\
            \"com.example.app0\", \"0:com.example.app0\", \
            \"com.example.app1\", \"com.example.missing\", \
            \"99:com.example.app2\", \"android\"\
        ]\n";
        let bl_cfg = FluxConfig::parse(bl_toml).unwrap();
        let bl_resolved = bl_cfg.resolve_apps(&index, &[0, 95]).unwrap();
        assert_eq!(bl_resolved.summary.app_count(), 2);
        assert_eq!(bl_resolved.summary.uid_slots(), 39_992);
        let bl_policy = crate::dataplane::Policy {
            uid_ranges: bl_resolved.ranges,
            selection: bl_resolved.summary,
            cidr_mode: bl_cfg.cidr_mode,
            cidrs_v4: bl_cfg.bypass_v4,
            cidrs_v6: bl_cfg.bypass_v6,
            network: bl_cfg.network,
        };
        assert_eq!(bl_policy.selected_uid_count(), 39_992);
        let bl_traffic = Traffic::of(
            active_view.state,
            true,
            Some(bl_policy.selected_uid_count()),
            &active_wifi,
        );
        assert_eq!(
            module_prop_line(
                active_view,
                bl_traffic,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                bl_policy.selection,
                bl_policy.network,
                &active_wifi,
                0,
            ),
            "🥰 [RUNNING] proxied · blacklist (2 excluded)"
        );

        // Airplane mode: Active with no uplinks -> Traffic::Held, IDLE no active uplink.
        let airplane_traffic = Traffic::of(active_view.state, true, Some(34), &[]);
        assert_eq!(airplane_traffic, Traffic::Held);
        assert_eq!(
            module_prop_line(
                active_view,
                airplane_traffic,
                Presence::Absent,
                StoppingReason::Reloading,
                false,
                false,
                false,
                &diag,
                wl_policy.selection,
                wl_policy.network,
                &[],
                0,
            ),
            "🥱 [IDLE] held · no active uplink"
        );

        // Presence::Unreadable: direct when clean, held when withdraw_pending.
        let disabled_view = project(Phase::Disabled, None);
        assert_eq!(
            module_prop_line(
                disabled_view,
                Traffic::Direct,
                Presence::Unreadable,
                StoppingReason::Disabling,
                false,
                false,
                false,
                &diag,
                bl_policy.selection,
                bl_policy.network,
                &active_wifi,
                0,
            ),
            "🤯 [ERROR] direct · switch unreadable"
        );
        assert_eq!(
            module_prop_line(
                disabled_view,
                Traffic::Held,
                Presence::Unreadable,
                StoppingReason::Disabling,
                false,
                true,
                false,
                &diag,
                bl_policy.selection,
                bl_policy.network,
                &active_wifi,
                0,
            ),
            "🤯 [ERROR] held · switch unreadable"
        );

        // DisplayKind::Stopped via Phase::Shutdown.
        let stopped_view = project(Phase::Shutdown, None);
        assert_eq!(stopped_view.display, DisplayKind::Stopped);
        assert_eq!(
            module_prop_line(
                stopped_view,
                Traffic::Direct,
                Presence::Absent,
                StoppingReason::ShuttingDown,
                false,
                false,
                false,
                &diag,
                bl_policy.selection,
                bl_policy.network,
                &[],
                0,
            ),
            "😴 [STOPPED] direct · daemon stopped"
        );
    }
}
