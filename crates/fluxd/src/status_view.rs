//! Strictly read-only status projection and `module.prop` rendering (§24.1, §27.1.3).
//!
//! Separated from [`crate::reactor`] so status formatting, root-manager
//! metadata sanitization, and atomic `module.prop` updates stay isolated from
//! epoll event mutation and reconciliation state.

use std::fs;

use flux_core::config::{CaptureConfig, ListMode};
use flux_core::control_wire::{
    counter_hints, Counters, EngineStatus, PolicyCounts, Response, RootManagerStatus, Traffic,
    UplinkStatus,
};
use flux_core::runtime::{CommittedView, DisplayKind};
use flux_core::snapshot::Presence;

use crate::converge::{DomainDiagnostics, PolicyCandidate};
use crate::engine_fsm::EngineSupervisor;
use crate::layout::{self, Layout};
use crate::packages::PrivateDnsCache;
use crate::ssid::SsidMonitor;

/// Borrowed immutable runtime snapshot consumed by [`build_status`].
pub(crate) struct StatusInputs<'a> {
    pub layout: &'a Layout,
    pub engine: &'a EngineSupervisor,
    pub dataplane: &'a crate::dataplane::Manager,
    pub ssid: &'a SsidMonitor,
    pub diag: &'a DomainDiagnostics,
    pub current_policy: Option<&'a PolicyCandidate>,
    pub root_manager: &'a RootManagerStatus,
    pub view: CommittedView,
    pub traffic: Traffic,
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

fn human_error(token: &str) -> std::borrow::Cow<'static, str> {
    use std::borrow::Cow;
    match token {
        "flux_config_invalid" => Cow::Borrowed("invalid config"),
        "flux_config_unreadable" => Cow::Borrowed("config unreadable"),
        "engine_config_unfilled" => Cow::Borrowed("no nodes configured"),
        "engine_config_invalid" => Cow::Borrowed("invalid template"),
        "engine_check_failed" => Cow::Borrowed("engine check failed"),
        "engine_check_timed_out" => Cow::Borrowed("engine check timed out"),
        "engine_start_failed" => Cow::Borrowed("engine start failed"),
        "engine_not_ready" => Cow::Borrowed("engine not ready"),
        "subscription_empty" => Cow::Borrowed("no nodes in subscription"),
        "subscription_cache_missing" => Cow::Borrowed("waiting for subscription"),
        "withdraw_incomplete" => Cow::Borrowed("teardown incomplete"),
        "capability_missing" => Cow::Borrowed("unsupported kernel"),
        t if t == "engine_exited" || t.starts_with("engine_exited:") => {
            Cow::Borrowed("engine exited")
        }
        t if t.starts_with("subscription_fetch_failed") => {
            Cow::Borrowed("subscription fetch failed")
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
        + diag.source_warnings.len()
        + ssid_warnings
        + usize::from(private_dns_warning)
}

/// Renders the §27.1.3 `module.prop` `description=` live status suffix.
///
/// Strict invariant grammar on every state:
/// `<emoji> [<STATE>] <traffic> · <detail>` (plus optional trailing
/// ` · <note>` on `RUNNING`). `<traffic>` is always `proxied`, `held`, or
/// `direct` in slot 1.
#[allow(clippy::too_many_arguments)]
pub(crate) fn module_prop_line(
    view: CommittedView,
    traffic: Traffic,
    withdraw_pending: bool,
    diag: &DomainDiagnostics,
    current_policy: Option<&PolicyCandidate>,
    selected: u32,
    capture: CaptureConfig,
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
                format!("🤔 [STOPPING] {t} · shutting down")
            }
        }
        DisplayKind::Stopped => format!("😴 [DISABLED] {t} · module disabled"),
        DisplayKind::Paused => format!("😴 [PAUSED] {t} · Wi-Fi excluded"),
        DisplayKind::Failed => {
            if traffic == Traffic::Direct && error == Some("engine_config_unfilled") {
                "🥱 [IDLE] direct · no nodes configured".into()
            } else {
                let token = error.expect("Failed implies token");
                if traffic == Traffic::Held {
                    format!("🤯 [ERROR] held · {} (apps offline)", human_error(token))
                } else {
                    format!("🤯 [ERROR] {t} · {}", human_error(token))
                }
            }
        }
        DisplayKind::Starting => {
            if traffic == Traffic::Held {
                "🤔 [STARTING] held · reloading".into()
            } else {
                format!("🤔 [STARTING] {t} · applying config")
            }
        }
        DisplayKind::Running => {
            if !uplinks.is_empty() && uplinks.iter().all(|u| !u.admitted) {
                let reason = if !capture.wifi && !capture.cellular {
                    "network disabled"
                } else if uplinks.iter().all(|u| u.class == "wifi") && !capture.wifi {
                    "Wi-Fi disabled"
                } else if uplinks.iter().all(|u| u.class == "cellular") && !capture.cellular {
                    "cellular disabled"
                } else {
                    "no active uplink"
                };
                return format!("😴 [PAUSED] {t} · {reason}");
            }
            let app_word = if selected == 1 { "app" } else { "apps" };
            let (mode, excl) = current_policy.map_or((ListMode::Blacklist, 0), |policy| {
                (policy.flux.apps_mode, policy.flux.apps.len())
            });
            let selection = match mode {
                ListMode::Whitelist => format!("whitelist ({selected} {app_word})"),
                ListMode::Blacklist => {
                    format!("blacklist ({excl} excluded, {selected} {app_word})")
                }
            };
            let mut line = format!("🥰 [RUNNING] {t} · {selection}");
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
/// it changed since the last write (§27.1.3).
pub(crate) fn sync_module_prop(layout: &Layout, cache: &mut Option<String>, status: String) {
    if cache.as_deref() == Some(status.as_str()) {
        return;
    }
    let path = layout.module_prop();
    let Ok(current) = fs::read_to_string(&path) else {
        return;
    };
    let updated = flux_core::version::module_prop_with_status(&current, &status);
    if updated != current && layout::write_atomic(&path, updated.as_bytes(), 0o644, true).is_err() {
        return;
    }
    *cache = Some(status);
}

/// Builds the §24.1 status response from committed runtime facts.
pub(crate) fn build_status(
    inputs: StatusInputs<'_>,
    private_dns: &mut PrivateDnsCache,
    ok: bool,
) -> Response {
    let disabled = inputs.layout.disabled();
    let state = inputs.view.state;
    let engine_status = if inputs.view.engine_running {
        let child = inputs.engine.child().expect("engine_running implies child");
        EngineStatus {
            running: true,
            pid: Some(child.pid as u32),
            sockets_verified: child.sockets_verified,
            effective_config: None,
        }
    } else {
        EngineStatus {
            running: false,
            pid: None,
            sockets_verified: 0,
            effective_config: None,
        }
    };

    let mut warnings = Vec::new();
    match inputs.layout.disable_presence() {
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
                warnings.extend(inputs.dataplane.status().warnings.iter().cloned());
            }
        }
        Presence::Unreadable => {
            warnings.push(format!(
                "switch unreadable: {} could not be observed; capture is not enabled",
                inputs.layout.disable_file().display()
            ));
        }
        Presence::Absent => {
            warnings.extend(inputs.dataplane.status().warnings.iter().cloned());
            warnings.extend(inputs.diag.probe_warnings.iter().cloned());
        }
    }
    inputs.diag.push_error_details(&mut warnings);
    warnings.extend(inputs.ssid.warnings(disabled));
    warnings.extend(inputs.diag.config_warnings.iter().cloned());
    warnings.extend(inputs.diag.source_warnings.iter().cloned());
    if !disabled {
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
    let hints = counter_hints(state, &counters);

    let dataplane = inputs.dataplane.status();
    let policy = PolicyCounts {
        apps_mode: inputs
            .current_policy
            .map_or(ListMode::Blacklist, |policy| policy.flux.apps_mode),
        cidr_mode: dataplane.cidr_mode,
        selected: dataplane.selected,
        uid_ranges: dataplane.uid_ranges,
        cidrs_v4: dataplane.cidrs_v4,
        cidrs_v6: dataplane.cidrs_v6,
        self_addresses: dataplane.self_addresses,
    };

    Response {
        ok,
        version: flux_core::VERSION.to_string(),
        state,
        traffic: inputs.traffic,
        generation: inputs.engine.generations.committed(),
        backoff_seconds: inputs.backoff_seconds,
        root_manager: inputs.root_manager.clone(),
        engine: engine_status,
        policy,
        ssid: inputs.ssid.status(),
        capture: dataplane.capture,
        uplinks: dataplane.uplinks.clone(),
        counters,
        warnings,
        hints,
        last_error: if inputs.ssid.is_paused() && !inputs.withdraw_pending {
            None
        } else {
            inputs.diag.status_error().map(str::to_string)
        },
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
        use flux_core::config::FluxConfig;
        use flux_core::control_wire::State;

        let view = |display| CommittedView {
            state: State::Active,
            display,
            engine_running: matches!(display, DisplayKind::Running),
        };
        let policy_with = |toml_src: &[u8]| PolicyCandidate {
            flux: FluxConfig::parse(toml_src).unwrap(),
            desired: crate::dataplane::Policy {
                uid_ranges: Vec::new(),
                cidr_mode: ListMode::Blacklist,
                cidrs_v4: Vec::new(),
                cidrs_v6: Vec::new(),
                capture: CaptureConfig::default(),
            },
            warnings: Vec::new(),
        };
        let uplink = |class: &str, admitted: bool| UplinkStatus {
            family: "ipv4".into(),
            ifindex: 1,
            name: "wlan0".into(),
            class: class.into(),
            admitted,
        };
        let diag = DomainDiagnostics::default();
        let bl = policy_with(b"[apps]\nmode = 'blacklist'\nlist = ['com.a']\n");
        let wl = policy_with(b"[apps]\nmode = 'whitelist'\nlist = ['com.a']\n");
        let on = CaptureConfig {
            wifi: true,
            cellular: true,
        };

        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                false,
                &diag,
                Some(&bl),
                9999,
                on,
                &[],
                0
            ),
            "🥰 [RUNNING] proxied · blacklist (1 excluded, 9999 apps)"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                false,
                &diag,
                Some(&wl),
                1,
                on,
                &[],
                1
            ),
            "🥰 [RUNNING] proxied · whitelist (1 app) · 1 warning"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                false,
                &diag,
                Some(&wl),
                2,
                on,
                &[],
                3
            ),
            "🥰 [RUNNING] proxied · whitelist (2 apps) · 3 warnings"
        );
        let diag_err = DomainDiagnostics {
            policy_error: Some(("flux_config_invalid".into(), None)),
            ..Default::default()
        };
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Proxied,
                false,
                &diag_err,
                Some(&wl),
                2,
                on,
                &[],
                2
            ),
            "🥰 [RUNNING] proxied · whitelist (2 apps) · reload failed: invalid config"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                false,
                &diag,
                Some(&wl),
                2,
                CaptureConfig {
                    wifi: false,
                    cellular: false
                },
                &[uplink("wifi", false)],
                0
            ),
            "😴 [PAUSED] direct · network disabled"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                false,
                &diag,
                Some(&wl),
                2,
                CaptureConfig {
                    wifi: false,
                    cellular: true
                },
                &[uplink("wifi", false)],
                0
            ),
            "😴 [PAUSED] direct · Wi-Fi disabled"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                false,
                &diag,
                Some(&wl),
                2,
                CaptureConfig {
                    wifi: true,
                    cellular: false
                },
                &[uplink("cellular", false)],
                0
            ),
            "😴 [PAUSED] direct · cellular disabled"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Running),
                Traffic::Direct,
                false,
                &diag,
                Some(&wl),
                2,
                on,
                &[uplink("other", false)],
                0
            ),
            "😴 [PAUSED] direct · no active uplink"
        );
        let diag_unfilled = DomainDiagnostics {
            engine_error: Some(("engine_config_unfilled".into(), None)),
            ..Default::default()
        };
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Failed),
                Traffic::Direct,
                false,
                &diag_unfilled,
                None,
                0,
                on,
                &[],
                0
            ),
            "🥱 [IDLE] direct · no nodes configured"
        );
        let diag_exit = DomainDiagnostics {
            engine_error: Some(("engine_exited:signal=9".into(), None)),
            ..Default::default()
        };
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Failed),
                Traffic::Held,
                false,
                &diag_exit,
                None,
                0,
                on,
                &[],
                0
            ),
            "🤯 [ERROR] held · engine exited (apps offline)"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Failed),
                Traffic::Direct,
                false,
                &diag_err,
                None,
                0,
                on,
                &[],
                0
            ),
            "🤯 [ERROR] direct · invalid config"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Starting),
                Traffic::Held,
                false,
                &diag,
                None,
                0,
                on,
                &[],
                0
            ),
            "🤔 [STARTING] held · reloading"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Starting),
                Traffic::Direct,
                false,
                &diag,
                None,
                0,
                on,
                &[],
                0
            ),
            "🤔 [STARTING] direct · applying config"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Paused),
                Traffic::Direct,
                false,
                &diag,
                None,
                0,
                on,
                &[],
                0
            ),
            "😴 [PAUSED] direct · Wi-Fi excluded"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Stopping),
                Traffic::Held,
                true,
                &diag,
                None,
                0,
                on,
                &[],
                0
            ),
            "🤯 [ERROR] held · teardown incomplete (apps offline)"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Stopping),
                Traffic::Direct,
                false,
                &diag,
                None,
                0,
                on,
                &[],
                0
            ),
            "🤔 [STOPPING] direct · shutting down"
        );
        assert_eq!(
            module_prop_line(
                view(DisplayKind::Stopped),
                Traffic::Direct,
                false,
                &diag,
                None,
                0,
                on,
                &[],
                0
            ),
            "😴 [DISABLED] direct · module disabled"
        );
        assert_eq!(
            human_error("subscription_fetch_failed:dns"),
            "subscription fetch failed"
        );
        assert_eq!(human_error("some_custom_token"), "some custom token");
    }
}
