//! Strictly read-only status projection and `module.prop` rendering (§24.1, §27.1.3).
//!
//! Separated from [`crate::reactor`] so status formatting, root-manager
//! metadata sanitization, and atomic `module.prop` updates stay isolated from
//! epoll event mutation and reconciliation state.

use std::fs;

use flux_core::config::ListMode;
use flux_core::control_wire::{
    counter_hints, Counters, EngineStatus, PolicyCounts, Response, RootManagerStatus, Traffic,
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

/// Renders the §27.1.3 `module.prop` `description=` live status suffix.
pub(crate) fn module_prop_line(
    view: CommittedView,
    traffic: Traffic,
    withdraw_pending: bool,
    diag: &DomainDiagnostics,
    engine: &EngineSupervisor,
    current_policy: Option<&PolicyCandidate>,
) -> String {
    let error = diag.status_error();
    match view.display {
        // The wording is §27.1.3's, character for character.
        DisplayKind::Stopping => {
            if withdraw_pending && traffic == Traffic::Held {
                let token = error.unwrap_or("withdraw_incomplete");
                format!("🤯 [FAILED] {token} · 选中的应用已断网")
            } else {
                "🤔 [STOPPING] 正在停止".into()
            }
        }
        DisplayKind::Stopped => "😴 [STOPPED] 已停用".into(),
        DisplayKind::Paused => "😴 [PAUSED] 当前 Wi-Fi 不符合启用条件".into(),
        DisplayKind::Failed => {
            let token = error.expect("Failed implies token");
            if traffic == Traffic::Held {
                format!("🤯 [FAILED] {token} · 选中的应用已断网")
            } else {
                format!("🤯 [FAILED] {token}")
            }
        }
        DisplayKind::Starting => "🤔 [STARTING] 正在应用配置".into(),
        DisplayKind::Running => {
            let child = engine.child().expect("Running implies engine");
            let selection = current_policy
                .map(|policy| {
                    let (mode, list) = match policy.flux.apps_mode {
                        ListMode::Whitelist => ("白名单", "选择清单"),
                        ListMode::Blacklist => ("黑名单", "排除清单"),
                    };
                    format!("{mode} · {list} {} 项", policy.flux.apps.len())
                })
                .unwrap_or_default();
            let mut line = format!("🥰 [RUNNING] PID: {} · {selection}", child.pid);
            if let Some(error) = error {
                line.push_str(&format!(" · 上次更新: {error}"));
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
            effective_config: Some(child.effective.display().to_string()),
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
}
