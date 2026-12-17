//! Read-only configuration and capability checks.
//!
//! One shared implementation behind two front doors: the `fluxd check` CLI
//! (full check, including a real `sing-box check -c` run) and the daemon's
//! `check` op (quick check — no subprocess, so a control request can never
//! occupy the reactor for the engine-check deadline).
//!
//! Nothing here mutates anything or writes to disk: the engine check passes
//! the effective config over a sealed anonymous memfd.

use std::io::{self, Read};
use std::path::Path;

use crate::configuration::describe_flux_error;
use flux_core::admission::UidRange;
use flux_core::cidr::{Ipv4Cidr, Ipv6Cidr, PRIVATE_PREFIXES};
use flux_core::config::{ConfigError, FluxConfig, ListMode};
use flux_core::engine_config::{self, EngineParams, Value, MAX_ENGINE_CONFIG_BYTES};
use flux_core::selector::{AppSelectionSummary, PackageIndex};

use crate::engine_process::{self as engine, EngineSpec};
use crate::layout::{read_capped, Layout};

/// Canonical warning emitted when `route.rules` lacks a `hijack-dns` action.
pub(crate) const NO_HIJACK_DNS_WARNING: &str =
    "no hijack-dns rule in route.rules; port 53 queries may not be intercepted";

/// Canonical warning emitted when one or more outbounds disable TLS certificate verification.
pub(crate) fn insecure_tls_warning(count: usize) -> String {
    format!(
        "insecure_tls:{count} outbound(s) have tls.insecure = true (TLS certificate verification disabled)"
    )
}

/// Canonical warning emitted when `[network]` disables both Wi-Fi and cellular capture.
const CAPTURE_ALL_OFF_WARNING: &str =
    "capture_all_off: [network] wifi and cellular are both false; selected apps bypass Wi-Fi and cellular (other/downstream uplinks remain proxied)";

/// Typed classification for `compile_engine_candidate` failures so callers
/// never string-match error tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompileErrorKind {
    Missing,
    FakeIpOverlap,
    Other,
}

/// Structured error returned by [`compile_engine_candidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompileError {
    pub kind: CompileErrorKind,
    pub token: String,
    pub detail: Option<String>,
}

/// Canonical policy-level advisory warnings derived from `flux.toml`.
pub(crate) fn policy_warnings(flux: &FluxConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    if !flux.network.wifi && !flux.network.cellular {
        warnings.push(CAPTURE_ALL_OFF_WARNING.to_string());
    }
    warnings
}

/// Canonical steady-state advisory warnings derived from `sing-box.json`
/// (shared between `fluxd check` and `converge::refresh_config_warnings`).
pub(crate) fn engine_config_warnings(flux: Option<&FluxConfig>, user: &Value) -> Vec<String> {
    let mut warnings = sing_box_warnings(user);
    if !engine_config::has_dns_hijack_rule(user) {
        warnings.push(NO_HIJACK_DNS_WARNING.to_string());
    }
    let insecure_count = engine_config::count_insecure_tls_outbounds(user);
    if insecure_count > 0 {
        warnings.push(insecure_tls_warning(insecure_count));
    }
    if let Some(flux) = flux {
        warnings.extend(private_space_warning(flux, user));
    }
    warnings
}

/// Resolved app ranges + active user IDs reused by `check_vpn_providers` so
/// `full_check` never resolves `packages.list` or scans active users twice.
struct ResolvedAppsForCheck {
    ranges: Vec<UidRange>,
    users: Vec<u32>,
}

struct CheckedFlux {
    flux: FluxConfig,
    resolved: Option<ResolvedAppsForCheck>,
}
/// The findings of one check pass. `errors` non-empty means the check failed
/// (CLI exit code non-zero, `ok=false` on the wire); `warnings` never fail it.
#[derive(Debug, Default)]
pub struct CheckReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// The full check: everything [`quick_check`] covers plus a real
/// `sing-box check -c` subprocess run against the in-memory effective config
/// and the best-effort `BIND_VPN_SERVICE` advisory query.
/// CLI-only; the daemon must use [`quick_check_cached`].
pub fn full_check(layout: &Layout, spec: &EngineSpec) -> CheckReport {
    full_check_with_dump(layout, spec).0
}

/// Like [`full_check`], also returning the effective engine JSON (with
/// `cache_file.path` completed and injected tproxy inbounds) for `check --dump`.
pub fn full_check_with_dump(
    layout: &Layout,
    spec: &EngineSpec,
) -> (CheckReport, Option<serde_json::Value>) {
    full_check_with_dump_and_engine(layout, spec, None)
}

/// Like [`full_check_with_dump`], optionally validating an alternate candidate
/// `sing-box` JSONC path (`fluxd check --sing-box <path>`) against `layout`'s
/// `flux.toml` and engine binary without modifying `config/sing-box.json`.
pub fn full_check_with_dump_and_engine(
    layout: &Layout,
    spec: &EngineSpec,
    sing_box_override: Option<&Path>,
) -> (CheckReport, Option<serde_json::Value>) {
    let mut packages = crate::packages::PackagesCache::default();
    let (mut report, checked_flux, effective) = quick_check_inner(
        layout,
        spec,
        None,
        Some(&mut packages),
        None,
        sing_box_override,
    );
    let effective = run_engine_check(spec, effective, &mut report);
    check_vpn_providers(checked_flux.as_ref(), &mut packages, &mut report);
    (report, effective)
}

/// The bounded-time check: `flux.toml`, `packages.list` resolution,
/// `sing-box.json` validation and structural constraints, clash_api hardening
/// (`docs/spec/interaction.md`), Binder-free Private DNS detection, engine
/// binary presence, and whether this kernel accepts the data plane. No
/// subprocesses.
#[allow(dead_code)]
pub fn quick_check(layout: &Layout, spec: &EngineSpec) -> CheckReport {
    quick_check_inner(layout, spec, None, None, None, None).0
}

/// Like [`quick_check`], reusing the caller's stat-cached `packages.list` and
/// Private DNS readers, and substituting `cached_probe` warnings instead of
/// running `Manager::probe()` when `Some`.
pub fn quick_check_cached(
    layout: &Layout,
    spec: &EngineSpec,
    cached_probe: Option<&[String]>,
    packages: &mut crate::packages::PackagesCache,
    private_dns: &mut crate::packages::PrivateDnsCache,
) -> CheckReport {
    quick_check_inner(
        layout,
        spec,
        cached_probe,
        Some(packages),
        Some(private_dns),
        None,
    )
    .0
}

fn quick_check_inner(
    layout: &Layout,
    spec: &EngineSpec,
    cached_probe: Option<&[String]>,
    packages: Option<&mut crate::packages::PackagesCache>,
    private_dns: Option<&mut crate::packages::PrivateDnsCache>,
    sing_box_override: Option<&Path>,
) -> (CheckReport, Option<CheckedFlux>, Option<serde_json::Value>) {
    let mut report = CheckReport::default();
    let checked_flux = check_flux_toml(layout, packages, &mut report);
    let effective = check_sing_box_json(
        layout,
        checked_flux.as_ref().map(|c| &c.flux),
        sing_box_override,
        &mut report,
    );
    let dns_warning = match private_dns {
        Some(cache) => cache.warning(),
        None => crate::packages::private_dns_warning(),
    };
    if let Some(warning) = dns_warning {
        report.warnings.push(warning);
    }
    if let Err((token, detail)) = check_engine_binary(&spec.binary) {
        report.errors.push(format!("{token}: {detail}"));
    }
    match cached_probe {
        Some(warnings) => report.warnings.extend(warnings.iter().cloned()),
        None => check_kernel(&mut report),
    }
    (report, checked_flux, effective)
}

/// Best-effort advisory check for selected packages declaring
/// `BIND_VPN_SERVICE` (`docs/spec/interaction.md`). Runs at most one bounded
/// `cmd package` subprocess and degrades silently to nothing on any error.
fn check_vpn_providers(
    checked: Option<&CheckedFlux>,
    packages: &mut crate::packages::PackagesCache,
    report: &mut CheckReport,
) {
    let Some(resolved) = checked.and_then(|c| c.resolved.as_ref()) else {
        return;
    };
    if resolved.ranges.is_empty() {
        return;
    }
    let Ok(index) = packages.index() else {
        return;
    };
    let vpn_services = crate::packages::query_vpn_service_packages(&resolved.users);
    if vpn_services.is_empty() {
        return;
    }
    report
        .warnings
        .extend(flux_core::android::vpn_provider_warnings(
            &resolved.ranges,
            index,
            &vpn_services,
        ));
}

/// Verifies the engine binary exists and, when it is an ELF image, that every
/// `PT_LOAD` segment satisfies both `p_align >= page_size` and
/// `(p_offset % page_size) == (p_vaddr % page_size)` for the running kernel's
/// `sysconf(_SC_PAGESIZE)` (Decision 6A, `docs/spec/contract.md`).
pub fn check_engine_binary(binary: &Path) -> Result<(), (String, String)> {
    const INITIAL_READ: usize = 64 * 1024;
    const MAX_HEADER_READ: usize = 4 * 1024 * 1024;

    let mut file = match std::fs::File::open(binary) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err((
                format!("engine_binary_missing:{}", binary.display()),
                format!("{} does not exist", binary.display()),
            ));
        }
        Err(error) => {
            return Err((
                "engine_binary_unreadable".to_string(),
                format!("{}: {error}", binary.display()),
            ));
        }
    };

    let mut header = Vec::new();
    if let Err(error) = file
        .by_ref()
        .take(INITIAL_READ as u64)
        .read_to_end(&mut header)
    {
        return Err((
            "engine_binary_unreadable".to_string(),
            format!("{}: {error}", binary.display()),
        ));
    }
    if cfg!(debug_assertions) && header.starts_with(b"#!") {
        return Ok(());
    }
    if !header.starts_with(b"\x7fELF") {
        return Err((
            "engine_binary_invalid".to_string(),
            format!("{} is not an ELF64 executable", binary.display()),
        ));
    }

    // SAFETY: sysconf has no preconditions.
    let raw_page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = u64::try_from(raw_page_size).unwrap_or(0);
    match flux_core::elf::supports_page_size(&header, page_size) {
        Ok(true) => Ok(()),
        Err(ref detail) if detail.ends_with("out of bounds") && header.len() == INITIAL_READ => {
            // An unusual ELF placed its program header table past 64 KiB;
            // extend up to `MAX_HEADER_READ` and delegate parsing to `flux_core::elf`.
            let extra = (MAX_HEADER_READ - header.len()) as u64;
            if let Err(error) = file.take(extra).read_to_end(&mut header) {
                return Err((
                    "engine_binary_unreadable".to_string(),
                    format!("{}: {error}", binary.display()),
                ));
            }
            check_elf_for_page_size(&header, page_size, binary)
        }
        _ => check_elf_for_page_size(&header, page_size, binary),
    }
}

fn check_elf_for_page_size(
    header: &[u8],
    page_size: u64,
    binary: &Path,
) -> Result<(), (String, String)> {
    match flux_core::elf::supports_page_size(header, page_size) {
        Ok(true) => Ok(()),
        Ok(false) => Err((
            format!("unsupported_page_size:{page_size}"),
            format!(
                "{} ELF PT_LOAD alignment/congruence does not support {page_size}-byte pages",
                binary.display()
            ),
        )),
        Err(detail) => Err((
            "engine_binary_invalid".to_string(),
            format!("{}: {detail}", binary.display()),
        )),
    }
}

fn check_flux_toml(
    layout: &Layout,
    packages: Option<&mut crate::packages::PackagesCache>,
    report: &mut CheckReport,
) -> Option<CheckedFlux> {
    let config = match crate::configuration::load(layout) {
        Ok(config) => config,
        Err((token, detail)) => {
            report
                .errors
                .push(format!("{token}: {}", detail.unwrap_or_default()));
            return None;
        }
    };
    report.warnings.extend(policy_warnings(&config));
    let resolution = resolve_app_policy_detailed(&config, packages);
    let resolved = match resolution {
        Ok((ranges, _selection, warnings, users)) => {
            report.warnings.extend(warnings);
            Some(ResolvedAppsForCheck { ranges, users })
        }
        Err((token, Some(detail))) => {
            report.errors.push(format!("{token}: {detail}"));
            None
        }
        Err((token, None)) => {
            report.errors.push(token);
            None
        }
    };
    Some(CheckedFlux {
        flux: config,
        resolved,
    })
}

/// Proves this kernel accepts the full data plane without mutating `init_net`.
///
/// Without root nothing can be proven either way, so that is a warning — a
/// development host must still be able to check a configuration.
fn check_kernel(report: &mut CheckReport) {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        report
            .warnings
            .push("kernel_unchecked: the data plane can only be probed as root".to_string());
        return;
    }
    match crate::dataplane::Manager::probe() {
        Ok(probe) => report.warnings.extend(probe.warnings),
        Err(error) => {
            report
                .errors
                .push(format!("{}: {}", error.code, error.detail));
        }
    }
}

/// Resolved UID ranges, human selection summary, and non-fatal warnings, or a `(token, detail)` error.
pub type AppPolicyResolution =
    Result<(Vec<UidRange>, AppSelectionSummary, Vec<String>), (String, Option<String>)>;

fn empty_whitelist_resolution() -> AppPolicyResolution {
    Ok((
        Vec::new(),
        AppSelectionSummary::Whitelist {
            matched_apps: 0,
            uid_slots: 0,
        },
        vec!["flux.toml selects no apps: nothing will be proxied".to_string()],
    ))
}

/// Resolves `[apps]` into canonical kernel UID ranges and non-fatal warnings
/// using `/data/system/packages.list` and active Android user IDs (Decisions
/// 2A & 4A). Shared by `fluxd check` and the daemon reactor so both enforce
/// identical multi-user and missing-package semantics.
#[allow(dead_code)]
pub fn resolve_app_policy(flux: &FluxConfig) -> AppPolicyResolution {
    resolve_app_policy_detailed(flux, None).map(|(r, s, w, _)| (r, s, w))
}

/// Like [`resolve_app_policy`], reusing a stat-cached
/// [`crate::packages::PackagesCache`] on the reactor thread so non-package
/// `flux.toml` edits pay one `stat(2)` instead of reparsing `packages.list`.
pub fn resolve_app_policy_with_cache(
    flux: &FluxConfig,
    packages: &mut crate::packages::PackagesCache,
) -> AppPolicyResolution {
    resolve_app_policy_detailed(flux, Some(packages)).map(|(r, s, w, _)| (r, s, w))
}

type DetailedAppResolution =
    Result<(Vec<UidRange>, AppSelectionSummary, Vec<String>, Vec<u32>), (String, Option<String>)>;

fn resolve_app_policy_detailed(
    flux: &FluxConfig,
    packages: Option<&mut crate::packages::PackagesCache>,
) -> DetailedAppResolution {
    if flux.apps_mode == ListMode::Whitelist && flux.apps.is_empty() {
        let (ranges, summary, warnings) = empty_whitelist_resolution()?;
        return Ok((ranges, summary, warnings, Vec::new()));
    }
    let active_users = crate::packages::active_users();
    match packages {
        Some(cache) => {
            let index = cache
                .index()
                .map_err(|e| ("packages_list_unreadable".to_string(), Some(e.to_string())))?;
            resolve_app_policy_with_index_detailed(flux, index, &active_users)
        }
        None => {
            let text = crate::packages::read()
                .map_err(|e| ("packages_list_unreadable".to_string(), Some(e.to_string())))?;
            let index = PackageIndex::parse(&text);
            resolve_app_policy_with_index_detailed(flux, &index, &active_users)
        }
    }
}

#[cfg(test)]
fn resolve_app_policy_from(
    flux: &FluxConfig,
    packages_text: &str,
    active_users: &[u32],
) -> AppPolicyResolution {
    if flux.apps_mode == ListMode::Whitelist && flux.apps.is_empty() {
        return empty_whitelist_resolution();
    }
    let index = PackageIndex::parse(packages_text);
    resolve_app_policy_with_index_detailed(flux, &index, active_users).map(|(r, s, w, _)| (r, s, w))
}

fn resolve_app_policy_with_index_detailed(
    flux: &FluxConfig,
    index: &PackageIndex,
    active_users: &[u32],
) -> DetailedAppResolution {
    if flux.apps_mode == ListMode::Whitelist && flux.apps.is_empty() {
        let (ranges, summary, warnings) = empty_whitelist_resolution()?;
        return Ok((ranges, summary, warnings, Vec::new()));
    }
    let resolved = flux.resolve_apps(index, active_users).map_err(|error| {
        let token = match error {
            ConfigError::NoSelectableApps => "selector_empty_after_resolve",
            ConfigError::Selector(_) => "selector_invalid",
            _ => "flux_config_invalid",
        };
        (token.to_string(), Some(describe_flux_error(&error)))
    })?;
    let effect = match flux.apps_mode {
        ListMode::Whitelist => "proxied together",
        ListMode::Blacklist => "excluded together",
    };
    let warnings = resolved
        .warnings
        .iter()
        .map(|warning| warning.render(effect))
        .collect();
    Ok((resolved.ranges, resolved.summary, warnings, resolved.users))
}

/// Reads and validates `config/sing-box.json`, verifying UTF-8, JSONC,
/// `cache_file.path` completion, `build_effective` structural invariants, and
/// `fakeip` capture policy (`docs/spec/engine.md`).
///
/// Shared by both `fluxd check` and `reactor::reconcile` so `ArmGate` and CLI
/// checks can never disagree on whether a candidate is legal.
pub(crate) fn compile_engine_candidate(
    layout: &Layout,
    flux: Option<&FluxConfig>,
) -> Result<Value, CompileError> {
    compile_engine_pair(layout, flux, None).map(|(user, _effective)| user)
}

fn compile_engine_pair(
    layout: &Layout,
    flux: Option<&FluxConfig>,
    sing_box_override: Option<&Path>,
) -> Result<(Value, Value), CompileError> {
    let default_path;
    let path = match sing_box_override {
        Some(override_path) => override_path,
        None => {
            default_path = layout.sing_box_json();
            default_path.as_path()
        }
    };
    let bytes = match read_capped(path, MAX_ENGINE_CONFIG_BYTES + 1) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CompileError {
                kind: CompileErrorKind::Missing,
                token: "engine_config_missing".to_string(),
                detail: Some(format!("{} does not exist", path.display())),
            });
        }
        Err(e) => {
            return Err(CompileError {
                kind: CompileErrorKind::Other,
                token: format!(
                    "engine_config_unreadable:{}",
                    e.raw_os_error()
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| format!("{:?}", e.kind()))
                ),
                detail: Some(format!(
                    "sing-box.json unreadable: {e} ({})",
                    path.display()
                )),
            });
        }
    };
    if bytes.len() > MAX_ENGINE_CONFIG_BYTES {
        return Err(CompileError {
            kind: CompileErrorKind::Other,
            token: "engine_config_too_large".to_string(),
            detail: Some(format!("{} exceeds the 8 MiB limit", path.display())),
        });
    }
    let text = String::from_utf8(bytes).map_err(|_| CompileError {
        kind: CompileErrorKind::Other,
        token: "engine_config_invalid".to_string(),
        detail: Some("sing-box.json is not UTF-8".to_string()),
    })?;
    let mut user = engine_config::parse_jsonc(&text).map_err(|e| CompileError {
        kind: CompileErrorKind::Other,
        token: "engine_config_invalid".to_string(),
        detail: Some(format!("sing-box.json: {e}")),
    })?;

    engine_config::complete_cache_path(&mut user, &layout.engine_cache().to_string_lossy());

    // Enforce structural constraints (no user-supplied inbounds,
    // non-empty outbounds, no reserved inbound tags) BEFORE ArmGate or
    // `sing-box check -c`.
    let dummy_params = EngineParams {
        generation: 0,
        port_v4: flux_core::engine_config::LISTEN_PORT_MIN,
        port_v6: flux_core::engine_config::LISTEN_PORT_MIN + 1,
    };
    let effective =
        engine_config::build_effective(&user, &dummy_params).map_err(|e| CompileError {
            kind: CompileErrorKind::Other,
            token: "engine_config_invalid".to_string(),
            detail: Some(engine::describe_config_error(&e)),
        })?;

    if let Some(flux) = flux {
        if let Err(error) = validate_fakeip_bypass(flux, &user) {
            return Err(CompileError {
                kind: CompileErrorKind::FakeIpOverlap,
                token: "fakeip_bypass_overlap".to_string(),
                detail: Some(error),
            });
        }
    }

    Ok((user, effective))
}

fn check_sing_box_json(
    layout: &Layout,
    flux: Option<&FluxConfig>,
    sing_box_override: Option<&Path>,
    report: &mut CheckReport,
) -> Option<serde_json::Value> {
    let (user, effective) = match compile_engine_pair(layout, flux, sing_box_override) {
        Ok(pair) => pair,
        Err(err) => {
            match err.detail {
                Some(detail) => report.errors.push(format!("{}: {detail}", err.token)),
                None => report.errors.push(err.token),
            }
            return None;
        }
    };
    report.warnings.extend(engine_config_warnings(flux, &user));
    Some(effective)
}

/// Warnings required on both `check` and the normal status surface. These are
/// consequences the user may intentionally accept, so they never invalidate a
/// candidate (`docs/spec/engine.md`).
pub fn sing_box_warnings(user: &serde_json::Value) -> Vec<String> {
    let mut found_mark = false;
    let mut found_bind = false;
    if let Some(outbounds) = user.get("outbounds") {
        visit_json(outbounds, &mut |object| {
            found_mark |= object.contains_key("routing_mark");
            found_bind |= object.contains_key("bind_interface");
        });
    }
    let mut warnings = Vec::new();
    if found_mark {
        warnings.push(
            "outbound routing_mark is user-controlled: Android may interpret it as a netId/fwmark and reject the route"
                .to_string(),
        );
    }
    if found_bind {
        warnings.push(
            "outbound bind_interface is user-controlled: it may not preserve the selected app's Android network identity"
                .to_string(),
        );
    }
    let (controller, _, secret) = clash_api_settings(user);
    if let Some(controller) = controller {
        if secret.is_none_or(str::is_empty) {
            warnings.push(
                "clash_api_secret_missing: clash_api secret is empty: any app on this device can reconfigure the proxy. Set experimental.clash_api.secret in config/sing-box.json."
                    .to_string(),
            );
        }
        let loopback = crate::parse_controller(controller)
            .is_some_and(|(host, _)| crate::is_loopback_controller(&host));
        if !loopback {
            warnings.push(format!(
                "clash_api_not_loopback: clash_api listens on {controller}, not loopback: \
                 the control port is reachable from the network. Use 127.0.0.1:<port> \
                 unless that is what you want."
            ));
        }
    }
    warnings
}

/// Reads `experimental.clash_api.{external_controller,external_ui,secret}`
/// using `sing-box`'s case-insensitive `EqualFold` and Go duplicate-struct
/// merge semantics (later matching keys override earlier ones).
pub(crate) fn clash_api_settings(user: &Value) -> (Option<&str>, Option<&str>, Option<&str>) {
    let (mut controller, mut ui, mut secret) = (None, None, None);
    let Some(top) = user.as_object() else {
        return (None, None, None);
    };
    for exp in engine_config::iter_field(top, "experimental").filter_map(Value::as_object) {
        for clash in engine_config::iter_field(exp, "clash_api").filter_map(Value::as_object) {
            let last_non_null = |key: &'static str| {
                engine_config::iter_field(clash, key)
                    .filter(|v| !v.is_null())
                    .last()
            };
            if let Some(v) = last_non_null("external_controller") {
                controller = v.as_str().map(str::trim).filter(|s| !s.is_empty());
            }
            if let Some(v) = last_non_null("external_ui") {
                ui = v.as_str().map(str::trim).filter(|s| !s.is_empty());
            }
            if let Some(v) = last_non_null("secret") {
                secret = v.as_str();
            }
        }
    }
    (controller, ui, secret)
}

/// Returns `true` iff `user` configures a valid loopback
/// `experimental.clash_api.external_controller` (using the same parser and
/// loopback predicate as `sing_box_warnings` and `fluxd ui-url`).
pub(crate) fn has_loopback_clash_api(user: &Value) -> bool {
    let (controller, _, _) = clash_api_settings(user);
    controller
        .and_then(crate::parse_controller)
        .is_some_and(|(host, _)| crate::is_loopback_controller(&host))
}

/// What becomes of private address space, when the configuration hands it to
/// an engine that has no rule about it.
///
/// Private space is direct only where `[cidr]` lists it, as the shipped
/// default does (`docs/spec/control.md`). Off that list it is a destination like any other
/// and the engine's rules decide; the shipped example sends it direct. A
/// config that never mentions it sends it wherever `route.final` points,
/// which is a consequence the user may want and should be told of.
pub fn private_space_warning(flux: &FluxConfig, user: &serde_json::Value) -> Option<String> {
    if flux.cidr_mode != ListMode::Blacklist {
        return None;
    }
    let agg_v4 = flux_core::cidr::aggregate_v4(&flux.bypass_v4);
    let agg_v6 = flux_core::cidr::aggregate_v6(&flux.bypass_v6);
    let direct =
        PRIVATE_PREFIXES.iter().all(
            |text| match (Ipv4Cidr::parse(text), Ipv6Cidr::parse(text)) {
                (Ok(private), _) => agg_v4.iter().any(|listed| listed.contains_prefix(&private)),
                (_, Ok(private)) => agg_v6.iter().any(|listed| listed.contains_prefix(&private)),
                _ => true,
            },
        );
    if direct || engine_config::has_private_rule(user) {
        return None;
    }
    Some(
        "private_follows_final: private address space is not listed as direct in [cidr] and \
         sing-box.json has no ip_is_private rule; a selected app's local-network traffic \
         follows the engine's final outbound"
            .to_string(),
    )
}

/// Cross-file FakeIP capture constraint (`docs/spec/engine.md`). A fakeip
/// address is meaningful only if Flux captures it: reserved and blacklisted
/// prefixes may not overlap it, and a `[cidr]` whitelist must fully cover it.
pub fn validate_fakeip_bypass(flux: &FluxConfig, user: &serde_json::Value) -> Result<(), String> {
    use flux_core::engine_config::{FakeIpError, FakeIpMode};

    engine_config::validate_fakeip_captured(
        user,
        flux.cidr_mode,
        &flux.bypass_v4,
        &flux.bypass_v6,
        FakeIpMode::MaskedRuntime,
    )
    .map_err(|err| match err {
        FakeIpError::NonStringRange { field } => {
            format!("invalid fakeip {field} (expected string)")
        }
        FakeIpError::InvalidCidr { field, raw, .. } => {
            format!("invalid fakeip {field} `{raw}`")
        }
        FakeIpError::OverlapV4 { fake, direct, .. } => {
            format!("{fake} intersects {direct}")
        }
        FakeIpError::OverlapV6 { fake, direct, .. } => {
            let hint = if Ipv6Cidr::parse("fc00::/7").is_ok_and(|ula| ula.contains_prefix(&direct))
            {
                " (hint: use a non-ULA range such as 2001:db8:f::/48)"
            } else {
                ""
            };
            format!("{fake} intersects {direct}{hint}")
        }
        FakeIpError::UncoveredV4 { fake, .. } => format!(
            "{fake} is not covered by [cidr] whitelist (add {fake} to [cidr] so FakeIP traffic is captured)"
        ),
        FakeIpError::UncoveredV6 { fake, .. } => format!(
            "{fake} is not covered by [cidr] whitelist (add {fake} to [cidr] so FakeIP traffic is captured)"
        ),
    })
}

fn visit_json(
    value: &serde_json::Value,
    visitor: &mut impl FnMut(&serde_json::Map<String, serde_json::Value>),
) {
    match value {
        serde_json::Value::Object(object) => {
            visitor(object);
            for child in object.values() {
                visit_json(child, visitor);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                visit_json(child, visitor);
            }
        }
        _ => {}
    }
}

/// The subprocess half of the full check: serializes the pre-built effective
/// config directly to memory and runs `sing-box check -c` against a sealed
/// memfd (zero disk writes), under the engine-check deadline.
/// Skipped when the prior structural checks already failed (running the engine
/// on known-bad input adds noise, not information).
fn run_engine_check(
    spec: &EngineSpec,
    effective: Option<serde_json::Value>,
    report: &mut CheckReport,
) -> Option<serde_json::Value> {
    if !report.errors.is_empty() || !spec.binary.exists() {
        return None;
    }
    let effective = effective?;
    let bytes = match serde_json::to_vec(&effective) {
        Ok(bytes) => bytes,
        Err(e) => {
            report.errors.push(format!(
                "engine config: cannot serialize effective config: {e}"
            ));
            return None;
        }
    };
    if let Err(e) = engine::run_check_bytes(spec, &bytes) {
        let mut message = format!("engine check: {}", e.token());
        if let Some(detail) = e.detail() {
            message.push_str(&format!(" — {detail}"));
        }
        report.errors.push(message);
    }
    Some(effective)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::Layout;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn tmp_layout(tag: &str) -> Layout {
        let mut dir = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        let pid = unsafe { libc::getpid() };
        dir.push(format!("flux-checks-{tag}-{pid}"));
        let _ = std::fs::remove_dir_all(&dir);
        let layout = Layout::at(dir);
        layout.ensure().unwrap();
        layout
    }

    fn loopback_spec(binary: std::path::PathBuf) -> EngineSpec {
        EngineSpec {
            binary,
            workdir: std::env::temp_dir(),
            listen_v4: Ipv4Addr::LOCALHOST,
            listen_v6: Ipv6Addr::LOCALHOST,
            require_transparent: false,
        }
    }

    #[test]
    fn missing_configs_are_errors() {
        let layout = tmp_layout("missing");
        let spec = loopback_spec(layout.root().join("no-engine"));
        let report = quick_check(&layout, &spec);
        assert!(!report.ok());
        assert!(report
            .errors
            .iter()
            .any(|e| e.starts_with("engine_config_missing")));
        assert!(report
            .errors
            .iter()
            .any(|e| e.starts_with("engine_binary_missing")));
        assert!(report
            .errors
            .iter()
            .any(|error| error.starts_with("flux_config_unreadable")));
        std::fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn empty_outbounds_is_rejected_by_check() {
        let layout = tmp_layout("empty-outbounds");
        std::fs::write(layout.sing_box_json(), r#"{"outbounds":[]}"#).unwrap();
        let mut report = CheckReport::default();
        assert!(check_sing_box_json(&layout, None, None, &mut report).is_none());
        assert!(report
            .errors
            .iter()
            .any(|e| e.starts_with("engine_config_invalid")));
        std::fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn clash_api_hardening_is_a_warning_not_an_error() {
        let layout = tmp_layout("clash");
        std::fs::write(
            layout.flux_toml(),
            "[apps]\nmode = \"whitelist\"\nlist = []\n",
        )
        .unwrap();
        std::fs::write(
            layout.sing_box_json(),
            serde_json::json!({
                "outbounds": [{ "type": "direct", "tag": "DIRECT" }],
                "experimental": { "clash_api": {
                    "external_controller": "0.0.0.0:9090",
                    "secret": ""
                }}
            })
            .to_string(),
        )
        .unwrap();
        let engine = layout.root().join("engine");
        std::fs::write(&engine, "#!/bin/sh\nexit 0\n").unwrap();
        let report = quick_check(&layout, &loopback_spec(engine));
        assert!(report.ok(), "{:?}", report.errors);
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.starts_with("clash_api_secret_missing")));
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.starts_with("clash_api_not_loopback")));
        std::fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn loopback_controller_with_secret_passes() {
        let user = serde_json::json!({
            "experimental": { "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "secret": "s3cr3t"
            }}
        });
        assert!(sing_box_warnings(&user).is_empty());

        for disabled in [
            serde_json::json!({ "experimental": { "clash_api": {} } }),
            serde_json::json!({ "experimental": { "clash_api": { "external_controller": "" } } }),
            serde_json::json!({ "experimental": { "clash_api": { "external_controller": "   ", "secret": "" } } }),
        ] {
            assert!(
                sing_box_warnings(&disabled).is_empty(),
                "disabled clash_api must not warn: {disabled}"
            );
        }
    }

    #[test]
    fn clash_api_controller_warnings_distinguish_loopback_addresses() {
        for controller in ["0.0.0.0:9090", "[::]:9090"] {
            let user = serde_json::json!({
                "experimental": { "clash_api": {
                    "external_controller": controller,
                    "secret": "s3cr3t"
                }}
            });
            let warnings = sing_box_warnings(&user);
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.starts_with("clash_api_not_loopback")),
                "{controller}: {warnings:?}"
            );
        }

        for controller in ["127.0.0.1:9090", "[::1]:9090", "localhost:9090"] {
            let user = serde_json::json!({
                "experimental": { "clash_api": {
                    "external_controller": controller,
                    "secret": "s3cr3t"
                }}
            });
            let warnings = sing_box_warnings(&user);
            assert!(warnings.is_empty(), "{controller}: {warnings:?}");
        }
    }

    #[test]
    fn bad_flux_toml_is_an_error_with_a_hint() {
        let layout = tmp_layout("toml");
        std::fs::write(layout.flux_toml(), "app = [\"org.example\"]\n").unwrap();
        let spec = loopback_spec(layout.root().join("no-engine"));
        let report = quick_check(&layout, &spec);
        assert!(report
            .errors
            .iter()
            .any(|e| e.contains("unknown key `app`") && e.contains("apps")));
        std::fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn missing_referenced_list_is_a_check_error() {
        let layout = tmp_layout("missing-list");
        std::fs::write(
            layout.flux_toml(),
            "[apps]\nmode = \"whitelist\"\nlist = [\"@missing.txt\"]\n",
        )
        .unwrap();
        std::fs::write(
            layout.sing_box_json(),
            "{\"outbounds\": [{\"type\": \"direct\", \"tag\": \"DIRECT\"}]}\n",
        )
        .unwrap();
        let engine = layout.root().join("engine");
        std::fs::write(&engine, "#!/bin/sh\nexit 0\n").unwrap();

        let report = quick_check(&layout, &loopback_spec(engine));
        assert!(report
            .errors
            .iter()
            .any(|error| { error.contains("list file `config/missing.txt` is unreadable") }));
        std::fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn fakeip_ranges_may_not_overlap_fixed_or_user_bypass() {
        let user = serde_json::json!({
            "dns": { "servers": [{
                "type": "fakeip",
                "inet4_range": "198.18.0.0/15",
                "inet6_range": "2001:db8:f::/48"
            }]}
        });
        let flux = FluxConfig::parse(b"[cidr]\nmode = \"blacklist\"\nlist = []").unwrap();
        assert!(validate_fakeip_bypass(&flux, &user).is_ok());

        let overlapping = FluxConfig::parse(
            b"[cidr]\nmode = \"blacklist\"\nlist = [\"198.18.0.0/16\", \"2001:db8:10::/48\"]",
        )
        .unwrap();
        let error = validate_fakeip_bypass(&overlapping, &user).unwrap_err();
        assert!(error.starts_with("198.18.0.0/15"), "{error}");

        // ULA is private, not reserved: a fakeip range inside it collides
        // only where the configuration lists it as direct, which the shipped
        // one does.
        let ula = serde_json::json!({
            "dns": { "servers": [{
                "type": "fakeip", "inet6_range": "fc00::/18"
            }]}
        });
        assert!(validate_fakeip_bypass(&flux, &ula).is_ok());
        let shipped = FluxConfig::parse(include_bytes!("../../../module/flux.toml")).unwrap();
        let error = validate_fakeip_bypass(&shipped, &ula).unwrap_err();
        assert!(error.contains("intersects fc00::/7"), "{error}");
        assert!(error.contains("2001:db8:f::/48"), "{error}");
        assert_eq!(validate_fakeip_bypass(&shipped, &user), Ok(()));

        let wl_missing =
            FluxConfig::parse(b"[cidr]\nmode = \"whitelist\"\nlist = [\"198.18.0.0/15\"]").unwrap();
        let error = validate_fakeip_bypass(&wl_missing, &user).unwrap_err();
        assert!(error.contains("[cidr]"), "{error}");

        let wl_covered = FluxConfig::parse(
            b"[cidr]\nmode = \"whitelist\"\nlist = [\"198.18.0.0/16\", \"198.19.0.0/16\", \"2001:db8:f::/48\"]",
        )
        .unwrap();
        assert_eq!(validate_fakeip_bypass(&wl_covered, &user), Ok(()));
    }

    #[test]
    fn w3_4_legacy_dns_fakeip_and_non_canonical_host_bit_ranges_never_bypass_overlap_check() {
        let shipped = FluxConfig::parse(include_bytes!("../../../module/flux.toml")).unwrap();

        // 1. Legacy sing-box / original-Flux `dns.fakeip` (`enabled: true`).
        let legacy_overlap = serde_json::json!({
            "dns": {
                "fakeip": {
                    "enabled": true,
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "fc00::/18"
                }
            }
        });
        assert!(
            validate_fakeip_bypass(&shipped, &legacy_overlap).is_err(),
            "legacy dns.fakeip overlapping fc00::/7 must be rejected"
        );

        // Disabled legacy `dns.fakeip` (`enabled: false` or omitted) is inactive in sing-box.
        let legacy_disabled = serde_json::json!({
            "dns": {
                "fakeip": {
                    "enabled": false,
                    "inet6_range": "fc00::/18"
                }
            }
        });
        assert!(validate_fakeip_bypass(&shipped, &legacy_disabled).is_ok());

        // 2. Non-canonical host bits (`192.168.1.1/24`, `fc00::1/18`) and uppercase
        // (`FD00::/8`) accepted by Go `netip.ParsePrefix` must NEVER be swallowed by `if let Ok`.
        for bad_v4 in ["192.168.1.1/24", "127.0.0.1/8", "not-a-cidr"] {
            let cfg = serde_json::json!({
                "dns": { "servers": [{ "type": "fakeip", "inet4_range": bad_v4 }] }
            });
            assert!(
                validate_fakeip_bypass(&shipped, &cfg).is_err(),
                "fakeip inet4_range={bad_v4} must not silently pass"
            );
        }
        for bad_v6 in ["fc00::1/18", "FD00::/8", "fe80::1/10", "garbage"] {
            let cfg = serde_json::json!({
                "dns": { "servers": [{ "type": "fakeip", "inet6_range": bad_v6 }] }
            });
            assert!(
                validate_fakeip_bypass(&shipped, &cfg).is_err(),
                "fakeip inet6_range={bad_v6} must not silently pass"
            );
        }
    }

    #[test]
    fn private_space_off_the_direct_list_needs_an_engine_rule_or_a_warning() {
        let ruled = serde_json::json!({ "route": { "rules": [
            { "ip_is_private": true, "outbound": "direct" }
        ]}});
        let unruled = serde_json::json!({ "route": { "rules": [{ "action": "sniff" }] } });
        let shipped = FluxConfig::parse(include_bytes!("../../../module/flux.toml")).unwrap();
        let everything = FluxConfig::parse(b"[cidr]\nmode = \"blacklist\"\nlist = []").unwrap();
        let partly = FluxConfig::parse(
            b"[cidr]\nmode = \"blacklist\"\nlist = [\"192.168.0.0/16\", \"10.0.0.0/8\"]",
        )
        .unwrap();
        let wider = FluxConfig::parse(
            b"[cidr]\nmode = \"blacklist\"\nlist = [\"0.0.0.0/0\", \"fc00::/6\"]",
        )
        .unwrap();
        let whitelist =
            FluxConfig::parse(b"[cidr]\nmode = \"whitelist\"\nlist = [\"198.18.0.0/15\"]").unwrap();

        // Listed as direct, by the shipped prefixes, by wider ones, or by
        // split buddy prefixes whose minimal prefix cover spans private space:
        // the engine never sees it, so its rules do not matter.
        let split_equivalents = FluxConfig::parse(
            b"[cidr]\nmode = \"blacklist\"\nlist = [\"10.0.0.0/9\", \"10.128.0.0/9\", \"172.16.0.0/12\", \"192.168.0.0/16\", \"fc00::/8\", \"fd00::/8\"]",
        )
        .unwrap();
        assert_eq!(private_space_warning(&shipped, &unruled), None);
        assert_eq!(private_space_warning(&wider, &unruled), None);
        assert_eq!(private_space_warning(&split_equivalents, &unruled), None);
        // Handed to an engine that has a rule for it.
        assert_eq!(private_space_warning(&everything, &ruled), None);
        // Handed, wholly or partly, to an engine that has none.
        for flux in [&everything, &partly] {
            let warning = private_space_warning(flux, &unruled).expect("warned");
            assert!(warning.starts_with("private_follows_final:"), "{warning}");
        }
        // A whitelist proxies only what it lists.
        assert_eq!(private_space_warning(&whitelist, &unruled), None);
    }

    #[test]
    fn outbound_mark_and_bind_are_warnings() {
        let user = serde_json::json!({
            "outbounds": [{
                "type": "direct",
                "routing_mark": 123,
                "dialer": { "bind_interface": "rmnet_data0" }
            }]
        });
        let warnings = sing_box_warnings(&user);
        assert_eq!(warnings.len(), 2);
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("routing_mark")));
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("bind_interface")));
    }

    fn minimal_elf64_load(offset: u64, vaddr: u64, align: u64) -> Vec<u8> {
        let mut elf = vec![0u8; 64 + 56];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = &mut elf[64..120];
        ph[0x00..0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        ph[0x08..0x10].copy_from_slice(&offset.to_le_bytes());
        ph[0x10..0x18].copy_from_slice(&vaddr.to_le_bytes());
        ph[0x30..0x38].copy_from_slice(&align.to_le_bytes());
        elf
    }

    #[test]
    fn elf_page_size_check_enforces_alignment_and_congruence() {
        let bin = Path::new("bin/sing-box");
        let ok_16k = minimal_elf64_load(0x4000, 0x10000, 0x4000);
        assert!(check_elf_for_page_size(&ok_16k, 4096, bin).is_ok());
        assert!(check_elf_for_page_size(&ok_16k, 16384, bin).is_ok());

        let only_4k = minimal_elf64_load(0x1000, 0x1000, 0x1000);
        assert!(check_elf_for_page_size(&only_4k, 4096, bin).is_ok());
        let (tok, _) = check_elf_for_page_size(&only_4k, 16384, bin).unwrap_err();
        assert_eq!(tok, "unsupported_page_size:16384");

        // p_align == 16 KiB, but (p_offset % 16 KiB) != (p_vaddr % 16 KiB).
        let bad_congruence = minimal_elf64_load(0x1000, 0x2000, 0x4000);
        let (tok, _) = check_elf_for_page_size(&bad_congruence, 16384, bin).unwrap_err();
        assert_eq!(tok, "unsupported_page_size:16384");
    }

    #[test]
    fn resolve_app_policy_handles_2a_missing_packages_multi_user_and_platform_warnings() {
        let pkgs = "\
android 1000 0 /system/framework\n\
com.android.shell 2000 0 /data/data/com.android.shell\n\
com.google.android.captiveportallogin 10178 0 /data/user/0/com.google.android.captiveportallogin\n\
com.example.alpha 10200 0 /data/user/0/com.example.alpha\n\
com.example.beta 10200 0 /data/user/0/com.example.beta\n";

        // Decision 2A blacklist: missing package emits non-fatal warning,
        // range subtraction covers both user 0 and user 95 (10_000..=29_999
        // including mirrored SDK sandbox UIDs) minus 10178/20178 and 9510178/9520178.
        let bl = FluxConfig::parse(
            b"[apps]\nmode = \"blacklist\"\nlist = [\"com.google.android.captiveportallogin\", \"com.android.captiveportallogin\"]\n",
        )
        .unwrap();
        let (ranges, summary, warnings) = resolve_app_policy_from(&bl, pkgs, &[0, 95]).unwrap();
        assert_eq!(
            summary,
            AppSelectionSummary::Blacklist {
                excluded_apps: 1,
                uid_slots: 39_996,
            }
        );
        assert_eq!(
            ranges,
            vec![
                UidRange {
                    first: 10_000,
                    last: 10_177
                },
                UidRange {
                    first: 10_179,
                    last: 20_177
                },
                UidRange {
                    first: 20_179,
                    last: 29_999
                },
                UidRange {
                    first: 9_510_000,
                    last: 9_510_177
                },
                UidRange {
                    first: 9_510_179,
                    last: 9_520_177
                },
                UidRange {
                    first: 9_520_179,
                    last: 9_529_999
                },
            ]
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("app_not_installed:com.android.captiveportallogin")),
            "absent package must emit app_not_installed without hardcoded OEM special-casing: {warnings:?}"
        );
        let bl_missing = FluxConfig::parse(
            b"[apps]\nmode = \"blacklist\"\nlist = [\"com.google.android.captiveportallogin\", \"com.example.missing\"]\n",
        )
        .unwrap();
        let (_, _, missing_warnings) = resolve_app_policy_from(&bl_missing, pkgs, &[0]).unwrap();
        assert!(missing_warnings
            .iter()
            .any(|w| w.starts_with("app_not_installed:com.example.missing")));

        // Decision 2A whitelist: all missing fails with selector_empty_after_resolve.
        let wl_empty =
            FluxConfig::parse(b"[apps]\nmode = \"whitelist\"\nlist = [\"com.does.not.exist\"]\n")
                .unwrap();
        let (tok, _) = resolve_app_policy_from(&wl_empty, pkgs, &[0]).unwrap_err();
        assert_eq!(tok, "selector_empty_after_resolve");

        // Whitelist with platform UID + shared UID + one missing package warns
        // without rejecting the valid entries.
        let wl_mixed = FluxConfig::parse(
            b"[apps]\nmode = \"whitelist\"\nlist = [\"0:android\", \"0:com.android.shell\", \"0:com.example.alpha\", \"com.missing\"]\n",
        )
        .unwrap();
        let (ranges, summary, warnings) = resolve_app_policy_from(&wl_mixed, pkgs, &[0]).unwrap();
        assert_eq!(
            summary,
            AppSelectionSummary::Whitelist {
                matched_apps: 3,
                uid_slots: 4,
            }
        );
        assert_eq!(
            ranges,
            vec![
                UidRange::single(1000),
                UidRange::single(2000),
                UidRange::single(10_200),
                UidRange::single(20_200),
            ]
        );
        assert!(warnings.iter().any(|w| w.contains("no internet")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("platform uid") && w.contains("2000")));
        assert!(warnings.iter().any(|w| w.contains("proxied together")));
        assert!(warnings
            .iter()
            .any(|w| w.starts_with("app_not_installed:com.missing")));
    }

    #[test]
    fn insecure_tls_outbound_emits_explicit_warning_on_check() {
        let layout = tmp_layout("insecure-tls");
        std::fs::write(
            layout.sing_box_json(),
            r#"{"outbounds":[{"type":"trojan","tag":"Node1","server":"example.invalid","server_port":443,"password":"pw","tls":{"enabled":true,"insecure":true}}]}"#,
        )
        .unwrap();
        let flux = FluxConfig::parse(b"").unwrap();
        let mut report = CheckReport::default();
        let _ = check_sing_box_json(&layout, Some(&flux), None, &mut report).unwrap();
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w == &insecure_tls_warning(1)),
            "{:?}",
            report.warnings
        );
        std::fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn quick_check_cached_reuses_probe_warnings_and_full_check_writes_no_files() {
        use std::os::unix::fs::PermissionsExt;

        let layout = tmp_layout("cached-zero-disk");
        std::fs::write(
            layout.flux_toml(),
            "[apps]\nmode = \"whitelist\"\nlist = []\n[network]\nwifi = false\ncellular = false\n",
        )
        .unwrap();
        std::fs::write(
            layout.sing_box_json(),
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        )
        .unwrap();
        let engine = layout.root().join("engine");
        std::fs::write(&engine, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut packages = crate::packages::PackagesCache::default();
        let mut private_dns = crate::packages::PrivateDnsCache::default();
        let cached = vec!["cached_probe_warn".to_string()];
        let report = quick_check_cached(
            &layout,
            &loopback_spec(engine.clone()),
            Some(&cached),
            &mut packages,
            &mut private_dns,
        );
        assert!(report.ok(), "{:?}", report.errors);
        assert!(report.warnings.iter().any(|w| w == "cached_probe_warn"));
        assert!(!report
            .warnings
            .iter()
            .any(|w| w.starts_with("kernel_unchecked")));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("other/downstream")));

        // Remove `run/` to prove `full_check_with_dump` works without writing to disk.
        std::fs::remove_dir_all(layout.run_dir()).unwrap();
        let (full, effective) = full_check_with_dump(&layout, &loopback_spec(engine.clone()));
        assert!(full.ok(), "{:?}", full.errors);
        assert!(effective.is_some());
        assert!(!layout.run_dir().exists());

        // `--sing-box <path>` validates an explicit candidate without touching `config/sing-box.json`.
        std::fs::remove_file(layout.sing_box_json()).unwrap();
        let good_candidate = layout.root().join("staged-good.json");
        std::fs::write(
            &good_candidate,
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        )
        .unwrap();
        let (override_ok, override_eff) = full_check_with_dump_and_engine(
            &layout,
            &loopback_spec(engine.clone()),
            Some(&good_candidate),
        );
        assert!(override_ok.ok(), "{:?}", override_ok.errors);
        assert!(override_eff.is_some());

        let bad_candidate = layout.root().join("staged-inbounds.json");
        std::fs::write(
            &bad_candidate,
            r#"{"inbounds":[{"type":"tproxy","tag":"user"}],"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
        )
        .unwrap();
        let (override_bad, _) =
            full_check_with_dump_and_engine(&layout, &loopback_spec(engine), Some(&bad_candidate));
        assert!(
            !override_bad.ok(),
            "candidate with top-level inbounds must fail"
        );
        assert!(
            override_bad
                .errors
                .iter()
                .any(|e| e.contains("engine_config_invalid")),
            "{:?}",
            override_bad.errors
        );
        assert!(
            !layout.sing_box_json().exists(),
            "override check must never create or modify config/sing-box.json"
        );
        std::fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn has_loopback_clash_api_accepts_only_valid_loopback_controllers() {
        for valid in [
            r#"{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}"#,
            r#"{"experimental":{"clash_api":{"external_controller":"[::1]:9090"}}}"#,
            r#"{"experimental":{"clash_api":{"external_controller":"localhost:9090"}}}"#,
        ] {
            let v: Value = serde_json::from_str(valid).unwrap();
            assert!(has_loopback_clash_api(&v), "must accept {valid}");
        }
        for invalid in [
            r#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#,
            r#"{"experimental":{"clash_api":{"external_controller":":9090"}}}"#,
            r#"{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}}}"#,
            r#"{"experimental":{"clash_api":{"external_controller":"192.168.1.5:9090"}}}"#,
            r#"{"experimental":{"clash_api":{"external_controller":"not-a-host-port"}}}"#,
        ] {
            let v: Value = serde_json::from_str(invalid).unwrap();
            assert!(!has_loopback_clash_api(&v), "must reject {invalid}");
        }
    }
}
