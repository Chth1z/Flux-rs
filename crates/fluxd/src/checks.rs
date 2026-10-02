//! Read-only configuration and capability checks.
//!
//! One shared implementation behind two front doors: the `fluxd check` CLI
//! (full check, including a real `sing-box check -c` run) and the daemon's
//! `check` op (quick check — no subprocess, so a control request can never
//! occupy the reactor for the engine-check deadline).
//!
//! Nothing here mutates anything: no files are written except a throwaway
//! effective config for the engine check, which lands in a fresh temp path
//! and is removed before returning.

use std::io;

use crate::configuration::{describe_flux_error, describe_selector_error};
use flux_core::cidr::{Ipv4Cidr, Ipv6Cidr, PRIVATE_PREFIXES};
use flux_core::config::{FluxConfig, ListMode};
use flux_core::engine_config::{self, EngineParams, MAX_ENGINE_CONFIG_BYTES};
use flux_core::selector::{PackageIndex, SelectorError};

use crate::engine::{self, EngineSpec};
use crate::layout::{read_capped, Layout};
use crate::subscription::{source_snapshots, subscription_error_status};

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
/// `sing-box check -c` subprocess run against a throwaway effective config.
/// CLI-only; the daemon must use [`quick_check`].
pub fn full_check(layout: &Layout, spec: &EngineSpec) -> CheckReport {
    let (mut report, generated) = quick_check_inner(layout, spec);
    run_engine_check(spec, generated.as_ref(), &mut report);
    report
}

/// The bounded-time check: `flux.toml`, `packages.list` resolution,
/// `template.json` generation and §9 constraints, clash_api hardening
/// (`docs/spec/interaction.md` §27.2.4), engine binary presence, and whether
/// this kernel accepts the data plane. No subprocesses.
pub fn quick_check(layout: &Layout, spec: &EngineSpec) -> CheckReport {
    quick_check_inner(layout, spec).0
}

fn quick_check_inner(
    layout: &Layout,
    spec: &EngineSpec,
) -> (CheckReport, Option<serde_json::Value>) {
    let mut report = CheckReport::default();
    let flux = check_flux_toml(layout, &mut report);
    let generated = check_template_json(layout, flux.as_ref(), &mut report);
    if let (Some(flux), Some(generated)) = (flux.as_ref(), generated.as_ref()) {
        if let Err(error) = validate_fakeip_bypass(flux, generated) {
            report.errors.push(error);
        }
        report
            .warnings
            .extend(private_space_warning(flux, generated));
    }
    if !spec.binary.exists() {
        report.errors.push(format!(
            "engine_binary_missing: {} does not exist",
            spec.binary.display()
        ));
    }
    check_kernel(&mut report);
    (report, generated)
}

fn check_flux_toml(layout: &Layout, report: &mut CheckReport) -> Option<FluxConfig> {
    let config = match crate::configuration::load(layout) {
        Ok(config) => config,
        Err((token, detail)) => {
            report
                .errors
                .push(format!("{token}: {}", detail.unwrap_or_default()));
            return None;
        }
    };
    if config.apps_mode == flux_core::config::ListMode::Whitelist && config.apps.is_empty() {
        report
            .warnings
            .push("flux.toml selects no apps: nothing will be proxied".to_string());
    }
    check_selectors(&config, report);
    Some(config)
}

/// Proves this kernel accepts the data plane, without leaving anything
/// behind: the steering program is verified and dropped, never attached.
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
    if let Err(error) = crate::dataplane::Manager::probe() {
        report
            .errors
            .push(format!("{}: {}", error.code, error.detail));
    }
}

/// Resolves the selected apps against `packages.list`. An unknown package makes
/// the candidate invalid (§11.3); shared UIDs remain a warning because the
/// resulting UID is still deterministic.
pub(crate) fn check_selectors(config: &FluxConfig, report: &mut CheckReport) {
    if config.apps_mode == flux_core::config::ListMode::Whitelist && config.apps.is_empty() {
        return;
    }
    let text = match crate::packages::read() {
        Ok(text) => text,
        Err(e) => {
            report.errors.push(format!("packages_list_unreadable: {e}"));
            return;
        }
    };
    let index = PackageIndex::parse(&text);
    // Every entry is diagnosed before the set is resolved: set resolution stops
    // at the first bad selector without being able to say which one it was, and
    // a list of twenty apps needs every offending line named at once.
    let mut named_a_failure = false;
    for selector in &config.apps {
        match index.resolve(selector) {
            Ok(selection) => {
                if let Some(warning) = system_uid_warning(selector, selection.uid) {
                    report.warnings.push(warning);
                }
                let shared = index.shared_with(selection.uid % 100_000);
                if shared.len() > 1 {
                    let effect = match config.apps_mode {
                        flux_core::config::ListMode::Whitelist => "proxied together",
                        flux_core::config::ListMode::Blacklist => "excluded together",
                    };
                    report.warnings.push(format!(
                        "{} shares its UID with {}: they are {effect}",
                        selector.canonical(),
                        shared
                            .iter()
                            .copied()
                            .filter(|&p| p != selector.package())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
            Err(error) => {
                named_a_failure = true;
                report
                    .errors
                    .push(describe_selector_failure(selector, &error));
            }
        }
    }
    // Set-level resolution can still fail for a reason no single entry explains,
    // the hard cap among them.
    if let Err(error) = config.resolve_selected_uids(&index) {
        if !named_a_failure {
            report
                .errors
                .push(format!("flux.toml: {}", describe_flux_error(&error)));
        }
    }
}

/// One offending app entry, named, so the user knows which line to edit.
pub(crate) fn describe_selector_failure(
    selector: &flux_core::selector::AppSelector,
    error: &SelectorError,
) -> String {
    format!(
        "{}: {}",
        selector.canonical(),
        describe_selector_error(error)
    )
}

/// What selecting a platform uid means, for the entries that are one.
///
/// Selecting one is the user's call — it is their device (§1.4) — but it is not
/// the same act as selecting an app, so it is never silent.
pub(crate) fn system_uid_warning(
    selector: &flux_core::selector::AppSelector,
    uid: u32,
) -> Option<String> {
    let app_id = uid % flux_core::selector::USER_ID_STRIDE;
    if !flux_core::selector::is_system_app_id(app_id) {
        return None;
    }
    let consequence = if app_id == 1000 {
        "Android's connectivity validation, DHCP and time sync run there, so the device \
         reports no internet whenever the proxy cannot carry their traffic"
    } else {
        "platform services are not written to expect a proxy, and none of them has a UI to \
         tell you when one is failing"
    };
    Some(format!(
        "{} is uid {uid}, a platform uid rather than an app: {consequence}",
        selector.canonical()
    ))
}

fn check_template_json(
    layout: &Layout,
    flux: Option<&FluxConfig>,
    report: &mut CheckReport,
) -> Option<serde_json::Value> {
    let path = layout.template_json();
    let bytes = match read_capped(&path, MAX_ENGINE_CONFIG_BYTES + 1) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            report.errors.push(format!(
                "engine_config_missing: {} does not exist",
                path.display()
            ));
            return None;
        }
        Err(e) => {
            report.errors.push(format!(
                "template.json unreadable: {e} ({})",
                path.display()
            ));
            return None;
        }
    };
    if bytes.len() > MAX_ENGINE_CONFIG_BYTES {
        report.errors.push(format!(
            "engine_config_too_large: {} exceeds the 8 MiB limit",
            path.display()
        ));
        return None;
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            report
                .errors
                .push("engine_config_invalid: template.json is not UTF-8".to_string());
            return None;
        }
    };
    let user = match engine_config::parse_jsonc(&text) {
        Ok(user) => user,
        Err(e) => {
            report
                .errors
                .push(format!("engine_config_invalid: template.json: {e}"));
            return None;
        }
    };

    let nodes = match flux {
        Some(flux) => {
            let snapshots = source_snapshots(layout, &flux.nodes, None);
            report.warnings.extend(snapshots.warnings);
            match flux_core::subscription::assemble_nodes(&flux.nodes, |source| {
                snapshots.raw.get(source).map(|raw| raw.as_ref())
            }) {
                Ok(nodes) => nodes,
                Err(error) => {
                    let (token, detail) = subscription_error_status(&error);
                    report.errors.push(format!("{token}: {detail}"));
                    return None;
                }
            }
        }
        None => Vec::new(),
    };
    let mut generated = match engine_config::generate_from_template(&user, &nodes) {
        Ok(generated) => generated,
        Err(error) => {
            let token = match error {
                engine_config::EngineConfigError::UnfilledGroups(_) => "engine_config_unfilled",
                _ => "engine_config_invalid",
            };
            report.errors.push(format!(
                "{token}: {}",
                engine::describe_config_error(&error)
            ));
            return None;
        }
    };
    engine_config::complete_cache_path(&mut generated, &layout.engine_cache().to_string_lossy());

    // The §9.1/§9.6 structural constraints, via the same builder the daemon
    // uses. Dummy params: the ports only shape the injected inbounds.
    let params = EngineParams {
        generation: 0,
        port_v4: flux_core::engine_config::LISTEN_PORT_MIN,
        port_v6: flux_core::engine_config::LISTEN_PORT_MIN + 1,
    };
    if let Err(e) = engine_config::build_effective(&generated, &params) {
        report.errors.push(format!(
            "engine_config_invalid: {}",
            engine::describe_config_error(&e)
        ));
        return None;
    }

    if !engine_config::has_dns_hijack_rule(&generated) {
        report.warnings.push(
            "template.json has no DNS hijack rule: selected apps' DNS may leak to the physical network"
                .to_string(),
        );
    }
    report.warnings.extend(sing_box_warnings(&generated));
    Some(generated)
}

/// Warnings required on both `check` and the normal status surface. These are
/// consequences the user may intentionally accept, so they never invalidate a
/// candidate (§9.6).
pub fn sing_box_warnings(user: &serde_json::Value) -> Vec<String> {
    let mut found_mark = false;
    let mut found_bind = false;
    if let Some(outbounds) = user.get("outbounds") {
        visit_json(outbounds, &mut |object| {
            found_mark |= object.contains_key("routing_mark");
            found_bind |= object.contains_key("bind_interface");
        });
    }
    let unreferenced = engine_config::unreferenced_node_tags(user);
    let mut warnings = Vec::new();
    if !unreferenced.is_empty() {
        warnings.push(format!(
            "nodes_unreferenced: {} node(s) are in the configuration but no group selects them, \
             starting with `{}`; selected apps still egress direct until a group lists them",
            unreferenced.len(),
            unreferenced[0]
        ));
    }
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
    if let Some(clash) = user
        .get("experimental")
        .and_then(|experimental| experimental.get("clash_api"))
        .and_then(|clash| clash.as_object())
    {
        if clash
            .get("secret")
            .and_then(|secret| secret.as_str())
            .is_none_or(str::is_empty)
        {
            warnings.push(
                "clash_api_secret_missing: clash_api secret is empty: any app on this device can reconfigure the proxy. Set experimental.clash_api.secret in config/template.json."
                    .to_string(),
            );
        }
        if let Some(controller) = clash
            .get("external_controller")
            .and_then(|controller| controller.as_str())
        {
            let host = controller
                .rsplit_once(':')
                .map_or(controller, |(host, _)| host);
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let loopback = host
                .parse::<std::net::IpAddr>()
                .map(|address| address.is_loopback())
                .unwrap_or_else(|_| host.eq_ignore_ascii_case("localhost"));
            if !loopback {
                warnings.push(format!(
                    "clash_api_not_loopback: clash_api listens on {controller}, not loopback: \
                     the control port is reachable from the network. Use 127.0.0.1:<port> \
                     unless that is what you want."
                ));
            }
        }
    }
    warnings
}

/// What becomes of private address space, when the configuration hands it to
/// an engine that has no rule about it.
///
/// Private space is direct only where `[cidr]` lists it, as the shipped
/// default does (§11.2.3). Off that list it is a destination like any other
/// and the engine's rules decide; the shipped template sends it direct. A
/// template that never mentions it sends it wherever `route.final` points,
/// which is a consequence the user may want and should be told of.
pub fn private_space_warning(flux: &FluxConfig, user: &serde_json::Value) -> Option<String> {
    if flux.cidr_mode != ListMode::Blacklist {
        return None;
    }
    let direct =
        PRIVATE_PREFIXES.iter().all(
            |text| match (Ipv4Cidr::parse(text), Ipv6Cidr::parse(text)) {
                (Ok(private), _) => flux
                    .bypass_v4
                    .iter()
                    .any(|listed| listed.contains_prefix(&private)),
                (_, Ok(private)) => flux
                    .bypass_v6
                    .iter()
                    .any(|listed| listed.contains_prefix(&private)),
                _ => true,
            },
        );
    if direct || engine_config::has_private_rule(user) {
        return None;
    }
    Some(
        "private_follows_final: private address space is not listed as direct in [cidr] and \
         template.json has no ip_is_private rule; a selected app's local-network traffic \
         follows the engine's final outbound"
            .to_string(),
    )
}

/// Cross-file constraint from §9.0. A fakeip address is meaningful only if
/// Flux captures it; placing its range in the reserved set or a user bypass
/// silently turns every fakeip connection into a failed direct connection.
pub fn validate_fakeip_bypass(flux: &FluxConfig, user: &serde_json::Value) -> Result<(), String> {
    let mut fake_v4 = Vec::new();
    let mut fake_v6 = Vec::new();
    collect_fakeip_ranges(user, &mut fake_v4, &mut fake_v6);
    let (reserved_v4, reserved_v6) = FluxConfig::reserved();
    let policy_v4 = if flux.cidr_mode == flux_core::config::ListMode::Blacklist {
        flux.bypass_v4.as_slice()
    } else {
        &[]
    };
    let policy_v6 = if flux.cidr_mode == flux_core::config::ListMode::Blacklist {
        flux.bypass_v6.as_slice()
    } else {
        &[]
    };

    for fake in &fake_v4 {
        for bypass in reserved_v4.iter().chain(policy_v4.iter()) {
            if overlaps_v4(*fake, *bypass) {
                return Err(format!("fakeip_bypass_overlap:{fake} intersects {bypass}"));
            }
        }
    }
    for fake in &fake_v6 {
        for bypass in reserved_v6.iter().chain(policy_v6.iter()) {
            if overlaps_v6(*fake, *bypass) {
                return Err(format!("fakeip_bypass_overlap:{fake} intersects {bypass}"));
            }
        }
    }
    Ok(())
}

fn collect_fakeip_ranges(
    value: &serde_json::Value,
    v4: &mut Vec<Ipv4Cidr>,
    v6: &mut Vec<Ipv6Cidr>,
) {
    match value {
        serde_json::Value::Object(object) => {
            if object.get("type").and_then(|value| value.as_str()) == Some("fakeip") {
                if let Some(range) = object.get("inet4_range").and_then(|value| value.as_str()) {
                    if let Ok(range) = Ipv4Cidr::parse(range) {
                        v4.push(range);
                    }
                }
                if let Some(range) = object.get("inet6_range").and_then(|value| value.as_str()) {
                    if let Ok(range) = Ipv6Cidr::parse(range) {
                        v6.push(range);
                    }
                }
            }
            for child in object.values() {
                collect_fakeip_ranges(child, v4, v6);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                collect_fakeip_ranges(child, v4, v6);
            }
        }
        _ => {}
    }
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

fn overlaps_v4(left: Ipv4Cidr, right: Ipv4Cidr) -> bool {
    let prefix = left.prefix_len().min(right.prefix_len());
    let mask = match prefix {
        0 => 0,
        32 => u32::MAX,
        bits => u32::MAX << (32 - bits),
    };
    u32::from(left.addr()) & mask == u32::from(right.addr()) & mask
}

fn overlaps_v6(left: Ipv6Cidr, right: Ipv6Cidr) -> bool {
    let prefix = left.prefix_len().min(right.prefix_len());
    let mask = match prefix {
        0 => 0,
        128 => u128::MAX,
        bits => u128::MAX << (128 - bits),
    };
    u128::from(left.addr()) & mask == u128::from(right.addr()) & mask
}

/// The subprocess half of the full check: builds a real effective config with
/// dummy ports into a throwaway temp file and runs `sing-box check -c` on it,
/// under the engine-check deadline. Skipped when the prior structural checks
/// already failed (running the engine on known-bad input adds noise, not
/// information).
fn run_engine_check(spec: &EngineSpec, user: Option<&serde_json::Value>, report: &mut CheckReport) {
    if !report.errors.is_empty() || !spec.binary.exists() {
        return;
    }
    let Some(user) = user else {
        return;
    };
    let params = EngineParams {
        generation: 0,
        port_v4: flux_core::engine_config::LISTEN_PORT_MIN,
        port_v6: flux_core::engine_config::LISTEN_PORT_MIN + 1,
    };
    let Ok(effective) = engine_config::build_effective(user, &params) else {
        return;
    };

    let tmp = match write_check_config(&effective) {
        Ok(path) => path,
        Err(e) => {
            report.warnings.push(format!(
                "engine check skipped: cannot write temp config: {e}"
            ));
            return;
        }
    };
    let result = engine::run_check(spec, &tmp);
    let _ = std::fs::remove_file(&tmp);
    if let Err(e) = result {
        let mut message = format!("engine check: {}", e.token());
        if let Some(detail) = e.detail() {
            message.push_str(&format!(" — {detail}"));
        }
        report.errors.push(message);
    }
}

/// Writes a root-safe throwaway config in the shared temp directory. The name
/// is unpredictable and creation is `O_EXCL|O_NOFOLLOW` with mode 0600, so a
/// symlink or pre-existing path can never be overwritten by `fluxd check`.
fn write_check_config(effective: &serde_json::Value) -> io::Result<std::path::PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let bytes = serde_json::to_vec_pretty(effective)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    for _ in 0..8 {
        let mut nonce = [0u8; 8];
        // SAFETY: nonce is writable for its full length.
        if unsafe { libc::getrandom(nonce.as_mut_ptr().cast(), nonce.len(), 0) }
            != nonce.len() as isize
        {
            return Err(io::Error::last_os_error());
        }
        let name = format!("flux-check-{}.json", u64::from_ne_bytes(nonce));
        let path = std::env::temp_dir().join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
                    let _ = std::fs::remove_file(&path);
                    return Err(e);
                }
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique check config",
    ))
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
    fn manual_candidate_works_without_remote_cache_and_merges_only_matching_cache() {
        let layout = tmp_layout("manual-pool");
        std::fs::write(
            layout.template_json(),
            r#"{"outbounds":[{"type":"selector","tag":"PROXY","outbounds":[]}]}"#,
        )
        .unwrap();
        let flux = FluxConfig::parse(b"[nodes]\nsources = ['trojan://placeholder@example.invalid:443#manual', 'https://example.invalid/sub']\n").unwrap();
        let mut report = CheckReport::default();
        let generated = check_template_json(&layout, Some(&flux), &mut report).unwrap();
        assert!(report.errors.is_empty());
        assert_eq!(
            generated["outbounds"][0]["outbounds"],
            serde_json::json!(["manual"])
        );
        layout.ensure_source_cache().unwrap();
        for (url, expected) in [
            ("https://example.invalid/old", vec!["manual"]),
            ("https://example.invalid/sub", vec!["manual", "remote"]),
        ] {
            let source = flux_core::subscription::RemoteSource::parse(url).unwrap();
            std::fs::write(layout.source_cache(&source), br#"{"outbounds":[{"type":"trojan","tag":"remote","server":"example.invalid","server_port":443,"password":"placeholder"}]}"#).unwrap();
            let generated =
                check_template_json(&layout, Some(&flux), &mut CheckReport::default()).unwrap();
            assert_eq!(
                generated["outbounds"][0]["outbounds"],
                serde_json::json!(expected)
            );
        }
        std::fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn pending_response_bypasses_broken_old_cache_and_cache_errors_keep_their_token() {
        let layout = tmp_layout("pending-cache");
        let flux =
            FluxConfig::parse(b"[nodes]\nsources = ['https://example.invalid/sub']\n").unwrap();
        layout.ensure_source_cache().unwrap();
        let source = flux.nodes.remote_sources().next().unwrap().clone();
        let path = layout.source_cache(&source);
        std::fs::create_dir(&path).unwrap();
        assert!(source_snapshots(&layout, &flux.nodes, None).warnings[0]
            .contains("subscription_fetch_failed:cache_read"));
        let pending = std::collections::BTreeMap::from([(source, br#"{"outbounds":[{"type":"trojan","tag":"JP node","server":"example.invalid","server_port":443,"password":"placeholder"}]}"#.to_vec())]);
        let snapshots = source_snapshots(&layout, &flux.nodes, Some(&pending));
        assert!(snapshots.warnings.is_empty());
        let pool = flux_core::subscription::assemble_nodes(&flux.nodes, |source| {
            snapshots.raw.get(source).map(|raw| raw.as_ref())
        })
        .unwrap();
        assert_eq!(pool[0].outbound["tag"], "JP node");
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(
            &path,
            vec![b'x'; crate::subscription::MAX_SUBSCRIPTION_BYTES + 1],
        )
        .unwrap();
        assert!(source_snapshots(&layout, &flux.nodes, None).warnings[0]
            .contains("subscription_fetch_failed:too_large"));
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
            layout.template_json(),
            serde_json::json!({
                "outbounds": [],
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
        std::fs::write(layout.template_json(), "{\"outbounds\": []}\n").unwrap();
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
        assert!(error.starts_with("fakeip_bypass_overlap:198.18.0.0/15"));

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
        assert!(error.contains("intersects fc00::/7"));
        assert!(validate_fakeip_bypass(&shipped, &user).is_ok());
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

        // Listed as direct, by the shipped prefixes or by wider ones: the
        // engine never sees it, so its rules do not matter.
        assert_eq!(private_space_warning(&shipped, &unruled), None);
        assert_eq!(private_space_warning(&wider, &unruled), None);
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

    /// Selecting a platform uid is allowed and never silent; uid 1000 gets the
    /// consequence that actually bites, and an app uid gets nothing (§1.4).
    #[test]
    fn platform_uids_warn_and_app_uids_do_not() {
        let selector = flux_core::selector::AppSelector::parse("0:android").unwrap();
        let warning = system_uid_warning(&selector, 1000).expect("uid 1000 warns");
        assert!(warning.contains("0:android"));
        assert!(warning.contains("no internet"));

        let shell = flux_core::selector::AppSelector::parse("0:com.android.shell").unwrap();
        let warning = system_uid_warning(&shell, 2000).expect("uid 2000 warns");
        assert!(warning.contains("platform uid"));
        assert!(!warning.contains("no internet"));

        // Another user's copy of a platform uid is still a platform uid.
        assert!(system_uid_warning(&shell, 1_002_000).is_some());

        let app = flux_core::selector::AppSelector::parse("0:com.example.app").unwrap();
        assert!(system_uid_warning(&app, 10_372).is_none());
        assert!(system_uid_warning(&app, 1_010_372).is_none());
    }
}
