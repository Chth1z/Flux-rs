//! Validation and inbound injection for the user's `sing-box.json`.
//!
//! Implements blueprint §9.0, §9.1 and §9.6. Three invariants the builder
//! enforces:
//!
//! * The user config may not declare any `inbound`, and must declare a
//!   non-empty `outbounds` array. Flux injects exactly two tproxy inbounds
//!   (one per family) and owns their addresses and ports.
//! * The injected inbounds carry ONLY `type`, `tag`, `listen`, `listen_port`.
//!   No `sniff*`, `domain_strategy`, `udp_disable_domain_unmapping`,
//!   `bind_interface`, `routing_mark` or `reuse_addr` (blueprint §9.1–§9.3).
//! * Inbound injection never touches `dns` / `outbounds` / `route` / `log` /
//!   `experimental`, and nothing else in the config may carry one of the two
//!   injected inbound tags (§9.6). Only those exact tags are reserved: the
//!   mechanism needs its two inbounds to be unambiguous, and nothing wider.
//!
//! Everything here is a pure function of a parsed [`serde_json::Value`], so it
//! is fully testable on any host. Running `sing-box check` is the daemon's job
//! (blueprint §9.4); this module produces the JSON that check then validates.

use serde_json::json;
/// Re-exported because [`parse_jsonc`] returns it: without this a caller
/// outside the crate cannot name the type it is handed.
pub use serde_json::Value;

use std::net::{Ipv4Addr, Ipv6Addr};

/// RFC 5737 TEST-NET-2 address the IPv4 tproxy inbound binds.
///
/// Flows are handed to the listeners by socket, not by address
/// (`crate::steer`), so the address only has to be one that nothing on this
/// device or its network can reach by naming it: not a local address, so no
/// app can connect to the inbound directly and make the engine proxy to
/// itself. It is deliberately clear of `198.18.0.0/15`, which sing-box
/// conventionally uses for fakeip (blueprint D21, §9.0).
pub const LISTEN_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
/// RFC 3849 documentation address the IPv6 tproxy inbound binds. See
/// [`LISTEN_V4`].
pub const LISTEN_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 2);
/// Lowest listener port drawn. Above Android's usual `ip_local_port_range`
/// so a draw cannot collide with an ephemeral port.
pub const LISTEN_PORT_MIN: u16 = 61_000;
/// Inclusive upper bound of the listener port draw.
pub const LISTEN_PORT_MAX: u16 = 65_535;

/// Largest accepted user `sing-box.json`, in bytes (blueprint §9.6).
pub const MAX_ENGINE_CONFIG_BYTES: usize = 8 * 1024 * 1024;

/// Tag of the injected IPv4 tproxy inbound.
pub const INBOUND_TAG_V4: &str = "flux-in-v4";
/// Tag of the injected IPv6 tproxy inbound.
pub const INBOUND_TAG_V6: &str = "flux-in-v6";
/// The only tags a user config may not use: the two the injected inbounds
/// carry. An earlier draft reserved the whole `flux-` prefix, which let a
/// user outbound named `flux-hk` invalidate the entire config.
pub const RESERVED_TAGS: [&str; 2] = [INBOUND_TAG_V4, INBOUND_TAG_V6];

/// Parameters that vary per engine generation (blueprint §9.1, §9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineParams {
    /// Monotonic within a boot, never reused (blueprint §6.5).
    pub generation: u64,
    /// Randomly drawn IPv4 listener port for this generation.
    pub port_v4: u16,
    /// Randomly drawn IPv6 listener port for this generation.
    pub port_v6: u16,
}

/// Why a user engine configuration was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineConfigError {
    /// The value was not a JSON object.
    NotAnObject,
    /// `inbounds` was present and non-empty; Flux owns inbounds exclusively.
    UserSuppliedInbound,
    /// `inbounds` was present but was not an array.
    InboundsNotArray,
    /// The config carries one of the injected inbound tags ([`RESERVED_TAGS`]).
    ReservedTag(String),
    /// The top-level `outbounds` field was absent or not an array.
    OutboundsNotArray,
    /// The top-level `outbounds` array was empty; a runnable configuration needs
    /// at least one outbound.
    EmptyOutbounds,
}

/// Counts outbound objects whose `tls.insecure` is `true`.
pub fn count_insecure_tls_outbounds(value: &Value) -> usize {
    value
        .get("outbounds")
        .and_then(Value::as_array)
        .map_or(0, |outbounds| {
            outbounds
                .iter()
                .filter(|outbound| {
                    outbound
                        .get("tls")
                        .and_then(|tls| tls.get("insecure"))
                        .and_then(Value::as_bool)
                        == Some(true)
                })
                .count()
        })
}

/// Injects Flux-owned inbounds into one validated user engine configuration.
///
/// Deep-copies the user config, asserts it declares no inbound, provides a
/// non-empty `outbounds` array, and carries no reserved tag, then writes
/// exactly the two tproxy inbounds. Nothing else is altered: routing and DNS
/// are the user's authority (blueprint §9.6).
pub fn build_effective(user: &Value, params: &EngineParams) -> Result<Value, EngineConfigError> {
    let user_obj = user.as_object().ok_or(EngineConfigError::NotAnObject)?;

    match user_obj.get("inbounds") {
        None => {}
        Some(Value::Array(items)) if items.is_empty() => {}
        Some(Value::Array(_)) => return Err(EngineConfigError::UserSuppliedInbound),
        Some(_) => return Err(EngineConfigError::InboundsNotArray),
    }

    let outbounds = user_obj
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or(EngineConfigError::OutboundsNotArray)?;
    if outbounds.is_empty() {
        return Err(EngineConfigError::EmptyOutbounds);
    }

    if let Some(tag) = first_reserved_tag(user) {
        return Err(EngineConfigError::ReservedTag(tag));
    }

    let mut effective = user_obj.clone();
    effective.insert("inbounds".to_string(), injected_inbounds(params));
    Ok(Value::Object(effective))
}

/// Supplies the engine's default cache destination only when enabled and not
/// explicitly set (§9.6). All native explicit paths retain their meaning.
pub fn complete_cache_path(config: &mut Value, path: &str) {
    let Some(cache) = config
        .pointer_mut("/experimental/cache_file")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    if cache.get("enabled") == Some(&Value::Bool(true))
        && (cache.get("path").is_none() || cache.get("path") == Some(&Value::String(String::new())))
    {
        cache.insert("path".into(), Value::String(path.into()));
    }
}

/// The two tproxy inbounds Flux injects, each with only the four allowed keys.
fn injected_inbounds(params: &EngineParams) -> Value {
    json!([
        {
            "type": "tproxy",
            "tag": INBOUND_TAG_V4,
            "listen": LISTEN_V4.to_string(),
            "listen_port": params.port_v4,
        },
        {
            "type": "tproxy",
            "tag": INBOUND_TAG_V6,
            "listen": LISTEN_V6.to_string(),
            "listen_port": params.port_v6,
        },
    ])
}

/// Finds the first `"tag"` anywhere in the config equal to one of the injected
/// inbound tags, so nothing can shadow them. Any other tag is the user's or
/// the provider's business.
fn first_reserved_tag(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(tag)) = map.get("tag") {
                if RESERVED_TAGS.contains(&tag.as_str()) {
                    return Some(tag.clone());
                }
            }
            map.values().find_map(first_reserved_tag)
        }
        Value::Array(items) => items.iter().find_map(first_reserved_tag),
        _ => None,
    }
}

/// Whether the config already handles captured :53 traffic with a `hijack-dns`
/// route action (blueprint §1.3.4, §9.6).
///
/// A false result means `fluxd check` must WARN, not reject: the user may
/// deliberately want DNS forwarded verbatim (§9.6).
pub fn has_dns_hijack_rule(config: &Value) -> bool {
    route_rules(config)
        .is_some_and(|rules| rules.iter().any(|rule| rule_action_is(rule, "hijack-dns")))
}

/// Whether any route rule speaks about private destinations.
///
/// A user who takes private address space off the direct list hands it to
/// these rules. If none of them mentions it, it follows `route.final`, which
/// is usually a proxy that cannot reach anybody's local network.
pub fn has_private_rule(config: &Value) -> bool {
    fn mentions(value: &Value) -> bool {
        match value {
            Value::Object(object) => {
                object.contains_key("ip_is_private") || object.values().any(mentions)
            }
            Value::Array(items) => items.iter().any(mentions),
            _ => false,
        }
    }
    route_rules(config).is_some_and(|rules| rules.iter().any(mentions))
}

/// Whether the config has a `sniff` route action, which the shipped example
/// config must carry (blueprint §1.3.4, §9.6).
pub fn has_sniff_rule(config: &Value) -> bool {
    route_rules(config).is_some_and(|rules| rules.iter().any(|rule| rule_action_is(rule, "sniff")))
}

/// Whether the config declares any `"type": "remote"` rule set under `route.rule_set`.
///
/// Cold-booting a config with remote rule sets before `sing-box.db` exists
/// requires downloading those rule sets before `sing-box` binds its inbound
/// listeners.
pub fn has_remote_rule_set(config: &Value) -> bool {
    config
        .pointer("/route/rule_set")
        .and_then(Value::as_array)
        .is_some_and(|sets| {
            sets.iter()
                .any(|entry| entry.get("type").and_then(Value::as_str) == Some("remote"))
        })
}

fn route_rules(config: &Value) -> Option<&Vec<Value>> {
    config.get("route")?.get("rules")?.as_array()
}

fn rule_action_is(rule: &Value, action: &str) -> bool {
    rule.get("action").and_then(Value::as_str) == Some(action)
}

/// Masks JSONC comments with whitespace, preserving token boundaries and error
/// positions. String contents are untouched; an unterminated block comment is
/// left for the JSON parser to reject (§9.6). Trailing commas are not accepted.
pub fn strip_jsonc_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = bytes.to_vec();
    let mut offset = 0;
    let mut in_string = false;
    let mut escaped = false;
    while offset < bytes.len() {
        let byte = bytes[offset];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b'/' {
            let end = match bytes.get(offset + 1) {
                Some(b'/') => bytes[offset..]
                    .iter()
                    .position(|byte| matches!(byte, b'\r' | b'\n'))
                    .map_or(bytes.len(), |length| offset + length),
                Some(b'*') => {
                    let Some(length) = bytes[offset + 2..]
                        .windows(2)
                        .position(|pair| pair == b"*/")
                    else {
                        break;
                    };
                    offset + 2 + length + 2
                }
                _ => {
                    offset += 1;
                    continue;
                }
            };
            for byte in &mut out[offset..end] {
                if !matches!(byte, b'\r' | b'\n') {
                    *byte = b' ';
                }
            }
            offset = end;
            continue;
        }
        offset += 1;
    }
    // Complete comment spans are replaced with ASCII; all other UTF-8 bytes
    // retain their original sequence.
    String::from_utf8(out).expect("masking complete comments preserves UTF-8")
}

/// Parses a JSONC document (comments allowed) into a value.
///
/// A leading UTF-8 BOM is skipped. Editors on Windows add one routinely, and
/// the resulting `serde_json` message ("expected value at line 1 column 1")
/// points at a byte the user cannot see, which makes a trivial problem look
/// like a corrupt config.
pub fn parse_jsonc(text: &str) -> Result<Value, serde_json::Error> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    serde_json::from_str(&strip_jsonc_comments(text))
}

/// Parsing strictness for FakeIP CIDR extraction (`ENG-4` single source of truth).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpMode {
    /// Strict canonical CIDR syntax and unconditional `/dns/fakeip` inspection
    /// (`xtask` validation of the shipped `module/sing-box.example.json`).
    Canonical,
    /// Runtime `sing-box` parity: host-bit masking, uppercase IPv6 hex, and
    /// `enabled == true` gating on legacy `/dns/fakeip` (`fluxd` user configs).
    MaskedRuntime,
}

/// Why a FakeIP configuration failed CIDR syntax or direct-bypass overlap checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeIpError {
    /// `inet4_range` or `inet6_range` was present and non-null, but not a JSON string.
    NonStringRange {
        /// `"inet4_range"` or `"inet6_range"`.
        field: &'static str,
    },
    /// `inet4_range` or `inet6_range` failed CIDR parsing under the chosen [`FakeIpMode`].
    InvalidCidr {
        /// `"inet4_range"` or `"inet6_range"`.
        field: &'static str,
        /// Raw string from the config.
        raw: String,
        /// Underlying CIDR parser error.
        error: crate::cidr::CidrError,
    },
    /// An IPv4 FakeIP range overlaps a reserved or bypassed IPv4 prefix.
    OverlapV4 {
        /// Raw string from the config.
        raw: String,
        /// Parsed FakeIP prefix.
        fake: crate::cidr::Ipv4Cidr,
        /// Overlapping reserved/direct prefix.
        direct: crate::cidr::Ipv4Cidr,
    },
    /// An IPv6 FakeIP range overlaps a reserved or bypassed IPv6 prefix.
    OverlapV6 {
        /// Raw string from the config.
        raw: String,
        /// Parsed FakeIP prefix.
        fake: crate::cidr::Ipv6Cidr,
        /// Overlapping reserved/direct prefix.
        direct: crate::cidr::Ipv6Cidr,
    },
}

/// Extracted `(raw_string, parsed_cidr)` FakeIP ranges for IPv4 and IPv6.
pub type FakeIpRanges = (
    Vec<(String, crate::cidr::Ipv4Cidr)>,
    Vec<(String, crate::cidr::Ipv6Cidr)>,
);

/// Extracts every `(raw_string, parsed_cidr)` FakeIP range from both modern
/// `"type": "fakeip"` DNS server entries and legacy `/dns/fakeip` objects.
pub fn collect_fakeip_ranges(user: &Value, mode: FakeIpMode) -> Result<FakeIpRanges, FakeIpError> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Some(legacy) = user.pointer("/dns/fakeip").and_then(Value::as_object) {
        let inspect_legacy = match mode {
            FakeIpMode::Canonical => true,
            FakeIpMode::MaskedRuntime => {
                legacy.get("enabled").and_then(Value::as_bool) == Some(true)
            }
        };
        if inspect_legacy {
            extract_fakeip_map(legacy, mode, &mut v4, &mut v6)?;
        }
    }
    collect_fakeip_tree(user, mode, &mut v4, &mut v6)?;
    Ok((v4, v6))
}

/// Validates that no FakeIP range in `user` overlaps any prefix in `direct_v4`
/// or `direct_v6` (§9.0).
pub fn validate_fakeip_no_overlap(
    user: &Value,
    direct_v4: &[crate::cidr::Ipv4Cidr],
    direct_v6: &[crate::cidr::Ipv6Cidr],
    mode: FakeIpMode,
) -> Result<(), FakeIpError> {
    let (fake_v4, fake_v6) = collect_fakeip_ranges(user, mode)?;
    for (raw, fake) in fake_v4 {
        for &direct in direct_v4 {
            if fake.overlaps(direct) {
                return Err(FakeIpError::OverlapV4 { raw, fake, direct });
            }
        }
    }
    for (raw, fake) in fake_v6 {
        for &direct in direct_v6 {
            if fake.overlaps(direct) {
                return Err(FakeIpError::OverlapV6 { raw, fake, direct });
            }
        }
    }
    Ok(())
}

fn extract_fakeip_map(
    object: &serde_json::Map<String, Value>,
    mode: FakeIpMode,
    v4: &mut Vec<(String, crate::cidr::Ipv4Cidr)>,
    v6: &mut Vec<(String, crate::cidr::Ipv6Cidr)>,
) -> Result<(), FakeIpError> {
    use crate::cidr::{Ipv4Cidr, Ipv6Cidr};

    if let Some(raw_val) = object.get("inet4_range").filter(|v| !v.is_null()) {
        let range = raw_val.as_str().ok_or(FakeIpError::NonStringRange {
            field: "inet4_range",
        })?;
        let parsed = match mode {
            FakeIpMode::Canonical => Ipv4Cidr::parse(range),
            FakeIpMode::MaskedRuntime => Ipv4Cidr::parse_masked(range),
        }
        .map_err(|error| FakeIpError::InvalidCidr {
            field: "inet4_range",
            raw: range.to_string(),
            error,
        })?;
        v4.push((range.to_string(), parsed));
    }
    if let Some(raw_val) = object.get("inet6_range").filter(|v| !v.is_null()) {
        let range = raw_val.as_str().ok_or(FakeIpError::NonStringRange {
            field: "inet6_range",
        })?;
        let parsed = match mode {
            FakeIpMode::Canonical => Ipv6Cidr::parse(range),
            FakeIpMode::MaskedRuntime => Ipv6Cidr::parse_masked(range),
        }
        .map_err(|error| FakeIpError::InvalidCidr {
            field: "inet6_range",
            raw: range.to_string(),
            error,
        })?;
        v6.push((range.to_string(), parsed));
    }
    Ok(())
}

fn collect_fakeip_tree(
    value: &Value,
    mode: FakeIpMode,
    v4: &mut Vec<(String, crate::cidr::Ipv4Cidr)>,
    v6: &mut Vec<(String, crate::cidr::Ipv6Cidr)>,
) -> Result<(), FakeIpError> {
    match value {
        Value::Object(object) => {
            if object.get("type").and_then(Value::as_str) == Some("fakeip") {
                extract_fakeip_map(object, mode, v4, v6)?;
            }
            for child in object.values() {
                collect_fakeip_tree(child, mode, v4, v6)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_fakeip_tree(child, mode, v4, v6)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Asserts the injected inbound object carries only the four allowed keys.
#[cfg(test)]
fn injected_keys_are_minimal(inbound: &serde_json::Map<String, Value>) -> bool {
    const ALLOWED: [&str; 4] = ["type", "tag", "listen", "listen_port"];
    inbound.len() == ALLOWED.len() && ALLOWED.iter().all(|k| inbound.contains_key(*k))
}

/// The sing-box example config shipped with the module, embedded at build time
/// so the §15.2 test 4 assertion travels with the crate.
pub const EXAMPLE_CONFIG_JSONC: &str = include_str!("../../../module/sing-box.example.json");

#[cfg(test)]
mod tests {
    #[test]
    fn only_an_enabled_implicit_cache_path_is_completed() {
        for cache in [
            json!({"enabled": true}),
            json!({"enabled": true, "path": ""}),
        ] {
            let mut config =
                json!({"experimental": {"cache_file": cache}, "route": {"final": "DIRECT"}});
            complete_cache_path(&mut config, "/state/cache/sing-box.db");
            assert_eq!(
                config["experimental"]["cache_file"]["path"],
                "/state/cache/sing-box.db"
            );
            assert_eq!(config["route"]["final"], "DIRECT");
        }
        for cache in [
            json!({"enabled": false}),
            json!({"enabled": true, "path": "user.db"}),
            json!({"enabled": true, "path": null}),
        ] {
            let mut config = json!({"experimental": {"cache_file": cache}});
            let original = config.clone();
            complete_cache_path(&mut config, "/state/cache/sing-box.db");
            assert_eq!(config, original);
        }
    }
    use super::*;

    #[test]
    fn jsonc_comments_do_not_join_tokens_or_hide_unterminated_input() {
        for text in [
            r#"{"n": 1/* comment */2}"#,
            "tr/* comment */ue",
            "{} /* unfinished",
        ] {
            assert!(parse_jsonc(text).is_err(), "accepted invalid JSONC: {text}");
        }
    }

    #[test]
    fn jsonc_comments_preserve_error_positions_and_string_content() {
        let text = "{\n/* first\n second */\n\"n\": @\n}";
        let error = parse_jsonc(text).unwrap_err();
        assert_eq!((error.line(), error.column()), (4, 6));
        let text = "{\"url\":\"https://example.invalid/a/*b*/\",/* \u{6ce8}\u{91ca} */\"n\":1}";
        let masked = strip_jsonc_comments(text);
        assert_eq!(masked.len(), text.len());
        assert_eq!(
            parse_jsonc(text).unwrap()["url"],
            "https://example.invalid/a/*b*/"
        );
    }

    fn params() -> EngineParams {
        EngineParams {
            generation: 7,
            port_v4: 61_001,
            port_v6: 61_002,
        }
    }

    // Blueprint §15.2 test 3: user JSON forbids its own inbound; effective JSON
    // injects exactly two tproxy inbounds without any forbidden key.

    #[test]
    fn injects_exactly_two_tproxy_inbounds() {
        let user = json!({
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": { "rules": [{ "action": "sniff" }] }
        });
        let effective = build_effective(&user, &params()).expect("valid");

        let inbounds = effective["inbounds"].as_array().expect("array");
        assert_eq!(inbounds.len(), 2);

        assert_eq!(inbounds[0]["type"], "tproxy");
        assert_eq!(inbounds[0]["tag"], INBOUND_TAG_V4);
        assert_eq!(inbounds[0]["listen"], LISTEN_V4.to_string());
        assert_eq!(inbounds[0]["listen_port"], 61_001);

        assert_eq!(inbounds[1]["tag"], INBOUND_TAG_V6);
        assert_eq!(inbounds[1]["listen"], LISTEN_V6.to_string());
        assert_eq!(inbounds[1]["listen_port"], 61_002);

        for inbound in inbounds {
            let obj = inbound.as_object().unwrap();
            assert!(
                injected_keys_are_minimal(obj),
                "injected inbound has a forbidden key: {obj:?}"
            );
            for forbidden in [
                "sniff",
                "sniff_override_destination",
                "domain_strategy",
                "udp_disable_domain_unmapping",
                "bind_interface",
                "routing_mark",
                "reuse_addr",
            ] {
                assert!(
                    !obj.contains_key(forbidden),
                    "{forbidden} must not be injected"
                );
            }
        }

        // The user's route and outbounds are untouched.
        assert_eq!(effective["route"], user["route"]);
        assert_eq!(effective["outbounds"], user["outbounds"]);
    }

    #[test]
    fn empty_inbounds_array_is_accepted() {
        let user = json!({
            "inbounds": [],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        assert!(build_effective(&user, &params()).is_ok());
    }

    #[test]
    fn missing_non_array_or_empty_outbounds_is_rejected() {
        for bad in [
            json!({}),
            json!({ "outbounds": null }),
            json!({ "outbounds": {} }),
        ] {
            assert_eq!(
                build_effective(&bad, &params()),
                Err(EngineConfigError::OutboundsNotArray)
            );
        }
        assert_eq!(
            build_effective(&json!({ "outbounds": [] }), &params()),
            Err(EngineConfigError::EmptyOutbounds)
        );
    }

    #[test]
    fn package_name_rules_survive_effective_config_injection_byte_for_byte() {
        let user = json!({
            "route": {
                "rules": [{
                    "package_name": ["com.example.browser"],
                    "outbound": "direct"
                }]
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let effective = build_effective(&user, &params()).expect("valid package rule");
        assert_eq!(effective["route"], user["route"]);
    }

    #[test]
    fn null_inbounds_is_rejected_as_the_wrong_type() {
        let user = json!({ "inbounds": null, "outbounds": [] });
        assert_eq!(
            build_effective(&user, &params()),
            Err(EngineConfigError::InboundsNotArray)
        );
    }

    #[test]
    fn user_supplied_inbound_is_rejected() {
        let user = json!({ "inbounds": [{ "type": "mixed", "listen_port": 2080 }] });
        assert_eq!(
            build_effective(&user, &params()),
            Err(EngineConfigError::UserSuppliedInbound)
        );
    }

    #[test]
    fn an_injected_inbound_tag_is_rejected_anywhere_in_the_config() {
        let user = json!({
            "outbounds": [{ "type": "direct", "tag": "DIRECT" }],
            "dns": { "servers": [{ "type": "udp", "tag": INBOUND_TAG_V6, "server": "1.1.1.1" }] }
        });
        assert_eq!(
            build_effective(&user, &params()),
            Err(EngineConfigError::ReservedTag(INBOUND_TAG_V6.to_string()))
        );
    }

    /// Only the two exact inbound tags are reserved. Any other `flux-` tag
    /// (including the retired `flux-empty-group`) belongs to the user.
    #[test]
    fn other_flux_prefixed_tags_are_the_users_business() {
        let user = json!({
            "outbounds": [
                { "type": "direct", "tag": "flux-sneaky" },
                { "type": "block", "tag": "flux-empty-group" }
            ]
        });
        let effective = build_effective(&user, &params()).expect("prefix alone is not reserved");
        assert_eq!(effective["outbounds"][0]["tag"], "flux-sneaky");
        assert_eq!(effective["outbounds"][1]["tag"], "flux-empty-group");
    }

    #[test]
    fn non_object_is_rejected() {
        assert_eq!(
            build_effective(&json!([]), &params()),
            Err(EngineConfigError::NotAnObject)
        );
    }

    // Blueprint §15.2 test 4: the shipped example sing-box config parses, has
    // no inbound, carries both the sniff and hijack-dns route rules, and a
    // config missing :53 handling warns rather than errors.

    #[test]
    fn example_config_is_valid_with_sniff_and_hijack_dns() {
        let config = parse_jsonc(EXAMPLE_CONFIG_JSONC).expect("example config parses as JSONC");

        // No inbound, so Flux can inject its own.
        let top = config.as_object().expect("example config is an object");
        assert!(
            !top.contains_key("inbounds"),
            "the example config must leave the inbound side to Flux"
        );
        assert!(build_effective(&config, &params()).is_ok());

        // Both route rules remain present (blueprint §1.3.4).
        assert!(has_sniff_rule(&config), "example config lacks a sniff rule");
        assert!(
            has_dns_hijack_rule(&config),
            "example config lacks a hijack-dns rule"
        );

        // A shipped example must never open a control port (§27.2.3, C10).
        assert!(
            config.pointer("/experimental/clash_api").is_none(),
            "the example config must not ship a clash_api listener"
        );

        // Every selector/urltest group ships non-empty (no template filling).
        let outbounds = config["outbounds"].as_array().expect("outbounds array");
        assert!(!outbounds.is_empty(), "example config needs outbounds");
        let empty: Vec<&str> = outbounds
            .iter()
            .filter(|outbound| {
                matches!(
                    outbound["type"].as_str().unwrap_or_default(),
                    "selector" | "urltest"
                ) && outbound["outbounds"]
                    .as_array()
                    .is_some_and(|list| list.is_empty())
            })
            .map(|outbound| outbound["tag"].as_str().unwrap_or_default())
            .collect();
        assert!(
            empty.is_empty(),
            "example config must not leave empty groups: {empty:?}"
        );
        assert!(has_remote_rule_set(&config));

        // The IPv6 fakeip range must stay out of fc00::/7: the shipped
        // flux.toml lists ULA as direct, so a fakeip inside it would be sent
        // direct and every IPv6 fakeip connection would fail silently (D21).
        for server in config["dns"]["servers"].as_array().expect("dns servers") {
            if server["type"] == "fakeip" {
                let range = server["inet6_range"].as_str().unwrap_or_default();
                assert!(
                    !range.starts_with("fc") && !range.starts_with("fd"),
                    "fakeip inet6_range {range} lies inside the shipped ULA entry"
                );
            }
        }

        // Private destinations have a rule of their own, so a user who takes
        // them off the direct list is handing them to something.
        assert!(
            has_private_rule(&config),
            "example config has no rule for private destinations"
        );
    }

    #[test]
    fn a_private_rule_is_found_wherever_it_is_nested() {
        let plain = json!({ "route": { "rules": [
            { "action": "sniff" },
            { "ip_is_private": true, "outbound": "direct" }
        ]}});
        assert!(has_private_rule(&plain));
        let nested = json!({ "route": { "rules": [
            { "type": "logical", "mode": "or", "rules": [
                { "port": 53 },
                { "ip_is_private": true }
            ], "outbound": "direct" }
        ]}});
        assert!(has_private_rule(&nested));
        let none = json!({ "route": { "rules": [{ "action": "sniff" }], "final": "proxy" } });
        assert!(!has_private_rule(&none));
        assert!(!has_private_rule(&json!({ "outbounds": [] })));
    }

    #[test]
    fn a_leading_byte_order_mark_is_not_a_syntax_error() {
        // Editing sing-box.json on Windows routinely adds one, and the raw
        // serde message points at an invisible byte.
        let value = parse_jsonc("\u{feff}{\"outbounds\": []}").expect("BOM is skipped");
        assert_eq!(value["outbounds"], json!([]));
    }

    #[test]
    fn missing_dns_handling_is_a_warning_not_an_error() {
        // A config with no hijack-dns rule is still valid to build; the caller
        // (fluxd check) only warns (blueprint §9.6).
        let user = json!({
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": { "rules": [{ "action": "sniff" }] }
        });
        assert!(!has_dns_hijack_rule(&user));
        assert!(build_effective(&user, &params()).is_ok());
    }

    #[test]
    fn comment_stripper_preserves_urls_inside_strings() {
        let src = r#"{
            // a line comment
            "url": "https://example.com/path", /* trailing block */
            "note": "not // a comment"
        }"#;
        let value: Value = parse_jsonc(src).expect("parses");
        assert_eq!(value["url"], "https://example.com/path");
        assert_eq!(value["note"], "not // a comment");
    }

    #[test]
    fn counts_insecure_tls_outbounds() {
        let config = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "trojan", "tag": "INSEC-1", "tls": { "enabled": true, "insecure": true } },
                { "type": "vless", "tag": "INSEC-2", "tls": { "enabled": true, "insecure": true } },
                { "type": "trojan", "tag": "SEC", "tls": { "enabled": true, "insecure": false } },
                { "type": "trojan", "tag": "STR", "tls": { "insecure": "true" } },
                "not-an-object"
            ],
            "route": { "final": "INSEC-1" }
        });
        assert_eq!(count_insecure_tls_outbounds(&config), 2);
        assert_eq!(count_insecure_tls_outbounds(&json!({})), 0);
    }
}
