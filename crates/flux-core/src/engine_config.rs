//! Validation and inbound injection for the user's `sing-box.json`.
//!
//! See `docs/spec/engine.md`. Three invariants the builder
//! enforces:
//!
//! * The user config may not declare any `inbound`, and must declare a
//!   non-empty `outbounds` array. Flux injects exactly two tproxy inbounds
//!   (one per family) and owns their addresses and ports.
//! * The injected inbounds carry ONLY `type`, `tag`, `listen`, `listen_port`.
//!   No `sniff*`, `domain_strategy`, `udp_disable_domain_unmapping`,
//!   `bind_interface`, `routing_mark` or `reuse_addr`.
//! * Inbound injection never touches `dns` / `outbounds` / `route` / `log` /
//!   `experimental`, and nothing else in the config may carry one of the two
//!   injected inbound tags. Only those exact tags are reserved: the
//!   mechanism needs its two inbounds to be unambiguous, and nothing wider.
//!
//! Everything here is a pure function of a parsed [`serde_json::Value`], so it
//! is fully testable on any host. Running `sing-box check` is the daemon's
//! job; this module produces the JSON that check then validates.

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
/// conventionally uses for fakeip (`docs/spec/engine.md`).
pub const LISTEN_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
/// RFC 3849 documentation address the IPv6 tproxy inbound binds. See
/// [`LISTEN_V4`].
pub const LISTEN_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 2);
/// Lowest listener port drawn. Above Android's usual `ip_local_port_range`
/// so a draw cannot collide with an ephemeral port.
pub const LISTEN_PORT_MIN: u16 = 61_000;
/// Inclusive upper bound of the listener port draw.
pub const LISTEN_PORT_MAX: u16 = 65_535;

/// Largest accepted user `sing-box.json`, in bytes (`docs/spec/engine.md`).
pub const MAX_ENGINE_CONFIG_BYTES: usize = 8 * 1024 * 1024;

/// Tag of the injected IPv4 tproxy inbound.
pub const INBOUND_TAG_V4: &str = "flux-in-v4";
/// Tag of the injected IPv6 tproxy inbound.
pub const INBOUND_TAG_V6: &str = "flux-in-v6";
/// The only tags a user config may not use: the two the injected inbounds
/// carry. An earlier draft reserved the whole `flux-` prefix, which let a
/// user outbound named `flux-hk` invalidate the entire config.
pub const RESERVED_TAGS: [&str; 2] = [INBOUND_TAG_V4, INBOUND_TAG_V6];

/// Parameters that vary per engine generation (`docs/spec/engine.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineParams {
    /// Monotonic within a boot, never reused.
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

/// Matches `key` against an ASCII schema field name `target` using Go's
/// `strings.EqualFold` semantics (used by `sing-box`'s `contextjson` when
/// decoding struct fields): ASCII case folding plus the only two non-ASCII
/// Unicode scalar values that simple-case-fold to ASCII (`U+017F` `ſ` -> `s`
/// and `U+212A` `K` -> `k`).
fn eq_fold(key: &str, target: &str) -> bool {
    if key.is_ascii() {
        return key.eq_ignore_ascii_case(target);
    }
    let fold = |c: char| match c {
        '\u{017F}' => 's',
        '\u{212A}' => 'k',
        c => c.to_ascii_lowercase(),
    };
    key.chars()
        .map(fold)
        .eq(target.bytes().map(|b| char::from(b.to_ascii_lowercase())))
}

/// Iterates every value in `map` whose key matches the ASCII field name `key`
/// under Go's `strings.EqualFold` semantics, in document order.
///
/// Prefer this over [`get_field`] for nested JSON objects (`route`,
/// `experimental`, `cache_file`, `clash_api`, `dns`), because Go's
/// `encoding/json` merges duplicate folded struct keys in order rather than
/// discarding earlier objects.
pub fn iter_field<'a>(
    map: &'a serde_json::Map<String, Value>,
    key: &'a str,
) -> impl Iterator<Item = &'a Value> + 'a {
    map.iter()
        .filter(move |(k, _)| eq_fold(k, key))
        .map(|(_, v)| v)
}

/// Returns the last value in `map` whose key matches the ASCII field name `key`
/// under Go's `strings.EqualFold` semantics (matching `sing-box`'s
/// `contextjson`, where duplicate folded scalar/slice fields apply in input
/// order and the last entry wins).
pub fn get_field<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.iter()
        .filter(|(k, _)| eq_fold(k, key))
        .map(|(_, v)| v)
        .next_back()
}

/// Returns the effective non-null scalar value for `key` across one or more
/// folded JSON objects in document order, matching Go `encoding/json`
/// semantics (duplicate folded keys apply in order and JSON `null` leaves an
/// existing scalar unchanged).
fn effective_scalar<'a>(
    objects: impl IntoIterator<Item = &'a serde_json::Map<String, Value>>,
    key: &'a str,
) -> Option<&'a Value> {
    objects
        .into_iter()
        .flat_map(|map| iter_field(map, key))
        .filter(|value| !value.is_null())
        .last()
}

/// Returns the effective slice field (`field`) across all folded `section`
/// objects: Go merges duplicate structs in document order while replacing
/// slice fields (including with `nil` on JSON `null`).
fn object_array<'a>(config: &'a Value, section: &'a str, field: &'a str) -> &'a [Value] {
    config
        .as_object()
        .into_iter()
        .flat_map(|root| iter_field(root, section))
        .filter_map(Value::as_object)
        .flat_map(|obj| iter_field(obj, field))
        .last()
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Counts outbound objects whose effective `tls.insecure` is `true`.
pub fn count_insecure_tls_outbounds(value: &Value) -> usize {
    value
        .as_object()
        .and_then(|root| get_field(root, "outbounds"))
        .and_then(Value::as_array)
        .map_or(0, |outbounds| {
            outbounds
                .iter()
                .filter(|outbound| {
                    outbound.as_object().is_some_and(|obj| {
                        effective_scalar(
                            iter_field(obj, "tls").filter_map(Value::as_object),
                            "insecure",
                        )
                        .and_then(Value::as_bool)
                            == Some(true)
                    })
                })
                .count()
        })
}

/// Injects Flux-owned inbounds into one validated user engine configuration.
///
/// Deep-copies the user config, asserts it declares no inbound (including
/// case-folded variants accepted by `sing-box`'s `contextjson`), provides a
/// non-empty `outbounds` array, and carries no reserved tag, then writes
/// exactly the two tproxy inbounds. Nothing else is altered: routing and DNS
/// are the user's authority (`docs/spec/engine.md`).
pub fn build_effective(user: &Value, params: &EngineParams) -> Result<Value, EngineConfigError> {
    let user_obj = user.as_object().ok_or(EngineConfigError::NotAnObject)?;

    for inbounds in iter_field(user_obj, "inbounds") {
        match inbounds {
            Value::Array(items) if items.is_empty() => {}
            Value::Array(_) => return Err(EngineConfigError::UserSuppliedInbound),
            _ => return Err(EngineConfigError::InboundsNotArray),
        }
    }

    let outbounds = get_field(user_obj, "outbounds")
        .and_then(Value::as_array)
        .ok_or(EngineConfigError::OutboundsNotArray)?;
    if outbounds.is_empty() {
        return Err(EngineConfigError::EmptyOutbounds);
    }

    if let Some(tag) = first_reserved_tag(user) {
        return Err(EngineConfigError::ReservedTag(tag));
    }

    let mut effective = user_obj.clone();
    effective.retain(|k, _| !eq_fold(k, "inbounds"));
    effective.insert("inbounds".to_string(), injected_inbounds(params));
    Ok(Value::Object(effective))
}

/// Supplies the engine's default cache destination only when enabled and not
/// explicitly set. All native explicit paths retain their meaning.
///
/// Iterates all folded `experimental` and `cache_file` objects in document
/// order to mirror Go `encoding/json` struct-field merging; JSON `null` leaves
/// an existing scalar field unchanged (so a standalone `"path": null` leaves
/// `path` empty and is completed, while an earlier explicit path is kept).
pub fn complete_cache_path(config: &mut Value, path: &str) {
    let Some(root) = config.as_object_mut() else {
        return;
    };
    let mut enabled = false;
    let mut has_path = false;
    let mut last_cache = None;
    for exp in root
        .iter_mut()
        .filter(|(k, _)| eq_fold(k, "experimental"))
        .filter_map(|(_, v)| v.as_object_mut())
    {
        for cache in exp
            .iter_mut()
            .filter(|(k, _)| eq_fold(k, "cache_file"))
            .filter_map(|(_, v)| v.as_object_mut())
        {
            if let Some(v) = effective_scalar([&*cache], "enabled") {
                enabled = v == &Value::Bool(true);
            }
            if let Some(v) = effective_scalar([&*cache], "path") {
                has_path = v != &Value::String(String::new());
            }
            last_cache = Some(cache);
        }
    }
    if enabled && !has_path {
        if let Some(cache) = last_cache {
            cache.retain(|k, _| !eq_fold(k, "path"));
            cache.insert("path".into(), Value::String(path.into()));
        }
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
            for val in iter_field(map, "tag") {
                if let Value::String(tag) = val {
                    if RESERVED_TAGS.contains(&tag.as_str()) {
                        return Some(tag.clone());
                    }
                }
            }
            map.values().find_map(first_reserved_tag)
        }
        Value::Array(items) => items.iter().find_map(first_reserved_tag),
        _ => None,
    }
}

/// Whether the config already handles captured :53 traffic with a `hijack-dns`
/// route action (`docs/spec/contract.md`, `docs/spec/engine.md`).
///
/// A false result means `fluxd check` must WARN, not reject: the user may
/// deliberately want DNS forwarded verbatim.
pub fn has_dns_hijack_rule(config: &Value) -> bool {
    object_array(config, "route", "rules")
        .iter()
        .any(|rule| rule_has_action(rule, "hijack-dns"))
}

/// Whether any route rule speaks about private destinations (`ip_is_private: true`).
///
/// A user who takes private address space off the direct list hands it to
/// these rules. If none of them mentions it, it follows `route.final`, which
/// is usually a proxy that cannot reach anybody's local network.
pub fn has_private_rule(config: &Value) -> bool {
    fn mentions(value: &Value) -> bool {
        match value {
            Value::Object(object) => {
                effective_scalar([object], "ip_is_private") == Some(&Value::Bool(true))
                    || object.values().any(mentions)
            }
            Value::Array(items) => items.iter().any(mentions),
            _ => false,
        }
    }
    object_array(config, "route", "rules").iter().any(mentions)
}

/// Whether the config has a `sniff` route action, which the shipped example
/// config must carry (`docs/spec/engine.md`).
pub fn has_sniff_rule(config: &Value) -> bool {
    object_array(config, "route", "rules")
        .iter()
        .any(|rule| rule_has_action(rule, "sniff"))
}

/// Whether the config declares any `"type": "remote"` rule set under `route.rule_set`.
///
/// Cold-booting a config with remote rule sets before `sing-box.db` exists
/// requires downloading those rule sets before `sing-box` binds its inbound
/// listeners.
pub fn has_remote_rule_set(config: &Value) -> bool {
    object_array(config, "route", "rule_set")
        .iter()
        .any(|entry| {
            entry.as_object().is_some_and(|obj| {
                effective_scalar([obj], "type").and_then(Value::as_str) == Some("remote")
            })
        })
}

fn rule_has_action(rule: &Value, action: &str) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    if effective_scalar([obj], "action").and_then(Value::as_str) == Some(action) {
        return true;
    }
    get_field(obj, "rules")
        .and_then(Value::as_array)
        .is_some_and(|nested| nested.iter().any(|child| rule_has_action(child, action)))
}

/// Masks JSONC comments with whitespace, preserving token boundaries and error
/// positions. String contents are untouched; an unterminated block comment is
/// left for the JSON parser to reject. Trailing commas are not accepted.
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

/// Parsing strictness for FakeIP CIDR extraction (single source of truth).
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
    /// In `whitelist` mode, an IPv4 FakeIP range is not fully covered by the
    /// user's aggregated IPv4 whitelist (uncovered addresses would go direct).
    UncoveredV4 {
        /// Raw string from the config.
        raw: String,
        /// Parsed FakeIP prefix.
        fake: crate::cidr::Ipv4Cidr,
    },
    /// In `whitelist` mode, an IPv6 FakeIP range is not fully covered by the
    /// user's aggregated IPv6 whitelist (uncovered addresses would go direct).
    UncoveredV6 {
        /// Raw string from the config.
        raw: String,
        /// Parsed FakeIP prefix.
        fake: crate::cidr::Ipv6Cidr,
    },
}

/// Extracted `(raw_string, parsed_cidr)` FakeIP ranges for IPv4 and IPv6.
pub type FakeIpRanges = (
    Vec<(String, crate::cidr::Ipv4Cidr)>,
    Vec<(String, crate::cidr::Ipv6Cidr)>,
);

/// Extracts every `(raw_string, parsed_cidr)` FakeIP range from both modern
/// `"type": "fakeip"` entries in effective `dns.servers` and legacy
/// `/dns/fakeip` objects.
pub fn collect_fakeip_ranges(user: &Value, mode: FakeIpMode) -> Result<FakeIpRanges, FakeIpError> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Some(root) = user.as_object() {
        let legacy_objs: Vec<&serde_json::Map<String, Value>> = iter_field(root, "dns")
            .filter_map(Value::as_object)
            .flat_map(|dns| iter_field(dns, "fakeip"))
            .filter_map(Value::as_object)
            .collect();
        if !legacy_objs.is_empty() {
            let inspect_legacy = match mode {
                FakeIpMode::Canonical => true,
                FakeIpMode::MaskedRuntime => {
                    effective_scalar(legacy_objs.iter().copied(), "enabled")
                        .and_then(Value::as_bool)
                        == Some(true)
                }
            };
            if inspect_legacy {
                extract_fakeip_maps(&legacy_objs, mode, &mut v4, &mut v6)?;
            }
        }
    }
    for server in object_array(user, "dns", "servers") {
        let Some(object) = server.as_object() else {
            continue;
        };
        if effective_scalar([object], "type").and_then(Value::as_str) == Some("fakeip") {
            extract_fakeip_maps(&[object], mode, &mut v4, &mut v6)?;
        }
    }
    Ok((v4, v6))
}

/// Validates that every FakeIP range declared in `user` is captured under the
/// given `[cidr]` policy (`docs/spec/engine.md`):
///
/// * Reserved prefixes (`crate::cidr::reserved_v4` / `reserved_v6`) are always
///   direct and must never overlap any FakeIP range.
/// * In [`ListMode::Blacklist`], FakeIP ranges must also be disjoint from
///   `user_v4` / `user_v6`.
/// * In [`ListMode::Whitelist`], every FakeIP range must be completely covered
///   by the aggregated union of `user_v4` / `user_v6` (by uniqueness of the
///   minimal buddy-merged dyadic cover, containment in the union holds iff a
///   single aggregated prefix contains the FakeIP prefix).
pub fn validate_fakeip_captured(
    user: &Value,
    cidr_mode: crate::config::ListMode,
    user_v4: &[crate::cidr::Ipv4Cidr],
    user_v6: &[crate::cidr::Ipv6Cidr],
    mode: FakeIpMode,
) -> Result<(), FakeIpError> {
    use crate::cidr::{aggregate_v4, aggregate_v6, reserved_v4, reserved_v6, Ipv4Cidr, Ipv6Cidr};
    use crate::config::ListMode;

    let (fake_v4, fake_v6) = collect_fakeip_ranges(user, mode)?;
    let overlap_v4 = |raw, fake, direct| FakeIpError::OverlapV4 { raw, fake, direct };
    let overlap_v6 = |raw, fake, direct| FakeIpError::OverlapV6 { raw, fake, direct };
    reject_overlap(&fake_v4, reserved_v4(), Ipv4Cidr::overlaps, overlap_v4)?;
    reject_overlap(&fake_v6, reserved_v6(), Ipv6Cidr::overlaps, overlap_v6)?;
    match cidr_mode {
        ListMode::Blacklist => {
            reject_overlap(&fake_v4, user_v4, Ipv4Cidr::overlaps, overlap_v4)?;
            reject_overlap(&fake_v6, user_v6, Ipv6Cidr::overlaps, overlap_v6)?;
        }
        ListMode::Whitelist => {
            reject_uncovered(
                &fake_v4,
                user_v4,
                aggregate_v4,
                Ipv4Cidr::contains_prefix,
                |raw, fake| FakeIpError::UncoveredV4 { raw, fake },
            )?;
            reject_uncovered(
                &fake_v6,
                user_v6,
                aggregate_v6,
                Ipv6Cidr::contains_prefix,
                |raw, fake| FakeIpError::UncoveredV6 { raw, fake },
            )?;
        }
    }
    Ok(())
}

fn reject_overlap<C: Copy>(
    fakes: &[(String, C)],
    directs: &[C],
    overlaps: fn(C, C) -> bool,
    err: fn(String, C, C) -> FakeIpError,
) -> Result<(), FakeIpError> {
    for (raw, fake) in fakes {
        if let Some(&direct) = directs.iter().find(|&&d| overlaps(*fake, d)) {
            return Err(err(raw.clone(), *fake, direct));
        }
    }
    Ok(())
}

fn reject_uncovered<C: Copy>(
    fakes: &[(String, C)],
    user: &[C],
    aggregate: fn(&[C]) -> Vec<C>,
    contains: fn(C, &C) -> bool,
    err: fn(String, C) -> FakeIpError,
) -> Result<(), FakeIpError> {
    if fakes.is_empty() {
        return Ok(());
    }
    let allowed = aggregate(user);
    for (raw, fake) in fakes {
        if !allowed.iter().any(|&a| contains(a, fake)) {
            return Err(err(raw.clone(), *fake));
        }
    }
    Ok(())
}

fn extract_fakeip_field<C>(
    objects: &[&serde_json::Map<String, Value>],
    field: &'static str,
    mode: FakeIpMode,
    parse: fn(&str) -> Result<C, crate::cidr::CidrError>,
    parse_masked: fn(&str) -> Result<C, crate::cidr::CidrError>,
    out: &mut Vec<(String, C)>,
) -> Result<(), FakeIpError> {
    let parser = match mode {
        FakeIpMode::Canonical => parse,
        FakeIpMode::MaskedRuntime => parse_masked,
    };
    if let Some(raw_val) = effective_scalar(objects.iter().copied(), field) {
        let range = raw_val
            .as_str()
            .ok_or(FakeIpError::NonStringRange { field })?;
        let parsed = parser(range).map_err(|error| FakeIpError::InvalidCidr {
            field,
            raw: range.to_string(),
            error,
        })?;
        out.push((range.to_string(), parsed));
    }
    Ok(())
}

fn extract_fakeip_maps(
    objects: &[&serde_json::Map<String, Value>],
    mode: FakeIpMode,
    v4: &mut Vec<(String, crate::cidr::Ipv4Cidr)>,
    v6: &mut Vec<(String, crate::cidr::Ipv6Cidr)>,
) -> Result<(), FakeIpError> {
    use crate::cidr::{Ipv4Cidr, Ipv6Cidr};

    extract_fakeip_field(
        objects,
        "inet4_range",
        mode,
        Ipv4Cidr::parse,
        Ipv4Cidr::parse_masked,
        v4,
    )?;
    extract_fakeip_field(
        objects,
        "inet6_range",
        mode,
        Ipv6Cidr::parse,
        Ipv6Cidr::parse_masked,
        v6,
    )
}

/// Asserts the injected inbound object carries only the four allowed keys.
#[cfg(test)]
fn injected_keys_are_minimal(inbound: &serde_json::Map<String, Value>) -> bool {
    const ALLOWED: [&str; 4] = ["type", "tag", "listen", "listen_port"];
    inbound.len() == ALLOWED.len() && ALLOWED.iter().all(|k| inbound.contains_key(*k))
}

/// The sing-box example config shipped with the module, embedded at build time
/// so the shipped-config structural assertion travels with the crate.
pub const EXAMPLE_CONFIG_JSONC: &str = include_str!("../../../module/sing-box.example.json");

#[cfg(test)]
mod tests {
    #[test]
    fn only_an_enabled_implicit_cache_path_is_completed() {
        for cache in [
            json!({"enabled": true}),
            json!({"enabled": true, "path": ""}),
            json!({"enabled": true, "path": null}),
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
            json!({"enabled": true, "path": 123}),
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

    // User JSON forbids its own inbound; effective JSON injects exactly two
    // tproxy inbounds without any forbidden key.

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

    // The shipped example sing-box config parses, has no inbound, carries both
    // the sniff and hijack-dns route rules, and a config missing :53 handling
    // warns rather than errors.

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

        // Both route rules remain present.
        assert!(has_sniff_rule(&config), "example config lacks a sniff rule");
        assert!(
            has_dns_hijack_rule(&config),
            "example config lacks a hijack-dns rule"
        );

        // A shipped example must never open a control port.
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
        // direct and every IPv6 fakeip connection would fail silently.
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
        let negated = json!({ "route": { "rules": [
            { "ip_is_private": false, "outbound": "proxy" }
        ]}});
        assert!(!has_private_rule(&negated));
        let logical_hijack = json!({ "route": { "rules": [
            { "type": "logical", "mode": "and", "rules": [
                { "port": 53, "action": "hijack-dns" }
            ]}
        ]}});
        assert!(has_dns_hijack_rule(&logical_hijack));
    }

    #[test]
    fn validate_fakeip_captured_enforces_whitelist_cover_and_reserved() {
        use crate::cidr::{Ipv4Cidr, Ipv6Cidr};
        use crate::config::ListMode;

        let cfg = json!({
            "dns": { "servers": [{
                "type": "fakeip",
                "inet4_range": "198.18.0.0/15",
                "inet6_range": "2001:db8:f::/48"
            }]}
        });
        let p = |s: &str| Ipv4Cidr::parse(s).unwrap();
        let p6 = |s: &str| Ipv6Cidr::parse(s).unwrap();

        // Blacklist: disjoint ok, overlap rejected.
        assert!(validate_fakeip_captured(
            &cfg,
            ListMode::Blacklist,
            &[p("10.0.0.0/8")],
            &[p6("fc00::/7")],
            FakeIpMode::Canonical,
        )
        .is_ok());
        assert!(matches!(
            validate_fakeip_captured(
                &cfg,
                ListMode::Blacklist,
                &[p("198.19.0.0/16")],
                &[],
                FakeIpMode::Canonical,
            ),
            Err(FakeIpError::OverlapV4 { .. })
        ));

        // Whitelist: uncovered or partially covered rejected; split buddy cover accepted.
        assert!(matches!(
            validate_fakeip_captured(
                &cfg,
                ListMode::Whitelist,
                &[p("198.18.0.0/16")],
                &[p6("2001:db8:f::/48")],
                FakeIpMode::Canonical,
            ),
            Err(FakeIpError::UncoveredV4 { .. })
        ));
        assert!(matches!(
            validate_fakeip_captured(
                &cfg,
                ListMode::Whitelist,
                &[p("198.18.0.0/16"), p("198.19.0.0/16")],
                &[p6("2001:db8:f::/49")],
                FakeIpMode::Canonical,
            ),
            Err(FakeIpError::UncoveredV6 { .. })
        ));
        assert!(validate_fakeip_captured(
            &cfg,
            ListMode::Whitelist,
            &[p("198.18.0.0/16"), p("198.19.0.0/16")],
            &[p6("2001:db8:f::/49"), p6("2001:db8:f:8000::/49")],
            FakeIpMode::Canonical,
        )
        .is_ok());

        // Reserved listener address is always rejected even when whitelist is 0.0.0.0/0.
        let bad_res = json!({
            "dns": { "servers": [{ "type": "fakeip", "inet4_range": "198.51.100.0/24" }] }
        });
        assert!(matches!(
            validate_fakeip_captured(
                &bad_res,
                ListMode::Whitelist,
                &[p("0.0.0.0/0")],
                &[],
                FakeIpMode::Canonical,
            ),
            Err(FakeIpError::OverlapV4 { .. })
        ));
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
        // (fluxd check) only warns.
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

    #[test]
    fn case_folded_and_unicode_equalfold_keys_are_enforced() {
        use crate::cidr::Ipv4Cidr;
        use crate::config::ListMode;

        // Mixed-case `Inbounds` is rejected; duplicate with empty `inbounds` cannot hide it.
        let mixed_in = json!({
            "Inbounds": [{ "type": "mixed", "tag": "m", "listen": "127.0.0.1", "listen_port": 17890 }],
            "inbounds": [],
            "outbounds": [{ "type": "direct", "tag": "d" }]
        });
        assert_eq!(
            build_effective(&mixed_in, &params()),
            Err(EngineConfigError::UserSuppliedInbound)
        );

        // Non-array and empty folded `Inbounds` (including Unicode long s U+017F -> s).
        let long_s_in = json!({
            "inbound\u{017F}": [{ "type": "mixed" }],
            "outbounds": [{ "type": "direct" }]
        });
        assert_eq!(
            build_effective(&long_s_in, &params()),
            Err(EngineConfigError::UserSuppliedInbound)
        );

        let empty_folded = json!({
            "Inbounds": [],
            "outbounds": [{ "type": "direct", "tag": "d", "headers": { "User-Agent": "ok" } }]
        });
        let eff = build_effective(&empty_folded, &params()).unwrap();
        let eff_obj = eff.as_object().unwrap();
        assert!(!eff_obj.contains_key("Inbounds"));
        assert_eq!(eff_obj["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(eff_obj["outbounds"][0]["headers"]["User-Agent"], "ok");

        // Reserved tag behind mixed-case `Tag` alongside a benign `tag`.
        let folded_tag = json!({
            "outbounds": [{ "type": "direct", "tag": "ok", "Tag": INBOUND_TAG_V4 }]
        });
        assert_eq!(
            build_effective(&folded_tag, &params()),
            Err(EngineConfigError::ReservedTag(INBOUND_TAG_V4.to_string()))
        );

        // Mixed-case `DNS` / `Servers` / `Inet4_Range` and Kelvin sign U+212A `faKeip` legacy key.
        let folded_fakeip = json!({
            "DNS": {
                "Servers": [{ "type": "fakeip", "tag": "f", "Inet4_Range": "198.18.0.0/15" }],
                "fa\u{212A}eip": { "Enabled": true, "INET4_RANGE": "10.0.0.0/8" }
            }
        });
        assert!(matches!(
            validate_fakeip_captured(
                &folded_fakeip,
                ListMode::Blacklist,
                &[Ipv4Cidr::parse("198.18.0.0/15").unwrap()],
                &[],
                FakeIpMode::MaskedRuntime,
            ),
            Err(FakeIpError::OverlapV4 { .. })
        ));
        assert!(matches!(
            validate_fakeip_captured(
                &folded_fakeip,
                ListMode::Blacklist,
                &[Ipv4Cidr::parse("10.0.0.0/8").unwrap()],
                &[],
                FakeIpMode::MaskedRuntime,
            ),
            Err(FakeIpError::OverlapV4 { .. })
        ));

        // Folded `Experimental.Cache_File` completion and `TLS.Insecure` counting.
        let mut cache_cfg = json!({
            "Experimental": { "Cache_File": { "Enabled": true, "Path": "" } },
            "Outbounds": [{ "type": "trojan", "TLS": { "Insecure": true } }],
            "Route": { "Rules": [{ "IP_Is_Private": true, "Action": "hijack-dns" }] }
        });
        complete_cache_path(&mut cache_cfg, "/tmp/db");
        assert_eq!(cache_cfg["Experimental"]["Cache_File"]["path"], "/tmp/db");
        assert!(!cache_cfg["Experimental"]["Cache_File"]
            .as_object()
            .unwrap()
            .contains_key("Path"));
        assert_eq!(count_insecure_tls_outbounds(&cache_cfg), 1);
        assert!(has_private_rule(&cache_cfg));
        assert!(has_dns_hijack_rule(&cache_cfg));
    }

    #[test]
    fn duplicate_folded_struct_merge_and_null_cache_path() {
        // Go merges duplicate `route` structs without dropping earlier `rules`/`rule_set`.
        let merged_route = json!({
            "route": {
                "rule_set": [{ "type": "remote", "tag": "r" }],
                "rules": [{ "ip_is_private": true, "action": "sniff" }]
            },
            "Route": { "final": "direct" }
        });
        assert!(has_remote_rule_set(&merged_route));
        assert!(has_private_rule(&merged_route));
        assert!(has_sniff_rule(&merged_route));

        // A later folded `rules` slice replaces the earlier one (including `[]` / `null`).
        let replaced_route = json!({
            "route": { "rules": [{ "action": "hijack-dns" }] },
            "Route": { "Rules": [] }
        });
        assert!(!has_dns_hijack_rule(&replaced_route));
        let nulled_route = json!({
            "route": { "rule_set": [{ "type": "remote" }] },
            "Route": { "rule_set": null }
        });
        assert!(!has_remote_rule_set(&nulled_route));

        // Duplicate `experimental` merges `cache_file` and completes into the last `cache_file`.
        let mut merged_exp = json!({
            "experimental": { "cache_file": { "enabled": true } },
            "Experimental": { "clash_api": {} }
        });
        complete_cache_path(&mut merged_exp, "/tmp/db");
        assert_eq!(merged_exp["experimental"]["cache_file"]["path"], "/tmp/db");

        // Later folded `cache_file.enabled: false` suppresses completion.
        let mut disabled_exp = json!({
            "experimental": { "cache_file": { "enabled": true } },
            "Experimental": { "Cache_File": { "enabled": false } }
        });
        let orig = disabled_exp.clone();
        complete_cache_path(&mut disabled_exp, "/tmp/db");
        assert_eq!(disabled_exp, orig);

        // Standalone `"path": null` is completed, while `"Path": null` after an explicit
        // path leaves the explicit path intact (Go `encoding/json` null-is-no-op on string).
        let mut null_path =
            json!({ "experimental": { "cache_file": { "enabled": true, "Path": null } } });
        complete_cache_path(&mut null_path, "/tmp/db");
        assert_eq!(null_path["experimental"]["cache_file"]["path"], "/tmp/db");

        let mut kept_path = json!({
            "experimental": { "cache_file": { "enabled": true, "path": "user.db" } },
            "Experimental": { "cache_file": { "Path": null } }
        });
        let orig_kept = kept_path.clone();
        complete_cache_path(&mut kept_path, "/tmp/db");
        assert_eq!(kept_path, orig_kept);

        // Public `get_field` / `iter_field` sanity check (including U+017F / U+212A).
        let obj = json!({ "a": 1, "A": 2, "key": 3, "\u{212A}ey": 4 });
        let map = obj.as_object().unwrap();
        assert_eq!(get_field(map, "a"), Some(&json!(2)));
        assert_eq!(
            iter_field(map, "KEY").collect::<Vec<_>>(),
            vec![&json!(3), &json!(4)]
        );
    }

    #[test]
    fn effective_scalar_and_scoped_dns_servers_follow_go_semantics() {
        // Later folded `tls.insecure: false` overrides an earlier `true`, while
        // `null` leaves an earlier `true` intact.
        let tls_overridden = json!({
            "outbounds": [
                { "type": "trojan", "tls": { "insecure": true }, "TLS": { "insecure": false } },
                { "type": "trojan", "tls": { "insecure": true, "Insecure": null } }
            ]
        });
        assert_eq!(count_insecure_tls_outbounds(&tls_overridden), 1);

        // Later folded `type: local` overrides earlier `type: remote`.
        let rule_set = json!({
            "route": { "rule_set": [{ "type": "remote", "Type": "local", "tag": "r" }] }
        });
        assert!(!has_remote_rule_set(&rule_set));

        // Modern fakeip extraction is scoped to effective `dns.servers` (ignoring
        // unrelated subtrees and superseded `dns.servers` slices), and folded
        // legacy `dns.fakeip` merges `enabled` in document order.
        let scoped = json!({
            "dns": {
                "servers": [{ "type": "fakeip", "inet4_range": "10.0.0.0/8" }],
                "fakeip": { "enabled": true, "inet4_range": "10.0.0.0/8" }
            },
            "DNS": {
                "servers": [{ "type": "fakeip", "inet4_range": "198.18.0.0/15" }],
                "FakeIP": { "enabled": false }
            },
            "experimental": {
                "unrelated": { "type": "fakeip", "inet4_range": "not-a-cidr" }
            }
        });
        let (v4, v6) = collect_fakeip_ranges(&scoped, FakeIpMode::MaskedRuntime).unwrap();
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].0, "198.18.0.0/15");
        assert!(v6.is_empty());
    }
}
