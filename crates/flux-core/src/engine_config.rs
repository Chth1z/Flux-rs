//! Generation and validation of the user's `template.json`.
//!
//! Implements blueprint §9.0, §9.1 and §9.6. Three invariants the generator
//! enforces:
//!
//! * The user config may not declare any `inbound`. Flux injects exactly two
//!   tproxy inbounds (one per family) and owns their addresses and ports.
//! * The injected inbounds carry ONLY `type`, `tag`, `listen`, `listen_port`.
//!   No `sniff*`, `domain_strategy`, `udp_disable_domain_unmapping`,
//!   `bind_interface`, `routing_mark` or `reuse_addr` (blueprint §9.1–§9.3).
//! * Template generation changes only `outbounds`: it fills empty groups and
//!   appends refined nodes. Replacing that field with the template field must
//!   recover a deeply equal value (§28.2).
//! * Inbound injection never touches `dns` / `outbounds` / `route` / `log` /
//!   `experimental`, and nothing else in the config may carry one of the two
//!   injected inbound tags (§9.6). Only those exact tags are reserved: the
//!   mechanism needs its two inbounds to be unambiguous, and nothing wider.
//!
//! Everything here is a pure function of a parsed [`serde_json::Value`], so it
//! is fully testable on any host. Running `sing-box check` is the daemon's job
//! (blueprint §9.4); this module produces the JSON that check then validates.

/// Re-exported because [`parse_jsonc`] returns it: without this a caller
/// outside the crate cannot name the type it is handed.
pub use serde_json::Value;
use serde_json::{json, Map};

use std::collections::{HashMap, HashSet};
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

/// Largest accepted user `template.json`, in bytes (blueprint §9.6).
pub const MAX_ENGINE_CONFIG_BYTES: usize = 8 * 1024 * 1024;

/// Tag of the injected IPv4 tproxy inbound.
pub const INBOUND_TAG_V4: &str = "flux-in-v4";
/// Tag of the injected IPv6 tproxy inbound.
pub const INBOUND_TAG_V6: &str = "flux-in-v6";
/// Tag of the internal fail-closed `block` outbound synthesized when an empty
/// regional group must remain referenced in `outbounds` (C15).
pub const EMPTY_GROUP_TAG: &str = "flux-empty-group";
/// The only tags a user config may not use: the two the injected inbounds
/// carry. An earlier draft reserved the whole `flux-` prefix, which let a
/// provider naming a node `flux-hk` invalidate the entire generated config.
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

/// One subscription node after Batch C refinement and region grouping.
///
/// Batch B feeds an empty slice. Keeping the already-refined outbound and its
/// group names together makes generation a pure fill-and-append operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefinedNode {
    /// Official sing-box outbound object, including its unique tag.
    pub outbound: Value,
    /// Template group tags this node belongs to.
    pub groups: Vec<String>,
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
    /// The template's top-level `outbounds` was absent or not an array.
    OutboundsNotArray,
    /// A refined node was not an outbound object.
    NodeNotAnObject,
    /// A refined node had no non-empty string tag.
    NodeTagMissing,
    /// Groups were still empty after the fill and there was no node to put in
    /// them. The template is not a runnable configuration yet, and the engine
    /// rejects an empty group outright, so the candidate never reaches it.
    UnfilledGroups(Vec<String>),
}

/// Output of [`generate_from_template`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedConfig {
    /// Complete sing-box JSON document ready for [`build_effective`].
    pub value: Value,
    /// Template regional groups that started empty and matched zero nodes.
    /// Callers surface each as a `region_empty:<tag>` warning.
    pub empty_groups: Vec<String>,
    /// Number of outbound objects in [`Self::value`] with `tls.insecure == true`.
    pub insecure_tls_nodes: usize,
}

/// Generates the engine-owned configuration from a user-owned template.
///
/// Only `outbounds` is modified (§28.2): empty selector/urltest groups are
/// filled from refined node tags, refined outbound objects are appended, and
/// empty regional groups that match zero nodes are handled fail-closed (C15):
///
/// * If a parent `selector`/`urltest` still keeps at least one non-direct
///   member after removing the empty regional tags, those empty tags are
///   pruned from the parent (and from its `"default"` if set).
/// * Any empty regional group no longer referenced anywhere in the document
///   or refined nodes is dropped from `outbounds`.
/// * Any empty regional group still referenced (for example by a custom route
///   rule or a parent selector that has no other proxy member) is filled with
///   [`EMPTY_GROUP_TAG`], and a single `{"type": "block", "tag":
///   "flux-empty-group"}` outbound is appended. An empty group NEVER falls
///   back to `DIRECT`.
///
/// `PROXY`, `GLOBAL` and `AUTO` receive every node; other groups receive nodes
/// carrying that exact group name. Every field outside `outbounds` is cloned
/// unchanged. With no nodes at all and any empty group in the template, the
/// candidate is refused as [`EngineConfigError::UnfilledGroups`].
pub fn generate_from_template(
    template: &Value,
    nodes: &[RefinedNode],
) -> Result<GeneratedConfig, EngineConfigError> {
    let template_object = template.as_object().ok_or(EngineConfigError::NotAnObject)?;
    template_object
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or(EngineConfigError::OutboundsNotArray)?;

    let node_tags: Vec<&str> = nodes
        .iter()
        .map(|node| {
            let object = node
                .outbound
                .as_object()
                .ok_or(EngineConfigError::NodeNotAnObject)?;
            object
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .ok_or(EngineConfigError::NodeTagMissing)
        })
        .collect::<Result<Vec<_>, _>>()?;

    if contains_exact_tag(template, EMPTY_GROUP_TAG) || node_tags.contains(&EMPTY_GROUP_TAG) {
        return Err(EngineConfigError::ReservedTag(EMPTY_GROUP_TAG.to_string()));
    }

    let mut by_group: HashMap<&str, Vec<usize>> = HashMap::new();
    for (node_idx, node) in nodes.iter().enumerate() {
        for group in &node.groups {
            let indices = by_group.entry(group.as_str()).or_default();
            if indices.last().copied() != Some(node_idx) {
                indices.push(node_idx);
            }
        }
    }

    let direct_tags: HashSet<&str> = template_object
        .get("outbounds")
        .and_then(Value::as_array)
        .expect("template outbounds was checked")
        .iter()
        .filter_map(|outbound| {
            let object = outbound.as_object()?;
            if object.get("type").and_then(Value::as_str) == Some("direct") {
                object.get("tag").and_then(Value::as_str)
            } else {
                None
            }
        })
        .collect();

    let mut generated = template.clone();
    let mut unfilled = Vec::new();
    let mut empty_entries: Vec<(usize, String)> = Vec::new();

    {
        let outbounds = generated
            .get_mut("outbounds")
            .and_then(Value::as_array_mut)
            .expect("template outbounds was checked");
        for (idx, group) in outbounds.iter_mut().enumerate() {
            let Some(object) = group.as_object_mut() else {
                continue;
            };
            let kind = object.get("type").and_then(Value::as_str);
            if !matches!(kind, Some("selector") | Some("urltest")) {
                continue;
            }
            let Some(members) = object.get("outbounds").and_then(Value::as_array) else {
                continue;
            };
            if !members.is_empty() {
                continue;
            }
            let Some(group_tag) = object.get("tag").and_then(Value::as_str) else {
                continue;
            };
            if nodes.is_empty() {
                unfilled.push(group_tag.to_string());
                continue;
            }
            let filled: Vec<Value> = if matches!(group_tag, "PROXY" | "GLOBAL" | "AUTO") {
                node_tags
                    .iter()
                    .map(|&node_tag| Value::String(node_tag.to_string()))
                    .collect()
            } else {
                by_group
                    .get(group_tag)
                    .map(|indices| {
                        indices
                            .iter()
                            .map(|&node_idx| Value::String(node_tags[node_idx].to_string()))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            if filled.is_empty() {
                empty_entries.push((idx, group_tag.to_string()));
            } else {
                object.insert("outbounds".to_string(), Value::Array(filled));
            }
        }
    }

    if !unfilled.is_empty() {
        return Err(EngineConfigError::UnfilledGroups(unfilled));
    }

    let empty_groups: Vec<String> = empty_entries.iter().map(|(_, tag)| tag.clone()).collect();
    let mut primary_referenced = [false; 3];

    if !empty_entries.is_empty() {
        let empty_index_set: HashSet<usize> = empty_entries.iter().map(|(idx, _)| *idx).collect();
        let empty_tag_set: HashSet<&str> =
            empty_entries.iter().map(|(_, tag)| tag.as_str()).collect();

        // Pass 2: prune empty regional tags from parent selector/urltest
        // outbounds whenever at least one non-direct member remains.
        if let Some(outbounds) = generated.get_mut("outbounds").and_then(Value::as_array_mut) {
            for (idx, group) in outbounds.iter_mut().enumerate() {
                if empty_index_set.contains(&idx) {
                    continue;
                }
                let Some(object) = group.as_object_mut() else {
                    continue;
                };
                let kind = object.get("type").and_then(Value::as_str);
                if !matches!(kind, Some("selector") | Some("urltest")) {
                    continue;
                }
                let Some(members) = object.get("outbounds").and_then(Value::as_array) else {
                    continue;
                };
                let mut removed_any = false;
                let mut keeps_proxy_member = false;
                for member in members {
                    if member
                        .as_str()
                        .is_some_and(|tag| empty_tag_set.contains(tag))
                    {
                        removed_any = true;
                    } else if member.as_str().is_none_or(|tag| !direct_tags.contains(tag)) {
                        keeps_proxy_member = true;
                    }
                }
                if removed_any && keeps_proxy_member {
                    if let Some(Value::Array(members)) = object.get_mut("outbounds") {
                        members.retain(|member| {
                            member
                                .as_str()
                                .is_none_or(|tag| !empty_tag_set.contains(tag))
                        });
                    }
                    if object
                        .get("default")
                        .and_then(Value::as_str)
                        .is_some_and(|default| empty_tag_set.contains(default))
                    {
                        object.remove("default");
                    }
                }
            }
        }

        // Pass 3: keep empty groups that are still referenced as outbound/detour
        // targets anywhere outside the empty group entries themselves (including
        // `outbounds[0]` when `route.final` is omitted or `""`, since sing-box
        // treats `outbounds[0]` as the implicit default outbound — dropping it
        // could slide `DIRECT` into slot 0 and fail-open C15), filling them with
        // an internal `block` outbound; drop unreferenced ones cleanly.
        let retained: Vec<bool> = {
            let explicit_final = generated
                .pointer("/route/final")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let mut route_or_dns_refs = HashSet::new();
            collect_route_or_dns_refs(&generated, &mut route_or_dns_refs);
            for (slot, primary) in ["PROXY", "GLOBAL", "AUTO"].into_iter().enumerate() {
                primary_referenced[slot] = route_or_dns_refs.contains(primary);
            }
            let mut refs = route_or_dns_refs;
            if let Some(items) = generated.get("outbounds").and_then(Value::as_array) {
                for (idx, item) in items.iter().enumerate() {
                    if !empty_index_set.contains(&idx) {
                        collect_outbound_refs(item, &mut refs);
                    }
                }
            }
            for node in nodes {
                collect_outbound_refs(&node.outbound, &mut refs);
            }
            empty_entries
                .iter()
                .map(|(idx, tag)| {
                    (explicit_final.is_none() && *idx == 0) || refs.contains(tag.as_str())
                })
                .collect()
        };

        let mut needs_block = false;
        let mut drop_indices = HashSet::new();
        let outbounds = generated
            .get_mut("outbounds")
            .and_then(Value::as_array_mut)
            .expect("template outbounds was checked");
        for (pos, (idx, _)) in empty_entries.iter().enumerate() {
            if retained[pos] {
                if let Some(object) = outbounds[*idx].as_object_mut() {
                    object.insert(
                        "outbounds".to_string(),
                        Value::Array(vec![Value::String(EMPTY_GROUP_TAG.to_string())]),
                    );
                    needs_block = true;
                }
            } else {
                drop_indices.insert(*idx);
            }
        }
        if !drop_indices.is_empty() {
            let mut idx = 0usize;
            outbounds.retain(|_| {
                let keep = !drop_indices.contains(&idx);
                idx += 1;
                keep
            });
        }
        if needs_block {
            outbounds.push(json!({
                "type": "block",
                "tag": EMPTY_GROUP_TAG,
            }));
        }
    }

    let outbounds = generated
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .expect("template outbounds was checked");
    outbounds.extend(nodes.iter().map(|node| node.outbound.clone()));

    // Fail closed if the effective default route (`route.final`, or
    // `outbounds[0]` when `route.final` is omitted in sing-box) or an
    // active `PROXY`/`GLOBAL`/`AUTO` group referenced by routing/DNS reaches
    // `EMPTY_GROUP_TAG` without reaching any actual proxy outbound: reporting
    // `Active` while proxied traffic 100% blackholes into `block` would violate
    // fail-loud honesty.
    if !nodes.is_empty() && !empty_groups.is_empty() {
        let outbound_by_tag = index_outbounds_by_tag(&generated);
        let effective_final = generated
            .pointer("/route/final")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                generated
                    .get("outbounds")
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                    .and_then(|first| first.get("tag"))
                    .and_then(Value::as_str)
            });
        if let Some(final_tag) = effective_final {
            if route_target_only_blocks(&outbound_by_tag, final_tag) {
                return Err(EngineConfigError::UnfilledGroups(empty_groups));
            }
        }
        for (slot, primary) in ["PROXY", "GLOBAL", "AUTO"].into_iter().enumerate() {
            if primary_referenced[slot] && route_target_only_blocks(&outbound_by_tag, primary) {
                return Err(EngineConfigError::UnfilledGroups(empty_groups));
            }
        }
    }

    let insecure_tls_nodes = count_insecure_tls_outbounds(&generated);
    Ok(GeneratedConfig {
        value: generated,
        empty_groups,
        insecure_tls_nodes,
    })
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

fn index_outbounds_by_tag(generated: &Value) -> HashMap<&str, &Map<String, Value>> {
    let mut by_tag = HashMap::new();
    if let Some(outbounds) = generated.get("outbounds").and_then(Value::as_array) {
        for obj in outbounds.iter().filter_map(Value::as_object) {
            if let Some(tag) = obj.get("tag").and_then(Value::as_str) {
                by_tag.entry(tag).or_insert(obj);
            }
        }
    }
    by_tag
}

/// True when `target_tag` in `outbound_by_tag` reaches [`EMPTY_GROUP_TAG`]
/// and reaches zero real proxy outbounds (e.g. a custom template without `AUTO`
/// whose regional groups all matched zero nodes).
fn route_target_only_blocks(
    outbound_by_tag: &HashMap<&str, &Map<String, Value>>,
    target_tag: &str,
) -> bool {
    let mut visited = HashSet::new();
    let mut stack = vec![target_tag];
    let mut reaches_empty_block = false;

    while let Some(tag) = stack.pop() {
        if !visited.insert(tag) {
            continue;
        }
        if tag == EMPTY_GROUP_TAG {
            reaches_empty_block = true;
            continue;
        }
        let Some(object) = outbound_by_tag.get(tag) else {
            continue;
        };
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match kind {
            "selector" | "urltest" => {
                if let Some(members) = object.get("outbounds").and_then(Value::as_array) {
                    for member in members.iter().filter_map(Value::as_str) {
                        stack.push(member);
                    }
                }
            }
            "direct" | "block" | "dns" | "" => {}
            _ => return false,
        }
    }
    reaches_empty_block
}

fn contains_exact_tag(value: &Value, expected: &str) -> bool {
    match value {
        Value::Object(map) => {
            if map.get("tag").and_then(Value::as_str) == Some(expected) {
                return true;
            }
            map.values().any(|v| contains_exact_tag(v, expected))
        }
        Value::Array(items) => items.iter().any(|v| contains_exact_tag(v, expected)),
        _ => false,
    }
}

fn collect_outbound_refs<'a>(outbound: &'a Value, out: &mut HashSet<&'a str>) {
    let Some(map) = outbound.as_object() else {
        return;
    };
    let kind = map.get("type").and_then(Value::as_str).unwrap_or_default();
    if matches!(kind, "selector" | "urltest") {
        if let Some(members) = map.get("outbounds").and_then(Value::as_array) {
            out.extend(members.iter().filter_map(Value::as_str));
        }
        if let Some(default) = map.get("default").and_then(Value::as_str) {
            out.insert(default);
        }
    }
    collect_detour_refs(outbound, out);
}

fn collect_route_or_dns_refs<'a>(generated: &'a Value, out: &mut HashSet<&'a str>) {
    let Some(top) = generated.as_object() else {
        return;
    };
    for (key, value) in top {
        if key == "outbounds" {
            continue;
        }
        if key == "route" {
            if let Some(tag) = value.get("final").and_then(Value::as_str) {
                out.insert(tag);
            }
        }
        collect_route_or_detour_refs(value, out);
    }
}

fn collect_route_or_detour_refs<'a>(value: &'a Value, out: &mut HashSet<&'a str>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "outbound" || key == "detour" || key.ends_with("_detour") {
                    if let Some(tag) = child.as_str() {
                        out.insert(tag);
                    }
                    if key == "outbound" {
                        if let Some(arr) = child.as_array() {
                            out.extend(arr.iter().filter_map(Value::as_str));
                        }
                    }
                }
                collect_route_or_detour_refs(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_route_or_detour_refs(child, out);
            }
        }
        _ => {}
    }
}

fn collect_detour_refs<'a>(value: &'a Value, out: &mut HashSet<&'a str>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "detour" || key.ends_with("_detour") {
                    if let Some(tag) = child.as_str() {
                        out.insert(tag);
                    }
                }
                collect_detour_refs(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_detour_refs(child, out);
            }
        }
        _ => {}
    }
}

/// Node tags a generated configuration carries that no group selects.
///
/// The engine would run such a configuration happily and proxy nothing through
/// those nodes, so `check` and `status` say so rather than reporting a clean
/// Active (§17.1).
pub fn unreferenced_node_tags(generated: &Value) -> Vec<String> {
    let Some(outbounds) = generated.get("outbounds").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut node_tags: Vec<&str> = Vec::new();
    let mut selected: HashSet<&str> = HashSet::new();
    for outbound in outbounds {
        let Some(object) = outbound.as_object() else {
            continue;
        };
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if matches!(kind, "selector" | "urltest") {
            if let Some(members) = object.get("outbounds").and_then(Value::as_array) {
                selected.extend(members.iter().filter_map(Value::as_str));
            }
            continue;
        }
        if matches!(kind, "direct" | "block" | "dns" | "") {
            continue;
        }
        if let Some(tag) = object.get("tag").and_then(Value::as_str) {
            node_tags.push(tag);
        }
    }
    node_tags
        .into_iter()
        .filter(|tag| !selected.contains(tag))
        .map(str::to_string)
        .collect()
}

/// Injects Flux-owned inbounds into one generated engine configuration.
///
/// Deep-copies the generated config, asserts it declares no inbound and no reserved
/// tag, then writes exactly the two tproxy inbounds. Nothing else is altered:
/// routing and DNS are the user's authority (blueprint §9.6).
pub fn build_effective(user: &Value, params: &EngineParams) -> Result<Value, EngineConfigError> {
    let user_obj = user.as_object().ok_or(EngineConfigError::NotAnObject)?;

    match user_obj.get("inbounds") {
        None => {}
        Some(Value::Array(items)) if items.is_empty() => {}
        Some(Value::Array(_)) => return Err(EngineConfigError::UserSuppliedInbound),
        Some(_) => return Err(EngineConfigError::InboundsNotArray),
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
pub fn complete_cache_path(generated: &mut Value, path: &str) {
    let Some(cache) = generated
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

/// Whether the config has a `sniff` route action, which the shipped default
/// must carry (blueprint §1.3.4, §9.6).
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
    /// (`xtask` validation of the shipped `module/template.json`).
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
fn injected_keys_are_minimal(inbound: &Map<String, Value>) -> bool {
    const ALLOWED: [&str; 4] = ["type", "tag", "listen", "listen_port"];
    inbound.len() == ALLOWED.len() && ALLOWED.iter().all(|k| inbound.contains_key(*k))
}

/// The sing-box config template shipped with the module, embedded at build time
/// so the §15.2 test 4 assertion travels with the crate.
pub const DEFAULT_TEMPLATE_JSONC: &str = include_str!("../../../module/template.json");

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

    #[test]
    fn generation_changes_only_outbounds_and_is_pure() {
        let template = json!({
            "log": { "level": "warn", "timestamp": true },
            "dns": { "strategy": "prefer_ipv6" },
            "outbounds": [
                { "type": "direct", "tag": "DIRECT", "custom": 1.25 },
                { "type": "selector", "tag": "PROXY", "outbounds": [] },
                { "type": "urltest", "tag": "EUROPE", "outbounds": [] },
                { "type": "selector", "tag": "PINNED", "outbounds": ["DIRECT"] }
            ],
            "route": { "rules": [{ "action": "sniff", "preserve": [1, 2, 3] }] },
            "experimental": { "cache_file": { "enabled": false } },
            "unknown_future_field": { "must_survive": null }
        });
        let nodes = vec![
            RefinedNode {
                outbound: json!({ "type": "shadowsocks", "tag": "Paris", "server": "example" }),
                groups: vec!["EUROPE".to_string()],
            },
            RefinedNode {
                outbound: json!({ "type": "trojan", "tag": "Tokyo", "server": "example" }),
                groups: vec!["ASIA".to_string()],
            },
        ];

        let generated = generate_from_template(&template, &nodes).expect("generation");
        assert!(generated.empty_groups.is_empty());
        let generated = generated.value;
        assert_eq!(
            generated["outbounds"][1]["outbounds"],
            json!(["Paris", "Tokyo"])
        );
        assert_eq!(generated["outbounds"][2]["outbounds"], json!(["Paris"]));
        assert_eq!(generated["outbounds"][3], template["outbounds"][3]);
        assert_eq!(generated["outbounds"].as_array().unwrap().len(), 6);

        // §28.2's required host test: restoring the template outbounds must
        // recover the complete template, including fields unknown to Flux.
        let mut restored = generated;
        restored["outbounds"] = template["outbounds"].clone();
        assert_eq!(restored, template);

        // Value equality ignores key order, so compare the serialised text too:
        // §28.2 fails an implementation that reorders keys, and the user reads
        // the generated file next to the template they wrote.
        assert_eq!(
            serde_json::to_string_pretty(&restored).unwrap(),
            serde_json::to_string_pretty(&template).unwrap()
        );
    }

    /// The shipped shape: `PROXY` as a written menu over empty regional
    /// groups. An unreferenced empty region is pruned from `PROXY` and dropped
    /// from `outbounds` instead of falling back to `DIRECT` (C15).
    #[test]
    fn unreferenced_empty_region_is_pruned_and_reported_without_direct_fallback() {
        let template = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["HK", "JP", "US"], "default": "HK" },
                { "type": "selector", "tag": "HK", "outbounds": [] },
                { "type": "selector", "tag": "JP", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] }
            ]
        });
        let nodes = vec![RefinedNode {
            outbound: json!({ "type": "trojan", "tag": "Tokyo", "server": "example" }),
            groups: vec!["JP".to_string()],
        }];

        let generated = generate_from_template(&template, &nodes).expect("generation");
        assert_eq!(generated.empty_groups, ["HK", "US"]);
        let outbounds = generated.value["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 4);
        assert_eq!(outbounds[1]["outbounds"], json!(["JP"]));
        assert!(outbounds[1].get("default").is_none());
        assert_eq!(outbounds[2]["tag"], "JP");
        assert_eq!(outbounds[2]["outbounds"], json!(["Tokyo"]));
        assert_eq!(outbounds[3]["tag"], "Tokyo");
        assert!(build_effective(&generated.value, &params()).is_ok());

        let mut restored = generated.value;
        restored["outbounds"] = template["outbounds"].clone();
        assert_eq!(restored, template);
    }

    /// When a custom route rule references an empty region, or when every
    /// regional group in `PROXY` is empty, retained empty groups fail closed
    /// through an internal `block` outbound — never `DIRECT`.
    #[test]
    fn retained_empty_regions_fail_closed_through_internal_block_outbound() {
        // Case 1: custom route rule references empty `US`.
        let routed_template = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["JP", "US"] },
                { "type": "selector", "tag": "JP", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] }
            ],
            "route": {
                "rules": [{ "domain_suffix": ["example.com"], "outbound": "US" }],
                "final": "PROXY"
            }
        });
        let jp_node = vec![RefinedNode {
            outbound: json!({ "type": "trojan", "tag": "Tokyo", "server": "example" }),
            groups: vec!["JP".to_string()],
        }];
        let generated = generate_from_template(&routed_template, &jp_node).expect("generation");
        assert_eq!(generated.empty_groups, ["US"]);
        let outbounds = generated.value["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[1]["outbounds"], json!(["JP"]));
        assert_eq!(outbounds[3]["tag"], "US");
        assert_eq!(outbounds[3]["outbounds"], json!([EMPTY_GROUP_TAG]));
        assert!(outbounds
            .iter()
            .any(|o| o["type"] == "block" && o["tag"] == EMPTY_GROUP_TAG));
        assert!(unreferenced_node_tags(&generated.value).is_empty());
        assert!(build_effective(&generated.value, &params()).is_ok());

        // Case 2: subscription has only Europe nodes, so every shipped region
        // group is empty; `PROXY` must not silently become `["DIRECT"]`.
        let eu_template = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["HK", "US", "DIRECT"] },
                { "type": "selector", "tag": "HK", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] }
            ]
        });
        let eu_node = vec![RefinedNode {
            outbound: json!({ "type": "trojan", "tag": "Paris", "server": "example" }),
            groups: vec!["EU".to_string()],
        }];
        let generated = generate_from_template(&eu_template, &eu_node).expect("generation");
        assert_eq!(generated.empty_groups, ["HK", "US"]);
        let outbounds = generated.value["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[1]["outbounds"], json!(["HK", "US", "DIRECT"]));
        assert_eq!(outbounds[2]["outbounds"], json!([EMPTY_GROUP_TAG]));
        assert_eq!(outbounds[3]["outbounds"], json!([EMPTY_GROUP_TAG]));
        assert_eq!(unreferenced_node_tags(&generated.value), ["Paris"]);
        assert!(build_effective(&generated.value, &params()).is_ok());

        // Case 3: custom template without `AUTO` whose `route.final` can ONLY
        // reach `EMPTY_GROUP_TAG` (zero reachable proxy nodes) refuses cleanly
        // instead of reporting `Active` over a total `block` blackhole.
        let blackhole_template = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["HK", "US"] },
                { "type": "selector", "tag": "HK", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] }
            ],
            "route": { "final": "PROXY" }
        });
        assert_eq!(
            generate_from_template(&blackhole_template, &eu_node),
            Err(EngineConfigError::UnfilledGroups(vec![
                "HK".to_string(),
                "US".to_string()
            ]))
        );
    }

    #[test]
    fn empty_group_tag_is_reserved_in_templates_and_nodes() {
        let template = json!({
            "outbounds": [{ "type": "block", "tag": EMPTY_GROUP_TAG }]
        });
        assert_eq!(
            generate_from_template(&template, &[]),
            Err(EngineConfigError::ReservedTag(EMPTY_GROUP_TAG.to_string()))
        );
    }

    /// A template is not a configuration: with no node to fill its groups the
    /// whole candidate is refused, naming them, instead of being handed to an
    /// engine that rejects an empty group and would then crash-restart.
    #[test]
    fn no_nodes_refuses_the_candidate_and_names_the_groups() {
        let template = json!({
            "outbounds": [
                { "type": "selector", "tag": "PROXY", "outbounds": ["HK"] },
                { "type": "selector", "tag": "HK", "outbounds": [] }
            ]
        });
        assert_eq!(
            generate_from_template(&template, &[]),
            Err(EngineConfigError::UnfilledGroups(vec!["HK".to_string()]))
        );
    }

    /// A finished configuration the user wrote themselves has no empty group,
    /// so it runs with no subscription at all.
    #[test]
    fn a_complete_user_config_needs_no_nodes() {
        let template = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "trojan", "tag": "mine", "server": "example" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["mine"] }
            ]
        });
        let generated = generate_from_template(&template, &[]).unwrap();
        assert_eq!(generated.value, template);
        assert!(generated.empty_groups.is_empty());
    }

    #[test]
    fn nodes_no_group_selects_are_reported() {
        let generated = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["DIRECT"] },
                { "type": "trojan", "tag": "Paris", "server": "example" },
                { "type": "trojan", "tag": "Tokyo", "server": "example" }
            ]
        });
        assert_eq!(unreferenced_node_tags(&generated), ["Paris", "Tokyo"]);

        let selected = json!({
            "outbounds": [
                { "type": "selector", "tag": "PROXY", "outbounds": ["Paris"] },
                { "type": "trojan", "tag": "Paris", "server": "example" }
            ]
        });
        assert!(unreferenced_node_tags(&selected).is_empty());
    }

    /// A group with members and no node to add keeps exactly what it had:
    /// generation is only ever fill plus append.
    #[test]
    fn nothing_to_add_leaves_the_template_untouched() {
        let template = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["DIRECT"] }
            ],
            "route": { "final": "PROXY" }
        });
        let generated = generate_from_template(&template, &[]).unwrap();
        assert_eq!(generated.value, template);
        assert!(generated.empty_groups.is_empty());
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
        let user = json!({ "inbounds": [], "outbounds": [] });
        assert!(build_effective(&user, &params()).is_ok());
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

    /// Only the two exact tags are reserved. A provider that names a node
    /// `flux-hk` must not be able to invalidate the whole generated config.
    #[test]
    fn other_flux_prefixed_tags_are_the_users_business() {
        let user = json!({ "outbounds": [{ "type": "direct", "tag": "flux-sneaky" }] });
        let effective = build_effective(&user, &params()).expect("prefix alone is not reserved");
        assert_eq!(effective["outbounds"][0]["tag"], "flux-sneaky");
    }

    #[test]
    fn non_object_is_rejected() {
        assert_eq!(
            build_effective(&json!([]), &params()),
            Err(EngineConfigError::NotAnObject)
        );
    }

    // Blueprint §15.2 test 4: the shipped default sing-box config parses, has
    // no inbound, carries both the sniff and hijack-dns route rules, and a
    // config missing :53 handling warns rather than errors.

    #[test]
    fn default_template_is_valid_with_sniff_and_hijack_dns() {
        let config = parse_jsonc(DEFAULT_TEMPLATE_JSONC).expect("template parses as JSONC");

        // No inbound, so Flux can inject its own.
        let top = config.as_object().expect("template is an object");
        assert!(
            !top.contains_key("inbounds"),
            "the template must leave the inbound side to Flux"
        );
        assert!(build_effective(&config, &params()).is_ok());

        // Both route rules remain present (blueprint §1.3.4).
        assert!(
            has_sniff_rule(&config),
            "default template lacks a sniff rule"
        );
        assert!(
            has_dns_hijack_rule(&config),
            "default template lacks a hijack-dns rule"
        );

        // A shipped default must never open a control port (§27.2.3, C10).
        assert!(
            config.pointer("/experimental/clash_api").is_none(),
            "the template must not ship a clash_api listener"
        );

        // AUTO and the regional groups ship empty: they are the subscription's
        // to fill, and until it has a node the candidate is refused rather than run.
        let empty: Vec<&str> = config["outbounds"]
            .as_array()
            .expect("outbounds array")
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
        assert_eq!(empty, ["AUTO", "HK", "TW", "JP", "SG", "US"]);
        assert_eq!(
            generate_from_template(&config, &[]),
            Err(EngineConfigError::UnfilledGroups(
                empty.iter().map(|tag| (*tag).to_string()).collect()
            ))
        );
        assert!(has_remote_rule_set(&config));

        // A single non-regional node (e.g. a self-hosted European VPS) fills
        // AUTO, prunes the five empty regional groups cleanly, and leaves zero
        // unreferenced nodes.
        let vps = vec![RefinedNode {
            outbound: json!({ "type": "trojan", "tag": "MyVPS", "server": "192.0.2.1" }),
            groups: vec!["DE".to_string()],
        }];
        let filled = generate_from_template(&config, &vps).expect("non-regional node works");
        assert_eq!(filled.empty_groups, ["HK", "TW", "JP", "SG", "US"]);
        assert!(unreferenced_node_tags(&filled.value).is_empty());
        assert_eq!(filled.value["outbounds"][1]["outbounds"], json!(["AUTO"]));
        assert_eq!(filled.value["outbounds"][3]["tag"], "AUTO");
        assert_eq!(filled.value["outbounds"][3]["outbounds"], json!(["MyVPS"]));
        assert!(build_effective(&filled.value, &params()).is_ok());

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
            "default template has no rule for private destinations"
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
        // Editing template.json on Windows routinely adds one, and the raw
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
    fn w3_7_omitted_or_direct_route_final_with_all_block_proxy_and_unrelated_string_leaves() {
        let eu_node = vec![RefinedNode {
            outbound: json!({
                "type": "trojan",
                "tag": "Paris",
                "server": "example",
                "password": "US"
            }),
            groups: vec!["EU".to_string()],
        }];

        // 1. Omitted `route.final` defaults in sing-box to `outbounds[0]` (`PROXY`),
        // which can only reach `flux-empty-group` (`block`) -> must fail closed!
        let omitted_final = json!({
            "outbounds": [
                { "type": "selector", "tag": "PROXY", "outbounds": ["HK", "US"] },
                { "type": "selector", "tag": "HK", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] },
                { "type": "direct", "tag": "DIRECT" }
            ]
        });
        assert!(
            matches!(
                generate_from_template(&omitted_final, &eu_node),
                Err(EngineConfigError::UnfilledGroups(_))
            ),
            "omitted route.final defaulting to all-block PROXY must refuse activation"
        );

        // 2. `route.final = "DIRECT"` while `route.rules` sends proxied traffic to
        // `PROXY -> [HK, US] -> flux-empty-group` (`block`) -> must also refuse!
        let direct_final_with_broken_proxy = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["HK", "US"] },
                { "type": "selector", "tag": "HK", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] }
            ],
            "route": {
                "rules": [{ "rule_set": "proxy", "outbound": "PROXY" }],
                "final": "DIRECT"
            }
        });
        assert!(
            matches!(
                generate_from_template(&direct_final_with_broken_proxy, &eu_node),
                Err(EngineConfigError::UnfilledGroups(_))
            ),
            "all-block PROXY referenced by route.rules must refuse activation"
        );

        // 3. Unrelated JSON leaf `"password": "US"` on a refined node must NOT
        // trick Pass 3 into retaining unreferenced empty group `US` as `block`.
        let jp_plus_us_password = vec![RefinedNode {
            outbound: json!({
                "type": "trojan",
                "tag": "Tokyo",
                "server": "example",
                "password": "US",
                "transport": { "type": "ws", "headers": { "CF-IPCountry": "US" } }
            }),
            groups: vec!["JP".to_string()],
        }];
        let clean_template = json!({
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["JP", "US"] },
                { "type": "selector", "tag": "JP", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] }
            ],
            "route": { "final": "PROXY" }
        });
        let generated =
            generate_from_template(&clean_template, &jp_plus_us_password).expect("valid JP fill");
        let outbounds = generated.value["outbounds"].as_array().unwrap();
        assert!(
            !outbounds
                .iter()
                .any(|o| o["tag"] == "US" || o["tag"] == EMPTY_GROUP_TAG),
            "password/header string `US` falsely retained empty group `US`: {outbounds:?}"
        );

        // 4. Omitted `route.final` where `outbounds[0]` is an empty regional group
        // followed by `DIRECT` must NEVER drop `outbounds[0]` and silently fail-open
        // to `DIRECT` (C15 privacy invariant).
        let omitted_final_empty_slot0 = json!({
            "outbounds": [
                { "type": "urltest", "tag": "US", "outbounds": [] },
                { "type": "direct", "tag": "DIRECT" }
            ]
        });
        assert!(
            matches!(
                generate_from_template(&omitted_final_empty_slot0, &eu_node),
                Err(EngineConfigError::UnfilledGroups(_))
            ),
            "empty outbounds[0] with omitted route.final must fail closed instead of sliding DIRECT into slot 0"
        );

        // 5. Empty string `route.final: ""` behaves identically to omitted `route.final`
        // in Go sing-box (`outbounds[0]`) and must NOT bypass the all-block check.
        let empty_string_final = json!({
            "outbounds": [
                { "type": "selector", "tag": "PROXY", "outbounds": ["HK", "US"] },
                { "type": "selector", "tag": "HK", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] },
                { "type": "direct", "tag": "DIRECT" }
            ],
            "route": { "final": "" }
        });
        assert!(
            matches!(
                generate_from_template(&empty_string_final, &eu_node),
                Err(EngineConfigError::UnfilledGroups(_))
            ),
            "empty route.final=\"\" defaulting to all-block outbounds[0] must refuse activation"
        );

        // 6. Legacy `dns.rules[*].outbound: ["US"]` array reference retains `US`
        // (bound to `EMPTY_GROUP_TAG`) so `sing-box check` does not fail on a missing tag.
        let dns_array_ref = json!({
            "dns": {
                "rules": [{ "domain_suffix": [".us.example"], "outbound": ["US"] }]
            },
            "outbounds": [
                { "type": "direct", "tag": "DIRECT" },
                { "type": "selector", "tag": "PROXY", "outbounds": ["JP"] },
                { "type": "selector", "tag": "JP", "outbounds": [] },
                { "type": "selector", "tag": "US", "outbounds": [] }
            ],
            "route": { "final": "PROXY" }
        });
        let generated_dns =
            generate_from_template(&dns_array_ref, &jp_plus_us_password).expect("valid JP fill");
        let dns_outbounds = generated_dns.value["outbounds"].as_array().unwrap();
        assert!(
            dns_outbounds
                .iter()
                .any(|o| o["tag"] == "US" && o["outbounds"] == json!([EMPTY_GROUP_TAG])),
            "array outbound reference in dns.rules must retain empty group `US`: {dns_outbounds:?}"
        );
    }

    #[test]
    fn counts_insecure_tls_outbounds_and_deduplicates_node_groups() {
        let template = json!({
            "outbounds": [
                { "type": "selector", "tag": "PROXY", "outbounds": ["JP", "DIRECT"] },
                { "type": "selector", "tag": "JP", "outbounds": [] },
                { "type": "direct", "tag": "DIRECT" },
                { "type": "trojan", "tag": "TPL-INSEC", "tls": { "enabled": true, "insecure": true } },
                { "type": "trojan", "tag": "TPL-SEC", "tls": { "enabled": true, "insecure": false } },
                { "type": "trojan", "tag": "TPL-STR", "tls": { "insecure": "true" } },
                "not-an-object"
            ],
            "route": { "final": "PROXY" }
        });
        assert_eq!(count_insecure_tls_outbounds(&template), 1);
        assert_eq!(count_insecure_tls_outbounds(&json!({})), 0);

        let nodes = vec![
            RefinedNode {
                outbound: json!({
                    "type": "vless",
                    "tag": "JP-1",
                    "tls": { "enabled": true, "insecure": true }
                }),
                groups: vec!["JP".to_string(), "JP".to_string()],
            },
            RefinedNode {
                outbound: json!({
                    "type": "vless",
                    "tag": "ORPHAN",
                    "tls": { "enabled": true }
                }),
                groups: vec![],
            },
        ];
        let generated = generate_from_template(&template, &nodes).expect("generate");
        assert_eq!(generated.insecure_tls_nodes, 2);
        let jp = generated.value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o.get("tag").and_then(Value::as_str) == Some("JP"))
            .unwrap();
        assert_eq!(jp["outbounds"], json!(["JP-1"]));
        assert_eq!(
            unreferenced_node_tags(&generated.value),
            vec!["TPL-INSEC", "TPL-SEC", "TPL-STR", "ORPHAN"]
        );
    }
}
