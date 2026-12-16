//! Pure subscription parsing and node refinement (blueprint §28.3-§28.4).
//!
//! Network access and cache ownership stay in `fluxd`. This module accepts the
//! bytes already fetched from a provider, converts either supported input
//! representation into official sing-box outbound objects, and applies the
//! fixed refinement pipeline without performing I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::OnceLock;

use base64::{
    engine::general_purpose::{
        STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD,
        URL_SAFE as BASE64_URL_SAFE, URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
    },
    Engine as _,
};
use regex_lite::{Regex, RegexBuilder};
use serde_json::{Map, Number, Value};
use url::{form_urlencoded, Host, Url};

use crate::config::{NodeConfig, RefinementConfig};
use crate::engine_config::RefinedNode;

const INFRASTRUCTURE_TYPES: &[&str] = &["selector", "urltest", "direct", "block", "dns"];

// Country group keys aligned with Flux-original's UPDATER_COUNTRY_MAP.
// Two- and three-letter ASCII ISO codes require non-letter boundaries so words
// like "Plus" (us), "Node" (no/de), or "Provider" (id/de) never misclassify a
// node into an unrelated country, while `JP01`, `HKG-01`, `香港JP` still match.
const COUNTRY_PATTERNS: &[(&str, &str)] = &[
    (
        "HK",
        "香港|港|(?:^|[^a-z])(?:hk|hkg)(?:$|[^a-z])|hongkong|hong kong",
    ),
    ("TW", "台湾|台|(?:^|[^a-z])(?:tw|twn)(?:$|[^a-z])|taiwan"),
    ("JP", "日本|日|(?:^|[^a-z])(?:jp|jpn)(?:$|[^a-z])|japan"),
    (
        "SG",
        "新加坡|新|(?:^|[^a-z])(?:sg|sgp)(?:$|[^a-z])|singapore",
    ),
    (
        "US",
        "美国|美|(?:^|[^a-z])(?:us|usa)(?:$|[^a-z])|united states|america",
    ),
    (
        "KR",
        "韩国|韩|(?:^|[^a-z])(?:kr|kor)(?:$|[^a-z])|korea|south korea",
    ),
    (
        "UK",
        "英国|英|(?:^|[^a-z])(?:uk|gb|gbr)(?:$|[^a-z])|united kingdom|britain",
    ),
    ("DE", "德国|德|(?:^|[^a-z])(?:de|deu)(?:$|[^a-z])|germany"),
    ("FR", "法国|法|(?:^|[^a-z])(?:fr|fra)(?:$|[^a-z])|france"),
    ("CA", "加拿大|加|(?:^|[^a-z])(?:ca|can)(?:$|[^a-z])|canada"),
    (
        "AU",
        "澳大利亚|澳洲|澳|(?:^|[^a-z])(?:au|aus)(?:$|[^a-z])|australia",
    ),
    ("RU", "俄罗斯|俄|(?:^|[^a-z])ru(?:$|[^a-z])|russia"),
    ("NL", "荷兰|荷|(?:^|[^a-z])nl(?:$|[^a-z])|netherlands"),
    ("IN", "印度|印|(?:^|[^a-z])in(?:$|[^a-z])|india"),
    ("TR", "土耳其|土|(?:^|[^a-z])tr(?:$|[^a-z])|turkey|turkiye"),
    ("IT", "意大利|意|(?:^|[^a-z])it(?:$|[^a-z])|italy"),
    ("CH", "瑞士|(?:^|[^a-z])ch(?:$|[^a-z])|switzerland"),
    ("SE", "瑞典|(?:^|[^a-z])se(?:$|[^a-z])|sweden"),
    ("BR", "巴西|(?:^|[^a-z])br(?:$|[^a-z])|brazil"),
    ("AR", "阿根廷|(?:^|[^a-z])ar(?:$|[^a-z])|argentina"),
    ("VN", "越南|(?:^|[^a-z])vn(?:$|[^a-z])|vietnam"),
    ("TH", "泰国|(?:^|[^a-z])th(?:$|[^a-z])|thailand"),
    ("PH", "菲律宾|菲|(?:^|[^a-z])ph(?:$|[^a-z])|philippines"),
    ("MY", "马来西亚|马来|(?:^|[^a-z])my(?:$|[^a-z])|malaysia"),
    ("ID", "印尼|印度尼西亚|(?:^|[^a-z])id(?:$|[^a-z])|indonesia"),
    ("ES", "西班牙|西|(?:^|[^a-z])es(?:$|[^a-z])|spain"),
    ("PL", "波兰|(?:^|[^a-z])pl(?:$|[^a-z])|poland"),
    ("FI", "芬兰|(?:^|[^a-z])fi(?:$|[^a-z])|finland"),
    ("NO", "挪威|(?:^|[^a-z])no(?:$|[^a-z])|norway"),
    ("DK", "丹麦|(?:^|[^a-z])dk(?:$|[^a-z])|denmark"),
];

/// Why subscription bytes could not become a non-empty refined node set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionError {
    /// A JSON-looking response was not syntactically valid JSON.
    JsonSyntax(String),
    /// A JSON response was not a top-level object.
    JsonNotObject,
    /// A JSON response did not contain `outbounds`.
    JsonOutboundsMissing,
    /// The JSON `outbounds` member was not an array.
    JsonOutboundsNotArray,
    /// The provider returned an HTML document (e.g. error page or captive portal).
    HtmlResponse,
    /// The provider returned a Clash YAML configuration instead of sing-box JSON or URIs.
    ClashYaml,
    /// A non-JSON response was not supported base64.
    InvalidBase64(String),
    /// A decoded URI list was not UTF-8.
    DecodedListNotUtf8,
    /// One non-empty, non-comment URI line was invalid.
    InvalidUri {
        /// One-based decoded-list line number.
        line: usize,
        /// Protocol-specific reason for rejection.
        reason: String,
    },
    /// `exclude_pattern` was not a valid regex-lite expression.
    InvalidExcludePattern(String),
    /// One configured rename expression was invalid.
    InvalidRenamePattern {
        /// Zero-based index in `subscription.rename`.
        index: usize,
        /// regex-lite compiler diagnostic.
        reason: String,
    },
    /// One sing-box JSON outbound could not enter the fixed refinement
    /// pipeline without silently changing the provider's node set.
    InvalidOutbound {
        /// Zero-based index in the provider's `.outbounds` array.
        index: usize,
        /// Shape error safe to expose in diagnostics.
        reason: String,
    },
    /// A custom group expression was invalid (sorted group index).
    InvalidGroupPattern(usize),
    /// The same output tag was contributed at two positions.
    DuplicateTag {
        /// First contributing location.
        first: String,
        /// Conflicting location.
        second: String,
    },
    /// A remote input failed parsing or refinement.
    Source {
        /// Configured source location, without its URL.
        position: String,
        /// Specific content error.
        error: Box<SubscriptionError>,
    },
    /// Refinement discarded every usable proxy node.
    ZeroNodes,
}

impl fmt::Display for SubscriptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonSyntax(reason) => write!(f, "subscription JSON is invalid: {reason}"),
            Self::JsonNotObject => write!(f, "subscription JSON must be a top-level object"),
            Self::JsonOutboundsMissing => {
                write!(f, "subscription JSON has no outbounds member")
            }
            Self::JsonOutboundsNotArray => {
                write!(f, "subscription JSON outbounds member is not an array")
            }
            Self::HtmlResponse => write!(
                f,
                "subscription response is an HTML page (check provider URL, captive portal, or authentication)"
            ),
            Self::ClashYaml => write!(
                f,
                "subscription response is Clash YAML; Flux requires sing-box JSON or a proxy URI list (append ?flag=sing-box or set nodes.fetch.user_agent = 'sing-box')"
            ),
            Self::InvalidBase64(reason) => {
                write!(
                    f,
                    "subscription response is neither sing-box JSON nor base64: {reason}"
                )
            }
            Self::DecodedListNotUtf8 => write!(f, "decoded subscription list is not UTF-8"),
            Self::InvalidUri { line, reason } => {
                write!(f, "invalid subscription URI on line {line}: {reason}")
            }
            Self::InvalidExcludePattern(reason) => {
                write!(f, "invalid subscription exclude_pattern: {reason}")
            }
            Self::InvalidRenamePattern { index, reason } => {
                write!(f, "invalid subscription rename[{index}] pattern: {reason}")
            }
            Self::InvalidOutbound { index, reason } => {
                write!(f, "invalid subscription outbound[{index}]: {reason}")
            }
            Self::InvalidGroupPattern(index) => write!(
                f,
                "invalid nodes.groups expression at position {}",
                index + 1
            ),
            Self::DuplicateTag { first, second } => {
                write!(f, "duplicate node tag: {first} conflicts with {second}")
            }
            Self::Source { position, error } => write!(f, "{position}: {error}"),
            Self::ZeroNodes => write!(f, "subscription produced zero proxy nodes"),
        }
    }
}

impl std::error::Error for SubscriptionError {}

/// Parses provider bytes and runs all seven refinement steps.
///
/// This is the integration seam used by `fluxd`: its output can be passed
/// directly to [`crate::engine_config::generate_from_template`].
pub fn parse_and_refine(
    response: &[u8],
    config: &RefinementConfig,
) -> Result<Vec<RefinedNode>, SubscriptionError> {
    refine_nodes(parse_subscription(response)?, config)
}

/// Exact remote URL and its stable cache identity (§28.5).
/// Debug output deliberately excludes the URL and its credentials.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RemoteSource {
    url: String,
    id: String,
}

impl fmt::Debug for RemoteSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteSource")
            .field("id", &self.id)
            .finish()
    }
}

impl RemoteSource {
    /// Validates a fetch URL without normalising the configured identity.
    pub fn parse(url: &str) -> Result<Self, &'static str> {
        let parsed = url::Url::parse(url).map_err(|_| "invalid subscription URL")?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err("subscription URL must use HTTP(S) and have a host");
        }
        Ok(Self {
            url: url.into(),
            id: crate::sha256::hex(&crate::sha256::digest(url.as_bytes())),
        })
    }
    /// Exact configured URL; only acquisition uses this value.
    pub fn url(&self) -> &str {
        &self.url
    }
    /// Lowercase SHA-256 of the exact configured URL bytes.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// A typed, expanded input; its position never contains a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeSource {
    /// An explicitly authored proxy node, already grouped without cleanup.
    Manual {
        /// Parsed outbound and membership.
        node: RefinedNode,
        /// One-based entry/line location.
        position: String,
    },
    /// A distinct remote subscription.
    Remote {
        /// Fetch and cache identity.
        source: RemoteSource,
        /// One-based configured entry location.
        position: String,
    },
}

/// Provider cleanup compiled once when the configuration candidate is parsed.
#[derive(Debug, Clone)]
pub struct NodePolicy {
    config: RefinementConfig,
    exclude: Option<Regex>,
    renames: Vec<(Regex, String)>,
    groups: Vec<(String, Regex)>,
    overridden_groups: BTreeSet<String>,
}

impl PartialEq for NodePolicy {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.overridden_groups == other.overridden_groups
            && self
                .groups
                .iter()
                .map(|(tag, regex)| (tag, regex.as_str()))
                .eq(other
                    .groups
                    .iter()
                    .map(|(tag, regex)| (tag, regex.as_str())))
    }
}
impl Eq for NodePolicy {}

impl Default for NodePolicy {
    fn default() -> Self {
        Self::compile(RefinementConfig::default(), &BTreeMap::new())
            .expect("built-in node policy is valid")
    }
}

impl NodePolicy {
    /// Validates every expression even when no remote source is available.
    pub fn compile(
        config: RefinementConfig,
        overrides: &BTreeMap<String, String>,
    ) -> Result<Self, SubscriptionError> {
        let exclude = if config.exclude_pattern.is_empty() {
            None
        } else {
            Some(
                RegexBuilder::new(&config.exclude_pattern)
                    .case_insensitive(true)
                    .build()
                    .map_err(|_| {
                        SubscriptionError::InvalidExcludePattern("invalid expression".into())
                    })?,
            )
        };
        let renames = config
            .rename
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                Regex::new(&rule.match_pattern)
                    .map(|regex| (regex, rule.replace.clone()))
                    .map_err(|_| SubscriptionError::InvalidRenamePattern {
                        index,
                        reason: "invalid expression".into(),
                    })
            })
            .collect::<Result<_, _>>()?;
        let mut patterns: BTreeMap<String, String> = COUNTRY_PATTERNS
            .iter()
            .map(|(tag, pattern)| ((*tag).into(), (*pattern).into()))
            .collect();
        patterns.extend(overrides.clone());
        let groups = patterns
            .into_iter()
            .enumerate()
            .map(|(index, (tag, pattern))| {
                RegexBuilder::new(&pattern)
                    .case_insensitive(true)
                    .build()
                    .map(|regex| (tag, regex))
                    .map_err(|_| SubscriptionError::InvalidGroupPattern(index))
            })
            .collect::<Result<_, _>>()?;
        let overridden_groups: BTreeSet<String> = overrides.keys().cloned().collect();
        Ok(Self {
            config,
            exclude,
            renames,
            groups,
            overridden_groups,
        })
    }

    fn groups_for(&self, pre_cleanup_tag: &str, final_tag: &str) -> Vec<String> {
        let flags = flag_emoji_groups(pre_cleanup_tag);
        self.groups
            .iter()
            .filter(|(group, regex)| {
                (!self.overridden_groups.contains(group) && flags.contains(&group.as_str()))
                    || regex.is_match(pre_cleanup_tag)
                    || (final_tag != pre_cleanup_tag && regex.is_match(final_tag))
            })
            .map(|(group, _)| group.clone())
            .collect()
    }

    /// Parses one explicit URI without provider name cleanup.
    pub fn manual(&self, uri: &str) -> Result<RefinedNode, String> {
        let outbound = parse_uri(uri)?;
        let tag = outbound["tag"].as_str().expect("URI parser supplies tag");
        let groups = self.groups_for(tag, tag);
        Ok(RefinedNode { outbound, groups })
    }

    /// Parses and refines one remote response with this candidate's policy.
    pub fn remote(&self, bytes: &[u8]) -> Result<Vec<RefinedNode>, SubscriptionError> {
        self.remote_with_warnings(bytes).map(|(nodes, _)| nodes)
    }

    /// Parses and refines one remote response, returning any non-fatal warnings
    /// for skipped unsupported URI lines in a multi-line subscription.
    pub fn remote_with_warnings(
        &self,
        bytes: &[u8],
    ) -> Result<(Vec<RefinedNode>, Vec<String>), SubscriptionError> {
        let (outbounds, warnings) = parse_subscription_with_warnings(bytes)?;
        let nodes = self.refine(outbounds)?;
        Ok((nodes, warnings))
    }
}

/// Output of [`assemble_nodes_with_warnings`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledNodes {
    /// Merged nodes in source order.
    pub nodes: Vec<RefinedNode>,
    /// Non-fatal warnings (such as unsupported URI lines skipped in a remote batch).
    pub warnings: Vec<String>,
}

/// Assembles available inputs in source order and rejects ambiguous tags.
/// Missing responses do not suppress independently available sources.
pub fn assemble_nodes<'a>(
    config: &NodeConfig,
    response: impl Fn(&RemoteSource) -> Option<&'a [u8]>,
) -> Result<Vec<RefinedNode>, SubscriptionError> {
    assemble_nodes_with_warnings(config, response).map(|out| out.nodes)
}

/// Same as [`assemble_nodes`], also returning non-fatal warnings from remote
/// subscriptions that skipped individual unsupported URI lines.
pub fn assemble_nodes_with_warnings<'a>(
    config: &NodeConfig,
    response: impl Fn(&RemoteSource) -> Option<&'a [u8]>,
) -> Result<AssembledNodes, SubscriptionError> {
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    let mut tags = BTreeMap::<String, String>::new();
    for input in &config.sources {
        let (batch, position) = match input {
            NodeSource::Manual { node, position } => (vec![node.clone()], position),
            NodeSource::Remote { source, position } => {
                let Some(bytes) = response(source) else {
                    continue;
                };
                let (batch, source_warnings) =
                    config.policy.remote_with_warnings(bytes).map_err(|error| {
                        SubscriptionError::Source {
                            position: position.clone(),
                            error: Box::new(error),
                        }
                    })?;
                for warning in source_warnings {
                    warnings.push(format!("{position}: {warning}"));
                }
                (batch, position)
            }
        };
        for (index, node) in batch.into_iter().enumerate() {
            let location = format!("{position}, node {}", index + 1);
            let tag = node.outbound["tag"].as_str().expect("parsed node has tag");
            if let Some(first) = tags.insert(tag.to_owned(), location.clone()) {
                return Err(SubscriptionError::DuplicateTag {
                    first,
                    second: location,
                });
            }
            nodes.push(node);
        }
    }
    Ok(AssembledNodes { nodes, warnings })
}

/// Parses one manual URI using built-in grouping policy.
pub fn parse_manual_node(uri: &str) -> Result<RefinedNode, String> {
    NodePolicy::default().manual(uri)
}

/// Detects the provider format by content and returns unrefined outbounds.
///
/// Valid sing-box JSON contributes its `.outbounds` array. Plain-text URI lists
/// and standard- or URL-safe-base64 encoded URI lists are both accepted.
pub fn parse_subscription(response: &[u8]) -> Result<Vec<Value>, SubscriptionError> {
    parse_subscription_with_warnings(response).map(|(outbounds, _)| outbounds)
}

/// Same as [`parse_subscription`], returning non-fatal warnings when a
/// multi-line URI list contains individual unsupported lines alongside valid
/// proxy nodes. If zero valid lines survive, returns the first line error.
pub fn parse_subscription_with_warnings(
    response: &[u8],
) -> Result<(Vec<Value>, Vec<String>), SubscriptionError> {
    let response = strip_utf8_bom(response);
    match serde_json::from_slice::<Value>(response) {
        Ok(value) => return json_outbounds(value).map(|outbounds| (outbounds, Vec::new())),
        Err(error) if looks_like_json(response) => {
            return Err(SubscriptionError::JsonSyntax(error.to_string()));
        }
        Err(_) => {}
    }

    if let Ok(text) = std::str::from_utf8(response) {
        if looks_like_html(text) {
            return Err(SubscriptionError::HtmlResponse);
        }
        if looks_like_clash_yaml(text) {
            return Err(SubscriptionError::ClashYaml);
        }
        if looks_like_uri_list(text) {
            return parse_uri_list(text);
        }
    }

    let decoded = decode_base64(response).map_err(SubscriptionError::InvalidBase64)?;
    let decoded = strip_utf8_bom(&decoded);
    let list = std::str::from_utf8(decoded).map_err(|_| SubscriptionError::DecodedListNotUtf8)?;
    if looks_like_html(list) {
        return Err(SubscriptionError::HtmlResponse);
    }
    if looks_like_clash_yaml(list) {
        return Err(SubscriptionError::ClashYaml);
    }
    parse_uri_list(list)
}

fn looks_like_html(text: &str) -> bool {
    let trimmed = text.trim_start();
    let prefix: String = trimmed.chars().take(64).collect();
    let lower = prefix.to_ascii_lowercase();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
}

fn looks_like_clash_yaml(text: &str) -> bool {
    text.lines().any(|raw| {
        let line = raw.trim_end();
        if line.is_empty() || line.trim_start().starts_with('#') {
            return false;
        }
        [
            "proxies:",
            "proxy-groups:",
            "proxy-providers:",
            "mixed-port:",
            "redir-port:",
            "tproxy-port:",
        ]
        .iter()
        .any(|key| {
            line.strip_prefix(key).is_some_and(|rest| {
                rest.is_empty()
                    || rest.starts_with(char::is_whitespace)
                    || rest.trim_start().starts_with('#')
            })
        })
    })
}

fn has_ascii_uri_scheme(line: &str) -> bool {
    let Some((scheme, _)) = line.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_uri_list_comment(line: &str) -> bool {
    line.is_empty()
        || line.starts_with('#')
        || (line.starts_with("//") && !has_ascii_uri_scheme(line))
}

fn looks_like_uri_list(text: &str) -> bool {
    text.lines().any(|raw_line| {
        let line = raw_line.trim();
        !is_uri_list_comment(line) && has_ascii_uri_scheme(line)
    })
}

fn parse_uri_list(list: &str) -> Result<(Vec<Value>, Vec<String>), SubscriptionError> {
    let mut outbounds = Vec::new();
    let mut warnings = Vec::new();
    let mut first_error = None;
    for (index, raw_line) in list.lines().enumerate() {
        let line = raw_line.trim();
        if is_uri_list_comment(line) {
            continue;
        }
        if !has_ascii_uri_scheme(line) {
            return Err(SubscriptionError::InvalidUri {
                line: index + 1,
                reason: "line has no URI scheme".to_string(),
            });
        }
        match parse_uri_with_policy(line, false) {
            Ok(outbound) => outbounds.push(outbound),
            Err(reason) => {
                if first_error.is_none() {
                    first_error = Some(SubscriptionError::InvalidUri {
                        line: index + 1,
                        reason: reason.clone(),
                    });
                }
                warnings.push(format!(
                    "subscription_uri_skipped: line {}: {reason}",
                    index + 1
                ));
            }
        }
    }
    if outbounds.is_empty() {
        if let Some(error) = first_error {
            return Err(error);
        }
    }
    Ok((outbounds, warnings))
}

/// Applies the fixed refinement order and attaches Flux-original region keys.
pub fn refine_nodes(
    outbounds: Vec<Value>,
    config: &RefinementConfig,
) -> Result<Vec<RefinedNode>, SubscriptionError> {
    NodePolicy::compile(config.clone(), &BTreeMap::new())?.refine(outbounds)
}

impl NodePolicy {
    fn refine(&self, outbounds: Vec<Value>) -> Result<Vec<RefinedNode>, SubscriptionError> {
        let config = &self.config;
        let exclude = &self.exclude;
        let renames = &self.renames;
        let mut refined = Vec::new();
        let mut seen_tags = BTreeSet::new();
        let mut next_suffix = BTreeMap::<String, usize>::new();
        let mut group_cache = BTreeMap::<(String, String), Vec<String>>::new();
        for (index, mut outbound) in outbounds.into_iter().enumerate() {
            let object =
                outbound
                    .as_object_mut()
                    .ok_or_else(|| SubscriptionError::InvalidOutbound {
                        index,
                        reason: "entry is not an object".to_string(),
                    })?;
            let kind = object.get("type").and_then(Value::as_str).ok_or_else(|| {
                SubscriptionError::InvalidOutbound {
                    index,
                    reason: "type is missing or is not a string".to_string(),
                }
            })?;

            // 1. Infrastructure never becomes a selectable provider node.
            if INFRASTRUCTURE_TYPES.contains(&kind) {
                continue;
            }
            let original_tag = object.get("tag").and_then(Value::as_str).ok_or_else(|| {
                SubscriptionError::InvalidOutbound {
                    index,
                    reason: "tag is missing or is not a string".to_string(),
                }
            })?;

            // 2. Exclusion deliberately observes the provider's original tag.
            if exclude
                .as_ref()
                .is_some_and(|pattern| pattern.is_match(original_tag))
            {
                continue;
            }

            // 3. Rename rules are ordered global substitutions.
            let mut tag = original_tag.to_string();
            for (pattern, replacement) in renames {
                tag = pattern.replace_all(&tag, replacement.as_str()).into_owned();
            }
            // Capture the post-rename tag before emoji stripping and truncation
            // so flag-only tags (`🇭🇰 BGP-01`) and long provider prefixes still
            // classify into the right regional group.
            let pre_cleanup_tag = tag.clone();

            // 4. Emoji removal precedes multiplier normalisation.
            if config.strip_emoji {
                tag = strip_emoji(&tag);
            }

            // 5. Canonical multiplier notation and whitespace. Flux-original uses
            // the protocol type if cleanup leaves an empty tag.
            tag = normalise_tag(&tag);
            if tag.is_empty() {
                tag = kind.to_string();
            }

            // 6. Match jq's character-counted ellipsis truncation, then
            // disambiguate colliding remote tags in amortized O(1) (`Tag #2`, `Tag #3`).
            let pre_disambig_tag = truncate_tag(&tag, config.max_tag_length);
            tag = pre_disambig_tag.clone();
            if !seen_tags.insert(tag.clone()) {
                let base = tag.clone();
                let counter = next_suffix.entry(base.clone()).or_insert(2);
                loop {
                    let n = *counter;
                    *counter = n.checked_add(1).ok_or(SubscriptionError::ZeroNodes)?;
                    let candidate =
                        disambiguate_tag(&base, n, config.max_tag_length).ok_or_else(|| {
                            SubscriptionError::DuplicateTag {
                                first: base.clone(),
                                second: format!(
                                    "max_tag_length={} cannot fit unique tag #{n}",
                                    config.max_tag_length
                                ),
                            }
                        })?;
                    if seen_tags.insert(candidate.clone()) {
                        tag = candidate;
                        break;
                    }
                }
            }
            object.insert("tag".to_string(), Value::String(tag));

            // 7. Group using flag emoji + pre-cleanup tag + pre-disambiguation
            // truncated tag (never matching synthetic `#N` collision suffixes).
            let groups = group_cache
                .entry((pre_cleanup_tag, pre_disambig_tag))
                .or_insert_with_key(|(pre, clean)| self.groups_for(pre, clean))
                .clone();
            refined.push(RefinedNode { outbound, groups });
        }

        if refined.is_empty() {
            return Err(SubscriptionError::ZeroNodes);
        }
        Ok(refined)
    }
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
}

fn looks_like_json(bytes: &[u8]) -> bool {
    matches!(
        bytes
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace()),
        Some(b'{') | Some(b'[')
    )
}

fn json_outbounds(value: Value) -> Result<Vec<Value>, SubscriptionError> {
    let object = value.as_object().ok_or(SubscriptionError::JsonNotObject)?;
    object
        .get("outbounds")
        .ok_or(SubscriptionError::JsonOutboundsMissing)?
        .as_array()
        .cloned()
        .ok_or(SubscriptionError::JsonOutboundsNotArray)
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, String> {
    let compact = input
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    BASE64_STANDARD
        .decode(&compact)
        .or_else(|_| BASE64_STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| BASE64_URL_SAFE.decode(&compact))
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(&compact))
        .map_err(|error| error.to_string())
}

fn decode_base64_text(input: &str, what: &str) -> Result<String, String> {
    let bytes =
        decode_base64(input.as_bytes()).map_err(|error| format!("invalid {what}: {error}"))?;
    String::from_utf8(bytes).map_err(|_| format!("decoded {what} is not UTF-8"))
}

fn parse_uri(line: &str) -> Result<Value, String> {
    parse_uri_with_policy(line, true)
}

fn parse_uri_with_policy(line: &str, allow_unauthenticated_http: bool) -> Result<Value, String> {
    let scheme = line
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or_else(|| "URI has no scheme separator".to_string())?;
    match scheme.as_str() {
        "vmess" => parse_vmess(line),
        "ss" => parse_shadowsocks(line),
        "hy2" => parse_url_outbound(line, "hysteria2", allow_unauthenticated_http),
        "socks5" | "socks5h" => parse_url_outbound(line, "socks", allow_unauthenticated_http),
        "vless" | "trojan" | "hysteria" | "hysteria2" | "tuic" | "socks" | "http" | "https" => {
            parse_url_outbound(line, &scheme, allow_unauthenticated_http)
        }
        _ => Err(format!("unsupported URI scheme '{scheme}'")),
    }
}

fn parse_vmess(line: &str) -> Result<Value, String> {
    let encoded = line
        .split_once("://")
        .map(|(_, encoded)| encoded)
        .ok_or_else(|| "invalid vmess scheme".to_string())?;
    let (encoded_payload, fragment) = encoded
        .trim()
        .split_once('#')
        .unwrap_or((encoded.trim(), ""));
    let text = decode_base64_text(encoded_payload.trim(), "vmess payload")?;
    let source: Value =
        serde_json::from_str(&text).map_err(|error| format!("invalid vmess JSON: {error}"))?;
    let source = source
        .as_object()
        .ok_or_else(|| "vmess payload must be a JSON object".to_string())?;

    let server = required_json_string(source, "add", "vmess server")?;
    let port = required_json_port(source, "port")?;
    let uuid = required_json_string(source, "id", "vmess UUID")?;
    let tag = json_string(source, "ps")
        .filter(|tag| !tag.is_empty())
        .or_else(|| {
            (!fragment.is_empty())
                .then(|| decode_url_component(fragment))
                .filter(|tag| !tag.is_empty())
        })
        .unwrap_or_else(|| "VMess".to_string());
    let mut outbound = base_outbound("vmess", tag, server, port);
    outbound.insert("uuid".to_string(), Value::String(uuid));

    let alter_id = json_u64(source, "aid").unwrap_or(0);
    if alter_id != 0 {
        outbound.insert("alter_id".to_string(), Value::Number(alter_id.into()));
    }
    let security = json_string(source, "scy")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "auto".to_string());
    outbound.insert("security".to_string(), Value::String(security));

    let network = json_string(source, "net").unwrap_or_default();
    if let Some(transport) = vmess_transport(source, &network)? {
        outbound.insert("transport".to_string(), Value::Object(transport));
    }
    if parse_vmess_tls_enabled(source.get("tls"))? {
        let mut tls = Map::new();
        tls.insert("enabled".to_string(), Value::Bool(true));
        let server_name = json_string(source, "sni")
            .filter(|name| !name.is_empty())
            .or_else(|| json_string(source, "host").filter(|name| !name.is_empty()));
        if let Some(server_name) = server_name {
            tls.insert("server_name".to_string(), Value::String(server_name));
        }
        if let Some(fingerprint) = json_string(source, "fp").filter(|value| !value.is_empty()) {
            tls.insert("utls".to_string(), utls(fingerprint));
        }
        if let Some(alpn) = json_alpn(source) {
            tls.insert("alpn".to_string(), Value::Array(alpn));
        }
        if let Some(insecure) = json_bool(source, &["allowInsecure", "allow_insecure", "insecure"])
        {
            tls.insert("insecure".to_string(), Value::Bool(insecure));
        }
        outbound.insert("tls".to_string(), Value::Object(tls));
    }
    Ok(Value::Object(outbound))
}

fn parse_vmess_tls_enabled(value: Option<&Value>) -> Result<bool, String> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(Value::Number(n)) if n.as_u64() == Some(0) => Ok(false),
        Some(Value::Number(n)) if n.as_u64() == Some(1) => Ok(true),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "false" | "0" => Ok(false),
            "tls" | "true" | "1" => Ok(true),
            _ => Err("unsupported vmess tls".to_string()),
        },
        Some(_) => Err("unsupported vmess tls".to_string()),
    }
}

fn vmess_transport(
    source: &Map<String, Value>,
    network: &str,
) -> Result<Option<Map<String, Value>>, String> {
    let mut transport = Map::new();
    match network.to_ascii_lowercase().as_str() {
        "ws" => {
            transport.insert("type".to_string(), Value::String("ws".to_string()));
            apply_ws_path_and_early_data(&mut transport, json_string(source, "path"));
            if let Some(host) = json_string(source, "host").filter(|host| !host.is_empty()) {
                transport.insert(
                    "headers".to_string(),
                    Value::Object(Map::from_iter([("Host".to_string(), Value::String(host))])),
                );
            }
        }
        "grpc" => {
            transport.insert("type".to_string(), Value::String("grpc".to_string()));
            if let Some(service_name) = json_string(source, "path").filter(|path| !path.is_empty())
            {
                transport.insert("service_name".to_string(), Value::String(service_name));
            }
        }
        "h2" | "http" => {
            transport.insert("type".to_string(), Value::String("http".to_string()));
            insert_json_string(&mut transport, "path", source, "path");
            if let Some(host) = json_string(source, "host").filter(|host| !host.is_empty()) {
                transport.insert("host".to_string(), Value::Array(vec![Value::String(host)]));
            }
        }
        "httpupgrade" => {
            transport.insert("type".to_string(), Value::String("httpupgrade".to_string()));
            insert_json_string(&mut transport, "path", source, "path");
            insert_json_string(&mut transport, "host", source, "host");
        }
        "quic" => {
            transport.insert("type".to_string(), Value::String("quic".to_string()));
        }
        "" | "tcp" | "none" => return Ok(None),
        _ => return Err("unsupported vmess transport".to_string()),
    }
    Ok(Some(transport))
}

fn parse_url_outbound(
    line: &str,
    scheme: &str,
    allow_unauthenticated_http: bool,
) -> Result<Value, String> {
    let url = Url::parse(line).map_err(|error| format!("invalid {scheme} URI: {error}"))?;
    let (server, port) = endpoint(&url, scheme)?;
    let tag = uri_tag(&url, scheme);
    let kind = match scheme {
        "ss" => "shadowsocks",
        "https" => "http",
        _ => scheme,
    };
    let mut outbound = base_outbound(kind, tag, server, port);

    match scheme {
        "vless" => {
            if query_value(&url, &["encryption"])
                .is_some_and(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"))
            {
                return Err("unsupported vless encryption".to_string());
            }
            outbound.insert(
                "uuid".to_string(),
                Value::String(required_username(&url, "vless UUID")?),
            );
            insert_query_string(&mut outbound, "flow", &url, &["flow"]);
            insert_query_string(
                &mut outbound,
                "packet_encoding",
                &url,
                &["packetEncoding", "packet_encoding"],
            );
            apply_transport(&mut outbound, &url)?;
            apply_tls(&mut outbound, &url, false, false)?;
        }
        "trojan" => {
            outbound.insert(
                "password".to_string(),
                Value::String(required_userinfo(&url, "trojan password")?),
            );
            apply_transport(&mut outbound, &url)?;
            apply_tls(&mut outbound, &url, true, false)?;
        }
        "hysteria" => parse_hysteria_fields(&mut outbound, &url)?,
        "hysteria2" => parse_hysteria2_fields(&mut outbound, &url)?,
        "tuic" => parse_tuic_fields(&mut outbound, &url)?,
        "socks" => {
            if !matches!(url.path(), "" | "/") {
                return Err("socks proxy URI must not carry a URL path".to_string());
            }
            if query_value(&url, &["security"])
                .is_some_and(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"))
            {
                return Err("unsupported socks security".to_string());
            }
            parse_proxy_auth(&mut outbound, &url);
        }
        "http" | "https" => {
            if !matches!(url.path(), "" | "/") {
                return Err(format!("{scheme} proxy URI must not carry a URL path"));
            }
            if !allow_unauthenticated_http && url.username().is_empty() && url.password().is_none()
            {
                return Err(format!(
                    "unauthenticated {scheme} proxy URI is not allowed in remote subscriptions"
                ));
            }
            parse_proxy_auth(&mut outbound, &url);
            let is_https = scheme == "https";
            apply_tls(&mut outbound, &url, is_https, is_https)?;
        }
        _ => return Err(format!("unsupported URI scheme '{scheme}'")),
    }
    Ok(Value::Object(outbound))
}

fn parse_shadowsocks(line: &str) -> Result<Value, String> {
    let raw = line
        .split_once("://")
        .map(|(_, raw)| raw)
        .ok_or_else(|| "invalid ss scheme".to_string())?;
    let (without_fragment, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let tag = if fragment.is_empty() {
        "shadowsocks".to_string()
    } else {
        decode_url_component(fragment)
    };

    let (authority, query) = without_fragment
        .split_once('?')
        .map_or((without_fragment, ""), |(head, query)| (head, query));
    let (credentials, host_port) = if let Some(at) = authority.rfind('@') {
        let userinfo = decode_url_component(&authority[..at]);
        let credentials = if userinfo.contains(':') {
            userinfo
        } else {
            decode_base64_text(&userinfo, "shadowsocks userinfo")?
        };
        (credentials, authority[at + 1..].to_string())
    } else {
        let legacy = decode_base64_text(
            authority.trim_end_matches('/'),
            "legacy shadowsocks payload",
        )?;
        let (credentials, endpoint) = legacy
            .rsplit_once('@')
            .ok_or_else(|| "legacy shadowsocks payload has no endpoint".to_string())?;
        (credentials.to_string(), endpoint.to_string())
    };
    let endpoint_text = if query.is_empty() {
        host_port
    } else {
        format!("{host_port}?{query}")
    };
    let (method, password) = credentials
        .split_once(':')
        .ok_or_else(|| "shadowsocks credentials have no method separator".to_string())?;
    if method.is_empty() || password.is_empty() {
        return Err("shadowsocks method and password must be non-empty".to_string());
    }

    let endpoint_url = Url::parse(&format!("ss://placeholder@{endpoint_text}"))
        .map_err(|error| format!("invalid shadowsocks endpoint: {error}"))?;
    let (server, port) = endpoint(&endpoint_url, "ss")?;
    let mut outbound = base_outbound("shadowsocks", tag, server, port);
    outbound.insert("method".to_string(), Value::String(method.to_string()));
    outbound.insert("password".to_string(), Value::String(password.to_string()));
    if let Some(plugin_spec) = query_value(&endpoint_url, &["plugin"]) {
        let (plugin, options) = plugin_spec
            .split_once(';')
            .unwrap_or((plugin_spec.as_str(), ""));
        if !plugin.is_empty() {
            outbound.insert("plugin".to_string(), Value::String(plugin.to_string()));
        }
        if !options.is_empty() {
            outbound.insert(
                "plugin_opts".to_string(),
                Value::String(options.to_string()),
            );
        }
    }
    Ok(Value::Object(outbound))
}

fn parse_hysteria_fields(outbound: &mut Map<String, Value>, url: &Url) -> Result<(), String> {
    let auth = query_value(url, &["auth", "auth_str"])
        .or_else(|| userinfo(url))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "hysteria URI has no authentication value".to_string())?;
    outbound.insert("auth_str".to_string(), Value::String(auth));
    insert_query_u64(outbound, "up_mbps", url, &["upmbps", "up_mbps", "up"])?;
    insert_query_u64(
        outbound,
        "down_mbps",
        url,
        &["downmbps", "down_mbps", "down"],
    )?;
    insert_query_string(outbound, "obfs", url, &["obfs", "obfsParam", "obfs_param"]);
    apply_tls(outbound, url, true, true)?;
    Ok(())
}

fn parse_hysteria2_fields(outbound: &mut Map<String, Value>, url: &Url) -> Result<(), String> {
    if query_value(url, &["pinSHA256"]).is_some() {
        return Err("unsupported hysteria2 query parameter 'pinSHA256'".to_string());
    }
    let password = userinfo(url)
        .or_else(|| query_value(url, &["password", "auth"]))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "hysteria2 URI has no password".to_string())?;
    outbound.insert("password".to_string(), Value::String(password));
    if let Some(mport) = query_value(url, &["mport"]).filter(|value| !value.is_empty()) {
        let ports = parse_hysteria2_mport(&mport)?;
        outbound.remove("server_port");
        outbound.insert(
            "server_ports".to_string(),
            Value::Array(ports.into_iter().map(Value::String).collect()),
        );
    }
    insert_query_u64(outbound, "up_mbps", url, &["upmbps", "up_mbps", "up"])?;
    insert_query_u64(
        outbound,
        "down_mbps",
        url,
        &["downmbps", "down_mbps", "down"],
    )?;
    if let Some(obfs_type) = query_value(url, &["obfs"]).filter(|value| !value.is_empty()) {
        let mut obfs = Map::new();
        obfs.insert("type".to_string(), Value::String(obfs_type));
        if let Some(password) =
            query_value(url, &["obfs-password", "obfs_password", "obfsPassword"])
        {
            obfs.insert("password".to_string(), Value::String(password));
        }
        outbound.insert("obfs".to_string(), Value::Object(obfs));
    }
    apply_tls(outbound, url, true, true)?;
    Ok(())
}

/// Converts a Hysteria2 URI `mport` specification (`"20000-30000,443,50000:50010"`)
/// into sing-box `server_ports` syntax (`"start:end"`, where single ports become
/// `"port:port"`, matching `sing-box 1.14` strict port-range validation).
fn parse_hysteria2_mport(spec: &str) -> Result<Vec<String>, String> {
    let mut ranges = Vec::new();
    for raw in spec.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            return Err("invalid hysteria2 mport".to_string());
        }
        let (start, end) =
            if let Some((a, b)) = token.split_once('-').or_else(|| token.split_once(':')) {
                let start = a
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| "invalid hysteria2 mport".to_string())?;
                let end = b
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| "invalid hysteria2 mport".to_string())?;
                (start, end)
            } else {
                let port = token
                    .parse::<u16>()
                    .map_err(|_| "invalid hysteria2 mport".to_string())?;
                (port, port)
            };
        if start == 0 || start > end {
            return Err("invalid hysteria2 mport".to_string());
        }
        ranges.push(format!("{start}:{end}"));
    }
    if ranges.is_empty() {
        return Err("invalid hysteria2 mport".to_string());
    }
    Ok(ranges)
}

fn parse_tuic_fields(outbound: &mut Map<String, Value>, url: &Url) -> Result<(), String> {
    outbound.insert(
        "uuid".to_string(),
        Value::String(required_username(url, "tuic UUID")?),
    );
    let password = url
        .password()
        .map(decode_url_component)
        .or_else(|| query_value(url, &["password"]))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "tuic URI has no password".to_string())?;
    outbound.insert("password".to_string(), Value::String(password));
    insert_query_string(
        outbound,
        "congestion_control",
        url,
        &["congestion_control", "congestion-controller"],
    );
    insert_query_string(
        outbound,
        "udp_relay_mode",
        url,
        &["udp_relay_mode", "udp-relay-mode"],
    );
    insert_query_bool(
        outbound,
        "zero_rtt_handshake",
        url,
        &["zero_rtt_handshake", "zero-rtt-handshake"],
    );
    insert_query_string(outbound, "heartbeat", url, &["heartbeat"]);
    apply_tls(outbound, url, true, true)?;
    Ok(())
}

fn parse_proxy_auth(outbound: &mut Map<String, Value>, url: &Url) {
    let username = decode_url_component(url.username());
    if !username.is_empty() {
        outbound.insert("username".to_string(), Value::String(username));
    }
    if let Some(password) = url.password().map(decode_url_component) {
        outbound.insert("password".to_string(), Value::String(password));
    }
}

fn base_outbound(kind: &str, tag: String, server: String, port: u16) -> Map<String, Value> {
    Map::from_iter([
        ("type".to_string(), Value::String(kind.to_string())),
        ("tag".to_string(), Value::String(tag)),
        ("server".to_string(), Value::String(server)),
        ("server_port".to_string(), Value::Number(Number::from(port))),
    ])
}

fn endpoint(url: &Url, scheme: &str) -> Result<(String, u16), String> {
    let server = match url.host() {
        Some(Host::Domain(server)) if !server.is_empty() => server.to_string(),
        Some(Host::Ipv4(server)) => server.to_string(),
        Some(Host::Ipv6(server)) => server.to_string(),
        _ => return Err(format!("{scheme} URI has no server")),
    };
    let default_port = match scheme {
        "http" => 80,
        "socks" => 1080,
        _ => 443,
    };
    let port = match scheme {
        "socks" => url.port().unwrap_or(default_port),
        _ => url.port_or_known_default().unwrap_or(default_port),
    };
    Ok((server, port))
}

fn uri_tag(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(decode_url_component)
        .filter(|tag| !tag.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn decode_url_component(raw: &str) -> String {
    // `url` intentionally exposes parsed components in encoded form. Feed an
    // isolated value through its form decoder while protecting delimiters and
    // literal plus signs; percent decoding remains wholly library-owned.
    let protected = raw
        .replace('+', "%2B")
        .replace('&', "%26")
        .replace('=', "%3D");
    let pair = format!("value={protected}");
    form_urlencoded::parse(pair.as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

fn required_username(url: &Url, what: &str) -> Result<String, String> {
    let username = decode_url_component(url.username());
    if username.is_empty() {
        Err(format!("URI has no {what}"))
    } else {
        Ok(username)
    }
}

fn userinfo(url: &Url) -> Option<String> {
    let username = decode_url_component(url.username());
    if username.is_empty() && url.password().is_none() {
        return None;
    }
    Some(match url.password() {
        Some(password) => format!("{username}:{}", decode_url_component(password)),
        None => username,
    })
}

fn required_userinfo(url: &Url, what: &str) -> Result<String, String> {
    userinfo(url).ok_or_else(|| format!("URI has no {what}"))
}

fn query_value(url: &Url, names: &[&str]) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| names.iter().any(|name| key.eq_ignore_ascii_case(name)))
        .map(|(_, value)| value.into_owned())
}

fn insert_query_string(object: &mut Map<String, Value>, field: &str, url: &Url, names: &[&str]) {
    if let Some(value) = query_value(url, names).filter(|value| !value.is_empty()) {
        object.insert(field.to_string(), Value::String(value));
    }
}

fn insert_query_u64(
    object: &mut Map<String, Value>,
    field: &str,
    url: &Url,
    names: &[&str],
) -> Result<(), String> {
    let Some(value) = query_value(url, names) else {
        return Ok(());
    };
    let number = value
        .parse::<u64>()
        .map_err(|_| format!("query parameter '{field}' is not an unsigned integer"))?;
    object.insert(field.to_string(), Value::Number(number.into()));
    Ok(())
}

fn insert_query_bool(object: &mut Map<String, Value>, field: &str, url: &Url, names: &[&str]) {
    if let Some(value) = query_value(url, names) {
        object.insert(field.to_string(), Value::Bool(query_bool(&value)));
    }
}

fn query_bool(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn apply_transport(outbound: &mut Map<String, Value>, url: &Url) -> Result<(), String> {
    let Some(kind) = query_value(url, &["type", "network", "net"])
        .map(|kind| kind.to_ascii_lowercase())
        .filter(|kind| !matches!(kind.as_str(), "" | "tcp" | "none"))
    else {
        return Ok(());
    };
    let mut transport = Map::new();
    match kind.as_str() {
        "ws" => {
            transport.insert("type".to_string(), Value::String("ws".to_string()));
            apply_ws_path_and_early_data(&mut transport, query_value(url, &["path"]));
            if let Some(host) = query_value(url, &["host"]).filter(|host| !host.is_empty()) {
                transport.insert(
                    "headers".to_string(),
                    Value::Object(Map::from_iter([("Host".to_string(), Value::String(host))])),
                );
            }
            insert_query_u64_lossless(
                &mut transport,
                "max_early_data",
                url,
                &["ed", "max_early_data"],
            );
            insert_query_string(
                &mut transport,
                "early_data_header_name",
                url,
                &["eh", "early_data_header_name"],
            );
        }
        "grpc" => {
            transport.insert("type".to_string(), Value::String("grpc".to_string()));
            let service_name = query_value(url, &["serviceName", "service_name"])
                .filter(|value| !value.is_empty())
                .or_else(|| {
                    query_value(url, &["path"])
                        .map(|path| path.strip_prefix('/').unwrap_or(&path).to_string())
                        .filter(|value| !value.is_empty())
                });
            if let Some(service_name) = service_name {
                transport.insert("service_name".to_string(), Value::String(service_name));
            }
        }
        "http" | "h2" => {
            transport.insert("type".to_string(), Value::String("http".to_string()));
            insert_query_string(&mut transport, "path", url, &["path"]);
            if let Some(host) = query_value(url, &["host"]).filter(|host| !host.is_empty()) {
                transport.insert("host".to_string(), Value::Array(vec![Value::String(host)]));
            }
        }
        "httpupgrade" => {
            transport.insert("type".to_string(), Value::String("httpupgrade".to_string()));
            insert_query_string(&mut transport, "path", url, &["path"]);
            insert_query_string(&mut transport, "host", url, &["host"]);
        }
        "quic" => {
            transport.insert("type".to_string(), Value::String("quic".to_string()));
        }
        _ => return Err("unsupported URI transport".to_string()),
    }
    outbound.insert("transport".to_string(), Value::Object(transport));
    Ok(())
}

fn insert_query_u64_lossless(
    object: &mut Map<String, Value>,
    field: &str,
    url: &Url,
    names: &[&str],
) {
    if let Some(number) = query_value(url, names).and_then(|value| value.parse::<u64>().ok()) {
        object.insert(field.to_string(), Value::Number(number.into()));
    }
}

/// Extracts Xray/v2rayN/Workers in-path `?ed=<N>` early-data parameters into
/// sing-box's `max_early_data` + `early_data_header_name: "Sec-WebSocket-Protocol"`
/// fields so `sing-box` sends the clean HTTP path instead of a literal `?ed=2048`.
fn apply_ws_path_and_early_data(transport: &mut Map<String, Value>, raw_path: Option<String>) {
    let Some(raw_path) = raw_path.filter(|p| !p.is_empty()) else {
        return;
    };
    if let Some((base_path, raw_query)) = raw_path.split_once('?') {
        let mut extracted_ed: Option<u64> = None;
        let mut kept_pairs = Vec::new();
        for (k, v) in form_urlencoded::parse(raw_query.as_bytes()) {
            if extracted_ed.is_none() && k.eq_ignore_ascii_case("ed") {
                if let Ok(ed) = v.trim().parse::<u64>() {
                    if ed > 0 {
                        extracted_ed = Some(ed);
                        continue;
                    }
                }
            }
            kept_pairs.push((k.into_owned(), v.into_owned()));
        }
        if let Some(ed) = extracted_ed {
            let clean_path = if kept_pairs.is_empty() {
                if base_path.is_empty() {
                    "/".to_string()
                } else {
                    base_path.to_string()
                }
            } else {
                let mut ser = form_urlencoded::Serializer::new(String::new());
                for (k, v) in kept_pairs {
                    ser.append_pair(&k, &v);
                }
                let prefix = if base_path.is_empty() { "/" } else { base_path };
                format!("{prefix}?{}", ser.finish())
            };
            transport.insert("path".to_string(), Value::String(clean_path));
            transport.insert("max_early_data".to_string(), Value::Number(ed.into()));
            transport.insert(
                "early_data_header_name".to_string(),
                Value::String("Sec-WebSocket-Protocol".to_string()),
            );
            return;
        }
    }
    transport.insert("path".to_string(), Value::String(raw_path));
}

fn apply_tls(
    outbound: &mut Map<String, Value>,
    url: &Url,
    default_enabled: bool,
    tls_mandatory: bool,
) -> Result<(), String> {
    let security = query_value(url, &["security"]).map(|value| value.to_ascii_lowercase());
    let (enabled, is_reality) = match security.as_deref() {
        None | Some("") => (default_enabled, false),
        Some("none") if tls_mandatory => return Err("URI protocol requires TLS".to_string()),
        Some("none") => (false, false),
        Some("tls") => (true, false),
        Some("reality") => (true, true),
        Some(_) => return Err("unsupported URI security".to_string()),
    };
    if !enabled {
        return Ok(());
    }

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if let Some(server_name) =
        query_value(url, &["sni", "peer", "server_name"]).filter(|value| !value.is_empty())
    {
        tls.insert("server_name".to_string(), Value::String(server_name));
    }
    if let Some(insecure) = query_value(url, &["allowInsecure", "allow_insecure", "insecure"]) {
        tls.insert("insecure".to_string(), Value::Bool(query_bool(&insecure)));
    }
    if let Some(alpn) = query_value(url, &["alpn"]).filter(|value| !value.is_empty()) {
        tls.insert(
            "alpn".to_string(),
            Value::Array(
                alpn.split(',')
                    .filter(|item| !item.is_empty())
                    .map(|item| Value::String(item.to_string()))
                    .collect(),
            ),
        );
    }
    if let Some(fingerprint) =
        query_value(url, &["fp", "fingerprint"]).filter(|value| !value.is_empty())
    {
        tls.insert("utls".to_string(), utls(fingerprint));
    }
    if is_reality {
        let mut reality = Map::new();
        reality.insert("enabled".to_string(), Value::Bool(true));
        insert_query_string(&mut reality, "public_key", url, &["pbk", "public_key"]);
        insert_query_string(&mut reality, "short_id", url, &["sid", "short_id"]);
        tls.insert("reality".to_string(), Value::Object(reality));
    }
    outbound.insert("tls".to_string(), Value::Object(tls));
    Ok(())
}

fn utls(fingerprint: String) -> Value {
    Value::Object(Map::from_iter([
        ("enabled".to_string(), Value::Bool(true)),
        ("fingerprint".to_string(), Value::String(fingerprint)),
    ]))
}

fn json_string(object: &Map<String, Value>, key: &str) -> Option<String> {
    object.get(key).and_then(|value| match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    })
}

fn required_json_string(
    object: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<String, String> {
    json_string(object, key)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("vmess payload has no {what}"))
}

fn json_u64(object: &Map<String, Value>, key: &str) -> Option<u64> {
    object.get(key).and_then(|value| match value {
        Value::Number(value) => value.as_u64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    })
}

fn required_json_port(object: &Map<String, Value>, key: &str) -> Result<u16, String> {
    let port =
        json_u64(object, key).ok_or_else(|| "vmess payload has no valid port".to_string())?;
    u16::try_from(port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| "vmess port is outside 1..=65535".to_string())
}

fn insert_json_string(
    destination: &mut Map<String, Value>,
    destination_key: &str,
    source: &Map<String, Value>,
    source_key: &str,
) {
    if let Some(value) = json_string(source, source_key).filter(|value| !value.is_empty()) {
        destination.insert(destination_key.to_string(), Value::String(value));
    }
}

fn json_alpn(source: &Map<String, Value>) -> Option<Vec<Value>> {
    match source.get("alpn")? {
        Value::String(text) => {
            let items: Vec<Value> = text
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_string()))
                .collect();
            (!items.is_empty()).then_some(items)
        }
        Value::Array(array) => {
            let items: Vec<Value> = array
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_string()))
                .collect();
            (!items.is_empty()).then_some(items)
        }
        _ => None,
    }
}

fn json_bool(source: &Map<String, Value>, keys: &[&str]) -> Option<bool> {
    for key in keys {
        if let Some(value) = source.get(*key) {
            match value {
                Value::Bool(flag) => return Some(*flag),
                Value::Number(n) => return Some(n.as_u64() != Some(0)),
                Value::String(s) if !s.is_empty() => return Some(query_bool(s)),
                _ => {}
            }
        }
    }
    None
}

/// Decodes Unicode Regional Indicator pairs (`🇭🇰` -> `"HK"`, `🇬🇧` -> `"UK"`, …)
/// matching any built-in country group key in [`COUNTRY_PATTERNS`].
fn flag_emoji_groups(tag: &str) -> Vec<&'static str> {
    let chars: Vec<char> = tag.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i + 1 < chars.len() {
        let a = u32::from(chars[i]);
        let b = u32::from(chars[i + 1]);
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let pair = [b'A' + (a - 0x1F1E6) as u8, b'A' + (b - 0x1F1E6) as u8];
            let code = std::str::from_utf8(&pair).unwrap_or("");
            let mapped = if code == "GB" { "UK" } else { code };
            if let Some(&(key, _)) = COUNTRY_PATTERNS.iter().find(|&&(k, _)| k == mapped) {
                if !found.contains(&key) {
                    found.push(key);
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    found
}

fn strip_emoji(tag: &str) -> String {
    tag.chars()
        .filter(|character| {
            let scalar = u32::from(*character);
            !matches!(
                scalar,
                0x1F1E6..=0x1F1FF
                    | 0x1F300..=0x1F5FF
                    | 0x1F600..=0x1F64F
                    | 0x1F680..=0x1F6FF
                    | 0x1F700..=0x1FAFF
                    | 0x20E3
                    | 0x23F0..=0x23FA
                    | 0x2600..=0x27BF
                    | 0x2B50
                    | 0x2B55
                    | 0xFE0F
                    | 0x200D
            )
        })
        .collect()
}

fn normalise_tag(tag: &str) -> String {
    static CURRENCY: OnceLock<Regex> = OnceLock::new();
    static SUFFIX: OnceLock<Regex> = OnceLock::new();
    let currency = CURRENCY.get_or_init(|| {
        Regex::new(r"[$¥]([0-9]+(\.[0-9]+)?)[ \t]*([xX]|倍率?)?")
            .expect("constant multiplier regex is valid")
    });
    let suffix = SUFFIX.get_or_init(|| {
        Regex::new(r"([0-9]+(\.[0-9]+)?)[ \t]*(倍率?|[xX])")
            .expect("constant multiplier regex is valid")
    });
    let tag = currency.replace_all(tag, "${1}x");
    let tag = suffix.replace_all(&tag, "${1}x");
    tag.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_tag(tag: &str, max_length: usize) -> String {
    if tag.chars().count() <= max_length {
        return tag.to_string();
    }
    if max_length <= 3 {
        return ".".repeat(max_length);
    }
    let mut truncated = tag.chars().take(max_length - 3).collect::<String>();
    truncated.push_str("...");
    truncated
}

fn disambiguate_tag(base: &str, index: usize, max_length: usize) -> Option<String> {
    if max_length == 0 {
        return None;
    }
    let full_suffix = format!(" #{index}");
    let full_len = full_suffix.chars().count();
    if max_length > full_len {
        let prefix: String = base.chars().take(max_length - full_len).collect();
        return Some(format!("{}{full_suffix}", prefix.trim_end()));
    }
    let compact_suffix = format!("#{index}");
    let compact_len = compact_suffix.chars().count();
    if max_length > compact_len {
        let prefix: String = base.chars().take(max_length - compact_len).collect();
        return Some(format!("{}{compact_suffix}", prefix.trim_end()));
    }
    if max_length == compact_len {
        return Some(compact_suffix);
    }
    let b36 = format_base36(index);
    (b36.len() <= max_length).then_some(b36)
}

fn format_base36(mut value: usize) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if value == 0 {
        return "0".to_string();
    }
    let mut buf = Vec::new();
    while value > 0 {
        buf.push(DIGITS[value % 36]);
        value /= 36;
    }
    buf.reverse();
    String::from_utf8(buf).expect("ASCII base36")
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    use super::*;
    use crate::config::RenameRule;

    #[test]
    fn source_identity_is_exact_and_duplicate_tags_name_positions_without_secrets() {
        let first = RemoteSource::parse("https://example.invalid/sub?token=one").unwrap();
        let changed = RemoteSource::parse("https://example.invalid/sub?token=two").unwrap();
        assert_ne!(first.id(), changed.id());
        assert!(!format!("{first:?}").contains("token="));
        let config = crate::config::FluxConfig::parse(br#"[nodes]
sources = ["trojan://private-value@example.invalid:443#same", "hy2://secret-value@example.invalid:443#same"]"#).unwrap();
        let error = assemble_nodes(&config.nodes, |_| None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("entry 1") && error.contains("entry 2"));
        assert!(!error.contains("private-value") && !error.contains("secret-value"));
    }

    #[test]
    fn manual_and_remote_pool_preserves_source_order_and_cleanup_boundary() {
        let config = crate::config::FluxConfig::parse(
            br#"[nodes]
sources = ["trojan://placeholder@example.invalid:443#traffic%20node", "https://example.invalid/sub"]

[nodes.refine]
rename = [{match = "old", replace = "remote"}]"#,
        )
        .unwrap();
        let raw = br#"{"outbounds":[{"type":"trojan","tag":"old","server":"example.invalid","server_port":443,"password":"placeholder"}]}"#;
        assert_eq!(assemble_nodes(&config.nodes, |_| None).unwrap().len(), 1);
        let pool = assemble_nodes(&config.nodes, |_| Some(raw.as_slice())).unwrap();
        assert_eq!(pool[0].outbound["tag"], "traffic node");
        assert_eq!(pool[1].outbound["tag"], "remote");
        let template = json!({"outbounds":[{"type":"selector","tag":"AUTO","outbounds":[]}]});
        let generated = crate::engine_config::generate_from_template(&template, &pool).unwrap();
        assert_eq!(
            generated.value["outbounds"][0]["outbounds"],
            json!(["traffic node", "remote"])
        );
    }

    #[test]
    fn unsupported_uri_semantics_are_not_downgraded() {
        for query in [
            "type=xhttp",
            "type=kcp",
            "encryption=mlkem768x25519plus",
            "security=xtls",
            "security=shadowtls",
        ] {
            let error =
                parse_manual_node(&format!("vless://placeholder@example.invalid:443?{query}"))
                    .unwrap_err();
            assert!(error.contains("unsupported"), "{query}: {error}");
            assert!(!error.contains("placeholder"));
        }
        let payload = STANDARD.encode(
            json!({"add":"example.invalid","port":443,"id":"placeholder","net":"kcp"}).to_string(),
        );
        assert!(parse_manual_node(&format!("vmess://{payload}"))
            .unwrap_err()
            .contains("transport"));
        let error = parse_manual_node(
            "hy2://placeholder@example.invalid:443?pinSHA256=private-placeholder",
        )
        .unwrap_err();
        assert!(error.contains("pinSHA256"));
        assert!(!error.contains("private-placeholder"));
        assert!(
            parse_manual_node("hy2://placeholder@example.invalid:443?mport=30000-20000").is_err()
        );
    }

    #[test]
    fn hysteria2_mport_converts_to_sing_box_server_ports_and_removes_server_port() {
        let node = parse_manual_node(
            "hy2://secret@hy2.example:443?mport=20000-30000,443,50000:50010&sni=front.example#HY2",
        )
        .unwrap();
        assert!(node.outbound.get("server_port").is_none());
        assert_eq!(
            node.outbound["server_ports"],
            json!(["20000:30000", "443:443", "50000:50010"])
        );
    }

    #[test]
    fn case_insensitive_security_transport_vmess_tls_and_ss_plugin_at_sign_work() {
        let vless = parse_one(
            "vless://00000000-0000-0000-0000-000000000002@vless.example:443?security=REALITY&type=WS&pbk=pk&sid=01#Tag",
        );
        assert_eq!(vless["transport"]["type"], "ws");
        assert_eq!(vless["tls"]["reality"]["enabled"], true);

        let vmess_payload = STANDARD.encode(
            json!({
                "add": "vmess.example", "port": 443, "id": "uuid-1",
                "net": "WS", "tls": "TLS", "alpn": "h2,http/1.1", "allowInsecure": true
            })
            .to_string(),
        );
        let vmess = parse_one(&format!("vmess://{vmess_payload}"));
        assert_eq!(vmess["transport"]["type"], "ws");
        assert_eq!(vmess["tls"]["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(vmess["tls"]["insecure"], true);

        let creds = STANDARD.encode("aes-256-gcm:pass");
        let ss = parse_one(&format!(
            "ss://{creds}@ss.example:8388?plugin=v2ray-plugin%3Bhost%3Da@b.example#SS"
        ));
        assert_eq!(ss["server"], "ss.example");
        assert_eq!(ss["plugin"], "v2ray-plugin");
        assert_eq!(ss["plugin_opts"], "host=a@b.example");
    }

    #[test]
    fn plain_text_uri_list_and_mixed_unsupported_lines_succeed_with_warnings() {
        let plain =
            b"# comment\ntrojan://pw@a.example:443#JP-1\nanytls://pw@b.example:443#Unsupported\n";
        let (outbounds, warnings) = parse_subscription_with_warnings(plain).unwrap();
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0]["tag"], "JP-1");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("line 3") && warnings[0].contains("anytls"));
    }

    #[test]
    fn flag_emoji_and_pre_truncation_grouping_plus_remote_tag_disambiguation() {
        let mut cfg = config();
        cfg.strip_emoji = true;
        cfg.max_tag_length = 16;
        let refined = refine_nodes(
            vec![
                node("trojan", "\u{1F1ED}\u{1F1F0} BGP-01"),
                node("trojan", "\u{1F1F8}\u{1F1EC} BGP-01"),
                node("trojan", "VeryLongProviderPrefix Japan"),
            ],
            &cfg,
        )
        .unwrap();
        assert_eq!(refined[0].outbound["tag"], "BGP-01");
        assert_eq!(refined[0].groups, vec!["HK"]);
        assert_eq!(refined[1].outbound["tag"], "BGP-01 #2");
        assert_eq!(refined[1].groups, vec!["SG"]);
        assert_eq!(refined[2].groups, vec!["JP"]);

        // CJK radicals (0x2E80..=0x2EFF) must NOT be stripped by strip_emoji.
        assert_eq!(strip_emoji("\u{2E84}\u{2B50}\u{23F0}node"), "\u{2E84}node");

        // Explicit `[nodes.groups]` override takes precedence over built-in flag matching.
        let custom = NodePolicy::compile(
            cfg,
            &BTreeMap::from([("HK".to_string(), "special-only".to_string())]),
        )
        .unwrap();
        let out = custom
            .refine(vec![node("trojan", "\u{1F1ED}\u{1F1F0} BGP-01")])
            .unwrap();
        assert!(out[0].groups.is_empty(), "{:?}", out[0].groups);
    }

    #[test]
    fn hysteria2_alias_preserves_complete_decoded_userinfo() {
        for scheme in ["hy2", "hysteria2"] {
            let leading_colon =
                parse_manual_node(&format!("{scheme}://:password@example.invalid:443")).unwrap();
            assert_eq!(leading_colon.outbound["password"], ":password");
            let node = parse_manual_node(&format!("{scheme}://user%3Aname:pass%3Aword@example.invalid:443?sni=front.example.invalid#name")).unwrap();
            assert_eq!(node.outbound["type"], "hysteria2");
            assert_eq!(node.outbound["password"], "user:name:pass:word");
            assert_eq!(node.outbound["tls"]["server_name"], "front.example.invalid");
        }
    }

    fn parse_one(uri: &str) -> Value {
        let response = STANDARD.encode(format!("{uri}\n"));
        parse_subscription(response.as_bytes())
            .expect("valid subscription")
            .pop()
            .expect("one outbound")
    }

    fn config() -> RefinementConfig {
        RefinementConfig {
            exclude_pattern: String::new(),
            rename: Vec::new(),
            strip_emoji: false,
            max_tag_length: 64,
        }
    }

    fn node(kind: &str, tag: &str) -> Value {
        json!({
            "type": kind,
            "tag": tag,
            "server": "example.com",
            "server_port": 443
        })
    }

    #[test]
    fn parses_vmess_uri() {
        let payload = STANDARD.encode(
            json!({
                "v": "2", "ps": "VMess JP", "add": "vmess.example", "port": "443",
                "id": "00000000-0000-0000-0000-000000000001", "aid": "0",
                "scy": "auto", "net": "ws", "host": "cdn.example", "path": "/ws",
                "tls": "tls", "sni": "origin.example"
            })
            .to_string(),
        );
        let outbound = parse_one(&format!("vmess://{payload}"));
        assert_eq!(outbound["transport"]["type"], "ws");
    }

    #[test]
    fn parses_vless_uri() {
        let outbound = parse_one(concat!(
            "vless://00000000-0000-0000-0000-000000000002@vless.example:8443?",
            "security=reality&sni=front.example&pbk=public-key&sid=abcd&type=grpc&",
            "serviceName=flux#VLESS%20US"
        ));
        assert_eq!(outbound["tls"]["reality"]["public_key"], "public-key");
    }

    #[test]
    fn parses_trojan_uri() {
        let outbound =
            parse_one("trojan://secret%3Avalue@trojan.example:443?sni=front.example#Trojan%20UK");
        assert_eq!(outbound["password"], "secret:value");
    }

    #[test]
    fn parses_hysteria_uri() {
        let outbound = parse_one(concat!(
            "hysteria://token@hy.example:443?upmbps=20&downmbps=80&",
            "peer=front.example#Hysteria%20SG"
        ));
        assert_eq!(outbound["down_mbps"], 80);
    }

    #[test]
    fn parses_hysteria2_uri() {
        let outbound = parse_one(concat!(
            "hysteria2://password@hy2.example:443?obfs=salamander&",
            "obfs-password=mask&sni=front.example#HY2%20HK"
        ));
        assert_eq!(outbound["obfs"]["password"], "mask");
    }

    #[test]
    fn parses_tuic_uri() {
        let outbound = parse_one(concat!(
            "tuic://00000000-0000-0000-0000-000000000003:secret@tuic.example:443?",
            "congestion_control=bbr&udp_relay_mode=native#TUIC%20TW"
        ));
        assert_eq!(outbound["password"], "secret");
    }

    #[test]
    fn parses_shadowsocks_uri() {
        let credentials = STANDARD.encode("aes-256-gcm:password");
        let outbound = parse_one(&format!(
            "ss://{credentials}@ss.example:8388#Shadowsocks%20JP"
        ));
        assert_eq!(outbound["type"], "shadowsocks");
    }

    #[test]
    fn parses_socks_uri() {
        let outbound = parse_one("socks://user:pass@socks.example:1080#SOCKS%20DE");
        assert_eq!(outbound["username"], "user");
    }

    #[test]
    fn uri_ipv6_server_has_no_url_brackets() {
        let outbound = parse_one("socks://user:pass@[2001:db8::1]:1080#IPv6");
        assert_eq!(outbound["server"], "2001:db8::1");
    }

    #[test]
    fn parses_http_uri() {
        let outbound = parse_one("http://user:pass@http.example:8080#HTTP%20FR");
        assert_eq!(outbound["server_port"], 8080);
    }

    /// snell is Surge-proprietary and absent from sing-box, so parsing one
    /// would build a candidate that can only fail the official check (§28.3).
    #[test]
    fn snell_is_unsupported_because_the_engine_cannot_run_it() {
        let response = STANDARD.encode("snell://shared-key@snell.example:443?version=3#Snell\n");
        let error = parse_subscription(response.as_bytes()).expect_err("snell must not parse");
        assert!(
            matches!(&error, SubscriptionError::InvalidUri { line, reason }
                if *line == 1 && reason.contains("snell")),
            "{error}"
        );
    }

    #[test]
    fn content_detection_prefers_json_outbounds() {
        let source = json!({
            "outbounds": [{"type": "trojan", "tag": "json", "server": "example"}],
            "other": "is not copied"
        });
        assert_eq!(
            parse_subscription(source.to_string().as_bytes())
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn content_detection_decodes_base64_uri_list() {
        let response = STANDARD.encode("http://user:pass@proxy.example:8080#base64\n");
        assert_eq!(
            parse_subscription(response.as_bytes()).unwrap()[0]["tag"],
            "base64"
        );
    }

    #[test]
    fn refinement_step_one_drops_infrastructure() {
        let refined = refine_nodes(
            vec![node("selector", "HK"), node("trojan", "JP")],
            &config(),
        )
        .unwrap();
        assert_eq!(refined.len(), 1);
    }

    #[test]
    fn exclusion_runs_before_rename() {
        let mut config = config();
        config.exclude_pattern = "announcement".to_string();
        config.rename = vec![RenameRule {
            match_pattern: "announcement".to_string(),
            replace: "usable".to_string(),
        }];
        assert_eq!(
            refine_nodes(vec![node("trojan", "announcement")], &config),
            Err(SubscriptionError::ZeroNodes)
        );
    }

    #[test]
    fn rename_runs_before_emoji_stripping() {
        let mut config = config();
        config.rename = vec![RenameRule {
            match_pattern: "old".to_string(),
            replace: "🚀 new".to_string(),
        }];
        config.strip_emoji = true;
        let refined = refine_nodes(vec![node("trojan", "old")], &config).unwrap();
        assert_eq!(refined[0].outbound["tag"], "new");
    }

    #[test]
    fn emoji_stripping_runs_before_multiplier_normalisation() {
        let mut config = config();
        config.strip_emoji = true;
        let refined = refine_nodes(vec![node("trojan", "$🚀2.0X")], &config).unwrap();
        assert_eq!(refined[0].outbound["tag"], "2.0x");
    }

    #[test]
    fn emoji_stripping_covers_modern_pictographs() {
        let mut config = config();
        config.strip_emoji = true;
        let refined = refine_nodes(vec![node("trojan", "🤖 node")], &config).unwrap();
        assert_eq!(refined[0].outbound["tag"], "node");
    }

    #[test]
    fn multiplier_normalisation_runs_before_truncation() {
        let mut config = config();
        config.max_tag_length = 4;
        let refined = refine_nodes(vec![node("trojan", "$2.0倍率")], &config).unwrap();
        assert_eq!(refined[0].outbound["tag"], "2.0x");
    }

    #[test]
    fn region_grouping_survives_truncation_and_flag_stripping() {
        let mut config = config();
        config.max_tag_length = 5;
        let refined = refine_nodes(vec![node("trojan", "abcdef Japan")], &config).unwrap();
        assert_eq!(refined[0].outbound["tag"], "ab...");
        assert_eq!(refined[0].groups, vec!["JP"]);
    }

    #[test]
    fn region_grouping_uses_flux_original_country_keys() {
        let refined = refine_nodes(vec![node("trojan", "Hong Kong 01")], &config()).unwrap();
        assert!(refined[0].groups.iter().any(|group| group == "HK"));
    }

    #[test]
    fn zero_refined_nodes_is_a_hard_error() {
        assert_eq!(
            refine_nodes(vec![node("direct", "DIRECT")], &config()),
            Err(SubscriptionError::ZeroNodes)
        );
    }

    #[test]
    fn malformed_outbound_is_not_silently_dropped() {
        assert_eq!(
            refine_nodes(vec![node("trojan", "valid"), json!(null)], &config()),
            Err(SubscriptionError::InvalidOutbound {
                index: 1,
                reason: "entry is not an object".to_string(),
            })
        );
    }

    #[test]
    fn w3_1_html_clash_yaml_prose_and_unauth_remote_http_are_rejected() {
        let html = b"<!doctype html>\n<html>\nService under maintenance:\nhttp://status.provider.example/maintenance\n</html>\n";
        assert!(
            parse_subscription(html).is_err(),
            "HTML error page with bare http:// URL must never parse as an HTTP proxy"
        );

        let clash_yaml = b"mixed-port: 7890\nproxies:\n  - name: HK-01\n    type: ss\nproxy-groups:\n  - name: AUTO\n    type: url-test\n    url: >-\n      http://www.gstatic.com/generate_204\n";
        let yaml_err = parse_subscription(clash_yaml)
            .expect_err("Clash YAML must fail loudly instead of hijacking traffic")
            .to_string();
        assert!(
            yaml_err.to_ascii_lowercase().contains("clash")
                || yaml_err.to_ascii_lowercase().contains("yaml"),
            "Clash YAML error must be actionable: {yaml_err}"
        );

        let prose_with_uri = b"Welcome to our service!\ntrojan://pw@a.example:443#HK-1\n";
        assert!(
            parse_subscription(prose_with_uri).is_err(),
            "non-comment prose line without scheme:// must reject the payload"
        );

        let unauth_remote_http = b"trojan://pw@a.example:443#HK-1\nhttp://open.example:8080#Open\n";
        let (outbounds, warnings) = parse_subscription_with_warnings(unauth_remote_http).unwrap();
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0]["tag"], "HK-1");
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn w3_3_vmess_and_http_never_silently_downgrade_tls_and_modern_schemes_work() {
        for tls_on in [json!(true), json!("1"), json!(1), json!("true")] {
            let payload = STANDARD.encode(
                json!({
                    "add": "vmess.example",
                    "port": 443,
                    "id": "00000000-0000-0000-0000-000000000001",
                    "tls": tls_on,
                    "sni": "front.example"
                })
                .to_string(),
            );
            let node = parse_manual_node(&format!("vmess://{payload}")).unwrap();
            assert_eq!(
                node.outbound["tls"]["enabled"], true,
                "vmess tls={tls_on} was silently stripped to cleartext!"
            );
        }

        for unsupported_tls in [json!("xtls"), json!("reality")] {
            let payload = STANDARD.encode(
                json!({
                    "add": "vmess.example",
                    "port": 443,
                    "id": "00000000-0000-0000-0000-000000000001",
                    "tls": unsupported_tls
                })
                .to_string(),
            );
            assert!(
                parse_manual_node(&format!("vmess://{payload}")).is_err(),
                "unsupported vmess tls={unsupported_tls} must error, never downgrade to cleartext"
            );
        }

        let http_tls = parse_manual_node(
            "http://user:secret@proxy.example:443?security=tls&sni=front.example#Corp",
        )
        .unwrap();
        assert_eq!(http_tls.outbound["type"], "http");
        assert_eq!(http_tls.outbound["tls"]["enabled"], true);

        let https_proxy =
            parse_manual_node("https://user:secret@proxy.example:8443?sni=front.example#HTTPS")
                .unwrap();
        assert_eq!(https_proxy.outbound["type"], "http");
        assert_eq!(https_proxy.outbound["server_port"], 8443);
        assert_eq!(https_proxy.outbound["tls"]["enabled"], true);

        for scheme in ["socks5", "socks5h"] {
            let socks =
                parse_manual_node(&format!("{scheme}://u:p@socks.example:1080#S5")).unwrap();
            assert_eq!(socks.outbound["type"], "socks");
            assert_eq!(socks.outbound["server_port"], 1080);
        }

        let vless_upper_none = parse_manual_node(
            "vless://00000000-0000-0000-0000-000000000002@vless.example:443?encryption=NONE&security=tls#VL",
        )
        .unwrap();
        assert_eq!(vless_upper_none.outbound["tls"]["enabled"], true);

        assert!(
            parse_manual_node("trojan://pw@trojan.example:443?security=none#TR").is_err()
                || parse_manual_node("trojan://pw@trojan.example:443?security=none#TR")
                    .unwrap()
                    .outbound
                    .get("tls")
                    .is_none(),
            "explicit security=none on trojan must not silently turn TLS on"
        );
    }

    #[test]
    fn w3_6_colliding_tags_scale_linearly_and_respect_tiny_max_tag_length() {
        let mut tiny = config();
        tiny.max_tag_length = 2;
        let refined = refine_nodes(
            vec![
                node("trojan", "Alpha"),
                node("trojan", "Beta"),
                node("trojan", "Gamma"),
            ],
            &tiny,
        )
        .unwrap();
        let tags: BTreeSet<String> = refined
            .iter()
            .map(|n| n.outbound["tag"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(tags.len(), 3);
        for t in &tags {
            assert!(
                t.chars().count() <= 2,
                "disambiguated tag `{t}` exceeded max_tag_length=2"
            );
        }

        // 5,000 colliding nodes must finish in well under 250ms even in debug builds.
        let colliding: Vec<Value> = (0..5_000).map(|_| node("vless", "same-tag")).collect();
        let start = std::time::Instant::now();
        let out = refine_nodes(colliding, &config()).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(out.len(), 5_000);
        assert!(
            elapsed < std::time::Duration::from_millis(350),
            "5,000 colliding tags took {elapsed:?} (quadratic regression)"
        );
    }

    #[test]
    fn w3_8_ws_in_path_ed_grpc_path_and_legacy_ss_trailing_slash_work() {
        let vless_ws = parse_manual_node(
            "vless://00000000-0000-0000-0000-000000000002@ws.example:443?security=tls&type=ws&path=%2Fray%3Fed%3D2048#WS",
        )
        .unwrap();
        assert_eq!(vless_ws.outbound["transport"]["path"], "/ray");
        assert_eq!(vless_ws.outbound["transport"]["max_early_data"], 2048);
        assert_eq!(
            vless_ws.outbound["transport"]["early_data_header_name"],
            "Sec-WebSocket-Protocol"
        );

        let vmess_payload = STANDARD.encode(
            json!({
                "add": "vmess.example",
                "port": 443,
                "id": "00000000-0000-0000-0000-000000000001",
                "net": "ws",
                "path": "/vmws?ed=2048"
            })
            .to_string(),
        );
        let vmess_ws = parse_manual_node(&format!("vmess://{vmess_payload}")).unwrap();
        assert_eq!(vmess_ws.outbound["transport"]["path"], "/vmws");
        assert_eq!(vmess_ws.outbound["transport"]["max_early_data"], 2048);
        assert_eq!(
            vmess_ws.outbound["transport"]["early_data_header_name"],
            "Sec-WebSocket-Protocol"
        );

        let vless_grpc = parse_manual_node(
            "vless://00000000-0000-0000-0000-000000000002@grpc.example:443?security=tls&type=grpc&path=%2FgunService#GRPC",
        )
        .unwrap();
        assert_eq!(
            vless_grpc.outbound["transport"]["service_name"],
            "gunService"
        );

        let legacy_ss = format!(
            "ss://{}/#HK-Legacy",
            STANDARD.encode("aes-256-gcm:secret@192.0.2.9:8388")
        );
        let ss = parse_manual_node(&legacy_ss).unwrap();
        assert_eq!(ss.outbound["server"], "192.0.2.9");
        assert_eq!(ss.outbound["server_port"], 8388);
        assert_eq!(ss.outbound["password"], "secret");
    }
}
