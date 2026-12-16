//! Pure subscription parsing and node refinement (blueprint §28.3-§28.4).
//!
//! Network access and cache ownership stay in `fluxd`. This module accepts the
//! bytes already fetched from a provider, converts either supported input
//! representation into official sing-box outbound objects, and applies the
//! fixed refinement pipeline without performing I/O.

mod refine;
mod uri;

use std::collections::BTreeMap;
use std::fmt;

use base64::{
    engine::general_purpose::{
        STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD,
        URL_SAFE as BASE64_URL_SAFE, URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
    },
    Engine as _,
};
use regex_lite::{Regex, RegexBuilder};
use serde_json::Value;

use crate::config::{NodeConfig, RefinementConfig};
use crate::engine_config::RefinedNode;

use self::refine::BUILTIN_COUNTRY_KEYS;
use self::uri::{parse_uri, parse_uri_with_policy, ParsedUri};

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
                "subscription response is Clash YAML; Flux requires sing-box JSON or a proxy URI list (append ?flag=sing-box or set nodes.user_agent = 'sing-box')"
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
        if url.as_bytes().contains(&b' ') {
            return Err("invalid subscription URL");
        }
        let parsed = ParsedUri::parse(url).map_err(|_| "invalid subscription URL")?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host().is_empty() {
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
///
/// Built-in country groups run via [`refine::builtin_country_mask`] in a single
/// zero-allocation pass; `regex-lite` NFAs are compiled ONLY for user-supplied
/// `[nodes.groups]` overrides.
#[derive(Debug, Clone)]
pub struct NodePolicy {
    config: RefinementConfig,
    exclude: Option<Regex>,
    renames: Vec<(Regex, String)>,
    custom_groups: Vec<(String, Regex)>,
    overridden_builtin_mask: u32,
}

impl PartialEq for NodePolicy {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.overridden_builtin_mask == other.overridden_builtin_mask
            && self
                .custom_groups
                .iter()
                .map(|(tag, regex)| (tag, regex.as_str()))
                .eq(other
                    .custom_groups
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
        let mut overridden_builtin_mask = 0u32;
        let custom_groups = overrides
            .iter()
            .enumerate()
            .map(|(index, (tag, pattern))| {
                if let Ok(bit_idx) = BUILTIN_COUNTRY_KEYS.binary_search(&tag.as_str()) {
                    overridden_builtin_mask |= 1u32 << bit_idx;
                }
                RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .build()
                    .map(|regex| (tag.clone(), regex))
                    .map_err(|_| SubscriptionError::InvalidGroupPattern(index))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            config,
            exclude,
            renames,
            custom_groups,
            overridden_builtin_mask,
        })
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
    let mut tags = BTreeMap::<String, (&str, usize)>::new();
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
            let tag = node.outbound["tag"].as_str().expect("parsed node has tag");
            if let Some((first_pos, first_idx)) =
                tags.insert(tag.to_owned(), (position.as_str(), index + 1))
            {
                return Err(SubscriptionError::DuplicateTag {
                    first: format!("{first_pos}, node {first_idx}"),
                    second: format!("{position}, node {}", index + 1),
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

/// Applies the fixed refinement order and attaches Flux-original region keys.
pub fn refine_nodes(
    outbounds: Vec<Value>,
    config: &RefinementConfig,
) -> Result<Vec<RefinedNode>, SubscriptionError> {
    NodePolicy::compile(config.clone(), &BTreeMap::new())?.refine(outbounds)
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

pub(super) fn decode_base64_text(input: &str, what: &str) -> Result<String, String> {
    let bytes =
        decode_base64(input.as_bytes()).map_err(|error| format!("invalid {what}: {error}"))?;
    String::from_utf8(bytes).map_err(|_| format!("decoded {what} is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    use super::refine::{builtin_country_mask, strip_emoji, BUILTIN_COUNTRY_KEYS};
    use super::*;
    use crate::config::RenameRule;

    const REFERENCE_COUNTRY_PATTERNS: &[(&str, &str)] = &[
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

    #[test]
    fn single_pass_country_matcher_has_exact_parity_with_all_30_reference_regexes() {
        let compiled: BTreeMap<&str, Regex> = REFERENCE_COUNTRY_PATTERNS
            .iter()
            .map(|&(key, pat)| {
                (
                    key,
                    RegexBuilder::new(pat)
                        .case_insensitive(true)
                        .build()
                        .unwrap(),
                )
            })
            .collect();

        let samples = [
            "abcdef Japan",
            "香港 Plus 01",
            "Node-Provider-01",
            "HKG-01",
            "TWN_02",
            "JPN03",
            "SGP-BGP",
            "USA-West",
            "KOR-Seoul",
            "GBR-London",
            "GB-01",
            "DEU-Frankfurt",
            "FRA-Paris",
            "CAN-Toronto",
            "AUS-Sydney",
            "RU-Moscow",
            "NL-Amsterdam",
            "IN-Mumbai",
            "TR-Istanbul",
            "Turkiye-01",
            "IT-Milan",
            "CH-Zurich",
            "SE-Stockholm",
            "BR-SaoPaulo",
            "AR-BuenosAires",
            "VN-Hanoi",
            "TH-Bangkok",
            "PH-Manila",
            "MY-KL",
            "ID-Jakarta",
            "ES-Madrid",
            "PL-Warsaw",
            "FI-Helsinki",
            "NO-Oslo",
            "DK-Copenhagen",
            "Hong Kong IPLC",
            "HongKong BGP",
            "United States 01",
            "United Kingdom 02",
            "South Korea 03",
            "香港JP专线",
            "台湾Hinet",
            "新加坡BGP",
            "美国洛杉矶",
            "韩国首尔",
            "英国伦敦",
            "德国法兰克福",
            "法国巴黎",
            "加拿大温哥华",
            "澳大利亚悉尼",
            "澳洲01",
            "俄罗斯莫斯科",
            "荷兰阿姆斯特丹",
            "印度孟买",
            "印尼雅加达",
            "印度尼西亚01",
            "土耳其伊斯坦布尔",
            "意大利米兰",
            "瑞士苏黎世",
            "瑞典斯德哥尔摩",
            "巴西圣保罗",
            "阿根廷布宜诺斯艾利斯",
            "阿根01",
            "越南胡志明",
            "泰国曼谷",
            "菲律宾马尼拉",
            "马来西亚吉隆坡",
            "马来02",
            "西班牙马德里",
            "波兰华沙",
            "芬兰赫尔辛基",
            "挪威奥斯陆",
            "丹麦哥本哈根",
            "VIP-IEPL-Transit-01",
            "Indiana-Test",
        ];

        for sample in samples {
            let mask = builtin_country_mask(sample);
            let mut got = Vec::new();
            for (idx, &key) in BUILTIN_COUNTRY_KEYS.iter().enumerate() {
                if (mask & (1u32 << idx)) != 0 {
                    got.push(key);
                }
            }
            let expected: Vec<&str> = compiled
                .iter()
                .filter(|(_, re)| re.is_match(sample))
                .map(|(&key, _)| key)
                .collect();
            assert_eq!(
                got, expected,
                "country parity mismatch on sample `{sample}`"
            );
        }

        // Spot-check critical negative boundaries explicitly requested.
        let abcdef_jp = NodePolicy::default().groups_for("abcdef Japan", "abcdef Japan");
        assert_eq!(abcdef_jp, vec!["JP"]);
        let hk_plus = NodePolicy::default().groups_for("香港 Plus 01", "香港 Plus 01");
        assert_eq!(hk_plus, vec!["HK"]);
    }

    #[test]
    fn source_identity_is_exact_and_duplicate_tags_name_positions_without_secrets() {
        let first = RemoteSource::parse("https://example.invalid/sub?token=one").unwrap();
        let changed = RemoteSource::parse("https://example.invalid/sub?token=two").unwrap();
        assert!(RemoteSource::parse("http://127.0.0.1:0").is_ok());
        assert!(parse_manual_node("trojan://pw@example.invalid:0#ZeroPort").is_err());
        assert_ne!(first.id(), changed.id());
        assert!(!format!("{first:?}").contains("token="));
        let config = crate::config::FluxConfig::parse(br#"[nodes]
list = ["trojan://private-value@example.invalid:443#same", "hy2://secret-value@example.invalid:443#same"]"#).unwrap();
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
subscriptions = ["https://example.invalid/sub"]
list = ["trojan://placeholder@example.invalid:443#traffic%20node"]

[nodes.refine]
rename = [{match = "old", replace = "remote"}]"#,
        )
        .unwrap();
        let raw = br#"{"outbounds":[{"type":"trojan","tag":"old","server":"example.invalid","server_port":443,"password":"placeholder"}]}"#;
        assert_eq!(assemble_nodes(&config.nodes, |_| None).unwrap().len(), 1);
        let pool = assemble_nodes(&config.nodes, |_| Some(raw.as_slice())).unwrap();
        assert_eq!(pool[0].outbound["tag"], "remote");
        assert_eq!(pool[1].outbound["tag"], "traffic node");
        let template = json!({"outbounds":[{"type":"selector","tag":"AUTO","outbounds":[]}]});
        let generated = crate::engine_config::generate_from_template(&template, &pool).unwrap();
        assert_eq!(
            generated.value["outbounds"][0]["outbounds"],
            json!(["remote", "traffic node"])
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

        // Deterministic work bound (blueprint §15.3): 5,000 colliding nodes must
        // execute exactly 4,999 disambiguation probes (vs 12,497,500 quadratic).
        let colliding: Vec<Value> = (0..5_000).map(|_| node("vless", "same-tag")).collect();
        let (out, probes) = NodePolicy::default().refine_with_probes(colliding).unwrap();
        assert_eq!(out.len(), 5_000);
        assert_eq!(
            probes, 4_999,
            "5,000 colliding tags must take exactly N - 1 = 4,999 probes, got {probes}"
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

    #[test]
    fn seeded_fuzz_uri_html_yaml_tls_invariants_and_tag_refinement_properties() {
        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
            fn range(&mut self, upper: usize) -> usize {
                (self.next_u64() as usize) % upper
            }
        }

        let mut rng = Rng(0x50B5_C219_2026_0002);

        // 1. Arbitrary & mutated URIs, HTML, Clash YAML, base64, and TLS-mandatory invariants.
        let seed_uris = [
            "vless://uuid@example.com:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048#HK",
            "trojan://pass:word@192.0.2.10:8443?sni=a.example#JP",
            "hy2://secret@[2001:db8::1]:443?mport=1000-2000,443&obfs=salamander#US",
            "hysteria://tok@hy.example:443?upmbps=10&downmbps=50#SG",
            "tuic://u:p@tuic.example:443?congestion_control=bbr#TW",
            "https://u:p@proxy.example:8443#HTTPS",
            "http://u:p@proxy.example:8080#HTTP",
            "socks5://u:p@127.0.0.1:1080#S5",
            "ss://YWVzLTI1Ni1nY206cGFzcw==@ss.example:8388?plugin=obfs-local%3Bobfs%3Dtls#SS",
        ];
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789:/?#[]@!$&'()*+,;=%-_\\ \t\r\n<>";

        for iter in 0..600 {
            // Mutated URI fuzzing: never panics.
            let mut candidate = seed_uris[iter % seed_uris.len()].as_bytes().to_vec();
            let edits = 1 + rng.range(5);
            for _ in 0..edits {
                if !candidate.is_empty() && rng.range(3) == 0 {
                    let idx = rng.range(candidate.len());
                    candidate.remove(idx);
                } else {
                    let idx = rng.range(candidate.len() + 1);
                    let ch = alphabet[rng.range(alphabet.len())];
                    candidate.insert(idx, ch);
                }
            }
            if let Ok(s) = std::str::from_utf8(&candidate) {
                let _ = parse_manual_node(s);
                let _ = RemoteSource::parse(s);
            }
            let _ = parse_subscription_with_warnings(&candidate);

            // HTML / Clash YAML (raw and base64-encoded) must NEVER parse as `Ok`.
            let html = format!(
                "  <!DOCTYPE Html>\n<html><body>error {iter} trojan://pw@a.example:443#HK</body></html>"
            );
            assert!(parse_subscription_with_warnings(html.as_bytes()).is_err());
            let b64_html = STANDARD.encode(&html);
            assert!(parse_subscription_with_warnings(b64_html.as_bytes()).is_err());

            let yaml = format!(
                "# comment {iter}\nproxies:\n  - {{ name: HK, type: trojan, server: a.example, port: 443 }}\n"
            );
            assert!(parse_subscription_with_warnings(yaml.as_bytes()).is_err());
            let b64_yaml = STANDARD.encode(&yaml);
            assert!(parse_subscription_with_warnings(b64_yaml.as_bytes()).is_err());
        }

        // TLS-mandatory schemes & VMess `tls` must never silently downgrade to cleartext.
        let sec_mutations = ["", "none", "NONE", "tls", "TLS", "reality", "xtls", "auto"];
        for sec in sec_mutations {
            for mandatory_uri in [
                format!("https://u:p@proxy.example:443?security={sec}#H"),
                format!("hysteria://auth@hy.example:443?security={sec}#HY"),
                format!("hysteria2://pw@hy2.example:443?security={sec}#HY2"),
                format!("hy2://pw@hy2.example:443?security={sec}#HY2A"),
                format!("tuic://u:p@tuic.example:443?security={sec}#T"),
            ] {
                if let Ok(parsed) = parse_manual_node(&mandatory_uri) {
                    assert_eq!(
                        parsed.outbound["tls"]["enabled"], true,
                        "TLS-mandatory URI downgraded to cleartext: {mandatory_uri}"
                    );
                }
            }
        }
        for vmess_tls in [
            json!(true),
            json!(1),
            json!("1"),
            json!("true"),
            json!("TRUE"),
            json!("tls"),
            json!("TLS"),
            json!("xtls"),
            json!("reality"),
            json!([1]),
        ] {
            let payload = STANDARD.encode(
                json!({
                    "add": "vmess.example",
                    "port": 443,
                    "id": "00000000-0000-0000-0000-000000000001",
                    "tls": vmess_tls
                })
                .to_string(),
            );
            if let Ok(parsed) = parse_manual_node(&format!("vmess://{payload}")) {
                assert_eq!(
                    parsed.outbound["tls"]["enabled"], true,
                    "VMess tls={vmess_tls} downgraded to cleartext!"
                );
            }
        }

        // 2. Randomized tag refinement property (`max_tag_length` in 1..=64):
        // uniqueness, character-length bound, determinism, and linear probe bound.
        let sample_tags = [
            "🇭🇰 香港 BGP $2.0倍率",
            "🇭🇰 香港 BGP 2x",
            "🇯🇵 Tokyo 01",
            "🇺🇸 United StatesVeryLongProviderNodeName001",
            "🚀✨",
            "   spaced   tag   ",
            "abcdef Japan",
            "香港 Plus 01",
        ];
        for _ in 0..200 {
            let max_len = 1 + rng.range(64);
            let max_batch = if max_len == 1 { 20 } else { 45 };
            let count = 1 + rng.range(max_batch);
            let mut batch = Vec::with_capacity(count);
            for _ in 0..count {
                let t = sample_tags[rng.range(sample_tags.len())];
                batch.push(node("vless", t));
            }
            let mut cfg = RefinementConfig {
                exclude_pattern: String::new(),
                rename: if rng.range(2) == 0 {
                    vec![RenameRule {
                        match_pattern: "BGP".to_string(),
                        replace: "IEPL".to_string(),
                    }]
                } else {
                    Vec::new()
                },
                strip_emoji: rng.range(2) == 0,
                max_tag_length: max_len,
            };
            if max_len == 1 {
                // With max_tag_length = 1, base-36 indices 2..=35 give 34 unique collisions + 1 base = 35 max.
                cfg.strip_emoji = true;
            }
            let policy = NodePolicy::compile(cfg, &BTreeMap::new()).unwrap();
            let (first_run, probes) = policy.refine_with_probes(batch.clone()).unwrap();
            let (second_run, _) = policy.refine_with_probes(batch).unwrap();
            assert_eq!(first_run, second_run, "refinement must be deterministic");
            assert!(
                probes <= count * 2,
                "disambiguation probes {probes} exceeded linear bound for count={count}, max_len={max_len}"
            );

            let mut unique = BTreeSet::new();
            for item in &first_run {
                let tag = item.outbound["tag"].as_str().unwrap();
                assert!(
                    tag.chars().count() <= max_len,
                    "tag `{tag}` ({} chars) exceeded max_tag_length={max_len}",
                    tag.chars().count()
                );
                assert!(
                    unique.insert(tag.to_string()),
                    "duplicate tag `{tag}` emitted for max_tag_length={max_len}"
                );
            }
        }
    }

    #[test]
    fn uri_fragment_spaces_0x_hostnames_and_tuic_empty_password_fallback() {
        // P1 #1: raw spaces in `#fragment` tags work across all proxy schemes,
        // while spaces in scheme/authority/path/query and RemoteSource URLs are rejected.
        for (uri, expected_type, expected_tag) in [
            (
                "trojan://pw@node.example:443?sni=front.example#🇭🇰 香港 01",
                "trojan",
                "🇭🇰 香港 01",
            ),
            (
                "vless://00000000-0000-0000-0000-000000000001@node.example:443?security=tls#US West 01",
                "vless",
                "US West 01",
            ),
            (
                "hy2://pw@node.example:443?sni=front.example#🇯🇵 Tokyo BGP 02",
                "hysteria2",
                "🇯🇵 Tokyo BGP 02",
            ),
            (
                "tuic://00000000-0000-0000-0000-000000000001:secret@node.example:443?sni=front.example#SG Direct 03",
                "tuic",
                "SG Direct 03",
            ),
            (
                "socks5://user:pass@node.example:1080#Socks Local 01",
                "socks",
                "Socks Local 01",
            ),
            (
                "https://user:pass@node.example:443#HTTPS Edge 01",
                "http",
                "HTTPS Edge 01",
            ),
            (
                "http://user:pass@node.example:8080#HTTP Local 01",
                "http",
                "HTTP Local 01",
            ),
        ] {
            let parsed = parse_manual_node(uri).unwrap_or_else(|e| panic!("{uri} failed: {e}"));
            assert_eq!(parsed.outbound["type"], expected_type);
            assert_eq!(parsed.outbound["tag"], expected_tag);
        }

        // Raw spaces before `#fragment` remain rejected across authority, path, and query.
        for bad_uri in [
            "trojan://pw@node example:443#tag",
            "vless://00000000-0000-0000-0000-000000000001@node.example:443/ws path?type=ws&security=tls#tag",
            "vless://00000000-0000-0000-0000-000000000001@node.example:443?security=tls&sni=bad host#tag",
            "trojan://pw@node.example:443#bad\x00tag",
        ] {
            assert!(
                parse_manual_node(bad_uri).is_err(),
                "expected `{bad_uri}` to fail"
            );
        }

        // RemoteSource::parse rejects raw spaces everywhere, including `#fragment`.
        assert!(RemoteSource::parse("https://sub.example/api?token=abc#my sub").is_err());
        assert!(RemoteSource::parse("https://sub.example/my path").is_err());
        assert!(RemoteSource::parse("https://sub.example/api?token=abc#my%20sub").is_ok());

        // P2 #4: non-hex `0x` hostnames succeed; hex/shorthand IPv4 and `example.com..` fail.
        for good_host in ["0xproxy", "node.0xnet", "0x7f.example.com", "node.example."] {
            let uri = format!("trojan://pw@{good_host}:443");
            let parsed = parse_manual_node(&uri).unwrap_or_else(|e| panic!("{uri} failed: {e}"));
            assert_eq!(parsed.outbound["server"], good_host.to_ascii_lowercase());
        }
        for bad_host in [
            "1.0x2",
            "0x7f.0.0.1",
            "0xdeadbeef",
            "1.2.3.0x",
            "example.com..",
        ] {
            let uri = format!("trojan://pw@{bad_host}:443");
            assert!(
                parse_manual_node(&uri).is_err(),
                "expected invalid host `{bad_host}` to fail"
            );
        }

        // P2 #5: `tuic://uuid:@host:443?password=secret` falls back to query password.
        let tuic = parse_manual_node(
            "tuic://00000000-0000-0000-0000-000000000001:@node.example:443?password=query-secret&sni=front.example",
        )
        .expect("tuic empty userinfo password must fall back to query");
        assert_eq!(tuic.outbound["password"], "query-secret");
        assert!(parse_manual_node(
            "tuic://00000000-0000-0000-0000-000000000001:@node.example:443?password="
        )
        .is_err());
    }
}
