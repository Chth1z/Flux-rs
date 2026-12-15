//! `flux.toml` parsing, canonicalisation, multi-user app resolution and hard limits.
//!
//! Implements blueprint §10.2, §11.2, and Decisions 2A, 4A, 5A:
//!
//! * Single Flux configuration file (`config/flux.toml`): optional
//!   `[nodes.fetch]`, `[nodes.refine]`, `[nodes.groups]` and `[log]` tables use
//!   built-in defaults when omitted.
//! * Every selectable dimension uses the same two modes (`whitelist`/`blacklist`)
//!   and one list. Entries beginning with `@` are expanded by a caller-supplied
//!   reader, keeping this crate free of filesystem access (§11.2.2).
//! * `[capture]` holds cleanly two role booleans (`wifi`, `cellular`). Presence
//!   of `hotspot` fails cleanly with the permanent AOSP IPv6 offload boundary.
//! * Unknown keys, non-canonical values, duplicates and capacity overruns reject
//!   the whole candidate; nothing is truncated or partially applied (§11.2.3).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::admission::{uid_ranges, MAX_CIDRS, MAX_UID_RANGES};
use crate::cidr::{reserved_v4, reserved_v6, CidrError, Ipv4Cidr, Ipv6Cidr};
use crate::selector::{
    compose_uid, is_system_app_id, AppSelector, PackageIndex, ResolvedApps, SelectionWarning,
    SelectorError, UidRange, UserScope, USER_ID_MAX,
};
use crate::subscription::{NodePolicy, NodeSource, RemoteSource};

/// Largest accepted `flux.toml` or referenced list file, in bytes (§11.2.3).
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// Default captive-portal login packages excluded by the shipped `flux.toml`
/// (Decision 2A: covers both GMS and AOSP/LineageOS devices).
pub const DEFAULT_CAPTIVE_PORTAL_PACKAGES: [&str; 2] = [
    "com.google.android.captiveportallogin",
    "com.android.captiveportallogin",
];

const TOP_LEVEL_KEYS: &[&str] = &["apps", "cidr", "ssid", "capture", "nodes", "log"];
const CAPTURE_KEYS: &[&str] = &["wifi", "cellular"];
const DIMENSION_KEYS: &[&str] = &["mode", "list"];
const NODES_KEYS: &[&str] = &["sources", "fetch", "refine", "groups"];
const FETCH_KEYS: &[&str] = &["interval", "timeout", "retries", "user_agent", "proxy"];
const REFINEMENT_KEYS: &[&str] = &["exclude_pattern", "rename", "strip_emoji", "max_tag_length"];
const RENAME_KEYS: &[&str] = &["match", "replace"];
const LOG_KEYS: &[&str] = &["max_size_mib", "retain"];

/// The two directions shared by every list dimension (§11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListMode {
    /// Listed entries participate; everything else does not.
    Whitelist,
    /// Listed entries do not participate; everything else does.
    Blacklist,
}

impl ListMode {
    /// Stable user-facing spelling used by TOML and status output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Whitelist => "whitelist",
            Self::Blacklist => "blacklist",
        }
    }

    /// Whether an entry participates after applying this direction.
    pub const fn includes(self, listed: bool) -> bool {
        match self {
            Self::Whitelist => listed,
            Self::Blacklist => !listed,
        }
    }
}

/// One tag rewrite performed during subscription refinement (§28.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameRule {
    /// Pattern matched against the node tag.
    pub match_pattern: String,
    /// Replacement text.
    pub replace: String,
}

/// Whether subscription fetches may fall back through the active Flux proxy
/// when direct transport fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FetchProxy {
    /// Always fetch directly from the physical network (default).
    #[default]
    Direct,
    /// Try direct first; on retryable transport/DNS/TLS/timeout failure while
    /// Flux is actively steering traffic, retry once using an already-selected
    /// app UID so the fetch traverses Flux's existing `sk_lookup` plane with
    /// zero extra loopback ports or engine inbounds.
    Auto,
}

impl FetchProxy {
    /// Stable TOML spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Auto => "auto",
        }
    }
}

/// Shared acquisition policy for remote node sources (§11.2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchConfig {
    /// Seconds between refreshes; zero disables scheduled refresh.
    pub interval: u64,
    /// Per-attempt deadline in seconds.
    pub timeout: u64,
    /// Additional attempts after an unsuccessful request.
    pub retries: u32,
    /// Empty selects the built-in versioned user agent.
    pub user_agent: String,
    /// Direct-only (`direct`) or direct-then-proxy fallback (`auto`).
    pub proxy: FetchProxy,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            interval: 86_400,
            timeout: 10,
            retries: 2,
            user_agent: String::new(),
            proxy: FetchProxy::Direct,
        }
    }
}

/// One immutable, ordered node-source candidate (§28.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeConfig {
    /// Sources in configuration order; repeated remote URLs occur only once.
    pub sources: Vec<NodeSource>,
    /// Acquisition policy shared by all remote sources.
    pub fetch: FetchConfig,
    /// Compiled provider refinement and group membership policy.
    pub policy: NodePolicy,
}

impl NodeConfig {
    /// Distinct remote sources, preserving configured order.
    pub fn remote_sources(&self) -> impl Iterator<Item = &RemoteSource> {
        self.sources.iter().filter_map(|source| match source {
            NodeSource::Remote { source, .. } => Some(source),
            NodeSource::Manual { .. } => None,
        })
    }
}

/// Daemon log retention, owned and applied by the logger (§11.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogConfig {
    /// Rotation threshold in bytes.
    pub max_bytes: u64,
    /// Number of closed files retained in addition to the current log.
    pub retain: u32,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            max_bytes: 4 * 1024 * 1024,
            retain: 1,
        }
    }
}

/// Role booleans for the two capture identities (Decision 5A, §27.2).
///
/// Table absence uses these defaults (`wifi = true`, `cellular = true`).
/// Interface names, ifindexes and `hotspot` are not representable here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureConfig {
    /// Proxy selected apps while the default network is Wi-Fi.
    #[serde(default = "default_true")]
    pub wifi: bool,
    /// Proxy selected apps while the default network is cellular.
    #[serde(default = "default_true")]
    pub cellular: bool,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            wifi: true,
            cellular: true,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Provider-specific node cleanup (§28.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefinementConfig {
    /// Pattern used to discard provider announcements.
    pub exclude_pattern: String,
    /// Ordered tag rewrite rules.
    pub rename: Vec<RenameRule>,
    /// Whether emoji are stripped from refined tags.
    pub strip_emoji: bool,
    /// Maximum refined tag length.
    pub max_tag_length: usize,
}

impl Default for RefinementConfig {
    fn default() -> Self {
        Self {
            exclude_pattern: concat!(
                "(expire|traffic|",
                "\u{5b98}\u{7f51}|\u{5230}\u{671f}|\u{6d41}\u{91cf}|",
                "\u{5269}\u{4f59}|\u{5957}\u{9910}|\u{91cd}\u{7f6e}|",
                "\u{8054}\u{7cfb}|\u{7fa4}\u{7ec4}|\u{901a}\u{77e5}|",
                "\u{5e73}\u{53f0}|\u{7f51}\u{7ad9}|\u{65f6}\u{95f4}|",
                "\u{5efa}\u{8bae}|\u{53cd}\u{9988}|\u{7248}\u{672c}|",
                "\u{66f4}\u{65b0})"
            )
            .to_string(),
            rename: vec![RenameRule {
                match_pattern: "【(亚洲|北美洲|欧洲|南美洲|非洲|大洋洲|南极洲)】".to_string(),
                replace: String::new(),
            }],
            strip_emoji: true,
            max_tag_length: 32,
        }
    }
}

/// Why a configuration was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The main file was larger than [`MAX_CONFIG_BYTES`].
    TooLarge(usize),
    /// The file was not valid UTF-8 or valid TOML.
    Syntax(String),
    /// A key the current schema does not define, with the closest legal key.
    UnknownKey {
        /// The offending key, including its table when nested.
        key: String,
        /// The nearest legal key, offered as a hint.
        closest: Option<String>,
    },
    /// A value had the wrong TOML type.
    WrongType(String),
    /// A value had the right type but is outside the schema.
    InvalidValue(String),
    /// More app entries or resulting kernel UID ranges than [`MAX_UID_RANGES`].
    TooManyApps(usize),
    /// More IPv4 policy prefixes than [`MAX_CIDRS`].
    TooManyBypassV4(usize),
    /// More IPv6 policy prefixes than [`MAX_CIDRS`].
    TooManyBypassV6(usize),
    /// The same selector appeared twice after canonicalisation.
    DuplicateApp(String),
    /// The same prefix appeared twice after canonicalisation.
    DuplicateBypass(String),
    /// The same SSID appeared twice.
    DuplicateSsid(String),
    /// A table the current schema deleted; the message names the replacement.
    RemovedTable {
        /// The deleted table name, without brackets.
        name: String,
        /// User-facing explanation.
        detail: String,
    },
    /// A key the current schema deleted; the message explains why.
    RemovedKey {
        /// The deleted dotted key path.
        key: String,
        /// User-facing explanation.
        detail: String,
    },
    /// A non-empty `[apps]` whitelist resolved to zero installed UIDs (Decision 2A).
    NoSelectableApps,
    /// A selector could not be parsed or resolved.
    Selector(SelectorError),
    /// A CIDR could not be parsed.
    Cidr(CidrError),
    /// An `@` reference did not name one direct child of `config/`.
    InvalidListPath(String),
    /// A referenced list file could not be read.
    ListFileUnreadable {
        /// The direct-child name from the `@` entry.
        path: String,
        /// The caller's read failure.
        detail: String,
    },
    /// A referenced list file exceeded [`MAX_CONFIG_BYTES`].
    ListFileTooLarge {
        /// The direct-child name from the `@` entry.
        path: String,
        /// Observed byte count.
        size: usize,
    },
    /// A referenced list file was not UTF-8.
    ListFileNotUtf8(String),
    /// A referenced file tried to reference another file.
    RecursiveListReference {
        /// File containing the forbidden entry.
        path: String,
        /// One-based line number.
        line: usize,
    },
}

impl From<SelectorError> for ConfigError {
    fn from(error: SelectorError) -> Self {
        Self::Selector(error)
    }
}

impl From<CidrError> for ConfigError {
    fn from(error: CidrError) -> Self {
        Self::Cidr(error)
    }
}

/// A validated `flux.toml`.
///
/// Lists are expanded, canonical and de-duplicated. CIDR vectors contain only
/// user policy; fixed safety entries remain separate (§11.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FluxConfig {
    /// Direction of the app list.
    pub apps_mode: ListMode,
    /// Canonical app selectors.
    pub apps: Vec<AppSelector>,
    /// Direction of the destination CIDR list.
    pub cidr_mode: ListMode,
    /// User IPv4 policy prefixes, excluding the fixed safety set.
    pub bypass_v4: Vec<Ipv4Cidr>,
    /// User IPv6 policy prefixes, excluding the fixed safety set.
    pub bypass_v6: Vec<Ipv6Cidr>,
    /// Direction of the conditional-activation SSID list (§29.1).
    pub ssid_mode: ListMode,
    /// Exact SSIDs compared byte-for-byte by the daemon (§29.1).
    pub ssids: Vec<String>,
    /// Two capture-identity roles (`wifi`, `cellular`). Absent table = on/on.
    pub capture: CaptureConfig,
    /// Ordered sources with compiled fetch, refinement and grouping policy.
    pub nodes: NodeConfig,
    /// Daemon log retention.
    pub log: LogConfig,
}

impl Default for FluxConfig {
    fn default() -> Self {
        Self {
            apps_mode: ListMode::Blacklist,
            apps: Vec::new(),
            cidr_mode: ListMode::Blacklist,
            bypass_v4: Vec::new(),
            bypass_v6: Vec::new(),
            ssid_mode: ListMode::Blacklist,
            ssids: Vec::new(),
            capture: CaptureConfig::default(),
            nodes: NodeConfig::default(),
            log: LogConfig::default(),
        }
    }
}

impl FluxConfig {
    /// Parses a configuration that does not use `@file` references.
    pub fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        Self::parse_with_list_files(bytes, |path| {
            Err(format!("no list-file reader was supplied for '{path}'"))
        })
    }

    /// Parses `flux.toml` and expands every `@file` through `read_file`.
    ///
    /// `path` has already been proven to be one direct child name. Referenced
    /// files cannot recurse and use the same byte limit as `flux.toml` (§11.2.2).
    pub fn parse_with_list_files(
        bytes: &[u8],
        mut read_file: impl FnMut(&str) -> Result<Vec<u8>, String>,
    ) -> Result<Self, ConfigError> {
        let value = parse_document(bytes)?;
        let table = value.as_table().expect("TOML document is a table");
        reject_removed_tables(table)?;
        reject_unknown_keys(table, "", TOP_LEVEL_KEYS)?;

        let (apps_mode, raw_apps) = dimension(table, "apps", ListMode::Blacklist, &mut read_file)?;
        let (cidr_mode, raw_cidrs) = dimension(table, "cidr", ListMode::Blacklist, &mut read_file)?;
        let (ssid_mode, raw_ssids) = dimension(table, "ssid", ListMode::Blacklist, &mut read_file)?;
        let (bypass_v4, bypass_v6) = parse_cidrs(&raw_cidrs)?;
        let capture = parse_capture(table)?;
        let nodes = parse_nodes(table, &mut read_file)?;
        let log = parse_log(table)?;

        Ok(Self {
            apps_mode,
            apps: parse_apps(&raw_apps)?,
            cidr_mode,
            bypass_v4,
            bypass_v6,
            ssid_mode,
            ssids: deduplicate_strings(&raw_ssids)?,
            capture,
            nodes,
            log,
        })
    }

    /// Resolves `[apps]` into canonical kernel UID ranges and non-fatal
    /// diagnostics across `active_users` (Decisions 2A & 4A).
    ///
    /// * User `0` is always included, merged with `active_users` (e.g. Work
    ///   Profile `10`, Dual Apps `95`) and any explicit `userId:pkg` user IDs.
    /// * Bare `packageName` targets every active user; `userId:packageName`
    ///   targets only that user.
    /// * `blacklist` subtracts resolved excluded UIDs from
    ///   `[u*100000+10000 ..= u*100000+19999]` for each active user. Missing
    ///   packages emit [`SelectionWarning::NotInstalled`] and never reject the
    ///   policy.
    /// * `whitelist` emits [`SelectionWarning::NotInstalled`] for missing
    ///   packages and selects the remaining valid entries, failing with
    ///   [`ConfigError::NoSelectableApps`] only when a non-empty whitelist
    ///   resolves to zero UIDs.
    /// * `appId == 0` is always refused (§2.3).
    pub fn resolve_apps(
        &self,
        packages: &PackageIndex,
        active_users: &[u32],
    ) -> Result<ResolvedApps, ConfigError> {
        let mut active: BTreeSet<u32> = active_users
            .iter()
            .copied()
            .filter(|&user_id| user_id <= USER_ID_MAX)
            .collect();
        active.insert(0);

        let mut reported_users = active.clone();
        if self.apps_mode == ListMode::Whitelist {
            for selector in &self.apps {
                if let UserScope::One(user_id) = selector.scope() {
                    reported_users.insert(user_id);
                }
            }
        }

        // Default flux.toml excludes both GMS and AOSP captive-portal packages.
        // Suppress the noisy day-1 missing-package warning for the absent
        // sibling when the device has the other one installed.
        let has_installed_captive_sibling = self.apps_mode == ListMode::Blacklist
            && self.apps.iter().any(|selector| {
                selector.scope() == UserScope::AllActive
                    && DEFAULT_CAPTIVE_PORTAL_PACKAGES.contains(&selector.package())
                    && packages.app_id(selector.package()).is_some()
            });

        let mut listed_uids = BTreeSet::new();
        let mut warnings = Vec::new();
        for selector in &self.apps {
            let Some(app_id) = packages.app_id(selector.package()) else {
                let suppress_captive_sibling = has_installed_captive_sibling
                    && selector.scope() == UserScope::AllActive
                    && DEFAULT_CAPTIVE_PORTAL_PACKAGES.contains(&selector.package());
                if !suppress_captive_sibling {
                    warnings.push(SelectionWarning::NotInstalled {
                        selector: selector.canonical(),
                        package: selector.package().to_string(),
                    });
                }
                continue;
            };

            let target_users: Vec<u32> = match selector.scope() {
                UserScope::One(user_id) => vec![user_id],
                UserScope::AllActive => active.iter().copied().collect(),
            };
            let mut representative_uid = None;
            for user_id in target_users {
                let uid = compose_uid(user_id, app_id)?;
                representative_uid.get_or_insert(uid);
                listed_uids.insert(uid);
            }
            if is_system_app_id(app_id) {
                if let Some(uid) = representative_uid {
                    warnings.push(SelectionWarning::SystemUid {
                        selector: selector.canonical(),
                        uid,
                        app_id,
                    });
                }
            }
            let shared = packages.shared_with(app_id);
            if shared.len() > 1 {
                warnings.push(SelectionWarning::SharedUid {
                    selector: selector.canonical(),
                    others: shared
                        .into_iter()
                        .filter(|&pkg| pkg != selector.package())
                        .map(str::to_string)
                        .collect(),
                });
            }
        }

        let ranges = match self.apps_mode {
            ListMode::Whitelist => {
                if !self.apps.is_empty() && listed_uids.is_empty() {
                    return Err(ConfigError::NoSelectableApps);
                }
                uid_ranges(&listed_uids)
            }
            ListMode::Blacklist => {
                // Only subtract from genuinely active users; an explicit
                // `userId:pkg` naming an inactive user must never fabricate a
                // phantom `[userId*100000+10000..=userId*100000+19999]` range.
                let base: Vec<UidRange> = active
                    .iter()
                    .copied()
                    .map(UidRange::user_app_range)
                    .collect::<Result<Vec<_>, _>>()?;
                UidRange::subtract(&base, &listed_uids)
            }
        };

        if ranges.len() > MAX_UID_RANGES as usize {
            return Err(ConfigError::TooManyApps(ranges.len()));
        }

        Ok(ResolvedApps {
            ranges,
            users: reported_users.into_iter().collect(),
            warnings,
        })
    }

    /// The reserved destinations, never proxied (blueprint §11.2.3, D21).
    pub fn reserved() -> (&'static [Ipv4Cidr], &'static [Ipv6Cidr]) {
        (reserved_v4(), reserved_v6())
    }
}

fn dimension(
    top: &toml::value::Table,
    name: &str,
    default_mode: ListMode,
    read_file: &mut impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<(ListMode, Vec<String>), ConfigError> {
    let Some(value) = top.get(name) else {
        return Ok((default_mode, Vec::new()));
    };
    let table = value
        .as_table()
        .ok_or_else(|| ConfigError::WrongType(format!("{name} must be a table")))?;
    reject_unknown_keys(table, name, DIMENSION_KEYS)?;
    let mode = match table.get("mode") {
        None => default_mode,
        Some(toml::Value::String(mode)) if mode == "whitelist" => ListMode::Whitelist,
        Some(toml::Value::String(mode)) if mode == "blacklist" => ListMode::Blacklist,
        Some(toml::Value::String(mode)) => {
            return Err(ConfigError::InvalidValue(format!(
                "{name}.mode '{mode}' must be 'whitelist' or 'blacklist'"
            )))
        }
        Some(_) => {
            return Err(ConfigError::WrongType(format!(
                "{name}.mode must be a string"
            )))
        }
    };
    let raw = match table.get("list") {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_string).ok_or_else(|| {
                    ConfigError::WrongType(format!("{name}.list must be an array of strings"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => {
            return Err(ConfigError::WrongType(format!(
                "{name}.list must be an array"
            )))
        }
    };
    Ok((mode, expand_list(raw, read_file)?))
}

fn expand_list(
    raw: Vec<String>,
    read_file: &mut impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<Vec<String>, ConfigError> {
    let mut expanded = Vec::new();
    for entry in raw {
        let Some(path) = entry.strip_prefix('@') else {
            expanded.push(entry);
            continue;
        };
        validate_list_path(path)?;
        let bytes = read_file(path).map_err(|detail| ConfigError::ListFileUnreadable {
            path: path.to_string(),
            detail,
        })?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::ListFileTooLarge {
                path: path.to_string(),
                size: bytes.len(),
            });
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| ConfigError::ListFileNotUtf8(path.to_string()))?;
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('@') {
                return Err(ConfigError::RecursiveListReference {
                    path: path.to_string(),
                    line: index + 1,
                });
            }
            expanded.push(line.to_string());
        }
    }
    Ok(expanded)
}

fn validate_list_path(path: &str) -> Result<(), ConfigError> {
    if path.is_empty()
        || path == "."
        || path == ".."
        || path.contains('/')
        || path.contains('\\')
        || path.contains('\0')
    {
        return Err(ConfigError::InvalidListPath(path.to_string()));
    }
    Ok(())
}

fn parse_apps(raw: &[String]) -> Result<Vec<AppSelector>, ConfigError> {
    if raw.len() > MAX_UID_RANGES as usize {
        return Err(ConfigError::TooManyApps(raw.len()));
    }
    let mut apps = Vec::with_capacity(raw.len());
    let mut seen = BTreeSet::new();
    for entry in raw {
        let selector = AppSelector::parse(entry)?;
        let canonical = selector.canonical();
        if !seen.insert(canonical.clone()) {
            return Err(ConfigError::DuplicateApp(canonical));
        }
        apps.push(selector);
    }
    Ok(apps)
}

fn parse_cidrs(raw: &[String]) -> Result<(Vec<Ipv4Cidr>, Vec<Ipv6Cidr>), ConfigError> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in raw {
        let address = entry
            .split_once('/')
            .map_or(entry.as_str(), |(address, _)| address);
        match address.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => {
                let cidr = Ipv4Cidr::parse(entry)?;
                let canonical = cidr.to_string();
                if !seen.insert(canonical.clone()) {
                    return Err(ConfigError::DuplicateBypass(canonical));
                }
                v4.push(cidr);
            }
            Ok(std::net::IpAddr::V6(_)) => {
                let cidr = Ipv6Cidr::parse(entry)?;
                let canonical = cidr.to_string();
                if !seen.insert(canonical.clone()) {
                    return Err(ConfigError::DuplicateBypass(canonical));
                }
                v6.push(cidr);
            }
            Err(_) => return Err(ConfigError::Cidr(CidrError::Malformed(entry.clone()))),
        }
    }
    if v4.len() > MAX_CIDRS as usize {
        return Err(ConfigError::TooManyBypassV4(v4.len()));
    }
    if v6.len() > MAX_CIDRS as usize {
        return Err(ConfigError::TooManyBypassV6(v6.len()));
    }
    Ok((v4, v6))
}

fn deduplicate_strings(raw: &[String]) -> Result<Vec<String>, ConfigError> {
    let mut seen = BTreeSet::new();
    for entry in raw {
        if !seen.insert(entry.clone()) {
            return Err(ConfigError::DuplicateSsid(entry.clone()));
        }
    }
    Ok(raw.to_vec())
}

fn parse_capture(table: &toml::value::Table) -> Result<CaptureConfig, ConfigError> {
    let Some(capture) = optional_table(table, "capture", "")? else {
        return Ok(CaptureConfig::default());
    };
    if capture.contains_key("hotspot") {
        return Err(ConfigError::RemovedKey {
            key: "capture.hotspot".to_string(),
            detail: "capture.hotspot was removed: Android IPv6 tether offload intercepts \
                     forwarded traffic at TC ingress before routing. Delete this key."
                .to_string(),
        });
    }
    reject_unknown_keys(capture, "capture", CAPTURE_KEYS)?;
    Ok(CaptureConfig {
        wifi: optional_bool(capture, "wifi", true, "capture")?,
        cellular: optional_bool(capture, "cellular", true, "capture")?,
    })
}

fn reject_removed_tables(table: &toml::value::Table) -> Result<(), ConfigError> {
    if table.contains_key("interfaces") {
        return Err(ConfigError::RemovedTable {
            name: "interfaces".to_string(),
            detail: "[interfaces] was removed; capture is by app UID. Delete this table."
                .to_string(),
        });
    }
    Ok(())
}

/// Parses TOML without returning source lines or embedded credentials in errors.
pub(crate) fn parse_document(bytes: &[u8]) -> Result<toml::Value, ConfigError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge(bytes.len()));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ConfigError::Syntax("configuration is not valid UTF-8".to_string()))?;
    let value: toml::Value = toml::from_str(text).map_err(|error: toml::de::Error| {
        // TOML's Display includes the source line, which may be a complete
        // node URI or subscription credential. Diagnose at this boundary.
        let location = error
            .span()
            .map(|span| {
                let before = &text.as_bytes()[..span.start.min(text.len())];
                let line = before.iter().filter(|byte| **byte == b'\n').count() + 1;
                let column = before
                    .iter()
                    .rposition(|byte| *byte == b'\n')
                    .map_or(before.len() + 1, |newline| before.len() - newline);
                format!(" at line {line}, column {column}")
            })
            .unwrap_or_default();
        ConfigError::Syntax(format!("invalid TOML syntax{location}"))
    })?;
    Ok(value)
}

fn optional_table<'a>(
    top: &'a toml::value::Table,
    name: &str,
    prefix: &str,
) -> Result<Option<&'a toml::value::Table>, ConfigError> {
    top.get(name)
        .map(|value| {
            value
                .as_table()
                .ok_or_else(|| ConfigError::WrongType(format!("{prefix}{name} must be a table")))
        })
        .transpose()
}

fn parse_nodes(
    top: &toml::value::Table,
    read_file: &mut impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<NodeConfig, ConfigError> {
    let Some(table) = optional_table(top, "nodes", "")? else {
        return Ok(NodeConfig::default());
    };
    reject_unknown_keys(table, "nodes", NODES_KEYS)?;

    let mut fetch_policy = FetchConfig::default();
    if let Some(fetch) = optional_table(table, "fetch", "nodes.")? {
        reject_unknown_keys(fetch, "nodes.fetch", FETCH_KEYS)?;
        fetch_policy.interval =
            optional_u64(fetch, "interval", fetch_policy.interval, "nodes.fetch")?;
        fetch_policy.timeout = optional_u64(fetch, "timeout", fetch_policy.timeout, "nodes.fetch")?;
        if fetch_policy.timeout == 0 {
            return Err(ConfigError::InvalidValue(
                "nodes.fetch.timeout must be positive".into(),
            ));
        }
        fetch_policy.retries = u32::try_from(optional_u64(
            fetch,
            "retries",
            u64::from(fetch_policy.retries),
            "nodes.fetch",
        )?)
        .map_err(|_| ConfigError::InvalidValue("nodes.fetch.retries exceeds u32".into()))?;
        fetch_policy.user_agent = optional_string(fetch, "user_agent", "", "nodes.fetch")?;
        if fetch_policy
            .user_agent
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(ConfigError::InvalidValue(
                "nodes.fetch.user_agent contains a control character".into(),
            ));
        }
        fetch_policy.proxy = match fetch.get("proxy") {
            None => FetchProxy::Direct,
            Some(toml::Value::String(mode)) if mode == "direct" => FetchProxy::Direct,
            Some(toml::Value::String(mode)) if mode == "auto" => FetchProxy::Auto,
            Some(toml::Value::String(mode)) => {
                return Err(ConfigError::InvalidValue(format!(
                    "nodes.fetch.proxy '{mode}' must be 'direct' or 'auto'"
                )))
            }
            Some(_) => {
                return Err(ConfigError::WrongType(
                    "nodes.fetch.proxy must be a string".into(),
                ))
            }
        };
    }

    let mut groups = BTreeMap::new();
    if let Some(group_table) = optional_table(table, "groups", "nodes.")? {
        for (name, value) in group_table {
            if matches!(name.as_str(), "PROXY" | "GLOBAL" | "AUTO") || name.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "nodes.groups cannot redefine an all-node selector or empty tag".into(),
                ));
            }
            let pattern = value.as_str().ok_or_else(|| {
                ConfigError::WrongType("nodes.groups values must be strings".into())
            })?;
            groups.insert(name.clone(), pattern.to_owned());
        }
    }

    let refinement = parse_refinement(table)?;
    let policy = NodePolicy::compile(refinement, &groups)
        .map_err(|error| ConfigError::InvalidValue(error.to_string()))?;

    let sources = parse_node_sources(table, &policy, read_file)?;
    Ok(NodeConfig {
        sources,
        fetch: fetch_policy,
        policy,
    })
}

fn parse_node_sources(
    table: &toml::value::Table,
    policy: &NodePolicy,
    read_file: &mut impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<Vec<NodeSource>, ConfigError> {
    let Some(entries) = table.get("sources") else {
        return Ok(Vec::new());
    };
    let entries = entries
        .as_array()
        .ok_or_else(|| ConfigError::WrongType("nodes.sources must be an array".into()))?;
    let mut sources = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let position = format!("nodes.sources entry {}", index + 1);
        let (uri, explicit) = match entry {
            toml::Value::String(uri) => (uri.as_str(), false),
            toml::Value::Table(table) => {
                reject_unknown_keys(table, &position, &["node"])?;
                (
                    table
                        .get("node")
                        .and_then(toml::Value::as_str)
                        .ok_or_else(|| {
                            ConfigError::WrongType(format!("{position}.node must be a string"))
                        })?,
                    true,
                )
            }
            _ => {
                return Err(ConfigError::WrongType(format!(
                    "{position} must be a URI, @file, or node table"
                )))
            }
        };
        if !explicit {
            if let Some(path) = uri.strip_prefix('@') {
                validate_list_path(path)?;
                let bytes = read_file(path).map_err(|detail| ConfigError::ListFileUnreadable {
                    path: path.into(),
                    detail,
                })?;
                if bytes.len() > MAX_CONFIG_BYTES {
                    return Err(ConfigError::ListFileTooLarge {
                        path: path.into(),
                        size: bytes.len(),
                    });
                }
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| ConfigError::ListFileNotUtf8(path.into()))?;
                for (line, uri) in text.lines().enumerate() {
                    let uri = uri.trim();
                    if uri.is_empty() || uri.starts_with('#') {
                        continue;
                    }
                    if uri.starts_with('@') {
                        return Err(ConfigError::RecursiveListReference {
                            path: path.into(),
                            line: line + 1,
                        });
                    }
                    sources.push(manual_source(
                        uri,
                        format!("{position}, line {}", line + 1),
                        policy,
                    )?);
                }
                continue;
            }
            let scheme = uri.split_once(':').map(|(scheme, _)| scheme);
            if scheme.is_some_and(|scheme| {
                scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
            }) {
                let source = RemoteSource::parse(uri)
                    .map_err(|reason| ConfigError::InvalidValue(format!("{position}: {reason}")))?;
                if seen.insert(source.clone()) {
                    sources.push(NodeSource::Remote { source, position });
                }
                continue;
            }
        }
        sources.push(manual_source(uri, position, policy)?);
    }
    Ok(sources)
}

fn manual_source(
    uri: &str,
    position: String,
    policy: &NodePolicy,
) -> Result<NodeSource, ConfigError> {
    let node = policy
        .manual(uri)
        .map_err(|reason| ConfigError::InvalidValue(format!("{position}: {reason}")))?;
    Ok(NodeSource::Manual { node, position })
}

fn parse_log(top: &toml::value::Table) -> Result<LogConfig, ConfigError> {
    let mut log = LogConfig::default();
    let Some(table) = optional_table(top, "log", "")? else {
        return Ok(log);
    };
    reject_unknown_keys(table, "log", LOG_KEYS)?;
    log.max_bytes = optional_u64(table, "max_size_mib", 4, "log")?
        .checked_mul(1024 * 1024)
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| {
            ConfigError::InvalidValue(
                "log.max_size_mib must be positive and fit in u64 bytes".into(),
            )
        })?;
    log.retain = u32::try_from(optional_u64(table, "retain", 1, "log")?)
        .map_err(|_| ConfigError::InvalidValue("log.retain exceeds u32".into()))?;
    Ok(log)
}

fn parse_refinement(nodes: &toml::value::Table) -> Result<RefinementConfig, ConfigError> {
    let Some(value) = nodes.get("refine") else {
        return Ok(RefinementConfig::default());
    };
    let table = value
        .as_table()
        .ok_or_else(|| ConfigError::WrongType("nodes.refine must be a table".to_string()))?;
    reject_unknown_keys(table, "nodes.refine", REFINEMENT_KEYS)?;
    let defaults = RefinementConfig::default();
    let max_tag_length = usize::try_from(optional_u64(
        table,
        "max_tag_length",
        defaults.max_tag_length as u64,
        "nodes.refine",
    )?)
    .map_err(|_| {
        ConfigError::InvalidValue("nodes.refine.max_tag_length exceeds usize".to_string())
    })?;
    if max_tag_length == 0 {
        return Err(ConfigError::InvalidValue(
            "nodes.refine.max_tag_length must be greater than zero".to_string(),
        ));
    }
    let rename = match table.get("rename") {
        None => defaults.rename,
        Some(toml::Value::Array(rules)) => rules
            .iter()
            .enumerate()
            .map(|(index, value)| parse_rename_rule(value, index))
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => {
            return Err(ConfigError::WrongType(
                "nodes.refine.rename must be an array of tables".to_string(),
            ))
        }
    };
    Ok(RefinementConfig {
        exclude_pattern: optional_string(
            table,
            "exclude_pattern",
            &defaults.exclude_pattern,
            "nodes.refine",
        )?,
        rename,
        strip_emoji: optional_bool(table, "strip_emoji", defaults.strip_emoji, "nodes.refine")?,
        max_tag_length,
    })
}

fn parse_rename_rule(value: &toml::Value, index: usize) -> Result<RenameRule, ConfigError> {
    let table = value.as_table().ok_or_else(|| {
        ConfigError::WrongType(format!("nodes.refine.rename[{index}] must be a table"))
    })?;
    let prefix = format!("nodes.refine.rename[{index}]");
    reject_unknown_keys(table, &prefix, RENAME_KEYS)?;
    Ok(RenameRule {
        match_pattern: required_string(table, "match", &prefix)?,
        replace: required_string(table, "replace", &prefix)?,
    })
}

fn optional_string(
    table: &toml::value::Table,
    key: &str,
    default: &str,
    prefix: &str,
) -> Result<String, ConfigError> {
    match table.get(key) {
        None => Ok(default.to_string()),
        Some(toml::Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(ConfigError::WrongType(format!(
            "{prefix}.{key} must be a string"
        ))),
    }
}

fn required_string(
    table: &toml::value::Table,
    key: &str,
    prefix: &str,
) -> Result<String, ConfigError> {
    match table.get(key) {
        Some(toml::Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(ConfigError::WrongType(format!(
            "{prefix}.{key} must be a string"
        ))),
        None => Err(ConfigError::InvalidValue(format!(
            "{prefix}.{key} is required"
        ))),
    }
}

fn optional_u64(
    table: &toml::value::Table,
    key: &str,
    default: u64,
    prefix: &str,
) -> Result<u64, ConfigError> {
    match table.get(key) {
        None => Ok(default),
        Some(toml::Value::Integer(value)) => u64::try_from(*value)
            .map_err(|_| ConfigError::InvalidValue(format!("{prefix}.{key} must be non-negative"))),
        Some(_) => Err(ConfigError::WrongType(format!(
            "{prefix}.{key} must be an integer"
        ))),
    }
}

fn optional_bool(
    table: &toml::value::Table,
    key: &str,
    default: bool,
    prefix: &str,
) -> Result<bool, ConfigError> {
    match table.get(key) {
        None => Ok(default),
        Some(toml::Value::Boolean(value)) => Ok(*value),
        Some(_) => Err(ConfigError::WrongType(format!(
            "{prefix}.{key} must be a boolean"
        ))),
    }
}

fn reject_unknown_keys(
    table: &toml::value::Table,
    prefix: &str,
    known: &[&str],
) -> Result<(), ConfigError> {
    for key in table.keys() {
        if !known.contains(&key.as_str()) {
            return Err(ConfigError::UnknownKey {
                key: if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                },
                closest: closest_key(key, known).map(str::to_string),
            });
        }
    }
    Ok(())
}

fn closest_key<'a>(key: &str, known: &'a [&str]) -> Option<&'a str> {
    known
        .iter()
        .map(|candidate| (levenshtein(key, candidate), *candidate))
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, candidate)| candidate)
}

fn levenshtein(left: &str, right: &str) -> usize {
    let left = left.chars().collect::<Vec<_>>();
    let right = right.chars().collect::<Vec<_>>();
    let mut previous = (0..=right.len()).collect::<Vec<_>>();
    let mut current = vec![0usize; right.len() + 1];
    for (left_index, left_char) in left.iter().enumerate() {
        current[0] = left_index + 1;
        for (right_index, right_char) in right.iter().enumerate() {
            let cost = usize::from(left_char != right_char);
            current[right_index + 1] = (previous[right_index + 1] + 1)
                .min(current[right_index] + 1)
                .min(previous[right_index] + cost);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_flux_toml_parses_sources_groups_refinement_and_log() {
        let source = br#"[nodes]
sources = ["https://example.invalid/sub", {node = "http://user:password@example.invalid:8080#custom"}, "https://example.invalid/sub", "@nodes.txt"]
[nodes.groups]
CUSTOM = "custom"
[nodes.refine]
rename = [{match = "provider", replace = "custom remote"}]
[log]
retain = 0
"#;
        let config = FluxConfig::parse_with_list_files(source, |_| {
            Ok(b"# comment\nhttp://user:password@example.invalid:8081#local\n".to_vec())
        })
        .unwrap();
        assert_eq!(config.apps_mode, ListMode::Blacklist);
        assert_eq!(config.nodes.remote_sources().count(), 1);
        assert_eq!(config.log.retain, 0);
        let raw = br#"{"outbounds":[{"type":"trojan","tag":"provider","server":"example.invalid","server_port":443,"password":"placeholder"}]}"#;
        let nodes =
            crate::subscription::assemble_nodes(&config.nodes, |_| Some(raw.as_slice())).unwrap();
        assert_eq!(
            nodes
                .iter()
                .map(|node| node.outbound["tag"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["custom remote", "custom", "local"]
        );
        assert!(nodes[..2]
            .iter()
            .all(|node| node.groups.iter().any(|tag| tag == "CUSTOM")));
        assert!(crate::subscription::assemble_nodes(&config.nodes, |_| None).is_ok());

        for bad in [
            b"[nodes.groups]\nCUSTOM = '['".as_slice(),
            b"[nodes.refine]\nexclude_pattern = '['",
            b"[nodes.fetch]\ntimeout = 0",
            b"[log]\nmax_size_mib = 0",
        ] {
            assert!(FluxConfig::parse(bad).is_err());
        }
    }

    #[test]
    fn manual_nodes_expand_files_without_provider_cleanup() {
        let config = FluxConfig::parse_with_list_files(
            b"[nodes]\nsources = ['trojan://placeholder@example.invalid:443#traffic', '@nodes.txt']\n\
              [nodes.refine]\nmax_tag_length = 2\n",
            |path| {
                assert_eq!(path, "nodes.txt");
                Ok(b"# whole-line comment\nhy2://user%3Asecret@example.invalid:443#my%20node\n"
                    .to_vec())
            },
        )
        .unwrap();
        let nodes = crate::subscription::assemble_nodes(&config.nodes, |_| None).unwrap();
        assert_eq!(nodes[0].outbound["tag"], "traffic");
        assert_eq!(nodes[1].outbound["tag"], "my node");
        assert_eq!(nodes[1].outbound["password"], "user:secret");
        assert!(config.nodes.remote_sources().next().is_none());
    }

    #[test]
    fn manual_uri_errors_identify_entry_without_credentials() {
        let malformed = FluxConfig::parse(
            b"[nodes]\nsources = ['hy2://placeholder-secret@example.invalid:443' unexpected]\n",
        )
        .unwrap_err();
        assert!(matches!(malformed, ConfigError::Syntax(ref detail)
            if detail.contains("line 2") && !detail.contains("placeholder-secret") && !detail.contains("hy2://")));
        let error = FluxConfig::parse(
            b"[nodes]\nsources = ['vless://private-placeholder@example.invalid:443?type=xhttp']\n",
        )
        .unwrap_err();
        assert!(matches!(error, ConfigError::InvalidValue(ref detail)
            if detail.contains("entry 1") && detail.contains("transport") && !detail.contains("private-placeholder")));
        assert!(matches!(
            FluxConfig::parse(b"[subscription]\nstrip_emoji = false\n"),
            Err(ConfigError::UnknownKey { .. })
        ));
    }

    #[test]
    fn parses_complete_schema_and_safe_defaults() {
        let source = br#"
[apps]
mode = "whitelist"
list = ["0:com.example.browser", "com.example.chat"]
[cidr]
mode = "blacklist"
list = ["192.0.2.0/24", "2001:db8:10::/48"]
[ssid]
mode = "whitelist"
list = ["Office"]
[nodes.fetch]
interval = 0
timeout = 5
retries = 0
[nodes.refine]
exclude_pattern = "announcement"
rename = [{ match = "old", replace = "new" }]
strip_emoji = false
max_tag_length = 48
"#;
        let config = FluxConfig::parse(source).unwrap();
        assert_eq!(config.apps[0].canonical(), "0:com.example.browser");
        assert_eq!(config.apps[1].canonical(), "com.example.chat");
        assert_eq!(config.bypass_v4[0].to_string(), "192.0.2.0/24");
        assert_eq!(config.bypass_v6[0].to_string(), "2001:db8:10::/48");
        assert_eq!(config.ssid_mode, ListMode::Whitelist);
        assert_eq!(config.capture, CaptureConfig::default());
        assert_eq!(config.nodes.fetch.timeout, 5);
        assert_eq!(FluxConfig::parse(b"").unwrap(), FluxConfig::default());
        assert_eq!(
            FluxConfig::parse(b"[interfaces]\nlist = [\"tun0\"]\n").unwrap_err(),
            ConfigError::RemovedTable {
                name: "interfaces".to_string(),
                detail: "[interfaces] was removed; capture is by app UID. Delete this table."
                    .to_string(),
            }
        );
    }

    #[test]
    fn capture_table_is_two_role_booleans_and_rejects_hotspot() {
        let config = FluxConfig::parse(b"[capture]\nwifi = false\ncellular = true\n").unwrap();
        assert!(!config.capture.wifi);
        assert!(config.capture.cellular);
        assert!(matches!(
            FluxConfig::parse(b"[capture]\nhotspot = false\n"),
            Err(ConfigError::RemovedKey { ref key, ref detail })
                if key == "capture.hotspot" && detail.contains("offload")
        ));
        assert_eq!(
            FluxConfig::parse(b"[capture]\nvpn = false\n").unwrap_err(),
            ConfigError::UnknownKey {
                key: "capture.vpn".to_string(),
                closest: Some("wifi".to_string()),
            }
        );
        assert!(matches!(
            FluxConfig::parse(b"[capture]\nwifi = 1\n"),
            Err(ConfigError::WrongType(ref detail)) if detail.contains("capture.wifi")
        ));
        assert!(matches!(
            FluxConfig::parse(b"[capture]\nwifi = \"yes\"\n"),
            Err(ConfigError::WrongType(_))
        ));
        assert_eq!(
            FluxConfig::parse(b"[capture]\nwlan0 = true\n").unwrap_err(),
            ConfigError::UnknownKey {
                key: "capture.wlan0".to_string(),
                closest: Some("wifi".to_string()),
            }
        );
    }

    #[test]
    fn unknown_keys_have_nearest_hints_and_auto_is_rejected() {
        assert_eq!(
            FluxConfig::parse(b"app = []").unwrap_err(),
            ConfigError::UnknownKey {
                key: "app".to_string(),
                closest: Some("apps".to_string()),
            }
        );
        assert_eq!(
            FluxConfig::parse(b"[apps]\nlsit = []").unwrap_err(),
            ConfigError::UnknownKey {
                key: "apps.lsit".to_string(),
                closest: Some("list".to_string()),
            }
        );
        assert!(matches!(
            FluxConfig::parse(b"[apps]\nmode = \"auto\""),
            Err(ConfigError::InvalidValue(_))
        ));
    }

    #[test]
    fn at_file_expands_without_cidr_guessing() {
        let source = b"[apps]\nlist = [\"@apps.txt\"]\n[cidr]\nlist = [\"@cidrs.txt\"]";
        let config = FluxConfig::parse_with_list_files(source, |path| match path {
            "apps.txt" => Ok(b"# comment\n0:com.example.app\n".to_vec()),
            "cidrs.txt" => Ok(b"203.0.113.0/24\n".to_vec()),
            _ => unreachable!(),
        })
        .unwrap();
        assert_eq!(config.apps[0].canonical(), "0:com.example.app");
        assert_eq!(config.bypass_v4[0].to_string(), "203.0.113.0/24");

        let mut reads = 0;
        let error =
            FluxConfig::parse_with_list_files(b"[cidr]\nlist = [\"203.0.113.1/24\"]", |_| {
                reads += 1;
                Ok(Vec::new())
            })
            .unwrap_err();
        assert_eq!(reads, 0);
        assert!(matches!(
            error,
            ConfigError::Cidr(CidrError::HostBitsSet(_))
        ));
    }

    #[test]
    fn file_references_stay_inside_config_and_do_not_recurse() {
        for path in ["", "../apps.txt", "nested/apps.txt", "nested\\apps.txt"] {
            let source = format!("[apps]\nlist = ['@{path}']");
            assert!(matches!(
                FluxConfig::parse_with_list_files(source.as_bytes(), |_| Ok(Vec::new())),
                Err(ConfigError::InvalidListPath(_))
            ));
        }
        assert!(matches!(
            FluxConfig::parse_with_list_files(b"[apps]\nlist = [\"@apps.txt\"]", |_| {
                Ok(b"@other.txt\n".to_vec())
            }),
            Err(ConfigError::RecursiveListReference { .. })
        ));
        assert!(matches!(
            FluxConfig::parse_with_list_files(b"[apps]\nlist = [\"@missing.txt\"]", |_| {
                Err("not found".to_string())
            }),
            Err(ConfigError::ListFileUnreadable { .. })
        ));
    }

    #[test]
    fn range_subtraction_blacklist_covers_active_users_and_tolerates_missing_packages() {
        let packages = PackageIndex::parse(
            "com.google.android.captiveportallogin 10178 0 /data/user/0/captive default none 0\n\
             com.keep 10231 0 /data/user/0/com.keep default none 0\n\
             android 1000 0 /data/system default none 0\n",
        );
        let config = FluxConfig::parse(
            b"[apps]\nmode = \"blacklist\"\nlist = [\"com.google.android.captiveportallogin\", \"com.android.captiveportallogin\"]\n",
        )
        .unwrap();
        let resolved = config.resolve_apps(&packages, &[0, 95]).unwrap();
        assert_eq!(resolved.users, vec![0, 95]);
        assert_eq!(
            resolved.ranges,
            vec![
                UidRange {
                    first: 10_000,
                    last: 10_177
                },
                UidRange {
                    first: 10_179,
                    last: 19_999
                },
                UidRange {
                    first: 9_510_000,
                    last: 9_510_177
                },
                UidRange {
                    first: 9_510_179,
                    last: 9_519_999
                },
            ]
        );
        assert_eq!(resolved.selected_uid_count(), 19_998);
        // The absent captive-portal sibling is suppressed because the device
        // already has the GMS captive-portal package installed.
        assert!(resolved.warnings.is_empty(), "{:?}", resolved.warnings);

        // An explicit missing user app still emits NotInstalled, and an
        // explicit `userId:pkg` for an inactive user must NOT fabricate a
        // phantom blacklist range for that inactive user.
        let with_inactive_user = FluxConfig::parse(
            b"[apps]\nmode = \"blacklist\"\nlist = [\"10:com.keep\", \"com.missing.app\"]\n",
        )
        .unwrap();
        let resolved_u0 = with_inactive_user.resolve_apps(&packages, &[0]).unwrap();
        assert_eq!(resolved_u0.users, vec![0]);
        assert_eq!(
            resolved_u0.ranges,
            vec![UidRange {
                first: 10_000,
                last: 19_999
            }]
        );
        assert_eq!(
            resolved_u0.warnings,
            vec![SelectionWarning::NotInstalled {
                selector: "com.missing.app".to_string(),
                package: "com.missing.app".to_string(),
            }]
        );
    }

    #[test]
    fn fetch_proxy_accepts_direct_and_auto_and_rejects_other_values() {
        assert_eq!(
            FluxConfig::parse(b"").unwrap().nodes.fetch.proxy,
            FetchProxy::Direct
        );
        assert_eq!(
            FluxConfig::parse(b"[nodes.fetch]\nproxy = 'direct'\n")
                .unwrap()
                .nodes
                .fetch
                .proxy,
            FetchProxy::Direct
        );
        assert_eq!(
            FluxConfig::parse(b"[nodes.fetch]\nproxy = 'auto'\n")
                .unwrap()
                .nodes
                .fetch
                .proxy,
            FetchProxy::Auto
        );
        assert!(matches!(
            FluxConfig::parse(b"[nodes.fetch]\nproxy = 'always'\n"),
            Err(ConfigError::InvalidValue(_))
        ));
        assert!(matches!(
            FluxConfig::parse(b"[nodes.fetch]\nproxy = true\n"),
            Err(ConfigError::WrongType(_))
        ));
    }

    #[test]
    fn whitelist_warns_on_missing_and_refuses_only_when_non_empty_resolves_to_zero() {
        let packages = PackageIndex::parse(
            "com.keep 10231 0 /data/user/0/com.keep default none 0\n\
             com.root 0 0 /data/system default none 0\n",
        );
        // Mixed valid + missing: succeeds with warning.
        let partial = FluxConfig::parse(
            b"[apps]\nmode = \"whitelist\"\nlist = [\"com.keep\", \"com.uninstalled\"]\n",
        )
        .unwrap();
        let resolved = partial.resolve_apps(&packages, &[0, 95]).unwrap();
        assert_eq!(
            resolved.ranges,
            vec![UidRange::single(10_231), UidRange::single(9_510_231)]
        );
        assert_eq!(resolved.warnings.len(), 1);

        // Non-empty whitelist where nothing resolves: refuses.
        let typo =
            FluxConfig::parse(b"[apps]\nmode = \"whitelist\"\nlist = [\"com.typo\"]\n").unwrap();
        assert_eq!(
            typo.resolve_apps(&packages, &[0]),
            Err(ConfigError::NoSelectableApps)
        );

        // Explicitly empty whitelist: valid, selects nothing.
        let empty = FluxConfig::parse(b"[apps]\nmode = \"whitelist\"\nlist = []\n").unwrap();
        let empty_res = empty.resolve_apps(&packages, &[0]).unwrap();
        assert!(empty_res.ranges.is_empty());
        assert_eq!(empty_res.selected_uid_count(), 0);

        // Root appId 0 is ALWAYS refused.
        let root =
            FluxConfig::parse(b"[apps]\nmode = \"whitelist\"\nlist = [\"com.root\"]\n").unwrap();
        assert_eq!(
            root.resolve_apps(&packages, &[0]),
            Err(ConfigError::Selector(SelectorError::AppIdOutOfRange(0)))
        );
    }

    #[test]
    fn duplicate_noncanonical_old_and_oversize_inputs_are_rejected() {
        assert_eq!(
            FluxConfig::parse_with_list_files(
                b"[apps]\nlist = [\"com.x\", \"@apps.txt\"]",
                |_| Ok(b"com.x\n".to_vec()),
            ),
            Err(ConfigError::DuplicateApp("com.x".to_string()))
        );
        assert!(matches!(
            FluxConfig::parse(b"[cidr]\nlist = [\"10.0.0.1/8\"]"),
            Err(ConfigError::Cidr(CidrError::HostBitsSet(_)))
        ));
        assert!(matches!(
            FluxConfig::parse(b"apps = []"),
            Err(ConfigError::WrongType(_))
        ));
        let big = vec![b' '; MAX_CONFIG_BYTES + 1];
        assert_eq!(
            FluxConfig::parse(&big),
            Err(ConfigError::TooLarge(MAX_CONFIG_BYTES + 1))
        );
    }

    /// What a fresh installation is configured as: every default, plus
    /// default captive-portal exclusions (Decision 2A) and private address
    /// space listed as direct (Decision 3A).
    pub(super) fn shipped_default() -> FluxConfig {
        let mut config = FluxConfig {
            apps: DEFAULT_CAPTIVE_PORTAL_PACKAGES
                .iter()
                .map(|pkg| AppSelector::parse(pkg).expect("default captive portal package"))
                .collect(),
            ..FluxConfig::default()
        };
        for text in crate::cidr::PRIVATE_PREFIXES {
            match (Ipv4Cidr::parse(text), Ipv6Cidr::parse(text)) {
                (Ok(prefix), _) => config.bypass_v4.push(prefix),
                (_, Ok(prefix)) => config.bypass_v6.push(prefix),
                _ => panic!("{text} is not a canonical prefix"),
            }
        }
        config
    }

    #[test]
    fn shipped_default_uses_the_live_schema() {
        let config = FluxConfig::parse(include_bytes!("../../../module/flux.toml"))
            .expect("shipped default must parse");
        assert_eq!(config, shipped_default());
        assert_eq!(config.apps_mode, ListMode::Blacklist);
        assert_eq!(config.cidr_mode, ListMode::Blacklist);
        assert_eq!(
            config.bypass_v4.len() + config.bypass_v6.len(),
            crate::cidr::PRIVATE_PREFIXES.len()
        );
    }

    #[test]
    fn over_capacity_is_rejected_rather_than_truncated() {
        let apps = (0..=MAX_UID_RANGES)
            .map(|i| format!("\"0:com.e{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(
            FluxConfig::parse(format!("[apps]\nlist = [{apps}]").as_bytes()),
            Err(ConfigError::TooManyApps(MAX_UID_RANGES as usize + 1))
        );

        assert!(matches!(
            FluxConfig::parse_with_list_files(b"[cidr]\nlist = [\"@big.txt\"]", |_| Ok(vec![
                b'\n';
                MAX_CONFIG_BYTES + 1
            ])),
            Err(ConfigError::ListFileTooLarge { .. })
        ));
    }

    #[test]
    fn the_reserved_set_is_separate_from_user_entries() {
        let config =
            FluxConfig::parse(b"[cidr]\nlist = [\"203.0.113.0/24\"]").expect("user cidr parses");
        let (v4, v6) = FluxConfig::reserved();

        assert!(!v4.is_empty() && !v6.is_empty());
        assert!(
            !config.bypass_v4.iter().any(|user| v4.contains(user)),
            "the user list must not absorb the reserved prefixes"
        );
    }
}
