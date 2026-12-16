//! App selector resolution: `"packageName"` / `"userId:packageName"` -> kernel UID ranges.
//!
//! Implements blueprint §1.1, §11.3, D8/D9, and Decisions 2A/4A:
//!
//! * **Multi-user semantics (Decision 4A):** A bare `"packageName"` carries
//!   [`UserScope::AllActive`] and applies to every active Android user (`0`,
//!   Work Profile `10`, Private Space `11+`, Dual Apps `95`/`999`). An explicit
//!   `"userId:packageName"` carries [`UserScope::One`] and applies only to that
//!   user.
//! * **Range-subtraction blacklist:** Blacklist mode starts from
//!   `[u * 100000 + 10000 ..= u * 100000 + 19999]` for each active user `u` and
//!   subtracts the excluded UIDs, yielding canonical [`UidRange`] intervals
//!   directly instead of enumerating installed UIDs. That keeps kernel policy
//!   rules minimal (`~4-32` per family), covers newly installed apps with zero
//!   rule churn, and never sweeps system UIDs in.
//! * **Root is unrepresentable (§2.3, D9):** `appId` 0 is always rejected.
//! * **No Binder dependency (D8):** The caller hands in `/data/system/packages.list`
//!   text and the active user IDs read from `/data/user_de/`.

use std::collections::{BTreeMap, BTreeSet};

/// Lowest Android application UID (`FIRST_APPLICATION_UID`).
pub const APP_ID_MIN: u32 = 10_000;
/// Highest Android application UID (`LAST_APPLICATION_UID`).
pub const APP_ID_MAX: u32 = 19_999;
/// Android per-user UID stride.
pub const USER_ID_STRIDE: u32 = 100_000;
/// Highest accepted Android user id.
pub const USER_ID_MAX: u32 = 999;

/// An inclusive range of kernel UIDs (`first <= last`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UidRange {
    /// First UID in the range.
    pub first: u32,
    /// Last UID in the range.
    pub last: u32,
}

impl UidRange {
    /// A range covering exactly one UID.
    pub const fn single(uid: u32) -> Self {
        Self {
            first: uid,
            last: uid,
        }
    }

    /// The third-party Android application range for `user_id`
    /// (`[user_id * 100000 + 10000 ..= user_id * 100000 + 19999]`).
    pub fn user_app_range(user_id: u32) -> Result<Self, SelectorError> {
        if user_id > USER_ID_MAX {
            return Err(SelectorError::UserIdOutOfRange(user_id));
        }
        let base = user_id * USER_ID_STRIDE;
        Ok(Self {
            first: base + APP_ID_MIN,
            last: base + APP_ID_MAX,
        })
    }

    /// Whether `uid` lies inside this inclusive range.
    pub const fn contains(self, uid: u32) -> bool {
        self.first <= uid && uid <= self.last
    }

    /// Number of UIDs covered by this range.
    pub const fn len(self) -> u64 {
        (self.last as u64) - (self.first as u64) + 1
    }

    /// Always `false` for valid inclusive ranges (`first <= last`).
    pub const fn is_empty(self) -> bool {
        self.first > self.last
    }

    /// Sorts and merges overlapping or adjacent valid ranges into a canonical
    /// disjoint, non-adjacent ascending list.
    pub fn normalize(ranges: impl IntoIterator<Item = UidRange>) -> Vec<UidRange> {
        let mut sorted: Vec<UidRange> = ranges
            .into_iter()
            .filter(|range| range.first <= range.last)
            .collect();
        sorted.sort();
        let mut merged: Vec<UidRange> = Vec::new();
        for range in sorted {
            match merged.last_mut() {
                Some(last) if range.first <= last.last.saturating_add(1) => {
                    last.last = last.last.max(range.last);
                }
                _ => merged.push(range),
            }
        }
        merged
    }

    /// Subtracts every UID in `excluded` from `base`, returning canonical
    /// disjoint, non-adjacent ascending ranges.
    pub fn subtract(base: &[UidRange], excluded: &BTreeSet<u32>) -> Vec<UidRange> {
        let normalized = Self::normalize(base.iter().copied());
        if excluded.is_empty() {
            return normalized;
        }
        let mut out = Vec::with_capacity(normalized.len());
        for mut current in normalized {
            let mut exhausted = false;
            for &uid in excluded.range(current.first..=current.last) {
                if uid > current.first {
                    out.push(UidRange {
                        first: current.first,
                        last: uid - 1,
                    });
                }
                if uid == current.last {
                    exhausted = true;
                    break;
                }
                current.first = uid + 1;
            }
            if !exhausted && current.first <= current.last {
                out.push(current);
            }
        }
        out
    }
}

/// Which Android user(s) an [`AppSelector`] applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UserScope {
    /// Bare `packageName`: applies to every active Android user (`0`, Work
    /// Profile, Private Space, Dual Apps).
    AllActive,
    /// Explicit `userId:packageName`: applies only to that specific user.
    One(u32),
}

/// Why a selector could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    /// The selector was not `userId:packageName` or `packageName`.
    Malformed(String),
    /// `userId` was above [`USER_ID_MAX`].
    UserIdOutOfRange(u32),
    /// `appId` was 0 — the engine's own uid — or would not fit one user's
    /// stride, so the composed UID would belong to another user.
    AppIdOutOfRange(u32),
    /// The package was absent from `packages.list`.
    UnknownPackage(String),
}

/// A resolved selection: one Android UID plus the inputs that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// Android user id, 0 for the primary user.
    pub user_id: u32,
    /// Package name as written in `packages.list`.
    pub package: String,
    /// `user_id * USER_ID_STRIDE + app_id`.
    pub uid: u32,
}

/// A non-fatal diagnostic emitted while resolving `[apps]` against
/// `packages.list` (Decision 2A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionWarning {
    /// A listed package is not currently installed.
    NotInstalled {
        /// Canonical selector string (`pkg` or `u:pkg`).
        selector: String,
        /// Bare package name.
        package: String,
    },
    /// A listed selector resolved to a platform UID outside `[10000, 19999]`.
    SystemUid {
        /// Canonical selector string.
        selector: String,
        /// Representative composed UID.
        uid: u32,
        /// Base Android app id (`uid % 100000`).
        app_id: u32,
    },
    /// A listed selector shares its `appId` with other installed packages.
    SharedUid {
        /// Canonical selector string.
        selector: String,
        /// Other packages sharing the same `appId`, sorted.
        others: Vec<String>,
    },
}

impl SelectionWarning {
    /// Renders a stable human-readable warning line shared by `check` and
    /// `status` (`mode_effect` is `"proxied together"` or `"excluded together"`).
    pub fn render(&self, mode_effect: &str) -> String {
        match self {
            Self::NotInstalled { selector, package } => {
                format!("app_not_installed:{package} ({selector} is not installed)")
            }
            Self::SystemUid {
                selector,
                uid,
                app_id,
            } => {
                let consequence = if *app_id == 1000 {
                    "Android's connectivity validation, DHCP and time sync run there, so the device \
                     reports no internet whenever the proxy cannot carry their traffic"
                } else {
                    "platform services are not written to expect a proxy, and none of them has a UI to \
                     tell you when one is failing"
                };
                format!("{selector} is uid {uid}, a platform uid rather than an app: {consequence}")
            }
            Self::SharedUid { selector, others } => format!(
                "{selector} shares its UID with {}: they are {mode_effect}",
                others.join(", ")
            ),
        }
    }
}

/// The resolved kernel UID selection and diagnostics for one `[apps]` policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedApps {
    /// Canonical, disjoint, non-adjacent kernel UID ranges. Guaranteed never
    /// to contain UID 0.
    pub ranges: Vec<UidRange>,
    /// Active Android user IDs covered (sorted, always includes user 0).
    pub users: Vec<u32>,
    /// Non-fatal warnings (missing packages, platform UIDs, shared UIDs).
    pub warnings: Vec<SelectionWarning>,
}

impl ResolvedApps {
    /// Total number of kernel UIDs covered across [`Self::ranges`], saturating
    /// at `u32::MAX`. Zero if and only if [`Self::ranges`] is empty.
    pub fn selected_uid_count(&self) -> u32 {
        let total: u64 = self.ranges.iter().map(|range| range.len()).sum();
        u32::try_from(total).unwrap_or(u32::MAX)
    }
}

/// A parsed selector before it is resolved against `packages.list`.
///
/// Bare `packageName` targets [`UserScope::AllActive`]; explicit
/// `userId:packageName` targets [`UserScope::One`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSelector {
    scope: UserScope,
    package: String,
}

impl AppSelector {
    /// Which user(s) this selector targets.
    pub fn scope(&self) -> UserScope {
        self.scope
    }

    /// Explicit Android user id, or `None` when the selector targets all active
    /// users.
    pub fn user_id(&self) -> Option<u32> {
        match self.scope {
            UserScope::AllActive => None,
            UserScope::One(user_id) => Some(user_id),
        }
    }

    /// Package name, exactly as written.
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Parses `"userId:packageName"` (`UserScope::One`) or a bare
    /// `"packageName"` (`UserScope::AllActive`).
    pub fn parse(text: &str) -> Result<Self, SelectorError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(SelectorError::Malformed(text.to_string()));
        }
        let (scope, package) = match trimmed.split_once(':') {
            Some((user, package)) => {
                let user_id: u32 = user
                    .parse()
                    .map_err(|_| SelectorError::Malformed(text.to_string()))?;
                if user_id > USER_ID_MAX {
                    return Err(SelectorError::UserIdOutOfRange(user_id));
                }
                (UserScope::One(user_id), package)
            }
            None => (UserScope::AllActive, trimmed),
        };
        if package.is_empty() || package.contains(':') {
            return Err(SelectorError::Malformed(text.to_string()));
        }
        Ok(Self {
            scope,
            package: package.to_string(),
        })
    }

    /// Canonical rendering (`packageName` for all active users, or
    /// `userId:packageName` for an explicit user), used for de-duplication.
    pub fn canonical(&self) -> String {
        match self.scope {
            UserScope::AllActive => self.package.clone(),
            UserScope::One(user_id) => format!("{user_id}:{}", self.package),
        }
    }
}

/// Composes an Android UID from a user id and an app id.
///
/// Refuses `appId` 0 (the engine's own uid, §2.3) and any `appId` at or beyond
/// one user's stride.
pub fn compose_uid(user_id: u32, app_id: u32) -> Result<u32, SelectorError> {
    if user_id > USER_ID_MAX {
        return Err(SelectorError::UserIdOutOfRange(user_id));
    }
    if app_id == 0 || app_id >= USER_ID_STRIDE {
        return Err(SelectorError::AppIdOutOfRange(app_id));
    }
    Ok(user_id * USER_ID_STRIDE + app_id)
}

/// Whether an app id is outside the ordinary Android application range, and so
/// belongs to the platform rather than to an installed app.
pub fn is_system_app_id(app_id: u32) -> bool {
    !(APP_ID_MIN..=APP_ID_MAX).contains(&app_id)
}

/// Splits an Android UID back into `(user_id, app_id)`.
pub fn decompose_uid(uid: u32) -> (u32, u32) {
    (uid / USER_ID_STRIDE, uid % USER_ID_STRIDE)
}

/// Android `AID_INET` supplementary group ID (`INTERNET` permission in
/// `/data/system/packages.list` column 6).
const AID_INET_TOKEN: &str = "3003";

/// A parsed view of `/data/system/packages.list` (blueprint §11.3).
#[derive(Debug, Clone, Default)]
pub struct PackageIndex {
    by_package: BTreeMap<String, u32>,
    by_app_id: BTreeMap<u32, Vec<String>>,
    inet_app_ids: BTreeSet<u32>,
}

impl PackageIndex {
    /// Parses the package database infallibly (blueprint §10.2).
    pub fn parse(text: &str) -> Self {
        let mut by_package = BTreeMap::new();
        let mut by_app_id: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        let mut inet_app_ids = BTreeSet::new();
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let Some(package) = fields.next() else {
                continue;
            };
            let Some(uid) = fields.next().and_then(|f| f.parse::<u32>().ok()) else {
                continue;
            };
            let app_id = uid % USER_ID_STRIDE;
            // Column layout of `/data/system/packages.list`:
            // 0: package, 1: uid, 2: debuggable, 3: data_dir, 4: seinfo, 5: gids.
            if let Some(gids) = fields.nth(3) {
                if gids.split(',').any(|tok| tok == AID_INET_TOKEN) {
                    inet_app_ids.insert(app_id);
                }
            }
            by_package.insert(package.to_string(), app_id);
            let bucket = by_app_id.entry(app_id).or_default();
            if !bucket.iter().any(|p| p == package) {
                bucket.push(package.to_string());
            }
        }
        for bucket in by_app_id.values_mut() {
            bucket.sort();
        }
        Self {
            by_package,
            by_app_id,
            inet_app_ids,
        }
    }

    /// The app id (user-0 uid) of a package, if present.
    pub fn app_id(&self, package: &str) -> Option<u32> {
        self.by_package.get(package).copied()
    }

    /// Whether any installed package holds `app_id` (`uid % 100000`).
    pub fn contains_app_id(&self, app_id: u32) -> bool {
        self.by_app_id.contains_key(&app_id)
    }

    /// Whether any installed package holding `app_id` explicitly carries
    /// `AID_INET` (`3003`) in `/data/system/packages.list`'s `gids` column.
    pub fn has_inet_permission(&self, app_id: u32) -> bool {
        self.inet_app_ids.contains(&app_id)
    }

    /// Every package that shares an app id, sorted. Empty if the id is unknown.
    pub fn shared_with(&self, app_id: u32) -> Vec<&str> {
        self.by_app_id
            .get(&app_id)
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Every installed third-party application id, sorted and de-duplicated.
    pub fn application_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.by_app_id
            .keys()
            .copied()
            .filter(|app_id| (APP_ID_MIN..=APP_ID_MAX).contains(app_id))
    }

    /// Resolves a parsed selector against `active_users` (sorted, non-empty
    /// user IDs for [`UserScope::AllActive`]).
    ///
    /// Fails if the package is unknown or its app id is refused by
    /// [`compose_uid`].
    pub fn resolve_for_users(
        &self,
        selector: &AppSelector,
        active_users: &[u32],
    ) -> Result<Vec<Selection>, SelectorError> {
        let app_id = self
            .app_id(&selector.package)
            .ok_or_else(|| SelectorError::UnknownPackage(selector.package.clone()))?;
        let target_users: Vec<u32> = match selector.scope {
            UserScope::One(user_id) => vec![user_id],
            UserScope::AllActive => {
                let mut users: BTreeSet<u32> = active_users
                    .iter()
                    .copied()
                    .filter(|&user_id| user_id <= USER_ID_MAX)
                    .collect();
                users.insert(0);
                users.into_iter().collect()
            }
        };
        target_users
            .into_iter()
            .map(|user_id| {
                let uid = compose_uid(user_id, app_id)?;
                Ok(Selection {
                    user_id,
                    package: selector.package.clone(),
                    uid,
                })
            })
            .collect()
    }

    /// Resolves a single-user selector (or primary-user view for a bare
    /// selector) to one concrete [`Selection`].
    pub fn resolve(&self, selector: &AppSelector) -> Result<Selection, SelectorError> {
        let selections = self.resolve_for_users(selector, &[0])?;
        Ok(selections
            .into_iter()
            .next()
            .expect("resolve_for_users always produces at least one user"))
    }
}

/// Picks up to `limit` distinct non-root kernel UIDs from `ranges` for
/// `[nodes.fetch] proxy = "auto"`.
///
/// Empirical Android 16 (`SDK 36`) / OEM BPF firewall (`semUidBPF` + `netd`
/// `dnsproxyd` + Samsung Freecess) testing on `SM-S9180` proved that:
///
/// * Uninstalled UIDs (e.g. `19999`) and installed apps without `AID_INET`
///   (`3003`) are rejected with `EPERM` / `ETIMEDOUT` even when `gid = 3003`.
/// * Idle/frozen installed apps with zero live processes can also be blocked
///   by OEM app-freezer BPF hooks, so callers pass a bounded ranked slice to
///   `subscription.rs` to stably promote currently running UIDs and retry.
///
/// Priority order (deduplicated, strictly non-zero, preferring primary user
/// `0` over secondary users within each tier):
///
/// 1. Installed third-party app UID (`[10000..=19999]`) in `ranges` whose
///    `packages.list` `gids` column explicitly carries `AID_INET` (`3003`).
/// 2. Any installed third-party app UID (`[10000..=19999]`) in `ranges`
///    (handles minimal synthetic `packages.list` inputs without a `gids` column).
/// 3. An uninstalled third-party app UID (`[10000..=19999]`, scanning downward
///    from `19999` — handles empty `packages.list` or Linux `netns` suites).
/// 4. Any non-zero UID in `ranges` (e.g. system-only whitelist).
pub fn select_fallback_uids(ranges: &[UidRange], index: &PackageIndex, limit: usize) -> Vec<u32> {
    if limit == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(limit.min(32));
    let mut seen = BTreeSet::new();
    let mut push = |uid: u32| -> bool {
        if uid != 0 && seen.insert(uid) {
            out.push(uid);
        }
        out.len() >= limit
    };

    // Tier 1: installed third-party app UID with explicit `AID_INET` (`3003`).
    for primary_only in [true, false] {
        for range in ranges {
            if range.first > range.last {
                continue;
            }
            let first_user = range.first / USER_ID_STRIDE;
            let last_user = (range.last / USER_ID_STRIDE).min(USER_ID_MAX);
            for user in first_user..=last_user {
                if primary_only != (user == 0) {
                    continue;
                }
                let base = user * USER_ID_STRIDE;
                let lo = range.first.max(base + APP_ID_MIN);
                let hi = range.last.min(base + APP_ID_MAX);
                if lo <= hi {
                    let app_lo = lo - base;
                    let app_hi = hi - base;
                    for &app_id in index.inet_app_ids.range(app_lo..=app_hi) {
                        if push(base + app_id) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // Tier 2: any installed third-party app UID in `ranges`.
    for primary_only in [true, false] {
        for range in ranges {
            if range.first > range.last {
                continue;
            }
            let first_user = range.first / USER_ID_STRIDE;
            let last_user = (range.last / USER_ID_STRIDE).min(USER_ID_MAX);
            for user in first_user..=last_user {
                if primary_only != (user == 0) {
                    continue;
                }
                let base = user * USER_ID_STRIDE;
                let lo = range.first.max(base + APP_ID_MIN);
                let hi = range.last.min(base + APP_ID_MAX);
                if lo <= hi {
                    let app_lo = lo - base;
                    let app_hi = hi - base;
                    for &app_id in index.by_app_id.range(app_lo..=app_hi).map(|(k, _)| k) {
                        if push(base + app_id) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // Tier 3: uninstalled third-party app UID scanning downward from `19999`.
    for primary_only in [true, false] {
        for range in ranges.iter().rev() {
            if range.first > range.last {
                continue;
            }
            let first_user = range.first / USER_ID_STRIDE;
            let last_user = (range.last / USER_ID_STRIDE).min(USER_ID_MAX);
            for user in (first_user..=last_user).rev() {
                if primary_only != (user == 0) {
                    continue;
                }
                let base = user * USER_ID_STRIDE;
                let lo = range.first.max(base + APP_ID_MIN);
                let hi = range.last.min(base + APP_ID_MAX);
                if lo <= hi {
                    for uid in (lo..=hi).rev() {
                        if !index.contains_app_id(uid % USER_ID_STRIDE) && push(uid) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // Tier 4: any non-zero UID in `ranges` (primary user `0` first).
    for primary_only in [true, false] {
        for range in ranges {
            if range.first > range.last {
                continue;
            }
            let (lo, hi) = if primary_only {
                (range.first.max(1), range.last.min(USER_ID_STRIDE - 1))
            } else {
                (range.first.max(USER_ID_STRIDE), range.last)
            };
            if lo <= hi {
                for uid in lo..=hi {
                    if push(uid) {
                        return out;
                    }
                }
            }
        }
    }

    out
}

/// Convenience wrapper returning the highest-priority UID from
/// [`select_fallback_uids`].
pub fn select_fallback_uid(ranges: &[UidRange], index: &PackageIndex) -> Option<u32> {
    select_fallback_uids(ranges, index, 1).into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_accepts_the_application_range() {
        assert_eq!(compose_uid(0, 10_000), Ok(10_000));
        assert_eq!(compose_uid(0, 19_999), Ok(19_999));
        assert_eq!(compose_uid(10, 10_123), Ok(1_010_123));
        assert_eq!(compose_uid(95, 10_178), Ok(9_510_178));
    }

    #[test]
    fn compose_accepts_system_uids_but_never_root_or_a_foreign_user() {
        assert_eq!(compose_uid(0, 1000), Ok(1000));
        assert_eq!(compose_uid(0, 2000), Ok(2000));
        assert_eq!(compose_uid(0, 90_000), Ok(90_000));
        assert_eq!(compose_uid(10, 2000), Ok(1_002_000));

        assert_eq!(compose_uid(0, 0), Err(SelectorError::AppIdOutOfRange(0)));
        assert_eq!(
            compose_uid(0, USER_ID_STRIDE),
            Err(SelectorError::AppIdOutOfRange(USER_ID_STRIDE))
        );
    }

    #[test]
    fn system_app_ids_are_recognised_for_the_warning() {
        assert!(is_system_app_id(1000));
        assert!(is_system_app_id(2000));
        assert!(is_system_app_id(90_000));
        assert!(!is_system_app_id(10_000));
        assert!(!is_system_app_id(19_999));
    }

    #[test]
    fn compose_rejects_impossible_user_ids() {
        assert_eq!(
            compose_uid(1000, 10_000),
            Err(SelectorError::UserIdOutOfRange(1000))
        );
    }

    #[test]
    fn decompose_round_trips() {
        for (user, app) in [(0u32, 10_000u32), (0, 19_999), (10, 10_123), (999, 15_555)] {
            let uid = compose_uid(user, app).expect("in range");
            assert_eq!(decompose_uid(uid), (user, app));
        }
    }

    #[test]
    fn root_can_never_be_composed() {
        for user in [0u32, 1, 999] {
            assert!(compose_uid(user, 0).is_err());
        }
    }

    #[test]
    fn selector_parse_distinguishes_all_active_from_explicit_user() {
        let explicit = AppSelector::parse("0:com.example.browser").unwrap();
        assert_eq!(explicit.scope(), UserScope::One(0));
        assert_eq!(explicit.user_id(), Some(0));
        assert_eq!(explicit.canonical(), "0:com.example.browser");

        let bare = AppSelector::parse("com.example.app").unwrap();
        assert_eq!(bare.scope(), UserScope::AllActive);
        assert_eq!(bare.user_id(), None);
        assert_eq!(bare.canonical(), "com.example.app");

        assert_eq!(
            AppSelector::parse(" 10:com.x ").unwrap().canonical(),
            "10:com.x"
        );
    }

    #[test]
    fn selector_parse_rejects_garbage() {
        for bad in ["", "x:com.foo", "*:com.foo", "0:", "0:a:b"] {
            assert!(
                matches!(AppSelector::parse(bad), Err(SelectorError::Malformed(_))),
                "{bad}"
            );
        }
        assert_eq!(
            AppSelector::parse("1000:com.foo"),
            Err(SelectorError::UserIdOutOfRange(1000))
        );
    }

    #[test]
    fn uid_range_subtract_splits_multi_user_intervals_cleanly() {
        let base = vec![
            UidRange::user_app_range(0).unwrap(),
            UidRange::user_app_range(95).unwrap(),
        ];
        // Subtracting boundary UIDs, an interior UID, and UIDs outside base.
        let excluded = BTreeSet::from([0, 1000, 10_000, 10_178, 19_999, 9_510_178, u32::MAX]);
        assert_eq!(
            UidRange::subtract(&base, &excluded),
            vec![
                UidRange {
                    first: 10_001,
                    last: 10_177
                },
                UidRange {
                    first: 10_179,
                    last: 19_998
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
        // Subtracting an entire singleton range removes it.
        assert!(
            UidRange::subtract(&[UidRange::single(10_500)], &BTreeSet::from([10_500])).is_empty()
        );
        // Adjacent and overlapping input ranges normalize first.
        assert_eq!(
            UidRange::normalize([
                UidRange {
                    first: 20,
                    last: 30
                },
                UidRange {
                    first: 10,
                    last: 19
                },
                UidRange {
                    first: 25,
                    last: 35
                },
            ]),
            vec![UidRange {
                first: 10,
                last: 35
            }]
        );
    }

    const SAMPLE_PACKAGES: &str = "\
com.example.browser 10231 0 /data/user/0/com.example.browser default:targetSdkVersion=34 none 0
com.example.chat 10232 0 /data/user/0/com.example.chat default:targetSdkVersion=33 none 0
com.vendor.first 10500 0 /data/user/0/com.vendor.first default none 0
com.vendor.second 10500 0 /data/user/0/com.vendor.second default none 0
android 1000 0 /data/system default none 0
com.example.rootowned 0 0 /data/system default none 0
";

    #[test]
    fn package_index_resolves_bare_selectors_across_all_active_users() {
        let index = PackageIndex::parse(SAMPLE_PACKAGES);
        let bare = AppSelector::parse("com.example.browser").unwrap();
        let all = index.resolve_for_users(&bare, &[0, 10, 95]).unwrap();
        assert_eq!(
            all.iter().map(|s| s.uid).collect::<Vec<_>>(),
            vec![10_231, 1_010_231, 9_510_231]
        );

        let one = AppSelector::parse("95:com.example.browser").unwrap();
        let only_95 = index.resolve_for_users(&one, &[0, 10, 95]).unwrap();
        assert_eq!(
            only_95.iter().map(|s| s.uid).collect::<Vec<_>>(),
            vec![9_510_231]
        );

        assert_eq!(
            index.shared_with(10_500),
            vec!["com.vendor.first", "com.vendor.second"]
        );
    }

    #[test]
    fn package_index_resolves_a_system_package_and_refuses_root_and_unknown() {
        let index = PackageIndex::parse(SAMPLE_PACKAGES);
        let selection = index
            .resolve(&AppSelector::parse("0:android").unwrap())
            .expect("a system package resolves");
        assert_eq!(selection.uid, 1000);
        assert!(is_system_app_id(selection.uid));

        assert_eq!(
            index.resolve(&AppSelector::parse("0:com.example.rootowned").unwrap()),
            Err(SelectorError::AppIdOutOfRange(0))
        );
        assert_eq!(
            index.resolve(&AppSelector::parse("0:com.absent").unwrap()),
            Err(SelectorError::UnknownPackage("com.absent".to_string()))
        );
    }

    #[test]
    fn select_fallback_uid_follows_four_tier_aid_inet_priority() {
        // Real Android 16 / Samsung layout: installed app with `3003` (AID_INET),
        // installed app with `none` (no INTERNET permission), system UID with `3003`,
        // and uninstalled UIDs like 19999.
        let android_index = PackageIndex::parse(
            "com.android.shell 2000 0 /data/data/com.android.shell default 3003,3002 0 1 @null\n\
             com.google.android.trichromelibrary 10411 0 /data/user/0/com.google.android.trichromelibrary default none 0 1 @null\n\
             org.telegram.messenger 10390 0 /data/user/0/org.telegram.messenger default 3002,3003 0 1 @null\n",
        );
        assert!(android_index.has_inet_permission(10_390));
        assert!(android_index.has_inet_permission(2000));
        assert!(!android_index.has_inet_permission(10_411));
        assert!(!android_index.has_inet_permission(19_999));

        // Tier 1: Blacklist [10000..=19999] MUST pick installed AID_INET app 10390,
        // NEVER non-INTERNET 10411 and NEVER uninstalled 19999!
        let blacklist = vec![UidRange::user_app_range(0).unwrap()];
        assert_eq!(
            select_fallback_uid(&blacklist, &android_index),
            Some(10_390)
        );

        // Tier 1 prefers primary user 0 over secondary user 10 even if user 10 is listed first.
        let multi = vec![
            UidRange::user_app_range(10).unwrap(),
            UidRange::user_app_range(0).unwrap(),
        ];
        assert_eq!(select_fallback_uid(&multi, &android_index), Some(10_390));

        // Tier 1 works on secondary-user-only ranges too (composes user 10 + appId 10390).
        let secondary_only = vec![UidRange::user_app_range(10).unwrap()];
        assert_eq!(
            select_fallback_uid(&secondary_only, &android_index),
            Some(1_010_390)
        );

        // Tier 1 in whitelist mode prefers 10390 (AID_INET) over non-INET 10411 and platform 2000.
        let mixed_wl = vec![
            UidRange::single(2000),
            UidRange::single(10_411),
            UidRange::single(10_390),
        ];
        assert_eq!(select_fallback_uid(&mixed_wl, &android_index), Some(10_390));

        // Tier 2: Minimal synthetic `packages.list` without a `gids` column picks
        // an installed app UID in [10000..=19999] (primary user 0 first) over uninstalled 19999.
        let minimal_index = PackageIndex::parse(
            "android 1000 0 /system/framework\n\
             com.example.app 10200 0 /data/user/0/com.example.app\n",
        );
        assert!(!minimal_index.has_inet_permission(10_200));
        assert_eq!(
            select_fallback_uid(&blacklist, &minimal_index),
            Some(10_200)
        );
        assert_eq!(
            select_fallback_uid(
                &[UidRange::single(1000), UidRange::single(10_200)],
                &minimal_index
            ),
            Some(10_200)
        );

        // Tier 3: Empty `packages.list` (no installed app UID in ranges, e.g. Linux netns)
        // scans downward from 19999 (primary user 0 first), respecting split ranges.
        let empty_index = PackageIndex::parse("");
        let split_blacklist = vec![
            UidRange {
                first: 10_000,
                last: 10_177,
            },
            UidRange {
                first: 10_179,
                last: 19_999,
            },
        ];
        assert_eq!(
            select_fallback_uid(&split_blacklist, &empty_index),
            Some(19_999)
        );
        assert_eq!(select_fallback_uid(&multi, &empty_index), Some(19_999));

        // Tier 4: System-only whitelist falls back to non-root UID 1000; UID 0 / empty refused.
        assert_eq!(
            select_fallback_uid(&[UidRange::single(1000)], &android_index),
            Some(1000)
        );
        assert_eq!(
            select_fallback_uid(&[UidRange::single(0)], &android_index),
            None
        );
        assert_eq!(select_fallback_uid(&[], &android_index), None);

        // Multi-candidate helper respects limit, deduplication, and primary-first tiering.
        assert_eq!(
            select_fallback_uids(&blacklist, &android_index, 0),
            Vec::<u32>::new()
        );
        assert_eq!(
            select_fallback_uids(&blacklist, &android_index, 4),
            vec![10_390, 10_411, 19_999, 19_998]
        );
        assert_eq!(
            select_fallback_uids(&multi, &android_index, 4),
            vec![10_390, 1_010_390, 10_411, 1_010_411]
        );
        assert_eq!(
            select_fallback_uids(
                &[
                    UidRange::single(1_001_000),
                    UidRange { first: 0, last: 1 },
                    UidRange::single(1000)
                ],
                &android_index,
                4
            ),
            vec![1, 1000, 1_001_000]
        );
    }
}
