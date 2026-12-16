//! App selector resolution: `"packageName"` / `"userId:packageName"` -> kernel UID ranges.
//!
//! See `docs/spec/control.md`:
//!
//! * **Multi-user semantics:** A bare `"packageName"` carries
//!   [`UserScope::AllActive`] and applies to every active Android user (`0`,
//!   Work Profile `10`, Private Space `11+`, Dual Apps `95`/`999`). An explicit
//!   `"userId:packageName"` carries [`UserScope::One`] and applies only to that
//!   user.
//! * **Range-subtraction blacklist:** Blacklist mode starts from
//!   `[u * 100000 + 10000 ..= u * 100000 + 29999]` (application UIDs plus their
//!   adjacent Android 13+ SDK Runtime sandbox UIDs) for each active user `u`
//!   and subtracts the excluded UIDs and their mirrored sandbox UIDs, yielding
//!   canonical [`UidRange`] intervals directly instead of enumerating installed
//!   UIDs. That keeps kernel policy rules minimal (`1` rule/user when the list
//!   is empty), covers newly installed apps with zero rule churn, and never
//!   sweeps system UIDs in.
//! * **Root is unrepresentable:** `appId` 0 is always rejected.
//! * **No Binder dependency:** The caller hands in `/data/system/packages.list`
//!   text and the active user IDs read from `/data/user_de/` and `/data/user/`.

use std::collections::{BTreeMap, BTreeSet};

use crate::version::canonical_number;

/// Lowest Android application UID (`FIRST_APPLICATION_UID`).
pub const APP_ID_MIN: u32 = 10_000;
/// Highest Android application UID (`LAST_APPLICATION_UID`).
pub const APP_ID_MAX: u32 = 19_999;
/// Lowest Android SDK Runtime sandbox UID (`FIRST_SDK_SANDBOX_UID`, Android 13+).
pub const SDK_SANDBOX_ID_MIN: u32 = 20_000;
/// Highest Android SDK Runtime sandbox UID (`LAST_SDK_SANDBOX_UID`, Android 13+).
pub const SDK_SANDBOX_ID_MAX: u32 = 29_999;
/// Offset from an application UID to its SDK sandbox UID (`Process.toSdkSandboxUid`).
pub const SDK_SANDBOX_UID_OFFSET: u32 = SDK_SANDBOX_ID_MIN - APP_ID_MIN;
/// Android per-user UID stride.
pub const USER_ID_STRIDE: u32 = 100_000;
/// Highest accepted Android user id.
pub const USER_ID_MAX: u32 = 999;

const _: () = {
    assert!(SDK_SANDBOX_ID_MIN == APP_ID_MAX + 1);
    assert!(SDK_SANDBOX_UID_OFFSET == 10_000);
};

/// Returns the Android 13+ SDK Runtime sandbox `app_id` corresponding to an
/// ordinary application `app_id` (`app_id + 10_000`), matching AOSP
/// `Process.toSdkSandboxUid`. Returns `None` for any `app_id` outside
/// `APP_ID_MIN..=APP_ID_MAX` so platform UIDs (`< 10_000`) are never shifted
/// into the application range.
pub const fn sdk_sandbox_app_id(app_id: u32) -> Option<u32> {
    if app_id >= APP_ID_MIN && app_id <= APP_ID_MAX {
        Some(app_id + SDK_SANDBOX_UID_OFFSET)
    } else {
        None
    }
}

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

    /// The Android 13+ SDK Runtime sandbox range for `user_id`
    /// (`[user_id * 100000 + 20000 ..= user_id * 100000 + 29999]`).
    pub fn user_sdk_sandbox_range(user_id: u32) -> Result<Self, SelectorError> {
        if user_id > USER_ID_MAX {
            return Err(SelectorError::UserIdOutOfRange(user_id));
        }
        let base = user_id * USER_ID_STRIDE;
        Ok(Self {
            first: base + SDK_SANDBOX_ID_MIN,
            last: base + SDK_SANDBOX_ID_MAX,
        })
    }

    /// Whether `uid` lies inside this inclusive range.
    pub const fn contains(self, uid: u32) -> bool {
        self.first <= uid && uid <= self.last
    }

    /// Number of UIDs covered by this range, or `0` if inverted (`first > last`).
    pub const fn len(self) -> u64 {
        if self.first > self.last {
            0
        } else {
            (self.last as u64) - (self.first as u64) + 1
        }
    }

    /// Whether the range is inverted (`first > last`) and covers zero UIDs.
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

    /// Sorts and merges valid ranges after excluding UID `0` (root), returning
    /// a canonical disjoint, non-adjacent ascending list without allocating a set.
    pub fn normalize_excluding_root(ranges: impl IntoIterator<Item = UidRange>) -> Vec<UidRange> {
        Self::normalize(ranges.into_iter().filter_map(|range| {
            (range.last >= 1 && range.first <= range.last).then_some(Self {
                first: range.first.max(1),
                last: range.last,
            })
        }))
    }

    /// Total number of UIDs covered by `ranges`, saturating at `u32::MAX`.
    pub fn count_uids(ranges: &[Self]) -> u32 {
        let total = ranges
            .iter()
            .fold(0u64, |acc, range| acc.saturating_add(range.len()));
        u32::try_from(total).unwrap_or(u32::MAX)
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

/// Human-meaningful summary of a resolved `[apps]` selection, separating
/// distinct app counts from kernel UID-slot cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum AppSelectionSummary {
    /// Whitelist selection: only matched installed apps are proxied.
    Whitelist {
        /// Distinct resolved `app_id`s that contributed at least one UID.
        matched_apps: u32,
        /// Total kernel UID slots covered by the resolved ranges, saturating at `u32::MAX`.
        uid_slots: u32,
    },
    /// Blacklist selection: all active-user app UIDs except excluded ones.
    Blacklist {
        /// Distinct resolved third-party `app_id`s excluded in at least one active user.
        excluded_apps: u32,
        /// Total kernel UID slots covered by the resolved ranges, saturating at `u32::MAX`.
        uid_slots: u32,
    },
}

impl Default for AppSelectionSummary {
    fn default() -> Self {
        Self::Blacklist {
            excluded_apps: 0,
            uid_slots: 0,
        }
    }
}

impl AppSelectionSummary {
    /// List direction of this selection.
    pub const fn mode(self) -> crate::config::ListMode {
        match self {
            Self::Whitelist { .. } => crate::config::ListMode::Whitelist,
            Self::Blacklist { .. } => crate::config::ListMode::Blacklist,
        }
    }

    /// Total kernel UID slots covered by the resolved ranges.
    pub const fn uid_slots(self) -> u32 {
        match self {
            Self::Whitelist { uid_slots, .. } | Self::Blacklist { uid_slots, .. } => uid_slots,
        }
    }

    /// Distinct matched (whitelist) or excluded (blacklist) app count.
    pub const fn app_count(self) -> u32 {
        match self {
            Self::Whitelist { matched_apps, .. } => matched_apps,
            Self::Blacklist { excluded_apps, .. } => excluded_apps,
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
    /// Distinct app count and total UID-slot cardinality for this resolution.
    pub summary: AppSelectionSummary,
}

impl ResolvedApps {
    /// Total number of kernel UIDs covered across [`Self::ranges`], saturating
    /// at `u32::MAX`. Zero if and only if [`Self::ranges`] is empty.
    pub fn selected_uid_count(&self) -> u32 {
        UidRange::count_uids(&self.ranges)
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
                let user_id = canonical_number(user)
                    .ok_or_else(|| SelectorError::Malformed(text.to_string()))?;
                if user_id > USER_ID_MAX {
                    return Err(SelectorError::UserIdOutOfRange(user_id));
                }
                (UserScope::One(user_id), package)
            }
            None => (UserScope::AllActive, trimmed),
        };
        if package.is_empty() || package.contains(':') || package.chars().any(char::is_whitespace) {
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
/// Refuses `appId` 0 (the engine's own uid) and any `appId` at or beyond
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

/// A parsed view of `/data/system/packages.list` (`docs/spec/control.md`).
#[derive(Debug, Clone, Default)]
pub struct PackageIndex {
    by_package: BTreeMap<String, u32>,
    by_app_id: BTreeMap<u32, Vec<String>>,
}

impl PackageIndex {
    /// Parses the package database infallibly.
    pub fn parse(text: &str) -> Self {
        let mut by_package = BTreeMap::new();
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let Some(package) = fields.next() else {
                continue;
            };
            let Some(uid) = fields.next().and_then(|f| f.parse::<u32>().ok()) else {
                continue;
            };
            by_package.insert(package.to_string(), uid % USER_ID_STRIDE);
        }
        // Build `by_app_id` in a second pass over the sorted `by_package` map
        // so duplicate package lines with a changed UID never leave stale
        // entries behind and buckets stay sorted without per-bucket sorting.
        let mut by_app_id: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        for (package, &app_id) in &by_package {
            by_app_id.entry(app_id).or_default().push(package.clone());
        }
        Self {
            by_package,
            by_app_id,
        }
    }

    /// The app id (user-0 uid) of a package, if present.
    pub fn app_id(&self, package: &str) -> Option<u32> {
        self.by_package.get(package).copied()
    }

    /// Every package that shares an app id, sorted. Empty if the id is unknown.
    pub fn shared_with(&self, app_id: u32) -> Vec<&str> {
        self.by_app_id
            .get(&app_id)
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default()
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
        for bad in [
            "",
            ":com.foo",
            "x:com.foo",
            "*:com.foo",
            "00:com.foo",
            "01:com.foo",
            "010:com.foo",
            "+0:com.foo",
            "0:",
            "0:a:b",
        ] {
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

    #[test]
    fn uid_range_len_count_and_exclude_root_handle_edges() {
        assert_eq!(UidRange { first: 5, last: 3 }.len(), 0);
        assert_eq!(
            UidRange {
                first: u32::MAX,
                last: 0
            }
            .len(),
            0
        );
        assert_eq!(UidRange::single(10_000).len(), 1);
        assert_eq!(
            UidRange {
                first: 0,
                last: u32::MAX
            }
            .len(),
            u64::from(u32::MAX) + 1
        );

        assert_eq!(
            UidRange::normalize_excluding_root([
                UidRange::single(0),
                UidRange { first: 0, last: 5 },
                UidRange { first: 9, last: 2 },
                UidRange { first: 6, last: 10 },
                UidRange {
                    first: 20,
                    last: 20
                },
            ]),
            vec![UidRange { first: 1, last: 10 }, UidRange::single(20)]
        );
        assert!(UidRange::normalize_excluding_root([UidRange::single(0)]).is_empty());

        assert_eq!(UidRange::count_uids(&[]), 0);
        assert_eq!(UidRange::count_uids(&[UidRange { first: 8, last: 2 }]), 0);
        assert_eq!(
            UidRange::count_uids(&[
                UidRange {
                    first: 10,
                    last: 19
                },
                UidRange::single(30),
            ]),
            11
        );
        assert_eq!(
            UidRange::count_uids(&[UidRange {
                first: 0,
                last: u32::MAX
            }]),
            u32::MAX
        );
    }

    #[test]
    fn app_selection_summary_accessors_default_and_serde() {
        let default = AppSelectionSummary::default();
        assert_eq!(
            default,
            AppSelectionSummary::Blacklist {
                excluded_apps: 0,
                uid_slots: 0,
            }
        );
        assert_eq!(default.mode(), crate::config::ListMode::Blacklist);
        assert_eq!(default.app_count(), 0);
        assert_eq!(default.uid_slots(), 0);
        assert_eq!(ResolvedApps::default().summary, default);

        let wl = AppSelectionSummary::Whitelist {
            matched_apps: 17,
            uid_slots: 34,
        };
        assert_eq!(wl.mode(), crate::config::ListMode::Whitelist);
        assert_eq!(wl.app_count(), 17);
        assert_eq!(wl.uid_slots(), 34);
        let wl_json = serde_json::to_string(&wl).unwrap();
        assert_eq!(
            wl_json,
            r#"{"mode":"whitelist","matched_apps":17,"uid_slots":34}"#
        );
        assert_eq!(
            serde_json::from_str::<AppSelectionSummary>(&wl_json).unwrap(),
            wl
        );

        let bl = AppSelectionSummary::Blacklist {
            excluded_apps: 2,
            uid_slots: 19_996,
        };
        let bl_json = serde_json::to_string(&bl).unwrap();
        assert_eq!(
            bl_json,
            r#"{"mode":"blacklist","excluded_apps":2,"uid_slots":19996}"#
        );
        assert_eq!(
            serde_json::from_str::<AppSelectionSummary>(&bl_json).unwrap(),
            bl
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
    fn duplicate_package_line_drops_stale_app_id_and_whitespace_rejected() {
        let index = PackageIndex::parse(
            "com.example.moved 10100 0 /data/user/0/a default none 0\n\
             com.example.moved 10200 0 /data/user/0/a default none 0\n",
        );
        assert_eq!(index.app_id("com.example.moved"), Some(10_200));
        assert!(index.shared_with(10_100).is_empty());
        assert_eq!(index.shared_with(10_200), vec!["com.example.moved"]);

        for bad in ["0: com.foo", "com.foo bar", "0:com.foo\tbar", "10 :com.foo"] {
            assert!(matches!(
                AppSelector::parse(bad),
                Err(SelectorError::Malformed(_))
            ));
        }

        // SDK sandbox mapping applies strictly to `10_000..=19_999`.
        assert_eq!(sdk_sandbox_app_id(0), None);
        assert_eq!(sdk_sandbox_app_id(1000), None);
        assert_eq!(sdk_sandbox_app_id(9_999), None);
        assert_eq!(sdk_sandbox_app_id(10_000), Some(20_000));
        assert_eq!(sdk_sandbox_app_id(19_999), Some(29_999));
        assert_eq!(sdk_sandbox_app_id(20_000), None);
        assert_eq!(sdk_sandbox_app_id(99_000), None);
    }
}
