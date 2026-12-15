//! Reads `/data/system/packages.list` and feeds
//! [`flux_core::selector`].
//!
//! Implements blueprint D8. Deliberately a plain file read plus inotify: going
//! through binder (`cmd package`) would make activation depend on
//! `system_server` readiness during late boot.
//!
//! The parser itself remains in `flux-core`; this module owns the runtime I/O
//! boundary and its hard size limit.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use flux_core::selector::USER_ID_MAX;

/// Source of truth for package-to-UID mapping.
pub const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";

/// Device-encrypted per-user storage roots scanned for active Android user IDs
/// without calling Binder (Decision 4A).
pub const USER_DE_DIR: &str = "/data/user_de";

/// Credential-encrypted per-user storage roots scanned alongside [`USER_DE_DIR`].
pub const USER_CE_DIR: &str = "/data/user";

/// Directories scanned and watched for active Android user IDs.
pub fn user_dirs() -> Vec<PathBuf> {
    if cfg!(debug_assertions) {
        if let Some(dir) = std::env::var_os("FLUX_TEST_USERS_DIR") {
            return vec![PathBuf::from(dir)];
        }
    }
    vec![PathBuf::from(USER_DE_DIR), PathBuf::from(USER_CE_DIR)]
}

/// Active Android user IDs on this device, sorted and deduplicated, always
/// including primary user `0` (Decision 4A).
///
/// Discovers multi-user profiles (Work Profile `10`, Private Space `11+`,
/// Dual Apps `95`/`999`) by listing numeric entries under `/data/user_de` and
/// `/data/user` with zero Binder dependency. Debug builds accept a
/// comma-separated `FLUX_TEST_USERS` override for host E2E tests.
pub fn active_users() -> Vec<u32> {
    if cfg!(debug_assertions) {
        if let Ok(raw) = std::env::var("FLUX_TEST_USERS") {
            return parse_user_csv(&raw);
        }
    }
    let dirs = user_dirs();
    let refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    active_users_in(&refs)
}

fn parse_user_csv(raw: &str) -> Vec<u32> {
    let mut users = BTreeSet::from([0u32]);
    for token in raw.split(',') {
        if let Some(id) = parse_user_id(token.trim()) {
            users.insert(id);
        }
    }
    users.into_iter().collect()
}

pub(crate) fn parse_user_id(name: &str) -> Option<u32> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse::<u32>().ok().filter(|&id| id <= USER_ID_MAX)
}

pub(crate) fn active_users_in(dirs: &[&Path]) -> Vec<u32> {
    let mut users = BTreeSet::from([0u32]);
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            // `/data/user/0` is a symlink to `/data/data` on Android; accept
            // both real directories and symlinks.
            if !kind.is_dir() && !kind.is_symlink() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(id) = parse_user_id(&name) {
                users.insert(id);
            }
        }
    }
    users.into_iter().collect()
}

/// Where the package database is read from and watched.
///
/// A debug build lets the daemon E2E point this at a fixture, as it lets it
/// run without a data plane: a host has no Android package database, and a
/// daemon that can select nobody cannot show what becomes of the selected.
/// A release build reads Android's file and nothing else.
pub fn path() -> PathBuf {
    if cfg!(debug_assertions) {
        if let Some(path) = std::env::var_os("FLUX_TEST_PACKAGES_LIST") {
            return PathBuf::from(path);
        }
    }
    PathBuf::from(PACKAGES_LIST_PATH)
}

/// Largest accepted package database (blueprint §11.3).
pub const MAX_PACKAGES_BYTES: usize = 8 * 1024 * 1024;

/// Reads the package database without ever allocating past its contract cap.
pub fn read() -> io::Result<String> {
    let file = std::fs::File::open(path())?;
    let mut bytes = Vec::new();
    file.take((MAX_PACKAGES_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PACKAGES_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "packages.list exceeds the 8 MiB limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "packages.list is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn parse_user_id_accepts_only_in_range_digits() {
        assert_eq!(parse_user_id("0"), Some(0));
        assert_eq!(parse_user_id("10"), Some(10));
        assert_eq!(parse_user_id("95"), Some(95));
        assert_eq!(parse_user_id("999"), Some(999));
        assert_eq!(parse_user_id("1000"), None);
        assert_eq!(parse_user_id(""), None);
        assert_eq!(parse_user_id("user0"), None);
        assert_eq!(parse_user_id("-1"), None);
    }

    #[test]
    fn parse_user_csv_always_includes_primary_user() {
        assert_eq!(parse_user_csv(""), vec![0]);
        assert_eq!(parse_user_csv("95, 10, 95, bad, 1000"), vec![0, 10, 95]);
    }

    #[test]
    fn active_users_in_merges_numeric_dirs_and_ignores_files_and_absent_roots() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "flux-users-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        let de = root.join("user_de");
        let ce = root.join("user");
        fs::create_dir_all(de.join("0")).unwrap();
        fs::create_dir_all(de.join("95")).unwrap();
        fs::create_dir_all(de.join("not-a-user")).unwrap();
        fs::create_dir_all(de.join("1000")).unwrap();
        fs::write(de.join("11"), b"regular file").unwrap();
        fs::create_dir_all(ce.join("10")).unwrap();

        let missing = root.join("nonexistent");
        assert_eq!(active_users_in(&[&de, &ce, &missing]), vec![0, 10, 95]);
        assert_eq!(active_users_in(&[&missing]), vec![0]);

        let _ = fs::remove_dir_all(&root);
    }
}
