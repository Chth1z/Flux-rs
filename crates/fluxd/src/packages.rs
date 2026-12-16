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

/// Android Global settings store (ABX on Android 12+, XML on older ROMs),
/// read directly without Binder for §1.3.3 ① / §24.3 Private DNS detection.
pub const SETTINGS_GLOBAL_PATH: &str = "/data/system/users/0/settings_global.xml";

/// Cap on `settings_global.xml` reads so a corrupted file cannot allocate
/// without bound.
pub const MAX_SETTINGS_GLOBAL_BYTES: usize = 4 * 1024 * 1024;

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
    read_from(&path())
}

pub(crate) fn read_from(path: &Path) -> io::Result<String> {
    let file = std::fs::File::open(path)?;
    read_file_capped(file)
}

fn read_file_capped(file: std::fs::File) -> io::Result<String> {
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

/// Stat-cached reader for `/data/system/packages.list` so non-package policy
/// reloads on the reactor thread pay a single `stat(2)` instead of reading and
/// parsing up to 8 MiB on every `flux.toml` edit or reload.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug, Default)]
pub struct PackagesCache {
    stamp: Option<(PathBuf, u64, u64, i64, i64, u64)>,
    index: Option<flux_core::selector::PackageIndex>,
    #[cfg(test)]
    reads: usize,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl PackagesCache {
    pub fn index(&mut self) -> io::Result<&flux_core::selector::PackageIndex> {
        let path = path();
        self.index_from(&path)
    }

    pub(crate) fn index_from(
        &mut self,
        path: &Path,
    ) -> io::Result<&flux_core::selector::PackageIndex> {
        use std::os::unix::fs::MetadataExt;
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) => {
                self.clear();
                return Err(err);
            }
        };
        let stamp = (
            path.to_path_buf(),
            meta.dev(),
            meta.ino(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.len(),
        );
        if self.stamp.as_ref() != Some(&stamp) || self.index.is_none() {
            let mut file = match std::fs::File::open(path) {
                Ok(file) => file,
                Err(err) => {
                    self.clear();
                    return Err(err);
                }
            };
            let mut bytes = Vec::new();
            if let Err(err) = file
                .by_ref()
                .take((MAX_PACKAGES_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
            {
                self.clear();
                return Err(err);
            }
            if bytes.len() > MAX_PACKAGES_BYTES {
                self.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "packages.list exceeds the 8 MiB limit",
                ));
            }
            let fmeta = file.metadata().ok();
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => {
                    self.clear();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "packages.list is not UTF-8",
                    ));
                }
            };
            let parsed = flux_core::selector::PackageIndex::parse(&text);
            // Pin the exact `fstat` stamp only when it matches the byte length
            // we actually parsed; if the file mutated mid-read, leave `stamp`
            // unset so the next call re-reads cleanly.
            self.stamp = fmeta.filter(|m| m.len() == text.len() as u64).map(|m| {
                (
                    path.to_path_buf(),
                    m.dev(),
                    m.ino(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.len(),
                )
            });
            self.index = Some(parsed);
            #[cfg(test)]
            {
                self.reads += 1;
            }
        }
        Ok(self.index.as_ref().expect("populated above"))
    }

    pub fn clear(&mut self) {
        self.stamp = None;
        self.index = None;
    }
}

/// Where Android's global settings XML/ABX file is read from.
pub fn settings_global_path() -> PathBuf {
    if cfg!(debug_assertions) {
        if let Some(path) = std::env::var_os("FLUX_TEST_SETTINGS_GLOBAL") {
            return PathBuf::from(path);
        }
    }
    PathBuf::from(SETTINGS_GLOBAL_PATH)
}

/// Best-effort, Binder-free Private DNS check (blueprint §1.3.3 ①, §24.3).
///
/// Returns the §24.3 warning when `/data/system/users/0/settings_global.xml`
/// parses as a valid Android `<settings>` document and `private_dns_mode` is
/// not `off`. Degrades silently to `None` when the file is absent, unreadable,
/// oversize, or malformed (e.g. on Linux development hosts or unprivileged
/// `fluxd check`).
pub fn private_dns_warning() -> Option<String> {
    private_dns_warning_from(&settings_global_path())
}

/// Stat-cached reader for `settings_global.xml` so `status` on the reactor
/// thread pays a single `stat(2)` instead of reading and parsing up to 4 MiB
/// on every control request.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug, Default)]
pub struct PrivateDnsCache {
    stamp: Option<(PathBuf, u64, u64, i64, i64, u64)>,
    warning: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl PrivateDnsCache {
    pub fn warning(&mut self) -> Option<String> {
        let path = settings_global_path();
        self.warning_from(&path)
    }

    pub(crate) fn warning_from(&mut self, path: &Path) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(path) else {
            self.stamp = None;
            self.warning = None;
            return None;
        };
        let stamp = (
            path.to_path_buf(),
            meta.dev(),
            meta.ino(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.len(),
        );
        if self.stamp.as_ref() != Some(&stamp) {
            self.warning = private_dns_warning_from(path);
            self.stamp = Some(stamp);
        }
        self.warning.clone()
    }
}

pub(crate) fn private_dns_warning_from(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take((MAX_SETTINGS_GLOBAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_SETTINGS_GLOBAL_BYTES {
        return None;
    }
    flux_core::android::parse_private_dns_mode(&bytes)
        .and_then(|mode| mode.warning())
        .map(str::to_string)
}

/// Hard deadline per Android user for the advisory `cmd package` query in
/// `fluxd check` (blueprint §11.3: best-effort, never blocks or fails a gate).
#[cfg(any(target_os = "linux", target_os = "android"))]
const VPN_QUERY_PER_USER_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// Shared total wall-clock budget across all active Android users for
/// `query_vpn_service_packages`.
#[cfg(any(target_os = "linux", target_os = "android"))]
const VPN_QUERY_TOTAL_BUDGET: std::time::Duration = std::time::Duration::from_secs(4);

/// Maximum stdout captured from the advisory `cmd package` query.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_VPN_QUERY_BYTES: usize = 512 * 1024;

/// Best-effort advisory query for installed packages declaring a service with
/// `android.permission.BIND_VPN_SERVICE` across all `users` (blueprint §11.3,
/// §24.3, Decision 4A).
///
/// CLI `fluxd check` only — the daemon reactor never calls this. Runs at most
/// one bounded `cmd package query-services --user <id>` per active user under
/// a shared wall-clock budget and degrades silently on any spawn error,
/// non-zero exit, or timeout.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn query_vpn_service_packages(users: &[u32]) -> BTreeSet<(u32, String)> {
    let deadline = std::time::Instant::now() + VPN_QUERY_TOTAL_BUDGET;
    let mut found = BTreeSet::new();
    let test_cmd = if cfg!(debug_assertions) {
        std::env::var_os("FLUX_TEST_CMD_PACKAGE")
    } else {
        None
    };
    for &user_id in users {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let budget = VPN_QUERY_PER_USER_DEADLINE.min(remaining);
        let user_arg = user_id.to_string();
        let pkgs = if let Some(cmd) = &test_cmd {
            let cmd_str = cmd.to_string_lossy();
            query_vpn_service_packages_with(
                &cmd_str,
                &[
                    "query-services",
                    "--user",
                    &user_arg,
                    "-a",
                    "android.net.VpnService",
                ],
                budget,
            )
        } else {
            query_vpn_service_packages_with(
                "cmd",
                &[
                    "package",
                    "query-services",
                    "--user",
                    &user_arg,
                    "-a",
                    "android.net.VpnService",
                ],
                budget,
            )
        };
        for pkg in pkgs {
            found.insert((user_id, pkg));
        }
    }
    found
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn query_vpn_service_packages_with(
    program: &str,
    args: &[&str],
    deadline: std::time::Duration,
) -> BTreeSet<String> {
    use std::os::unix::io::AsRawFd;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return BTreeSet::new();
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return BTreeSet::new();
    };

    // SAFETY: fcntl F_GETFL/F_SETFL on the pipe fd owned by `stdout`.
    unsafe {
        let fd = stdout.as_raw_fd();
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut eof = false;
    let until = Instant::now() + deadline;

    let status = loop {
        if !eof {
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        let room = MAX_VPN_QUERY_BYTES.saturating_sub(out.len());
                        if room > 0 {
                            out.extend_from_slice(&buf[..n.min(room)]);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        eof = true;
                        break;
                    }
                }
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if !eof {
                    loop {
                        match stdout.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let room = MAX_VPN_QUERY_BYTES.saturating_sub(out.len());
                                if room > 0 {
                                    out.extend_from_slice(&buf[..n.min(room)]);
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                }
                break Some(status);
            }
            Ok(None) => {
                if Instant::now() >= until {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let Some(status) = status else {
        return BTreeSet::new();
    };
    if !status.success() {
        return BTreeSet::new();
    }
    let text = String::from_utf8_lossy(&out);
    flux_core::android::parse_vpn_service_packages(&text)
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

    #[test]
    fn private_dns_warning_from_reads_settings_and_silently_ignores_missing_or_off() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "flux-settings-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        assert_eq!(private_dns_warning_from(&root.join("missing.xml")), None);

        let off_path = root.join("off.xml");
        fs::write(
            &off_path,
            br#"<settings version="200"><setting name="private_dns_mode" value="off"/></settings>"#,
        )
        .unwrap();
        assert_eq!(private_dns_warning_from(&off_path), None);

        let on_path = root.join("on.xml");
        fs::write(
            &on_path,
            br#"<settings version="200"><setting name="private_dns_mode" value="hostname"/></settings>"#,
        )
        .unwrap();
        assert_eq!(
            private_dns_warning_from(&on_path).as_deref(),
            Some(flux_core::android::PRIVATE_DNS_WARNING)
        );

        let corrupt_path = root.join("corrupt.xml");
        fs::write(&corrupt_path, b"ABX\0\xff").unwrap();
        assert_eq!(private_dns_warning_from(&corrupt_path), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn query_vpn_service_packages_handles_output_errors_and_timeouts() {
        use std::time::Duration;

        let script = r#"
printf '1 services found:\n  Service #0:\n    ServiceInfo:\n      packageName=com.wireguard.android\n      permission=android.permission.BIND_VPN_SERVICE\n'
"#;
        let pkgs =
            query_vpn_service_packages_with("/bin/sh", &["-c", script], Duration::from_secs(2));
        assert_eq!(pkgs, BTreeSet::from(["com.wireguard.android".to_string()]));

        // Non-zero exit degrades cleanly to empty.
        assert!(query_vpn_service_packages_with(
            "/bin/sh",
            &["-c", "exit 1"],
            Duration::from_secs(2)
        )
        .is_empty());

        // Missing binary degrades cleanly to empty.
        assert!(query_vpn_service_packages_with(
            "/nonexistent/flux-cmd-binary",
            &[],
            Duration::from_secs(1)
        )
        .is_empty());

        // Hung subprocess is killed at deadline and degrades cleanly to empty.
        assert!(query_vpn_service_packages_with(
            "/bin/sh",
            &["-c", "sleep 5"],
            Duration::from_millis(80)
        )
        .is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn packages_cache_hits_on_unchanged_stat_invalidates_on_rename_or_update_and_clears_on_error() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "flux-pkg-cache-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let pkg_path = root.join("packages.list");

        fs::write(
            &pkg_path,
            "com.example.one 10100 0 /data/user/0/com.example.one default 3003 0 0 1 @null\n",
        )
        .unwrap();

        let mut cache = PackagesCache::default();
        // 1. Cold miss reads and parses once.
        let idx = cache.index_from(&pkg_path).expect("initial load");
        assert_eq!(idx.app_id("com.example.one"), Some(10100));
        assert_eq!(idx.app_id("com.example.two"), None);
        assert_eq!(cache.reads, 1);

        // 2. Unchanged file stat hits cache without re-reading.
        let idx = cache.index_from(&pkg_path).expect("cache hit");
        assert_eq!(idx.app_id("com.example.one"), Some(10100));
        assert_eq!(cache.reads, 1);

        // 3. Atomic rename (new inode, even with identical byte length) invalidates and reloads.
        let tmp_path = root.join("packages.list.new");
        fs::write(
            &tmp_path,
            "com.example.two 10101 0 /data/user/0/com.example.two default 3003 0 0 1 @null\n",
        )
        .unwrap();
        fs::rename(&tmp_path, &pkg_path).unwrap();
        let idx = cache.index_from(&pkg_path).expect("reload after rename");
        assert_eq!(idx.app_id("com.example.one"), None);
        assert_eq!(idx.app_id("com.example.two"), Some(10101));
        assert_eq!(cache.reads, 2);

        // 4. Content update (length change) invalidates and reloads cleanly.
        fs::write(
            &pkg_path,
            "com.example.one 10100 0 /data/user/0/com.example.one default 3003 0 0 1 @null\n\
             com.example.two 10101 0 /data/user/0/com.example.two default 3003 0 0 1 @null\n",
        )
        .unwrap();
        let idx = cache.index_from(&pkg_path).expect("reload after update");
        assert_eq!(idx.app_id("com.example.one"), Some(10100));
        assert_eq!(idx.app_id("com.example.two"), Some(10101));
        assert_eq!(cache.reads, 3);

        // 5. Invalid UTF-8 clears cached stamp and index so subsequent calls retry cleanly.
        fs::write(&pkg_path, [0xffu8, 0xfe, 0xfd]).unwrap();
        let err = cache
            .index_from(&pkg_path)
            .expect_err("invalid UTF-8 must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(cache.stamp.is_none());
        assert!(cache.index.is_none());

        // 6. Removal clears cache cleanly; recreating reloads cleanly.
        fs::remove_file(&pkg_path).unwrap();
        let err = cache
            .index_from(&pkg_path)
            .expect_err("removed file must fail");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(cache.stamp.is_none());
        assert!(cache.index.is_none());

        fs::write(
            &pkg_path,
            "com.example.three 10102 0 /data/user/0/com.example.three default 3003 0 0 1 @null\n",
        )
        .unwrap();
        let idx = cache.index_from(&pkg_path).expect("reload after recreate");
        assert_eq!(idx.app_id("com.example.three"), Some(10102));
        assert_eq!(cache.reads, 4);

        let _ = fs::remove_dir_all(&root);
    }
}
