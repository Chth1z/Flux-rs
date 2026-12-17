//! Reads `/data/system/packages.list` and feeds
//! [`flux_core::selector`].
//!
//! Implements Binder-free package reading (D8). Deliberately a plain file read plus inotify: going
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
/// read directly without Binder for Private DNS detection (`docs/spec/contract.md`, `docs/spec/interaction.md`).
pub const SETTINGS_GLOBAL_PATH: &str = "/data/system/users/0/settings_global.xml";

/// Cap on `settings_global.xml` reads so a corrupted file cannot allocate
/// without bound.
pub const MAX_SETTINGS_GLOBAL_BYTES: usize = 4 * 1024 * 1024;

/// Device-encrypted per-user storage roots scanned for active Android user IDs
/// without calling Binder (Decision 4A).
pub const USER_DE_DIR: &str = "/data/user_de";

/// Credential-encrypted per-user storage roots scanned alongside [`USER_DE_DIR`].
pub const USER_CE_DIR: &str = "/data/user";

/// Android user-metadata directory holding `<id>.xml` for live users.
pub const SYSTEM_USERS_DIR: &str = "/data/system/users";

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
/// `/data/user` with zero Binder dependency, cross-checking `<id>.xml` under
/// `/data/system/users` when present. Debug builds accept a comma-separated
/// `FLUX_TEST_USERS` override for host E2E tests.
pub fn active_users() -> Vec<u32> {
    if cfg!(debug_assertions) {
        if let Ok(raw) = std::env::var("FLUX_TEST_USERS") {
            return parse_user_csv(&raw);
        }
    }
    let dirs = user_dirs();
    let refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    let using_test_dir =
        cfg!(debug_assertions) && std::env::var_os("FLUX_TEST_USERS_DIR").is_some();
    let sys_path = Path::new(SYSTEM_USERS_DIR);
    let system_users = (!using_test_dir && sys_path.is_dir()).then_some(sys_path);
    active_users_in_with_system(&refs, system_users)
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
    if name.is_empty()
        || (name.len() > 1 && name.starts_with('0'))
        || !name.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    name.parse::<u32>().ok().filter(|&id| id <= USER_ID_MAX)
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn is_user_xml_name(name: &str) -> bool {
    name.strip_suffix(".xml").and_then(parse_user_id).is_some()
}

#[cfg(test)]
pub(crate) fn active_users_in(dirs: &[&Path]) -> Vec<u32> {
    active_users_in_with_system(dirs, None)
}

pub(crate) fn active_users_in_with_system(dirs: &[&Path], system_users: Option<&Path>) -> Vec<u32> {
    let mut users = BTreeSet::from([0u32]);
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            // `Path::is_dir` follows valid symlinks (e.g. `/data/user/0 -> /data/data`)
            // while rejecting regular files and dangling symlinks.
            if !entry.path().is_dir() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(id) = parse_user_id(name) else {
                continue;
            };
            if id != 0 && system_users.is_some_and(|sys| !sys.join(format!("{id}.xml")).is_file()) {
                continue;
            }
            users.insert(id);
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

/// Largest accepted package database (`docs/spec/control.md`).
pub const MAX_PACKAGES_BYTES: usize = 8 * 1024 * 1024;

/// Reads the package database without ever allocating past its contract cap.
pub fn read() -> io::Result<String> {
    read_from(&path())
}

fn open_readonly_nofollow(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    Ok(file)
}

pub(crate) fn read_from(path: &Path) -> io::Result<String> {
    let file = open_readonly_nofollow(path)?;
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

#[cfg(any(target_os = "linux", target_os = "android"))]
type FileStamp = (PathBuf, u64, u64, i64, i64, u64);

#[cfg(any(target_os = "linux", target_os = "android"))]
fn file_stamp(path: &Path, meta: &std::fs::Metadata) -> FileStamp {
    use std::os::unix::fs::MetadataExt;
    (
        path.to_path_buf(),
        meta.dev(),
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.len(),
    )
}

/// Shared stat-validated cache for capped, parsed system files.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug)]
struct StatCache<T> {
    stamp: Option<FileStamp>,
    value: Option<T>,
    #[cfg(test)]
    reads: usize,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<T> Default for StatCache<T> {
    fn default() -> Self {
        Self {
            stamp: None,
            value: None,
            #[cfg(test)]
            reads: 0,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<T> StatCache<T> {
    fn load(
        &mut self,
        path: &Path,
        max_bytes: usize,
        too_large_msg: &str,
        parse: impl FnOnce(Vec<u8>) -> io::Result<T>,
    ) -> io::Result<&T> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) => {
                self.clear();
                return Err(err);
            }
        };
        let stamp = file_stamp(path, &meta);
        if self.stamp.as_ref() != Some(&stamp) || self.value.is_none() {
            self.clear();
        }
        match self.value {
            Some(ref value) => Ok(value),
            None => {
                let mut file = open_readonly_nofollow(path)?;
                let mut bytes = Vec::new();
                file.by_ref()
                    .take((max_bytes + 1) as u64)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > max_bytes {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, too_large_msg));
                }
                let read_len = bytes.len() as u64;
                let fmeta = file.metadata().ok();
                let parsed = parse(bytes)?;
                // Pin the exact `fstat` stamp only when it matches the byte length
                // we actually parsed; if the file mutated mid-read, leave `stamp`
                // unset so the next call re-reads cleanly.
                self.stamp = fmeta
                    .filter(|m| m.len() == read_len)
                    .map(|m| file_stamp(path, &m));
                #[cfg(test)]
                {
                    self.reads += 1;
                }
                Ok(self.value.insert(parsed))
            }
        }
    }

    fn clear(&mut self) {
        self.stamp = None;
        self.value = None;
    }
}

/// Stat-cached reader for `/data/system/packages.list` so non-package policy
/// reloads on the reactor thread pay a single `stat(2)` instead of reading and
/// parsing up to 8 MiB on every `flux.toml` edit or reload.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug, Default)]
pub struct PackagesCache {
    inner: StatCache<flux_core::selector::PackageIndex>,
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
        self.inner.load(
            path,
            MAX_PACKAGES_BYTES,
            "packages.list exceeds the 8 MiB limit",
            |bytes| {
                let text = String::from_utf8(bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "packages.list is not UTF-8")
                })?;
                Ok(flux_core::selector::PackageIndex::parse(&text))
            },
        )
    }

    #[allow(dead_code)]
    pub fn clear(&mut self) {
        self.inner.clear();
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

/// Best-effort, Binder-free Private DNS check (`docs/spec/contract.md`, `docs/spec/interaction.md`).
///
/// Returns the advisory warning when `/data/system/users/0/settings_global.xml`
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
    inner: StatCache<Option<String>>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl PrivateDnsCache {
    pub fn warning(&mut self) -> Option<String> {
        let path = settings_global_path();
        self.warning_from(&path)
    }

    pub(crate) fn warning_from(&mut self, path: &Path) -> Option<String> {
        self.inner
            .load(
                path,
                MAX_SETTINGS_GLOBAL_BYTES,
                "settings_global.xml exceeds the 4 MiB limit",
                |bytes| {
                    Ok(flux_core::android::parse_private_dns_mode(&bytes)
                        .and_then(|mode| mode.warning())
                        .map(str::to_string))
                },
            )
            .ok()
            .and_then(Clone::clone)
    }
}

pub(crate) fn private_dns_warning_from(path: &Path) -> Option<String> {
    let file = open_readonly_nofollow(path).ok()?;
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
/// `fluxd check` (`docs/spec/control.md`: best-effort, never blocks or fails a gate).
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
/// `android.permission.BIND_VPN_SERVICE` across all `users` (`docs/spec/interaction.md`,
/// Decision 4A).
///
/// CLI `fluxd check` only — the daemon reactor never calls this. Runs at most
/// one bounded `cmd package query-services --user <id>` per active user under
/// a shared wall-clock budget and degrades silently on any spawn error,
/// non-zero exit, or timeout.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn query_vpn_service_packages(users: &[u32]) -> BTreeSet<(u32, String)> {
    let deadline = std::time::Instant::now() + VPN_QUERY_TOTAL_BUDGET;
    let mut found = BTreeSet::new();
    const ANDROID_CMD: &str = "/system/bin/cmd";
    let test_cmd = if cfg!(debug_assertions) {
        std::env::var_os("FLUX_TEST_CMD_PACKAGE")
    } else {
        None
    };
    if test_cmd.is_none() && !Path::new(ANDROID_CMD).is_file() {
        return found;
    }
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
                ANDROID_CMD,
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
    use std::time::Instant;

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

    let pidfd = crate::epoll::pidfd_open(child.id() as libc::pid_t).ok();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut eof = false;
    let mut truncated = false;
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
                        if n > room {
                            truncated = true;
                        }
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
                                if n > room {
                                    truncated = true;
                                }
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
                if let Some(ref pidfd) = pidfd {
                    let mut pfds = [
                        libc::pollfd {
                            fd: pidfd.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: if eof { -1 } else { stdout.as_raw_fd() },
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let _ = crate::epoll::poll_fds_until(&mut pfds, until);
                } else if eof {
                    std::thread::sleep(crate::limits::ENGINE_POLL_INTERVAL);
                } else {
                    let slice = until.min(Instant::now() + crate::limits::ENGINE_POLL_INTERVAL);
                    let _ = crate::epoll::wait_fd_until(stdout.as_raw_fd(), libc::POLLIN, slice);
                }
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
    // If output exceeded `MAX_VPN_QUERY_BYTES`, drop the trailing incomplete
    // line so a cut-off package name or UTF-8 sequence is never parsed.
    let bytes = if truncated {
        out.iter()
            .rposition(|&b| b == b'\n')
            .map_or(&[][..], |idx| &out[..=idx])
    } else {
        &out[..]
    };
    let text = String::from_utf8_lossy(bytes);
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
        assert_eq!(parse_user_id("00"), None);
        assert_eq!(parse_user_id("01"), None);
        assert_eq!(parse_user_id("010"), None);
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
        fs::create_dir_all(de.join("010")).unwrap();
        fs::create_dir_all(de.join("95")).unwrap();
        fs::create_dir_all(de.join("not-a-user")).unwrap();
        fs::create_dir_all(de.join("1000")).unwrap();
        fs::write(de.join("11"), b"regular file").unwrap();
        fs::create_dir_all(ce.join("10")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("does-not-exist"), de.join("77")).unwrap();

        let missing = root.join("nonexistent");
        assert_eq!(active_users_in(&[&de, &ce, &missing]), vec![0, 10, 95]);
        assert_eq!(active_users_in(&[&missing]), vec![0]);

        let sys_users = root.join("system_users");
        fs::create_dir_all(&sys_users).unwrap();
        fs::write(sys_users.join("95.xml"), b"<user id=\"95\"/>").unwrap();
        assert_eq!(
            active_users_in_with_system(&[&de, &ce], Some(&sys_users)),
            vec![0, 95]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn active_users_in_with_system_filters_orphans_leading_zeros_and_dangling_links() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "flux-users-sys-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        let users_dir = root.join("user_de");
        let sys_users = root.join("system_users");
        fs::create_dir_all(users_dir.join("00")).unwrap();
        fs::create_dir_all(users_dir.join("01")).unwrap();
        fs::create_dir_all(users_dir.join("55")).unwrap();
        fs::create_dir_all(users_dir.join("95")).unwrap();
        fs::create_dir_all(&sys_users).unwrap();
        // Deliberately omit `0.xml` and `55.xml`; user 0 is always kept.
        fs::write(sys_users.join("01.xml"), b"<user id=\"1\"/>").unwrap();
        fs::write(sys_users.join("95.xml"), b"<user id=\"95\"/>").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("missing-target"), users_dir.join("88")).unwrap();
            fs::write(sys_users.join("88.xml"), b"<user id=\"88\"/>").unwrap();
        }

        assert_eq!(
            active_users_in_with_system(&[&users_dir], Some(&sys_users)),
            vec![0, 95]
        );
        assert_eq!(active_users_in(&[&users_dir]), vec![0, 55, 95]);

        assert!(is_user_xml_name("0.xml"));
        assert!(is_user_xml_name("95.xml"));
        assert!(is_user_xml_name("999.xml"));
        for bad in [
            "00.xml",
            "01.xml",
            "1000.xml",
            "userlist.xml",
            "95.xml.tmp",
            "95",
        ] {
            assert!(!is_user_xml_name(bad), "{bad}");
        }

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
        assert_eq!(cache.inner.reads, 1);

        // 2. Unchanged file stat hits cache without re-reading.
        let idx = cache.index_from(&pkg_path).expect("cache hit");
        assert_eq!(idx.app_id("com.example.one"), Some(10100));
        assert_eq!(cache.inner.reads, 1);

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
        assert_eq!(cache.inner.reads, 2);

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
        assert_eq!(cache.inner.reads, 3);

        // 5. Invalid UTF-8 clears cached stamp and index so subsequent calls retry cleanly.
        fs::write(&pkg_path, [0xffu8, 0xfe, 0xfd]).unwrap();
        let err = cache
            .index_from(&pkg_path)
            .expect_err("invalid UTF-8 must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(cache.inner.stamp.is_none());
        assert!(cache.inner.value.is_none());

        // 6. Removal clears cache cleanly; recreating reloads cleanly.
        fs::remove_file(&pkg_path).unwrap();
        let err = cache
            .index_from(&pkg_path)
            .expect_err("removed file must fail");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(cache.inner.stamp.is_none());
        assert!(cache.inner.value.is_none());

        fs::write(
            &pkg_path,
            "com.example.three 10102 0 /data/user/0/com.example.three default 3003 0 0 1 @null\n",
        )
        .unwrap();
        let idx = cache.index_from(&pkg_path).expect("reload after recreate");
        assert_eq!(idx.app_id("com.example.three"), Some(10102));
        assert_eq!(cache.inner.reads, 4);

        let _ = fs::remove_dir_all(&root);
    }
}
