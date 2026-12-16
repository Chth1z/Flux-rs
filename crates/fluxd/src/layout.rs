//! Runtime directory layout, permissions and the single-instance lock.
//!
//! Implements blueprint §11.1 and §10.3. The lock is `flock(LOCK_EX|LOCK_NB)`
//! on a file the daemon holds open for its whole life, so it is released by the
//! kernel even on `SIGKILL` — there is no stale-lock recovery path to get wrong.
//!
//! The on/off switch is the presence of `disable` in the root manager's own
//! module directory (owner decision C9, `docs/spec/interaction.md` §27.1):
//! present = disabled, absent = enabled, any other metadata failure =
//! [`Presence::Unreadable`]. Unreadable MUST NOT be treated as enabled.

use flux_core::snapshot::Presence;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Reads at most `cap` bytes without following symlinks; the caller's parser
/// enforces its own limit, this only prevents an accidentally huge file from
/// being slurped whole.
pub(crate) fn read_capped(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let mut buf = Vec::new();
    file.take(cap as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Root of all runtime state (blueprint §1.1).
pub const RUNTIME_ROOT: &str = "/data/adb/flux-rs";

/// The root manager's module directory: where the `disable` switch and
/// `module.prop` live. This directory belongs to the manager — Flux writes
/// only those two files and never creates, moves or deletes it itself.
pub const MODULE_DIR: &str = "/data/adb/modules/flux-rs";

/// Environment override for the runtime root. A test hook only: it lets the
/// integration tests run a full daemon against a temp directory as an ordinary
/// user. Production (`service.sh`) never sets it.
pub const RUNTIME_ROOT_ENV: &str = "FLUX_RUNTIME_ROOT";

/// Environment override for the module directory. Same status as
/// [`RUNTIME_ROOT_ENV`]: a test hook so integration tests can own a writable
/// switch directory. Production never sets it.
pub const MODULE_DIR_ENV: &str = "FLUX_MODULE_DIR";

/// Environment override for the engine binary path. Same status as
/// [`RUNTIME_ROOT_ENV`]: a test hook, never set in production, where the
/// binary is the module-shipped `sing-box` next to `fluxd`.
pub const ENGINE_BIN_ENV: &str = "FLUX_ENGINE_BIN";

/// The runtime paths of one Flux instance. All accessors are pure path
/// arithmetic; only [`Layout::ensure`] and the lock/switch helpers touch the
/// filesystem.
#[derive(Debug, Clone)]
pub struct Layout {
    root: PathBuf,
    module_dir: PathBuf,
}

impl Layout {
    /// The production layout, honouring the [`RUNTIME_ROOT_ENV`] and
    /// [`MODULE_DIR_ENV`] test hooks.
    pub fn product() -> Self {
        let root = match std::env::var_os(RUNTIME_ROOT_ENV) {
            Some(root) if !root.is_empty() => PathBuf::from(root),
            _ => PathBuf::from(RUNTIME_ROOT),
        };
        let module_dir = match std::env::var_os(MODULE_DIR_ENV) {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => installed_module_dir(),
        };
        Self::at(root).with_module_dir(module_dir)
    }

    /// A layout rooted at an arbitrary directory, with the switch in that same
    /// directory (tests use temp dirs they own).
    pub fn at(root: PathBuf) -> Self {
        Self {
            module_dir: root.clone(),
            root,
        }
    }

    /// Points the switch and `module.prop` at the manager's module directory,
    /// which is a different tree from the runtime state root.
    pub fn with_module_dir(mut self, module_dir: PathBuf) -> Self {
        self.module_dir = module_dir;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The manager's module directory. Flux writes `disable` and the
    /// `description=` line of `module.prop` here and nothing else.
    pub fn module_dir(&self) -> &Path {
        &self.module_dir
    }

    /// The manager's `module.prop`, whose `description=` doubles as the live
    /// status readout in the manager's module list.
    pub fn module_prop(&self) -> PathBuf {
        self.module_dir.join("module.prop")
    }

    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    /// The switch file: present = disabled (C9, `docs/spec/interaction.md` §27.1). This is the
    /// manager's own module toggle, so the manager UI and `fluxd enable` /
    /// `fluxd disable` drive one file rather than two.
    pub fn disable_file(&self) -> PathBuf {
        self.module_dir.join("disable")
    }

    /// Single-instance reactor lock (blueprint §10.3).
    pub fn lock_path(&self) -> PathBuf {
        self.run_dir().join("daemon.lock")
    }

    /// Supervisor-lifetime lock held across reactor restarts and backoff sleeps
    /// so `stop` / `install` / `uninstall.sh` can never race a sleeping
    /// supervisor and get resurrected.
    pub fn supervisor_lock_path(&self) -> PathBuf {
        self.run_dir().join("supervisor.lock")
    }

    /// True when another process holds `daemon.lock`. Failure to inspect the
    /// lock is treated as held: `stop` must not claim success without proof
    /// the daemon is gone. Non-mutating: never creates, truncates, or writes
    /// the lock file.
    pub fn instance_lock_held(&self) -> bool {
        probe_lock_held(&self.lock_path())
    }

    /// True when a supervisor holds `supervisor.lock`. Non-mutating: never
    /// creates, truncates, or writes the lock file.
    pub fn supervisor_lock_held(&self) -> bool {
        probe_lock_held(&self.supervisor_lock_path())
    }

    /// Reads the recorded PID from `run/daemon.lock` without taking `flock`
    /// or modifying the file. Used only for diagnostic error messages when
    /// another process already holds `supervisor.lock`.
    pub fn read_daemon_lock_pid(&self) -> Option<String> {
        read_lock_pid_readonly(&self.lock_path())
    }

    /// Waits up to `budget` for both `supervisor.lock` and `daemon.lock` to be
    /// released (e.g., right after `Request::Stop` returned). Always checks
    /// `supervisor.lock` first so `daemon.lock` is never probed while a
    /// supervisor can still spawn a reactor.
    pub fn wait_locks_released(&self, budget: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + budget;
        loop {
            if !self.supervisor_lock_held() && !self.instance_lock_held() {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// Terminates a supervisor sleeping in reactor-restart backoff when the
    /// reactor's control socket is unreachable.
    ///
    /// Pins the candidate process with `pidfd_open(2)` **first** to prevent
    /// PID-reuse TOCTOU, then verifies that (1) the pinned process actually
    /// holds an open descriptor to our exact `supervisor.lock` `(dev, ino)`
    /// and (2) its `/proc/<pid>/exe` matches our binary or has basename
    /// `fluxd` / `fluxd (deleted)` (covering Magisk/KSU/APatch upgrades from
    /// `modules_update/flux-rs/bin/fluxd`), before sending `SIGTERM` through
    /// `pidfd_send_signal(2)`.
    pub fn stop_backoff_supervisor(&self, budget: std::time::Duration) {
        if !self.supervisor_lock_held() {
            return;
        }
        let lock_path = self.supervisor_lock_path();
        let Some(holder) = read_lock_pid_readonly(&lock_path) else {
            return;
        };
        let Ok(pid) = holder.parse::<i32>() else {
            return;
        };
        // SAFETY: getpid has no preconditions and cannot fail.
        let own_pid = unsafe { libc::getpid() };
        if pid <= 1 || pid == own_pid {
            return;
        }
        // 1. Pin process identity FIRST via pidfd_open(2).
        // SAFETY: pidfd_open(2) returns a new fd owned below.
        let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        if raw_pidfd < 0 {
            return;
        }
        use std::os::fd::{FromRawFd, OwnedFd, RawFd};
        // SAFETY: kernel returned a new owned pidfd.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as RawFd) };
        if pidfd_has_exited(pidfd.as_raw_fd()) {
            return;
        }

        // 2. Verify AFTER pinning pidfd that this process holds our exact
        //    `supervisor.lock` inode and is a `fluxd` binary.
        let Ok(lock_meta) = fs::symlink_metadata(&lock_path) else {
            return;
        };
        if !lock_meta.file_type().is_file() {
            return;
        }
        if !pid_holds_inode(pid, lock_meta.dev(), lock_meta.ino()) {
            return;
        }
        let Ok(holder_exe) = fs::read_link(format!("/proc/{pid}/exe")) else {
            return;
        };
        if !is_fluxd_exe(&holder_exe) {
            return;
        }
        if pidfd_has_exited(pidfd.as_raw_fd()) || !self.supervisor_lock_held() {
            return;
        }

        // 3. Signal the pinned pidfd directly.
        // SAFETY: pidfd is a valid open descriptor pinned to the verified supervisor.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                libc::SIGTERM,
                std::ptr::null::<libc::c_void>(),
                0u32,
            )
        };
        drop(pidfd);
        let _ = self.wait_locks_released(budget);
    }

    /// Control socket (blueprint §10.3).
    pub fn control_socket(&self) -> PathBuf {
        self.run_dir().join("control.sock")
    }

    pub fn flux_toml(&self) -> PathBuf {
        self.config_dir().join("flux.toml")
    }

    /// The user-owned sing-box template. The daemon only reads this path.
    pub fn template_json(&self) -> PathBuf {
        self.config_dir().join("template.json")
    }

    /// Root of persistent daemon and engine caches (`/data/adb/flux-rs/cache`).
    pub fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    /// Source-addressed raw response caches (§28.5).
    pub fn source_cache_dir(&self) -> PathBuf {
        self.cache_dir().join("sources")
    }

    pub fn source_cache(&self, source: &flux_core::subscription::RemoteSource) -> PathBuf {
        self.source_cache_dir().join(format!("{}.raw", source.id()))
    }

    pub fn engine_cache(&self) -> PathBuf {
        self.cache_dir().join("sing-box.db")
    }

    /// The daemon's own log. Appended by the daemon and the engine's captured
    /// stdout/stderr (blueprint §13.3); included in `bugreport`.
    pub fn log_file(&self) -> PathBuf {
        self.run_dir().join("fluxd.log")
    }

    /// Boot wrapper log written by `service.sh`.
    pub fn service_log(&self) -> PathBuf {
        self.run_dir().join("service.log")
    }

    /// The legacy per-generation engine config path (blueprint §11.1).
    #[allow(dead_code)]
    pub fn effective_path(&self, generation: u64) -> PathBuf {
        self.run_dir().join(format!("sing-box.{generation}.json"))
    }

    /// Makes the root, `run/` and `config/` exist as directories owned by this
    /// uid with mode 0700, and returns one line per repair it had to make so
    /// the caller can log it.
    ///
    /// The three directories are Flux's own (§11.1), so a drifted mode or owner
    /// is restored rather than reported as a fault — the same way the daemon
    /// rebuilds any other object it owns. What is refused is a symlink or a
    /// non-directory at one of the paths: that is somebody else's object where
    /// Flux's private directory has to be, and Flux never replaces or follows
    /// an object it cannot prove is its own (§23.1, verify-now ownership).
    pub fn ensure(&self) -> Result<Vec<String>, RootError> {
        Self::ensure_directories([
            self.root.clone(),
            self.run_dir(),
            self.config_dir(),
            self.cache_dir(),
        ])
    }

    pub fn ensure_source_cache(&self) -> io::Result<()> {
        Self::ensure_directories([self.source_cache_dir()])
            .map(|_| ())
            .map_err(|error| io::Error::other(error.to_string()))
    }

    fn ensure_directories(
        dirs: impl IntoIterator<Item = PathBuf>,
    ) -> Result<Vec<String>, RootError> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let own_uid = unsafe { libc::geteuid() };
        let mut repairs = Vec::new();
        for dir in dirs {
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => continue,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(RootError::Io { path: dir, error }),
            }
            let meta = fs::symlink_metadata(&dir).map_err(|error| RootError::Io {
                path: dir.clone(),
                error,
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RootError::NotADirectory(dir));
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o700 {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
                    RootError::Io {
                        path: dir.clone(),
                        error,
                    }
                })?;
                repairs.push(format!(
                    "{}: mode 0{mode:o} restored to 0700",
                    dir.display()
                ));
            }
            if meta.uid() != own_uid {
                std::os::unix::fs::chown(&dir, Some(own_uid), None).map_err(|error| {
                    RootError::Io {
                        path: dir.clone(),
                        error,
                    }
                })?;
                repairs.push(format!(
                    "{}: owner uid {} restored to {own_uid}",
                    dir.display(),
                    meta.uid()
                ));
            }
        }
        Ok(repairs)
    }

    /// Observation of the manager switch file (C9). Contents are never read.
    pub fn disable_presence(&self) -> Presence {
        match self.disable_file().symlink_metadata() {
            Ok(_) => Presence::Present,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Presence::Absent,
            Err(_) => Presence::Unreadable,
        }
    }

    /// Whether capture must not be requested from the switch.
    ///
    /// True for both a present `disable` file and an unreadable path. Only
    /// [`Presence::Absent`] permits capture (blueprint §11.1).
    pub fn disabled(&self) -> bool {
        !self.disable_presence().capture_permitted()
    }

    /// Creates the disable file (idempotent).
    pub fn set_disabled(&self) -> io::Result<()> {
        match fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(self.disable_file())
        {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Removes the disable file (idempotent).
    pub fn set_enabled(&self) -> io::Result<()> {
        match fs::remove_file(self.disable_file()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Deletes stale `run/sing-box.<u64>.json` files. Only called at
    /// cold start, after the daemon has confirmed it has no live child of its
    /// own (blueprint §11.1): the daemon just started, so any such file is a
    /// leftover from a previous instance. Strict match only — anything else in
    /// `run/` is not ours to delete.
    pub fn clean_stale_effective(&self) -> io::Result<Vec<PathBuf>> {
        let mut removed = Vec::new();
        let entries = match fs::read_dir(self.run_dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(removed),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if !is_effective_name(&name) {
                continue;
            }
            let meta = fs::symlink_metadata(entry.path())?;
            // Production runs as root; host tests run as their own euid. A
            // symlink or foreign-owned lookalike is never ours to remove.
            // SAFETY: geteuid has no preconditions and cannot fail.
            let own_uid = unsafe { libc::geteuid() };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != own_uid {
                continue;
            }
            let path = entry.path();
            fs::remove_file(&path)?;
            removed.push(path);
        }
        Ok(removed)
    }

    /// Removes stale PID-tagged atomic-replace temporary files left behind by a
    /// crashed process (`.<name>.flux.<pid>.tmp`) across Flux's owned
    /// directories. Strictly skips symlinks, foreign-owned files, and temps
    /// belonging to a still-live PID.
    pub fn clean_stale_atomic_temps(&self) -> io::Result<Vec<PathBuf>> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let own_uid = unsafe { libc::geteuid() };
        let mut removed = Vec::new();
        for dir in [
            self.run_dir(),
            self.source_cache_dir(),
            self.config_dir(),
            self.module_dir.clone(),
        ] {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for entry in entries {
                let entry = entry?;
                let Some(pid) = stale_atomic_temp_pid(&entry.file_name()) else {
                    continue;
                };
                if Path::new(&format!("/proc/{pid}")).exists() {
                    continue;
                }
                let path = entry.path();
                let meta = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != own_uid {
                    continue;
                }
                if fs::remove_file(&path).is_ok() {
                    removed.push(path);
                }
            }
        }
        Ok(removed)
    }

    /// The engine binary: the module ships `sing-box` next to `fluxd`
    /// (blueprint §13.1); tests override via [`ENGINE_BIN_ENV`].
    pub fn engine_binary(&self) -> PathBuf {
        if let Some(bin) = std::env::var_os(ENGINE_BIN_ENV) {
            if !bin.is_empty() {
                return PathBuf::from(bin);
            }
        }
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf));
        match exe_dir {
            Some(dir) => dir.join("sing-box"),
            None => PathBuf::from("sing-box"),
        }
    }
}

/// The module directory Flux is actually installed in.
///
/// Derived from the running binary (`<module>/bin/fluxd`) rather than hardcoded
/// so a renamed or side-loaded module still watches its own switch. Falls back
/// to [`MODULE_DIR`], which makes a wrong deployment fail loudly at the inotify
/// watch instead of silently watching a directory nobody writes.
fn installed_module_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| {
            let bin = exe.parent()?;
            (bin.file_name() == Some(OsStr::new("bin")))
                .then(|| bin.parent().map(Path::to_path_buf))?
        })
        .unwrap_or_else(|| PathBuf::from(MODULE_DIR))
}

/// Matches PID-tagged atomic temporary files created by [`write_atomic`]
/// (`".<name>.flux.<pid>.tmp"`), returning the parsed PID.
fn stale_atomic_temp_pid(name: &OsStr) -> Option<u32> {
    let name = name.to_str()?;
    let rest = name.strip_prefix('.')?;
    let trimmed = rest.strip_suffix(".tmp")?;
    let (_, pid_str) = trimmed.rsplit_once(".flux.")?;
    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid_str.parse::<u32>().ok().filter(|&pid| pid > 0)
}

/// Strictly `sing-box.<u64>.json` or `check-<u64>.json`.
fn is_effective_name(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let middle = name
        .strip_prefix("sing-box.")
        .and_then(|rest| rest.strip_suffix(".json"))
        .or_else(|| {
            name.strip_prefix("check-")
                .and_then(|rest| rest.strip_suffix(".json"))
        });
    let Some(middle) = middle else {
        return false;
    };
    !middle.is_empty()
        && middle.bytes().all(|b| b.is_ascii_digit())
        && middle.parse::<u64>().is_ok()
}

/// Why the state root cannot be used at all (§23.1). Both variants are
/// terminal for this convergence round; neither is repaired.
#[derive(Debug)]
pub enum RootError {
    /// A symlink or a non-directory sits where one of Flux's private
    /// directories must be. It is not Flux's object, so it is left alone.
    NotADirectory(PathBuf),
    /// The directory could not be created, inspected or restored.
    Io { path: PathBuf, error: io::Error },
}

impl RootError {
    /// The stable `last_error` token of §24.2.
    pub fn token(&self) -> String {
        match self {
            RootError::NotADirectory(path) => {
                format!("runtime_dir_type:{} expected directory", path.display())
            }
            RootError::Io { path, error } => format!(
                "runtime_dir_unusable:{}:{}",
                path.display(),
                error
                    .raw_os_error()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| format!("{:?}", error.kind()))
            ),
        }
    }
}

impl std::fmt::Display for RootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RootError::NotADirectory(path) => write!(
                f,
                "{} is a symlink or not a directory; Flux needs a private directory there and will not replace what it finds",
                path.display()
            ),
            RootError::Io { path, error } => {
                write!(f, "cannot set up {}: {error}", path.display())
            }
        }
    }
}

/// Why the single-instance lock could not be taken.
#[derive(Debug)]
pub enum LockError {
    /// Another daemon holds the lock. The contained string is the holder's
    /// recorded pid, when readable.
    Held(Option<String>),
    /// Filesystem error opening or locking.
    Io(io::Error),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Held(Some(pid)) => {
                write!(
                    f,
                    "another fluxd instance is already running (pid {pid} per run/daemon.lock)"
                )
            }
            LockError::Held(None) => write!(
                f,
                "another fluxd instance is already running (run/daemon.lock is held)"
            ),
            LockError::Io(e) => write!(f, "cannot take run/daemon.lock: {e}"),
        }
    }
}

/// The held single-instance lock. Dropping it (or dying, even by `SIGKILL`)
/// releases the `flock`; the file itself is never deleted.
#[derive(Debug)]
pub struct InstanceLock {
    /// Held purely for its open file description: the flock lives and dies
    /// with it. Nothing ever reads it back.
    _file: fs::File,
}

impl InstanceLock {
    /// Takes `flock(LOCK_EX|LOCK_NB)` on `run/daemon.lock`. On contention the
    /// second instance must exit immediately without touching anything — no
    /// socket unlink, no object cleanup (blueprint §10.3, §23.1).
    pub fn acquire(layout: &Layout) -> Result<Self, LockError> {
        Self::acquire_at(&layout.lock_path())
    }

    /// Takes `flock(LOCK_EX|LOCK_NB)` on `run/supervisor.lock` so at most one
    /// supervisor process tree can run (and `stop`/`install` can synchronize
    /// with a supervisor sleeping in reactor-restart backoff).
    pub fn acquire_supervisor(layout: &Layout) -> Result<Self, LockError> {
        Self::acquire_at(&layout.supervisor_lock_path())
    }

    fn acquire_at(path: &Path) -> Result<Self, LockError> {
        use std::io::{Read, Seek, Write};

        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)
            .map_err(LockError::Io)?;

        // SAFETY: flock on a valid owned fd; LOCK_NB makes it non-blocking.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                let mut holder = String::new();
                let _ = file.read_to_string(&mut holder);
                let holder = holder.trim().to_string();
                return Err(LockError::Held((!holder.is_empty()).then_some(holder)));
            }
            return Err(LockError::Io(err));
        }

        // Record our pid for the readable rejection message of a later second
        // instance. Best effort; the lock itself is the authority.
        let _ = file.set_len(0);
        let _ = file.rewind();
        // SAFETY: getpid has no preconditions and cannot fail.
        let pid = unsafe { libc::getpid() };
        let _ = writeln!(file, "{pid}");
        let _ = file.flush();

        Ok(Self { _file: file })
    }
}

/// Non-mutating lock probe: opens `path` read-only (`O_NOFOLLOW | O_CLOEXEC`),
/// never creates or truncates the file, returns `false` on `NotFound`, and
/// tests `flock(LOCK_EX | LOCK_NB)` (dropping immediately when unlocked).
/// Any non-`NotFound` error is treated conservatively as held.
fn probe_lock_held(path: &Path) -> bool {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    // SAFETY: `flock(2)` on a valid owned fd; non-blocking probe only.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    rc != 0
}

/// Reads the PID text from a lock file without acquiring `flock` or mutating
/// the file.
fn read_lock_pid_readonly(path: &Path) -> Option<String> {
    use std::io::Read;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let mut raw = String::new();
    file.take(64).read_to_string(&mut raw).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()))
        .then(|| trimmed.to_string())
}

fn pidfd_has_exited(pidfd: std::os::fd::RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd: pidfd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid 1-element struct for zero-timeout poll(2).
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    rc > 0 && (pfd.revents & libc::POLLIN) != 0
}

/// Verifies that `pid` currently holds an open file descriptor referring to
/// `(dev, ino)` (proving ownership of our exact `supervisor.lock` file).
fn pid_holds_inode(pid: i32, dev: u64, ino: u64) -> bool {
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(meta) = fs::metadata(entry.path()) else {
            continue;
        };
        if meta.dev() == dev && meta.ino() == ino {
            return true;
        }
    }
    false
}

/// Returns `true` if `exe` resolves to our own binary or a `fluxd` binary
/// (including `fluxd (deleted)` after an in-place module replacement, or a
/// different module directory during Magisk/KernelSU/APatch upgrade from
/// `modules_update/flux-rs/bin/fluxd`).
fn is_fluxd_exe(exe: &Path) -> bool {
    if let Ok(own_exe) = std::env::current_exe().and_then(fs::canonicalize) {
        if exe == own_exe {
            return true;
        }
    }
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name == "fluxd" || name == "fluxd (deleted)"
}

/// Atomic same-directory replacement using a PID-tagged temporary file
/// (`.<name>.flux.<pid>.tmp`) so concurrent writers never collide, readers
/// never observe half-written files, and failed writes leave the target intact.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32, sync_dir: bool) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    // SAFETY: getpid has no preconditions and cannot fail.
    let pid = unsafe { libc::getpid() };
    let tmp = dir.join(format!(
        ".{}.flux.{pid}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("raw")
    ));
    let result = (|| -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(mode)
            .open(&tmp)?;
        // Enforce exact mode via fchmod so process umask (e.g. 0077) cannot
        // silently strip group/world read bits from `module.prop` (0644).
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        if sync_dir {
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Durable private (`0600` + directory `fsync`) same-directory replacement,
/// shared by accepted caches and installation.
pub fn write_private_replace(path: &Path, data: &[u8]) -> io::Result<()> {
    write_atomic(path, data, 0o600, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_layout(tag: &str) -> Layout {
        let mut dir = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        let pid = unsafe { libc::getpid() };
        dir.push(format!("flux-layout-{tag}-{pid}"));
        let _ = fs::remove_dir_all(&dir);
        Layout::at(dir)
    }

    #[test]
    fn ensure_creates_private_directories() {
        let layout = tmp_layout("ensure");
        layout.ensure().expect("create");
        assert_eq!(
            layout.template_json(),
            layout.config_dir().join("template.json")
        );
        assert_eq!(layout.log_file(), layout.run_dir().join("fluxd.log"));
        assert_eq!(layout.service_log(), layout.run_dir().join("service.log"));
        assert_eq!(layout.cache_dir(), layout.root().join("cache"));
        assert_eq!(
            layout.source_cache_dir(),
            layout.cache_dir().join("sources")
        );
        assert_eq!(
            layout.engine_cache(),
            layout.cache_dir().join("sing-box.db")
        );
        assert!(!layout.root().join("backups").exists());
        assert!(layout.ensure().expect("idempotent").is_empty());
        for dir in [
            layout.root().to_path_buf(),
            layout.run_dir(),
            layout.config_dir(),
            layout.cache_dir(),
        ] {
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{dir:?}");
        }
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn drifted_mode_is_restored_and_reported() {
        let layout = tmp_layout("mode");
        layout.ensure().expect("create");
        fs::set_permissions(layout.root(), fs::Permissions::from_mode(0o755)).unwrap();
        let repairs = layout.ensure().expect("the root is ours to repair");
        assert_eq!(repairs.len(), 1, "{repairs:?}");
        assert!(
            repairs[0].ends_with("mode 0755 restored to 0700"),
            "{repairs:?}"
        );
        let mode = fs::metadata(layout.root()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        // A second pass finds nothing to do.
        assert!(layout.ensure().expect("clean").is_empty());
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn a_symlink_where_a_directory_belongs_is_refused_not_replaced() {
        let layout = tmp_layout("symlink");
        fs::create_dir_all(layout.root()).unwrap();
        let elsewhere = layout.root().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, layout.run_dir()).unwrap();
        match layout.ensure() {
            Err(RootError::NotADirectory(path)) => {
                assert_eq!(path, layout.run_dir());
                let error = RootError::NotADirectory(path);
                assert!(error.token().starts_with("runtime_dir_type:"), "{error}");
            }
            other => panic!("a symlink must be refused, got {other:?}"),
        }
        // Still a symlink: nothing was unlinked or followed.
        assert!(fs::symlink_metadata(layout.run_dir())
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn second_lock_is_rejected_with_the_holder_pid() {
        let layout = tmp_layout("lock");
        layout.ensure().expect("create");

        let first = InstanceLock::acquire(&layout).expect("first lock");
        assert!(layout.instance_lock_held());
        // flock is per open file description, so a second open of the same
        // path conflicts even inside one process.
        match InstanceLock::acquire(&layout) {
            Err(LockError::Held(Some(pid))) => {
                // SAFETY: getpid has no preconditions and cannot fail.
                let own = unsafe { libc::getpid() };
                assert_eq!(pid, own.to_string());
            }
            other => panic!("expected Held with pid, got {other:?}"),
        }
        drop(first);
        assert!(!layout.instance_lock_held());
        // Released on drop: a fresh acquire succeeds.
        InstanceLock::acquire(&layout).expect("re-acquire after drop");
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn disable_file_is_the_switch_and_is_idempotent() {
        let layout = tmp_layout("switch");
        layout.ensure().expect("create");
        assert!(!layout.disabled());
        layout.set_disabled().unwrap();
        layout.set_disabled().unwrap();
        assert!(layout.disabled());
        layout.set_enabled().unwrap();
        layout.set_enabled().unwrap();
        assert!(!layout.disabled());
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn unreadable_disable_is_not_treated_as_enabled() {
        let layout = tmp_layout("switch-unreadable");
        layout.ensure().expect("create");
        assert_eq!(layout.disable_presence(), Presence::Absent);
        // Root can still search a 000 directory it owns, so the EACCES path
        // is only asserted for an unprivileged uid.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            fs::remove_dir_all(layout.root()).unwrap();
            return;
        }
        fs::set_permissions(layout.root(), fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(layout.disable_presence(), Presence::Unreadable);
        assert!(layout.disabled(), "Unreadable must not collapse to enabled");
        fs::set_permissions(layout.root(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn stale_effective_cleanup_is_strict() {
        let layout = tmp_layout("stale");
        layout.ensure().expect("create");
        let run = layout.run_dir();
        for name in ["sing-box.7.json", "sing-box.18446744073709551615.json"] {
            fs::write(run.join(name), b"{}").unwrap();
        }
        // Decoys that must survive: wrong shapes and non-u64 numbers.
        for name in [
            "sing-box.x.json",
            "sing-box..json",
            "sing-box.7.json.bak",
            "sing-box.99999999999999999999.json", // > u64::MAX
            "effective-sing-box.7.json",
            "other.json",
            "daemon.lock",
        ] {
            fs::write(run.join(name), b"keep").unwrap();
        }
        let removed = layout.clean_stale_effective().unwrap();
        assert_eq!(removed.len(), 2);
        assert!(!run.join("sing-box.7.json").exists());
        for name in [
            "sing-box.x.json",
            "sing-box..json",
            "sing-box.7.json.bak",
            "sing-box.99999999999999999999.json",
            "effective-sing-box.7.json",
            "other.json",
            "daemon.lock",
        ] {
            assert!(run.join(name).exists(), "{name} must survive");
        }
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn effective_name_matcher_is_exact() {
        assert!(is_effective_name(OsStr::new("sing-box.1.json")));
        assert!(is_effective_name(OsStr::new("sing-box.0.json")));
        assert!(!is_effective_name(OsStr::new("sing-box.-1.json")));
        assert!(!is_effective_name(OsStr::new("sing-box.1.json2")));
        assert!(!is_effective_name(OsStr::new("sing-box.json")));
        assert!(!is_effective_name(OsStr::new("Sing-box.1.json")));
        assert!(!is_effective_name(OsStr::new("effective-sing-box.1.json")));
    }

    #[test]
    fn probe_lock_held_does_not_create_or_clobber_lock_file() {
        let layout = tmp_layout("lock-probe");
        layout.ensure().expect("create");
        assert!(!layout.lock_path().exists());
        assert!(!layout.instance_lock_held());
        assert!(
            !layout.lock_path().exists(),
            "probing an absent lock file must never create it"
        );

        fs::write(layout.lock_path(), "4242\n").unwrap();
        assert!(!layout.instance_lock_held());
        assert_eq!(
            layout.read_daemon_lock_pid().as_deref(),
            Some("4242"),
            "non-mutating probe must never truncate or overwrite existing lock contents"
        );
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn is_fluxd_exe_matches_upgrade_and_deleted_paths() {
        assert!(is_fluxd_exe(Path::new(
            "/data/adb/modules/flux-rs/bin/fluxd"
        )));
        assert!(is_fluxd_exe(Path::new(
            "/data/adb/modules/flux_rs/bin/fluxd"
        )));
        assert!(is_fluxd_exe(Path::new(
            "/data/adb/modules/flux-rs/bin/fluxd (deleted)"
        )));
        assert!(!is_fluxd_exe(Path::new("/system/bin/sh")));
        assert!(!is_fluxd_exe(Path::new(
            "/data/adb/modules/flux-rs/bin/sing-box"
        )));
    }

    #[test]
    fn read_capped_caps_length_and_refuses_symlinks() {
        let layout = tmp_layout("read-capped");
        layout.ensure().expect("create");
        let file = layout.run_dir().join("data.bin");
        fs::write(&file, b"0123456789").unwrap();
        assert_eq!(read_capped(&file, 4).unwrap(), b"0123");
        assert_eq!(read_capped(&file, 32).unwrap(), b"0123456789");

        let link = layout.run_dir().join("link.bin");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let err = read_capped(&link, 32).expect_err("symlink must be rejected");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        fs::remove_dir_all(layout.root()).unwrap();
    }

    #[test]
    fn write_atomic_and_stale_temp_cleanup_preserve_live_files_and_remove_dead_temps() {
        let layout = tmp_layout("atomic-clean");
        layout.ensure().expect("create");
        let target = layout.run_dir().join("sample.txt");
        write_atomic(&target, b"hello", 0o644, true).expect("write_atomic");
        assert_eq!(fs::read(&target).unwrap(), b"hello");

        // Dead PID temp (u32::MAX cannot exist in /proc) must be removed;
        // live own PID temp and normal files must survive.
        let dead_tmp = layout.run_dir().join(".sample.txt.flux.4294967295.tmp");
        let live_tmp = layout
            .run_dir()
            .join(format!(".sample.txt.flux.{}.tmp", std::process::id()));
        fs::write(&dead_tmp, b"old").unwrap();
        fs::write(&live_tmp, b"active").unwrap();

        let removed = layout.clean_stale_atomic_temps().expect("clean");
        assert!(!dead_tmp.exists(), "dead PID temp must be cleaned");
        assert!(live_tmp.exists(), "live PID temp must not be removed");
        assert!(target.exists());
        assert_eq!(removed.len(), 1);
        fs::remove_dir_all(layout.root()).unwrap();
    }
}
