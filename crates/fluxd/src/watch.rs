//! Inotify watches (`docs/spec/control.md`, audit R04).
//!
//! Flux's own directories are watched as directories: the module directory
//! for the switch, `config/` for everything the user edits. `MOVE_SELF` /
//! `DELETE_SELF` / `IN_IGNORED` on one of them rebuild the watches rather
//! than following a replaced inode. Overflow marks every authority dirty so
//! the next convergence rereads them all.
//!
//! `packages.list` is different, because its directory is not Flux's: Android
//! writes dozens of unrelated files into `/data/system`, and a watch on that
//! directory wakes the daemon for each of them. So the file itself is
//! watched. Android replaces it by renaming a new file over it, which the
//! watched inode reports as its own removal; every event on the file
//! therefore re-arms the watch on the path before the caller reads the file
//! again. Only while the file does not exist is its parent watched, which is
//! how its arrival is seen.

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::io;

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::unix::ffi::OsStrExt;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::layout::Layout;

/// Linux `IN_ATTRIB`.
pub const IN_ATTRIB: u32 = 0x0000_0004;
/// Linux `IN_CLOSE_WRITE`.
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
/// Linux `IN_MOVED_FROM`.
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
/// Linux `IN_MOVED_TO`.
pub const IN_MOVED_TO: u32 = 0x0000_0080;
/// Linux `IN_CREATE`.
pub const IN_CREATE: u32 = 0x0000_0100;
/// Linux `IN_DELETE`.
pub const IN_DELETE: u32 = 0x0000_0200;
/// Linux `IN_DELETE_SELF`.
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
/// Linux `IN_MOVE_SELF`.
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
/// Linux `IN_Q_OVERFLOW`.
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
/// Linux `IN_IGNORED`.
pub const IN_IGNORED: u32 = 0x0000_8000;
/// Linux `IN_MASK_ADD` (OR mask into an existing watch on the same inode).
#[cfg(any(target_os = "linux", target_os = "android"))]
const IN_MASK_ADD: u32 = 0x2000_0000;

/// The watched object itself went away or was replaced.
const SELF_GONE: u32 = IN_MOVE_SELF | IN_DELETE_SELF | IN_IGNORED;
/// Events on a parent directory indicating a watched file arrived.
const FILE_ARRIVAL_MASK: u32 = IN_CREATE | IN_MOVED_TO;

#[cfg(any(target_os = "linux", target_os = "android"))]
const MODULE_MASK: u32 = IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM | SELF_GONE;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CONFIG_MASK: u32 = IN_CLOSE_WRITE | MODULE_MASK;
/// On a watched foreign file (`packages.list`, `settings_global.xml`): written
/// in place, or replaced. A file renamed over this one changes its link count
/// at once (`IN_ATTRIB`), and removes it (`IN_DELETE_SELF`) once nobody holds
/// it open.
#[cfg(any(target_os = "linux", target_os = "android"))]
const FILE_WATCH_MASK: u32 = IN_CLOSE_WRITE | IN_ATTRIB | SELF_GONE;
/// On the parent while a watched foreign file is absent: only its arrival matters.
#[cfg(any(target_os = "linux", target_os = "android"))]
const FILE_PARENT_MASK: u32 = FILE_ARRIVAL_MASK | SELF_GONE;
/// On `/data/user_de` and `/data/user`: only top-level user directory creation,
/// removal or rename matters (subdirectories are not watched, so idle wakeup
/// rate is zero).
#[cfg(any(target_os = "linux", target_os = "android"))]
const USERS_DIR_MASK: u32 = IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM | SELF_GONE;

/// One parsed `inotify_event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    /// Watch descriptor.
    pub wd: i32,
    /// Event mask.
    pub mask: u32,
    /// Optional child name, without a trailing NUL.
    pub name: String,
}

/// Interest decoded from one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchAction {
    /// The manager `disable` file appeared or disappeared.
    Switch,
    /// A file under `config/` changed; policy and engine both recompute.
    Config,
    /// `packages.list` changed, appeared or was replaced.
    Policy,
    /// `settings_global.xml` changed; refresh Private DNS warning only.
    PrivateDns,
    /// A watched directory was replaced or the watch was dropped; rebuild.
    Rebuild,
    /// Queue overflow: reread every authority from the parent directories.
    Overflow,
}

/// Aggregated flags decoded from one inotify drain.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WatchEvents {
    /// The manager `disable` file appeared or disappeared.
    pub switch: bool,
    /// A file under `config/` changed; policy and engine both recompute.
    pub config: bool,
    /// `packages.list` or a numeric user directory changed.
    pub policy: bool,
    /// `settings_global.xml` changed; refresh Private DNS warning only.
    pub private_dns: bool,
    /// A watched directory was replaced or the watch was dropped; rebuild.
    pub rebuild: bool,
    /// Queue overflow: reread every authority from the parent directories.
    pub overflow: bool,
}

impl WatchEvents {
    /// Summarises decoded [`WatchAction`] values into boolean flags.
    #[allow(dead_code)]
    pub fn from_actions(actions: &[WatchAction]) -> Self {
        let mut out = Self::default();
        for &action in actions {
            match action {
                WatchAction::Switch => out.switch = true,
                WatchAction::Config => out.config = true,
                WatchAction::Policy => out.policy = true,
                WatchAction::PrivateDns => out.private_dns = true,
                WatchAction::Rebuild => out.rebuild = true,
                WatchAction::Overflow => out.overflow = true,
            }
        }
        out
    }
}

/// What a watched foreign file (`packages.list` or `settings_global.xml`) is
/// currently watched through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileWatch {
    /// The file itself: nothing but a change to it wakes the daemon.
    File(i32),
    /// Its directory, because the file does not exist. Everything else
    /// created there wakes the daemon too, for as long as that lasts.
    Parent(i32),
    /// Neither exists.
    Absent,
}

#[cfg(test)]
pub type PackagesWatch = FileWatch;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl FileWatch {
    fn wd(self) -> Option<i32> {
        match self {
            Self::File(wd) | Self::Parent(wd) => Some(wd),
            Self::Absent => None,
        }
    }
}

/// Maps one inotify event onto a [`WatchAction`].
///
/// `packages_name` is the file name of the package list, which is what an
/// event on its parent is compared with.
#[cfg(test)]
pub fn classify(
    event: &WatchEvent,
    module_wd: i32,
    root_wd: i32,
    config_wd: i32,
    packages: PackagesWatch,
    packages_name: &str,
) -> Option<WatchAction> {
    classify_with_users(
        event,
        module_wd,
        root_wd,
        config_wd,
        packages,
        packages_name,
        &[],
    )
}

/// Maps one inotify event onto a [`WatchAction`], including watches on Android
/// per-user root directories (`/data/user_de`, `/data/user`).
#[cfg(test)]
pub fn classify_with_users(
    event: &WatchEvent,
    module_wd: i32,
    root_wd: i32,
    config_wd: i32,
    packages: PackagesWatch,
    packages_name: &str,
    user_wds: &[i32],
) -> Option<WatchAction> {
    classify_all(
        event,
        -1,
        "",
        module_wd,
        root_wd,
        config_wd,
        packages,
        packages_name,
        user_wds,
        FileWatch::Absent,
        "",
        -1,
    )
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
#[allow(clippy::too_many_arguments)]
fn classify_all(
    event: &WatchEvent,
    module_parent_wd: i32,
    module_name: &str,
    module_wd: i32,
    root_wd: i32,
    config_wd: i32,
    packages: FileWatch,
    packages_name: &str,
    user_wds: &[i32],
    settings: FileWatch,
    settings_name: &str,
    system_users_wd: i32,
) -> Option<WatchAction> {
    if event.mask & IN_Q_OVERFLOW != 0 {
        return Some(WatchAction::Overflow);
    }
    match packages {
        // Written, replaced, moved away or removed: each means "read it
        // again", from wherever the path now leads.
        FileWatch::File(wd) if event.wd == wd => return Some(WatchAction::Policy),
        FileWatch::Parent(wd)
            if event.wd == wd && (event.name == packages_name || event.mask & SELF_GONE != 0) =>
        {
            return Some(WatchAction::Policy);
        }
        _ => {}
    }
    match settings {
        FileWatch::File(wd) if event.wd == wd => return Some(WatchAction::PrivateDns),
        FileWatch::Parent(wd) if event.wd == wd => {
            if event.mask & SELF_GONE != 0 {
                return Some(WatchAction::Rebuild);
            }
            if !settings_name.is_empty()
                && event.name == settings_name
                && event.mask & FILE_ARRIVAL_MASK != 0
            {
                return Some(WatchAction::PrivateDns);
            }
        }
        _ => {}
    }
    if module_parent_wd >= 0 && event.wd == module_parent_wd {
        if event.mask & SELF_GONE != 0 {
            return Some(WatchAction::Rebuild);
        }
        if !module_name.is_empty() && event.name == module_name {
            return Some(WatchAction::Rebuild);
        }
    }
    if user_wds.contains(&event.wd) {
        if event.mask & SELF_GONE != 0 {
            return Some(WatchAction::Rebuild);
        }
        if crate::packages::parse_user_id(&event.name).is_some() {
            return Some(WatchAction::Policy);
        }
    }
    if system_users_wd >= 0 && event.wd == system_users_wd {
        if event.mask & SELF_GONE != 0 {
            return Some(WatchAction::Rebuild);
        }
        if crate::packages::is_user_xml_name(&event.name) {
            return Some(WatchAction::Policy);
        }
    }
    if event.wd != module_wd && event.wd != root_wd && event.wd != config_wd {
        // A watch that has since been replaced, or an unrelated sibling.
        return None;
    }
    if event.mask & SELF_GONE != 0 {
        return Some(WatchAction::Rebuild);
    }
    if event.wd == module_wd && event.name == "disable" {
        return Some(WatchAction::Switch);
    }
    if event.wd == root_wd && event.name == "config" {
        return Some(WatchAction::Rebuild);
    }
    if event.wd == config_wd {
        // Filename does not decide the domain: generated-byte equality does.
        return (!event.name.is_empty()).then_some(WatchAction::Config);
    }
    None
}

/// Owns the inotify fd and the current watch descriptors.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct WatchSet {
    fd: OwnedFd,
    module_parent_wd: i32,
    module_name: String,
    module_wd: i32,
    root_wd: i32,
    config_wd: i32,
    packages_path: PathBuf,
    /// The last component of `packages_path`, as an event on its parent
    /// spells it.
    packages_name: String,
    packages: FileWatch,
    user_dirs: Vec<PathBuf>,
    user_wds: Vec<i32>,
    settings_path: PathBuf,
    settings_name: String,
    settings: FileWatch,
    system_users_dir: PathBuf,
    system_users_wd: i32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl WatchSet {
    /// Creates the fd and installs the initial watches.
    pub fn open(layout: &Layout) -> io::Result<Self> {
        Self::open_with_paths(
            layout,
            &crate::packages::path(),
            crate::packages::user_dirs(),
            &crate::packages::settings_global_path(),
            Path::new(crate::packages::SYSTEM_USERS_DIR),
        )
    }

    #[cfg(test)]
    fn open_with(
        layout: &Layout,
        packages_path: &Path,
        user_dirs: Vec<PathBuf>,
    ) -> io::Result<Self> {
        Self::open_with_settings(
            layout,
            packages_path,
            user_dirs,
            Path::new(crate::packages::SETTINGS_GLOBAL_PATH),
        )
    }

    #[cfg(test)]
    fn open_with_settings(
        layout: &Layout,
        packages_path: &Path,
        user_dirs: Vec<PathBuf>,
        settings_path: &Path,
    ) -> io::Result<Self> {
        Self::open_with_paths(
            layout,
            packages_path,
            user_dirs,
            settings_path,
            Path::new(crate::packages::SYSTEM_USERS_DIR),
        )
    }

    fn open_with_paths(
        layout: &Layout,
        packages_path: &Path,
        user_dirs: Vec<PathBuf>,
        settings_path: &Path,
        system_users_dir: &Path,
    ) -> io::Result<Self> {
        // SAFETY: inotify_init1; the fd is owned immediately.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just returned by the kernel.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut set = Self {
            fd,
            module_parent_wd: -1,
            module_name: file_name_string(layout.module_dir()),
            module_wd: -1,
            root_wd: -1,
            config_wd: -1,
            packages_path: packages_path.to_path_buf(),
            packages_name: file_name_string(packages_path),
            packages: FileWatch::Absent,
            user_dirs,
            user_wds: Vec::new(),
            settings_path: settings_path.to_path_buf(),
            settings_name: file_name_string(settings_path),
            settings: FileWatch::Absent,
            system_users_dir: system_users_dir.to_path_buf(),
            system_users_wd: -1,
        };
        set.rebuild_inner(layout, false)?;
        Ok(set)
    }

    /// Epoll token fd.
    pub fn as_raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    /// Re-adds watches on the current inodes, removing stale descriptors and
    /// watching both `RUNTIME_ROOT` and `module_dir().parent()` so replacing
    /// `config/` or `module_dir` never blinds the daemon.
    pub fn rebuild(&mut self, layout: &Layout) -> io::Result<()> {
        self.rebuild_inner(layout, true)
    }

    fn rebuild_inner(&mut self, layout: &Layout, allow_missing_module: bool) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let mut old_wds = vec![
            self.module_parent_wd,
            self.module_wd,
            self.root_wd,
            self.config_wd,
            self.system_users_wd,
        ];
        if let Some(wd) = self.packages.wd() {
            old_wds.push(wd);
        }
        if let Some(wd) = self.settings.wd() {
            old_wds.push(wd);
        }
        old_wds.extend_from_slice(&self.user_wds);

        let mut added = Vec::new();
        let cleanup_added = |wds: &[i32]| {
            for &wd in wds {
                if wd >= 0 && !old_wds.contains(&wd) {
                    // SAFETY: removing a watch newly added to this inotify instance; EINVAL is harmless.
                    unsafe { libc::inotify_rm_watch(fd, wd as _) };
                }
            }
        };

        let module_name = file_name_string(layout.module_dir());
        let new_module_parent_wd = if module_name.is_empty() {
            -1
        } else {
            layout
                .module_dir()
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .and_then(|parent| add_watch(fd, parent, MODULE_MASK).ok())
                .unwrap_or(-1)
        };
        added.push(new_module_parent_wd);
        // If `module_dir` was moved away mid-swap, keep `module_parent_wd`
        // armed so its recreation triggers another rebuild instead of leaving
        // `module_wd` stuck on the dead inode.
        let new_module_wd = match add_watch(fd, layout.module_dir(), MODULE_MASK) {
            Ok(wd) => wd,
            Err(err)
                if allow_missing_module
                    && err.kind() == io::ErrorKind::NotFound
                    && new_module_parent_wd >= 0 =>
            {
                -1
            }
            Err(err) => {
                cleanup_added(&added);
                return Err(err);
            }
        };
        added.push(new_module_wd);
        let new_root_wd = if layout.root() == layout.module_dir() {
            new_module_wd
        } else {
            match add_watch(fd, layout.root(), MODULE_MASK | IN_MASK_ADD) {
                Ok(wd) => wd,
                Err(err) => {
                    cleanup_added(&added);
                    return Err(err);
                }
            }
        };
        added.push(new_root_wd);
        // If `config/` was moved away mid-swap, keep `root_wd` armed so its
        // recreation triggers another rebuild instead of aborting `rebuild()`.
        let new_config_wd = match add_watch(fd, &layout.config_dir(), CONFIG_MASK | IN_MASK_ADD) {
            Ok(wd) => wd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => -1,
            Err(err) => {
                cleanup_added(&added);
                return Err(err);
            }
        };

        self.module_name = module_name;
        self.module_parent_wd = new_module_parent_wd;
        self.module_wd = new_module_wd;
        self.root_wd = new_root_wd;
        self.config_wd = new_config_wd;
        self.arm_packages();
        self.arm_user_dirs();
        self.arm_settings();
        self.arm_system_users();

        for old in old_wds {
            if old >= 0 && !self.wd_in_use(old) {
                // SAFETY: removing a watch of this inotify instance; EINVAL is harmless.
                unsafe { libc::inotify_rm_watch(fd, old as _) };
            }
        }
        Ok(())
    }

    fn wd_in_use(&self, wd: i32) -> bool {
        wd == self.module_parent_wd
            || wd == self.module_wd
            || wd == self.root_wd
            || wd == self.config_wd
            || self.settings.wd() == Some(wd)
            || wd == self.system_users_wd
            || self.packages.wd() == Some(wd)
            || self.user_wds.contains(&wd)
    }

    fn arm_system_users(&mut self) {
        let fd = self.fd.as_raw_fd();
        let next = if self.system_users_dir.is_dir() {
            add_watch(fd, &self.system_users_dir, USERS_DIR_MASK | IN_MASK_ADD).unwrap_or(-1)
        } else {
            -1
        };
        let old = self.system_users_wd;
        self.system_users_wd = next;
        if old >= 0 && old != next && !self.wd_in_use(old) {
            // SAFETY: removing a watch of this inotify instance; EINVAL is harmless.
            unsafe { libc::inotify_rm_watch(fd, old as _) };
        }
    }

    fn arm_settings(&mut self) {
        self.arm_file(true);
    }

    fn arm_user_dirs(&mut self) {
        let fd = self.fd.as_raw_fd();
        let mut next = Vec::new();
        for dir in &self.user_dirs {
            if let Ok(wd) = add_watch(fd, dir, USERS_DIR_MASK | IN_MASK_ADD) {
                if !next.contains(&wd) {
                    next.push(wd);
                }
            }
        }
        let previous = std::mem::replace(&mut self.user_wds, next);
        for old in previous {
            if old >= 0 && !self.wd_in_use(old) {
                // SAFETY: removing a watch of this inotify instance; EINVAL is harmless.
                unsafe { libc::inotify_rm_watch(fd, old as _) };
            }
        }
    }

    /// Points the package-list watch at whatever the path leads to now.
    ///
    /// Called before the file is read again, so a replacement that lands
    /// between the two is seen by the new watch rather than lost.
    fn arm_packages(&mut self) {
        self.arm_file(false);
    }

    /// Race-free watch arming for a foreign file (`packages.list` or
    /// `settings_global.xml`): watches the file itself when present, otherwise
    /// installs a watch on its parent and retries the file once so a creation
    /// landing in the gap is never missed.
    fn arm_file(&mut self, is_settings: bool) {
        let fd = self.fd.as_raw_fd();
        let path = if is_settings {
            self.settings_path.as_path()
        } else {
            self.packages_path.as_path()
        };
        let next = match add_watch(fd, path, FILE_WATCH_MASK | IN_MASK_ADD) {
            Ok(wd) => FileWatch::File(wd),
            Err(_) => match path
                .parent()
                .and_then(|parent| add_watch(fd, parent, FILE_PARENT_MASK | IN_MASK_ADD).ok())
            {
                Some(parent_wd) => match add_watch(fd, path, FILE_WATCH_MASK | IN_MASK_ADD) {
                    Ok(file_wd) => {
                        if file_wd != parent_wd && !self.wd_in_use(parent_wd) {
                            // SAFETY: removing a parent watch newly added during the race retry; EINVAL is harmless.
                            unsafe { libc::inotify_rm_watch(fd, parent_wd as _) };
                        }
                        FileWatch::File(file_wd)
                    }
                    Err(_) => FileWatch::Parent(parent_wd),
                },
                None => FileWatch::Absent,
            },
        };
        let slot = if is_settings {
            &mut self.settings
        } else {
            &mut self.packages
        };
        let old = slot.wd();
        *slot = next;
        if let Some(old) = old.filter(|old| Some(*old) != next.wd() && !self.wd_in_use(*old)) {
            // SAFETY: removing a watch of this inotify instance. The kernel
            // has usually dropped it already, which is the EINVAL ignored
            // here. The descriptor's type differs between libcs, hence the
            // inferred cast.
            unsafe { libc::inotify_rm_watch(fd, old as _) };
        }
    }

    /// Drain the current inotify queue into decoded actions.
    pub fn drain(&mut self) -> io::Result<Vec<WatchAction>> {
        let mut buf = [0u8; 4096];
        let mut actions = Vec::new();
        loop {
            // SAFETY: buf is valid for its length; the fd is non-blocking.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                break;
            }
            let mut packages_changed = false;
            let mut settings_changed = false;
            for event in parse_inotify(&buf[..n as usize]) {
                let action = classify_all(
                    &event,
                    self.module_parent_wd,
                    &self.module_name,
                    self.module_wd,
                    self.root_wd,
                    self.config_wd,
                    self.packages,
                    &self.packages_name,
                    &self.user_wds,
                    self.settings,
                    &self.settings_name,
                    self.system_users_wd,
                );
                packages_changed |=
                    self.packages.wd() == Some(event.wd) && action == Some(WatchAction::Policy);
                settings_changed |=
                    self.settings.wd() == Some(event.wd) && action == Some(WatchAction::PrivateDns);
                actions.extend(action);
            }
            // Before the caller reads the file: a replacement landing in
            // between is then the new watch's to report.
            if packages_changed {
                self.arm_packages();
            }
            if settings_changed {
                self.arm_settings();
            }
        }
        Ok(actions)
    }

    /// Drain the current inotify queue into aggregated [`WatchEvents`] flags.
    #[allow(dead_code)]
    pub fn drain_events(&mut self) -> io::Result<WatchEvents> {
        self.drain()
            .map(|actions| WatchEvents::from_actions(&actions))
    }

    #[cfg(test)]
    fn packages(&self) -> FileWatch {
        self.packages
    }

    #[cfg(test)]
    fn settings(&self) -> FileWatch {
        self.settings
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn file_name_string(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn add_watch(fd: i32, path: &Path, mask: u32) -> io::Result<i32> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    // SAFETY: valid fd and NUL-terminated path.
    let wd = unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) };
    if wd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(wd)
}

fn parse_inotify(buf: &[u8]) -> Vec<WatchEvent> {
    let mut events = Vec::new();
    let mut offset = 0usize;
    const EVENT_HEAD: usize = 16; // sizeof(inotify_event) without name, on 64-bit
    while buf.len().saturating_sub(offset) >= EVENT_HEAD {
        let wd = i32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        let mask = u32::from_ne_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]);
        let name_len = u32::from_ne_bytes([
            buf[offset + 12],
            buf[offset + 13],
            buf[offset + 14],
            buf[offset + 15],
        ]) as usize;
        let next = offset.saturating_add(EVENT_HEAD).saturating_add(name_len);
        let name_end = next.min(buf.len());
        let name_bytes = &buf[offset + EVENT_HEAD..name_end];
        let name = name_bytes
            .split(|b| *b == 0)
            .next()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .unwrap_or_default();
        events.push(WatchEvent { wd, mask, name });
        if next <= offset {
            break;
        }
        offset = next;
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "packages.list";

    fn event(wd: i32, mask: u32, name: &str) -> WatchEvent {
        WatchEvent {
            wd,
            mask,
            name: name.to_string(),
        }
    }

    fn classify_without_packages(event: &WatchEvent) -> Option<WatchAction> {
        classify(event, 1, 10, 2, PackagesWatch::Absent, LIST)
    }

    #[test]
    fn overflow_wins() {
        assert_eq!(
            classify_without_packages(&event(1, IN_Q_OVERFLOW | IN_CREATE, "disable")),
            Some(WatchAction::Overflow)
        );
    }

    #[test]
    fn move_self_rebuilds() {
        for mask in [IN_MOVE_SELF, IN_DELETE_SELF, IN_IGNORED] {
            assert_eq!(
                classify_without_packages(&event(2, mask, "")),
                Some(WatchAction::Rebuild)
            );
        }
    }

    #[test]
    fn disable_file_is_the_switch() {
        assert_eq!(
            classify_without_packages(&event(1, IN_CREATE, "disable")),
            Some(WatchAction::Switch)
        );
        assert_eq!(
            classify_without_packages(&event(1, IN_DELETE, "other")),
            None
        );
    }

    #[test]
    fn config_directory_replacement_rebuilds_via_runtime_root_not_module_dir() {
        for mask in [IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE] {
            // Distinct module_dir (wd 1) no longer hosts `config/`: ignored.
            assert_eq!(classify_without_packages(&event(1, mask, "config")), None);
            // Runtime root (wd 10) hosts `config/`: triggers Rebuild.
            assert_eq!(
                classify_without_packages(&event(10, mask, "config")),
                Some(WatchAction::Rebuild)
            );
        }
    }

    #[test]
    fn config_child_dirties_engine_and_policy_together() {
        assert_eq!(
            classify_without_packages(&event(2, IN_CLOSE_WRITE, "flux.toml")),
            Some(WatchAction::Config)
        );
    }

    #[test]
    fn every_event_on_the_package_list_itself_is_policy() {
        let watching = PackagesWatch::File(3);
        // Written in place, replaced by a rename, and the watch dying with
        // the replaced inode.
        for mask in [IN_CLOSE_WRITE, IN_ATTRIB, IN_DELETE_SELF, IN_IGNORED] {
            assert_eq!(
                classify(&event(3, mask, ""), 1, 10, 2, watching, LIST),
                Some(WatchAction::Policy)
            );
        }
    }

    #[test]
    fn only_the_package_list_arriving_matters_while_its_parent_is_watched() {
        let watching = PackagesWatch::Parent(3);
        assert_eq!(
            classify(&event(3, IN_MOVED_TO, LIST), 1, 10, 2, watching, LIST),
            Some(WatchAction::Policy)
        );
        assert_eq!(
            classify(&event(3, IN_CREATE, LIST), 1, 10, 2, watching, LIST),
            Some(WatchAction::Policy)
        );
        assert_eq!(
            classify(
                &event(3, IN_MOVED_TO, "notification_policy.xml"),
                1,
                10,
                2,
                watching,
                LIST
            ),
            None
        );
        // The directory itself going away: look again.
        assert_eq!(
            classify(&event(3, IN_DELETE_SELF, ""), 1, 10, 2, watching, LIST),
            Some(WatchAction::Policy)
        );
    }

    #[test]
    fn a_watch_that_was_replaced_has_nothing_left_to_say() {
        // The package list moved from wd 3 to wd 4; the kernel then reports
        // the old watch gone. That is not a reason to rebuild anything.
        assert_eq!(
            classify(
                &event(3, IN_IGNORED, ""),
                1,
                10,
                2,
                PackagesWatch::File(4),
                LIST
            ),
            None
        );
    }

    #[test]
    fn numeric_user_dir_events_trigger_policy_and_ignore_non_numeric() {
        assert_eq!(
            classify_with_users(
                &event(9, IN_CREATE, "95"),
                1,
                10,
                2,
                PackagesWatch::Absent,
                LIST,
                &[9]
            ),
            Some(WatchAction::Policy)
        );
        assert_eq!(
            classify_with_users(
                &event(9, IN_DELETE, "10"),
                1,
                10,
                2,
                PackagesWatch::Absent,
                LIST,
                &[9]
            ),
            Some(WatchAction::Policy)
        );
        assert_eq!(
            classify_with_users(
                &event(9, IN_CREATE, ".tmp"),
                1,
                10,
                2,
                PackagesWatch::Absent,
                LIST,
                &[9]
            ),
            None
        );
        assert_eq!(
            classify_with_users(
                &event(9, IN_CREATE, "1000"),
                1,
                10,
                2,
                PackagesWatch::Absent,
                LIST,
                &[9]
            ),
            None
        );
        assert_eq!(
            classify_with_users(
                &event(9, IN_DELETE_SELF, ""),
                1,
                10,
                2,
                PackagesWatch::Absent,
                LIST,
                &[9]
            ),
            Some(WatchAction::Rebuild)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod on_a_real_filesystem {
        use super::super::*;
        use crate::layout::Layout;
        use std::fs;

        struct Fixture {
            root: PathBuf,
            layout: Layout,
            list: PathBuf,
            user_de: PathBuf,
        }

        impl Fixture {
            fn new(name: &str) -> Self {
                let root =
                    std::env::temp_dir().join(format!("flux-watch-{name}-{}", std::process::id()));
                let _ = fs::remove_dir_all(&root);
                // A directory Flux does not own, with neighbours in it.
                let system = root.join("system");
                fs::create_dir_all(&system).expect("system dir");
                let user_de = root.join("user_de");
                fs::create_dir_all(&user_de).expect("user_de dir");
                let layout = Layout::at(root.join("state"));
                layout.ensure().expect("layout");
                Self {
                    list: system.join("packages.list"),
                    user_de,
                    root,
                    layout,
                }
            }

            /// How Android writes the list: a new file renamed over it.
            fn replace_list(&self, content: &str) {
                let temporary = self.list.with_extension("list.tmp");
                fs::write(&temporary, content).expect("write temporary");
                fs::rename(&temporary, &self.list).expect("rename over");
            }

            fn neighbour_is_written(&self) {
                let neighbour = self.list.with_file_name("notification_policy.xml");
                let temporary = neighbour.with_extension("xml.new");
                fs::write(&temporary, "x").expect("write neighbour");
                fs::rename(&temporary, &neighbour).expect("rename neighbour");
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.root);
            }
        }

        #[test]
        fn watchset_open_and_rebuild_on_a_layout() {
            let fixture = Fixture::new("open");
            let mut set = WatchSet::open(&fixture.layout).expect("inotify");
            set.rebuild(&fixture.layout).expect("rebuild");
        }

        #[test]
        fn replacing_config_directory_in_separate_runtime_root_rearms_watches() {
            let fixture = Fixture::new("cfg-swap");
            let module_dir = fixture.root.join("module");
            fs::create_dir_all(&module_dir).expect("module dir");
            let layout = fixture.layout.clone().with_module_dir(module_dir);
            let mut set =
                WatchSet::open_with(&layout, &fixture.list, vec![fixture.user_de.clone()])
                    .expect("inotify");

            // Simulate backup/restore swapping `config/` out and creating a new one.
            let moved = layout.root().join("config.old");
            fs::rename(layout.config_dir(), &moved).expect("move config out");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Rebuild));
            // Rebuilding while `config/` is momentarily absent must not fail.
            set.rebuild(&layout).expect("rebuild during absent config");

            fs::create_dir(layout.config_dir()).expect("recreate config");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Rebuild));
            set.rebuild(&layout).expect("rebuild after recreate");

            fs::write(layout.flux_toml(), b"[apps]\n").expect("write new config");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Config));
        }

        #[test]
        fn neighbours_of_the_package_list_do_not_wake_the_daemon() {
            let fixture = Fixture::new("neighbours");
            fs::write(&fixture.list, "a 10001\n").expect("seed");
            let mut set = WatchSet::open_with(
                &fixture.layout,
                &fixture.list,
                vec![fixture.user_de.clone()],
            )
            .expect("inotify");
            assert!(matches!(set.packages(), PackagesWatch::File(_)));

            fixture.neighbour_is_written();
            assert!(
                poll_readable(set.as_raw_fd(), 200).is_none(),
                "an unrelated file made the inotify fd readable"
            );
            assert!(set.drain().expect("drain").is_empty());
        }

        #[test]
        fn a_replaced_package_list_is_seen_and_followed() {
            let fixture = Fixture::new("replace");
            fs::write(&fixture.list, "a 10001\n").expect("seed");
            let mut set = WatchSet::open_with(
                &fixture.layout,
                &fixture.list,
                vec![fixture.user_de.clone()],
            )
            .expect("inotify");
            let PackagesWatch::File(first) = set.packages() else {
                panic!("the file exists and must be watched itself");
            };

            for round in 0..3 {
                fixture.replace_list(&format!("a 10001\nb 1000{round}\n"));
                assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
                assert!(
                    set.drain().expect("drain").contains(&WatchAction::Policy),
                    "replacement {round} went unnoticed"
                );
                // The watch moved to the file that is there now.
                let PackagesWatch::File(current) = set.packages() else {
                    panic!("the replacement must be watched as a file");
                };
                assert_ne!(current, first, "still watching the replaced inode");
            }

            // Written in place, as an OEM might.
            fs::write(&fixture.list, "a 10001\nc 10009\n").expect("rewrite");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Policy));
        }

        #[test]
        fn an_absent_package_list_is_awaited_through_its_parent() {
            let fixture = Fixture::new("absent");
            let mut set = WatchSet::open_with(
                &fixture.layout,
                &fixture.list,
                vec![fixture.user_de.clone()],
            )
            .expect("inotify");
            assert!(matches!(set.packages(), PackagesWatch::Parent(_)));

            // A neighbour arriving is not the list arriving.
            fixture.neighbour_is_written();
            let _ = poll_readable(set.as_raw_fd(), 200);
            assert!(set.drain().expect("drain").is_empty());
            assert!(matches!(set.packages(), PackagesWatch::Parent(_)));

            fixture.replace_list("a 10001\n");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Policy));
            assert!(matches!(set.packages(), PackagesWatch::File(_)));

            // And it going away again puts the parent back.
            fs::remove_file(&fixture.list).expect("remove");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Policy));
            assert!(matches!(set.packages(), PackagesWatch::Parent(_)));
        }

        #[test]
        fn user_directory_creation_and_removal_trigger_policy_without_subfile_noise() {
            let fixture = Fixture::new("users");
            fs::write(&fixture.list, "a 10001\n").expect("seed");
            let user0 = fixture.user_de.join("0");
            fs::create_dir_all(&user0).expect("user 0");
            let mut set = WatchSet::open_with(
                &fixture.layout,
                &fixture.list,
                vec![fixture.user_de.clone()],
            )
            .expect("inotify");

            // Activity inside an existing user dir must never wake the daemon.
            fs::write(user0.join("pkg.tmp"), b"noise").expect("write inside user 0");
            assert!(
                poll_readable(set.as_raw_fd(), 200).is_none(),
                "writes inside an existing user directory woke the daemon"
            );

            // Adding a profile (e.g. Dual Apps 95) triggers a policy refresh.
            let user95 = fixture.user_de.join("95");
            fs::create_dir(&user95).expect("create user 95");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Policy));

            // Removing it also triggers a policy refresh.
            fs::remove_dir(&user95).expect("remove user 95");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Policy));
        }

        #[test]
        fn replacing_module_directory_rearms_watches_via_parent() {
            let fixture = Fixture::new("mod-swap");
            let modules_root = fixture.root.join("modules");
            let module_dir = modules_root.join("flux-rs");
            fs::create_dir_all(&module_dir).expect("module dir");
            let layout = fixture.layout.clone().with_module_dir(module_dir.clone());
            let mut set = WatchSet::open_with(&layout, &fixture.list, vec![]).expect("inotify");

            let moved = modules_root.join("flux-rs.old");
            fs::rename(&module_dir, &moved).expect("move module out");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Rebuild));
            set.rebuild(&layout)
                .expect("rebuild during absent module_dir");

            fs::create_dir(&module_dir).expect("recreate module dir");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Rebuild));
            set.rebuild(&layout).expect("rebuild after recreate");

            fs::write(layout.disable_file(), b"").expect("create disable");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain_events().expect("drain_events").switch);
        }

        #[test]
        fn settings_global_xml_sets_private_dns_without_neighbor_noise() {
            let fixture = Fixture::new("settings");
            let settings_dir = fixture.root.join("users0");
            fs::create_dir_all(&settings_dir).expect("settings dir");
            let settings_path = settings_dir.join("settings_global.xml");
            let mut set = WatchSet::open_with_settings(
                &fixture.layout,
                &fixture.list,
                vec![],
                &settings_path,
            )
            .expect("inotify");

            fs::write(settings_dir.join("other.xml"), b"x").expect("other");
            let _ = poll_readable(set.as_raw_fd(), 150);
            assert_eq!(set.drain_events().expect("drain"), WatchEvents::default());

            let tmp = settings_dir.join("settings_global.xml.tmp");
            fs::write(&tmp, b"<settings/>").expect("tmp");
            fs::rename(&tmp, &settings_path).expect("rename");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            let events = set.drain_events().expect("drain");
            assert!(events.private_dns);
            assert!(!events.config && !events.policy && !events.switch);
            assert!(matches!(set.settings(), FileWatch::File(_)));

            // Once `settings_global.xml` exists, unrelated sibling writes must
            // not even wake the inotify descriptor.
            fs::write(settings_dir.join("other2.xml"), b"y").expect("other2");
            assert!(
                poll_readable(set.as_raw_fd(), 150).is_none(),
                "neighbor write woke inotify while settings_global.xml exists"
            );
        }

        #[test]
        fn system_users_xml_events_trigger_policy_without_unrelated_noise() {
            let fixture = Fixture::new("sys-users");
            let sys_users = fixture.root.join("system_users");
            fs::create_dir_all(&sys_users).expect("sys_users dir");
            let mut set = WatchSet::open_with_paths(
                &fixture.layout,
                &fixture.list,
                vec![],
                &fixture.root.join("absent/settings_global.xml"),
                &sys_users,
            )
            .expect("inotify");

            fs::write(sys_users.join("userlist.xml"), b"<users/>").expect("userlist");
            fs::write(sys_users.join("00.xml"), b"<user/>").expect("leading zero");
            let _ = poll_readable(set.as_raw_fd(), 150);
            assert_eq!(set.drain_events().expect("drain"), WatchEvents::default());

            let xml = sys_users.join("95.xml");
            fs::write(&xml, b"<user id=\"95\"/>").expect("create 95.xml");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Policy));

            fs::remove_file(&xml).expect("remove 95.xml");
            assert!(poll_readable(set.as_raw_fd(), 2_000).is_some());
            assert!(set.drain().expect("drain").contains(&WatchAction::Policy));
        }

        /// Waits for `fd` to become readable. `None` on timeout.
        fn poll_readable(fd: i32, timeout_ms: i32) -> Option<()> {
            let mut poll_fd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one initialised pollfd for the duration of the call.
            let ready = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
            (ready > 0).then_some(())
        }
    }

    #[test]
    fn parse_inotify_reads_a_named_event() {
        let mut buf = vec![0u8; 16 + 8];
        buf[0..4].copy_from_slice(&7i32.to_ne_bytes());
        buf[4..8].copy_from_slice(&IN_CREATE.to_ne_bytes());
        buf[12..16].copy_from_slice(&8u32.to_ne_bytes());
        buf[16..23].copy_from_slice(b"disable");
        let events = parse_inotify(&buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].wd, 7);
        assert_eq!(events[0].name, "disable");
        assert_eq!(events[0].mask, IN_CREATE);
    }
}
