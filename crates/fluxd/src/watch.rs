//! Inotify watches (blueprint §11.1, §11.3, audit R04).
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

/// The watched object itself went away or was replaced.
const SELF_GONE: u32 = IN_MOVE_SELF | IN_DELETE_SELF | IN_IGNORED;

#[cfg(any(target_os = "linux", target_os = "android"))]
const MODULE_MASK: u32 = IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM | SELF_GONE;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CONFIG_MASK: u32 = IN_CLOSE_WRITE | MODULE_MASK;
/// On the file: written in place, or replaced. A file renamed over this one
/// changes this one's link count at once (`IN_ATTRIB`), and removes it
/// (`IN_DELETE_SELF`) as soon as nobody holds it open.
#[cfg(any(target_os = "linux", target_os = "android"))]
const PACKAGES_FILE_MASK: u32 = IN_CLOSE_WRITE | IN_ATTRIB | SELF_GONE;
/// On the parent, while the file is absent: only its arrival matters.
#[cfg(any(target_os = "linux", target_os = "android"))]
const PACKAGES_PARENT_MASK: u32 = IN_CREATE | IN_MOVED_TO | SELF_GONE;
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
    /// A watched directory was replaced or the watch was dropped; rebuild.
    Rebuild,
    /// Queue overflow: reread every authority from the parent directories.
    Overflow,
}

/// What `packages.list` is currently watched through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagesWatch {
    /// The file itself: nothing but a change to it wakes the daemon.
    File(i32),
    /// Its directory, because the file does not exist. Everything else
    /// created there wakes the daemon too, for as long as that lasts.
    Parent(i32),
    /// Neither exists.
    Absent,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl PackagesWatch {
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
pub fn classify_with_users(
    event: &WatchEvent,
    module_wd: i32,
    root_wd: i32,
    config_wd: i32,
    packages: PackagesWatch,
    packages_name: &str,
    user_wds: &[i32],
) -> Option<WatchAction> {
    if event.mask & IN_Q_OVERFLOW != 0 {
        return Some(WatchAction::Overflow);
    }
    match packages {
        // Written, replaced, moved away or removed: each means "read it
        // again", from wherever the path now leads.
        PackagesWatch::File(wd) if event.wd == wd => return Some(WatchAction::Policy),
        PackagesWatch::Parent(wd) if event.wd == wd => {
            let arrived = event.name == packages_name;
            return (arrived || event.mask & SELF_GONE != 0).then_some(WatchAction::Policy);
        }
        _ => {}
    }
    if user_wds.contains(&event.wd) {
        if event.mask & SELF_GONE != 0 {
            return Some(WatchAction::Rebuild);
        }
        return crate::packages::parse_user_id(&event.name).map(|_| WatchAction::Policy);
    }
    if event.wd != module_wd && event.wd != root_wd && event.wd != config_wd {
        // A watch that has since been replaced. Its last words are not news.
        return None;
    }
    if event.mask & SELF_GONE != 0 {
        return Some(WatchAction::Rebuild);
    }
    if event.wd == module_wd {
        if event.name == "disable" {
            return Some(WatchAction::Switch);
        }
        // In test layouts where module_dir == runtime_root, `module_wd == root_wd`.
        if root_wd == module_wd && event.name == "config" {
            return Some(WatchAction::Rebuild);
        }
        return None;
    }
    if event.wd == root_wd {
        if event.name == "config" {
            return Some(WatchAction::Rebuild);
        }
        return None;
    }
    // Filename does not decide the domain: generated-byte equality does.
    (!event.name.is_empty()).then_some(WatchAction::Config)
}

/// Owns the inotify fd and the current watch descriptors.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct WatchSet {
    fd: OwnedFd,
    module_wd: i32,
    root_wd: i32,
    config_wd: i32,
    packages_path: PathBuf,
    /// The last component of `packages_path`, as an event on its parent
    /// spells it.
    packages_name: String,
    packages: PackagesWatch,
    user_dirs: Vec<PathBuf>,
    user_wds: Vec<i32>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl WatchSet {
    /// Creates the fd and installs the initial watches.
    pub fn open(layout: &Layout) -> io::Result<Self> {
        Self::open_with(
            layout,
            &crate::packages::path(),
            crate::packages::user_dirs(),
        )
    }

    fn open_with(
        layout: &Layout,
        packages_path: &Path,
        user_dirs: Vec<PathBuf>,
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
            module_wd: -1,
            root_wd: -1,
            config_wd: -1,
            packages_path: packages_path.to_path_buf(),
            packages_name: packages_path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            packages: PackagesWatch::Absent,
            user_dirs,
            user_wds: Vec::new(),
        };
        set.rebuild(layout)?;
        Ok(set)
    }

    /// Epoll token fd.
    pub fn as_raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    /// Re-adds watches on the current inodes, removing stale descriptors and
    /// watching `RUNTIME_ROOT` so replacing `config/` never blinds the daemon.
    pub fn rebuild(&mut self, layout: &Layout) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let old_wds = [self.module_wd, self.root_wd, self.config_wd];

        let new_module_wd = add_watch(fd, layout.module_dir(), MODULE_MASK)?;
        let new_root_wd = if layout.root() == layout.module_dir() {
            new_module_wd
        } else {
            add_watch(fd, layout.root(), MODULE_MASK)?
        };
        // If `config/` was moved away mid-swap, keep `root_wd` armed so its
        // recreation triggers another rebuild instead of aborting `rebuild()`.
        let new_config_wd = match add_watch(fd, &layout.config_dir(), CONFIG_MASK) {
            Ok(wd) => wd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => -1,
            Err(err) => return Err(err),
        };

        let active = [new_module_wd, new_root_wd, new_config_wd];
        for old in old_wds {
            if old >= 0 && !active.contains(&old) {
                // SAFETY: removing a watch of this inotify instance; EINVAL is harmless.
                unsafe { libc::inotify_rm_watch(fd, old as _) };
            }
        }
        self.module_wd = new_module_wd;
        self.root_wd = new_root_wd;
        self.config_wd = new_config_wd;
        self.arm_packages();
        self.arm_user_dirs();
        Ok(())
    }

    fn arm_user_dirs(&mut self) {
        let fd = self.fd.as_raw_fd();
        let mut next = Vec::new();
        for dir in &self.user_dirs {
            if let Ok(wd) = add_watch(fd, dir, USERS_DIR_MASK) {
                if !next.contains(&wd) {
                    next.push(wd);
                }
            }
        }
        for old in &self.user_wds {
            if !next.contains(old) {
                // SAFETY: removing a watch of this inotify instance; EINVAL is harmless.
                unsafe { libc::inotify_rm_watch(fd, *old as _) };
            }
        }
        self.user_wds = next;
    }

    /// Points the package-list watch at whatever the path leads to now.
    ///
    /// Called before the file is read again, so a replacement that lands
    /// between the two is seen by the new watch rather than lost.
    fn arm_packages(&mut self) {
        let fd = self.fd.as_raw_fd();
        let next = match add_watch(fd, &self.packages_path, PACKAGES_FILE_MASK) {
            Ok(wd) => PackagesWatch::File(wd),
            Err(_) => self
                .packages_path
                .parent()
                .and_then(|parent| add_watch(fd, parent, PACKAGES_PARENT_MASK).ok())
                .map_or(PackagesWatch::Absent, PackagesWatch::Parent),
        };
        if let Some(old) = self.packages.wd().filter(|old| Some(*old) != next.wd()) {
            // SAFETY: removing a watch of this inotify instance. The kernel
            // has usually dropped it already, which is the EINVAL ignored
            // here. The descriptor's type differs between libcs, hence the
            // inferred cast.
            unsafe { libc::inotify_rm_watch(fd, old as _) };
        }
        self.packages = next;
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
            for event in parse_inotify(&buf[..n as usize]) {
                let action = classify_with_users(
                    &event,
                    self.module_wd,
                    self.root_wd,
                    self.config_wd,
                    self.packages,
                    &self.packages_name,
                    &self.user_wds,
                );
                let is_packages_event = self.packages.wd() == Some(event.wd);
                packages_changed |= is_packages_event && action == Some(WatchAction::Policy);
                actions.extend(action);
            }
            // Before the caller reads the file: a replacement landing in
            // between is then the new watch's to report.
            if packages_changed {
                self.arm_packages();
            }
        }
        Ok(actions)
    }

    #[cfg(test)]
    fn packages(&self) -> PackagesWatch {
        self.packages
    }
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
    while offset + EVENT_HEAD <= buf.len() {
        let wd = i32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap());
        let mask = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().unwrap());
        let name_len =
            u32::from_ne_bytes(buf[offset + 12..offset + 16].try_into().unwrap()) as usize;
        let name_end = (offset + EVENT_HEAD + name_len).min(buf.len());
        let name_bytes = &buf[offset + EVENT_HEAD..name_end];
        let name = name_bytes
            .split(|b| *b == 0)
            .next()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .unwrap_or_default();
        events.push(WatchEvent { wd, mask, name });
        offset += EVENT_HEAD + name_len;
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
