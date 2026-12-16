//! Isolated kernel capability probe (Decision 1A & B1+, `docs/spec/dataplane.md`).
//!
//! 1. Runs BPF map/program/link, TAP anchor creation and rtnetlink rule/route
//!    writes inside a disposable thread network namespace (`unshare(CLONE_NEWNET)`)
//!    so `init_net` is never mutated.
//! 2. Forks a minimal async-signal-safe child so parent `pidfd_open(2)` +
//!    `pidfd_getfd(2)` crosses thread-group boundaries and genuinely exercises
//!    `security_ptrace_access_check()` / SELinux / OEM LSM hooks.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use flux_core::admission::{
    Family, Op, PortRange, Prefix, Route, Rule, RuleAction, UidRange, Verdict, ANSWER_METRIC,
    DNS_PORT, END_RULE_PRIORITY, FLOOR_METRIC, LOOKUP_TABLE, LOOKUP_TCP_PRIORITY,
    LOOKUP_UDP_PRIORITY, SKIP_RULE_PRIORITY, TABLE, TCP, TRAFFIC_TCP_PRIORITY,
    TRAFFIC_UDP_PRIORITY, UDP, UID_RULE_PRIORITY,
};

use crate::listeners::SYS_PIDFD_GETFD;
use crate::netlink::Rtnl;

use super::anchor::Anchor;
use super::steer::Steer;
use super::{errno_name, op_name, DataplaneError};

/// Non-fatal diagnostics returned by [`super::Manager::probe`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeReport {
    pub warnings: Vec<String>,
}

/// Runs the BPF + TAP anchor + rtnetlink capability probe inside a private
/// thread network namespace (`unshare(CLONE_NEWNET)`), falling back cleanly
/// without mutating `init_net` when `unshare` is refused.
pub(super) fn probe_in_isolated_netns() -> Result<ProbeReport, DataplaneError> {
    let handle = std::thread::Builder::new()
        .name("flux-probe".to_string())
        .spawn(|| -> Result<ProbeReport, DataplaneError> {
            // SAFETY: `unshare(CLONE_NEWNET)` detaches only this spawned
            // thread's network namespace; the thread exits immediately on
            // return, letting the kernel destroy the private netns.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0 {
                let _steer = Steer::start()?;
                let anchor = Anchor::open()
                    .map_err(|error| DataplaneError::io("anchor_unavailable", error))?;
                let mut rtnl =
                    Rtnl::open().map_err(|error| DataplaneError::io("rtnetlink", error))?;
                for op in dispatcher_probe_ops(Family::V4, anchor.ifindex) {
                    rtnl.apply(op)
                        .map_err(|error| DataplaneError::io(op_name(&op), error))?;
                }
                // Best-effort dual-stack IPv6 FIB + fib6_rules probe; ignore
                // EAFNOSUPPORT on kernels built without IPv6.
                for op in dispatcher_probe_ops(Family::V6, anchor.ifindex) {
                    match rtnl.apply(op) {
                        Ok(()) => {}
                        Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
                            break;
                        }
                        Err(error) => {
                            return Err(DataplaneError::io(op_name(&op), error));
                        }
                    }
                }
                return Ok(ProbeReport::default());
            }

            let unshare_err = io::Error::last_os_error();
            let errno = unshare_err
                .raw_os_error()
                .map(errno_name)
                .unwrap_or_else(|| format!("{:?}", unshare_err.kind()));
            Steer::load().map(drop)?;
            probe_tun_device_openable()?;
            Ok(ProbeReport {
                warnings: vec![format!(
                    "probe_unshare_denied: unshare(CLONE_NEWNET) refused ({errno}); \
                     skipped isolated attach, anchor ioctl, and policy-rule checks"
                )],
            })
        })
        .map_err(|error| DataplaneError::io("probe_thread", error))?;

    handle.join().unwrap_or_else(|_| {
        Err(DataplaneError::new(
            "probe_panic",
            "isolated dataplane probe thread panicked",
        ))
    })
}

fn probe_tun_device_openable() -> Result<(), DataplaneError> {
    let mut last_error: Option<io::Error> = None;
    for path in ["/dev/tun", "/dev/net/tun"] {
        match fs::OpenOptions::new().read(true).write(true).open(path) {
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    match last_error {
        Some(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(DataplaneError::io("anchor_unavailable", error))
        }
        _ => Err(DataplaneError::new(
            "anchor_unavailable",
            "neither /dev/tun nor /dev/net/tun exists; the kernel has no TUN/TAP driver",
        )),
    }
}

fn pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid 2-element array for `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just created by the kernel.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

struct ChildReaper {
    pid: libc::pid_t,
    reaped: bool,
}

impl ChildReaper {
    fn wait(&mut self) {
        if self.reaped {
            return;
        }
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: `self.pid` is a child created by this process.
            let rc = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            if rc >= 0 {
                self.reaped = true;
                return;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                self.reaped = true;
                return;
            }
        }
    }
}

impl Drop for ChildReaper {
    fn drop(&mut self) {
        if !self.reaped {
            // SAFETY: `self.pid` is still an unreaped child of this process.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
            }
            self.wait();
        }
    }
}

/// Exercises `pidfd_open(2)` + `pidfd_getfd(2)` across two distinct
/// processes so `same_thread_group()` is false and the kernel's
/// `security_ptrace_access_check()` / SELinux / OEM LSM hooks actually run.
///
/// The forked child uses only async-signal-safe raw syscalls and `_exit`
/// (zero heap allocations or locks), so this is safe even in a
/// multi-threaded daemon.
pub(super) fn probe_pidfd_getfd_cross_process() -> Result<(), DataplaneError> {
    let (ready_read, ready_write) =
        pipe_cloexec().map_err(|error| DataplaneError::io("pidfd_probe_pipe", error))?;
    let (hold_read, hold_write) =
        pipe_cloexec().map_err(|error| DataplaneError::io("pidfd_probe_pipe", error))?;

    let rr = ready_read.as_raw_fd();
    let rw = ready_write.as_raw_fd();
    let hr = hold_read.as_raw_fd();
    let hw = hold_write.as_raw_fd();

    // SAFETY: `getpid` has no preconditions.
    let parent_pid = unsafe { libc::getpid() };

    // SAFETY: the child branch performs only async-signal-safe syscalls
    // (`prctl`, `getppid`, `close`, `socket`, `write`, `read`, `_exit`) and
    // never returns into Rust destructors or the allocator.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(DataplaneError::io(
            "pidfd_probe_fork",
            io::Error::last_os_error(),
        ));
    }
    if pid == 0 {
        // SAFETY: inside the freshly forked child; every call below is an
        // async-signal-safe raw syscall ending in `_exit`.
        unsafe {
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0,
            );
            if libc::getppid() != parent_pid {
                libc::_exit(1);
            }
            libc::close(rr);
            libc::close(hw);
            let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            let msg: i32 = if sock >= 0 {
                sock
            } else {
                -io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO)
            };
            let bytes = msg.to_ne_bytes();
            let mut written = 0usize;
            while written < bytes.len() {
                let n = libc::write(rw, bytes[written..].as_ptr().cast(), bytes.len() - written);
                if n > 0 {
                    written += n as usize;
                } else if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                } else {
                    break;
                }
            }
            let mut byte = 0u8;
            loop {
                let n = libc::read(hr, (&mut byte as *mut u8).cast(), 1);
                if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if sock >= 0 {
                libc::close(sock);
            }
            libc::close(rw);
            libc::close(hr);
            libc::_exit(0);
        }
    }

    // Parent: drop child-only pipe ends right away.
    drop(ready_write);
    drop(hold_read);
    let mut reaper = ChildReaper { pid, reaped: false };

    let deadline = Instant::now() + Duration::from_millis(3_000);
    let mut buf = [0u8; 4];
    let mut read_len = 0usize;
    while read_len < buf.len() {
        wait_readable_until(ready_read.as_raw_fd(), deadline)
            .map_err(|error| DataplaneError::io("pidfd_probe_read", error))?;
        // SAFETY: valid fd and writable slice.
        let n = unsafe {
            libc::read(
                ready_read.as_raw_fd(),
                buf[read_len..].as_mut_ptr().cast(),
                buf.len() - read_len,
            )
        };
        if n > 0 {
            read_len += n as usize;
        } else if n == 0 {
            break;
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(DataplaneError::io("pidfd_probe_read", err));
        }
    }
    if read_len != buf.len() {
        return Err(DataplaneError::new(
            "pidfd_probe_eof",
            "cross-process pidfd_getfd probe child exited before reporting its socket fd",
        ));
    }
    let child_fd = i32::from_ne_bytes(buf);
    if child_fd < 0 {
        return Err(DataplaneError::io(
            "pidfd_probe_socket",
            io::Error::from_raw_os_error(-child_fd),
        ));
    }

    // SAFETY: `pid` is a live child held open by `hold_write`.
    let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0usize) };
    if raw_pidfd < 0 {
        return Err(DataplaneError::io("pidfd_open", io::Error::last_os_error()));
    }
    // SAFETY: kernel just returned a new owned pidfd.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as libc::c_int) };

    // SAFETY: `pidfd` refers to a distinct child process; exercises
    // `security_ptrace_access_check()` / SELinux / OEM LSM.
    let raw_dup = unsafe { libc::syscall(SYS_PIDFD_GETFD, pidfd.as_raw_fd(), child_fd, 0usize) };
    if raw_dup < 0 {
        return Err(DataplaneError::io(
            "pidfd_getfd",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: kernel just returned a duplicated fd owned by this process.
    let dup = unsafe { OwnedFd::from_raw_fd(raw_dup as libc::c_int) };
    socket_inode(&dup).map_err(|error| DataplaneError::io("pidfd_getfd_stat", error))?;

    drop(dup);
    drop(pidfd);
    // Write an explicit release byte instead of relying on pipe EOF: in a
    // multi-threaded process, a concurrent `fork()` on another thread can
    // inherit `hold_write` and prevent EOF (ABBA pipe deadlock).
    let release: u8 = 1;
    // SAFETY: `hold_write` is a live pipe write end and `release` is 1 byte.
    let _ = unsafe { libc::write(hold_write.as_raw_fd(), (&release as *const u8).cast(), 1) };
    drop(hold_write);
    reaper.wait();
    Ok(())
}

fn dispatcher_probe_ops(family: Family, anchor_ifindex: u32) -> [Op; 9] {
    let floor = Route {
        table: TABLE,
        dst: Prefix::default_of(family),
        metric: FLOOR_METRIC,
        verdict: Verdict::Unreachable,
    };
    let capture = Route {
        table: TABLE,
        dst: Prefix::default_of(family),
        metric: ANSWER_METRIC,
        verdict: Verdict::Local {
            dev: anchor_ifindex,
            source: None,
        },
    };
    let nop = Rule {
        family,
        priority: END_RULE_PRIORITY,
        action: RuleAction::Nop,
        uids: None,
        transport: None,
        dport: None,
    };
    let skip = Rule {
        family,
        priority: SKIP_RULE_PRIORITY,
        action: RuleAction::Goto(END_RULE_PRIORITY),
        uids: None,
        transport: None,
        dport: None,
    };
    let lookup_tcp = Rule {
        family,
        priority: LOOKUP_TCP_PRIORITY,
        action: RuleAction::ToTable(LOOKUP_TABLE),
        uids: None,
        transport: Some(TCP),
        dport: Some(PortRange::only(DNS_PORT)),
    };
    let lookup_udp = Rule {
        family,
        priority: LOOKUP_UDP_PRIORITY,
        action: RuleAction::ToTable(LOOKUP_TABLE),
        uids: None,
        transport: Some(UDP),
        dport: Some(PortRange::only(DNS_PORT)),
    };
    let traffic_tcp = Rule {
        family,
        priority: TRAFFIC_TCP_PRIORITY,
        action: RuleAction::ToTable(TABLE),
        uids: None,
        transport: Some(TCP),
        dport: None,
    };
    let traffic_udp = Rule {
        family,
        priority: TRAFFIC_UDP_PRIORITY,
        action: RuleAction::ToTable(TABLE),
        uids: None,
        transport: Some(UDP),
        dport: None,
    };
    let uid_goto = Rule {
        family,
        priority: UID_RULE_PRIORITY,
        action: RuleAction::Goto(LOOKUP_TCP_PRIORITY),
        uids: Some(UidRange::single(19_990)),
        transport: None,
        dport: None,
    };
    [
        Op::PutRoute(floor),
        Op::PutRoute(capture),
        Op::AddRule(nop),
        Op::AddRule(skip),
        Op::AddRule(lookup_tcp),
        Op::AddRule(lookup_udp),
        Op::AddRule(traffic_tcp),
        Op::AddRule(traffic_udp),
        Op::AddRule(uid_goto),
    ]
}

fn wait_readable_until(fd: libc::c_int, deadline: Instant) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for pidfd probe child",
            ));
        }
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        // SAFETY: `pfd` points to one valid `pollfd` for the duration of `poll`.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for pidfd probe child",
            ));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn socket_inode(socket: &OwnedFd) -> io::Result<u64> {
    // SAFETY: an all-zero `stat` is a valid buffer for fstat to fill.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid descriptor and a writable `stat`.
    if unsafe { libc::fstat(socket.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat.st_ino as u64)
}
