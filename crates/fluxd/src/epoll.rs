//! Thin RAII wrappers over Linux `epoll`, `timerfd` and `signalfd`.
//!
//! All raw `epoll_ctl` / `timerfd_settime` / `signalfd` calls stay here so
//! domain modules (`engine`, `control`, `ssid`, `reactor`)
//! never touch raw `libc` multiplexing plumbing directly.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

/// Maximum events harvested per `epoll_wait` wakeup.
pub const MAX_EVENTS: usize = 16;

/// Single-threaded event multiplexer owning one `epoll` file descriptor.
#[derive(Debug)]
pub struct Poller {
    fd: OwnedFd,
}

impl Poller {
    /// Creates an `EPOLL_CLOEXEC` instance.
    pub fn new() -> io::Result<Self> {
        // SAFETY: plain epoll_create1; the fd is immediately owned.
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just returned by the kernel, not owned elsewhere.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self { fd })
    }

    /// Registers `fd` for readability (`EPOLLIN`) under a stable token.
    pub fn add(&self, fd: RawFd, token: u64) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_ADD, fd, token, libc::EPOLLIN as u32)
    }

    /// Removes `fd` from the epoll set.
    pub fn del(&self, fd: RawFd) -> io::Result<()> {
        // SAFETY: both descriptors are live; EPOLL_CTL_DEL ignores the event pointer.
        let rc = unsafe {
            libc::epoll_ctl(
                self.fd.as_raw_fd(),
                libc::EPOLL_CTL_DEL,
                fd,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Updates the watched event mask and token for an already-registered `fd`.
    pub fn mod_events(&self, fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_MOD, fd, token, events)
    }

    /// Retags `fd` in-place, falling back to `EPOLL_CTL_ADD` when `ENOENT`
    /// indicates it is not yet registered.
    pub fn retag(&self, fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        match self.mod_events(fd, token, events) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                self.ctl(libc::EPOLL_CTL_ADD, fd, token, events)
            }
            Err(e) => Err(e),
        }
    }

    /// Blocks indefinitely until at least one descriptor becomes ready
    /// (`EINTR` retries internally; there is never a periodic timeout).
    pub fn wait(&self, events: &mut [libc::epoll_event]) -> io::Result<usize> {
        loop {
            // SAFETY: events is a valid buffer of the stated length; -1 means
            // block forever — every wakeup is a real event, never a poll.
            let n = unsafe {
                libc::epoll_wait(
                    self.fd.as_raw_fd(),
                    events.as_mut_ptr(),
                    events.len() as i32,
                    -1,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    fn ctl(&self, op: i32, fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: token };
        // SAFETY: valid epoll fd, target fd and event struct.
        let rc = unsafe { libc::epoll_ctl(self.fd.as_raw_fd(), op, fd, &mut event) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// One-shot monotonic `timerfd`. Never armed periodically; every arm is a
/// single deadline (debounce, crash backoff, or transaction deadline).
#[derive(Debug)]
pub struct Timer {
    fd: OwnedFd,
}

impl Timer {
    /// Creates a non-blocking `CLOCK_MONOTONIC` timerfd.
    pub fn new() -> io::Result<Self> {
        // SAFETY: plain timerfd_create; the fd is immediately owned.
        let fd = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just returned by the kernel, not owned elsewhere.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self { fd })
    }

    /// Raw descriptor for epoll registration.
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Arms a one-shot expiry `after` from now, replacing any previous arm.
    /// Zero duration is clamped to 1 ns so it fires immediately instead of
    /// disarming.
    pub fn arm(&self, after: Duration) {
        let spec = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: libc::timespec {
                tv_sec: after.as_secs().min(i64::MAX as u64) as _,
                tv_nsec: (after
                    .subsec_nanos()
                    .max(if after.as_secs() == 0 { 1 } else { 0 }))
                    as libc::c_long,
            },
        };
        // SAFETY: valid timerfd and a fully initialised itimerspec.
        unsafe { libc::timerfd_settime(self.fd.as_raw_fd(), 0, &spec, std::ptr::null_mut()) };
    }

    /// Disarms any pending expiry.
    pub fn disarm(&self) {
        // SAFETY: valid timerfd; an all-zero itimerspec disarms.
        unsafe {
            let spec: libc::itimerspec = std::mem::zeroed();
            libc::timerfd_settime(self.fd.as_raw_fd(), 0, &spec, std::ptr::null_mut());
        }
    }

    /// Drains the 8-byte expiration counter after epoll reports readability.
    pub fn drain(&self) {
        let mut expirations = [0u8; 8];
        loop {
            // SAFETY: valid fd and an 8-byte buffer, as timerfd reads require.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), expirations.as_mut_ptr().cast(), 8) };
            if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

/// Non-blocking `signalfd` blocking the listed signals on the daemon thread.
/// Spawned children undo the signal mask before `execve` (`engine::spawn`).
#[derive(Debug)]
pub struct SignalFd {
    fd: OwnedFd,
}

impl SignalFd {
    /// Blocks `signals` via `sigprocmask(SIG_BLOCK)` and opens a non-blocking
    /// `SFD_CLOEXEC` signalfd for them.
    pub fn new(signals: &[i32]) -> io::Result<Self> {
        // SAFETY: sigset manipulation on a local, fully initialised set.
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            for &sig in signals {
                libc::sigaddset(&mut mask, sig);
            }
            if libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd: OwnedFd::from_raw_fd(fd),
            })
        }
    }

    /// Raw descriptor for epoll registration.
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Drains all queued signal numbers without blocking.
    pub fn drain(&self) -> Vec<i32> {
        let mut received = Vec::new();
        loop {
            let mut info = std::mem::MaybeUninit::<libc::signalfd_siginfo>::uninit();
            // SAFETY: info is a valid buffer of exactly the size the kernel
            // writes; the fd is our non-blocking signalfd.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    info.as_mut_ptr().cast(),
                    std::mem::size_of::<libc::signalfd_siginfo>(),
                )
            };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if n != std::mem::size_of::<libc::signalfd_siginfo>() as isize {
                break;
            }
            // SAFETY: the kernel filled the full struct (checked above).
            let info = unsafe { info.assume_init() };
            received.push(info.ssi_signo as i32);
        }
        received
    }
}

/// Linux `close_range(2)` flag marking all fds in range `FD_CLOEXEC` (Linux 5.11+).
const CLOSE_RANGE_CLOEXEC: libc::c_ulong = 1 << 2;

/// Immediately closes all inherited file descriptors `>= 3` via `close_range(2)`.
///
/// Called at the very start of `supervisor::run()` and `reactor::run_daemon()`
/// before opening any locks or daemon descriptors so non-`CLOEXEC` caller FDs
/// leaked by `adbd` or root-manager shells cannot stay pinned across the
/// daemon's lifetime. Best-effort: `ENOSYS` or kernel refusal is ignored cleanly.
pub(crate) fn close_inherited_high_fds() {
    // SAFETY: `SYS_close_range(3, u32::MAX, 0)` only closes descriptors >= 3
    // before the daemon has opened any descriptors of its own.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_ulong,
            libc::c_uint::MAX as libc::c_ulong,
            0 as libc::c_ulong,
        );
    }
}

/// Async-signal-safe post-fork helper marking every file descriptor
/// `>= first_fd` as `FD_CLOEXEC` via `close_range(2)` (`CLOSE_RANGE_CLOEXEC`).
///
/// Safe to invoke inside `pre_exec` or right before `execv`/`execveat`: keeps
/// exec-error pipes and explicit descriptors `< first_fd` open across `exec`,
/// while preventing leaked non-`CLOEXEC` descriptors from surviving.
pub fn mark_fds_cloexec_from(first_fd: libc::c_int) {
    let first = first_fd.max(0) as libc::c_ulong;
    // SAFETY: raw `SYS_close_range` is async-signal-safe and mutates only
    // `FD_CLOEXEC` flags on descriptors `>= first`.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            libc::c_uint::MAX as libc::c_ulong,
            CLOSE_RANGE_CLOEXEC,
        );
    }
}

/// Async-signal-safe post-fork helper marking every file descriptor `>= 3`
/// `FD_CLOEXEC` via `close_range(2)` (`CLOSE_RANGE_CLOEXEC`).
///
/// Safe to invoke inside `pre_exec` or right before `execv`/`execveat`: keeps
/// exec-error pipes and `exe_fd` open until `exec` succeeds, while guaranteeing
/// the executed child inherits strictly stdio (`0`, `1`, `2`).
pub(crate) fn mark_high_fds_cloexec() {
    mark_fds_cloexec_from(3);
}

/// Opens a `pidfd` referring to `pid` (`pidfd_open(2)`).
///
/// The kernel sets `O_CLOEXEC` on the returned descriptor. Available since
/// Linux 5.3; Flux's kernel floor is 5.15 (`docs/spec/contract.md`).
pub(crate) fn pidfd_open(pid: libc::pid_t) -> io::Result<OwnedFd> {
    // SAFETY: raw syscall with valid arguments; the fd is immediately owned.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just returned by the kernel, not owned elsewhere.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Polls `fds` until at least one entry reports readiness or `deadline` elapses.
///
/// Retries transparently on `EINTR` against the same `deadline`. Returns
/// `Ok(())` when `poll(2)` reports one or more ready descriptors and
/// `Err(TimedOut)` when `deadline` passes with no readiness.
pub(crate) fn poll_fds_until(fds: &mut [libc::pollfd], deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "poll timed out"));
        }
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        for pfd in fds.iter_mut() {
            pfd.revents = 0;
        }
        // SAFETY: `fds` is a valid mutable slice of `pollfd` structs.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "poll timed out"));
            }
            continue;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Waits for `events` on a single `fd` until `deadline`, returning the kernel
/// `revents` mask or `TimedOut`.
pub(crate) fn wait_fd_until(
    fd: RawFd,
    events: libc::c_short,
    deadline: Instant,
) -> io::Result<libc::c_short> {
    let mut pfd = [libc::pollfd {
        fd,
        events,
        revents: 0,
    }];
    poll_fds_until(&mut pfd, deadline)?;
    Ok(pfd[0].revents)
}

/// Returns `true` if `fd` becomes readable (`POLLIN`) within `timeout`.
///
/// A zero `timeout` performs an immediate non-blocking check (`poll(..., 0)`).
pub(crate) fn poll_readable(fd: RawFd, timeout: Duration) -> bool {
    if timeout.is_zero() {
        loop {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element `pollfd`.
            let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            return rc > 0 && (pfd.revents & libc::POLLIN) != 0;
        }
    }
    wait_fd_until(fd, libc::POLLIN, Instant::now() + timeout)
        .is_ok_and(|revents| (revents & libc::POLLIN) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poller_and_one_shot_timer_fire_and_drain() {
        let poller = Poller::new().expect("epoll");
        let timer = Timer::new().expect("timerfd");
        poller.add(timer.as_raw_fd(), 42).expect("add");
        timer.arm(Duration::ZERO);

        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
        let n = poller.wait(&mut events).expect("wait");
        assert_eq!(n, 1);
        let token = events[0].u64;
        assert_eq!(token, 42);
        timer.drain();
        timer.disarm();
        poller
            .retag(timer.as_raw_fd(), 99, libc::EPOLLIN as u32)
            .expect("retag");
        poller.del(timer.as_raw_fd()).expect("del");
    }
}
