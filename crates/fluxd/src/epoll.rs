//! Thin RAII wrappers over Linux `epoll`, `timerfd` and `signalfd`.
//!
//! All raw `epoll_ctl` / `timerfd_settime` / `signalfd` calls stay here so
//! domain modules (`engine`, `control`, `ssid`, `subscription`, `reactor`)
//! never touch raw `libc` multiplexing plumbing directly.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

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
/// single deadline (debounce, crash backoff, transaction deadline, or
/// configured subscription refresh interval).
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
                tv_sec: after.as_secs() as _,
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
        // SAFETY: valid fd and an 8-byte buffer, as timerfd reads require.
        unsafe {
            libc::read(self.fd.as_raw_fd(), expirations.as_mut_ptr().cast(), 8);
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
