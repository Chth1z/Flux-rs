//! `SOCK_SEQPACKET` control server and client.
//!
//! Implements blueprint §10.3: one single-line JSON message per SEQPACKET
//! frame (the transport preserves message boundaries, so there is no length
//! prefix), 64 KiB request cap, and a root-only peer gate via `SO_PEERCRED`.
//!
//! Peer gate detail: the daemon accepts uid 0 or its own euid. On the device
//! the daemon runs as root, so the two are the same check the blueprint
//! specifies; on a development host it lets the test daemon talk to its own
//! test client without weakening anything the product ships.
//!
//! Only the flock owner ever unlinks a stale socket (blueprint §10.3): the
//! daemon calls [`ControlServer::bind`] strictly after taking the instance
//! lock, and a rejected second instance exits without touching the path.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::{Duration, Instant};

use flux_core::control_wire::{self, Request, Response, MAX_REQUEST_BYTES};

use crate::epoll::{Poller, Timer};
use crate::logger::Logger;

/// Per-connection idle/write deadline on the control socket.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
/// Bound a mutating request below the CLI's 30-second socket timeout. An
/// engine transaction can exceed any small fixed budget; at this deadline the
/// daemon returns an honest intermediate status instead of letting the client
/// mistake a live daemon for a missing one.
pub const CONTROL_CONVERGE_TIMEOUT: Duration = Duration::from_secs(20);
/// Bound a `subscribe` request while a fetch + engine switch runs.
pub const CONTROL_SUBSCRIBE_TIMEOUT: Duration = crate::limits::CONTROL_SUBSCRIBE_TIMEOUT;
/// Cap on simultaneous pending control clients.
pub const MAX_CONTROL_CONNECTIONS: usize = 32;
/// Cap on simultaneous parked `Converging`/`Subscribing` clients so long-lived
/// waiters can never starve immediate `status`/`stop`/`disable` control calls.
pub const MAX_WAITING_CONNECTIONS: usize = 24;

/// Upper bound for one response frame. Responses carry per-interface tables
/// and counters and may legitimately exceed the request cap.
pub(crate) const MAX_RESPONSE_BYTES: usize = 256 * 1024;

pub(crate) fn sockaddr_un(path: &Path) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: sockaddr_un is a plain-old-data struct; zeroing it is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control socket path too long",
        ));
    }
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

fn seqpacket_socket(nonblocking: bool) -> io::Result<OwnedFd> {
    let mut ty = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    if nonblocking {
        ty |= libc::SOCK_NONBLOCK;
    }
    // SAFETY: plain socket(2); the fd is immediately owned.
    let fd = unsafe { libc::socket(libc::AF_UNIX, ty, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just returned by the kernel, not owned elsewhere.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The listening control socket, owned by the daemon.
#[derive(Debug)]
pub struct ControlServer {
    fd: OwnedFd,
}

impl ControlServer {
    /// Unlinks any stale socket at `path` (we hold the instance lock, so it
    /// can only be a leftover of a dead daemon), binds, chmods to 0600 and
    /// listens. Non-blocking: accepts are driven by epoll.
    pub fn bind(path: &Path) -> io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                // SAFETY: geteuid has no preconditions and cannot fail.
                let own_uid = unsafe { libc::geteuid() };
                if !meta.file_type().is_socket() || meta.uid() != own_uid {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to unlink non-owned or non-socket control path {}",
                            path.display()
                        ),
                    ));
                }
                std::fs::remove_file(path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let fd = seqpacket_socket(true)?;
        let (addr, len) = sockaddr_un(path)?;
        // SAFETY: addr is a valid sockaddr_un of the stated length.
        let rc = unsafe { libc::bind(fd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        // SAFETY: listen(2) on a bound socket.
        if unsafe { libc::listen(fd.as_raw_fd(), 8) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Accepts one pending connection, or `None` when none is queued.
    pub fn accept(&self) -> io::Result<Option<ControlConn>> {
        // SAFETY: accept4(2) on our listening socket; the fd is owned below.
        let fd = unsafe {
            libc::accept4(
                self.fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        // SAFETY: just returned by accept4, not owned elsewhere.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        raise_send_buf(&fd, MAX_RESPONSE_BYTES);
        Ok(Some(ControlConn { fd }))
    }
}

/// Raises `SO_SNDBUF` to `bytes` via `SO_SNDBUFFORCE`, falling back to
/// `SO_SNDBUF` on any error (e.g. `EPERM`, `EACCES`, or `ENOPROTOOPT`).
fn raise_send_buf(fd: &OwnedFd, bytes: usize) {
    if raise_socket_buf(fd, libc::SO_SNDBUFFORCE, bytes).is_err() {
        let _ = raise_socket_buf(fd, libc::SO_SNDBUF, bytes);
    }
}

/// Best-effort raise of `SO_SNDBUF` / `SO_RCVBUF` so large `Response` frames
/// (up to `MAX_RESPONSE_BYTES` = 256 KiB) do not fail with `EMSGSIZE` on
/// kernels whose default `wmem_default` is 212 KiB.
fn raise_socket_buf(fd: &OwnedFd, opt: libc::c_int, bytes: usize) -> io::Result<()> {
    let val = bytes as libc::c_int;
    // SAFETY: valid fd and initialized c_int option value.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            std::ptr::addr_of!(val).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// One accepted control connection: exactly one request, one response.
#[derive(Debug)]
pub struct ControlConn {
    fd: OwnedFd,
}

impl ControlConn {
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// The peer's uid via `SO_PEERCRED`.
    pub fn peer_uid(&self) -> io::Result<u32> {
        // SAFETY: ucred is plain-old-data; the kernel fills it.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: valid fd, valid out-pointer and length.
        let rc = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::addr_of_mut!(cred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }

    /// Whether the peer may issue requests: root, or the daemon's own euid
    /// (identical to root on the device, see the module header).
    pub fn peer_allowed(&self) -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let own = unsafe { libc::geteuid() };
        matches!(self.peer_uid(), Ok(uid) if uid == 0 || uid == own)
    }

    /// Reads one request frame. Oversize or malformed frames are protocol
    /// violations answered by closing the connection (blueprint §23.2).
    #[cfg(test)]
    pub fn recv_request(&self) -> io::Result<Request> {
        let mut buf = vec![0u8; MAX_REQUEST_BYTES + 1];
        self.recv_request_into(&mut buf)
    }

    /// Reads one request frame into a caller-owned scratch buffer (sized at
    /// least `MAX_REQUEST_BYTES + 1` bytes to detect oversize frames).
    pub fn recv_request_into(&self, buf: &mut [u8]) -> io::Result<Request> {
        let n = recv_once(&self.fd, buf)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control peer disconnected before sending a request",
            ));
        }
        if n > MAX_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request exceeds 64 KiB",
            ));
        }
        let line = std::str::from_utf8(&buf[..n])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "request is not UTF-8"))?;
        control_wire::from_line(line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    /// Sends one response frame.
    pub fn send_response(&self, response: &Response) -> io::Result<()> {
        let line = control_wire::to_line(response)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        send_once(&self.fd, line.as_bytes())
    }
}

/// One accepted control connection. The reactor only multiplexes epoll;
/// this enum is the session.
pub(crate) enum PendingControl {
    Reading {
        conn: ControlConn,
        deadline: Instant,
    },
    Writing {
        conn: ControlConn,
        response: Box<Response>,
        deadline: Instant,
        stop_after: bool,
    },
    Converging {
        conn: ControlConn,
        deadline: Instant,
    },
    Subscribing {
        conn: ControlConn,
        deadline: Instant,
    },
    /// A `stop` client waiting for the engine to confirm exit before receiving
    /// the final reply.
    Stopping {
        conn: ControlConn,
        deadline: Instant,
    },
}

impl PendingControl {
    pub(crate) fn deadline(&self) -> Instant {
        match self {
            Self::Reading { deadline, .. }
            | Self::Writing { deadline, .. }
            | Self::Converging { deadline, .. }
            | Self::Subscribing { deadline, .. }
            | Self::Stopping { deadline, .. } => *deadline,
        }
    }
}

/// How the reactor answered a decoded control [`Request`].
pub(crate) enum DispatchOutcome {
    /// Reply immediately (or transition to `EPOLLOUT` on backpressure).
    Reply {
        response: Box<Response>,
        stop_after: bool,
    },
    /// Hold the connection until the current engine/policy convergence closes.
    WaitConverge,
    /// Hold the connection until the subscription fetch + convergence closes.
    WaitSubscribe,
    /// Hold a `stop` connection until the engine exits cleanly.
    WaitStop,
}

/// Kind of parked control client whose response budget expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeoutKind {
    Converging,
    Subscribing,
    Stopping,
}

/// Event yielded by [`ControlPool::on_event`].
pub(crate) enum ControlEvent {
    /// Connection stayed pending or closed cleanly.
    None,
    /// One valid request frame was decoded and awaits [`ControlPool::reply`].
    Request { token: u64, request: Request },
    /// A `stop` reply finished writing; the daemon should shut down.
    StopCompleted,
}

struct PendingWrite {
    conn: ControlConn,
    response: Box<Response>,
    deadline: Instant,
    stop_after: bool,
}

/// Non-blocking epoll owner for the listening control socket, accepted peers
/// and their shared expiry timer.
pub(crate) struct ControlPool {
    server: ControlServer,
    timer: Timer,
    conns: BTreeMap<u64, PendingControl>,
    read_buf: Vec<u8>,
    base_token: u64,
    next_token: u64,
}

impl ControlPool {
    /// Binds the control socket and creates its expiry timer.
    pub fn bind(path: &Path, base_token: u64) -> io::Result<Self> {
        let server = ControlServer::bind(path)?;
        let timer = Timer::new()?;
        Ok(Self {
            server,
            timer,
            conns: BTreeMap::new(),
            read_buf: vec![0u8; MAX_REQUEST_BYTES + 1],
            base_token,
            next_token: base_token,
        })
    }

    pub fn server_fd(&self) -> RawFd {
        self.server.as_raw_fd()
    }

    pub fn timer_fd(&self) -> RawFd {
        self.timer.as_raw_fd()
    }

    pub fn has_pending_writes(&self) -> bool {
        self.conns
            .values()
            .any(|pending| matches!(pending, PendingControl::Writing { .. }))
    }

    pub fn has_stopping_peers(&self) -> bool {
        self.conns
            .values()
            .any(|pending| matches!(pending, PendingControl::Stopping { .. }))
    }

    pub fn has_converging_peers(&self) -> bool {
        self.conns
            .values()
            .any(|pending| matches!(pending, PendingControl::Converging { .. }))
    }

    pub fn has_subscribing_peers(&self) -> bool {
        self.conns
            .values()
            .any(|pending| matches!(pending, PendingControl::Subscribing { .. }))
    }

    pub fn has_waiting_peers(&self) -> bool {
        self.conns.values().any(|pending| {
            matches!(
                pending,
                PendingControl::Converging { .. }
                    | PendingControl::Subscribing { .. }
                    | PendingControl::Stopping { .. }
            )
        })
    }

    /// Whether another `Converging`/`Subscribing` client may park without
    /// consuming the slots reserved for immediate `status`/`stop`/`disable`.
    pub fn can_park_waiting(&self) -> bool {
        let parked = self
            .conns
            .values()
            .filter(|pending| {
                matches!(
                    pending,
                    PendingControl::Converging { .. } | PendingControl::Subscribing { .. }
                )
            })
            .count();
        parked < MAX_WAITING_CONNECTIONS
    }

    /// Accepts all queued peers, enforcing `SO_PEERCRED` and the connection cap,
    /// and attempts one immediate non-blocking read on each. Returns every
    /// request that arrived immediately.
    pub fn accept_ready(&mut self, poller: &Poller, logger: &mut Logger) -> Vec<(u64, Request)> {
        let mut ready = Vec::new();
        loop {
            let conn = match self.server.accept() {
                Ok(Some(conn)) => conn,
                Ok(None) => break,
                Err(e) => {
                    logger.warn(&format!("accept failed: {e}"));
                    break;
                }
            };
            if !conn.peer_allowed() {
                // Closing without a reply IS the protocol answer to an
                // unauthorised peer (§10.3).
                continue;
            }
            if self.conns.len() >= MAX_CONTROL_CONNECTIONS {
                logger.warn("control connection cap reached; closing peer");
                continue;
            }
            let token = self.next_token;
            self.next_token = self
                .next_token
                .checked_add(1)
                .filter(|next| *next >= self.base_token)
                .unwrap_or(self.base_token);
            if let Err(e) = poller.add(conn.as_raw_fd(), token) {
                logger.error(&format!("cannot watch control connection: {e}"));
                continue;
            }
            self.conns.insert(
                token,
                PendingControl::Reading {
                    conn,
                    deadline: Instant::now() + CONTROL_TIMEOUT,
                },
            );
            // The client normally sends immediately after connect. Try once
            // now; EAGAIN simply leaves the connection registered in epoll.
            if let ControlEvent::Request { token, request } =
                self.on_event(token, libc::EPOLLIN as u32, logger)
            {
                ready.push((token, request));
            }
        }
        self.rearm_timer();
        ready
    }

    /// Advances one connection when epoll signals readiness or hangup on `token`.
    pub fn on_event(&mut self, token: u64, events: u32, logger: &mut Logger) -> ControlEvent {
        // Only full peer close (`EPOLLHUP`) or socket error (`EPOLLERR`) drops
        // a connection; peer half-close (`SHUT_WR` -> `EPOLLRDHUP`) keeps the
        // client's read half open to receive our response.
        let hangup = events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        let Some(pending) = self.conns.remove(&token) else {
            return ControlEvent::None;
        };
        let event = match pending {
            PendingControl::Reading { conn, deadline } => {
                match conn.recv_request_into(&mut self.read_buf) {
                    Ok(request) => {
                        // Keep the socket parked in `Reading` until `reply()` takes it.
                        self.conns
                            .insert(token, PendingControl::Reading { conn, deadline });
                        ControlEvent::Request { token, request }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && !hangup => {
                        self.conns
                            .insert(token, PendingControl::Reading { conn, deadline });
                        ControlEvent::None
                    }
                    // Peer hung up, or sent a malformed/oversized request: close without a reply.
                    Err(_) => ControlEvent::None,
                }
            }
            PendingControl::Writing {
                conn,
                response,
                deadline,
                stop_after,
            } => {
                if hangup {
                    if stop_after {
                        ControlEvent::StopCompleted
                    } else {
                        ControlEvent::None
                    }
                } else {
                    match conn.send_response(&response) {
                        Ok(()) => {
                            if stop_after {
                                ControlEvent::StopCompleted
                            } else {
                                ControlEvent::None
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            self.conns.insert(
                                token,
                                PendingControl::Writing {
                                    conn,
                                    response,
                                    deadline,
                                    stop_after,
                                },
                            );
                            ControlEvent::None
                        }
                        Err(e) => {
                            log_send_error(logger, &e);
                            if stop_after {
                                ControlEvent::StopCompleted
                            } else {
                                ControlEvent::None
                            }
                        }
                    }
                }
            }
            // Parked waiting peers are registered with `events = 0` so epoll
            // wakes solely on full peer disconnect (`EPOLLHUP | EPOLLERR`) —
            // never on half-close (`EPOLLRDHUP`) and never spinning on `EPOLLIN`.
            PendingControl::Converging { conn, deadline } => {
                if !hangup {
                    self.conns
                        .insert(token, PendingControl::Converging { conn, deadline });
                }
                ControlEvent::None
            }
            PendingControl::Subscribing { conn, deadline } => {
                if !hangup {
                    self.conns
                        .insert(token, PendingControl::Subscribing { conn, deadline });
                }
                ControlEvent::None
            }
            PendingControl::Stopping { conn, deadline } => {
                if !hangup {
                    self.conns
                        .insert(token, PendingControl::Stopping { conn, deadline });
                }
                ControlEvent::None
            }
        };
        self.rearm_timer();
        event
    }

    /// Completes a decoded request with a reply or parks it waiting on
    /// convergence/subscription/stop. Returns `true` when a `stop` reply finished.
    pub fn reply(
        &mut self,
        token: u64,
        outcome: DispatchOutcome,
        poller: &Poller,
        logger: &mut Logger,
    ) -> bool {
        let Some(PendingControl::Reading { conn, .. }) = self.conns.remove(&token) else {
            return false;
        };
        let stop_after = match outcome {
            DispatchOutcome::WaitConverge => {
                if poller.mod_events(conn.as_raw_fd(), token, 0).is_ok() {
                    self.conns.insert(
                        token,
                        PendingControl::Converging {
                            conn,
                            deadline: Instant::now() + CONTROL_CONVERGE_TIMEOUT,
                        },
                    );
                }
                false
            }
            DispatchOutcome::WaitSubscribe => {
                if poller.mod_events(conn.as_raw_fd(), token, 0).is_ok() {
                    self.conns.insert(
                        token,
                        PendingControl::Subscribing {
                            conn,
                            deadline: Instant::now() + CONTROL_SUBSCRIBE_TIMEOUT,
                        },
                    );
                }
                false
            }
            DispatchOutcome::WaitStop => {
                if poller.mod_events(conn.as_raw_fd(), token, 0).is_ok() {
                    self.conns.insert(
                        token,
                        PendingControl::Stopping {
                            conn,
                            deadline: Instant::now() + CONTROL_CONVERGE_TIMEOUT,
                        },
                    );
                }
                false
            }
            DispatchOutcome::Reply {
                response,
                stop_after,
            } => self.send_or_queue(
                token,
                PendingWrite {
                    conn,
                    response,
                    deadline: Instant::now() + CONTROL_TIMEOUT,
                    stop_after,
                },
                poller,
                logger,
            ),
        };
        self.rearm_timer();
        stop_after
    }

    /// Expires connections whose deadline elapsed, replying with an honest
    /// intermediate status for converging/subscribing/stopping clients.
    pub fn expire_timeouts<F>(
        &mut self,
        poller: &Poller,
        logger: &mut Logger,
        mut build_timeout_status: F,
    ) where
        F: FnMut(TimeoutKind) -> Response,
    {
        self.timer.drain();
        let now = Instant::now();
        let expired: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(token, pending)| (pending.deadline() <= now).then_some(*token))
            .collect();
        for token in expired {
            let Some(pending) = self.conns.remove(&token) else {
                continue;
            };
            let (conn, kind, stop_after) = match pending {
                PendingControl::Converging { conn, .. } => (conn, TimeoutKind::Converging, false),
                PendingControl::Subscribing { conn, .. } => (conn, TimeoutKind::Subscribing, false),
                PendingControl::Stopping { conn, .. } => (conn, TimeoutKind::Stopping, true),
                _ => continue,
            };
            logger.warn("control convergence response budget elapsed; returning current status");
            let response = Box::new(build_timeout_status(kind));
            let _ = self.send_or_queue(
                token,
                PendingWrite {
                    conn,
                    response,
                    deadline: Instant::now() + CONTROL_TIMEOUT,
                    stop_after,
                },
                poller,
                logger,
            );
        }
        self.rearm_timer();
    }

    /// Completes waiting `Converging` (`subscription == false`) or `Subscribing`
    /// (`subscription == true`) peers with a freshly built response.
    pub fn complete_waiting<F>(
        &mut self,
        subscription: bool,
        poller: &Poller,
        logger: &mut Logger,
        mut build: F,
    ) where
        F: FnMut() -> Response,
    {
        let tokens: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(token, pending)| {
                let matches = if subscription {
                    matches!(pending, PendingControl::Subscribing { .. })
                } else {
                    matches!(pending, PendingControl::Converging { .. })
                };
                matches.then_some(*token)
            })
            .collect();
        if tokens.is_empty() {
            return;
        }
        let template = build();
        for token in tokens {
            let Some(pending) = self.conns.remove(&token) else {
                continue;
            };
            let conn = match pending {
                PendingControl::Converging { conn, .. }
                | PendingControl::Subscribing { conn, .. } => conn,
                _ => continue,
            };
            let _ = self.send_or_queue(
                token,
                PendingWrite {
                    conn,
                    response: Box::new(template.clone()),
                    deadline: Instant::now() + CONTROL_TIMEOUT,
                    stop_after: false,
                },
                poller,
                logger,
            );
        }
        self.rearm_timer();
    }

    /// Sends a best-effort reply (such as `daemon_stopping`) to every parked
    /// `Converging` and `Subscribing` peer on shutdown, removing and closing
    /// them instead of dropping them silently. `Stopping` peers stay parked
    /// for [`Self::complete_stopping`].
    pub fn reply_all_waiters(&mut self, response: &Response) {
        let tokens: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(token, pending)| {
                matches!(
                    pending,
                    PendingControl::Converging { .. } | PendingControl::Subscribing { .. }
                )
                .then_some(*token)
            })
            .collect();
        if tokens.is_empty() {
            return;
        }
        let encoded = control_wire::to_line(response).ok();
        for token in tokens {
            let Some(pending) = self.conns.remove(&token) else {
                continue;
            };
            let (PendingControl::Converging { conn, .. }
            | PendingControl::Subscribing { conn, .. }) = pending
            else {
                continue;
            };
            if let Some(line) = &encoded {
                let _ = send_once(&conn.fd, line.as_bytes());
            }
        }
        self.rearm_timer();
    }

    /// Completes every parked `Stop` client once the engine has exited.
    pub fn complete_stopping<F>(&mut self, poller: &Poller, logger: &mut Logger, mut build: F)
    where
        F: FnMut() -> Response,
    {
        let tokens: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(token, pending)| {
                matches!(pending, PendingControl::Stopping { .. }).then_some(*token)
            })
            .collect();
        if tokens.is_empty() {
            return;
        }
        let template = build();
        for token in tokens {
            let Some(pending) = self.conns.remove(&token) else {
                continue;
            };
            let PendingControl::Stopping { conn, .. } = pending else {
                continue;
            };
            let _ = self.send_or_queue(
                token,
                PendingWrite {
                    conn,
                    response: Box::new(template.clone()),
                    deadline: Instant::now() + CONTROL_TIMEOUT,
                    stop_after: true,
                },
                poller,
                logger,
            );
        }
        self.rearm_timer();
    }

    fn send_or_queue(
        &mut self,
        token: u64,
        pending: PendingWrite,
        poller: &Poller,
        logger: &mut Logger,
    ) -> bool {
        let PendingWrite {
            conn,
            response,
            deadline,
            stop_after,
        } = pending;
        match conn.send_response(&response) {
            Ok(()) => stop_after,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Err(watch_err) =
                    poller.mod_events(conn.as_raw_fd(), token, libc::EPOLLOUT as u32)
                {
                    logger.log(&format!(
                        "cannot watch writable control connection: {watch_err}"
                    ));
                    return stop_after;
                }
                self.conns.insert(
                    token,
                    PendingControl::Writing {
                        conn,
                        response,
                        deadline,
                        stop_after,
                    },
                );
                false
            }
            Err(e) => {
                log_send_error(logger, &e);
                stop_after
            }
        }
    }

    fn rearm_timer(&self) {
        match self.conns.values().map(PendingControl::deadline).min() {
            Some(deadline) => self
                .timer
                .arm(deadline.saturating_duration_since(Instant::now())),
            None => self.timer.disarm(),
        }
    }
}

fn log_send_error(logger: &mut Logger, error: &io::Error) {
    if !matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    ) {
        logger.warn(&format!("control response send failed: {error}"));
    }
}

fn set_socket_timeouts(fd: &OwnedFd, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: valid fd; tv is a valid timeval for the call's duration.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                std::ptr::addr_of!(tv).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn recv_once(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `buf` is valid for its length; `MSG_TRUNC` asks Linux to
        // return the real untruncated SEQPACKET length so truncation is caught.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let n = n as usize;
        if n > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SEQPACKET message truncated",
            ));
        }
        return Ok(n);
    }
}

fn send_once(fd: &OwnedFd, bytes: &[u8]) -> io::Result<()> {
    loop {
        // SAFETY: bytes is valid for its length for the duration of the call.
        let n = unsafe {
            libc::send(
                fd.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n as usize != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short SEQPACKET send",
            ));
        }
        return Ok(());
    }
}

/// Client side: one request, one response, bounded by `timeout` end to end.
pub fn request(path: &Path, request: &Request, timeout: Duration) -> io::Result<Response> {
    let fd = seqpacket_socket(false)?;
    let _ = raise_socket_buf(&fd, libc::SO_RCVBUF, MAX_RESPONSE_BYTES);
    set_socket_timeouts(&fd, timeout)?;
    let (addr, len) = sockaddr_un(path)?;
    // SAFETY: addr is a valid sockaddr_un of the stated length.
    let rc = unsafe { libc::connect(fd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    let line = control_wire::to_line(request)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    send_once(&fd, line.as_bytes())?;

    let mut buf = vec![0u8; MAX_RESPONSE_BYTES];
    let n = recv_once(&fd, &mut buf)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "daemon closed the connection (rejected request?)",
        ));
    }
    let line = std::str::from_utf8(&buf[..n])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response is not UTF-8"))?;
    control_wire::from_line(line)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_socket(tag: &str) -> std::path::PathBuf {
        let mut dir = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        let pid = unsafe { libc::getpid() };
        dir.push(format!("flux-ctl-{tag}-{pid}.sock"));
        let _ = std::fs::remove_file(&dir);
        dir
    }

    #[test]
    fn request_response_round_trip_over_a_real_seqpacket() {
        use std::os::unix::fs::PermissionsExt;
        let path = tmp_socket("rt");
        let server = ControlServer::bind(&path).expect("bind");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "control socket must be 0600");

        let client_path = path.clone();
        let client = std::thread::spawn(move || {
            request(&client_path, &Request::Status, Duration::from_secs(5)).expect("client")
        });

        // Single-threaded accept loop, as the daemon would run it.
        let conn = loop {
            if let Some(conn) = server.accept().expect("accept") {
                break conn;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(conn.peer_allowed(), "same-uid peer must be allowed");
        let req = conn.recv_request().expect("request decodes");
        assert_eq!(req, Request::Status);

        let response = sample_response();
        conn.send_response(&response).expect("send");
        let got = client.join().expect("client thread");
        assert_eq!(got, response);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn oversize_request_is_rejected() {
        let path = tmp_socket("big");
        let server = ControlServer::bind(&path).expect("bind");

        let client_path = path.clone();
        let client = std::thread::spawn(move || {
            let fd = seqpacket_socket(false).unwrap();
            let (addr, len) = sockaddr_un(&client_path).unwrap();
            // SAFETY: valid sockaddr for the call's duration.
            let rc = unsafe { libc::connect(fd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
            assert_eq!(rc, 0);
            let huge = vec![b'x'; MAX_REQUEST_BYTES + 1];
            let _ = send_once(&fd, &huge);
        });

        let conn = loop {
            if let Some(conn) = server.accept().expect("accept") {
                break conn;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        client.join().unwrap();
        let err = conn.recv_request().expect_err("must reject");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn parked_client_disconnect_drops_connection_without_epoll_spin() {
        let path = tmp_socket("hup");
        let root = std::env::temp_dir().join(format!("flux-ctl-hup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = crate::layout::Layout::at(root.clone());
        layout.ensure().expect("layout");
        let mut logger = Logger::open(&layout);
        let poller = Poller::new().expect("poller");
        let mut pool = ControlPool::bind(&path, 1024).expect("pool");
        poller.add(pool.server_fd(), 1).expect("add server");

        let client_fd = seqpacket_socket(false).expect("client sock");
        let (addr, len) = sockaddr_un(&path).expect("sockaddr");
        // SAFETY: valid sockaddr for connect.
        let rc =
            unsafe { libc::connect(client_fd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
        assert_eq!(rc, 0);
        send_once(&client_fd, br#"{"op":"reload"}"#).expect("send reload");

        let ready = pool.accept_ready(&poller, &mut logger);
        assert_eq!(ready.len(), 1);
        let (token, req) = ready[0];
        assert_eq!(req, Request::Reload);
        assert!(!pool.reply(token, DispatchOutcome::WaitConverge, &poller, &mut logger));
        assert_eq!(pool.conns.len(), 1);

        // Client disconnects abruptly while parked in Converging.
        drop(client_fd);

        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
        let n = poller.wait(&mut events).expect("wait hup");
        assert!(n >= 1);
        let mut saw_token = false;
        for ev in &events[..n] {
            if ev.u64 == token {
                saw_token = true;
                pool.on_event(token, ev.events, &mut logger);
            }
        }
        assert!(saw_token, "epoll must deliver hangup for parked peer");
        assert!(
            pool.conns.is_empty(),
            "disconnected parked peer must be removed immediately (no busy-spin)"
        );

        std::fs::remove_file(&path).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn half_closed_parked_client_still_receives_reply() {
        let path = tmp_socket("halfclose");
        let root = std::env::temp_dir().join(format!("flux-ctl-halfclose-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = crate::layout::Layout::at(root.clone());
        layout.ensure().expect("layout");
        let mut logger = Logger::open(&layout);
        let poller = Poller::new().expect("poller");
        let mut pool = ControlPool::bind(&path, 1024).expect("pool");
        poller.add(pool.server_fd(), 1).expect("add server");

        let client_fd = seqpacket_socket(false).expect("client sock");
        let (addr, len) = sockaddr_un(&path).expect("sockaddr");
        // SAFETY: valid sockaddr for connect.
        let rc =
            unsafe { libc::connect(client_fd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
        assert_eq!(rc, 0);
        send_once(&client_fd, br#"{"op":"reload"}"#).expect("send reload");

        let ready = pool.accept_ready(&poller, &mut logger);
        assert_eq!(ready.len(), 1);
        let (token, req) = ready[0];
        assert_eq!(req, Request::Reload);
        assert!(!pool.reply(token, DispatchOutcome::WaitConverge, &poller, &mut logger));
        assert_eq!(pool.conns.len(), 1);

        // Client half-closes its write side (`SHUT_WR`) while keeping its read
        // side open to receive the daemon's reply.
        // SAFETY: valid client socket fd.
        let rc = unsafe { libc::shutdown(client_fd.as_raw_fd(), libc::SHUT_WR) };
        assert_eq!(rc, 0);

        // Drain any epoll event delivered for `SHUT_WR` (must NOT drop peer!).
        // Arm a short one-shot sentinel timer so `poller.wait()` never blocks
        // indefinitely once the fix stops waking epoll on `EPOLLRDHUP`.
        let sentinel = Timer::new().expect("sentinel timer");
        poller.add(sentinel.as_raw_fd(), 99).expect("add sentinel");
        sentinel.arm(Duration::from_millis(50));
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
        let n = poller.wait(&mut events).expect("wait");
        for ev in &events[..n] {
            if ev.u64 == token {
                pool.on_event(token, ev.events, &mut logger);
            }
        }
        sentinel.drain();
        let _ = poller.del(sentinel.as_raw_fd());
        assert_eq!(
            pool.conns.len(),
            1,
            "half-closed client (SHUT_WR) must remain parked to receive its reply"
        );

        let expected = sample_response();
        pool.complete_waiting(false, &poller, &mut logger, || expected.clone());

        let mut buf = vec![0u8; MAX_RESPONSE_BYTES];
        let n = recv_once(&client_fd, &mut buf).expect("client receives reply");
        assert!(n > 0, "half-closed client must receive the response frame");
        let got: Response = control_wire::from_line(std::str::from_utf8(&buf[..n]).unwrap())
            .expect("decode response");
        assert_eq!(got, expected);

        std::fs::remove_file(&path).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn waiting_pool_cap_preserves_headroom_for_immediate_control_requests() {
        let path = tmp_socket("headroom");
        let root = std::env::temp_dir().join(format!("flux-ctl-headroom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = crate::layout::Layout::at(root.clone());
        layout.ensure().expect("layout");
        let mut logger = Logger::open(&layout);
        let poller = Poller::new().expect("poller");
        let mut pool = ControlPool::bind(&path, 1024).expect("pool");
        let (addr, len) = sockaddr_un(&path).expect("sockaddr");

        let mut parked_clients = Vec::new();
        for _ in 0..MAX_WAITING_CONNECTIONS {
            assert!(pool.can_park_waiting());
            let cfd = seqpacket_socket(false).expect("client sock");
            // SAFETY: valid sockaddr for connect.
            let rc =
                unsafe { libc::connect(cfd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
            assert_eq!(rc, 0);
            send_once(&cfd, br#"{"op":"subscribe"}"#).expect("send subscribe");
            let ready = pool.accept_ready(&poller, &mut logger);
            assert_eq!(ready.len(), 1);
            assert!(!pool.reply(
                ready[0].0,
                DispatchOutcome::WaitSubscribe,
                &poller,
                &mut logger
            ));
            parked_clients.push(cfd);
        }
        assert!(
            !pool.can_park_waiting(),
            "parking MAX_WAITING_CONNECTIONS must saturate waiting pool"
        );

        // Even with the waiting pool full, an immediate `status` or `stop`
        // client MUST still be accepted and answered without starvation.
        let status_fd = seqpacket_socket(false).expect("status sock");
        // SAFETY: valid sockaddr for connect.
        let rc =
            unsafe { libc::connect(status_fd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
        assert_eq!(rc, 0);
        send_once(&status_fd, br#"{"op":"status"}"#).expect("send status");
        let ready = pool.accept_ready(&poller, &mut logger);
        assert_eq!(
            ready.len(),
            1,
            "reserved control slots must still accept immediate requests when waiting pool is full"
        );
        assert_eq!(ready[0].1, Request::Status);
        let expected = sample_response();
        assert!(!pool.reply(
            ready[0].0,
            DispatchOutcome::Reply {
                response: Box::new(expected.clone()),
                stop_after: false,
            },
            &poller,
            &mut logger,
        ));
        let mut buf = vec![0u8; MAX_RESPONSE_BYTES];
        let n = recv_once(&status_fd, &mut buf).expect("status reply");
        let got: Response = control_wire::from_line(std::str::from_utf8(&buf[..n]).unwrap())
            .expect("decode status");
        assert_eq!(got, expected);

        drop(parked_clients);
        std::fs::remove_file(&path).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reply_all_waiters_notifies_converging_and_subscribing_but_keeps_stopping() {
        let path = tmp_socket("waiters");
        let root = std::env::temp_dir().join(format!("flux-ctl-waiters-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = crate::layout::Layout::at(root.clone());
        layout.ensure().expect("layout");
        let mut logger = Logger::open(&layout);
        let poller = Poller::new().expect("poller");
        let mut pool = ControlPool::bind(&path, 1024).expect("pool");
        let (addr, len) = sockaddr_un(&path).expect("sockaddr");

        let mut park = |payload: &[u8], outcome: DispatchOutcome| -> OwnedFd {
            let cfd = seqpacket_socket(false).expect("client sock");
            // SAFETY: valid sockaddr for connect.
            let rc =
                unsafe { libc::connect(cfd.as_raw_fd(), std::ptr::addr_of!(addr).cast(), len) };
            assert_eq!(rc, 0);
            send_once(&cfd, payload).expect("send");
            let ready = pool.accept_ready(&poller, &mut logger);
            assert_eq!(ready.len(), 1);
            assert!(!pool.reply(ready[0].0, outcome, &poller, &mut logger));
            cfd
        };
        let conv_fd = park(br#"{"op":"reload"}"#, DispatchOutcome::WaitConverge);
        let sub_fd = park(br#"{"op":"subscribe"}"#, DispatchOutcome::WaitSubscribe);
        let _stop_fd = park(br#"{"op":"stop"}"#, DispatchOutcome::WaitStop);

        let mut stopping = sample_response();
        stopping.ok = false;
        stopping.last_error = Some("daemon_stopping".to_string());
        pool.reply_all_waiters(&stopping);

        assert!(!pool.has_converging_peers());
        assert!(!pool.has_subscribing_peers());
        assert!(pool.has_stopping_peers());
        let mut buf = vec![0u8; MAX_RESPONSE_BYTES];
        for fd in [&conv_fd, &sub_fd] {
            let n = recv_once(fd, &mut buf).expect("waiter reply");
            let got: Response = control_wire::from_line(std::str::from_utf8(&buf[..n]).unwrap())
                .expect("decode waiter reply");
            assert_eq!(got, stopping);
        }

        std::fs::remove_file(&path).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    fn sample_response() -> Response {
        use flux_core::control_wire::{
            Counters, EngineStatus, PolicyCounts, RootManagerStatus, State,
        };
        Response {
            ok: true,
            version: flux_core::VERSION.to_string(),
            state: State::Inactive,
            traffic: flux_core::control_wire::Traffic::Direct,
            generation: 0,
            backoff_seconds: 0,
            root_manager: RootManagerStatus::default(),
            engine: EngineStatus::Stopped,
            policy: PolicyCounts::default(),
            nodes: Default::default(),
            ssid: None,
            network: Default::default(),
            uplinks: vec![],
            counters: Counters::default(),
            warnings: vec![],
            hints: vec![],
            last_error: None,
        }
    }
}
