//! Low-level sing-box process primitives: effective config generation, port
//! drawing, `sing-box check -c`, hardened `fork`/`exec`, pidfd signalling,
//! `/proc/<pid>/stat` + `/proc/<pid>/exe` identity verification, and reaping.
//!
//! The engine is an **unmodified official release asset**, recorded in
//! `build-info.toml`; Flux never patches it (blueprint §9.7, D19).
//!
//! Higher-level generation transitions and recovery live in [`crate::engine_fsm`].

use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use flux_core::engine_config::{
    EngineConfigError, EngineParams, EMPTY_GROUP_TAG, LISTEN_PORT_MAX, LISTEN_PORT_MIN, LISTEN_V4,
    LISTEN_V6,
};

use crate::layout::Layout;
#[cfg(test)]
use crate::limits::ENGINE_KILL_WAIT;
use crate::limits::{ENGINE_POLL_INTERVAL, ENGINE_REAP_POLL};
use crate::listeners::SocketExpectation;

/// Grace period between `SIGTERM` and `SIGKILL` on a normal stop (§9.4 step 3).
pub const TERMINATE_GRACE: Duration = Duration::from_secs(3);

/// Total readiness deadline for the four listener sockets (§9.5).
pub const READY_DEADLINE: Duration = Duration::from_secs(5);

/// Cold-start readiness deadline when a config declares remote rule sets and
/// the engine cache database (`sing-box.db`) has not been populated yet.
/// Gives `sing-box` enough time to download initial `.srs` rule sets and bind
/// its four tproxy listeners without triggering a 5-second kill loop.
pub const COLD_RULE_SET_READY_DEADLINE: Duration = Duration::from_secs(30);

/// Deadline for one `sing-box check -c` run. The check is a short-lived local
/// parse; crossing this means the engine binary is wedged, not slow.
pub const CHECK_DEADLINE: Duration = Duration::from_secs(15);

/// Bytes of engine output retained for diagnostics (per run).
const OUTPUT_CAP: usize = 64 * 1024;
/// Max `read` calls per drain, including bytes discarded after [`OUTPUT_CAP`].
const OUTPUT_READ_BUDGET: u32 = 16;

/// One asynchronously supervised `sing-box check -c` process.
///
/// The daemon registers [`pidfd`](Self::pidfd) and
/// [`output_fd`](Self::output_fd) in epoll. Tests and the standalone `check`
/// command may instead drive [`finish`](Self::finish) in a bounded loop.
#[derive(Debug)]
pub struct EngineCheck {
    pid: libc::pid_t,
    pidfd: OwnedFd,
    output: OwnedFd,
    captured: Vec<u8>,
}

impl EngineCheck {
    /// The pidfd whose readability means the check process exited.
    pub fn pidfd(&self) -> RawFd {
        self.pidfd.as_raw_fd()
    }

    /// The non-blocking merged stdout/stderr pipe.
    pub fn output_fd(&self) -> RawFd {
        self.output.as_raw_fd()
    }

    /// Drains currently available output without waiting.
    /// Saving stops at [`OUTPUT_CAP`]; reading stops at a bounded number of
    /// `read`s so a flooding child cannot occupy the reactor (rc.3 R08).
    pub fn drain_output(&mut self) {
        let mut chunk = [0u8; 4096];
        for _ in 0..OUTPUT_READ_BUDGET {
            // SAFETY: `output` is a valid non-blocking fd and `chunk` is a
            // valid writable buffer for the duration of the call.
            let n = unsafe {
                libc::read(
                    self.output.as_raw_fd(),
                    chunk.as_mut_ptr().cast(),
                    chunk.len(),
                )
            };
            if n > 0 {
                if self.captured.len() < OUTPUT_CAP {
                    let n = n as usize;
                    let keep = n.min(OUTPUT_CAP - self.captured.len());
                    self.captured.extend_from_slice(&chunk[..keep]);
                }
                continue;
            }
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }

    /// Returns `None` while the process is live, otherwise reaps it and
    /// returns the completed check result. This method never waits for exit.
    pub fn finish(&mut self) -> Result<Option<Result<(), EngineError>>, EngineError> {
        self.drain_output();
        let status = loop {
            let mut status = 0;
            // SAFETY: `self.pid` is our own check child; `WNOHANG` never blocks.
            let rc = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
            if rc == self.pid {
                break status;
            }
            if rc == 0 {
                return Ok(None);
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Another wait path cannot exist in the single-threaded daemon,
            // but ECHILD still means there is nothing left to reap and must
            // not strand the transaction forever.
            if e.raw_os_error() == Some(libc::ECHILD) {
                return Ok(Some(Err(EngineError::Io(e))));
            }
            return Err(EngineError::Io(e));
        };
        self.drain_output();
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            Ok(Some(Ok(())))
        } else {
            Ok(Some(Err(EngineError::CheckFailed {
                exit: format_wait_status(status),
                output_head: head_lines(&self.captured, 8),
            })))
        }
    }

    /// Sends SIGKILL to a still-running check. Reaping remains event-driven
    /// through [`finish`](Self::finish).
    pub fn kill(&mut self) -> io::Result<()> {
        pidfd_kill(&self.pidfd, libc::SIGKILL)
    }

    /// Builds the stable timeout result from output captured so far.
    pub fn timeout_error(&mut self) -> EngineError {
        self.drain_output();
        EngineError::CheckTimedOut {
            output_head: head_lines(&self.captured, 8),
        }
    }
}

/// Cap on a single buffered engine stdout/stderr line.
const ENGINE_LINE_CAP: usize = 8 * 1024;

/// Line-oriented non-blocking output buffer for a supervised engine child.
#[derive(Debug, Default)]
pub(crate) struct LineBuffer {
    buf: Vec<u8>,
}

impl LineBuffer {
    pub(crate) fn drain_child(&mut self, child: &EngineChild, log: &mut dyn FnMut(&str)) {
        let mut chunk = [0u8; 4096];
        for _ in 0..OUTPUT_READ_BUDGET {
            // SAFETY: valid non-blocking pipe fd and buffer.
            let n = unsafe {
                libc::read(
                    child.output.as_raw_fd(),
                    chunk.as_mut_ptr().cast(),
                    chunk.len(),
                )
            };
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if n <= 0 {
                break;
            }
            for byte in &chunk[..n as usize] {
                if *byte == b'\n' {
                    let line = String::from_utf8_lossy(&self.buf).into_owned();
                    log(&format!("engine[{}]: {line}", child.pid));
                    self.buf.clear();
                } else if self.buf.len() < ENGINE_LINE_CAP {
                    self.buf.push(*byte);
                }
            }
        }
    }

    pub(crate) fn flush(&mut self, pid: i32, log: &mut dyn FnMut(&str)) {
        if self.buf.is_empty() {
            return;
        }
        let line = String::from_utf8_lossy(&self.buf).into_owned();
        log(&format!("engine[{pid}]: {line}"));
        self.buf.clear();
    }
}

/// Returns [`COLD_RULE_SET_READY_DEADLINE`] when `user` declares remote rule
/// sets and its cache database is not yet populated on disk, otherwise the
/// tight warm [`READY_DEADLINE`].
///
/// Matches official `sing-box` (`option.CacheFileOptions.Path`): when
/// `experimental.cache_file.enabled == true` and `path` is omitted, `null`, or
/// `""`, resolves `"cache.db"` relative to `spec.workdir`.
pub(crate) fn ready_deadline_for(user: &serde_json::Value, spec: &EngineSpec) -> Duration {
    if !flux_core::engine_config::has_remote_rule_set(user) {
        return READY_DEADLINE;
    }
    let cache_warm = user
        .pointer("/experimental/cache_file")
        .and_then(serde_json::Value::as_object)
        .filter(|cache| cache.get("enabled").and_then(serde_json::Value::as_bool) == Some(true))
        .and_then(|cache| match cache.get("path") {
            None | Some(serde_json::Value::Null) => Some("cache.db"),
            Some(serde_json::Value::String(path)) if path.is_empty() => Some("cache.db"),
            Some(serde_json::Value::String(path)) => Some(path.as_str()),
            Some(_) => None,
        })
        .is_some_and(|path| {
            let resolved = if PathBuf::from(path).is_absolute() {
                PathBuf::from(path)
            } else {
                spec.workdir.join(path)
            };
            fs::metadata(resolved).is_ok_and(|meta| meta.is_file() && meta.len() > 0)
        });
    if cache_warm {
        READY_DEADLINE
    } else {
        COLD_RULE_SET_READY_DEADLINE
    }
}

/// How the engine is launched and which sockets prove it ready.
///
/// Production uses the fixed listener addresses; tests substitute loopback so
/// a fake engine can bind without `IP_TRANSPARENT` root privileges. This is
/// parameterisation of the same code path, not a second implementation.
#[derive(Debug, Clone)]
pub struct EngineSpec {
    /// The official sing-box binary.
    pub binary: PathBuf,
    /// Working directory for the child (relative engine paths land here).
    pub workdir: PathBuf,
    /// IPv4 listener address the readiness check expects.
    pub listen_v4: Ipv4Addr,
    /// IPv6 listener address the readiness check expects.
    pub listen_v6: Ipv6Addr,
    /// Whether readiness requires `IP_TRANSPARENT` / `IPV6_TRANSPARENT`.
    /// Always true in release builds and production; false only in debug-only
    /// unprivileged test bypass mode where fake engines cannot set TPROXY.
    pub require_transparent: bool,
}

/// Environment overrides for the listener addresses. Test hooks with the same
/// status as [`crate::layout::RUNTIME_ROOT_ENV`]: they let an integration test
/// run the full daemon with a fake engine bound to loopback, where binding the
/// production addresses would need root. Production never sets them.
pub const LISTEN_V4_ENV: &str = "FLUX_LISTEN_V4";
/// IPv6 counterpart of [`LISTEN_V4_ENV`].
pub const LISTEN_V6_ENV: &str = "FLUX_LISTEN_V6";

impl EngineSpec {
    /// The production spec: module-shipped binary, fixed listener addresses
    /// (loopback overrides honoured only via the documented test hooks).
    pub fn product(layout: &Layout) -> Self {
        let listen_v4 = if cfg!(debug_assertions) {
            std::env::var(LISTEN_V4_ENV)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(LISTEN_V4)
        } else {
            LISTEN_V4
        };
        let listen_v6 = if cfg!(debug_assertions) {
            std::env::var(LISTEN_V6_ENV)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(LISTEN_V6)
        } else {
            LISTEN_V6
        };
        let test_bypass = cfg!(debug_assertions)
            && std::env::var_os("FLUX_TEST_SKIP_DATAPLANE").as_deref()
                == Some(std::ffi::OsStr::new("1"));
        Self {
            binary: layout.engine_binary(),
            workdir: layout.root().to_path_buf(),
            listen_v4,
            listen_v6,
            require_transparent: !test_bypass,
        }
    }

    /// Check and run share this spec. Tests that only need `check` still pass
    /// a workdir so relative resources resolve the same way as production.
    #[cfg(test)]
    pub fn for_binary(binary: PathBuf, workdir: PathBuf) -> Self {
        Self {
            binary,
            workdir,
            listen_v4: Ipv4Addr::UNSPECIFIED,
            listen_v6: Ipv6Addr::UNSPECIFIED,
            require_transparent: false,
        }
    }

    pub(crate) fn expectations(&self, params: &EngineParams) -> [SocketExpectation; 4] {
        [
            SocketExpectation {
                protocol: libc::IPPROTO_TCP as u8,
                addr: IpAddr::V4(self.listen_v4),
                port: params.port_v4,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_UDP as u8,
                addr: IpAddr::V4(self.listen_v4),
                port: params.port_v4,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_TCP as u8,
                addr: IpAddr::V6(self.listen_v6),
                port: params.port_v6,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_UDP as u8,
                addr: IpAddr::V6(self.listen_v6),
                port: params.port_v6,
            },
        ]
    }
}

/// A running (or just-exited, not yet reaped) sing-box child.
#[derive(Debug)]
pub struct EngineChild {
    pub pid: i32,
    /// Exact process identity; all signals go through `pidfd_send_signal`, so
    /// pid reuse can never kill a stranger (§13.3).
    pub pidfd: OwnedFd,
    /// `starttime` from `/proc/<pid>/stat` field 22, the second half of the
    /// `(pid, starttime)` composite identity (§13.3).
    pub start_time: u64,
    /// Becomes true only after `/proc/<pid>/exe` resolves to the configured
    /// engine binary. Spawn returns before exec completes, so readiness owns
    /// this final identity check.
    pub identity_verified: bool,
    pub params: EngineParams,
    /// Non-blocking read end of the child's merged stdout+stderr (§13.3
    /// requires capturing it; the reactor drains it into the log).
    pub output: OwnedFd,
    /// When the child was spawned; used only for the crash-backoff reset.
    pub spawned_at: Instant,
    /// How many of the four sockets the last readiness pass verified.
    pub sockets_verified: u8,
    /// Verified listener descriptors, in slot order (`tcp4, udp4, tcp6, udp6`),
    /// held transiently between readiness promotion and `register_listeners`.
    /// Consumed immediately upon registration so `fluxd` never retains extra
    /// references to the engine's sockets.
    pub listeners: Option<[OwnedFd; 4]>,
    /// Whether the steering program has been given them.
    pub registered: bool,
}

/// Why an engine operation failed. `token()` yields the stable §24.2
/// identifier; free-text detail belongs in `warnings`.
#[derive(Debug)]
pub enum EngineError {
    BinaryMissing(PathBuf),
    ConfigInvalid(EngineConfigError),
    WriteEffective(io::Error),
    CheckFailed { exit: String, output_head: String },
    CheckTimedOut { output_head: String },
    SpawnFailed(String),
    Exited { exit: String, output_head: String },
    NotReady { verified: u8 },
    Io(io::Error),
}

impl EngineError {
    /// The stable error token (§23.1, §24.2).
    pub fn token(&self) -> String {
        match self {
            EngineError::BinaryMissing(path) => {
                format!("engine_binary_missing:{}", path.display())
            }
            EngineError::ConfigInvalid(_) => "engine_config_invalid".to_string(),
            EngineError::CheckFailed { .. } => "engine_check_failed".to_string(),
            EngineError::CheckTimedOut { .. } => "engine_check_timeout".to_string(),
            EngineError::SpawnFailed(_) => "engine_spawn_failed".to_string(),
            EngineError::Exited { exit, .. } => format!("engine_exited:{exit}"),
            EngineError::NotReady { verified } => {
                format!("engine_not_ready:{verified}/4 sockets")
            }
            EngineError::WriteEffective(_) | EngineError::Io(_) => "engine_io_error".to_string(),
        }
    }

    /// Free-text context for the warnings channel.
    pub fn detail(&self) -> Option<String> {
        match self {
            EngineError::ConfigInvalid(e) => Some(describe_config_error(e)),
            EngineError::CheckFailed { exit, output_head } => Some(if output_head.is_empty() {
                format!("check exited with {exit}")
            } else {
                format!("check exited with {exit}: {output_head}")
            }),
            EngineError::CheckTimedOut { output_head } => Some(if output_head.is_empty() {
                "check timed out".to_string()
            } else {
                format!("check timed out: {output_head}")
            }),
            EngineError::Exited { output_head, .. } => {
                (!output_head.is_empty()).then(|| output_head.clone())
            }
            EngineError::SpawnFailed(detail) => Some(detail.clone()),
            EngineError::WriteEffective(e) | EngineError::Io(e) => Some(e.to_string()),
            EngineError::BinaryMissing(_) | EngineError::NotReady { .. } => None,
        }
    }
}

pub fn describe_config_error(e: &EngineConfigError) -> String {
    match e {
        EngineConfigError::NotAnObject => "template.json is not a JSON object".to_string(),
        EngineConfigError::UserSuppliedInbound => {
            "template.json declares its own inbounds; Flux injects the only two (blueprint §9.1)"
                .to_string()
        }
        EngineConfigError::InboundsNotArray => "`inbounds` is not an array".to_string(),
        EngineConfigError::ReservedTag(tag) => {
            if tag == EMPTY_GROUP_TAG {
                format!(
                    "tag `{tag}` is reserved for Flux's fail-closed empty-group block outbound; rename it"
                )
            } else {
                format!(
                    "tag `{tag}` is the tag of an inbound Flux injects; rename it (blueprint §9.6)"
                )
            }
        }
        EngineConfigError::OutboundsNotArray => {
            "template.json `outbounds` is absent or not an array".to_string()
        }
        EngineConfigError::NodeNotAnObject => {
            "a refined subscription node is not an outbound object".to_string()
        }
        EngineConfigError::NodeTagMissing => {
            "a refined subscription node has no non-empty tag".to_string()
        }
        EngineConfigError::UnfilledGroups(tags) => {
            let (subject, verb, them) = if tags.len() == 1 {
                ("group", "has", "it")
            } else {
                ("groups", "have", "them")
            };
            format!(
                "template.json is still a template: {subject} {} {verb} no members and there is \
                 no node to fill {them} with. Add subscriptions or list entries under [nodes] in flux.toml, or \
                 write the nodes into {them} yourself.",
                tags.join(", ")
            )
        }
    }
}

/// Two distinct random listener ports from the §9.1 range, above Android's
/// ephemeral range. Ports are collision avoidance, never identity.
///
/// Keep a TCP and UDP wildcard reservation for each family while choosing the
/// pair. The sockets are dropped before sing-box starts, so this cannot remove
/// the final bind race, but it avoids selecting a port already occupied by
/// either protocol.
pub fn draw_ports() -> io::Result<(u16, u16)> {
    let v4 = reserve_random_port(IpAddr::V4(Ipv4Addr::UNSPECIFIED), None)?;
    let v6_port = match reserve_random_port(IpAddr::V6(Ipv6Addr::UNSPECIFIED), Some(v4.port)) {
        Ok(v6) => v6.port,
        Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            draw_distinct_port(Some(v4.port))?
        }
        Err(error) => return Err(error),
    };
    Ok((v4.port, v6_port))
}

fn draw_distinct_port(excluded: Option<u16>) -> io::Result<u16> {
    for _ in 0..PORT_DRAW_ATTEMPTS {
        let port = draw_port()?;
        if excluded != Some(port) {
            return Ok(port);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "could not draw a distinct listener port",
    ))
}

const PORT_DRAW_ATTEMPTS: usize = 128;

struct PortReservation {
    port: u16,
    _tcp: TcpListener,
    _udp: UdpSocket,
}

impl PortReservation {
    fn bind(address: IpAddr, port: u16) -> io::Result<Self> {
        let tcp = TcpListener::bind((address, port))?;
        let udp = UdpSocket::bind((address, port))?;
        Ok(Self {
            port,
            _tcp: tcp,
            _udp: udp,
        })
    }
}

fn reserve_random_port(address: IpAddr, excluded: Option<u16>) -> io::Result<PortReservation> {
    let mut last_collision = None;
    for _ in 0..PORT_DRAW_ATTEMPTS {
        let port = draw_port()?;
        if excluded == Some(port) {
            continue;
        }
        match PortReservation::bind(address, port) {
            Ok(reservation) => return Ok(reservation),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                last_collision = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_collision.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            "could not reserve a distinct listener port",
        )
    }))
}

fn draw_port() -> io::Result<u16> {
    let span = (LISTEN_PORT_MAX - LISTEN_PORT_MIN) as u32 + 1;
    // Rejection sampling for a uniform draw without modulo bias.
    let limit = (u32::from(u16::MAX) + 1) / span * span;
    loop {
        let mut bytes = [0u8; 2];
        // SAFETY: the buffer is valid for its length; getrandom fills it.
        let rc = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), 2, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc != 2 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short read from getrandom",
            ));
        }
        let draw = u32::from(u16::from_ne_bytes(bytes));
        if draw < limit {
            return Ok(LISTEN_PORT_MIN + (draw % span) as u16);
        }
    }
}

/// Creates a `MFD_CLOEXEC | MFD_ALLOW_SEALING` anonymous memory file (adding
/// `MFD_NOEXEC_SEAL` on Linux 6.3+ for `vm.memfd_noexec = 2` compatibility)
/// holding `bytes`, rewinds to offset `0`, and seals it permanently against
/// writes, resizes, and further seal changes.
pub fn create_sealed_config_memfd(bytes: &[u8]) -> io::Result<OwnedFd> {
    // Linux 6.3+ `MFD_NOEXEC_SEAL` (required when `vm.memfd_noexec = 2`).
    const MFD_NOEXEC_SEAL: libc::c_ulong = 0x0008;
    let base_flags = (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_ulong;
    // SAFETY: static NUL-terminated name and valid memfd_create flags; the
    // returned descriptor is wrapped in `OwnedFd` immediately.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"flux-singbox-cfg".as_ptr(),
            base_flags | MFD_NOEXEC_SEAL,
        )
    };
    let raw = if raw < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINVAL) {
            // SAFETY: static NUL-terminated name and valid memfd_create flags
            // for pre-6.3 kernels that reject `MFD_NOEXEC_SEAL`; the returned
            // descriptor is wrapped in `OwnedFd` immediately.
            let retry = unsafe {
                libc::syscall(
                    libc::SYS_memfd_create,
                    c"flux-singbox-cfg".as_ptr(),
                    base_flags,
                )
            };
            if retry < 0 {
                return Err(io::Error::last_os_error());
            }
            retry
        } else {
            return Err(err);
        }
    } else {
        raw
    };
    // SAFETY: freshly created descriptor owned exclusively by this call.
    let fd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: `bytes[written..]` is valid for the duration of `write`.
        let n = unsafe {
            libc::write(
                fd.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if n > 0 {
            written += n as usize;
        } else if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to config memfd",
            ));
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
    // SAFETY: `fd` is a valid seekable memfd.
    if unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: `fd` was created with `MFD_ALLOW_SEALING`.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Starts §9.4 step 1's `sing-box check -c /proc/self/fd/3` subprocess backed
/// by a sealed anonymous memfd (no disk file), with a pidfd and one
/// non-blocking merged output pipe. The child uses the same working directory
/// as [`spawn`], resets the daemon's blocked signal mask, and binds its
/// lifetime to the daemon via `PR_SET_PDEATHSIG(SIGKILL)`.
pub fn spawn_check(spec: &EngineSpec, config_bytes: &[u8]) -> Result<EngineCheck, EngineError> {
    let (pid, pidfd, output) = fork_exec_with_config(spec, c"check", config_bytes, false)?;
    set_nonblocking(output.as_raw_fd());
    Ok(EngineCheck {
        pid,
        pidfd,
        output,
        captured: Vec::new(),
    })
}

/// Runs a check to completion for CLI/tests from in-memory JSON bytes. The
/// daemon uses [`spawn_check`] directly so its reactor never sleeps or waits.
pub fn run_check_bytes(spec: &EngineSpec, config_bytes: &[u8]) -> Result<(), EngineError> {
    let mut check = spawn_check(spec, config_bytes)?;
    let deadline = Instant::now() + CHECK_DEADLINE;
    loop {
        if let Some(result) = check.finish()? {
            return result;
        }
        if Instant::now() >= deadline {
            let timeout = check.timeout_error();
            check.kill().map_err(EngineError::Io)?;
            while check.finish()?.is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
            return Err(timeout);
        }
        std::thread::sleep(ENGINE_REAP_POLL);
    }
}

/// Runs a check to completion for CLI/tests by reading `config` into a sealed
/// memfd. The daemon uses [`spawn_check`] directly.
pub fn run_check(spec: &EngineSpec, config: &Path) -> Result<(), EngineError> {
    if !spec.binary.exists() {
        return Err(EngineError::BinaryMissing(spec.binary.clone()));
    }
    let bytes = fs::read(config).map_err(EngineError::Io)?;
    run_check_bytes(spec, &bytes)
}

fn format_wait_status(status: libc::c_int) -> String {
    if libc::WIFEXITED(status) {
        format!("code={}", libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        format!("signal={}", libc::WTERMSIG(status))
    } else {
        "unknown".to_string()
    }
}

fn head_lines(bytes: &[u8], n: usize) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .take(n)
        .collect::<Vec<_>>()
        .join("\n")
}

fn set_nonblocking(fd: RawFd) {
    // SAFETY: fcntl F_GETFL/F_SETFL on a valid fd owned by the caller.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

/// pipe2(O_CLOEXEC): (read end, write end). CLOEXEC on both ends so the child
/// leaks neither across exec; the ends the child needs are dup2'd (which
/// clears CLOEXEC on the copy) before execve.
fn pipe2_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // SAFETY: fds is a valid 2-element array for the duration of the call.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both fds were just returned by the kernel and are owned nowhere else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Moves `fd` strictly above `3` (`F_DUPFD_CLOEXEC, 4`) so subsequent
/// `dup2(..., 0..=3)` calls cannot clobber another source descriptor or turn
/// `dup2(fd, fd)` into a no-op that preserves `FD_CLOEXEC`.
unsafe fn relocate_above_3(fd: RawFd) -> Option<RawFd> {
    if fd > 3 {
        return Some(fd);
    }
    // SAFETY: `fd` is an open descriptor in the post-fork child; `fcntl` with
    // `F_DUPFD_CLOEXEC` is async-signal-safe and returns a fresh fd `>= 4`.
    let moved = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 4) };
    (moved >= 0).then_some(moved)
}

fn fork_exec_with_config(
    spec: &EngineSpec,
    subcommand: &CStr,
    config_bytes: &[u8],
    isolate_run: bool,
) -> Result<(libc::pid_t, OwnedFd, OwnedFd), EngineError> {
    if !spec.binary.exists() {
        return Err(EngineError::BinaryMissing(spec.binary.clone()));
    }

    // Everything the child needs, allocated before fork.
    let binary = CString::new(spec.binary.as_os_str().as_bytes())
        .map_err(|_| EngineError::SpawnFailed("binary path contains NUL".to_string()))?;
    let workdir = CString::new(spec.workdir.as_os_str().as_bytes())
        .map_err(|_| EngineError::SpawnFailed("workdir contains NUL".to_string()))?;
    let argv: [*const libc::c_char; 5] = [
        binary.as_ptr(),
        subcommand.as_ptr(),
        c"-c".as_ptr(),
        c"/proc/self/fd/3".as_ptr(),
        std::ptr::null(),
    ];

    let (out_read, out_write) = pipe2_cloexec().map_err(EngineError::Io)?;
    let devnull = fs::OpenOptions::new()
        .read(true)
        .open("/dev/null")
        .map_err(EngineError::Io)?;
    let cfg_memfd =
        create_sealed_config_memfd(config_bytes).map_err(EngineError::WriteEffective)?;

    // SAFETY: getpid has no preconditions and cannot fail.
    let parent_pid = unsafe { libc::getpid() };

    // SAFETY: a subscription worker thread may be alive concurrently, so the
    // post-fork child calls strictly async-signal-safe raw syscalls (no heap
    // allocation, no stdio, no glibc `setxid` wrappers) until `execv`/`_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(EngineError::Io(io::Error::last_os_error()));
    }

    if pid == 0 {
        // === child ===
        // SAFETY: only async-signal-safe calls until execv/_exit.
        unsafe {
            // 1. Restore signal dispositions (SIGKILL/SIGSTOP cannot change)
            //    and unblock everything the daemon's signalfd mask blocked.
            if isolate_run {
                for sig in 1..=31 {
                    if sig != libc::SIGKILL && sig != libc::SIGSTOP {
                        libc::signal(sig, libc::SIG_DFL);
                    }
                }
            } else {
                for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGPIPE] {
                    libc::signal(sig, libc::SIG_DFL);
                }
            }
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());

            if isolate_run {
                // 2. Own session and process group, so the group can be signalled.
                if libc::setsid() < 0 {
                    report_exec_failure(out_write.as_raw_fd());
                }

                // 3. Clear supplementary groups via raw `SYS_setgroups` (bypasses
                //    glibc's non-async-signal-safe `setxid` lock when worker
                //    threads exist). EPERM (not root, e.g. host tests) is tolerable.
                if libc::syscall(libc::SYS_setgroups, 0usize, std::ptr::null::<libc::gid_t>()) != 0
                    && libc::geteuid() == 0
                {
                    report_exec_failure(out_write.as_raw_fd());
                }
            }

            // 4. Die with the parent, immediately.
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                libc::_exit(125);
            }

            // 5. Close the window where the parent died before PDEATHSIG
            //    took effect.
            if libc::getppid() != parent_pid {
                libc::_exit(124);
            }

            // 6. Prepare fds: stdin /dev/null, stdout+stderr into the pipe,
            //    sealed config memfd on fd 3 (`/proc/self/fd/3`). Relocate all
            //    three strictly above 3 first so no `dup2` can clobber another
            //    source or become a no-op that preserves `FD_CLOEXEC`.
            let Some(out_fd) = relocate_above_3(out_write.as_raw_fd()) else {
                report_exec_failure(out_write.as_raw_fd());
            };
            let Some(in_fd) = relocate_above_3(devnull.as_raw_fd()) else {
                report_exec_failure(out_fd);
            };
            let Some(cfg_fd) = relocate_above_3(cfg_memfd.as_raw_fd()) else {
                report_exec_failure(out_fd);
            };
            if libc::chdir(workdir.as_ptr()) != 0 {
                report_exec_failure(out_fd);
            }
            if libc::dup2(in_fd, 0) < 0
                || libc::dup2(out_fd, 1) < 0
                || libc::dup2(out_fd, 2) < 0
                || libc::dup2(cfg_fd, 3) < 0
            {
                report_exec_failure(out_fd);
            }

            // 7. Ensure no leaked non-CLOEXEC caller FDs >= 4 survive execv,
            //    while keeping `out_fd` open until exec succeeds for error
            //    reporting and keeping `0..=3` open for the child.
            crate::epoll::mark_fds_cloexec_from(4);
            libc::execv(binary.as_ptr(), argv.as_ptr());
            report_exec_failure(out_fd);
        }
        // `report_exec_failure` never returns; this is unreachable.
    }

    // === parent ===
    drop(out_write);
    drop(devnull);
    drop(cfg_memfd);

    let pidfd = pidfd_open(pid).map_err(|e| {
        // SAFETY: plain kill(2) on our own unreaped child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        reap_and_ignore(pid);
        EngineError::Io(e)
    })?;
    Ok((pid, pidfd, out_read))
}

/// §9.4 step 4: fork/exec the candidate in the fixed §13.3 order — restore
/// signal dispositions, `setsid()`, clear supplementary groups,
/// `PR_SET_PDEATHSIG(SIGKILL)`, re-check the parent pid, prepare fds (with the
/// sealed config memfd on fd 3), `execv`.
///
/// `PDEATHSIG` is `SIGKILL`, not `SIGTERM`: after an abnormal fluxd death
/// nobody is left to run a graceful deadline, and the engine owns no kernel
/// state that needs cleanup. Its listeners vanish at once; the capture routes
/// went with the daemon's anchor, and what the policy sent to the proxy meets
/// the floor (§8.8).
pub fn spawn(
    spec: &EngineSpec,
    config_bytes: &[u8],
    params: EngineParams,
) -> Result<EngineChild, EngineError> {
    let (pid, pidfd, out_read) = fork_exec_with_config(spec, c"run", config_bytes, true)?;
    let start_time = match proc_start_time(pid).filter(|time| *time != 0) {
        Some(start_time) => start_time,
        None => {
            if has_exited(&pidfd) {
                set_nonblocking(out_read.as_raw_fd());
                let output_head = drain_fd_head(out_read.as_raw_fd());
                let exit = reap_exited(&pidfd, pid).unwrap_or_else(|| reap_pid(pid));
                return Err(EngineError::Exited { exit, output_head });
            }
            let _ = pidfd_kill(&pidfd, libc::SIGKILL);
            reap_and_ignore(pid);
            return Err(EngineError::SpawnFailed(
                "child has no usable /proc starttime".to_string(),
            ));
        }
    };
    set_nonblocking(out_read.as_raw_fd());

    Ok(EngineChild {
        pid,
        pidfd,
        start_time,
        identity_verified: false,
        params,
        output: out_read,
        spawned_at: Instant::now(),
        sockets_verified: 0,
        listeners: None,
        registered: false,
    })
}

/// Writes a fixed diagnostic and `_exit(126)`. Child-side only; formatting or
/// allocation after fork would not be async-signal-safe.
unsafe fn report_exec_failure(output_fd: RawFd) -> ! {
    const MESSAGE: &[u8] = b"fluxd: child setup or exec failed\n";
    // SAFETY: write(2) is async-signal-safe; the fd is the held pipe end.
    unsafe {
        libc::write(output_fd, MESSAGE.as_ptr().cast(), MESSAGE.len());
        libc::_exit(126);
    }
}

fn reap_and_ignore(pid: i32) {
    // SAFETY: waitpid on our own child; WNOHANG in a short loop.
    unsafe {
        let mut status = 0;
        for _ in 0..100 {
            let rc = libc::waitpid(pid, &mut status, libc::WNOHANG);
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if rc != 0 {
                return;
            }
            std::thread::sleep(ENGINE_POLL_INTERVAL);
        }
    }
}

/// pidfd_open(2). Available since 5.3; the kernel floor is 5.15 (§1.1).
fn pidfd_open(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: raw syscall with valid arguments; the fd is immediately owned.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just returned by the kernel, not owned elsewhere.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// pidfd_send_signal(2): signals the exact process the fd refers to, so pid
/// reuse can never make us kill a stranger (§13.3).
fn pidfd_kill(pidfd: &OwnedFd, signal: i32) -> io::Result<()> {
    // SAFETY: raw syscall; null siginfo means the kernel builds SI_USER info.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::c_void>(),
            0u32,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        // ESRCH: already gone. That is the goal state, not an error.
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

/// Sends a signal to the exact child identity through its pidfd.
pub fn signal(child: &EngineChild, signal: i32) -> io::Result<()> {
    pidfd_kill(&child.pidfd, signal)
}

/// Whether the pidfd reports the process as exited (readable).
pub fn has_exited(pidfd: &OwnedFd) -> bool {
    poll_readable(pidfd.as_raw_fd(), Duration::ZERO)
}

fn poll_readable(fd: RawFd, timeout: Duration) -> bool {
    let deadline = (!timeout.is_zero()).then(|| Instant::now() + timeout);
    loop {
        let wait_ms = match deadline {
            None => 0,
            Some(d) => d
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(i32::MAX as u128) as i32,
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd is valid for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return false;
                }
                continue;
            }
            return false;
        }
        return rc > 0 && (pfd.revents & libc::POLLIN) != 0;
    }
}

/// `starttime` (field 22) from `/proc/<pid>/stat`, located from the LAST `)`
/// because comm may itself contain parentheses (§13.3). `Z`/`X` states are
/// rejected: a zombie is not a usable identity.
pub fn proc_start_time(pid: i32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = &stat[stat.rfind(')')? + 1..];
    let mut fields = after.split_ascii_whitespace();
    let state = fields.next()?;
    if state == "Z" || state == "X" {
        return None;
    }
    // `state` was field 3; starttime is field 22 → 19 fields further on.
    fields.nth(18)?.parse().ok()
}

pub fn verify_process_identity(child: &mut EngineChild, spec: &EngineSpec) -> io::Result<bool> {
    if child.identity_verified {
        return Ok(true);
    }
    let current_start = proc_start_time(child.pid).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("/proc/{}/stat is unavailable", child.pid),
        )
    })?;
    if current_start == 0 || current_start != child.start_time {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "child identity changed: starttime {} != {}",
                current_start, child.start_time
            ),
        ));
    }
    let actual = match fs::read_link(format!("/proc/{}/exe", child.pid)) {
        Ok(path) => path,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
            ) =>
        {
            // During kernel `begin_new_exec`, `/proc/<pid>/exe` can briefly
            // report ENOENT while `mm->exe_file` is swapped. Retry on the next
            // readiness tick (exited children are caught via `has_exited`).
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    let expected = fs::canonicalize(&spec.binary)?;
    if actual != expected {
        // `spawn` intentionally returns before the child reaches execve. The
        // first readiness tick may still see fluxd as /proc/<pid>/exe; keep
        // waiting, but never count a socket until the exact binary matches.
        return Ok(false);
    }
    child.identity_verified = true;
    Ok(true)
}

/// Drains whatever the child has written so far, for error context.
pub fn drain_output_head(child: &mut EngineChild) -> String {
    drain_fd_head(child.output.as_raw_fd())
}

fn drain_fd_head(fd: RawFd) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    for _ in 0..OUTPUT_READ_BUDGET {
        // SAFETY: valid fd and buffer; the fd is non-blocking.
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if n <= 0 || buf.len() >= OUTPUT_CAP {
            break;
        }
        buf.extend_from_slice(&chunk[..n as usize]);
    }
    head_lines(&buf, 8)
}

/// Non-blocking reap of an already-exited child (`waitpid(WNOHANG)` with
/// `EINTR` retry). Returns `None` if the child has not exited yet (so callers
/// on exit paths never accidentally signal or block on a live process).
pub fn reap_exited(pidfd: &OwnedFd, pid: libc::pid_t) -> Option<String> {
    if !has_exited(pidfd) {
        return None;
    }
    loop {
        let mut status = 0;
        // SAFETY: `pid` is our own child whose exit `pidfd` confirmed; `WNOHANG` never blocks.
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid {
            return Some(format_wait_status(status));
        }
        if rc == 0 {
            return None;
        }
        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return None;
    }
}

fn reap_pid(pid: libc::pid_t) -> String {
    loop {
        let mut status = 0;
        // SAFETY: waitpid on our own child after pidfd reported exit.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            return format_wait_status(status);
        }
        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return "unknown".to_string();
    }
}

#[cfg(test)]
fn reap(child: &EngineChild) -> String {
    reap_pid(child.pid)
}

/// Normal termination: `SIGTERM` → grace deadline → `SIGKILL`, exit confirmed
/// via pidfd, child reaped (§9.4 step 3). Returns the exit description.
#[cfg(test)]
pub fn terminate(child: &EngineChild, grace: Duration) -> io::Result<String> {
    if !has_exited(&child.pidfd) {
        pidfd_kill(&child.pidfd, libc::SIGTERM)?;
        if !poll_readable(child.pidfd.as_raw_fd(), grace) {
            pidfd_kill(&child.pidfd, libc::SIGKILL)?;
            if !poll_readable(child.pidfd.as_raw_fd(), ENGINE_KILL_WAIT) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "child survived SIGKILL confirmation window",
                ));
            }
        }
    }
    Ok(reap(child))
}

/// Whether a failed cold start should be retried on the backoff timer.
/// Deterministic config/binary failures wait for a config event instead.
pub(crate) fn is_retryable(e: &EngineError) -> bool {
    match e {
        EngineError::Exited { .. }
        | EngineError::NotReady { .. }
        | EngineError::CheckTimedOut { .. }
        | EngineError::SpawnFailed(_)
        | EngineError::WriteEffective(_)
        | EngineError::Io(_) => true,
        EngineError::BinaryMissing(_)
        | EngineError::ConfigInvalid(_)
        | EngineError::CheckFailed { .. } => false,
    }
}

/// Engine rotation is decided by the serialized generated artifact, including
/// insertion order. `Value` equality is intentionally not the criterion.
pub(crate) fn generated_bytes_equal(left: &serde_json::Value, right: &serde_json::Value) -> bool {
    match (serde_json::to_vec(left), serde_json::to_vec(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_in_range_and_distinct() {
        for _ in 0..64 {
            let (a, b) = draw_ports().expect("getrandom");
            assert!(a >= LISTEN_PORT_MIN && b >= LISTEN_PORT_MIN);
            assert_ne!(a, b);
        }
    }

    #[test]
    fn port_reservation_checks_both_transports() {
        let held_udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("hold UDP port");
        let udp_port = held_udp.local_addr().expect("UDP address").port();
        let udp_error = PortReservation::bind(IpAddr::V4(Ipv4Addr::UNSPECIFIED), udp_port)
            .err()
            .expect("occupied UDP port must be rejected");
        assert_eq!(udp_error.kind(), io::ErrorKind::AddrInUse);

        let held_tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("hold TCP port");
        let tcp_port = held_tcp.local_addr().expect("TCP address").port();
        let tcp_error = PortReservation::bind(IpAddr::V4(Ipv4Addr::UNSPECIFIED), tcp_port)
            .err()
            .expect("occupied TCP port must be rejected");
        assert_eq!(tcp_error.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn start_time_parses_a_comm_with_parentheses() {
        // SAFETY: getpid has no preconditions and cannot fail.
        let pid = unsafe { libc::getpid() };
        assert!(proc_start_time(pid).unwrap() > 0);
    }

    #[test]
    fn sealed_config_memfd_is_readable_cloexec_and_immutable() {
        let payload = br#"{"outbounds":[{"type":"direct","tag":"DIRECT"}]}"#;
        let fd = create_sealed_config_memfd(payload).expect("create_sealed_config_memfd");
        // SAFETY: valid owned memfd queried via fcntl(F_GETFD).
        let fd_flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0);
        let expected_seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        // SAFETY: valid owned memfd queried via fcntl(F_GET_SEALS).
        let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
        assert_eq!(seals & expected_seals, expected_seals);

        let read_back = fs::read(format!("/proc/self/fd/{}", fd.as_raw_fd())).expect("read memfd");
        assert_eq!(read_back, payload);

        // SAFETY: valid memfd and 1-byte buffer; must fail with EPERM due to F_SEAL_WRITE.
        let rc = unsafe { libc::write(fd.as_raw_fd(), b"x".as_ptr().cast(), 1) };
        assert_eq!(rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn check_reports_failure_output_and_missing_binary() {
        let mut dir = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        dir.push(format!("flux-engine-check-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("no-such-engine");
        let missing_spec = EngineSpec::for_binary(missing.clone(), dir.clone());
        match run_check(&missing_spec, Path::new("/dev/null")) {
            Err(EngineError::BinaryMissing(p)) => assert_eq!(p, missing),
            other => panic!("expected BinaryMissing, got {other:?}"),
        }

        let fake = dir.join("fake-engine");
        fs::write(&fake, "#!/bin/sh\necho 'bad config' >&2\nexit 1\n").unwrap();
        let mut perm = fs::metadata(&fake).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perm.set_mode(0o755);
        fs::set_permissions(&fake, perm.clone()).unwrap();
        let fake_spec = EngineSpec::for_binary(fake, dir.clone());
        match run_check(&fake_spec, Path::new("/dev/null")) {
            Err(EngineError::CheckFailed { exit, output_head }) => {
                assert_eq!(exit, "code=1");
                assert!(output_head.contains("bad config"));
            }
            other => panic!("expected CheckFailed, got {other:?}"),
        }

        let cwd_bin = dir.join("cwd-engine");
        fs::write(
            &cwd_bin,
            "#!/bin/sh\npwd > seen_cwd\ncat \"$3\" > seen_cfg\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&cwd_bin, perm).unwrap();
        let workdir = dir.join("work");
        fs::create_dir_all(&workdir).unwrap();
        let cwd_spec = EngineSpec::for_binary(cwd_bin, workdir.clone());
        run_check_bytes(&cwd_spec, br#"{"check":true}"#).expect("cwd check");
        let seen = fs::read_to_string(workdir.join("seen_cwd")).unwrap();
        assert_eq!(
            Path::new(seen.trim()).canonicalize().unwrap(),
            workdir.canonicalize().unwrap()
        );
        assert_eq!(
            fs::read_to_string(workdir.join("seen_cfg")).unwrap(),
            r#"{"check":true}"#
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn spawn_with_closed_stdio_preserves_stdout_and_stderr() {
        use std::os::unix::fs::PermissionsExt;
        let mut dir = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        dir.push(format!("flux-engine-stdio-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let script = dir.join("print-stdio.sh");
        fs::write(
            &script,
            "#!/bin/sh\necho STDOUT_OK\necho STDERR_OK >&2\necho \"CFG=$(cat \"$3\")\"\nexit 0\n",
        )
        .unwrap();
        let mut perm = fs::metadata(&script).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&script, perm).unwrap();
        let out_file = dir.join("captured.txt");

        // Fork an isolated helper so we can close fds 0, 1, 2 without
        // disturbing the test runner's own stdio descriptors.
        // SAFETY: single-purpose child writes captured output to `out_file` and exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: closing fds 0, 1, 2 in the isolated child process.
            unsafe {
                libc::close(0);
                libc::close(1);
                libc::close(2);
            }
            let spec = EngineSpec::for_binary(script.clone(), dir.clone());
            let params = EngineParams {
                generation: 1,
                port_v4: 50011,
                port_v6: 50012,
            };
            let result = match spawn(&spec, br#"{"ok":true}"#, params) {
                Ok(mut child) => {
                    let _ = poll_readable(child.pidfd.as_raw_fd(), Duration::from_secs(5));
                    let head = drain_output_head(&mut child);
                    let _ = terminate(&child, Duration::from_secs(1));
                    head
                }
                Err(EngineError::Exited { output_head, .. }) => output_head,
                Err(err) => format!("SPAWN_ERR:{err:?}"),
            };
            let _ = fs::write(&out_file, result.as_bytes());
            // SAFETY: immediate exit without running parent destructors.
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        // SAFETY: waitpid on our own child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);

        let captured = fs::read_to_string(&out_file).expect("captured output file");
        let _ = fs::remove_dir_all(&dir);
        assert!(
            captured.contains("STDOUT_OK")
                && captured.contains("STDERR_OK")
                && captured.contains(r#"CFG={"ok":true}"#),
            "child spawned with closed stdio must keep stdout, stderr, and fd 3 config open across exec; got: {captured:?}"
        );
    }

    #[test]
    fn ready_deadline_for_matches_sing_box_default_cache_db_and_explicit_paths() {
        let mut dir = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        dir.push(format!("flux-engine-ready-deadline-{}", unsafe {
            libc::getpid()
        }));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        let spec = EngineSpec::for_binary(dir.join("sing-box"), dir.clone());

        let with_remote = |cache_file: serde_json::Value| {
            serde_json::json!({
                "route": {
                    "rule_set": [{
                        "type": "remote",
                        "tag": "geosite-cn",
                        "format": "binary",
                        "url": "https://example.invalid/geosite-cn.srs"
                    }]
                },
                "experimental": {
                    "cache_file": cache_file
                }
            })
        };

        // 1. No remote rule set -> always tight warm deadline.
        let no_remote = serde_json::json!({
            "experimental": { "cache_file": { "enabled": true } }
        });
        assert_eq!(ready_deadline_for(&no_remote, &spec), READY_DEADLINE);

        // 2. Remote rule set + cache_file disabled -> cold deadline even if cache.db exists.
        let default_db = dir.join("cache.db");
        fs::write(&default_db, b"bbolt-bytes").unwrap();
        assert_eq!(
            ready_deadline_for(&with_remote(serde_json::json!({ "enabled": false })), &spec),
            COLD_RULE_SET_READY_DEADLINE
        );
        fs::remove_file(&default_db).unwrap();

        // 3. enabled: true with omitted path -> resolves `spec.workdir/cache.db`.
        let omitted = with_remote(serde_json::json!({ "enabled": true }));
        assert_eq!(
            ready_deadline_for(&omitted, &spec),
            COLD_RULE_SET_READY_DEADLINE,
            "missing cache.db must use cold deadline"
        );
        fs::write(&default_db, b"").unwrap();
        assert_eq!(
            ready_deadline_for(&omitted, &spec),
            COLD_RULE_SET_READY_DEADLINE,
            "0-byte cache.db must use cold deadline"
        );
        fs::write(&default_db, b"non-empty-cache").unwrap();
        assert_eq!(
            ready_deadline_for(&omitted, &spec),
            READY_DEADLINE,
            "non-empty default cache.db must use warm deadline"
        );

        // 4. enabled: true with empty path "" -> also resolves `spec.workdir/cache.db`.
        let empty_path = with_remote(serde_json::json!({ "enabled": true, "path": "" }));
        assert_eq!(ready_deadline_for(&empty_path, &spec), READY_DEADLINE);
        fs::remove_file(&default_db).unwrap();
        assert_eq!(
            ready_deadline_for(&empty_path, &spec),
            COLD_RULE_SET_READY_DEADLINE
        );

        // 5. Explicit relative path -> resolved relative to `spec.workdir`.
        let rel = with_remote(serde_json::json!({ "enabled": true, "path": "sub/custom.db" }));
        assert_eq!(
            ready_deadline_for(&rel, &spec),
            COLD_RULE_SET_READY_DEADLINE
        );
        fs::write(dir.join("sub/custom.db"), b"warm-rel").unwrap();
        assert_eq!(ready_deadline_for(&rel, &spec), READY_DEADLINE);

        // 6. Explicit absolute path -> checked directly.
        let abs_path = dir.join("abs.db");
        let abs = with_remote(serde_json::json!({
            "enabled": true,
            "path": abs_path.to_str().unwrap()
        }));
        assert_eq!(
            ready_deadline_for(&abs, &spec),
            COLD_RULE_SET_READY_DEADLINE
        );
        fs::write(&abs_path, b"warm-abs").unwrap();
        assert_eq!(ready_deadline_for(&abs, &spec), READY_DEADLINE);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaked_non_cloexec_high_fd_is_not_inherited_by_spawned_or_checked_children() {
        use std::os::unix::fs::PermissionsExt;

        let mut dir = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        dir.push(format!("flux-engine-highfd-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let out_file = dir.join("result.txt");

        // Isolate the leaked non-CLOEXEC pipe inside a helper child so parallel
        // tests in this process never observe our extra descriptor.
        // SAFETY: single-purpose helper creates a non-CLOEXEC pipe, exercises
        // `spawn`, `run_check_bytes`, and `close_inherited_high_fds`, writes results, and exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let mut pipe_fds = [0i32; 2];
            // SAFETY: valid 2-element array; `pipe(2)` deliberately omits O_CLOEXEC.
            if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
                // SAFETY: immediate exit in child.
                unsafe { libc::_exit(2) };
            }
            let leak_fd = pipe_fds[0].max(pipe_fds[1]);
            assert!(leak_fd >= 4);
            let script = dir.join("check-fd.sh");
            let body = format!(
                "#!/bin/sh\nif [ -e /proc/self/fd/{leak_fd} ]; then echo FD_INHERITED; exit 1; else echo FD_CLOSED; exit 0; fi\n"
            );
            let _ = fs::write(&script, body);
            if let Ok(meta) = fs::metadata(&script) {
                let mut perm = meta.permissions();
                perm.set_mode(0o755);
                let _ = fs::set_permissions(&script, perm);
            }
            let spec = EngineSpec::for_binary(script, dir.clone());
            let params = EngineParams {
                generation: 1,
                port_v4: 50021,
                port_v6: 50022,
            };

            let spawn_res = match spawn(&spec, b"{}", params) {
                Ok(mut child) => {
                    let _ = poll_readable(child.pidfd.as_raw_fd(), Duration::from_secs(5));
                    let head = drain_output_head(&mut child);
                    let _ = terminate(&child, Duration::from_secs(1));
                    head
                }
                Err(EngineError::Exited { output_head, .. }) => output_head,
                Err(err) => format!("SPAWN_ERR:{err:?}"),
            };
            let check_ok = run_check_bytes(&spec, b"{}").is_ok();

            // Helper itself still owns `leak_fd` until `close_inherited_high_fds()`.
            // SAFETY: valid fd query via fcntl(F_GETFD).
            let before_close = unsafe { libc::fcntl(leak_fd, libc::F_GETFD) } >= 0;
            crate::epoll::close_inherited_high_fds();
            // SAFETY: verifying `leak_fd` is now closed (returns -1 / EBADF).
            let after_close = unsafe { libc::fcntl(leak_fd, libc::F_GETFD) } < 0;

            let summary = format!(
                "spawn={spawn_res}|check_ok={check_ok}|before={before_close}|after={after_close}"
            );
            let _ = fs::write(&out_file, summary.as_bytes());
            // SAFETY: immediate exit without running parent destructors.
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        // SAFETY: waitpid on our own child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);

        let summary = fs::read_to_string(&out_file).expect("helper output");
        let _ = fs::remove_dir_all(&dir);
        assert!(
            summary.contains("spawn=FD_CLOSED")
                && summary.contains("check_ok=true")
                && summary.contains("before=true")
                && summary.contains("after=true"),
            "leaked non-CLOEXEC high fd must be closed on exec and by close_inherited_high_fds; got: {summary:?}"
        );
    }
}
