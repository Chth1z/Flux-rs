//! sing-box supervision: effective config, `check`, spawn, readiness, the
//! §9.4 candidate switch and graceful stop.
//!
//! The engine is an **unmodified official release asset**, recorded in build-info.toml;
//! Flux never patches it (blueprint §9.7, D19).
//!
//! Two ordering rules that are load-bearing, not style:
//!
//! * On a candidate switch the current generation file is **never renamed and
//!   never overwritten**, so step 6 can always restart the old generation from
//!   the exact bytes it was checked against (§9.4).
//! * Capture is withdrawn **before** the old child is terminated (§2.2.2,
//!   §9.4). A flow admitted while no listener is registered is dropped, not
//!   refused, so the routes that admit it must be gone first.
//!
//! Liveness is pidfd only. There is no heartbeat, no polling of any kind; the
//! bounded readiness backoff exists only during candidate startup and dies
//! with the reactor transaction (§9.5). SOCK_DIAG is a ProbeReady state
//! machine on epoll; the reactor MUST NOT block in `recv`. The §9.4
//! Checking → Waiting → Stopping machine lives here; the reactor only drives
//! it from epoll.

use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use flux_core::engine_config::{
    self, EngineConfigError, EngineParams, EMPTY_GROUP_TAG, LISTEN_PORT_MAX, LISTEN_PORT_MIN,
    LISTEN_V4, LISTEN_V6,
};
use flux_core::runtime::Generations;

use crate::epoll::{Poller, Timer};
use crate::layout::Layout;
use crate::netlink::sock_diag::{
    dump_retryable, pid_owns_inode, ProbeReady, ProbeStep, SocketExpectation,
};

/// Grace period between `SIGTERM` and `SIGKILL` on a normal stop (§9.4 step 3).
pub const TERMINATE_GRACE: Duration = Duration::from_secs(3);

/// Total readiness deadline for the four listener sockets (§9.5).
pub const READY_DEADLINE: Duration = Duration::from_secs(5);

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
    child: std::process::Child,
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
        let status = match self.child.try_wait() {
            Ok(Some(status)) => status,
            Ok(None) => return Ok(None),
            // Another wait path cannot exist in the single-threaded daemon,
            // but ECHILD still means there is nothing left to reap and must
            // not strand the transaction forever.
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => {
                return Ok(Some(Err(EngineError::Io(e))))
            }
            Err(e) => return Err(EngineError::Io(e)),
        };
        self.drain_output();
        if status.success() {
            Ok(Some(Ok(())))
        } else {
            Ok(Some(Err(EngineError::CheckFailed {
                exit: describe_exit(status),
                output_head: head_lines(&self.captured, 8),
            })))
        }
    }

    /// Sends SIGKILL to a still-running check. Reaping remains event-driven
    /// through [`finish`](Self::finish).
    pub fn kill(&mut self) -> io::Result<()> {
        match self.child.kill() {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Builds the stable timeout result from output captured so far.
    pub fn timeout_error(&mut self) -> EngineError {
        self.drain_output();
        EngineError::CheckFailed {
            exit: "timeout".to_string(),
            output_head: head_lines(&self.captured, 8),
        }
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
        let listen_v4 = std::env::var(LISTEN_V4_ENV)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(LISTEN_V4);
        let listen_v6 = std::env::var(LISTEN_V6_ENV)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(LISTEN_V6);
        Self {
            binary: layout.engine_binary(),
            workdir: layout.root().to_path_buf(),
            listen_v4,
            listen_v6,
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
    /// The immutable generation file this child was started from.
    pub effective: PathBuf,
    /// Non-blocking read end of the child's merged stdout+stderr (§13.3
    /// requires capturing it; the reactor drains it into the log).
    pub output: OwnedFd,
    /// When the child was spawned; used only for the crash-backoff reset.
    pub spawned_at: Instant,
    /// How many of the four sockets the last readiness pass verified.
    pub sockets_verified: u8,
    /// Inodes of the four listeners, in slot order, once readiness has proven
    /// this process owns all of them. What the steering program is given.
    pub listeners: Option<[u32; 4]>,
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
    SpawnFailed(String),
    Exited { exit: String, output_head: String },
    NotReady { verified: u8 },
    SocketOwnerMismatch { inode: u32 },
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
            EngineError::SpawnFailed(_) => "engine_spawn_failed".to_string(),
            EngineError::Exited { exit, .. } => format!("engine_exited:{exit}"),
            EngineError::NotReady { verified } => {
                format!("engine_not_ready:{verified}/4 sockets")
            }
            EngineError::SocketOwnerMismatch { .. } => "engine_socket_owner_mismatch".to_string(),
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
            EngineError::Exited { output_head, .. } => {
                (!output_head.is_empty()).then(|| output_head.clone())
            }
            EngineError::SpawnFailed(detail) => Some(detail.clone()),
            EngineError::SocketOwnerMismatch { inode } => Some(format!(
                "socket inode {inode} is not held by the candidate pid"
            )),
            EngineError::WriteEffective(e) | EngineError::Io(e) => Some(e.to_string()),
            EngineError::BinaryMissing(_) | EngineError::NotReady { .. } => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct OldGeneration {
    pub params: EngineParams,
    pub effective: PathBuf,
}

/// Cap on the buffered partial engine-output line.
const ENGINE_LINE_CAP: usize = 8 * 1024;

#[derive(Debug)]
pub(crate) struct SwitchPlan {
    pub generation: u64,
    pub params: EngineParams,
    pub candidate: PathBuf,
    pub user: serde_json::Value,
    pub empty_groups: Vec<String>,
    pub old: Option<OldGeneration>,
    /// True on a cold-start (not yet armed) candidate so the reactor arms
    /// the data plane after `sing-box check -c` succeeds and before `run` spawns.
    pub needs_arm_before_spawn: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckDisposition {
    Normal,
    TimedOut,
    Cancelled,
    SupervisionFailed,
}

#[derive(Debug)]
pub(crate) enum WaitRole {
    Candidate(SwitchPlan),
    Recovery { candidate_error: EngineError },
}

#[derive(Debug)]
pub(crate) enum StopNext {
    StartCandidate(SwitchPlan),
    Recover {
        plan: SwitchPlan,
        candidate_error: EngineError,
    },
    FinishRecoveryFailure {
        candidate_error: EngineError,
        recovery_error: EngineError,
    },
    Cancelled,
}

/// Event-driven §9.4 transaction. The reactor stores this and advances it
/// from pidfd, stdout and timerfd; there is no sleeping product path.
#[derive(Debug)]
pub(crate) enum EngineTransaction {
    Checking {
        check: EngineCheck,
        plan: SwitchPlan,
        deadline: Instant,
        disposition: CheckDisposition,
    },
    Waiting {
        child: EngineChild,
        role: WaitRole,
        deadline: Instant,
        backoff: Duration,
    },
    Stopping {
        child: EngineChild,
        next: StopNext,
        deadline: Instant,
        kill_sent: bool,
    },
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
                 no node to fill {them} with. Add sources under [nodes] in flux.toml, or \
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
/// either protocol (the previous random-only draw made that a flaky startup).
pub fn draw_ports() -> io::Result<(u16, u16)> {
    let v4 = reserve_random_port(IpAddr::V4(Ipv4Addr::UNSPECIFIED), None)?;
    let v6 = reserve_random_port(IpAddr::V6(Ipv6Addr::UNSPECIFIED), Some(v4.port))?;
    Ok((v4.port, v6.port))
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
        if rc != 2 {
            return Err(io::Error::last_os_error());
        }
        let draw = u32::from(u16::from_ne_bytes(bytes));
        if draw < limit {
            return Ok(LISTEN_PORT_MIN + (draw % span) as u16);
        }
    }
}

/// §9.4 step 1: writes `run/sing-box.<generation>.json` with
/// `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600, and fsyncs both the file and its
/// directory. The path is immutable for the life of the generation.
pub fn write_effective(
    layout: &Layout,
    effective: &serde_json::Value,
    generation: u64,
) -> Result<PathBuf, EngineError> {
    let path = layout.effective_path(generation);
    let bytes = serde_json::to_vec_pretty(effective)
        .map_err(|e| EngineError::WriteEffective(io::Error::new(io::ErrorKind::InvalidData, e)))?;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true) // O_CREAT | O_EXCL
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)
        .map_err(EngineError::WriteEffective)?;

    let write_and_sync = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        let dir = fs::File::open(layout.run_dir())?;
        dir.sync_all()
    })();
    if let Err(e) = write_and_sync {
        let _ = fs::remove_file(&path);
        return Err(EngineError::WriteEffective(e));
    }
    Ok(path)
}

/// Starts §9.4 step 1's `sing-box check -c <exact path>` subprocess with a
/// pidfd and one non-blocking merged output pipe. The child uses the same
/// working directory as [`spawn`], so relative resources in the candidate
/// resolve identically at check and at run.
pub fn spawn_check(spec: &EngineSpec, config: &Path) -> Result<EngineCheck, EngineError> {
    if !spec.binary.exists() {
        return Err(EngineError::BinaryMissing(spec.binary.clone()));
    }
    let (output, writer) = pipe2_cloexec().map_err(EngineError::Io)?;
    let stdout = fs::File::from(writer);
    let stderr = stdout.try_clone().map_err(EngineError::Io)?;
    let mut child = std::process::Command::new(&spec.binary)
        .arg("check")
        .arg("-c")
        .arg(config)
        .current_dir(&spec.workdir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(stdout))
        .stderr(std::process::Stdio::from(stderr))
        .spawn()
        .map_err(|e| EngineError::SpawnFailed(format!("{}: {e}", spec.binary.display())))?;

    let pid = i32::try_from(child.id()).map_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
        EngineError::SpawnFailed("check pid does not fit i32".to_string())
    })?;
    let pidfd = pidfd_open(pid).map_err(|e| {
        let _ = child.kill();
        let _ = child.wait();
        EngineError::Io(e)
    })?;
    set_nonblocking(output.as_raw_fd());
    Ok(EngineCheck {
        child,
        pidfd,
        output,
        captured: Vec::new(),
    })
}

/// Runs a check to completion for CLI/tests. The daemon uses
/// [`spawn_check`] directly so its reactor never sleeps or waits.
pub fn run_check(spec: &EngineSpec, config: &Path) -> Result<(), EngineError> {
    let mut check = spawn_check(spec, config)?;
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
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn describe_exit(status: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("code={code}"),
        (None, Some(sig)) => format!("signal={sig}"),
        (None, None) => "unknown".to_string(),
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

/// §9.4 step 4: fork/exec the candidate in the fixed §13.3 order — restore
/// signal dispositions, `setsid()`, clear supplementary groups,
/// `PR_SET_PDEATHSIG(SIGKILL)`, re-check the parent pid, prepare fds, `execve`.
///
/// `PDEATHSIG` is `SIGKILL`, not `SIGTERM`: after an abnormal fluxd death
/// nobody is left to run a graceful deadline, and the engine owns no kernel
/// state that needs cleanup. Its listeners vanish at once; the capture routes
/// went with the daemon's anchor, and what the policy sent to the proxy meets
/// the floor (§8.8).
pub fn spawn(
    spec: &EngineSpec,
    effective: &Path,
    params: EngineParams,
) -> Result<EngineChild, EngineError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if !spec.binary.exists() {
        return Err(EngineError::BinaryMissing(spec.binary.clone()));
    }

    // Everything the child needs, allocated before fork.
    let binary = CString::new(spec.binary.as_os_str().as_bytes())
        .map_err(|_| EngineError::SpawnFailed("binary path contains NUL".to_string()))?;
    let config = CString::new(effective.as_os_str().as_bytes())
        .map_err(|_| EngineError::SpawnFailed("config path contains NUL".to_string()))?;
    let workdir = CString::new(spec.workdir.as_os_str().as_bytes())
        .map_err(|_| EngineError::SpawnFailed("workdir contains NUL".to_string()))?;
    let arg_run = CString::new("run").unwrap();
    let arg_c = CString::new("-c").unwrap();
    let argv: [*const libc::c_char; 5] = [
        binary.as_ptr(),
        arg_run.as_ptr(),
        arg_c.as_ptr(),
        config.as_ptr(),
        std::ptr::null(),
    ];

    let (out_read, out_write) = pipe2_cloexec().map_err(EngineError::Io)?;
    let devnull = fs::OpenOptions::new()
        .read(true)
        .open("/dev/null")
        .map_err(EngineError::Io)?;

    // SAFETY: getpid has no preconditions and cannot fail.
    let parent_pid = unsafe { libc::getpid() };

    // SAFETY: fluxd is single-threaded (blueprint §10.4), so fork() does not
    // strand any lock; the child calls only async-signal-safe functions plus
    // execve, with all allocations done above.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(EngineError::Io(io::Error::last_os_error()));
    }

    if pid == 0 {
        // === child ===
        // SAFETY: only async-signal-safe calls until execve/_exit.
        unsafe {
            // 1. Restore signal dispositions (SIGKILL/SIGSTOP cannot change)
            //    and unblock everything the daemon's signalfd mask blocked.
            for sig in 1..=31 {
                if sig != libc::SIGKILL && sig != libc::SIGSTOP {
                    libc::signal(sig, libc::SIG_DFL);
                }
            }
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());

            // 2. Own session and process group, so the group can be signalled.
            if libc::setsid() < 0 {
                report_exec_failure(out_write.as_raw_fd());
            }

            // 3. Clear supplementary groups. EPERM (not root, e.g. host
            //    tests) is tolerable: there is nothing to drop then.
            if libc::setgroups(0, std::ptr::null()) != 0 && libc::geteuid() == 0 {
                report_exec_failure(out_write.as_raw_fd());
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

            // 6. Prepare fds: stdin /dev/null, stdout+stderr into the pipe.
            if libc::chdir(workdir.as_ptr()) != 0 {
                report_exec_failure(out_write.as_raw_fd());
            }
            if libc::dup2(devnull.as_raw_fd(), 0) < 0
                || libc::dup2(out_write.as_raw_fd(), 1) < 0
                || libc::dup2(out_write.as_raw_fd(), 2) < 0
            {
                report_exec_failure(out_write.as_raw_fd());
            }

            // 7. execve. All our other fds are CLOEXEC.
            libc::execv(binary.as_ptr(), argv.as_ptr());
            report_exec_failure(out_write.as_raw_fd());
        }
        // `report_exec_failure` never returns; this is unreachable.
    }

    // === parent ===
    drop(out_write);
    drop(devnull);

    let pidfd = pidfd_open(pid).map_err(|e| {
        // Exec already succeeded but we cannot supervise without a pidfd.
        // Killing by pid is safe here: the child is not reaped yet, so the
        // pid cannot have been reused.
        // SAFETY: plain kill(2) on our own unreaped child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        reap_and_ignore(pid);
        EngineError::Io(e)
    })?;
    let start_time = match proc_start_time(pid).filter(|time| *time != 0) {
        Some(start_time) => start_time,
        None => {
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
        effective: effective.to_path_buf(),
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
            if rc != 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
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
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd is valid for the duration of the call.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as i32) };
    rc > 0 && (pfd.revents & libc::POLLIN) != 0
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
    let actual = fs::read_link(format!("/proc/{}/exe", child.pid))?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    Pending { verified: u8 },
    Ready,
}

/// Cross-check SOCK_DIAG inodes against `/proc/<pid>/fd`.
pub fn verify_listener_inodes(
    child: &mut EngineChild,
    inodes: [Option<u32>; 4],
) -> Result<Readiness, EngineError> {
    let mut verified = 0u8;
    let mut all_present = true;
    for inode in inodes {
        match inode {
            Some(inode) => match pid_owns_inode(child.pid, inode) {
                Ok(true) => verified += 1,
                Ok(false) => return Err(EngineError::SocketOwnerMismatch { inode }),
                Err(e) => return Err(EngineError::Io(e)),
            },
            None => all_present = false,
        }
    }
    child.sockets_verified = verified;
    match inodes {
        [Some(tcp4), Some(udp4), Some(tcp6), Some(udp6)] if all_present && verified == 4 => {
            child.listeners = Some([tcp4, udp4, tcp6, udp6]);
            Ok(Readiness::Ready)
        }
        _ => Ok(Readiness::Pending { verified }),
    }
}

/// One readiness pass for tests: identity, then a bounded ProbeReady.
/// The reactor MUST NOT call this; it drives ProbeReady from epoll so a dump
/// cannot block disable (§9.5).
#[cfg(test)]
pub fn probe_ready(child: &mut EngineChild, spec: &EngineSpec) -> Result<Readiness, EngineError> {
    if has_exited(&child.pidfd) {
        let exit = reap(child);
        return Err(EngineError::Exited {
            exit,
            output_head: drain_output_head(child),
        });
    }
    if !verify_process_identity(child, spec).map_err(EngineError::Io)? {
        return Ok(Readiness::Pending { verified: 0 });
    }

    let mut probe = ProbeReady::start(spec.expectations(&child.params)).map_err(EngineError::Io)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match probe.on_readable().map_err(EngineError::Io)? {
            ProbeStep::Wait => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || !poll_readable(probe.as_raw_fd(), remaining) {
                    return Err(EngineError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "incomplete sock_diag dump (no NLMSG_DONE)",
                    )));
                }
            }
            ProbeStep::Pending { inodes, .. } => {
                return verify_listener_inodes(child, inodes);
            }
            ProbeStep::Ready { inodes } => {
                return verify_listener_inodes(child, inodes.map(Some));
            }
        }
    }
}

/// Drains whatever the child has written so far, for error context.
pub fn drain_output_head(child: &mut EngineChild) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    for _ in 0..OUTPUT_READ_BUDGET {
        // SAFETY: valid fd and buffer; the fd is non-blocking.
        let n = unsafe {
            libc::read(
                child.output.as_raw_fd(),
                chunk.as_mut_ptr().cast(),
                chunk.len(),
            )
        };
        if n <= 0 || buf.len() >= OUTPUT_CAP {
            break;
        }
        buf.extend_from_slice(&chunk[..n as usize]);
    }
    head_lines(&buf, 8)
}

fn reap(child: &EngineChild) -> String {
    // SAFETY: waitpid on our own child after pidfd reported exit.
    unsafe {
        let mut status = 0;
        let rc = libc::waitpid(child.pid, &mut status, 0);
        if rc != child.pid {
            return "unknown".to_string();
        }
        if libc::WIFEXITED(status) {
            format!("code={}", libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            format!("signal={}", libc::WTERMSIG(status))
        } else {
            "unknown".to_string()
        }
    }
}

/// Normal termination: `SIGTERM` → grace deadline → `SIGKILL`, exit confirmed
/// via pidfd, child reaped (§9.4 step 3). Returns the exit description.
pub fn terminate(child: &EngineChild, grace: Duration) -> io::Result<String> {
    if !has_exited(&child.pidfd) {
        pidfd_kill(&child.pidfd, libc::SIGTERM)?;
        if !poll_readable(child.pidfd.as_raw_fd(), grace) {
            pidfd_kill(&child.pidfd, libc::SIGKILL)?;
            if !poll_readable(child.pidfd.as_raw_fd(), Duration::from_secs(2)) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "child survived SIGKILL confirmation window",
                ));
            }
        }
    }
    Ok(reap(child))
}

/// Graceful stop outside a switch: publish `active=0` first (no-op until the
/// data plane exists), then terminate, then delete the generation file — it is
/// a generated artifact and cold start regenerates it.
#[cfg(test)]
pub fn stop_engine(child: &EngineChild) -> io::Result<String> {
    let effective = child.effective.clone();
    let exit = terminate(child, TERMINATE_GRACE)?;
    match fs::remove_file(&effective) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(exit)
}

/// Whether a failed cold start should be retried on the backoff timer.
/// Deterministic config/binary failures wait for a config event instead.
pub(crate) fn is_retryable(e: &EngineError) -> bool {
    match e {
        EngineError::Exited { .. }
        | EngineError::NotReady { .. }
        | EngineError::SocketOwnerMismatch { .. }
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

/// Stable epoll tokens owned by [`EngineSupervisor`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct EngineTokens {
    pub pidfd: u64,
    pub out: u64,
    pub tx_pidfd: u64,
    pub tx_out: u64,
    pub check_pidfd: u64,
    pub check_out: u64,
    pub sock_diag: u64,
}

/// Terminal or handoff event emitted by [`EngineSupervisor`] back to the reactor.
#[derive(Debug)]
pub(crate) enum EngineEvent {
    /// Transaction still in flight or idle.
    None,
    /// `sing-box check -c` passed for a cold-start candidate whose data plane
    /// has not been armed yet (Decision 1A). The reactor must enforce policy
    /// and call [`EngineSupervisor::launch_checked`] or [`EngineSupervisor::abort_checked`].
    CheckPassedNeedsArm { plan: Box<SwitchPlan> },
    /// A child reached 4/4 verified sockets and is awaiting listener registration.
    ReadyToRegister,
    /// The active supervised engine exited unexpectedly outside a transaction.
    ActiveExited {
        ran_for: Duration,
        exit: String,
        output_head: String,
    },
    /// A candidate or recovery transaction terminated in error.
    TransactionFailed {
        error: EngineError,
        recovery_error: Option<EngineError>,
        retryable: bool,
    },
    /// The old engine survived SIGKILL confirmation; supervision is retained.
    StopConfirmationFailed,
    /// All engine work was cancelled and stopped cleanly.
    Cancelled,
}

/// Owns the running engine child, the event-driven §9.4 transaction FSM
/// (`Checking -> Waiting -> Stopping -> Recovery`), the `SOCK_DIAG` probe,
/// generation numbering and child output line buffering.
pub(crate) struct EngineSupervisor {
    child: Option<EngineChild>,
    tx: Option<EngineTransaction>,
    activation_role: Option<WaitRole>,
    diag_probe: Option<ProbeReady>,
    cancel_requested: bool,
    timer: Timer,
    line_buf: Vec<u8>,
    pub generations: Generations,
    current_user: Option<serde_json::Value>,
    current_empty_groups: Vec<String>,
    tokens: EngineTokens,
    discarded_generations: Vec<u64>,
    check_supervision_detail: Option<String>,
}

impl EngineSupervisor {
    pub fn new(tokens: EngineTokens) -> io::Result<Self> {
        Ok(Self {
            child: None,
            tx: None,
            activation_role: None,
            diag_probe: None,
            cancel_requested: false,
            timer: Timer::new()?,
            line_buf: Vec::new(),
            generations: Generations::new(),
            current_user: None,
            current_empty_groups: Vec::new(),
            tokens,
            discarded_generations: Vec::new(),
            check_supervision_detail: None,
        })
    }

    pub fn timer_fd(&self) -> RawFd {
        self.timer.as_raw_fd()
    }

    pub fn child(&self) -> Option<&EngineChild> {
        self.child.as_ref()
    }

    pub fn has_child(&self) -> bool {
        self.child.is_some()
    }

    pub fn has_transaction(&self) -> bool {
        self.tx.is_some()
    }

    pub fn awaiting_commit(&self) -> bool {
        self.activation_role.is_some()
    }

    pub fn is_busy(&self) -> bool {
        self.tx.is_some() || self.activation_role.is_some()
    }

    pub fn is_cancelling(&self) -> bool {
        self.cancel_requested
    }

    pub fn current_user(&self) -> Option<&serde_json::Value> {
        self.current_user.as_ref()
    }

    pub fn current_empty_groups(&self) -> &[String] {
        &self.current_empty_groups
    }

    pub fn set_current_empty_groups(&mut self, empty_groups: Vec<String>) {
        self.current_empty_groups = empty_groups;
    }

    pub fn candidate_generation(&self) -> Option<u64> {
        match self.activation_role.as_ref() {
            Some(WaitRole::Candidate(plan)) => Some(plan.generation),
            _ => None,
        }
    }

    pub fn take_discarded_generations(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.discarded_generations)
    }

    pub fn needs_switch(&self, candidate: &serde_json::Value) -> bool {
        self.child.is_some()
            && self
                .current_user
                .as_ref()
                .is_none_or(|current| !generated_bytes_equal(current, candidate))
    }

    pub fn mark_registered(&mut self) {
        if let Some(child) = self.child.as_mut() {
            child.registered = true;
        }
    }

    /// Commits a child whose listeners were just registered. Returns the
    /// preserved candidate error when recovering an old generation, or `None`
    /// on a clean candidate commit / re-registration.
    pub fn commit_activation(
        &mut self,
        log: &mut dyn FnMut(&str),
    ) -> Option<(String, Option<String>)> {
        let child = self.child.as_ref()?;
        let generation = child.params.generation;
        self.generations.commit(generation);
        let recovered_error = match self.activation_role.take() {
            Some(WaitRole::Candidate(plan)) => {
                if let Some(old) = plan.old {
                    let _ = fs::remove_file(old.effective);
                }
                self.current_user = Some(plan.user);
                self.current_empty_groups = plan.empty_groups;
                log(&format!(
                    "generation {generation}: 4/4 listeners registered; selected flows are proxied"
                ));
                None
            }
            Some(WaitRole::Recovery { candidate_error }) => {
                log(&format!(
                    "generation {generation}: old generation recovered; selected flows are proxied"
                ));
                Some((candidate_error.token(), candidate_error.detail()))
            }
            None => {
                log(&format!(
                    "generation {generation}: listeners registered again"
                ));
                None
            }
        };
        self.cancel_requested = false;
        recovered_error
    }

    /// Handles a listener-registration or cache-commit failure on an awaiting
    /// child. Returns `None` when no activation transaction was in flight (so
    /// the caller should keep the child and queue a policy retry).
    pub fn fail_activation(
        &mut self,
        error: EngineError,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> Option<EngineEvent> {
        let role = self.activation_role.take()?;
        let Some(child) = self.child.take() else {
            return Some(self.finish_transaction_error(error, None));
        };
        let next = match role {
            WaitRole::Candidate(plan) => StopNext::Recover {
                plan,
                candidate_error: error,
            },
            WaitRole::Recovery { candidate_error } => StopNext::FinishRecoveryFailure {
                candidate_error,
                recovery_error: error,
            },
        };
        self.begin_stop(child, next, poller, log);
        Some(EngineEvent::None)
    }

    /// Starts §9.4 step 1 (`write_effective` + async `sing-box check -c`).
    #[allow(clippy::too_many_arguments)]
    pub fn start_generation(
        &mut self,
        layout: &Layout,
        spec: &EngineSpec,
        poller: &Poller,
        user: serde_json::Value,
        empty_groups: Vec<String>,
        generation: u64,
        needs_arm_before_spawn: bool,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let (port_v4, port_v6) = match draw_ports() {
            Ok(ports) => ports,
            Err(e) => return self.finish_transaction_error(EngineError::Io(e), None),
        };
        let params = EngineParams {
            generation,
            port_v4,
            port_v6,
        };
        let effective = match engine_config::build_effective(&user, &params) {
            Ok(value) => value,
            Err(e) => return self.finish_transaction_error(EngineError::ConfigInvalid(e), None),
        };
        let candidate = match write_effective(layout, &effective, generation) {
            Ok(path) => path,
            Err(e) => return self.finish_transaction_error(e, None),
        };
        let mut check = match spawn_check(spec, &candidate) {
            Ok(check) => check,
            Err(e) => {
                let _ = fs::remove_file(&candidate);
                return self.finish_transaction_error(e, None);
            }
        };
        let registration = poller
            .add(check.pidfd(), self.tokens.check_pidfd)
            .and_then(|()| poller.add(check.output_fd(), self.tokens.check_out));
        let disposition = match registration {
            Ok(()) => {
                self.check_supervision_detail = None;
                CheckDisposition::Normal
            }
            Err(e) => {
                let detail = format!("cannot watch engine check: {e}");
                log(&detail);
                self.check_supervision_detail = Some(detail);
                let _ = check.kill();
                CheckDisposition::SupervisionFailed
            }
        };
        self.tx = Some(EngineTransaction::Checking {
            check,
            plan: SwitchPlan {
                generation,
                params,
                candidate,
                user,
                empty_groups,
                old: None,
                needs_arm_before_spawn,
            },
            deadline: Instant::now() + CHECK_DEADLINE,
            disposition,
        });
        self.timer.arm(if disposition == CheckDisposition::Normal {
            CHECK_DEADLINE
        } else {
            Duration::from_millis(10)
        });
        EngineEvent::None
    }

    /// Resumes a cold-start candidate right after the reactor armed the data plane.
    pub fn launch_checked(
        &mut self,
        mut plan: SwitchPlan,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        plan.needs_arm_before_spawn = false;
        if self.cancel_requested {
            let _ = fs::remove_file(&plan.candidate);
            self.finish_cancelled(poller, log)
        } else if let Some(child) = self.child.take() {
            plan.old = Some(OldGeneration {
                params: child.params,
                effective: child.effective.clone(),
            });
            self.begin_stop(child, StopNext::StartCandidate(plan), poller, log);
            EngineEvent::None
        } else {
            self.start_candidate(plan, spec, poller, log)
        }
    }

    /// Cleans up a checked cold-start candidate when arming failed or the daemon
    /// became disabled/paused before spawning.
    pub fn abort_checked(&mut self, plan: SwitchPlan) {
        self.discarded_generations.push(plan.generation);
        let _ = fs::remove_file(&plan.candidate);
        if let Some(old) = plan.old {
            let _ = fs::remove_file(old.effective);
        }
    }

    pub fn on_check_exit(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let Some(transaction) = self.tx.take() else {
            return EngineEvent::None;
        };
        let EngineTransaction::Checking {
            mut check,
            plan,
            deadline,
            disposition,
        } = transaction
        else {
            // A check fd can already be present in the current epoll batch
            // when successful completion closes it and starts the candidate.
            self.tx = Some(transaction);
            return EngineEvent::None;
        };
        match check.finish() {
            Ok(Some(result)) => {
                self.complete_check(check, plan, disposition, result, spec, poller, log)
            }
            Ok(None) => {
                self.tx = Some(EngineTransaction::Checking {
                    check,
                    plan,
                    deadline,
                    disposition,
                });
                EngineEvent::None
            }
            Err(e) => {
                log(&format!(
                    "engine check supervision failed: {} ({:?})",
                    e.token(),
                    e.detail()
                ));
                self.check_supervision_detail = e.detail();
                let _ = check.kill();
                self.tx = Some(EngineTransaction::Checking {
                    check,
                    plan,
                    deadline: Instant::now() + Duration::from_secs(2),
                    disposition: CheckDisposition::SupervisionFailed,
                });
                self.timer.arm(Duration::from_millis(10));
                EngineEvent::None
            }
        }
    }

    pub fn on_check_output(&mut self) {
        if let Some(EngineTransaction::Checking { check, .. }) = self.tx.as_mut() {
            check.drain_output();
        }
    }

    pub fn on_timer(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.timer.drain();
        let Some(transaction) = self.tx.take() else {
            return EngineEvent::None;
        };
        match transaction {
            EngineTransaction::Checking {
                mut check,
                plan,
                deadline,
                mut disposition,
            } => {
                if disposition == CheckDisposition::Normal && Instant::now() >= deadline {
                    disposition = CheckDisposition::TimedOut;
                    if let Err(e) = check.kill() {
                        log(&format!("cannot kill timed-out check: {e}"));
                    }
                }
                match check.finish() {
                    Ok(Some(result)) => {
                        self.complete_check(check, plan, disposition, result, spec, poller, log)
                    }
                    Ok(None) => {
                        self.tx = Some(EngineTransaction::Checking {
                            check,
                            plan,
                            deadline,
                            disposition,
                        });
                        self.timer.arm(if disposition == CheckDisposition::Normal {
                            deadline.saturating_duration_since(Instant::now())
                        } else {
                            Duration::from_millis(10)
                        });
                        EngineEvent::None
                    }
                    Err(e) => {
                        let _ = check.kill();
                        self.check_supervision_detail = e.detail();
                        self.tx = Some(EngineTransaction::Checking {
                            check,
                            plan,
                            deadline: Instant::now() + Duration::from_secs(2),
                            disposition: CheckDisposition::SupervisionFailed,
                        });
                        self.timer.arm(Duration::from_millis(10));
                        EngineEvent::None
                    }
                }
            }
            EngineTransaction::Waiting {
                child,
                role,
                deadline,
                backoff,
            } => self.advance_waiting(child, role, deadline, backoff, spec, poller, log),
            EngineTransaction::Stopping {
                child,
                next,
                deadline,
                kill_sent,
            } => {
                if has_exited(&child.pidfd) {
                    self.complete_stopped(child, next, spec, poller, log)
                } else if Instant::now() < deadline {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    self.tx = Some(EngineTransaction::Stopping {
                        child,
                        next,
                        deadline,
                        kill_sent,
                    });
                    self.timer.arm(remaining);
                    EngineEvent::None
                } else if !kill_sent {
                    if let Err(e) = signal(&child, libc::SIGKILL) {
                        log(&format!("cannot SIGKILL engine: {e}"));
                    }
                    let deadline = Instant::now() + Duration::from_secs(2);
                    self.tx = Some(EngineTransaction::Stopping {
                        child,
                        next,
                        deadline,
                        kill_sent: true,
                    });
                    self.timer.arm(Duration::from_secs(2));
                    EngineEvent::None
                } else {
                    self.stop_confirmation_failed(child, next, poller, log)
                }
            }
        }
    }

    pub fn on_transaction_pidfd(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let Some(transaction) = self.tx.take() else {
            return EngineEvent::None;
        };
        match transaction {
            EngineTransaction::Waiting {
                child,
                role,
                deadline,
                backoff,
            } => self.advance_waiting(child, role, deadline, backoff, spec, poller, log),
            EngineTransaction::Stopping { child, next, .. } => {
                self.complete_stopped(child, next, spec, poller, log)
            }
            checking @ EngineTransaction::Checking { .. } => {
                self.tx = Some(checking);
                EngineEvent::None
            }
        }
    }

    pub fn on_transaction_output(&mut self, log: &mut dyn FnMut(&str)) {
        let Some(transaction) = self.tx.take() else {
            return;
        };
        match &transaction {
            EngineTransaction::Waiting { child, .. }
            | EngineTransaction::Stopping { child, .. } => self.drain_child_output(child, log),
            EngineTransaction::Checking { .. } => {}
        }
        self.tx = Some(transaction);
    }

    pub fn on_sock_diag(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let Some(mut probe) = self.diag_probe.take() else {
            return EngineEvent::None;
        };
        let Some(EngineTransaction::Waiting {
            mut child,
            role,
            deadline,
            backoff,
        }) = self.tx.take()
        else {
            self.detach_diag_probe(poller, probe);
            return EngineEvent::None;
        };

        if self.cancel_requested {
            self.detach_diag_probe(poller, probe);
            cleanup_cancelled_wait_role(&role);
            self.begin_stop(child, StopNext::Cancelled, poller, log);
            return EngineEvent::None;
        }
        if has_exited(&child.pidfd) {
            self.detach_diag_probe(poller, probe);
            return self.finish_waiting_exit(child, role, spec, poller, log);
        }
        if Instant::now() >= deadline {
            self.detach_diag_probe(poller, probe);
            let verified = child.sockets_verified;
            self.fail_waiting(child, role, EngineError::NotReady { verified }, poller, log);
            return EngineEvent::None;
        }

        match probe.on_readable() {
            Ok(ProbeStep::Wait) => {
                self.diag_probe = Some(probe);
                self.park_waiting(child, role, deadline, backoff);
                EngineEvent::None
            }
            Ok(ProbeStep::Pending { verified, inodes }) => {
                child.sockets_verified = verified;
                self.detach_diag_probe(poller, probe);
                match verify_listener_inodes(&mut child, inodes) {
                    Ok(Readiness::Ready) => self.promote_ready_child(child, role, poller, log),
                    Ok(Readiness::Pending { .. }) => {
                        self.rearm_waiting(child, role, deadline, backoff);
                        EngineEvent::None
                    }
                    Err(error) => {
                        self.fail_waiting(child, role, error, poller, log);
                        EngineEvent::None
                    }
                }
            }
            Ok(ProbeStep::Ready { inodes }) => {
                self.detach_diag_probe(poller, probe);
                match verify_listener_inodes(&mut child, inodes.map(Some)) {
                    Ok(Readiness::Ready) => self.promote_ready_child(child, role, poller, log),
                    Ok(Readiness::Pending { .. }) => {
                        self.rearm_waiting(child, role, deadline, backoff);
                        EngineEvent::None
                    }
                    Err(error) => {
                        self.fail_waiting(child, role, error, poller, log);
                        EngineEvent::None
                    }
                }
            }
            Err(error) if dump_retryable(&error) => {
                self.detach_diag_probe(poller, probe);
                self.rearm_waiting(child, role, deadline, backoff);
                EngineEvent::None
            }
            Err(error) => {
                self.detach_diag_probe(poller, probe);
                self.fail_waiting(child, role, EngineError::Io(error), poller, log);
                EngineEvent::None
            }
        }
    }

    pub fn on_active_pidfd(
        &mut self,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let Some(mut child) = self.child.take() else {
            return EngineEvent::None;
        };
        self.flush_line(child.pid, log);
        let output_head = drain_output_head(&mut child);
        let ran_for = child.spawned_at.elapsed();
        let generation = child.params.generation;
        let effective = child.effective.clone();
        // Grace 0: pidfd already reported the exit; terminate only reaps.
        let exit = match terminate(&child, Duration::ZERO) {
            Ok(exit) => exit,
            Err(e) => {
                log(&format!("reaping dead engine failed: {e}"));
                "unknown".to_string()
            }
        };
        let _ = fs::remove_file(&effective);
        log(&format!(
            "engine (generation {generation}) exited unexpectedly ({exit}) after {}s",
            ran_for.as_secs()
        ));
        if let Some(role) = self.activation_role.take() {
            let activation_error = EngineError::Exited { exit, output_head };
            return match role {
                WaitRole::Candidate(plan) => {
                    self.begin_candidate_failure(plan, activation_error, spec, poller, log)
                }
                WaitRole::Recovery { candidate_error } => {
                    self.finish_transaction_error(candidate_error, Some(activation_error))
                }
            };
        }
        EngineEvent::ActiveExited {
            ran_for,
            exit,
            output_head,
        }
    }

    pub fn on_active_output(&mut self, log: &mut dyn FnMut(&str)) {
        let Some(child) = self.child.take() else {
            return;
        };
        self.drain_child_output(&child, log);
        self.child = Some(child);
    }

    /// Cancels any in-flight check/wait/stop and terminates the running child.
    pub fn cancel_work(&mut self, poller: &Poller, log: &mut dyn FnMut(&str)) {
        self.cancel_requested = true;
        self.drop_diag_probe(poller);
        let Some(transaction) = self.tx.take() else {
            if let Some(role) = self.activation_role.take() {
                cleanup_cancelled_wait_role(&role);
            }
            if let Some(child) = self.child.take() {
                self.begin_stop(child, StopNext::Cancelled, poller, log);
            } else {
                self.cancel_requested = false;
            }
            return;
        };
        match transaction {
            EngineTransaction::Checking {
                mut check,
                plan,
                deadline,
                ..
            } => {
                let _ = check.kill();
                self.tx = Some(EngineTransaction::Checking {
                    check,
                    plan,
                    deadline,
                    disposition: CheckDisposition::Cancelled,
                });
                self.timer.arm(Duration::from_millis(10));
            }
            EngineTransaction::Waiting { child, role, .. } => {
                cleanup_cancelled_wait_role(&role);
                self.begin_stop(child, StopNext::Cancelled, poller, log);
            }
            EngineTransaction::Stopping { child, next, .. } => {
                cleanup_cancelled_stop_next(&next);
                self.begin_stop(child, StopNext::Cancelled, poller, log);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_check(
        &mut self,
        mut check: EngineCheck,
        mut plan: SwitchPlan,
        disposition: CheckDisposition,
        result: Result<(), EngineError>,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.timer.disarm();
        match disposition {
            CheckDisposition::Cancelled => {
                let _ = fs::remove_file(&plan.candidate);
                self.finish_cancelled(poller, log)
            }
            CheckDisposition::TimedOut => {
                let error = check.timeout_error();
                let _ = fs::remove_file(&plan.candidate);
                self.finish_transaction_error(error, None)
            }
            CheckDisposition::SupervisionFailed => {
                let detail = self
                    .check_supervision_detail
                    .take()
                    .unwrap_or_else(|| "engine check supervision failed".to_string());
                let _ = fs::remove_file(&plan.candidate);
                self.finish_transaction_error(EngineError::Io(io::Error::other(detail)), None)
            }
            CheckDisposition::Normal => match result {
                Err(error) => {
                    let _ = fs::remove_file(&plan.candidate);
                    self.finish_transaction_error(error, None)
                }
                Ok(()) => {
                    log(&format!(
                        "generation {}: candidate checked (ports {}/{})",
                        plan.generation, plan.params.port_v4, plan.params.port_v6
                    ));
                    if self.cancel_requested {
                        let _ = fs::remove_file(&plan.candidate);
                        self.finish_cancelled(poller, log)
                    } else if plan.needs_arm_before_spawn {
                        EngineEvent::CheckPassedNeedsArm {
                            plan: Box::new(plan),
                        }
                    } else if let Some(child) = self.child.take() {
                        plan.old = Some(OldGeneration {
                            params: child.params,
                            effective: child.effective.clone(),
                        });
                        self.begin_stop(child, StopNext::StartCandidate(plan), poller, log);
                        EngineEvent::None
                    } else {
                        self.start_candidate(plan, spec, poller, log)
                    }
                }
            },
        }
    }

    fn start_candidate(
        &mut self,
        plan: SwitchPlan,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        match spawn(spec, &plan.candidate, plan.params) {
            Err(error) => self.begin_candidate_failure(plan, error, spec, poller, log),
            Ok(child) => match self.register_tx_child(&child, poller) {
                Ok(()) => {
                    self.wait_for_child(child, WaitRole::Candidate(plan));
                    EngineEvent::None
                }
                Err(e) => {
                    self.begin_stop(
                        child,
                        StopNext::Recover {
                            plan,
                            candidate_error: EngineError::Io(e),
                        },
                        poller,
                        log,
                    );
                    EngineEvent::None
                }
            },
        }
    }

    fn wait_for_child(&mut self, child: EngineChild, role: WaitRole) {
        self.tx = Some(EngineTransaction::Waiting {
            child,
            role,
            deadline: Instant::now() + READY_DEADLINE,
            backoff: Duration::from_millis(10),
        });
        self.timer.arm(Duration::from_millis(10));
    }

    #[allow(clippy::too_many_arguments)]
    fn advance_waiting(
        &mut self,
        mut child: EngineChild,
        role: WaitRole,
        deadline: Instant,
        backoff: Duration,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        if self.cancel_requested {
            cleanup_cancelled_wait_role(&role);
            self.begin_stop(child, StopNext::Cancelled, poller, log);
            return EngineEvent::None;
        }
        if has_exited(&child.pidfd) {
            return self.finish_waiting_exit(child, role, spec, poller, log);
        }
        if Instant::now() >= deadline {
            let verified = child.sockets_verified;
            self.fail_waiting(child, role, EngineError::NotReady { verified }, poller, log);
            return EngineEvent::None;
        }

        match verify_process_identity(&mut child, spec) {
            Err(error) => {
                self.fail_waiting(child, role, EngineError::Io(error), poller, log);
                return EngineEvent::None;
            }
            Ok(false) => {
                self.drop_diag_probe(poller);
                self.rearm_waiting(child, role, deadline, backoff);
                return EngineEvent::None;
            }
            Ok(true) => {}
        }

        if self.diag_probe.is_some() {
            self.park_waiting(child, role, deadline, backoff);
            return EngineEvent::None;
        }

        match ProbeReady::start(spec.expectations(&child.params)) {
            Err(error) => {
                self.fail_waiting(child, role, EngineError::Io(error), poller, log);
            }
            Ok(probe) => {
                if let Err(error) = poller.add(probe.as_raw_fd(), self.tokens.sock_diag) {
                    self.fail_waiting(child, role, EngineError::Io(error), poller, log);
                    return EngineEvent::None;
                }
                self.diag_probe = Some(probe);
                self.park_waiting(child, role, deadline, backoff);
            }
        }
        EngineEvent::None
    }

    fn park_waiting(
        &mut self,
        child: EngineChild,
        role: WaitRole,
        deadline: Instant,
        backoff: Duration,
    ) {
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        self.tx = Some(EngineTransaction::Waiting {
            child,
            role,
            deadline,
            backoff,
        });
        self.timer.arm(wait);
    }

    fn rearm_waiting(
        &mut self,
        child: EngineChild,
        role: WaitRole,
        deadline: Instant,
        backoff: Duration,
    ) {
        let wait = backoff.min(deadline.saturating_duration_since(Instant::now()));
        self.tx = Some(EngineTransaction::Waiting {
            child,
            role,
            deadline,
            backoff: (backoff * 2).min(Duration::from_millis(250)),
        });
        self.timer.arm(wait);
    }

    fn fail_waiting(
        &mut self,
        child: EngineChild,
        role: WaitRole,
        error: EngineError,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) {
        let next = match role {
            WaitRole::Candidate(plan) => StopNext::Recover {
                plan,
                candidate_error: error,
            },
            WaitRole::Recovery { candidate_error } => StopNext::FinishRecoveryFailure {
                candidate_error,
                recovery_error: error,
            },
        };
        self.begin_stop(child, next, poller, log);
    }

    fn finish_waiting_exit(
        &mut self,
        mut child: EngineChild,
        role: WaitRole,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.drop_diag_probe(poller);
        self.flush_line(child.pid, log);
        let output_head = drain_output_head(&mut child);
        let exit = terminate(&child, Duration::ZERO).unwrap_or_else(|e| format!("reap-error:{e}"));
        let error = EngineError::Exited { exit, output_head };
        match role {
            WaitRole::Candidate(plan) => {
                self.begin_candidate_failure(plan, error, spec, poller, log)
            }
            WaitRole::Recovery { candidate_error } => {
                self.finish_transaction_error(candidate_error, Some(error))
            }
        }
    }

    fn promote_ready_child(
        &mut self,
        child: EngineChild,
        role: WaitRole,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.drop_diag_probe(poller);
        if let Err(e) = self.retag_child(&child, self.tokens.pidfd, self.tokens.out, poller) {
            let next = match role {
                WaitRole::Candidate(plan) => StopNext::Recover {
                    plan,
                    candidate_error: EngineError::Io(e),
                },
                WaitRole::Recovery { candidate_error } => StopNext::FinishRecoveryFailure {
                    candidate_error,
                    recovery_error: EngineError::Io(e),
                },
            };
            self.begin_stop(child, next, poller, log);
            return EngineEvent::None;
        }
        self.timer.disarm();
        log(&format!(
            "generation {}: 4/4 sockets verified by pid+inode (pid {}, starttime {})",
            child.params.generation, child.pid, child.start_time
        ));
        self.child = Some(child);
        self.activation_role = Some(role);
        self.cancel_requested = false;
        EngineEvent::ReadyToRegister
    }

    fn begin_candidate_failure(
        &mut self,
        mut plan: SwitchPlan,
        error: EngineError,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.discarded_generations.push(plan.generation);
        log(&format!(
            "generation {}: candidate failed: {}",
            plan.generation,
            error.token()
        ));
        let _ = fs::remove_file(&plan.candidate);
        if self.cancel_requested {
            if let Some(old) = plan.old.take() {
                let _ = fs::remove_file(old.effective);
            }
            return self.finish_cancelled(poller, log);
        }
        let Some(old) = plan.old.take() else {
            return self.finish_transaction_error(error, None);
        };
        match spawn(spec, &old.effective, old.params) {
            Err(recovery_error) => self.finish_transaction_error(error, Some(recovery_error)),
            Ok(child) => match self.register_tx_child(&child, poller) {
                Ok(()) => {
                    self.wait_for_child(
                        child,
                        WaitRole::Recovery {
                            candidate_error: error,
                        },
                    );
                    EngineEvent::None
                }
                Err(e) => {
                    self.begin_stop(
                        child,
                        StopNext::FinishRecoveryFailure {
                            candidate_error: error,
                            recovery_error: EngineError::Io(e),
                        },
                        poller,
                        log,
                    );
                    EngineEvent::None
                }
            },
        }
    }

    fn begin_stop(
        &mut self,
        child: EngineChild,
        next: StopNext,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) {
        self.drop_diag_probe(poller);
        if let Err(e) = self.retag_child(&child, self.tokens.tx_pidfd, self.tokens.tx_out, poller) {
            log(&format!("cannot retag engine supervision fds: {e}"));
        }
        if let Err(e) = signal(&child, libc::SIGTERM) {
            log(&format!("cannot SIGTERM engine: {e}"));
        }
        self.tx = Some(EngineTransaction::Stopping {
            child,
            next,
            deadline: Instant::now() + TERMINATE_GRACE,
            kill_sent: false,
        });
        self.timer.arm(TERMINATE_GRACE);
    }

    fn complete_stopped(
        &mut self,
        mut child: EngineChild,
        next: StopNext,
        spec: &EngineSpec,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        self.timer.disarm();
        self.flush_line(child.pid, log);
        let output = drain_output_head(&mut child);
        let exit = terminate(&child, Duration::ZERO).unwrap_or_else(|e| format!("reap-error:{e}"));
        if !output.is_empty() {
            log(&format!("engine[{}] final output: {output}", child.pid));
        }
        log(&format!(
            "engine generation {} stopped ({exit})",
            child.params.generation
        ));
        match next {
            StopNext::StartCandidate(plan) => {
                if self.cancel_requested {
                    let _ = fs::remove_file(&child.effective);
                    let _ = fs::remove_file(&plan.candidate);
                    self.finish_cancelled(poller, log)
                } else {
                    self.start_candidate(plan, spec, poller, log)
                }
            }
            StopNext::Recover {
                plan,
                candidate_error,
            } => {
                let _ = fs::remove_file(&child.effective);
                self.begin_candidate_failure(plan, candidate_error, spec, poller, log)
            }
            StopNext::FinishRecoveryFailure {
                candidate_error,
                recovery_error,
            } => {
                let _ = fs::remove_file(&child.effective);
                self.finish_transaction_error(candidate_error, Some(recovery_error))
            }
            StopNext::Cancelled => {
                let _ = fs::remove_file(&child.effective);
                self.finish_cancelled(poller, log)
            }
        }
    }

    fn stop_confirmation_failed(
        &mut self,
        child: EngineChild,
        next: StopNext,
        poller: &Poller,
        log: &mut dyn FnMut(&str),
    ) -> EngineEvent {
        let failed_generation = match &next {
            StopNext::StartCandidate(plan) | StopNext::Recover { plan, .. } => {
                Some(plan.generation)
            }
            StopNext::FinishRecoveryFailure { .. } | StopNext::Cancelled => None,
        };
        if let Some(generation) = failed_generation {
            self.discarded_generations.push(generation);
        }
        match &next {
            StopNext::StartCandidate(plan) => {
                let _ = fs::remove_file(&plan.candidate);
            }
            StopNext::Recover { plan, .. } => {
                if let Some(old) = &plan.old {
                    let _ = fs::remove_file(&old.effective);
                }
            }
            StopNext::FinishRecoveryFailure { .. } | StopNext::Cancelled => {}
        }
        log("engine survived SIGKILL confirmation window; retaining supervision");
        if let Err(e) = self.retag_child(&child, self.tokens.pidfd, self.tokens.out, poller) {
            log(&format!("cannot restore engine supervision tags: {e}"));
        }
        self.generations.commit(child.params.generation);
        self.child = Some(child);
        self.tx = None;
        self.cancel_requested = false;
        self.timer.disarm();
        EngineEvent::StopConfirmationFailed
    }

    fn finish_cancelled(&mut self, poller: &Poller, log: &mut dyn FnMut(&str)) -> EngineEvent {
        self.drop_diag_probe(poller);
        self.tx = None;
        self.timer.disarm();
        if let Some(child) = self.child.take() {
            self.begin_stop(child, StopNext::Cancelled, poller, log);
            EngineEvent::None
        } else {
            self.cancel_requested = false;
            EngineEvent::Cancelled
        }
    }

    fn finish_transaction_error(
        &mut self,
        error: EngineError,
        recovery_error: Option<EngineError>,
    ) -> EngineEvent {
        self.tx = None;
        self.timer.disarm();
        let retryable = is_retryable(&error);
        EngineEvent::TransactionFailed {
            error,
            recovery_error,
            retryable,
        }
    }

    fn drop_diag_probe(&mut self, poller: &Poller) {
        if let Some(probe) = self.diag_probe.take() {
            self.detach_diag_probe(poller, probe);
        }
    }

    fn detach_diag_probe(&self, poller: &Poller, probe: ProbeReady) {
        let _ = poller.del(probe.as_raw_fd());
    }

    fn register_tx_child(&self, child: &EngineChild, poller: &Poller) -> io::Result<()> {
        poller.add(child.pidfd.as_raw_fd(), self.tokens.tx_pidfd)?;
        poller.add(child.output.as_raw_fd(), self.tokens.tx_out)
    }

    fn retag_child(
        &self,
        child: &EngineChild,
        pidfd_token: u64,
        output_token: u64,
        poller: &Poller,
    ) -> io::Result<()> {
        poller.retag(child.pidfd.as_raw_fd(), pidfd_token, libc::EPOLLIN as u32)?;
        poller.retag(child.output.as_raw_fd(), output_token, libc::EPOLLIN as u32)
    }

    fn drain_child_output(&mut self, child: &EngineChild, log: &mut dyn FnMut(&str)) {
        let mut chunk = [0u8; 4096];
        loop {
            // SAFETY: valid non-blocking fd and buffer.
            let n = unsafe {
                libc::read(
                    child.output.as_raw_fd(),
                    chunk.as_mut_ptr().cast(),
                    chunk.len(),
                )
            };
            if n <= 0 {
                break;
            }
            for byte in &chunk[..n as usize] {
                if *byte == b'\n' {
                    let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                    log(&format!("engine[{}]: {line}", child.pid));
                    self.line_buf.clear();
                } else if self.line_buf.len() < ENGINE_LINE_CAP {
                    self.line_buf.push(*byte);
                }
            }
        }
    }

    fn flush_line(&mut self, pid: i32, log: &mut dyn FnMut(&str)) {
        if self.line_buf.is_empty() {
            return;
        }
        let line = String::from_utf8_lossy(&self.line_buf).into_owned();
        log(&format!("engine[{pid}]: {line}"));
        self.line_buf.clear();
    }
}

fn cleanup_cancelled_wait_role(role: &WaitRole) {
    if let WaitRole::Candidate(plan) = role {
        if let Some(old) = &plan.old {
            let _ = fs::remove_file(&old.effective);
        }
    }
}

fn cleanup_cancelled_stop_next(next: &StopNext) {
    match next {
        StopNext::StartCandidate(plan) => {
            let _ = fs::remove_file(&plan.candidate);
        }
        StopNext::Recover { plan, .. } => {
            if let Some(old) = &plan.old {
                let _ = fs::remove_file(&old.effective);
            }
        }
        StopNext::FinishRecoveryFailure { .. } | StopNext::Cancelled => {}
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
    fn path_included_helpers_keep_the_same_signatures() {
        let _: fn(&mut EngineChild, &EngineSpec) -> Result<Readiness, EngineError> = probe_ready;
        let _: fn(&EngineChild) -> io::Result<String> = stop_engine;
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
        // Our own stat must parse; we cannot control comm here, but the field
        // count from the LAST ')' is what §13.3 mandates.
        // SAFETY: getpid has no preconditions and cannot fail.
        let pid = unsafe { libc::getpid() };
        assert!(proc_start_time(pid).unwrap() > 0);
    }

    #[test]
    fn effective_file_is_exclusive_0600_and_immutable_path() {
        use std::os::unix::fs::PermissionsExt;
        let mut root = std::env::temp_dir();
        // SAFETY: getpid has no preconditions and cannot fail.
        root.push(format!("flux-engine-eff-{}", unsafe { libc::getpid() }));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();

        let cfg = serde_json::json!({ "outbounds": [] });
        let path = write_effective(&layout, &cfg, 3).expect("first write");
        assert_eq!(path, layout.effective_path(3));
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // O_EXCL: the same generation can never be overwritten.
        match write_effective(&layout, &cfg, 3) {
            Err(EngineError::WriteEffective(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::AlreadyExists)
            }
            other => panic!("expected AlreadyExists, got {other:?}"),
        }
        fs::remove_dir_all(&root).unwrap();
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
        fs::write(&cwd_bin, "#!/bin/sh\npwd > seen_cwd\nexit 0\n").unwrap();
        fs::set_permissions(&cwd_bin, perm).unwrap();
        let workdir = dir.join("work");
        fs::create_dir_all(&workdir).unwrap();
        let cwd_spec = EngineSpec::for_binary(cwd_bin, workdir.clone());
        run_check(&cwd_spec, Path::new("/dev/null")).expect("cwd check");
        let seen = fs::read_to_string(workdir.join("seen_cwd")).unwrap();
        assert_eq!(
            Path::new(seen.trim()).canonicalize().unwrap(),
            workdir.canonicalize().unwrap()
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
