//! Root-device acceptance of the production daemon with the official engine.
//!
//! What a user's phone does, end to end: the daemon reads a policy naming one
//! installed app, puts it in force, starts the unmodified sing-box and
//! registers its listeners; sockets owned by that app's UID are then proxied,
//! and sing-box attributes them to the package by itself. The suite follows
//! one flow through a configuration reload, kills the engine, and checks that
//! nothing is released while there is no engine: every probe is delivered to
//! this device and to nobody, and a connection attempted in the gap is
//! proxied by the next generation.
//!
//! Blast radius while `FLUX_DAEMON_DEVICE_TEST=1` is set: a private daemon
//! and engine under `/data/local/tmp`, Flux's own rules, table, anchor and
//! steering program, and TEST-NET traffic from sockets given one installed
//! app's UID. Stop the product daemon first: both would own one tag. Happy-path
//! teardown asserts that `fluxd stop` exits zero and leaves zero Flux rules,
//! routes, or anchor in the kernel; `Drop` retains a best-effort disabled-daemon
//! sweep only to recover the phone on panic unwinding.

#[cfg(not(target_os = "android"))]
fn main() {
    println!("daemon device test: skipped (Android-only)");
}

#[cfg(target_os = "android")]
fn main() {
    if std::env::var_os("FLUX_DAEMON_DEVICE_TEST").as_deref() != Some(std::ffi::OsStr::new("1")) {
        println!("daemon device test: skipped (set FLUX_DAEMON_DEVICE_TEST=1)");
        return;
    }
    tests::run();
}

#[cfg(target_os = "android")]
mod tests {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use flux_core::control_wire::{EngineStatus, Response, State, Traffic};
    use flux_core::selector::{APP_ID_MAX, APP_ID_MIN, USER_ID_STRIDE};

    const DESTINATION: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 77);
    const DESTINATION_PORT: u16 = 46_007;
    const HELD_TCP_PROBES: usize = 8;
    const HELD_UDP_PROBES: usize = 32;

    pub fn run() {
        // SAFETY: geteuid has no arguments and cannot fail.
        let euid = unsafe { libc::geteuid() };
        assert_eq!(euid, 0, "the daemon device test needs root");
        let fluxd = PathBuf::from(
            std::env::var_os("FLUX_DEVICE_FLUXD")
                .expect("FLUX_DEVICE_FLUXD must name the Android fluxd binary"),
        );
        let official_engine = PathBuf::from(
            std::env::var_os("FLUX_DEVICE_ENGINE_BIN")
                .expect("FLUX_DEVICE_ENGINE_BIN must name the pinned official sing-box"),
        );
        let (package, uid) = network_app();
        let run_id = std::process::id();
        assert_nothing_in_the_kernel("before the suite");

        official_generation_scenario(
            &fluxd,
            &official_engine,
            &package,
            uid,
            PathBuf::from(format!("/data/local/tmp/flux-daemon-device-{run_id}")),
        );
        assert_nothing_in_the_kernel("after the suite");
        println!(
            "DAEMON_DEVICE_OK (origdst via package attribution, stale-flow reset on reload, selected flows held across an engine SIGKILL, backoff recovery, clean teardown)"
        );
    }

    /// No anchor, and no rule pointing at either of Flux's tables.
    fn assert_nothing_in_the_kernel(when: &str) {
        assert!(
            !Path::new("/sys/class/net/flux0").exists(),
            "{when}: the anchor exists"
        );
        for family in ["-4", "-6"] {
            let output = Command::new("ip")
                .args([family, "rule", "show"])
                .output()
                .expect("ip rule show");
            let rules = String::from_utf8_lossy(&output.stdout);
            assert!(
                !rules.contains("lookup 20260")
                    && !rules.contains("lookup 20261")
                    && !rules.contains("proto 202"),
                "{when}: a Flux rule (table 20260/20261 or proto 202) remained:\n{rules}"
            );
        }
    }

    fn assert_no_disk_effective_configs(root: &Path) {
        let leftovers: Vec<String> = fs::read_dir(root.join("run"))
            .expect("read run dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("sing-box.") || name.starts_with("check-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "memfd engine delivery must write zero sing-box.*/check-* files to run/: {leftovers:?}"
        );
    }

    fn official_generation_scenario(
        fluxd: &Path,
        engine: &Path,
        package: &str,
        uid: u32,
        root: PathBuf,
    ) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind local responder");
        listener
            .set_nonblocking(true)
            .expect("make responder nonblocking");
        let responder_port = listener.local_addr().unwrap().port();
        prepare_layout(
            &root,
            package,
            &serde_json::json!({
                "outbounds": [ { "type": "direct", "tag": "direct" } ],
                "route": {
                    "rules": [
                        {
                            "package_name": [package],
                            "action": "route",
                            "outbound": "direct",
                            "override_address": "127.0.0.1",
                            "override_port": responder_port
                        },
                        { "action": "reject" }
                    ]
                }
            }),
        );
        let mut daemon = DeviceDaemon::start(fluxd.to_path_buf(), root, engine.to_path_buf());
        let active = wait_status(&daemon, Duration::from_secs(60), |status| {
            status.state == State::Active
                && matches!(
                    status.engine,
                    EngineStatus::Running {
                        sockets_verified: 4,
                        ..
                    }
                )
        });
        assert_eq!(active.traffic, Traffic::Proxied);
        assert_eq!(active.policy.selected(), 2);
        assert_eq!(active.policy.uid_ranges, 2);
        assert_no_disk_effective_configs(&daemon.root);

        let mut old_client = connect_selected(uid, Duration::from_secs(8))
            .expect("connect captured pre-switch flow");
        let mut old_server = accept_until(&listener, Duration::from_secs(8));
        round_trip(&mut old_client, &mut old_server, b"old-generation");

        let engine_path = daemon.root.join("config/sing-box.json");
        let mut user: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(&engine_path).expect("read the engine template"),
        )
        .expect("parse the engine template");
        // Identical generated bytes skip EngineCandidateSwitch (idempotent
        // reload). Change the template so a new generation is required.
        user["log"] = serde_json::json!({ "level": "error", "timestamp": false });
        if let Some(rules) = user["route"]["rules"].as_array_mut() {
            rules.insert(
                rules.len().saturating_sub(1),
                serde_json::json!({
                    "ip_cidr": ["192.0.2.1/32"],
                    "action": "reject"
                }),
            );
        }
        fs::write(&engine_path, user.to_string()).expect("rewrite engine template for reload");

        let before_reload = active.generation;
        daemon.command(&["reload"]).expect("reload generation");
        let after_reload = wait_status(&daemon, Duration::from_secs(30), |status| {
            status.state == State::Active && status.generation > before_reload
        });
        assert!(after_reload.generation > before_reload);
        assert_no_disk_effective_configs(&daemon.root);
        old_server
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("old responder timeout");
        let _ = old_client.write(b"must-not-cross-generation");
        let mut old_bytes = [0u8; 64];
        assert!(
            match old_server.read(&mut old_bytes) {
                Ok(0) => true,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                    ) =>
                    true,
                _ => false,
            },
            "old established data reached the new generation"
        );

        let mut new_client =
            connect_selected(uid, Duration::from_secs(8)).expect("connect post-switch flow");
        let mut new_server = accept_until(&listener, Duration::from_secs(8));
        round_trip(&mut new_client, &mut new_server, b"new-generation");

        let before_kill = daemon.status().expect("status before SIGKILL");
        let EngineStatus::Running {
            pid: engine_pid, ..
        } = before_kill.engine
        else {
            panic!("expected promoted engine pid: {:?}", before_kill.engine);
        };
        // SAFETY: exact pid returned by this daemon's status; the daemon owns
        // and reaps it through pidfd. No process-name matching is involved.
        assert_eq!(unsafe { libc::kill(engine_pid as i32, libc::SIGKILL) }, 0);
        let backoff = wait_status(&daemon, Duration::from_secs(2), |status| {
            status.state == State::Inactive
                && matches!(status.engine, EngineStatus::Stopped)
                && status.backoff_seconds > 0
        });
        assert_eq!(backoff.backoff_seconds, 1);

        // The daemon has seen the exit and has taken nothing out of the
        // kernel: the policy is in force, the anchor and its capture routes
        // are where they were. New flows of the selected UID are still
        // delivered to this device, where nobody is listening. Each one is a
        // counted miss, and a datagram that is counted here did not leave.
        // Meanwhile, an unselected UID stays completely Direct and untouched.
        assert_eq!(backoff.traffic, Traffic::Held);
        assert!(
            Path::new("/sys/class/net/flux0").exists(),
            "the anchor went away with the engine"
        );
        let unselected_uid = if uid != 19_991 { 19_991 } else { 19_992 };
        assert_unselected_route_is_direct(unselected_uid);
        let mut direct_client = connect_to(
            unselected_uid,
            Ipv4Addr::LOCALHOST,
            responder_port,
            Duration::from_secs(3),
        )
        .expect("unselected UID must connect directly while selected UID is Held");
        let mut direct_server = accept_until(&listener, Duration::from_secs(3));
        round_trip(
            &mut direct_client,
            &mut direct_server,
            b"unselected-direct-during-hold",
        );
        drop(direct_client);
        drop(direct_server);

        let before_probes = backoff.counters;
        let mut tcp_probes = Vec::new();
        for _ in 0..HELD_TCP_PROBES {
            tcp_probes.push(start_tcp_probe(uid).expect("start a TCP probe"));
        }
        send_udp_burst(uid, HELD_UDP_PROBES).expect("send UDP probes");
        send_udp_burst(unselected_uid, 8).expect("send unselected UDP probes");
        std::thread::sleep(Duration::from_millis(200));
        let held = daemon.status().expect("status after the probes");
        assert_eq!(
            held.counters.steered, before_probes.steered,
            "a probe was handed to an engine that is not there"
        );
        assert_eq!(
            held.counters.miss.udp4,
            before_probes.miss.udp4 + HELD_UDP_PROBES as u64,
            "every selected datagram must hit miss and zero unselected datagrams may be held"
        );
        assert!(
            held.counters.miss.tcp4 >= before_probes.miss.tcp4 + HELD_TCP_PROBES as u64,
            "every SYN must be delivered here and find nobody: {:?} then {:?}",
            before_probes.miss,
            held.counters.miss
        );
        drop(tcp_probes);

        // A connection attempted in the gap is neither refused nor released.
        // Its SYN is dropped here and sent again until an engine is back, and
        // the next generation proxies it like any other.
        let mut waiting_client = connect_selected(uid, Duration::from_secs(40))
            .expect("a connection started without an engine is proxied by the next one");
        let mut waiting_server = accept_until(&listener, Duration::from_secs(8));
        round_trip(
            &mut waiting_client,
            &mut waiting_server,
            b"held-then-proxied",
        );

        let recovered = wait_status(&daemon, Duration::from_secs(30), |status| {
            status.state == State::Active && status.generation > before_kill.generation
        });
        assert_eq!(recovered.backoff_seconds, 0);
        assert_eq!(recovered.traffic, Traffic::Proxied);
        let mut recovered_client =
            connect_selected(uid, Duration::from_secs(8)).expect("connect recovered flow");
        let mut recovered_server = accept_until(&listener, Duration::from_secs(8));
        round_trip(&mut recovered_client, &mut recovered_server, b"recovered");

        daemon.stop_and_cleanup();
        println!(
            "engine SIGKILL: selected flows held and counted, none released, generation recovered"
        );
    }

    struct DeviceDaemon {
        fluxd: PathBuf,
        root: PathBuf,
        engine: PathBuf,
        child: Option<Child>,
        cleaned: bool,
    }

    impl DeviceDaemon {
        fn start(fluxd: PathBuf, root: PathBuf, engine: PathBuf) -> Self {
            let child = spawn_daemon(&fluxd, &root, &engine).expect("start the private daemon");
            let daemon = Self {
                fluxd,
                root,
                engine,
                child: Some(child),
                cleaned: false,
            };
            wait_for_path(
                &daemon.root.join("run/control.sock"),
                Duration::from_secs(10),
            );
            daemon
        }

        fn command(&self, args: &[&str]) -> io::Result<String> {
            let output = Command::new(&self.fluxd)
                .args(args)
                .env("FLUX_RUNTIME_ROOT", &self.root)
                .env("FLUX_MODULE_DIR", &self.root)
                .stdin(Stdio::null())
                .output()?;
            if !output.status.success() {
                return Err(io::Error::other(format!(
                    "fluxd command failed with {:?}",
                    output.status.code()
                )));
            }
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }

        fn status(&self) -> io::Result<Response> {
            let output = self.command(&["status", "--json"])?;
            serde_json::from_str(output.trim()).map_err(io::Error::other)
        }

        fn stop_and_cleanup(&mut self) {
            self.command(&["stop"])
                .expect("fluxd stop must succeed cleanly");
            let mut child = self.child.take().expect("daemon child must be running");
            let deadline = Instant::now() + Duration::from_secs(10);
            let exit = loop {
                match child.try_wait().expect("poll daemon exit") {
                    Some(status) => break status,
                    None if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    None => {
                        // SAFETY: spawn_daemon makes this child the leader of
                        // the exact process group containing its reactor.
                        let _ = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                        let _ = child.wait();
                        panic!("fluxd daemon did not exit within 10s after `fluxd stop`");
                    }
                }
            };
            assert!(
                exit.success(),
                "fluxd daemon must exit 0 after `fluxd stop`, got: {exit:?}"
            );
            assert_nothing_in_the_kernel("immediately after `fluxd stop`");
            fs::remove_dir_all(&self.root).expect("remove the private runtime");
            self.cleaned = true;
        }

        fn stop_best_effort(&mut self) {
            if self.child.is_none() {
                return;
            }
            let _ = self.command(&["stop"]);
            let mut child = self.child.take().expect("child checked above");
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => {
                        // SAFETY: spawn_daemon makes this child the leader of
                        // the exact process group containing its reactor.
                        let _ = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
    }

    impl Drop for DeviceDaemon {
        fn drop(&mut self) {
            if self.cleaned {
                return;
            }
            self.stop_best_effort();
            if self.root.exists() {
                let _ = fs::write(self.root.join("disable"), b"");
                if let Ok(child) = spawn_daemon(&self.fluxd, &self.root, &self.engine) {
                    self.child = Some(child);
                    if wait_for_path_soft(
                        &self.root.join("run/control.sock"),
                        Duration::from_secs(3),
                    ) {
                        self.stop_best_effort();
                    }
                }
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    fn spawn_daemon(fluxd: &Path, root: &Path, engine: &Path) -> io::Result<Child> {
        let mut command = Command::new(fluxd);
        command
            .arg("daemon")
            .process_group(0)
            .env("FLUX_RUNTIME_ROOT", root)
            .env("FLUX_MODULE_DIR", root)
            .env("FLUX_ENGINE_BIN", engine)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.spawn()
    }

    fn prepare_layout(root: &Path, package: &str, engine: &serde_json::Value) {
        let _ = fs::remove_dir_all(root);
        for directory in [root.to_path_buf(), root.join("run"), root.join("config")] {
            fs::create_dir_all(&directory).expect("create private runtime directory");
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .expect("set private runtime mode");
        }
        let policy_path = root.join("config/flux.toml");
        fs::write(
            &policy_path,
            format!(
                "[apps]\nmode = \"whitelist\"\nlist = [\"0:{package}\"]\n\
                 [cidr]\nmode = \"blacklist\"\nlist = []\n"
            ),
        )
        .expect("write the policy");
        let engine_path = root.join("config/sing-box.json");
        fs::write(&engine_path, engine.to_string()).expect("write the engine template");
        for path in [policy_path, engine_path] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .expect("set private config mode");
        }
    }

    fn wait_status(
        daemon: &DeviceDaemon,
        timeout: Duration,
        mut predicate: impl FnMut(&Response) -> bool,
    ) -> Response {
        let deadline = Instant::now() + timeout;
        let mut last = None;
        loop {
            if let Ok(status) = daemon.status() {
                if predicate(&status) {
                    return status;
                }
                last = Some((
                    status.state,
                    status.generation,
                    status.engine,
                    status.backoff_seconds,
                    status.last_error.clone(),
                ));
            }
            if Instant::now() >= deadline {
                let log_tail = fs::read_to_string(daemon.root.join("run/fluxd.log"))
                    .unwrap_or_default()
                    .lines()
                    .rev()
                    .take(20)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" | ");
                panic!("status convergence timed out: {last:?}; log={log_tail}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn network_app() -> (String, u32) {
        let packages =
            fs::read_to_string("/data/system/packages.list").expect("read Android packages.list");
        let mut candidates = packages
            .lines()
            .filter_map(|line| {
                let fields = line.split_whitespace().collect::<Vec<_>>();
                let package = fields.first()?;
                let uid = fields.get(1)?.parse::<u32>().ok()?;
                let app_id = uid % USER_ID_STRIDE;
                let has_inet = fields
                    .get(5)
                    .is_some_and(|gids| gids.split(',').any(|gid| gid == "3003"));
                (has_inet && (APP_ID_MIN..=APP_ID_MAX).contains(&app_id))
                    .then(|| ((*package).to_string(), uid))
            })
            .collect::<Vec<_>>();
        assert!(
            !candidates.is_empty(),
            "the suite needs one network-enabled application UID"
        );
        let index = candidates
            .iter()
            .position(|(package, _)| package == "com.android.vending")
            .unwrap_or(0);
        candidates.swap_remove(index)
    }

    fn assert_unselected_route_is_direct(uid: u32) {
        let output = Command::new("ip")
            .args([
                "-4",
                "route",
                "get",
                &DESTINATION.to_string(),
                "uid",
                &uid.to_string(),
            ])
            .output()
            .expect("ip -4 route get for unselected uid");
        assert!(
            output.status.success(),
            "unselected UID {uid} must still have a direct route during Held: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let route = String::from_utf8_lossy(&output.stdout);
        assert!(
            !route.contains("dev flux0") && !route.contains("unreachable"),
            "unselected UID {uid} was captured or blocked during Held: {route}"
        );
    }

    fn connect_selected(uid: u32, timeout: Duration) -> io::Result<TcpStream> {
        connect_to(uid, DESTINATION, DESTINATION_PORT, timeout)
    }

    fn connect_to(
        uid: u32,
        address: Ipv4Addr,
        port: u16,
        timeout: Duration,
    ) -> io::Result<TcpStream> {
        let fd = socket(libc::SOCK_STREAM | libc::SOCK_NONBLOCK)?;
        prepare_owned_socket(fd.as_raw_fd(), uid)?;
        let destination = sockaddr(address, port);
        // SAFETY: valid socket and sockaddr with its exact length.
        let result = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&destination as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if result != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(io::Error::last_os_error());
        }
        let mut pollfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one valid pollfd entry.
        let ready = unsafe { libc::poll(&mut pollfd, 1, timeout.as_millis() as i32) };
        if ready <= 0 {
            return Err(if ready == 0 {
                io::Error::new(io::ErrorKind::TimedOut, "captured connect timed out")
            } else {
                io::Error::last_os_error()
            });
        }
        let mut socket_error = 0i32;
        let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: valid socket and output integer.
        if unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut socket_error as *mut i32).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if socket_error != 0 {
            return Err(io::Error::from_raw_os_error(socket_error));
        }
        // SAFETY: ownership moves from OwnedFd into TcpStream exactly once.
        let stream = unsafe { TcpStream::from_raw_fd(fd.into_raw_fd()) };
        stream.set_nonblocking(false)?;
        Ok(stream)
    }

    fn start_tcp_probe(uid: u32) -> io::Result<OwnedFd> {
        let fd = socket(libc::SOCK_STREAM | libc::SOCK_NONBLOCK)?;
        prepare_owned_socket(fd.as_raw_fd(), uid)?;
        let destination = sockaddr(DESTINATION, DESTINATION_PORT);
        // SAFETY: valid socket and sockaddr with its exact length.
        let result = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&destination as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            if !error
                .raw_os_error()
                .is_some_and(|code| code == libc::EINPROGRESS || code == libc::EALREADY)
            {
                return Err(error);
            }
        }
        Ok(fd)
    }

    fn send_udp_burst(uid: u32, count: usize) -> io::Result<()> {
        send_udp_packets(uid, count)
    }

    fn send_udp_packets(uid: u32, count: usize) -> io::Result<()> {
        let fd = socket(libc::SOCK_DGRAM)?;
        prepare_owned_socket(fd.as_raw_fd(), uid)?;
        let destination = sockaddr(DESTINATION, DESTINATION_PORT);
        for sequence in 0..count {
            let payload = (sequence as u64).to_ne_bytes();
            // SAFETY: valid socket, payload and sockaddr.
            let sent = unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    payload.as_ptr().cast(),
                    payload.len(),
                    0,
                    (&destination as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn socket(kind: i32) -> io::Result<OwnedFd> {
        // SAFETY: plain AF_INET socket creation.
        let fd = unsafe { libc::socket(libc::AF_INET, kind | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful socket returned a new owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn prepare_owned_socket(fd: RawFd, uid: u32) -> io::Result<()> {
        // SAFETY: valid socket. Changing the socket inode's owner changes
        // the UID the kernel routes and attributes it by, which is how netd
        // hands a resolver socket to the app that asked.
        if unsafe { libc::fchown(fd, uid, u32::MAX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn sockaddr(address: Ipv4Addr, port: u16) -> libc::sockaddr_in {
        libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(address.octets()),
            },
            sin_zero: [0; 8],
        }
    }

    fn accept_until(listener: &TcpListener, timeout: Duration) -> TcpStream {
        let deadline = Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((stream, _)) => return stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "local responder accept timed out"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("local responder accept failed: {error}"),
            }
        }
    }

    fn round_trip(client: &mut TcpStream, server: &mut TcpStream, payload: &[u8]) {
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("client read timeout");
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("server read timeout");
        client.write_all(payload).expect("write app payload");
        let mut received = vec![0u8; payload.len()];
        server
            .read_exact(&mut received)
            .expect("read routed payload");
        assert_eq!(received, payload);
        server.write_all(payload).expect("write responder payload");
        let mut reply = vec![0u8; payload.len()];
        client.read_exact(&mut reply).expect("read routed reply");
        assert_eq!(reply, payload);
    }

    fn wait_for_path(path: &Path, timeout: Duration) {
        assert!(
            wait_for_path_soft(path, timeout),
            "daemon control socket timed out"
        );
    }

    fn wait_for_path_soft(path: &Path, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while !path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        path.exists()
    }
}
