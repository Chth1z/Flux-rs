//! End-to-end integration proof of the real `fluxd` daemon + real kernel data
//! plane (`flux0` + BPF `sk_lookup` + `SOCKMAP` + `pidfd_getfd` + `IP_TRANSPARENT`
//! + `supervisor.lock`) inside an isolated root network namespace.
//!
//! Unlike `daemon_e2e.rs`, this test does **NOT** set `FLUX_TEST_SKIP_DATAPLANE`.
//! Every scenario runs against a real Linux kernel inside `unshare(CLONE_NEWNET)`.
//!
//! Run as root (or under `sudo`):
//!
//! ```text
//! FLUX_PLANE_TEST=netns cargo test -p fluxd --test daemon_netns
//! ```

#[path = "common/fake_engine.rs"]
mod fake_engine;

fn main() {
    fake_engine::maybe_run();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        println!("daemon_netns: skipped (Linux/Android-only)");
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    linux::run();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::fs;
    use std::io::{self, Read};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use flux_core::control_wire::{EngineStatus, Response, State, Traffic};

    const FLUXD: &str = env!("CARGO_BIN_EXE_fluxd");
    const SELECTED_UID: u32 = 10_050;

    fn unique_root() -> PathBuf {
        let mut p = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        p.push(format!("flux-daemon-netns-{pid}-{nanos}"));
        p
    }

    struct Env {
        root: PathBuf,
        packages_list: PathBuf,
        engine_bin: PathBuf,
    }

    impl Env {
        fn new(root: PathBuf) -> Self {
            fs::create_dir_all(root.join("config")).unwrap();
            fs::create_dir_all(root.join("run")).unwrap();

            let engine_bin = std::env::current_exe().unwrap();

            let packages_list = root.join("packages.list");
            fs::write(
                &packages_list,
                format!(
                    "com.test.selected {SELECTED_UID} 0 /data/user/0/com.test.selected default:targetSdkVersion=34 none 0 1\n\
                     com.test.unselected 10051 0 /data/user/0/com.test.unselected default:targetSdkVersion=34 none 0 1\n"
                ),
            )
            .unwrap();

            fs::write(
                root.join("config/flux.toml"),
                "[apps]\nmode = \"whitelist\"\nlist = [\"com.test.selected\"]\n",
            )
            .unwrap();
            Self::write_template(&root, "gen-1");
            fs::write(
                root.join("module.prop"),
                "id=flux-rs\nname=Flux-rs\nversion=test\nversionCode=1\nauthor=test\ndescription=Flux\n",
            )
            .unwrap();

            Self {
                root,
                packages_list,
                engine_bin,
            }
        }

        fn write_template(root: &Path, marker: &str) {
            let tpl = format!(
                r#"{{
  "outbounds": [
    {{ "type": "direct", "tag": "DIRECT" }},
    {{ "type": "block", "tag": "BLOCK-{marker}" }}
  ],
  "route": {{
    "rules": [
      {{ "protocol": "dns", "action": "hijack-dns" }}
    ]
  }}
}}"#
            );
            fs::write(root.join("config/sing-box.json"), tpl).unwrap();
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut cmd = Command::new(FLUXD);
            cmd.args(args)
                .env("FLUX_RUNTIME_ROOT", &self.root)
                .env("FLUX_MODULE_DIR", &self.root)
                .env("FLUX_ENGINE_BIN", &self.engine_bin)
                .env("FLUX_TEST_ALLOW_FOREIGN_NETNS", "1")
                .env("FLUX_TEST_PACKAGES_LIST", &self.packages_list)
                .env("FLUX_TEST_USERS", "0")
                .env("FLUX_FAKE_TRANSPARENT", "1")
                .env("FLUX_FAKE_ECHO", "1");
            cmd
        }

        fn run(&self, args: &[&str]) -> (i32, String, String) {
            let out = self.command(args).output().expect("spawn fluxd cli");
            (
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }

        fn status(&self) -> Response {
            let (code, stdout, stderr) = self.run(&["status", "--json"]);
            assert_eq!(code, 0, "status failed: stdout={stdout} stderr={stderr}");
            serde_json::from_str(&stdout)
                .unwrap_or_else(|e| panic!("bad status json: {e}: {stdout}"))
        }
    }

    fn run_ip(args: &[&str]) {
        let out = Command::new("ip").args(args).output().expect("run ip");
        assert!(
            out.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn ip_output(args: &[&str]) -> String {
        let out = Command::new("ip").args(args).output().expect("run ip");
        assert!(
            out.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn setup_netns() {
        // SAFETY: standard single-threaded unshare(CLONE_NEWNET) call.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            rc,
            0,
            "unshare(CLONE_NEWNET) failed (run as root): {}",
            io::Error::last_os_error()
        );
        run_ip(&["link", "set", "lo", "up"]);
        run_ip(&["link", "add", "wlan0", "type", "dummy"]);
        run_ip(&["link", "set", "wlan0", "up"]);
        run_ip(&["-4", "addr", "add", "192.0.2.2/24", "dev", "wlan0"]);
        run_ip(&[
            "-4",
            "route",
            "add",
            "default",
            "via",
            "192.0.2.1",
            "dev",
            "wlan0",
        ]);
        run_ip(&[
            "-4",
            "neigh",
            "replace",
            "192.0.2.1",
            "lladdr",
            "02:00:00:00:00:01",
            "dev",
            "wlan0",
            "nud",
            "permanent",
        ]);
        run_ip(&[
            "-6",
            "addr",
            "add",
            "2001:db8:1::2/64",
            "dev",
            "wlan0",
            "nodad",
        ]);
        run_ip(&[
            "-6",
            "route",
            "add",
            "default",
            "via",
            "2001:db8:1::1",
            "dev",
            "wlan0",
        ]);
        run_ip(&[
            "-6",
            "neigh",
            "replace",
            "2001:db8:1::1",
            "lladdr",
            "02:00:00:00:00:01",
            "dev",
            "wlan0",
            "nud",
            "permanent",
        ]);
    }

    /// Forks a single-purpose probe child, drops UID to `uid`, connects TCP to
    /// `target`, and returns `Ok(banner)` or `Err(raw_os_errno)`.
    fn probe_tcp_as_uid(uid: u32, target: SocketAddr) -> Result<String, i32> {
        let mut pipe_fds = [0i32; 2];
        // SAFETY: valid 2-element array for pipe2.
        let rc = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0);

        // SAFETY: test harness is single-threaded; child only writes to pipe and exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            // SAFETY: closing unused read end and setting UID in fresh child.
            unsafe {
                libc::close(pipe_fds[0]);
                if libc::setresgid(uid, uid, uid) != 0 || libc::setresuid(uid, uid, uid) != 0 {
                    libc::_exit(99);
                }
            }
            let payload = match TcpStream::connect_timeout(&target, Duration::from_secs(2)) {
                Ok(mut stream) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 128];
                    match stream.read(&mut buf) {
                        Ok(n) if n > 0 => format!("OK:{}", String::from_utf8_lossy(&buf[..n])),
                        Ok(_) => "ERR:0".to_string(),
                        Err(e) => format!("ERR:{}", e.raw_os_error().unwrap_or(libc::EIO)),
                    }
                }
                Err(e) => format!("ERR:{}", e.raw_os_error().unwrap_or(libc::EIO)),
            };
            // SAFETY: write small payload to pipe and exit immediately.
            unsafe {
                libc::write(pipe_fds[1], payload.as_ptr().cast(), payload.len());
                libc::close(pipe_fds[1]);
                libc::_exit(0);
            }
        }

        // SAFETY: close write end, read child output, and reap child.
        unsafe {
            libc::close(pipe_fds[1]);
        }
        let mut result = String::new();
        let mut buf = [0u8; 256];
        loop {
            // SAFETY: valid fd and buffer.
            let n = unsafe { libc::read(pipe_fds[0], buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            result.push_str(&String::from_utf8_lossy(&buf[..n as usize]));
        }
        // SAFETY: close read end and reap child.
        unsafe {
            libc::close(pipe_fds[0]);
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
        }

        if let Some(banner) = result.strip_prefix("OK:") {
            Ok(banner.trim().to_string())
        } else if let Some(code) = result.strip_prefix("ERR:") {
            Err(code.trim().parse::<i32>().unwrap_or(libc::EIO))
        } else {
            Err(libc::EIO)
        }
    }

    fn wait_active(env: &Env, min_generation: u64, timeout: Duration) -> Response {
        let deadline = Instant::now() + timeout;
        loop {
            let (code, stdout, stderr) = env.run(&["status", "--json"]);
            if code == 0 {
                if let Ok(resp) = serde_json::from_str::<Response>(&stdout) {
                    if resp.state == State::Active
                        && resp.traffic == Traffic::Proxied
                        && matches!(
                            resp.engine,
                            EngineStatus::Running {
                                sockets_verified: 4,
                                ..
                            }
                        )
                        && resp.generation >= min_generation
                    {
                        return resp;
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for Active generation >= {min_generation}; last status: code={code} stdout={stdout} stderr={stderr}\nlog:\n{}",
                fs::read_to_string(env.root.join("run/fluxd.log")).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn read_lock_pid(path: &Path) -> i32 {
        fs::read_to_string(path)
            .expect("lock file readable")
            .trim()
            .parse::<i32>()
            .expect("lock file contains pid")
    }

    fn proc_cpu_ticks(pid: i32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("proc stat");
        let after = &stat[stat.rfind(')').unwrap() + 1..];
        let fields: Vec<&str> = after.split_ascii_whitespace().collect();
        // field 14 = utime (index 11 after state), field 15 = stime (index 12)
        let utime: u64 = fields[11].parse().unwrap();
        let stime: u64 = fields[12].parse().unwrap();
        utime + stime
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

    fn read_prop_description(root: &Path) -> String {
        fs::read_to_string(root.join("module.prop"))
            .expect("read module.prop")
            .lines()
            .find(|line| line.starts_with("description="))
            .unwrap_or_default()
            .to_string()
    }

    fn assert_kernel_clean() {
        let link = Command::new("ip")
            .args(["link", "show", "dev", "flux0"])
            .output()
            .expect("ip link");
        assert!(
            !link.status.success(),
            "flux0 must be absent when disabled/stopped"
        );
        for family in ["-4", "-6"] {
            let rules = ip_output(&[family, "rule", "show"]);
            for table in ["lookup 20260", "lookup 20261", "proto 202"] {
                assert!(
                    !rules.contains(table),
                    "stale {family} rule with {table} remained:\n{rules}"
                );
            }
        }
    }

    fn wait_child_exit(child: &mut Child, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait().expect("try_wait") {
                Some(status) => {
                    assert!(status.success(), "supervisor exited non-zero: {status:?}");
                    return;
                }
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("supervisor did not exit within {timeout:?}");
                }
                None => std::thread::sleep(Duration::from_millis(25)),
            }
        }
    }

    pub fn run() {
        if std::env::var("FLUX_PLANE_TEST").ok().as_deref() != Some("netns") {
            println!("daemon_netns: skipped (set FLUX_PLANE_TEST=netns as root to run)");
            return;
        }

        setup_netns();
        let root = unique_root();
        let env = Env::new(root.clone());

        let mut supervisor = env
            .command(&["daemon"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fluxd daemon");

        // 1. Cold start -> real BPF sk_lookup + flux0 + IP_TRANSPARENT capture (v4 + v6).
        let s1 = wait_active(&env, 1, Duration::from_secs(15));
        assert_eq!(s1.generation, 1);
        assert_eq!(s1.policy.selected(), 2);
        assert_no_disk_effective_configs(&root);
        let active_desc = read_prop_description(&root);
        assert!(
            active_desc.contains("\\n🥰 [RUNNING] proxied · whitelist (1 app)"),
            "unexpected active module.prop description: {active_desc}"
        );
        for family in ["-4", "-6"] {
            let rules = ip_output(&[family, "rule", "show"]);
            assert!(
                rules.contains("goto 8992")
                    && rules.contains("goto 8996")
                    && rules.contains("proto 202"),
                "expected FR_ACT_GOTO dispatcher rules in {family}:\n{rules}"
            );
        }
        let b4 = probe_tcp_as_uid(
            SELECTED_UID,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 443),
        )
        .expect("selected UID IPv4 TCP must be captured by transparent fake_engine");
        assert!(b4.starts_with("FLUX_CAPTURED:"), "unexpected banner: {b4}");
        let b6 = probe_tcp_as_uid(
            SELECTED_UID,
            SocketAddr::new(
                IpAddr::V6("2001:db8:9::10".parse::<Ipv6Addr>().unwrap()),
                443,
            ),
        )
        .expect("selected UID IPv6 TCP must be captured by transparent fake_engine");
        assert!(b6.starts_with("FLUX_CAPTURED:"), "unexpected banner: {b6}");
        let counters = env.status().counters;
        assert!(
            counters.steered.tcp4 >= 1 && counters.steered.tcp6 >= 1,
            "BPF counters must record both v4 and v6 steering: {counters:?}"
        );
        println!("PASS [1/7] cold start + dual-stack sk_lookup capture ({b4})");

        // 2. Hot reload -> generation 2, new ports, continued capture.
        Env::write_template(&root, "gen-2");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(code, 0, "reload failed: {stdout} {stderr}");
        let s2 = wait_active(&env, 2, Duration::from_secs(10));
        assert_eq!(s2.generation, 2);
        assert_no_disk_effective_configs(&root);
        let b4_gen2 = probe_tcp_as_uid(
            SELECTED_UID,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)), 443),
        )
        .expect("gen-2 IPv4 capture");
        assert_ne!(
            b4_gen2, b4,
            "generation 2 must steer to the new engine ports"
        );
        println!("PASS [2/7] hot reload gen-1 -> gen-2 ({b4_gen2})");

        // 3. Disable -> kernel completely clean -> Enable -> capture restored.
        let (code, stdout, stderr) = env.run(&["disable"]);
        assert_eq!(code, 0, "disable failed: {stdout} {stderr}");
        let disabled = env.status();
        assert_eq!(disabled.state, State::Disabled);
        assert_eq!(disabled.traffic, Traffic::Direct);
        assert_eq!(disabled.engine, EngineStatus::Stopped);
        let disabled_desc = read_prop_description(&root);
        assert!(
            disabled_desc.contains("\\n😴 [DISABLED] direct · module disabled"),
            "unexpected disabled module.prop description: {disabled_desc}"
        );
        assert_kernel_clean();

        let (code, stdout, stderr) = env.run(&["enable"]);
        assert_eq!(code, 0, "enable failed: {stdout} {stderr}");
        let s3 = wait_active(&env, 3, Duration::from_secs(10));
        assert_eq!(s3.generation, 3);
        let b4_gen3 = probe_tcp_as_uid(
            SELECTED_UID,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12)), 443),
        )
        .expect("re-enabled IPv4 capture");
        assert!(b4_gen3.starts_with("FLUX_CAPTURED:"));
        println!("PASS [3/7] disable cleans kernel completely, enable restores capture");

        // 4. Parked control peer disconnect causes zero epoll CPU busy-spin,
        //    and reactor `/proc/<pid>/comm` reports `"fluxd"` (not `"exe"`).
        let reactor_pid = read_lock_pid(&root.join("run/daemon.lock"));
        let comm =
            fs::read_to_string(format!("/proc/{reactor_pid}/comm")).expect("read reactor comm");
        assert_eq!(
            comm.trim(),
            "fluxd",
            "reactor process comm must be 'fluxd', got {comm:?}"
        );
        {
            // Open a raw SEQPACKET client, send a reload, and drop the socket
            // immediately while the reactor is converging.
            Env::write_template(&root, "gen-4");
            // SAFETY: standard AF_UNIX SOCK_SEQPACKET client connect+send+close.
            unsafe {
                let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
                assert!(fd >= 0);
                let mut addr: libc::sockaddr_un = std::mem::zeroed();
                addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
                let sock_path = root.join("run/control.sock");
                let bytes = sock_path.to_str().unwrap().as_bytes();
                for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
                    *dst = *src as libc::c_char;
                }
                let len = std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
                assert_eq!(
                    libc::connect(fd, std::ptr::addr_of!(addr).cast(), len as libc::socklen_t),
                    0
                );
                let req = b"{\"op\":\"reload\"}\n";
                assert!(libc::send(fd, req.as_ptr().cast(), req.len(), 0) > 0);
                libc::close(fd);
            }
        }
        let _ = wait_active(&env, 4, Duration::from_secs(10));
        let ticks_before = proc_cpu_ticks(reactor_pid);
        std::thread::sleep(Duration::from_millis(300));
        let ticks_after = proc_cpu_ticks(reactor_pid);
        assert!(
            ticks_after.saturating_sub(ticks_before) < 10,
            "disconnected control client spun reactor CPU: before={ticks_before} after={ticks_after}"
        );
        println!("PASS [4/7] disconnected parked control peer caused zero epoll spin");

        // 5. SIGKILL reactor -> C15 floor holds (EHOSTUNREACH/ENETUNREACH), supervisor recovers.
        let reactor_pid = read_lock_pid(&root.join("run/daemon.lock"));
        // SAFETY: SIGKILL our own child reactor inside this test netns.
        let rc = unsafe { libc::kill(reactor_pid, libc::SIGKILL) };
        assert_eq!(rc, 0);
        // Wait briefly for the kernel to tear down the killed reactor's fds.
        let kill_wait = Instant::now() + Duration::from_secs(2);
        while Path::new(&format!("/proc/{reactor_pid}")).exists() && Instant::now() < kill_wait {
            std::thread::sleep(Duration::from_millis(10));
        }
        let crashed_err = probe_tcp_as_uid(
            SELECTED_UID,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 13)), 443),
        )
        .expect_err("C15 floor MUST reject selected UID traffic while reactor is dead");
        assert!(
            crashed_err == libc::EHOSTUNREACH || crashed_err == libc::ENETUNREACH,
            "expected EHOSTUNREACH/ENETUNREACH from C15 floor, got errno {crashed_err}"
        );
        // Wait for supervisor to respawn the reactor and recover Active capture.
        let recovered = wait_active(&env, 1, Duration::from_secs(10));
        let new_reactor_pid = read_lock_pid(&root.join("run/daemon.lock"));
        assert_ne!(
            new_reactor_pid, reactor_pid,
            "supervisor must spawn a fresh reactor"
        );
        assert_eq!(recovered.state, State::Active);
        let b4_recovered = probe_tcp_as_uid(
            SELECTED_UID,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 14)), 443),
        )
        .expect("recovered reactor must restore capture");
        assert!(b4_recovered.starts_with("FLUX_CAPTURED:"));
        println!(
            "PASS [5/7] SIGKILL reactor held C15 floor (errno {crashed_err}), supervisor recovered (pid {new_reactor_pid})"
        );

        // 6. SIGKILL reactor + corrupt flux.toml -> respawned reactor enters
        //    Orphaned fail-closed state (Traffic::Held) and MUST NOT wipe rules.
        // SAFETY: SIGKILL the fresh reactor while Active.
        let rc = unsafe { libc::kill(new_reactor_pid, libc::SIGKILL) };
        assert_eq!(rc, 0);
        let kill_wait = Instant::now() + Duration::from_secs(2);
        while Path::new(&format!("/proc/{new_reactor_pid}")).exists() && Instant::now() < kill_wait
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let saved_flux = fs::read(root.join("config/flux.toml")).expect("read flux.toml");
        fs::write(root.join("config/flux.toml"), "not valid toml ====\n")
            .expect("corrupt flux.toml");
        let orphan_deadline = Instant::now() + Duration::from_secs(12);
        let orphaned = loop {
            let (code, stdout, _) = env.run(&["status", "--json"]);
            if code == 0 {
                if let Ok(resp) = serde_json::from_str::<Response>(&stdout) {
                    if resp.last_error.as_deref() == Some("flux_config_invalid") {
                        break resp;
                    }
                }
            }
            assert!(
                Instant::now() < orphan_deadline,
                "timed out waiting for respawned reactor in Orphaned fail-closed state"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(orphaned.state, State::Inactive);
        assert_eq!(
            orphaned.traffic,
            Traffic::Held,
            "respawned reactor with broken flux.toml must keep existing floor Held: {orphaned:?}"
        );
        let orphan_err = probe_tcp_as_uid(
            SELECTED_UID,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 15)), 443),
        )
        .expect_err("Orphaned reactor MUST keep C15 floor intact");
        assert!(
            orphan_err == libc::EHOSTUNREACH || orphan_err == libc::ENETUNREACH,
            "expected EHOSTUNREACH/ENETUNREACH in Orphaned state, got errno {orphan_err}"
        );
        fs::write(root.join("config/flux.toml"), saved_flux).expect("restore flux.toml");
        let orphan_reactor_pid = read_lock_pid(&root.join("run/daemon.lock"));
        println!(
            "PASS [6/7] SIGKILL + invalid flux.toml stayed Orphaned/Held without wiping rules (pid {orphan_reactor_pid})"
        );

        // 7. SIGKILL reactor + immediate `fluxd stop` during supervisor backoff -> zero ghost resurrection!
        // SAFETY: SIGKILL the fresh reactor so supervisor enters wait_backoff().
        let rc = unsafe { libc::kill(orphan_reactor_pid, libc::SIGKILL) };
        assert_eq!(rc, 0);
        let kill_wait = Instant::now() + Duration::from_secs(2);
        while Path::new(&format!("/proc/{orphan_reactor_pid}")).exists()
            && Instant::now() < kill_wait
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let (code, stdout, stderr) = env.run(&["stop"]);
        assert_eq!(
            code, 0,
            "fluxd stop during supervisor backoff must succeed: stdout={stdout} stderr={stderr}"
        );
        wait_child_exit(&mut supervisor, Duration::from_secs(5));
        assert_kernel_clean();
        // Verify no ghost process respawned after waiting past the backoff window.
        std::thread::sleep(Duration::from_millis(300));
        let (status_code, _, _) = env.run(&["status"]);
        assert_ne!(status_code, 0, "no ghost daemon may resurrect after stop");
        println!("PASS [7/7] stop during supervisor backoff terminated cleanly with zero ghost resurrection");

        let _ = fs::remove_dir_all(&root);
        println!("DAEMON_NETNS_OK");
    }
}
