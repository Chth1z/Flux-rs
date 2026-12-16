//! End-to-end 2-namespace `veth` proof of real `fluxd` + real unmodified
//! official `sing-box` (`ns_phone` <-> `ns_wan`, zero internet, zero iptables).
//!
//! Proves all 6 production scenarios against the real Linux kernel and real
//! official `sing-box`:
//!
//! 1. Cold start: `sing-box check -c` -> `run` -> 4/4 `pidfd_getfd` +
//!    `IP_TRANSPARENT`/`IPV6_TRANSPARENT` + `SOCKMAP`.
//! 2. `LOOKUP_TABLE` (`:53` over bypassed CIDR `10.0.0.53:53`) -> `hijack-dns`
//!    -> FakeIP `A` (`198.18.0.0/15`) & `AAAA` (`2001:db8:f::/48`) for
//!    `proxy.test`, with zero leak to `10.0.0.53:53`.
//! 3. FakeIP TCP + UDP (IPv4 & IPv6): `sk_lookup` -> real `sing-box` `tproxy`
//!    -> FakeIP domain unmapping (`ATYP=0x03 "proxy.test"` at SOCKS5) AND real
//!    `sing-box` TProxy UDP `IP_TRANSPARENT`/`IPV6_TRANSPARENT` write-back
//!    (`recv_from` sees the exact original FakeIP dst address).
//! 4. `direct.test` -> `dns_direct` -> `DIRECT` outbound (echo sees
//!    `192.0.2.2`) + unselected UID `10051` bypasses completely
//!    (`counters.steered` unchanged).
//! 5. `fluxd reload` + `experimental.cache_file` (`store_fakeip: true`,
//!    omitting `path` so `sing-box` uses default `"cache.db"`): proves
//!    `engine_fsm` stop-before-start hands off bbolt `cache.db` `flock`, and
//!    Gen 2 unmaps Gen 1's FakeIPs without re-querying DNS.
//! 6. `fluxd stop` -> clean kernel (`flux0` + `proto 202` gone, zero zombie
//!    `sing-box`).
//!
//! Run as root (or under `sudo`):
//!
//! ```text
//! FLUX_PLANE_TEST=netns FLUX_SING_BOX_BIN=/path/to/sing-box \
//!   cargo test -p fluxd --test singbox_netns
//! ```

fn main() {
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        println!("singbox_netns: skipped (Linux/Android-only)");
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    linux::run();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Write};
    use std::net::{
        IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket,
    };
    use std::os::fd::FromRawFd;
    use std::path::{Path, PathBuf};
    use std::process::{self, Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use flux_core::control_wire::{EngineStatus, Response, State, Traffic};

    const FLUXD: &str = env!("CARGO_BIN_EXE_fluxd");
    const SELECTED_UID: u32 = 10_050;
    const UNSELECTED_UID: u32 = 10_051;

    const PHONE_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const WAN_GW_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const PHONE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 2);
    const WAN_GW_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 1);

    const DNS_DIRECT_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 53);
    const DNS_TRAP_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 53);

    const SOCKS_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);
    const SOCKS_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 2, 0, 0, 0, 0, 0x20);
    const SOCKS_PORT: u16 = 1080;

    const DIRECT_ECHO_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 50);
    const DIRECT_ECHO_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 2, 0, 0, 0, 0, 0x50);
    const PROXY_ECHO_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 60);
    const ECHO_PORT: u16 = 9000;

    const SUB_HTTP_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 80);
    const SUB_HTTP_PORT: u16 = 8080;

    const DNS_TYPE_A: u16 = 1;
    const DNS_TYPE_AAAA: u16 = 28;

    fn unique_root() -> PathBuf {
        let mut p = std::env::temp_dir();
        let pid = process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        p.push(format!("flux-singbox-netns-{pid}-{nanos}"));
        p
    }

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct PidGuard(Option<libc::pid_t>);

    impl PidGuard {
        fn new(pid: libc::pid_t) -> Self {
            Self(Some(pid))
        }

        fn disarm(&mut self) -> Option<libc::pid_t> {
            self.0.take()
        }
    }

    impl Drop for PidGuard {
        fn drop(&mut self) {
            if let Some(pid) = self.0.take() {
                // SAFETY: `pid` is a child process forked by this test harness.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    let mut status = 0;
                    libc::waitpid(pid, &mut status, 0);
                }
            }
        }
    }

    struct ChildGuard {
        child: Option<Child>,
        root: PathBuf,
        last_engine_pid: Option<u32>,
    }

    impl ChildGuard {
        fn new(child: Child, root: PathBuf) -> Self {
            Self {
                child: Some(child),
                root,
                last_engine_pid: None,
            }
        }

        fn set_engine_pid(&mut self, pid: u32) {
            self.last_engine_pid = Some(pid);
        }

        fn take(&mut self) -> Option<Child> {
            self.child.take()
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                if let Some(pid) = self.last_engine_pid.take() {
                    // SAFETY: panic cleanup of sing-box child started by this test.
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGKILL);
                    }
                }
                if let Ok(text) = fs::read_to_string(self.root.join("run/daemon.lock")) {
                    if let Ok(pid) = text.trim().parse::<libc::pid_t>() {
                        // SAFETY: panic cleanup of fluxd reactor started by this test.
                        unsafe {
                            libc::kill(pid, libc::SIGKILL);
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    struct Env {
        root: PathBuf,
        packages_list: PathBuf,
        singbox_bin: PathBuf,
        events_log: PathBuf,
    }

    impl Env {
        fn new(root: PathBuf, singbox_bin: PathBuf) -> Self {
            fs::create_dir_all(root.join("config")).unwrap();
            fs::create_dir_all(root.join("run")).unwrap();

            let packages_list = root.join("packages.list");
            fs::write(
                &packages_list,
                format!(
                    "com.test.selected {SELECTED_UID} 0 /data/user/0/com.test.selected default:targetSdkVersion=34 none 0 1\n\
                     com.test.unselected {UNSELECTED_UID} 0 /data/user/0/com.test.unselected default:targetSdkVersion=34 none 0 1\n"
                ),
            )
            .unwrap();

            fs::write(
                root.join("module.prop"),
                "id=flux-rs\nname=Flux-rs\nversion=test\nversionCode=1\nauthor=test\ndescription=Flux\n",
            )
            .unwrap();

            let events_log = root.join("wan-events.log");
            fs::write(&events_log, "").unwrap();

            let env = Self {
                root,
                packages_list,
                singbox_bin,
                events_log,
            };
            env.write_flux_toml();
            env.write_template("gen-1");
            env
        }

        fn write_flux_toml(&self) {
            let content = format!(
                r#"[apps]
mode = "whitelist"
list = ["com.test.selected"]

[cidr]
mode = "blacklist"
list = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]

[nodes]
list = ["socks5://{SOCKS_V4}:{SOCKS_PORT}#HK-Initial"]
"#
            );
            fs::write(self.root.join("config/flux.toml"), content).unwrap();
        }

        fn write_template(&self, marker: &str) {
            // Note: `experimental.cache_file` deliberately omits `path` so
            // Flux completes `cache/sing-box.db` via `complete_cache_path`.
            let tpl = format!(
                r#"{{
  "log": {{
    "level": "warn",
    "timestamp": true
  }},
  "dns": {{
    "servers": [
      {{
        "type": "udp",
        "tag": "dns_direct",
        "server": "{DNS_DIRECT_V4}",
        "server_port": 53
      }},
      {{
        "type": "fakeip",
        "tag": "dns_fakeip",
        "inet4_range": "198.18.0.0/15",
        "inet6_range": "2001:db8:f::/48"
      }}
    ],
    "rules": [
      {{
        "domain": ["direct.test"],
        "server": "dns_direct"
      }},
      {{
        "domain": ["proxy.test"],
        "query_type": ["A", "AAAA"],
        "server": "dns_fakeip"
      }}
    ],
    "final": "dns_direct",
    "independent_cache": true
  }},
  "outbounds": [
    {{ "type": "direct", "tag": "DIRECT" }},
    {{ "type": "block", "tag": "BLOCK-{marker}" }},
    {{ "type": "selector", "tag": "PROXY", "outbounds": [] }}
  ],
  "route": {{
    "rules": [
      {{ "action": "sniff" }},
      {{ "protocol": "dns", "action": "hijack-dns" }},
      {{ "ip_cidr": ["{DIRECT_ECHO_V4}/32", "{DIRECT_ECHO_V6}/128"], "outbound": "DIRECT" }}
    ],
    "final": "PROXY",
    "auto_detect_interface": true,
    "default_domain_resolver": {{
      "server": "dns_direct"
    }}
  }},
  "experimental": {{
    "cache_file": {{
      "enabled": true,
      "store_fakeip": true
    }}
  }}
}}"#
            );
            fs::write(self.root.join("config/template.json"), tpl).unwrap();
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut cmd = Command::new(FLUXD);
            cmd.args(args)
                .env("FLUX_RUNTIME_ROOT", &self.root)
                .env("FLUX_MODULE_DIR", &self.root)
                .env("FLUX_ENGINE_BIN", &self.singbox_bin)
                .env("FLUX_TEST_ALLOW_FOREIGN_NETNS", "1")
                .env("FLUX_TEST_PACKAGES_LIST", &self.packages_list)
                .env("FLUX_TEST_USERS", "0");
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
            assert_eq!(
                code,
                0,
                "status failed: stdout={stdout} stderr={stderr}\nlog:\n{}",
                self.read_daemon_log()
            );
            serde_json::from_str(&stdout)
                .unwrap_or_else(|e| panic!("bad status json: {e}: {stdout}"))
        }

        fn read_daemon_log(&self) -> String {
            fs::read_to_string(self.root.join("run/fluxd.log")).unwrap_or_default()
        }

        fn read_wan_events(&self) -> String {
            fs::read_to_string(&self.events_log).unwrap_or_default()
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

    fn write_all_fd(fd: i32, bytes: &[u8]) {
        let mut written = 0;
        while written < bytes.len() {
            // SAFETY: `fd` is an open pipe write end and slice slice bounds are valid.
            let n =
                unsafe { libc::write(fd, bytes[written..].as_ptr().cast(), bytes.len() - written) };
            assert!(n > 0, "pipe write failed: {}", io::Error::last_os_error());
            written += n as usize;
        }
    }

    fn read_line_fd(fd: i32) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            // SAFETY: `fd` is an open pipe read end and `byte` is 1 writable byte.
            let n = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
            if n <= 0 || byte[0] == b'\n' {
                break;
            }
            buf.push(byte[0]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    // ------------------------------------------------------------- ns_wan mock

    struct WanLogger {
        file: Mutex<fs::File>,
    }

    impl WanLogger {
        fn open(path: &Path) -> Arc<Self> {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .expect("open wan-events.log");
            Arc::new(Self {
                file: Mutex::new(file),
            })
        }

        fn log(&self, line: &str) {
            if let Ok(mut f) = self.file.lock() {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
    }

    /// Sets up `ns_phone` (current process) and forks `wan_child` in `ns_wan`,
    /// connected by a dual-stack `veth` pair (`wlan0` <-> `veth_wan`).
    fn setup_two_netns(events_log: &Path) -> PidGuard {
        // SAFETY: single-threaded process isolating itself into `ns_phone`.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            rc,
            0,
            "unshare(CLONE_NEWNET) failed (run as root): {}",
            io::Error::last_os_error()
        );

        let mut wan_to_phone = [0i32; 2];
        let mut phone_to_wan = [0i32; 2];
        // SAFETY: valid 2-element array for pipe2.
        let rc = unsafe { libc::pipe2(wan_to_phone.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0);
        // SAFETY: valid 2-element array for pipe2.
        let rc = unsafe { libc::pipe2(phone_to_wan.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0);

        // SAFETY: parent is single-threaded; child immediately unshares netns
        // and runs only in-process WAN mock servers.
        let wan_pid = unsafe { libc::fork() };
        assert!(wan_pid >= 0, "fork wan_child failed");

        if wan_pid == 0 {
            // SAFETY: close unused parent ends and tie lifetime to parent via PDEATHSIG.
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                libc::close(wan_to_phone[0]);
                libc::close(phone_to_wan[1]);
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(91);
                }
            }
            write_all_fd(wan_to_phone[1], b"NETNS_READY\n");
            let msg = read_line_fd(phone_to_wan[0]);
            if msg != "VETH_MOVED" {
                // SAFETY: immediate child exit on handshake failure.
                unsafe { libc::_exit(92) };
            }
            // SAFETY: close handshake read end.
            unsafe { libc::close(phone_to_wan[0]) };

            configure_wan_netns();
            let logger = WanLogger::open(events_log);
            let stop = Arc::new(AtomicBool::new(false));
            start_wan_services(Arc::clone(&logger), Arc::clone(&stop));
            write_all_fd(wan_to_phone[1], b"SERVICES_READY\n");
            // SAFETY: close handshake write end.
            unsafe { libc::close(wan_to_phone[1]) };

            // Park forever until parent kills `wan_child` on teardown.
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }

        let guard = PidGuard::new(wan_pid);
        // SAFETY: close unused child pipe ends in parent.
        unsafe {
            libc::close(wan_to_phone[1]);
            libc::close(phone_to_wan[0]);
        }

        assert_eq!(
            read_line_fd(wan_to_phone[0]),
            "NETNS_READY",
            "wan_child did not enter ns_wan"
        );

        run_ip(&["link", "set", "lo", "up"]);
        run_ip(&[
            "link", "add", "wlan0", "type", "veth", "peer", "name", "veth_wan",
        ]);
        let wan_pid_str = wan_pid.to_string();
        run_ip(&["link", "set", "veth_wan", "netns", &wan_pid_str]);

        run_ip(&["link", "set", "wlan0", "up"]);
        run_ip(&[
            "-4",
            "addr",
            "add",
            &format!("{PHONE_V4}/24"),
            "dev",
            "wlan0",
        ]);
        run_ip(&[
            "-4",
            "route",
            "add",
            "default",
            "via",
            &WAN_GW_V4.to_string(),
            "dev",
            "wlan0",
        ]);
        run_ip(&[
            "-6",
            "addr",
            "add",
            &format!("{PHONE_V6}/64"),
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
            &WAN_GW_V6.to_string(),
            "dev",
            "wlan0",
        ]);

        write_all_fd(phone_to_wan[1], b"VETH_MOVED\n");
        // SAFETY: close write end after signalling child.
        unsafe { libc::close(phone_to_wan[1]) };

        assert_eq!(
            read_line_fd(wan_to_phone[0]),
            "SERVICES_READY",
            "wan_child services failed to bind"
        );
        // SAFETY: close read end after handshake completes.
        unsafe { libc::close(wan_to_phone[0]) };

        guard
    }

    fn configure_wan_netns() {
        run_ip(&["link", "set", "lo", "up"]);
        run_ip(&["link", "set", "veth_wan", "up"]);
        run_ip(&[
            "-4",
            "addr",
            "add",
            &format!("{WAN_GW_V4}/24"),
            "dev",
            "veth_wan",
        ]);
        run_ip(&[
            "-6",
            "addr",
            "add",
            &format!("{WAN_GW_V6}/64"),
            "dev",
            "veth_wan",
            "nodad",
        ]);

        for v4 in [
            DNS_DIRECT_V4,
            DNS_TRAP_V4,
            SOCKS_V4,
            DIRECT_ECHO_V4,
            PROXY_ECHO_V4,
            SUB_HTTP_V4,
        ] {
            run_ip(&["-4", "addr", "add", &format!("{v4}/32"), "dev", "lo"]);
        }
        for v6 in [SOCKS_V6, DIRECT_ECHO_V6] {
            run_ip(&[
                "-6",
                "addr",
                "add",
                &format!("{v6}/128"),
                "dev",
                "lo",
                "nodad",
            ]);
        }
    }

    fn start_wan_services(logger: Arc<WanLogger>, stop: Arc<AtomicBool>) {
        // 1. Upstream DNS (`dns_direct`: 198.51.100.53:53)
        let dns_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(DNS_DIRECT_V4), 53))
            .expect("bind dns_direct");
        {
            let logger = Arc::clone(&logger);
            thread::spawn(move || serve_dns_direct(dns_sock, logger));
        }

        // 2. Bypassed-CIDR DNS trap (`10.0.0.53:53`)
        let trap_sock =
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(DNS_TRAP_V4), 53)).expect("bind dns_trap");
        {
            let logger = Arc::clone(&logger);
            thread::spawn(move || serve_dns_trap(trap_sock, logger));
        }

        // 3. Mock TCP & UDP echo servers (direct.test + proxy.test targets)
        for addr in [
            SocketAddr::new(IpAddr::V4(DIRECT_ECHO_V4), ECHO_PORT),
            SocketAddr::new(IpAddr::V6(DIRECT_ECHO_V6), ECHO_PORT),
            SocketAddr::new(IpAddr::V4(PROXY_ECHO_V4), ECHO_PORT),
        ] {
            let tcp = TcpListener::bind(addr).expect("bind echo tcp");
            let logger_t = Arc::clone(&logger);
            thread::spawn(move || serve_tcp_echo(tcp, addr.ip(), logger_t));

            let udp = UdpSocket::bind(addr).expect("bind echo udp");
            let logger_u = Arc::clone(&logger);
            thread::spawn(move || serve_udp_echo(udp, addr.ip(), logger_u));
        }

        // 4. Mock SOCKS5 server (TCP CONNECT + UDP ASSOCIATE on 203.0.113.20:1080)
        let socks = TcpListener::bind(SocketAddr::new(IpAddr::V4(SOCKS_V4), SOCKS_PORT))
            .expect("bind socks5");
        {
            let logger = Arc::clone(&logger);
            let stop = Arc::clone(&stop);
            thread::spawn(move || serve_socks5(socks, logger, stop));
        }

        // 5. Mock HTTP subscription server (203.0.113.80:8080)
        let http = TcpListener::bind(SocketAddr::new(IpAddr::V4(SUB_HTTP_V4), SUB_HTTP_PORT))
            .expect("bind sub http");
        {
            let logger = Arc::clone(&logger);
            thread::spawn(move || serve_sub_http(http, logger));
        }
    }

    fn serve_dns_direct(sock: UdpSocket, logger: Arc<WanLogger>) {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let req = &buf[..n];
            let Some((qname, qtype, qclass, q_end)) = parse_dns_question(req) else {
                continue;
            };
            logger.log(&format!("DNS_DIRECT:{}:{qname}:{qtype}", peer.ip()));
            let resp = build_dns_response(req, &qname, qtype, qclass, q_end);
            let _ = sock.send_to(&resp, peer);
        }
    }

    fn serve_dns_trap(sock: UdpSocket, logger: Arc<WanLogger>) {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            logger.log(&format!("DNS_TRAP:{}:{n}", peer.ip()));
            if n >= 12 {
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x82; // SERVFAIL
                let _ = sock.send_to(&resp, peer);
            }
        }
    }

    fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16, u16, usize)> {
        if pkt.len() < 12 {
            return None;
        }
        let mut pos = 12usize;
        let mut labels = Vec::new();
        loop {
            let len = *pkt.get(pos)? as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            if len & 0xc0 != 0 || pos + len > pkt.len() {
                return None;
            }
            labels.push(
                std::str::from_utf8(&pkt[pos..pos + len])
                    .ok()?
                    .to_ascii_lowercase(),
            );
            pos += len;
        }
        if pos + 4 > pkt.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        Some((labels.join("."), qtype, qclass, pos + 4))
    }

    fn build_dns_response(
        req: &[u8],
        qname: &str,
        qtype: u16,
        qclass: u16,
        q_end: usize,
    ) -> Vec<u8> {
        let answer_rdata: Option<Vec<u8>> = match (qname, qtype) {
            ("direct.test", DNS_TYPE_A) => Some(DIRECT_ECHO_V4.octets().to_vec()),
            ("direct.test", DNS_TYPE_AAAA) => Some(DIRECT_ECHO_V6.octets().to_vec()),
            _ => None,
        };
        let mut out = Vec::with_capacity(q_end + 32);
        // Header: ID, Flags, QDCOUNT=1, ANCOUNT=0/1, NSCOUNT=0, ARCOUNT=0
        out.extend_from_slice(&req[0..2]);
        let rd = req[2] & 0x01;
        out.push(0x80 | rd);
        out.push(if answer_rdata.is_some() { 0x80 } else { 0x83 }); // NOERROR vs NXDOMAIN
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&u16::from(answer_rdata.is_some()).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        // Question verbatim
        out.extend_from_slice(&req[12..q_end]);
        if let Some(rdata) = answer_rdata {
            out.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME at offset 12
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        out
    }

    fn serve_tcp_echo(listener: TcpListener, local_ip: IpAddr, logger: Arc<WanLogger>) {
        for stream in listener.incoming().flatten() {
            let logger = Arc::clone(&logger);
            thread::spawn(move || {
                let Ok(peer) = stream.peer_addr() else {
                    return;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                let mut stream = stream;
                let mut buf = [0u8; 512];
                let Ok(n) = stream.read(&mut buf) else {
                    return;
                };
                let body = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                logger.log(&format!("ECHO_TCP:{local_ip}:{}:{body}", peer.ip()));
                let reply = format!("ECHO_TCP peer={} local={local_ip} body={body}\n", peer.ip());
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.shutdown(Shutdown::Both);
            });
        }
    }

    fn serve_udp_echo(sock: UdpSocket, local_ip: IpAddr, logger: Arc<WanLogger>) {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let body = String::from_utf8_lossy(&buf[..n]).trim().to_string();
            logger.log(&format!("ECHO_UDP:{local_ip}:{}:{body}", peer.ip()));
            let reply = format!("ECHO_UDP peer={} local={local_ip} body={body}", peer.ip());
            let _ = sock.send_to(reply.as_bytes(), peer);
        }
    }

    fn serve_sub_http(listener: TcpListener, logger: Arc<WanLogger>) {
        for stream in listener.incoming().flatten() {
            let logger = Arc::clone(&logger);
            thread::spawn(move || {
                let Ok(peer) = stream.peer_addr() else {
                    return;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                let mut stream = stream;
                let mut req = [0u8; 1024];
                let mut total = 0usize;
                while total < req.len() {
                    match stream.read(&mut req[total..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            total += n;
                            if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let peer_ip = peer.ip();
                let response = if peer_ip == IpAddr::V4(PHONE_V4) {
                    logger.log(&format!("HTTP_SUB:DIRECT:{peer_ip}:503"));
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if peer_ip == IpAddr::V4(SOCKS_V4) {
                    logger.log(&format!("HTTP_SUB:PROXIED:{peer_ip}:200"));
                    let body = format!("socks5://{SOCKS_V4}:{SOCKS_PORT}#JP-AutoSub-Gen3\n");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    logger.log(&format!("HTTP_SUB:UNEXPECTED:{peer_ip}:403"));
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.shutdown(Shutdown::Both);
            });
        }
    }

    fn connect_bound_tcp(target: SocketAddr) -> io::Result<TcpStream> {
        match target {
            SocketAddr::V4(dst) => {
                // SAFETY: standard IPv4 TCP socket creation.
                let fd = unsafe {
                    libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: all-zero `sockaddr_in` is valid before setting fields.
                let mut local: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                local.sin_family = libc::AF_INET as libc::sa_family_t;
                local.sin_addr.s_addr = u32::from_ne_bytes(SOCKS_V4.octets());
                local.sin_port = 0;
                // SAFETY: `local` is initialized `sockaddr_in`.
                if unsafe {
                    libc::bind(
                        fd,
                        std::ptr::addr_of!(local).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                } != 0
                {
                    let err = io::Error::last_os_error();
                    // SAFETY: close fd on bind failure.
                    unsafe { libc::close(fd) };
                    return Err(err);
                }
                // SAFETY: all-zero `sockaddr_in` is valid before setting fields.
                let mut remote: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                remote.sin_family = libc::AF_INET as libc::sa_family_t;
                remote.sin_addr.s_addr = u32::from_ne_bytes(dst.ip().octets());
                remote.sin_port = dst.port().to_be();
                // SAFETY: `remote` is initialized `sockaddr_in`.
                if unsafe {
                    libc::connect(
                        fd,
                        std::ptr::addr_of!(remote).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                } != 0
                {
                    let err = io::Error::last_os_error();
                    // SAFETY: close fd on connect failure.
                    unsafe { libc::close(fd) };
                    return Err(err);
                }
                // SAFETY: `fd` is a connected TCP socket with no other owner.
                Ok(unsafe { TcpStream::from_raw_fd(fd) })
            }
            SocketAddr::V6(dst) => {
                // SAFETY: standard IPv6 TCP socket creation.
                let fd = unsafe {
                    libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: all-zero `sockaddr_in6` is valid before setting fields.
                let mut local: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                local.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                local.sin6_addr.s6_addr = SOCKS_V6.octets();
                local.sin6_port = 0;
                // SAFETY: `local` is initialized `sockaddr_in6`.
                if unsafe {
                    libc::bind(
                        fd,
                        std::ptr::addr_of!(local).cast(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                } != 0
                {
                    let err = io::Error::last_os_error();
                    // SAFETY: close fd on bind failure.
                    unsafe { libc::close(fd) };
                    return Err(err);
                }
                // SAFETY: all-zero `sockaddr_in6` is valid before setting fields.
                let mut remote: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                remote.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                remote.sin6_addr.s6_addr = dst.ip().octets();
                remote.sin6_port = dst.port().to_be();
                // SAFETY: `remote` is initialized `sockaddr_in6`.
                if unsafe {
                    libc::connect(
                        fd,
                        std::ptr::addr_of!(remote).cast(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                } != 0
                {
                    let err = io::Error::last_os_error();
                    // SAFETY: close fd on connect failure.
                    unsafe { libc::close(fd) };
                    return Err(err);
                }
                // SAFETY: `fd` is a connected TCP socket with no other owner.
                Ok(unsafe { TcpStream::from_raw_fd(fd) })
            }
        }
    }

    #[derive(Clone, Debug)]
    enum SocksTarget {
        V4(Ipv4Addr, u16),
        V6(Ipv6Addr, u16),
        Domain(String, u16),
    }

    impl SocksTarget {
        fn log_tag(&self) -> String {
            match self {
                Self::V4(ip, port) => format!("IPV4:{ip}:{port}"),
                Self::V6(ip, port) => format!("IPV6:{ip}:{port}"),
                Self::Domain(host, port) => format!("DOMAIN:{host}:{port}"),
            }
        }

        fn resolve_mock(&self) -> Option<SocketAddr> {
            match self {
                Self::V4(ip, port) => Some(SocketAddr::new(IpAddr::V4(*ip), *port)),
                Self::V6(ip, port) => Some(SocketAddr::new(IpAddr::V6(*ip), *port)),
                Self::Domain(host, port) if host.eq_ignore_ascii_case("proxy.test") => {
                    Some(SocketAddr::new(IpAddr::V4(PROXY_ECHO_V4), *port))
                }
                Self::Domain(host, port) if host.eq_ignore_ascii_case("direct.test") => {
                    Some(SocketAddr::new(IpAddr::V4(DIRECT_ECHO_V4), *port))
                }
                Self::Domain(_, _) => None,
            }
        }
    }

    fn read_socks_addr(stream: &mut TcpStream, atyp: u8) -> io::Result<SocksTarget> {
        match atyp {
            0x01 => {
                let mut b = [0u8; 6];
                stream.read_exact(&mut b)?;
                Ok(SocksTarget::V4(
                    Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                    u16::from_be_bytes([b[4], b[5]]),
                ))
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len)?;
                let mut host = vec![0u8; len[0] as usize];
                stream.read_exact(&mut host)?;
                let mut port = [0u8; 2];
                stream.read_exact(&mut port)?;
                Ok(SocksTarget::Domain(
                    String::from_utf8_lossy(&host).into_owned(),
                    u16::from_be_bytes(port),
                ))
            }
            0x04 => {
                let mut b = [0u8; 18];
                stream.read_exact(&mut b)?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&b[..16]);
                Ok(SocksTarget::V6(
                    Ipv6Addr::from(octets),
                    u16::from_be_bytes([b[16], b[17]]),
                ))
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "bad atyp")),
        }
    }

    fn parse_socks_udp_header(pkt: &[u8]) -> Option<(usize, SocksTarget)> {
        if pkt.len() < 4 || pkt[2] != 0 {
            return None;
        }
        match pkt[3] {
            0x01 => {
                if pkt.len() < 10 {
                    return None;
                }
                Some((
                    10,
                    SocksTarget::V4(
                        Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
                        u16::from_be_bytes([pkt[8], pkt[9]]),
                    ),
                ))
            }
            0x03 => {
                let len = *pkt.get(4)? as usize;
                let end = 5 + len + 2;
                if pkt.len() < end {
                    return None;
                }
                let host = String::from_utf8_lossy(&pkt[5..5 + len]).into_owned();
                let port = u16::from_be_bytes([pkt[5 + len], pkt[6 + len]]);
                Some((end, SocksTarget::Domain(host, port)))
            }
            0x04 => {
                if pkt.len() < 22 {
                    return None;
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&pkt[4..20]);
                Some((
                    22,
                    SocksTarget::V6(
                        Ipv6Addr::from(octets),
                        u16::from_be_bytes([pkt[20], pkt[21]]),
                    ),
                ))
            }
            _ => None,
        }
    }

    fn serve_socks5(listener: TcpListener, logger: Arc<WanLogger>, stop: Arc<AtomicBool>) {
        for stream in listener.incoming().flatten() {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let logger = Arc::clone(&logger);
            thread::spawn(move || handle_socks5_client(stream, logger));
        }
    }

    fn handle_socks5_client(mut client: TcpStream, logger: Arc<WanLogger>) {
        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

        // Greeting: VER, NMETHODS, METHODS...
        let mut hdr = [0u8; 2];
        if client.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 {
            return;
        }
        let mut methods = vec![0u8; hdr[1] as usize];
        if client.read_exact(&mut methods).is_err() {
            return;
        }
        if client.write_all(&[0x05, 0x00]).is_err() {
            return;
        }

        // Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
        let mut req = [0u8; 4];
        if client.read_exact(&mut req).is_err() || req[0] != 0x05 {
            return;
        }
        let Ok(target) = read_socks_addr(&mut client, req[3]) else {
            return;
        };

        match req[1] {
            0x01 => {
                // CONNECT
                logger.log(&format!("SOCKS_TCP:{}", target.log_tag()));
                let Some(dest) = target.resolve_mock() else {
                    let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    return;
                };
                let Ok(upstream) = connect_bound_tcp(dest) else {
                    let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    return;
                };
                let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
                let bnd_port = upstream.local_addr().map(|a| a.port()).unwrap_or(0);
                let mut reply = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                reply[4..8].copy_from_slice(&SOCKS_V4.octets());
                reply[8..10].copy_from_slice(&bnd_port.to_be_bytes());
                if client.write_all(&reply).is_err() {
                    return;
                }

                let Ok(mut client_r) = client.try_clone() else {
                    return;
                };
                let Ok(mut upstream_w) = upstream.try_clone() else {
                    return;
                };
                let t1 = thread::spawn(move || {
                    let _ = io::copy(&mut client_r, &mut upstream_w);
                    let _ = upstream_w.shutdown(Shutdown::Write);
                });
                let mut upstream_r = upstream;
                let _ = io::copy(&mut upstream_r, &mut client);
                let _ = client.shutdown(Shutdown::Write);
                let _ = t1.join();
            }
            0x03 => {
                // UDP ASSOCIATE
                let Ok(relay) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(SOCKS_V4), 0)) else {
                    return;
                };
                let _ = relay.set_read_timeout(Some(Duration::from_millis(200)));
                let relay_port = relay.local_addr().map(|a| a.port()).unwrap_or(0);
                let mut reply = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                reply[4..8].copy_from_slice(&SOCKS_V4.octets());
                reply[8..10].copy_from_slice(&relay_port.to_be_bytes());
                if client.write_all(&reply).is_err() {
                    return;
                }

                let closed = Arc::new(AtomicBool::new(false));
                let closed_relay = Arc::clone(&closed);
                let logger_relay = Arc::clone(&logger);
                let relay_thread = thread::spawn(move || {
                    let mut pkt = [0u8; 4096];
                    let mut reply_buf = [0u8; 4096];
                    while !closed_relay.load(Ordering::Relaxed) {
                        let (n, client_udp) = match relay.recv_from(&mut pkt) {
                            Ok(pair) => pair,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        };
                        let Some((hdr_len, udp_target)) = parse_socks_udp_header(&pkt[..n]) else {
                            continue;
                        };
                        logger_relay.log(&format!("SOCKS_UDP:{}", udp_target.log_tag()));
                        let Some(dest) = udp_target.resolve_mock() else {
                            continue;
                        };
                        let bind_addr = match dest {
                            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(SOCKS_V4), 0),
                            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(SOCKS_V6), 0),
                        };
                        let Ok(up) = UdpSocket::bind(bind_addr) else {
                            continue;
                        };
                        let _ = up.set_read_timeout(Some(Duration::from_secs(2)));
                        if up.send_to(&pkt[hdr_len..n], dest).is_err() {
                            continue;
                        }
                        let Ok((rn, _)) = up.recv_from(&mut reply_buf) else {
                            continue;
                        };
                        // Echo back the exact SOCKS5 UDP request header (ATYP, ADDR,
                        // PORT) so sing-box's FakeIP NAT packet conn rewrites the
                        // TProxy IP_TRANSPARENT reply source back to the FakeIP.
                        let mut framed = Vec::with_capacity(hdr_len + rn);
                        framed.extend_from_slice(&pkt[..hdr_len]);
                        framed.extend_from_slice(&reply_buf[..rn]);
                        let _ = relay.send_to(&framed, client_udp);
                    }
                });

                // Hold the TCP control connection open until sing-box closes it
                // (or a generous idle timeout elapses).
                let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
                let mut sink = [0u8; 16];
                while let Ok(n) = client.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
                closed.store(true, Ordering::Relaxed);
                let _ = relay_thread.join();
            }
            _ => {
                let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            }
        }
    }

    // --------------------------------------------------- UID-dropped app probes

    fn run_in_uid_child<F>(uid: u32, f: F) -> String
    where
        F: FnOnce() -> String,
    {
        let mut pipe_fds = [0i32; 2];
        // SAFETY: valid 2-element array for pipe2.
        let rc = unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0);
        // SAFETY: parent (`ns_phone`) is single-threaded; child drops UID,
        // runs `f()`, writes result to pipe, and exits with `_exit(0)`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork probe child failed");
        if pid == 0 {
            // SAFETY: close unused read end and drop credentials in child.
            unsafe {
                libc::close(pipe_fds[0]);
                if libc::setresgid(uid, uid, uid) != 0 || libc::setresuid(uid, uid, uid) != 0 {
                    let msg = b"ERR:cred";
                    libc::write(pipe_fds[1], msg.as_ptr().cast(), msg.len());
                    libc::close(pipe_fds[1]);
                    libc::_exit(99);
                }
            }
            let out = f();
            write_all_fd(pipe_fds[1], out.as_bytes());
            // SAFETY: close write end and terminate child without running Drop.
            unsafe {
                libc::close(pipe_fds[1]);
                libc::_exit(0);
            }
        }
        // SAFETY: close write end in parent.
        unsafe { libc::close(pipe_fds[1]) };
        let mut out = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            // SAFETY: valid pipe read end and writable buffer.
            let n = unsafe { libc::read(pipe_fds[0], buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        // SAFETY: close read end and reap child.
        unsafe {
            libc::close(pipe_fds[0]);
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn build_dns_query(txid: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(64);
        pkt.extend_from_slice(&txid.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0; 6]); // AN/NS/AR = 0
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
        let mut jumps = 0;
        loop {
            let b = *pkt.get(pos)?;
            if b == 0 {
                return Some(pos + 1);
            }
            if b & 0xc0 == 0xc0 {
                return (pos + 2 <= pkt.len()).then_some(pos + 2);
            }
            pos += 1 + b as usize;
            jumps += 1;
            if pos > pkt.len() || jumps > 128 {
                return None;
            }
        }
    }

    fn parse_dns_first_ip(
        pkt: &[u8],
        expected_txid: u16,
        expected_type: u16,
    ) -> Result<IpAddr, String> {
        if pkt.len() < 12 {
            return Err("dns packet too short".into());
        }
        let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
        if txid != expected_txid {
            return Err(format!("txid mismatch: {txid} != {expected_txid}"));
        }
        let rcode = pkt[3] & 0x0f;
        if rcode != 0 {
            return Err(format!("dns rcode={rcode}"));
        }
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
        let mut pos = 12usize;
        for _ in 0..qdcount {
            pos = skip_dns_name(pkt, pos).ok_or("bad question name")?;
            pos += 4;
            if pos > pkt.len() {
                return Err("truncated question".into());
            }
        }
        for _ in 0..ancount {
            pos = skip_dns_name(pkt, pos).ok_or("bad answer name")?;
            if pos + 10 > pkt.len() {
                return Err("truncated answer header".into());
            }
            let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
            let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
            pos += 10;
            if pos + rdlen > pkt.len() {
                return Err("truncated rdata".into());
            }
            if rtype == expected_type {
                if expected_type == DNS_TYPE_A && rdlen == 4 {
                    return Ok(IpAddr::V4(Ipv4Addr::new(
                        pkt[pos],
                        pkt[pos + 1],
                        pkt[pos + 2],
                        pkt[pos + 3],
                    )));
                }
                if expected_type == DNS_TYPE_AAAA && rdlen == 16 {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&pkt[pos..pos + 16]);
                    return Ok(IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
            pos += rdlen;
        }
        Err(format!(
            "no answer of type {expected_type} (ancount={ancount})"
        ))
    }

    fn probe_dns_as_uid(
        uid: u32,
        server: SocketAddr,
        domain: &str,
        qtype: u16,
    ) -> Result<IpAddr, String> {
        let domain = domain.to_string();
        let raw = run_in_uid_child(uid, move || {
            let bind_addr = match server {
                SocketAddr::V4(_) => "0.0.0.0:0",
                SocketAddr::V6(_) => "[::]:0",
            };
            let sock = match UdpSocket::bind(bind_addr) {
                Ok(s) => s,
                Err(e) => return format!("ERR:bind:{e}"),
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
            let txid = 0x51a0 ^ qtype;
            let q = build_dns_query(txid, &domain, qtype);
            if let Err(e) = sock.send_to(&q, server) {
                return format!("ERR:send:{e}");
            }
            let mut resp = [0u8; 1500];
            let (n, from) = match sock.recv_from(&mut resp) {
                Ok(pair) => pair,
                Err(e) => return format!("ERR:recv:{e}"),
            };
            if from != server {
                return format!("ERR:from_mismatch:{from}!={server}");
            }
            match parse_dns_first_ip(&resp[..n], txid, qtype) {
                Ok(ip) => format!("OK:{ip}"),
                Err(e) => format!("ERR:parse:{e}"),
            }
        });
        if let Some(ip) = raw.strip_prefix("OK:") {
            ip.trim()
                .parse::<IpAddr>()
                .map_err(|e| format!("parse ip {ip}: {e}"))
        } else {
            Err(raw)
        }
    }

    fn probe_tcp_echo_as_uid(
        uid: u32,
        target: SocketAddr,
        payload: &str,
    ) -> Result<String, String> {
        let payload = payload.to_string();
        let raw = run_in_uid_child(uid, move || {
            let mut stream = match TcpStream::connect_timeout(&target, Duration::from_secs(3)) {
                Ok(s) => s,
                Err(e) => return format!("ERR:connect:{e}"),
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
            if let Err(e) = stream.write_all(format!("{payload}\n").as_bytes()) {
                return format!("ERR:write:{e}");
            }
            let _ = stream.shutdown(Shutdown::Write);
            let mut resp = String::new();
            match stream.read_to_string(&mut resp) {
                Ok(_) if !resp.is_empty() => format!("OK:{}", resp.trim()),
                Ok(_) => "ERR:eof".to_string(),
                Err(e) => format!("ERR:read:{e}"),
            }
        });
        if let Some(ok) = raw.strip_prefix("OK:") {
            Ok(ok.to_string())
        } else {
            Err(raw)
        }
    }

    fn probe_udp_echo_as_uid(
        uid: u32,
        target: SocketAddr,
        payload: &str,
    ) -> Result<(SocketAddr, String), String> {
        let payload = payload.to_string();
        let raw = run_in_uid_child(uid, move || {
            let bind_addr = match target {
                SocketAddr::V4(_) => "0.0.0.0:0",
                SocketAddr::V6(_) => "[::]:0",
            };
            let sock = match UdpSocket::bind(bind_addr) {
                Ok(s) => s,
                Err(e) => return format!("ERR:bind:{e}"),
            };
            let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
            if let Err(e) = sock.send_to(payload.as_bytes(), target) {
                return format!("ERR:send:{e}");
            }
            let mut buf = [0u8; 1024];
            match sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    format!("OK:{from}|{}", String::from_utf8_lossy(&buf[..n]).trim())
                }
                Err(e) => format!("ERR:recv:{e}"),
            }
        });
        if let Some(rest) = raw.strip_prefix("OK:") {
            let (from_str, body) = rest
                .split_once('|')
                .ok_or_else(|| format!("malformed udp probe response: {raw}"))?;
            let from = from_str
                .parse::<SocketAddr>()
                .map_err(|e| format!("bad from addr {from_str}: {e}"))?;
            Ok((from, body.to_string()))
        } else {
            Err(raw)
        }
    }

    // ------------------------------------------------------------- test helpers

    fn engine_pid(engine: EngineStatus) -> Option<u32> {
        match engine {
            EngineStatus::Running { pid, .. } => Some(pid),
            EngineStatus::Stopped => None,
        }
    }

    fn assert_no_disk_effective_configs(root: &Path) {
        let leftovers: Vec<String> = fs::read_dir(root.join("run"))
            .expect("read run dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("sing-box."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "memfd engine delivery must write zero sing-box.* files to run/: {leftovers:?}"
        );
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
                "timed out waiting for Active generation >= {min_generation}; last status: code={code} stdout={stdout} stderr={stderr}\nlog:\n{}\nwan:\n{}",
                env.read_daemon_log(),
                env.read_wan_events(),
            );
            thread::sleep(Duration::from_millis(50));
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
                None => thread::sleep(Duration::from_millis(25)),
            }
        }
    }

    fn assert_kernel_clean() {
        let link = Command::new("ip")
            .args(["link", "show", "dev", "flux0"])
            .output()
            .expect("ip link");
        assert!(
            !link.status.success(),
            "flux0 must be absent after fluxd stop"
        );
        for family in ["-4", "-6"] {
            let rules = ip_output(&[family, "rule", "show"]);
            for marker in ["lookup 20260", "lookup 20261", "proto 202"] {
                assert!(
                    !rules.contains(marker),
                    "stale {family} rule with {marker} remained:\n{rules}"
                );
            }
            for table in ["20260", "20261"] {
                let routes = ip_output(&[family, "route", "show", "table", table]);
                assert!(
                    routes.trim().is_empty(),
                    "stale {family} routes in table {table}:\n{routes}"
                );
            }
        }
    }

    fn is_fakeip_v4(ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        o[0] == 198 && (o[1] == 18 || o[1] == 19)
    }

    fn is_fakeip_v6(ip: Ipv6Addr) -> bool {
        let s = ip.segments();
        s[0] == 0x2001 && s[1] == 0x0db8 && s[2] == 0x000f
    }

    fn wait_pid_gone(pid: u32, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            // SAFETY: kill(pid, 0) checks process existence without sending a signal.
            let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
            if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!("sing-box pid {pid} still exists after fluxd stop");
    }

    pub fn run() {
        if std::env::var("FLUX_PLANE_TEST").ok().as_deref() != Some("netns") {
            println!("singbox_netns: skipped (set FLUX_PLANE_TEST=netns and FLUX_SING_BOX_BIN as root to run)");
            return;
        }
        let singbox_bin = match std::env::var("FLUX_SING_BOX_BIN") {
            Ok(val) if !val.trim().is_empty() => PathBuf::from(val.trim()),
            _ => {
                println!("singbox_netns: skipped (FLUX_SING_BOX_BIN is unset)");
                return;
            }
        };
        assert!(
            singbox_bin.is_file(),
            "FLUX_SING_BOX_BIN does not point to an existing file: {}",
            singbox_bin.display()
        );
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("singbox_netns: requires root");
            process::exit(77);
        }

        let started = Instant::now();
        let root = unique_root();
        let _tmp_guard = TempDirGuard(root.clone());
        let env = Env::new(root.clone(), singbox_bin);
        let mut wan_guard = setup_two_netns(&env.events_log);

        let supervisor = env
            .command(&["daemon"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fluxd daemon");
        let mut supervisor_guard = ChildGuard::new(supervisor, root.clone());

        // ------------------------------------------------------------------
        // Scenario 1: Cold start -> real sing-box check -c -> run ->
        // 4/4 pidfd_getfd + IP_TRANSPARENT/IPV6_TRANSPARENT + SOCKMAP.
        // ------------------------------------------------------------------
        let s1 = wait_active(&env, 1, Duration::from_secs(15));
        assert_eq!(s1.generation, 1);
        let EngineStatus::Running {
            pid: gen1_pid,
            sockets_verified: 4,
        } = s1.engine
        else {
            panic!(
                "expected running gen-1 sing-box with 4/4 sockets: {:?}",
                s1.engine
            );
        };
        supervisor_guard.set_engine_pid(gen1_pid);
        assert_no_disk_effective_configs(&root);
        println!("PASS [1/7] cold start with real official sing-box via memfd (pid {gen1_pid}, 4/4 transparent listeners, 0 disk configs)");

        // ------------------------------------------------------------------
        // Scenario 2: LOOKUP_TABLE (:53 over bypassed CIDR 10.0.0.53:53) ->
        // hijack-dns -> FakeIP A (198.18.0.0/15) & AAAA (2001:db8:f::/48)
        // for proxy.test, with ZERO packets hitting 10.0.0.53:53 in ns_wan.
        // ------------------------------------------------------------------
        let dns_bypassed = SocketAddr::new(IpAddr::V4(DNS_TRAP_V4), 53);
        let fake_v4 = match probe_dns_as_uid(SELECTED_UID, dns_bypassed, "proxy.test", DNS_TYPE_A) {
            Ok(IpAddr::V4(ip)) => ip,
            other => panic!(
                "expected FakeIP A for proxy.test, got {other:?}\nlog:\n{}\nwan:\n{}",
                env.read_daemon_log(),
                env.read_wan_events()
            ),
        };
        assert!(
            is_fakeip_v4(fake_v4),
            "proxy.test A must be in 198.18.0.0/15, got {fake_v4}"
        );

        let fake_v6 =
            match probe_dns_as_uid(SELECTED_UID, dns_bypassed, "proxy.test", DNS_TYPE_AAAA) {
                Ok(IpAddr::V6(ip)) => ip,
                other => panic!(
                    "expected FakeIP AAAA for proxy.test, got {other:?}\nlog:\n{}\nwan:\n{}",
                    env.read_daemon_log(),
                    env.read_wan_events()
                ),
            };
        assert!(
            is_fakeip_v6(fake_v6),
            "proxy.test AAAA must be in 2001:db8:f::/48, got {fake_v6}"
        );

        let wan_after_s2 = env.read_wan_events();
        assert!(
            !wan_after_s2.contains("DNS_TRAP:"),
            "selected UID :53 over bypassed 10.0.0.53 leaked past LOOKUP_TABLE:\n{wan_after_s2}"
        );
        println!("PASS [2/7] LOOKUP_TABLE :53 over bypassed 10.0.0.53 -> hijack-dns FakeIP A={fake_v4} AAAA={fake_v6}");

        // ------------------------------------------------------------------
        // Scenario 3: FakeIP TCP + UDP (IPv4 & IPv6) -> sk_lookup -> real
        // sing-box tproxy -> FakeIP domain unmapping (ATYP=0x03 "proxy.test")
        // AND real sing-box TProxy UDP IP_TRANSPARENT/IPV6_TRANSPARENT write-back.
        // ------------------------------------------------------------------
        let fake_v4_dst = SocketAddr::new(IpAddr::V4(fake_v4), ECHO_PORT);
        let fake_v6_dst = SocketAddr::new(IpAddr::V6(fake_v6), ECHO_PORT);

        let tcp4 = probe_tcp_echo_as_uid(SELECTED_UID, fake_v4_dst, "fakeip-tcp-v4")
            .unwrap_or_else(|e| {
                panic!(
                    "FakeIP TCP v4 failed: {e}\nlog:\n{}\nwan:\n{}",
                    env.read_daemon_log(),
                    env.read_wan_events()
                )
            });
        assert!(
            tcp4.contains(&format!("peer={SOCKS_V4}"))
                && tcp4.contains(&format!("local={PROXY_ECHO_V4}"))
                && tcp4.contains("body=fakeip-tcp-v4"),
            "unexpected FakeIP TCP v4 reply: {tcp4}"
        );

        let tcp6 = probe_tcp_echo_as_uid(SELECTED_UID, fake_v6_dst, "fakeip-tcp-v6")
            .unwrap_or_else(|e| {
                panic!(
                    "FakeIP TCP v6 failed: {e}\nlog:\n{}\nwan:\n{}",
                    env.read_daemon_log(),
                    env.read_wan_events()
                )
            });
        assert!(
            tcp6.contains(&format!("peer={SOCKS_V4}"))
                && tcp6.contains(&format!("local={PROXY_ECHO_V4}"))
                && tcp6.contains("body=fakeip-tcp-v6"),
            "unexpected FakeIP TCP v6 reply: {tcp6}"
        );

        let (udp4_from, udp4_body) =
            probe_udp_echo_as_uid(SELECTED_UID, fake_v4_dst, "fakeip-udp-v4").unwrap_or_else(|e| {
                panic!(
                    "FakeIP UDP v4 failed: {e}\nlog:\n{}\nwan:\n{}",
                    env.read_daemon_log(),
                    env.read_wan_events()
                )
            });
        assert_eq!(
            udp4_from, fake_v4_dst,
            "IP_TRANSPARENT UDP v4 write-back must preserve original FakeIP dst"
        );
        assert!(
            udp4_body.contains(&format!("peer={SOCKS_V4}"))
                && udp4_body.contains(&format!("local={PROXY_ECHO_V4}"))
                && udp4_body.contains("body=fakeip-udp-v4"),
            "unexpected FakeIP UDP v4 reply: {udp4_body}"
        );

        let (udp6_from, udp6_body) =
            probe_udp_echo_as_uid(SELECTED_UID, fake_v6_dst, "fakeip-udp-v6").unwrap_or_else(|e| {
                panic!(
                    "FakeIP UDP v6 failed: {e}\nlog:\n{}\nwan:\n{}",
                    env.read_daemon_log(),
                    env.read_wan_events()
                )
            });
        assert_eq!(
            udp6_from, fake_v6_dst,
            "IPV6_TRANSPARENT UDP v6 write-back must preserve original FakeIP dst"
        );
        assert!(
            udp6_body.contains(&format!("peer={SOCKS_V4}"))
                && udp6_body.contains(&format!("local={PROXY_ECHO_V4}"))
                && udp6_body.contains("body=fakeip-udp-v6"),
            "unexpected FakeIP UDP v6 reply: {udp6_body}"
        );

        let wan_after_s3 = env.read_wan_events();
        let socks_tcp_domain = wan_after_s3
            .lines()
            .filter(|l| *l == format!("SOCKS_TCP:DOMAIN:proxy.test:{ECHO_PORT}"))
            .count();
        let socks_udp_domain = wan_after_s3
            .lines()
            .filter(|l| *l == format!("SOCKS_UDP:DOMAIN:proxy.test:{ECHO_PORT}"))
            .count();
        assert!(
            socks_tcp_domain >= 2 && socks_udp_domain >= 2,
            "expected >=2 SOCKS5 DOMAIN TCP and >=2 UDP unmappings for proxy.test, got tcp={socks_tcp_domain} udp={socks_udp_domain}\nwan:\n{wan_after_s3}"
        );
        println!(
            "PASS [3/7] FakeIP TCP+UDP (v4+v6) unmapped to ATYP=0x03 proxy.test & TProxy write-back preserved original dst"
        );

        // ------------------------------------------------------------------
        // Scenario 4: direct.test -> dns_direct -> DIRECT outbound (echo sees
        // 192.0.2.2) + unselected UID 10051 bypasses completely (counters
        // unchanged).
        // ------------------------------------------------------------------
        let direct_v4 =
            match probe_dns_as_uid(SELECTED_UID, dns_bypassed, "direct.test", DNS_TYPE_A) {
                Ok(IpAddr::V4(ip)) => ip,
                other => panic!("expected direct.test A, got {other:?}"),
            };
        assert_eq!(direct_v4, DIRECT_ECHO_V4);

        let direct_reply = probe_tcp_echo_as_uid(
            SELECTED_UID,
            SocketAddr::new(IpAddr::V4(direct_v4), ECHO_PORT),
            "direct-outbound",
        )
        .expect("direct.test via sing-box DIRECT outbound");
        assert!(
            direct_reply.contains(&format!("peer={PHONE_V4}"))
                && direct_reply.contains(&format!("local={DIRECT_ECHO_V4}"))
                && direct_reply.contains("body=direct-outbound"),
            "expected DIRECT outbound echo from {PHONE_V4}, got: {direct_reply}"
        );

        let counters_before_unselected = env.status().counters.steered;
        let unselected_reply = probe_tcp_echo_as_uid(
            UNSELECTED_UID,
            SocketAddr::new(IpAddr::V4(DIRECT_ECHO_V4), ECHO_PORT),
            "unselected-bypass",
        )
        .expect("unselected UID direct echo");
        assert!(
            unselected_reply.contains(&format!("peer={PHONE_V4}"))
                && unselected_reply.contains("body=unselected-bypass"),
            "unexpected unselected reply: {unselected_reply}"
        );
        let counters_after_unselected = env.status().counters.steered;
        assert_eq!(
            counters_after_unselected, counters_before_unselected,
            "unselected UID {UNSELECTED_UID} must bypass BPF sk_lookup completely"
        );
        println!("PASS [4/7] direct.test -> dns_direct -> DIRECT (peer={PHONE_V4}) & unselected UID {UNSELECTED_UID} bypassed sk_lookup");

        // ------------------------------------------------------------------
        // Scenario 5: fluxd reload + experimental.cache_file (store_fakeip:
        // true, omitting path -> Flux completes default `cache/sing-box.db`):
        // stop-before-start hands off bbolt flock, and Gen 2 unmaps Gen 1's
        // FakeIPs with NO DNS re-query.
        // ------------------------------------------------------------------
        let cache_db = root.join("cache/sing-box.db");
        assert!(
            fs::metadata(&cache_db).is_ok_and(|m| m.is_file() && m.len() > 0),
            "default engine cache db must be populated by sing-box Gen 1 at {}\nlog:\n{}",
            cache_db.display(),
            env.read_daemon_log()
        );

        env.write_template("gen-2");
        let (code, stdout, stderr) = env.run(&["reload"]);
        assert_eq!(
            code,
            0,
            "fluxd reload failed: stdout={stdout} stderr={stderr}\nlog:\n{}",
            env.read_daemon_log()
        );
        let s2 = wait_active(&env, 2, Duration::from_secs(15));
        assert_eq!(s2.generation, 2);
        let EngineStatus::Running {
            pid: gen2_pid,
            sockets_verified: 4,
        } = s2.engine
        else {
            panic!(
                "expected running gen-2 sing-box with 4/4 sockets: {:?}",
                s2.engine
            );
        };
        supervisor_guard.set_engine_pid(gen2_pid);
        assert_no_disk_effective_configs(&root);
        assert_ne!(
            gen2_pid, gen1_pid,
            "reload must rotate to a new sing-box PID"
        );
        assert!(
            fs::metadata(&cache_db).is_ok_and(|m| m.is_file() && m.len() > 0),
            "cache.db must persist across Gen 1 -> Gen 2 reload"
        );

        let tcp4_g2 = probe_tcp_echo_as_uid(SELECTED_UID, fake_v4_dst, "gen2-cached-fakeip-v4")
            .unwrap_or_else(|e| {
                panic!(
                    "Gen 2 FakeIP v4 without DNS re-query failed: {e}\nlog:\n{}\nwan:\n{}",
                    env.read_daemon_log(),
                    env.read_wan_events()
                )
            });
        assert!(
            tcp4_g2.contains(&format!("peer={SOCKS_V4}"))
                && tcp4_g2.contains("body=gen2-cached-fakeip-v4"),
            "unexpected Gen 2 cached FakeIP v4 reply: {tcp4_g2}"
        );
        let (udp6_g2_from, udp6_g2_body) =
            probe_udp_echo_as_uid(SELECTED_UID, fake_v6_dst, "gen2-cached-fakeip-v6")
                .unwrap_or_else(|e| {
                    panic!(
                        "Gen 2 FakeIP v6 UDP without DNS re-query failed: {e}\nlog:\n{}\nwan:\n{}",
                        env.read_daemon_log(),
                        env.read_wan_events()
                    )
                });
        assert_eq!(udp6_g2_from, fake_v6_dst);
        assert!(
            udp6_g2_body.contains(&format!("peer={SOCKS_V4}"))
                && udp6_g2_body.contains("body=gen2-cached-fakeip-v6"),
            "unexpected Gen 2 cached FakeIP v6 reply: {udp6_g2_body}"
        );
        println!(
            "PASS [5/7] fluxd reload handed off bbolt cache.db (pid {gen1_pid} -> {gen2_pid}) & Gen 2 unmapped Gen 1 FakeIPs without DNS"
        );

        // ------------------------------------------------------------------
        // Scenario 6: Hot-reload rollback under real official sing-box with
        // zero disk configs:
        //   (a) schema-invalid candidate rejected by `sing-box check -c` via
        //       memfd preserves Gen 2 PID uninterrupted;
        //   (b) candidate that passes `sing-box check -c` but fails runtime
        //       startup (`EADDRINUSE` on clash_api controller) triggers
        //       `StartRole::Recovery` rollback via a freshly materialized
        //       sealed memfd, keeping Active Proxied capture and 0 disk files.
        // ------------------------------------------------------------------
        let saved_gen2_tpl =
            fs::read_to_string(root.join("config/template.json")).expect("read gen-2 template");

        // (a) Schema-invalid candidate fails `sing-box check -c /proc/self/fd/3`.
        fs::write(
            root.join("config/template.json"),
            r#"{"outbounds":[{"type":"not-a-valid-singbox-outbound","tag":"DIRECT"},{"type":"selector","tag":"PROXY","outbounds":[]}]}"#,
        )
        .expect("write schema-failing template");
        let (bad_check_code, _, _) = env.run(&["reload"]);
        assert_ne!(
            bad_check_code, 0,
            "schema-invalid template must fail `fluxd reload`"
        );
        let after_bad_check = env.status();
        assert_eq!(after_bad_check.state, State::Active);
        assert_eq!(after_bad_check.traffic, Traffic::Proxied);
        assert_eq!(
            engine_pid(after_bad_check.engine),
            Some(gen2_pid),
            "check-rejected reload must leave Gen 2 sing-box PID untouched"
        );
        assert_eq!(
            after_bad_check.last_error.as_deref(),
            Some("engine_check_failed")
        );
        assert_no_disk_effective_configs(&root);

        // (b) Hold a local TCP port in ns_phone so `sing-box check -c` passes
        //     while `sing-box run` fails bind() and rolls back to Gen 2.
        let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind occupied port");
        let occupied_port = occupied.local_addr().expect("occupied addr").port();
        let mut conflict_tpl: serde_json::Value =
            serde_json::from_str(&saved_gen2_tpl).expect("parse saved gen-2 template");
        conflict_tpl["experimental"]["clash_api"] = serde_json::json!({
            "external_controller": format!("127.0.0.1:{occupied_port}")
        });
        fs::write(root.join("config/template.json"), conflict_tpl.to_string())
            .expect("write runtime-conflicting template");
        let (rollback_code, rollback_out, rollback_err) = env.run(&["reload"]);
        assert_ne!(
            rollback_code, 0,
            "runtime-failing candidate must fail `fluxd reload`: stdout={rollback_out} stderr={rollback_err}"
        );
        drop(occupied);

        let rolled_back = wait_active(&env, 2, Duration::from_secs(15));
        assert_eq!(
            rolled_back.generation, 2,
            "rollback must restore committed generation 2"
        );
        let recovered_pid = engine_pid(rolled_back.engine).expect("recovered sing-box pid");
        supervisor_guard.set_engine_pid(recovered_pid);
        assert_ne!(
            recovered_pid, gen2_pid,
            "runtime rollback after stop-before-start must spawn a recovered sing-box PID"
        );
        assert!(
            rolled_back
                .last_error
                .as_deref()
                .is_some_and(|e| e.starts_with("engine_exited:")),
            "rollback status must surface candidate exit error: {:?}",
            rolled_back.last_error
        );
        assert_no_disk_effective_configs(&root);

        let tcp4_rb = probe_tcp_echo_as_uid(SELECTED_UID, fake_v4_dst, "after-memfd-rollback")
            .unwrap_or_else(|e| {
                panic!(
                    "FakeIP TCP v4 after memfd hot-reload rollback failed: {e}\nlog:\n{}\nwan:\n{}",
                    env.read_daemon_log(),
                    env.read_wan_events()
                )
            });
        assert!(
            tcp4_rb.contains(&format!("peer={SOCKS_V4}"))
                && tcp4_rb.contains("body=after-memfd-rollback"),
            "unexpected FakeIP TCP v4 reply after rollback: {tcp4_rb}"
        );

        // Restore clean Gen 2 template before shutdown check.
        fs::write(root.join("config/template.json"), saved_gen2_tpl)
            .expect("restore clean gen-2 template");
        let (restore_code, restore_out, restore_err) = env.run(&["reload"]);
        assert_eq!(
            restore_code, 0,
            "restoring clean gen-2 template must succeed: stdout={restore_out} stderr={restore_err}"
        );
        let active_final = wait_active(&env, 2, Duration::from_secs(10));
        let final_pid = engine_pid(active_final.engine).expect("final active sing-box pid");
        supervisor_guard.set_engine_pid(final_pid);
        assert_no_disk_effective_configs(&root);
        println!(
            "PASS [6/7] hot-reload check rejection + runtime bind-conflict rollback recovered via sealed memfd (pid {gen2_pid} -> {recovered_pid}, 0 disk configs)"
        );

        // ------------------------------------------------------------------
        // Scenario 7: fluxd stop -> clean kernel (flux0 + proto 202 gone) +
        // zero zombie sing-box.
        // ------------------------------------------------------------------
        let (code, stdout, stderr) = env.run(&["stop"]);
        assert_eq!(
            code,
            0,
            "fluxd stop failed: stdout={stdout} stderr={stderr}\nlog:\n{}",
            env.read_daemon_log()
        );
        let mut supervisor = supervisor_guard.take().expect("supervisor running");
        wait_child_exit(&mut supervisor, Duration::from_secs(10));
        wait_pid_gone(final_pid, Duration::from_secs(5));
        assert_no_disk_effective_configs(&root);
        assert_kernel_clean();
        println!(
            "PASS [7/7] fluxd stop left kernel clean and zero zombie sing-box (total {:.2}s)",
            started.elapsed().as_secs_f64()
        );

        // Shut down mock WAN cleanly.
        if let Some(pid) = wan_guard.disarm() {
            // SAFETY: `pid` is our own forked `wan_child`.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(pid, &mut status, 0);
            }
        }
        println!("SINGBOX_NETNS_OK");
    }
}
