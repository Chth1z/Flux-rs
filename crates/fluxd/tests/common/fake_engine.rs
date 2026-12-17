//! The fake engine: this test binary doubling as `sing-box`.
//!
//! The integration tests point `FLUX_ENGINE_BIN` (or `EngineSpec::binary`) at
//! their own executable. When fluxd's spawn/check paths exec it with sing-box
//! argv (`run -c <config>` / `check -c <config>`), [`maybe_run`] takes over
//! before any test logic: it parses the effective config exactly as written by
//! `engine_config::build_effective`, binds the four listener sockets in this
//! single process — the same 2 family × 2 protocol shape the real engine holds,
//! which is what the readiness check verifies — and parks until `SIGTERM`.
//!
//! Failure injection & netns modes, controlled by environment (inherited
//! through `execv`):
//!
//! * `FLUX_FAKE_CRASH=1`   — exit 7 immediately on `run` (cold-start failure).
//! * `FLUX_FAKE_FAIL_ONCE=<path>` — if `<path>` exists, delete it and exit 9;
//!   otherwise run normally. One candidate fails, the step-6 recovery respawn
//!   succeeds.
//! * `FLUX_FAKE_CRASH_ON_FILE=<path>` — after binding listeners and becoming
//!   ready, watch `<path>`; once created, remove it and exit 11 (used to test
//!   post-commit `<3s` rollback deterministically).
//! * `FLUX_FAKE_NOT_READY=1` — remain alive without binding any listener.
//! * `FLUX_FAKE_READY_GATE=<path>` — pause before binding listeners while
//!   `<path>` exists so overlapping control requests can synchronize
//!   deterministically without sleeping on every engine start.
//! * `FLUX_FAKE_READY_DELAY_MS=<n>` — optional fixed delay before listener
//!   creation (retained for device tests).
//! * `FLUX_FAKE_TRANSPARENT=1` — bind the exact `listen` addresses from
//!   `inbounds` with `IP_TRANSPARENT` / `IPV6_TRANSPARENT` + `IPV6_V6ONLY`
//!   (requires `CAP_NET_ADMIN`, used by root `daemon_netns`).
//! * `FLUX_FAKE_ECHO=1` — accept TCP connections on both listeners and reply
//!   with `FLUX_CAPTURED:<gen>\n` so `daemon_netns` proves live kernel
//!   `sk_lookup` packet capture end-to-end.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};

/// Runs the fake engine when argv says so; returns otherwise.
pub fn maybe_run() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 || args[2] != "-c" {
        return;
    }
    match args[1].as_str() {
        "check" => check(&args[3]),
        "run" => run(&args[3]),
        _ => {}
    }
}

fn check(config_path: &str) -> ! {
    let text = std::fs::read_to_string(config_path).unwrap_or_default();
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(_) => std::process::exit(0),
        Err(e) => {
            eprintln!("fake-engine check: bad config: {e}");
            std::process::exit(1);
        }
    }
}

fn run(config_path: &str) -> ! {
    if let Some(path) = std::env::var_os("FLUX_FAKE_PID_FILE") {
        let _ = std::fs::write(path, std::process::id().to_string());
    }
    if std::env::var_os("FLUX_FAKE_CRASH").is_some() {
        eprintln!("fake-engine: crashing on request");
        std::process::exit(7);
    }
    if let Some(flag) = std::env::var_os("FLUX_FAKE_FAIL_ONCE") {
        let flag = std::path::PathBuf::from(flag);
        if flag.exists() {
            let _ = std::fs::remove_file(&flag);
            eprintln!("fake-engine: failing once as requested");
            std::process::exit(9);
        }
    }
    if std::env::var_os("FLUX_FAKE_NOT_READY").is_some() {
        eprintln!("fake-engine: staying alive without listeners");
        loop {
            std::thread::park();
        }
    }

    if let Some(gate) = std::env::var_os("FLUX_FAKE_READY_GATE") {
        let gate = std::path::PathBuf::from(gate);
        while gate.exists() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    if let Some(delay) = std::env::var("FLUX_FAKE_READY_DELAY_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
    {
        std::thread::sleep(std::time::Duration::from_millis(delay));
    }

    let text = std::fs::read_to_string(config_path).expect("fake-engine: config readable");
    let config: serde_json::Value =
        serde_json::from_str(&text).expect("fake-engine: config is JSON");
    let inbounds = config
        .get("inbounds")
        .and_then(|v| v.as_array())
        .expect("fake-engine: inbounds injected");
    let inbound = |tag: &str| -> (String, u16) {
        let obj = inbounds
            .iter()
            .find(|i| i.get("tag").and_then(|t| t.as_str()) == Some(tag))
            .unwrap_or_else(|| panic!("fake-engine: no {tag} inbound"));
        let addr = obj
            .get("listen")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("fake-engine: no listen on {tag}"))
            .to_string();
        let port = obj
            .get("listen_port")
            .and_then(|p| p.as_u64())
            .map(|p| p as u16)
            .unwrap_or_else(|| panic!("fake-engine: no listen_port on {tag}"));
        (addr, port)
    };
    let (addr_v4, port_v4) = inbound("flux-in-v4");
    let (addr_v6, port_v6) = inbound("flux-in-v6");

    let transparent =
        std::env::var_os("FLUX_FAKE_TRANSPARENT").as_deref() == Some(std::ffi::OsStr::new("1"));
    let echo = std::env::var_os("FLUX_FAKE_ECHO").as_deref() == Some(std::ffi::OsStr::new("1"));

    let (tcp4, _udp4, tcp6, _udp6) = if transparent {
        let ip4: Ipv4Addr = addr_v4.parse().expect("fake-engine: valid v4 listen addr");
        let ip6: Ipv6Addr = addr_v6.parse().expect("fake-engine: valid v6 listen addr");
        bind_transparent(ip4, port_v4, ip6, port_v6)
    } else {
        // Bound on loopback when unprivileged (host E2E tests).
        let tcp4 = TcpListener::bind(("127.0.0.1", port_v4)).expect("fake-engine: tcp4");
        let udp4 = UdpSocket::bind(("127.0.0.1", port_v4)).expect("fake-engine: udp4");
        let tcp6 = TcpListener::bind(("::1", port_v6)).expect("fake-engine: tcp6");
        let udp6 = UdpSocket::bind(("::1", port_v6)).expect("fake-engine: udp6");
        (tcp4, udp4, tcp6, udp6)
    };

    if echo {
        let banner = format!("FLUX_CAPTURED:{port_v4}:{port_v6}\n");
        let t4 = tcp4.try_clone().expect("clone tcp4");
        let b4 = banner.clone();
        std::thread::spawn(move || {
            for stream in t4.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.write_all(b4.as_bytes());
                let _ = stream.flush();
            }
        });
        let t6 = tcp6.try_clone().expect("clone tcp6");
        let b6 = banner;
        std::thread::spawn(move || {
            for stream in t6.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.write_all(b6.as_bytes());
                let _ = stream.flush();
            }
        });
    }

    println!("fake-engine: listening (v4 {addr_v4}:{port_v4}, v6 [{addr_v6}]:{port_v6})");

    // Keep original sockets alive; SIGTERM's default disposition terminates.
    let _keep = (tcp4, _udp4, tcp6, _udp6);
    if let Some(trigger) = std::env::var_os("FLUX_FAKE_CRASH_ON_FILE") {
        let trigger = std::path::PathBuf::from(trigger);
        loop {
            if trigger.exists() {
                let _ = std::fs::remove_file(&trigger);
                eprintln!("fake-engine: post-ready crash triggered");
                std::process::exit(11);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    loop {
        std::thread::park();
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_transparent(
    ip4: Ipv4Addr,
    port_v4: u16,
    ip6: Ipv6Addr,
    port_v6: u16,
) -> (TcpListener, UdpSocket, TcpListener, UdpSocket) {
    use std::os::fd::{FromRawFd, OwnedFd};

    fn make_v4(sock_type: libc::c_int, ip: Ipv4Addr, port: u16, listen: bool) -> OwnedFd {
        // SAFETY: standard socket/setsockopt/bind/listen sequence with valid structs.
        unsafe {
            let fd = libc::socket(libc::AF_INET, sock_type | libc::SOCK_CLOEXEC, 0);
            assert!(
                fd >= 0,
                "socket v4 failed: {}",
                std::io::Error::last_os_error()
            );
            let one: libc::c_int = 1;
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    std::ptr::addr_of!(one).cast(),
                    std::mem::size_of_val(&one) as libc::socklen_t,
                ),
                0,
                "SO_REUSEADDR v4: {}",
                std::io::Error::last_os_error()
            );
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::SOL_IP,
                    libc::IP_TRANSPARENT,
                    std::ptr::addr_of!(one).cast(),
                    std::mem::size_of_val(&one) as libc::socklen_t,
                ),
                0,
                "IP_TRANSPARENT v4: {}",
                std::io::Error::last_os_error()
            );
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = port.to_be();
            addr.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            };
            assert_eq!(
                libc::bind(
                    fd,
                    std::ptr::addr_of!(addr).cast(),
                    std::mem::size_of_val(&addr) as libc::socklen_t,
                ),
                0,
                "bind v4 {ip}:{port}: {}",
                std::io::Error::last_os_error()
            );
            if listen {
                assert_eq!(
                    libc::listen(fd, 16),
                    0,
                    "listen v4: {}",
                    std::io::Error::last_os_error()
                );
            }
            OwnedFd::from_raw_fd(fd)
        }
    }

    fn make_v6(sock_type: libc::c_int, ip: Ipv6Addr, port: u16, listen: bool) -> OwnedFd {
        // SAFETY: standard socket/setsockopt/bind/listen sequence with valid structs.
        unsafe {
            let fd = libc::socket(libc::AF_INET6, sock_type | libc::SOCK_CLOEXEC, 0);
            assert!(
                fd >= 0,
                "socket v6 failed: {}",
                std::io::Error::last_os_error()
            );
            let one: libc::c_int = 1;
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    std::ptr::addr_of!(one).cast(),
                    std::mem::size_of_val(&one) as libc::socklen_t,
                ),
                0,
                "SO_REUSEADDR v6: {}",
                std::io::Error::last_os_error()
            );
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::SOL_IPV6,
                    libc::IPV6_V6ONLY,
                    std::ptr::addr_of!(one).cast(),
                    std::mem::size_of_val(&one) as libc::socklen_t,
                ),
                0,
                "IPV6_V6ONLY: {}",
                std::io::Error::last_os_error()
            );
            assert_eq!(
                libc::setsockopt(
                    fd,
                    libc::SOL_IPV6,
                    libc::IPV6_TRANSPARENT,
                    std::ptr::addr_of!(one).cast(),
                    std::mem::size_of_val(&one) as libc::socklen_t,
                ),
                0,
                "IPV6_TRANSPARENT: {}",
                std::io::Error::last_os_error()
            );
            let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_port = port.to_be();
            addr.sin6_addr = libc::in6_addr {
                s6_addr: ip.octets(),
            };
            assert_eq!(
                libc::bind(
                    fd,
                    std::ptr::addr_of!(addr).cast(),
                    std::mem::size_of_val(&addr) as libc::socklen_t,
                ),
                0,
                "bind v6 [{ip}]:{port}: {}",
                std::io::Error::last_os_error()
            );
            if listen {
                assert_eq!(
                    libc::listen(fd, 16),
                    0,
                    "listen v6: {}",
                    std::io::Error::last_os_error()
                );
            }
            OwnedFd::from_raw_fd(fd)
        }
    }

    let tcp4 = TcpListener::from(make_v4(libc::SOCK_STREAM, ip4, port_v4, true));
    let udp4 = UdpSocket::from(make_v4(libc::SOCK_DGRAM, ip4, port_v4, false));
    let tcp6 = TcpListener::from(make_v6(libc::SOCK_STREAM, ip6, port_v6, true));
    let udp6 = UdpSocket::from(make_v6(libc::SOCK_DGRAM, ip6, port_v6, false));
    (tcp4, udp4, tcp6, udp6)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn bind_transparent(
    _ip4: Ipv4Addr,
    _port_v4: u16,
    _ip6: Ipv6Addr,
    _port_v6: u16,
) -> (TcpListener, UdpSocket, TcpListener, UdpSocket) {
    unreachable!("transparent fake engine is Linux/Android-only")
}
