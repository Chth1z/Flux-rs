//! Root-only Phase 6 unique-path test: transparent origdst, UDP GSO, official
//! sing-box origdst. Capture is LOCAL_OUT `sk_uid`, not a physical iface.
//!
//! Blast radius: loads `fluxrs.ko`, holds `/dev/fluxrs`, publishes one UID,
//! adds TEST-NET host routes via `lo`, and may start the pinned official
//! engine. Cleanup unloads the module. `FLUX_PHASE6_DEVICE_TEST=1`. Does not
//! nsenter or `setenforce 0`.

#![allow(dead_code, unused_imports)]

#[path = "../src/bpf/mod.rs"]
mod bpf;
#[path = "../src/dataplane.rs"]
mod dataplane;
#[path = "../src/kmod.rs"]
mod kmod;
#[path = "../src/netlink/mod.rs"]
mod netlink;

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, Stdio};
use std::time::{Duration, Instant};

use flux_core::abi;
use flux_core::config::{FluxConfig, ListMode};

const IP_TRANSPARENT: libc::c_int = 19;
const IP_RECVORIGDSTADDR: libc::c_int = 20;
const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
const UDP_SEGMENT: libc::c_int = 103;
const PROBE_UID: u32 = 2000;
const V4_DEST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 77);
const V6_DEST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 77);
const TCP4_PORT: u16 = 42_111;
const TCP6_PORT: u16 = 42_112;
const UDP4_PORT: u16 = 42_113;
const UDP6_PORT: u16 = 42_114;

struct Cleanup {
    lo_v4: bool,
    lo_v6: bool,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.lo_v4 {
            let _ = ip_route(&["route", "del", "203.0.113.77/32", "dev", "lo"]);
        }
        if self.lo_v6 {
            let _ = ip_route(&["-6", "addr", "del", "2001:db8:0:2::77/128", "dev", "lo"]);
        }
        if let Ok(mut manager) = dataplane::Manager::open() {
            if let Err(error) = manager.cleanup_for_test() {
                eprintln!("phase6 cleanup failed: {error}");
            }
        }
    }
}

struct TempEngineFiles {
    config: PathBuf,
    log: PathBuf,
}

impl Drop for TempEngineFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.config);
        let _ = std::fs::remove_file(&self.log);
    }
}

struct EngineChild(Child);

impl Drop for EngineChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Listeners {
    tcp4: TcpListener,
    udp4: UdpSocket,
    tcp6: TcpListener,
    udp6: UdpSocket,
    port4: u16,
    port6: u16,
}

fn main() {
    if std::env::var_os("FLUX_PHASE6_DEVICE_TEST").is_none() {
        println!("phase6 device test: skipped (set FLUX_PHASE6_DEVICE_TEST=1)");
        return;
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("phase6 device test requires root");
        process::exit(77);
    }
    run();
}

fn run() {
    let mut cleanup = Cleanup {
        lo_v4: false,
        lo_v6: false,
    };
    ip_route(&["route", "add", "203.0.113.77/32", "dev", "lo"]).expect("v4 lo route");
    cleanup.lo_v4 = true;
    // IPv6 TEST-NET is not on-link via `route add … dev lo` on this
    // Android (RTNETLINK unreachable). A local address on lo is.
    match ip_route(&["-6", "addr", "add", "2001:db8:0:2::77/128", "dev", "lo"]) {
        Ok(()) => cleanup.lo_v6 = true,
        Err(error) => println!("phase6 ipv6 lo addr skipped: {error}"),
    }

    let listeners = open_listeners();
    let mut manager = dataplane::Manager::open().expect("open manager");
    manager
        .cleanup_for_test()
        .expect("clean exact-owned pre-test leftovers");
    manager.converge(true);
    assert_ready(&manager);
    assert_no_veth_objects();

    let mut desired = dataplane::DesiredPolicy::default();
    desired.apps_mode = ListMode::Whitelist;
    desired.cidr_mode = ListMode::Blacklist;
    desired.selected_uids.insert(PROBE_UID);
    let (fixed4, fixed6) = FluxConfig::fixed_bypass();
    desired.bypass_v4.extend(
        fixed4
            .iter()
            .map(|entry| (entry.cidr.to_lpm_key(), entry.tag)),
    );
    desired.bypass_v6.extend(
        fixed6
            .iter()
            .map(|entry| (entry.cidr.to_lpm_key(), entry.tag)),
    );
    manager
        .apply_policy(&desired)
        .expect("SET_UIDS + SET_BYPASS");
    manager
        .prepare_generation(61, listeners.port4, listeners.port6)
        .expect("SET_LISTENERS");
    drive_liveness(&mut manager);
    manager.publish_active().expect("arm steal");

    let seen_before = kmod_seen(&manager);
    tcp_origdst(
        &listeners.tcp4,
        SocketAddr::new(IpAddr::V4(V4_DEST), TCP4_PORT),
        b"tcp4",
    )
    .expect("tcp4 origdst");
    udp_origdst(
        &listeners.udp4,
        SocketAddr::new(IpAddr::V4(V4_DEST), UDP4_PORT),
        false,
        b"udp4",
    );
    udp_origdst(
        &listeners.udp4,
        SocketAddr::new(IpAddr::V4(V4_DEST), UDP4_PORT),
        true,
        b"udp4-connected",
    );
    udp_gso(
        &listeners.udp4,
        SocketAddr::new(IpAddr::V4(V4_DEST), UDP4_PORT),
    );
    if cleanup.lo_v6 {
        match tcp_origdst(
            &listeners.tcp6,
            SocketAddr::new(IpAddr::V6(V6_DEST), TCP6_PORT),
            b"tcp6",
        ) {
            Err(error) if net_unreachable(&error) => {
                println!("phase6 ipv6 origdst skipped: {error}");
                let _ = ip_route(&["-6", "addr", "del", "2001:db8:0:2::77/128", "dev", "lo"]);
                cleanup.lo_v6 = false;
            }
            Err(error) => panic!("tcp6 origdst: {error}"),
            Ok(()) => udp_origdst(
                &listeners.udp6,
                SocketAddr::new(IpAddr::V6(V6_DEST), UDP6_PORT),
                false,
                b"udp6",
            ),
        }
    }
    let status = manager
        .kmod_status_for_test()
        .expect("GET_STATUS after origdst");
    assert!(
        status.selected_seen > seen_before && status.stolen > 0,
        "origdst did not steal: seen {} -> {}, stolen {}",
        seen_before,
        status.selected_seen,
        status.stolen
    );
    assert_eq!(status.miss_prepare, 0, "GSO/checksum prepare failed");
    assert_eq!(status.miss_queue, 0);
    assert_eq!(status.miss_dst, 0);
    println!("phase6 LOCAL_OUT origdst + UDP GSO: PASS");

    manager
        .publish_inactive()
        .expect("freeze before official engine");
    drop(listeners);
    if let Some(engine) = official_engine_bin() {
        official_origdst(&mut manager, &desired, &engine, cleanup.lo_v6);
    } else {
        panic!(
            "phase6 official origdst needs sing-box at FLUX_PHASE6_ENGINE_BIN or the module bin/"
        );
    }

    manager.publish_inactive().expect("CLEAR_UIDS");
    manager
        .cleanup_for_test()
        .expect("unload module and leftover objects");
    if cleanup.lo_v4 {
        let _ = ip_route(&["route", "del", "203.0.113.77/32", "dev", "lo"]);
        cleanup.lo_v4 = false;
    }
    if cleanup.lo_v6 {
        let _ = ip_route(&["-6", "addr", "del", "2001:db8:0:2::77/128", "dev", "lo"]);
        cleanup.lo_v6 = false;
    }
    assert_clean();
    println!("phase6 device test: PASS (origdst dual-stack, GSO, official sing-box)");
}

fn official_origdst(
    manager: &mut dataplane::Manager,
    desired: &dataplane::DesiredPolicy,
    engine_binary: &Path,
    v6: bool,
) {
    let reservation = open_listeners();
    let (port4, port6) = (reservation.port4, reservation.port6);
    drop(reservation);

    let official_tcp4 =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("official IPv4 TCP responder");
    official_tcp4
        .set_nonblocking(true)
        .expect("nonblocking official IPv4 TCP");
    let official_udp4 =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("official IPv4 UDP responder");
    official_udp4
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout official IPv4 UDP");
    let official_tcp4_port = official_tcp4.local_addr().unwrap().port();
    let official_udp4_port = official_udp4.local_addr().unwrap().port();

    let official_tcp6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).ok();
    let official_udp6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).ok();
    if let Some(listener) = official_tcp6.as_ref() {
        listener
            .set_nonblocking(true)
            .expect("nonblocking official IPv6 TCP");
    }
    if let Some(socket) = official_udp6.as_ref() {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout official IPv6 UDP");
    }
    let official_tcp6_port = official_tcp6
        .as_ref()
        .map(|listener| listener.local_addr().unwrap().port())
        .unwrap_or(0);
    let official_udp6_port = official_udp6
        .as_ref()
        .map(|socket| socket.local_addr().unwrap().port())
        .unwrap_or(0);

    let pid = process::id();
    let files = TempEngineFiles {
        config: PathBuf::from(format!("/data/local/tmp/flux-phase6-{pid}.json")),
        log: PathBuf::from(format!("/data/local/tmp/flux-phase6-{pid}.log")),
    };
    let mut rules = vec![
        serde_json::json!({
            "network": "tcp",
            "ip_cidr": format!("{V4_DEST}/32"),
            "port": TCP4_PORT,
            "action": "route",
            "outbound": "direct",
            "override_address": "127.0.0.1",
            "override_port": official_tcp4_port
        }),
        serde_json::json!({
            "network": "udp",
            "ip_cidr": format!("{V4_DEST}/32"),
            "port": UDP4_PORT,
            "action": "route",
            "outbound": "direct",
            "override_address": "127.0.0.1",
            "override_port": official_udp4_port
        }),
    ];
    if v6 && official_tcp6_port != 0 {
        rules.push(serde_json::json!({
            "network": "tcp",
            "ip_cidr": format!("{V6_DEST}/128"),
            "port": TCP6_PORT,
            "action": "route",
            "outbound": "direct",
            "override_address": "::1",
            "override_port": official_tcp6_port
        }));
        rules.push(serde_json::json!({
            "network": "udp",
            "ip_cidr": format!("{V6_DEST}/128"),
            "port": UDP6_PORT,
            "action": "route",
            "outbound": "direct",
            "override_address": "::1",
            "override_port": official_udp6_port
        }));
    }
    rules.push(serde_json::json!({ "action": "reject" }));
    let user = serde_json::json!({
        "log": { "level": "error", "output": files.log, "timestamp": false },
        "outbounds": [ { "type": "direct", "tag": "direct" } ],
        "route": { "rules": rules }
    });
    let params = flux_core::engine_config::EngineParams {
        generation: 62,
        port_v4: port4,
        port_v6: port6,
    };
    let effective = flux_core::engine_config::build_effective(&user, &params)
        .expect("build official engine config");
    let mut config = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&files.config)
        .expect("create private engine config");
    config
        .write_all(effective.to_string().as_bytes())
        .expect("write engine config");
    drop(config);

    let child = Command::new(engine_binary)
        .args(["run", "-c"])
        .arg(&files.config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start pinned official sing-box");
    let mut engine = EngineChild(child);
    wait_for_engine_sockets(&mut engine.0, params);

    manager.converge(true);
    assert_ready(manager);
    manager
        .apply_policy(desired)
        .expect("re-publish UID policy");
    manager
        .prepare_generation(params.generation, params.port_v4, params.port_v6)
        .expect("SET_LISTENERS for official engine");
    drive_liveness(manager);
    manager
        .publish_active()
        .expect("arm steal for official engine");

    official_tcp(
        &official_tcp4,
        SocketAddr::new(IpAddr::V4(V4_DEST), TCP4_PORT),
        b"official-tcp4",
    );
    official_udp(
        &official_udp4,
        SocketAddr::new(IpAddr::V4(V4_DEST), UDP4_PORT),
        b"official-udp4",
    );
    if v6 {
        if let Some(listener) = official_tcp6.as_ref() {
            official_tcp(
                listener,
                SocketAddr::new(IpAddr::V6(V6_DEST), TCP6_PORT),
                b"official-tcp6",
            );
        }
        if let Some(socket) = official_udp6.as_ref() {
            official_udp(
                socket,
                SocketAddr::new(IpAddr::V6(V6_DEST), UDP6_PORT),
                b"official-udp6",
            );
        }
    }
    manager.publish_inactive().expect("freeze official path");
    drop(engine);
    drop(files);
    println!("phase6 official sing-box origdst: PASS");
}

fn official_engine_bin() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("FLUX_PHASE6_ENGINE_BIN") {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    let path = PathBuf::from("/data/adb/modules/Flux-rs/bin/sing-box");
    path.is_file().then_some(path)
}

fn official_tcp(responder: &TcpListener, destination: SocketAddr, payload: &[u8]) {
    let mut app = tcp_connect(destination, Duration::from_secs(5))
        .unwrap_or_else(|error| panic!("official TCP connect to {destination}: {error}"));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut accepted = loop {
        match responder.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "official sing-box did not route TCP {destination}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("official TCP responder failed: {error}"),
        }
    };
    accepted
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout official TCP responder");
    app.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout official TCP app");
    app.write_all(payload).expect("write official TCP probe");
    let mut received = vec![0u8; payload.len()];
    accepted
        .read_exact(&mut received)
        .expect("read official TCP probe");
    assert_eq!(received, payload);
    accepted
        .write_all(b"official-reply")
        .expect("write official TCP reply");
    let mut reply = [0u8; 14];
    app.read_exact(&mut reply).expect("read official TCP reply");
    assert_eq!(&reply, b"official-reply");
}

fn official_udp(responder: &UdpSocket, destination: SocketAddr, payload: &[u8]) {
    let bind = if destination.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let app = UdpSocket::bind(bind).expect("bind official UDP app");
    fchown(app.as_raw_fd(), PROBE_UID).expect("fchown official UDP app");
    app.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout official UDP app");
    app.send_to(payload, destination)
        .expect("send official UDP probe");
    let mut received = vec![0u8; payload.len()];
    let (length, peer) = responder
        .recv_from(&mut received)
        .expect("official sing-box did not route UDP destination");
    received.truncate(length);
    assert_eq!(received, payload);
    responder
        .send_to(b"official-reply", peer)
        .expect("write official UDP reply");
    let mut reply = [0u8; 14];
    let (length, source) = app.recv_from(&mut reply).expect("read official UDP reply");
    assert_eq!(&reply[..length], b"official-reply");
    assert_eq!(source, destination);
}

fn wait_for_engine_sockets(child: &mut Child, params: flux_core::engine_config::EngineParams) {
    let expectations = [
        netlink::sock_diag::SocketExpectation {
            protocol: libc::IPPROTO_TCP as u8,
            addr: IpAddr::V4(abi::LISTEN_V4_STR.parse().unwrap()),
            port: params.port_v4,
        },
        netlink::sock_diag::SocketExpectation {
            protocol: libc::IPPROTO_UDP as u8,
            addr: IpAddr::V4(abi::LISTEN_V4_STR.parse().unwrap()),
            port: params.port_v4,
        },
        netlink::sock_diag::SocketExpectation {
            protocol: libc::IPPROTO_TCP as u8,
            addr: IpAddr::V6(abi::LISTEN_V6_STR.parse().unwrap()),
            port: params.port_v6,
        },
        netlink::sock_diag::SocketExpectation {
            protocol: libc::IPPROTO_UDP as u8,
            addr: IpAddr::V6(abi::LISTEN_V6_STR.parse().unwrap()),
            port: params.port_v6,
        },
    ];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            child.try_wait().expect("poll official engine").is_none(),
            "official engine exited before socket readiness"
        );
        let pid = child.id() as i32;
        let ready = expectations.iter().all(|expectation| {
            netlink::sock_diag::find_inode(expectation)
                .ok()
                .flatten()
                .is_some_and(|inode| {
                    netlink::sock_diag::pid_owns_inode(pid, inode).unwrap_or(false)
                })
        });
        if ready {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "official engine sockets not ready"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn open_listeners() -> Listeners {
    let (tcp4, port4) =
        transparent_tcp(IpAddr::V4(abi::LISTEN_V4_STR.parse().expect("listener v4")));
    let udp4 = transparent_udp(
        SocketAddr::new(IpAddr::V4(abi::LISTEN_V4_STR.parse().unwrap()), port4),
        false,
    );
    let (tcp6, port6) =
        transparent_tcp(IpAddr::V6(abi::LISTEN_V6_STR.parse().expect("listener v6")));
    let udp6 = transparent_udp(
        SocketAddr::new(IpAddr::V6(abi::LISTEN_V6_STR.parse().unwrap()), port6),
        true,
    );
    for listener in [&tcp4, &tcp6] {
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
    }
    for socket in [&udp4, &udp6] {
        socket
            .set_read_timeout(Some(Duration::from_millis(700)))
            .expect("UDP timeout");
    }
    Listeners {
        tcp4,
        udp4,
        tcp6,
        udp6,
        port4,
        port6,
    }
}

fn transparent_tcp(ip: IpAddr) -> (TcpListener, u16) {
    let family = if ip.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = socket(family, libc::SOCK_STREAM);
    set_int(fd.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1);
    set_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    bind_socket(fd.as_raw_fd(), SocketAddr::new(ip, 0));
    // SAFETY: fd is a valid bound stream socket and backlog is positive.
    assert_eq!(unsafe { libc::listen(fd.as_raw_fd(), 16) }, 0);
    let listener = TcpListener::from(fd);
    let port = listener.local_addr().expect("TCP listener address").port();
    (listener, port)
}

fn transparent_udp(address: SocketAddr, v6: bool) -> UdpSocket {
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let fd = socket(family, libc::SOCK_DGRAM);
    set_int(fd.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1);
    set_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    set_int(
        fd.as_raw_fd(),
        if v6 { libc::SOL_IPV6 } else { libc::SOL_IP },
        if v6 {
            IPV6_RECVORIGDSTADDR
        } else {
            IP_RECVORIGDSTADDR
        },
        1,
    );
    bind_socket(fd.as_raw_fd(), address);
    UdpSocket::from(fd)
}

fn net_unreachable(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ENETUNREACH)
        || error.kind() == io::ErrorKind::NetworkUnreachable
}

fn tcp_origdst(listener: &TcpListener, destination: SocketAddr, payload: &[u8]) -> io::Result<()> {
    let mut app = match tcp_connect(destination, Duration::from_secs(2)) {
        Ok(stream) => stream,
        Err(error) if destination.is_ipv6() && net_unreachable(&error) => return Err(error),
        Err(error) => panic!("TCP connect {destination}: {error}"),
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut accepted = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "TCP accept timed out for {destination}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("TCP accept failed: {error}"),
        }
    };
    assert_eq!(
        accepted.local_addr().expect("accepted local address"),
        destination
    );
    app.write_all(payload).expect("TCP app write");
    let mut received = vec![0u8; payload.len()];
    accepted.read_exact(&mut received).expect("TCP proxy read");
    assert_eq!(received, payload);
    accepted.write_all(b"reply").expect("TCP proxy reply");
    let mut reply = [0u8; 5];
    app.read_exact(&mut reply).expect("TCP app reply");
    assert_eq!(&reply, b"reply");
    Ok(())
}

fn udp_origdst(listener: &UdpSocket, destination: SocketAddr, connected: bool, payload: &[u8]) {
    let bind = if destination.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let app = UdpSocket::bind(bind).expect("bind UDP app");
    fchown(app.as_raw_fd(), PROBE_UID).expect("fchown UDP app");
    if connected {
        app.connect(destination).expect("connect UDP app");
        app.send(payload).expect("send connected UDP");
    } else {
        app.send_to(payload, destination).expect("send UDP");
    }
    let (body, original, source) = recv_origdst(listener).expect("recv origdst");
    assert_eq!(body, payload);
    assert_eq!(original, destination);
    let reply = transparent_reply_socket(original);
    reply.send_to(b"reply", source).expect("UDP reply");
    app.set_read_timeout(Some(Duration::from_millis(700)))
        .expect("UDP app timeout");
    let mut reply_body = [0u8; 16];
    if connected {
        let length = app.recv(&mut reply_body).expect("connected UDP reply");
        assert_eq!(&reply_body[..length], b"reply");
    } else {
        let (length, peer) = app.recv_from(&mut reply_body).expect("UDP reply");
        assert_eq!(&reply_body[..length], b"reply");
        assert_eq!(peer, destination);
    }
}

fn udp_gso(listener: &UdpSocket, destination: SocketAddr) {
    let app = UdpSocket::bind("0.0.0.0:0").expect("bind UDP GSO app");
    fchown(app.as_raw_fd(), PROBE_UID).expect("fchown UDP GSO");
    let segment = 256u16;
    let payload = vec![0xa5u8; usize::from(segment) * 4];
    let (address, address_len) = encode_sockaddr(destination);
    let mut iovec = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: CMSG_SPACE is arithmetic for this fixed payload size.
    let space = unsafe { libc::CMSG_SPACE(size_of::<u16>() as u32) } as usize;
    let mut control = vec![0u8; space];
    let message = libc::msghdr {
        msg_name: (&address as *const libc::sockaddr_storage)
            .cast_mut()
            .cast(),
        msg_namelen: address_len,
        msg_iov: &mut iovec,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr().cast(),
        msg_controllen: control.len(),
        msg_flags: 0,
    };
    // SAFETY: message owns a control buffer sized with CMSG_SPACE.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&message) };
    assert!(!cmsg.is_null());
    // SAFETY: cmsg and its u16 data area are within the control buffer.
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment);
    }
    // SAFETY: msghdr points to live payload, destination and control buffers.
    let sent = unsafe { libc::sendmsg(app.as_raw_fd(), &message, 0) };
    assert_eq!(
        sent,
        payload.len() as isize,
        "UDP_SEGMENT send failed: {}",
        io::Error::last_os_error()
    );
    for _ in 0..4 {
        let (datagram, original, _) = recv_origdst(listener).expect("receive UDP GSO segment");
        assert_eq!(datagram, vec![0xa5u8; usize::from(segment)]);
        assert_eq!(original, destination);
    }
}

fn tcp_connect(destination: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let family = if destination.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = socket(family, libc::SOCK_STREAM);
    fchown(fd.as_raw_fd(), PROBE_UID)?;
    // SAFETY: F_GETFL/F_SETFL operate on this live socket fd.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: setting O_NONBLOCK preserves every existing descriptor flag.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let (address, length) = encode_sockaddr(destination);
    // SAFETY: fd is live and address contains a sockaddr of the supplied length.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_storage).cast(),
            length,
        )
    };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        let mut pollfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        let milliseconds = timeout.as_millis().min(libc::c_int::MAX as u128) as libc::c_int;
        loop {
            // SAFETY: pollfd points to one initialized entry for the call.
            let polled = unsafe { libc::poll(&mut pollfd, 1, milliseconds) };
            if polled > 0 {
                break;
            }
            if polled == 0 {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(error);
            }
        }
        let mut socket_error = 0i32;
        let mut socket_error_len = size_of::<i32>() as libc::socklen_t;
        // SAFETY: both output pointers describe one live i32 value.
        let result = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut socket_error as *mut i32).cast(),
                &mut socket_error_len,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if socket_error != 0 {
            return Err(io::Error::from_raw_os_error(socket_error));
        }
    }
    // SAFETY: restore the descriptor flags captured before connect.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(TcpStream::from(fd))
}

fn recv_origdst(socket: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr, SocketAddr)> {
    let mut body = [0u8; 2048];
    // SAFETY: zeroed sockaddr_storage is valid output storage for recvmsg.
    let mut source = unsafe { zeroed::<libc::sockaddr_storage>() };
    let mut control = [0u8; 256];
    let mut iovec = libc::iovec {
        iov_base: body.as_mut_ptr().cast(),
        iov_len: body.len(),
    };
    let mut message = libc::msghdr {
        msg_name: (&mut source as *mut libc::sockaddr_storage).cast(),
        msg_namelen: size_of::<libc::sockaddr_storage>() as libc::socklen_t,
        msg_iov: &mut iovec,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr().cast(),
        msg_controllen: control.len(),
        msg_flags: 0,
    };
    // SAFETY: msghdr points to live body, source and control buffers.
    let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
    if length < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: recvmsg initialized msg_controllen; libc validates header bounds.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !cmsg.is_null() {
        // SAFETY: FIRSTHDR/NXTHDR returned this in-bounds header pointer.
        let header = unsafe { &*cmsg };
        let is_v4 = header.cmsg_level == libc::SOL_IP && header.cmsg_type == IP_RECVORIGDSTADDR;
        let is_v6 = header.cmsg_level == libc::SOL_IPV6 && header.cmsg_type == IPV6_RECVORIGDSTADDR;
        if is_v4 || is_v6 {
            // SAFETY: the kernel supplied a family-matching sockaddr cmsg.
            let address = unsafe {
                decode_sockaddr(
                    libc::CMSG_DATA(cmsg).cast(),
                    if is_v4 { libc::AF_INET } else { libc::AF_INET6 },
                )
            };
            // SAFETY: recvmsg filled msg_name with the reported source family.
            let source_address = unsafe {
                decode_sockaddr(
                    (&source as *const libc::sockaddr_storage).cast(),
                    i32::from(source.ss_family),
                )
            };
            return Ok((body[..length as usize].to_vec(), address, source_address));
        }
        // SAFETY: cmsg is the current in-bounds header for this msghdr.
        cmsg = unsafe { libc::CMSG_NXTHDR(&message, cmsg) };
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "origdst cmsg missing",
    ))
}

unsafe fn decode_sockaddr(pointer: *const libc::sockaddr, family: libc::c_int) -> SocketAddr {
    if family == libc::AF_INET {
        // SAFETY: caller proves pointer addresses an initialized sockaddr_in.
        let value = unsafe { *(pointer.cast::<libc::sockaddr_in>()) };
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(value.sin_addr.s_addr.to_ne_bytes())),
            u16::from_be(value.sin_port),
        )
    } else {
        // SAFETY: caller proves pointer addresses an initialized sockaddr_in6.
        let value = unsafe { *(pointer.cast::<libc::sockaddr_in6>()) };
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(value.sin6_addr.s6_addr)),
            u16::from_be(value.sin6_port),
        )
    }
}

fn transparent_reply_socket(source: SocketAddr) -> UdpSocket {
    let family = if source.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = socket(family, libc::SOCK_DGRAM);
    set_int(fd.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1);
    set_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    bind_socket(fd.as_raw_fd(), source);
    UdpSocket::from(fd)
}

fn socket(family: libc::c_int, kind: libc::c_int) -> OwnedFd {
    // SAFETY: socket takes scalar arguments and returns a fresh descriptor.
    let raw = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
    assert!(raw >= 0, "socket failed: {}", io::Error::last_os_error());
    // SAFETY: raw was just returned and is uniquely owned here.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

fn set_int(fd: RawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) {
    // SAFETY: fd is live and the value points to one initialized c_int.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "setsockopt({name}): {}", io::Error::last_os_error());
}

fn bind_socket(fd: RawFd, address: SocketAddr) {
    let (storage, length) = encode_sockaddr(address);
    // SAFETY: storage contains the family-specific sockaddr for `length` bytes.
    let rc = unsafe {
        libc::bind(
            fd,
            (&storage as *const libc::sockaddr_storage).cast(),
            length,
        )
    };
    assert_eq!(rc, 0, "bind {address}: {}", io::Error::last_os_error());
}

fn encode_sockaddr(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: zeroed bytes are valid output storage before writing a sockaddr.
    let mut storage = unsafe { zeroed::<libc::sockaddr_storage>() };
    match address {
        SocketAddr::V4(address) => {
            let value = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in.
            unsafe { std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast(), value) };
            (storage, size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(address) => {
            let value = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as u16,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            };
            // SAFETY: sockaddr_storage is large and aligned enough for sockaddr_in6.
            unsafe { std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast(), value) };
            (storage, size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

fn fchown(fd: RawFd, uid: u32) -> io::Result<()> {
    // SAFETY: fchown accepts this live socket fd; gid=-1 leaves its group alone.
    if unsafe { libc::fchown(fd, uid as libc::uid_t, libc::gid_t::MAX) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn drive_liveness(manager: &mut dataplane::Manager) {
    let progress = manager
        .begin_attachment()
        .expect("begin LOCAL_OUT attachment");
    assert_eq!(progress, dataplane::AttachmentProgress::Complete);
    assert!(manager.status().attachment_ready);
}

fn kmod_seen(manager: &dataplane::Manager) -> u64 {
    manager
        .kmod_status_for_test()
        .expect("GET_STATUS")
        .selected_seen
}

fn assert_ready(manager: &dataplane::Manager) {
    let status = manager.status();
    assert!(status.error.is_none(), "topology error: {:?}", status.error);
    assert!(status.kmod_ready);
    assert!(status.attachment_ready);
    let kmod = manager.kmod_status_for_test().expect("GET_STATUS");
    assert_eq!(kmod.live, 1);
    assert_eq!(kmod.steal_ready, 1);
}

fn assert_no_veth_objects() {
    let mut route = netlink::RouteNetlink::open().expect("open validation socket");
    let snapshot = route.snapshot().expect("dump validation snapshot");
    assert!(
        !snapshot
            .links
            .iter()
            .any(|link| link.name == "flxrs0" || link.name == "flxrs1"),
        "unique dataplane must not create flxrs*"
    );
    assert!(!snapshot.rules.iter().any(|rule| rule.priority == Some(100)));
    assert!(!snapshot.routes.iter().any(|route| route.table == 20_260));
}

fn assert_clean() {
    assert_no_veth_objects();
    assert!(
        !std::path::Path::new("/dev/fluxrs").exists(),
        "control node remains after unload"
    );
}

fn ip_route(args: &[&str]) -> io::Result<()> {
    let output = Command::new("ip").args(args).output()?;
    let err = String::from_utf8_lossy(&output.stderr);
    if output.status.success()
        || err.contains("File exists")
        || err.contains("exists")
        || (args.iter().any(|arg| *arg == "del")
            && (err.contains("No such process") || err.contains("No such file")))
    {
        Ok(())
    } else {
        Err(io::Error::other(err.trim().to_string()))
    }
}
