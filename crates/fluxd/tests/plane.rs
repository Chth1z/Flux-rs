//! The data plane against a real kernel.
//!
//! Root only, and off unless `FLUX_PLANE_TEST` says where to run:
//!
//! * `netns` — in a network namespace this process creates for itself, with
//!   a dummy uplink. Nothing outside the namespace is touched. This is how a
//!   Linux host and CI run the suite.
//! * `device` — in the device's own namespace, on its real uplink, for one
//!   probe UID that no package holds. Blast radius: Flux's own rules, table,
//!   anchor and steering program, and documentation prefixes as
//!   destinations. Stop the product daemon first: both would own one tag.
//!
//! The suite plays both ends. A forked child is the engine: four transparent
//! listeners that report, for every flow, who it came from and where it was
//! going. Other forked children are apps: they take a UID and connect. What
//! is asserted is what the kernel did and what the kernel says it would do,
//! never what the planner intended.
//!
//! A flow has one of four fates here, and each has its own evidence:
//!
//! * captured — the engine answers, naming the app's address and the
//!   original destination;
//! * held — the kernel still delivers it to this device, nobody receives
//!   it, and the steering program counts a miss;
//! * no route — the connect is refused at once with `EHOSTUNREACH`, which
//!   only an `unreachable` route produces;
//! * direct — the kernel's answer is one Flux's table had no part in.

#![allow(dead_code, unused_imports)]

#[path = "../src/bpf.rs"]
mod bpf;
#[path = "../src/dataplane/mod.rs"]
mod dataplane;
#[path = "../src/listeners.rs"]
mod listeners;
#[path = "../src/netlink/mod.rs"]
mod netlink;

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::process::{self, Command};
use std::time::{Duration, Instant};

use flux_core::admission::{
    Family, Observed, Outcome, Policy, Prefix, RuleAction, UidRange, Verdict, ANCHOR,
    ANSWER_METRIC, DNS_PORT, END_RULE_PRIORITY, FLOOR_METRIC, LOOKUP_TABLE, LOOKUP_TCP_PRIORITY,
    LOOKUP_UDP_PRIORITY, OWNER, SKIP_RULE_PRIORITY, TABLE, TCP, TRAFFIC_TCP_PRIORITY,
    TRAFFIC_UDP_PRIORITY, UDP, UID_RULE_PRIORITY,
};
use flux_core::cidr::Ipv4Cidr;
use flux_core::config::ListMode;
use flux_core::engine_config::{LISTEN_V4, LISTEN_V6};
use flux_core::selector::AppSelectionSummary;

use listeners::{find_verified_listeners, SocketExpectation};
use netlink::Answer;

/// A UID no Android package holds, and nothing on a Linux host runs as.
const PROBE_UID: u32 = 19_990;
const OTHER_UID: u32 = 19_991;
const PORT_V4: u16 = 61_701;
const PORT_V6: u16 = 61_702;

// Documentation prefixes: routable as far as the kernel is concerned, and
// guaranteed to belong to nobody.
const DST_V4: &str = "203.0.113.9:443";
const DST_V4_BYPASSED: &str = "203.0.113.200:443";
const DST_V6: &str = "[2001:db8:ffff::9]:443";
/// A resolver inside the prefix the suite's policy lists as direct.
const RESOLVER_V4_BYPASSED: &str = "203.0.113.200:53";

/// Roughly the size of the `chnroute` IPv4 list.
const LARGE_LIST: usize = 10_000;

const IP_TRANSPARENT: libc::c_int = 19;
const IP_RECVORIGDSTADDR: libc::c_int = 20;
const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
const IPV6_TRANSPARENT: libc::c_int = 75;

fn main() {
    let mode = std::env::var("FLUX_PLANE_TEST").unwrap_or_default();
    if mode != "netns" && mode != "device" {
        println!("plane: skipped (set FLUX_PLANE_TEST=netns or FLUX_PLANE_TEST=device)");
        return;
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("plane: requires root");
        process::exit(77);
    }
    let netns = mode == "netns";
    if netns {
        enter_fresh_netns();
    }

    let mut manager = dataplane::Manager::open().expect("open manager");
    // Whatever an earlier, interrupted run left under the tag.
    manager.withdraw().expect("clear what an earlier run left");
    assert_clean("before the suite");

    isolated_probe_and_no_host_mutation(netns);
    if netns {
        cold_start_arm_failure_leaves_no_floor();
        persistent_tap_flux0_is_rejected(&mut manager);
        cold_start_read_network_failure_leaves_no_floor(&mut manager);
        nlm_f_dump_intr_drains_without_ebusy();
        non_transparent_decoy_listener_rejected();
        // Drain foreign `ip route` table-219 mutations emitted by
        // `nlm_f_dump_intr_drains_without_ebusy()` (and any rolled-back
        // `flux0` `RTM_DELLINK`) while `manager` still has no policy, so
        // cold-start `in_force_before_any_engine` starts with a quiet
        // `EventSocket`.
        let _ = manager
            .drain_network_events()
            .expect("drain pre-cold-start test mutations");
    }

    in_force_before_any_engine(&mut manager);
    let engine = Engine::spawn();
    capture_and_boundaries(&mut manager, &engine);
    if netns {
        dual_stack_v4_mapped_capture(&mut manager);
        post_arm_read_network_failure_and_recovery(&mut manager);
        connected_udp_reset_on_capture_withdrawal(&mut manager);
    }
    policy_edits(&mut manager);
    if netns {
        multi_user_range_subtraction(&mut manager);
    }
    a_large_destination_list(&mut manager);
    if netns {
        network_changes(&mut manager);
    }
    let engine = the_engine_is_replaced(&mut manager, engine);
    withdrawal(&mut manager);
    if netns {
        goto_dispatcher_and_foreign_rule_cleanup(&mut manager, &engine);
    }
    drop(engine);
    if netns {
        sock_destroy_matrix(&mut manager);
    }
    drop(manager);

    a_killed_daemon_leaves_its_floor();
    assert_clean("after the suite");
    println!("PLANE_OK");
}

// ---------------------------------------------------------------- scenarios

fn base_policy() -> Policy {
    Policy {
        uid_ranges: vec![UidRange::single(PROBE_UID)],
        selection: AppSelectionSummary::Whitelist {
            matched_apps: 1,
            uid_slots: 1,
        },
        cidr_mode: ListMode::Blacklist,
        cidrs_v4: vec![Ipv4Cidr::parse("203.0.113.128/25").unwrap()],
        cidrs_v6: Vec::new(),
        ..Policy::default()
    }
}

/// Full capability probe runs in an isolated netns + cross-process pidfd_getfd
/// without leaving any rule, route or anchor in the caller's namespace.
fn isolated_probe_and_no_host_mutation(netns: bool) {
    println!("# isolated probe leaves host namespace clean");
    let report = dataplane::Manager::probe().expect("isolated dataplane probe");
    if netns {
        assert!(
            report.warnings.is_empty(),
            "unshare(CLONE_NEWNET) should succeed in netns mode: {:?}",
            report.warnings
        );
    }
    assert_clean("after Manager::probe()");
}

/// Decision 1A: when cold-start arming fails (here `bpf_denied` after dropping
/// capabilities), `Manager::enforce` leaves zero rules and zero floor behind.
fn cold_start_arm_failure_leaves_no_floor() {
    println!("# cold-start arm failure leaves no floor (Decision 1A)");
    let (mut reader, mut writer) = pipe();
    let pid = child(|| {
        // Drop root, supplementary groups, and capabilities in this child so
        // `BPF_MAP_CREATE` fails with `EPERM` (`bpf_denied`) while
        // `Rtnl::open()` still works.
        drop_to_uid(OTHER_UID);
        let mut manager = dataplane::Manager::open().expect("open non-root manager");
        let err = manager
            .enforce(&base_policy())
            .expect_err("cold-start enforce without CAP_BPF must fail");
        assert_eq!(err.code, "bpf_denied", "unexpected error: {err}");
        assert!(
            !manager.status().in_force && !manager.status().armed,
            "cold-start failure must stay Direct: {:?}",
            manager.status()
        );
        writer.write_all(b"OK").expect("signal");
    });
    drop(writer);
    let mut out = String::new();
    reader.read_to_string(&mut out).expect("read child result");
    reap(pid);
    assert_eq!(out, "OK", "child did not complete Decision 1A assertion");
    assert_clean("after cold-start arm failure");
}

/// When a persistent TAP device named `flux0` already exists, `Anchor::open`
/// passes `IFF_TUN_EXCL` and fails with `EBUSY` instead of silently attaching
/// to a netdev that would outlive `fluxd`.
fn persistent_tap_flux0_is_rejected(manager: &mut dataplane::Manager) {
    println!("# pre-existing persistent TAP flux0 is rejected (IFF_TUN_EXCL)");
    fn set_persistent_tap(persist: libc::c_int) {
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            data: [u8; 24],
        }
        const IFF_TAP: u16 = 0x0002;
        const IFF_NO_PI: u16 = 0x1000;
        const TUNSETIFF: u32 = 0x4004_54ca;
        const TUNSETPERSIST: u32 = 0x4004_54cb;
        let open = |path: &str| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
        };
        let dev = open("/dev/tun")
            .or_else(|_| open("/dev/net/tun"))
            .expect("open tun clone device");
        let mut req = IfReq {
            name: [0; 16],
            data: [0; 24],
        };
        req.name[..ANCHOR.len()].copy_from_slice(ANCHOR.as_bytes());
        req.data[..2].copy_from_slice(&(IFF_TAP | IFF_NO_PI).to_ne_bytes());
        // SAFETY: `req` is a valid `struct ifreq` and `persist` is an int flag.
        unsafe {
            assert_eq!(
                libc::ioctl(dev.as_raw_fd(), TUNSETIFF as _, &mut req as *mut IfReq),
                0,
                "TUNSETIFF failed: {}",
                io::Error::last_os_error()
            );
            assert_eq!(
                libc::ioctl(dev.as_raw_fd(), TUNSETPERSIST as _, persist),
                0,
                "TUNSETPERSIST({persist}) failed: {}",
                io::Error::last_os_error()
            );
        }
    }
    struct RemoveGuard;
    impl Drop for RemoveGuard {
        fn drop(&mut self) {
            if if_index(ANCHOR) != 0 {
                set_persistent_tap(0);
            }
        }
    }

    set_persistent_tap(1);
    let _guard = RemoveGuard;
    assert_ne!(if_index(ANCHOR), 0, "persistent flux0 should exist");
    let err = manager
        .enforce(&base_policy())
        .expect_err("persistent flux0 must be rejected");
    assert_eq!(err.code, "anchor_unavailable:EBUSY", "unexpected: {err}");
    assert!(
        !manager.status().in_force && !manager.status().armed,
        "failed enforce must stay Disarmed: {:?}",
        manager.status()
    );
    drop(_guard);
    assert_eq!(if_index(ANCHOR), 0, "persistent flux0 cleanup failed");
    assert_clean("after persistent TAP rejection");
}

/// When `read_network()` fails during cold start (after `arm()` succeeded),
/// `Manager::enforce` must roll straight back to `Disarmed` with zero Flux
/// rules, zero routes (no floor), and no anchor left behind.
fn cold_start_read_network_failure_leaves_no_floor(manager: &mut dataplane::Manager) {
    println!("# cold-start read_network() failure leaves no floor");
    manager.inject_read_network_error(dataplane::DataplaneError {
        code: "route_query:EIO".to_string(),
        detail: "injected cold-start read_network failure".to_string(),
    });
    let err = manager
        .enforce(&base_policy())
        .expect_err("cold-start read_network failure must fail");
    assert_eq!(err.code, "route_query:EIO", "unexpected error: {err}");
    let status = manager.status();
    assert!(
        !status.in_force && !status.armed,
        "cold-start read_network failure must stay Disarmed: {status:?}"
    );
    assert!(
        !manager.in_force(),
        "cold-start read_network failure must not leave policy in force"
    );
    assert_clean("after cold-start read_network failure");
}

/// When `read_network()` fails while already armed, capture routes are withheld
/// (`in_force && !armed && uplinks.is_empty()`), the C15 floor continues to
/// block selected traffic, and the next clean `enforce()` restores `armed`.
fn post_arm_read_network_failure_and_recovery(manager: &mut dataplane::Manager) {
    println!("# post-arm read_network() failure holds fail-closed and recovers");
    let before = manager.status();
    assert!(before.in_force && before.armed, "{before:?}");
    let v4_source = IpAddr::V4(
        manager
            .network_for_test()
            .v4
            .as_ref()
            .expect("netns v4 uplink")
            .source,
    );

    manager.inject_read_network_error(dataplane::DataplaneError {
        code: "route_query:EIO".to_string(),
        detail: "injected post-arm read_network failure".to_string(),
    });
    let err = manager
        .enforce(&base_policy())
        .expect_err("post-arm read_network failure must return Err");
    assert_eq!(err.code, "route_query:EIO", "unexpected error: {err}");
    let status = manager.status();
    assert!(
        status.in_force && !status.armed && status.uplinks.is_empty(),
        "post-arm read_network failure must stay in_force, drop armed, and hide stale uplinks: {status:?}"
    );
    expect_blocked(PROBE_UID, DST_V4);
    expect_blocked(PROBE_UID, DST_V6);
    expect_direct(OTHER_UID, DST_V4);

    manager
        .enforce(&base_policy())
        .expect("recover after read_network failure");
    let recovered = manager.status();
    assert!(
        recovered.in_force && recovered.armed && !recovered.uplinks.is_empty(),
        "recovery enforce must restore armed and uplinks: {recovered:?}"
    );
    expect_tcp_captured(PROBE_UID, DST_V4, v4_source);
    assert!(
        !manager
            .drain_network_events()
            .expect("self-echo must be quiet after recovery"),
        "recovery enforce leaked RTNL events into EventSocket"
    );
}

/// Real dual-stack `AF_INET6` socket with `IPV6_V6ONLY = 0` connecting to an
/// IPv4-mapped destination (`::ffff:203.0.113.10:443`) is steered to the IPv4
/// transparent listener for selected UIDs and stays direct for unselected UIDs.
fn dual_stack_v4_mapped_capture(manager: &mut dataplane::Manager) {
    println!("# dual-stack IPv4-mapped ::ffff:203.0.113.10 capture");
    let v4_source = manager
        .network_for_test()
        .v4
        .as_ref()
        .expect("netns v4 uplink")
        .source;
    let mapped_dst = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped()),
        443,
    );

    let report = as_uid(PROBE_UID, move || {
        tcp_v4_mapped_probe(mapped_dst, Duration::from_secs(3))
    });
    let fields: Vec<&str> = report.split(' ').collect();
    assert_eq!(
        fields.len(),
        3,
        "dual-stack ::ffff:203.0.113.10:443 not captured ({report})"
    );
    let local: SocketAddr = fields[0].parse().expect("local v6-mapped address");
    let peer: SocketAddr = fields[1].parse().expect("engine-seen peer address");
    assert_eq!(local.ip(), IpAddr::V6(v4_source.to_ipv6_mapped()));
    assert_eq!(peer, SocketAddr::new(IpAddr::V4(v4_source), local.port()));
    assert_eq!(fields[2], "203.0.113.10:443");

    let other = as_uid(OTHER_UID, move || {
        tcp_v4_mapped_probe(mapped_dst, Duration::from_millis(500))
    });
    assert!(
        other.starts_with("unreachable"),
        "unselected UID dual-stack flow must not be captured: {other}"
    );
}

/// Verifies `FR_ACT_GOTO` rule-count scaling (`2 * (R + 6)` for `R = 3`
/// disjoint ranges), unselected UID bypass, and removal of a foreign
/// `proto 202` rule carrying `FIB_RULE_INVERT` + `FRA_FWMARK` on `withdraw()`.
fn goto_dispatcher_and_foreign_rule_cleanup(manager: &mut dataplane::Manager, engine: &Engine) {
    println!("# FR_ACT_GOTO rule count (R=3) and foreign proto-202 rule cleanup");
    let policy = Policy {
        uid_ranges: vec![
            UidRange::single(19_990),
            UidRange::single(19_992),
            UidRange {
                first: 19_994,
                last: 19_995,
            },
        ],
        selection: AppSelectionSummary::Whitelist {
            matched_apps: 3,
            uid_slots: 4,
        },
        ..base_policy()
    };
    manager.enforce(&policy).expect("enforce R=3 policy");
    register(manager, engine);
    let status = manager.status();
    assert_eq!(status.uid_ranges, 3, "{status:?}");
    assert_eq!(status.selected_coverage(), Some(4), "{status:?}");

    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(
        observed.rules.len(),
        2 * (3 + 6),
        "expected 2 * (R + 6) = 18 rules, got: {:?}",
        observed.rules
    );
    assert_plan_settled(manager);

    let source = IpAddr::V4(
        manager
            .network_for_test()
            .v4
            .as_ref()
            .expect("netns v4 uplink")
            .source,
    );
    expect_tcp_captured(19_990, DST_V4, source);
    expect_tcp_captured(19_992, DST_V4, source);
    expect_tcp_captured(19_994, DST_V4, source);
    expect_direct(19_991, DST_V4);
    expect_direct(19_993, DST_V4);

    inject_foreign_proto_rule();
    let mut rtnl = netlink::Rtnl::open().expect("open rtnl");
    let dump = rtnl
        .observed_with_foreign()
        .expect("dump with foreign rule");
    assert_eq!(
        dump.foreign_rules.len(),
        1,
        "injected FIB_RULE_INVERT proto-202 rule must classify as foreign"
    );
    assert_eq!(dump.observed.rules.len(), 2 * (3 + 6));

    manager
        .withdraw()
        .expect("withdraw must remove foreign proto-202 rule");
    assert!(
        !manager.in_force(),
        "withdraw must clear in_force after foreign rule cleanup"
    );
    assert_clean("after foreign proto-202 rule withdraw");
}

/// Verifies `SOCK_DESTROY` matrix across withdrawal: selected-UID `TCP_LISTEN`
/// and unconnected UDP sockets are spared, while a `TCP_SYN_SENT` socket to a
/// non-responding captured destination is destroyed.
fn sock_destroy_matrix(manager: &mut dataplane::Manager) {
    println!("# SOCK_DESTROY matrix (spares LISTEN & unconnected UDP, destroys SYN_SENT)");
    // Armed with no registered engine: `sk_lookup` returns `SK_DROP` on the
    // captured SYN so a non-blocking `connect()` stays in `TCP_SYN_SENT`.
    manager
        .enforce(&base_policy())
        .expect("enforce without engine for SYN_SENT");

    let (mut ready_r, mut ready_w) = pipe();
    let (mut go_r, mut go_w) = pipe();
    let worker = spawn_as_uid(PROBE_UID, move || {
        const TCP_SYN_SENT: u8 = 2;
        const TCP_CLOSE: u8 = 7;

        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind tcp listen");
        let listen_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).expect("nonblocking listen");

        let udp_unconn = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind unconn udp");
        let udp_sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp sink");
        udp_sink
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("sink timeout");
        let sink_addr = udp_sink.local_addr().unwrap();

        // SAFETY: plain socket(2); owned immediately by `OwnedFd`.
        let raw = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(raw >= 0, "socket: {}", io::Error::last_os_error());
        // SAFETY: fresh descriptor owned by nothing else.
        let syn_sock = unsafe { OwnedFd::from_raw_fd(raw) };
        let dst: SocketAddr = "203.0.113.11:443".parse().unwrap();
        let (storage, len) = to_sockaddr(dst);
        // SAFETY: `storage` contains a valid `sockaddr_in` of `len` bytes.
        let rc = unsafe {
            libc::connect(
                syn_sock.as_raw_fd(),
                (&storage as *const libc::sockaddr_storage).cast(),
                len,
            )
        };
        assert_eq!(rc, -1, "non-blocking connect to held peer must not finish");
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EINPROGRESS)
        );
        let state_before = tcp_socket_state(syn_sock.as_raw_fd());
        assert_eq!(
            state_before, TCP_SYN_SENT,
            "expected TCP_SYN_SENT before withdraw, got {state_before}"
        );

        ready_w.write_all(b"1").expect("ready");
        let mut go = [0u8; 1];
        assert_eq!(go_r.read(&mut go).expect("wait go"), 1);

        let syn_state_after = tcp_socket_state(syn_sock.as_raw_fd());
        let syn_err = socket_so_error(syn_sock.as_raw_fd());
        let syn_destroyed = syn_state_after == TCP_CLOSE || syn_err == libc::ECONNABORTED;

        let listen_err = socket_so_error(listener.as_raw_fd());
        let client = TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port),
            Duration::from_secs(1),
        );
        let listen_ok = listen_err == 0 && client.is_ok() && listener.accept().is_ok();

        let udp_err = socket_so_error(udp_unconn.as_raw_fd());
        let mut buf = [0u8; 8];
        let udp_ok = udp_err == 0
            && udp_unconn.send_to(b"ok", sink_addr).is_ok()
            && udp_sink.recv(&mut buf).ok() == Some(2)
            && &buf[..2] == b"ok";

        format!(
            "syn_destroyed={syn_destroyed} syn_state={syn_state_after} syn_err={syn_err} listen_ok={listen_ok} listen_err={listen_err} udp_ok={udp_ok} udp_err={udp_err}"
        )
    });

    let mut b = [0u8; 1];
    assert_eq!(ready_r.read(&mut b).expect("worker ready"), 1);
    manager.withdraw().expect("withdraw in sock_destroy_matrix");
    go_w.write_all(b"1").expect("go");
    let report = worker.collect();
    println!("  {report}");
    assert!(
        report.contains("syn_destroyed=true"),
        "TCP_SYN_SENT to captured destination must be destroyed: {report}"
    );
    assert!(
        report.contains("listen_ok=true"),
        "selected-UID TCP_LISTEN socket must be spared: {report}"
    );
    assert!(
        report.contains("udp_ok=true"),
        "selected-UID unconnected UDP socket must be spared: {report}"
    );
    assert_clean("after sock_destroy_matrix");
}

fn register(manager: &mut dataplane::Manager, engine: &Engine) {
    let expectations = Engine::expectations();
    let listeners =
        find_verified_listeners(engine.pid, engine.pidfd.as_raw_fd(), &expectations, true)
            .expect("find_verified_listeners")
            .into_ready()
            .expect("all 4 transparent listeners verified");
    manager
        .register_listeners(&listeners)
        .expect("register listeners");
}

/// Regression (Stage A): concurrent FIB mutation triggers real kernel
/// `NLM_F_DUMP_INTR` mid-dump; `RequestSocket::dump` must drain to `NLMSG_DONE`
/// so retries on the same `Rtnl` socket never wedge with `-EBUSY`.
fn nlm_f_dump_intr_drains_without_ebusy() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    println!("# NLM_F_DUMP_INTR mid-dump drains cleanly without -EBUSY");
    // Seed 300 dummy routes in table 219 so `observed()` spans multiple
    // netlink dump datagrams and overlaps real kernel mutations.
    for i in 0..300u32 {
        let third = (i / 250) + 1;
        let fourth = (i % 250) + 1;
        let dst = format!("198.51.{third}.{fourth}/32");
        ip(&["route", "replace", "blackhole", &dst, "table", "219"]);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_mut = Arc::clone(&stop);
    let mutator = std::thread::spawn(move || {
        let mut toggle = false;
        let mut n = 0u32;
        while !stop_mut.load(Ordering::Relaxed) {
            let dst = format!("198.51.100.{}/32", (n % 200) + 1);
            let args: &[&str] = if toggle {
                &["route", "replace", "blackhole", &dst, "table", "219"]
            } else {
                &["route", "del", "blackhole", &dst, "table", "219"]
            };
            let _ = Command::new("ip").args(args).status();
            toggle = !toggle;
            n = n.wrapping_add(1);
        }
    });

    let mut rtnl = netlink::Rtnl::open().expect("open rtnl");
    for round in 0..40 {
        rtnl.observed()
            .unwrap_or_else(|e| panic!("observed() round {round} failed (EBUSY wedge?): {e}"));
        rtnl.links()
            .unwrap_or_else(|e| panic!("links() round {round} failed: {e}"));
        rtnl.addresses()
            .unwrap_or_else(|e| panic!("addresses() round {round} failed: {e}"));
    }
    // W1.4 regression: abandoning a multi-page dump mid-stream leaves
    // `dump_active = true` without reopening; the very next `observed()` must
    // auto-reopen (obtaining a fresh port id) instead of returning `-EBUSY`.
    let before_pid = rtnl.port_id();
    rtnl.abort_dump_mid_stream_for_test()
        .expect("abort dump mid-stream");
    assert_eq!(
        rtnl.port_id(),
        before_pid,
        "abort seam must leave reopen to the next dump()"
    );
    rtnl.observed()
        .expect("observed() after mid-stream dump abort must recover cleanly");
    assert_ne!(
        rtnl.port_id(),
        before_pid,
        "observed() must have auto-reopened the aborted dump socket"
    );

    stop.store(true, Ordering::Relaxed);
    mutator.join().expect("mutator thread");
    let _ = Command::new("ip")
        .args(["route", "flush", "table", "219"])
        .status();
}

/// Regression (Stage A): `find_verified_listeners(..., true)` rejects
/// non-`IP_TRANSPARENT` decoy sockets bound to the exact expected addresses
/// and ports, while accepting real `IP_TRANSPARENT` listeners.
fn non_transparent_decoy_listener_rejected() {
    println!("# non-transparent decoy listener rejected by pidfd_getfd check");
    let (mut ready_r, mut ready_w) = pipe();
    let (mut hold_r, mut hold_w) = pipe();
    let decoy_port_v4: u16 = 61_711;
    let decoy_port_v6: u16 = 61_712;

    let pid = child(|| {
        let tcp4 =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, decoy_port_v4)).expect("decoy tcp4");
        let udp4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, decoy_port_v4)).expect("decoy udp4");
        let tcp6 =
            std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, decoy_port_v6)).expect("decoy tcp6");
        let udp6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, decoy_port_v6)).expect("decoy udp6");
        ready_w.write_all(b"1").expect("ready");
        let mut byte = [0u8; 1];
        let _ = hold_r.read(&mut byte);
        drop((tcp4, udp4, tcp6, udp6));
    });

    let mut byte = [0u8; 1];
    assert_eq!(ready_r.read(&mut byte).expect("decoy ready"), 1);

    // SAFETY: raw pidfd_open on our live child.
    let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0usize) };
    assert!(raw_pidfd >= 0);
    // SAFETY: fresh owned pidfd.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as RawFd) };

    let exps = [
        SocketExpectation {
            protocol: libc::IPPROTO_TCP as u8,
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: decoy_port_v4,
        },
        SocketExpectation {
            protocol: libc::IPPROTO_UDP as u8,
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: decoy_port_v4,
        },
        SocketExpectation {
            protocol: libc::IPPROTO_TCP as u8,
            addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: decoy_port_v6,
        },
        SocketExpectation {
            protocol: libc::IPPROTO_UDP as u8,
            addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: decoy_port_v6,
        },
    ];

    let relaxed = find_verified_listeners(pid, pidfd.as_raw_fd(), &exps, false).expect("relaxed");
    assert_eq!(relaxed.verified(), 4, "decoy holds all 4 plain sockets");

    let strict = find_verified_listeners(pid, pidfd.as_raw_fd(), &exps, true).expect("strict");
    assert_eq!(
        strict.verified(),
        0,
        "require_transparent must reject all 4 non-IP_TRANSPARENT decoy sockets"
    );

    let _ = hold_w.write_all(b"1");
    reap(pid);
}

/// Regression (Stage A): withdrawing capture resets live connected UDP sockets
/// (QUIC/HTTP3) via `SOCK_DESTROY`, and a subsequent non-withdrawing reconcile
/// clears the stale `reset_note` warning.
fn connected_udp_reset_on_capture_withdrawal(manager: &mut dataplane::Manager) {
    println!("# connected UDP (QUIC) reset on capture withdrawal + reset_note clears");
    let (mut ready_r, mut ready_w) = pipe();
    let (mut go_r, mut go_w) = pipe();
    let (mut out_r, mut out_w) = pipe();

    let pid = child(|| {
        // Drop to PROBE_UID so the socket is captured by policy.
        drop_to_uid(PROBE_UID);
        let dst: SocketAddr = DST_V4.parse().unwrap();
        let sock = UdpSocket::bind("0.0.0.0:0").expect("bind udp");
        sock.connect(dst).expect("connect udp");
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.send(b"hello").expect("initial send");
        let mut buf = [0u8; 256];
        let n = sock.recv(&mut buf).expect("initial captured reply");
        assert!(n > 0);
        ready_w.write_all(b"1").expect("signal ready");

        // Wait until parent withdraws capture from DST_V4.
        let mut go = [0u8; 1];
        assert_eq!(go_r.read(&mut go).expect("wait go"), 1);

        // If the kernel supports UDP SOCK_DESTROY, the next send/recv fails
        // immediately (ECONNABORTED / EDESTADDRREQ / ENOTCONN).
        let outcome = match sock.send(b"after-withdraw") {
            Ok(_) => match sock.recv(&mut buf) {
                Ok(_) => "alive".to_string(),
                Err(e) => format!("recv_err:{:?}:{:?}", e.kind(), e.raw_os_error()),
            },
            Err(e) => format!("send_err:{:?}:{:?}", e.kind(), e.raw_os_error()),
        };
        let _ = out_w.write_all(outcome.as_bytes());
    });
    drop(out_w);

    let mut b = [0u8; 1];
    assert_eq!(ready_r.read(&mut b).expect("child ready"), 1);

    // Withdraw capture from DST_V4 by putting 203.0.113.0/24 into direct list.
    let mut bypass = base_policy();
    bypass.cidrs_v4 = vec![Ipv4Cidr::parse("203.0.113.0/24").unwrap()];
    manager.enforce(&bypass).expect("enforce bypass");
    let warnings_after_withdraw = manager.status().warnings.clone();

    go_w.write_all(b"1").expect("go");
    let mut outcome = String::new();
    out_r.read_to_string(&mut outcome).expect("read outcome");
    reap(pid);

    println!(
        "  connected UDP post-withdrawal outcome: {outcome}; warnings: {warnings_after_withdraw:?}"
    );
    assert!(
        warnings_after_withdraw
            .iter()
            .any(|w| w.starts_with("sock_destroy: destroyed=")),
        "capture withdrawal must reset connected UDP via SOCK_DESTROY: warnings={warnings_after_withdraw:?} outcome={outcome}"
    );
    assert!(
        outcome.starts_with("send_err:") || outcome.starts_with("recv_err:"),
        "destroyed connected UDP must error instead of staying alive: {outcome}"
    );

    // Re-enforcing base_policy widens capture (no withdrawal): stale reset_note MUST clear.
    manager
        .enforce(&base_policy())
        .expect("restore base_policy");
    assert!(
        !manager
            .status()
            .warnings
            .iter()
            .any(|w| w.starts_with("sock_destroy")),
        "stale reset_note must clear on non-withdrawing reconcile: {:?}",
        manager.status().warnings
    );
}

/// A policy is in force from the moment it is enforced, with no engine in
/// sight. What it sends to the proxy is held; what it does not is direct.
fn in_force_before_any_engine(manager: &mut dataplane::Manager) {
    println!("# in force before any engine");
    manager.enforce(&base_policy()).expect("enforce");
    // Cold-start `Anchor::open()` drains `flux0`'s own kernel-emitted
    // `RTM_NEWLINK` and IPv6 `ff00::/8` `RTM_NEWROUTE` synchronously, so
    // `EventSocket` must be completely quiet right after cold-start `enforce`.
    assert!(
        !manager
            .drain_network_events()
            .expect("cold-start anchor creation must leave EventSocket quiet"),
        "cold-start flux0 creation leaked RTNL events into EventSocket"
    );
    let status = manager.status();
    assert!(status.in_force && status.armed, "{status:?}");
    assert_ne!(if_index(ANCHOR), 0, "the anchor exists");
    let network = manager.network_for_test().clone();

    let before = manager.counters().expect("counters");
    let mut held = 0;
    if network.v4.is_some() {
        expect_held(PROBE_UID, DST_V4);
        expect_direct(PROBE_UID, DST_V4_BYPASSED);
        expect_direct(OTHER_UID, DST_V4);
        held += 1;
    }
    if network.v6.is_some() {
        expect_held(PROBE_UID, DST_V6);
        expect_direct(OTHER_UID, DST_V6);
        held += 1;
    }
    let after = manager.counters().expect("counters");
    assert!(
        after.miss.total() >= before.miss.total() + held,
        "a held flow is a counted miss: {before:?} then {after:?}"
    );
    assert_eq!(after.steered.total(), 0, "{after:?}");
}

fn capture_and_boundaries(manager: &mut dataplane::Manager, engine: &Engine) {
    println!("# capture and its boundaries");
    register(manager, engine);
    let network = manager.network_for_test().clone();
    let anchor = manager.anchor_ifindex_for_test().expect("anchor exists");
    assert_eq!(if_index(ANCHOR), anchor);
    println!(
        "  uplink: v4 {:?}, v6 {:?}",
        network
            .v4
            .as_ref()
            .map(|uplink| (&uplink.ifname, uplink.class)),
        network
            .v6
            .as_ref()
            .map(|uplink| (&uplink.ifname, uplink.class))
    );
    assert!(
        network.v4.is_some() || network.v6.is_some(),
        "the suite needs an uplink in at least one family"
    );

    // What the kernel holds is exactly the plan: `R + 6` rules per family
    // (`2 * (1 + 6) = 14` for one UID range) with `UID_RULE_PRIORITY` matching
    // `PROBE_UID` and `SKIP..=END` forming the shared `FR_ACT_GOTO` dispatcher.
    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(observed.rules.len(), 14, "{:?}", observed.rules);
    let uid_rules: Vec<_> = observed
        .rules
        .iter()
        .filter(|rule| rule.priority == UID_RULE_PRIORITY)
        .collect();
    assert_eq!(uid_rules.len(), 2, "{:?}", observed.rules);
    assert!(uid_rules
        .iter()
        .all(|rule| rule.uids == Some(UidRange::single(PROBE_UID))));
    assert_plan_settled(manager);
    let mut locals: Vec<_> = observed
        .routes
        .iter()
        .filter_map(|route| match route.verdict {
            Verdict::Local { dev, source } => {
                Some((route.table, route.dst, route.metric, dev, source))
            }
            _ => None,
        })
        .collect();
    let mut expected = Vec::new();
    for table in [TABLE, LOOKUP_TABLE] {
        if let Some(uplink) = &network.v4 {
            expected.push((
                table,
                Prefix::default_of(Family::V4),
                ANSWER_METRIC,
                anchor,
                Some(IpAddr::V4(uplink.source)),
            ));
        }
        if let Some(uplink) = &network.v6 {
            expected.push((
                table,
                Prefix::default_of(Family::V6),
                ANSWER_METRIC,
                anchor,
                Some(IpAddr::V6(uplink.source)),
            ));
        }
    }
    locals.sort();
    expected.sort();
    assert_eq!(locals, expected);
    // The floor is under both families whether or not there is an uplink:
    // it is what a family without one is answered by.
    let mut floors: Vec<_> = observed
        .routes
        .iter()
        .filter(|route| route.verdict == Verdict::Unreachable)
        .map(|route| (route.table, route.dst, route.metric))
        .collect();
    let mut expected: Vec<_> = [TABLE, LOOKUP_TABLE]
        .into_iter()
        .flat_map(|table| {
            Family::ALL.map(|family| (table, Prefix::default_of(family), FLOOR_METRIC))
        })
        .collect();
    floors.sort();
    expected.sort();
    assert_eq!(floors, expected);

    match &network.v4 {
        Some(uplink) => {
            let source = IpAddr::V4(uplink.source);
            expect_tcp_captured(PROBE_UID, DST_V4, source);
            expect_udp_captured(PROBE_UID, DST_V4, source, 3);
            // The listed prefix, another UID, and root — which is the engine.
            expect_direct(PROBE_UID, DST_V4_BYPASSED);
            expect_direct(OTHER_UID, DST_V4);
            expect_direct(0, DST_V4);
        }
        None => expect_blocked(PROBE_UID, DST_V4),
    }
    match &network.v6 {
        Some(uplink) => {
            let source = IpAddr::V6(uplink.source);
            expect_tcp_captured(PROBE_UID, DST_V6, source);
            expect_udp_captured(PROBE_UID, DST_V6, source, 3);
            expect_direct(OTHER_UID, DST_V6);
        }
        None => expect_blocked(PROBE_UID, DST_V6),
    }

    // A name lookup enters the engine wherever it is addressed: here, to a
    // resolver inside the prefix the policy lists as direct. Anything else
    // sent to that address is direct, and so is another UID's lookup.
    if let Some(uplink) = &network.v4 {
        let source = IpAddr::V4(uplink.source);
        expect_udp_captured(PROBE_UID, RESOLVER_V4_BYPASSED, source, 2);
        expect_tcp_captured(PROBE_UID, RESOLVER_V4_BYPASSED, source);
        expect_direct(PROBE_UID, DST_V4_BYPASSED);
        expect_direct(OTHER_UID, RESOLVER_V4_BYPASSED);
        assert!(
            !matches!(
                kernel_answer_over(OTHER_UID, 17, RESOLVER_V4_BYPASSED),
                Answer::Local(_)
            ),
            "another UID's lookup was delivered here"
        );
    }

    // Local traffic is not Flux's: the probe UID reaches a listener on this
    // device's own address through the ordinary lookup.
    let own = network
        .v4
        .as_ref()
        .map(|uplink| IpAddr::V4(uplink.source))
        .or(network.v6.as_ref().map(|uplink| IpAddr::V6(uplink.source)))
        .expect("an uplink");
    expect_local_service_reachable(own);

    let counters = manager.counters().expect("counters");
    println!("  counters: {counters:?}");
    if network.v4.is_some() {
        assert!(counters.steered.tcp4 >= 1 && counters.steered.udp4 >= 3);
    }
    if network.v6.is_some() {
        assert!(counters.steered.tcp6 >= 1 && counters.steered.udp6 >= 3);
    }
    assert_eq!(counters.error.total(), 0, "{counters:?}");
}

fn policy_edits(manager: &mut dataplane::Manager) {
    println!("# policy edits");
    let network = manager.network_for_test().clone();
    let Some(uplink) = &network.v4 else {
        println!("  skipped: no IPv4 uplink");
        return;
    };
    let source = IpAddr::V4(uplink.source);

    // A second, adjacent UID joins: the range grows, nobody loses a rule.
    let mut policy = base_policy();
    policy.uid_ranges.push(UidRange::single(OTHER_UID));
    policy.selection = AppSelectionSummary::Whitelist {
        matched_apps: 2,
        uid_slots: 2,
    };
    manager.enforce(&policy).expect("grow selection");
    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(observed.rules.len(), 14, "one range: {:?}", observed.rules);
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    expect_tcp_captured(OTHER_UID, DST_V4, source);

    // The first leaves.
    policy.uid_ranges = vec![UidRange::single(OTHER_UID)];
    policy.selection = AppSelectionSummary::Whitelist {
        matched_apps: 1,
        uid_slots: 1,
    };
    manager.enforce(&policy).expect("shrink selection");
    expect_direct(PROBE_UID, DST_V4);
    expect_tcp_captured(OTHER_UID, DST_V4, source);

    // Whitelist: only the listed prefix is proxied, and only it has a floor.
    // A lookup is not a destination: it enters wherever it was addressed.
    let mut policy = base_policy();
    policy.cidr_mode = ListMode::Whitelist;
    manager.enforce(&policy).expect("whitelist");
    expect_tcp_captured(PROBE_UID, DST_V4_BYPASSED, source);
    expect_direct(PROBE_UID, DST_V4);
    expect_direct(OTHER_UID, DST_V4_BYPASSED);
    expect_udp_captured(PROBE_UID, "203.0.113.9:53", source, 1);

    // And back. The table is rewritten under a rule that never went away.
    manager.enforce(&base_policy()).expect("blacklist again");
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    expect_direct(PROBE_UID, DST_V4_BYPASSED);
    assert_plan_settled(manager);
}

/// Multi-user range-subtraction blacklist (Decisions 2A & 4A): user 0 and
/// Dual-Apps user 95 cover `[10000..=19999]` and `[9510000..=9519999]` minus
/// excluded captive-portal UIDs in just 4 canonical ranges (`2 * (4 + 6) = 20`
/// total rules under the `FR_ACT_GOTO` dispatcher).
fn multi_user_range_subtraction(manager: &mut dataplane::Manager) {
    println!("# multi-user range-subtraction blacklist");
    let network = manager.network_for_test().clone();
    let Some(uplink) = &network.v4 else {
        println!("  skipped: no IPv4 uplink");
        return;
    };
    let source = IpAddr::V4(uplink.source);

    let base = vec![
        UidRange::user_app_range(0).unwrap(),
        UidRange::user_app_range(95).unwrap(),
    ];
    let excluded = BTreeSet::from([10_178u32, 9_510_178u32]);
    let ranges = UidRange::subtract(&base, &excluded);
    assert_eq!(ranges.len(), 4, "{ranges:?}");

    let mut policy = base_policy();
    policy.uid_ranges = ranges;
    policy.selection = AppSelectionSummary::Blacklist {
        excluded_apps: 2,
        uid_slots: 19_998,
    };
    manager.enforce(&policy).expect("enforce multi-user ranges");

    let status = manager.status();
    assert_eq!(status.uid_ranges, 4, "{status:?}");
    assert_eq!(status.selected_coverage(), Some(19_998), "{status:?}");
    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(observed.rules.len(), 20, "{:?}", observed.rules);

    // Primary user 0: normal app captured, captive-portal UID direct.
    expect_tcp_captured(10_200, DST_V4, source);
    expect_direct(10_178, DST_V4);
    // Dual-Apps user 95: normal app captured, captive-portal UID direct.
    expect_tcp_captured(9_510_200, DST_V4, source);
    expect_direct(9_510_178, DST_V4);
    // Platform UID 1000 is outside [10000..=19999] -> never swept in.
    expect_direct(1_000, DST_V4);

    // Restore base policy for the remaining scenarios.
    manager
        .enforce(&base_policy())
        .expect("restore base policy");
    assert_plan_settled(manager);
}

/// A destination list the size of a national routing table. What is asserted
/// is that the kernel answers from it; what is printed is what that costs.
fn a_large_destination_list(manager: &mut dataplane::Manager) {
    println!("# a large destination list");
    let network = manager.network_for_test().clone();
    let Some(uplink) = &network.v4 else {
        println!("  skipped: no IPv4 uplink");
        return;
    };
    let source = IpAddr::V4(uplink.source);

    // Opening `flux0` during cold start drains its own kernel-emitted
    // `RTM_NEWLINK`, so EventSocket must already be quiet before this test
    // starts (proving cold-start does not trigger a redundant 2nd full pass).
    assert!(
        !manager
            .drain_network_events()
            .expect("cold-start anchor creation must leave EventSocket quiet"),
        "flux0 creation RTM_NEWLINK leaked into EventSocket"
    );

    // Part A: 9,999 contiguous /24s collapse via CIDR minimal prefix cover
    // into <= 20 kernel routes while preserving exact LPM verdicts.
    let mut contiguous = base_policy();
    contiguous
        .cidrs_v4
        .extend((0..LARGE_LIST as u16 - 1).map(|index| {
            let [high, low] = index.to_be_bytes();
            Ipv4Cidr::from_octets([100, 80 + high, low, 0], 24).unwrap()
        }));
    assert_eq!(contiguous.cidrs_v4.len(), LARGE_LIST);
    manager
        .enforce(&contiguous)
        .expect("load contiguous /24 list");
    let observed_agg = manager.observed_for_test().expect("dump aggregated");
    let user_table_throws = observed_agg
        .routes
        .iter()
        .filter(|route| {
            route.table == TABLE
                && route.dst.family() == Family::V4
                && route.verdict == Verdict::Throw
        })
        .count();
    assert!(
        user_table_throws <= 20,
        "9,999 contiguous /24s must aggregate to <= 20 TABLE IPv4 throws, got {user_table_throws}"
    );
    expect_direct(PROBE_UID, DST_V4_BYPASSED);
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    assert!(!observed_agg.admits(PROBE_UID, 6, 443, "100.99.7.9".parse().unwrap()));
    assert!(observed_agg.admits(PROBE_UID, 6, 443, "100.79.255.9".parse().unwrap()));
    assert!(observed_agg.admits(PROBE_UID, 17, 53, "100.99.7.9".parse().unwrap()));
    manager
        .enforce(&base_policy())
        .expect("clear contiguous list");
    println!(
        "  9,999 contiguous /24s aggregated to {user_table_throws} total IPv4 TABLE throw routes"
    );

    // Part B: 9,999 non-adjacent /24s (stride 2 -> unmergeable) exercise raw
    // 10,000-route kernel FIB loading, re-check, and withdrawal throughput.
    let mut policy = base_policy();
    policy
        .cidrs_v4
        .extend((0..LARGE_LIST as u16 - 1).map(|index| {
            let [high, low] = (index * 2).to_be_bytes();
            Ipv4Cidr::from_octets([100, 80 + high, low, 0], 24).unwrap()
        }));
    assert_eq!(policy.cidrs_v4.len(), LARGE_LIST);

    let started = Instant::now();
    manager.enforce(&policy).expect("load the list");
    let loaded = started.elapsed();

    let observed = manager.observed_for_test().expect("dump");
    let listed = |observed: &Observed| {
        observed
            .routes
            .iter()
            .filter(|route| route.verdict == Verdict::Throw && route.dst.len() == 24)
            .count()
    };
    assert_eq!(
        listed(&observed),
        LARGE_LIST - 1,
        "every non-adjacent /24 is a route"
    );
    // Inside the list (even 3rd octet), not proxied; in the odd gaps or outside,
    // proxied; DNS :53 ignores the list.
    expect_direct(PROBE_UID, DST_V4_BYPASSED);
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    assert!(!observed.admits(PROBE_UID, 6, 443, "100.99.6.9".parse().unwrap()));
    assert!(observed.admits(PROBE_UID, 6, 443, "100.99.7.9".parse().unwrap()));
    assert!(observed.admits(PROBE_UID, 6, 443, "100.79.255.9".parse().unwrap()));
    assert!(observed.admits(PROBE_UID, 17, 53, "100.99.6.9".parse().unwrap()));

    // What every later network event pays while the list is loaded: a dump
    // of the table and a plan that finds nothing to write.
    let started = Instant::now();
    manager.enforce(&policy).expect("nothing to write");
    let settled = started.elapsed();

    let started = Instant::now();
    manager.enforce(&base_policy()).expect("drop the list");
    let dropped = started.elapsed();
    println!(
        "  {LARGE_LIST} non-adjacent prefixes: loaded in {} ms, re-checked in {} ms, dropped in {} ms",
        loaded.as_millis(),
        settled.as_millis(),
        dropped.as_millis()
    );

    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(listed(&observed), 0, "the list is gone");
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    expect_direct(PROBE_UID, DST_V4_BYPASSED);
    assert_plan_settled(manager);

    // Twenty thousand writes echo back as events carrying this daemon's own
    // RTNL port id; self-echo filtering plus mid-burst draining keeps the event
    // socket quiet without triggering a redundant second full reconciliation.
    assert!(
        !manager
            .drain_network_events()
            .expect("self-echo must be quiet"),
        "the echo of the daemon's own writes triggered a redundant reconciliation"
    );

    // P1 #2 regression: if a foreign RTNL notification is queued before/during
    // a large (> ECHO_DRAIN_STRIDE) write burst of non-adjacent /24s, mid-burst
    // self-echo draining must NOT swallow it — `enforce()` must report
    // `SyncOutcome { saw_foreign: true }`.
    ip(&[
        "route",
        "add",
        "198.51.100.7/32",
        "dev",
        "lo",
        "table",
        "218",
    ]);
    let mut burst = base_policy();
    burst.cidrs_v4.extend((0..320u16).map(|index| {
        let [high, low] = (index * 2).to_be_bytes();
        Ipv4Cidr::from_octets([100, 80 + high, low, 0], 24).unwrap()
    }));
    let outcome = manager
        .enforce(&burst)
        .expect("enforce burst over foreign event");
    assert!(
        outcome.saw_foreign,
        "mid-burst self-echo drain swallowed a foreign RTNL notification"
    );
    ip(&[
        "route",
        "del",
        "198.51.100.7/32",
        "dev",
        "lo",
        "table",
        "218",
    ]);
    manager
        .enforce(&base_policy())
        .expect("restore base policy after burst");
    let _ = manager
        .drain_network_events()
        .expect("drain foreign table 218 cleanup");
}

/// Namespace only: this rearranges the uplink and deletes Flux's own objects
/// from outside.
fn network_changes(manager: &mut dataplane::Manager) {
    println!("# the uplink changes underneath");
    // The IPv4 address goes away. Before the daemon has heard anything the
    // capture route is still there, naming a source this device no longer
    // has, and the kernel will not send from an address that is not its
    // own: a selected flow goes nowhere, and in particular not out.
    ip(&["-4", "addr", "flush", "dev", UPLINK]);
    expect_held(PROBE_UID, DST_V4);
    assert!(
        manager.drain_network_events().expect("drain flush"),
        "events were pending"
    );
    manager.sync_network().expect("sync");
    assert!(manager.network_for_test().v4.is_none());
    assert!(
        !manager
            .self_addresses_for_test()
            .contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 7, 2))),
        "flushed address must be pruned from self_addr after reconcile"
    );
    let observed = manager.observed_for_test().expect("dump");
    assert!(!observed.routes.iter().any(|route| {
        route.dst.family() == Family::V4 && matches!(route.verdict, Verdict::Local { .. })
    }));
    // The daemon learned there is no IPv4 uplink, and that changes nothing:
    // a selected flow has no route, as it would have none without Flux. An
    // unselected one is told the same thing by the kernel's own tables.
    expect_blocked(PROBE_UID, DST_V4);
    assert_eq!(
        kernel_answer(OTHER_UID, DST_V4),
        Answer::Refused(libc::ENETUNREACH)
    );
    // IPv6 is a separate family with its own uplink, and is untouched.
    let v6_source = IpAddr::V6(manager.network_for_test().v6.as_ref().unwrap().source);
    expect_tcp_captured(PROBE_UID, DST_V6, v6_source);

    // A new address arrives, as after a handover. The capture route follows.
    ip(&["addr", "add", "100.64.7.3/24", "dev", UPLINK]);
    ip(&[
        "route",
        "add",
        "default",
        "via",
        "100.64.7.1",
        "dev",
        UPLINK,
    ]);
    // Between the network coming back and the daemon reacting, the floor
    // still answers: the new network is not a way round the proxy.
    expect_blocked(PROBE_UID, DST_V4);
    assert!(manager.drain_network_events().expect("drain restore"));
    manager.sync_network().expect("sync");
    let uplink = manager.network_for_test().v4.clone().expect("IPv4 is back");
    assert_eq!(uplink.source, Ipv4Addr::new(100, 64, 7, 3));
    assert!(
        manager
            .self_addresses_for_test()
            .contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 7, 3))),
        "new uplink address must be in self_addr"
    );
    expect_local_service_reachable(IpAddr::V4(uplink.source));
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));

    // 3-step self_addr swap (add new -> reconcile -> destroy vanished-src UDP -> prune old):
    // open BOTH a selected PROBE_UID connected UDP socket AND an unselected
    // OTHER_UID connected UDP socket bound to 100.64.7.3. Removing 100.64.7.3
    // must destroy PROBE_UID's socket before 100.64.7.3 leaves self4 while
    // leaving OTHER_UID's socket completely untouched (W1.2 + P1 #4).
    let (mut udp_ready_r, mut udp_ready_w) = pipe();
    let (mut udp_go_r, mut udp_go_w) = pipe();
    let udp_holder = spawn_as_uid(PROBE_UID, move || {
        let sock = UdpSocket::bind("0.0.0.0:0").expect("bind udp");
        sock.connect(DST_V4).expect("connect udp");
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            sock.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::new(100, 64, 7, 3))
        );
        sock.send(b"ping").expect("send initial udp");
        let mut buf = [0u8; 256];
        let _ = sock.recv(&mut buf).expect("recv initial udp reply");
        udp_ready_w.write_all(b"1").expect("udp ready");
        let mut go = [0u8; 1];
        let _ = udp_go_r.read(&mut go);
        match sock.send(b"after-swap") {
            Ok(_) => "still_alive".to_string(),
            Err(err) => format!("destroyed:{:?}", err.raw_os_error()),
        }
    });
    let (mut other_udp_ready_r, mut other_udp_ready_w) = pipe();
    let (mut other_udp_go_r, mut other_udp_go_w) = pipe();
    let unselected_udp_holder = spawn_as_uid(OTHER_UID, move || {
        let sock = UdpSocket::bind("100.64.7.3:0").expect("bind unselected udp");
        let dst: SocketAddr = DST_V4.parse().unwrap();
        sock.connect(dst).expect("connect unselected udp");
        assert_eq!(
            sock.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::new(100, 64, 7, 3))
        );
        other_udp_ready_w
            .write_all(b"1")
            .expect("unselected udp ready");
        let mut go = [0u8; 1];
        let _ = other_udp_go_r.read(&mut go);
        let err = sock.take_error().expect("SO_ERROR");
        let peer = sock.peer_addr();
        if err.is_none() && peer.as_ref().ok() == Some(&dst) {
            "untouched".to_string()
        } else {
            format!("disturbed:err={err:?}:peer={peer:?}")
        }
    });
    let mut b = [0u8; 1];
    assert_eq!(udp_ready_r.read(&mut b).expect("wait udp ready"), 1);
    assert_eq!(
        other_udp_ready_r
            .read(&mut b)
            .expect("wait unselected udp ready"),
        1
    );

    ip(&["addr", "add", "100.64.8.4/24", "dev", UPLINK]);
    ip(&["addr", "del", "100.64.7.3/24", "dev", UPLINK]);
    ip(&[
        "route",
        "replace",
        "default",
        "via",
        "100.64.8.1",
        "dev",
        UPLINK,
    ]);
    assert!(manager.drain_network_events().expect("drain addr swap"));
    manager.sync_network().expect("sync addr swap");
    udp_go_w.write_all(b"1").expect("release udp holder");
    other_udp_go_w
        .write_all(b"1")
        .expect("release unselected udp holder");
    let udp_after = udp_holder.collect();
    let unselected_udp_after = unselected_udp_holder.collect();
    assert!(
        udp_after.starts_with("destroyed:"),
        "selected connected UDP bound to vanished uplink source must be destroyed before prune: {udp_after}"
    );
    assert_eq!(
        unselected_udp_after, "untouched",
        "unselected UID connected UDP must NOT be destroyed on uplink IP rotation: {unselected_udp_after}"
    );
    let uplink = manager.network_for_test().v4.clone().expect("swapped IPv4");
    assert_eq!(uplink.source, Ipv4Addr::new(100, 64, 8, 4));
    let self_addrs = manager.self_addresses_for_test();
    assert!(self_addrs.contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 8, 4))));
    assert!(!self_addrs.contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 7, 3))));
    expect_local_service_reachable(IpAddr::V4(uplink.source));
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));

    // Fault-injection regression for `needs_prune()` -> `retry_prune_vanished()`:
    // when `sock_diag` fails retryably during uplink IP rotation (`100.64.8.4`
    // -> `100.64.9.5`), the vanished IP MUST stay protected in BPF `self4` with
    // `needs_prune() == true` until a targeted `retry_prune_vanished()` resets
    // selected connected UDP sockets and removes `100.64.8.4` without rewriting
    // the FIB or touching unselected UID sockets.
    let (mut def_ready_r, mut def_ready_w) = pipe();
    let (mut def_go_r, mut def_go_w) = pipe();
    let deferred_udp_holder = spawn_as_uid(PROBE_UID, move || {
        let sock = UdpSocket::bind("0.0.0.0:0").expect("bind deferred udp");
        sock.connect(DST_V4).expect("connect deferred udp");
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            sock.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::new(100, 64, 8, 4))
        );
        sock.send(b"ping").expect("send initial deferred udp");
        let mut buf = [0u8; 256];
        let _ = sock.recv(&mut buf).expect("recv initial deferred udp");
        def_ready_w.write_all(b"1").expect("deferred udp ready");
        let mut go = [0u8; 1];
        let _ = def_go_r.read(&mut go);
        match sock.send(b"after-deferred-prune") {
            Ok(_) => "still_alive".to_string(),
            Err(err) => format!("destroyed:{:?}", err.raw_os_error()),
        }
    });
    let (mut def_other_ready_r, mut def_other_ready_w) = pipe();
    let (mut def_other_go_r, mut def_other_go_w) = pipe();
    let deferred_other_holder = spawn_as_uid(OTHER_UID, move || {
        let sock = UdpSocket::bind("100.64.8.4:0").expect("bind deferred other udp");
        let dst: SocketAddr = DST_V4.parse().unwrap();
        sock.connect(dst).expect("connect deferred other udp");
        def_other_ready_w
            .write_all(b"1")
            .expect("deferred other udp ready");
        let mut go = [0u8; 1];
        let _ = def_other_go_r.read(&mut go);
        let err = sock.take_error().expect("SO_ERROR");
        let peer = sock.peer_addr();
        if err.is_none() && peer.as_ref().ok() == Some(&dst) {
            "untouched".to_string()
        } else {
            format!("disturbed:err={err:?}:peer={peer:?}")
        }
    });
    let mut ready_byte = [0u8; 1];
    assert_eq!(
        def_ready_r
            .read(&mut ready_byte)
            .expect("wait deferred udp ready"),
        1
    );
    assert_eq!(
        def_other_ready_r
            .read(&mut ready_byte)
            .expect("wait deferred other udp ready"),
        1
    );

    manager.inject_prune_diag_error(io::Error::new(
        io::ErrorKind::Interrupted,
        "injected retryable sock_diag dump failure",
    ));
    ip(&["addr", "add", "100.64.9.5/24", "dev", UPLINK]);
    ip(&["addr", "del", "100.64.8.4/24", "dev", UPLINK]);
    ip(&[
        "route",
        "replace",
        "default",
        "via",
        "100.64.9.1",
        "dev",
        UPLINK,
    ]);
    assert!(manager
        .drain_network_events()
        .expect("drain deferred-prune swap"));
    manager.sync_network().expect("sync deferred-prune swap");
    assert!(
        manager.needs_prune(),
        "retryable sock_diag failure must arm needs_prune()"
    );
    let pending_addrs = manager.self_addresses_for_test();
    assert!(pending_addrs.contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 9, 5))));
    assert!(
        pending_addrs.contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 8, 4))),
        "vanished IP must remain protected in BPF self4 while prune is deferred"
    );
    assert!(
        manager
            .status()
            .warnings
            .iter()
            .any(|w| w.starts_with("sock_destroy_incomplete:")),
        "deferred prune must surface sock_destroy_incomplete: {:?}",
        manager.status().warnings
    );

    // A retryable failure during `retry_prune_vanished()` keeps `needs_prune()`
    // armed and leaves `100.64.8.4` protected in BPF `self4`.
    manager.inject_prune_diag_error(io::Error::new(
        io::ErrorKind::Interrupted,
        "injected retryable retry failure",
    ));
    assert!(
        !manager
            .retry_prune_vanished()
            .expect("retryable retry must return Ok(false)"),
        "retryable sock_diag error must keep prune pending"
    );
    assert!(manager.needs_prune());
    assert!(manager
        .self_addresses_for_test()
        .contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 8, 4))));

    // Once `sock_diag` succeeds, `retry_prune_vanished()` resets selected UDP,
    // removes `100.64.8.4` from `self4`, clears `needs_prune()`, and emits no
    // FIB writes (`EventSocket` stays quiet).
    assert!(
        manager
            .retry_prune_vanished()
            .expect("targeted prune retry must succeed"),
        "retry_prune_vanished must return Ok(true) once cleared"
    );
    assert!(!manager.needs_prune());
    assert!(
        !manager
            .status()
            .warnings
            .iter()
            .any(|w| w.starts_with("sock_destroy_incomplete:")),
        "cleared prune must replace sock_destroy_incomplete warning: {:?}",
        manager.status().warnings
    );
    let cleared_addrs = manager.self_addresses_for_test();
    assert!(cleared_addrs.contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 9, 5))));
    assert!(
        !cleared_addrs.contains(&IpAddr::V4(Ipv4Addr::new(100, 64, 8, 4))),
        "vanished IP must be removed from BPF self4 after retry_prune_vanished succeeds"
    );
    assert!(
        !manager
            .drain_network_events()
            .expect("targeted prune must leave EventSocket quiet"),
        "retry_prune_vanished must not trigger a full FIB rewrite"
    );

    def_go_w.write_all(b"1").expect("release deferred udp");
    def_other_go_w
        .write_all(b"1")
        .expect("release deferred other udp");
    let def_udp_after = deferred_udp_holder.collect();
    let def_other_after = deferred_other_holder.collect();
    assert!(
        def_udp_after.starts_with("destroyed:"),
        "selected connected UDP bound to vanished IP must be reset on retry_prune_vanished: {def_udp_after}"
    );
    assert_eq!(
        def_other_after, "untouched",
        "unselected UID connected UDP must stay untouched during retry_prune_vanished: {def_other_after}"
    );
    let uplink = manager.network_for_test().v4.clone().expect("rotated IPv4");
    assert_eq!(uplink.source, Ipv4Addr::new(100, 64, 9, 5));
    expect_local_service_reachable(IpAddr::V4(uplink.source));
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));

    // A foreign flush — what netd does when it restarts — removes every rule
    // above priority 0. Nothing selects the flow until the next event, which
    // the flush itself is, puts them back.
    ip(&["rule", "del", "pref", &UID_RULE_PRIORITY.to_string()]);
    ip(&["rule", "del", "pref", &TRAFFIC_TCP_PRIORITY.to_string()]);
    expect_direct(PROBE_UID, DST_V4);
    assert!(manager.drain_network_events().expect("drain flush"));
    manager.sync_network().expect("sync");
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));
    assert_plan_settled(manager);

    // Someone deletes the anchor. Every capture route goes with it and the
    // floor answers; the next event, which the deletion is, makes a new
    // anchor and hangs the routes on it.
    let before = manager.anchor_ifindex_for_test().expect("anchor");
    ip(&["link", "del", ANCHOR]);
    assert_eq!(if_index(ANCHOR), 0);
    expect_blocked(PROBE_UID, DST_V4);
    expect_blocked(PROBE_UID, DST_V6);
    assert!(manager.drain_network_events().expect("drain anchor del"));
    manager.sync_network().expect("sync");
    let after = manager.anchor_ifindex_for_test().expect("a new anchor");
    assert_ne!(before, after, "a new anchor is a new netdev");
    assert_eq!(if_index(ANCHOR), after);
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));
    expect_tcp_captured(PROBE_UID, DST_V6, v6_source);
    assert_plan_settled(manager);

    // W1.6 regression: someone sets flux0 admin-DOWN (same ifindex, IFF_UP cleared).
    // Linux flushes IPv6 `local dev flux0` routes and rejects `RTM_NEWROUTE` with
    // `ENETDOWN` ("Nexthop device is not up") unless `Anchor::ensure_alive_and_up()`
    // checks `IFF_UP` and brings the anchor UP.
    ip(&["link", "set", ANCHOR, "down"]);
    expect_blocked(PROBE_UID, DST_V6);
    assert!(manager
        .drain_network_events()
        .expect("drain anchor admin down"));
    let reup_outcome = manager
        .sync_network()
        .expect("re-up anchor after admin down");
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));
    expect_tcp_captured(PROBE_UID, DST_V6, v6_source);
    assert_plan_settled(manager);

    // Re-upping `flux0` drains its own kernel-originated (`pid == 0`)
    // `RTM_NEWLINK` and IPv6 `ff00::/8` `RTM_NEWROUTE` synchronously, so
    // neither `SyncOutcome` nor `EventSocket` may report a foreign change;
    // Flux's own RTNL route/rule writes are likewise filtered as self-echoes.
    assert!(
        !reup_outcome.saw_foreign,
        "re-upping flux0 must not report a foreign RTNL notification"
    );
    assert!(
        !manager
            .drain_network_events()
            .expect("EventSocket must stay quiet after flux0 ReUpped"),
        "flux0 ReUpped leaked RTNL events into EventSocket"
    );
    let mut edited = base_policy();
    edited
        .cidrs_v4
        .push(Ipv4Cidr::parse("198.51.100.0/24").unwrap());
    manager.enforce(&edited).expect("write policy edit");
    assert!(
        !manager
            .drain_network_events()
            .expect("self-echo must be quiet"),
        "self-echoed RTNL writes should not trigger a redundant sync"
    );
    manager
        .enforce(&base_policy())
        .expect("restore base policy");
    assert!(
        !manager
            .drain_network_events()
            .expect("self-echo must be quiet"),
        "self-echoed RTNL restore should not trigger a redundant sync"
    );
}

/// The engine dies and another takes its place, as in a crash or a switch of
/// generation. In between nothing is taken out of the kernel: a selected flow
/// is delivered to nobody, and is never anyone else's.
fn the_engine_is_replaced(manager: &mut dataplane::Manager, engine: Engine) -> Engine {
    println!("# the engine is replaced");
    let network = manager.network_for_test().clone();
    let anchor = manager.anchor_ifindex_for_test().expect("anchor");
    let before = manager.counters().expect("counters");
    let rules_and_routes = manager.observed_for_test().expect("dump");
    drop(engine);

    // Its sockets left their slots by themselves. An admitted flow now finds
    // nobody: dropped, counted, and never handed to anything else.
    let mut families = Vec::new();
    if network.v4.is_some() {
        families.push(("v4", DST_V4, "0.0.0.0:0"));
    }
    if network.v6.is_some() {
        families.push(("v6", DST_V6, "[::]:0"));
    }
    println!("  before counters: {before:?}");
    let mut expected_misses = 0;
    let mut details = Vec::new();
    for (family, dst, any) in families {
        expect_held(PROBE_UID, dst);
        expected_misses += 1;

        // Sockets bound to every address of this device, on the very port
        // the next flow is going to: what the ordinary lookup falls back to.
        // A flow admitted for the engine belongs to the engine or to nobody.
        let dst: SocketAddr = dst.parse().unwrap();
        let any: SocketAddr = any.parse().unwrap();

        let bystander = std::net::TcpListener::bind(any).expect("bind a TCP bystander");
        bystander.set_nonblocking(true).expect("nonblocking");
        let tcp_port = bystander.local_addr().unwrap().port();
        let tcp_target = SocketAddr::new(dst.ip(), tcp_port);
        let report = as_uid(PROBE_UID, move || {
            tcp_probe_to(tcp_target, Duration::from_millis(500))
        });
        let tcp_ans = kernel_answer_over(PROBE_UID, TCP, &tcp_target.to_string());
        assert!(
            matches!(bystander.accept(), Err(ref error) if error.kind() == io::ErrorKind::WouldBlock),
            "{family}: an admitted TCP flow was handed to a bystander ({report})"
        );
        expected_misses += 1;

        let bystander = UdpSocket::bind(any).expect("bind a UDP bystander");
        bystander
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        let udp_port = bystander.local_addr().unwrap().port();
        let udp_target = SocketAddr::new(dst.ip(), udp_port);
        let udp_report = as_uid(PROBE_UID, move || {
            let socket = UdpSocket::bind(any).expect("bind");
            match socket.send_to(b"ping", udp_target) {
                Ok(_) => "sent".to_string(),
                Err(error) => format!("unsent {:?}", error.kind()),
            }
        });
        let udp_ans = kernel_answer_over(PROBE_UID, UDP, &udp_target.to_string());
        let mut buffer = [0u8; 16];
        assert!(
            bystander.recv_from(&mut buffer).is_err(),
            "{family}: an admitted datagram was handed to a bystander"
        );
        expected_misses += 1;
        details.push(format!(
            "{family} tcp={tcp_target} report={report:?} ans={tcp_ans:?} udp={udp_target} report={udp_report:?} ans={udp_ans:?}"
        ));
        println!(
            "  uid {PROBE_UID} {family}, bystanders bound (tcp={tcp_port} udp={udp_port}): nothing delivered to them"
        );
    }

    let after = manager.counters().expect("counters");
    println!("  counters: {after:?}");
    assert!(
        after.miss.total() >= before.miss.total() + expected_misses,
        "the misses were not counted: before={before:?} after={after:?} expected_misses={expected_misses} details={details:?}"
    );
    assert_eq!(after.steered.total(), before.steered.total());

    // Nothing in the kernel moved while there was no engine.
    let status = manager.status();
    assert!(status.in_force && status.armed, "{status:?}");
    assert_eq!(manager.anchor_ifindex_for_test(), Some(anchor));
    assert_eq!(if_index(ANCHOR), anchor);
    assert_eq!(manager.observed_for_test().expect("dump"), rules_and_routes);

    // An IPv4 connection attempted now is neither refused nor released: its
    // SYN is dropped here, and the app's own stack sends it again.
    let waiting = network
        .v4
        .is_some()
        .then(|| spawn_as_uid(PROBE_UID, || tcp_probe(DST_V4, Duration::from_secs(8))));
    std::thread::sleep(Duration::from_millis(300));

    // The next generation registers and receives, on the same anchor.
    let engine = Engine::spawn();
    register(manager, &engine);
    if let (Some(waiting), Some(uplink)) = (waiting, &network.v4) {
        let report = waiting.collect();
        let fields: Vec<&str> = report.split(' ').collect();
        assert_eq!(
            fields.len(),
            3,
            "a connection begun without an engine must be carried by the next one: {report}"
        );
        let local: SocketAddr = fields[0].parse().expect("local address");
        assert_eq!(local.ip(), IpAddr::V4(uplink.source));
        assert_eq!(fields[2], DST_V4);
        println!("  uid {PROBE_UID} tcp {DST_V4}: begun without an engine, carried by the next");
    }
    if let Some(uplink) = &network.v4 {
        expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));
        expect_udp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source), 2);
    }
    if let Some(uplink) = &network.v6 {
        expect_tcp_captured(PROBE_UID, DST_V6, IpAddr::V6(uplink.source));
    }

    // Partial SOCKMAP failure on slot 2 (tcp6) must return
    // `listener_register:tcp6:*` and delete earlier slots rather than exposing
    // a half-registered table; re-registering the live engine restores capture.
    let live_clone = find_verified_listeners(
        engine.pid,
        engine.pidfd.as_raw_fd(),
        &Engine::expectations(),
        true,
    )
    .expect("inspect candidate stand-in")
    .into_ready()
    .expect("4/4 candidate listeners");
    let [c_tcp4, c_udp4, _good_tcp6, c_udp6] = live_clone;
    let (bad_tcp6_file, _keep_pipe) = pipe();
    let bad_candidate = [c_tcp4, c_udp4, OwnedFd::from(bad_tcp6_file), c_udp6];
    let err = manager
        .register_listeners(&bad_candidate)
        .expect_err("non-socket fd in slot 2 must fail SOCKMAP update");
    assert!(
        err.code.starts_with("listener_register:tcp6:"),
        "expected slot 2 failure, got: {err}"
    );
    drop(bad_candidate);
    register(manager, &engine);
    if let Some(uplink) = &network.v4 {
        expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));
        expect_udp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source), 1);
    }
    assert_eq!(manager.anchor_ifindex_for_test(), Some(anchor));
    engine
}

/// The one way a policy stops being in force while its daemon lives.
fn withdrawal(manager: &mut dataplane::Manager) {
    println!("# the policy is withdrawn");
    let network = manager.network_for_test().clone();
    // Hold one live captured TCP socket across withdraw() so SOCK_DESTROY runs
    // during teardown; a clean withdrawal must still clear reset_note warnings.
    let (mut ready_r, mut ready_w) = pipe();
    let (mut done_r, mut done_w) = pipe();
    let holder = network.v4.as_ref().map(|_| {
        spawn_as_uid(PROBE_UID, move || {
            let stream =
                TcpStream::connect_timeout(&DST_V4.parse().unwrap(), Duration::from_secs(3))
                    .expect("connect captured tcp before withdraw");
            ready_w.write_all(b"1").expect("ready");
            let mut b = [0u8; 1];
            let _ = done_r.read(&mut b);
            drop(stream);
            "ok".to_string()
        })
    });
    if holder.is_some() {
        let mut b = [0u8; 1];
        assert_eq!(ready_r.read(&mut b).expect("holder ready"), 1);
    }

    manager.withdraw().expect("withdraw");
    done_w.write_all(b"1").expect("release holder");
    drop(done_w);
    if let Some(holder) = holder {
        assert_eq!(holder.collect(), "ok");
    }

    let status = manager.status();
    assert!(!status.in_force && !status.armed, "{status:?}");
    assert!(
        status.warnings.is_empty(),
        "clean withdrawal must clear stale sock_destroy warnings: {:?}",
        status.warnings
    );
    assert_clean("after withdrawal");
    if network.v4.is_some() {
        expect_direct(PROBE_UID, DST_V4);
    }
    if network.v6.is_some() {
        expect_direct(PROBE_UID, DST_V6);
    }
}

/// The daemon is killed with a policy in force. Its capture routes die with
/// it; its rules and its floor do not. What it would have proxied has no
/// route until a daemon is back or someone says "off".
fn a_killed_daemon_leaves_its_floor() {
    println!("# the daemon is killed with a policy in force");
    let (mut ready, mut signal) = pipe();
    let pid = child(|| {
        let listeners = Engine::listeners();
        let mut manager = dataplane::Manager::open().expect("open");
        manager.enforce(&base_policy()).expect("enforce");
        manager
            .register_own_listeners_for_test(listeners.map(|socket| socket.into_raw_fd()))
            .expect("register");
        signal.write_all(b"1").expect("signal");
        loop {
            // SAFETY: waiting to be killed.
            unsafe { libc::pause() };
        }
    });
    let mut byte = [0u8; 1];
    assert_eq!(ready.read(&mut byte).expect("child ready"), 1);

    let mut rtnl = netlink::Rtnl::open().expect("rtnl");
    assert_ne!(if_index(ANCHOR), 0);
    let in_force = rtnl.observed().expect("dump");
    let captures = |observed: &Observed| {
        observed
            .routes
            .iter()
            .any(|route| matches!(route.verdict, Verdict::Local { .. }))
    };
    assert!(captures(&in_force));

    // SAFETY: killing this process's own child.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    reap_any(pid);
    assert_eq!(if_index(ANCHOR), 0, "the anchor died with its holder");
    let left = rtnl.observed().expect("dump");
    assert!(
        !captures(&left),
        "no capture route outlives the daemon: {:?}",
        left.routes
    );
    // Everything that does not hang on the anchor is still there.
    assert_eq!(left.rules, in_force.rules);
    let standing = |observed: &Observed| -> Vec<_> {
        observed
            .routes
            .iter()
            .filter(|route| !matches!(route.verdict, Verdict::Local { .. }))
            .copied()
            .collect()
    };
    assert_eq!(standing(&left), standing(&in_force));
    assert_eq!(
        left.outcome(PROBE_UID, 6, 443, "203.0.113.9".parse().unwrap()),
        Outcome::Blocked
    );

    // And the kernel does what that state says: refused at once, in both
    // families, for the selected UID and what its policy sends to the proxy
    // only — its traffic, and its lookups wherever they are addressed.
    expect_blocked(PROBE_UID, DST_V4);
    expect_blocked(PROBE_UID, DST_V6);
    expect_blocked(PROBE_UID, RESOLVER_V4_BYPASSED);
    expect_direct(PROBE_UID, DST_V4_BYPASSED);
    expect_direct(OTHER_UID, DST_V4);

    // A fresh manager adopts the surviving floor as `Orphaned` instead of
    // starting `Disarmed`, and a failed `enforce()` must not roll it back.
    let mut adopted = dataplane::Manager::open().expect("open adopting manager");
    let adopted_status = adopted.status().clone();
    assert!(
        adopted_status.in_force
            && !adopted_status.armed
            && !adopted_status.coverage_known
            && adopted_status.selected_coverage().is_none(),
        "expected Orphaned adoption status with unknown coverage, got: {adopted_status:?}"
    );
    assert!(adopted.in_force());
    adopted.inject_read_network_error(dataplane::DataplaneError {
        code: "route_query:EIO".to_string(),
        detail: "injected read_network failure while Orphaned".to_string(),
    });
    let err = adopted
        .enforce(&base_policy())
        .expect_err("enforce with injected read_network failure must fail");
    assert_eq!(err.code, "route_query:EIO");
    assert!(
        adopted.status().in_force && !adopted.status().armed,
        "failed enforce from Orphaned must keep floor held: {:?}",
        adopted.status()
    );
    assert_eq!(rtnl.observed().expect("dump after failed enforce"), left);
    expect_blocked(PROBE_UID, DST_V4);
    drop(adopted);

    // "Off" without a daemon: what `stop` and `disable` fall back on.
    let removed = dataplane::sweep().expect("sweep");
    assert_eq!(removed, left.rules.len() + left.routes.len());
    assert_clean("after the sweep");
    expect_direct(PROBE_UID, DST_V4);
    assert_eq!(dataplane::sweep().expect("sweep again"), 0);
}

// --------------------------------------------------------------- assertions

fn expect_tcp_captured(uid: u32, dst: &'static str, source: IpAddr) {
    let report = as_uid(uid, move || tcp_probe(dst, Duration::from_secs(3)));
    let fields: Vec<&str> = report.split(' ').collect();
    assert_eq!(
        fields.len(),
        3,
        "uid {uid} tcp {dst}: not captured ({report})"
    );
    let local: SocketAddr = fields[0].parse().expect("local address");
    assert_eq!(local.ip(), source, "the app's source is the uplink's");
    assert_eq!(
        fields[1], fields[0],
        "the engine sees the app's own address"
    );
    assert_eq!(fields[2], dst, "the engine sees the original destination");
    println!("  uid {uid} tcp {dst}: captured");
}

fn expect_udp_captured(uid: u32, dst: &'static str, source: IpAddr, datagrams: usize) {
    let report = as_uid(uid, move || udp_probe(dst, datagrams));
    let fields: Vec<&str> = report.split(' ').collect();
    assert_eq!(
        fields.len(),
        1 + 2 * datagrams,
        "uid {uid} udp {dst}: not captured ({report})"
    );
    let local: SocketAddr = fields[0].parse().expect("local address");
    assert_eq!(local.ip(), source);
    // Every datagram reaches the listener, including the ones sent while the
    // engine still holds a socket bound to the original destination.
    for reply in fields[1..].chunks(2) {
        assert_eq!(reply, [fields[0], dst]);
    }
    println!("  uid {uid} udp {dst}: captured x{datagrams}");
}

/// Where the kernel itself says a TCP flow of `uid` to `dst` would go.
fn kernel_answer(uid: u32, dst: &str) -> Answer {
    kernel_answer_over(uid, 6, dst)
}

fn kernel_answer_over(uid: u32, transport: u8, dst: &str) -> Answer {
    let dst: SocketAddr = dst.parse().unwrap();
    netlink::Rtnl::open()
        .and_then(|mut rtnl| rtnl.answer_for_test(dst.ip(), uid, transport, dst.port()))
        .expect("route query")
}

/// Flux is not on this flow's path. It reaches no engine, and the kernel's
/// answer for it is neither delivery on this device nor Flux's floor: it is
/// whatever the tables that are not Flux's say.
fn expect_direct(uid: u32, dst: &'static str) {
    let report = as_uid(uid, move || tcp_probe(dst, Duration::from_millis(500)));
    assert!(
        report.starts_with("unreachable"),
        "uid {uid} tcp {dst} must not reach the engine: {report}"
    );
    let answer = kernel_answer(uid, dst);
    assert!(
        !matches!(
            answer,
            Answer::Local(_) | Answer::Refused(libc::EHOSTUNREACH)
        ),
        "uid {uid} tcp {dst} must be left to the system: {answer:?}"
    );
    println!("  uid {uid} tcp {dst}: direct");
}

/// The flow is delivered on this device and finds no engine. It goes nowhere
/// else: the kernel's answer is still "here".
fn expect_held(uid: u32, dst: &'static str) {
    let report = as_uid(uid, move || tcp_probe(dst, Duration::from_millis(500)));
    assert_ne!(
        report, "unreachable PermissionDenied",
        "uid {uid} tcp {dst} was rejected with EPERM before sk_lookup — is Android Doze (FIREWALL_CHAIN_DOZABLE) active?"
    );
    assert!(
        report.starts_with("unreachable"),
        "uid {uid} tcp {dst} must reach nobody: {report}"
    );
    let answer = kernel_answer(uid, dst);
    assert!(
        matches!(answer, Answer::Local(_)),
        "uid {uid} tcp {dst} must still be delivered here: {answer:?}"
    );
    println!("  uid {uid} tcp {dst}: held");
}

/// The flow has no route, and is told so at once: the floor.
fn expect_blocked(uid: u32, dst: &'static str) {
    let started = Instant::now();
    let report = as_uid(uid, move || tcp_probe(dst, Duration::from_secs(3)));
    let took = started.elapsed();
    assert_eq!(
        report, "unreachable HostUnreachable",
        "uid {uid} tcp {dst} must have no route"
    );
    assert!(
        took < Duration::from_secs(1),
        "uid {uid} tcp {dst}: refused only after {took:?}"
    );
    assert_eq!(
        kernel_answer(uid, dst),
        Answer::Refused(libc::EHOSTUNREACH),
        "uid {uid} tcp {dst}"
    );
    // A datagram socket asks for a route when it connects, and is told the
    // same.
    let report = as_uid(uid, move || udp_probe(dst, 1));
    assert_eq!(
        report, "unreachable HostUnreachable",
        "uid {uid} udp {dst} must have no route"
    );
    println!("  uid {uid} tcp+udp {dst}: no route");
}

/// A listener on one of this device's own addresses is found by the ordinary
/// lookup, from the selected UID, while its flows are being captured.
fn expect_local_service_reachable(address: IpAddr) {
    let listener = std::net::TcpListener::bind(SocketAddr::new(address, 0)).expect("bind own");
    let target = listener.local_addr().unwrap();
    let report = as_uid(PROBE_UID, move || {
        match TcpStream::connect_timeout(&target, Duration::from_secs(2)) {
            Ok(_) => "connected".to_string(),
            Err(error) => format!("failed {error}"),
        }
    });
    assert_eq!(report, "connected", "own address {target}");
    let (_, peer) = listener.accept().expect("the listener itself accepted");
    assert_eq!(peer.ip(), address);
    // The address is this device's own; the record does not need its value.
    println!(
        "  uid {PROBE_UID} tcp <own address>:{}: local, not steered",
        target.port()
    );
}

/// Nothing carries Flux's tag but its two tables and the rules that point at
/// them, each kind at its own priority.
fn assert_plan_settled(manager: &mut dataplane::Manager) {
    let observed = manager.observed_for_test().expect("dump");
    let mut tables: Vec<u32> = observed.routes.iter().map(|route| route.table).collect();
    tables.sort();
    tables.dedup();
    assert_eq!(tables, [TABLE, LOOKUP_TABLE], "two tables");
    assert!(
        observed.rules.iter().all(|rule| match rule.priority {
            UID_RULE_PRIORITY => {
                rule.action == RuleAction::Goto(LOOKUP_TCP_PRIORITY)
                    && rule.uids.is_some()
                    && rule.transport.is_none()
                    && rule.dport.is_none()
            }
            SKIP_RULE_PRIORITY => {
                rule.action == RuleAction::Goto(END_RULE_PRIORITY)
                    && rule.uids.is_none()
                    && rule.transport.is_none()
                    && rule.dport.is_none()
            }
            LOOKUP_TCP_PRIORITY => {
                rule.action == RuleAction::ToTable(LOOKUP_TABLE)
                    && rule.table() == Some(LOOKUP_TABLE)
                    && rule.uids.is_none()
                    && rule.transport == Some(TCP)
                    && rule
                        .dport
                        .is_some_and(|ports| (ports.first, ports.last) == (DNS_PORT, DNS_PORT))
            }
            LOOKUP_UDP_PRIORITY => {
                rule.action == RuleAction::ToTable(LOOKUP_TABLE)
                    && rule.table() == Some(LOOKUP_TABLE)
                    && rule.uids.is_none()
                    && rule.transport == Some(UDP)
                    && rule
                        .dport
                        .is_some_and(|ports| (ports.first, ports.last) == (DNS_PORT, DNS_PORT))
            }
            TRAFFIC_TCP_PRIORITY => {
                rule.action == RuleAction::ToTable(TABLE)
                    && rule.table() == Some(TABLE)
                    && rule.uids.is_none()
                    && rule.transport == Some(TCP)
                    && rule.dport.is_none()
            }
            TRAFFIC_UDP_PRIORITY => {
                rule.action == RuleAction::ToTable(TABLE)
                    && rule.table() == Some(TABLE)
                    && rule.uids.is_none()
                    && rule.transport == Some(UDP)
                    && rule.dport.is_none()
            }
            END_RULE_PRIORITY => {
                rule.action == RuleAction::Nop
                    && rule.uids.is_none()
                    && rule.transport.is_none()
                    && rule.dport.is_none()
            }
            _ => false,
        }),
        "unexpected dispatcher rule: {:?}",
        observed.rules
    );
}

fn assert_clean(when: &str) {
    let dump = netlink::Rtnl::open()
        .and_then(|mut rtnl| rtnl.observed_with_foreign())
        .expect("dump");
    assert_eq!(
        dump.observed,
        Observed::default(),
        "{when}: tagged objects remain"
    );
    assert!(
        dump.foreign_rules.is_empty(),
        "{when}: {} foreign tagged rule(s) remain",
        dump.foreign_rules.len()
    );
    assert_eq!(if_index(ANCHOR), 0, "{when}: the anchor exists");
}

fn if_index(name: &str) -> u32 {
    let name = std::ffi::CString::new(name).unwrap();
    // SAFETY: a valid NUL-terminated name.
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

// -------------------------------------------------------------------- apps

/// Forks. The child runs `body` and exits; it never returns into the caller,
/// so a panic there cannot unwind into a second copy of the suite.
fn child(body: impl FnOnce()) -> i32 {
    // SAFETY: this process is single-threaded.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
        // SAFETY: leaving the child without running the parent's destructors.
        unsafe { libc::_exit(if outcome.is_ok() { 0 } else { 101 }) };
    }
    pid
}

fn wait_child(pid: i32) -> io::Result<libc::c_int> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: reaping this process's own child.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc >= 0 {
            return Ok(status);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn reap(pid: i32) {
    let status = wait_child(pid).unwrap_or_else(|e| panic!("waitpid({pid}): {e}"));
    if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        assert_eq!(
            code, 0,
            "child {pid} exited with status {code} (raw {status:#x})"
        );
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        panic!("child {pid} killed by signal {sig} (raw {status:#x})");
    } else {
        panic!("child {pid} ended unexpectedly (raw status {status:#x})");
    }
}

fn reap_any(pid: i32) {
    let _ = wait_child(pid);
}

fn drop_to_uid(uid: u32) {
    // SAFETY: clearing supplementary groups and dropping GID/UID to an
    // unprivileged identity in a freshly forked child process.
    unsafe {
        assert_eq!(
            libc::syscall(libc::SYS_setgroups, 0usize, std::ptr::null::<libc::gid_t>()),
            0,
            "setgroups(0, null): {}",
            io::Error::last_os_error()
        );
        assert_eq!(
            libc::setresgid(uid, uid, uid),
            0,
            "setresgid({uid}): {}",
            io::Error::last_os_error()
        );
        assert_eq!(
            libc::setresuid(uid, uid, uid),
            0,
            "setresuid({uid}): {}",
            io::Error::last_os_error()
        );
    }
}

/// A pipe as (read end, write end).
fn pipe() -> (File, File) {
    let mut ends = [0; 2];
    // SAFETY: `ends` is a two-element array for pipe2 to fill; each
    // descriptor is owned by exactly one File.
    unsafe {
        assert_eq!(libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC), 0);
        (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1]))
    }
}

/// A child that has taken a UID and is doing its work.
struct Working {
    pid: i32,
    reader: File,
    reaped: bool,
}

impl Working {
    /// Waits for the child and returns what it reported.
    fn collect(mut self) -> String {
        let mut report = String::new();
        self.reader
            .read_to_string(&mut report)
            .expect("read report");
        self.reaped = true;
        reap(self.pid);
        report
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        if !self.reaped {
            // SAFETY: signalling this process's own uncollected child on drop.
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
            reap_any(self.pid);
            self.reaped = true;
        }
    }
}

/// Starts `work` in a child process that has taken `uid`. A socket's UID is
/// fixed when it is created, so the identity has to be taken first.
fn spawn_as_uid(uid: u32, work: impl FnOnce() -> String) -> Working {
    let (reader, mut writer) = pipe();
    let pid = child(|| {
        if uid != 0 {
            drop_to_uid(uid);
        }
        let report = work();
        writer.write_all(report.as_bytes()).expect("report");
    });
    drop(writer);
    Working {
        pid,
        reader,
        reaped: false,
    }
}

/// Runs `work` in a child process that has taken `uid`, and returns what it
/// reports.
fn as_uid(uid: u32, work: impl FnOnce() -> String) -> String {
    spawn_as_uid(uid, work).collect()
}

/// Connects and returns `"<own address> <what the engine said>"`, or why not.
fn tcp_probe(dst: &str, timeout: Duration) -> String {
    tcp_probe_to(dst.parse().unwrap(), timeout)
}

fn tcp_probe_to(dst: SocketAddr, timeout: Duration) -> String {
    let stream = match TcpStream::connect_timeout(&dst, timeout) {
        Ok(stream) => stream,
        Err(error) => return format!("unreachable {:?}", error.kind()),
    };
    stream.set_read_timeout(Some(timeout)).unwrap();
    let local = stream.local_addr().unwrap();
    let mut line = String::new();
    match BufReader::new(&stream).read_line(&mut line) {
        Ok(read) if read > 0 => format!("{local} {}", line.trim()),
        other => format!("unreachable silent {other:?}"),
    }
}

/// Connects via an explicit dual-stack `AF_INET6` (`IPV6_V6ONLY = 0`) socket.
fn tcp_v4_mapped_probe(dst: SocketAddr, timeout: Duration) -> String {
    // SAFETY: plain socket(2); owned immediately by `OwnedFd`.
    let raw = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return format!("unreachable socket {:?}", io::Error::last_os_error().kind());
    }
    // SAFETY: fresh descriptor owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let off: libc::c_int = 0;
    // SAFETY: `off` is a valid `c_int` for `IPV6_V6ONLY`.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&off as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "IPV6_V6ONLY=0: {}", io::Error::last_os_error());
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `tv` is a valid `timeval` for `SO_SNDTIMEO`.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_SNDTIMEO: {}", io::Error::last_os_error());
    let (storage, len) = to_sockaddr(dst);
    // SAFETY: `storage` holds a valid `sockaddr_in6` of `len` bytes.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&storage as *const libc::sockaddr_storage).cast(),
            len,
        )
    };
    if rc < 0 {
        return format!("unreachable {:?}", io::Error::last_os_error().kind());
    }
    // SAFETY: connected TCP socket; transferring ownership into `TcpStream`.
    let stream = unsafe { TcpStream::from_raw_fd(fd.into_raw_fd()) };
    stream.set_read_timeout(Some(timeout)).unwrap();
    let local = stream.local_addr().unwrap();
    let mut line = String::new();
    match BufReader::new(&stream).read_line(&mut line) {
        Ok(read) if read > 0 => format!("{local} {}", line.trim()),
        other => format!("unreachable silent {other:?}"),
    }
}

fn tcp_socket_state(fd: RawFd) -> u8 {
    let mut info = [0u8; 256];
    let mut len = info.len() as libc::socklen_t;
    // SAFETY: `info` is writable for `len` bytes; `tcpi_state` is byte 0 of `struct tcp_info`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "TCP_INFO: {}", io::Error::last_os_error());
    assert!(len >= 1);
    info[0]
}

fn socket_so_error(fd: RawFd) -> libc::c_int {
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `err` is writable for `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut err as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "SO_ERROR: {}", io::Error::last_os_error());
    err
}

/// Inserts an IPv4 `RTM_NEWRULE` carrying `FRA_PROTOCOL = OWNER` (202),
/// `FIB_RULE_INVERT`, and `FRA_FWMARK = 0x202` into an empty table (217) at
/// priority 8989 using raw netlink (no `iproute2` flag dependency).
fn inject_foreign_proto_rule() {
    const FRA_PRIORITY: u16 = 6;
    const FRA_FWMARK: u16 = 10;
    const FRA_TABLE: u16 = 15;
    const FRA_PROTOCOL: u16 = 21;
    const FR_ACT_TO_TBL: u8 = 1;
    const FIB_RULE_INVERT: u32 = 0x0000_0002;
    const NLMSG_ERROR: u16 = 2;
    const RTM_NEWRULE: u16 = 32;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_ACK: u16 = 0x0004;
    const NLM_F_EXCL: u16 = 0x0200;
    const NLM_F_CREATE: u16 = 0x0400;

    let mut msg = Vec::with_capacity(64);
    // nlmsghdr (16 bytes); nlmsg_len patched below.
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&RTM_NEWRULE.to_ne_bytes());
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    // fib_rule_hdr (12 bytes).
    msg.extend_from_slice(&[libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL]);
    msg.extend_from_slice(&FIB_RULE_INVERT.to_ne_bytes());
    // u32 attributes (8 bytes each).
    for (kind, value) in [
        (FRA_PRIORITY, 8_989u32),
        (FRA_FWMARK, 0x202u32),
        (FRA_TABLE, 217u32),
    ] {
        msg.extend_from_slice(&8u16.to_ne_bytes());
        msg.extend_from_slice(&kind.to_ne_bytes());
        msg.extend_from_slice(&value.to_ne_bytes());
    }
    // u8 attribute padded to 4-byte boundary (8 bytes).
    msg.extend_from_slice(&5u16.to_ne_bytes());
    msg.extend_from_slice(&FRA_PROTOCOL.to_ne_bytes());
    msg.extend_from_slice(&[OWNER, 0, 0, 0]);
    let total_len = msg.len() as u32;
    msg[..4].copy_from_slice(&total_len.to_ne_bytes());

    // SAFETY: plain netlink socket(2); owned immediately by `OwnedFd`.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    assert!(raw >= 0, "netlink socket: {}", io::Error::last_os_error());
    // SAFETY: fresh descriptor owned by nothing else.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `msg` is live for `msg.len()` bytes.
    let sent = unsafe { libc::send(sock.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
    assert_eq!(sent as usize, msg.len(), "netlink send failed");
    let mut ack = [0u8; 256];
    // SAFETY: `ack` is writable for `ack.len()` bytes.
    let recvd = unsafe { libc::recv(sock.as_raw_fd(), ack.as_mut_ptr().cast(), ack.len(), 0) };
    assert!(recvd >= 20, "short netlink ack: {recvd}");
    let nlmsg_type = u16::from_ne_bytes([ack[4], ack[5]]);
    let err = i32::from_ne_bytes([ack[16], ack[17], ack[18], ack[19]]);
    assert_eq!(nlmsg_type, NLMSG_ERROR);
    assert_eq!(err, 0, "inject_foreign_proto_rule kernel error: {err}");
}

/// Sends `datagrams` on one socket and returns `"<own address>"` followed by
/// each reply.
fn udp_probe(dst: &str, datagrams: usize) -> String {
    let dst: SocketAddr = dst.parse().unwrap();
    let any: SocketAddr = if dst.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(any).unwrap();
    if let Err(error) = socket.connect(dst) {
        return format!("unreachable {:?}", error.kind());
    }
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut report = socket.local_addr().unwrap().to_string();
    let mut buffer = [0u8; 512];
    for _ in 0..datagrams {
        if socket.send(b"ping").is_err() {
            return "unreachable send".to_string();
        }
        match socket.recv(&mut buffer) {
            Ok(read) => {
                report.push(' ');
                report.push_str(&String::from_utf8_lossy(&buffer[..read]));
            }
            Err(error) => return format!("unreachable {:?}", error.kind()),
        }
    }
    report
}

// ------------------------------------------------------------------ engine

/// A stand-in for sing-box's four tproxy inbounds, in its own process.
struct Engine {
    pid: i32,
    pidfd: OwnedFd,
}

impl Drop for Engine {
    /// Killed and reaped: when this returns its sockets are closed, so they
    /// have left the steering map and their ports are free again.
    fn drop(&mut self) {
        // SAFETY: signalling this process's own child.
        unsafe { libc::kill(self.pid, libc::SIGKILL) };
        reap_any(self.pid);
    }
}

impl Engine {
    fn expectations() -> [SocketExpectation; 4] {
        [
            SocketExpectation {
                protocol: libc::IPPROTO_TCP as u8,
                addr: IpAddr::V4(LISTEN_V4),
                port: PORT_V4,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_UDP as u8,
                addr: IpAddr::V4(LISTEN_V4),
                port: PORT_V4,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_TCP as u8,
                addr: IpAddr::V6(LISTEN_V6),
                port: PORT_V6,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_UDP as u8,
                addr: IpAddr::V6(LISTEN_V6),
                port: PORT_V6,
            },
        ]
    }

    /// The four transparent listeners, in slot order: tcp4, udp4, tcp6, udp6.
    fn listeners() -> [OwnedFd; 4] {
        let v4 = SocketAddr::new(IpAddr::V4(LISTEN_V4), PORT_V4);
        let v6 = SocketAddr::new(IpAddr::V6(LISTEN_V6), PORT_V6);
        [
            transparent(v4, libc::SOCK_STREAM),
            transparent(v4, libc::SOCK_DGRAM),
            transparent(v6, libc::SOCK_STREAM),
            transparent(v6, libc::SOCK_DGRAM),
        ]
    }

    fn spawn() -> Self {
        let listeners = Self::listeners();
        let pid = child(|| {
            close_inherited(&listeners);
            serve(&listeners)
        });
        drop(listeners);
        // SAFETY: raw pidfd_open(2) on this process's own child.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0usize) };
        assert!(pidfd >= 0, "pidfd_open: {}", io::Error::last_os_error());
        Self {
            pid,
            // SAFETY: just returned by the kernel and owned by nothing else.
            pidfd: unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) },
        }
    }
}

/// Closes everything a forked engine inherited except its listeners and the
/// standard three.
///
/// A fork copies every descriptor the suite had open — the anchor and the
/// steering link among them — and a copy keeps the object alive after the
/// daemon lets go of it. The real engine is exec'd and inherits none of
/// them, so neither may this one.
fn close_inherited(keep: &[OwnedFd; 4]) {
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return;
    };
    let open: Vec<RawFd> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    for fd in open {
        if fd > 2 && !keep.iter().any(|kept| kept.as_raw_fd() == fd) {
            // SAFETY: this child uses nothing but its listeners and the
            // standard three; a number that is no longer open is harmless.
            unsafe { libc::close(fd) };
        }
    }
}

/// The engine's whole life: answer every flow with where it came from and
/// where it was going.
fn serve(listeners: &[OwnedFd; 4]) -> ! {
    // The last write-back socket stays open on purpose: it is bound to an
    // original destination, exactly where the next datagram of that flow is
    // addressed, and the listener must still be the one that receives it.
    let mut write_back: Vec<UdpSocket> = Vec::new();
    loop {
        let mut fds = [0, 1, 2, 3].map(|index: usize| libc::pollfd {
            fd: listeners[index].as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: four initialised pollfds.
        if unsafe { libc::poll(fds.as_mut_ptr(), 4, -1) } < 0 {
            continue;
        }
        for (index, ready) in fds.iter().enumerate() {
            if ready.revents & libc::POLLIN == 0 {
                continue;
            }
            if index % 2 == 0 {
                serve_tcp(ready.fd);
            } else if let Some(socket) = serve_udp(ready.fd) {
                write_back.clear();
                write_back.push(socket);
            }
        }
    }
}

fn serve_tcp(listener: RawFd) {
    // SAFETY: accept4 on a listening socket; the result is owned at once.
    let accepted = unsafe {
        libc::accept4(
            listener,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if accepted < 0 {
        return;
    }
    // SAFETY: a fresh connected socket nothing else owns.
    let mut stream = unsafe { TcpStream::from_raw_fd(accepted) };
    if let (Ok(peer), Ok(local)) = (stream.peer_addr(), stream.local_addr()) {
        let _ = writeln!(stream, "{peer} {local}");
    }
}

fn serve_udp(listener: RawFd) -> Option<UdpSocket> {
    let mut payload = [0u8; 512];
    let mut control = [0u8; 256];
    // SAFETY: all-zero is a valid sockaddr_storage and msghdr to fill in.
    let mut source: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: see above.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&mut source as *mut libc::sockaddr_storage).cast();
    message.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len() as _;
    // SAFETY: every pointer in `message` refers to a live buffer of the
    // stated length.
    if unsafe { libc::recvmsg(listener, &mut message, 0) } < 0 {
        return None;
    }
    let source = from_sockaddr(&source)?;

    let mut original = None;
    // SAFETY: the CMSG_* macros walk the control buffer recvmsg just filled,
    // bounded by msg_controllen.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let (level, kind) = ((*header).cmsg_level, (*header).cmsg_type);
            if (level, kind) == (libc::IPPROTO_IP, IP_RECVORIGDSTADDR)
                || (level, kind) == (libc::IPPROTO_IPV6, IPV6_RECVORIGDSTADDR)
            {
                let mut storage: libc::sockaddr_storage = std::mem::zeroed();
                let length = if level == libc::IPPROTO_IP {
                    std::mem::size_of::<libc::sockaddr_in>()
                } else {
                    std::mem::size_of::<libc::sockaddr_in6>()
                };
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(header),
                    (&mut storage as *mut libc::sockaddr_storage).cast::<u8>(),
                    length,
                );
                original = from_sockaddr(&storage);
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    let original = original?;

    // Reply from the address the app thinks it is talking to.
    let reply = try_transparent(original, libc::SOCK_DGRAM).ok()?;
    // SAFETY: a bound datagram socket; ownership moves into the UdpSocket.
    let reply = unsafe { UdpSocket::from_raw_fd(reply.into_raw_fd()) };
    let _ = reply.send_to(format!("{source} {original}").as_bytes(), source);
    Some(reply)
}

/// A socket of `kind` that may be bound to an address this device does not
/// have, bound to `address`, and listening if it is a stream socket.
fn transparent(address: SocketAddr, kind: libc::c_int) -> OwnedFd {
    try_transparent(address, kind).unwrap_or_else(|error| panic!("listener {address}: {error}"))
}

fn try_transparent(address: SocketAddr, kind: libc::c_int) -> io::Result<OwnedFd> {
    let family = if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    // SAFETY: plain socket(2); the descriptor is owned at once.
    let raw = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just returned by the kernel and owned by nothing else.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let set = |level: libc::c_int, option: libc::c_int| {
        let on: libc::c_int = 1;
        // SAFETY: `on` is a live c_int of the stated size.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    set(libc::SOL_SOCKET, libc::SO_REUSEADDR)?;
    if address.is_ipv4() {
        set(libc::IPPROTO_IP, IP_TRANSPARENT)?;
        if kind == libc::SOCK_DGRAM {
            set(libc::IPPROTO_IP, IP_RECVORIGDSTADDR)?;
        }
    } else {
        set(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)?;
        set(libc::IPPROTO_IPV6, IPV6_TRANSPARENT)?;
        if kind == libc::SOCK_DGRAM {
            set(libc::IPPROTO_IPV6, IPV6_RECVORIGDSTADDR)?;
        }
    }
    let (storage, length) = to_sockaddr(address);
    // SAFETY: `storage` holds a sockaddr of `length` bytes for this family.
    let rc = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&storage as *const libc::sockaddr_storage).cast(),
            length,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: listen(2) on a bound stream socket.
    if kind == libc::SOCK_STREAM && unsafe { libc::listen(socket.as_raw_fd(), 64) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

fn to_sockaddr(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: all-zero is a valid sockaddr_storage.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match address {
        SocketAddr::V4(v4) => {
            // SAFETY: sockaddr_storage is large and aligned enough for a
            // sockaddr_in.
            let raw = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            raw.sin_family = libc::AF_INET as libc::sa_family_t;
            raw.sin_port = v4.port().to_be();
            raw.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            // SAFETY: as above, for a sockaddr_in6.
            let raw = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            raw.sin6_port = v6.port().to_be();
            raw.sin6_addr.s6_addr = v6.ip().octets();
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

fn from_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says this storage holds a sockaddr_in.
            let raw = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(raw.sin_addr.s_addr.to_ne_bytes())),
                u16::from_be(raw.sin_port),
            ))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this storage holds a sockaddr_in6.
            let raw = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(raw.sin6_addr.s6_addr)),
                u16::from_be(raw.sin6_port),
            ))
        }
        _ => None,
    }
}

// ------------------------------------------------------------------- netns

const UPLINK: &str = "fluxup0";

/// Moves this process into a network namespace of its own and gives it a
/// dual-stack uplink that leads nowhere.
fn enter_fresh_netns() {
    // SAFETY: unshare(2) with a namespace flag; affects only this process.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(rc, 0, "unshare: {}", io::Error::last_os_error());
    ip(&["link", "set", "lo", "up"]);
    ip(&["link", "add", UPLINK, "type", "dummy"]);
    ip(&["addr", "add", "100.64.7.2/24", "dev", UPLINK]);
    ip(&[
        "-6",
        "addr",
        "add",
        "2001:db8:7::2/64",
        "dev",
        UPLINK,
        "nodad",
    ]);
    ip(&["link", "set", UPLINK, "up"]);
    ip(&[
        "route",
        "add",
        "default",
        "via",
        "100.64.7.1",
        "dev",
        UPLINK,
    ]);
    ip(&[
        "-6",
        "route",
        "add",
        "default",
        "via",
        "2001:db8:7::1",
        "dev",
        UPLINK,
    ]);
}

fn ip(arguments: &[&str]) {
    let status = Command::new("ip").args(arguments).status().expect("run ip");
    assert!(status.success(), "ip {arguments:?} failed");
}
