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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::process::{self, Command};
use std::time::{Duration, Instant};

use flux_core::admission::{
    Family, Observed, Outcome, Policy, Prefix, UidRange, Verdict, ANCHOR, ANSWER_METRIC,
    FLOOR_METRIC, LOOKUP_RULE_PRIORITY, LOOKUP_TABLE, RULE_PRIORITY, TABLE,
};
use flux_core::cidr::{Ipv4Cidr, Ipv6Cidr};
use flux_core::config::ListMode;
use flux_core::engine_config::{LISTEN_V4, LISTEN_V6};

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

/// Roughly the size of the `chnroute` IPv4 list (§1.6.1).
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
        nlm_f_dump_intr_drains_without_ebusy();
        non_transparent_decoy_listener_rejected();
        // Drain foreign `ip route` table-219 mutations emitted by
        // `nlm_f_dump_intr_drains_without_ebusy()` while `manager` still has
        // no policy, so cold-start `in_force_before_any_engine` starts with a
        // quiet `EventSocket`.
        let _ = manager
            .on_network_event()
            .expect("drain pre-cold-start test mutations");
    }

    in_force_before_any_engine(&mut manager);
    let engine = Engine::spawn();
    capture_and_boundaries(&mut manager, &engine);
    if netns {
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
    drop(manager);
    drop(engine);

    a_killed_daemon_leaves_its_floor();
    assert_clean("after the suite");
    println!("PLANE_OK");
}

// ---------------------------------------------------------------- scenarios

fn base_policy() -> Policy {
    Policy {
        uid_ranges: vec![UidRange::single(PROBE_UID)],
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
        // SAFETY: drop root + capabilities in this child so `BPF_MAP_CREATE`
        // fails with `EPERM` (`bpf_denied`) while `Rtnl::open()` still works.
        let rc = unsafe { libc::setresuid(OTHER_UID, OTHER_UID, OTHER_UID) };
        assert_eq!(rc, 0);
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
    let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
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
        // SAFETY: drop to PROBE_UID so the socket is captured by policy.
        unsafe {
            assert_eq!(libc::setgid(PROBE_UID), 0);
            assert_eq!(libc::setuid(PROBE_UID), 0);
        }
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
    if warnings_after_withdraw
        .iter()
        .any(|w| w.starts_with("sock_destroy: destroyed="))
    {
        assert!(
            outcome.starts_with("send_err:") || outcome.starts_with("recv_err:"),
            "destroyed connected UDP must error instead of staying alive: {outcome}"
        );
    } else {
        println!("  note: kernel reported no UDP SOCK_DESTROY count (likely CONFIG_INET_DIAG_DESTROY disabled for UDP)");
    }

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
            .on_network_event()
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

    // What the kernel holds is exactly the plan: one range, selected for
    // each of its two questions, per transport and family.
    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(observed.rules.len(), 8, "{:?}", observed.rules);
    assert!(observed
        .rules
        .iter()
        .all(|rule| rule
            .uids
            .is_some_and(|range| (range.first, range.last) == (PROBE_UID, PROBE_UID))));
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
    manager.enforce(&policy).expect("grow selection");
    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(observed.rules.len(), 8, "one range: {:?}", observed.rules);
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    expect_tcp_captured(OTHER_UID, DST_V4, source);

    // The first leaves.
    policy.uid_ranges = vec![UidRange::single(OTHER_UID)];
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
/// excluded captive-portal UIDs in just 4 canonical ranges (32 total rules).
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
    manager.enforce(&policy).expect("enforce multi-user ranges");

    let status = manager.status();
    assert_eq!(status.uid_ranges, 4, "{status:?}");
    assert_eq!(status.selected, 19_998, "{status:?}");
    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(observed.rules.len(), 32, "{:?}", observed.rules);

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
            .on_network_event()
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
        !manager.on_network_event().expect("self-echo must be quiet"),
        "the echo of the daemon's own writes triggered a redundant reconciliation"
    );

    // P1 #2 regression: if a foreign RTNL notification is queued before/during
    // a large (> ECHO_DRAIN_STRIDE) write burst of non-adjacent /24s, mid-burst
    // self-echo draining must NOT swallow it — `on_network_event()` must still
    // report `true`.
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
    manager
        .enforce(&burst)
        .expect("enforce burst over foreign event");
    assert!(
        manager
            .on_network_event()
            .expect("foreign RTNL event drained mid-burst must not be swallowed"),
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
        .on_network_event()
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
        manager.on_network_event().expect("sync"),
        "events were pending"
    );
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
    assert!(manager.on_network_event().expect("sync"));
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
    assert!(manager.on_network_event().expect("sync addr swap"));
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

    // A foreign flush — what netd does when it restarts — removes every rule
    // above priority 0. Nothing selects the flow until the next event, which
    // the flush itself is, puts them back.
    ip(&["rule", "del", "pref", &RULE_PRIORITY.to_string()]);
    ip(&["rule", "del", "pref", &RULE_PRIORITY.to_string()]);
    expect_direct(PROBE_UID, DST_V4);
    assert!(manager.on_network_event().expect("sync"));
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
    assert!(manager.on_network_event().expect("sync"));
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
        .on_network_event()
        .expect("re-up anchor after admin down"));
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));
    expect_tcp_captured(PROBE_UID, DST_V6, v6_source);
    assert_plan_settled(manager);

    // Drain the kernel-originated (`pid == 0`) RTM_NEWLINK emitted by SIOCSIFFLAGS
    // bringing flux0 back UP, then verify that Flux's own RTNL route/rule writes
    // are filtered as self-echoes instead of triggering a redundant sync (W1.7).
    let _ = manager
        .on_network_event()
        .expect("drain flux0 SIOCSIFFLAGS");
    let mut edited = base_policy();
    edited
        .cidrs_v4
        .push(Ipv4Cidr::parse("198.51.100.0/24").unwrap());
    manager.enforce(&edited).expect("write policy edit");
    assert!(
        !manager.on_network_event().expect("self-echo must be quiet"),
        "self-echoed RTNL writes should not trigger a redundant sync"
    );
    manager
        .enforce(&base_policy())
        .expect("restore base policy");
    assert!(
        !manager.on_network_event().expect("self-echo must be quiet"),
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
    let mut expected_misses = 0;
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
        let target = SocketAddr::new(dst.ip(), bystander.local_addr().unwrap().port());
        let report = as_uid(PROBE_UID, move || {
            tcp_probe_to(target, Duration::from_millis(500))
        });
        assert!(
            matches!(bystander.accept(), Err(ref error) if error.kind() == io::ErrorKind::WouldBlock),
            "{family}: an admitted TCP flow was handed to a bystander ({report})"
        );
        expected_misses += 1;

        let bystander = UdpSocket::bind(any).expect("bind a UDP bystander");
        bystander
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        let target = SocketAddr::new(dst.ip(), bystander.local_addr().unwrap().port());
        as_uid(PROBE_UID, move || {
            let socket = UdpSocket::bind(any).expect("bind");
            match socket.send_to(b"ping", target) {
                Ok(_) => "sent".to_string(),
                Err(error) => format!("unsent {:?}", error.kind()),
            }
        });
        let mut buffer = [0u8; 16];
        assert!(
            bystander.recv_from(&mut buffer).is_err(),
            "{family}: an admitted datagram was handed to a bystander"
        );
        expected_misses += 1;
        println!(
            "  uid {PROBE_UID} {family}, bystanders bound to the port: nothing delivered to them"
        );
    }

    let after = manager.counters().expect("counters");
    println!("  counters: {after:?}");
    assert!(
        after.miss.total() >= before.miss.total() + expected_misses,
        "the misses were not counted"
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

    // W1.3 regression: hot-switch partial SOCKMAP failure on slot 2 (tcp6)
    // must restore live engine's slot 0/1 (tcp4/udp4) from fallback instead of
    // deleting them and blackholing IPv4 traffic.
    let live_fallback = find_verified_listeners(
        engine.pid,
        engine.pidfd.as_raw_fd(),
        &Engine::expectations(),
        true,
    )
    .expect("inspect live fallback")
    .into_ready()
    .expect("4/4 live fallback listeners");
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
        .replace_listeners(&bad_candidate, Some(&live_fallback))
        .expect_err("non-socket fd in slot 2 must fail SOCKMAP update");
    assert!(
        err.code.starts_with("listener_register:tcp6:"),
        "expected slot 2 failure with clean rollback, got: {err}"
    );
    drop(bad_candidate);
    drop(live_fallback);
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
    reap(pid);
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
    assert!(observed.rules.iter().all(|rule| {
        match rule.dport {
            Some(ports) => {
                (ports.first, ports.last) == (53, 53)
                    && (rule.priority, rule.table) == (LOOKUP_RULE_PRIORITY, LOOKUP_TABLE)
            }
            None => (rule.priority, rule.table) == (RULE_PRIORITY, TABLE),
        }
    }));
}

fn assert_clean(when: &str) {
    let observed = netlink::Rtnl::open()
        .and_then(|mut rtnl| rtnl.observed())
        .expect("dump");
    assert_eq!(
        observed,
        Observed::default(),
        "{when}: tagged objects remain"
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

fn reap(pid: i32) {
    let mut status = 0;
    // SAFETY: reaping this process's own child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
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
}

impl Working {
    /// Waits for the child and returns what it reported.
    fn collect(mut self) -> String {
        let mut report = String::new();
        self.reader
            .read_to_string(&mut report)
            .expect("read report");
        reap(self.pid);
        report
    }
}

/// Starts `work` in a child process that has taken `uid`. A socket's UID is
/// fixed when it is created, so the identity has to be taken first.
fn spawn_as_uid(uid: u32, work: impl FnOnce() -> String) -> Working {
    let (reader, mut writer) = pipe();
    let pid = child(|| {
        if uid != 0 {
            // SAFETY: dropping to an unprivileged identity in a child.
            unsafe {
                assert_eq!(libc::setgid(uid), 0);
                assert_eq!(libc::setuid(uid), 0);
            }
        }
        let report = work();
        writer.write_all(report.as_bytes()).expect("report");
    });
    drop(writer);
    Working { pid, reader }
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
        reap(self.pid);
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
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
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
