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
//! is asserted is what the kernel did, never what the planner intended.

#![allow(dead_code, unused_imports)]

#[path = "../src/bpf.rs"]
mod bpf;
#[path = "../src/dataplane.rs"]
mod dataplane;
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
    Family, Observed, Policy, Prefix, Verdict, ANCHOR, RULE_PRIORITY, TABLE,
};
use flux_core::cidr::{Ipv4Cidr, Ipv6Cidr};
use flux_core::config::ListMode;
use flux_core::engine_config::{LISTEN_V4, LISTEN_V6};

use netlink::sock_diag::{find_inode, SocketExpectation};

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

    let engine = Engine::spawn();
    let _engine_guard = KillOnDrop(engine.pid);

    let mut manager = dataplane::Manager::open().expect("open manager");
    // Whatever an earlier, interrupted run left under the tag.
    manager.converge(false);
    assert_clean("before the suite");

    capture_and_boundaries(&mut manager, &engine);
    policy_edits(&mut manager);
    a_large_destination_list(&mut manager);
    arming(&mut manager, &engine);
    if netns {
        network_changes(&mut manager);
    }
    a_dead_engine_is_a_counted_miss(&mut manager, &engine);

    manager.converge(false);
    assert!(
        manager.status().error.is_none(),
        "{:?}",
        manager.status().error
    );
    assert_clean("after teardown");
    drop(manager);

    a_killed_daemon_leaves_nothing_that_captures();
    assert_clean("after the suite");
    println!("PLANE_OK");
}

// ---------------------------------------------------------------- scenarios

fn base_policy() -> Policy {
    Policy {
        uids: BTreeSet::from([PROBE_UID]),
        cidr_mode: ListMode::Blacklist,
        cidrs_v4: vec![Ipv4Cidr::parse("203.0.113.128/25").unwrap()],
        cidrs_v6: Vec::new(),
        ..Policy::default()
    }
}

fn start(manager: &mut dataplane::Manager, engine: &Engine, policy: &Policy) {
    manager.converge(true);
    assert!(
        manager.status().error.is_none(),
        "steering program: {:?}",
        manager.status().error
    );
    manager.apply_policy(policy).expect("apply policy");
    manager
        .register_listeners(engine.pid, engine.pidfd.as_raw_fd(), engine.inodes)
        .expect("register listeners");
    manager.publish_active().expect("arm");
}

fn capture_and_boundaries(manager: &mut dataplane::Manager, engine: &Engine) {
    println!("# capture and its boundaries");
    start(manager, engine, &base_policy());
    assert!(manager.status().active);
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

    // What the kernel holds is exactly the plan.
    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(observed.rules.len(), 4, "{:?}", observed.rules);
    assert!(observed
        .rules
        .iter()
        .all(|rule| rule.priority == RULE_PRIORITY
            && rule.table == TABLE
            && rule
                .uids
                .is_some_and(|range| (range.first, range.last) == (PROBE_UID, PROBE_UID))));
    let locals: Vec<_> = observed
        .routes
        .iter()
        .filter_map(|route| match route.verdict {
            Verdict::Local { dev, source } => Some((route.dst, dev, source)),
            _ => None,
        })
        .collect();
    let mut expected = Vec::new();
    if let Some(uplink) = &network.v4 {
        expected.push((
            Prefix::default_of(Family::V4),
            anchor,
            Some(IpAddr::V4(uplink.source)),
        ));
    }
    if let Some(uplink) = &network.v6 {
        expected.push((
            Prefix::default_of(Family::V6),
            anchor,
            Some(IpAddr::V6(uplink.source)),
        ));
    }
    assert_eq!(locals, expected);

    if let Some(uplink) = &network.v4 {
        let source = IpAddr::V4(uplink.source);
        expect_tcp_captured(PROBE_UID, DST_V4, source);
        expect_udp_captured(PROBE_UID, DST_V4, source, 3);
        // The listed prefix, another UID, and root — which is the engine.
        expect_tcp_untouched(PROBE_UID, DST_V4_BYPASSED);
        expect_tcp_untouched(OTHER_UID, DST_V4);
        expect_tcp_untouched(0, DST_V4);
    }
    if let Some(uplink) = &network.v6 {
        let source = IpAddr::V6(uplink.source);
        expect_tcp_captured(PROBE_UID, DST_V6, source);
        expect_udp_captured(PROBE_UID, DST_V6, source, 3);
        expect_tcp_untouched(OTHER_UID, DST_V6);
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
    assert_eq!(counters.miss.total(), 0, "{counters:?}");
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
    policy.uids.insert(OTHER_UID);
    manager.apply_policy(&policy).expect("grow selection");
    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(observed.rules.len(), 4, "one range: {:?}", observed.rules);
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    expect_tcp_captured(OTHER_UID, DST_V4, source);

    // The first leaves.
    policy.uids.remove(&PROBE_UID);
    manager.apply_policy(&policy).expect("shrink selection");
    expect_tcp_untouched(PROBE_UID, DST_V4);
    expect_tcp_captured(OTHER_UID, DST_V4, source);

    // Whitelist: only the listed prefix is proxied.
    let mut policy = base_policy();
    policy.cidr_mode = ListMode::Whitelist;
    manager.apply_policy(&policy).expect("whitelist");
    expect_tcp_captured(PROBE_UID, DST_V4_BYPASSED, source);
    expect_tcp_untouched(PROBE_UID, DST_V4);
    expect_tcp_untouched(OTHER_UID, DST_V4_BYPASSED);

    // And back. The table is rewritten under a rule that never went away.
    manager
        .apply_policy(&base_policy())
        .expect("blacklist again");
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    expect_tcp_untouched(PROBE_UID, DST_V4_BYPASSED);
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

    // The listed half of the documentation /24 the suite probes, then /24s
    // of the shared address space, which the suite sends nothing to.
    let mut policy = base_policy();
    policy
        .cidrs_v4
        .extend((0..LARGE_LIST as u16 - 1).map(|index| {
            let [high, low] = index.to_be_bytes();
            Ipv4Cidr::from_octets([100, 80 + high, low, 0], 24).unwrap()
        }));
    assert_eq!(policy.cidrs_v4.len(), LARGE_LIST);

    let started = Instant::now();
    manager.apply_policy(&policy).expect("load the list");
    let loaded = started.elapsed();

    let observed = manager.observed_for_test().expect("dump");
    let listed = |observed: &Observed| {
        observed
            .routes
            .iter()
            .filter(|route| route.verdict == Verdict::Throw && route.dst.len() == 24)
            .count()
    };
    assert_eq!(listed(&observed), LARGE_LIST - 1, "every /24 is a route");
    // Inside the list, not proxied; outside it, proxied. The dumped state
    // says the same of destinations the suite does not send to.
    expect_tcp_untouched(PROBE_UID, DST_V4_BYPASSED);
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    assert!(!observed.admits(PROBE_UID, 6, "100.99.7.9".parse().unwrap()));
    assert!(observed.admits(PROBE_UID, 6, "100.79.255.9".parse().unwrap()));

    // What every later network event pays while the list is loaded: a dump
    // of the table and a plan that finds nothing to write.
    let started = Instant::now();
    manager.apply_policy(&policy).expect("nothing to write");
    let settled = started.elapsed();

    let started = Instant::now();
    manager.apply_policy(&base_policy()).expect("drop the list");
    let dropped = started.elapsed();
    println!(
        "  {LARGE_LIST} prefixes: loaded in {} ms, re-checked in {} ms, dropped in {} ms",
        loaded.as_millis(),
        settled.as_millis(),
        dropped.as_millis()
    );

    let observed = manager.observed_for_test().expect("dump");
    assert_eq!(listed(&observed), 0, "the list is gone");
    expect_tcp_captured(PROBE_UID, DST_V4, source);
    expect_tcp_untouched(PROBE_UID, DST_V4_BYPASSED);
    assert_plan_settled(manager);

    // Twenty thousand writes echo back as events, more than the socket can
    // queue. That is one reconciliation, not one per slice of the queue.
    let _ = manager.on_network_event().expect("drain the echo");
    assert!(
        !manager.on_network_event().expect("quiet"),
        "the echo of the daemon's own writes was not drained in one call"
    );
}

fn arming(manager: &mut dataplane::Manager, engine: &Engine) {
    println!("# disarm and re-arm");
    let network = manager.network_for_test().clone();
    let before = manager.anchor_ifindex_for_test().expect("armed");

    manager.publish_inactive().expect("disarm");
    assert!(!manager.status().active);
    assert_eq!(if_index(ANCHOR), 0, "the anchor is gone");
    let observed = manager.observed_for_test().expect("dump");
    assert!(
        !observed
            .routes
            .iter()
            .any(|route| matches!(route.verdict, Verdict::Local { .. })),
        "no capture route survives the anchor"
    );
    // The rules stay prepared; without a `local` answer they mean nothing.
    assert_eq!(observed.rules.len(), 4);
    if network.v4.is_some() {
        expect_tcp_untouched(PROBE_UID, DST_V4);
    }
    if network.v6.is_some() {
        expect_tcp_untouched(PROBE_UID, DST_V6);
    }

    manager
        .register_listeners(engine.pid, engine.pidfd.as_raw_fd(), engine.inodes)
        .expect("register listeners again");
    manager.publish_active().expect("re-arm");
    let after = manager.anchor_ifindex_for_test().expect("armed again");
    assert_ne!(before, after, "a new anchor is a new netdev");
    if let Some(uplink) = &network.v4 {
        expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));
    }
    if let Some(uplink) = &network.v6 {
        expect_tcp_captured(PROBE_UID, DST_V6, IpAddr::V6(uplink.source));
    }
    assert_plan_settled(manager);
}

/// Namespace only: this rearranges the uplink.
fn network_changes(manager: &mut dataplane::Manager) {
    println!("# the uplink changes underneath");
    // The IPv4 address goes away. The kernel drops the capture route with
    // its source; the daemon learns there is no IPv4 uplink at all.
    ip(&["-4", "addr", "flush", "dev", UPLINK]);
    assert!(
        manager.on_network_event().expect("sync"),
        "events were pending"
    );
    assert!(manager.network_for_test().v4.is_none());
    let observed = manager.observed_for_test().expect("dump");
    assert!(!observed.routes.iter().any(|route| {
        route.dst.family() == Family::V4 && matches!(route.verdict, Verdict::Local { .. })
    }));
    // Exactly what an app sees without Flux when there is no network: an
    // immediate refusal to route, not a connection to a proxy.
    let report = as_uid(PROBE_UID, || tcp_probe(DST_V4, Duration::from_millis(600)));
    assert!(
        report.contains("NetworkUnreachable") || report.contains("HostUnreachable"),
        "without an uplink the flow has no route: {report}"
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
    assert!(manager.on_network_event().expect("sync"));
    let uplink = manager.network_for_test().v4.clone().expect("IPv4 is back");
    assert_eq!(uplink.source, Ipv4Addr::new(100, 64, 7, 3));
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));

    // A foreign flush — what netd does when it restarts — removes every rule
    // above priority 0. The next event puts them back.
    ip(&["rule", "del", "pref", &RULE_PRIORITY.to_string()]);
    ip(&["rule", "del", "pref", &RULE_PRIORITY.to_string()]);
    expect_tcp_untouched(PROBE_UID, DST_V4);
    assert!(manager.on_network_event().expect("sync"));
    expect_tcp_captured(PROBE_UID, DST_V4, IpAddr::V4(uplink.source));
    assert_plan_settled(manager);

    // A quiet socket reports that nothing changed. The writes above echo
    // back as events once; after that the kernel and the plan agree.
    let _ = manager.on_network_event().expect("drain echoes");
    assert!(!manager.on_network_event().expect("quiet"));
}

fn a_dead_engine_is_a_counted_miss(manager: &mut dataplane::Manager, engine: &Engine) {
    println!("# the engine dies");
    let network = manager.network_for_test().clone();
    let before = manager.counters().expect("counters");
    // SAFETY: killing this process's own child.
    unsafe { libc::kill(engine.pid, libc::SIGKILL) };
    reap(engine.pid);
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
        expect_tcp_untouched(PROBE_UID, dst);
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
}

/// The daemon is killed while armed. Nothing it held may go on capturing.
fn a_killed_daemon_leaves_nothing_that_captures() {
    println!("# the daemon is killed while armed");
    let (mut armed, mut signal) = pipe();
    let pid = child(|| {
        let listeners = Engine::listeners();
        let mut manager = dataplane::Manager::open().expect("open");
        manager.converge(true);
        manager.apply_policy(&base_policy()).expect("policy");
        manager
            .register_own_listeners_for_test(listeners.map(|socket| socket.into_raw_fd()))
            .expect("register");
        manager.publish_active().expect("arm");
        signal.write_all(b"1").expect("signal");
        loop {
            // SAFETY: waiting to be killed.
            unsafe { libc::pause() };
        }
    });
    let mut byte = [0u8; 1];
    assert_eq!(armed.read(&mut byte).expect("child armed"), 1);

    let mut rtnl = netlink::Rtnl::open().expect("rtnl");
    assert_ne!(if_index(ANCHOR), 0);
    let armed = rtnl.observed().expect("dump");
    assert!(armed
        .routes
        .iter()
        .any(|route| matches!(route.verdict, Verdict::Local { .. })));

    // SAFETY: killing this process's own child.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    reap(pid);
    assert_eq!(if_index(ANCHOR), 0, "the anchor died with its holder");
    let left = rtnl.observed().expect("dump");
    assert!(
        !left
            .routes
            .iter()
            .any(|route| matches!(route.verdict, Verdict::Local { .. })),
        "no capture route outlives the daemon: {:?}",
        left.routes
    );
    // What is left is inert: rules that point at a table of `throw`s.
    assert_eq!(left.rules.len(), 4);
    assert!(!left.admits(PROBE_UID, 6, "203.0.113.9".parse().unwrap()));

    // The next start finds it by its tag and removes it.
    let mut manager = dataplane::Manager::open().expect("open");
    manager.converge(false);
    assert!(manager.status().error.is_none());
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

fn expect_tcp_untouched(uid: u32, dst: &'static str) {
    let report = as_uid(uid, move || tcp_probe(dst, Duration::from_millis(500)));
    assert!(
        report.starts_with("unreachable"),
        "uid {uid} tcp {dst} must not reach the engine: {report}"
    );
    println!("  uid {uid} tcp {dst}: untouched");
}

/// A listener on one of this device's own addresses is found by the ordinary
/// lookup, from the selected UID, while capture is armed.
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

fn assert_plan_settled(manager: &mut dataplane::Manager) {
    let observed = manager.observed_for_test().expect("dump");
    let mut tables: Vec<u32> = observed.routes.iter().map(|route| route.table).collect();
    tables.dedup();
    assert_eq!(tables, [TABLE], "one table");
    assert!(observed
        .rules
        .iter()
        .all(|rule| rule.priority == RULE_PRIORITY && rule.table == TABLE));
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

/// Runs `work` in a child process that has taken `uid`, and returns what it
/// reports. A socket's UID is fixed when it is created, so the identity has
/// to be taken first.
fn as_uid(uid: u32, work: impl FnOnce() -> String) -> String {
    let (mut reader, mut writer) = pipe();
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
    let mut report = String::new();
    reader.read_to_string(&mut report).expect("read report");
    reap(pid);
    report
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
    /// Listener inodes in slot order, found the way the daemon finds them.
    inodes: [u32; 4],
}

struct KillOnDrop(i32);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        // SAFETY: signalling and reaping this process's own child; both are
        // harmless if it is already gone.
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(self.0, &mut status, libc::WNOHANG);
        }
    }
}

impl Engine {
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
        let pid = child(|| serve(&listeners));
        drop(listeners);
        // SAFETY: raw pidfd_open(2) on this process's own child.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        assert!(pidfd >= 0, "pidfd_open: {}", io::Error::last_os_error());
        let expect = |protocol: i32, addr: IpAddr, port: u16| {
            find_inode(&SocketExpectation {
                protocol: protocol as u8,
                addr,
                port,
            })
            .expect("sock_diag")
            .expect("the engine's listener exists")
        };
        Self {
            pid,
            // SAFETY: just returned by the kernel and owned by nothing else.
            pidfd: unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) },
            inodes: [
                expect(libc::IPPROTO_TCP, IpAddr::V4(LISTEN_V4), PORT_V4),
                expect(libc::IPPROTO_UDP, IpAddr::V4(LISTEN_V4), PORT_V4),
                expect(libc::IPPROTO_TCP, IpAddr::V6(LISTEN_V6), PORT_V6),
                expect(libc::IPPROTO_UDP, IpAddr::V6(LISTEN_V6), PORT_V6),
            ],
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
