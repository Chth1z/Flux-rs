//! Root-only Phase 5 unique-path test: `SET_BYPASS` four-way on LOCAL_OUT.
//!
//! Blast radius: loads `fluxrs.ko`, holds `/dev/fluxrs`, publishes one
//! selected UID, adds a host route for a TEST-NET address via `lo`, and
//! sends four UDP datagrams. Cleanup unloads the module and deletes leftover
//! `flxrs*` / pref-100 objects. Run on an authorized rooted device with
//! `FLUX_PHASE5_DEVICE_TEST=1`. Does not nsenter or `setenforce 0`.

#![allow(dead_code, unused_imports)]

#[path = "../src/bpf/mod.rs"]
mod bpf;
#[path = "../src/dataplane.rs"]
mod dataplane;
#[path = "../src/kmod.rs"]
mod kmod;
#[path = "../src/netlink/mod.rs"]
mod netlink;

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::FromRawFd;
use std::process::{self, Command};
use std::time::Duration;

use flux_core::abi::BypassTag;
use flux_core::cidr::Ipv4Cidr;
use flux_core::config::ListMode;
use flux_core::kmod_uapi;

const PROBE_UID: u32 = 2000;
const DEST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const DPORT: u16 = 9;
const PAYLOAD: &[u8] = b"fluxrs-by";

struct Cleanup {
    lo_route: bool,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if self.lo_route {
            let _ = delete_lo_route();
        }
        if let Ok(mut manager) = dataplane::Manager::open() {
            if let Err(error) = manager.cleanup_for_test() {
                eprintln!("phase5 cleanup failed: {error}");
            }
        }
    }
}

fn main() {
    if std::env::var_os("FLUX_PHASE5_DEVICE_TEST").is_none() {
        println!("phase5 device test: skipped (set FLUX_PHASE5_DEVICE_TEST=1)");
        return;
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("phase5 device test requires root");
        process::exit(77);
    }

    let mut cleanup = Cleanup { lo_route: false };
    let mut manager = dataplane::Manager::open().expect("open manager");
    manager
        .cleanup_for_test()
        .expect("clean exact-owned pre-test leftovers");
    manager.converge(true);
    assert_ready(&manager);
    assert_no_veth_objects();

    add_lo_route().expect("host route for TEST-NET via lo");
    cleanup.lo_route = true;

    let mut desired = dataplane::DesiredPolicy {
        apps_mode: ListMode::Whitelist,
        cidr_mode: ListMode::Blacklist,
        ..Default::default()
    };
    desired.selected_uids.insert(PROBE_UID);
    manager
        .apply_policy(&desired)
        .expect("SET_UIDS + empty blacklist SET_BYPASS");
    expect_seen(&manager, true, "empty_blacklist");

    desired.bypass_v4.insert(
        Ipv4Cidr::parse("203.0.113.0/24")
            .expect("policy prefix")
            .to_lpm_key(),
        BypassTag::Policy,
    );
    manager
        .apply_policy(&desired)
        .expect("blacklist prefix SET_BYPASS");
    expect_seen(&manager, false, "blacklist_hit");

    desired.cidr_mode = ListMode::Whitelist;
    desired.bypass_v4.clear();
    desired.bypass_v4.insert(
        Ipv4Cidr::parse("8.8.8.8/32")
            .expect("whitelist miss prefix")
            .to_lpm_key(),
        BypassTag::Policy,
    );
    manager
        .apply_policy(&desired)
        .expect("whitelist miss SET_BYPASS");
    expect_seen(&manager, false, "whitelist_miss");

    desired.bypass_v4.clear();
    desired.bypass_v4.insert(
        Ipv4Cidr::parse("203.0.113.0/24")
            .expect("whitelist hit prefix")
            .to_lpm_key(),
        BypassTag::Policy,
    );
    manager
        .apply_policy(&desired)
        .expect("whitelist hit SET_BYPASS");
    expect_seen(&manager, true, "whitelist_hit");

    manager
        .publish_inactive()
        .expect("CLEAR_UIDS before unload");
    manager
        .cleanup_for_test()
        .expect("unload module and leftover objects");
    cleanup.lo_route = false;
    delete_lo_route().expect("remove TEST-NET lo route");
    assert_clean();
    println!("phase5 device test: PASS (SET_BYPASS four-way, no flxrs*)");
}

fn expect_seen(manager: &dataplane::Manager, want_steal: bool, tag: &str) {
    let before = kmod_status(manager).selected_seen;
    send_as_uid(PROBE_UID).unwrap_or_else(|error| panic!("{tag} send: {error}"));
    std::thread::sleep(Duration::from_millis(50));
    let after = kmod_status(manager).selected_seen;
    println!("{tag} seen {before} -> {after} want_steal={want_steal}");
    if want_steal {
        assert!(after > before, "{tag} expected selected_seen to increase");
    } else {
        assert_eq!(
            after, before,
            "{tag} expected bypass (selected_seen unchanged)"
        );
    }
}

fn kmod_status(manager: &dataplane::Manager) -> kmod_uapi::Status {
    manager.kmod_status_for_test().expect("GET_STATUS")
}

fn send_as_uid(uid: u32) -> io::Result<()> {
    // SAFETY: the process is single-threaded at the probe; the child only
    // setuid+sendto and _exits. Parent waits before further fork.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: dropping to a non-root uid is the same Android mechanism
        // the isolated SET_BYPASS prove used; child never returns.
        if uid != 0 && unsafe { libc::setuid(uid) } != 0 {
            process::exit(4);
        }
        // SAFETY: a fresh datagram socket; SOCK_CLOEXEC so the fd cannot leak
        // across a later exec in this child.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            process::exit(5);
        }
        // SAFETY: `raw` is a newly created socket fd that this child owns.
        let socket = unsafe { UdpSocket::from_raw_fd(raw) };
        let dest = SocketAddrV4::new(DEST, DPORT);
        if socket.send_to(PAYLOAD, dest).is_err() {
            process::exit(7);
        }
        process::exit(0);
    }
    let mut status = 0;
    // SAFETY: pid is the live child; status is writable.
    if unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        return Err(io::Error::last_os_error());
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "probe child wait status {status}"
        )))
    }
}

fn add_lo_route() -> io::Result<()> {
    let output = Command::new("ip")
        .args(["route", "add", "203.0.113.1/32", "dev", "lo"])
        .output()?;
    if output.status.success()
        || String::from_utf8_lossy(&output.stderr).contains("File exists")
        || String::from_utf8_lossy(&output.stderr).contains("exists")
    {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "ip route replace: {}",
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

fn delete_lo_route() -> io::Result<()> {
    let output = Command::new("ip")
        .args(["route", "del", "203.0.113.1/32", "dev", "lo"])
        .output()?;
    if output.status.success()
        || String::from_utf8_lossy(&output.stderr).contains("No such process")
        || String::from_utf8_lossy(&output.stderr).contains("No such file")
    {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "ip route del: {}",
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

fn assert_ready(manager: &dataplane::Manager) {
    let status = manager.status();
    assert!(status.error.is_none(), "topology error: {:?}", status.error);
    assert!(status.kmod_ready, "LOCAL_OUT module did not become ready");
    let kmod = kmod_status(manager);
    assert_eq!(kmod.live, 1);
    assert_eq!(kmod.steal_ready, 1);
    assert!(std::path::Path::new("/dev/fluxrs").exists());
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
    assert!(
        !snapshot.rules.iter().any(|rule| rule.priority == Some(100)),
        "unique dataplane must not install pref 100"
    );
    assert!(
        !snapshot.routes.iter().any(|route| route.table == 20_260),
        "unique dataplane must not install table 20260"
    );
}

fn assert_clean() {
    assert_no_veth_objects();
    assert!(
        !std::path::Path::new("/dev/fluxrs").exists(),
        "control node remains after unload"
    );
}
