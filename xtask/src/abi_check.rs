//! `cargo xtask abi-check` — the CI cross-check demanded by blueprint §6
//! and GOV-4.2.
//!
//! Two pairs, both clang-checked:
//!
//! * Live capture UAPI: `kmod/fluxrs.h` ↔ `flux-core::kmod_uapi`.
//! * Leftover classifier identity: `bpf/include/flux_abi.h` ↔ `flux-core::abi`.
//!
//! For each pair:
//!
//! 1. Every struct's `sizeof` / `_Alignof` / per-field `offsetof` is asserted
//!    by **clang** against the values the Rust compiler produced for the
//!    mirror (`core::mem::offset_of!`). The generated translation unit is all
//!    `_Static_assert`s, compiled with `-fsyntax-only` for both the `bpf` and
//!    the `aarch64-unknown-linux-gnu` targets — nothing runs, so the check
//!    works on any host.
//! 2. Every numeric `#define` and leftover enum member is asserted the same
//!    way, so expression-valued constants (`FLUX_MAX_PULL_BYTES`, ioctl
//!    `_IOW` encodings) are evaluated by the C preprocessor and compiler,
//!    not re-parsed here.
//! 3. Leftover string defines (map/program/section names, listener addresses)
//!    are extracted textually and compared byte-for-byte.
//! 4. The set of define names in each header must equal the set this task
//!    knows, both ways, so a constant added on one side only is an error
//!    even before its value can disagree.
//!
//! Kernel headers are stubbed (`linux/types.h`, and for the kmod header
//! `linux/in6.h` / `linux/ioctl.h`), so the check does not depend on them
//! being installed (or on the host being Linux at all). `fluxrs.h` is
//! compiled under `FLUXRS_UAPI_ONLY` so ioctl structs are visible without
//! `skbuff.h` / `nf_tproxy.h`.

use crate::{cdefs, util};
use core::mem::{align_of, offset_of, size_of};
use flux_core::{abi, kmod_uapi};
use std::process::Command;

struct Field {
    name: &'static str,
    offset: usize,
}

struct StructSpec {
    c_name: &'static str,
    size: usize,
    align: usize,
    fields: Vec<Field>,
}

macro_rules! struct_spec {
    ($c_name:literal, $ty:ty, [$($field:ident),+ $(,)?]) => {
        StructSpec {
            c_name: $c_name,
            size: size_of::<$ty>(),
            align: align_of::<$ty>(),
            fields: vec![$(Field {
                name: stringify!($field),
                offset: offset_of!($ty, $field),
            }),+],
        }
    };
}

fn struct_specs() -> Vec<StructSpec> {
    vec![
        struct_spec!(
            "flux_decision",
            abi::Decision,
            [magic, mode, reserved, generation]
        ),
        struct_spec!(
            "flux_control",
            abi::Control,
            [
                abi_magic,
                active,
                generation,
                flxrs0_ifindex,
                flxrs1_ifindex,
                listen_port_v4,
                listen_port_v6,
                listen_v4,
                probe_remote_v4,
                probe_remote_port,
                cidr_mode,
                listen_v6,
                probe_remote_v6,
                selected_count,
                draining_count,
                bypass_v4_count,
                bypass_v6_count,
                policy_bank,
                pad1,
            ]
        ),
        struct_spec!("flux_uid_stats", abi::UidStats, [packets, bytes]),
        struct_spec!("flux_lpm_v4_key", abi::LpmV4Key, [prefixlen, addr]),
        struct_spec!("flux_lpm_v6_key", abi::LpmV6Key, [prefixlen, addr]),
        struct_spec!(
            "flux_fault_key",
            abi::FaultKey,
            [generation, family, protocol, reason, pad0]
        ),
        struct_spec!(
            "flux_fault_event",
            abi::FaultEvent,
            [generation, family, protocol, reason, pad0, seq, pad1]
        ),
    ]
}

fn kmod_struct_specs() -> Vec<StructSpec> {
    vec![
        struct_spec!(
            "fluxrs_listeners",
            kmod_uapi::Listeners,
            [v4_addr, v4_port, pad0, v6_addr, v6_port, pad1]
        ),
        struct_spec!("fluxrs_uids", kmod_uapi::Uids, [count, uids]),
        struct_spec!(
            "fluxrs_status",
            kmod_uapi::Status,
            [
                live,
                steal_ready,
                selected_seen,
                stolen,
                miss_listener,
                miss_queue,
                miss_prepare,
                miss_dst,
                miss_uplink,
                capture_wifi,
                capture_cellular,
                egress_map_count,
                pad0
            ]
        ),
        struct_spec!(
            "fluxrs_bypass",
            kmod_uapi::Bypass,
            [cidr_mode, v4_count, v6_count, self4_count, self6_count]
        ),
        struct_spec!("fluxrs_pfx4", kmod_uapi::Pfx4, [addr, prefixlen, tag, pad]),
        struct_spec!("fluxrs_pfx6", kmod_uapi::Pfx6, [addr, prefixlen, tag, pad]),
        struct_spec!("fluxrs_class_ent", kmod_uapi::ClassEnt, [ifindex, cls, pad]),
        struct_spec!("fluxrs_egress_map", kmod_uapi::EgressMap, [count]),
        struct_spec!("fluxrs_capture", kmod_uapi::Capture, [wifi, cellular]),
    ]
}

fn kmod_numeric_defines() -> Vec<(&'static str, u64)> {
    vec![
        ("FLUXRS_IOCTL_MAGIC", u64::from(kmod_uapi::MAGIC)),
        ("FLUXRS_UID_SLOT_MAX", kmod_uapi::UID_SLOT_MAX as u64),
        ("FLUXRS_LPM_MAX", kmod_uapi::LPM_MAX as u64),
        ("FLUXRS_SELF_MAX", kmod_uapi::SELF_MAX as u64),
        ("FLUXRS_EGRESS_MAX", kmod_uapi::EGRESS_MAX as u64),
        ("FLUXRS_CIDR_BLACKLIST", abi::CidrMode::Blacklist as u64),
        ("FLUXRS_CIDR_WHITELIST", abi::CidrMode::Whitelist as u64),
        ("FLUXRS_BYPASS_RESERVED", abi::BypassTag::Reserved as u64),
        ("FLUXRS_BYPASS_POLICY", abi::BypassTag::Policy as u64),
        ("FLUXRS_CLASS_OTHER", u64::from(kmod_uapi::CLASS_OTHER)),
        ("FLUXRS_CLASS_WIFI", u64::from(kmod_uapi::CLASS_WIFI)),
        (
            "FLUXRS_CLASS_CELLULAR",
            u64::from(kmod_uapi::CLASS_CELLULAR),
        ),
        (
            "FLUXRS_CLASS_DOWNSTREAM",
            u64::from(kmod_uapi::CLASS_DOWNSTREAM),
        ),
        ("FLUXRS_SET_LISTENERS", u64::from(kmod_uapi::SET_LISTENERS)),
        ("FLUXRS_SET_UIDS", u64::from(kmod_uapi::SET_UIDS)),
        ("FLUXRS_CLEAR_UIDS", u64::from(kmod_uapi::CLEAR_UIDS)),
        ("FLUXRS_GET_STATUS", u64::from(kmod_uapi::GET_STATUS)),
        ("FLUXRS_SET_BYPASS", u64::from(kmod_uapi::SET_BYPASS)),
        (
            "FLUXRS_SET_EGRESS_MAP",
            u64::from(kmod_uapi::SET_EGRESS_MAP),
        ),
        ("FLUXRS_SET_CAPTURE", u64::from(kmod_uapi::SET_CAPTURE)),
    ]
}

/// Numeric `#define`s: C name paired with the mirrored Rust value.
fn numeric_defines() -> Vec<(&'static str, u64)> {
    vec![
        ("FLUX_ABI_MAGIC", u64::from(abi::FLUX_ABI_MAGIC)),
        ("FLUX_DECISION_MAGIC", u64::from(abi::FLUX_DECISION_MAGIC)),
        ("FLUX_BYPASS_RESERVED", abi::BypassTag::Reserved as u64),
        ("FLUX_BYPASS_POLICY", abi::BypassTag::Policy as u64),
        (
            "FLUX_UID_POLICY_MAX_ENTRIES",
            u64::from(abi::UID_POLICY_MAX_ENTRIES),
        ),
        ("FLUX_UID_SELECTED_MAX", u64::from(abi::UID_SELECTED_MAX)),
        ("FLUX_LPM_MAX_ENTRIES", u64::from(abi::LPM_MAX_ENTRIES)),
        (
            "FLUX_SELF_ADDR_MAX_ENTRIES",
            u64::from(abi::SELF_ADDR_MAX_ENTRIES),
        ),
        (
            "FLUX_UID_STATS_MAX_ENTRIES",
            u64::from(abi::UID_STATS_MAX_ENTRIES),
        ),
        (
            "FLUX_FAULT_LATCH_MAX_ENTRIES",
            u64::from(abi::FAULT_LATCH_MAX_ENTRIES),
        ),
        (
            "FLUX_FAULT_RINGBUF_BYTES",
            u64::from(abi::FAULT_RINGBUF_BYTES),
        ),
        ("FLUX_COUNTER_SLOTS", u64::from(abi::COUNTER_SLOTS)),
        ("FLUX_APP_ID_MIN", u64::from(abi::APP_ID_MIN)),
        ("FLUX_APP_ID_MAX", u64::from(abi::APP_ID_MAX)),
        ("FLUX_USER_ID_STRIDE", u64::from(abi::USER_ID_STRIDE)),
        ("FLUX_USER_ID_MAX", u64::from(abi::USER_ID_MAX)),
        ("FLUX_PROBE_REMOTE_PORT", u64::from(abi::PROBE_REMOTE_PORT)),
        ("FLUX_LISTEN_PORT_MIN", u64::from(abi::LISTEN_PORT_MIN)),
        ("FLUX_LISTEN_PORT_MAX", u64::from(abi::LISTEN_PORT_MAX)),
        ("FLUX_ETH_HLEN", u64::from(abi::ETH_HLEN)),
        ("FLUX_IPV6_MAX_EXT_HDRS", u64::from(abi::IPV6_MAX_EXT_HDRS)),
        (
            "FLUX_IPV6_MAX_EXT_BYTES",
            u64::from(abi::IPV6_MAX_EXT_BYTES),
        ),
        ("FLUX_MAX_PULL_BYTES", u64::from(abi::MAX_PULL_BYTES)),
        ("FLUX_TC_CHAIN", u64::from(abi::TC_CHAIN)),
        ("FLUX_TC_HANDLE_EGRESS", u64::from(abi::TC_HANDLE_EGRESS)),
        ("FLUX_TC_HANDLE_INGRESS", u64::from(abi::TC_HANDLE_INGRESS)),
        ("FLUX_TC_HANDLE_VERIFY", u64::from(abi::TC_HANDLE_VERIFY)),
        ("FLUX_TC_PREF_PREFERRED", u64::from(abi::TC_PREF_PREFERRED)),
        ("FLUX_TC_PREF_MIN", u64::from(abi::TC_PREF_MIN)),
        ("FLUX_TC_PREF_CLAT_MAX", u64::from(abi::TC_PREF_CLAT_MAX)),
        ("FLUX_VETH_MTU", u64::from(abi::VETH_MTU)),
        ("FLUX_RULE_PRIORITY", u64::from(abi::RULE_PRIORITY)),
        ("FLUX_ROUTE_TABLE", u64::from(abi::ROUTE_TABLE)),
        ("FLUX_ROUTE_PROTO", u64::from(abi::ROUTE_PROTO)),
    ]
}

/// Enum members: not `#define`s, so they only participate in the value
/// asserts, not the name-set check.
fn enum_members() -> Vec<(&'static str, u64)> {
    use abi::Counter;
    vec![
        ("FLUX_UID_SELECTED", abi::UidMode::Selected as u64),
        ("FLUX_UID_DRAINING", abi::UidMode::Draining as u64),
        ("FLUX_DEC_DIRECT", abi::DecisionMode::Direct as u64),
        ("FLUX_DEC_CAPTURED", abi::DecisionMode::Captured as u64),
        ("FLUX_CIDR_BLACKLIST", abi::CidrMode::Blacklist as u64),
        ("FLUX_CIDR_WHITELIST", abi::CidrMode::Whitelist as u64),
        (
            "FLUX_FAULT_EGRESS_LISTENER",
            abi::FaultReason::EgressListener as u64,
        ),
        (
            "FLUX_FAULT_INGRESS_ASSIGN",
            abi::FaultReason::IngressAssign as u64,
        ),
        ("FLUX_CNT_ADMIT_TCP", Counter::AdmitTcp as u64),
        ("FLUX_CNT_DIRECT_TCP", Counter::DirectTcp as u64),
        ("FLUX_CNT_ADMIT_UDP", Counter::AdmitUdp as u64),
        ("FLUX_CNT_DROP_INACTIVE", Counter::DropInactive as u64),
        ("FLUX_CNT_DROP_STALE_GEN", Counter::DropStaleGen as u64),
        ("FLUX_CNT_DROP_HANDOFF", Counter::DropHandoff as u64),
        (
            "FLUX_CNT_DROP_SELECTED_FRAGMENT",
            Counter::DropSelectedFragment as u64,
        ),
        ("FLUX_CNT_DROP_CORRUPT", Counter::DropCorrupt as u64),
        (
            "FLUX_CNT_DECISION_ALLOC_FAIL",
            Counter::DecisionAllocFail as u64,
        ),
        (
            "FLUX_CNT_EGRESS_LISTENER_MISS",
            Counter::EgressListenerMiss as u64,
        ),
        ("FLUX_CNT_IN_ASSIGN_TCP", Counter::InAssignTcp as u64),
        ("FLUX_CNT_IN_ASSIGN_UDP", Counter::InAssignUdp as u64),
        (
            "FLUX_CNT_IN_PASS_ESTABLISHED",
            Counter::InPassEstablished as u64,
        ),
        ("FLUX_CNT_IN_PASS_FRAGMENT", Counter::InPassFragment as u64),
        (
            "FLUX_CNT_IN_DROP_NO_LISTENER",
            Counter::InDropNoListener as u64,
        ),
        ("FLUX_CNT_IN_DROP_ASSIGN", Counter::InDropAssign as u64),
        ("FLUX_CNT_IN_DROP_PARSE", Counter::InDropParse as u64),
        ("FLUX_CNT_IN_DROP_SNAPSHOT", Counter::InDropSnapshot as u64),
        ("FLUX_CNT_SAW_PACKET", Counter::SawPacket as u64),
        ("FLUX_CNT__MAX", u64::from(Counter::MAX)),
    ]
}

/// String `#define`s: C name paired with the mirrored Rust value.
fn string_defines() -> Vec<(&'static str, &'static str)> {
    vec![
        ("FLUX_MAP_UID_POLICY_0", abi::MAP_UID_POLICY_0),
        ("FLUX_MAP_UID_POLICY_1", abi::MAP_UID_POLICY_1),
        ("FLUX_MAP_BYPASS_V4_0", abi::MAP_BYPASS_V4_0),
        ("FLUX_MAP_BYPASS_V4_1", abi::MAP_BYPASS_V4_1),
        ("FLUX_MAP_BYPASS_V6_0", abi::MAP_BYPASS_V6_0),
        ("FLUX_MAP_BYPASS_V6_1", abi::MAP_BYPASS_V6_1),
        ("FLUX_MAP_SELF_ADDR_V4_0", abi::MAP_SELF_ADDR_V4_0),
        ("FLUX_MAP_SELF_ADDR_V4_1", abi::MAP_SELF_ADDR_V4_1),
        ("FLUX_MAP_SELF_ADDR_V6_0", abi::MAP_SELF_ADDR_V6_0),
        ("FLUX_MAP_SELF_ADDR_V6_1", abi::MAP_SELF_ADDR_V6_1),
        ("FLUX_MAP_UID_STATS", abi::MAP_UID_STATS),
        ("FLUX_MAP_TCP_DECISION", abi::MAP_TCP_DECISION),
        ("FLUX_MAP_CONTROL_ROOT", abi::MAP_CONTROL_ROOT),
        ("FLUX_MAP_CONTROL_LEAF", abi::MAP_CONTROL_LEAF),
        ("FLUX_MAP_FAULT_LATCH", abi::MAP_FAULT_LATCH),
        ("FLUX_MAP_FAULT_EVENTS", abi::MAP_FAULT_EVENTS),
        ("FLUX_MAP_COUNTERS", abi::MAP_COUNTERS),
        ("FLUX_LISTEN_V4_STR", abi::LISTEN_V4_STR),
        ("FLUX_LISTEN_V6_STR", abi::LISTEN_V6_STR),
        ("FLUX_PROBE_REMOTE_V4_STR", abi::PROBE_REMOTE_V4_STR),
        ("FLUX_PROBE_REMOTE_V6_STR", abi::PROBE_REMOTE_V6_STR),
        ("FLUX_PROG_CAP_L2", abi::PROG_CAP_L2),
        ("FLUX_PROG_CAP_L3", abi::PROG_CAP_L3),
        ("FLUX_PROG_IN", abi::PROG_IN),
        ("FLUX_PROG_VERIFY", abi::PROG_VERIFY),
        ("FLUX_SEC_CAP_L2", abi::SEC_CAP_L2),
        ("FLUX_SEC_CAP_L3", abi::SEC_CAP_L3),
        ("FLUX_SEC_IN", abi::SEC_IN),
        ("FLUX_SEC_VERIFY", abi::SEC_VERIFY),
        ("FLUX_VETH_HOST", abi::VETH_HOST),
        ("FLUX_VETH_PEER", abi::VETH_PEER),
        ("FLUX_VETH_HOST_ALIAS", abi::VETH_HOST_ALIAS),
        ("FLUX_VETH_PEER_ALIAS", abi::VETH_PEER_ALIAS),
    ]
}

/// Targets the assertions are compiled for: the data plane itself and the
/// device userspace that shares these structs with it.
const TARGETS: [&str; 2] = ["bpf", "aarch64-unknown-linux-gnu"];

/// The `<linux/types.h>` subset the headers use. `linux/types.h` guarantees
/// exactly these widths, so stubbing it changes nothing about layout while
/// freeing the check from installed kernel headers.
const LINUX_TYPES_STUB: &str = "\
#ifndef _XTASK_LINUX_TYPES_STUB_H
#define _XTASK_LINUX_TYPES_STUB_H
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef short __s16;
typedef int __s32;
typedef long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
#endif
";

/// `struct in6_addr` as Linux UAPI lays it out (16 bytes, align 4).
const LINUX_IN6_STUB: &str = "\
#ifndef _XTASK_LINUX_IN6_STUB_H
#define _XTASK_LINUX_IN6_STUB_H
struct in6_addr {
    union {
        __u8 u6_addr8[16];
        __be16 u6_addr16[8];
        __be32 u6_addr32[4];
    } in6_u;
};
#endif
";

/// `asm-generic/ioctl.h` encoding (`_IOC_WRITE=1`, 14-bit size).
const LINUX_IOCTL_STUB: &str = "\
#ifndef _XTASK_LINUX_IOCTL_STUB_H
#define _XTASK_LINUX_IOCTL_STUB_H
#define _IOC_NRBITS 8
#define _IOC_TYPEBITS 8
#define _IOC_SIZEBITS 14
#define _IOC_DIRBITS 2
#define _IOC_NRSHIFT 0
#define _IOC_TYPESHIFT (_IOC_NRSHIFT + _IOC_NRBITS)
#define _IOC_SIZESHIFT (_IOC_TYPESHIFT + _IOC_TYPEBITS)
#define _IOC_DIRSHIFT (_IOC_SIZESHIFT + _IOC_SIZEBITS)
#define _IOC_NONE 0U
#define _IOC_WRITE 1U
#define _IOC_READ 2U
#define _IOC(dir, type, nr, size) \\
    (((dir) << _IOC_DIRSHIFT) | ((type) << _IOC_TYPESHIFT) | \\
     ((nr) << _IOC_NRSHIFT) | ((size) << _IOC_SIZESHIFT))
#define _IO(type, nr) _IOC(_IOC_NONE, (type), (nr), 0)
#define _IOR(type, nr, size) _IOC(_IOC_READ, (type), (nr), sizeof(size))
#define _IOW(type, nr, size) _IOC(_IOC_WRITE, (type), (nr), sizeof(size))
#endif
";

fn emit_struct_asserts(c: &mut String, structs: &[StructSpec], mirror: &str) {
    for spec in structs {
        let name = spec.c_name;
        c.push_str(&format!(
            "_Static_assert(sizeof(struct {name}) == {}u, \"sizeof(struct {name}) differs from {mirror}\");\n",
            spec.size
        ));
        c.push_str(&format!(
            "_Static_assert(_Alignof(struct {name}) == {}u, \"_Alignof(struct {name}) differs from {mirror}\");\n",
            spec.align
        ));
        for field in &spec.fields {
            c.push_str(&format!(
                "_Static_assert(__builtin_offsetof(struct {name}, {field}) == {offset}u, \
                 \"offsetof({name}, {field}) differs from {mirror}\");\n",
                field = field.name,
                offset = field.offset
            ));
        }
        c.push('\n');
    }
}

fn generate_leftover_c(structs: &[StructSpec]) -> String {
    let mut c = String::from(
        "/* Generated by `cargo xtask abi-check`. Every expected value on the\n\
          * right-hand side was produced by the Rust compiler from the mirror in\n\
          * crates/flux-core/src/abi.rs; clang computes the left-hand side from\n\
          * bpf/include/flux_abi.h. Do not edit. */\n\
         #include \"flux_abi.h\"\n\n",
    );
    emit_struct_asserts(&mut c, structs, "the abi.rs mirror");
    for (name, value) in numeric_defines().iter().chain(enum_members().iter()) {
        c.push_str(&format!(
            "_Static_assert((unsigned long long)({name}) == {value}ULL, \"{name} differs from the abi.rs mirror\");\n"
        ));
    }
    c
}

fn generate_kmod_c(structs: &[StructSpec]) -> String {
    let mut c = String::from(
        "/* Generated by `cargo xtask abi-check`. Every expected value on the\n\
          * right-hand side was produced by the Rust compiler from the mirror in\n\
          * crates/flux-core/src/kmod_uapi.rs; clang computes the left-hand side\n\
          * from kmod/fluxrs.h under FLUXRS_UAPI_ONLY. Do not edit. */\n\
         #define FLUXRS_UAPI_ONLY\n\
         #include \"fluxrs.h\"\n\n",
    );
    emit_struct_asserts(&mut c, structs, "the kmod_uapi.rs mirror");
    for (name, value) in kmod_numeric_defines() {
        c.push_str(&format!(
            "_Static_assert((unsigned long long)({name}) == {value}ULL, \"{name} differs from the kmod_uapi.rs mirror\");\n"
        ));
    }
    c
}

fn clang_fsyntax_only(
    clang: &str,
    c_path: &std::path::Path,
    includes: &[std::path::PathBuf],
    failures: &mut Vec<String>,
    label: &str,
) {
    for target in TARGETS {
        let mut command = Command::new(clang);
        command
            .arg("-x")
            .arg("c")
            .arg("-std=c11")
            .arg("-fsyntax-only")
            .arg("-nostdinc")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg(format!("--target={target}"));
        for include in includes {
            command.arg("-I").arg(include);
        }
        command.arg(c_path);
        let output = match command.output() {
            Ok(output) => output,
            Err(error) => {
                failures.push(format!("failed to run `{clang}`: {error}"));
                return;
            }
        };
        if !output.status.success() {
            failures.push(format!(
                "clang ({target}) rejected {label} assertions:\n{}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
}

fn check_define_set(
    header_label: &str,
    in_header: &std::collections::BTreeSet<&str>,
    known: &std::collections::BTreeSet<&str>,
    failures: &mut Vec<String>,
) {
    for name in in_header.difference(known) {
        failures.push(format!(
            "{header_label} defines `{name}` but the Rust mirror (via xtask) does not know it"
        ));
    }
    for name in known.difference(in_header) {
        failures.push(format!(
            "the Rust mirror expects `{name}` but {header_label} does not define it"
        ));
    }
}

pub fn run() -> Result<(), String> {
    let root = util::repo_root();
    let leftover_path = root.join("bpf/include/flux_abi.h");
    let leftover_header = util::read_text(&leftover_path)?;
    let leftover_defines = cdefs::parse_defines(&leftover_header);
    let kmod_path = root.join("kmod/fluxrs.h");
    let kmod_header = util::read_text(&kmod_path)?;
    let kmod_defines = cdefs::parse_defines(&kmod_header);
    let mut failures: Vec<String> = Vec::new();

    let leftover_known: std::collections::BTreeSet<&str> = numeric_defines()
        .iter()
        .map(|(n, _)| *n)
        .chain(string_defines().iter().map(|(n, _)| *n))
        .chain(std::iter::once("FLUX_ABI_H"))
        .collect();
    let leftover_in_header: std::collections::BTreeSet<&str> =
        leftover_defines.iter().map(|d| d.name.as_str()).collect();
    check_define_set(
        "flux_abi.h",
        &leftover_in_header,
        &leftover_known,
        &mut failures,
    );

    let kmod_known: std::collections::BTreeSet<&str> = kmod_numeric_defines()
        .iter()
        .map(|(n, _)| *n)
        .chain(std::iter::once("FLUXRS_H"))
        .collect();
    let kmod_in_header: std::collections::BTreeSet<&str> =
        kmod_defines.iter().map(|d| d.name.as_str()).collect();
    check_define_set("fluxrs.h", &kmod_in_header, &kmod_known, &mut failures);

    let mut strings_checked = 0usize;
    for (name, expected) in string_defines() {
        let Some(def) = leftover_defines.iter().find(|d| d.name == name) else {
            continue;
        };
        match &def.string_value {
            Some(actual) if actual == expected => strings_checked += 1,
            Some(actual) => failures.push(format!(
                "{}:{}: {name} is \"{actual}\" in the header but \"{expected}\" in abi.rs",
                leftover_path.display(),
                def.line
            )),
            None => failures.push(format!(
                "{}:{}: {name} is not a string define but abi.rs mirrors it as \"{expected}\"",
                leftover_path.display(),
                def.line
            )),
        }
    }

    let leftover_structs = struct_specs();
    let kmod_structs = kmod_struct_specs();
    let work = crate::util::target_dir(&root)?.join("xtask/abi-check");
    util::write_bytes(
        &work.join("include/linux/types.h"),
        LINUX_TYPES_STUB.as_bytes(),
    )?;
    util::write_bytes(&work.join("include/linux/in6.h"), LINUX_IN6_STUB.as_bytes())?;
    util::write_bytes(
        &work.join("include/linux/ioctl.h"),
        LINUX_IOCTL_STUB.as_bytes(),
    )?;
    let leftover_c = work.join("leftover_abi_check.c");
    util::write_bytes(
        &leftover_c,
        generate_leftover_c(&leftover_structs).as_bytes(),
    )?;
    let kmod_c = work.join("kmod_abi_check.c");
    util::write_bytes(&kmod_c, generate_kmod_c(&kmod_structs).as_bytes())?;

    let clang = util::clang();
    clang_fsyntax_only(
        &clang,
        &leftover_c,
        &[work.join("include"), root.join("bpf/include")],
        &mut failures,
        "leftover flux_abi.h",
    );
    clang_fsyntax_only(
        &clang,
        &kmod_c,
        &[work.join("include"), root.join("kmod")],
        &mut failures,
        "live fluxrs.h",
    );

    if !failures.is_empty() {
        for failure in &failures {
            eprintln!("abi-check: {failure}");
        }
        return Err(format!(
            "{} mismatch(es) between C headers and Rust mirrors",
            failures.len()
        ));
    }

    let leftover_fields: usize = leftover_structs.iter().map(|s| s.fields.len()).sum();
    let kmod_fields: usize = kmod_structs.iter().map(|s| s.fields.len()).sum();
    for spec in leftover_structs.iter().chain(kmod_structs.iter()) {
        println!(
            "abi-check: struct {:<18} size {:>4}  align {}  {:>2} field offsets OK",
            spec.c_name,
            spec.size,
            spec.align,
            spec.fields.len()
        );
    }
    println!(
        "abi-check: OK — leftover {} structs / {} fields, {} numeric, {} enums, \
         {strings_checked} strings; live {} structs / {} fields, {} numeric; clang targets: {}",
        leftover_structs.len(),
        leftover_fields,
        numeric_defines().len(),
        enum_members().len(),
        kmod_structs.len(),
        kmod_fields,
        kmod_numeric_defines().len(),
        TARGETS.join(", ")
    );
    Ok(())
}
