//! The steering program: which socket receives an admitted flow.
//!
//! [`crate::admission`] makes the kernel route a selected app's flow to
//! `local`. The packet then crosses loopback with its headers untouched and
//! reaches socket lookup carrying a destination no socket on this device is
//! bound to. A `BPF_PROG_TYPE_SK_LOOKUP` program runs at exactly that point,
//! before the listener tables are consulted, and hands the flow to the
//! engine's transparent listener.
//!
//! The whole predicate is two questions about the addresses:
//!
//! * the destination is **not** an address of this device — otherwise this is
//!   ordinary local traffic and the lookup carries on as if Flux did not
//!   exist;
//! * the source **is** an address of this device — so a connection arriving
//!   from the network is never touched, even in the instant between an
//!   address appearing on an interface and [`SELF4`]/[`SELF6`] learning it.
//!
//! A packet satisfying both can only have been delivered by a `local` route
//! for a foreign destination, and Flux's capture routes are the ones that do
//! that. Nothing else is consulted: no UID, no port, no mark.
//!
//! Such a flow belongs to the engine or to nobody. When the engine's slot is
//! empty, or the kernel refuses the selection, the verdict is `SK_DROP`: the
//! ordinary lookup would otherwise go on to any socket bound to the same
//! port on every address, and hand it one app's traffic for another's.
//! Every other lookup gets `SK_PASS` and carries on as if Flux did not exist.
//!
//! It is attached to the network namespace through a BPF link, and the link,
//! the program and the maps are held only by file descriptors of the daemon.
//! When the daemon dies they are gone, by the same close that withdraws the
//! capture routes.

use crate::bpf::{Assembler, Helper, Insn, Reg, FP};

/// A map's shape, as `BPF_MAP_CREATE` needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapSpec {
    /// Kernel object name, at most 15 bytes.
    pub name: &'static str,
    /// `enum bpf_map_type`.
    pub kind: MapKind,
    /// Key size in bytes.
    pub key_size: u32,
    /// Value size in bytes.
    pub value_size: u32,
    /// Capacity.
    pub max_entries: u32,
}

/// The map types the steering program uses (`enum bpf_map_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MapKind {
    /// `BPF_MAP_TYPE_HASH`.
    Hash = 1,
    /// `BPF_MAP_TYPE_PERCPU_ARRAY`.
    PercpuArray = 6,
    /// `BPF_MAP_TYPE_SOCKMAP`.
    Sockmap = 15,
}

/// Most addresses one family may hold. A phone carries a few dozen; the
/// daemon refuses to arm rather than run with a set it could not store in
/// full, because a missing entry would steer local traffic.
pub const SELF_CAPACITY: u32 = 1024;

/// This device's IPv4 addresses, network byte order.
pub const SELF4: MapSpec = MapSpec {
    name: "flux_self4",
    kind: MapKind::Hash,
    key_size: 4,
    value_size: 1,
    max_entries: SELF_CAPACITY,
};

/// This device's IPv6 addresses.
pub const SELF6: MapSpec = MapSpec {
    name: "flux_self6",
    kind: MapKind::Hash,
    key_size: 16,
    value_size: 1,
    max_entries: SELF_CAPACITY,
};

/// The engine's listeners, one per [`Slot`]. A slot empties itself when its
/// socket is closed, so a dead engine can never be steered to.
pub const LISTENERS: MapSpec = MapSpec {
    name: "flux_listeners",
    kind: MapKind::Sockmap,
    key_size: 4,
    // Written as a socket descriptor, read back as the socket's cookie.
    value_size: 8,
    max_entries: Slot::COUNT,
};

/// One `u64` per ([`Outcome`], [`Slot`]) per CPU.
pub const COUNTERS: MapSpec = MapSpec {
    name: "flux_counters",
    kind: MapKind::PercpuArray,
    key_size: 4,
    value_size: 8,
    max_entries: Outcome::COUNT * Slot::COUNT,
};

/// Kernel object name of the program.
pub const PROGRAM_NAME: &str = "flux_steer";

/// Which listener a flow belongs to: family, then transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Slot {
    /// IPv4 TCP.
    Tcp4 = 0,
    /// IPv4 UDP.
    Udp4 = 1,
    /// IPv6 TCP.
    Tcp6 = 2,
    /// IPv6 UDP.
    Udp6 = 3,
}

impl Slot {
    /// Number of slots.
    pub const COUNT: u32 = 4;
    /// Every slot, in index order.
    pub const ALL: [Slot; 4] = [Slot::Tcp4, Slot::Udp4, Slot::Tcp6, Slot::Udp6];

    /// Stable spelling for diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp4 => "tcp4",
            Self::Udp4 => "udp4",
            Self::Tcp6 => "tcp6",
            Self::Udp6 => "udp6",
        }
    }
}

/// What one lookup of an admitted flow ended in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Outcome {
    /// The listener was selected.
    Steered = 0,
    /// The slot was empty: no engine listener is registered. The flow gets
    /// no socket.
    Miss = 1,
    /// The kernel refused the selection. The flow gets no socket.
    Error = 2,
}

impl Outcome {
    /// Number of outcomes.
    pub const COUNT: u32 = 3;

    /// Index of this outcome's counter for `slot` in [`COUNTERS`].
    pub const fn counter(self, slot: Slot) -> u32 {
        self as u32 * Slot::COUNT + slot as u32
    }
}

/// Descriptors of the four maps, open in the process that loads the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Maps {
    /// [`SELF4`].
    pub self4: i32,
    /// [`SELF6`].
    pub self6: i32,
    /// [`LISTENERS`].
    pub listeners: i32,
    /// [`COUNTERS`].
    pub counters: i32,
}

// `struct bpf_sk_lookup`, include/uapi/linux/bpf.h. Addresses are network
// byte order.
const CTX_FAMILY: i16 = 8;
const CTX_PROTOCOL: i16 = 12;
const CTX_REMOTE_IP4: i16 = 16;
const CTX_REMOTE_IP6: i16 = 20;
const CTX_LOCAL_IP4: i16 = 40;
const CTX_LOCAL_IP6: i16 = 44;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;
/// `SK_DROP`: this lookup finds no socket, unless another program selected
/// one.
const SK_DROP: i32 = 0;
/// `SK_PASS`: carry on with the lookup, using the selected socket if any.
const SK_PASS: i32 = 1;

// Stack slots (16 bytes total, 16-byte aligned). Address keys and listener/
// counter keys have disjoint lifetimes: `SLOT` is written only after address
// checks finish, and `COUNTERS` reuses it directly on the `Steered` hot path.
const KEY4: i16 = -16;
const KEY6: i16 = -16;
const SLOT: i16 = -16;

// Callee-saved registers, fixed for the whole program. R9 holds the result
// of the selection until it has been tested, and the verdict from then on.
const CTX: Reg = Reg::R6;
const SLOT_REG: Reg = Reg::R7;
const SOCK: Reg = Reg::R8;
const RESULT: Reg = Reg::R9;
const VERDICT: Reg = Reg::R9;

/// Assembles the program against `maps` (compatible with Linux 5.15+).
pub fn program(maps: Maps) -> Vec<Insn> {
    let mut asm = Assembler::new();
    let v6 = asm.label();
    let v6_lookup_dst = asm.label();
    let v4_sent_here = asm.label();
    let transport = asm.label();
    let select = asm.label();
    let miss = asm.label();
    let error = asm.label();
    let count = asm.label();
    let verdict = asm.label();
    let pass = asm.label();

    asm.mov(CTX, Reg::R1);
    asm.load32(Reg::R1, CTX, CTX_FAMILY);
    asm.jne32(Reg::R1, AF_INET, v6);

    // IPv4. An address word is network byte order, so its first octet is the
    // low byte of the register on the little-endian targets Flux supports.
    // 127/8 is tested by value before touching the stack or `self4`: only
    // 127.0.0.1 is an address the kernel reports, but all of 127/8 is this
    // device.
    asm.load32(Reg::R1, CTX, CTX_LOCAL_IP4);
    asm.mov(Reg::R2, Reg::R1);
    asm.and_imm(Reg::R2, 0xff);
    asm.jeq32(Reg::R2, 127, pass);
    asm.store32(FP, KEY4, Reg::R1);
    lookup(&mut asm, maps.self4, KEY4);
    asm.jnonnull(Reg::R0, pass);
    asm.load32(Reg::R1, CTX, CTX_REMOTE_IP4);
    asm.mov(Reg::R2, Reg::R1);
    asm.and_imm(Reg::R2, 0xff);
    asm.jeq32(Reg::R2, 127, v4_sent_here);
    asm.store32(FP, KEY4, Reg::R1);
    lookup(&mut asm, maps.self4, KEY4);
    asm.jnull(Reg::R0, pass);
    asm.bind(v4_sent_here);
    asm.mov_imm(SLOT_REG, Slot::Tcp4 as i32);
    asm.ja(transport);

    // IPv6. Fast-pass `fe80::/10` (after 1 ctx word load) and `::` / `::1`
    // before touching `self6`, skipping the 16-byte hash lookup on local
    // loopback and link-local traffic. Network-byte-order masks are built via
    // `u32::from_ne_bytes` so little-endian arm64/x86_64 word layouts are
    // explicit and self-documenting.
    asm.bind(v6);
    asm.jne32(Reg::R1, AF_INET6, pass);
    asm.load32(Reg::R1, CTX, CTX_LOCAL_IP6);
    asm.mov(Reg::R2, Reg::R1);
    asm.and_imm(Reg::R2, u32::from_ne_bytes([0xff, 0xc0, 0, 0]) as i32);
    asm.jeq32(Reg::R2, u32::from_ne_bytes([0xfe, 0x80, 0, 0]), pass);
    asm.store32(FP, KEY6, Reg::R1);
    asm.load32(Reg::R2, CTX, CTX_LOCAL_IP6 + 4);
    asm.store32(FP, KEY6 + 4, Reg::R2);
    asm.load32(Reg::R3, CTX, CTX_LOCAL_IP6 + 8);
    asm.store32(FP, KEY6 + 8, Reg::R3);
    asm.load32(Reg::R4, CTX, CTX_LOCAL_IP6 + 12);
    asm.store32(FP, KEY6 + 12, Reg::R4);
    asm.jne32(Reg::R1, 0, v6_lookup_dst);
    asm.jne32(Reg::R2, 0, v6_lookup_dst);
    asm.jne32(Reg::R3, 0, v6_lookup_dst);
    asm.jeq32(Reg::R4, u32::from_ne_bytes([0, 0, 0, 1]), pass);
    asm.jeq32(Reg::R4, 0, pass);
    asm.bind(v6_lookup_dst);
    lookup(&mut asm, maps.self6, KEY6);
    asm.jnonnull(Reg::R0, pass);
    copy_ip6(&mut asm, CTX_REMOTE_IP6);
    lookup(&mut asm, maps.self6, KEY6);
    asm.jnull(Reg::R0, pass);
    asm.mov_imm(SLOT_REG, Slot::Tcp6 as i32);

    asm.bind(transport);
    asm.load32(Reg::R1, CTX, CTX_PROTOCOL);
    asm.jeq32(Reg::R1, IPPROTO_TCP, select);
    asm.jne32(Reg::R1, IPPROTO_UDP, pass);
    asm.add_imm(SLOT_REG, 1);

    // A SOCKMAP lookup takes a reference on the socket; every path from here
    // releases it before leaving.
    asm.bind(select);
    asm.store32(FP, SLOT, SLOT_REG);
    lookup(&mut asm, maps.listeners, SLOT);
    asm.jnull(Reg::R0, miss);
    asm.mov(SOCK, Reg::R0);
    asm.mov(Reg::R1, CTX);
    asm.mov(Reg::R2, SOCK);
    asm.mov_imm(Reg::R3, 0);
    asm.call(Helper::SkAssign);
    asm.mov(RESULT, Reg::R0);
    asm.mov(Reg::R1, SOCK);
    asm.call(Helper::SkRelease);
    asm.jne32(RESULT, 0, error);
    // `SLOT` already holds `SLOT_REG == Outcome::Steered.counter(slot)`.
    const { assert!(Outcome::Steered.counter(Slot::Tcp4) == 0) };
    asm.mov_imm(VERDICT, SK_PASS);

    // counters[*(u32 *)(fp + SLOT)] += 1 on this CPU.
    asm.bind(count);
    lookup(&mut asm, maps.counters, SLOT);
    asm.jnull(Reg::R0, verdict);
    asm.load64(Reg::R1, Reg::R0, 0);
    asm.add_imm(Reg::R1, 1);
    asm.store64(Reg::R0, 0, Reg::R1);

    // A flow of Flux's own: steered, or without a socket.
    asm.bind(verdict);
    asm.mov(Reg::R0, VERDICT);
    asm.exit();

    // Cold paths live after `verdict` so `Steered` falls through without a jump.
    asm.bind(miss);
    asm.add_imm(SLOT_REG, Outcome::Miss.counter(Slot::Tcp4) as i32);
    asm.store32(FP, SLOT, SLOT_REG);
    asm.mov_imm(VERDICT, SK_DROP);
    asm.ja(count);

    asm.bind(error);
    asm.add_imm(SLOT_REG, Outcome::Error.counter(Slot::Tcp4) as i32);
    asm.store32(FP, SLOT, SLOT_REG);
    asm.mov_imm(VERDICT, SK_DROP);
    asm.ja(count);

    // Not Flux's.
    asm.bind(pass);
    asm.mov_imm(Reg::R0, SK_PASS);
    asm.exit();

    asm.finish()
        .expect("the steering program is assembled from constants")
}

/// `R0 = bpf_map_lookup_elem(map, fp + key)`.
fn lookup(asm: &mut Assembler, map: i32, key: i16) {
    asm.map(Reg::R1, map);
    asm.mov(Reg::R2, FP);
    asm.add_imm(Reg::R2, i32::from(key));
    asm.call(Helper::MapLookupElem);
}

/// Copies the four words of an IPv6 address from the context to [`KEY6`].
/// The context only permits word-sized loads.
fn copy_ip6(asm: &mut Assembler, field: i16) {
    for word in 0..4 {
        asm.load32(Reg::R1, CTX, field + 4 * word);
        asm.store32(FP, KEY6 + 4 * word, Reg::R1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const MAPS: Maps = Maps {
        self4: 101,
        self6: 102,
        listeners: 103,
        counters: 104,
    };

    /// What a register holds. The interpreter is as strict as the verifier
    /// about the things that matter here: no read of a clobbered register, no
    /// arithmetic on a pointer other than the frame pointer, no dereference of
    /// a pointer that may be NULL, no leaked socket reference.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Val {
        Uninit,
        Scalar(u64),
        Ctx,
        Stack(i64),
        Map(i32),
        /// Non-NULL result of a lookup in a self-address map.
        Present,
        /// Pointer to one counter cell.
        Counter(usize),
        /// A referenced socket from the given slot.
        Sock(u32),
    }

    struct Machine {
        self4: BTreeSet<[u8; 4]>,
        self6: BTreeSet<[u8; 16]>,
        listeners: [bool; Slot::COUNT as usize],
        assign_result: i64,
        counters: [u64; (Outcome::COUNT * Slot::COUNT) as usize],
        assigned: Option<u32>,
        references: i32,
        self4_lookups: u32,
        self6_lookups: u32,
    }

    #[derive(Clone, Copy)]
    struct Flow {
        family: u32,
        protocol: u32,
        src: [u8; 16],
        dst: [u8; 16],
    }

    impl Flow {
        fn v4(protocol: u32, src: Ipv4Addr, dst: Ipv4Addr) -> Self {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s[..4].copy_from_slice(&src.octets());
            d[..4].copy_from_slice(&dst.octets());
            Self {
                family: AF_INET,
                protocol,
                src: s,
                dst: d,
            }
        }

        fn v6(protocol: u32, src: Ipv6Addr, dst: Ipv6Addr) -> Self {
            Self {
                family: AF_INET6,
                protocol,
                src: src.octets(),
                dst: dst.octets(),
            }
        }

        /// `struct bpf_sk_lookup` as the kernel fills it.
        fn context(self) -> [u8; 64] {
            let mut ctx = [0u8; 64];
            ctx[8..12].copy_from_slice(&self.family.to_ne_bytes());
            ctx[12..16].copy_from_slice(&self.protocol.to_ne_bytes());
            if self.family == AF_INET {
                ctx[16..20].copy_from_slice(&self.src[..4]);
                ctx[40..44].copy_from_slice(&self.dst[..4]);
            } else {
                ctx[20..36].copy_from_slice(&self.src);
                ctx[44..60].copy_from_slice(&self.dst);
            }
            ctx
        }
    }

    impl Machine {
        fn new() -> Self {
            Self {
                self4: BTreeSet::from([[127, 0, 0, 1], [192, 168, 1, 5], [10, 20, 30, 40]]),
                self6: BTreeSet::from([
                    Ipv6Addr::LOCALHOST.octets(),
                    "2001:db8:1::5".parse::<Ipv6Addr>().unwrap().octets(),
                ]),
                listeners: [true; Slot::COUNT as usize],
                assign_result: 0,
                counters: [0; (Outcome::COUNT * Slot::COUNT) as usize],
                assigned: None,
                references: 0,
                self4_lookups: 0,
                self6_lookups: 0,
            }
        }

        /// Runs the program on one lookup and returns its verdict.
        fn run(&mut self, flow: Flow) -> u64 {
            let program = program(MAPS);
            let ctx = flow.context();
            let mut stack = [0u8; 64];
            let mut written = [false; 64];
            let mut reg = [Val::Uninit; 11];
            reg[1] = Val::Ctx;
            reg[10] = Val::Stack(0);
            self.assigned = None;
            let mut pc = 0usize;
            for _ in 0..10_000 {
                let insn = program[pc];
                let (dst, src) = (insn.dst as usize, insn.src as usize);
                pc += 1;
                match insn.code {
                    0xbf => reg[dst] = read(&reg, src),
                    0xb7 => reg[dst] = Val::Scalar(insn.imm as i64 as u64),
                    0x07 => {
                        reg[dst] = match read(&reg, dst) {
                            Val::Scalar(v) => Val::Scalar(v.wrapping_add(insn.imm as i64 as u64)),
                            Val::Stack(off) => Val::Stack(off + i64::from(insn.imm)),
                            other => panic!("add on {other:?} at {}", pc - 1),
                        }
                    }
                    0x57 => {
                        let Val::Scalar(v) = read(&reg, dst) else {
                            panic!("and on a pointer at {}", pc - 1);
                        };
                        reg[dst] = Val::Scalar(v & insn.imm as i64 as u64);
                    }
                    0x61 | 0x79 => {
                        let width = if insn.code == 0x61 { 4 } else { 8 };
                        let value = match read(&reg, src) {
                            Val::Ctx => {
                                assert_eq!(width, 4, "context loads are word-sized");
                                let at = insn.off as usize;
                                assert_eq!(at % 4, 0);
                                u64::from(u32::from_ne_bytes(ctx[at..at + 4].try_into().unwrap()))
                            }
                            Val::Counter(index) => {
                                assert_eq!((width, insn.off), (8, 0));
                                self.counters[index]
                            }
                            other => panic!("load through {other:?} at {}", pc - 1),
                        };
                        reg[dst] = Val::Scalar(value);
                    }
                    0x63 | 0x7b => {
                        let width = if insn.code == 0x63 { 4 } else { 8 };
                        let Val::Scalar(value) = read(&reg, src) else {
                            panic!("store of a pointer at {}", pc - 1);
                        };
                        match read(&reg, dst) {
                            Val::Stack(base) => {
                                let at = stack_index(base + i64::from(insn.off), width);
                                stack[at..at + width]
                                    .copy_from_slice(&value.to_ne_bytes()[..width]);
                                written[at..at + width].fill(true);
                            }
                            Val::Counter(index) => {
                                assert_eq!((width, insn.off), (8, 0));
                                self.counters[index] = value;
                            }
                            other => panic!("store through {other:?} at {}", pc - 1),
                        }
                    }
                    0x18 => {
                        assert_eq!(insn.src, 1, "only map descriptors are loaded");
                        reg[dst] = Val::Map(insn.imm);
                        pc += 1;
                    }
                    0x85 => {
                        reg[0] = self.call(insn.imm, &reg, &stack, &written);
                        for clobbered in &mut reg[1..=5] {
                            *clobbered = Val::Uninit;
                        }
                    }
                    0x05 => pc = jump(pc, insn.off),
                    0x16 | 0x56 => {
                        let Val::Scalar(v) = read(&reg, dst) else {
                            panic!("32-bit compare of a pointer at {}", pc - 1);
                        };
                        let equal = v as u32 == insn.imm as u32;
                        if equal == (insn.code == 0x16) {
                            pc = jump(pc, insn.off);
                        }
                    }
                    0x15 | 0x55 => {
                        assert_eq!(insn.imm, 0, "64-bit compares are NULL tests");
                        let null = match read(&reg, dst) {
                            Val::Scalar(0) => true,
                            Val::Present | Val::Counter(_) | Val::Sock(_) => false,
                            other => panic!("NULL test of {other:?} at {}", pc - 1),
                        };
                        if null == (insn.code == 0x15) {
                            pc = jump(pc, insn.off);
                        }
                    }
                    0x95 => {
                        assert_eq!(self.references, 0, "socket reference leaked");
                        let Val::Scalar(verdict) = read(&reg, 0) else {
                            panic!("exit without a scalar verdict");
                        };
                        return verdict;
                    }
                    code => panic!("unexpected opcode {code:#x} at {}", pc - 1),
                }
            }
            panic!("program did not terminate");
        }

        fn call(
            &mut self,
            helper: i32,
            reg: &[Val; 11],
            stack: &[u8; 64],
            written: &[bool],
        ) -> Val {
            match helper {
                1 => {
                    let (Val::Map(fd), Val::Stack(key)) = (read(reg, 1), read(reg, 2)) else {
                        panic!("map_lookup_elem(map, stack key) expected");
                    };
                    let bytes = |len: usize| {
                        let at = stack_index(key, len);
                        assert!(
                            written[at..at + len].iter().all(|w| *w),
                            "key reads uninitialised stack"
                        );
                        &stack[at..at + len]
                    };
                    if fd == MAPS.self4 {
                        self.self4_lookups += 1;
                        let key: [u8; 4] = bytes(4).try_into().unwrap();
                        present(self.self4.contains(&key))
                    } else if fd == MAPS.self6 {
                        self.self6_lookups += 1;
                        let key: [u8; 16] = bytes(16).try_into().unwrap();
                        present(self.self6.contains(&key))
                    } else if fd == MAPS.listeners {
                        let slot = u32::from_ne_bytes(bytes(4).try_into().unwrap());
                        if slot < Slot::COUNT && self.listeners[slot as usize] {
                            self.references += 1;
                            Val::Sock(slot)
                        } else {
                            Val::Scalar(0)
                        }
                    } else if fd == MAPS.counters {
                        let index = u32::from_ne_bytes(bytes(4).try_into().unwrap()) as usize;
                        if index < self.counters.len() {
                            Val::Counter(index)
                        } else {
                            Val::Scalar(0)
                        }
                    } else {
                        panic!("lookup in unknown map {fd}");
                    }
                }
                124 => {
                    let (Val::Ctx, Val::Sock(slot), Val::Scalar(0)) =
                        (read(reg, 1), read(reg, 2), read(reg, 3))
                    else {
                        panic!("sk_assign(ctx, sock, 0) expected");
                    };
                    if self.assign_result == 0 {
                        self.assigned = Some(slot);
                    }
                    Val::Scalar(self.assign_result as u64)
                }
                86 => {
                    let Val::Sock(_) = read(reg, 1) else {
                        panic!("sk_release(sock) expected");
                    };
                    self.references -= 1;
                    Val::Scalar(0)
                }
                other => panic!("unexpected helper {other}"),
            }
        }

        fn counter(&self, outcome: Outcome, slot: Slot) -> u64 {
            self.counters[outcome.counter(slot) as usize]
        }

        fn total(&self) -> u64 {
            self.counters.iter().sum()
        }
    }

    fn read(reg: &[Val; 11], index: usize) -> Val {
        assert_ne!(reg[index], Val::Uninit, "read of uninitialised r{index}");
        reg[index]
    }

    fn present(hit: bool) -> Val {
        if hit {
            Val::Present
        } else {
            Val::Scalar(0)
        }
    }

    fn jump(pc: usize, off: i16) -> usize {
        (pc as i64 + i64::from(off)) as usize
    }

    fn stack_index(offset: i64, width: usize) -> usize {
        assert!(
            (-64..0).contains(&offset) && offset + width as i64 <= 0,
            "stack access at fp{offset} of {width} bytes is out of the frame"
        );
        (64 + offset) as usize
    }

    const PASS: u64 = SK_PASS as u64;
    const DROP: u64 = SK_DROP as u64;
    const OURS4: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 5);
    const REMOTE4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

    fn ours6() -> Ipv6Addr {
        "2001:db8:1::5".parse().unwrap()
    }

    fn remote6() -> Ipv6Addr {
        "2001:db8:ffff::9".parse().unwrap()
    }

    #[test]
    fn a_flow_from_this_device_to_a_foreign_address_is_steered_by_family_and_transport() {
        let cases = [
            (Flow::v4(IPPROTO_TCP, OURS4, REMOTE4), Slot::Tcp4),
            (Flow::v4(IPPROTO_UDP, OURS4, REMOTE4), Slot::Udp4),
            (Flow::v6(IPPROTO_TCP, ours6(), remote6()), Slot::Tcp6),
            (Flow::v6(IPPROTO_UDP, ours6(), remote6()), Slot::Udp6),
        ];
        for (flow, slot) in cases {
            let mut machine = Machine::new();
            assert_eq!(machine.run(flow), PASS);
            assert_eq!(machine.assigned, Some(slot as u32), "{}", slot.as_str());
            assert_eq!(machine.counter(Outcome::Steered, slot), 1);
            assert_eq!(machine.total(), 1);
        }
    }

    #[test]
    fn traffic_addressed_to_this_device_is_never_touched() {
        let flows = [
            // An inbound connection from the network.
            Flow::v4(IPPROTO_TCP, REMOTE4, OURS4),
            // This device talking to itself, on either of its addresses.
            Flow::v4(IPPROTO_TCP, OURS4, OURS4),
            Flow::v4(IPPROTO_UDP, OURS4, Ipv4Addr::new(10, 20, 30, 40)),
            // All of 127/8 is this device, not only the one reported address.
            Flow::v4(
                IPPROTO_TCP,
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(127, 0, 0, 53),
            ),
            Flow::v4(IPPROTO_UDP, OURS4, Ipv4Addr::new(127, 9, 9, 9)),
            Flow::v6(IPPROTO_TCP, remote6(), ours6()),
            Flow::v6(IPPROTO_TCP, Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST),
            Flow::v6(IPPROTO_UDP, ours6(), ours6()),
        ];
        for flow in flows {
            let mut machine = Machine::new();
            assert_eq!(machine.run(flow), PASS);
            assert_eq!(machine.assigned, None);
            assert_eq!(machine.total(), 0);
        }
    }

    #[test]
    fn a_source_that_is_not_this_device_is_never_steered() {
        // A reply from the engine's transparent socket, and anything a
        // foreign `local` route might deliver from the network.
        let flows = [
            Flow::v4(IPPROTO_UDP, REMOTE4, Ipv4Addr::new(198, 51, 100, 77)),
            Flow::v4(IPPROTO_TCP, REMOTE4, Ipv4Addr::new(8, 8, 8, 8)),
            Flow::v6(IPPROTO_UDP, remote6(), "2001:db8:2::1".parse().unwrap()),
        ];
        for flow in flows {
            let mut machine = Machine::new();
            assert_eq!(machine.run(flow), PASS);
            assert_eq!(machine.assigned, None);
            assert_eq!(machine.total(), 0);
        }
    }

    #[test]
    fn a_loopback_source_counts_as_this_device() {
        // A socket bound to 127.0.0.2 that connects out is still an app on
        // this device, and only a capture route delivers it here.
        let mut machine = Machine::new();
        let flow = Flow::v4(IPPROTO_TCP, Ipv4Addr::new(127, 0, 0, 2), REMOTE4);
        assert_eq!(machine.run(flow), PASS);
        assert_eq!(machine.assigned, Some(Slot::Tcp4 as u32));
    }

    #[test]
    fn other_families_and_transports_pass_untouched() {
        let mut other_family = Flow::v4(IPPROTO_TCP, OURS4, REMOTE4);
        other_family.family = 1;
        let flows = [
            other_family,
            // SCTP, and ICMP as a datagram socket would present it.
            Flow::v4(132, OURS4, REMOTE4),
            Flow::v6(58, ours6(), remote6()),
        ];
        for flow in flows {
            let mut machine = Machine::new();
            assert_eq!(machine.run(flow), PASS);
            assert_eq!(machine.assigned, None);
            assert_eq!(machine.total(), 0);
        }
    }

    #[test]
    fn an_empty_slot_is_a_counted_miss_and_the_flow_gets_no_socket() {
        for (flow, slot) in [
            (Flow::v4(IPPROTO_TCP, OURS4, REMOTE4), Slot::Tcp4),
            (Flow::v4(IPPROTO_UDP, OURS4, REMOTE4), Slot::Udp4),
            (Flow::v6(IPPROTO_TCP, ours6(), remote6()), Slot::Tcp6),
            (Flow::v6(IPPROTO_UDP, ours6(), remote6()), Slot::Udp6),
        ] {
            let mut machine = Machine::new();
            machine.listeners = [false; Slot::COUNT as usize];
            // Not PASS: the ordinary lookup would go on to a socket bound to
            // this port on every address.
            assert_eq!(machine.run(flow), DROP, "{}", slot.as_str());
            assert_eq!(machine.assigned, None);
            assert_eq!(machine.counter(Outcome::Miss, slot), 1);
            assert_eq!(machine.total(), 1);
        }
    }

    #[test]
    fn a_refused_selection_is_counted_and_the_reference_is_released() {
        let mut machine = Machine::new();
        machine.assign_result = -17; // -EEXIST: another program chose first.
        assert_eq!(machine.run(Flow::v4(IPPROTO_UDP, OURS4, REMOTE4)), DROP);
        assert_eq!(machine.assigned, None);
        assert_eq!(machine.counter(Outcome::Error, Slot::Udp4), 1);
        assert_eq!(machine.total(), 1);
        // `run` itself asserts no reference is left at exit.
    }

    #[test]
    fn only_a_flow_of_its_own_is_ever_denied_a_socket() {
        // With nothing registered at all, everything that is not Flux's still
        // passes: an empty slot is not a reason to touch anybody else.
        let mut other_family = Flow::v4(IPPROTO_TCP, OURS4, REMOTE4);
        other_family.family = 1;
        let not_ours = [
            Flow::v4(IPPROTO_TCP, REMOTE4, OURS4),
            Flow::v4(IPPROTO_UDP, OURS4, OURS4),
            Flow::v4(IPPROTO_UDP, OURS4, Ipv4Addr::new(127, 0, 0, 53)),
            Flow::v4(IPPROTO_TCP, REMOTE4, Ipv4Addr::new(8, 8, 8, 8)),
            Flow::v4(132, OURS4, REMOTE4),
            Flow::v6(IPPROTO_UDP, remote6(), ours6()),
            Flow::v6(IPPROTO_TCP, ours6(), ours6()),
            Flow::v6(58, ours6(), remote6()),
            other_family,
        ];
        for flow in not_ours {
            let mut machine = Machine::new();
            machine.listeners = [false; Slot::COUNT as usize];
            assert_eq!(machine.run(flow), PASS);
            assert_eq!(machine.total(), 0);
        }
    }

    #[test]
    fn address_words_with_the_top_bit_set_compare_correctly() {
        // 255.x and ffxx:: put the sign bit in the loaded word; a 64-bit
        // compare against a sign-extended immediate would misjudge these.
        let mut machine = Machine::new();
        machine.self4.insert([240, 1, 2, 250]);
        let from = Ipv4Addr::new(240, 1, 2, 250);
        assert_eq!(machine.run(Flow::v4(IPPROTO_TCP, from, REMOTE4)), PASS);
        assert_eq!(machine.assigned, Some(Slot::Tcp4 as u32));
        assert_eq!(machine.run(Flow::v4(IPPROTO_TCP, REMOTE4, from)), PASS);
        assert_eq!(machine.assigned, None);
    }

    #[test]
    fn ipv6_loopback_unspecified_and_link_local_fast_pass_without_map_lookup() {
        // Every address below MUST return SK_PASS with ZERO `self6` lookups,
        // even when `self6` is completely empty.
        let fast_pass_dsts = [
            "::1",
            "::",
            "fe80::1",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        for dst in fast_pass_dsts {
            let mut machine = Machine::new();
            machine.self6.clear();
            let flow = Flow::v6(IPPROTO_UDP, ours6(), dst.parse().unwrap());
            assert_eq!(machine.run(flow), PASS, "dst {dst}");
            assert_eq!(machine.assigned, None, "dst {dst} must not be steered");
            assert_eq!(
                machine.self6_lookups, 0,
                "dst {dst} must bypass self6 hash lookup"
            );
            assert_eq!(machine.total(), 0);
        }

        // IPv4 127/8 fast-pass must also skip `self4` lookups completely.
        let mut machine = Machine::new();
        machine.self4.clear();
        assert_eq!(
            machine.run(Flow::v4(IPPROTO_UDP, OURS4, Ipv4Addr::new(127, 0, 0, 53))),
            PASS
        );
        assert_eq!(machine.assigned, None);
        assert_eq!(machine.self4_lookups, 0);

        // Adjacent non-link-local / non-loopback IPv6 addresses MUST NOT
        // fast-pass: fec0::1 (site-local), fe7f::1, ::ffff:203.0.113.9, and
        // global 2001:db8::1 must still consult `self6` and steer to Tcp6.
        for dst in ["fec0::1", "fe7f::1", "::ffff:203.0.113.9", "2001:db8::1"] {
            let mut machine = Machine::new();
            let flow = Flow::v6(IPPROTO_TCP, ours6(), dst.parse().unwrap());
            assert_eq!(machine.run(flow), PASS, "dst {dst}");
            assert_eq!(
                machine.assigned,
                Some(Slot::Tcp6 as u32),
                "dst {dst} must NOT fast-pass"
            );
            assert_eq!(
                machine.self6_lookups, 2,
                "dst {dst} must check both local and remote in self6"
            );
        }
    }

    #[test]
    fn every_jump_lands_on_an_instruction_boundary() {
        let prog = program(MAPS);
        let mut second_half = vec![false; prog.len()];
        for (index, insn) in prog.iter().enumerate() {
            if insn.code == 0x18 {
                second_half[index + 1] = true;
            }
        }
        for (index, insn) in prog.iter().enumerate() {
            let is_jump = matches!(insn.code & 0x07, 0x05 | 0x06)
                && !matches!(insn.code, 0x85 | 0x95)
                && !second_half[index];
            if is_jump {
                let target = (index as i64 + 1 + i64::from(insn.off)) as usize;
                assert!(target < prog.len(), "jump at {index} leaves the program");
                assert!(!second_half[target], "jump at {index} splits an LD_IMM64");
            }
        }
    }

    #[test]
    fn instruction_count_and_stack_frame_stay_minimal() {
        let prog = program(MAPS);
        assert_eq!(prog.len(), 107);
        for insn in &prog {
            if insn.code == 0x63 && insn.dst == FP as u8 {
                assert!(
                    (-16..=-4).contains(&insn.off),
                    "unexpected 32-bit stack store at fp{:+}",
                    insn.off
                );
            }
        }
    }

    #[test]
    fn the_program_references_exactly_its_four_maps() {
        let program = program(MAPS);
        let mut seen = BTreeSet::new();
        for insn in &program {
            if insn.code == 0x18 {
                assert_eq!(insn.src, 1);
                seen.insert(insn.imm);
            }
        }
        assert_eq!(
            seen,
            BTreeSet::from([MAPS.self4, MAPS.self6, MAPS.listeners, MAPS.counters])
        );
    }

    #[test]
    fn map_shapes_are_consistent() {
        for spec in [SELF4, SELF6, LISTENERS, COUNTERS] {
            assert!(
                spec.name.len() < 16,
                "{} exceeds BPF_OBJ_NAME_LEN",
                spec.name
            );
        }
        assert!(PROGRAM_NAME.len() < 16);
        assert_eq!(LISTENERS.max_entries, 4);
        assert_eq!(COUNTERS.max_entries, 12);
        assert_eq!(Outcome::Steered.counter(Slot::Tcp4), 0);
        assert_eq!(Outcome::Miss.counter(Slot::Udp4), 5);
        assert_eq!(Outcome::Error.counter(Slot::Udp6), 11);
        for (index, slot) in Slot::ALL.iter().enumerate() {
            assert_eq!(*slot as usize, index);
        }
    }
}
