//! Userspace mirror of `kmod/fluxrs.h` ioctl numbers and structs.
//!
//! Encoding matches Linux `asm-generic/ioctl.h` (`_IOC_WRITE=1`, 14-bit size).
//! Keep this file free of `libc`; `fluxd` issues the syscalls.

/// `FLUXRS_IOCTL_MAGIC`.
pub const MAGIC: u8 = b'F';

/// Maximum UIDs in one `FLUXRS_SET_UIDS` (kernel `fluxrs_uids.uids`).
/// Lockstep [`crate::abi::UID_SELECTED_MAX`].
pub const UID_SLOT_MAX: usize = 1024;

/// Maximum prefixes per family in one `FLUXRS_SET_BYPASS`.
/// Lockstep [`crate::abi::LPM_MAX_ENTRIES`].
pub const LPM_MAX: usize = 65536;

/// Maximum exact self-addresses per family in one `FLUXRS_SET_BYPASS`.
/// Lockstep [`crate::abi::SELF_ADDR_MAX_ENTRIES`].
pub const SELF_MAX: usize = 256;

/// Maximum `(ifindex, class)` rows in one `FLUXRS_SET_EGRESS_MAP`.
pub const EGRESS_MAX: usize = 256;

/// `FLUXRS_CLASS_OTHER` — map miss and unknown uplinks; still captured.
pub const CLASS_OTHER: u8 = 0;
/// `FLUXRS_CLASS_WIFI`.
pub const CLASS_WIFI: u8 = 1;
/// `FLUXRS_CLASS_CELLULAR`.
pub const CLASS_CELLULAR: u8 = 2;
/// `FLUXRS_CLASS_DOWNSTREAM`.
pub const CLASS_DOWNSTREAM: u8 = 3;

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((MAGIC as u32) << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
        | (size << IOC_SIZESHIFT)
}

const fn iow<T>(nr: u32) -> u32 {
    ioc(IOC_WRITE, nr, core::mem::size_of::<T>() as u32)
}

const fn ior<T>(nr: u32) -> u32 {
    ioc(IOC_READ, nr, core::mem::size_of::<T>() as u32)
}

/// Packed like `struct fluxrs_listeners`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Listeners {
    /// IPv4 listener address, network byte order.
    pub v4_addr: u32,
    /// IPv4 listener port, network byte order.
    pub v4_port: u16,
    /// Alignment pad.
    pub pad0: u16,
    /// IPv6 listener address, network byte order.
    pub v6_addr: [u8; 16],
    /// IPv6 listener port, network byte order.
    pub v6_port: u16,
    /// Alignment pad.
    pub pad1: u16,
}

/// Packed like `struct fluxrs_uids`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Uids {
    /// Number of occupied slots in [`Self::uids`].
    pub count: u32,
    /// Selected app UIDs; unused slots are 0.
    pub uids: [u32; UID_SLOT_MAX],
}

impl Default for Uids {
    fn default() -> Self {
        Self {
            count: 0,
            uids: [0; UID_SLOT_MAX],
        }
    }
}

/// Packed like `struct fluxrs_status`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// 1 while the control fd is held.
    pub live: u32,
    /// 1 when this build can steal (stage ≥ 2 and tproxy symbols if needed).
    pub steal_ready: u32,
    /// LOCAL_OUT hits on a selected UID.
    pub selected_seen: u64,
    /// Packets the worker stole (or delivered, at stage 6).
    pub stolen: u64,
    /// Selected packets whose TPROXY lookup missed or was not transparent.
    pub miss_listener: u64,
    /// Selected packets dropped because the steal queue was full.
    pub miss_queue: u64,
    /// Selected packets dropped in linearize / GSO reset / checksum.
    pub miss_prepare: u64,
    /// Selected packets dropped attaching loopback local dst.
    pub miss_dst: u64,
    /// UID hit, but `[capture]` turned the egress class off (H2b).
    pub miss_uplink: u64,
    /// Published `[capture] wifi` bit (1 steal / 0 accept).
    pub capture_wifi: u32,
    /// Published `[capture] cellular` bit (1 steal / 0 accept).
    pub capture_cellular: u32,
    /// Rows currently in the kernel egress-class map.
    pub egress_map_count: u32,
    /// Reserved: rc.7 batch 3 fills this with `tether_armed`.
    pub pad0: u32,
}

/// Packed like `struct fluxrs_bypass` (header only; arrays follow in the buffer).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bypass {
    /// `0` blacklist, `1` whitelist. Lockstep [`crate::abi::CidrMode`].
    pub cidr_mode: u32,
    /// Number of IPv4 prefixes that follow the header.
    pub v4_count: u32,
    /// Number of IPv6 prefixes that follow the IPv4 array.
    pub v6_count: u32,
    /// Number of exact IPv4 self-addresses.
    pub self4_count: u32,
    /// Number of exact IPv6 self-addresses.
    pub self6_count: u32,
}

/// Packed like `struct fluxrs_pfx4`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pfx4 {
    /// Network address, network byte order (in-memory bytes match the IP header).
    pub addr: u32,
    /// Prefix length `0..=32`.
    pub prefixlen: u8,
    /// [`crate::abi::BypassTag`] as `u8`.
    pub tag: u8,
    /// Alignment pad.
    pub pad: [u8; 2],
}

/// Packed like `struct fluxrs_pfx6`.
///
/// `align(4)` matches kernel `struct in6_addr` (union with `__be32`).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pfx6 {
    /// Network address, network byte order.
    pub addr: [u8; 16],
    /// Prefix length `0..=128`.
    pub prefixlen: u8,
    /// [`crate::abi::BypassTag`] as `u8`.
    pub tag: u8,
    /// Alignment pad.
    pub pad: [u8; 2],
}

/// Packed like `struct fluxrs_class_ent`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassEnt {
    /// ifindex from rtnetlink.
    pub ifindex: u32,
    /// [`CLASS_OTHER`] / [`CLASS_WIFI`] / [`CLASS_CELLULAR`] / [`CLASS_DOWNSTREAM`].
    pub cls: u8,
    /// Alignment pad.
    pub pad: [u8; 3],
}

/// Packed like `struct fluxrs_egress_map` (header only; `ent[count]` follows).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EgressMap {
    /// Number of [`ClassEnt`] rows that follow the header.
    pub count: u32,
}

/// Packed like `struct fluxrs_capture`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capture {
    /// 1 steal Wi-Fi class; 0 → `NF_ACCEPT` + `miss_uplink`.
    pub wifi: u32,
    /// 1 steal cellular class; 0 → `NF_ACCEPT` + `miss_uplink`.
    pub cellular: u32,
}

impl Default for Capture {
    fn default() -> Self {
        Self {
            wifi: 1,
            cellular: 1,
        }
    }
}

/// Byte length of a `SET_EGRESS_MAP` userspace buffer.
pub const fn egress_payload_len(count: usize) -> usize {
    core::mem::size_of::<EgressMap>() + count * core::mem::size_of::<ClassEnt>()
}

/// Pack `FLUXRS_SET_EGRESS_MAP`: header then sorted `ent[count]`.
pub fn encode_egress_map(ents: &[ClassEnt]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(egress_payload_len(ents.len()));
    buf.extend_from_slice(&(ents.len() as u32).to_ne_bytes());
    for ent in ents {
        buf.extend_from_slice(&ent.ifindex.to_ne_bytes());
        buf.push(ent.cls);
        buf.extend_from_slice(&ent.pad);
    }
    buf
}

/// Byte length of a `SET_BYPASS` userspace buffer.
pub const fn bypass_payload_len(v4: usize, v6: usize, self4: usize, self6: usize) -> usize {
    core::mem::size_of::<Bypass>()
        + v4 * core::mem::size_of::<Pfx4>()
        + v6 * core::mem::size_of::<Pfx6>()
        + self4 * 4
        + self6 * 16
}

/// Pack `FLUXRS_SET_BYPASS` as the kernel copies it: header then four arrays.
pub fn encode_bypass(
    cidr_mode: u32,
    v4: &[Pfx4],
    v6: &[Pfx6],
    self4: &[u32],
    self6: &[[u8; 16]],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(bypass_payload_len(
        v4.len(),
        v6.len(),
        self4.len(),
        self6.len(),
    ));
    buf.extend_from_slice(&cidr_mode.to_ne_bytes());
    buf.extend_from_slice(&(v4.len() as u32).to_ne_bytes());
    buf.extend_from_slice(&(v6.len() as u32).to_ne_bytes());
    buf.extend_from_slice(&(self4.len() as u32).to_ne_bytes());
    buf.extend_from_slice(&(self6.len() as u32).to_ne_bytes());
    for prefix in v4 {
        buf.extend_from_slice(&prefix.addr.to_ne_bytes());
        buf.push(prefix.prefixlen);
        buf.push(prefix.tag);
        buf.extend_from_slice(&prefix.pad);
    }
    for prefix in v6 {
        buf.extend_from_slice(&prefix.addr);
        buf.push(prefix.prefixlen);
        buf.push(prefix.tag);
        buf.extend_from_slice(&prefix.pad);
    }
    for addr in self4 {
        buf.extend_from_slice(&addr.to_ne_bytes());
    }
    for addr in self6 {
        buf.extend_from_slice(addr);
    }
    buf
}

/// `FLUXRS_SET_LISTENERS`.
pub const SET_LISTENERS: u32 = iow::<Listeners>(1);
/// `FLUXRS_SET_UIDS`.
pub const SET_UIDS: u32 = iow::<Uids>(2);
/// `FLUXRS_CLEAR_UIDS`.
pub const CLEAR_UIDS: u32 = ioc(0, 3, 0);
/// `FLUXRS_GET_STATUS`.
pub const GET_STATUS: u32 = ior::<Status>(4);
/// `FLUXRS_SET_BYPASS` (ioctl size is the header; arrays follow in the buffer).
pub const SET_BYPASS: u32 = iow::<Bypass>(5);
/// `FLUXRS_SET_EGRESS_MAP` (ioctl size is the header; `ent[]` follows).
pub const SET_EGRESS_MAP: u32 = iow::<EgressMap>(6);
/// `FLUXRS_SET_CAPTURE`.
pub const SET_CAPTURE: u32 = iow::<Capture>(7);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{self, BypassTag};

    #[test]
    fn c_layout_matches_the_kernel_header() {
        assert_eq!(core::mem::size_of::<Listeners>(), 28);
        assert_eq!(core::mem::align_of::<Listeners>(), 4);
        assert_eq!(core::mem::size_of::<Uids>(), 4 + UID_SLOT_MAX * 4);
        assert_eq!(core::mem::size_of::<Uids>(), 4100);
        assert_eq!(core::mem::size_of::<Status>(), 80);
        assert_eq!(core::mem::size_of::<Bypass>(), 20);
        assert_eq!(core::mem::size_of::<Pfx4>(), 8);
        assert_eq!(core::mem::size_of::<Pfx6>(), 20);
        assert_eq!(core::mem::align_of::<Pfx6>(), 4);
        assert_eq!(core::mem::size_of::<ClassEnt>(), 8);
        assert_eq!(core::mem::size_of::<EgressMap>(), 4);
        assert_eq!(core::mem::size_of::<Capture>(), 8);
        assert_eq!(SET_LISTENERS, 0x401C_4601);
        assert_eq!(SET_UIDS, 0x5004_4602);
        assert_eq!(CLEAR_UIDS, 0x0000_4603);
        assert_eq!(GET_STATUS, 0x8050_4604);
        assert_eq!(SET_BYPASS, 0x4014_4605);
        assert_eq!(SET_EGRESS_MAP, 0x4004_4606);
        assert_eq!(SET_CAPTURE, 0x4008_4607);
        assert_eq!(EGRESS_MAX, 256);
        assert_eq!(UID_SLOT_MAX, abi::UID_SELECTED_MAX as usize);
        assert_eq!(LPM_MAX, abi::LPM_MAX_ENTRIES as usize);
        assert_eq!(SELF_MAX, abi::SELF_ADDR_MAX_ENTRIES as usize);
    }

    #[test]
    fn encode_bypass_packs_header_then_arrays() {
        let v4 = [Pfx4 {
            addr: u32::from_ne_bytes([10, 0, 0, 0]),
            prefixlen: 8,
            tag: BypassTag::Policy as u8,
            pad: [0, 0],
        }];
        let self6 = [[0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]];
        let buf = encode_bypass(1, &v4, &[], &[u32::from_ne_bytes([127, 0, 0, 1])], &self6);
        assert_eq!(buf.len(), bypass_payload_len(1, 0, 1, 1));
        assert_eq!(&buf[0..4], &1u32.to_ne_bytes());
        assert_eq!(&buf[4..8], &1u32.to_ne_bytes());
        assert_eq!(&buf[8..12], &0u32.to_ne_bytes());
        assert_eq!(&buf[12..16], &1u32.to_ne_bytes());
        assert_eq!(&buf[16..20], &1u32.to_ne_bytes());
        assert_eq!(&buf[20..24], &[10, 0, 0, 0]);
        assert_eq!(buf[24], 8);
        assert_eq!(buf[25], BypassTag::Policy as u8);
        assert_eq!(&buf[28..32], &[127, 0, 0, 1]);
        assert_eq!(&buf[32..48], &self6[0]);
    }

    #[test]
    fn encode_egress_map_packs_header_then_ents() {
        let ents = [ClassEnt {
            ifindex: 22,
            cls: CLASS_WIFI,
            pad: [0, 0, 0],
        }];
        let buf = encode_egress_map(&ents);
        assert_eq!(buf.len(), egress_payload_len(1));
        assert_eq!(&buf[0..4], &1u32.to_ne_bytes());
        assert_eq!(&buf[4..8], &22u32.to_ne_bytes());
        assert_eq!(buf[8], CLASS_WIFI);
    }
}
