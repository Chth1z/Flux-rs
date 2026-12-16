use std::io;
use std::mem::size_of;

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::mem::MaybeUninit;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::time::{Duration, Instant};

/// Shared retry ceiling for interrupted netlink dumps (`NLM_F_DUMP_INTR`).
pub(super) const DUMP_ATTEMPTS: usize = 16;
/// Receive buffer for request sockets so 128-op ACK batches never overflow.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) const REQUEST_RCVBUF: usize = 256 * 1024;
/// Maximum messages packed into a single `sendto` netlink slab datagram.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_SLAB_OPS: usize = 128;
/// Maximum bytes packed into a single `sendto` netlink slab datagram (stays
/// well under order-4 64 KiB `kmalloc` on 4 KiB-page Android under fragmentation).
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_SLAB_BYTES: usize = 16 * 1024;

#[cfg(any(target_os = "linux", target_os = "android"))]
const SOL_NETLINK: libc::c_int = 270;
#[cfg(any(target_os = "linux", target_os = "android"))]
const NETLINK_CAP_ACK: libc::c_int = 10;
#[cfg(any(target_os = "linux", target_os = "android"))]
const NETLINK_GET_STRICT_CHK: libc::c_int = 12;
#[cfg(any(target_os = "linux", target_os = "android"))]
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) const NLMSG_NOOP: u16 = 1;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
pub(crate) const NLMSG_OVERRUN: u16 = 4;
const RTM_NEWLINK_KIND: u16 = 16;
const RTM_NEWROUTE_KIND: u16 = 24;
const LINUX_AF_INET6: u8 = 10;
const RT_TABLE_LOCAL_ID: u8 = 255;
const RTPROT_KERNEL_ID: u8 = 2;
const RTN_MULTICAST_ID: u8 = 5;
const RTA_DST_KIND: u16 = 1;
const RTA_OIF_KIND: u16 = 4;

pub(crate) const NLM_F_REQUEST: u16 = 0x0001;
pub(crate) const NLM_F_ACK: u16 = 0x0004;
pub(crate) const NLM_F_ROOT: u16 = 0x0100;
pub(crate) const NLM_F_MATCH: u16 = 0x0200;
pub(crate) const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub(crate) const NLM_F_DUMP_INTR: u16 = 0x0010;
pub(crate) const NLM_F_REPLACE: u16 = 0x0100;
pub(crate) const NLM_F_EXCL: u16 = 0x0200;
pub(crate) const NLM_F_CREATE: u16 = 0x0400;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));
#[cfg(any(target_os = "linux", target_os = "android"))]
const INITIAL_RECV_BUF: usize = 64 * 1024;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_DATAGRAM: usize = 1024 * 1024;
/// Bound on one drain of an event socket, in datagrams. The receive buffer
/// holds far fewer; the bound only guarantees a return to epoll.
#[cfg(any(target_os = "linux", target_os = "android"))]
const EVENT_DRAIN_LIMIT: usize = 65_536;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct NlMsgHdr {
    pub len: u32,
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct IfInfoMsg {
    pub family: u8,
    pub pad: u8,
    pub arphrd: u16,
    pub index: i32,
    pub flags: u32,
    pub change: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct IfAddrMsg {
    pub family: u8,
    pub prefix_len: u8,
    pub flags: u8,
    pub scope: u8,
    pub index: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct RtMsg {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub protocol: u8,
    pub scope: u8,
    pub kind: u8,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct FibRuleHdr {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub reserved1: u8,
    pub reserved2: u8,
    pub action: u8,
    pub flags: u32,
}

/// Plain `#[repr(C)]` kernel UAPI header with zero implicit padding bytes.
///
/// # Safety
/// Implementors must be `#[repr(C)]`, `Copy`, and contain no uninitialized
/// padding bytes or references, so reading their raw object representation is
/// sound.
pub(super) unsafe trait WireBytes: Copy {}

// SAFETY: `NlMsgHdr` is `u32 + u16 + u16 + u32 + u32` (16 bytes, no padding).
unsafe impl WireBytes for NlMsgHdr {}
// SAFETY: `IfInfoMsg` is `u8 + u8 + u16 + i32 + u32 + u32` (16 bytes, no padding).
unsafe impl WireBytes for IfInfoMsg {}
// SAFETY: `IfAddrMsg` is `4 * u8 + u32` (8 bytes, no padding).
unsafe impl WireBytes for IfAddrMsg {}
// SAFETY: `RtMsg` is `8 * u8 + u32` (12 bytes, no padding).
unsafe impl WireBytes for RtMsg {}
// SAFETY: `FibRuleHdr` is `8 * u8 + u32` (12 bytes, no padding).
unsafe impl WireBytes for FibRuleHdr {}

#[derive(Debug, Clone)]
pub(crate) struct RawMessage {
    pub kind: u16,
    #[cfg(test)]
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainResult {
    Quiet,
    Changed,
    Resync,
}

pub(crate) fn align4(len: usize) -> usize {
    (len + 3) & !3
}

pub(crate) fn as_bytes<T: WireBytes>(value: &T) -> &[u8] {
    // SAFETY: `WireBytes` guarantees `value` has no uninitialized padding bytes
    // or references, and `value` stays alive for the returned slice lifetime.
    unsafe { std::slice::from_raw_parts((value as *const T).cast(), size_of::<T>()) }
}

pub(crate) fn read_struct<T: WireBytes>(bytes: &[u8]) -> io::Result<T> {
    if bytes.len() < size_of::<T>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short netlink payload",
        ));
    }
    // SAFETY: length was checked, `read_unaligned` accepts arbitrary alignment,
    // and `WireBytes` guarantees a plain initialized kernel UAPI struct.
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

fn push_nl_header(buf: &mut Vec<u8>, kind: u16, flags: u16, seq: u32, payload: &[u8]) -> usize {
    let start = buf.len();
    let header = NlMsgHdr {
        len: 0,
        kind,
        flags,
        seq,
        pid: 0,
    };
    buf.extend_from_slice(as_bytes(&header));
    buf.extend_from_slice(payload);
    start
}

fn push_attr(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4usize + payload.len();
    debug_assert!(len <= u16::MAX as usize, "netlink attribute exceeds u16");
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(payload);
    buf.resize(align4(buf.len()), 0);
}

fn finish_nl_header(buf: &mut Vec<u8>, start: usize) -> (usize, usize) {
    let len = buf.len() - start;
    buf[start..start + 4].copy_from_slice(&(len as u32).to_ne_bytes());
    buf.resize(start + align4(len), 0);
    (start, len)
}

pub(crate) struct MessageBuilder {
    bytes: Vec<u8>,
    #[cfg(test)]
    nested: Vec<usize>,
}

impl MessageBuilder {
    pub fn new(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(size_of::<NlMsgHdr>() + payload.len() + 128);
        push_nl_header(&mut bytes, kind, flags, seq, payload);
        Self {
            bytes,
            #[cfg(test)]
            nested: Vec::new(),
        }
    }

    pub fn attr(&mut self, kind: u16, payload: &[u8]) {
        push_attr(&mut self.bytes, kind, payload);
    }

    pub fn attr_u32(&mut self, kind: u16, value: u32) {
        self.attr(kind, &value.to_ne_bytes());
    }

    pub fn attr_cstr(&mut self, kind: u16, value: &str) {
        let mut bytes = Vec::with_capacity(value.len() + 1);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
        self.attr(kind, &bytes);
    }

    #[cfg(test)]
    pub fn begin_nested(&mut self, kind: u16) {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(&0u16.to_ne_bytes());
        self.bytes
            .extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        self.nested.push(start);
    }

    #[cfg(test)]
    pub fn end_nested(&mut self) {
        let start = self.nested.pop().expect("balanced nested attributes");
        let len = self.bytes.len() - start;
        debug_assert!(len <= u16::MAX as usize, "nested attribute exceeds u16");
        self.bytes[start..start + 2].copy_from_slice(&(len as u16).to_ne_bytes());
        self.bytes.resize(align4(self.bytes.len()), 0);
    }

    pub fn finish(mut self) -> Vec<u8> {
        #[cfg(test)]
        assert!(self.nested.is_empty(), "unclosed nested netlink attribute");
        finish_nl_header(&mut self.bytes, 0);
        self.bytes
    }
}

/// Appends one netlink message directly into a caller-owned reusable byte
/// slab, avoiding per-message `Vec<u8>` allocations during batched RTNL writes.
pub(crate) struct SlabMessage<'a> {
    buf: &'a mut Vec<u8>,
    start: usize,
}

impl<'a> SlabMessage<'a> {
    pub fn begin(buf: &'a mut Vec<u8>, kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Self {
        let start = push_nl_header(buf, kind, flags, seq, payload);
        Self { buf, start }
    }

    pub fn attr(&mut self, kind: u16, payload: &[u8]) {
        push_attr(self.buf, kind, payload);
    }

    pub fn attr_u32(&mut self, kind: u16, value: u32) {
        self.attr(kind, &value.to_ne_bytes());
    }

    /// Patches `nlmsg_len` and pads `buf` to a 4-byte boundary so packed
    /// slab messages satisfy `NLMSG_NEXT` alignment for single-`sendto` writes.
    pub fn finish(self) -> (usize, usize) {
        finish_nl_header(self.buf, self.start)
    }
}

/// One framed netlink message borrowing its payload directly from a buffer.
#[derive(Clone, Copy)]
struct NlMsg<'a> {
    header: NlMsgHdr,
    payload: &'a [u8],
}

/// Zero-allocation iterator over `nlmsghdr`-framed messages in a datagram slice.
struct NlMsgIter<'a> {
    bytes: &'a [u8],
}

impl<'a> NlMsgIter<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}

impl<'a> Iterator for NlMsgIter<'a> {
    type Item = io::Result<NlMsg<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            return None;
        }
        if self.bytes.len() < size_of::<NlMsgHdr>() {
            self.bytes = &[];
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message header",
            )));
        }
        let header: NlMsgHdr = match read_struct(self.bytes) {
            Ok(h) => h,
            Err(err) => {
                self.bytes = &[];
                return Some(Err(err));
            }
        };
        let len = header.len as usize;
        if len < size_of::<NlMsgHdr>() || len > self.bytes.len() {
            self.bytes = &[];
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netlink message length",
            )));
        }
        let msg = NlMsg {
            header,
            payload: &self.bytes[size_of::<NlMsgHdr>()..len],
        };
        let advance = align4(len);
        if advance > self.bytes.len() {
            if len == self.bytes.len() {
                self.bytes = &[];
                return Some(Ok(msg));
            }
            self.bytes = &[];
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message padding",
            )));
        }
        self.bytes = &self.bytes[advance..];
        Some(Ok(msg))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Attr<'a> {
    pub kind: u16,
    pub payload: &'a [u8],
}

/// Zero-allocation iterator over TLV netlink attributes inside a payload slice.
pub(crate) struct AttrIter<'a> {
    bytes: &'a [u8],
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = io::Result<Attr<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            return None;
        }
        if self.bytes.len() < 4 {
            self.bytes = &[];
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink attribute header",
            )));
        }
        let len = usize::from(u16::from_ne_bytes([self.bytes[0], self.bytes[1]]));
        let raw_kind = u16::from_ne_bytes([self.bytes[2], self.bytes[3]]);
        if len < 4 || len > self.bytes.len() {
            self.bytes = &[];
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netlink attribute length",
            )));
        }
        let attr = Attr {
            kind: raw_kind & NLA_TYPE_MASK,
            payload: &self.bytes[4..len],
        };
        let advance = align4(len);
        if advance > self.bytes.len() {
            if len == self.bytes.len() {
                self.bytes = &[];
                return Some(Ok(attr));
            }
            self.bytes = &[];
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink attribute padding",
            )));
        }
        self.bytes = &self.bytes[advance..];
        Some(Ok(attr))
    }
}

pub(crate) fn attr_iter(bytes: &[u8]) -> AttrIter<'_> {
    AttrIter { bytes }
}

#[cfg(test)]
pub(crate) fn attrs(bytes: &[u8]) -> io::Result<Vec<Attr<'_>>> {
    attr_iter(bytes).collect()
}

pub(crate) fn attr_u32(attr: Attr<'_>) -> io::Result<u32> {
    if attr.payload.len() != 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink u32 attribute has the wrong size",
        ));
    }
    Ok(u32::from_ne_bytes(
        attr.payload.try_into().expect("size checked"),
    ))
}

pub(crate) fn attr_u16(attr: Attr<'_>) -> io::Result<u16> {
    if attr.payload.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink u16 attribute has the wrong size",
        ));
    }
    Ok(u16::from_ne_bytes(
        attr.payload.try_into().expect("size checked"),
    ))
}

pub(crate) fn attr_cstr(attr: Attr<'_>) -> io::Result<String> {
    let Some((&0, text)) = attr.payload.split_last() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink string attribute is not NUL-terminated",
        ));
    };
    if text.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink string attribute contains an embedded NUL",
        ));
    }
    std::str::from_utf8(text)
        .map(str::to_owned)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "netlink string is not UTF-8"))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn netlink_address(pid: u32, groups: u32) -> libc::sockaddr_nl {
    // sockaddr_nl contains a libc-private padding field on some targets, so it
    // must be zero-initialized rather than constructed with a literal.
    // SAFETY: all-zero is a valid sockaddr_nl before the public fields are set.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    address.nl_pid = pid;
    address.nl_groups = groups;
    address
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_socket(
    protocol: libc::c_int,
    groups: u32,
    nonblocking: bool,
) -> io::Result<(OwnedFd, u32)> {
    let mut kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
    if nonblocking {
        kind |= libc::SOCK_NONBLOCK;
    }
    // SAFETY: valid constants; ownership of a successful descriptor is moved
    // into OwnedFd immediately.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, kind, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly-created descriptor owned by this function.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let address = netlink_address(0, groups);
    // SAFETY: address points to a fully initialized sockaddr_nl.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut local = MaybeUninit::<libc::sockaddr_nl>::zeroed();
    let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: local and len describe writable storage for getsockname.
    let rc = unsafe { libc::getsockname(fd.as_raw_fd(), local.as_mut_ptr().cast(), &mut len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: getsockname succeeded and initialized the sockaddr.
    let local = unsafe { local.assume_init() };
    Ok((fd, local.nl_pid))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn setsockopt_val<T>(fd: RawFd, level: libc::c_int, opt: libc::c_int, val: &T) -> io::Result<()> {
    // SAFETY: `val` is a live initialized value of `size_of::<T>()` bytes matching `opt`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (val as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_socket_rcvbuf(fd: RawFd, bytes: usize) -> io::Result<()> {
    // Identical across x86_64 and aarch64 Linux (`asm-generic/socket.h`).
    const SO_RCVBUFFORCE: libc::c_int = 33;
    let val = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
    // Prefer `SO_RCVBUFFORCE` (honored under `CAP_NET_ADMIN` above `rmem_max`)
    // and fall back to capped `SO_RCVBUF` when unprivileged or refused.
    setsockopt_val(fd, libc::SOL_SOCKET, SO_RCVBUFFORCE, &val)
        .or_else(|_| setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &val))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_strict_chk_fd(fd: RawFd) -> io::Result<()> {
    setsockopt_val(fd, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &(1 as libc::c_int))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_cap_ack_fd(fd: RawFd) {
    // Best-effort so `NLMSG_ERROR` ACKs stay 36 bytes without echoing request payloads.
    let _ = setsockopt_val(fd, SOL_NETLINK, NETLINK_CAP_ACK, &(1 as libc::c_int));
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_configured_request_fd(
    protocol: libc::c_int,
    nonblocking: bool,
    strict_chk: bool,
    rcvbuf: Option<usize>,
) -> io::Result<(OwnedFd, u32)> {
    let (fd, port_id) = open_socket(protocol, 0, nonblocking)?;
    set_cap_ack_fd(fd.as_raw_fd());
    if !nonblocking {
        let timeout = libc::timeval {
            tv_sec: 3,
            tv_usec: 0,
        };
        for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            setsockopt_val(fd.as_raw_fd(), libc::SOL_SOCKET, option, &timeout)?;
        }
    }
    if strict_chk {
        set_strict_chk_fd(fd.as_raw_fd())?;
    }
    if let Some(bytes) = rcvbuf {
        let _ = set_socket_rcvbuf(fd.as_raw_fd(), bytes);
    }
    Ok((fd, port_id))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) struct RequestSocket {
    fd: OwnedFd,
    protocol: libc::c_int,
    port_id: u32,
    seq: u32,
    nonblocking: bool,
    strict_chk: bool,
    rcvbuf: Option<usize>,
    /// True once a dump request was sent and `NLMSG_DONE` / `NLMSG_ERROR` has
    /// not yet been observed. Reopening clears any unfinished kernel
    /// `nlk->cb_running` callback so the next dump can never wedge on `-EBUSY`.
    dump_active: bool,
    recv_buf: Vec<u8>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl RequestSocket {
    pub fn open() -> io::Result<Self> {
        Self::open_protocol(libc::NETLINK_ROUTE, false)
    }

    pub fn open_protocol_blocking(protocol: libc::c_int) -> io::Result<Self> {
        Self::open_protocol(protocol, false)
    }

    pub fn open_nonblocking(protocol: libc::c_int) -> io::Result<Self> {
        Self::open_protocol(protocol, true)
    }

    fn open_protocol(protocol: libc::c_int, nonblocking: bool) -> io::Result<Self> {
        let (fd, port_id) = open_configured_request_fd(protocol, nonblocking, false, None)?;
        Ok(Self {
            fd,
            protocol,
            port_id,
            seq: 0,
            nonblocking,
            strict_chk: false,
            rcvbuf: None,
            dump_active: false,
            recv_buf: vec![0u8; INITIAL_RECV_BUF],
        })
    }

    pub fn port_id(&self) -> u32 {
        self.port_id
    }

    /// Test seam: marks `dump_active` without reopening so the next `dump()`
    /// exercises the automatic `reopen()` guard after an abandoned kernel dump.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn mark_dump_active_for_test(&mut self) {
        self.dump_active = true;
    }

    /// Replaces the underlying socket with a clean descriptor carrying the same
    /// protocol and options, discarding any stale kernel dump callback state.
    pub fn reopen(&mut self) -> io::Result<()> {
        let (fd, port_id) = open_configured_request_fd(
            self.protocol,
            self.nonblocking,
            self.strict_chk,
            self.rcvbuf,
        )?;
        self.fd = fd;
        self.port_id = port_id;
        self.dump_active = false;
        Ok(())
    }

    /// `NETLINK_GET_STRICT_CHK`: the kernel validates dump requests in full
    /// and applies the filters their headers name, instead of ignoring what
    /// it does not understand.
    pub fn set_strict_checking(&mut self) -> io::Result<()> {
        set_strict_chk_fd(self.fd.as_raw_fd())?;
        self.strict_chk = true;
        Ok(())
    }

    /// Raises `SO_RCVBUF` on the request socket (best-effort if capped by
    /// `net.core.rmem_max`).
    pub fn set_rcvbuf(&mut self, bytes: usize) {
        let _ = set_socket_rcvbuf(self.fd.as_raw_fd(), bytes);
        self.rcvbuf = Some(bytes);
    }

    pub fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    fn exchange<T>(
        &mut self,
        request: &[u8],
        seq: u32,
        mut handle: impl FnMut(RawMessage) -> io::Result<Option<T>>,
    ) -> io::Result<T> {
        if self.dump_active {
            self.reopen()?;
        }
        self.send(request)?;
        loop {
            let messages = self.recv(seq).inspect_err(|_| {
                let _ = self.reopen();
            })?;
            for message in messages {
                if message.kind == NLMSG_OVERRUN {
                    let _ = self.reopen();
                    return Err(overrun());
                }
                if message.kind == NLMSG_NOOP {
                    continue;
                }
                if let Some(done) = handle(message)? {
                    return Ok(done);
                }
            }
        }
    }

    pub fn ack(&mut self, request: &[u8], seq: u32) -> io::Result<()> {
        self.exchange(request, seq, |message| match message.kind {
            NLMSG_ERROR => parse_ack(&message.payload).map(Some),
            _ => Ok(None),
        })
    }

    /// Sends a bounded batch of `NLM_F_ACK` requests packed contiguously inside
    /// `slab` (indexed by `(offset, len, seq)` in `entries`) as 4-byte-aligned
    /// single-`sendto` datagrams (`<= 128` ops and `<= 16 KiB` per datagram)
    /// and drains all per-op acknowledgements via `recvmmsg`, returning each
    /// request's result in input order.
    ///
    /// On transport or framing error mid-drain the socket is reopened so stray
    /// ACKs can never desynchronize later calls.
    pub fn ack_batch_slab(
        &mut self,
        slab: &[u8],
        entries: &[(usize, usize, u32)],
    ) -> io::Result<Vec<io::Result<()>>> {
        self.ack_batch_slab_with_deadline(slab, entries, None)
    }

    /// Like [`Self::ack_batch_slab`], bounding total send/recv waiting by
    /// `deadline` when `Some`.
    pub fn ack_batch_slab_with_deadline(
        &mut self,
        slab: &[u8],
        entries: &[(usize, usize, u32)],
        deadline: Option<Instant>,
    ) -> io::Result<Vec<io::Result<()>>> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        if self.dump_active {
            self.reopen()?;
        }
        let mut out: Vec<io::Result<()>> = Vec::with_capacity(entries.len());
        let mut cursor = 0usize;
        while cursor < entries.len() {
            let (chunk_start, first_len, _) = entries[cursor];
            let mut end = cursor + 1;
            let mut chunk_end = chunk_start + align4(first_len);
            while end < entries.len() && end - cursor < MAX_SLAB_OPS {
                let (offset, len, _) = entries[end];
                let next_end = offset + align4(len);
                if offset != chunk_end || next_end - chunk_start > MAX_SLAB_BYTES {
                    break;
                }
                chunk_end = next_end;
                end += 1;
            }
            let chunk = &entries[cursor..end];
            let last = chunk[chunk.len() - 1];
            let raw_end = last
                .0
                .checked_add(last.1)
                .filter(|&e| e <= slab.len())
                .expect("ack_batch_slab slice out of bounds");
            let wire_end = chunk_end.min(slab.len()).max(raw_end);
            self.send_ack_chunk(&slab[chunk_start..wire_end], chunk, deadline, &mut out)?;
            cursor = end;
        }
        Ok(out)
    }

    fn send_ack_chunk(
        &mut self,
        datagram: &[u8],
        chunk: &[(usize, usize, u32)],
        deadline: Option<Instant>,
        out: &mut Vec<io::Result<()>>,
    ) -> io::Result<()> {
        self.send_with_deadline(datagram, deadline)?;
        self.recv_ack_chunk(chunk, deadline, out).inspect_err(|_| {
            let _ = self.reopen();
        })
    }

    fn recv_ack_chunk(
        &mut self,
        chunk: &[(usize, usize, u32)],
        deadline: Option<Instant>,
        out: &mut Vec<io::Result<()>>,
    ) -> io::Result<()> {
        const ACK_SLOT_BYTES: usize = 512;
        let count = chunk.len();
        let needed = count * ACK_SLOT_BYTES;
        if self.recv_buf.len() < needed {
            self.recv_buf.resize(needed, 0);
        }
        let recv_base = self.recv_buf.as_mut_ptr();
        let mut recv_iovs: [libc::iovec; MAX_SLAB_OPS] = std::array::from_fn(|i| libc::iovec {
            iov_base: if i < count {
                // SAFETY: `i < count`, so `i * ACK_SLOT_BYTES + ACK_SLOT_BYTES`
                // stays within `needed <= self.recv_buf.len()`.
                unsafe { recv_base.add(i * ACK_SLOT_BYTES) }.cast()
            } else {
                std::ptr::null_mut()
            },
            iov_len: if i < count { ACK_SLOT_BYTES } else { 0 },
        });
        let iovs_ptr = recv_iovs.as_mut_ptr();
        let mut recv_msgs: [libc::mmsghdr; MAX_SLAB_OPS] = std::array::from_fn(|i| {
            // SAFETY: all-zero `mmsghdr` is valid before setting `msg_iov`.
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            // SAFETY: derived once from `iovs_ptr` with `i < MAX_SLAB_OPS`.
            m.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) };
            m.msg_hdr.msg_iovlen = 1;
            m
        });

        let base_idx = out.len();
        out.resize_with(base_idx + count, || Ok(()));
        let mut seen = [false; MAX_SLAB_OPS];
        let mut remaining = count;
        let first_seq = chunk[0].2;
        let fd = self.fd.as_raw_fd();
        let port_id = self.port_id;
        let nonblocking = self.nonblocking;
        let mut wait_deadline: Option<Instant> = None;

        while remaining > 0 {
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Err(timed_out());
            }
            // SAFETY: `recv_msgs[..remaining]` and backing `recv_base..+needed`
            // are live, and `self.recv_buf` is not borrowed directly here.
            // Try `recvmmsg` before polling: `netlink_rcv_skb` queues ACKs
            // synchronously inside `sendto`, so nonblocking sockets usually
            // avoid an extra `poll(2)` syscall.
            let got = unsafe {
                libc::recvmmsg(
                    fd,
                    recv_msgs.as_mut_ptr(),
                    remaining as libc::c_uint,
                    libc::MSG_WAITFORONE,
                    std::ptr::null_mut(),
                )
            };
            if got < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if nonblocking && err.kind() == io::ErrorKind::WouldBlock {
                    let dl = deadline.unwrap_or_else(|| {
                        *wait_deadline.get_or_insert_with(|| Instant::now() + REQUEST_TIMEOUT)
                    });
                    wait_fd_until(fd, libc::POLLIN, dl)?;
                    continue;
                }
                return Err(err);
            }
            wait_deadline = None;
            if got == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "netlink recvmmsg returned zero messages",
                ));
            }
            for (i, msg) in recv_msgs.iter().enumerate().take(got as usize) {
                if msg.msg_hdr.msg_flags & libc::MSG_TRUNC != 0
                    || msg.msg_len as usize > ACK_SLOT_BYTES
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "netlink ack truncated",
                    ));
                }
                let len = msg.msg_len as usize;
                // SAFETY: `i * ACK_SLOT_BYTES + len <= needed <= self.recv_buf.len()`,
                // read through `recv_base` with no aliasing mutable borrow.
                let slot =
                    unsafe { std::slice::from_raw_parts(recv_base.add(i * ACK_SLOT_BYTES), len) };
                for frame in NlMsgIter::new(slot) {
                    let frame = frame?;
                    if frame.header.pid != 0 && frame.header.pid != port_id {
                        return Err(unexpected_port());
                    }
                    match frame.header.kind {
                        NLMSG_ERROR => {
                            let pos = seq_index(first_seq, frame.header.seq, count)
                                .filter(|&p| chunk[p].2 == frame.header.seq);
                            if let Some(pos) = pos {
                                if !seen[pos] {
                                    seen[pos] = true;
                                    out[base_idx + pos] = parse_ack(frame.payload);
                                    remaining -= 1;
                                }
                            }
                        }
                        NLMSG_OVERRUN => return Err(overrun()),
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    pub fn request(&mut self, request: Vec<u8>, seq: u32) -> io::Result<RawMessage> {
        self.exchange(&request, seq, |message| match message.kind {
            NLMSG_ERROR => parse_ack(&message.payload).map(|()| None),
            NLMSG_DONE => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "netlink request completed without a response",
            )),
            _ => Ok(Some(message)),
        })
    }

    /// Streams a complete netlink dump directly out of `self.recv_buf`,
    /// retrying up to `attempts` times on `NLM_F_DUMP_INTR` (`Interrupted`)
    /// and truncating `out` back to its starting length before each retry.
    pub fn dump_retry<T>(
        &mut self,
        kind: u16,
        header: &[u8],
        attempts: usize,
        out: &mut Vec<T>,
        mut on_msg: impl FnMut(u16, &[u8], &mut Vec<T>) -> io::Result<()>,
    ) -> io::Result<()> {
        let start = out.len();
        let mut attempts_left = attempts.max(1);
        loop {
            let seq = self.next_seq();
            let request =
                MessageBuilder::new(kind, NLM_F_REQUEST | NLM_F_DUMP, seq, header).finish();
            attempts_left -= 1;
            match self.dump_with(&request, seq, |k, p| on_msg(k, p, out)) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted && attempts_left > 0 => {
                    out.truncate(start);
                }
                result => return result,
            }
        }
    }

    /// Streams a complete netlink dump directly out of `self.recv_buf`,
    /// invoking `on_msg(kind, payload)` for each matching non-control record
    /// with zero per-message heap allocations.
    ///
    /// Reopens first on `dump_active`, drains until `NLMSG_DONE` on
    /// `NLM_F_DUMP_INTR` before returning `ErrorKind::Interrupted` (callers
    /// must discard partial items on `Err`), and reopens on transport/framing/
    /// callback errors so `nlk->cb_running` never wedges on `-EBUSY`.
    pub fn dump_with(
        &mut self,
        request: &[u8],
        seq: u32,
        mut on_msg: impl FnMut(u16, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.dump_active {
            self.reopen()?;
        }
        self.send(request)?;
        self.dump_active = true;
        let mut state = DumpState::default();
        loop {
            let (read, truncated) = match self.recv_raw_datagram() {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = self.reopen();
                    return Err(err);
                }
            };
            let port_id = self.port_id;
            match state.feed(&self.recv_buf[..read], truncated, seq, port_id, &mut on_msg) {
                Ok(DumpStep::Continue) => {}
                Ok(DumpStep::Complete) => {
                    self.dump_active = false;
                    return Ok(());
                }
                Err(DumpError { io, callback_ended }) => {
                    if callback_ended {
                        self.dump_active = false;
                    } else {
                        let _ = self.reopen();
                    }
                    return Err(io);
                }
            }
        }
    }

    fn recv_raw_datagram(&mut self) -> io::Result<(usize, bool)> {
        if !self.nonblocking {
            return recv_datagram_into(self.fd.as_raw_fd(), &mut self.recv_buf);
        }
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        loop {
            wait_fd_until(self.fd.as_raw_fd(), libc::POLLIN, deadline)?;
            match recv_datagram_into(self.fd.as_raw_fd(), &mut self.recv_buf) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                other => return other,
            }
        }
    }

    pub(crate) fn send(&self, request: &[u8]) -> io::Result<()> {
        self.send_with_deadline(request, None)
    }

    fn send_with_deadline(&self, request: &[u8], deadline: Option<Instant>) -> io::Result<()> {
        let kernel = netlink_address(0, 0);
        let fd = self.fd.as_raw_fd();
        let mut wait_deadline: Option<Instant> = None;
        loop {
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Err(timed_out());
            }
            // SAFETY: buffers and destination sockaddr are valid for this call.
            let sent = unsafe {
                libc::sendto(
                    fd,
                    request.as_ptr().cast(),
                    request.len(),
                    0,
                    (&kernel as *const libc::sockaddr_nl).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent >= 0 {
                if sent as usize != request.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short netlink send",
                    ));
                }
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if self.nonblocking && err.kind() == io::ErrorKind::WouldBlock {
                let dl = deadline.unwrap_or_else(|| {
                    *wait_deadline.get_or_insert_with(|| Instant::now() + REQUEST_TIMEOUT)
                });
                wait_fd_until(fd, libc::POLLOUT, dl)?;
                continue;
            }
            return Err(err);
        }
    }

    fn recv(&mut self, seq: u32) -> io::Result<Vec<RawMessage>> {
        let (read, truncated) = self.recv_raw_datagram()?;
        self.filter_matching(read, truncated, seq)
    }

    /// One datagram, no `poll`. Used by `route.rs` mid-dump abort test.
    #[cfg(test)]
    pub(crate) fn try_recv(&mut self, seq: u32) -> io::Result<Vec<RawMessage>> {
        let (read, truncated) = recv_datagram_into(self.fd.as_raw_fd(), &mut self.recv_buf)?;
        self.filter_matching(read, truncated, seq)
    }

    fn filter_matching(
        &self,
        read: usize,
        truncated: bool,
        seq: u32,
    ) -> io::Result<Vec<RawMessage>> {
        if truncated {
            return Err(dump_truncated());
        }
        let mut matching = Vec::new();
        for message in parse_datagram(&self.recv_buf[..read])? {
            if message.seq != seq {
                continue;
            }
            if message.pid != 0 && message.pid != self.port_id {
                return Err(unexpected_port());
            }
            matching.push(message);
        }
        Ok(matching)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) struct NonblockingSocket {
    fd: OwnedFd,
    recv_buf: Vec<u8>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl NonblockingSocket {
    pub fn open(groups: u32, rcvbuf: usize) -> io::Result<Self> {
        Self::open_protocol(libc::NETLINK_ROUTE, groups, rcvbuf)
    }

    pub fn open_protocol(protocol: libc::c_int, groups: u32, rcvbuf: usize) -> io::Result<Self> {
        let (fd, _) = open_socket(protocol, groups, true)?;
        let _ = set_socket_rcvbuf(fd.as_raw_fd(), rcvbuf);
        Ok(Self {
            fd,
            recv_buf: Vec::new(),
        })
    }

    pub fn as_raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    pub fn join_group(&self, group: u32) -> io::Result<()> {
        let group = libc::c_int::try_from(group).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "netlink multicast group id exceeds c_int",
            )
        })?;
        setsockopt_val(
            self.fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_ADD_MEMBERSHIP,
            &group,
        )
    }

    /// Empties the queue using batched 256-byte `recvmmsg(MSG_TRUNC)` prefix
    /// reads and reports whether any non-ignorable notification arrived.
    ///
    /// Notifications whose sole message covers the full datagram and either:
    /// * carry `nlmsg_pid == ignore_pid` (non-zero, echo of this daemon's own
    ///   `Rtnl` writes), OR
    /// * are kernel-originated (`pid == 0`) `RTM_NEWLINK` or IPv6
    ///   `addrconf_add_mroute` (`ff00::/8 table local proto kernel multicast`)
    ///   `RTM_NEWROUTE` for `ignore_anchor_ifindex` (used strictly right after
    ///   `Anchor::open()` / re-up so creating `flux0` does not cause a
    ///   redundant cold-start reconciliation)
    ///
    /// are treated as quiet. Kernel events for other links, `RTM_DELLINK`,
    /// `RTM_DELROUTE`, foreign writers, multi-message datagrams, and `ENOBUFS`
    /// all trigger change/resync, and the queue is always drained to `EAGAIN`.
    pub fn drain_ignoring(
        &self,
        ignore_pid: Option<u32>,
        ignore_anchor_ifindex: Option<u32>,
    ) -> io::Result<DrainResult> {
        const DRAIN_BATCH: usize = 64;
        let mut result = DrainResult::Quiet;
        let mut hdrs = [[0u8; DRAIN_PREFIX_BYTES]; DRAIN_BATCH];
        let hdrs_ptr = hdrs.as_mut_ptr();
        let mut iovs: [libc::iovec; DRAIN_BATCH] = std::array::from_fn(|i| libc::iovec {
            // SAFETY: `i < DRAIN_BATCH`; derived once from `hdrs_ptr` so later
            // iterations never re-borrow `hdrs` and invalidate earlier pointers.
            iov_base: unsafe { hdrs_ptr.add(i) }.cast(),
            iov_len: DRAIN_PREFIX_BYTES,
        });
        let iovs_ptr = iovs.as_mut_ptr();
        let mut msgs: [libc::mmsghdr; DRAIN_BATCH] = std::array::from_fn(|i| {
            // SAFETY: all-zero `mmsghdr` is valid before setting `msg_iov`.
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            // SAFETY: `i < DRAIN_BATCH`, derived once from `iovs_ptr` so later
            // iterations never re-borrow `iovs` and invalidate earlier pointers.
            m.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) };
            m.msg_hdr.msg_iovlen = 1;
            m
        });
        let mut drained = 0usize;
        while drained < EVENT_DRAIN_LIMIT {
            // SAFETY: `msgs`, `iovs`, and `hdrs` are stack-resident and live.
            // `MSG_TRUNC` reports the full datagram length in `msg_len` while
            // copying up to `DRAIN_PREFIX_BYTES` bytes.
            let got = unsafe {
                libc::recvmmsg(
                    self.fd.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    DRAIN_BATCH as libc::c_uint,
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if got > 0 {
                let count = got as usize;
                drained += count;
                if result != DrainResult::Resync {
                    for (i, msg) in msgs.iter().enumerate().take(count) {
                        let full_len = msg.msg_len as usize;
                        // SAFETY: `i < count <= DRAIN_BATCH`; read through the
                        // same `hdrs_ptr` provenance handed to `recvmmsg`.
                        let prefix = unsafe { &*hdrs_ptr.add(i) };
                        if !header_is_ignorable(prefix, full_len, ignore_pid, ignore_anchor_ifindex)
                        {
                            result = DrainResult::Changed;
                        }
                    }
                }
                continue;
            }
            if got == 0 {
                return Ok(result);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EAGAIN) => return Ok(result),
                Some(libc::ENOBUFS) => result = DrainResult::Resync,
                Some(libc::EINTR) => {}
                _ => return Err(error),
            }
        }
        // Still not empty: the socket stays readable and epoll comes back.
        Ok(DrainResult::Resync)
    }

    /// Empties a multicast event queue completely (past `ENOBUFS` and past any
    /// overrun) and passes decoded messages to `on_message` until `Resync`.
    ///
    /// Guarantees the kernel receive queue is drained to `EAGAIN` (up to
    /// [`EVENT_DRAIN_LIMIT`]) so level-triggered epoll never spins on unread
    /// multicast packets.
    pub fn drain_messages_with(
        &mut self,
        mut on_message: impl FnMut(&RawMessage) -> io::Result<DrainResult>,
    ) -> io::Result<DrainResult> {
        if self.recv_buf.is_empty() {
            self.recv_buf.resize(8192, 0);
        }
        let mut result = DrainResult::Quiet;
        let mut first_error: Option<io::Error> = None;
        let mut discard = [0u8; 16];
        for _ in 0..EVENT_DRAIN_LIMIT {
            if result == DrainResult::Resync {
                // SAFETY: `discard` is writable for its stated length; cutting
                // datagrams short is intended once resync is already triggered.
                let read = unsafe {
                    libc::recv(
                        self.fd.as_raw_fd(),
                        discard.as_mut_ptr().cast(),
                        discard.len(),
                        0,
                    )
                };
                if read >= 0 {
                    continue;
                }
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::EAGAIN) => return first_error.map_or(Ok(DrainResult::Resync), Err),
                    Some(libc::ENOBUFS | libc::EINTR) => continue,
                    _ => return Err(first_error.unwrap_or(error)),
                }
            }
            match recv_datagram_into(self.fd.as_raw_fd(), &mut self.recv_buf) {
                Ok((read, truncated)) => {
                    if truncated {
                        result = DrainResult::Resync;
                        continue;
                    }
                    let messages = match parse_datagram(&self.recv_buf[..read]) {
                        Ok(messages) => messages,
                        Err(err) => {
                            first_error.get_or_insert(err);
                            result = DrainResult::Resync;
                            continue;
                        }
                    };
                    for message in messages {
                        if message.kind == NLMSG_OVERRUN {
                            result = DrainResult::Resync;
                            break;
                        }
                        match on_message(&message) {
                            Ok(DrainResult::Resync) => {
                                result = DrainResult::Resync;
                                break;
                            }
                            Ok(DrainResult::Changed) => {
                                if result == DrainResult::Quiet {
                                    result = DrainResult::Changed;
                                }
                            }
                            Ok(DrainResult::Quiet) => {}
                            Err(err) => {
                                first_error.get_or_insert(err);
                                result = DrainResult::Resync;
                                break;
                            }
                        }
                    }
                }
                Err(error) => match error.raw_os_error() {
                    Some(libc::EAGAIN) => return first_error.map_or(Ok(result), Err),
                    Some(libc::ENOBUFS) => result = DrainResult::Resync,
                    _ => return Err(first_error.unwrap_or(error)),
                },
            }
        }
        first_error.map_or(Ok(DrainResult::Resync), Err)
    }
}

const DRAIN_PREFIX_BYTES: usize = 256;

/// Whether a `MSG_TRUNC` prefix proves the datagram holds exactly one ignorable
/// notification: either our own non-zero `ignore_pid` RTNL echo, or (only right
/// after opening/re-upping `flux0`) a kernel-originated (`pid == 0`)
/// `RTM_NEWLINK` or IPv6 `addrconf_add_mroute` (`ff00::/8 table local proto
/// kernel multicast`) `RTM_NEWROUTE` for `ignore_anchor_ifindex`. Multi-message
/// datagrams, `RTM_DELLINK`, `RTM_DELROUTE`, and unrelated events return `false`.
pub(crate) fn header_is_ignorable(
    prefix: &[u8; DRAIN_PREFIX_BYTES],
    full_len: usize,
    ignore_pid: Option<u32>,
    ignore_anchor_ifindex: Option<u32>,
) -> bool {
    if full_len < size_of::<NlMsgHdr>() {
        return false;
    }
    let Ok(header) = read_struct::<NlMsgHdr>(&prefix[..size_of::<NlMsgHdr>()]) else {
        return false;
    };
    let msg_len = header.len as usize;
    if msg_len < size_of::<NlMsgHdr>() {
        return false;
    }
    let single_msg = msg_len == full_len || align4(msg_len) == full_len;
    if !single_msg {
        return false;
    }
    if ignore_pid.is_some_and(|own_pid| own_pid != 0 && header.pid == own_pid) {
        return true;
    }
    if let Some(target_ifindex) = ignore_anchor_ifindex {
        let min_link = size_of::<NlMsgHdr>() + size_of::<IfInfoMsg>();
        if header.pid == 0
            && header.kind == RTM_NEWLINK_KIND
            && msg_len >= min_link
            && full_len >= min_link
        {
            if let Ok(info) = read_struct::<IfInfoMsg>(&prefix[size_of::<NlMsgHdr>()..min_link]) {
                if info.index == target_ifindex as i32 {
                    return true;
                }
            }
        }
        // Bringing `flux0` `IFF_UP` on an IPv6 kernel synchronously runs
        // `addrconf_add_mroute()`, emitting a kernel-originated `RTM_NEWROUTE`
        // for `ff00::/8 dev flux0 table local proto kernel` (~116 bytes).
        let min_route = size_of::<NlMsgHdr>() + size_of::<RtMsg>();
        if header.pid == 0
            && header.kind == RTM_NEWROUTE_KIND
            && msg_len >= min_route
            && msg_len <= prefix.len()
        {
            if let Ok(rtm) = read_struct::<RtMsg>(&prefix[size_of::<NlMsgHdr>()..min_route]) {
                if rtm.family == LINUX_AF_INET6
                    && rtm.dst_len == 8
                    && rtm.table == RT_TABLE_LOCAL_ID
                    && rtm.protocol == RTPROT_KERNEL_ID
                    && rtm.kind == RTN_MULTICAST_ID
                {
                    let mut oif_matches = false;
                    let mut dst_is_ff00 = false;
                    for attr in attr_iter(&prefix[min_route..msg_len]) {
                        let Ok(attr) = attr else {
                            return false;
                        };
                        match attr.kind {
                            RTA_OIF_KIND if attr.payload.len() == 4 => {
                                let idx = u32::from_ne_bytes([
                                    attr.payload[0],
                                    attr.payload[1],
                                    attr.payload[2],
                                    attr.payload[3],
                                ]);
                                oif_matches = idx == target_ifindex;
                            }
                            RTA_DST_KIND if attr.payload.len() == 16 => {
                                dst_is_ff00 = attr.payload[0] == 0xff
                                    && attr.payload[1..].iter().all(|&b| b == 0);
                            }
                            _ => {}
                        }
                    }
                    if oif_matches && dst_is_ff00 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for descriptor")
}

/// Blocks in `poll(2)` until `fd` satisfies `events` or `deadline` elapses,
/// retrying `EINTR` internally.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn wait_fd_until(fd: RawFd, events: libc::c_short, deadline: Instant) -> io::Result<()> {
    let mut poll_fd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        poll_fd.revents = 0;
        // SAFETY: poll_fd points to one initialized pollfd for the call.
        let rc = unsafe { libc::poll(&mut poll_fd, 1, ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            if Instant::now() >= deadline {
                return Err(timed_out());
            }
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Reads one datagram directly into `buf` (64 KiB initial size, avoiding an
/// extra `MSG_PEEK | MSG_TRUNC` syscall on every ACK and normal dump page).
/// If a datagram ever overflows `buf` (`MSG_TRUNC`), grows `buf` up to
/// [`MAX_DATAGRAM`] for subsequent reads and reports `truncated = true`
/// fail-closed (`docs/spec/dataplane.md`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn recv_datagram_into(fd: RawFd, buf: &mut Vec<u8>) -> io::Result<(usize, bool)> {
    let (read, truncated) = recv_datagram(fd, buf)?;
    if truncated && buf.len() < MAX_DATAGRAM {
        let grown = buf.len().saturating_mul(2).min(MAX_DATAGRAM);
        buf.resize(grown, 0);
    }
    Ok((read, truncated))
}

/// One datagram via `recvmsg` so `MSG_TRUNC` is visible (`docs/spec/dataplane.md`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn recv_datagram(fd: RawFd, bytes: &mut [u8]) -> io::Result<(usize, bool)> {
    loop {
        let mut iov = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        // SAFETY: `msghdr` is a C struct of integer and pointer fields. A
        // zeroed instance is an empty message; we fill `msg_iov` before the call.
        let mut msg = unsafe { std::mem::zeroed::<libc::msghdr>() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        // SAFETY: `msg` points at one iovec covering `bytes`; the kernel writes
        // at most `bytes.len()` and reports truncation in `msg_flags`.
        let read = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if read >= 0 {
            let truncated = msg.msg_flags & libc::MSG_TRUNC != 0;
            return Ok((read as usize, truncated));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn parse_datagram(bytes: &[u8]) -> io::Result<Vec<RawMessage>> {
    let mut out = Vec::new();
    for frame in NlMsgIter::new(bytes) {
        let frame = frame?;
        out.push(RawMessage {
            kind: frame.header.kind,
            #[cfg(test)]
            flags: frame.header.flags,
            seq: frame.header.seq,
            pid: frame.header.pid,
            payload: frame.payload.to_vec(),
        });
    }
    Ok(out)
}

fn parse_ack(payload: &[u8]) -> io::Result<()> {
    if payload.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short NLMSG_ERROR payload",
        ));
    }
    let error = i32::from_ne_bytes(payload[0..4].try_into().expect("size checked"));
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error.saturating_neg()))
    }
}

fn parse_done_status(payload: &[u8]) -> i32 {
    if payload.len() < 4 {
        0
    } else {
        i32::from_ne_bytes(payload[0..4].try_into().expect("size checked"))
    }
}

/// Wraparound-safe `O(1)` index of `seq` inside a contiguous run of `count`
/// sequence numbers starting at `first_seq` (`next_seq` skips `0`, wrapping
/// `u32::MAX -> 1`).
fn seq_index(first_seq: u32, seq: u32, count: usize) -> Option<usize> {
    if seq == 0 {
        return None;
    }
    let dist = if seq >= first_seq {
        (seq - first_seq) as usize
    } else {
        (u32::MAX - first_seq) as usize + seq as usize
    };
    (dist < count).then_some(dist)
}

/// Incremental state machine for one streaming netlink dump.
///
/// When the kernel sets `NLM_F_DUMP_INTR` mid-dump, `nlk->cb_running` stays
/// true until `NLMSG_DONE` is read; returning early would wedge subsequent
/// dumps on the same socket with `-EBUSY`. We record `interrupted`, stop
/// forwarding records, and keep draining until `NLMSG_DONE` finishes the
/// kernel callback before returning `ErrorKind::Interrupted`.
#[derive(Debug, Default)]
struct DumpState {
    interrupted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DumpStep {
    Continue,
    Complete,
}

#[derive(Debug)]
struct DumpError {
    io: io::Error,
    callback_ended: bool,
}

impl DumpError {
    fn abort(io: io::Error) -> Self {
        Self {
            io,
            callback_ended: false,
        }
    }

    fn ended(io: io::Error) -> Self {
        Self {
            io,
            callback_ended: true,
        }
    }
}

impl DumpState {
    fn feed(
        &mut self,
        bytes: &[u8],
        truncated: bool,
        seq: u32,
        port_id: u32,
        mut on_msg: impl FnMut(u16, &[u8]) -> io::Result<()>,
    ) -> Result<DumpStep, DumpError> {
        if truncated {
            return Err(DumpError::abort(dump_truncated()));
        }
        for frame in NlMsgIter::new(bytes) {
            let frame = frame.map_err(DumpError::abort)?;
            if frame.header.seq != seq {
                continue;
            }
            if frame.header.pid != 0 && frame.header.pid != port_id {
                return Err(DumpError::abort(unexpected_port()));
            }
            match frame.header.kind {
                NLMSG_DONE => {
                    let done_interrupted =
                        self.interrupted || (frame.header.flags & NLM_F_DUMP_INTR != 0);
                    let done_status = parse_done_status(frame.payload);
                    validate_dump_completion(done_interrupted, done_status)
                        .map_err(DumpError::ended)?;
                    return Ok(DumpStep::Complete);
                }
                NLMSG_ERROR => {
                    if let Err(err) = parse_ack(frame.payload) {
                        return Err(DumpError::ended(err));
                    }
                }
                NLMSG_OVERRUN => return Err(DumpError::abort(overrun())),
                NLMSG_NOOP => {}
                kind => {
                    if frame.header.flags & NLM_F_DUMP_INTR != 0 {
                        self.interrupted = true;
                    } else if !self.interrupted {
                        on_msg(kind, frame.payload).map_err(DumpError::abort)?;
                    }
                }
            }
        }
        Ok(DumpStep::Continue)
    }
}

fn validate_dump_completion(interrupted: bool, done_status: i32) -> io::Result<()> {
    flux_core::snapshot::TrustedSnapshot::try_from_parts((), interrupted, false, false, done_status)
        .map(|_| ())
        .map_err(|incomplete| {
            let kind = if incomplete.interrupted
                && !incomplete.truncated
                && !incomplete.overrun
                && incomplete.done_status == 0
            {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::InvalidData
            };
            io::Error::new(kind, incomplete.to_string())
        })
}

fn unexpected_port() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "netlink response came from an unexpected port",
    )
}

fn overrun() -> io::Error {
    io::Error::other("netlink dump overrun; a full resynchronization is required")
}

fn dump_truncated() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "netlink datagram truncated (MSG_TRUNC)",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_attributes_round_trip() {
        let payload = IfInfoMsg::default();
        let mut message = MessageBuilder::new(16, NLM_F_REQUEST, 7, as_bytes(&payload));
        message.attr_cstr(3, "flux0");
        message.begin_nested(18);
        message.attr_cstr(1, "tun");
        message.end_nested();
        let bytes = message.finish();
        let header: NlMsgHdr = read_struct(&bytes).unwrap();
        assert_eq!(header.len as usize, bytes.len());
        let top = attrs(&bytes[size_of::<NlMsgHdr>() + size_of::<IfInfoMsg>()..]).unwrap();
        assert_eq!(attr_cstr(top[0]).unwrap(), "flux0");
        let inner = attrs(top[1].payload).unwrap();
        assert_eq!(attr_cstr(inner[0]).unwrap(), "tun");
    }

    #[test]
    fn malformed_attribute_is_rejected() {
        assert!(attrs(&[3, 0, 1, 0]).is_err());
        assert!(attrs(&[8, 0, 1, 0, 1, 2, 3]).is_err());
    }

    #[test]
    fn ack_errno_is_preserved() {
        assert!(parse_ack(&0i32.to_ne_bytes()).is_ok());
        const LINUX_EEXIST: i32 = 17;
        let error = parse_ack(&(-LINUX_EEXIST).to_ne_bytes()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(LINUX_EEXIST));
    }

    fn frame_bytes(kind: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = MessageBuilder::new(kind, flags, seq, payload).finish();
        bytes[12..16].copy_from_slice(&pid.to_ne_bytes());
        bytes
    }

    fn done_bytes(flags: u16, status: i32) -> Vec<u8> {
        frame_bytes(NLMSG_DONE, flags, 1, 0, &status.to_ne_bytes())
    }

    #[test]
    fn parse_datagram_preserves_header_flags() {
        let bytes = MessageBuilder::new(16, NLM_F_DUMP_INTR | NLM_F_REQUEST, 9, &[]).finish();
        let messages = parse_datagram(&bytes).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].flags, NLM_F_DUMP_INTR | NLM_F_REQUEST);
        assert_eq!(messages[0].seq, 9);
    }

    #[test]
    fn seq_index_handles_u32_max_wraparound_skipping_zero() {
        assert_eq!(seq_index(10, 10, 3), Some(0));
        assert_eq!(seq_index(10, 12, 3), Some(2));
        assert_eq!(seq_index(10, 13, 3), None);
        assert_eq!(seq_index(10, 9, 3), None);
        assert_eq!(seq_index(10, 0, 3), None);

        let start = u32::MAX - 1;
        assert_eq!(seq_index(start, u32::MAX - 1, 4), Some(0));
        assert_eq!(seq_index(start, u32::MAX, 4), Some(1));
        assert_eq!(seq_index(start, 1, 4), Some(2));
        assert_eq!(seq_index(start, 2, 4), Some(3));
        assert_eq!(seq_index(start, 3, 4), None);
        assert_eq!(seq_index(start, 0, 4), None);
    }

    #[test]
    fn dump_state_done_and_status_validation() {
        let mut state = DumpState::default();
        assert_eq!(
            state
                .feed(&done_bytes(0, 0), false, 1, 0, |_, _| Ok(()))
                .unwrap(),
            DumpStep::Complete
        );

        let mut state = DumpState::default();
        let err = state
            .feed(&done_bytes(0, -2), false, 1, 0, |_, _| Ok(()))
            .unwrap_err();
        assert!(err.callback_ended);
        assert_eq!(err.io.kind(), io::ErrorKind::InvalidData);
        assert!(err.io.to_string().contains("done_status=-2"));

        let mut state = DumpState::default();
        let err = state
            .feed(&done_bytes(NLM_F_DUMP_INTR, 0), false, 1, 0, |_, _| Ok(()))
            .unwrap_err();
        assert!(err.callback_ended);
        assert_eq!(err.io.kind(), io::ErrorKind::Interrupted);

        let mut state = DumpState::default();
        let err = state
            .feed(&done_bytes(NLM_F_DUMP_INTR, -2), false, 1, 0, |_, _| Ok(()))
            .unwrap_err();
        assert!(err.callback_ended);
        assert_eq!(err.io.kind(), io::ErrorKind::InvalidData);

        let mut state = DumpState::default();
        let err = state
            .feed(&done_bytes(0, 0), true, 1, 0, |_, _| Ok(()))
            .unwrap_err();
        assert!(!err.callback_ended);
        assert_eq!(err.io.kind(), io::ErrorKind::UnexpectedEof);

        let mut state = DumpState::default();
        let wrong_port = frame_bytes(16, 0, 1, 9999, &[]);
        let err = state
            .feed(&wrong_port, false, 1, 42, |_, _| Ok(()))
            .unwrap_err();
        assert!(!err.callback_ended);
        assert_eq!(err.io.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn dump_state_requires_done_and_drains_after_mid_stream_intr() {
        let mut state = DumpState::default();
        let mut seen = Vec::new();
        assert_eq!(
            state
                .feed(&[], false, 1, 0, |k, _| {
                    seen.push(k);
                    Ok(())
                })
                .unwrap(),
            DumpStep::Continue
        );
        let first = frame_bytes(16, 0, 1, 0, &[]);
        assert_eq!(
            state
                .feed(&first, false, 1, 0, |k, _| {
                    seen.push(k);
                    Ok(())
                })
                .unwrap(),
            DumpStep::Continue
        );
        assert_eq!(seen, vec![16]);

        let mut tainted = frame_bytes(17, NLM_F_DUMP_INTR, 1, 0, &[]);
        tainted.extend_from_slice(&frame_bytes(18, 0, 1, 0, &[]));
        assert_eq!(
            state
                .feed(&tainted, false, 1, 0, |k, _| {
                    seen.push(k);
                    Ok(())
                })
                .unwrap(),
            DumpStep::Continue
        );
        // Once interrupted, trailing frames are drained without invoking callback.
        assert_eq!(seen, vec![16]);

        let err = state
            .feed(&done_bytes(0, 0), false, 1, 0, |_, _| Ok(()))
            .unwrap_err();
        assert!(err.callback_ended);
        assert_eq!(err.io.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn nlmsg_iter_rejects_oversize_frame_and_slab_pads_to_align4() {
        let mut bad = frame_bytes(NLMSG_ERROR, 0, 1, 0, &0i32.to_ne_bytes());
        bad[0..4].copy_from_slice(&999u32.to_ne_bytes());
        assert!(NlMsgIter::new(&bad).next().unwrap().is_err());

        let mut slab = Vec::new();
        let (o1, l1) = SlabMessage::begin(&mut slab, 16, 0, 1, &[1, 2, 3]).finish();
        let (o2, l2) = SlabMessage::begin(&mut slab, 16, 0, 2, &[4, 5]).finish();
        assert_eq!((o1, l1), (0, 19));
        assert_eq!((o2, l2), (20, 18));
        assert_eq!(slab.len(), 40);
        let kinds: Vec<u16> = NlMsgIter::new(&slab)
            .map(|r| r.unwrap().header.kind)
            .collect();
        assert_eq!(kinds, vec![16, 16]);
    }

    #[test]
    fn self_echo_filter_ignores_only_own_nonzero_port_id_and_matching_anchor_newlink() {
        let make_prefix =
            |kind: u16, pid: u32, len: u32, ifindex: i32| -> [u8; DRAIN_PREFIX_BYTES] {
                let hdr = NlMsgHdr {
                    len,
                    kind,
                    flags: 0,
                    seq: 1,
                    pid,
                };
                let info = IfInfoMsg {
                    index: ifindex,
                    ..IfInfoMsg::default()
                };
                let mut out = [0u8; DRAIN_PREFIX_BYTES];
                out[..size_of::<NlMsgHdr>()].copy_from_slice(as_bytes(&hdr));
                out[size_of::<NlMsgHdr>()..size_of::<NlMsgHdr>() + size_of::<IfInfoMsg>()]
                    .copy_from_slice(as_bytes(&info));
                out
            };
        let make_mroute = |kind: u16,
                           pid: u32,
                           oif: u32,
                           dst: [u8; 16],
                           rtm_kind: u8|
         -> ([u8; DRAIN_PREFIX_BYTES], usize) {
            let rtm = RtMsg {
                family: LINUX_AF_INET6,
                dst_len: 8,
                table: RT_TABLE_LOCAL_ID,
                protocol: RTPROT_KERNEL_ID,
                kind: rtm_kind,
                ..RtMsg::default()
            };
            let mut msg = MessageBuilder::new(kind, 0, 0, as_bytes(&rtm));
            msg.attr(RTA_DST_KIND, &dst);
            msg.attr_u32(RTA_OIF_KIND, oif);
            let mut bytes = msg.finish();
            let len = bytes.len();
            // Override `pid` in the header to test kernel (`pid == 0`) vs foreign.
            bytes[12..16].copy_from_slice(&pid.to_ne_bytes());
            let mut out = [0u8; DRAIN_PREFIX_BYTES];
            out[..len].copy_from_slice(&bytes[..len]);
            (out, len)
        };
        let own = make_prefix(24, 4242, 52, 0);
        let kernel_route = make_prefix(24, 0, 52, 0);
        let foreign = make_prefix(24, 9999, 52, 0);

        assert!(header_is_ignorable(&own, 52, Some(4242), None));
        assert!(!header_is_ignorable(&own, 52, Some(1111), None));
        assert!(!header_is_ignorable(&own, 52, None, None));
        // Kernel-originated events (`pid == 0`) are never ignored without anchor match.
        assert!(!header_is_ignorable(&kernel_route, 52, Some(0), None));
        assert!(!header_is_ignorable(&kernel_route, 52, Some(4242), None));
        assert!(!header_is_ignorable(&foreign, 52, Some(4242), None));
        // Multi-message datagram (full_len > align4(msg_len)) is conservatively foreign.
        assert!(!header_is_ignorable(&own, 104, Some(4242), None));

        // Anchor RTM_NEWLINK (`kind == 16`) with matching ifindex is ignored ONLY
        // when `ignore_newlink_ifindex == Some(77)`. `RTM_DELLINK` (`kind == 17`),
        // another link's ifindex, or multi-message datagrams are NEVER ignored.
        let anchor_newlink = make_prefix(16, 0, 64, 77);
        let anchor_dellink = make_prefix(17, 0, 64, 77);
        let wlan_newlink = make_prefix(16, 0, 64, 78);
        assert!(header_is_ignorable(
            &anchor_newlink,
            64,
            Some(4242),
            Some(77)
        ));
        assert!(!header_is_ignorable(&anchor_newlink, 64, Some(4242), None));
        assert!(!header_is_ignorable(
            &anchor_dellink,
            64,
            Some(4242),
            Some(77)
        ));
        assert!(!header_is_ignorable(
            &wlan_newlink,
            64,
            Some(4242),
            Some(77)
        ));
        assert!(!header_is_ignorable(
            &anchor_newlink,
            128,
            Some(4242),
            Some(77)
        ));

        // Kernel-originated IPv6 `addrconf_add_mroute` (`ff00::/8` on anchor)
        // is ignored ONLY when matching anchor ifindex and `RTM_NEWROUTE`.
        let mut ff00 = [0u8; 16];
        ff00[0] = 0xff;
        let (anchor_mroute, mlen) = make_mroute(24, 0, 77, ff00, RTN_MULTICAST_ID);
        let (anchor_delroute, dlen) = make_mroute(25, 0, 77, ff00, RTN_MULTICAST_ID);
        let (wlan_mroute, wlen) = make_mroute(24, 0, 78, ff00, RTN_MULTICAST_ID);
        let (unicast_route, ulen) = make_mroute(
            24,
            0,
            77,
            [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            1,
        );
        assert!(header_is_ignorable(
            &anchor_mroute,
            mlen,
            Some(4242),
            Some(77)
        ));
        assert!(!header_is_ignorable(&anchor_mroute, mlen, Some(4242), None));
        assert!(!header_is_ignorable(
            &anchor_delroute,
            dlen,
            Some(4242),
            Some(77)
        ));
        assert!(!header_is_ignorable(
            &wlan_mroute,
            wlen,
            Some(4242),
            Some(77)
        ));
        assert!(!header_is_ignorable(
            &unicast_route,
            ulen,
            Some(4242),
            Some(77)
        ));
    }
}
