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

pub(crate) fn as_bytes<T>(value: &T) -> &[u8] {
    // SAFETY: `value` is alive for the returned slice lifetime and the slice
    // spans exactly its object representation. Kernel UAPI structs used here
    // contain no references.
    unsafe { std::slice::from_raw_parts((value as *const T).cast(), size_of::<T>()) }
}

pub(crate) fn read_struct<T: Copy>(bytes: &[u8]) -> io::Result<T> {
    if bytes.len() < size_of::<T>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short netlink payload",
        ));
    }
    // SAFETY: the length was checked and read_unaligned accepts arbitrary
    // alignment. All callers request plain kernel UAPI structs.
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

pub(crate) struct MessageBuilder {
    bytes: Vec<u8>,
    #[cfg(test)]
    nested: Vec<usize>,
}

impl MessageBuilder {
    pub fn new(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Self {
        let header = NlMsgHdr {
            len: 0,
            kind,
            flags,
            seq,
            pid: 0,
        };
        let mut bytes = Vec::with_capacity(size_of::<NlMsgHdr>() + payload.len() + 128);
        bytes.extend_from_slice(as_bytes(&header));
        bytes.extend_from_slice(payload);
        Self {
            bytes,
            #[cfg(test)]
            nested: Vec::new(),
        }
    }

    pub fn attr(&mut self, kind: u16, payload: &[u8]) {
        let len = 4usize + payload.len();
        self.bytes.extend_from_slice(&(len as u16).to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(payload);
        self.bytes.resize(align4(self.bytes.len()), 0);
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
        self.bytes[start..start + 2].copy_from_slice(&(len as u16).to_ne_bytes());
        self.bytes.resize(align4(self.bytes.len()), 0);
    }

    pub fn finish(mut self) -> Vec<u8> {
        #[cfg(test)]
        assert!(self.nested.is_empty(), "unclosed nested netlink attribute");
        let len = self.bytes.len() as u32;
        self.bytes[0..4].copy_from_slice(&len.to_ne_bytes());
        self.bytes
    }
}

/// Appends one netlink message directly into a caller-owned reusable byte
/// slab, avoiding per-message `Vec<u8>` allocations during batched RTNL writes.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) struct SlabMessage<'a> {
    buf: &'a mut Vec<u8>,
    start: usize,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<'a> SlabMessage<'a> {
    pub fn begin(buf: &'a mut Vec<u8>, kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Self {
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
        Self { buf, start }
    }

    pub fn attr(&mut self, kind: u16, payload: &[u8]) {
        let len = 4usize + payload.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.buf.resize(align4(self.buf.len()), 0);
    }

    pub fn attr_u32(&mut self, kind: u16, value: u32) {
        self.attr(kind, &value.to_ne_bytes());
    }

    pub fn finish(self) -> (usize, usize) {
        let len = self.buf.len() - self.start;
        self.buf[self.start..self.start + 4].copy_from_slice(&(len as u32).to_ne_bytes());
        (self.start, len)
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
fn set_socket_rcvbuf(fd: RawFd, bytes: usize) -> io::Result<()> {
    let val = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
    // SAFETY: `val` is a live c_int of the stated size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&val as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_strict_chk_fd(fd: RawFd) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: `on` is a live c_int of the stated size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            SOL_NETLINK,
            NETLINK_GET_STRICT_CHK,
            (&on as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_cap_ack_fd(fd: RawFd) {
    let on: libc::c_int = 1;
    // SAFETY: `on` is a live c_int of the stated size. Best-effort so
    // `NLMSG_ERROR` ACKs stay 36 bytes without echoing request payloads.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            SOL_NETLINK,
            NETLINK_CAP_ACK,
            (&on as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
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
            // SAFETY: timeout points to a timeval of the stated size.
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&timeout as *const libc::timeval).cast(),
                    size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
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

    pub fn ack(&mut self, request: &[u8], seq: u32) -> io::Result<()> {
        if self.dump_active {
            self.reopen()?;
        }
        self.send(request)?;
        loop {
            let messages = match self.recv(seq) {
                Ok(messages) => messages,
                Err(err) => {
                    let _ = self.reopen();
                    return Err(err);
                }
            };
            for message in messages {
                match message.kind {
                    NLMSG_ERROR => return parse_ack(&message.payload),
                    NLMSG_OVERRUN => {
                        let _ = self.reopen();
                        return Err(overrun());
                    }
                    NLMSG_NOOP => {}
                    _ => {}
                }
            }
        }
    }

    /// Sends a bounded batch of `NLM_F_ACK` requests packed contiguously inside
    /// `slab` (indexed by `(offset, len, seq)` in `entries`) via `sendmmsg` and
    /// drains all of their acknowledgements via `recvmmsg`, returning each
    /// request's result in input order with zero per-op heap allocations.
    ///
    /// On transport error mid-drain the socket is reopened so stray ACKs can
    /// never desynchronize later calls.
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
        let n = entries.len();
        let mut kernel = netlink_address(0, 0);
        // Derive raw pointers once so later entries never re-borrow `kernel` or
        // `slab` and invalidate earlier pointers.
        let kernel_ptr: *mut libc::c_void = std::ptr::addr_of_mut!(kernel).cast();
        let slab_ptr = slab.as_ptr();
        let mut send_iovs: Vec<libc::iovec> = entries
            .iter()
            .map(|&(offset, len, _)| {
                assert!(
                    offset.checked_add(len).is_some_and(|end| end <= slab.len()),
                    "ack_batch_slab slice out of bounds: offset={offset} len={len} slab={}",
                    slab.len()
                );
                libc::iovec {
                    // SAFETY: `offset + len <= slab.len()`, and `slab` stays
                    // immutable and live through the `sendmmsg` loop below.
                    iov_base: unsafe { slab_ptr.add(offset) } as *mut libc::c_void,
                    iov_len: len,
                }
            })
            .collect();
        let mut send_msgs: Vec<libc::mmsghdr> = send_iovs
            .iter_mut()
            .map(|iov| {
                // SAFETY: all-zero `mmsghdr` is valid before populating `msg_hdr`.
                let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
                m.msg_hdr.msg_name = kernel_ptr;
                m.msg_hdr.msg_namelen = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
                m.msg_hdr.msg_iov = iov;
                m.msg_hdr.msg_iovlen = 1;
                m
            })
            .collect();

        let fd = self.fd.as_raw_fd();
        let nonblocking = self.nonblocking;

        let mut sent = 0usize;
        let mut send_err: Option<io::Error> = None;
        let mut send_wait_deadline: Option<Instant> = None;
        while sent < n {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    send_err = Some(timed_out());
                    break;
                }
            }
            // SAFETY: `send_msgs[sent..]` and their pointed-to iovecs/buffers
            // are live for the duration of `sendmmsg`.
            let rc = unsafe {
                libc::sendmmsg(
                    fd,
                    send_msgs[sent..].as_mut_ptr(),
                    (n - sent) as libc::c_uint,
                    0,
                )
            };
            if rc > 0 {
                sent += rc as usize;
                send_wait_deadline = None;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if nonblocking && err.kind() == io::ErrorKind::WouldBlock {
                    let dl = match deadline {
                        Some(d) => d,
                        None => *send_wait_deadline
                            .get_or_insert_with(|| Instant::now() + REQUEST_TIMEOUT),
                    };
                    if let Err(wait_err) = wait_fd_until(fd, libc::POLLOUT, dl) {
                        send_err = Some(wait_err);
                        break;
                    }
                    continue;
                }
                send_err = Some(err);
                break;
            }
        }

        // Each NLMSG_ERROR ACK is 36 bytes on success and <= 256 bytes on
        // error (header + echoed request header); carve fixed slices out of
        // `self.recv_buf` (already >= 64 KiB, fitting 128 x 512B slots with
        // zero reallocation).
        // Derive a single base pointer `recv_base` and read every slot through
        // it so no later `&self.recv_buf[..]` borrow invalidates `recv_iovs`
        // across `recvmmsg` loop iterations.
        const ACK_SLOT_BYTES: usize = 512;
        let needed = sent.saturating_mul(ACK_SLOT_BYTES);
        if self.recv_buf.len() < needed {
            self.recv_buf.resize(needed, 0);
        }
        let recv_base = self.recv_buf.as_mut_ptr();
        let mut recv_iovs: Vec<libc::iovec> = (0..sent)
            .map(|i| libc::iovec {
                // SAFETY: `i * ACK_SLOT_BYTES < needed <= self.recv_buf.len()`.
                iov_base: unsafe { recv_base.add(i * ACK_SLOT_BYTES) }.cast(),
                iov_len: ACK_SLOT_BYTES,
            })
            .collect();
        let mut recv_msgs: Vec<libc::mmsghdr> = recv_iovs
            .iter_mut()
            .map(|iov| {
                // SAFETY: all-zero `mmsghdr` is valid before setting `msg_iov`.
                let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
                m.msg_hdr.msg_iov = iov;
                m.msg_hdr.msg_iovlen = 1;
                m
            })
            .collect();

        let mut results: Vec<Option<io::Result<()>>> = (0..sent).map(|_| None).collect();
        let mut remaining = sent;
        let mut recv_wait_deadline: Option<Instant> = None;
        while remaining > 0 {
            if nonblocking {
                let dl = match deadline {
                    Some(d) => d,
                    None => {
                        *recv_wait_deadline.get_or_insert_with(|| Instant::now() + REQUEST_TIMEOUT)
                    }
                };
                if let Err(err) = wait_fd_until(fd, libc::POLLIN, dl) {
                    let _ = self.reopen();
                    return Err(err);
                }
            } else if deadline.is_some_and(|dl| Instant::now() >= dl) {
                let _ = self.reopen();
                return Err(timed_out());
            }
            // SAFETY: `recv_msgs[..remaining]` and backing `recv_base..+needed`
            // are live, and `self.recv_buf` is not borrowed directly until this
            // loop completes.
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
                if err.kind() == io::ErrorKind::Interrupted
                    || (nonblocking && err.kind() == io::ErrorKind::WouldBlock)
                {
                    continue;
                }
                let _ = self.reopen();
                return Err(err);
            }
            recv_wait_deadline = None;
            if got == 0 {
                let _ = self.reopen();
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "netlink recvmmsg returned zero messages",
                ));
            }
            for (i, msg) in recv_msgs.iter().enumerate().take(got as usize) {
                if msg.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                    let _ = self.reopen();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "netlink ack truncated",
                    ));
                }
                let len = (msg.msg_len as usize).min(ACK_SLOT_BYTES);
                let mut offset = 0usize;
                let base = i * ACK_SLOT_BYTES;
                // SAFETY: `base + len <= needed <= self.recv_buf.len()`,
                // derived from the same `recv_base` pointer handed to
                // `recvmmsg`, with no aliasing mutable borrow active.
                let slot = unsafe { std::slice::from_raw_parts(recv_base.add(base), len) };
                while offset + size_of::<NlMsgHdr>() <= slot.len() {
                    let header: NlMsgHdr = match read_struct(&slot[offset..]) {
                        Ok(h) => h,
                        Err(err) => {
                            let _ = self.reopen();
                            return Err(err);
                        }
                    };
                    let msg_len = header.len as usize;
                    if msg_len < size_of::<NlMsgHdr>() {
                        let _ = self.reopen();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid netlink ack length",
                        ));
                    }
                    let payload_end = (offset + msg_len).min(slot.len());
                    let payload = &slot[offset + size_of::<NlMsgHdr>()..payload_end];
                    match header.kind {
                        NLMSG_ERROR => {
                            if let Some(pos) = entries[..sent]
                                .iter()
                                .position(|&(_, _, seq)| seq == header.seq)
                            {
                                if results[pos].is_none() {
                                    results[pos] = Some(parse_ack(payload));
                                    remaining -= 1;
                                }
                            }
                        }
                        NLMSG_OVERRUN => {
                            let _ = self.reopen();
                            return Err(overrun());
                        }
                        _ => {}
                    }
                    let advance = align4(msg_len);
                    if offset + advance >= slot.len() {
                        break;
                    }
                    offset += advance;
                }
            }
        }
        if let Some(err) = send_err {
            return Err(err);
        }
        Ok(results
            .into_iter()
            .map(|slot| slot.expect("every sent request received an ack"))
            .collect())
    }

    pub fn request(&mut self, request: Vec<u8>, seq: u32) -> io::Result<RawMessage> {
        if self.dump_active {
            self.reopen()?;
        }
        self.send(&request)?;
        loop {
            let messages = match self.recv(seq) {
                Ok(messages) => messages,
                Err(err) => {
                    let _ = self.reopen();
                    return Err(err);
                }
            };
            for message in messages {
                match message.kind {
                    NLMSG_ERROR => parse_ack(&message.payload)?,
                    NLMSG_OVERRUN => {
                        let _ = self.reopen();
                        return Err(overrun());
                    }
                    NLMSG_NOOP => {}
                    NLMSG_DONE => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "netlink request completed without a response",
                        ));
                    }
                    _ => return Ok(message),
                }
            }
        }
    }

    /// Streams a complete netlink dump directly out of `self.recv_buf`,
    /// invoking `on_msg(kind, payload)` for each matching non-control record
    /// with zero per-message heap allocations.
    ///
    /// Preserves all dump safety invariants: reopens first on `dump_active`,
    /// drains until `NLMSG_DONE` on `NLM_F_DUMP_INTR` before returning
    /// `ErrorKind::Interrupted` (callers must discard partial items on `Err`),
    /// and reopens on transport/framing/callback errors so `nlk->cb_running`
    /// never wedges on `-EBUSY`.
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
        let mut interrupted = false;
        loop {
            let (read, truncated) = if self.nonblocking {
                let deadline = Instant::now() + REQUEST_TIMEOUT;
                loop {
                    if let Err(err) = wait_fd_until(self.fd.as_raw_fd(), libc::POLLIN, deadline) {
                        let _ = self.reopen();
                        return Err(err);
                    }
                    match recv_datagram_into(self.fd.as_raw_fd(), &mut self.recv_buf) {
                        Ok(pair) => break pair,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(err) => {
                            let _ = self.reopen();
                            return Err(err);
                        }
                    }
                }
            } else {
                match recv_datagram_into(self.fd.as_raw_fd(), &mut self.recv_buf) {
                    Ok(pair) => pair,
                    Err(err) => {
                        let _ = self.reopen();
                        return Err(err);
                    }
                }
            };
            if truncated {
                let _ = self.reopen();
                return Err(dump_truncated());
            }
            let port_id = self.port_id;
            let mut offset = 0usize;
            while offset < read {
                if read - offset < size_of::<NlMsgHdr>() {
                    let _ = self.reopen();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated netlink message header",
                    ));
                }
                let header: NlMsgHdr = match read_struct(&self.recv_buf[offset..read]) {
                    Ok(h) => h,
                    Err(err) => {
                        let _ = self.reopen();
                        return Err(err);
                    }
                };
                let len = header.len as usize;
                if len < size_of::<NlMsgHdr>() || offset + len > read {
                    let _ = self.reopen();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid netlink message length",
                    ));
                }
                let payload = &self.recv_buf[offset + size_of::<NlMsgHdr>()..offset + len];
                if header.seq == seq {
                    if header.pid != 0 && header.pid != port_id {
                        let _ = self.reopen();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "netlink response came from an unexpected port",
                        ));
                    }
                    match header.kind {
                        NLMSG_DONE => {
                            self.dump_active = false;
                            let done_interrupted =
                                interrupted || (header.flags & NLM_F_DUMP_INTR != 0);
                            let done_status = parse_done_status(payload);
                            return validate_dump_completion(done_interrupted, false, done_status);
                        }
                        NLMSG_ERROR => {
                            if let Err(err) = parse_ack(payload) {
                                self.dump_active = false;
                                return Err(err);
                            }
                        }
                        NLMSG_OVERRUN => {
                            let _ = self.reopen();
                            return Err(overrun());
                        }
                        NLMSG_NOOP => {}
                        kind => {
                            if header.flags & NLM_F_DUMP_INTR != 0 {
                                interrupted = true;
                            } else if !interrupted {
                                if let Err(err) = on_msg(kind, payload) {
                                    let _ = self.reopen();
                                    return Err(err);
                                }
                            }
                        }
                    }
                }
                let advance = align4(len);
                if offset + advance > read {
                    if offset + len == read {
                        break;
                    }
                    let _ = self.reopen();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated netlink message padding",
                    ));
                }
                offset += advance;
            }
        }
    }

    pub(crate) fn send(&self, request: &[u8]) -> io::Result<()> {
        let kernel = netlink_address(0, 0);
        // SAFETY: buffers and destination sockaddr are valid for this call.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != request.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short netlink send",
            ));
        }
        Ok(())
    }

    fn recv(&mut self, seq: u32) -> io::Result<Vec<RawMessage>> {
        if !self.nonblocking {
            return self.recv_matching(seq);
        }
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        loop {
            wait_fd_until(self.fd.as_raw_fd(), libc::POLLIN, deadline)?;
            match self.recv_matching(seq) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                other => return other,
            }
        }
    }

    /// One datagram, no `poll`. Used by `route.rs` mid-dump abort test.
    #[cfg(test)]
    pub(crate) fn try_recv(&mut self, seq: u32) -> io::Result<Vec<RawMessage>> {
        self.recv_matching(seq)
    }

    fn recv_matching(&mut self, seq: u32) -> io::Result<Vec<RawMessage>> {
        let (read, truncated) = recv_datagram_into(self.fd.as_raw_fd(), &mut self.recv_buf)?;
        if truncated {
            return Err(dump_truncated());
        }
        let mut matching = Vec::new();
        for message in parse_datagram(&self.recv_buf[..read])? {
            if message.seq != seq {
                continue;
            }
            if message.pid != 0 && message.pid != self.port_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "netlink response came from an unexpected port",
                ));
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
        // SAFETY: `group` points to one initialized c_int of the stated size.
        let rc = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_NETLINK,
                libc::NETLINK_ADD_MEMBERSHIP,
                (&group as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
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
                    Some(libc::EAGAIN) => return Ok(DrainResult::Resync),
                    Some(libc::ENOBUFS | libc::EINTR) => continue,
                    _ => return Err(error),
                }
            }
            match recv_datagram_into(self.fd.as_raw_fd(), &mut self.recv_buf) {
                Ok((read, truncated)) => {
                    if truncated {
                        result = DrainResult::Resync;
                        continue;
                    }
                    for message in parse_datagram(&self.recv_buf[..read])? {
                        if message.kind == NLMSG_OVERRUN {
                            result = DrainResult::Resync;
                            break;
                        }
                        match on_message(&message)? {
                            DrainResult::Resync => {
                                result = DrainResult::Resync;
                                break;
                            }
                            DrainResult::Changed => {
                                if result == DrainResult::Quiet {
                                    result = DrainResult::Changed;
                                }
                            }
                            DrainResult::Quiet => {}
                        }
                    }
                }
                Err(error) => match error.raw_os_error() {
                    Some(libc::EAGAIN) => return Ok(result),
                    Some(libc::ENOBUFS) => result = DrainResult::Resync,
                    _ => return Err(error),
                },
            }
        }
        Ok(DrainResult::Resync)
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
    io::Error::new(io::ErrorKind::TimedOut, "netlink response timed out")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn wait_fd_until(fd: RawFd, events: libc::c_short, deadline: Instant) -> io::Result<()> {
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
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < size_of::<NlMsgHdr>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message header",
            ));
        }
        let header: NlMsgHdr = read_struct(&bytes[offset..])?;
        let len = header.len as usize;
        if len < size_of::<NlMsgHdr>() || offset + len > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netlink message length",
            ));
        }
        out.push(RawMessage {
            kind: header.kind,
            #[cfg(test)]
            flags: header.flags,
            seq: header.seq,
            pid: header.pid,
            payload: bytes[offset + size_of::<NlMsgHdr>()..offset + len].to_vec(),
        });
        let advance = align4(len);
        if offset + advance > bytes.len() {
            if offset + len == bytes.len() {
                break;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message padding",
            ));
        }
        offset += advance;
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

/// Accumulator for one incremental netlink dump.
///
/// When the kernel sets `NLM_F_DUMP_INTR` mid-dump, `nlk->cb_running` stays
/// true until `NLMSG_DONE` is read; returning early would wedge subsequent
/// dumps on the same socket with `-EBUSY`. We instead record `interrupted`,
/// discard tainted items, and keep draining until `NLMSG_DONE` finishes the
/// kernel callback before surfacing `ErrorKind::Interrupted`.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct DumpAcc {
    pub items: Vec<RawMessage>,
    pub interrupted: bool,
}

/// Incremental dump assembly. A datagram without `NLMSG_DONE` is not a
/// successful empty dump: "not seen" is not "absent" (`docs/spec/dataplane.md`).
#[cfg(test)]
#[derive(Debug)]
pub(crate) enum DumpFeed {
    NeedMore(DumpAcc),
    Complete(Vec<RawMessage>),
}

#[cfg(test)]
pub(crate) fn feed_dump(
    mut acc: DumpAcc,
    messages: &[RawMessage],
    truncated: bool,
) -> io::Result<DumpFeed> {
    if truncated {
        return Err(dump_truncated());
    }
    for message in messages {
        match message.kind {
            NLMSG_DONE => {
                return finish_dump(acc.items, message, acc.interrupted, false)
                    .map(DumpFeed::Complete);
            }
            NLMSG_ERROR => parse_ack(&message.payload)?,
            NLMSG_OVERRUN => return Err(overrun()),
            NLMSG_NOOP => {}
            _ => {
                if message.flags & NLM_F_DUMP_INTR != 0 {
                    acc.interrupted = true;
                    acc.items.clear();
                } else if !acc.interrupted {
                    acc.items.push(message.clone());
                }
            }
        }
    }
    Ok(DumpFeed::NeedMore(acc))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn validate_dump_completion(
    interrupted: bool,
    truncated: bool,
    done_status: i32,
) -> io::Result<()> {
    flux_core::snapshot::TrustedSnapshot::try_from_parts(
        (),
        interrupted,
        truncated,
        false,
        done_status,
    )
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

#[cfg(test)]
fn finish_dump(
    items: Vec<RawMessage>,
    done: &RawMessage,
    prior_interrupted: bool,
    truncated: bool,
) -> io::Result<Vec<RawMessage>> {
    let interrupted = prior_interrupted
        || done.flags & NLM_F_DUMP_INTR != 0
        || items.iter().any(|m| m.flags & NLM_F_DUMP_INTR != 0);
    let done_status = parse_done_status(&done.payload);
    flux_core::snapshot::TrustedSnapshot::try_from_parts(
        items,
        interrupted,
        truncated,
        false,
        done_status,
    )
    .map(flux_core::snapshot::TrustedSnapshot::into_inner)
    .map_err(|incomplete| {
        // A dump that was only interrupted is the kernel saying "the table
        // changed while you were reading it". That is an invitation to read
        // again, and it is told apart from a dump that cannot be trusted at
        // all.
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

    fn done_message(flags: u16, status: i32) -> RawMessage {
        RawMessage {
            kind: NLMSG_DONE,
            flags,
            seq: 1,
            pid: 0,
            payload: status.to_ne_bytes().to_vec(),
        }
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
    fn dump_done_zero_is_complete() {
        let out = finish_dump(Vec::new(), &done_message(0, 0), false, false).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn dump_done_negative_is_incomplete() {
        let error = finish_dump(Vec::new(), &done_message(0, -2), false, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("done_status=-2"));
    }

    #[test]
    fn dump_intr_flag_is_incomplete() {
        let error =
            finish_dump(Vec::new(), &done_message(NLM_F_DUMP_INTR, 0), false, false).unwrap_err();
        assert!(error.to_string().contains("interrupted=true"));
        // Interrupted and nothing else: worth reading again.
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        // Interrupted and failed: not.
        let error =
            finish_dump(Vec::new(), &done_message(NLM_F_DUMP_INTR, -2), false, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn dump_intr_on_a_data_message_is_incomplete() {
        let item = RawMessage {
            kind: 16,
            flags: NLM_F_DUMP_INTR,
            seq: 1,
            pid: 0,
            payload: Vec::new(),
        };
        let error = finish_dump(vec![item], &done_message(0, 0), false, false).unwrap_err();
        assert!(error.to_string().contains("interrupted=true"));
    }

    #[test]
    fn dump_truncation_is_incomplete() {
        let error = finish_dump(Vec::new(), &done_message(0, 0), false, true).unwrap_err();
        assert!(error.to_string().contains("truncated=true"));
    }

    fn data_message(kind: u16) -> RawMessage {
        RawMessage {
            kind,
            flags: 0,
            seq: 1,
            pid: 0,
            payload: Vec::new(),
        }
    }

    #[test]
    fn dump_without_done_is_need_more_not_complete() {
        let item = data_message(16);
        match feed_dump(DumpAcc::default(), &[item], false).unwrap() {
            DumpFeed::NeedMore(acc) => {
                assert_eq!(acc.items.len(), 1);
                assert!(!acc.interrupted);
            }
            DumpFeed::Complete(_) => panic!("a dump without NLMSG_DONE is not complete"),
        }
    }

    #[test]
    fn empty_datagram_is_need_more_not_absence() {
        match feed_dump(DumpAcc::default(), &[], false).unwrap() {
            DumpFeed::NeedMore(acc) => {
                assert!(acc.items.is_empty());
                assert!(!acc.interrupted);
            }
            DumpFeed::Complete(_) => panic!("silence is not a complete dump"),
        }
    }

    #[test]
    fn dump_done_after_items_is_complete() {
        let item = data_message(16);
        let acc = DumpAcc {
            items: vec![item],
            interrupted: false,
        };
        match feed_dump(acc, &[done_message(0, 0)], false).unwrap() {
            DumpFeed::Complete(items) => assert_eq!(items.len(), 1),
            DumpFeed::NeedMore(_) => panic!("NLMSG_DONE must complete a clean dump"),
        }
    }

    #[test]
    fn dump_intr_mid_stream_drains_until_done_before_returning_interrupted() {
        let first = data_message(16);
        let mut tainted = data_message(16);
        tainted.flags = NLM_F_DUMP_INTR;
        let trailing = data_message(16);

        let acc = match feed_dump(DumpAcc::default(), &[first], false).unwrap() {
            DumpFeed::NeedMore(acc) => acc,
            DumpFeed::Complete(_) => panic!("not done yet"),
        };
        // Seeing NLM_F_DUMP_INTR mid-dump must NOT abort before NLMSG_DONE;
        // it clears buffered items and keeps draining so the kernel clears cb_running.
        let acc = match feed_dump(acc, &[tainted, trailing], false).unwrap() {
            DumpFeed::NeedMore(acc) => acc,
            DumpFeed::Complete(_) => panic!("still awaiting NLMSG_DONE"),
        };
        assert!(acc.interrupted);
        assert!(acc.items.is_empty());

        let err = feed_dump(acc, &[done_message(0, 0)], false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(err.to_string().contains("interrupted=true"));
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
