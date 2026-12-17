//! rtnetlink: the objects admission writes and the kernel facts it reads.
//!
//! Everything here is either one of `flux_core::admission`'s writes, a dump of
//! what carries Flux's owner tag, or a question put to the kernel — "how
//! would uid 0 reach a public address?", "which addresses does this device
//! have?". Nothing is derived that the kernel can simply be asked.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

use flux_core::admission::{
    Family, Observed, Op, PortRange, Prefix, Route, Rule, RuleAction, UidRange, Verdict, OWNER,
};
use flux_core::cidr::{Ipv4Cidr, Ipv6Cidr};

use super::wire::{
    as_bytes, attr_cstr, attr_iter, attr_u32, read_struct, DrainResult, FibRuleHdr, IfAddrMsg,
    IfInfoMsg, MessageBuilder, NlMsgHdr, NonblockingSocket, RequestSocket, RtMsg, SlabMessage,
    DUMP_ATTEMPTS, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    REQUEST_RCVBUF,
};

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RTA_UID: u16 = 25;
const RTA_IP_PROTO: u16 = 27;
const RTA_DPORT: u16 = 29;

const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_FLOW: u16 = 11;
const FRA_TUN_ID: u16 = 12;
const FRA_SUPPRESS_IFGROUP: u16 = 13;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_L3MDEV: u16 = 19;
const FRA_UID_RANGE: u16 = 20;
const FRA_PROTOCOL: u16 = 21;
const FRA_IP_PROTO: u16 = 22;
const FRA_SPORT_RANGE: u16 = 23;
const FRA_DPORT_RANGE: u16 = 24;
const FRA_DSCP: u16 = 25;
const FRA_FLOWLABEL: u16 = 26;
const FRA_FLOWLABEL_MASK: u16 = 27;
const FRA_SPORT_MASK: u16 = 28;
const FRA_DPORT_MASK: u16 = 29;
const FRA_DSCP_MASK: u16 = 30;

const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_HOST: u8 = 254;
const RT_SCOPE_NOWHERE: u8 = 255;
const RT_TABLE_LOCAL: u8 = 255;
const RTPROT_KERNEL: u8 = 2;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_MULTICAST: u8 = 5;
const RTN_UNREACHABLE: u8 = 7;
const RTN_THROW: u8 = 9;
const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_GOTO: u8 = 2;
const FR_ACT_NOP: u8 = 3;
const FIB_RULE_INVERT: u32 = 0x0000_0002;
#[cfg(test)]
const FIB_RULE_UNRESOLVED: u32 = 0x0000_0004;

/// Everything that can change an answer this module gives: links, addresses,
/// routes and rules of both families.
const EVENT_GROUPS: u32 = 1 // RTNLGRP_LINK
    | (1 << 4) // RTNLGRP_IPV4_IFADDR
    | (1 << 6) // RTNLGRP_IPV4_ROUTE
    | (1 << 7) // RTNLGRP_IPV4_RULE
    | (1 << 8) // RTNLGRP_IPV6_IFADDR
    | (1 << 10) // RTNLGRP_IPV6_ROUTE
    | (1 << 18); // RTNLGRP_IPV6_RULE

/// One network device, as far as classifying an uplink needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub ifindex: u32,
    pub name: String,
    /// `IFLA_INFO_KIND`, absent for most hardware devices.
    pub kind: Option<String>,
}

/// The kernel's answer to "how would this uid reach that address?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Egress {
    /// Outgoing interface.
    pub ifindex: u32,
    /// The source address an unbound socket would be given.
    pub source: IpAddr,
}

/// What the kernel answers when asked where a flow would go. A seam for the
/// device suites, which compile this module into their own binaries by path
/// and assert on the kernel's own word rather than on what was planned.
#[cfg(test)]
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Delivered on this device, by a route on this interface.
    Local(u32),
    /// Sent out of this interface.
    Unicast(u32),
    /// Refused with this errno: `EHOSTUNREACH` is an `unreachable` route,
    /// `ENETUNREACH` is no route at all.
    Refused(i32),
}

/// Complete kernel dump of Flux-owned rules and routes, preserving raw
/// payloads of [`OWNER`]-tagged rules carrying unsupported selectors or actions
/// so callers can delete them verbatim without wedging `withdraw_pending`.
#[derive(Debug, Default)]
pub struct ObservedDump {
    pub observed: Observed,
    pub foreign_rules: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedRule {
    Known(Rule),
    Foreign(Vec<u8>),
}

/// Receive buffer for the rtnetlink multicast event socket (1 MiB requested;
/// `SO_RCVBUFFORCE` bypasses `rmem_max` under `CAP_NET_ADMIN`).
const EVENT_RCVBUF: usize = 1024 * 1024;

/// Subscription to everything that can invalidate a fact read here.
pub struct EventSocket {
    socket: NonblockingSocket,
}

impl EventSocket {
    pub fn open() -> io::Result<Self> {
        NonblockingSocket::open(EVENT_GROUPS, EVENT_RCVBUF).map(|socket| Self { socket })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    /// Drains pending notifications, ignoring self-echoes carrying
    /// `ignore_pid` (the daemon's own `Rtnl` port id).
    pub fn drain_ignoring(&self, ignore_pid: Option<u32>) -> io::Result<DrainResult> {
        self.socket.drain_ignoring(ignore_pid, |_, _, _| false)
    }

    /// Drains pending notifications right after creating or re-upping the
    /// `flux0` anchor, ignoring both self-echoes (`ignore_pid`) and kernel
    /// `RTM_NEWLINK` or IPv6 `addrconf_add_mroute` (`ff00::/8 table local proto
    /// kernel multicast`) notifications for `anchor_ifindex` only. Any foreign
    /// link, `RTM_DELLINK`, route/rule/addr event, or overrun still reports changed.
    pub fn drain_ignoring_anchor(
        &self,
        ignore_pid: Option<u32>,
        anchor_ifindex: u32,
    ) -> io::Result<DrainResult> {
        self.socket
            .drain_ignoring(ignore_pid, |header, payload, complete| {
                is_anchor_up_notification(anchor_ifindex, header, payload, complete)
            })
    }
}

/// Whether a single kernel-originated (`pid == 0`) RTNL notification is one of
/// the two synchronous side effects of creating or bringing `flux0` `IFF_UP`:
/// an `RTM_NEWLINK` for `anchor_ifindex`, or IPv6 `addrconf_add_mroute()`
/// (`ff00::/8 dev flux0 table local proto kernel multicast`).
fn is_anchor_up_notification(
    anchor_ifindex: u32,
    header: NlMsgHdr,
    payload: &[u8],
    payload_complete: bool,
) -> bool {
    if header.pid != 0 {
        return false;
    }
    if header.kind == RTM_NEWLINK {
        if let Ok(info) = read_struct::<IfInfoMsg>(payload) {
            return info.index == anchor_ifindex as i32;
        }
        return false;
    }
    if header.kind == RTM_NEWROUTE && payload_complete {
        let rtm_len = std::mem::size_of::<RtMsg>();
        let Ok(rtm) = read_struct::<RtMsg>(payload) else {
            return false;
        };
        if rtm.family == af(Family::V6)
            && rtm.dst_len == 8
            && rtm.table == RT_TABLE_LOCAL
            && rtm.protocol == RTPROT_KERNEL
            && rtm.kind == RTN_MULTICAST
        {
            let mut oif_matches = false;
            let mut dst_is_ff00 = false;
            for attr in attr_iter(&payload[rtm_len..]) {
                let Ok(attr) = attr else {
                    return false;
                };
                match attr.kind {
                    RTA_OIF if attr.payload.len() == 4 => {
                        let Ok(idx) = attr_u32(attr) else {
                            return false;
                        };
                        oif_matches = idx == anchor_ifindex;
                    }
                    RTA_DST if attr.payload.len() == 16 => {
                        dst_is_ff00 =
                            attr.payload[0] == 0xff && attr.payload[1..].iter().all(|&b| b == 0);
                    }
                    _ => {}
                }
            }
            return oif_matches && dst_is_ff00;
        }
    }
    false
}

/// The request side.
pub struct Rtnl {
    socket: RequestSocket,
    /// Reusable contiguous buffer for single-op and slab-batched writes.
    batch_slab: Vec<u8>,
    batch_entries: Vec<(usize, usize, u32)>,
}

impl Rtnl {
    pub fn open() -> io::Result<Self> {
        let mut socket = RequestSocket::open()?;
        // Strict checking makes the kernel apply the protocol filter of a
        // route dump itself, and refuse a request it would otherwise
        // half-understand.
        socket.set_strict_checking()?;
        socket.set_rcvbuf(REQUEST_RCVBUF);
        Ok(Self {
            socket,
            batch_slab: Vec::new(),
            batch_entries: Vec::new(),
        })
    }

    /// Netlink port id bound to this request socket, used by [`EventSocket`]
    /// to filter out the daemon's own RTNL echoes.
    pub fn port_id(&self) -> u32 {
        self.socket.port_id()
    }

    /// Every rule and route carrying the owner tag, both families, alongside
    /// raw payloads of tagged rules with unsupported selectors/actions.
    pub fn observed_with_foreign(&mut self) -> io::Result<ObservedDump> {
        let mut dump = ObservedDump::default();
        let mut parsed_rules = Vec::new();
        for family in Family::ALL {
            parsed_rules.clear();
            let header = FibRuleHdr {
                family: af(family),
                ..FibRuleHdr::default()
            };
            self.socket.dump_retry(
                RTM_GETRULE,
                as_bytes(&header),
                DUMP_ATTEMPTS,
                &mut parsed_rules,
                |kind, payload, rules| {
                    if kind == RTM_NEWRULE {
                        if let Some(rule) = parse_rule(payload)? {
                            rules.push(rule);
                        }
                    }
                    Ok(())
                },
            )?;
            for rule in parsed_rules.drain(..) {
                match rule {
                    ParsedRule::Known(rule) => dump.observed.rules.push(rule),
                    ParsedRule::Foreign(raw) => dump.foreign_rules.push(raw),
                }
            }
            let header = RtMsg {
                family: af(family),
                protocol: OWNER,
                ..RtMsg::default()
            };
            self.socket.dump_retry(
                RTM_GETROUTE,
                as_bytes(&header),
                DUMP_ATTEMPTS,
                &mut dump.observed.routes,
                |kind, payload, routes| {
                    if kind == RTM_NEWROUTE {
                        if let Some(route) = parse_route(payload)? {
                            routes.push(route);
                        }
                    }
                    Ok(())
                },
            )?;
        }
        Ok(dump)
    }

    /// Every rule and route carrying the owner tag, both families.
    #[cfg(test)]
    pub fn observed(&mut self) -> io::Result<Observed> {
        self.observed_with_foreign().map(|dump| dump.observed)
    }

    /// Deletes a raw `RTM_NEWRULE` payload (from [`ObservedDump::foreign_rules`]),
    /// retaining only `FIB_RULE_INVERT` in `FibRuleHdr.flags` (stripping
    /// transient kernel status flags `FIB_RULE_UNRESOLVED = 0x4`,
    /// `FIB_RULE_IIF_DETACHED = 0x8`, and `FIB_RULE_OIF_DETACHED = 0x10`).
    /// `ENOENT`/`ESRCH` is treated as `Ok(())`.
    pub fn delete_raw_rule(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut body = payload.to_vec();
        let hdr_len = std::mem::size_of::<FibRuleHdr>();
        if body.len() >= hdr_len {
            let mut header: FibRuleHdr = read_struct(&body)?;
            header.flags = sanitize_raw_rule_flags(header.flags);
            body[..hdr_len].copy_from_slice(as_bytes(&header));
        }
        self.batch_slab.clear();
        let seq = self.socket.next_seq();
        let (offset, len) = SlabMessage::begin(
            &mut self.batch_slab,
            RTM_DELRULE,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            &body,
        )
        .finish();
        let result = self.socket.ack(&self.batch_slab[offset..offset + len], seq);
        gone_is_done(result)
    }

    /// Performs one admission write.
    ///
    /// Deleting something that is already gone succeeds: the kernel removes
    /// capture routes by itself when their anchor disappears, and that is
    /// the state the delete asked for.
    pub fn apply(&mut self, op: Op) -> io::Result<()> {
        self.batch_slab.clear();
        let seq = self.socket.next_seq();
        let (offset, len) = encode_op_into(&mut self.batch_slab, seq, op);
        let result = self.socket.ack(&self.batch_slab[offset..offset + len], seq);
        normalize_op_ack(op, result)
    }

    /// Pipelines a homogeneous batch of admission writes (recommended `<= 128`
    /// ops per call) encoded contiguously in one reusable byte slab and returns
    /// each op's normalized result in input order.
    pub fn apply_batch(&mut self, ops: &[Op]) -> io::Result<Vec<io::Result<()>>> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        self.batch_slab.clear();
        self.batch_entries.clear();
        let reserve_bytes = ops.len().saturating_mul(88);
        if self.batch_slab.capacity() < reserve_bytes {
            self.batch_slab
                .reserve(reserve_bytes - self.batch_slab.len());
        }
        if self.batch_entries.capacity() < ops.len() {
            self.batch_entries
                .reserve(ops.len() - self.batch_entries.len());
        }
        for &op in ops {
            let seq = self.socket.next_seq();
            let (offset, len) = encode_op_into(&mut self.batch_slab, seq, op);
            self.batch_entries.push((offset, len, seq));
        }
        let raw = self
            .socket
            .ack_batch_slab(&self.batch_slab, &self.batch_entries)?;
        Ok(ops
            .iter()
            .copied()
            .zip(raw)
            .map(|(op, res)| normalize_op_ack(op, res))
            .collect())
    }

    /// Asks how `uid` would reach `destination`: the outgoing interface and
    /// the source address the kernel would pick. `Ok(None)` means there is no
    /// unicast route — no network in that family.
    pub fn egress(&mut self, destination: IpAddr, uid: u32) -> io::Result<Option<Egress>> {
        let reply = match self.query(destination, uid, None) {
            Ok(reply) => reply,
            // Android's final `unreachable` rule, missing default route,
            // `prohibit`, tentative-only IPv6 RA (`EADDRNOTAVAIL`), or link
            // teardown mid-query (`ENODEV`) all mean "no usable way out".
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::ENETUNREACH
                            | libc::EHOSTUNREACH
                            | libc::EACCES
                            | libc::EADDRNOTAVAIL
                            | libc::ENODEV
                    )
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if reply.kind != RTM_NEWROUTE {
            return Err(invalid("unexpected reply to a route query"));
        }
        let header: RtMsg = read_struct(&reply.payload)?;
        if header.kind != RTN_UNICAST {
            return Ok(None);
        }
        let mut ifindex = None;
        let mut source = None;
        for attr in attr_iter(&reply.payload[std::mem::size_of::<RtMsg>()..]) {
            let attr = attr?;
            match attr.kind {
                RTA_OIF => ifindex = Some(attr_u32(attr)?),
                RTA_PREFSRC => source = Some(address(header.family, attr.payload)?),
                _ => {}
            }
        }
        Ok(match (ifindex, source) {
            (Some(ifindex), Some(source)) if !source.is_unspecified() && !is_link_local(source) => {
                Some(Egress { ifindex, source })
            }
            _ => None,
        })
    }

    /// One route query, put the way a socket of `uid` puts it. Without a
    /// transport the kernel answers as for UDP to port 0.
    fn query(
        &mut self,
        destination: IpAddr,
        uid: u32,
        flow: Option<(u8, u16)>,
    ) -> io::Result<super::wire::RawMessage> {
        let (family, dst_len) = match destination {
            IpAddr::V4(_) => (libc::AF_INET as u8, 32),
            IpAddr::V6(_) => (libc::AF_INET6 as u8, 128),
        };
        let header = RtMsg {
            family,
            dst_len,
            ..RtMsg::default()
        };
        let seq = self.socket.next_seq();
        let mut request = MessageBuilder::new(RTM_GETROUTE, NLM_F_REQUEST, seq, as_bytes(&header));
        match destination {
            IpAddr::V4(addr) => request.attr(RTA_DST, &addr.octets()),
            IpAddr::V6(addr) => request.attr(RTA_DST, &addr.octets()),
        }
        request.attr_u32(RTA_UID, uid);
        if let Some((transport, port)) = flow {
            request.attr(RTA_IP_PROTO, &[transport]);
            request.attr(RTA_DPORT, &port.to_be_bytes());
        }
        self.socket.request(request.finish(), seq)
    }

    /// Where the kernel says a flow of `uid` over `transport` to `port` at
    /// `destination` would go.
    #[cfg(test)]
    #[allow(dead_code)]
    pub fn answer_for_test(
        &mut self,
        destination: IpAddr,
        uid: u32,
        transport: u8,
        port: u16,
    ) -> io::Result<Answer> {
        let reply = match self.query(destination, uid, Some((transport, port))) {
            Ok(reply) => reply,
            Err(error) => {
                return match error.raw_os_error() {
                    Some(errno @ (libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EACCES)) => {
                        Ok(Answer::Refused(errno))
                    }
                    _ => Err(error),
                }
            }
        };
        if reply.kind != RTM_NEWROUTE {
            return Err(invalid("unexpected reply to a route query"));
        }
        let header: RtMsg = read_struct(&reply.payload)?;
        let mut ifindex = 0;
        for attr in attr_iter(&reply.payload[std::mem::size_of::<RtMsg>()..]) {
            let attr = attr?;
            if attr.kind == RTA_OIF {
                ifindex = attr_u32(attr)?;
            }
        }
        Ok(match header.kind {
            RTN_LOCAL => Answer::Local(ifindex),
            RTN_UNREACHABLE => Answer::Refused(libc::EHOSTUNREACH),
            _ => Answer::Unicast(ifindex),
        })
    }

    /// Every address assigned to this device, whatever its state. A superset
    /// is the safe direction for the steering program's "is this us" test.
    pub fn addresses(&mut self) -> io::Result<Vec<IpAddr>> {
        let header = IfAddrMsg::default();
        let mut addresses = Vec::new();
        self.socket.dump_retry(
            RTM_GETADDR,
            as_bytes(&header),
            DUMP_ATTEMPTS,
            &mut addresses,
            |kind, payload, out| {
                if kind != RTM_NEWADDR {
                    return Ok(());
                }
                let header: IfAddrMsg = read_struct(payload)?;
                let mut local = None;
                let mut peer_or_address = None;
                for attr in attr_iter(&payload[std::mem::size_of::<IfAddrMsg>()..]) {
                    let attr = attr?;
                    match attr.kind {
                        IFA_LOCAL => local = Some(address(header.family, attr.payload)?),
                        IFA_ADDRESS => {
                            peer_or_address = Some(address(header.family, attr.payload)?)
                        }
                        _ => {}
                    }
                }
                // On a point-to-point IPv4 link IFA_ADDRESS is the peer; the
                // device's own address is IFA_LOCAL whenever it is present.
                if let Some(address) = local.or(peer_or_address) {
                    out.push(address);
                }
                Ok(())
            },
        )?;
        Ok(addresses)
    }

    pub fn links(&mut self) -> io::Result<Vec<Link>> {
        let header = IfInfoMsg::default();
        let mut links = Vec::new();
        self.socket.dump_retry(
            RTM_GETLINK,
            as_bytes(&header),
            DUMP_ATTEMPTS,
            &mut links,
            |kind, payload, out| {
                if kind == RTM_NEWLINK {
                    out.push(parse_link(payload)?);
                }
                Ok(())
            },
        )?;
        Ok(links)
    }

    /// Test seam: starts a multi-page `RTM_GETROUTE` dump, abandons it after
    /// one datagram so `nlk->cb_running` stays active in the kernel, and leaves
    /// `dump_active = true` WITHOUT reopening so the next `observed()` genuinely
    /// exercises `RequestSocket::dump()`'s automatic reopen guard.
    #[cfg(test)]
    #[allow(dead_code)]
    pub fn abort_dump_mid_stream_for_test(&mut self) -> io::Result<()> {
        let header = RtMsg {
            family: af(Family::V4),
            ..RtMsg::default()
        };
        let seq = self.socket.next_seq();
        let request = MessageBuilder::new(
            RTM_GETROUTE,
            NLM_F_REQUEST | super::wire::NLM_F_DUMP,
            seq,
            as_bytes(&header),
        )
        .finish();
        self.socket.send(&request)?;
        // Read just one datagram without draining NLMSG_DONE, then mark
        // `dump_active` without reopening so the next `observed()` hits
        // `RequestSocket::dump()`'s auto-reopen guard instead of `-EBUSY`.
        let _ = self.socket.try_recv(seq)?;
        self.socket.mark_dump_active_for_test();
        Ok(())
    }
}

fn normalize_op_ack(op: Op, result: io::Result<()>) -> io::Result<()> {
    match op {
        Op::PutRoute(_) => result,
        Op::DelRoute(_) | Op::DelRule(_) => gone_is_done(result),
        Op::AddRule(_) => match result {
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            other => other,
        },
    }
}

fn gone_is_done(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if matches!(error.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) => Ok(()),
        result => result,
    }
}

fn is_link_local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

fn attr_u8(payload: &[u8]) -> io::Result<u8> {
    if payload.len() != 1 {
        return Err(invalid("netlink u8 attribute has the wrong size"));
    }
    Ok(payload[0])
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn af(family: Family) -> u8 {
    match family {
        Family::V4 => libc::AF_INET as u8,
        Family::V6 => libc::AF_INET6 as u8,
    }
}

fn family_of(af: u8) -> Option<Family> {
    match i32::from(af) {
        libc::AF_INET => Some(Family::V4),
        libc::AF_INET6 => Some(Family::V6),
        _ => None,
    }
}

fn address(family: u8, bytes: &[u8]) -> io::Result<IpAddr> {
    match (i32::from(family), bytes.len()) {
        (libc::AF_INET, 4) => {
            let octets: [u8; 4] = bytes.try_into().expect("length checked");
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        (libc::AF_INET6, 16) => {
            let octets: [u8; 16] = bytes.try_into().expect("length checked");
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(invalid("address attribute does not fit its family")),
    }
}

fn encode_op_into(slab: &mut Vec<u8>, seq: u32, op: Op) -> (usize, usize) {
    match op {
        Op::PutRoute(route) => route_message_into(
            slab,
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
            &route,
            false,
        ),
        Op::DelRoute(route) => route_message_into(
            slab,
            RTM_DELROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            &route,
            true,
        ),
        Op::AddRule(rule) => rule_message_into(
            slab,
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            seq,
            &rule,
        ),
        Op::DelRule(rule) => {
            rule_message_into(slab, RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, seq, &rule)
        }
    }
}

/// `RTM_NEWROUTE` / `RTM_DELROUTE` for one admission route, encoded directly
/// into `slab` using stack address octets (zero heap allocations).
fn route_message_into(
    slab: &mut Vec<u8>,
    kind: u16,
    flags: u16,
    seq: u32,
    route: &Route,
    deleting: bool,
) -> (usize, usize) {
    let (route_type, scope) = match route.verdict {
        Verdict::Throw => (RTN_THROW, RT_SCOPE_UNIVERSE),
        Verdict::Local { .. } => (RTN_LOCAL, RT_SCOPE_HOST),
        Verdict::Unreachable => (RTN_UNREACHABLE, RT_SCOPE_UNIVERSE),
        Verdict::Other(route_type) => (route_type, RT_SCOPE_UNIVERSE),
    };
    let header = RtMsg {
        family: af(route.dst.family()),
        dst_len: route.dst.len(),
        protocol: OWNER,
        // A delete matches on scope only when one is named.
        scope: if deleting { RT_SCOPE_NOWHERE } else { scope },
        kind: route_type,
        ..RtMsg::default()
    };
    let mut request = SlabMessage::begin(slab, kind, flags, seq, as_bytes(&header));
    request.attr_u32(RTA_TABLE, route.table);
    match route.dst {
        Prefix::V4(cidr) => request.attr(RTA_DST, &cidr.addr().octets()),
        Prefix::V6(cidr) => request.attr(RTA_DST, &cidr.addr().octets()),
    }
    // The metric is part of which route this is: a put replaces, and a
    // delete removes, the route to this destination of this metric only.
    request.attr_u32(RTA_PRIORITY, route.metric);
    if let Verdict::Local { dev, source } = route.verdict {
        request.attr_u32(RTA_OIF, dev);
        match source {
            Some(IpAddr::V4(addr)) => request.attr(RTA_PREFSRC, &addr.octets()),
            Some(IpAddr::V6(addr)) => request.attr(RTA_PREFSRC, &addr.octets()),
            None => {}
        }
    }
    request.finish()
}

/// `RTM_NEWRULE` / `RTM_DELRULE` for one admission rule, encoded directly into
/// `slab`. A delete names every selector the rule was observed with, so it can
/// only match that rule.
fn rule_message_into(
    slab: &mut Vec<u8>,
    kind: u16,
    flags: u16,
    seq: u32,
    rule: &Rule,
) -> (usize, usize) {
    let action = match rule.action {
        RuleAction::ToTable(_) => FR_ACT_TO_TBL,
        RuleAction::Goto(_) => FR_ACT_GOTO,
        RuleAction::Nop => FR_ACT_NOP,
        RuleAction::Other(other) => other,
    };
    let header = FibRuleHdr {
        family: af(rule.family),
        action,
        ..FibRuleHdr::default()
    };
    let mut request = SlabMessage::begin(slab, kind, flags, seq, as_bytes(&header));
    request.attr_u32(FRA_PRIORITY, rule.priority);
    match rule.action {
        RuleAction::ToTable(table) => request.attr_u32(FRA_TABLE, table),
        RuleAction::Goto(target) => request.attr_u32(FRA_GOTO, target),
        RuleAction::Nop | RuleAction::Other(_) => {}
    }
    request.attr(FRA_PROTOCOL, &[OWNER]);
    if let Some(range) = rule.uids {
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&range.first.to_ne_bytes());
        bytes[4..].copy_from_slice(&range.last.to_ne_bytes());
        request.attr(FRA_UID_RANGE, &bytes);
    }
    if let Some(transport) = rule.transport {
        request.attr(FRA_IP_PROTO, &[transport]);
    }
    if let Some(ports) = rule.dport {
        // `struct fib_rule_port_range`: two host-order u16.
        let mut bytes = [0u8; 4];
        bytes[..2].copy_from_slice(&ports.first.to_ne_bytes());
        bytes[2..].copy_from_slice(&ports.last.to_ne_bytes());
        request.attr(FRA_DPORT_RANGE, &bytes);
    }
    request.finish()
}

#[cfg(test)]
fn route_message(kind: u16, flags: u16, seq: u32, route: &Route, deleting: bool) -> (Vec<u8>, u32) {
    let mut slab = Vec::with_capacity(96);
    route_message_into(&mut slab, kind, flags, seq, route, deleting);
    (slab, seq)
}

#[cfg(test)]
fn rule_message(kind: u16, flags: u16, seq: u32, rule: &Rule) -> (Vec<u8>, u32) {
    let mut slab = Vec::with_capacity(96);
    rule_message_into(&mut slab, kind, flags, seq, rule);
    (slab, seq)
}

/// One dumped rule, if it carries the owner tag.
fn parse_rule(payload: &[u8]) -> io::Result<Option<ParsedRule>> {
    let header: FibRuleHdr = read_struct(payload)?;
    let Some(family) = family_of(header.family) else {
        return Ok(None);
    };
    let mut owner = None;
    let mut priority = 0u32;
    let mut table = u32::from(header.table);
    let mut goto = None;
    let mut uids = None;
    let mut transport = None;
    let mut dport = None;
    // Ignore `FIB_RULE_UNRESOLVED` (transient kernel marker when a goto target
    // is absent); flag `FIB_RULE_INVERT` and any non-zero prefix/TOS selector.
    let mut foreign = (header.flags & FIB_RULE_INVERT != 0)
        || header.src_len != 0
        || header.dst_len != 0
        || header.tos != 0;
    for attr in attr_iter(&payload[std::mem::size_of::<FibRuleHdr>()..]) {
        let attr = attr?;
        match attr.kind {
            FRA_PRIORITY => priority = attr_u32(attr)?,
            FRA_TABLE => table = attr_u32(attr)?,
            FRA_GOTO => goto = Some(attr_u32(attr)?),
            FRA_PROTOCOL => owner = Some(attr_u8(attr.payload)?),
            FRA_IP_PROTO => transport = Some(attr_u8(attr.payload)?),
            FRA_UID_RANGE => {
                if attr.payload.len() != 8 {
                    return Err(invalid("malformed FRA_UID_RANGE length"));
                }
                uids = Some(UidRange {
                    first: u32::from_ne_bytes(attr.payload[..4].try_into().expect("length")),
                    last: u32::from_ne_bytes(attr.payload[4..].try_into().expect("length")),
                });
            }
            FRA_DPORT_RANGE => {
                if attr.payload.len() != 4 {
                    return Err(invalid("malformed FRA_DPORT_RANGE length"));
                }
                dport = Some(PortRange {
                    first: u16::from_ne_bytes(attr.payload[..2].try_into().expect("length")),
                    last: u16::from_ne_bytes(attr.payload[2..].try_into().expect("length")),
                });
            }
            FRA_SUPPRESS_PREFIXLEN => {
                if attr_u32(attr)? != u32::MAX {
                    foreign = true;
                }
            }
            // Linux 6.12+ emits `FRA_DPORT_MASK = 0xffff` (exact-match mask) on
            // every rule carrying `FRA_DPORT_RANGE`. Only a non-trivial mask is
            // a foreign selector.
            FRA_DPORT_MASK => {
                if attr.payload != u16::MAX.to_ne_bytes() {
                    foreign = true;
                }
            }
            // Explicit blocklist covering all `FRA_*` selectors through Linux
            // 6.18 (`FRA_DSCP_MASK = 30`). Intentionally NOT `_ => foreign = true`:
            // if Linux 6.19+ adds a benign default readback attribute (cf. 6.12
            // emitting `FRA_DPORT_MASK = 0xffff`), treating unknown attributes
            // as foreign would delete and re-add Flux's own `8990` rule on
            // every reconcile, opening a transient fail-open direct window.
            FRA_DST | FRA_SRC | FRA_IIFNAME | FRA_FWMARK | FRA_FLOW | FRA_TUN_ID
            | FRA_SUPPRESS_IFGROUP | FRA_FWMASK | FRA_OIFNAME | FRA_L3MDEV | FRA_SPORT_RANGE
            | FRA_DSCP | FRA_FLOWLABEL | FRA_FLOWLABEL_MASK | FRA_SPORT_MASK | FRA_DSCP_MASK => {
                foreign = true;
            }
            _ => {}
        }
    }
    if owner != Some(OWNER) {
        return Ok(None);
    }
    let action = match header.action {
        FR_ACT_TO_TBL => RuleAction::ToTable(table),
        FR_ACT_GOTO => match goto {
            Some(target) => RuleAction::Goto(target),
            None => {
                foreign = true;
                RuleAction::Other(FR_ACT_GOTO)
            }
        },
        FR_ACT_NOP => RuleAction::Nop,
        other => {
            foreign = true;
            RuleAction::Other(other)
        }
    };
    if foreign {
        Ok(Some(ParsedRule::Foreign(payload.to_vec())))
    } else {
        Ok(Some(ParsedRule::Known(Rule {
            family,
            priority,
            action,
            uids,
            transport,
            dport,
        })))
    }
}

/// One dumped route, if it carries the owner tag (zero heap allocations).
fn parse_route(payload: &[u8]) -> io::Result<Option<Route>> {
    let header: RtMsg = read_struct(payload)?;
    if header.protocol != OWNER {
        return Ok(None);
    }
    let Some(family) = family_of(header.family) else {
        return Ok(None);
    };
    let mut table = u32::from(header.table);
    let mut dst: &[u8] = &[];
    // An IPv4 route of metric 0 is dumped without the attribute.
    let mut metric = 0;
    let mut dev = None;
    let mut source = None;
    // Only root/`CAP_NET_ADMIN` can write `RTPROT_FLUX = 202` routes, so
    // non-Flux qualifiers (`tos`, `src_len`, `RTA_SRC`, `RTA_GATEWAY`,
    // `RTA_MULTIPATH`) are not parsed separately.
    for attr in attr_iter(&payload[std::mem::size_of::<RtMsg>()..]) {
        let attr = attr?;
        match attr.kind {
            RTA_TABLE => table = attr_u32(attr)?,
            RTA_DST => dst = attr.payload,
            RTA_PRIORITY => metric = attr_u32(attr)?,
            RTA_OIF => dev = Some(attr_u32(attr)?),
            RTA_PREFSRC => source = Some(address(header.family, attr.payload)?),
            _ => {}
        }
    }
    // Only the default route (`/0`) is dumped without `RTA_DST`.
    if dst.is_empty() && header.dst_len > 0 {
        return Err(invalid("non-default route is missing RTA_DST"));
    }
    let dst = match family {
        Family::V4 => {
            let mut octets = [0u8; 4];
            if dst.len() == 4 {
                octets.copy_from_slice(dst);
            } else if !dst.is_empty() {
                return Err(invalid("route destination does not fit its family"));
            }
            Ipv4Cidr::from_octets(octets, header.dst_len).map(Prefix::V4)
        }
        Family::V6 => {
            let mut octets = [0u8; 16];
            if dst.len() == 16 {
                octets.copy_from_slice(dst);
            } else if !dst.is_empty() {
                return Err(invalid("route destination does not fit its family"));
            }
            Ipv6Cidr::from_octets(octets, header.dst_len).map(Prefix::V6)
        }
    }
    .map_err(|_| invalid("route destination is not a canonical prefix"))?;
    let verdict = match header.kind {
        RTN_THROW => Verdict::Throw,
        RTN_LOCAL => Verdict::Local {
            dev: dev.unwrap_or(0),
            source,
        },
        RTN_UNREACHABLE => Verdict::Unreachable,
        other => Verdict::Other(other),
    };
    Ok(Some(Route {
        table,
        dst,
        metric,
        verdict,
    }))
}

fn parse_link(payload: &[u8]) -> io::Result<Link> {
    let header: IfInfoMsg = read_struct(payload)?;
    let mut name = None;
    let mut kind = None;
    for attr in attr_iter(&payload[std::mem::size_of::<IfInfoMsg>()..]) {
        let attr = attr?;
        match attr.kind {
            IFLA_IFNAME => name = Some(attr_cstr(attr)?),
            IFLA_LINKINFO => {
                for inner in attr_iter(attr.payload) {
                    let inner = inner?;
                    if inner.kind == IFLA_INFO_KIND {
                        // The kernel sends the kind with or without a NUL
                        // depending on the driver.
                        let text = inner
                            .payload
                            .split(|byte| *byte == 0)
                            .next()
                            .unwrap_or_default();
                        kind = std::str::from_utf8(text).ok().map(str::to_owned);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(Link {
        ifindex: u32::try_from(header.index).map_err(|_| invalid("negative ifindex"))?,
        name: name.ok_or_else(|| invalid("link without a name"))?,
        kind,
    })
}

fn sanitize_raw_rule_flags(flags: u32) -> u32 {
    flags & FIB_RULE_INVERT
}

#[cfg(test)]
mod tests {
    use super::*;
    use flux_core::admission::{
        ANSWER_METRIC, DNS_PORT, END_RULE_PRIORITY, FLOOR_METRIC, LOOKUP_TABLE,
        LOOKUP_TCP_PRIORITY, TABLE, TCP, TRAFFIC_TCP_PRIORITY, UDP, UID_RULE_PRIORITY,
    };
    use std::mem::size_of;

    use super::super::wire::{attrs, NlMsgHdr};

    fn body<T>(message: &[u8]) -> &[u8] {
        &message[size_of::<NlMsgHdr>() + size_of::<T>()..]
    }

    fn rule() -> Rule {
        Rule {
            family: Family::V6,
            priority: TRAFFIC_TCP_PRIORITY,
            action: RuleAction::ToTable(TABLE),
            uids: Some(UidRange {
                first: 10_100,
                last: 10_104,
            }),
            transport: Some(TCP),
            dport: None,
        }
    }

    #[test]
    fn a_lookup_rule_round_trips_with_its_port() {
        let lookup = Rule {
            priority: LOOKUP_TCP_PRIORITY,
            action: RuleAction::ToTable(LOOKUP_TABLE),
            transport: Some(UDP),
            dport: Some(PortRange::only(DNS_PORT)),
            ..rule()
        };
        let (message, _) = rule_message(RTM_NEWRULE, NLM_F_REQUEST, 9, &lookup);
        let payload = &message[size_of::<NlMsgHdr>()..];
        assert_eq!(
            parse_rule(payload).unwrap(),
            Some(ParsedRule::Known(lookup))
        );
        // The range is two host-order ports, the way the kernel reads them.
        let sent = attrs(body::<FibRuleHdr>(&message)).unwrap();
        let ports = sent
            .iter()
            .find(|attr| attr.kind == FRA_DPORT_RANGE)
            .expect("the port range is sent");
        assert_eq!(
            ports.payload,
            [DNS_PORT.to_ne_bytes(), DNS_PORT.to_ne_bytes()].concat()
        );
        // A traffic rule names no port at all.
        let (message, _) = rule_message(RTM_NEWRULE, NLM_F_REQUEST, 9, &rule());
        assert!(attrs(body::<FibRuleHdr>(&message))
            .unwrap()
            .iter()
            .all(|attr| attr.kind != FRA_DPORT_RANGE));
    }

    #[test]
    fn a_rule_round_trips_through_its_own_message() {
        let (message, seq) = rule_message(RTM_NEWRULE, NLM_F_REQUEST, 9, &rule());
        assert_eq!(seq, 9);
        let payload = &message[size_of::<NlMsgHdr>()..];
        let header: FibRuleHdr = read_struct(payload).unwrap();
        assert_eq!(header.family, libc::AF_INET6 as u8);
        assert_eq!(header.action, FR_ACT_TO_TBL);
        // The table goes in FRA_TABLE: the header field is a single byte.
        assert_eq!(header.table, 0);
        assert_eq!(
            parse_rule(payload).unwrap(),
            Some(ParsedRule::Known(rule()))
        );
    }

    #[test]
    fn goto_and_nop_rules_round_trip_and_unknown_selectors_are_foreign() {
        let goto = Rule {
            family: Family::V4,
            priority: UID_RULE_PRIORITY,
            action: RuleAction::Goto(LOOKUP_TCP_PRIORITY),
            uids: Some(UidRange::single(10_200)),
            transport: None,
            dport: None,
        };
        let (msg, _) = rule_message(RTM_NEWRULE, NLM_F_REQUEST, 3, &goto);
        let sent = attrs(body::<FibRuleHdr>(&msg)).unwrap();
        assert!(sent.iter().all(|a| a.kind != FRA_TABLE));
        let target_attr = sent.iter().find(|a| a.kind == FRA_GOTO).expect("FRA_GOTO");
        assert_eq!(attr_u32(*target_attr).unwrap(), LOOKUP_TCP_PRIORITY);
        let mut payload = msg[size_of::<NlMsgHdr>()..].to_vec();
        assert_eq!(parse_rule(&payload).unwrap(), Some(ParsedRule::Known(goto)));
        // `FIB_RULE_UNRESOLVED` (0x4) and detached status bits (0x8 | 0x10) are
        // ignored when classifying a rule as `Known` and stripped on raw delete.
        assert_eq!(FIB_RULE_UNRESOLVED, 0x0000_0004);
        assert_eq!(
            sanitize_raw_rule_flags(
                FIB_RULE_INVERT | FIB_RULE_UNRESOLVED | 0x0000_0008 | 0x0000_0010
            ),
            FIB_RULE_INVERT
        );
        let mut hdr: FibRuleHdr = read_struct(&payload).unwrap();
        hdr.flags |= FIB_RULE_UNRESOLVED | 0x0000_0008 | 0x0000_0010;
        payload[..size_of::<FibRuleHdr>()].copy_from_slice(as_bytes(&hdr));
        assert_eq!(parse_rule(&payload).unwrap(), Some(ParsedRule::Known(goto)));

        let nop = Rule {
            family: Family::V6,
            priority: END_RULE_PRIORITY,
            action: RuleAction::Nop,
            uids: None,
            transport: None,
            dport: None,
        };
        let (nop_msg, _) = rule_message(RTM_NEWRULE, NLM_F_REQUEST, 4, &nop);
        assert!(attrs(body::<FibRuleHdr>(&nop_msg))
            .unwrap()
            .iter()
            .all(|a| a.kind != FRA_TABLE && a.kind != FRA_GOTO));
        assert_eq!(
            parse_rule(&nop_msg[size_of::<NlMsgHdr>()..]).unwrap(),
            Some(ParsedRule::Known(nop))
        );

        // `FIB_RULE_INVERT` -> Foreign.
        let inv_hdr = FibRuleHdr {
            family: libc::AF_INET as u8,
            action: FR_ACT_TO_TBL,
            flags: FIB_RULE_INVERT,
            ..FibRuleHdr::default()
        };
        let mut req = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&inv_hdr));
        req.attr(FRA_PROTOCOL, &[OWNER]);
        req.attr_u32(FRA_TABLE, TABLE);
        let inv_bytes = req.finish();
        assert_eq!(
            parse_rule(&inv_bytes[size_of::<NlMsgHdr>()..]).unwrap(),
            Some(ParsedRule::Foreign(
                inv_bytes[size_of::<NlMsgHdr>()..].to_vec()
            ))
        );

        // `FRA_FWMARK` -> Foreign.
        let hdr = FibRuleHdr {
            family: libc::AF_INET as u8,
            action: FR_ACT_TO_TBL,
            ..FibRuleHdr::default()
        };
        let mut req = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&hdr));
        req.attr(FRA_PROTOCOL, &[OWNER]);
        req.attr_u32(FRA_FWMARK, 0x100);
        let mark_bytes = req.finish();
        assert_eq!(
            parse_rule(&mark_bytes[size_of::<NlMsgHdr>()..]).unwrap(),
            Some(ParsedRule::Foreign(
                mark_bytes[size_of::<NlMsgHdr>()..].to_vec()
            ))
        );

        // `FRA_SUPPRESS_PREFIXLEN == u32::MAX` is benign (`Known`); any other value is `Foreign`.
        let mut req = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&hdr));
        req.attr(FRA_PROTOCOL, &[OWNER]);
        req.attr_u32(FRA_TABLE, TABLE);
        req.attr_u32(FRA_SUPPRESS_PREFIXLEN, u32::MAX);
        let benign = req.finish();
        assert!(matches!(
            parse_rule(&benign[size_of::<NlMsgHdr>()..]).unwrap(),
            Some(ParsedRule::Known(_))
        ));
        let mut req = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&hdr));
        req.attr(FRA_PROTOCOL, &[OWNER]);
        req.attr_u32(FRA_TABLE, TABLE);
        req.attr_u32(FRA_SUPPRESS_PREFIXLEN, 0);
        let sup = req.finish();
        assert!(matches!(
            parse_rule(&sup[size_of::<NlMsgHdr>()..]).unwrap(),
            Some(ParsedRule::Foreign(_))
        ));
    }

    #[test]
    fn a_rule_without_the_owner_tag_is_not_ours() {
        let header = FibRuleHdr {
            family: libc::AF_INET as u8,
            action: FR_ACT_TO_TBL,
            ..FibRuleHdr::default()
        };
        let mut request = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&header));
        request.attr_u32(FRA_PRIORITY, TRAFFIC_TCP_PRIORITY);
        request.attr_u32(FRA_TABLE, TABLE);
        let untagged = request.finish();
        assert_eq!(
            parse_rule(&untagged[size_of::<NlMsgHdr>()..]).unwrap(),
            None
        );

        let mut request = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&header));
        request.attr_u32(FRA_PRIORITY, TRAFFIC_TCP_PRIORITY);
        request.attr(FRA_PROTOCOL, &[OWNER + 1]);
        let foreign = request.finish();
        assert_eq!(parse_rule(&foreign[size_of::<NlMsgHdr>()..]).unwrap(), None);
    }

    #[test]
    fn a_tagged_rule_of_another_shape_is_reported_as_it_is() {
        // Whatever carries the tag is Flux's to delete, so it must be seen
        // even when it is not something this build would write.
        let header = FibRuleHdr {
            family: libc::AF_INET as u8,
            table: 99,
            action: FR_ACT_TO_TBL,
            ..FibRuleHdr::default()
        };
        let mut request = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&header));
        request.attr_u32(FRA_PRIORITY, 100);
        request.attr(FRA_PROTOCOL, &[OWNER]);
        let message = request.finish();
        assert_eq!(
            parse_rule(&message[size_of::<NlMsgHdr>()..]).unwrap(),
            Some(ParsedRule::Known(Rule {
                family: Family::V4,
                priority: 100,
                action: RuleAction::ToTable(99),
                uids: None,
                transport: None,
                dport: None,
            }))
        );
    }

    #[test]
    fn routes_round_trip_through_their_own_messages() {
        let throw = Route {
            table: TABLE,
            dst: Prefix::V4(Ipv4Cidr::parse("127.0.0.0/8").unwrap()),
            metric: ANSWER_METRIC,
            verdict: Verdict::Throw,
        };
        let local = Route {
            table: TABLE,
            dst: Prefix::default_of(Family::V6),
            metric: ANSWER_METRIC,
            verdict: Verdict::Local {
                dev: 77,
                source: Some("2001:db8:1::5".parse().unwrap()),
            },
        };
        let floor = Route {
            metric: FLOOR_METRIC,
            verdict: Verdict::Unreachable,
            ..local
        };
        for route in [throw, local, floor] {
            let (message, _) = route_message(RTM_NEWROUTE, NLM_F_REQUEST, 3, &route, false);
            let payload = &message[size_of::<NlMsgHdr>()..];
            assert_eq!(parse_route(payload).unwrap(), Some(route));
        }
    }

    #[test]
    fn a_local_route_is_host_scoped_and_a_delete_names_no_scope() {
        let local = Route {
            table: TABLE,
            dst: Prefix::default_of(Family::V4),
            metric: ANSWER_METRIC,
            verdict: Verdict::Local {
                dev: 77,
                source: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))),
            },
        };
        let (put, _) = route_message(RTM_NEWROUTE, NLM_F_REQUEST, 3, &local, false);
        let header: RtMsg = read_struct(&put[size_of::<NlMsgHdr>()..]).unwrap();
        assert_eq!(
            (header.kind, header.scope, header.protocol, header.table),
            (RTN_LOCAL, RT_SCOPE_HOST, OWNER, 0)
        );
        let kinds: Vec<u16> = attrs(body::<RtMsg>(&put))
            .unwrap()
            .iter()
            .map(|attr| attr.kind)
            .collect();
        assert_eq!(
            kinds,
            [RTA_TABLE, RTA_DST, RTA_PRIORITY, RTA_OIF, RTA_PREFSRC]
        );

        let (del, _) = route_message(RTM_DELROUTE, NLM_F_REQUEST, 4, &local, true);
        let header: RtMsg = read_struct(&del[size_of::<NlMsgHdr>()..]).unwrap();
        assert_eq!(header.scope, RT_SCOPE_NOWHERE);
    }

    #[test]
    fn a_floor_is_an_unreachable_route_of_its_own_metric() {
        let floor = Route {
            table: TABLE,
            dst: Prefix::default_of(Family::V4),
            metric: FLOOR_METRIC,
            verdict: Verdict::Unreachable,
        };
        let (put, _) = route_message(RTM_NEWROUTE, NLM_F_REQUEST, 3, &floor, false);
        let header: RtMsg = read_struct(&put[size_of::<NlMsgHdr>()..]).unwrap();
        assert_eq!(
            (header.kind, header.scope, header.protocol),
            (RTN_UNREACHABLE, RT_SCOPE_UNIVERSE, OWNER)
        );
        // No device and no source: nothing takes it away but a write.
        let sent = attrs(body::<RtMsg>(&put)).unwrap();
        let kinds: Vec<u16> = sent.iter().map(|attr| attr.kind).collect();
        assert_eq!(kinds, [RTA_TABLE, RTA_DST, RTA_PRIORITY]);
        assert_eq!(attr_u32(sent[2]).unwrap(), FLOOR_METRIC);
    }

    #[test]
    fn a_dumped_route_without_a_metric_has_metric_zero() {
        // IPv4 leaves the attribute out for metric 0, which is what a build
        // that named no metric wrote.
        let header = RtMsg {
            family: libc::AF_INET as u8,
            dst_len: 8,
            protocol: OWNER,
            kind: RTN_THROW,
            ..RtMsg::default()
        };
        let mut message = MessageBuilder::new(RTM_NEWROUTE, 0, 1, as_bytes(&header));
        message.attr_u32(RTA_TABLE, TABLE);
        message.attr(RTA_DST, &[127, 0, 0, 0]);
        let bytes = message.finish();
        let route = parse_route(&bytes[size_of::<NlMsgHdr>()..])
            .unwrap()
            .unwrap();
        assert_eq!(route.metric, 0);
        assert_eq!(route.verdict, Verdict::Throw);
    }

    #[test]
    fn a_dumped_default_route_has_no_destination_attribute() {
        let header = RtMsg {
            family: libc::AF_INET as u8,
            protocol: OWNER,
            kind: RTN_THROW,
            ..RtMsg::default()
        };
        let mut message = MessageBuilder::new(RTM_NEWROUTE, 0, 1, as_bytes(&header));
        message.attr_u32(RTA_TABLE, TABLE);
        let bytes = message.finish();
        assert_eq!(
            parse_route(&bytes[size_of::<NlMsgHdr>()..]).unwrap(),
            Some(Route {
                table: TABLE,
                dst: Prefix::default_of(Family::V4),
                metric: 0,
                verdict: Verdict::Throw,
            })
        );
    }

    #[test]
    fn a_route_of_another_owner_is_not_ours() {
        let header = RtMsg {
            family: libc::AF_INET as u8,
            protocol: 3, // RTPROT_BOOT
            kind: RTN_UNICAST,
            ..RtMsg::default()
        };
        let bytes = MessageBuilder::new(RTM_NEWROUTE, 0, 1, as_bytes(&header)).finish();
        assert_eq!(parse_route(&bytes[size_of::<NlMsgHdr>()..]).unwrap(), None);
    }

    #[test]
    fn malformed_rule_u8_attrs_and_missing_nondefault_dst_are_rejected() {
        let mut req = MessageBuilder::new(
            RTM_NEWRULE,
            0,
            1,
            as_bytes(&FibRuleHdr {
                family: libc::AF_INET as u8,
                action: FR_ACT_NOP,
                ..FibRuleHdr::default()
            }),
        );
        req.attr(FRA_PROTOCOL, &[OWNER, 0]);
        let bytes = req.finish();
        assert!(parse_rule(&bytes[size_of::<NlMsgHdr>()..]).is_err());

        let mut req = MessageBuilder::new(
            RTM_NEWROUTE,
            0,
            1,
            as_bytes(&RtMsg {
                family: libc::AF_INET as u8,
                dst_len: 24,
                protocol: OWNER,
                kind: RTN_THROW,
                ..RtMsg::default()
            }),
        );
        req.attr_u32(RTA_TABLE, TABLE);
        let bytes = req.finish();
        assert!(parse_route(&bytes[size_of::<NlMsgHdr>()..]).is_err());

        assert!(is_link_local(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
        assert!(is_link_local(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(!is_link_local(IpAddr::V6("2001:db8::1".parse().unwrap())));
    }

    #[test]
    fn a_link_is_its_index_name_and_kind() {
        let header = IfInfoMsg {
            index: 42,
            ..IfInfoMsg::default()
        };
        let mut message = MessageBuilder::new(RTM_NEWLINK, 0, 1, as_bytes(&header));
        message.attr_cstr(IFLA_IFNAME, "v4-rmnet_data0");
        message.begin_nested(IFLA_LINKINFO);
        message.attr_cstr(IFLA_INFO_KIND, "tun");
        message.end_nested();
        let bytes = message.finish();
        assert_eq!(
            parse_link(&bytes[size_of::<NlMsgHdr>()..]).unwrap(),
            Link {
                ifindex: 42,
                name: "v4-rmnet_data0".to_string(),
                kind: Some("tun".to_string()),
            }
        );
    }

    #[test]
    fn anchor_up_notification_filter_matches_only_anchor_newlink_and_ipv6_mroute() {
        use super::super::wire::{is_single_ignorable_datagram, DRAIN_PREFIX_BYTES};

        let make_link = |kind: u16, pid: u32, len: u32, ifindex: i32| -> [u8; DRAIN_PREFIX_BYTES] {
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
                family: af(Family::V6),
                dst_len: 8,
                table: RT_TABLE_LOCAL,
                protocol: RTPROT_KERNEL,
                kind: rtm_kind,
                ..RtMsg::default()
            };
            let mut msg = MessageBuilder::new(kind, 0, 0, as_bytes(&rtm));
            msg.attr(RTA_DST, &dst);
            msg.attr_u32(RTA_OIF, oif);
            let mut bytes = msg.finish();
            let len = bytes.len();
            bytes[12..16].copy_from_slice(&pid.to_ne_bytes());
            let mut out = [0u8; DRAIN_PREFIX_BYTES];
            out[..len].copy_from_slice(&bytes[..len]);
            (out, len)
        };
        let check = |prefix: &[u8; DRAIN_PREFIX_BYTES], full_len: usize, anchor: u32| {
            is_single_ignorable_datagram(prefix, full_len, Some(4242), |hdr, payload, complete| {
                is_anchor_up_notification(anchor, hdr, payload, complete)
            })
        };

        let anchor_newlink = make_link(RTM_NEWLINK, 0, 64, 77);
        let anchor_dellink = make_link(RTM_NEWLINK + 1, 0, 64, 77);
        let wlan_newlink = make_link(RTM_NEWLINK, 0, 64, 78);
        assert!(check(&anchor_newlink, 64, 77));
        assert!(!check(&anchor_dellink, 64, 77));
        assert!(!check(&wlan_newlink, 64, 77));
        assert!(!check(&anchor_newlink, 128, 77));

        let mut ff00 = [0u8; 16];
        ff00[0] = 0xff;
        let (anchor_mroute, mlen) = make_mroute(RTM_NEWROUTE, 0, 77, ff00, RTN_MULTICAST);
        let (anchor_delroute, dlen) = make_mroute(RTM_DELROUTE, 0, 77, ff00, RTN_MULTICAST);
        let (wlan_mroute, wlen) = make_mroute(RTM_NEWROUTE, 0, 78, ff00, RTN_MULTICAST);
        let (unicast_route, ulen) = make_mroute(
            RTM_NEWROUTE,
            0,
            77,
            [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            RTN_UNICAST,
        );
        assert!(check(&anchor_mroute, mlen, 77));
        assert!(!check(&anchor_delroute, dlen, 77));
        assert!(!check(&wlan_mroute, wlen, 77));
        assert!(!check(&unicast_route, ulen, 77));
    }
}
