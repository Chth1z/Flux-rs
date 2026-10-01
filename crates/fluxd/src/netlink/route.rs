//! rtnetlink: the objects admission writes and the kernel facts it reads.
//!
//! Everything here is either one of `flux_core::admission`'s writes, a dump of
//! what carries Flux's owner tag, or a question put to the kernel — "how
//! would uid 0 reach a public address?", "which addresses does this device
//! have?". Nothing is derived that the kernel can simply be asked.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

use flux_core::admission::{Family, Observed, Op, Prefix, Route, Rule, UidRange, Verdict, OWNER};
use flux_core::cidr::{Ipv4Cidr, Ipv6Cidr};

use super::wire::{
    as_bytes, attr_cstr, attr_u32, attrs, read_struct, DrainResult, FibRuleHdr, IfAddrMsg,
    IfInfoMsg, MessageBuilder, NonblockingSocket, RequestSocket, RtMsg, NLM_F_ACK, NLM_F_CREATE,
    NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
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
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RTA_UID: u16 = 25;

const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;
const FRA_UID_RANGE: u16 = 20;
const FRA_PROTOCOL: u16 = 21;
const FRA_IP_PROTO: u16 = 22;

const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_HOST: u8 = 254;
const RT_SCOPE_NOWHERE: u8 = 255;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_THROW: u8 = 9;
const FR_ACT_TO_TBL: u8 = 1;

/// Everything that can change an answer this module gives: links, addresses,
/// routes and rules of both families.
const EVENT_GROUPS: u32 = 1 // RTNLGRP_LINK
    | (1 << 4) // RTNLGRP_IPV4_IFADDR
    | (1 << 6) // RTNLGRP_IPV4_ROUTE
    | (1 << 7) // RTNLGRP_IPV4_RULE
    | (1 << 8) // RTNLGRP_IPV6_IFADDR
    | (1 << 10) // RTNLGRP_IPV6_ROUTE
    | (1 << 18); // RTNLGRP_IPV6_RULE

/// How many times a dump is read before an interruption is reported.
const DUMP_ATTEMPTS: u32 = 16;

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

/// Subscription to everything that can invalidate a fact read here.
pub struct EventSocket {
    socket: NonblockingSocket,
}

impl EventSocket {
    pub fn open() -> io::Result<Self> {
        NonblockingSocket::open(EVENT_GROUPS).map(|socket| Self { socket })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    pub fn drain(&self) -> io::Result<DrainResult> {
        self.socket.drain()
    }
}

/// The request side.
pub struct Rtnl {
    socket: RequestSocket,
}

impl Rtnl {
    pub fn open() -> io::Result<Self> {
        let socket = RequestSocket::open()?;
        // Strict checking makes the kernel apply the protocol filter of a
        // route dump itself, and refuse a request it would otherwise
        // half-understand.
        socket.set_strict_checking()?;
        Ok(Self { socket })
    }

    /// Every rule and route carrying the owner tag, both families.
    ///
    /// A dump the kernel reports as interrupted or incomplete is an error:
    /// "not seen" must never be read as "absent".
    pub fn observed(&mut self) -> io::Result<Observed> {
        let mut observed = Observed::default();
        for family in Family::ALL {
            let header = FibRuleHdr {
                family: af(family),
                ..FibRuleHdr::default()
            };
            for message in self.dump(RTM_GETRULE, as_bytes(&header))? {
                if message.kind != RTM_NEWRULE {
                    continue;
                }
                if let Some(rule) = parse_rule(&message.payload)? {
                    observed.rules.push(rule);
                }
            }
            let header = RtMsg {
                family: af(family),
                protocol: OWNER,
                ..RtMsg::default()
            };
            for message in self.dump(RTM_GETROUTE, as_bytes(&header))? {
                if message.kind != RTM_NEWROUTE {
                    continue;
                }
                if let Some(route) = parse_route(&message.payload)? {
                    observed.routes.push(route);
                }
            }
        }
        Ok(observed)
    }

    /// Performs one admission write.
    ///
    /// Deleting something that is already gone succeeds: the kernel removes
    /// capture routes by itself when their anchor or their source address
    /// disappears, and that is the state the delete asked for.
    pub fn apply(&mut self, op: Op) -> io::Result<()> {
        match op {
            Op::PutRoute(route) => {
                let request = route_message(
                    RTM_NEWROUTE,
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                    self.socket.next_seq(),
                    &route,
                    false,
                );
                self.ack(request)
            }
            Op::DelRoute(route) => {
                let request = route_message(
                    RTM_DELROUTE,
                    NLM_F_REQUEST | NLM_F_ACK,
                    self.socket.next_seq(),
                    &route,
                    true,
                );
                gone_is_done(self.ack(request))
            }
            Op::AddRule(rule) => {
                let request = rule_message(
                    RTM_NEWRULE,
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                    self.socket.next_seq(),
                    &rule,
                );
                match self.ack(request) {
                    Err(error) if error.raw_os_error() == Some(libc::EEXIST) => Ok(()),
                    result => result,
                }
            }
            Op::DelRule(rule) => {
                let request = rule_message(
                    RTM_DELRULE,
                    NLM_F_REQUEST | NLM_F_ACK,
                    self.socket.next_seq(),
                    &rule,
                );
                gone_is_done(self.ack(request))
            }
        }
    }

    /// Asks how `uid` would reach `destination`: the outgoing interface and
    /// the source address the kernel would pick. `Ok(None)` means there is no
    /// unicast route — no network in that family.
    pub fn egress(&mut self, destination: IpAddr, uid: u32) -> io::Result<Option<Egress>> {
        let (family, dst_len, dst): (u8, u8, Vec<u8>) = match destination {
            IpAddr::V4(addr) => (libc::AF_INET as u8, 32, addr.octets().to_vec()),
            IpAddr::V6(addr) => (libc::AF_INET6 as u8, 128, addr.octets().to_vec()),
        };
        let header = RtMsg {
            family,
            dst_len,
            ..RtMsg::default()
        };
        let seq = self.socket.next_seq();
        let mut request = MessageBuilder::new(RTM_GETROUTE, NLM_F_REQUEST, seq, as_bytes(&header));
        request.attr(RTA_DST, &dst);
        request.attr_u32(RTA_UID, uid);
        let reply = match self.socket.request(request.finish(), seq) {
            Ok(reply) => reply,
            // What Android's final `unreachable` rule, a missing default
            // route or a `prohibit` answers. Each is "no way out".
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EACCES)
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
        for attr in attrs(&reply.payload[std::mem::size_of::<RtMsg>()..])? {
            match attr.kind {
                RTA_OIF => ifindex = Some(attr_u32(attr)?),
                RTA_PREFSRC => source = Some(address(header.family, attr.payload)?),
                _ => {}
            }
        }
        Ok(match (ifindex, source) {
            (Some(ifindex), Some(source)) if !source.is_unspecified() => {
                Some(Egress { ifindex, source })
            }
            _ => None,
        })
    }

    /// Every address assigned to this device, whatever its state. A superset
    /// is the safe direction for the steering program's "is this us" test.
    pub fn addresses(&mut self) -> io::Result<Vec<IpAddr>> {
        let header = IfAddrMsg::default();
        let mut addresses = Vec::new();
        for message in self.dump(RTM_GETADDR, as_bytes(&header))? {
            if message.kind != RTM_NEWADDR {
                continue;
            }
            let header: IfAddrMsg = read_struct(&message.payload)?;
            let mut local = None;
            let mut peer_or_address = None;
            for attr in attrs(&message.payload[std::mem::size_of::<IfAddrMsg>()..])? {
                match attr.kind {
                    IFA_LOCAL => local = Some(address(header.family, attr.payload)?),
                    IFA_ADDRESS => peer_or_address = Some(address(header.family, attr.payload)?),
                    _ => {}
                }
            }
            // On a point-to-point IPv4 link IFA_ADDRESS is the peer; the
            // device's own address is IFA_LOCAL whenever it is present.
            if let Some(address) = local.or(peer_or_address) {
                addresses.push(address);
            }
        }
        Ok(addresses)
    }

    pub fn links(&mut self) -> io::Result<Vec<Link>> {
        let header = IfInfoMsg::default();
        self.dump(RTM_GETLINK, as_bytes(&header))?
            .into_iter()
            .filter(|message| message.kind == RTM_NEWLINK)
            .map(|message| parse_link(&message.payload))
            .collect()
    }

    /// One complete dump.
    ///
    /// The kernel marks a dump interrupted when the table changed underneath
    /// it. That is routine exactly when this is called most — a network
    /// coming up is a burst of address, route and rule changes — so it is
    /// answered by reading again, not by failing.
    fn dump(&mut self, kind: u16, header: &[u8]) -> io::Result<Vec<super::wire::RawMessage>> {
        let mut attempts_left = DUMP_ATTEMPTS;
        loop {
            let seq = self.socket.next_seq();
            let request =
                MessageBuilder::new(kind, NLM_F_REQUEST | super::wire::NLM_F_DUMP, seq, header)
                    .finish();
            attempts_left -= 1;
            match self.socket.dump(request, seq) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted && attempts_left > 0 => {}
                result => return result,
            }
        }
    }

    fn ack(&mut self, request: (Vec<u8>, u32)) -> io::Result<()> {
        self.socket.ack(request.0, request.1)
    }
}

fn gone_is_done(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if matches!(error.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) => Ok(()),
        result => result,
    }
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

fn prefix_bytes(prefix: Prefix) -> Vec<u8> {
    match prefix {
        Prefix::V4(cidr) => cidr.addr().octets().to_vec(),
        Prefix::V6(cidr) => cidr.addr().octets().to_vec(),
    }
}

/// `RTM_NEWROUTE` / `RTM_DELROUTE` for one admission route.
fn route_message(kind: u16, flags: u16, seq: u32, route: &Route, deleting: bool) -> (Vec<u8>, u32) {
    let (route_type, scope) = match route.verdict {
        Verdict::Throw => (RTN_THROW, RT_SCOPE_UNIVERSE),
        Verdict::Local { .. } => (RTN_LOCAL, RT_SCOPE_HOST),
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
    let mut request = MessageBuilder::new(kind, flags, seq, as_bytes(&header));
    request.attr_u32(RTA_TABLE, route.table);
    request.attr(RTA_DST, &prefix_bytes(route.dst));
    if let Verdict::Local { dev, source } = route.verdict {
        request.attr_u32(RTA_OIF, dev);
        match source {
            Some(IpAddr::V4(addr)) => request.attr(RTA_PREFSRC, &addr.octets()),
            Some(IpAddr::V6(addr)) => request.attr(RTA_PREFSRC, &addr.octets()),
            None => {}
        }
    }
    (request.finish(), seq)
}

/// `RTM_NEWRULE` / `RTM_DELRULE` for one admission rule. A delete names every
/// selector the rule was observed with, so it can only match that rule.
fn rule_message(kind: u16, flags: u16, seq: u32, rule: &Rule) -> (Vec<u8>, u32) {
    let header = FibRuleHdr {
        family: af(rule.family),
        action: FR_ACT_TO_TBL,
        ..FibRuleHdr::default()
    };
    let mut request = MessageBuilder::new(kind, flags, seq, as_bytes(&header));
    request.attr_u32(FRA_PRIORITY, rule.priority);
    request.attr_u32(FRA_TABLE, rule.table);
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
    (request.finish(), seq)
}

/// One dumped rule, if it carries the owner tag.
fn parse_rule(payload: &[u8]) -> io::Result<Option<Rule>> {
    let header: FibRuleHdr = read_struct(payload)?;
    let Some(family) = family_of(header.family) else {
        return Ok(None);
    };
    let mut owner = None;
    let mut rule = Rule {
        family,
        priority: 0,
        table: u32::from(header.table),
        uids: None,
        transport: None,
    };
    for attr in attrs(&payload[std::mem::size_of::<FibRuleHdr>()..])? {
        match attr.kind {
            FRA_PRIORITY => rule.priority = attr_u32(attr)?,
            FRA_TABLE => rule.table = attr_u32(attr)?,
            FRA_PROTOCOL => owner = attr.payload.first().copied(),
            FRA_IP_PROTO => rule.transport = attr.payload.first().copied(),
            FRA_UID_RANGE if attr.payload.len() == 8 => {
                rule.uids = Some(UidRange {
                    first: u32::from_ne_bytes(attr.payload[..4].try_into().expect("length")),
                    last: u32::from_ne_bytes(attr.payload[4..].try_into().expect("length")),
                });
            }
            _ => {}
        }
    }
    Ok((owner == Some(OWNER)).then_some(rule))
}

/// One dumped route, if it carries the owner tag.
fn parse_route(payload: &[u8]) -> io::Result<Option<Route>> {
    let header: RtMsg = read_struct(payload)?;
    if header.protocol != OWNER {
        return Ok(None);
    }
    let Some(family) = family_of(header.family) else {
        return Ok(None);
    };
    let mut table = u32::from(header.table);
    let mut dst: Vec<u8> = Vec::new();
    let mut dev = None;
    let mut source = None;
    for attr in attrs(&payload[std::mem::size_of::<RtMsg>()..])? {
        match attr.kind {
            RTA_TABLE => table = attr_u32(attr)?,
            RTA_DST => dst = attr.payload.to_vec(),
            RTA_OIF => dev = Some(attr_u32(attr)?),
            RTA_PREFSRC => source = Some(address(header.family, attr.payload)?),
            _ => {}
        }
    }
    // The default route is dumped without RTA_DST.
    let dst = match family {
        Family::V4 => {
            let mut octets = [0u8; 4];
            if dst.len() == 4 {
                octets.copy_from_slice(&dst);
            } else if !dst.is_empty() {
                return Err(invalid("route destination does not fit its family"));
            }
            Ipv4Cidr::from_octets(octets, header.dst_len).map(Prefix::V4)
        }
        Family::V6 => {
            let mut octets = [0u8; 16];
            if dst.len() == 16 {
                octets.copy_from_slice(&dst);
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
        other => Verdict::Other(other),
    };
    Ok(Some(Route {
        table,
        dst,
        verdict,
    }))
}

fn parse_link(payload: &[u8]) -> io::Result<Link> {
    let header: IfInfoMsg = read_struct(payload)?;
    let mut name = None;
    let mut kind = None;
    for attr in attrs(&payload[std::mem::size_of::<IfInfoMsg>()..])? {
        match attr.kind {
            IFLA_IFNAME => name = Some(attr_cstr(attr)?),
            IFLA_LINKINFO => {
                for inner in attrs(attr.payload)? {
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

#[cfg(test)]
mod tests {
    use super::*;
    use flux_core::admission::{RULE_PRIORITY, TABLE, TCP};
    use std::mem::size_of;

    use super::super::wire::NlMsgHdr;

    fn body<T>(message: &[u8]) -> &[u8] {
        &message[size_of::<NlMsgHdr>() + size_of::<T>()..]
    }

    fn rule() -> Rule {
        Rule {
            family: Family::V6,
            priority: RULE_PRIORITY,
            table: TABLE,
            uids: Some(UidRange {
                first: 10_100,
                last: 10_104,
            }),
            transport: Some(TCP),
        }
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
        assert_eq!(parse_rule(payload).unwrap(), Some(rule()));
    }

    #[test]
    fn a_rule_without_the_owner_tag_is_not_ours() {
        let header = FibRuleHdr {
            family: libc::AF_INET as u8,
            action: FR_ACT_TO_TBL,
            ..FibRuleHdr::default()
        };
        let mut request = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&header));
        request.attr_u32(FRA_PRIORITY, RULE_PRIORITY);
        request.attr_u32(FRA_TABLE, TABLE);
        let untagged = request.finish();
        assert_eq!(
            parse_rule(&untagged[size_of::<NlMsgHdr>()..]).unwrap(),
            None
        );

        let mut request = MessageBuilder::new(RTM_NEWRULE, 0, 1, as_bytes(&header));
        request.attr_u32(FRA_PRIORITY, RULE_PRIORITY);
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
            Some(Rule {
                family: Family::V4,
                priority: 100,
                table: 99,
                uids: None,
                transport: None,
            })
        );
    }

    #[test]
    fn routes_round_trip_through_their_own_messages() {
        let throw = Route {
            table: TABLE,
            dst: Prefix::V4(Ipv4Cidr::parse("10.0.0.0/8").unwrap()),
            verdict: Verdict::Throw,
        };
        let local = Route {
            table: TABLE,
            dst: Prefix::default_of(Family::V6),
            verdict: Verdict::Local {
                dev: 77,
                source: Some("2001:db8:1::5".parse().unwrap()),
            },
        };
        for route in [throw, local] {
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
        assert_eq!(kinds, [RTA_TABLE, RTA_DST, RTA_OIF, RTA_PREFSRC]);

        let (del, _) = route_message(RTM_DELROUTE, NLM_F_REQUEST, 4, &local, true);
        let header: RtMsg = read_struct(&del[size_of::<NlMsgHdr>()..]).unwrap();
        assert_eq!(header.scope, RT_SCOPE_NOWHERE);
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
}
