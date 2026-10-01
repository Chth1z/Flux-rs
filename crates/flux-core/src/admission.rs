//! Admission is a route.
//!
//! Whether a flow is proxied is decided by the kernel's own policy routing,
//! at the moment the flow asks where its destination is. One rule per range
//! of selected UIDs and per transport sends the question to one table, and
//! that table has only two answers:
//!
//! * `throw` — not Flux's business. The lookup carries on with the next rule
//!   and Android answers as if Flux were not installed.
//! * `local … dev <anchor> src <source>` — deliver it on this device. The
//!   packet crosses loopback with its headers untouched and
//!   [`crate::steer`] hands it to the engine.
//!
//! There is no packet hook and no per-packet userspace state. An unselected
//! flow pays for a UID comparison per rule on its route lookup and nothing per
//! packet; ICMP and every other protocol never match a rule at all.
//!
//! Three properties are structural rather than checked:
//!
//! * **Any subset is safe.** Rules are flat and independent, so an
//!   interrupted update, a foreign flush, or a daemon killed mid-write leaves
//!   a state in which every flow is either proxied or untouched.
//! * **Capture routes hang on the anchor**, a netdev that exists only while
//!   the daemon holds its descriptor. When the daemon dies the kernel removes
//!   them; the rules that remain point at a table without a `local` answer,
//!   which is "carry on".
//! * **A route needs a source.** The capture route carries the source address
//!   the engine itself would dial from. A family with no such address has no
//!   capture route, exactly as an app has no route there without Flux.
//!
//! This module is the pure half: [`plan`] turns policy and kernel facts into
//! the objects that should exist, and [`transition`] orders the writes that
//! get there from what does exist.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::cidr::{reserved_v4, reserved_v6, Ipv4Cidr, Ipv6Cidr};
use crate::config::{CaptureConfig, ListMode};
use crate::egress::EgressClass;

/// Priority of every Flux rule: after the kernel's own `local` rule at 0 and
/// anything a more specific tool installed, immediately before netd's block,
/// which starts at 10000. Flux replaces what Android's default routing would
/// have answered and nothing more specific than that.
pub const RULE_PRIORITY: u32 = 9_000;

/// The one table Flux owns. Outside netd's per-interface range.
pub const TABLE: u32 = 20_260;

/// `rtm_protocol` / `FRA_PROTOCOL` on every object Flux writes. Ownership is
/// this tag as the kernel reports it, never a name or a remembered list.
pub const OWNER: u8 = 202;

/// Name of the anchor netdev.
pub const ANCHOR: &str = "flux0";

/// Hard cap on simultaneously selected UIDs.
///
/// Sized from measurement: SM-S9180 carries 429 packages inside the
/// `[10000, 19999]` application range, so "every third-party app" must fit
/// (blueprint §1.6.3). The worst case — no two selected UIDs adjacent — is
/// two rules per UID in each family's rule list, which every route lookup on
/// the device walks.
pub const MAX_UIDS: u32 = 1024;

/// Hard cap on the user's destination prefixes, per family. Each is one
/// route in [`TABLE`]; the kernel's own limit is memory.
pub const MAX_CIDRS: u32 = 65_536;

/// A public IPv4 destination to ask the kernel about: TEST-NET-1, which only
/// a default route can match.
pub const PUBLIC_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// A public IPv6 destination to ask the kernel about.
pub const PUBLIC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1);

/// `IPPROTO_TCP`.
pub const TCP: u8 = 6;
/// `IPPROTO_UDP`.
pub const UDP: u8 = 17;

/// An address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// Both families.
    pub const ALL: [Family; 2] = [Family::V4, Family::V6];
}

/// A destination prefix of either family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Prefix {
    /// IPv4.
    V4(Ipv4Cidr),
    /// IPv6.
    V6(Ipv6Cidr),
}

impl Prefix {
    /// The default route of `family`.
    pub fn default_of(family: Family) -> Self {
        match family {
            Family::V4 => {
                Self::V4(Ipv4Cidr::from_octets([0; 4], 0).expect("0.0.0.0/0 is canonical"))
            }
            Family::V6 => Self::V6(Ipv6Cidr::from_octets([0; 16], 0).expect("::/0 is canonical")),
        }
    }

    /// The family this prefix belongs to.
    pub fn family(self) -> Family {
        match self {
            Self::V4(_) => Family::V4,
            Self::V6(_) => Family::V6,
        }
    }

    /// Prefix length in bits.
    pub fn len(self) -> u8 {
        match self {
            Self::V4(cidr) => cidr.prefix_len(),
            Self::V6(cidr) => cidr.prefix_len(),
        }
    }

    /// Whether this is the default route.
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Whether `address` lies inside this prefix.
    pub fn contains(self, address: IpAddr) -> bool {
        match (self, address) {
            (Self::V4(cidr), IpAddr::V4(address)) => cidr.contains(address),
            (Self::V6(cidr), IpAddr::V6(address)) => cidr.contains(address),
            _ => false,
        }
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(cidr) => cidr.fmt(f),
            Self::V6(cidr) => cidr.fmt(f),
        }
    }
}

/// An inclusive range of kernel UIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UidRange {
    /// First UID in the range.
    pub first: u32,
    /// Last UID in the range.
    pub last: u32,
}

/// One policy-routing rule carrying [`OWNER`], as the kernel states it.
///
/// The fields are the selectors Flux writes. A tagged rule that differs from
/// every planned one in any of them is not wanted and is deleted by exactly
/// these fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rule {
    /// Family of the rule list it lives in.
    pub family: Family,
    /// `FRA_PRIORITY`.
    pub priority: u32,
    /// `FRA_TABLE`.
    pub table: u32,
    /// `FRA_UID_RANGE`.
    pub uids: Option<UidRange>,
    /// `FRA_IP_PROTO`.
    pub transport: Option<u8>,
}

/// What a route answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// `throw`: this table has no opinion about the destination.
    Throw,
    /// `local`: deliver on this device.
    Local {
        /// `RTA_OIF`: the anchor the route hangs on.
        dev: u32,
        /// `RTA_PREFSRC`: the source an unbound socket is given. The kernel
        /// may clear it when the address disappears.
        source: Option<IpAddr>,
    },
    /// Any other route type carrying [`OWNER`]. Never planned.
    Other(u8),
}

impl Verdict {
    fn is_throw(self) -> bool {
        self == Self::Throw
    }
}

/// One route carrying [`OWNER`], as the kernel states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    /// `RTA_TABLE`.
    pub table: u32,
    /// Destination.
    pub dst: Prefix,
    /// Route type and what it carries.
    pub verdict: Verdict,
}

/// The objects that should exist.
///
/// Routes are keyed by table and destination, so two answers for one
/// destination cannot be planned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Every rule.
    pub rules: BTreeSet<Rule>,
    /// Every route.
    pub routes: BTreeMap<(u32, Prefix), Verdict>,
}

impl Plan {
    /// The kernel state that realises this plan exactly.
    pub fn observed(&self) -> Observed {
        Observed {
            rules: self.rules.iter().copied().collect(),
            routes: self
                .routes
                .iter()
                .map(|(&(table, dst), &verdict)| Route {
                    table,
                    dst,
                    verdict,
                })
                .collect(),
        }
    }

    /// Whether any destination is delivered locally.
    pub fn captures(&self, family: Family) -> bool {
        self.routes.iter().any(|((_, dst), verdict)| {
            dst.family() == family && matches!(verdict, Verdict::Local { .. })
        })
    }
}

/// The objects carrying [`OWNER`] that do exist, from a complete kernel dump.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observed {
    /// Every tagged rule. The kernel permits duplicates.
    pub rules: Vec<Rule>,
    /// Every tagged route.
    pub routes: Vec<Route>,
}

impl Observed {
    /// Whether a kernel holding exactly these objects delivers a flow of
    /// `uid` to `destination` over `transport` on this device.
    ///
    /// This is the kernel's own procedure, restricted to Flux's objects: the
    /// rules that select the flow are consulted in priority order, and in
    /// each one's table the longest matching prefix answers. `throw` and "no
    /// route" both mean "ask the next rule".
    pub fn admits(&self, uid: u32, transport: u8, destination: IpAddr) -> bool {
        let family = match destination {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        };
        let mut rules: Vec<&Rule> = self
            .rules
            .iter()
            .filter(|rule| {
                rule.family == family
                    && rule
                        .uids
                        .is_none_or(|range| range.first <= uid && uid <= range.last)
                    && rule.transport.is_none_or(|selected| selected == transport)
            })
            .collect();
        rules.sort_by_key(|rule| rule.priority);
        for rule in rules {
            let answer = self
                .routes
                .iter()
                .filter(|route| route.table == rule.table && route.dst.contains(destination))
                .max_by_key(|route| route.dst.len());
            match answer.map(|route| route.verdict) {
                Some(Verdict::Local { .. }) => return true,
                Some(Verdict::Other(_)) => return false,
                Some(Verdict::Throw) | None => {}
            }
        }
        false
    }
}

/// The user's policy, resolved to what the kernel can match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Selected kernel UIDs.
    pub uids: BTreeSet<u32>,
    /// Direction of the destination list.
    pub cidr_mode: ListMode,
    /// The user's IPv4 prefixes.
    pub cidrs_v4: Vec<Ipv4Cidr>,
    /// The user's IPv6 prefixes.
    pub cidrs_v6: Vec<Ipv6Cidr>,
    /// Which classes of default network are proxied.
    pub capture: CaptureConfig,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            uids: BTreeSet::new(),
            cidr_mode: ListMode::Blacklist,
            cidrs_v4: Vec::new(),
            cidrs_v6: Vec::new(),
            capture: CaptureConfig::default(),
        }
    }
}

/// How the engine itself would leave the device in one family: the kernel's
/// answer to a route query for a public destination as uid 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uplink<A> {
    /// Preferred source address of that route.
    pub source: A,
    /// Outgoing interface index.
    pub ifindex: u32,
    /// Outgoing interface name, for `status`.
    pub ifname: String,
    /// Class of that interface.
    pub class: EgressClass,
}

/// The engine's uplink per family. `None` is "the kernel has no route".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    /// IPv4.
    pub v4: Option<Uplink<Ipv4Addr>>,
    /// IPv6.
    pub v6: Option<Uplink<Ipv6Addr>>,
}

/// Whether `capture` proxies flows while the default network is of `class`.
///
/// Anything that is neither Wi-Fi nor cellular is proxied: the product
/// sentence is about the app, not about recognising the uplink.
pub fn admits(capture: CaptureConfig, class: EgressClass) -> bool {
    match class {
        EgressClass::Wifi => capture.wifi,
        EgressClass::Cellular => capture.cellular,
        EgressClass::Downstream | EgressClass::Other => true,
    }
}

/// Merges a sorted set of UIDs into maximal contiguous ranges.
pub fn uid_ranges(uids: &BTreeSet<u32>) -> Vec<UidRange> {
    let mut ranges: Vec<UidRange> = Vec::new();
    for &uid in uids {
        match ranges.last_mut() {
            Some(range) if range.last.checked_add(1) == Some(uid) => range.last = uid,
            _ => ranges.push(UidRange {
                first: uid,
                last: uid,
            }),
        }
    }
    ranges
}

/// The four rule lists a selected UID appears in.
const SELECTIONS: [(Family, u8); 4] = [
    (Family::V4, TCP),
    (Family::V4, UDP),
    (Family::V6, TCP),
    (Family::V6, UDP),
];

/// The one shape of rule Flux writes.
fn selection_rule(family: Family, transport: u8, uids: UidRange) -> Rule {
    Rule {
        family,
        priority: RULE_PRIORITY,
        table: TABLE,
        uids: Some(uids),
        transport: Some(transport),
    }
}

/// The UIDs `rules` select for one family and transport, as disjoint,
/// non-adjacent ranges in ascending order. Rules of any other shape select
/// nothing Flux planned and are not counted.
fn selected<'a>(
    rules: impl Iterator<Item = &'a Rule>,
    family: Family,
    transport: u8,
) -> Vec<UidRange> {
    let mut ranges: Vec<UidRange> = rules
        .filter(|rule| {
            rule.family == family
                && rule.priority == RULE_PRIORITY
                && rule.table == TABLE
                && rule.transport == Some(transport)
        })
        .filter_map(|rule| rule.uids)
        .collect();
    ranges.sort();
    let mut merged: Vec<UidRange> = Vec::new();
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.first <= last.last.saturating_add(1) => {
                last.last = last.last.max(range.last);
            }
            _ => merged.push(range),
        }
    }
    merged
}

/// The UIDs in both of two normalised range lists.
fn intersect(left: &[UidRange], right: &[UidRange]) -> Vec<UidRange> {
    let (mut i, mut j) = (0, 0);
    let mut both = Vec::new();
    while i < left.len() && j < right.len() {
        let first = left[i].first.max(right[j].first);
        let last = left[i].last.min(right[j].last);
        if first <= last {
            both.push(UidRange { first, last });
        }
        if left[i].last < right[j].last {
            i += 1;
        } else {
            j += 1;
        }
    }
    both
}

/// Everything that should exist for `policy` on `network`.
///
/// `anchor` is the interface index of the live anchor, or `None` while
/// disarmed. Rules and `throw` routes do not depend on it: they are inert
/// without a `local` answer, so they stay prepared across arming.
pub fn plan(policy: &Policy, network: &Network, anchor: Option<u32>) -> Plan {
    let mut plan = Plan::default();

    for range in uid_ranges(&policy.uids) {
        for (family, transport) in SELECTIONS {
            plan.rules.insert(selection_rule(family, transport, range));
        }
    }

    let (reserved_v4, reserved_v6) = (reserved_v4(), reserved_v6());

    // Mechanism-reserved destinations are never delivered locally, in either
    // direction of the user's list.
    let mut throws: Vec<Prefix> = reserved_v4
        .iter()
        .copied()
        .map(Prefix::V4)
        .chain(reserved_v6.iter().copied().map(Prefix::V6))
        .collect();
    let mut captures: Vec<Prefix> = Vec::new();
    match policy.cidr_mode {
        // Listed destinations are not proxied; everything else is.
        ListMode::Blacklist => {
            throws.extend(policy.cidrs_v4.iter().copied().map(Prefix::V4));
            throws.extend(policy.cidrs_v6.iter().copied().map(Prefix::V6));
            captures.extend(Family::ALL.map(Prefix::default_of));
        }
        // Only listed destinations are proxied. A listed prefix inside a
        // reserved one would out-match it, so it is left out; one that
        // contains a reserved prefix is fine, the longer `throw` wins.
        ListMode::Whitelist => {
            captures.extend(
                policy
                    .cidrs_v4
                    .iter()
                    .filter(|cidr| !reserved_v4.iter().any(|r| r.contains_prefix(cidr)))
                    .copied()
                    .map(Prefix::V4),
            );
            captures.extend(
                policy
                    .cidrs_v6
                    .iter()
                    .filter(|cidr| !reserved_v6.iter().any(|r| r.contains_prefix(cidr)))
                    .copied()
                    .map(Prefix::V6),
            );
        }
    }

    if let Some(dev) = anchor {
        let source = |family| match family {
            Family::V4 => network
                .v4
                .as_ref()
                .filter(|uplink| admits(policy.capture, uplink.class))
                .map(|uplink| IpAddr::V4(uplink.source)),
            Family::V6 => network
                .v6
                .as_ref()
                .filter(|uplink| admits(policy.capture, uplink.class))
                .map(|uplink| IpAddr::V6(uplink.source)),
        };
        for dst in captures {
            if let Some(source) = source(dst.family()) {
                plan.routes.insert(
                    (TABLE, dst),
                    Verdict::Local {
                        dev,
                        source: Some(source),
                    },
                );
            }
        }
    }
    // Written last: where the user lists a destination both ways, or lists
    // the default route as a bypass, not proxying wins.
    for dst in throws {
        plan.routes.insert((TABLE, dst), Verdict::Throw);
    }
    plan
}

/// One write to the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Create the route, atomically replacing one with the same destination.
    PutRoute(Route),
    /// Add the rule.
    AddRule(Rule),
    /// Delete one rule matching these fields.
    DelRule(Rule),
    /// Delete the route.
    DelRoute(Route),
}

/// The writes that take the kernel from `observed` to `desired`, in three
/// movements:
///
/// 1. **Shrink.** The rules are reduced to the UIDs both states select.
/// 2. **Change.** The table is rewritten under those rules: `throw` routes
///    are put, then `local` ones; stale `local` routes are deleted, then
///    stale `throw` ones.
/// 3. **Grow.** The rules are extended to the new selection.
///
/// After every single write, each flow has either the verdict it had in
/// `observed` or the one it has in `desired` — never a third. A UID that is
/// leaving stops being selected before the table means anything new; a UID
/// that is arriving is selected only once the table says what the new policy
/// says; and the UIDs that stay see each destination change its answer at
/// most once, because every put narrows before any delete widens.
pub fn transition(observed: &Observed, desired: &Plan) -> Vec<Op> {
    let mut shared = BTreeSet::new();
    for (family, transport) in SELECTIONS {
        let before = selected(observed.rules.iter(), family, transport);
        let after = selected(desired.rules.iter(), family, transport);
        for range in intersect(&before, &after) {
            shared.insert(selection_rule(family, transport, range));
        }
    }

    let mut ops = rule_ops(&observed.rules, &shared);
    ops.extend(route_ops(observed, desired));
    let held: Vec<Rule> = shared.into_iter().collect();
    ops.extend(rule_ops(&held, &desired.rules));
    ops
}

/// Adds the rules in `want` that are missing, then deletes every rule in
/// `have` that is not in `want`, surplus copies included.
fn rule_ops(have: &[Rule], want: &BTreeSet<Rule>) -> Vec<Op> {
    let mut count: BTreeMap<Rule, usize> = BTreeMap::new();
    for rule in have {
        *count.entry(*rule).or_default() += 1;
    }
    let mut ops: Vec<Op> = want
        .iter()
        .filter(|rule| !count.contains_key(rule))
        .map(|rule| Op::AddRule(*rule))
        .collect();
    for (rule, &copies) in &count {
        let keep = usize::from(want.contains(rule));
        ops.extend(std::iter::repeat_n(Op::DelRule(*rule), copies - keep));
    }
    ops
}

/// Puts every missing or stale route, `throw` before `local`, then deletes
/// what is left over, `local` before `throw`.
fn route_ops(observed: &Observed, desired: &Plan) -> Vec<Op> {
    let mut seen: BTreeMap<(u32, Prefix), Vec<Verdict>> = BTreeMap::new();
    for route in &observed.routes {
        seen.entry((route.table, route.dst))
            .or_default()
            .push(route.verdict);
    }

    let mut put_throws = Vec::new();
    let mut put_locals = Vec::new();
    for (&(table, dst), &verdict) in &desired.routes {
        let present = seen
            .get(&(table, dst))
            .is_some_and(|verdicts| verdicts.contains(&verdict));
        if !present {
            let op = Op::PutRoute(Route {
                table,
                dst,
                verdict,
            });
            if verdict.is_throw() {
                put_throws.push(op);
            } else {
                put_locals.push(op);
            }
        }
    }

    let mut del_locals = Vec::new();
    let mut del_throws = Vec::new();
    for (&(table, dst), verdicts) in &seen {
        let wanted = desired.routes.get(&(table, dst));
        for &verdict in verdicts {
            if wanted == Some(&verdict) {
                continue;
            }
            // A lone stale route is replaced in place by the put above. Only
            // surplus ones, which the kernel would keep beside it, are
            // deleted.
            if wanted.is_some() && verdicts.len() == 1 {
                continue;
            }
            let op = Op::DelRoute(Route {
                table,
                dst,
                verdict,
            });
            if verdict.is_throw() {
                del_throws.push(op);
            } else {
                del_locals.push(op);
            }
        }
    }

    let mut ops = put_throws;
    ops.extend(put_locals);
    ops.extend(del_locals);
    ops.extend(del_throws);
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANCHOR_IF: u32 = 77;

    fn v4(text: &str) -> Ipv4Cidr {
        Ipv4Cidr::parse(text).unwrap()
    }

    fn v6(text: &str) -> Ipv6Cidr {
        Ipv6Cidr::parse(text).unwrap()
    }

    fn uplink4(class: EgressClass) -> Uplink<Ipv4Addr> {
        Uplink {
            source: Ipv4Addr::new(192, 168, 1, 5),
            ifindex: 30,
            ifname: "wlan0".to_string(),
            class,
        }
    }

    fn uplink6(class: EgressClass) -> Uplink<Ipv6Addr> {
        Uplink {
            source: "2001:db8:1::5".parse().unwrap(),
            ifindex: 30,
            ifname: "wlan0".to_string(),
            class,
        }
    }

    fn dual_stack() -> Network {
        Network {
            v4: Some(uplink4(EgressClass::Wifi)),
            v6: Some(uplink6(EgressClass::Wifi)),
        }
    }

    fn policy(uids: &[u32]) -> Policy {
        Policy {
            uids: uids.iter().copied().collect(),
            ..Policy::default()
        }
    }

    fn verdict_of(plan: &Plan, dst: Prefix) -> Option<Verdict> {
        plan.routes.get(&(TABLE, dst)).copied()
    }

    #[test]
    fn contiguous_uids_become_one_range() {
        let uids = BTreeSet::from([10_001, 10_002, 10_003, 10_007, 10_009, 10_010]);
        assert_eq!(
            uid_ranges(&uids),
            vec![
                UidRange {
                    first: 10_001,
                    last: 10_003
                },
                UidRange {
                    first: 10_007,
                    last: 10_007
                },
                UidRange {
                    first: 10_009,
                    last: 10_010
                },
            ]
        );
        assert!(uid_ranges(&BTreeSet::new()).is_empty());
        // The top of the UID space must not overflow the adjacency test.
        assert_eq!(
            uid_ranges(&BTreeSet::from([u32::MAX - 1, u32::MAX])),
            vec![UidRange {
                first: u32::MAX - 1,
                last: u32::MAX
            }]
        );
    }

    #[test]
    fn one_range_is_four_rules_and_they_name_only_tcp_and_udp() {
        let plan = plan(&policy(&[10_100, 10_101]), &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(plan.rules.len(), 4);
        for rule in &plan.rules {
            assert_eq!(rule.priority, RULE_PRIORITY);
            assert_eq!(rule.table, TABLE);
            assert_eq!(
                rule.uids,
                Some(UidRange {
                    first: 10_100,
                    last: 10_101
                })
            );
            assert!(matches!(rule.transport, Some(TCP | UDP)));
        }
        // ICMP stays out by construction: no rule can match it.
        assert!(plan.rules.iter().all(|rule| rule.transport.is_some()));
    }

    #[test]
    fn blacklist_mode_throws_the_lists_and_delivers_the_default() {
        let mut policy = policy(&[10_100]);
        policy.cidrs_v4 = vec![v4("100.64.0.0/10")];
        policy.cidrs_v6 = vec![v6("2001:db8:aaaa::/48")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));

        assert_eq!(
            verdict_of(&plan, Prefix::V4(v4("100.64.0.0/10"))),
            Some(Verdict::Throw)
        );
        assert_eq!(
            verdict_of(&plan, Prefix::V6(v6("2001:db8:aaaa::/48"))),
            Some(Verdict::Throw)
        );
        // The reserved set is present whatever the user wrote.
        for reserved in ["10.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"] {
            assert_eq!(
                verdict_of(&plan, Prefix::V4(v4(reserved))),
                Some(Verdict::Throw),
                "{reserved}"
            );
        }
        assert_eq!(
            verdict_of(&plan, Prefix::V6(v6("ff00::/8"))),
            Some(Verdict::Throw)
        );
        assert_eq!(
            verdict_of(&plan, Prefix::default_of(Family::V4)),
            Some(Verdict::Local {
                dev: ANCHOR_IF,
                source: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))),
            })
        );
        assert_eq!(
            verdict_of(&plan, Prefix::default_of(Family::V6)),
            Some(Verdict::Local {
                dev: ANCHOR_IF,
                source: Some("2001:db8:1::5".parse().unwrap()),
            })
        );
    }

    #[test]
    fn whitelist_mode_delivers_only_the_list_and_never_inside_the_reserved_set() {
        let mut policy = policy(&[10_100]);
        policy.cidr_mode = ListMode::Whitelist;
        policy.cidrs_v4 = vec![
            v4("203.0.113.0/24"),
            // Inside 10/8: would out-match the reserved throw.
            v4("10.9.0.0/16"),
            // Equal to a reserved prefix.
            v4("192.168.0.0/16"),
            // Contains reserved prefixes: allowed, the longer throws win.
            v4("0.0.0.0/1"),
        ];
        policy.cidrs_v6 = vec![v6("2001:db8:aaaa::/48"), v6("fd00::/8")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));

        let local = |dst| matches!(verdict_of(&plan, dst), Some(Verdict::Local { .. }));
        assert!(local(Prefix::V4(v4("203.0.113.0/24"))));
        assert!(local(Prefix::V4(v4("0.0.0.0/1"))));
        assert!(local(Prefix::V6(v6("2001:db8:aaaa::/48"))));
        assert_eq!(verdict_of(&plan, Prefix::V4(v4("10.9.0.0/16"))), None);
        assert_eq!(verdict_of(&plan, Prefix::V6(v6("fd00::/8"))), None);
        assert_eq!(
            verdict_of(&plan, Prefix::V4(v4("192.168.0.0/16"))),
            Some(Verdict::Throw)
        );
        assert_eq!(verdict_of(&plan, Prefix::default_of(Family::V4)), None);
        assert_eq!(verdict_of(&plan, Prefix::default_of(Family::V6)), None);
    }

    #[test]
    fn disarmed_keeps_rules_and_throws_and_delivers_nothing() {
        let policy = policy(&[10_100]);
        let armed = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        let disarmed = plan(&policy, &dual_stack(), None);
        assert_eq!(disarmed.rules, armed.rules);
        assert!(!disarmed.captures(Family::V4) && !disarmed.captures(Family::V6));
        assert!(armed.captures(Family::V4) && armed.captures(Family::V6));
        let throws = |plan: &Plan| {
            plan.routes
                .iter()
                .filter(|(_, verdict)| verdict.is_throw())
                .count()
        };
        assert_eq!(throws(&disarmed), throws(&armed));
    }

    #[test]
    fn a_family_without_a_source_has_no_capture_route() {
        let network = Network {
            v4: Some(uplink4(EgressClass::Cellular)),
            v6: None,
        };
        let plan = plan(&policy(&[10_100]), &network, Some(ANCHOR_IF));
        assert!(plan.captures(Family::V4));
        assert!(!plan.captures(Family::V6));
        // The rules stay: an empty table answers "carry on".
        assert!(plan.rules.iter().any(|rule| rule.family == Family::V6));
    }

    #[test]
    fn capture_roles_gate_each_family_by_its_own_uplink_class() {
        let mut policy = policy(&[10_100]);
        policy.capture = CaptureConfig {
            wifi: false,
            cellular: true,
            hotspot: false,
        };
        let on_wifi = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        assert!(!on_wifi.captures(Family::V4) && !on_wifi.captures(Family::V6));

        let on_cellular = Network {
            v4: Some(uplink4(EgressClass::Cellular)),
            v6: Some(uplink6(EgressClass::Cellular)),
        };
        let plan_cellular = plan(&policy, &on_cellular, Some(ANCHOR_IF));
        assert!(plan_cellular.captures(Family::V4) && plan_cellular.captures(Family::V6));

        // An uplink the mechanism table does not recognise is still proxied.
        let unknown = Network {
            v4: Some(uplink4(EgressClass::Other)),
            v6: None,
        };
        policy.capture.cellular = false;
        assert!(plan(&policy, &unknown, Some(ANCHOR_IF)).captures(Family::V4));

        assert!(admits(CaptureConfig::default(), EgressClass::Wifi));
        assert!(!admits(policy.capture, EgressClass::Wifi));
        assert!(!admits(policy.capture, EgressClass::Cellular));
        assert!(admits(policy.capture, EgressClass::Downstream));
    }

    #[test]
    fn not_proxying_wins_where_a_destination_is_listed_both_ways() {
        // Bypassing the default route means: proxy nothing in that family.
        let mut policy = policy(&[10_100]);
        policy.cidrs_v4 = vec![v4("0.0.0.0/0")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(
            verdict_of(&plan, Prefix::default_of(Family::V4)),
            Some(Verdict::Throw)
        );
        assert!(!plan.captures(Family::V4));
        assert!(plan.captures(Family::V6));
    }

    #[test]
    fn admission_is_the_longest_prefix_in_the_table_a_matching_rule_names() {
        let mut policy = policy(&[10_100]);
        policy.cidrs_v4 = vec![v4("203.0.113.0/24")];
        let kernel = plan(&policy, &dual_stack(), Some(ANCHOR_IF)).observed();
        let public = "198.51.100.9".parse().unwrap();
        assert!(kernel.admits(10_100, TCP, public));
        assert!(kernel.admits(10_100, UDP, public));
        assert!(kernel.admits(10_100, TCP, "2001:db8:9::1".parse().unwrap()));
        // Another UID, another protocol, a listed or a reserved destination.
        assert!(!kernel.admits(10_101, TCP, public));
        assert!(!kernel.admits(10_100, 1, public));
        assert!(!kernel.admits(10_100, TCP, "203.0.113.7".parse().unwrap()));
        assert!(!kernel.admits(10_100, TCP, "192.168.1.1".parse().unwrap()));
        assert!(!kernel.admits(10_100, UDP, "ff02::fb".parse().unwrap()));
        // Disarmed: the rules are there, the table has no `local` answer.
        let disarmed = plan(&policy, &dual_stack(), None).observed();
        assert!(!disarmed.admits(10_100, TCP, public));
    }

    #[test]
    fn a_settled_kernel_needs_no_write() {
        let mut policy = policy(&[10_100, 10_200]);
        policy.cidrs_v4 = vec![v4("100.64.0.0/10")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        assert!(transition(&plan.observed(), &plan).is_empty());
    }

    #[test]
    fn a_transition_shrinks_the_rules_changes_the_table_and_grows_the_rules() {
        let before = plan(&policy(&[10_100, 10_150]), &dual_stack(), Some(ANCHOR_IF));
        let mut next = policy(&[10_150, 10_200]);
        next.cidr_mode = ListMode::Whitelist;
        next.cidrs_v4 = vec![v4("203.0.113.0/24")];
        let after = plan(&next, &dual_stack(), Some(ANCHOR_IF));

        let uid_of = |rule: &Rule| rule.uids.unwrap().first;
        let movement = |op: &Op| match op {
            Op::DelRule(rule) if uid_of(rule) == 10_100 => 0,
            Op::PutRoute(route) if route.verdict.is_throw() => 1,
            Op::PutRoute(_) => 2,
            Op::DelRoute(route) if !route.verdict.is_throw() => 3,
            Op::DelRoute(_) => 4,
            Op::AddRule(rule) if uid_of(rule) == 10_200 => 5,
            other => panic!("unexpected write {other:?}"),
        };
        let ops = transition(&before.observed(), &after);
        let order: Vec<u8> = ops.iter().map(movement).collect();
        assert!(order.windows(2).all(|pair| pair[0] <= pair[1]), "{order:?}");
        // The UID that stays is never written at all.
        assert_eq!(order.iter().filter(|stage| **stage == 0).count(), 4);
        assert_eq!(order.iter().filter(|stage| **stage == 5).count(), 4);
        assert!(order.contains(&2) && order.contains(&3));
    }

    #[test]
    fn ranges_that_change_shape_keep_their_common_uids_selected_throughout() {
        // 10_003 leaves the middle of a range: the two halves are added
        // before the old range is deleted, so 10_001..=10_002 and 10_004
        // never lose their rule.
        let before = plan(
            &policy(&[10_001, 10_002, 10_003, 10_004]),
            &dual_stack(),
            Some(ANCHOR_IF),
        );
        let after = plan(
            &policy(&[10_001, 10_002, 10_004]),
            &dual_stack(),
            Some(ANCHOR_IF),
        );
        let ops = transition(&before.observed(), &after);
        assert_eq!(ops.len(), 12);
        assert!(ops[..8].iter().all(|op| matches!(op, Op::AddRule(_))));
        assert!(ops[8..].iter().all(|op| matches!(
            op,
            Op::DelRule(Rule {
                uids: Some(UidRange {
                    first: 10_001,
                    last: 10_004
                }),
                ..
            })
        )));
    }

    #[test]
    fn range_arithmetic_is_exact_at_the_edges() {
        let range = |first, last| UidRange { first, last };
        let rules = |ranges: &[UidRange]| -> Vec<Rule> {
            ranges
                .iter()
                .map(|range| selection_rule(Family::V4, TCP, *range))
                .collect()
        };
        // Overlapping, adjacent and unsorted rules normalise to one cover.
        let messy = rules(&[range(20, 30), range(5, 9), range(10, 12), range(25, 40)]);
        assert_eq!(
            selected(messy.iter(), Family::V4, TCP),
            vec![range(5, 12), range(20, 40)]
        );
        // Another transport, family, priority or table selects nothing here.
        assert!(selected(messy.iter(), Family::V4, UDP).is_empty());
        assert!(selected(messy.iter(), Family::V6, TCP).is_empty());
        let mut elsewhere = selection_rule(Family::V4, TCP, range(1, 2));
        elsewhere.table = TABLE + 1;
        assert!(selected([elsewhere].iter(), Family::V4, TCP).is_empty());
        let unbounded = Rule {
            uids: None,
            ..selection_rule(Family::V4, TCP, range(1, 2))
        };
        assert!(selected([unbounded].iter(), Family::V4, TCP).is_empty());

        assert_eq!(
            intersect(
                &[range(1, 5), range(8, 8), range(10, 20)],
                &[range(4, 10), range(15, 30)]
            ),
            vec![range(4, 5), range(8, 8), range(10, 10), range(15, 20)]
        );
        assert!(intersect(&[range(1, 5)], &[range(6, 9)]).is_empty());
        assert!(intersect(&[], &[range(6, 9)]).is_empty());
        assert_eq!(
            intersect(&[range(0, u32::MAX)], &[range(u32::MAX, u32::MAX)]),
            vec![range(u32::MAX, u32::MAX)]
        );
    }

    #[test]
    fn a_changed_source_is_one_atomic_replace() {
        let policy = policy(&[10_100]);
        let before = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        let mut moved = dual_stack();
        moved.v4.as_mut().unwrap().source = Ipv4Addr::new(10, 77, 0, 9);
        let after = plan(&policy, &moved, Some(ANCHOR_IF));
        assert_eq!(
            transition(&before.observed(), &after),
            vec![Op::PutRoute(Route {
                table: TABLE,
                dst: Prefix::default_of(Family::V4),
                verdict: Verdict::Local {
                    dev: ANCHOR_IF,
                    source: Some(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 9))),
                },
            })]
        );
    }

    #[test]
    fn disarming_only_withdraws_the_capture_routes() {
        let policy = policy(&[10_100]);
        let armed = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        let disarmed = plan(&policy, &dual_stack(), None);
        let ops = transition(&armed.observed(), &disarmed);
        assert_eq!(ops.len(), 2);
        assert!(ops.iter().all(|op| matches!(
            op,
            Op::DelRoute(Route {
                verdict: Verdict::Local { .. },
                ..
            })
        )));
    }

    #[test]
    fn tagged_objects_nobody_planned_are_removed() {
        let stray_rule = Rule {
            family: Family::V4,
            priority: 100,
            table: 20_260,
            uids: None,
            transport: None,
        };
        let stray_route = Route {
            table: 31_337,
            dst: Prefix::V4(v4("198.18.0.0/15")),
            verdict: Verdict::Other(1),
        };
        let wanted = plan(&policy(&[10_100]), &dual_stack(), Some(ANCHOR_IF));
        let mut observed = wanted.observed();
        observed.rules.push(stray_rule);
        // The kernel permits the same rule twice; one copy is surplus.
        let duplicate = *wanted.rules.iter().next().unwrap();
        observed.rules.push(duplicate);
        observed.routes.push(stray_route);
        // A second answer for a planned destination.
        let surplus = Route {
            table: TABLE,
            dst: Prefix::default_of(Family::V4),
            verdict: Verdict::Other(7),
        };
        observed.routes.push(surplus);

        let ops = transition(&observed, &wanted);
        assert_eq!(
            ops,
            vec![
                Op::DelRule(stray_rule),
                Op::DelRule(duplicate),
                Op::DelRoute(surplus),
                Op::DelRoute(stray_route),
            ]
        );
        assert!(transition(&observed, &Plan::default())
            .iter()
            .all(|op| matches!(op, Op::DelRule(_) | Op::DelRoute(_))));
    }

    // ------------------------------------------------------------------
    // `Observed::admits` is the kernel's lookup restricted to Flux's objects.
    // With the effect of each write modelled below, the one claim
    // `transition` makes about intermediate states can be checked by
    // enumeration.

    /// What one write does to the kernel's state.
    fn apply(kernel: &mut Observed, op: Op) {
        match op {
            Op::PutRoute(route) => {
                // NLM_F_REPLACE: one route per destination and metric.
                kernel
                    .routes
                    .retain(|have| (have.table, have.dst) != (route.table, route.dst));
                kernel.routes.push(route);
            }
            Op::DelRoute(route) => {
                let at = kernel.routes.iter().position(|have| *have == route);
                kernel
                    .routes
                    .remove(at.expect("deleted a route that is not there"));
            }
            Op::AddRule(rule) => {
                assert!(!kernel.rules.contains(&rule), "added a rule twice");
                kernel.rules.push(rule);
            }
            Op::DelRule(rule) => {
                let at = kernel.rules.iter().position(|have| *have == rule);
                kernel
                    .rules
                    .remove(at.expect("deleted a rule that is not there"));
            }
        }
    }

    fn settled(kernel: &Observed, plan: &Plan) -> bool {
        let mut have = kernel.clone();
        let mut want = plan.observed();
        have.rules.sort();
        have.routes.sort();
        want.rules.sort();
        want.routes.sort();
        have == want
    }

    /// xorshift64*: deterministic, and the cases are reproducible by seed.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Prefixes over a 4-bit corner of public address space, so nesting and
    /// overlap between lists are common: 203.0.113.0/28 down to /32.
    fn small_prefix(rng: &mut Rng) -> Ipv4Cidr {
        let len = 28 + rng.below(5) as u8;
        let host = (rng.below(16) as u8) & (0xf0u8 >> (len - 28)) & 0x0f;
        Ipv4Cidr::from_octets([203, 0, 113, host], len).unwrap()
    }

    fn random_state(rng: &mut Rng) -> (Policy, Network, Option<u32>) {
        let mut policy = Policy::default();
        for uid in 10_000..10_006 {
            if rng.below(2) == 0 {
                policy.uids.insert(uid);
            }
        }
        if rng.below(2) == 0 {
            policy.cidr_mode = ListMode::Whitelist;
        }
        for _ in 0..rng.below(5) {
            let cidr = small_prefix(rng);
            if !policy.cidrs_v4.contains(&cidr) {
                policy.cidrs_v4.push(cidr);
            }
        }
        // Occasionally the whole corner, and occasionally everything.
        match rng.below(12) {
            0 => policy.cidrs_v4.push(v4("0.0.0.0/0")),
            1 if !policy.cidrs_v4.contains(&v4("203.0.113.0/28")) => {
                policy.cidrs_v4.push(v4("203.0.113.0/28"));
            }
            _ => {}
        }
        policy.capture.wifi = rng.below(4) != 0;
        let network = Network {
            v4: (rng.below(5) != 0).then(|| Uplink {
                source: Ipv4Addr::new(192, 168, 1, 1 + rng.below(3) as u8),
                ..uplink4(EgressClass::Wifi)
            }),
            v6: None,
        };
        let anchor = (rng.below(4) != 0).then(|| ANCHOR_IF + rng.below(2) as u32);
        (policy, network, anchor)
    }

    #[test]
    fn no_write_ever_gives_a_flow_a_third_verdict() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        // Destinations inside and around the corner the prefixes live in.
        let destinations: Vec<Ipv4Addr> = (0..16)
            .map(|host| Ipv4Addr::new(203, 0, 113, host))
            .chain([Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(10, 1, 2, 3)])
            .collect();
        for case in 0..2_000 {
            let (old_policy, old_network, old_anchor) = random_state(&mut rng);
            let (new_policy, new_network, new_anchor) = random_state(&mut rng);
            let old = plan(&old_policy, &old_network, old_anchor);
            let new = plan(&new_policy, &new_network, new_anchor);
            let before = old.observed();
            let after = new.observed();

            let flows: Vec<(u32, u8, Ipv4Addr)> = (10_000..10_006)
                .flat_map(|uid| [TCP, UDP].map(|transport| (uid, transport)))
                .flat_map(|(uid, transport)| {
                    destinations.iter().map(move |&dst| (uid, transport, dst))
                })
                .collect();
            let verdicts = |kernel: &Observed| -> Vec<bool> {
                flows
                    .iter()
                    .map(|&(uid, transport, dst)| kernel.admits(uid, transport, IpAddr::V4(dst)))
                    .collect()
            };
            let (was, will) = (verdicts(&before), verdicts(&after));

            let mut kernel = before.clone();
            for (step, op) in transition(&before, &new).into_iter().enumerate() {
                apply(&mut kernel, op);
                for (index, now) in verdicts(&kernel).into_iter().enumerate() {
                    assert!(
                        now == was[index] || now == will[index],
                        "case {case} step {step}: {:?} is neither old nor new after {op:?}",
                        flows[index]
                    );
                }
            }
            assert!(settled(&kernel, &new), "case {case} did not reach the plan");
        }
    }

    #[test]
    fn reaching_the_plan_from_nothing_never_overshoots_it() {
        // From an empty kernel, a flow is captured at an intermediate step
        // only if the finished plan captures it: no bypassed destination is
        // ever delivered because its throw had not been written yet.
        let mut rng = Rng(0x0123_4567_89ab_cdef);
        let destinations: Vec<Ipv4Addr> = (0..16)
            .map(|host| Ipv4Addr::new(203, 0, 113, host))
            .chain([Ipv4Addr::new(192, 168, 9, 9), Ipv4Addr::new(224, 0, 0, 251)])
            .collect();
        for _ in 0..1_000 {
            let (policy, network, anchor) = random_state(&mut rng);
            let wanted = plan(&policy, &network, anchor);
            let done = wanted.observed();
            let mut kernel = Observed::default();
            for op in transition(&Observed::default(), &wanted) {
                apply(&mut kernel, op);
                for uid in 10_000..10_006 {
                    for &dst in &destinations {
                        let dst = IpAddr::V4(dst);
                        assert!(
                            !kernel.admits(uid, TCP, dst) || done.admits(uid, TCP, dst),
                            "uid {uid} to {dst} captured before the plan allows it"
                        );
                    }
                }
            }
            assert!(settled(&kernel, &wanted));
        }
    }
}
