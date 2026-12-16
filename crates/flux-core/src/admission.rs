//! Admission is a route.
//!
//! Whether a flow is proxied is decided by the kernel's own policy routing,
//! at the moment the flow asks where its destination is. A flow of a selected
//! app asks one of two questions, and each has rules and a table of its own:
//!
//! * **Where does this go?** Every TCP and UDP flow asks it, and [`TABLE`]
//!   answers from the configuration's destination list.
//! * **What is the address of this name?** A flow to port 53 asks it first,
//!   and [`LOOKUP_TABLE`] answers that the engine does, wherever the question
//!   was addressed. A lookup that left directly would decide where proxied
//!   traffic goes without the proxy having a say, so the destination list is
//!   not consulted for it.
//!
//! A table has three answers:
//!
//! * `throw` — direct. The lookup carries on with the next rule and Android
//!   answers as if Flux were not installed.
//! * `local … dev <anchor> src <source>` — deliver it on this device. The
//!   packet crosses loopback with its headers untouched and
//!   [`crate::steer`] hands it to the engine.
//! * `unreachable`, at a worse metric than the `local` route to the same
//!   destination — the floor. It answers whenever the `local` route is not
//!   there, and what it answers is "this flow has no route".
//!
//! The floor is what makes the product sentence structural: **while a policy
//! is in force, a flow the configuration sends to the proxy is proxied or
//! does not leave the device.** No state of these tables hands such a flow
//! back to Android.
//!
//! There is no packet hook and no per-packet userspace state. An unselected
//! flow pays for a UID comparison per rule on its route lookup and nothing per
//! packet; ICMP and every other protocol never match a rule at all.
//!
//! Three properties are structural rather than checked:
//!
//! * **Any prefix of a transition is safe.** After each single write, every
//!   flow has the outcome it had before the transition or the one it has
//!   after it. An update that stops half-way leaves no third thing behind.
//! * **Capture routes hang on the anchor**, a netdev that exists only while
//!   the daemon holds its descriptor. When the daemon dies the kernel removes
//!   them, and what answers in their place is the floor.
//! * **A route needs a source.** The capture route carries the source address
//!   the engine itself would dial from. A family with no such address has no
//!   capture route and is answered by the floor: no route, exactly as an app
//!   has no route there without Flux.
//!
//! This module is the pure half: [`plan`] turns policy and kernel facts into
//! the objects that should exist, and [`transition`] orders the writes that
//! get there from what does exist.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::cidr::{aggregate_v4, aggregate_v6, reserved_v4, reserved_v6, Ipv4Cidr, Ipv6Cidr};
use crate::config::{CaptureConfig, ListMode};
use crate::egress::EgressClass;
pub use crate::selector::UidRange;

/// Priority of the rules that select a selected app's traffic: after the
/// kernel's own `local` rule at 0 and anything a more specific tool
/// installed, immediately before netd's block, which starts at 10000. Flux
/// replaces what Android's default routing would have answered and nothing
/// more specific than that.
pub const RULE_PRIORITY: u32 = 9_000;

/// Priority of the rules that select its name lookups. They are consulted
/// first: a lookup is traffic too, and must not be answered as traffic.
pub const LOOKUP_RULE_PRIORITY: u32 = 8_999;

/// The table that answers where traffic goes. Outside netd's per-interface
/// range.
pub const TABLE: u32 = 20_260;

/// The table that answers who resolves names.
pub const LOOKUP_TABLE: u32 = 20_261;

/// The destination port that makes a flow a name lookup.
pub const DNS_PORT: u16 = 53;

/// `rtm_protocol` / `FRA_PROTOCOL` on every object Flux writes. Ownership is
/// this tag as the kernel reports it, never a name or a remembered list.
pub const OWNER: u8 = 202;

/// Name of the anchor netdev.
pub const ANCHOR: &str = "flux0";

/// Metric of `throw` and `local` routes: the answer.
pub const ANSWER_METRIC: u32 = 1;

/// Metric of `unreachable` routes: what answers when the answer is gone.
pub const FLOOR_METRIC: u32 = 2;

/// Hard cap on simultaneously installed kernel UID ranges (and config app entries).
///
/// Blacklist mode uses range-subtraction over `[10000..=19999]` per active
/// Android user, so an empty or small blacklist uses only `~4-32` rules per
/// family rather than enumerating individual installed apps. The worst case of
/// `1024` disjoint ranges is `4096` rules per family (`4` per range).
pub const MAX_UID_RANGES: u32 = 1024;

/// Hard cap on the user's destination prefixes, per family. Each is one or
/// two routes in [`TABLE`]; the kernel's own limit is memory.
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

    /// Whether every address in `other` also lies inside `self` (same family).
    pub fn contains_prefix(self, other: Self) -> bool {
        match (self, other) {
            (Self::V4(cidr), Self::V4(other)) => cidr.contains_prefix(&other),
            (Self::V6(cidr), Self::V6(other)) => cidr.contains_prefix(&other),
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

/// An inclusive range of ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    /// First port in the range.
    pub first: u16,
    /// Last port in the range.
    pub last: u16,
}

impl PortRange {
    /// The range that holds exactly `port`.
    pub const fn only(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }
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
    /// `FRA_DPORT_RANGE`.
    pub dport: Option<PortRange>,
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
        /// `RTA_PREFSRC`: the source an unbound socket is given.
        source: Option<IpAddr>,
    },
    /// `unreachable`: there is no route. The floor.
    Unreachable,
    /// Any other route type carrying [`OWNER`]. Never planned.
    Other(u8),
}

/// One route carrying [`OWNER`], as the kernel states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    /// `RTA_TABLE`.
    pub table: u32,
    /// Destination.
    pub dst: Prefix,
    /// `RTA_PRIORITY`. Of the routes to one destination the kernel uses the
    /// one with the lowest metric.
    pub metric: u32,
    /// Route type and what it carries.
    pub verdict: Verdict,
}

/// The objects that should exist.
///
/// Routes are kept sorted and unique by `(table, dst, metric)` — the kernel's
/// own notion of "the same route" — so two answers of one rank for one
/// destination cannot be planned and diffing against an [`Observed`] dump runs
/// as a linear merge-scan without B-tree or per-route heap allocations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Every rule.
    pub rules: BTreeSet<Rule>,
    /// Every route, sorted and deduplicated by `(table, dst, metric)`.
    pub routes: Vec<Route>,
}

fn route_key(route: &Route) -> (u32, Prefix, u32) {
    (route.table, route.dst, route.metric)
}

impl Plan {
    /// The kernel state that realises this plan exactly.
    pub fn observed(&self) -> Observed {
        Observed {
            rules: self.rules.iter().copied().collect(),
            routes: self.routes.clone(),
        }
    }

    /// Builds an indexed view directly from this plan without cloning
    /// [`Self::routes`] into a temporary [`Observed`].
    pub fn index(&self) -> LookupIndex {
        LookupIndex::build_from(self.rules.iter().copied(), &self.routes)
    }

    /// Whether any destination is delivered locally.
    pub fn captures(&self, family: Family) -> bool {
        self.routes.iter().any(|route| {
            route.dst.family() == family && matches!(route.verdict, Verdict::Local { .. })
        })
    }
}

/// What becomes of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Android's own answer: Flux is not on the path.
    Direct,
    /// Delivered on this device, to be handed to the engine.
    Captured,
    /// No route. The flow does not leave the device.
    Blocked,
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
    /// What a kernel holding exactly these objects does with a flow of `uid`
    /// over `transport` to `port` at `destination`.
    ///
    /// This is the kernel's own procedure, restricted to Flux's objects: the
    /// rules that select the flow are consulted in priority order, and in
    /// each one's table the longest matching prefix answers through its
    /// lowest metric. `throw` and "no route" both mean "ask the next rule".
    pub fn outcome(&self, uid: u32, transport: u8, port: u16, destination: IpAddr) -> Outcome {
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
                    && rule
                        .dport
                        .is_none_or(|range| range.first <= port && port <= range.last)
            })
            .collect();
        rules.sort_by_key(|rule| rule.priority);
        for rule in rules {
            let answer = self
                .routes
                .iter()
                .filter(|route| route.table == rule.table && route.dst.contains(destination))
                .max_by_key(|route| (route.dst.len(), std::cmp::Reverse(route.metric)));
            match answer.map(|route| route.verdict) {
                Some(Verdict::Local { .. }) => return Outcome::Captured,
                // A route of a type nobody planned is not Android's answer
                // either.
                Some(Verdict::Unreachable | Verdict::Other(_)) => return Outcome::Blocked,
                Some(Verdict::Throw) | None => {}
            }
        }
        Outcome::Direct
    }

    /// Whether such a flow is delivered on this device.
    pub fn admits(&self, uid: u32, transport: u8, port: u16, destination: IpAddr) -> bool {
        self.outcome(uid, transport, port, destination) == Outcome::Captured
    }

    /// Builds an indexed view for repeated flow queries (such as `sock_diag`
    /// sweeps over hundreds of live sockets against tens of thousands of
    /// routes).
    ///
    /// Produces the exact same answer as [`Self::outcome`] for every input,
    /// with zero per-query heap allocations and `O(log R + W)` lookup where
    /// `W <= 33` (IPv4) or `W <= 129` (IPv6).
    pub fn index(&self) -> LookupIndex {
        LookupIndex::build(self)
    }
}

/// Counts the distinct UIDs covered by the union of `rule.uids` ranges across
/// `rules`, saturating at `u32::MAX`. Rules without a UID range do not add a
/// finite count.
pub fn union_uid_count(rules: &[Rule]) -> u32 {
    let mut ranges: Vec<UidRange> = rules
        .iter()
        .filter_map(|rule| rule.uids)
        .filter(|range| range.first <= range.last)
        .collect();
    ranges.sort();
    let mut total: u64 = 0;
    let mut current: Option<UidRange> = None;
    for range in ranges {
        match current.as_mut() {
            Some(active) if range.first <= active.last.saturating_add(1) => {
                active.last = active.last.max(range.last);
            }
            Some(active) => {
                total = total.saturating_add(active.len());
                *active = range;
            }
            None => current = Some(range),
        }
    }
    if let Some(active) = current {
        total = total.saturating_add(active.len());
    }
    u32::try_from(total).unwrap_or(u32::MAX)
}

type PrefixBucket<K> = Option<HashMap<K, (u32, Verdict)>>;

#[derive(Debug)]
struct V4Table {
    present_lens: u64,
    buckets: [PrefixBucket<u32>; 33],
}

impl Default for V4Table {
    fn default() -> Self {
        Self {
            present_lens: 0,
            buckets: std::array::from_fn(|_| None),
        }
    }
}

impl V4Table {
    fn insert(&mut self, cidr: Ipv4Cidr, metric: u32, verdict: Verdict) {
        let plen = usize::from(cidr.prefix_len());
        self.present_lens |= 1u64 << plen;
        let bucket = self.buckets[plen].get_or_insert_with(HashMap::new);
        let key = u32::from(cidr.addr());
        // `<=` matches `Iterator::max_by_key`'s last-wins tie-break on equal
        // `(prefix_len, Reverse(metric))`.
        match bucket.get_mut(&key) {
            Some((best_metric, best_verdict)) if metric <= *best_metric => {
                *best_metric = metric;
                *best_verdict = verdict;
            }
            Some(_) => {}
            None => {
                bucket.insert(key, (metric, verdict));
            }
        }
    }

    fn lookup(&self, addr: Ipv4Addr) -> Option<Verdict> {
        let bits = u32::from(addr);
        let mut mask = self.present_lens;
        while mask != 0 {
            let plen = 63 - mask.leading_zeros();
            mask &= !(1u64 << plen);
            let net = bits & mask32(plen as u8);
            if let Some(bucket) = &self.buckets[plen as usize] {
                if let Some(&(_, verdict)) = bucket.get(&net) {
                    return Some(verdict);
                }
            }
        }
        None
    }
}

#[derive(Debug)]
struct V6Table {
    has_128: bool,
    present_hi: u64,
    present_lo: u64,
    buckets: Box<[PrefixBucket<u128>; 129]>,
}

impl Default for V6Table {
    fn default() -> Self {
        Self {
            has_128: false,
            present_hi: 0,
            present_lo: 0,
            buckets: vec![None; 129]
                .into_boxed_slice()
                .try_into()
                .expect("129 buckets"),
        }
    }
}

impl V6Table {
    fn insert(&mut self, cidr: Ipv6Cidr, metric: u32, verdict: Verdict) {
        let plen = usize::from(cidr.prefix_len());
        if plen == 128 {
            self.has_128 = true;
        } else if plen >= 64 {
            self.present_hi |= 1u64 << (plen - 64);
        } else {
            self.present_lo |= 1u64 << plen;
        }
        let bucket = self.buckets[plen].get_or_insert_with(HashMap::new);
        let key = u128::from(cidr.addr());
        match bucket.get_mut(&key) {
            Some((best_metric, best_verdict)) if metric <= *best_metric => {
                *best_metric = metric;
                *best_verdict = verdict;
            }
            Some(_) => {}
            None => {
                bucket.insert(key, (metric, verdict));
            }
        }
    }

    fn lookup(&self, addr: Ipv6Addr) -> Option<Verdict> {
        let bits = u128::from(addr);
        if self.has_128 {
            if let Some(bucket) = &self.buckets[128] {
                if let Some(&(_, verdict)) = bucket.get(&bits) {
                    return Some(verdict);
                }
            }
        }
        let mut hi = self.present_hi;
        while hi != 0 {
            let bit = 63 - hi.leading_zeros();
            hi &= !(1u64 << bit);
            let plen = 64 + bit;
            let net = bits & mask128(plen as u8);
            if let Some(bucket) = &self.buckets[plen as usize] {
                if let Some(&(_, verdict)) = bucket.get(&net) {
                    return Some(verdict);
                }
            }
        }
        let mut lo = self.present_lo;
        while lo != 0 {
            let plen = 63 - lo.leading_zeros();
            lo &= !(1u64 << plen);
            let net = bits & mask128(plen as u8);
            if let Some(bucket) = &self.buckets[plen as usize] {
                if let Some(&(_, verdict)) = bucket.get(&net) {
                    return Some(verdict);
                }
            }
        }
        None
    }
}

fn mask32(prefix_len: u8) -> u32 {
    match prefix_len {
        0 => 0,
        n if n >= 32 => u32::MAX,
        n => u32::MAX << (32 - n),
    }
}

fn mask128(prefix_len: u8) -> u128 {
    match prefix_len {
        0 => 0,
        n if n >= 128 => u128::MAX,
        n => u128::MAX << (128 - n),
    }
}

fn merge_uid_ranges(rules: &[Rule]) -> (bool, Vec<UidRange>) {
    let mut any = false;
    let mut ranges = Vec::new();
    for rule in rules {
        match rule.uids {
            Some(range) if range.first <= range.last => ranges.push(range),
            Some(_) => {}
            None => any = true,
        }
    }
    if any {
        return (true, Vec::new());
    }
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
    (false, merged)
}

fn uid_in_sorted_ranges(ranges: &[UidRange], uid: u32) -> bool {
    let idx = ranges.partition_point(|range| range.last < uid);
    ranges
        .get(idx)
        .is_some_and(|range| range.first <= uid && uid <= range.last)
}

/// Pre-indexed [`Observed`] snapshot for fast, allocation-free flow queries:
/// `O(log U)` fast reject for unselected UIDs (binary search over merged UID
/// ranges) and `O(R + W)` for selected UIDs (rule scan + bitmask-guided LPM
/// with `W <= 33` for IPv4 and `W <= 129` for IPv6).
#[derive(Debug, Default)]
pub struct LookupIndex {
    rules_v4: Vec<Rule>,
    rules_v6: Vec<Rule>,
    any_uid_v4: bool,
    any_uid_v6: bool,
    uids_v4: Vec<UidRange>,
    uids_v6: Vec<UidRange>,
    tables_v4: BTreeMap<u32, V4Table>,
    tables_v6: BTreeMap<u32, V6Table>,
}

impl LookupIndex {
    fn build(observed: &Observed) -> Self {
        Self::build_from(observed.rules.iter().copied(), &observed.routes)
    }

    fn build_from(rules: impl Iterator<Item = Rule>, routes: &[Route]) -> Self {
        let mut rules_v4 = Vec::new();
        let mut rules_v6 = Vec::new();
        for rule in rules {
            match rule.family {
                Family::V4 => rules_v4.push(rule),
                Family::V6 => rules_v6.push(rule),
            }
        }
        rules_v4.sort_by_key(|rule| rule.priority);
        rules_v6.sort_by_key(|rule| rule.priority);
        let (any_uid_v4, uids_v4) = merge_uid_ranges(&rules_v4);
        let (any_uid_v6, uids_v6) = merge_uid_ranges(&rules_v6);

        let mut tables_v4: BTreeMap<u32, V4Table> = BTreeMap::new();
        let mut tables_v6: BTreeMap<u32, V6Table> = BTreeMap::new();
        for route in routes {
            match route.dst {
                Prefix::V4(cidr) => {
                    tables_v4.entry(route.table).or_default().insert(
                        cidr,
                        route.metric,
                        route.verdict,
                    );
                }
                Prefix::V6(cidr) => {
                    tables_v6.entry(route.table).or_default().insert(
                        cidr,
                        route.metric,
                        route.verdict,
                    );
                }
            }
        }

        Self {
            rules_v4,
            rules_v6,
            any_uid_v4,
            any_uid_v6,
            uids_v4,
            uids_v6,
            tables_v4,
            tables_v6,
        }
    }

    /// Equivalent to [`Observed::outcome`], without per-call heap allocations
    /// or full-table linear scans.
    pub fn outcome(&self, uid: u32, transport: u8, port: u16, destination: IpAddr) -> Outcome {
        match destination {
            IpAddr::V4(addr) => {
                if !self.any_uid_v4 && !uid_in_sorted_ranges(&self.uids_v4, uid) {
                    return Outcome::Direct;
                }
                for rule in &self.rules_v4 {
                    if !rule_matches(rule, uid, transport, port) {
                        continue;
                    }
                    let answer = self
                        .tables_v4
                        .get(&rule.table)
                        .and_then(|table| table.lookup(addr));
                    match answer {
                        Some(Verdict::Local { .. }) => return Outcome::Captured,
                        Some(Verdict::Unreachable | Verdict::Other(_)) => return Outcome::Blocked,
                        Some(Verdict::Throw) | None => {}
                    }
                }
                Outcome::Direct
            }
            IpAddr::V6(addr) => {
                if !self.any_uid_v6 && !uid_in_sorted_ranges(&self.uids_v6, uid) {
                    return Outcome::Direct;
                }
                for rule in &self.rules_v6 {
                    if !rule_matches(rule, uid, transport, port) {
                        continue;
                    }
                    let answer = self
                        .tables_v6
                        .get(&rule.table)
                        .and_then(|table| table.lookup(addr));
                    match answer {
                        Some(Verdict::Local { .. }) => return Outcome::Captured,
                        Some(Verdict::Unreachable | Verdict::Other(_)) => return Outcome::Blocked,
                        Some(Verdict::Throw) | None => {}
                    }
                }
                Outcome::Direct
            }
        }
    }

    /// Whether such a flow is delivered on this device.
    pub fn admits(&self, uid: u32, transport: u8, port: u16, destination: IpAddr) -> bool {
        self.outcome(uid, transport, port, destination) == Outcome::Captured
    }
}

fn rule_matches(rule: &Rule, uid: u32, transport: u8, port: u16) -> bool {
    rule.uids
        .is_none_or(|range| range.first <= uid && uid <= range.last)
        && rule.transport.is_none_or(|selected| selected == transport)
        && rule
            .dport
            .is_none_or(|range| range.first <= port && port <= range.last)
}

/// The user's policy, resolved to what the kernel can match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Selected kernel UID ranges. Normalized and stripped of UID 0 before
    /// rules are emitted (§2.3).
    pub uid_ranges: Vec<UidRange>,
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
            uid_ranges: Vec::new(),
            cidr_mode: ListMode::Blacklist,
            cidrs_v4: Vec::new(),
            cidrs_v6: Vec::new(),
            capture: CaptureConfig::default(),
        }
    }
}

impl Policy {
    /// Canonical, non-overlapping ranges actually emitted by [`plan`],
    /// guaranteed never to include UID 0.
    pub fn effective_uid_ranges(&self) -> Vec<UidRange> {
        let root = BTreeSet::from([0u32]);
        UidRange::subtract(&self.uid_ranges, &root)
    }

    /// Total kernel UIDs covered by [`Self::effective_uid_ranges`], saturating
    /// at `u32::MAX`. Zero if and only if no UID is selected.
    pub fn selected_uid_count(&self) -> u32 {
        let total: u64 = self
            .effective_uid_ranges()
            .into_iter()
            .map(UidRange::len)
            .sum();
        u32::try_from(total).unwrap_or(u32::MAX)
    }

    /// Number of canonical kernel UID ranges emitted per transport/question.
    pub fn uid_range_count(&self) -> u32 {
        self.effective_uid_ranges().len() as u32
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

impl Network {
    /// Class and source address of the uplink of `family`, if there is one.
    fn uplink(&self, family: Family) -> Option<(EgressClass, IpAddr)> {
        match family {
            Family::V4 => self
                .v4
                .as_ref()
                .map(|uplink| (uplink.class, IpAddr::V4(uplink.source))),
            Family::V6 => self
                .v6
                .as_ref()
                .map(|uplink| (uplink.class, IpAddr::V6(uplink.source))),
        }
    }

    /// Whether at least one default uplink exists and every existing uplink
    /// belongs to a class that `capture` turned off.
    pub fn all_uplinks_excluded(&self, capture: CaptureConfig) -> bool {
        let mut saw_any = false;
        for family in Family::ALL {
            if let Some((class, _)) = self.uplink(family) {
                saw_any = true;
                if admits(capture, class) {
                    return false;
                }
            }
        }
        saw_any
    }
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

/// Which of an app's two questions a rule selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Question {
    /// "What is the address of this name?": a flow to [`DNS_PORT`].
    Lookup,
    /// "Where does this go?": any flow of the transport.
    Traffic,
}

/// The eight rule lists a selected UID appears in.
const SELECTIONS: [(Family, u8, Question); 8] = [
    (Family::V4, TCP, Question::Lookup),
    (Family::V4, UDP, Question::Lookup),
    (Family::V4, TCP, Question::Traffic),
    (Family::V4, UDP, Question::Traffic),
    (Family::V6, TCP, Question::Lookup),
    (Family::V6, UDP, Question::Lookup),
    (Family::V6, TCP, Question::Traffic),
    (Family::V6, UDP, Question::Traffic),
];

/// The one shape of rule Flux writes for each question.
fn selection_rule(family: Family, transport: u8, question: Question, uids: UidRange) -> Rule {
    let (priority, table, dport) = match question {
        Question::Lookup => (
            LOOKUP_RULE_PRIORITY,
            LOOKUP_TABLE,
            Some(PortRange::only(DNS_PORT)),
        ),
        Question::Traffic => (RULE_PRIORITY, TABLE, None),
    };
    Rule {
        family,
        priority,
        table,
        uids: Some(uids),
        transport: Some(transport),
        dport,
    }
}

/// The UIDs `rules` select for one family, transport and question, as
/// disjoint, non-adjacent ranges in ascending order. Rules of any other shape
/// select nothing Flux planned and are not counted.
fn selected<'a>(
    rules: impl Iterator<Item = &'a Rule>,
    family: Family,
    transport: u8,
    question: Question,
) -> Vec<UidRange> {
    let shape = selection_rule(family, transport, question, UidRange { first: 0, last: 0 });
    let mut ranges: Vec<UidRange> = rules
        .filter(|rule| {
            Rule {
                uids: shape.uids,
                ..**rule
            } == shape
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

/// What cannot be delivered to a proxy by its nature: this host, this link,
/// a group, and the engine's own listener.
fn reserved() -> impl Iterator<Item = Prefix> {
    reserved_v4()
        .iter()
        .copied()
        .map(Prefix::V4)
        .chain(reserved_v6().iter().copied().map(Prefix::V6))
}

/// The destinations the configuration sends direct, and the ones it sends to
/// the proxy, collapsed to their exact minimal disjoint prefix cover.
fn destinations(policy: &Policy) -> (Vec<Prefix>, Vec<Prefix>) {
    match policy.cidr_mode {
        // Listed destinations + reserved are direct; everything else is proxied.
        // Aggregating `reserved ∪ user` preserves exact LPM coverage for every
        // IP while collapsing overlaps, buddies, and `0/1 + 128/1 -> 0/0`.
        ListMode::Blacklist => {
            let mut raw_v4 = Vec::with_capacity(reserved_v4().len() + policy.cidrs_v4.len());
            raw_v4.extend_from_slice(reserved_v4());
            raw_v4.extend_from_slice(&policy.cidrs_v4);
            let direct_v4 = aggregate_v4(&raw_v4);

            let mut raw_v6 = Vec::with_capacity(reserved_v6().len() + policy.cidrs_v6.len());
            raw_v6.extend_from_slice(reserved_v6());
            raw_v6.extend_from_slice(&policy.cidrs_v6);
            let direct_v6 = aggregate_v6(&raw_v6);

            let mut proxied = Vec::with_capacity(2);
            if !direct_v4.first().is_some_and(|c| c.prefix_len() == 0) {
                proxied.push(Prefix::default_of(Family::V4));
            }
            if !direct_v6.first().is_some_and(|c| c.prefix_len() == 0) {
                proxied.push(Prefix::default_of(Family::V6));
            }

            let mut direct = Vec::with_capacity(direct_v4.len() + direct_v6.len());
            direct.extend(direct_v4.into_iter().map(Prefix::V4));
            direct.extend(direct_v6.into_iter().map(Prefix::V6));
            (direct, proxied)
        }
        // Only listed destinations are proxied (`Cover(user) \ Cover(reserved)`).
        // Aggregate user prefixes first, then drop any prefix contained in
        // `Cover(reserved)` (tested against `aggregate(reserved)` because a
        // canonical prefix lies inside `Cover(R)` iff one entry of `Agg(R)`
        // contains it — e.g. `::/128 + ::1/128 -> ::/127`). Any surviving
        // prefix wider than a reserved prefix is cleanly overridden by the
        // reserved prefix's longer `throw`.
        ListMode::Whitelist => {
            let direct: Vec<Prefix> = reserved().collect();
            let res_v4 = aggregate_v4(reserved_v4());
            let res_v6 = aggregate_v6(reserved_v6());
            let agg_v4 = aggregate_v4(&policy.cidrs_v4);
            let agg_v6 = aggregate_v6(&policy.cidrs_v6);
            let mut proxied = Vec::with_capacity(agg_v4.len() + agg_v6.len());
            proxied.extend(
                agg_v4
                    .into_iter()
                    .filter(|cidr| !res_v4.iter().any(|r| r.contains_prefix(cidr)))
                    .map(Prefix::V4),
            );
            proxied.extend(
                agg_v6
                    .into_iter()
                    .filter(|cidr| !res_v6.iter().any(|r| r.contains_prefix(cidr)))
                    .map(Prefix::V6),
            );
            (direct, proxied)
        }
    }
}

/// Sends `dst` in `table` to the proxy: a floor under it, and the capture
/// route when there is an anchor to hang it on and a source to give it.
fn send_to_proxy(
    routes: &mut Vec<Route>,
    table: u32,
    dst: Prefix,
    policy: &Policy,
    network: &Network,
    anchor: Option<u32>,
) {
    let uplink = network.uplink(dst.family());
    // `[capture]` turned this family's default network off, or turned off
    // every default network the device currently has: direct by configuration,
    // so neither an answer nor a floor (matches `Traffic::of` and §24.1).
    if uplink.is_some_and(|(class, _)| !admits(policy.capture, class))
        || (uplink.is_none() && network.all_uplinks_excluded(policy.capture))
    {
        return;
    }
    routes.push(Route {
        table,
        dst,
        metric: FLOOR_METRIC,
        verdict: Verdict::Unreachable,
    });
    if let (Some(dev), Some((_, source))) = (anchor, uplink) {
        routes.push(Route {
            table,
            dst,
            metric: ANSWER_METRIC,
            verdict: Verdict::Local {
                dev,
                source: Some(source),
            },
        });
    }
}

/// Everything that should exist for `policy` on `network`.
///
/// `anchor` is the interface index of the live anchor, or `None` while there
/// is none. Rules, `throw` routes and the floor do not depend on it: they are
/// what stays in force when the anchor is gone.
pub fn plan(policy: &Policy, network: &Network, anchor: Option<u32>) -> Plan {
    let mut rules = BTreeSet::new();
    for range in policy.effective_uid_ranges() {
        for (family, transport, question) in SELECTIONS {
            rules.insert(selection_rule(family, transport, question, range));
        }
    }

    // Where traffic goes: the configuration's destinations.
    let (direct, proxied) = destinations(policy);
    let mut routes = Vec::with_capacity(
        direct.len() + proxied.len() * 2 + reserved_v4().len() + reserved_v6().len() + 4,
    );
    for dst in direct {
        routes.push(Route {
            table: TABLE,
            dst,
            metric: ANSWER_METRIC,
            verdict: Verdict::Throw,
        });
    }
    for dst in proxied {
        send_to_proxy(&mut routes, TABLE, dst, policy, network, anchor);
    }

    // Who resolves names: the engine, wherever the question was addressed,
    // except where it cannot be delivered to a proxy at all.
    for dst in reserved() {
        routes.push(Route {
            table: LOOKUP_TABLE,
            dst,
            metric: ANSWER_METRIC,
            verdict: Verdict::Throw,
        });
    }
    for family in Family::ALL {
        let everywhere = Prefix::default_of(family);
        send_to_proxy(
            &mut routes,
            LOOKUP_TABLE,
            everywhere,
            policy,
            network,
            anchor,
        );
    }
    routes.sort_unstable_by_key(route_key);
    debug_assert!(routes
        .windows(2)
        .all(|w| route_key(&w[0]) < route_key(&w[1])));
    Plan { rules, routes }
}

/// One write to the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Create the route, atomically replacing one with the same destination
    /// and metric.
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
/// 2. **Change.** The tables are rewritten under those rules: `throw` routes
///    are put, then `local` routes, then floors; stale floors are deleted,
///    then stale `local` routes, then stale `throw` routes.
/// 3. **Grow.** The rules are extended to the new selection.
///
/// After every single write, each flow has either the outcome it had in
/// `observed` or the one it has in `desired` — never a third. A UID that is
/// leaving stops being selected before the tables mean anything new; a UID
/// that is arriving is selected only once the tables say what the new policy
/// says; and the UIDs that stay see each destination change its answer at
/// most once, because every put narrows before any delete widens.
///
/// A floor is not "one more route that narrows". It is written after the
/// answer it stands under and removed before it, so it is never the only
/// route to a destination that neither state leaves to it: put first, it
/// would refuse for one step a flow that is captured before and after.
pub fn transition(observed: &Observed, desired: &Plan) -> Vec<Op> {
    let mut shared = BTreeSet::new();
    for (family, transport, question) in SELECTIONS {
        let before = selected(observed.rules.iter(), family, transport, question);
        let after = selected(desired.rules.iter(), family, transport, question);
        for range in intersect(&before, &after) {
            shared.insert(selection_rule(family, transport, question, range));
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

/// Where a route's write belongs in the change movement: puts ascend through
/// the ranks, deletes descend.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Throw,
    Local,
    Floor,
}

fn rank(verdict: Verdict) -> Rank {
    match verdict {
        Verdict::Throw => Rank::Throw,
        Verdict::Local { .. } => Rank::Local,
        // A route of a type nobody planned blocks as a floor does.
        Verdict::Unreachable | Verdict::Other(_) => Rank::Floor,
    }
}

/// Returns `true` if applying `ops` to transition `observed -> desired` could
/// cause at least one live flow that `observed` delivered locally
/// (`Outcome::Captured`) to stop being captured under `desired`.
///
/// Sound over-approximation that skips `LookupIndex` builds and `sock_diag`
/// sweeps when:
/// * `observed` has no rules or no `Verdict::Local` capture routes (nothing
///   was captured before), or
/// * no route op withdraws capture (`DelRoute(Local)` / `PutRoute(Throw)`)
///   and every `(family, transport, question)` UID range set in `observed` is
///   a subset of `desired`'s (e.g. a range grew from `[10000..=10010]` to
///   `[10000..=10011]`, emitting `DelRule` for the old range shape even though
///   zero UIDs left selection).
pub fn has_possible_withdrawal(observed: &Observed, desired: &Plan, ops: &[Op]) -> bool {
    if ops.is_empty()
        || observed.rules.is_empty()
        || !observed
            .routes
            .iter()
            .any(|route| matches!(route.verdict, Verdict::Local { .. }))
    {
        return false;
    }
    let route_withdraws = ops.iter().any(|op| match op {
        Op::DelRoute(route) => matches!(route.verdict, Verdict::Local { .. }),
        Op::PutRoute(route) => match route.verdict {
            Verdict::Throw => true,
            Verdict::Local { .. } => false,
            Verdict::Unreachable | Verdict::Other(_) => {
                // Withdraws capture if this route overwrites/shadows an observed
                // `Local` route on the same prefix (`r.metric >= route.metric`)
                // or shadows a broader observed `Local` prefix via LPM
                // (`r.dst != route.dst && r.dst.contains_prefix(route.dst)`),
                // unless `desired` installs a strictly lower-metric `Local`
                // route on `route.dst`.
                let affects_observed_local = observed.routes.iter().any(|r| {
                    r.table == route.table
                        && matches!(r.verdict, Verdict::Local { .. })
                        && ((r.dst == route.dst && r.metric >= route.metric)
                            || (r.dst != route.dst && r.dst.contains_prefix(route.dst)))
                });
                if !affects_observed_local {
                    false
                } else {
                    let start = desired
                        .routes
                        .partition_point(|r| (r.table, r.dst) < (route.table, route.dst));
                    !desired.routes[start..]
                        .iter()
                        .take_while(|r| r.table == route.table && r.dst == route.dst)
                        .any(|r| {
                            r.metric < route.metric && matches!(r.verdict, Verdict::Local { .. })
                        })
                }
            }
        },
        Op::AddRule(_) | Op::DelRule(_) => false,
    });
    if route_withdraws {
        return true;
    }
    if !ops.iter().any(|op| matches!(op, Op::DelRule(_))) {
        return false;
    }
    // Conservatively treat deleting any non-Flux-shaped tagged rule (e.g.
    // wildcard UID/transport/dport or unexpected table/priority) as a possible
    // withdrawal since `selected()` only models standard Flux rule shapes.
    for op in ops {
        if let Op::DelRule(rule) = op {
            let standard = SELECTIONS.iter().any(|&(family, transport, question)| {
                let shape =
                    selection_rule(family, transport, question, UidRange { first: 0, last: 0 });
                rule.uids.is_some()
                    && Rule {
                        uids: shape.uids,
                        ..*rule
                    } == shape
            });
            if !standard {
                return true;
            }
        }
    }
    for (family, transport, question) in SELECTIONS {
        let before = selected(observed.rules.iter(), family, transport, question);
        let after = selected(desired.rules.iter(), family, transport, question);
        if !ranges_are_subset(&before, &after) {
            return true;
        }
    }
    false
}

/// Whether every UID in normalized sorted disjoint `sub` is also in normalized
/// sorted disjoint `sup`. Because `sup` merges adjacent intervals, each
/// interval in `sub` must lie entirely within a single interval of `sup`.
fn ranges_are_subset(sub: &[UidRange], sup: &[UidRange]) -> bool {
    let mut j = 0usize;
    for &needle in sub {
        while j < sup.len() && sup[j].last < needle.first {
            j += 1;
        }
        if j >= sup.len() || sup[j].first > needle.first || sup[j].last < needle.last {
            return false;
        }
    }
    true
}

/// Puts every missing or stale route in ascending rank, then deletes what is
/// left over in descending rank, using a two-pointer sorted merge-diff with
/// zero B-tree or per-route heap allocations.
fn route_ops(observed: &Observed, desired: &Plan) -> Vec<Op> {
    let mut obs: Vec<&Route> = observed.routes.iter().collect();
    obs.sort_unstable_by_key(|route| route_key(route));

    let des: Cow<'_, [Route]> = if desired
        .routes
        .windows(2)
        .all(|w| route_key(&w[0]) < route_key(&w[1]))
    {
        Cow::Borrowed(&desired.routes)
    } else {
        let mut owned = desired.routes.clone();
        owned.sort_by_key(route_key);
        // Keep last entry for duplicate keys (matching BTreeMap::insert).
        let mut deduped: Vec<Route> = Vec::with_capacity(owned.len());
        for route in owned {
            if deduped
                .last()
                .is_some_and(|prev| route_key(prev) == route_key(&route))
            {
                *deduped.last_mut().expect("non-empty") = route;
            } else {
                deduped.push(route);
            }
        }
        Cow::Owned(deduped)
    };

    let mut puts: Vec<Route> = Vec::new();
    let mut deletes: Vec<Route> = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;

    while i < obs.len() && j < des.len() {
        let ko = route_key(obs[i]);
        let mut group_end = i + 1;
        while group_end < obs.len() && route_key(obs[group_end]) == ko {
            group_end += 1;
        }
        let kd = route_key(&des[j]);
        match ko.cmp(&kd) {
            std::cmp::Ordering::Less => {
                for &route in &obs[i..group_end] {
                    deletes.push(*route);
                }
                i = group_end;
            }
            std::cmp::Ordering::Greater => {
                puts.push(des[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                let group = &obs[i..group_end];
                let wanted = des[j].verdict;
                let present = group.iter().any(|route| route.verdict == wanted);
                if !present {
                    puts.push(des[j]);
                }
                for &route in group {
                    if route.verdict == wanted {
                        continue;
                    }
                    // A lone stale route is replaced in place by the put above.
                    // Only surplus ones, which the kernel would keep beside it,
                    // are deleted.
                    if group.len() == 1 {
                        continue;
                    }
                    deletes.push(*route);
                }
                i = group_end;
                j += 1;
            }
        }
    }
    while i < obs.len() {
        deletes.push(*obs[i]);
        i += 1;
    }
    while j < des.len() {
        puts.push(des[j]);
        j += 1;
    }

    if puts.is_empty() && deletes.is_empty() {
        return Vec::new();
    }
    // Stable: within a rank the canonical key order is preserved.
    puts.sort_by_key(|route| rank(route.verdict));
    deletes.sort_by_key(|route| std::cmp::Reverse(rank(route.verdict)));
    let mut ops = Vec::with_capacity(puts.len() + deletes.len());
    ops.extend(puts.into_iter().map(Op::PutRoute));
    ops.extend(deletes.into_iter().map(Op::DelRoute));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANCHOR_IF: u32 = 77;
    /// A port that is not a name lookup.
    const HTTPS: u16 = 443;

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
        let set: BTreeSet<u32> = uids.iter().copied().collect();
        Policy {
            uid_ranges: uid_ranges(&set),
            ..Policy::default()
        }
    }

    /// The answer the traffic table gives for exactly `dst`.
    fn answer_of(plan: &Plan, dst: Prefix) -> Option<Verdict> {
        plan.routes
            .iter()
            .find(|route| route.table == TABLE && route.dst == dst && route.metric == ANSWER_METRIC)
            .map(|route| route.verdict)
    }

    /// Whether the traffic table has a floor under exactly `dst`.
    fn floored(plan: &Plan, dst: Prefix) -> bool {
        plan.routes.iter().any(|route| {
            route.table == TABLE
                && route.dst == dst
                && route.metric == FLOOR_METRIC
                && route.verdict == Verdict::Unreachable
        })
    }

    /// The routes of one table, by what they answer.
    fn count(plan: &Plan, table: u32, wanted: fn(&Verdict) -> bool) -> usize {
        plan.routes
            .iter()
            .filter(|route| route.table == table && wanted(&route.verdict))
            .count()
    }

    fn is_throw(verdict: &Verdict) -> bool {
        *verdict == Verdict::Throw
    }

    fn is_local(verdict: &Verdict) -> bool {
        matches!(verdict, Verdict::Local { .. })
    }

    fn is_floor(verdict: &Verdict) -> bool {
        *verdict == Verdict::Unreachable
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
    fn one_range_is_eight_rules_and_they_name_only_tcp_and_udp() {
        let plan = plan(&policy(&[10_100, 10_101]), &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(plan.rules.len(), 8);
        for rule in &plan.rules {
            assert_eq!(
                rule.uids,
                Some(UidRange {
                    first: 10_100,
                    last: 10_101
                })
            );
            assert!(matches!(rule.transport, Some(TCP | UDP)));
            // Each rule is one of the two questions, whole.
            match rule.dport {
                Some(port) => {
                    assert_eq!(port, PortRange::only(DNS_PORT));
                    assert_eq!(
                        (rule.priority, rule.table),
                        (LOOKUP_RULE_PRIORITY, LOOKUP_TABLE)
                    );
                }
                None => assert_eq!((rule.priority, rule.table), (RULE_PRIORITY, TABLE)),
            }
        }
        // ICMP stays out by construction: no rule can match it.
        assert!(plan.rules.iter().all(|rule| rule.transport.is_some()));
        // A lookup is asked about before traffic is.
        const { assert!(LOOKUP_RULE_PRIORITY < RULE_PRIORITY) };
    }

    #[test]
    fn blacklist_mode_throws_the_lists_and_delivers_the_default() {
        let mut policy = policy(&[10_100]);
        policy.cidrs_v4 = vec![v4("100.64.0.0/10")];
        policy.cidrs_v6 = vec![v6("2001:db8:aaaa::/48")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));

        assert_eq!(
            answer_of(&plan, Prefix::V4(v4("100.64.0.0/10"))),
            Some(Verdict::Throw)
        );
        assert_eq!(
            answer_of(&plan, Prefix::V6(v6("2001:db8:aaaa::/48"))),
            Some(Verdict::Throw)
        );
        // The reserved set is present whatever the user wrote.
        for reserved in ["127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"] {
            assert_eq!(
                answer_of(&plan, Prefix::V4(v4(reserved))),
                Some(Verdict::Throw),
                "{reserved}"
            );
        }
        assert_eq!(
            answer_of(&plan, Prefix::V6(v6("ff00::/8"))),
            Some(Verdict::Throw)
        );
        assert_eq!(
            answer_of(&plan, Prefix::default_of(Family::V4)),
            Some(Verdict::Local {
                dev: ANCHOR_IF,
                source: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))),
            })
        );
        assert_eq!(
            answer_of(&plan, Prefix::default_of(Family::V6)),
            Some(Verdict::Local {
                dev: ANCHOR_IF,
                source: Some("2001:db8:1::5".parse().unwrap()),
            })
        );
        // What is proxied has a floor under it; what is direct has none.
        assert!(floored(&plan, Prefix::default_of(Family::V4)));
        assert!(floored(&plan, Prefix::default_of(Family::V6)));
        assert_eq!(count(&plan, TABLE, is_floor), 2);
        assert!(!floored(&plan, Prefix::V4(v4("100.64.0.0/10"))));
    }

    #[test]
    fn private_space_is_the_configuration_s_to_decide() {
        // Nothing about a private address makes it undeliverable to a proxy,
        // so it is not reserved: unlisted, it goes where everything goes.
        let unlisted = plan(&policy(&[10_100]), &dual_stack(), Some(ANCHOR_IF)).observed();
        for private in ["10.1.2.3", "172.20.0.9", "192.168.1.50", "fd12:3456::7"] {
            assert_eq!(
                unlisted.outcome(10_100, TCP, HTTPS, private.parse().unwrap()),
                Outcome::Captured,
                "{private}"
            );
        }
        // Listed, it is direct, like any other listed destination.
        let mut lan_direct = policy(&[10_100]);
        lan_direct.cidrs_v4 = vec![v4("10.0.0.0/8"), v4("172.16.0.0/12"), v4("192.168.0.0/16")];
        lan_direct.cidrs_v6 = vec![v6("fc00::/7")];
        let listed = plan(&lan_direct, &dual_stack(), Some(ANCHOR_IF)).observed();
        for private in ["10.1.2.3", "172.20.0.9", "192.168.1.50", "fd12:3456::7"] {
            assert_eq!(
                listed.outcome(10_100, TCP, HTTPS, private.parse().unwrap()),
                Outcome::Direct,
                "{private}"
            );
        }
    }

    #[test]
    fn a_name_lookup_enters_the_engine_wherever_it_is_addressed() {
        // The resolver is the router, and the router is on a prefix the
        // configuration sends direct.
        let mut policy = policy(&[10_100]);
        policy.cidrs_v4 = vec![v4("192.168.0.0/16"), v4("203.0.113.0/24")];
        policy.cidrs_v6 = vec![v6("fc00::/7")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        let kernel = plan.observed();

        for resolver in ["192.168.1.1", "203.0.113.53", "8.8.8.8", "fd00::1"] {
            let resolver: IpAddr = resolver.parse().unwrap();
            for transport in [UDP, TCP] {
                assert_eq!(
                    kernel.outcome(10_100, transport, DNS_PORT, resolver),
                    Outcome::Captured,
                    "a lookup sent to {resolver}"
                );
            }
        }
        // Anything else sent to the same listed addresses is direct.
        for listed in ["192.168.1.1", "203.0.113.53", "fd00::1"] {
            assert_eq!(
                kernel.outcome(10_100, TCP, HTTPS, listed.parse().unwrap()),
                Outcome::Direct,
                "{listed}"
            );
        }
        // Nobody else's lookups are touched, and what cannot be delivered to
        // a proxy is not delivered to one for being a lookup.
        assert_eq!(
            kernel.outcome(10_101, UDP, DNS_PORT, "192.168.1.1".parse().unwrap()),
            Outcome::Direct
        );
        for undeliverable in ["127.0.0.53", "169.254.1.1", "fe80::1", "::1"] {
            assert_eq!(
                kernel.outcome(10_100, UDP, DNS_PORT, undeliverable.parse().unwrap()),
                Outcome::Direct,
                "{undeliverable}"
            );
        }

        // The lookup table knows nothing of the user's list: the reserved
        // set, and everything else to the proxy.
        assert_eq!(
            count(&plan, LOOKUP_TABLE, is_throw),
            reserved_v4().len() + reserved_v6().len()
        );
        assert_eq!(count(&plan, LOOKUP_TABLE, is_local), 2);
        assert_eq!(count(&plan, LOOKUP_TABLE, is_floor), 2);
    }

    #[test]
    fn a_name_lookup_obeys_the_same_floor_and_the_same_switches() {
        let mut policy = policy(&[10_100]);
        policy.cidr_mode = ListMode::Whitelist;
        policy.cidrs_v4 = vec![v4("198.18.0.0/15")];
        let resolver: IpAddr = "192.168.1.1".parse().unwrap();

        // Whitelist: the resolver is not listed, and the lookup still enters.
        let armed = plan(&policy, &dual_stack(), Some(ANCHOR_IF)).observed();
        assert_eq!(
            armed.outcome(10_100, UDP, DNS_PORT, resolver),
            Outcome::Captured
        );
        assert_eq!(armed.outcome(10_100, TCP, HTTPS, resolver), Outcome::Direct);
        // Without the anchor it has no route, like anything sent to the proxy.
        let bare = plan(&policy, &dual_stack(), None).observed();
        assert_eq!(
            bare.outcome(10_100, UDP, DNS_PORT, resolver),
            Outcome::Blocked
        );
        // `[capture]` off for this network is direct for lookups too.
        policy.capture.wifi = false;
        let off = plan(&policy, &dual_stack(), Some(ANCHOR_IF)).observed();
        assert_eq!(
            off.outcome(10_100, UDP, DNS_PORT, resolver),
            Outcome::Direct
        );
    }

    #[test]
    fn whitelist_mode_delivers_only_the_list_and_never_inside_the_reserved_set() {
        let mut policy = policy(&[10_100]);
        policy.cidr_mode = ListMode::Whitelist;
        policy.cidrs_v4 = vec![
            v4("203.0.113.0/24"),
            // Inside 127/8: would out-match the reserved throw.
            v4("127.9.0.0/16"),
            // Equal to a reserved prefix.
            v4("169.254.0.0/16"),
            // Contains reserved prefixes: allowed, the longer throws win.
            v4("0.0.0.0/1"),
        ];
        policy.cidrs_v6 = vec![v6("2001:db8:aaaa::/48"), v6("fe80:1::/32")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));

        let local = |dst| matches!(answer_of(&plan, dst), Some(Verdict::Local { .. }));
        for listed in [
            Prefix::V4(v4("203.0.113.0/24")),
            Prefix::V4(v4("0.0.0.0/1")),
            Prefix::V6(v6("2001:db8:aaaa::/48")),
        ] {
            assert!(local(listed), "{listed}");
            assert!(floored(&plan, listed), "{listed}");
        }
        for left_out in [
            Prefix::V4(v4("127.9.0.0/16")),
            Prefix::V6(v6("fe80:1::/32")),
        ] {
            assert_eq!(answer_of(&plan, left_out), None, "{left_out}");
            assert!(!floored(&plan, left_out), "{left_out}");
        }
        assert_eq!(
            answer_of(&plan, Prefix::V4(v4("169.254.0.0/16"))),
            Some(Verdict::Throw)
        );
        assert!(!floored(&plan, Prefix::V4(v4("169.254.0.0/16"))));
        // Nothing else is proxied, so nothing else has a floor.
        for family in Family::ALL {
            assert_eq!(answer_of(&plan, Prefix::default_of(family)), None);
            assert!(!floored(&plan, Prefix::default_of(family)));
        }
    }

    #[test]
    fn without_the_anchor_the_floor_answers() {
        let policy = policy(&[10_100]);
        let armed = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        let bare = plan(&policy, &dual_stack(), None);
        assert_eq!(bare.rules, armed.rules);
        for table in [TABLE, LOOKUP_TABLE] {
            assert_eq!(
                count(&bare, table, is_throw),
                count(&armed, table, is_throw)
            );
            assert_eq!(
                count(&bare, table, is_floor),
                count(&armed, table, is_floor)
            );
            assert_eq!(count(&bare, table, is_local), 0);
            assert_eq!(count(&armed, table, is_local), 2);
        }
        assert!(!bare.captures(Family::V4) && !bare.captures(Family::V6));
        assert!(armed.captures(Family::V4) && armed.captures(Family::V6));

        // What the anchor going away leaves behind is exactly this state:
        // the kernel removes the routes that hang on it and nothing else.
        let mut orphaned = armed.observed();
        orphaned.routes.retain(|route| !is_local(&route.verdict));
        let mut expected = bare.observed();
        orphaned.routes.sort();
        expected.routes.sort();
        assert_eq!(orphaned, expected);

        let public = "198.51.100.9".parse().unwrap();
        assert_eq!(
            orphaned.outcome(10_100, TCP, HTTPS, public),
            Outcome::Blocked
        );
        assert_eq!(
            orphaned.outcome(10_100, UDP, DNS_PORT, public),
            Outcome::Blocked
        );
        assert_eq!(
            orphaned.outcome(10_100, UDP, HTTPS, "2001:db8:9::1".parse().unwrap()),
            Outcome::Blocked
        );
        // Direct by configuration stays direct: reserved, and not selected.
        assert_eq!(
            orphaned.outcome(10_100, TCP, HTTPS, "127.0.0.1".parse().unwrap()),
            Outcome::Direct
        );
        assert_eq!(
            orphaned.outcome(10_101, TCP, HTTPS, public),
            Outcome::Direct
        );
    }

    #[test]
    fn a_family_without_a_source_has_no_capture_route_and_no_way_out() {
        let network = Network {
            v4: Some(uplink4(EgressClass::Cellular)),
            v6: None,
        };
        let plan = plan(&policy(&[10_100]), &network, Some(ANCHOR_IF));
        assert!(plan.captures(Family::V4));
        assert!(!plan.captures(Family::V6));
        assert!(floored(&plan, Prefix::default_of(Family::V6)));
        let kernel = plan.observed();
        assert_eq!(
            kernel.outcome(10_100, TCP, HTTPS, "2001:db8:9::1".parse().unwrap()),
            Outcome::Blocked
        );
        assert_eq!(
            kernel.outcome(10_100, TCP, HTTPS, "198.51.100.9".parse().unwrap()),
            Outcome::Captured
        );
    }

    #[test]
    fn capture_roles_gate_each_family_by_its_own_uplink_class() {
        let mut policy = policy(&[10_100]);
        policy.capture = CaptureConfig {
            wifi: false,
            cellular: true,
        };
        // Off by configuration is direct: no capture route and no floor, in
        // either table.
        let on_wifi = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        for table in [TABLE, LOOKUP_TABLE] {
            assert_eq!(
                count(&on_wifi, table, is_local) + count(&on_wifi, table, is_floor),
                0
            );
        }
        assert_eq!(
            on_wifi
                .observed()
                .outcome(10_100, TCP, HTTPS, "198.51.100.9".parse().unwrap()),
            Outcome::Direct
        );

        let on_cellular = Network {
            v4: Some(uplink4(EgressClass::Cellular)),
            v6: Some(uplink6(EgressClass::Cellular)),
        };
        let plan_cellular = plan(&policy, &on_cellular, Some(ANCHOR_IF));
        assert!(plan_cellular.captures(Family::V4) && plan_cellular.captures(Family::V6));

        // Each family is judged by its own uplink.
        let mixed = Network {
            v4: Some(uplink4(EgressClass::Wifi)),
            v6: Some(uplink6(EgressClass::Cellular)),
        };
        let plan_mixed = plan(&policy, &mixed, Some(ANCHOR_IF));
        assert!(!plan_mixed.captures(Family::V4) && plan_mixed.captures(Family::V6));
        assert!(!floored(&plan_mixed, Prefix::default_of(Family::V4)));
        assert!(floored(&plan_mixed, Prefix::default_of(Family::V6)));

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
    fn single_stack_excluded_uplink_leaves_missing_family_unfloored_while_offline_stays_floored() {
        let mut policy = policy(&[10_100]);
        policy.capture = CaptureConfig {
            wifi: false,
            cellular: true,
        };

        // IPv4-only Wi-Fi with wifi=false: every present uplink is excluded,
        // so neither IPv4 nor the absent IPv6 family gets a floor.
        let v4_only_wifi = Network {
            v4: Some(uplink4(EgressClass::Wifi)),
            v6: None,
        };
        assert!(v4_only_wifi.all_uplinks_excluded(policy.capture));
        let plan_wifi = plan(&policy, &v4_only_wifi, Some(ANCHOR_IF));
        for table in [TABLE, LOOKUP_TABLE] {
            assert_eq!(
                count(&plan_wifi, table, is_local) + count(&plan_wifi, table, is_floor),
                0
            );
        }
        assert_eq!(
            plan_wifi
                .observed()
                .outcome(10_100, TCP, HTTPS, "2001:db8:9::1".parse().unwrap()),
            Outcome::Direct
        );

        // Truly offline (no uplink in either family): still fail-closed on both.
        let offline = Network::default();
        assert!(!offline.all_uplinks_excluded(policy.capture));
        let plan_offline = plan(&policy, &offline, Some(ANCHOR_IF));
        assert!(floored(&plan_offline, Prefix::default_of(Family::V4)));
        assert!(floored(&plan_offline, Prefix::default_of(Family::V6)));
    }

    #[test]
    fn direct_wins_where_a_destination_is_listed_both_ways() {
        // Listing the default route as direct means: proxy nothing in that
        // family.
        let mut policy = policy(&[10_100]);
        policy.cidrs_v4 = vec![v4("0.0.0.0/0")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(
            answer_of(&plan, Prefix::default_of(Family::V4)),
            Some(Verdict::Throw)
        );
        assert!(!floored(&plan, Prefix::default_of(Family::V4)));
        assert!(plan.routes.iter().all(|route| {
            route.table != TABLE || route.dst.family() != Family::V4 || is_throw(&route.verdict)
        }));
        assert!(matches!(
            answer_of(&plan, Prefix::default_of(Family::V6)),
            Some(Verdict::Local { .. })
        ));
    }

    #[test]
    fn the_outcome_is_the_longest_prefix_in_the_table_a_matching_rule_names() {
        let mut policy = policy(&[10_100]);
        policy.cidrs_v4 = vec![v4("203.0.113.0/24")];
        let kernel = plan(&policy, &dual_stack(), Some(ANCHOR_IF)).observed();
        let public = "198.51.100.9".parse().unwrap();
        assert_eq!(
            kernel.outcome(10_100, TCP, HTTPS, public),
            Outcome::Captured
        );
        assert_eq!(
            kernel.outcome(10_100, UDP, HTTPS, public),
            Outcome::Captured
        );
        assert!(kernel.admits(10_100, TCP, HTTPS, "2001:db8:9::1".parse().unwrap()));
        // Another UID, another protocol, a listed or a reserved destination.
        for (uid, transport, destination) in [
            (10_101, TCP, "198.51.100.9"),
            (10_100, 1, "198.51.100.9"),
            (10_100, TCP, "203.0.113.7"),
            (10_100, TCP, "127.0.0.1"),
            (10_100, UDP, "ff02::fb"),
        ] {
            assert_eq!(
                kernel.outcome(uid, transport, HTTPS, destination.parse().unwrap()),
                Outcome::Direct,
                "uid {uid} proto {transport} to {destination}"
            );
        }
        // The lower metric answers while it is there, whatever the order the
        // kernel reports the two routes in.
        let mut reversed = kernel.clone();
        reversed.routes.reverse();
        assert_eq!(
            reversed.outcome(10_100, TCP, HTTPS, public),
            Outcome::Captured
        );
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
        let mut old = policy(&[10_100, 10_150]);
        old.cidrs_v4 = vec![v4("100.64.0.0/10")];
        let before = plan(&old, &dual_stack(), Some(ANCHOR_IF));
        let mut next = policy(&[10_150, 10_200]);
        next.cidr_mode = ListMode::Whitelist;
        next.cidrs_v4 = vec![v4("203.0.113.0/24")];
        let after = plan(&next, &dual_stack(), Some(ANCHOR_IF));

        let uid_of = |rule: &Rule| rule.uids.unwrap().first;
        let movement = |op: &Op| match op {
            Op::DelRule(rule) if uid_of(rule) == 10_100 => 0,
            Op::PutRoute(route) if is_throw(&route.verdict) => 1,
            Op::PutRoute(route) if is_local(&route.verdict) => 2,
            Op::PutRoute(route) if is_floor(&route.verdict) => 3,
            Op::DelRoute(route) if is_floor(&route.verdict) => 4,
            Op::DelRoute(route) if is_local(&route.verdict) => 5,
            Op::DelRoute(route) if is_throw(&route.verdict) => 6,
            Op::AddRule(rule) if uid_of(rule) == 10_200 => 7,
            other => panic!("unexpected write {other:?}"),
        };
        let ops = transition(&before.observed(), &after);
        let order: Vec<u8> = ops.iter().map(movement).collect();
        assert!(order.windows(2).all(|pair| pair[0] <= pair[1]), "{order:?}");
        // The UID that stays is never written at all.
        assert_eq!(order.iter().filter(|stage| **stage == 0).count(), 8);
        assert_eq!(order.iter().filter(|stage| **stage == 7).count(), 8);
        for stage in 2..=6 {
            assert!(order.contains(&stage), "stage {stage} in {order:?}");
        }
        // The lookup table is not the user's list's to change.
        assert!(ops.iter().all(|op| match op {
            Op::PutRoute(route) | Op::DelRoute(route) => route.table == TABLE,
            Op::AddRule(_) | Op::DelRule(_) => true,
        }));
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
        assert_eq!(ops.len(), 24);
        assert!(ops[..16].iter().all(|op| matches!(op, Op::AddRule(_))));
        assert!(ops[16..].iter().all(|op| matches!(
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
        let traffic = |range| selection_rule(Family::V4, TCP, Question::Traffic, range);
        let rules =
            |ranges: &[UidRange]| -> Vec<Rule> { ranges.iter().copied().map(traffic).collect() };
        // Overlapping, adjacent and unsorted rules normalise to one cover.
        let messy = rules(&[range(20, 30), range(5, 9), range(10, 12), range(25, 40)]);
        assert_eq!(
            selected(messy.iter(), Family::V4, TCP, Question::Traffic),
            vec![range(5, 12), range(20, 40)]
        );
        // Another transport, family, question, priority or table selects
        // nothing here.
        assert!(selected(messy.iter(), Family::V4, UDP, Question::Traffic).is_empty());
        assert!(selected(messy.iter(), Family::V6, TCP, Question::Traffic).is_empty());
        assert!(selected(messy.iter(), Family::V4, TCP, Question::Lookup).is_empty());
        let mut elsewhere = traffic(range(1, 2));
        elsewhere.table = TABLE + 7;
        assert!(selected([elsewhere].iter(), Family::V4, TCP, Question::Traffic).is_empty());
        let unbounded = Rule {
            uids: None,
            ..traffic(range(1, 2))
        };
        assert!(selected([unbounded].iter(), Family::V4, TCP, Question::Traffic).is_empty());
        // A traffic rule that somebody narrowed to a port is neither question.
        let narrowed = Rule {
            dport: Some(PortRange::only(HTTPS)),
            ..traffic(range(1, 2))
        };
        assert!(selected([narrowed].iter(), Family::V4, TCP, Question::Traffic).is_empty());
        assert!(selected([narrowed].iter(), Family::V4, TCP, Question::Lookup).is_empty());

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
    fn a_changed_source_is_one_atomic_replace_in_each_table() {
        let policy = policy(&[10_100]);
        let before = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        let mut moved = dual_stack();
        moved.v4.as_mut().unwrap().source = Ipv4Addr::new(10, 77, 0, 9);
        let after = plan(&policy, &moved, Some(ANCHOR_IF));
        let replaced = |table| {
            Op::PutRoute(Route {
                table,
                dst: Prefix::default_of(Family::V4),
                metric: ANSWER_METRIC,
                verdict: Verdict::Local {
                    dev: ANCHOR_IF,
                    source: Some(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 9))),
                },
            })
        };
        assert_eq!(
            transition(&before.observed(), &after),
            vec![replaced(TABLE), replaced(LOOKUP_TABLE)]
        );
    }

    #[test]
    fn losing_the_anchor_withdraws_the_capture_routes_and_leaves_the_floor() {
        let policy = policy(&[10_100]);
        let armed = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        let bare = plan(&policy, &dual_stack(), None);
        let ops = transition(&armed.observed(), &bare);
        assert_eq!(ops.len(), 4);
        assert!(ops.iter().all(|op| matches!(
            op,
            Op::DelRoute(Route {
                verdict: Verdict::Local { .. },
                ..
            })
        )));
        // And back: only the capture routes are written.
        let ops = transition(&bare.observed(), &armed);
        assert_eq!(ops.len(), 4);
        assert!(ops.iter().all(|op| matches!(
            op,
            Op::PutRoute(Route {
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
            dport: None,
        };
        let stray_route = Route {
            table: 31_337,
            dst: Prefix::V4(v4("198.18.0.0/15")),
            metric: 0,
            verdict: Verdict::Other(1),
        };
        let wanted = plan(&policy(&[10_100]), &dual_stack(), Some(ANCHOR_IF));
        let mut observed = wanted.observed();
        observed.rules.push(stray_rule);
        // The kernel permits the same rule twice; one copy is surplus.
        let duplicate = *wanted.rules.iter().next().unwrap();
        observed.rules.push(duplicate);
        observed.routes.push(stray_route);
        // A second answer of the same rank for a planned destination.
        let surplus = Route {
            table: TABLE,
            dst: Prefix::default_of(Family::V4),
            metric: ANSWER_METRIC,
            verdict: Verdict::Other(7),
        };
        observed.routes.push(surplus);
        // What a build that wrote no metric left behind: the same answer at
        // another rank.
        let unranked = Route {
            table: TABLE,
            dst: Prefix::V4(v4("127.0.0.0/8")),
            metric: 0,
            verdict: Verdict::Throw,
        };
        observed.routes.push(unranked);
        // And what a build that reserved private space left: a throw this
        // configuration does not ask for.
        let once_reserved = Route {
            table: TABLE,
            dst: Prefix::V4(v4("192.168.0.0/16")),
            metric: ANSWER_METRIC,
            verdict: Verdict::Throw,
        };
        observed.routes.push(once_reserved);

        let ops = transition(&observed, &wanted);
        assert_eq!(
            ops,
            vec![
                Op::DelRule(stray_rule),
                Op::DelRule(duplicate),
                Op::DelRoute(surplus),
                Op::DelRoute(stray_route),
                Op::DelRoute(unranked),
                Op::DelRoute(once_reserved),
            ]
        );
        assert!(transition(&observed, &Plan::default())
            .iter()
            .all(|op| matches!(op, Op::DelRule(_) | Op::DelRoute(_))));
    }

    // ------------------------------------------------------------------
    // `Observed::outcome` is the kernel's lookup restricted to Flux's
    // objects. With the effect of each write modelled below, the one claim
    // `transition` makes about intermediate states can be checked by
    // enumeration.

    /// What one write does to the kernel's state.
    fn apply(kernel: &mut Observed, op: Op) {
        match op {
            Op::PutRoute(route) => {
                // NLM_F_REPLACE: one route per destination and metric.
                kernel.routes.retain(|have| {
                    (have.table, have.dst, have.metric) != (route.table, route.dst, route.metric)
                });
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

    /// A state a daemon can be in: any selection, either direction of the
    /// list, an uplink that is there, gone, or switched off by `[capture]`,
    /// and an anchor that is held or not.
    fn random_state(rng: &mut Rng) -> (Policy, Network, Option<u32>) {
        let mut policy = Policy::default();
        let mut uids = BTreeSet::new();
        for uid in 10_000..10_006 {
            if rng.below(2) == 0 {
                uids.insert(uid);
            }
        }
        policy.uid_ranges = uid_ranges(&uids);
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

    /// Destinations inside and around the corner the prefixes live in, one
    /// far away, and one the reserved set answers.
    fn probes() -> Vec<Ipv4Addr> {
        (0..16)
            .map(|host| Ipv4Addr::new(203, 0, 113, host))
            .chain([Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(127, 1, 2, 3)])
            .collect()
    }

    /// Every flow the properties are checked over: six UIDs, both transports,
    /// both questions, every probe destination.
    fn flows() -> Vec<(u32, u8, u16, IpAddr)> {
        let destinations = probes();
        let mut flows = Vec::new();
        for uid in 10_000..10_006 {
            for transport in [TCP, UDP] {
                for port in [DNS_PORT, HTTPS] {
                    for &dst in &destinations {
                        flows.push((uid, transport, port, IpAddr::V4(dst)));
                    }
                }
            }
        }
        flows
    }

    fn outcomes(kernel: &Observed, flows: &[(u32, u8, u16, IpAddr)]) -> Vec<Outcome> {
        flows
            .iter()
            .map(|&(uid, transport, port, dst)| kernel.outcome(uid, transport, port, dst))
            .collect()
    }

    #[test]
    fn no_write_ever_gives_a_flow_a_third_outcome() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let flows = flows();
        let mut seen = [0usize; 3];
        for case in 0..2_000 {
            let (old_policy, old_network, old_anchor) = random_state(&mut rng);
            let (new_policy, new_network, new_anchor) = random_state(&mut rng);
            let old = plan(&old_policy, &old_network, old_anchor);
            let new = plan(&new_policy, &new_network, new_anchor);
            let before = old.observed();
            let after = new.observed();

            let (was, will) = (outcomes(&before, &flows), outcomes(&after, &flows));
            for outcome in &was {
                seen[*outcome as usize] += 1;
            }

            let mut kernel = before.clone();
            for (step, op) in transition(&before, &new).into_iter().enumerate() {
                apply(&mut kernel, op);
                for (index, now) in outcomes(&kernel, &flows).into_iter().enumerate() {
                    assert!(
                        now == was[index] || now == will[index],
                        "case {case} step {step}: {:?} was {:?}, will be {:?}, is {now:?} after {op:?}",
                        flows[index],
                        was[index],
                        will[index]
                    );
                }
            }
            assert!(settled(&kernel, &new), "case {case} did not reach the plan");
        }
        // The property is only worth what the states it ran over are: each
        // of the three outcomes must have been a starting point.
        assert!(seen.iter().all(|count| *count > 10_000), "{seen:?}");
    }

    #[test]
    fn reaching_the_plan_from_nothing_never_overshoots_it() {
        // From an empty kernel, a flow at an intermediate step is direct, as
        // it was, or already what the finished plan says. In particular no
        // destination the configuration sends direct is ever delivered or
        // refused because its throw had not been written yet.
        let mut rng = Rng(0x0123_4567_89ab_cdef);
        let flows = flows();
        for _ in 0..600 {
            let (policy, network, anchor) = random_state(&mut rng);
            let wanted = plan(&policy, &network, anchor);
            let done = outcomes(&wanted.observed(), &flows);
            let mut kernel = Observed::default();
            for op in transition(&Observed::default(), &wanted) {
                apply(&mut kernel, op);
                for (index, now) in outcomes(&kernel, &flows).into_iter().enumerate() {
                    assert!(
                        now == Outcome::Direct || now == done[index],
                        "{:?} is {now:?} before the plan says so",
                        flows[index]
                    );
                }
            }
            assert!(settled(&kernel, &wanted));
        }
    }

    #[test]
    fn what_both_states_send_to_the_proxy_never_goes_direct_in_between() {
        // The consequence the product sentence rests on, stated on its own:
        // editing a policy that is in force opens no window in which a flow
        // that is proxied or held before and after the edit leaves directly.
        let mut rng = Rng(0x5eed_f100_d000_0001);
        let flows = flows();
        let mut exercised = 0usize;
        for _ in 0..2_000 {
            let (old_policy, old_network, old_anchor) = random_state(&mut rng);
            let (new_policy, new_network, new_anchor) = random_state(&mut rng);
            let before = plan(&old_policy, &old_network, old_anchor).observed();
            let new = plan(&new_policy, &new_network, new_anchor);
            let (was, will) = (outcomes(&before, &flows), outcomes(&new.observed(), &flows));
            let held: Vec<usize> = (0..flows.len())
                .filter(|&index| was[index] != Outcome::Direct && will[index] != Outcome::Direct)
                .collect();
            exercised += held.len();
            let mut kernel = before.clone();
            for op in transition(&before, &new) {
                apply(&mut kernel, op);
                let now = outcomes(&kernel, &flows);
                for &index in &held {
                    assert_ne!(
                        now[index],
                        Outcome::Direct,
                        "{:?} left directly after {op:?}",
                        flows[index]
                    );
                }
            }
        }
        assert!(exercised > 10_000, "{exercised}");
    }

    #[test]
    fn multi_user_range_subtraction_and_root_exclusion_hold_in_plan() {
        let base = vec![
            UidRange::user_app_range(0).unwrap(),
            UidRange::user_app_range(95).unwrap(),
            // Even if a caller injects UID 0 directly, plan() strips it.
            UidRange { first: 0, last: 0 },
        ];
        let excluded = BTreeSet::from([10_178u32, 9_510_178]);
        let policy = Policy {
            uid_ranges: UidRange::subtract(&base, &excluded),
            ..Policy::default()
        };
        assert_eq!(policy.uid_range_count(), 4);
        assert_eq!(policy.selected_uid_count(), 19_998);

        let planned = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        // 4 ranges * 8 rules/range = 32 rules total (16/family).
        assert_eq!(planned.rules.len(), 32);
        let kernel = planned.observed();
        let public: IpAddr = "198.51.100.9".parse().unwrap();

        // Root and system UIDs are never captured.
        assert_eq!(kernel.outcome(0, TCP, HTTPS, public), Outcome::Direct);
        assert_eq!(kernel.outcome(1000, TCP, HTTPS, public), Outcome::Direct);
        // Excluded captive-portal UIDs in both users are Direct.
        assert_eq!(kernel.outcome(10_178, TCP, HTTPS, public), Outcome::Direct);
        assert_eq!(
            kernel.outcome(9_510_178, TCP, HTTPS, public),
            Outcome::Direct
        );
        // Adjacent UIDs in both user 0 and user 95 (Samsung Dual) are Captured.
        for uid in [
            10_000, 10_177, 10_179, 19_999, 9_510_000, 9_510_177, 9_510_179, 9_519_999,
        ] {
            assert_eq!(
                kernel.outcome(uid, TCP, HTTPS, public),
                Outcome::Captured,
                "uid {uid}"
            );
            assert_eq!(
                kernel.outcome(uid, UDP, DNS_PORT, "192.168.1.1".parse().unwrap()),
                Outcome::Captured,
                "dns uid {uid}"
            );
        }
    }

    #[test]
    fn union_uid_count_merges_overlapping_and_disjoint_ranges() {
        let make = |family, priority, first, last| Rule {
            family,
            priority,
            table: TABLE,
            uids: Some(UidRange { first, last }),
            transport: Some(TCP),
            dport: None,
        };
        // Disjoint ranges + duplicated across families/priorities + overlapping.
        let rules = vec![
            make(Family::V4, RULE_PRIORITY, 10_000, 10_009),
            make(Family::V6, RULE_PRIORITY, 10_000, 10_009),
            make(Family::V4, LOOKUP_RULE_PRIORITY, 10_005, 10_014),
            make(Family::V4, RULE_PRIORITY, 10_100, 10_109),
            make(Family::V6, RULE_PRIORITY, 20_000, 20_000),
        ];
        // [10000..=10014] (15) + [10100..=10109] (10) + [20000..=20000] (1) = 26.
        assert_eq!(union_uid_count(&rules), 26);
        assert_eq!(union_uid_count(&[]), 0);
    }

    #[test]
    fn lookup_index_matches_observed_across_500_randomized_transitions() {
        let mut rng = Rng(0x5150_a57a_u64);
        let mut test_flows = flows();
        // Add unselected UID + dual-stack IPv6 probes (/0, /48, /64, /128, reserved).
        let v6_probes: [Ipv6Addr; 6] = [
            "2001:db8:aaaa::1".parse().unwrap(),
            "2001:db8:aaaa:1::1".parse().unwrap(),
            "2001:db8:bbbb::1".parse().unwrap(),
            "2001:db8:ffff::9".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "::1".parse().unwrap(),
        ];
        for uid in [0u32, 10_000, 10_003, 10_099] {
            for transport in [TCP, UDP] {
                for port in [DNS_PORT, HTTPS] {
                    for dst in v6_probes {
                        test_flows.push((uid, transport, port, IpAddr::V6(dst)));
                    }
                    test_flows.push((uid, transport, port, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
                }
            }
        }
        let v6_pool = [
            v6("2001:db8:aaaa::/48"),
            v6("2001:db8:aaaa:1::/64"),
            v6("2001:db8:bbbb::/48"),
            v6("2001:db8:ffff::9/128"),
        ];
        let make_dual_state = |rng: &mut Rng| {
            let (mut p, mut n, a) = random_state(rng);
            for cidr in v6_pool {
                if rng.below(3) == 0 {
                    p.cidrs_v6.push(cidr);
                }
            }
            if rng.below(2) == 0 {
                n.v6 = Some(uplink6(EgressClass::Wifi));
            }
            (p, n, a)
        };

        let mut compared = 0usize;
        let first_state = make_dual_state(&mut rng);
        let mut kernel = plan(&first_state.0, &first_state.1, first_state.2).observed();

        for trial in 0..500 {
            let next_state = make_dual_state(&mut rng);
            let desired = plan(&next_state.0, &next_state.1, next_state.2);
            let before_idx = kernel.index();
            let after_obs = desired.observed();
            let after_idx = desired.index();
            let ops = transition(&kernel, &desired);
            let possible_withdrawal = has_possible_withdrawal(&kernel, &desired, &ops);

            for &(uid, transport, port, dst) in &test_flows {
                let before_out = before_idx.outcome(uid, transport, port, dst);
                let after_out = after_idx.outcome(uid, transport, port, dst);
                assert_eq!(
                    before_out,
                    kernel.outcome(uid, transport, port, dst),
                    "trial {trial} before mismatch on ({uid}, {transport}, {port}, {dst})"
                );
                assert_eq!(
                    after_out,
                    after_obs.outcome(uid, transport, port, dst),
                    "trial {trial} after mismatch on ({uid}, {transport}, {port}, {dst})"
                );
                if !possible_withdrawal {
                    assert!(
                        !(before_out == Outcome::Captured && after_out != Outcome::Captured),
                        "trial {trial} has_possible_withdrawal false negative on ({uid}, {transport}, {port}, {dst})"
                    );
                }
                compared += 2;
            }

            let was: Vec<Outcome> = test_flows
                .iter()
                .map(|&(u, t, p, d)| before_idx.outcome(u, t, p, d))
                .collect();
            let will: Vec<Outcome> = test_flows
                .iter()
                .map(|&(u, t, p, d)| after_idx.outcome(u, t, p, d))
                .collect();

            for op in ops {
                apply(&mut kernel, op);
                let step_idx = kernel.index();
                for (i, &(uid, transport, port, dst)) in test_flows.iter().enumerate() {
                    let now = step_idx.outcome(uid, transport, port, dst);
                    assert_eq!(
                        now,
                        kernel.outcome(uid, transport, port, dst),
                        "trial {trial} step index mismatch after {op:?}"
                    );
                    assert!(
                        now == was[i] || now == will[i],
                        "trial {trial} third outcome {now:?} (was {:?}, will {:?}) after {op:?}",
                        was[i],
                        will[i]
                    );
                    compared += 1;
                }
            }
            let final_idx = kernel.index();
            for (i, &(uid, transport, port, dst)) in test_flows.iter().enumerate() {
                assert_eq!(
                    final_idx.outcome(uid, transport, port, dst),
                    will[i],
                    "trial {trial} incremental vs cold mismatch"
                );
            }
        }
        assert!(compared > 100_000, "{compared}");

        // Duplicate (table, dst, metric) last-wins tie-break & Verdict::Other parity.
        let mut weird = Observed::default();
        weird.rules.push(Rule {
            family: Family::V4,
            priority: RULE_PRIORITY,
            table: TABLE,
            uids: None, // wildcard UID
            transport: None,
            dport: None,
        });
        let p = Prefix::V4(v4("10.0.0.0/8"));
        weird.routes.push(Route {
            table: TABLE,
            dst: p,
            metric: 1,
            verdict: Verdict::Throw,
        });
        weird.routes.push(Route {
            table: TABLE,
            dst: p,
            metric: 1,
            verdict: Verdict::Other(99),
        });
        let idx = weird.index();
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert_eq!(
            idx.outcome(42_000, TCP, 443, ip),
            weird.outcome(42_000, TCP, 443, ip)
        );
        assert_eq!(idx.outcome(42_000, TCP, 443, ip), Outcome::Blocked);

        // Inverted UID ranges (`first > last`) match nothing and must never break
        // `partition_point` monotonicity in `LookupIndex` or inflate `union_uid_count`.
        let mut inverted = Observed::default();
        inverted.rules.push(Rule {
            family: Family::V4,
            priority: RULE_PRIORITY,
            table: TABLE,
            uids: Some(UidRange {
                first: 20_000,
                last: 10_000,
            }),
            transport: Some(TCP),
            dport: None,
        });
        inverted.rules.push(Rule {
            family: Family::V4,
            priority: RULE_PRIORITY,
            table: TABLE,
            uids: Some(UidRange {
                first: 10_500,
                last: 10_510,
            }),
            transport: Some(TCP),
            dport: None,
        });
        inverted.routes.push(Route {
            table: TABLE,
            dst: Prefix::default_of(Family::V4),
            metric: ANSWER_METRIC,
            verdict: Verdict::Local {
                dev: 7,
                source: None,
            },
        });
        assert_eq!(union_uid_count(&inverted.rules), 11);
        let inv_idx = inverted.index();
        for uid in [10_000, 10_505, 15_000, 20_000] {
            assert_eq!(
                inv_idx.outcome(uid, TCP, 443, ip),
                inverted.outcome(uid, TCP, 443, ip),
                "inverted range mismatch for uid {uid}"
            );
        }
        assert_eq!(inv_idx.outcome(10_505, TCP, 443, ip), Outcome::Captured);
        assert_eq!(inv_idx.outcome(15_000, TCP, 443, ip), Outcome::Direct);
    }

    #[test]
    fn plan_aggregates_cidrs_losslessly_in_blacklist_and_whitelist() {
        // Blacklist: 0/1 + 128/1 collapses to 0/0 Throw, removing dead default Local/Floor.
        let mut all_direct = policy(&[10_100]);
        all_direct.cidrs_v4 = vec![v4("0.0.0.0/1"), v4("128.0.0.0/1")];
        let p_all = plan(&all_direct, &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(
            answer_of(&p_all, Prefix::default_of(Family::V4)),
            Some(Verdict::Throw)
        );
        assert!(!floored(&p_all, Prefix::default_of(Family::V4)));
        assert!(p_all.routes.iter().all(|r| {
            r.table != TABLE || r.dst.family() != Family::V4 || r.verdict == Verdict::Throw
        }));

        // Blacklist: 16 contiguous /24s collapse into 1 /20 Throw route.
        let mut blk = policy(&[10_100]);
        blk.cidrs_v4 = (0..16u8)
            .map(|i| Ipv4Cidr::from_octets([100, 80, i, 0], 24).unwrap())
            .collect();
        let p_blk = plan(&blk, &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(
            answer_of(&p_blk, Prefix::V4(v4("100.80.0.0/20"))),
            Some(Verdict::Throw)
        );
        assert_eq!(
            p_blk
                .routes
                .iter()
                .filter(|r| r.table == TABLE && r.dst.len() == 24)
                .count(),
            0
        );

        // Whitelist: buddies surrounding LISTEN_V4 (198.51.100.1/32) aggregate to /30
        // (1 prefix = 2 routes) while LISTEN_V4's longer /32 Throw still wins.
        let mut wl = policy(&[10_100]);
        wl.cidr_mode = ListMode::Whitelist;
        wl.cidrs_v4 = vec![
            v4("198.51.100.0/32"),
            v4("198.51.100.1/32"),
            v4("198.51.100.2/31"),
        ];
        let p_wl = plan(&wl, &dual_stack(), Some(ANCHOR_IF));
        assert!(matches!(
            answer_of(&p_wl, Prefix::V4(v4("198.51.100.0/30"))),
            Some(Verdict::Local { .. })
        ));
        assert!(floored(&p_wl, Prefix::V4(v4("198.51.100.0/30"))));
        assert_eq!(
            answer_of(&p_wl, Prefix::V4(v4("198.51.100.1/32"))),
            Some(Verdict::Throw)
        );
        let idx = p_wl.index();
        for (ip, expected) in [
            ("198.51.100.0", Outcome::Captured),
            ("198.51.100.1", Outcome::Direct),
            ("198.51.100.2", Outcome::Captured),
            ("198.51.100.3", Outcome::Captured),
            ("198.51.100.4", Outcome::Direct),
        ] {
            assert_eq!(
                idx.outcome(10_100, TCP, HTTPS, ip.parse().unwrap()),
                expected,
                "{ip}"
            );
        }

        // Whitelist: buddies completely inside a reserved prefix merge and are dropped.
        let mut wl_res = policy(&[10_100]);
        wl_res.cidr_mode = ListMode::Whitelist;
        wl_res.cidrs_v4 = vec![v4("127.0.0.0/9"), v4("127.128.0.0/9")];
        wl_res.cidrs_v6 = vec![v6("::/128"), v6("::1/128")];
        let p_res = plan(&wl_res, &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(count(&p_res, TABLE, is_local), 0);
        assert_eq!(count(&p_res, TABLE, is_floor), 0);
    }

    #[test]
    fn has_possible_withdrawal_skips_range_growth_and_floor_only_teardown() {
        // Growing an adjacent UID range emits DelRule for the old shape, but zero UIDs leave.
        let before = plan(&policy(&[10_100, 10_101]), &dual_stack(), Some(ANCHOR_IF)).observed();
        let after_grow = plan(
            &policy(&[10_100, 10_101, 10_102]),
            &dual_stack(),
            Some(ANCHOR_IF),
        );
        let ops_grow = transition(&before, &after_grow);
        assert!(ops_grow.iter().any(|op| matches!(op, Op::DelRule(_))));
        assert!(
            !has_possible_withdrawal(&before, &after_grow, &ops_grow),
            "growing UID selection must not trigger unnecessary SOCK_DESTROY"
        );

        // Shrinking a UID range genuinely withdraws 10_101.
        let after_shrink = plan(&policy(&[10_100]), &dual_stack(), Some(ANCHOR_IF));
        let ops_shrink = transition(&before, &after_shrink);
        assert!(has_possible_withdrawal(&before, &after_shrink, &ops_shrink));

        // Floor-only state (no Local routes, e.g. post-crash teardown) admits nothing.
        let floor_only = plan(&policy(&[10_100]), &dual_stack(), None).observed();
        let empty = Plan::default();
        let ops_withdraw = transition(&floor_only, &empty);
        assert!(!ops_withdraw.is_empty());
        assert!(
            !has_possible_withdrawal(&floor_only, &empty, &ops_withdraw),
            "floor-only state with zero Local routes has no captured flows to reset"
        );

        // LPM shadowing (IPv4 & IPv6): adding a strictly more-specific Unreachable
        // route under a broader observed Local route withdraws capture for that
        // sub-prefix even when the new route has FLOOR_METRIC > ANSWER_METRIC,
        // whereas adding a floor on the same prefix or a disjoint prefix does not.
        for (broad_local, narrow_floor, disjoint_floor, sample_ip) in [
            (
                Prefix::default_of(Family::V4),
                Prefix::V4(v4("198.51.100.0/24")),
                Prefix::V4(v4("203.0.113.0/24")),
                IpAddr::V4("198.51.100.1".parse().unwrap()),
            ),
            (
                Prefix::default_of(Family::V6),
                Prefix::V6(v6("2001:db8:1::/48")),
                Prefix::V6(v6("2001:db8:2::/48")),
                IpAddr::V6("2001:db8:1::1".parse().unwrap()),
            ),
        ] {
            let family = broad_local.family();
            let rule = selection_rule(
                family,
                TCP,
                Question::Traffic,
                UidRange {
                    first: 10_000,
                    last: 10_000,
                },
            );
            let local_route = Route {
                table: TABLE,
                dst: broad_local,
                metric: ANSWER_METRIC,
                verdict: Verdict::Local {
                    dev: ANCHOR_IF,
                    source: None,
                },
            };
            let observed = Observed {
                rules: vec![rule],
                routes: vec![local_route],
            };
            let shadowing_floor = Route {
                table: TABLE,
                dst: narrow_floor,
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
            };
            let desired_shadow = Plan {
                rules: BTreeSet::from([rule]),
                routes: vec![local_route, shadowing_floor],
            };
            assert_eq!(
                observed.index().outcome(10_000, TCP, HTTPS, sample_ip),
                Outcome::Captured
            );
            assert_eq!(
                desired_shadow
                    .index()
                    .outcome(10_000, TCP, HTTPS, sample_ip),
                Outcome::Blocked
            );
            let ops_shadow = transition(&observed, &desired_shadow);
            assert_eq!(ops_shadow, vec![Op::PutRoute(shadowing_floor)]);
            assert!(
                has_possible_withdrawal(&observed, &desired_shadow, &ops_shadow),
                "LPM shadowing floor {narrow_floor:?} under {broad_local:?} must signal withdrawal"
            );

            // Disjoint broader Local (e.g. 198.51.100.0/24 Local vs 203.0.113.0/24 Unreachable)
            // shares zero destinations and must NOT signal withdrawal.
            let narrow_local = Route {
                dst: narrow_floor,
                ..local_route
            };
            let obs_disjoint = Observed {
                rules: vec![rule],
                routes: vec![narrow_local],
            };
            let other_floor = Route {
                table: TABLE,
                dst: disjoint_floor,
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
            };
            let desired_disjoint = Plan {
                rules: BTreeSet::from([rule]),
                routes: vec![narrow_local, other_floor],
            };
            let ops_disjoint = transition(&obs_disjoint, &desired_disjoint);
            assert!(
                !has_possible_withdrawal(&obs_disjoint, &desired_disjoint, &ops_disjoint),
                "disjoint floor {disjoint_floor:?} must not signal withdrawal on {narrow_floor:?}"
            );
        }
    }
}
