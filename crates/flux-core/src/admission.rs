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
use crate::config::{ListMode, NetworkPolicy};
use crate::egress::EgressClass;
use crate::selector::AppSelectionSummary;
pub use crate::selector::UidRange;

/// Priority of per-UID-range entry rules (`uidrange -> goto 8992`).
///
/// The entire seven-priority dispatcher block (`8990..=8996`) sits after the
/// kernel's `local` rule at 0, strictly below legacy flat rules (`8999`/`9000`)
/// so live upgrades remain prefix-safe, and immediately before `netd`'s block
/// starting at `10000`.
pub const UID_RULE_PRIORITY: u32 = 8_990;

/// Priority of the catch-all skip rule (`from all -> goto 8996`) that lets
/// unselected UIDs jump past the four protocol/port dispatch rules.
pub const SKIP_RULE_PRIORITY: u32 = 8_991;

/// Priority of the TCP port-53 rule (`ipproto tcp dport 53 -> LOOKUP_TABLE`).
pub const LOOKUP_TCP_PRIORITY: u32 = 8_992;

/// Priority of the UDP port-53 rule (`ipproto udp dport 53 -> LOOKUP_TABLE`).
pub const LOOKUP_UDP_PRIORITY: u32 = 8_993;

/// Priority of the TCP traffic rule (`ipproto tcp -> TABLE`).
pub const TRAFFIC_TCP_PRIORITY: u32 = 8_994;

/// Priority of the UDP traffic rule (`ipproto udp -> TABLE`).
pub const TRAFFIC_UDP_PRIORITY: u32 = 8_995;

/// Priority of the trailing `FR_ACT_NOP` anchor targeted by [`SKIP_RULE_PRIORITY`].
pub const END_RULE_PRIORITY: u32 = 8_996;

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
/// Android user, and the `FR_ACT_GOTO` dispatcher emits `R + 6` rules per
/// family (`R` UID entry rules plus 6 static dispatch/anchor rules). The worst
/// case of `1024` disjoint ranges is `1030` rules per family.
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

/// Action performed by a policy-routing rule (`fib_rule_hdr.action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleAction {
    /// `FR_ACT_TO_TBL`: look up a route in this routing table (`FRA_TABLE`).
    ToTable(u32),
    /// `FR_ACT_GOTO`: jump to the first rule at the given priority (`FRA_GOTO`).
    Goto(u32),
    /// `FR_ACT_NOP`: do nothing and continue with the next rule.
    Nop,
    /// Any other `fib_rule_hdr.action` carrying [`OWNER`]. Never planned.
    Other(u8),
}

impl RuleAction {
    /// The routing table named by [`Self::ToTable`], or `None` for other actions.
    pub const fn table(self) -> Option<u32> {
        match self {
            Self::ToTable(table) => Some(table),
            Self::Goto(_) | Self::Nop | Self::Other(_) => None,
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
    /// `fib_rule_hdr.action` and its associated table/target attribute.
    pub action: RuleAction,
    /// `FRA_UID_RANGE`.
    pub uids: Option<UidRange>,
    /// `FRA_IP_PROTO`.
    pub transport: Option<u8>,
    /// `FRA_DPORT_RANGE`.
    pub dport: Option<PortRange>,
}

impl Rule {
    /// The routing table named by [`Self::action`], if it is [`RuleAction::ToTable`].
    pub const fn table(self) -> Option<u32> {
        self.action.table()
    }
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
    /// This is the kernel's own procedure (`fib_rules_lookup`), restricted to
    /// Flux's objects: the rules of `destination`'s family are consulted in
    /// priority order; `Goto(t)` jumps to the first rule with `priority == t`
    /// (unresolved or non-forward jumps fall through), `Nop` continues,
    /// `Other` stops conservatively as `Blocked`, and `ToTable` picks the
    /// longest matching prefix through its lowest metric (`throw` and "no
    /// route" mean "ask the next rule").
    pub fn outcome(&self, uid: u32, transport: u8, port: u16, destination: IpAddr) -> Outcome {
        let family = match destination {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        };
        // Keep all rules of the family (not only matching ones) so `Goto(t)`
        // lands on the first rule at priority `t` even if it does not match.
        let mut rules: Vec<Rule> = self
            .rules
            .iter()
            .copied()
            .filter(|rule| rule.family == family)
            .collect();
        rules.sort_by_key(|rule| rule.priority);
        eval_rules(&rules, uid, transport, port, |table| {
            self.routes
                .iter()
                .filter(|route| route.table == table && route.dst.contains(destination))
                .max_by_key(|route| (route.dst.len(), std::cmp::Reverse(route.metric)))
                .map(|route| route.verdict)
        })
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
    /// with zero per-query heap allocations: `O(log U)` fast reject for
    /// unselected UIDs and `O(R + W)` for selected UIDs, where `W <= 33`
    /// (IPv4) or `W <= 129` (IPv6).
    pub fn index(&self) -> LookupIndex {
        LookupIndex::build(self)
    }
}

fn find_rule_target(rules: &[Rule], target: u32) -> Option<usize> {
    let next = rules.partition_point(|rule| rule.priority < target);
    (next < rules.len() && rules[next].priority == target).then_some(next)
}

fn eval_rules(
    rules: &[Rule],
    uid: u32,
    transport: u8,
    port: u16,
    mut lookup_table: impl FnMut(u32) -> Option<Verdict>,
) -> Outcome {
    let mut idx = 0usize;
    while idx < rules.len() {
        let rule = &rules[idx];
        if !rule_matches(rule, uid, transport, port) {
            idx += 1;
            continue;
        }
        match rule.action {
            RuleAction::ToTable(table) => match lookup_table(table) {
                Some(Verdict::Local { .. }) => return Outcome::Captured,
                // A route of a type nobody planned is not Android's answer
                // either.
                Some(Verdict::Unreachable | Verdict::Other(_)) => return Outcome::Blocked,
                Some(Verdict::Throw) | None => idx += 1,
            },
            RuleAction::Goto(target) if target > rule.priority => {
                if let Some(next) = find_rule_target(rules, target) {
                    idx = next;
                } else {
                    idx += 1;
                }
            }
            RuleAction::Goto(_) | RuleAction::Nop => idx += 1,
            RuleAction::Other(_) => return Outcome::Blocked,
        }
    }
    Outcome::Direct
}

/// Counts the distinct UIDs covered by the union of `rule.uids` ranges across
/// `rules`, saturating at `u32::MAX`. Rules without a UID range do not add a
/// finite count.
pub fn union_uid_count(rules: &[Rule]) -> u32 {
    let normalized = UidRange::normalize(rules.iter().filter_map(|rule| rule.uids));
    UidRange::count_uids(&normalized)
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

/// Sound forward-DAG reachability: returns `true` if a flow matching zero
/// `uids: Some(_)` rules can still reach any `ToTable` or `Other` rule in
/// priority-sorted `rules` (for any transport/port).
fn wildcard_uid_reaches_verdict(rules: &[Rule]) -> bool {
    if rules.is_empty() {
        return false;
    }
    let mut reachable = vec![false; rules.len()];
    reachable[0] = true;
    for idx in 0..rules.len() {
        if !reachable[idx] {
            continue;
        }
        let rule = &rules[idx];
        let mark_next = |reachable: &mut [bool]| {
            if idx + 1 < reachable.len() {
                reachable[idx + 1] = true;
            }
        };
        if rule.uids.is_some() {
            mark_next(&mut reachable);
            continue;
        }
        match rule.action {
            RuleAction::ToTable(_) | RuleAction::Other(_) => return true,
            RuleAction::Goto(target) if target > rule.priority => {
                if let Some(next) = find_rule_target(rules, target) {
                    reachable[next] = true;
                    if rule.transport.is_some() || rule.dport.is_some() {
                        mark_next(&mut reachable);
                    }
                } else {
                    mark_next(&mut reachable);
                }
            }
            RuleAction::Goto(_) | RuleAction::Nop => mark_next(&mut reachable),
        }
    }
    false
}

fn merge_uid_ranges(rules: &[Rule]) -> (bool, Vec<UidRange>) {
    if wildcard_uid_reaches_verdict(rules) {
        return (true, Vec::new());
    }
    (
        false,
        UidRange::normalize(rules.iter().filter_map(|rule| rule.uids)),
    )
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
                eval_rules(&self.rules_v4, uid, transport, port, |table| {
                    self.tables_v4.get(&table).and_then(|t| t.lookup(addr))
                })
            }
            IpAddr::V6(addr) => {
                if !self.any_uid_v6 && !uid_in_sorted_ranges(&self.uids_v6, uid) {
                    return Outcome::Direct;
                }
                eval_rules(&self.rules_v6, uid, transport, port, |table| {
                    self.tables_v6.get(&table).and_then(|t| t.lookup(addr))
                })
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
    /// Human-facing app selection summary paired with [`Self::uid_ranges`].
    pub selection: AppSelectionSummary,
    /// Direction of the destination list.
    pub cidr_mode: ListMode,
    /// The user's IPv4 prefixes.
    pub cidrs_v4: Vec<Ipv4Cidr>,
    /// The user's IPv6 prefixes.
    pub cidrs_v6: Vec<Ipv6Cidr>,
    /// Which classes of default network are proxied (`[network]`).
    pub network: NetworkPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            uid_ranges: Vec::new(),
            selection: AppSelectionSummary::default(),
            cidr_mode: ListMode::Blacklist,
            cidrs_v4: Vec::new(),
            cidrs_v6: Vec::new(),
            network: NetworkPolicy::default(),
        }
    }
}

impl Policy {
    /// Canonical, non-overlapping ranges actually emitted by [`plan`],
    /// guaranteed never to include UID 0.
    pub fn effective_uid_ranges(&self) -> Vec<UidRange> {
        UidRange::normalize_excluding_root(self.uid_ranges.iter().copied())
    }

    /// Total kernel UIDs covered by [`Self::effective_uid_ranges`], saturating
    /// at `u32::MAX`. Zero if and only if no UID is selected.
    pub fn selected_uid_count(&self) -> u32 {
        UidRange::count_uids(&self.effective_uid_ranges())
    }

    /// Number of canonical kernel UID ranges emitted per family.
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
    /// belongs to a class that `network` turned off.
    pub fn all_uplinks_excluded(&self, network: NetworkPolicy) -> bool {
        let mut saw_any = false;
        for family in Family::ALL {
            if let Some((class, _)) = self.uplink(family) {
                saw_any = true;
                if admits(network, class) {
                    return false;
                }
            }
        }
        saw_any
    }
}

/// Whether `network` proxies flows while the default network is of `class`.
///
/// Anything that is neither Wi-Fi nor cellular is proxied: the product
/// sentence is about the app, not about recognising the uplink.
pub fn admits(network: NetworkPolicy, class: EgressClass) -> bool {
    match class {
        EgressClass::Wifi => network.wifi,
        EgressClass::Cellular => network.cellular,
        EgressClass::Downstream | EgressClass::Other => true,
    }
}

/// Merges a sorted set of UIDs into maximal contiguous ranges.
pub fn uid_ranges(uids: &BTreeSet<u32>) -> Vec<UidRange> {
    UidRange::normalize(uids.iter().copied().map(UidRange::single))
}

/// Legacy flat-rule priority for port-53 lookups (retained only so live
/// transitions from pre-dispatcher kernels stay prefix-safe).
const LEGACY_LOOKUP_PRIORITY: u32 = 8_999;
/// Legacy flat-rule priority for general traffic.
const LEGACY_TRAFFIC_PRIORITY: u32 = 9_000;

/// Entry rule jumping a selected UID range into the protocol/port dispatcher.
fn uid_goto_rule(family: Family, uids: UidRange) -> Rule {
    Rule {
        family,
        priority: UID_RULE_PRIORITY,
        action: RuleAction::Goto(LOOKUP_TCP_PRIORITY),
        uids: Some(uids),
        transport: None,
        dport: None,
    }
}

/// The six static dispatcher/anchor rules installed per family (`8991..=8996`).
fn dispatcher_rules(family: Family) -> [Rule; 6] {
    [
        Rule {
            family,
            priority: SKIP_RULE_PRIORITY,
            action: RuleAction::Goto(END_RULE_PRIORITY),
            uids: None,
            transport: None,
            dport: None,
        },
        Rule {
            family,
            priority: LOOKUP_TCP_PRIORITY,
            action: RuleAction::ToTable(LOOKUP_TABLE),
            uids: None,
            transport: Some(TCP),
            dport: Some(PortRange::only(DNS_PORT)),
        },
        Rule {
            family,
            priority: LOOKUP_UDP_PRIORITY,
            action: RuleAction::ToTable(LOOKUP_TABLE),
            uids: None,
            transport: Some(UDP),
            dport: Some(PortRange::only(DNS_PORT)),
        },
        Rule {
            family,
            priority: TRAFFIC_TCP_PRIORITY,
            action: RuleAction::ToTable(TABLE),
            uids: None,
            transport: Some(TCP),
            dport: None,
        },
        Rule {
            family,
            priority: TRAFFIC_UDP_PRIORITY,
            action: RuleAction::ToTable(TABLE),
            uids: None,
            transport: Some(UDP),
            dport: None,
        },
        Rule {
            family,
            priority: END_RULE_PRIORITY,
            action: RuleAction::Nop,
            uids: None,
            transport: None,
            dport: None,
        },
    ]
}

fn is_uid_goto_rule(rule: &Rule) -> bool {
    rule.priority == UID_RULE_PRIORITY
        && rule.action == RuleAction::Goto(LOOKUP_TCP_PRIORITY)
        && rule.uids.is_some()
        && rule.transport.is_none()
        && rule.dport.is_none()
}

fn is_skip_rule(rule: &Rule) -> bool {
    rule.priority == SKIP_RULE_PRIORITY
        && matches!(rule.action, RuleAction::Goto(_))
        && rule.uids.is_none()
}

/// Canonical UID ranges selected by standard [`UID_RULE_PRIORITY`] goto rules.
fn uid_goto_selected<'a>(rules: impl Iterator<Item = &'a Rule>, family: Family) -> Vec<UidRange> {
    UidRange::normalize(
        rules
            .filter(|rule| rule.family == family && is_uid_goto_rule(rule))
            .filter_map(|rule| rule.uids),
    )
}

fn has_dispatcher_to_tables(rules: &[Rule], family: Family) -> bool {
    let dispatch = dispatcher_rules(family);
    dispatch[1..5].iter().all(|wanted| rules.contains(wanted))
}

/// Canonical UID ranges fully covered by all four legacy `8999`/`9000` flat
/// rule shapes (`TCP`/`UDP` × lookup/traffic) in `family`.
fn legacy_selected(rules: &[Rule], family: Family) -> Vec<UidRange> {
    let shapes = [
        (
            LEGACY_LOOKUP_PRIORITY,
            LOOKUP_TABLE,
            TCP,
            Some(PortRange::only(DNS_PORT)),
        ),
        (
            LEGACY_LOOKUP_PRIORITY,
            LOOKUP_TABLE,
            UDP,
            Some(PortRange::only(DNS_PORT)),
        ),
        (LEGACY_TRAFFIC_PRIORITY, TABLE, TCP, None),
        (LEGACY_TRAFFIC_PRIORITY, TABLE, UDP, None),
    ];
    let mut common: Option<Vec<UidRange>> = None;
    for (priority, table, transport, dport) in shapes {
        let matched = rules
            .iter()
            .filter(|rule| {
                rule.family == family
                    && rule.priority == priority
                    && rule.action == RuleAction::ToTable(table)
                    && rule.transport == Some(transport)
                    && rule.dport == dport
            })
            .map(|rule| {
                rule.uids.unwrap_or(UidRange {
                    first: 0,
                    last: u32::MAX,
                })
            });
        let norm = UidRange::normalize(matched);
        common = Some(match common {
            None => norm,
            Some(prev) => intersect(&prev, &norm),
        });
    }
    common.unwrap_or_default()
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

/// Target verdict in the 2-color ORTC radix trie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Color {
    /// Emitted as one `RTN_THROW` route (weight 1); also the implicit color of
    /// an empty table at root `0/0`.
    Direct = 0,
    /// Emitted as a `local` + `unreachable` route pair (weight 2, independent
    /// of whether `anchor` is currently present).
    Proxied = 1,
}

const WEIGHT_DIRECT: u64 = 1;
const WEIGHT_PROXIED: u64 = 2;

#[derive(Clone, Copy)]
struct TrieNode {
    addr: u128,
    len: u8,
    bg: Color,
    children: [Option<usize>; 2],
    dp: [u64; 2],
}

impl TrieNode {
    const fn leaf(addr: u128, len: u8, bg: Color) -> Self {
        Self {
            addr,
            len,
            bg,
            children: [None, None],
            dp: [0, 0],
        }
    }
}

fn mask_w(width: u8, len: u8) -> u128 {
    if len == 0 {
        0
    } else if width == 32 {
        u128::from(mask32(len))
    } else {
        mask128(len)
    }
}

fn bit_at(width: u8, addr: u128, depth: u8) -> usize {
    ((addr >> (width - 1 - depth)) & 1) as usize
}

fn lcp_len(width: u8, a: u128, a_len: u8, b: u128, b_len: u8) -> u8 {
    let min_len = a_len.min(b_len);
    if min_len == 0 {
        return 0;
    }
    let diff = (a ^ b) << (128 - width);
    (diff.leading_zeros() as u8).min(min_len)
}

fn leaf_dp(color: Color) -> [u64; 2] {
    match color {
        Color::Direct => [0, WEIGHT_DIRECT],
        Color::Proxied => [WEIGHT_PROXIED, 0],
    }
}

/// Lifts a child's DP pair across `gap` implicit sibling subtrees of pure color
/// `bg` in `O(1)` using the exact weighted-ORTC closed form (`w(D)=1, w(P)=2`).
fn lift_dp([a_d, a_p]: [u64; 2], gap: u8, bg: Color) -> [u64; 2] {
    if gap == 0 {
        return [a_d, a_p];
    }
    let k = u64::from(gap);
    match bg {
        Color::Direct => [a_d, (a_p + k).min(a_d + WEIGHT_DIRECT)],
        Color::Proxied => [(a_d + WEIGHT_PROXIED * k).min(a_p + WEIGHT_PROXIED), a_p],
    }
}

fn branch_dp(nodes: &[TrieNode], u: usize, dir: usize) -> [u64; 2] {
    let node = nodes[u];
    match node.children[dir] {
        None => leaf_dp(node.bg),
        Some(c) => {
            let gap = nodes[c].len - node.len - 1;
            lift_dp(nodes[c].dp, gap, node.bg)
        }
    }
}

fn paint_prefix(nodes: &mut Vec<TrieNode>, width: u8, addr: u128, len: u8, color: Color) {
    let mut cur = 0usize;
    loop {
        if nodes[cur].len == len {
            nodes[cur].bg = color;
            nodes[cur].children = [None, None];
            return;
        }
        let dir = bit_at(width, addr, nodes[cur].len);
        let Some(child) = nodes[cur].children[dir] else {
            if nodes[cur].bg == color {
                return;
            }
            let new_idx = nodes.len();
            nodes.push(TrieNode::leaf(addr, len, color));
            nodes[cur].children[dir] = Some(new_idx);
            return;
        };
        let c_addr = nodes[child].addr;
        let c_len = nodes[child].len;
        let lcp = lcp_len(width, addr, len, c_addr, c_len);
        if lcp == c_len {
            cur = child;
            continue;
        }
        if lcp == len {
            if nodes[cur].bg == color {
                nodes[cur].children[dir] = None;
            } else {
                nodes[child] = TrieNode::leaf(addr, len, color);
            }
            return;
        }
        if nodes[cur].bg == color {
            return;
        }
        let split_bg = nodes[cur].bg;
        let split_addr = addr & mask_w(width, lcp);
        let old_dir = bit_at(width, c_addr, lcp);
        let new_dir = 1 - old_dir;
        let new_idx = nodes.len();
        nodes.push(TrieNode::leaf(addr, len, color));
        let split_idx = nodes.len();
        let mut children = [None, None];
        children[old_dir] = Some(child);
        children[new_dir] = Some(new_idx);
        nodes.push(TrieNode {
            addr: split_addr,
            len: lcp,
            bg: split_bg,
            children,
            dp: [0, 0],
        });
        nodes[cur].children[dir] = Some(split_idx);
        return;
    }
}

fn push_raw(
    color: Color,
    addr: u128,
    len: u8,
    direct: &mut Vec<(u128, u8)>,
    proxied: &mut Vec<(u128, u8)>,
) {
    match color {
        Color::Direct => direct.push((addr, len)),
        Color::Proxied => proxied.push((addr, len)),
    }
}

/// Iterative weighted 2-color ORTC over a compressed binary radix trie
/// (`w(Direct) = 1`, `w(Proxied) = 2`, implicit `Direct` at root `0/0`).
#[allow(clippy::type_complexity)]
fn ortc_family(
    width: u8,
    mode: ListMode,
    user: &[(u128, u8)],
    reserved: &[(u128, u8)],
) -> (Vec<(u128, u8)>, Vec<(u128, u8)>) {
    let root_bg = match mode {
        ListMode::Blacklist => Color::Proxied,
        ListMode::Whitelist => Color::Direct,
    };
    let mut nodes = Vec::with_capacity((user.len() + reserved.len()) * 2 + 1);
    nodes.push(TrieNode::leaf(0, 0, root_bg));
    match mode {
        ListMode::Blacklist => {
            for &(addr, len) in user {
                paint_prefix(&mut nodes, width, addr, len, Color::Direct);
            }
            for &(addr, len) in reserved {
                paint_prefix(&mut nodes, width, addr, len, Color::Direct);
            }
        }
        ListMode::Whitelist => {
            for &(addr, len) in user {
                paint_prefix(&mut nodes, width, addr, len, Color::Proxied);
            }
            for &(addr, len) in reserved {
                paint_prefix(&mut nodes, width, addr, len, Color::Direct);
            }
        }
    }

    // Iterative post-order via reversed preorder DFS (handles 128-bit IPv6
    // with zero recursion).
    let mut order = Vec::with_capacity(nodes.len());
    let mut stack = vec![0usize];
    while let Some(u) = stack.pop() {
        order.push(u);
        for c in nodes[u].children.into_iter().flatten() {
            stack.push(c);
        }
    }
    for &u in order.iter().rev() {
        let node = nodes[u];
        nodes[u].dp = if node.children == [None, None] {
            leaf_dp(node.bg)
        } else {
            let left = branch_dp(&nodes, u, 0);
            let right = branch_dp(&nodes, u, 1);
            let s_d = left[0] + right[0];
            let s_p = left[1] + right[1];
            [s_d.min(s_p + WEIGHT_PROXIED), s_p.min(s_d + WEIGHT_DIRECT)]
        };
    }

    // Iterative reconstruction from root `0/0` inheriting implicit `Direct`.
    let mut emit_d = Vec::new();
    let mut emit_p = Vec::new();
    let mut work = vec![(0usize, Color::Direct)];
    while let Some((u, inh)) = work.pop() {
        let node = nodes[u];
        if node.children == [None, None] {
            if inh != node.bg {
                push_raw(node.bg, node.addr, node.len, &mut emit_d, &mut emit_p);
            }
            continue;
        }
        let left = branch_dp(&nodes, u, 0);
        let right = branch_dp(&nodes, u, 1);
        let s_d = left[0] + right[0];
        let s_p = left[1] + right[1];
        let child_inh = match inh {
            Color::Direct if s_p + WEIGHT_PROXIED < s_d => {
                push_raw(
                    Color::Proxied,
                    node.addr,
                    node.len,
                    &mut emit_d,
                    &mut emit_p,
                );
                Color::Proxied
            }
            Color::Direct => Color::Direct,
            Color::Proxied if s_d + WEIGHT_DIRECT < s_p => {
                push_raw(Color::Direct, node.addr, node.len, &mut emit_d, &mut emit_p);
                Color::Direct
            }
            Color::Proxied => Color::Proxied,
        };
        for dir in 0..2usize {
            let top_len = node.len + 1;
            let top_addr = node.addr | ((dir as u128) << (width - top_len));
            let Some(c) = node.children[dir] else {
                if child_inh != node.bg {
                    push_raw(node.bg, top_addr, top_len, &mut emit_d, &mut emit_p);
                }
                continue;
            };
            let child = nodes[c];
            let gap = child.len - top_len;
            if gap == 0 || child_inh == node.bg {
                work.push((c, child_inh));
                continue;
            }
            let [a_d, a_p] = child.dp;
            let k = u64::from(gap);
            let emit_siblings = match node.bg {
                Color::Direct => a_p + k <= a_d + WEIGHT_DIRECT,
                Color::Proxied => a_d + WEIGHT_PROXIED * k <= a_p + WEIGHT_PROXIED,
            };
            if emit_siblings {
                for step in 0..gap {
                    let sib_len = top_len + 1 + step;
                    let sib_shift = width - sib_len;
                    let sib_addr = (child.addr & mask_w(width, sib_len)) ^ (1u128 << sib_shift);
                    push_raw(node.bg, sib_addr, sib_len, &mut emit_d, &mut emit_p);
                }
                work.push((c, child_inh));
            } else {
                push_raw(node.bg, top_addr, top_len, &mut emit_d, &mut emit_p);
                work.push((c, node.bg));
            }
        }
    }
    debug_assert_eq!(
        emit_d.len() as u64 + WEIGHT_PROXIED * emit_p.len() as u64,
        nodes[0].dp[0]
    );
    (emit_d, emit_p)
}

/// Minimum-route `TABLE` cover `(direct_throws, proxied_prefixes)` for one
/// family, computed via weighted 2-color ORTC independently of `anchor`.
fn destinations_for_family(policy: &Policy, family: Family) -> (Vec<Prefix>, Vec<Prefix>) {
    match family {
        Family::V4 => {
            let user: Vec<(u128, u8)> = aggregate_v4(&policy.cidrs_v4)
                .into_iter()
                .map(|c| (u128::from(u32::from(c.addr())), c.prefix_len()))
                .collect();
            let res: Vec<(u128, u8)> = aggregate_v4(reserved_v4())
                .into_iter()
                .map(|c| (u128::from(u32::from(c.addr())), c.prefix_len()))
                .collect();
            let (d, p) = ortc_family(32, policy.cidr_mode, &user, &res);
            let to_prefix = |(addr, len): (u128, u8)| {
                Prefix::V4(
                    Ipv4Cidr::from_octets((addr as u32).to_be_bytes(), len)
                        .expect("ORTC emits canonical IPv4 prefixes"),
                )
            };
            (
                d.into_iter().map(to_prefix).collect(),
                p.into_iter().map(to_prefix).collect(),
            )
        }
        Family::V6 => {
            let user: Vec<(u128, u8)> = aggregate_v6(&policy.cidrs_v6)
                .into_iter()
                .map(|c| (u128::from(c.addr()), c.prefix_len()))
                .collect();
            let res: Vec<(u128, u8)> = aggregate_v6(reserved_v6())
                .into_iter()
                .map(|c| (u128::from(c.addr()), c.prefix_len()))
                .collect();
            let (d, p) = ortc_family(128, policy.cidr_mode, &user, &res);
            let to_prefix = |(addr, len): (u128, u8)| {
                Prefix::V6(
                    Ipv6Cidr::from_octets(addr.to_be_bytes(), len)
                        .expect("ORTC emits canonical IPv6 prefixes"),
                )
            };
            (
                d.into_iter().map(to_prefix).collect(),
                p.into_iter().map(to_prefix).collect(),
            )
        }
    }
}

/// Whether `[network]` turns `family` off on `network` (either this family's
/// default uplink is excluded, or this family has no uplink and every present
/// uplink is excluded; matches `Traffic::of` and §24.1).
fn family_excluded(family: Family, policy: &Policy, network: &Network) -> bool {
    let uplink = network.uplink(family);
    uplink.is_some_and(|(class, _)| !admits(policy.network, class))
        || (uplink.is_none() && network.all_uplinks_excluded(policy.network))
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
    if family_excluded(dst.family(), policy, network) {
        return;
    }
    routes.push(Route {
        table,
        dst,
        metric: FLOOR_METRIC,
        verdict: Verdict::Unreachable,
    });
    if let (Some(dev), Some((_, source))) = (anchor, network.uplink(dst.family())) {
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
///
/// When `policy.effective_uid_ranges()` is empty, returns an empty [`Plan`]
/// (zero rules and zero routes). When `[network]` excludes a family, emits zero
/// routes for that family in both [`TABLE`] and [`LOOKUP_TABLE`].
pub fn plan(policy: &Policy, network: &Network, anchor: Option<u32>) -> Plan {
    let uid_ranges = policy.effective_uid_ranges();
    if uid_ranges.is_empty() {
        return Plan::default();
    }

    let mut rules = BTreeSet::new();
    for family in Family::ALL {
        for rule in dispatcher_rules(family) {
            rules.insert(rule);
        }
        for &range in &uid_ranges {
            rules.insert(uid_goto_rule(family, range));
        }
    }

    let mut routes = Vec::new();
    for family in Family::ALL {
        if family_excluded(family, policy, network) {
            continue;
        }
        // Where traffic goes: weighted 2-color ORTC cover for this family.
        let (direct, proxied) = destinations_for_family(policy, family);
        routes.reserve(direct.len() + proxied.len() * 2 + 8);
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
        // except where it cannot be delivered to a proxy at all (aggregated).
        match family {
            Family::V4 => {
                for cidr in aggregate_v4(reserved_v4()) {
                    routes.push(Route {
                        table: LOOKUP_TABLE,
                        dst: Prefix::V4(cidr),
                        metric: ANSWER_METRIC,
                        verdict: Verdict::Throw,
                    });
                }
            }
            Family::V6 => {
                for cidr in aggregate_v6(reserved_v6()) {
                    routes.push(Route {
                        table: LOOKUP_TABLE,
                        dst: Prefix::V6(cidr),
                        metric: ANSWER_METRIC,
                        verdict: Verdict::Throw,
                    });
                }
            }
        }
        send_to_proxy(
            &mut routes,
            LOOKUP_TABLE,
            Prefix::default_of(family),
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
/// 1. **Shrink.** The rules are reduced to the static dispatcher (when
///    `desired` selects at least one UID range in that family) plus the UIDs
///    both states select (including UIDs fully covered by legacy `8999`/`9000`
///    flat rules during a live upgrade).
/// 2. **Change.** The tables are rewritten under those rules: `PutRoute` in
///    decreasing prefix length (`Throw`/`Local` before `Floor` at equal
///    length), then `DelRoute` in increasing prefix length (`Floor` before
///    `Local`/`Throw` at equal length).
/// 3. **Grow.** The rules are extended to the new selection.
///
/// After every single write, each flow has either the outcome it had in
/// `observed` or the one it has in `desired` — never a third — and no
/// `FR_ACT_GOTO` rule ever points to a missing target.
pub fn transition(observed: &Observed, desired: &Plan) -> Vec<Op> {
    let mut shared = BTreeSet::new();
    for family in Family::ALL {
        let after = uid_goto_selected(desired.rules.iter(), family);
        if after.is_empty() {
            continue;
        }
        for rule in dispatcher_rules(family) {
            shared.insert(rule);
        }
        let mut before_raw = legacy_selected(&observed.rules, family);
        if has_dispatcher_to_tables(&observed.rules, family) {
            before_raw.extend(uid_goto_selected(observed.rules.iter(), family));
        }
        let before = UidRange::normalize(before_raw);
        for range in intersect(&before, &after) {
            shared.insert(uid_goto_rule(family, range));
        }
    }

    let mut ops = rule_ops(&observed.rules, &shared);
    ops.extend(route_ops(observed, desired));
    let held: Vec<Rule> = shared.into_iter().collect();
    ops.extend(rule_ops(&held, &desired.rules));
    ops
}

fn add_rank(rule: &Rule) -> u8 {
    match rule.action {
        RuleAction::Nop => 0,
        RuleAction::Goto(_) if is_skip_rule(rule) => 1,
        RuleAction::ToTable(_) | RuleAction::Other(_) => 2,
        RuleAction::Goto(_) => 3,
    }
}

fn del_rank(rule: &Rule) -> u8 {
    match rule.action {
        RuleAction::Goto(_) if !is_skip_rule(rule) => 0,
        RuleAction::ToTable(_) | RuleAction::Other(_) => 1,
        RuleAction::Goto(_) => 2,
        RuleAction::Nop => 3,
    }
}

/// Adds the rules in `want` that are missing (ordered `Nop < Skip < ToTable <
/// UidGoto`), then deletes every rule in `have` that is not in `want`, surplus
/// copies included (ordered `UidGoto < ToTable/foreign < Skip < Nop`).
fn rule_ops(have: &[Rule], want: &BTreeSet<Rule>) -> Vec<Op> {
    let mut count: BTreeMap<Rule, usize> = BTreeMap::new();
    for rule in have {
        *count.entry(*rule).or_default() += 1;
    }
    let mut adds: Vec<Rule> = want
        .iter()
        .filter(|rule| !count.contains_key(rule))
        .copied()
        .collect();
    adds.sort_unstable_by_key(|rule| (add_rank(rule), *rule));

    let mut dels: Vec<Rule> = Vec::new();
    for (rule, &copies) in &count {
        let keep = usize::from(want.contains(rule));
        dels.extend(std::iter::repeat_n(*rule, copies - keep));
    }
    dels.sort_unstable_by_key(|rule| (del_rank(rule), *rule));

    let mut ops = Vec::with_capacity(adds.len() + dels.len());
    ops.extend(adds.into_iter().map(Op::AddRule));
    ops.extend(dels.into_iter().map(Op::DelRule));
    ops
}

/// Where a route's write belongs in the change movement: puts ascend through
/// the ranks, deletes descend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

type LocalBucket<K> = Option<HashMap<K, u32>>;

struct LocalV4Table {
    present_lens: u64,
    buckets: [LocalBucket<u32>; 33],
}

impl Default for LocalV4Table {
    fn default() -> Self {
        Self {
            present_lens: 0,
            buckets: std::array::from_fn(|_| None),
        }
    }
}

impl LocalV4Table {
    fn insert(&mut self, cidr: Ipv4Cidr, metric: u32) {
        let plen = usize::from(cidr.prefix_len());
        self.present_lens |= 1u64 << plen;
        let bucket = self.buckets[plen].get_or_insert_with(HashMap::new);
        let key = u32::from(cidr.addr());
        bucket
            .entry(key)
            .and_modify(|best| *best = (*best).max(metric))
            .or_insert(metric);
    }

    fn is_shadowed(&self, cidr: Ipv4Cidr, metric: u32) -> bool {
        let plen = u32::from(cidr.prefix_len());
        let bits = u32::from(cidr.addr());
        if (self.present_lens & (1u64 << plen)) != 0
            && self.buckets[plen as usize]
                .as_ref()
                .and_then(|bucket| bucket.get(&bits))
                .is_some_and(|&max_metric| max_metric >= metric)
        {
            return true;
        }
        let mut broader = self.present_lens & ((1u64 << plen) - 1);
        while broader != 0 {
            let p = 63 - broader.leading_zeros();
            broader &= !(1u64 << p);
            let net = bits & mask32(p as u8);
            if self.buckets[p as usize]
                .as_ref()
                .is_some_and(|bucket| bucket.contains_key(&net))
            {
                return true;
            }
        }
        false
    }
}

struct LocalV6Table {
    present_hi: u64,
    present_lo: u64,
    buckets: Box<[LocalBucket<u128>; 129]>,
}

impl Default for LocalV6Table {
    fn default() -> Self {
        Self {
            present_hi: 0,
            present_lo: 0,
            buckets: vec![None; 129]
                .into_boxed_slice()
                .try_into()
                .expect("129 buckets"),
        }
    }
}

impl LocalV6Table {
    fn insert(&mut self, cidr: Ipv6Cidr, metric: u32) {
        let plen = usize::from(cidr.prefix_len());
        if plen < 128 {
            if plen >= 64 {
                self.present_hi |= 1u64 << (plen - 64);
            } else {
                self.present_lo |= 1u64 << plen;
            }
        }
        let bucket = self.buckets[plen].get_or_insert_with(HashMap::new);
        let key = u128::from(cidr.addr());
        bucket
            .entry(key)
            .and_modify(|best| *best = (*best).max(metric))
            .or_insert(metric);
    }

    fn is_shadowed(&self, cidr: Ipv6Cidr, metric: u32) -> bool {
        let plen = u32::from(cidr.prefix_len());
        let bits = u128::from(cidr.addr());
        if self.buckets[plen as usize]
            .as_ref()
            .and_then(|bucket| bucket.get(&bits))
            .is_some_and(|&max_metric| max_metric >= metric)
        {
            return true;
        }
        if plen > 64 {
            let mask = if plen == 128 {
                u64::MAX
            } else {
                (1u64 << (plen - 64)) - 1
            };
            let mut hi = self.present_hi & mask;
            while hi != 0 {
                let bit = 63 - hi.leading_zeros();
                hi &= !(1u64 << bit);
                let p = 64 + bit;
                let net = bits & mask128(p as u8);
                if self.buckets[p as usize]
                    .as_ref()
                    .is_some_and(|bucket| bucket.contains_key(&net))
                {
                    return true;
                }
            }
        }
        if plen > 0 {
            let mask = if plen >= 64 {
                u64::MAX
            } else {
                (1u64 << plen) - 1
            };
            let mut lo = self.present_lo & mask;
            while lo != 0 {
                let p = 63 - lo.leading_zeros();
                lo &= !(1u64 << p);
                let net = bits & mask128(p as u8);
                if self.buckets[p as usize]
                    .as_ref()
                    .is_some_and(|bucket| bucket.contains_key(&net))
                {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Default)]
struct LocalPrefixIndex {
    v4: BTreeMap<u32, LocalV4Table>,
    v6: BTreeMap<u32, LocalV6Table>,
}

impl LocalPrefixIndex {
    fn build(routes: &[Route]) -> Self {
        let mut index = Self::default();
        for route in routes {
            if !matches!(route.verdict, Verdict::Local { .. }) {
                continue;
            }
            match route.dst {
                Prefix::V4(cidr) => index
                    .v4
                    .entry(route.table)
                    .or_default()
                    .insert(cidr, route.metric),
                Prefix::V6(cidr) => index
                    .v6
                    .entry(route.table)
                    .or_default()
                    .insert(cidr, route.metric),
            }
        }
        index
    }

    fn is_shadowed(&self, table: u32, dst: Prefix, metric: u32) -> bool {
        match dst {
            Prefix::V4(cidr) => self
                .v4
                .get(&table)
                .is_some_and(|tbl| tbl.is_shadowed(cidr, metric)),
            Prefix::V6(cidr) => self
                .v6
                .get(&table)
                .is_some_and(|tbl| tbl.is_shadowed(cidr, metric)),
        }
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
/// * no route op withdraws capture (`DelRoute(Local)` / `PutRoute(Throw)` /
///   uncovered shadowing `PutRoute(Unreachable | Other)`) and every family's
///   `UID_RULE_PRIORITY` range set in `observed` is a subset of `desired`'s
///   (e.g. a range grew from `[10000..=10010]` to `[10000..=10011]`).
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
    // Pass 1: fast `O(|ops|)` exit on any deleted `Local` or added `Throw`
    // (before inspecting `PutRoute(Unreachable)` ops, which precede deletes).
    let mut has_del_rule = false;
    for op in ops {
        match op {
            Op::DelRoute(route) if matches!(route.verdict, Verdict::Local { .. }) => return true,
            Op::PutRoute(route) if matches!(route.verdict, Verdict::Throw) => return true,
            Op::AddRule(rule) if rule.priority == SKIP_RULE_PRIORITY && rule.uids.is_none() => {
                return true;
            }
            Op::DelRule(_) => has_del_rule = true,
            _ => {}
        }
    }
    // Pass 2: check `PutRoute(Unreachable | Other)`. Check whether `desired`
    // already installs a strictly lower-metric `Local` on `(table, dst)` in
    // `O(log N)` before lazily indexing `observed`'s `Local` prefixes.
    let mut local_index: Option<LocalPrefixIndex> = None;
    for op in ops {
        let Op::PutRoute(route) = op else {
            continue;
        };
        if !matches!(route.verdict, Verdict::Unreachable | Verdict::Other(_)) {
            continue;
        }
        let start = desired
            .routes
            .partition_point(|r| (r.table, r.dst) < (route.table, route.dst));
        let covered_by_local = desired.routes[start..]
            .iter()
            .take_while(|r| r.table == route.table && r.dst == route.dst)
            .any(|r| r.metric < route.metric && matches!(r.verdict, Verdict::Local { .. }));
        if covered_by_local {
            continue;
        }
        let index = local_index.get_or_insert_with(|| LocalPrefixIndex::build(&observed.routes));
        if index.is_shadowed(route.table, route.dst, route.metric) {
            return true;
        }
    }
    if !has_del_rule {
        return false;
    }
    // Conservatively treat deleting any non-UID-goto rule (static dispatcher
    // rule `8991..=8996`, legacy `8999`/`9000` rule, or foreign tagged rule)
    // as a possible withdrawal.
    for op in ops {
        if let Op::DelRule(rule) = op {
            if !is_uid_goto_rule(rule) {
                return true;
            }
        }
    }
    for family in Family::ALL {
        let before = uid_goto_selected(observed.rules.iter(), family);
        let after = uid_goto_selected(desired.rules.iter(), family);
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

/// Puts every missing or stale route in `(Reverse(dst.len()), rank)` order,
/// then deletes what is left over in `(dst.len(), Reverse(rank))` order, using
/// a two-pointer sorted merge-diff with zero B-tree or per-route heap allocations.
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
    // Prefix-safe ordering for arbitrary-depth ORTC: install more-specific
    // prefixes before less-specific ones (`Throw`/`Local` before `Floor` at
    // equal length), and remove less-specific prefixes before more-specific
    // ones (`Floor` before `Local`/`Throw` at equal length).
    puts.sort_by_key(|route| (std::cmp::Reverse(route.dst.len()), rank(route.verdict)));
    deletes.sort_by_key(|route| (route.dst.len(), std::cmp::Reverse(rank(route.verdict))));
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
    fn one_range_uses_the_seven_priority_goto_dispatcher() {
        let plan = plan(&policy(&[10_100, 10_101]), &dual_stack(), Some(ANCHOR_IF));
        // 1 UID range + 6 static dispatcher rules = 7 per family (14 total).
        assert_eq!(plan.rules.len(), 14);
        for family in Family::ALL {
            let fam: Vec<Rule> = plan
                .rules
                .iter()
                .copied()
                .filter(|rule| rule.family == family)
                .collect();
            assert_eq!(fam.len(), 7);
            assert_eq!(
                fam[0],
                uid_goto_rule(
                    family,
                    UidRange {
                        first: 10_100,
                        last: 10_101
                    }
                )
            );
            assert_eq!(&fam[1..], &dispatcher_rules(family));
        }
        // Strict ascending priority ordering below legacy 8999/9000.
        const {
            assert!(UID_RULE_PRIORITY < SKIP_RULE_PRIORITY);
            assert!(SKIP_RULE_PRIORITY < LOOKUP_TCP_PRIORITY);
            assert!(LOOKUP_TCP_PRIORITY < LOOKUP_UDP_PRIORITY);
            assert!(LOOKUP_UDP_PRIORITY < TRAFFIC_TCP_PRIORITY);
            assert!(TRAFFIC_TCP_PRIORITY < TRAFFIC_UDP_PRIORITY);
            assert!(TRAFFIC_UDP_PRIORITY < END_RULE_PRIORITY);
            assert!(END_RULE_PRIORITY < LEGACY_LOOKUP_PRIORITY);
        }
        // ICMP stays out by construction: the dispatcher only matches TCP/UDP.
        assert_eq!(
            plan.observed()
                .outcome(10_100, 1, 0, "198.51.100.9".parse().unwrap()),
            Outcome::Direct
        );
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

        // The lookup table knows nothing of the user's list: the aggregated
        // reserved set (`::/128 + ::1/128 -> ::/127`), and everything else to
        // the proxy.
        assert_eq!(
            count(&plan, LOOKUP_TABLE, is_throw),
            aggregate_v4(reserved_v4()).len() + aggregate_v6(reserved_v6()).len()
        );
        assert!(plan.routes.iter().any(|r| {
            r.table == LOOKUP_TABLE && r.dst == Prefix::V6(v6("::/127")) && is_throw(&r.verdict)
        }));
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
        // `[network]` off for this network is direct for lookups too.
        policy.network.wifi = false;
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
        // `169.254.0.0/16` lies outside every proxied prefix, so ORTC omits
        // the redundant `throw`; `0/8` and `127/8` lie inside `0/1` and keep
        // their `throw` overrides.
        assert_eq!(answer_of(&plan, Prefix::V4(v4("169.254.0.0/16"))), None);
        assert!(!floored(&plan, Prefix::V4(v4("169.254.0.0/16"))));
        assert_eq!(
            answer_of(&plan, Prefix::V4(v4("0.0.0.0/8"))),
            Some(Verdict::Throw)
        );
        assert_eq!(
            answer_of(&plan, Prefix::V4(v4("127.0.0.0/8"))),
            Some(Verdict::Throw)
        );
        let kernel = plan.observed();
        for direct_ip in ["0.0.0.1", "127.9.0.1", "169.254.0.1", "fe80:1::1"] {
            assert_eq!(
                kernel.outcome(10_100, TCP, HTTPS, direct_ip.parse().unwrap()),
                Outcome::Direct,
                "{direct_ip}"
            );
        }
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
        policy.network = NetworkPolicy {
            wifi: false,
            cellular: true,
        };
        // Off by configuration is direct: zero routes (no capture, floor, or
        // throw) in either table.
        let on_wifi = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        assert!(on_wifi.routes.is_empty());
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

        // Each family is judged by its own uplink; excluded IPv4 emits zero
        // routes (including throws) while IPv6 remains captured.
        let mixed = Network {
            v4: Some(uplink4(EgressClass::Wifi)),
            v6: Some(uplink6(EgressClass::Cellular)),
        };
        let plan_mixed = plan(&policy, &mixed, Some(ANCHOR_IF));
        assert!(!plan_mixed.captures(Family::V4) && plan_mixed.captures(Family::V6));
        assert!(plan_mixed
            .routes
            .iter()
            .all(|route| route.dst.family() != Family::V4));
        assert!(floored(&plan_mixed, Prefix::default_of(Family::V6)));

        // An uplink the mechanism table does not recognise is still proxied.
        let unknown = Network {
            v4: Some(uplink4(EgressClass::Other)),
            v6: None,
        };
        policy.network.cellular = false;
        assert!(plan(&policy, &unknown, Some(ANCHOR_IF)).captures(Family::V4));

        assert!(admits(NetworkPolicy::default(), EgressClass::Wifi));
        assert!(!admits(policy.network, EgressClass::Wifi));
        assert!(!admits(policy.network, EgressClass::Cellular));
        assert!(admits(policy.network, EgressClass::Downstream));
    }

    #[test]
    fn single_stack_excluded_uplink_leaves_missing_family_unfloored_while_offline_stays_floored() {
        let mut policy = policy(&[10_100]);
        policy.network = NetworkPolicy {
            wifi: false,
            cellular: true,
        };

        // IPv4-only Wi-Fi with wifi=false: every present uplink is excluded,
        // so neither IPv4 nor the absent IPv6 family emits any route.
        let v4_only_wifi = Network {
            v4: Some(uplink4(EgressClass::Wifi)),
            v6: None,
        };
        assert!(v4_only_wifi.all_uplinks_excluded(policy.network));
        let plan_wifi = plan(&policy, &v4_only_wifi, Some(ANCHOR_IF));
        assert!(plan_wifi.routes.is_empty());
        assert_eq!(
            plan_wifi
                .observed()
                .outcome(10_100, TCP, HTTPS, "2001:db8:9::1".parse().unwrap()),
            Outcome::Direct
        );

        // Truly offline (no uplink in either family): still fail-closed on both.
        let offline = Network::default();
        assert!(!offline.all_uplinks_excluded(policy.network));
        let plan_offline = plan(&policy, &offline, Some(ANCHOR_IF));
        assert!(floored(&plan_offline, Prefix::default_of(Family::V4)));
        assert!(floored(&plan_offline, Prefix::default_of(Family::V6)));
    }

    #[test]
    fn direct_wins_where_a_destination_is_listed_both_ways() {
        // Listing the default route as direct means: proxy nothing in that
        // family; ORTC omits the redundant `0.0.0.0/0 throw` too.
        let mut policy = policy(&[10_100]);
        policy.cidrs_v4 = vec![v4("0.0.0.0/0")];
        let plan = plan(&policy, &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(answer_of(&plan, Prefix::default_of(Family::V4)), None);
        assert!(!floored(&plan, Prefix::default_of(Family::V4)));
        assert!(plan
            .routes
            .iter()
            .all(|route| route.table != TABLE || route.dst.family() != Family::V4));
        assert_eq!(
            plan.observed()
                .outcome(10_100, TCP, HTTPS, "1.1.1.1".parse().unwrap()),
            Outcome::Direct
        );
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
        let phase = |op: &Op| match op {
            Op::DelRule(rule) if uid_of(rule) == 10_100 => 0u8,
            Op::PutRoute(_) => 1,
            Op::DelRoute(_) => 2,
            Op::AddRule(rule) if uid_of(rule) == 10_200 => 3,
            other => panic!("unexpected write {other:?}"),
        };
        let ops = transition(&before.observed(), &after);
        let order: Vec<u8> = ops.iter().map(phase).collect();
        assert!(order.windows(2).all(|pair| pair[0] <= pair[1]), "{order:?}");
        // Only the leaving/arriving UID entry rules move (2 each, v4+v6); the
        // static dispatcher and staying UID 10_150 are untouched.
        assert_eq!(order.iter().filter(|stage| **stage == 0).count(), 2);
        assert_eq!(order.iter().filter(|stage| **stage == 3).count(), 2);
        let put_keys: Vec<_> = ops
            .iter()
            .filter_map(|op| match op {
                Op::PutRoute(r) => Some((std::cmp::Reverse(r.dst.len()), rank(r.verdict))),
                _ => None,
            })
            .collect();
        assert!(!put_keys.is_empty());
        assert!(put_keys.windows(2).all(|w| w[0] <= w[1]), "{put_keys:?}");
        let del_keys: Vec<_> = ops
            .iter()
            .filter_map(|op| match op {
                Op::DelRoute(r) => Some((r.dst.len(), std::cmp::Reverse(rank(r.verdict)))),
                _ => None,
            })
            .collect();
        assert!(!del_keys.is_empty());
        assert!(del_keys.windows(2).all(|w| w[0] <= w[1]), "{del_keys:?}");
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
        // 2 new UID ranges × 2 families = 4 adds, then 1 old range × 2 families = 2 deletes.
        assert_eq!(ops.len(), 6);
        assert!(ops[..4].iter().all(|op| matches!(op, Op::AddRule(_))));
        assert!(ops[4..].iter().all(|op| matches!(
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
        let entry = |r| uid_goto_rule(Family::V4, r);
        let rules =
            |ranges: &[UidRange]| -> Vec<Rule> { ranges.iter().copied().map(entry).collect() };
        // Overlapping, adjacent, inverted and unsorted rules normalise to one cover.
        let messy = rules(&[
            range(20, 30),
            range(5, 9),
            range(10, 12),
            range(25, 40),
            range(99, 50),
        ]);
        assert_eq!(
            uid_goto_selected(messy.iter(), Family::V4),
            vec![range(5, 12), range(20, 40)]
        );
        // Another family, action, transport, or port is not a UID entry rule.
        assert!(uid_goto_selected(messy.iter(), Family::V6).is_empty());
        let elsewhere = Rule {
            action: RuleAction::Goto(TRAFFIC_TCP_PRIORITY),
            ..entry(range(1, 2))
        };
        assert!(uid_goto_selected([elsewhere].iter(), Family::V4).is_empty());
        let unbounded = Rule {
            uids: None,
            ..entry(range(1, 2))
        };
        assert!(uid_goto_selected([unbounded].iter(), Family::V4).is_empty());
        let proto_only = Rule {
            transport: Some(TCP),
            ..entry(range(1, 2))
        };
        assert!(uid_goto_selected([proto_only].iter(), Family::V4).is_empty());
        let narrowed = Rule {
            dport: Some(PortRange::only(HTTPS)),
            ..entry(range(1, 2))
        };
        assert!(uid_goto_selected([narrowed].iter(), Family::V4).is_empty());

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
            action: RuleAction::ToTable(20_260),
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
        // The kernel permits the same rule twice; one copy is surplus (8990 is
        // first in `wanted.rules`, so it carries `del_rank = 0` before `stray_rule`).
        let duplicate = *wanted.rules.iter().next().unwrap();
        assert!(is_uid_goto_rule(&duplicate));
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
                Op::DelRule(duplicate),
                Op::DelRule(stray_rule),
                Op::DelRoute(surplus),
                Op::DelRoute(unranked),
                Op::DelRoute(stray_route),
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
    /// list, an uplink that is there, gone, or switched off by `[network]`,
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
        policy.network.wifi = rng.below(4) != 0;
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
        // 4 ranges + 6 static dispatcher rules = 10/family (20 total).
        assert_eq!(planned.rules.len(), 20);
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
            action: RuleAction::ToTable(TABLE),
            uids: Some(UidRange { first, last }),
            transport: Some(TCP),
            dport: None,
        };
        // Disjoint ranges + duplicated across families/priorities + overlapping.
        let rules = vec![
            make(Family::V4, TRAFFIC_TCP_PRIORITY, 10_000, 10_009),
            make(Family::V6, TRAFFIC_TCP_PRIORITY, 10_000, 10_009),
            make(Family::V4, LOOKUP_TCP_PRIORITY, 10_005, 10_014),
            make(Family::V4, TRAFFIC_TCP_PRIORITY, 10_100, 10_109),
            make(Family::V6, TRAFFIC_TCP_PRIORITY, 20_000, 20_000),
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
            priority: TRAFFIC_TCP_PRIORITY,
            action: RuleAction::ToTable(TABLE),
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
            priority: TRAFFIC_TCP_PRIORITY,
            action: RuleAction::ToTable(TABLE),
            uids: Some(UidRange {
                first: 20_000,
                last: 10_000,
            }),
            transport: Some(TCP),
            dport: None,
        });
        inverted.rules.push(Rule {
            family: Family::V4,
            priority: TRAFFIC_TCP_PRIORITY,
            action: RuleAction::ToTable(TABLE),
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
        // Blacklist: 0/1 + 128/1 collapses to empty IPv4 TABLE (implicit Direct).
        let mut all_direct = policy(&[10_100]);
        all_direct.cidrs_v4 = vec![v4("0.0.0.0/1"), v4("128.0.0.0/1")];
        let p_all = plan(&all_direct, &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(answer_of(&p_all, Prefix::default_of(Family::V4)), None);
        assert!(!floored(&p_all, Prefix::default_of(Family::V4)));
        assert!(p_all
            .routes
            .iter()
            .all(|r| r.table != TABLE || r.dst.family() != Family::V4));
        assert_eq!(
            p_all
                .observed()
                .outcome(10_100, TCP, HTTPS, "8.8.8.8".parse().unwrap()),
            Outcome::Direct
        );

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
            let mut rules: BTreeSet<Rule> = dispatcher_rules(family).into_iter().collect();
            rules.insert(uid_goto_rule(family, UidRange::single(10_000)));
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
                rules: rules.iter().copied().collect(),
                routes: vec![local_route],
            };
            let shadowing_floor = Route {
                table: TABLE,
                dst: narrow_floor,
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
            };
            let desired_shadow = Plan {
                rules: rules.clone(),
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
            let observed_disjoint = Observed {
                rules: rules.iter().copied().collect(),
                routes: vec![narrow_local],
            };
            let other_floor = Route {
                table: TABLE,
                dst: disjoint_floor,
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
            };
            let desired_disjoint = Plan {
                rules,
                routes: vec![narrow_local, other_floor],
            };
            let ops_disjoint = transition(&observed_disjoint, &desired_disjoint);
            assert!(
                !has_possible_withdrawal(&observed_disjoint, &desired_disjoint, &ops_disjoint),
                "disjoint floor {disjoint_floor:?} must not signal withdrawal on {narrow_floor:?}"
            );
        }
    }

    fn eval_raw_ortc(
        width: u8,
        direct: &[(u128, u8)],
        proxied: &[(u128, u8)],
        addr: u128,
    ) -> Color {
        let mut best: Option<(u8, Color)> = None;
        for &(p, len) in direct {
            if (addr & mask_w(width, len)) == p && best.is_none_or(|(bl, _)| len > bl) {
                best = Some((len, Color::Direct));
            }
        }
        for &(p, len) in proxied {
            if (addr & mask_w(width, len)) == p && best.is_none_or(|(bl, _)| len > bl) {
                best = Some((len, Color::Proxied));
            }
        }
        best.map_or(Color::Direct, |(_, c)| c)
    }

    fn assert_no_unresolved_goto(kernel: &Observed) {
        for family in Family::ALL {
            for rule in kernel.rules.iter().filter(|r| r.family == family) {
                if let RuleAction::Goto(target) = rule.action {
                    assert!(
                        target > rule.priority
                            && kernel
                                .rules
                                .iter()
                                .any(|r| r.family == family && r.priority == target),
                        "unresolved goto {rule:?} in {family:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn ortc_is_exact_and_minimal_including_0_1_minus_0_8_and_reserved_v6_127() {
        // `0/1 \ 0/8` given as 7 disjoint whitelist prefixes collapses to
        // `0/1` (Proxied, 2 routes) + `0/8` (Direct, 1 route) = 3 routes.
        let raw_0_1_minus_0_8: Vec<(u128, u8)> = [
            "1.0.0.0/8",
            "2.0.0.0/7",
            "4.0.0.0/6",
            "8.0.0.0/5",
            "16.0.0.0/4",
            "32.0.0.0/3",
            "64.0.0.0/2",
        ]
        .into_iter()
        .map(|s| {
            let c = v4(s);
            (u128::from(u32::from(c.addr())), c.prefix_len())
        })
        .collect();
        let (d, p) = ortc_family(32, ListMode::Whitelist, &raw_0_1_minus_0_8, &[]);
        assert_eq!(d.len() + 2 * p.len(), 3, "d={d:?} p={p:?}");
        assert_eq!(d, vec![(0, 8)]);
        assert_eq!(p, vec![(0, 1)]);

        // Inside `plan()`, `reserved_v4()` also excludes `127.0.0.0/8` inside
        // `0/1`, yielding `0/1` (Local+Floor) + `0/8` (Throw) + `127/8` (Throw) = 4 routes.
        let mut wl = policy(&[10_100]);
        wl.cidr_mode = ListMode::Whitelist;
        wl.cidrs_v4 = [
            "1.0.0.0/8",
            "2.0.0.0/7",
            "4.0.0.0/6",
            "8.0.0.0/5",
            "16.0.0.0/4",
            "32.0.0.0/3",
            "64.0.0.0/2",
        ]
        .into_iter()
        .map(v4)
        .collect();
        let planned = plan(&wl, &dual_stack(), Some(ANCHOR_IF));
        let v4_table_routes: usize = planned
            .routes
            .iter()
            .filter(|r| r.table == TABLE && r.dst.family() == Family::V4)
            .count();
        assert_eq!(v4_table_routes, 4);

        // `126.0.0.0/7` with `127.0.0.0/8` reserved -> emit only `126.0.0.0/8`
        // (2 routes) instead of `126.0.0.0/7` + `127.0.0.0/8 throw` (3 routes).
        wl.cidrs_v4 = vec![v4("126.0.0.0/7")];
        let p_126 = plan(&wl, &dual_stack(), Some(ANCHOR_IF));
        assert_eq!(
            p_126
                .routes
                .iter()
                .filter(|r| r.table == TABLE && r.dst.family() == Family::V4)
                .count(),
            2
        );
        assert!(matches!(
            answer_of(&p_126, Prefix::V4(v4("126.0.0.0/8"))),
            Some(Verdict::Local { .. })
        ));
        assert_eq!(answer_of(&p_126, Prefix::V4(v4("127.0.0.0/8"))), None);

        // Reserved IPv6 `::/128` + `::1/128` aggregate to `::/127` in BOTH tables.
        let blk = plan(&policy(&[10_100]), &dual_stack(), Some(ANCHOR_IF));
        for table in [TABLE, LOOKUP_TABLE] {
            assert!(blk.routes.iter().any(|r| {
                r.table == table && r.dst == Prefix::V6(v6("::/127")) && is_throw(&r.verdict)
            }));
            assert!(!blk.routes.iter().any(|r| {
                r.table == table
                    && matches!(r.dst, Prefix::V6(c) if c == v6("::/128") || c == v6("::1/128"))
            }));
        }

        // Exactness & brute-force DP optimality over 500 random 16-host masks
        // in both IPv4 (`203.0.113.0/28`) and IPv6 (`2001:db8::/124`).
        let mut rng = Rng(0x027c_1234_5678_9abc);
        let base4 = u128::from(u32::from(Ipv4Addr::new(203, 0, 113, 0)));
        let base6 = u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap());
        for (width, base) in [(32u8, base4), (128u8, base6)] {
            for _ in 0..250 {
                let mask = (rng.next() & 0xffff) as u16;
                let mut user = Vec::new();
                for host in 0..16u16 {
                    if (mask & (1 << host)) != 0 {
                        user.push((base | u128::from(host), width));
                    }
                }
                // Uncompressed exact DP for the 16-leaf subtree.
                let mut dp = [[0u64; 2]; 32];
                for host in 0..16usize {
                    let is_set = (mask & (1 << host)) != 0;
                    dp[16 + host] = if is_set { [2, 0] } else { [0, 1] };
                }
                for i in (1..16).rev() {
                    let s_d = dp[2 * i][0] + dp[2 * i + 1][0];
                    let s_p = dp[2 * i][1] + dp[2 * i + 1][1];
                    dp[i] = [s_d.min(s_p + 2), s_p.min(s_d + 1)];
                }
                let (d_wl, p_wl) = ortc_family(width, ListMode::Whitelist, &user, &[]);
                assert_eq!(d_wl.len() as u64 + 2 * p_wl.len() as u64, dp[1][0]);
                for host in 0..16u16 {
                    let want = if (mask & (1 << host)) != 0 {
                        Color::Proxied
                    } else {
                        Color::Direct
                    };
                    assert_eq!(
                        eval_raw_ortc(width, &d_wl, &p_wl, base | u128::from(host)),
                        want
                    );
                }
                assert_eq!(eval_raw_ortc(width, &d_wl, &p_wl, 0), Color::Direct);

                // Blacklist: `mask` bits are Direct, everything else is Proxied.
                let mut dp_b = [[0u64; 2]; 32];
                for host in 0..16usize {
                    let is_set = (mask & (1 << host)) != 0;
                    dp_b[16 + host] = if is_set { [0, 1] } else { [2, 0] };
                }
                for i in (1..16).rev() {
                    let s_d = dp_b[2 * i][0] + dp_b[2 * i + 1][0];
                    let s_p = dp_b[2 * i][1] + dp_b[2 * i + 1][1];
                    dp_b[i] = [s_d.min(s_p + 2), s_p.min(s_d + 1)];
                }
                let (d_bl, p_bl) = ortc_family(width, ListMode::Blacklist, &user, &[]);
                assert_eq!(d_bl.len() as u64 + 2 * p_bl.len() as u64, 2 + dp_b[1][1]);
                for host in 0..16u16 {
                    let want = if (mask & (1 << host)) != 0 {
                        Color::Direct
                    } else {
                        Color::Proxied
                    };
                    assert_eq!(
                        eval_raw_ortc(width, &d_bl, &p_bl, base | u128::from(host)),
                        want
                    );
                }
                assert_eq!(eval_raw_ortc(width, &d_bl, &p_bl, 0), Color::Proxied);
            }
        }
    }

    #[test]
    fn empty_uids_and_excluded_families_emit_zero_routes() {
        let mut empty = Policy {
            cidrs_v4: vec![v4("10.0.0.0/8"), v4("192.168.0.0/16")],
            cidrs_v6: vec![v6("fc00::/7")],
            ..Policy::default()
        };
        let planned = plan(&empty, &dual_stack(), Some(ANCHOR_IF));
        assert!(planned.rules.is_empty());
        assert!(planned.routes.is_empty());

        // Root-only `uid_ranges` collapses to empty after stripping UID 0.
        empty.uid_ranges = vec![UidRange::single(0)];
        let root_only = plan(&empty, &dual_stack(), Some(ANCHOR_IF));
        assert!(root_only.rules.is_empty());
        assert!(root_only.routes.is_empty());

        // Excluded family emits zero routes (neither throws nor floors) in both tables.
        let mut p = policy(&[10_100]);
        p.cidrs_v4 = vec![v4("10.0.0.0/8")];
        p.cidrs_v6 = vec![v6("fc00::/7")];
        p.network.wifi = false;
        let wifi_off = plan(&p, &dual_stack(), Some(ANCHOR_IF));
        assert!(wifi_off.routes.is_empty());
        assert_eq!(wifi_off.rules.len(), 14);
    }

    #[test]
    fn fr_act_goto_emits_r_plus_6_rules_per_family_with_strict_ordering() {
        for r in [1u32, 2, 3, 17, 64] {
            let p = Policy {
                uid_ranges: (0..r).map(|i| UidRange::single(10_000 + i * 2)).collect(),
                ..Policy::default()
            };
            let planned = plan(&p, &dual_stack(), Some(ANCHOR_IF));
            assert_eq!(planned.rules.len(), 2 * (r as usize + 6));
            for family in Family::ALL {
                let count = planned
                    .rules
                    .iter()
                    .filter(|rule| rule.family == family)
                    .count();
                assert_eq!(count, r as usize + 6);
            }
        }
        // Cold start and full withdrawal never leave an unresolved goto.
        let target = plan(
            &policy(&[10_100, 10_102, 10_104]),
            &dual_stack(),
            Some(ANCHOR_IF),
        );
        let mut kernel = Observed::default();
        for op in transition(&Observed::default(), &target) {
            apply(&mut kernel, op);
            assert_no_unresolved_goto(&kernel);
        }
        assert!(settled(&kernel, &target));
        let ops_down = transition(&kernel, &Plan::default());
        for op in ops_down {
            apply(&mut kernel, op);
            assert_no_unresolved_goto(&kernel);
        }
        assert!(kernel.rules.is_empty() && kernel.routes.is_empty());
    }

    #[test]
    fn prefix_safety_holds_for_legacy_flat_upgrade_ortc_depth_3_and_full_withdraw() {
        let mut rng = Rng(0x7e57_9070_0001_beef);
        let test_flows = flows();
        let make_legacy_observed = |p: &Policy, net: &Network, anchor: Option<u32>| -> Observed {
            let mut obs = plan(p, net, anchor).observed();
            obs.rules.clear();
            for range in p.effective_uid_ranges() {
                for family in Family::ALL {
                    for transport in [TCP, UDP] {
                        obs.rules.push(Rule {
                            family,
                            priority: LEGACY_LOOKUP_PRIORITY,
                            action: RuleAction::ToTable(LOOKUP_TABLE),
                            uids: Some(range),
                            transport: Some(transport),
                            dport: Some(PortRange::only(DNS_PORT)),
                        });
                        obs.rules.push(Rule {
                            family,
                            priority: LEGACY_TRAFFIC_PRIORITY,
                            action: RuleAction::ToTable(TABLE),
                            uids: Some(range),
                            transport: Some(transport),
                            dport: None,
                        });
                    }
                }
            }
            obs
        };

        // 1. Live upgrade from legacy 8999/9000 flat rules -> FR_ACT_GOTO.
        for case in 0..400 {
            let (old_p, old_n, old_a) = random_state(&mut rng);
            let (new_p, new_n, new_a) = random_state(&mut rng);
            let before = make_legacy_observed(&old_p, &old_n, old_a);
            let after_plan = plan(&new_p, &new_n, new_a);
            let was = outcomes(&before, &test_flows);
            let will = outcomes(&after_plan.observed(), &test_flows);
            let mut kernel = before.clone();
            for (step, op) in transition(&before, &after_plan).into_iter().enumerate() {
                apply(&mut kernel, op);
                assert_no_unresolved_goto(&kernel);
                for (i, now) in outcomes(&kernel, &test_flows).into_iter().enumerate() {
                    assert!(
                        now == was[i] || now == will[i],
                        "legacy case {case} step {step}: {:?} was {:?}, will {:?}, now {now:?} after {op:?}",
                        test_flows[i],
                        was[i],
                        will[i]
                    );
                }
            }
            assert!(settled(&kernel, &after_plan));
        }

        // 2. Explicit depth-4 ORTC alternation: `0/0 P -> 203.0.113.0/26 D ->
        // 203.0.113.0/30 P -> 203.0.113.0/32 D` (4 routes vs 5 `Throw`s if
        // `0/0 P` were kept flat) transitioning to flat `0/0 P`, floor-only,
        // and full withdraw must never produce a third outcome.
        let mut deep_p = policy(&[10_000]);
        deep_p.cidrs_v4 = vec![
            v4("203.0.113.0/32"),
            v4("203.0.113.4/30"),
            v4("203.0.113.8/29"),
            v4("203.0.113.16/28"),
            v4("203.0.113.32/27"),
        ];
        let deep_plan = plan(&deep_p, &dual_stack(), Some(ANCHOR_IF));
        assert!(matches!(
            answer_of(&deep_plan, Prefix::default_of(Family::V4)),
            Some(Verdict::Local { .. })
        ));
        assert_eq!(
            answer_of(&deep_plan, Prefix::V4(v4("203.0.113.0/26"))),
            Some(Verdict::Throw)
        );
        assert!(matches!(
            answer_of(&deep_plan, Prefix::V4(v4("203.0.113.0/30"))),
            Some(Verdict::Local { .. })
        ));
        assert_eq!(
            answer_of(&deep_plan, Prefix::V4(v4("203.0.113.0/32"))),
            Some(Verdict::Throw)
        );
        let flat_plan = plan(&policy(&[10_000]), &dual_stack(), Some(ANCHOR_IF));
        let bare_plan = plan(&deep_p, &dual_stack(), None);
        let mut deep_flows = test_flows;
        for host in [32u8, 63, 64] {
            deep_flows.push((
                10_000,
                TCP,
                HTTPS,
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, host)),
            ));
        }
        for (start, end) in [
            (Observed::default(), &deep_plan),
            (deep_plan.observed(), &flat_plan),
            (flat_plan.observed(), &deep_plan),
            (deep_plan.observed(), &bare_plan),
            (bare_plan.observed(), &deep_plan),
            (deep_plan.observed(), &Plan::default()),
        ] {
            let was = outcomes(&start, &deep_flows);
            let will = outcomes(&end.observed(), &deep_flows);
            let mut kernel = start.clone();
            for op in transition(&start, end) {
                apply(&mut kernel, op);
                assert_no_unresolved_goto(&kernel);
                for (i, now) in outcomes(&kernel, &deep_flows).into_iter().enumerate() {
                    assert!(
                        now == was[i] || now == will[i],
                        "deep ORTC transition: {:?} was {:?}, will {:?}, now {now:?} after {op:?}",
                        deep_flows[i],
                        was[i],
                        will[i]
                    );
                }
            }
            assert!(settled(&kernel, end));
        }
    }

    #[test]
    fn has_possible_withdrawal_handles_large_disjoint_whitelist_swap() {
        let n = 2048u32;
        let mut p_a = policy(&[10_100]);
        p_a.cidr_mode = ListMode::Whitelist;
        p_a.cidrs_v4 = (0..n)
            .map(|i| {
                Ipv4Cidr::from_octets([10, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 0], 31)
                    .unwrap()
            })
            .collect();
        let mut p_b = policy(&[10_100]);
        p_b.cidr_mode = ListMode::Whitelist;
        p_b.cidrs_v4 = (0..n)
            .map(|i| {
                Ipv4Cidr::from_octets([11, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 0], 31)
                    .unwrap()
            })
            .collect();

        let obs_a = plan(&p_a, &dual_stack(), Some(ANCHOR_IF)).observed();
        let des_b = plan(&p_b, &dual_stack(), Some(ANCHOR_IF));
        let ops_swap = transition(&obs_a, &des_b);
        assert!(has_possible_withdrawal(&obs_a, &des_b, &ops_swap));

        // Purely additive 2048-CIDR whitelist growth (no withdrawal) stays fast
        // and returns `false` (even with 2048 new `PutRoute(Unreachable)` ops).
        let mut p_ab = p_a.clone();
        p_ab.cidrs_v4.extend_from_slice(&p_b.cidrs_v4);
        let des_ab = plan(&p_ab, &dual_stack(), Some(ANCHOR_IF));
        let ops_add = transition(&obs_a, &des_ab);
        assert!(!has_possible_withdrawal(&obs_a, &des_ab, &ops_add));

        // Uncovered floor-only addition (disjoint `PutRoute(Unreachable)` with
        // no `Local` at the same prefix) exercises the lazy `LocalPrefixIndex`.
        let mut des_floors = des_b.clone();
        des_floors
            .routes
            .retain(|r| r.table != TABLE || !is_local(&r.verdict));
        des_floors
            .routes
            .extend(obs_a.routes.iter().filter(|r| r.table == TABLE).copied());
        des_floors.routes.sort_unstable_by_key(route_key);
        let ops_floors = transition(&obs_a, &des_floors);
        assert!(!has_possible_withdrawal(&obs_a, &des_floors, &ops_floors));

        // Deleting a static dispatcher rule conservatively reports withdrawal.
        let mut no_skip = des_b.clone();
        no_skip.rules.retain(|r| !is_skip_rule(r));
        let ops_no_skip = vec![Op::DelRule(dispatcher_rules(Family::V4)[0])];
        assert!(has_possible_withdrawal(&obs_a, &no_skip, &ops_no_skip));

        // Repairing a missing `SKIP_RULE_PRIORITY` (8991) rule while rules and
        // `Local` routes exist restricts unselected UIDs that had fallen through.
        let obs_no_skip = no_skip.observed();
        let skip_v4 = dispatcher_rules(Family::V4)
            .into_iter()
            .find(is_skip_rule)
            .expect("skip rule");
        assert!(has_possible_withdrawal(
            &obs_no_skip,
            &des_b,
            &[Op::AddRule(skip_v4)]
        ));
    }
}
