//! CIDR canonicalisation and the reserved destination set.
//!
//! See `docs/spec/dataplane.md` and `docs/spec/control.md`. The reserved set
//! below is not a convenience default: every entry names something that cannot
//! be delivered to a proxy at all. What merely should not be — the local
//! network — is the
//! configuration's to say, and [`PRIVATE_PREFIXES`] is what a fresh
//! installation says.
//!
//! Nothing here does I/O; a caller hands in the text.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::engine_config::{LISTEN_V4, LISTEN_V6};

/// Destinations that are never proxied, whatever the user config says.
/// [`reserved_v4`] adds the listener host route from the engine identity
/// rather than duplicating its address here.
///
/// * `0/8`, `127/8`, `169.254/16`, `224/4` and the limited broadcast cannot
///   be delivered to a proxy at all: they are this host, this link, or a
///   group.
/// * The listener's own address is reserved because sing-box's TProxy UDP
///   write-back binds the original destination with `IP_TRANSPARENT`; if a
///   selected app could target the listener, the write-back would collide
///   with the listener itself (upstream issue #3646). It
///   is the exact address, never its prefix: reserving a whole prefix
///   collided with sing-box's conventional fakeip range and made fakeip fail
///   silently and completely (`docs/spec/engine.md`).
///
/// Private address space is deliberately absent. Nothing about `10/8` makes
/// it undeliverable; whether the local network is direct is a decision, and
/// decisions are the configuration's.
/// Pre-aggregated and sorted in canonical `(addr, prefix_len)` order (no two
/// entries overlap or form aligned buddies), avoiding re-aggregation on `plan()`.
pub(crate) const RESERVED_V4: [Ipv4Cidr; 6] = [
    const_v4(0, 0, 0, 0, 8),
    const_v4(127, 0, 0, 0, 8),
    const_v4(169, 254, 0, 0, 16),
    Ipv4Cidr {
        addr: LISTEN_V4,
        prefix_len: 32,
    },
    const_v4(224, 0, 0, 0, 4),
    const_v4(255, 255, 255, 255, 32),
];

/// IPv6 counterpart of [`RESERVED_V4`].
const RESERVED_V6: [Ipv6Cidr; 5] = [
    const_v6([0; 8], 128),
    const_v6([0, 0, 0, 0, 0, 0, 0, 1], 128),
    const_v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    const_v6([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
    Ipv6Cidr {
        addr: LISTEN_V6,
        prefix_len: 128,
    },
];

/// Pre-aggregated, sorted equivalent of [`RESERVED_V6`] (`::/128` + `::1/128`
/// collapsed into `::/127`).
pub(crate) const RESERVED_V6_AGG: [Ipv6Cidr; 4] = [
    const_v6([0; 8], 127),
    Ipv6Cidr {
        addr: LISTEN_V6,
        prefix_len: 128,
    },
    const_v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    const_v6([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
];

const fn const_v4(a: u8, b: u8, c: u8, d: u8, prefix_len: u8) -> Ipv4Cidr {
    let addr = Ipv4Addr::new(a, b, c, d);
    assert!(prefix_len <= 32 && (addr.to_bits() & !mask32(prefix_len)) == 0);
    Ipv4Cidr { addr, prefix_len }
}

const fn const_v6(segs: [u16; 8], prefix_len: u8) -> Ipv6Cidr {
    let [a, b, c, d, e, f, g, h] = segs;
    let addr = Ipv6Addr::new(a, b, c, d, e, f, g, h);
    assert!(prefix_len <= 128 && (addr.to_bits() & !mask128(prefix_len)) == 0);
    Ipv6Cidr { addr, prefix_len }
}

/// Private address space: RFC 1918 and unique local addresses.
///
/// This is not a reserved set. It is what the shipped `flux.toml` lists as
/// direct, so that a fresh installation leaves the local network alone, and
/// what `check` looks for when it explains what leaving it out means.
pub const PRIVATE_PREFIXES: &[&str] =
    &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];

/// Why a user-supplied prefix was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidrError {
    /// The text was not `address/prefixlen`, or the address was not itself
    /// canonical (leading zeros, uncompressed IPv6, and the like).
    Malformed(String),
    /// `prefixlen` exceeded the family width.
    PrefixTooLong(u8),
    /// Host bits were set below `prefixlen`, so the text was not canonical.
    HostBitsSet(String),
}

/// A canonical IPv4 prefix: the address has no bits set below `prefix_len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Cidr {
    addr: Ipv4Addr,
    prefix_len: u8,
}

/// A canonical IPv6 prefix: the address has no bits set below `prefix_len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv6Cidr {
    addr: Ipv6Addr,
    prefix_len: u8,
}

fn split_prefix(text: &str) -> Result<(&str, &str, u8), CidrError> {
    let (addr, len) = text
        .split_once('/')
        .ok_or_else(|| CidrError::Malformed(text.to_string()))?;
    if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CidrError::Malformed(text.to_string()));
    }
    let prefix_len: u8 = len
        .parse()
        .map_err(|_| CidrError::Malformed(text.to_string()))?;
    Ok((addr, len, prefix_len))
}

fn has_leading_zero(digits: &str) -> bool {
    digits.len() > 1 && digits.starts_with('0')
}

/// Fixed stack buffer for allocation-free canonical IPv6 formatting check
/// (max RFC 5952 IPv6 string length is 39 bytes).
struct StackBuf {
    bytes: [u8; 48],
    len: usize,
}

impl std::fmt::Write for StackBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        if end > self.bytes.len() {
            return Err(std::fmt::Error);
        }
        self.bytes[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

impl Ipv4Cidr {
    /// The IPv4 default prefix `0.0.0.0/0`.
    pub const DEFAULT: Self = const_v4(0, 0, 0, 0, 0);

    /// Network address, already masked to `prefix_len`.
    pub fn addr(self) -> Ipv4Addr {
        self.addr
    }

    /// Prefix length in bits, `0..=32`.
    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Reconstructs a prefix from octets. Rejects a non-canonical address.
    pub fn from_octets(octets: [u8; 4], prefix_len: u8) -> Result<Self, CidrError> {
        if prefix_len > 32 {
            return Err(CidrError::PrefixTooLong(prefix_len));
        }
        let addr = Ipv4Addr::from(octets);
        let bits = u32::from(addr);
        if bits & !mask32(prefix_len) != 0 {
            return Err(CidrError::HostBitsSet(format!("{addr}/{prefix_len}")));
        }
        Ok(Self { addr, prefix_len })
    }
    /// Parses a canonical `a.b.c.d/n`.
    ///
    /// Rejects a missing prefix, a prefix above 32, a non-canonical address
    /// (Rust's parser already refuses leading zeros), and any host bits set
    /// below the prefix. It never silently masks: a non-canonical prefix is a
    /// configuration error, not something to fix up.
    pub fn parse(text: &str) -> Result<Self, CidrError> {
        let (addr_str, len_str, prefix_len) = split_prefix(text)?;
        if prefix_len > 32 {
            return Err(CidrError::PrefixTooLong(prefix_len));
        }
        if has_leading_zero(len_str) {
            return Err(CidrError::Malformed(text.to_string()));
        }
        // `Ipv4Addr::from_str` already refuses leading zeros and whitespace,
        // so any successful parse is in canonical dotted-decimal form.
        let addr: Ipv4Addr = addr_str
            .parse()
            .map_err(|_| CidrError::Malformed(text.to_string()))?;
        let bits = u32::from(addr);
        let mask = mask32(prefix_len);
        if bits & !mask != 0 {
            return Err(CidrError::HostBitsSet(text.to_string()));
        }
        Ok(Self { addr, prefix_len })
    }

    /// Parses an `addr/n` prefix matching Go `netip.ParsePrefix(...).Masked()`
    /// semantics: validates syntax and masks any host bits below `prefix_len`
    /// so non-canonical engine ranges (e.g. `192.168.1.1/24`) cannot bypass
    /// overlap checks while malformed strings still fail cleanly.
    pub fn parse_masked(text: &str) -> Result<Self, CidrError> {
        let (addr_str, _, prefix_len) = split_prefix(text.trim())?;
        if prefix_len > 32 {
            return Err(CidrError::PrefixTooLong(prefix_len));
        }
        let addr: Ipv4Addr = addr_str
            .parse()
            .map_err(|_| CidrError::Malformed(text.to_string()))?;
        let masked = Ipv4Addr::from(u32::from(addr) & mask32(prefix_len));
        Ok(Self {
            addr: masked,
            prefix_len,
        })
    }

    /// Whether every address in `other` is also in `self`.
    ///
    /// A shorter prefix cannot be contained in a longer one however the bits
    /// line up, so the length test comes first.
    pub fn contains_prefix(self, other: &Self) -> bool {
        other.prefix_len >= self.prefix_len
            && u32::from(other.addr) & mask32(self.prefix_len) == u32::from(self.addr)
    }

    /// Whether `self` and `other` share at least one IPv4 address (symmetric).
    pub fn overlaps(self, other: Self) -> bool {
        let mask = mask32(self.prefix_len.min(other.prefix_len));
        u32::from(self.addr) & mask == u32::from(other.addr) & mask
    }

    /// Whether `address` is inside this prefix.
    pub fn contains(self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask32(self.prefix_len) == u32::from(self.addr)
    }
}

impl std::fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl Ipv6Cidr {
    /// The IPv6 default prefix `::/0`.
    pub const DEFAULT: Self = const_v6([0; 8], 0);

    /// Network address, already masked to `prefix_len`.
    pub fn addr(self) -> Ipv6Addr {
        self.addr
    }

    /// Prefix length in bits, `0..=128`.
    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Reconstructs a prefix from octets. Rejects a non-canonical address.
    pub fn from_octets(octets: [u8; 16], prefix_len: u8) -> Result<Self, CidrError> {
        if prefix_len > 128 {
            return Err(CidrError::PrefixTooLong(prefix_len));
        }
        let addr = Ipv6Addr::from(octets);
        let bits = u128::from(addr);
        if bits & !mask128(prefix_len) != 0 {
            return Err(CidrError::HostBitsSet(format!("{addr}/{prefix_len}")));
        }
        Ok(Self { addr, prefix_len })
    }
    /// Parses a canonical `addr/n`. See [`Ipv4Cidr::parse`] for the rules.
    pub fn parse(text: &str) -> Result<Self, CidrError> {
        let (addr_str, len_str, prefix_len) = split_prefix(text)?;
        if prefix_len > 128 {
            return Err(CidrError::PrefixTooLong(prefix_len));
        }
        if has_leading_zero(len_str) {
            return Err(CidrError::Malformed(text.to_string()));
        }
        let addr: Ipv6Addr = addr_str
            .parse()
            .map_err(|_| CidrError::Malformed(text.to_string()))?;
        let mut buf = StackBuf {
            bytes: [0u8; 48],
            len: 0,
        };
        if write!(buf, "{addr}").is_err() || addr_str.as_bytes() != &buf.bytes[..buf.len] {
            return Err(CidrError::Malformed(text.to_string()));
        }
        let bits = u128::from(addr);
        let mask = mask128(prefix_len);
        if bits & !mask != 0 {
            return Err(CidrError::HostBitsSet(text.to_string()));
        }
        Ok(Self { addr, prefix_len })
    }

    /// Parses an `addr/n` IPv6 prefix matching Go `netip.ParsePrefix(...).Masked()`
    /// semantics: accepts uppercase/uncompressed syntax and masks any host bits
    /// below `prefix_len` so non-canonical engine ranges (e.g. `fc00::1/18` or
    /// `FD00::/8`) cannot bypass overlap checks while malformed inputs fail.
    pub fn parse_masked(text: &str) -> Result<Self, CidrError> {
        let (addr_str, _, prefix_len) = split_prefix(text.trim())?;
        if prefix_len > 128 {
            return Err(CidrError::PrefixTooLong(prefix_len));
        }
        let addr: Ipv6Addr = addr_str
            .parse()
            .map_err(|_| CidrError::Malformed(text.to_string()))?;
        let masked = Ipv6Addr::from(u128::from(addr) & mask128(prefix_len));
        Ok(Self {
            addr: masked,
            prefix_len,
        })
    }

    /// Whether every address in `other` is also in `self`. See
    /// [`Ipv4Cidr::contains_prefix`].
    pub fn contains_prefix(self, other: &Self) -> bool {
        other.prefix_len >= self.prefix_len
            && u128::from(other.addr) & mask128(self.prefix_len) == u128::from(self.addr)
    }

    /// Whether `self` and `other` share at least one IPv6 address (symmetric).
    pub fn overlaps(self, other: Self) -> bool {
        let mask = mask128(self.prefix_len.min(other.prefix_len));
        u128::from(self.addr) & mask == u128::from(other.addr) & mask
    }

    /// Whether `address` is inside this prefix.
    pub fn contains(self, address: Ipv6Addr) -> bool {
        u128::from(address) & mask128(self.prefix_len) == u128::from(self.addr)
    }
}

impl std::fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

pub(crate) const fn mask32(prefix_len: u8) -> u32 {
    match prefix_len {
        0 => 0,
        n if n >= 32 => u32::MAX,
        n => u32::MAX << (32 - n),
    }
}

pub(crate) const fn mask128(prefix_len: u8) -> u128 {
    match prefix_len {
        0 => 0,
        n if n >= 128 => u128::MAX,
        n => u128::MAX << (128 - n),
    }
}

fn aggregate<C: Copy + Ord>(
    cidrs: &[C],
    width: u32,
    contains: fn(C, &C) -> bool,
    parts: fn(C) -> (u128, u8),
    build: fn(u128, u8) -> C,
) -> Vec<C> {
    if cidrs.len() <= 1 {
        return cidrs.to_vec();
    }
    let mut sorted = cidrs.to_vec();
    sorted.sort_unstable();
    let mut out: Vec<C> = Vec::with_capacity(sorted.len());
    for cidr in sorted {
        if out.last().is_some_and(|&last| contains(last, &cidr)) {
            continue;
        }
        out.push(cidr);
        while out.len() >= 2 {
            let len = out.len();
            let (a_bits, a_len) = parts(out[len - 2]);
            let (b_bits, b_len) = parts(out[len - 1]);
            if a_len != b_len || a_len == 0 {
                break;
            }
            let bit = 1u128 << (width - u32::from(a_len));
            if (a_bits ^ b_bits) == bit && (a_bits & bit) == 0 {
                out.pop();
                out[len - 2] = build(a_bits, a_len - 1);
            } else {
                break;
            }
        }
    }
    out
}

/// Collapses `cidrs` into its unique minimal cover of pairwise-disjoint
/// canonical IPv4 prefixes (removing duplicates/subsumed subnets and merging
/// aligned buddy pairs up to `/0`).
///
/// The returned prefixes are sorted in canonical ascending `(addr, prefix_len)`
/// order and cover the exact same set of IPv4 addresses as `cidrs`.
pub fn aggregate_v4(cidrs: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    aggregate(
        cidrs,
        32,
        Ipv4Cidr::contains_prefix,
        |c| (u128::from(u32::from(c.addr)), c.prefix_len),
        |bits, prefix_len| Ipv4Cidr {
            addr: Ipv4Addr::from(bits as u32),
            prefix_len,
        },
    )
}

/// Collapses `cidrs` into its unique minimal cover of pairwise-disjoint
/// canonical IPv6 prefixes (removing duplicates/subsumed subnets and merging
/// aligned buddy pairs up to `/0`).
///
/// The returned prefixes are sorted in canonical ascending `(addr, prefix_len)`
/// order and cover the exact same set of IPv6 addresses as `cidrs`.
pub fn aggregate_v6(cidrs: &[Ipv6Cidr]) -> Vec<Ipv6Cidr> {
    aggregate(
        cidrs,
        128,
        Ipv6Cidr::contains_prefix,
        |c| (u128::from(c.addr), c.prefix_len),
        |bits, prefix_len| Ipv6Cidr {
            addr: Ipv6Addr::from(bits),
            prefix_len,
        },
    )
}

/// The reserved IPv4 prefixes. The listener `/32` is derived from [`LISTEN_V4`].
pub const fn reserved_v4() -> &'static [Ipv4Cidr] {
    &RESERVED_V4
}

/// The reserved IPv6 prefixes. The listener `/128` is derived from [`LISTEN_V6`].
pub const fn reserved_v6() -> &'static [Ipv6Cidr] {
    &RESERVED_V6
}

#[cfg(test)]
mod tests {
    use super::*;

    // IPv4/IPv6 CIDR canonicalisation, fixed bypass injection, LPM key
    // encoding, capacity ceiling.

    #[test]
    fn parses_canonical_v4_prefixes() {
        let c = Ipv4Cidr::parse("192.168.0.0/16").expect("canonical");
        assert_eq!(c.addr, Ipv4Addr::new(192, 168, 0, 0));
        assert_eq!(c.prefix_len, 16);
        assert_eq!(c.to_string(), "192.168.0.0/16");

        assert_eq!(
            Ipv4Cidr::parse("0.0.0.0/0").expect("default route"),
            Ipv4Cidr {
                addr: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0
            }
        );
    }

    #[test]
    fn rejects_non_canonical_v4() {
        // Host bits set below the prefix.
        assert!(matches!(
            Ipv4Cidr::parse("192.168.0.1/16"),
            Err(CidrError::HostBitsSet(_))
        ));
        // Prefix wider than the family.
        assert_eq!(
            Ipv4Cidr::parse("10.0.0.0/33"),
            Err(CidrError::PrefixTooLong(33))
        );
        // Missing prefix.
        assert!(matches!(
            Ipv4Cidr::parse("10.0.0.0"),
            Err(CidrError::Malformed(_))
        ));
        // Leading zeros are ambiguous (octal) and Rust's parser refuses them.
        assert!(matches!(
            Ipv4Cidr::parse("010.0.0.0/8"),
            Err(CidrError::Malformed(_))
        ));
    }

    #[test]
    fn parses_and_canonicalises_v6() {
        let c = Ipv6Cidr::parse("2001:db8::2/128").expect("canonical");
        assert_eq!(c.prefix_len, 128);
        // Display is the canonical compressed form.
        assert_eq!(c.to_string(), "2001:db8::2/128");

        assert!(matches!(
            Ipv6Cidr::parse("2001:db8::1/32"),
            Err(CidrError::HostBitsSet(_))
        ));
        assert_eq!(
            Ipv6Cidr::parse("::/129"),
            Err(CidrError::PrefixTooLong(129))
        );
        assert!(matches!(
            Ipv6Cidr::parse("2001:0db8:0:1:0:0:0:2/128"),
            Err(CidrError::Malformed(_))
        ));
        assert!(matches!(
            Ipv6Cidr::parse("2001:DB8:0:1::2/128"),
            Err(CidrError::Malformed(_))
        ));
    }

    #[test]
    fn containment_follows_the_prefix_bits() {
        let lan = Ipv4Cidr::parse("192.168.0.0/16").unwrap();
        assert!(lan.contains(Ipv4Addr::new(192, 168, 255, 1)));
        assert!(!lan.contains(Ipv4Addr::new(192, 169, 0, 1)));
        assert!(lan.contains_prefix(&Ipv4Cidr::parse("192.168.4.0/24").unwrap()));
        assert!(!lan.contains_prefix(&Ipv4Cidr::parse("192.0.0.0/8").unwrap()));
        let everything = Ipv4Cidr::parse("0.0.0.0/0").unwrap();
        assert!(everything.contains(Ipv4Addr::new(8, 8, 8, 8)));

        let ula = Ipv6Cidr::parse("fc00::/7").unwrap();
        assert!(ula.contains("fd12:3456::1".parse().unwrap()));
        assert!(!ula.contains("2001:db8::1".parse().unwrap()));
        let host = Ipv6Cidr::parse("2001:db8::2/128").unwrap();
        assert!(host.contains("2001:db8::2".parse().unwrap()));
        assert!(!host.contains("2001:db8::3".parse().unwrap()));

        // Symmetric overlap catches wider fakeip ranges like `fc00::/6` vs `fc00::/7`.
        let wider_v6 = Ipv6Cidr::parse("fc00::/6").unwrap();
        assert!(ula.overlaps(wider_v6));
        assert!(wider_v6.overlaps(ula));
        assert!(!ula.overlaps(host));
        let wider_v4 = Ipv4Cidr::parse("192.0.0.0/8").unwrap();
        assert!(lan.overlaps(wider_v4));
        assert!(wider_v4.overlaps(lan));
        assert!(!lan.overlaps(Ipv4Cidr::parse("10.0.0.0/8").unwrap()));
    }

    #[test]
    fn the_reserved_set_is_canonical_and_has_no_fakeip_collision() {
        assert_eq!(reserved_v4().len(), 6);
        assert_eq!(reserved_v6().len(), 5);
        // The old fakeip-colliding /15 must NOT be present (`docs/spec/engine.md`).
        assert!(!reserved_v4().iter().any(|cidr| cidr.prefix_len == 15));
        assert!(!reserved_v4()
            .iter()
            .any(|cidr| cidr.contains(Ipv4Addr::new(198, 18, 0, 1))));
    }

    #[test]
    fn private_space_is_canonical_and_is_not_reserved() {
        for text in PRIVATE_PREFIXES {
            match (Ipv4Cidr::parse(text), Ipv6Cidr::parse(text)) {
                (Ok(private), _) => assert!(
                    !reserved_v4()
                        .iter()
                        .any(|reserved| reserved.contains_prefix(&private)
                            || private.contains_prefix(reserved)),
                    "{text}"
                ),
                (_, Ok(private)) => assert!(
                    !reserved_v6()
                        .iter()
                        .any(|reserved| reserved.contains_prefix(&private)
                            || private.contains_prefix(reserved)),
                    "{text}"
                ),
                _ => panic!("{text} is not a canonical prefix"),
            }
        }
    }

    #[test]
    fn the_listener_is_reserved_as_an_exact_address() {
        // A /32 and a /128, never a wider prefix.
        let v4 = Ipv4Cidr {
            addr: LISTEN_V4,
            prefix_len: 32,
        };
        let v6 = Ipv6Cidr {
            addr: LISTEN_V6,
            prefix_len: 128,
        };
        assert_eq!(reserved_v4().iter().filter(|cidr| **cidr == v4).count(), 1);
        assert_eq!(reserved_v6().iter().filter(|cidr| **cidr == v6).count(), 1);
    }

    #[test]
    fn leading_plus_in_prefix_length_is_rejected() {
        assert!(Ipv4Cidr::parse("198.18.0.0/+24").is_err());
        assert!(Ipv4Cidr::parse_masked("198.18.0.0/+24").is_err());
        assert!(Ipv6Cidr::parse("2001:db8::/+32").is_err());
        assert!(Ipv6Cidr::parse_masked("2001:db8::/+32").is_err());
    }

    #[test]
    fn aggregate_v4_handles_edges_and_cascading_buddies() {
        let p = |s: &str| Ipv4Cidr::parse(s).unwrap();
        assert_eq!(aggregate_v4(&[]), vec![]);
        assert_eq!(aggregate_v4(&[p("10.0.0.0/8")]), vec![p("10.0.0.0/8")]);

        // 0/1 + 128/1 -> 0/0 without shift overflow; extra subnets subsumed.
        assert_eq!(
            aggregate_v4(&[p("128.0.0.0/1"), p("192.168.0.0/16"), p("0.0.0.0/1")]),
            vec![p("0.0.0.0/0")]
        );
        // u32::MAX top edge: .254/32 + .255/32 -> .254/31.
        assert_eq!(
            aggregate_v4(&[p("255.255.255.255/32"), p("255.255.255.254/32")]),
            vec![p("255.255.255.254/31")]
        );
        // Cascading multi-level merge with a delayed gap-filler.
        assert_eq!(
            aggregate_v4(&[
                p("10.0.0.0/24"),
                p("10.0.1.0/25"),
                p("10.0.2.0/23"),
                p("10.0.1.128/25"),
                p("10.0.1.128/26"),
            ]),
            vec![p("10.0.0.0/22")]
        );
        // Adjacent non-buddy pair must NOT merge.
        assert_eq!(
            aggregate_v4(&[p("10.0.1.0/24"), p("10.0.2.0/24")]),
            vec![p("10.0.1.0/24"), p("10.0.2.0/24")]
        );
    }

    #[test]
    fn aggregate_v6_handles_edges_and_cascading_buddies() {
        let p = |s: &str| Ipv6Cidr::parse(s).unwrap();
        assert_eq!(aggregate_v6(&[]), vec![]);
        assert_eq!(
            aggregate_v6(&[p("8000::/1"), p("::/1"), p("2001:db8::/32")]),
            vec![p("::/0")]
        );
        // u128::MAX top edge.
        assert_eq!(
            aggregate_v6(&[
                p("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
                p("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"),
            ]),
            vec![p("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127")]
        );
        assert_eq!(
            aggregate_v6(&[p("::/128"), p("::1/128")]),
            vec![p("::/127")]
        );
        // Adjacent non-buddies stay separate.
        assert_eq!(
            aggregate_v6(&[p("2001:db8:1::/48"), p("2001:db8:2::/48")]),
            vec![p("2001:db8:1::/48"), p("2001:db8:2::/48")]
        );
    }

    #[test]
    fn aggregate_is_exact_minimal_cover_on_randomized_v4_and_v6_sets() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            seed
        };

        // 200 randomized IPv4 prefix sets inside a dense 256-address universe
        // (10.0.0.0/24) so we exhaustively verify every single address 0..=255.
        for _ in 0..200 {
            let count = (next() % 24) as usize;
            let mut raw = Vec::with_capacity(count);
            for _ in 0..count {
                let len = 24 + (next() % 9) as u8; // /24..=/32
                let host = (next() & 0xff) as u32;
                let bits = (0x0a00_0000u32 | host) & mask32(len);
                raw.push(Ipv4Cidr {
                    addr: Ipv4Addr::from(bits),
                    prefix_len: len,
                });
            }
            let agg = aggregate_v4(&raw);
            // Exhaustive membership equivalence on every IP in 10.0.0.0/24.
            for host in 0..=255u32 {
                let ip = Ipv4Addr::from(0x0a00_0000u32 | host);
                assert_eq!(
                    agg.iter().any(|c| c.contains(ip)),
                    raw.iter().any(|c| c.contains(ip)),
                    "v4 coverage mismatch for {ip}: raw={raw:?} agg={agg:?}"
                );
            }
            // Pairwise disjoint, sorted, and no unmerged buddy pairs remain.
            for w in agg.windows(2) {
                assert!(w[0] < w[1]);
                assert!(!w[0].overlaps(w[1]));
                if w[0].prefix_len == w[1].prefix_len && w[0].prefix_len > 0 {
                    let bit = 1u32 << (32 - u32::from(w[0].prefix_len));
                    let a = u32::from(w[0].addr);
                    let b = u32::from(w[1].addr);
                    assert!(
                        !((a ^ b) == bit && (a & bit) == 0),
                        "unmerged buddies: {w:?}"
                    );
                }
            }
            // Idempotent.
            assert_eq!(aggregate_v4(&agg), agg);
        }

        // 200 randomized IPv6 prefix sets inside a dense 256-address /120 slice.
        let base6: u128 = u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap());
        for _ in 0..200 {
            let count = (next() % 24) as usize;
            let mut raw = Vec::with_capacity(count);
            for _ in 0..count {
                let len = 120 + (next() % 9) as u8; // /120..=/128
                let host = u128::from(next() & 0xff);
                let bits = (base6 | host) & mask128(len);
                raw.push(Ipv6Cidr {
                    addr: Ipv6Addr::from(bits),
                    prefix_len: len,
                });
            }
            let agg = aggregate_v6(&raw);
            for host in 0..=255u128 {
                let ip = Ipv6Addr::from(base6 | host);
                assert_eq!(
                    agg.iter().any(|c| c.contains(ip)),
                    raw.iter().any(|c| c.contains(ip)),
                    "v6 coverage mismatch for {ip}: raw={raw:?} agg={agg:?}"
                );
            }
            for w in agg.windows(2) {
                assert!(w[0] < w[1]);
                assert!(!w[0].overlaps(w[1]));
                if w[0].prefix_len == w[1].prefix_len && w[0].prefix_len > 0 {
                    let bit = 1u128 << (128 - u32::from(w[0].prefix_len));
                    let a = u128::from(w[0].addr);
                    let b = u128::from(w[1].addr);
                    assert!(
                        !((a ^ b) == bit && (a & bit) == 0),
                        "unmerged buddies: {w:?}"
                    );
                }
            }
            assert_eq!(aggregate_v6(&agg), agg);
        }
    }

    #[test]
    fn pre_aggregated_reserved_constants_match_aggregate() {
        assert_eq!(RESERVED_V4.as_slice(), aggregate_v4(reserved_v4()));
        assert_eq!(RESERVED_V6_AGG.as_slice(), aggregate_v6(reserved_v6()));
        assert_eq!(Ipv4Cidr::DEFAULT.to_string(), "0.0.0.0/0");
        assert_eq!(Ipv6Cidr::DEFAULT.to_string(), "::/0");
    }

    #[test]
    fn canonical_parse_rejects_leading_zero_prefix_len_without_alloc() {
        assert!(matches!(
            Ipv4Cidr::parse("0.0.0.0/00"),
            Err(CidrError::Malformed(_))
        ));
        assert!(matches!(
            Ipv4Cidr::parse("10.0.0.0/08"),
            Err(CidrError::Malformed(_))
        ));
        assert!(matches!(
            Ipv6Cidr::parse("::/00"),
            Err(CidrError::Malformed(_))
        ));
        assert!(matches!(
            Ipv6Cidr::parse("2001:DB8::/32"),
            Err(CidrError::Malformed(_))
        ));
        assert!(Ipv6Cidr::parse("2001:db8::/32").is_ok());
    }
}
