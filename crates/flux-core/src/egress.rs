//! Glue-side egress class: `(ifname, kind, nl80211 iftype, parent) → class`.
//!
//! The kernel stores only `(ifindex, class)`. Names, kinds and iftypes never
//! leave userspace. This module is the mechanism table for that translation
//! (`docs/plan/rc7.md` §3.2): a token list of the same kind as `gki_line`,
//! not a user policy. A missed cellular name means `cellular = false` still
//! proxies that uplink, so completeness is a mechanism duty.

use crate::kmod_uapi::{
    ClassEnt, CLASS_CELLULAR, CLASS_DOWNSTREAM, CLASS_OTHER, CLASS_WIFI, EGRESS_MAX,
};

/// nl80211 `NL80211_IFTYPE_STATION`.
pub const IFTYPE_STATION: u32 = 2;
/// nl80211 `NL80211_IFTYPE_AP`.
pub const IFTYPE_AP: u32 = 3;
/// nl80211 `NL80211_IFTYPE_AP_VLAN`.
pub const IFTYPE_AP_VLAN: u32 = 4;
/// nl80211 `NL80211_IFTYPE_P2P_CLIENT`.
pub const IFTYPE_P2P_CLIENT: u32 = 8;
/// nl80211 `NL80211_IFTYPE_P2P_GO`.
pub const IFTYPE_P2P_GO: u32 = 9;

/// One class the LOCAL_OUT hook can look up after a UID hit (H2b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EgressClass {
    /// Map miss, tun, and anything the mechanism table does not name.
    /// Still captured: the product sentence is UID, not "known uplink".
    Other = CLASS_OTHER,
    /// Associated or unassociated station / P2P client.
    Wifi = CLASS_WIFI,
    /// Cellular netdev and its CLAT `v4-*` child.
    Cellular = CLASS_CELLULAR,
    /// SoftAP / USB / Bluetooth downstream. LOCAL_OUT still captures;
    /// `[capture] hotspot` arms a different hook.
    Downstream = CLASS_DOWNSTREAM,
}

impl EgressClass {
    /// Stable spelling used by `status` rows. Not a user-writable key.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Other => "other",
            Self::Wifi => "wifi",
            Self::Cellular => "cellular",
            Self::Downstream => "downstream",
        }
    }

    /// `FLUXRS_CLASS_*` byte stored in the kernel map.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// One netdev as glue saw it from rtnetlink + nl80211.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressFact {
    /// ifindex; zero is rejected when encoding.
    pub ifindex: u32,
    /// `IFLA_IFNAME`.
    pub ifname: String,
    /// `IFLA_INFO_KIND`, when present.
    pub kind: Option<String>,
    /// nl80211 iftype, when this ifindex is a wireless iface.
    pub iftype: Option<u32>,
    /// `IFLA_LINK` parent ifindex (CLAT `v4-*` points at the uplink).
    pub parent_ifindex: Option<u32>,
}

/// Why [`build_egress_map`] refused a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressMapError {
    /// More live netdevs than the kernel table holds.
    TooMany(usize),
}

/// Classify one netdev without CLAT inheritance.
pub fn classify_base(fact: &EgressFact) -> EgressClass {
    match fact.iftype {
        Some(IFTYPE_AP | IFTYPE_AP_VLAN | IFTYPE_P2P_GO) => return EgressClass::Downstream,
        Some(IFTYPE_STATION | IFTYPE_P2P_CLIENT) => return EgressClass::Wifi,
        _ => {}
    }
    classify_name(fact.ifname.as_str(), fact.kind.as_deref())
}

fn classify_name(name: &str, kind: Option<&str>) -> EgressClass {
    if name_is_downstream(name) || kind_is_downstream(kind) {
        return EgressClass::Downstream;
    }
    if name_is_cellular(name) || kind_is_cellular(kind) {
        return EgressClass::Cellular;
    }
    EgressClass::Other
}

/// Build a sorted, de-duplicated kernel map. CLAT `v4-*` inherits the parent
/// class when the parent is classified; otherwise the inner name is tried.
pub fn build_egress_map(facts: &[EgressFact]) -> Result<Vec<ClassEnt>, EgressMapError> {
    if facts.len() > EGRESS_MAX {
        return Err(EgressMapError::TooMany(facts.len()));
    }
    let mut by_index: Vec<(u32, EgressClass)> = facts
        .iter()
        .filter(|fact| fact.ifindex != 0)
        .map(|fact| (fact.ifindex, classify_base(fact)))
        .collect();
    for fact in facts {
        if fact.ifindex == 0 || !fact.ifname.starts_with("v4-") {
            continue;
        }
        if let Some(parent) = fact.parent_ifindex {
            let inherited = by_index
                .iter()
                .find(|(ifindex, _)| *ifindex == parent)
                .map(|(_, class)| *class);
            if let Some(class) = inherited {
                if class != EgressClass::Other {
                    set_class(&mut by_index, fact.ifindex, class);
                    continue;
                }
            }
        }
        if let Some(inner) = fact.ifname.strip_prefix("v4-") {
            let class = classify_name(inner, fact.kind.as_deref());
            if class != EgressClass::Other {
                set_class(&mut by_index, fact.ifindex, class);
            }
        }
    }
    by_index.sort_by_key(|(ifindex, _)| *ifindex);
    by_index.dedup_by_key(|(ifindex, _)| *ifindex);
    Ok(by_index
        .into_iter()
        .map(|(ifindex, class)| ClassEnt {
            ifindex,
            cls: class.as_u8(),
            pad: [0; 3],
        })
        .collect())
}

fn set_class(rows: &mut [(u32, EgressClass)], ifindex: u32, class: EgressClass) {
    if let Some(row) = rows.iter_mut().find(|(idx, _)| *idx == ifindex) {
        row.1 = class;
    }
}

fn name_is_cellular(name: &str) -> bool {
    // Mechanism table, not OEM catalog. A missed prefix is "cellular=false
    // still proxies", which is why this list is code, not flux.toml.
    prefix_token(name, "rmnet")
        || prefix_token(name, "rmnet_data")
        || prefix_token(name, "ccmni")
        || prefix_token(name, "pdp_ip")
}

fn kind_is_cellular(kind: Option<&str>) -> bool {
    matches!(kind, Some("rmnet"))
}

fn name_is_downstream(name: &str) -> bool {
    prefix_token(name, "ap")
        || prefix_token(name, "swlan")
        || prefix_token(name, "rndis")
        || prefix_token(name, "usb")
        || prefix_token(name, "bt-pan")
        || prefix_token(name, "bnep")
}

fn kind_is_downstream(kind: Option<&str>) -> bool {
    matches!(kind, Some("rndis" | "rndis_host" | "usb" | "bridge"))
}

fn prefix_token(name: &str, prefix: &str) -> bool {
    let rest = match name.strip_prefix(prefix) {
        Some(rest) => rest,
        None => return false,
    };
    rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit() || c == '_' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(
        ifindex: u32,
        name: &str,
        kind: Option<&str>,
        iftype: Option<u32>,
        parent: Option<u32>,
    ) -> EgressFact {
        EgressFact {
            ifindex,
            ifname: name.to_string(),
            kind: kind.map(str::to_string),
            iftype,
            parent_ifindex: parent,
        }
    }

    #[test]
    fn station_is_wifi_and_ap_is_downstream() {
        assert_eq!(
            classify_base(&fact(22, "wlan0", None, Some(IFTYPE_STATION), None)),
            EgressClass::Wifi
        );
        assert_eq!(
            classify_base(&fact(23, "ap0", None, Some(IFTYPE_AP), None)),
            EgressClass::Downstream
        );
        assert_eq!(
            classify_base(&fact(24, "wlan0", None, Some(IFTYPE_P2P_GO), None)),
            EgressClass::Downstream
        );
    }

    #[test]
    fn cellular_prefixes_do_not_need_iftype() {
        assert_eq!(
            classify_base(&fact(10, "rmnet_data0", Some("rmnet"), None, None)),
            EgressClass::Cellular
        );
        assert_eq!(
            classify_base(&fact(11, "ccmni0", None, None, None)),
            EgressClass::Cellular
        );
        assert_eq!(
            classify_base(&fact(12, "pdp_ip0", None, None, None)),
            EgressClass::Cellular
        );
    }

    #[test]
    fn clat_inherits_parent_class() {
        let map = build_egress_map(&[
            fact(22, "wlan0", None, Some(IFTYPE_STATION), None),
            fact(42, "v4-wlan0", Some("tun"), None, Some(22)),
            fact(10, "rmnet_data0", Some("rmnet"), None, None),
            fact(43, "v4-rmnet_data0", Some("tun"), None, Some(10)),
        ])
        .unwrap();
        let class_of = |ifindex: u32| {
            map.iter()
                .find(|ent| ent.ifindex == ifindex)
                .map(|ent| ent.cls)
        };
        assert_eq!(class_of(42), Some(CLASS_WIFI));
        assert_eq!(class_of(43), Some(CLASS_CELLULAR));
    }

    #[test]
    fn clat_without_parent_uses_the_inner_name() {
        let map = build_egress_map(&[fact(43, "v4-rmnet_data1", Some("tun"), None, None)]).unwrap();
        assert_eq!(map[0].cls, CLASS_CELLULAR);
    }

    #[test]
    fn tun_and_unknown_stay_other_and_still_encode() {
        let map = build_egress_map(&[
            fact(1, "lo", None, None, None),
            fact(30, "tun0", Some("tun"), None, None),
            fact(31, "dummy0", Some("dummy"), None, None),
        ])
        .unwrap();
        assert!(map.iter().all(|ent| ent.cls == CLASS_OTHER));
        assert_eq!(map[0].ifindex, 1);
    }

    #[test]
    fn wlan_without_nl80211_is_other_not_a_name_guess() {
        assert_eq!(
            classify_base(&fact(22, "wlan0", None, None, None)),
            EgressClass::Other
        );
    }

    #[test]
    fn ap_prefix_is_downstream_when_nl80211_is_absent() {
        assert_eq!(
            classify_base(&fact(40, "ap0", None, None, None)),
            EgressClass::Downstream
        );
        assert_eq!(
            classify_base(&fact(41, "swlan0", None, None, None)),
            EgressClass::Downstream
        );
        assert_eq!(
            classify_base(&fact(42, "rndis0", None, None, None)),
            EgressClass::Downstream
        );
        assert_eq!(
            classify_base(&fact(43, "usb0", None, None, None)),
            EgressClass::Downstream
        );
    }

    #[test]
    fn over_capacity_is_an_error() {
        let facts: Vec<EgressFact> = (1..=EGRESS_MAX as u32 + 1)
            .map(|i| fact(i, "dummy", None, None, None))
            .collect();
        assert_eq!(
            build_egress_map(&facts),
            Err(EgressMapError::TooMany(EGRESS_MAX + 1))
        );
    }

    #[test]
    fn class_bytes_match_the_uapi() {
        assert_eq!(EgressClass::Other.as_u8(), 0);
        assert_eq!(EgressClass::Wifi.as_u8(), 1);
        assert_eq!(EgressClass::Cellular.as_u8(), 2);
        assert_eq!(EgressClass::Downstream.as_u8(), 3);
        assert_eq!(EgressClass::Wifi.as_str(), "wifi");
    }
}
