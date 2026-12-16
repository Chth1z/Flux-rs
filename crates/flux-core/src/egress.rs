//! The class of an uplink: `(name, kind, nl80211 iftype) → class`.
//!
//! `[network]` speaks in roles — Wi-Fi, cellular — and never in interface
//! names. This module is the mechanism table for that translation: a token
//! list, not a user policy. The interface it is asked about is the one the
//! kernel says the engine would leave through (`crate::admission::Uplink`),
//! so a name is only ever a hint about a device the kernel already chose.
//!
//! A missed cellular name means `cellular = false` still proxies on that
//! uplink, so completeness here is a mechanism duty.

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

/// What kind of network an interface is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressClass {
    /// A tun, and anything the mechanism table does not name. Still proxied:
    /// the product sentence is about the app, not about a known uplink.
    Other,
    /// A station or P2P client.
    Wifi,
    /// A cellular netdev, or the CLAT interface on top of one.
    Cellular,
    /// SoftAP, USB or Bluetooth tethering. Never a default network.
    Downstream,
}

impl EgressClass {
    /// Stable spelling used by `status`. Not a user-writable key.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Other => "other",
            Self::Wifi => "wifi",
            Self::Cellular => "cellular",
            Self::Downstream => "downstream",
        }
    }
}

/// Classifies one interface.
///
/// `iftype` is what nl80211 reports for it, if it is a wireless interface. A
/// device named `wlan0` that nl80211 does not know is [`EgressClass::Other`]:
/// the name alone is not evidence.
pub fn classify(name: &str, kind: Option<&str>, iftype: Option<u32>) -> EgressClass {
    match iftype {
        Some(IFTYPE_AP | IFTYPE_AP_VLAN | IFTYPE_P2P_GO) => return EgressClass::Downstream,
        Some(IFTYPE_STATION | IFTYPE_P2P_CLIENT) => return EgressClass::Wifi,
        _ => {}
    }
    if name_is_downstream(name) || matches!(kind, Some("rndis" | "rndis_host" | "usb" | "bridge")) {
        return EgressClass::Downstream;
    }
    if name_is_cellular(name) || kind == Some("rmnet") {
        return EgressClass::Cellular;
    }
    EgressClass::Other
}

/// The interface a CLAT (464XLAT) interface translates for: `v4-wlan0`
/// carries `wlan0`'s IPv4. Android names it this way; the class to report is
/// the base interface's.
pub fn clat_base(name: &str) -> Option<&str> {
    name.strip_prefix("v4-").filter(|base| !base.is_empty())
}

fn name_is_cellular(name: &str) -> bool {
    prefix_token(name, "rmnet")
        || prefix_token(name, "ccmni")
        || prefix_token(name, "pdp")
        || prefix_token(name, "wwan")
        || prefix_token(name, "seth_lte")
}

fn name_is_downstream(name: &str) -> bool {
    prefix_token(name, "ap")
        || prefix_token(name, "swlan")
        || prefix_token(name, "rndis")
        || prefix_token(name, "ncm")
        || prefix_token(name, "usb")
        || prefix_token(name, "bt-pan")
        || prefix_token(name, "bnep")
}

/// `name` is `prefix` followed by nothing, a digit, or a separator.
fn prefix_token(name: &str, prefix: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit() || c == '_' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn station_is_wifi_and_ap_is_downstream() {
        assert_eq!(
            classify("wlan0", None, Some(IFTYPE_STATION)),
            EgressClass::Wifi
        );
        assert_eq!(
            classify("p2p-wlan0-0", None, Some(IFTYPE_P2P_CLIENT)),
            EgressClass::Wifi
        );
        assert_eq!(
            classify("ap0", None, Some(IFTYPE_AP)),
            EgressClass::Downstream
        );
        assert_eq!(
            classify("wlan0", None, Some(IFTYPE_P2P_GO)),
            EgressClass::Downstream
        );
    }

    #[test]
    fn cellular_names_do_not_need_an_iftype() {
        assert_eq!(
            classify("rmnet_data0", Some("rmnet"), None),
            EgressClass::Cellular
        );
        assert_eq!(classify("rmnet_data0", None, None), EgressClass::Cellular);
        assert_eq!(classify("rmnet0", None, None), EgressClass::Cellular);
        assert_eq!(classify("ccmni0", None, None), EgressClass::Cellular);
        assert_eq!(classify("pdp0", None, None), EgressClass::Cellular);
        assert_eq!(classify("pdp_ip0", None, None), EgressClass::Cellular);
        assert_eq!(classify("pdpx", None, None), EgressClass::Other);
        assert_eq!(classify("wwan0", None, None), EgressClass::Cellular);
        assert_eq!(classify("seth_lte0", None, None), EgressClass::Cellular);
        assert_eq!(
            classify("wwan0", Some("rmnet"), None),
            EgressClass::Cellular
        );
        assert_eq!(classify("wwanx", None, None), EgressClass::Other);
    }

    #[test]
    fn a_name_is_a_token_not_a_substring() {
        assert_eq!(classify("rmnetwork", None, None), EgressClass::Other);
        assert_eq!(classify("apple0", None, None), EgressClass::Other);
        assert_eq!(classify("usbnet", None, None), EgressClass::Other);
    }

    #[test]
    fn wlan_without_nl80211_is_other_not_a_name_guess() {
        assert_eq!(classify("wlan0", None, None), EgressClass::Other);
    }

    #[test]
    fn tether_names_are_downstream_when_nl80211_is_absent() {
        for name in ["ap0", "swlan0", "rndis0", "ncm0", "usb0", "bt-pan", "bnep0"] {
            assert_eq!(
                classify(name, None, None),
                EgressClass::Downstream,
                "{name}"
            );
        }
        assert_eq!(classify("ncmnet", None, None), EgressClass::Other);
        assert_eq!(
            classify("br0", Some("bridge"), None),
            EgressClass::Downstream
        );
    }

    #[test]
    fn tun_and_unknown_are_other() {
        assert_eq!(classify("tun0", Some("tun"), None), EgressClass::Other);
        assert_eq!(classify("dummy0", Some("dummy"), None), EgressClass::Other);
        assert_eq!(classify("eth0", None, None), EgressClass::Other);
    }

    #[test]
    fn a_clat_interface_names_its_base() {
        assert_eq!(clat_base("v4-wlan0"), Some("wlan0"));
        assert_eq!(clat_base("v4-rmnet_data0"), Some("rmnet_data0"));
        assert_eq!(clat_base("v4-"), None);
        assert_eq!(clat_base("wlan0"), None);
        // The base of a cellular CLAT classifies by its own name.
        assert_eq!(
            classify(clat_base("v4-rmnet_data1").unwrap(), Some("tun"), None),
            EgressClass::Cellular
        );
    }

    #[test]
    fn class_spellings_are_stable() {
        assert_eq!(EgressClass::Other.as_str(), "other");
        assert_eq!(EgressClass::Wifi.as_str(), "wifi");
        assert_eq!(EgressClass::Cellular.as_str(), "cellular");
        assert_eq!(EgressClass::Downstream.as_str(), "downstream");
    }
}
