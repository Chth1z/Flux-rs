//! Generic-netlink transport for the nl80211 SSID activation input (`docs/spec/control.md`).
//!
//! Events are only invalidation triggers. The SSID bytes used for a decision
//! always come from a fresh `GET_INTERFACE` dump and are never formatted.

use std::io;
use std::mem::size_of;

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::RawFd;

use super::wire::{
    as_bytes, attr_cstr, attr_iter, attr_u16, attr_u32, read_struct, AttrIter, MessageBuilder,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::wire::{
    DrainResult, NonblockingSocket, RequestSocket, DUMP_ATTEMPTS, NLMSG_ERROR, NLM_F_DUMP,
    NLM_F_REQUEST,
};

// Values below are derived from
// clone/kernel-src/v5.15/include/uapi/linux/genetlink.h.
const GENL_ID_CTRL: u16 = 0x10; // GENL_ID_CTRL = NLMSG_MIN_TYPE
const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

// Values below are counted from the enums in
// clone/kernel-src/v5.15/include/uapi/linux/nl80211.h. Command aliases such as
// NEW_BEACON = START_AP do not advance the enum value.
const NL80211_CMD_GET_INTERFACE: u8 = 5;
const NL80211_CMD_NEW_INTERFACE: u8 = 7;
const NL80211_CMD_ASSOCIATE: u8 = 38;
const NL80211_CMD_DEAUTHENTICATE: u8 = 39;
const NL80211_CMD_DISASSOCIATE: u8 = 40;
const NL80211_CMD_CONNECT: u8 = 46;
const NL80211_CMD_ROAM: u8 = 47;
const NL80211_CMD_DISCONNECT: u8 = 48;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_IFTYPE: u16 = 5;
const NL80211_ATTR_SSID: u16 = 52;
pub const NL80211_IFTYPE_STATION: u32 = 2;

#[cfg(any(target_os = "linux", target_os = "android"))]
const CHANGE_COMMANDS: [u8; 6] = [
    NL80211_CMD_ASSOCIATE,
    NL80211_CMD_DEAUTHENTICATE,
    NL80211_CMD_DISASSOCIATE,
    NL80211_CMD_CONNECT,
    NL80211_CMD_ROAM,
    NL80211_CMD_DISCONNECT,
];

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct GenlMsgHdr {
    cmd: u8,
    version: u8,
    reserved: u16,
}

/// The dynamic nl80211 family and its `mlme` multicast group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nl80211Family {
    pub id: u16,
    pub mlme_group: u32,
}

/// One interface record from `NL80211_CMD_GET_INTERFACE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirelessInterface {
    /// Netdev interface index when the wireless device has a backing netdev.
    /// Netdev-less cfg80211 records (such as `NL80211_IFTYPE_P2P_DEVICE = 10`
    /// on Android Wi-Fi Direct or `NL80211_IFTYPE_NAN = 12`) legitimately omit
    /// `NL80211_ATTR_IFINDEX` in `nl80211_send_iface()`.
    pub ifindex: Option<u32>,
    pub iftype: u32,
    /// Raw 802.11 SSID bytes. `None` means the interface is not associated.
    pub ssid: Option<Vec<u8>>,
}

/// Receive buffer for the `nl80211` `mlme` multicast event socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
const EVENTS_RCVBUF: usize = 256 * 1024;

/// Dedicated request/dump `NETLINK_GENERIC` socket (no multicast memberships).
///
/// Keeping synchronous `GETFAMILY` / `GET_INTERFACE` dumps separate from `mlme`
/// multicast events guarantees that a multicast `ENOBUFS` burst can never abort
/// an active dump or wedge `nlk->cb_running` with `-EBUSY`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct GenlRequest {
    socket: RequestSocket,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl GenlRequest {
    /// Opens a blocking `NETLINK_GENERIC` request socket with 3s send/recv timeouts.
    pub fn open() -> io::Result<Self> {
        RequestSocket::open_protocol_blocking(libc::NETLINK_GENERIC).map(|socket| Self { socket })
    }

    /// Resolves nl80211 and its `mlme` group through the controller family.
    /// `ENOENT` is the normal "cfg80211 absent" result.
    pub fn resolve_nl80211(&mut self) -> io::Result<Option<Nl80211Family>> {
        let seq = self.socket.next_seq();
        let header = GenlMsgHdr {
            cmd: CTRL_CMD_GETFAMILY,
            version: 2,
            reserved: 0,
        };
        let mut request = MessageBuilder::new(GENL_ID_CTRL, NLM_F_REQUEST, seq, as_bytes(&header));
        request.attr_cstr(CTRL_ATTR_FAMILY_NAME, "nl80211");
        let response = match self.socket.request(request.finish(), seq) {
            Ok(response) => response,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(error) => return Err(error),
        };
        if response.kind != GENL_ID_CTRL {
            return Err(invalid_data("GETFAMILY replied with the wrong family id"));
        }
        parse_family(&response.payload).map(Some)
    }

    /// Takes an authoritative interface snapshot.
    /// Retries boundedly when the kernel marks the dump interrupted
    /// (`NLM_F_DUMP_INTR`) during concurrent wireless link/station changes.
    pub fn dump_interfaces(&mut self, family: u16) -> io::Result<Vec<WirelessInterface>> {
        let header = GenlMsgHdr {
            cmd: NL80211_CMD_GET_INTERFACE,
            version: 1,
            reserved: 0,
        };
        let mut interfaces = Vec::new();
        let mut attempts_left = DUMP_ATTEMPTS;
        loop {
            let seq = self.socket.next_seq();
            let request =
                MessageBuilder::new(family, NLM_F_REQUEST | NLM_F_DUMP, seq, as_bytes(&header))
                    .finish();
            attempts_left -= 1;
            interfaces.clear();
            match self.socket.dump_with(&request, seq, |kind, payload| {
                if kind != family {
                    return Err(invalid_data(
                        "interface dump replied with the wrong family id",
                    ));
                }
                interfaces.push(parse_interface(payload)?);
                Ok(())
            }) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted && attempts_left > 0 => {}
                result => {
                    result?;
                    return Ok(interfaces);
                }
            }
        }
    }
}

/// Dedicated non-blocking `NETLINK_GENERIC` multicast listener for `nl80211`
/// `mlme` invalidation events.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct GenlEvents {
    socket: NonblockingSocket,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl GenlEvents {
    /// Opens a non-blocking `NETLINK_GENERIC` socket and joins `group` before
    /// the caller takes its initial state snapshot.
    pub fn open(group: u32) -> io::Result<Self> {
        let socket = NonblockingSocket::open_protocol(libc::NETLINK_GENERIC, 0, EVENTS_RCVBUF)?;
        socket.join_group(group)?;
        Ok(Self { socket })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    /// Drains all pending multicast records completely (past `ENOBUFS` and any
    /// overrun) and reports only invalidation or overflow.
    pub fn drain(&mut self, family: u16) -> io::Result<DrainResult> {
        self.socket.drain_messages_with(|message| {
            if message.kind == NLMSG_ERROR {
                return Ok(DrainResult::Resync);
            }
            if message.kind != family {
                return Ok(DrainResult::Quiet);
            }
            let header: GenlMsgHdr = read_struct(&message.payload)?;
            if CHANGE_COMMANDS.contains(&header.cmd) {
                Ok(DrainResult::Changed)
            } else {
                Ok(DrainResult::Quiet)
            }
        })
    }
}

fn parse_family(payload: &[u8]) -> io::Result<Nl80211Family> {
    let (header, top) = genl_attrs(payload)?;
    if header.cmd != CTRL_CMD_NEWFAMILY {
        return Err(invalid_data("GETFAMILY reply has an unexpected command"));
    }

    let mut family_id = None;
    let mut mlme_group = None;
    for attr in top {
        let attr = attr?;
        match attr.kind {
            CTRL_ATTR_FAMILY_ID => set_once(&mut family_id, attr_u16(attr), "family id")?,
            CTRL_ATTR_MCAST_GROUPS => {
                for group in attr_iter(attr.payload) {
                    let group = group?;
                    let mut name = None;
                    let mut id = None;
                    for field in attr_iter(group.payload) {
                        let field = field?;
                        match field.kind {
                            CTRL_ATTR_MCAST_GRP_NAME => {
                                set_once(&mut name, attr_cstr(field), "multicast group name")?
                            }
                            CTRL_ATTR_MCAST_GRP_ID => {
                                set_once(&mut id, attr_u32(field), "multicast group id")?
                            }
                            _ => {}
                        }
                    }
                    let name = name.ok_or_else(|| invalid_data("multicast group has no name"))?;
                    let id = id.ok_or_else(|| invalid_data("multicast group has no id"))?;
                    if name == "mlme" && mlme_group.replace(id).is_some() {
                        return Err(invalid_data("duplicate mlme multicast group"));
                    }
                }
            }
            _ => {}
        }
    }

    Ok(Nl80211Family {
        id: family_id.ok_or_else(|| invalid_data("GETFAMILY reply has no family id"))?,
        mlme_group: mlme_group
            .ok_or_else(|| invalid_data("GETFAMILY reply has no mlme multicast group"))?,
    })
}

fn parse_interface(payload: &[u8]) -> io::Result<WirelessInterface> {
    let (header, fields) = genl_attrs(payload)?;
    if header.cmd != NL80211_CMD_NEW_INTERFACE {
        return Err(invalid_data("interface dump has an unexpected command"));
    }

    let mut ifindex = None;
    let mut iftype = None;
    let mut ssid = None;
    for attr in fields {
        let attr = attr?;
        match attr.kind {
            NL80211_ATTR_IFINDEX => set_once(&mut ifindex, attr_u32(attr), "interface index")?,
            NL80211_ATTR_IFTYPE => set_once(&mut iftype, attr_u32(attr), "interface type")?,
            NL80211_ATTR_SSID => {
                if attr.payload.len() > 32 {
                    return Err(invalid_data("SSID attribute exceeds 32 bytes"));
                }
                set_once(&mut ssid, Ok(attr.payload.to_vec()), "SSID")?;
            }
            _ => {}
        }
    }

    Ok(WirelessInterface {
        ifindex,
        iftype: iftype.ok_or_else(|| invalid_data("interface dump has no iftype"))?,
        ssid,
    })
}

fn genl_attrs(payload: &[u8]) -> io::Result<(GenlMsgHdr, AttrIter<'_>)> {
    let header: GenlMsgHdr = read_struct(payload)?;
    let fields = attr_iter(&payload[size_of::<GenlMsgHdr>()..]);
    Ok((header, fields))
}

fn set_once<T>(slot: &mut Option<T>, value: io::Result<T>, name: &str) -> io::Result<()> {
    if slot.is_some() {
        return Err(invalid_data(&format!("duplicate {name} attribute")));
    }
    *slot = Some(value?);
    Ok(())
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::super::wire::NlMsgHdr;
    use super::*;

    fn payload(cmd: u8, fill: impl FnOnce(&mut MessageBuilder)) -> Vec<u8> {
        let header = GenlMsgHdr {
            cmd,
            version: 1,
            reserved: 0,
        };
        let mut message = MessageBuilder::new(0x20, 0, 1, as_bytes(&header));
        fill(&mut message);
        message.finish()[size_of::<NlMsgHdr>()..].to_vec()
    }

    #[test]
    fn getfamily_reply_decodes_family_and_mlme_group() {
        let bytes = payload(CTRL_CMD_NEWFAMILY, |message| {
            message.attr(CTRL_ATTR_FAMILY_ID, &0x31u16.to_ne_bytes());
            message.begin_nested(CTRL_ATTR_MCAST_GROUPS);
            message.begin_nested(1);
            message.attr_cstr(CTRL_ATTR_MCAST_GRP_NAME, "scan");
            message.attr_u32(CTRL_ATTR_MCAST_GRP_ID, 9);
            message.end_nested();
            message.begin_nested(2);
            message.attr_cstr(CTRL_ATTR_MCAST_GRP_NAME, "mlme");
            message.attr_u32(CTRL_ATTR_MCAST_GRP_ID, 17);
            message.end_nested();
            message.end_nested();
        });
        assert_eq!(
            parse_family(&bytes).unwrap(),
            Nl80211Family {
                id: 0x31,
                mlme_group: 17,
            }
        );
    }

    #[test]
    fn interface_reply_preserves_raw_ssid_bytes() {
        let bytes = payload(NL80211_CMD_NEW_INTERFACE, |message| {
            message.attr_u32(NL80211_ATTR_IFINDEX, 24);
            message.attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_STATION);
            message.attr(NL80211_ATTR_SSID, &[0xff, b'x']);
        });
        assert_eq!(
            parse_interface(&bytes).unwrap(),
            WirelessInterface {
                ifindex: Some(24),
                iftype: NL80211_IFTYPE_STATION,
                ssid: Some(vec![0xff, b'x']),
            }
        );
    }

    #[test]
    fn interface_without_ssid_is_not_associated() {
        let bytes = payload(NL80211_CMD_NEW_INTERFACE, |message| {
            message.attr_u32(NL80211_ATTR_IFINDEX, 25);
            message.attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_STATION);
        });
        assert_eq!(parse_interface(&bytes).unwrap().ssid, None);
    }

    #[test]
    fn unknown_attributes_are_skipped() {
        let bytes = payload(NL80211_CMD_NEW_INTERFACE, |message| {
            message.attr(777, &[1, 2, 3]);
            message.attr_u32(NL80211_ATTR_IFINDEX, 26);
            message.attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_STATION);
        });
        let interface = parse_interface(&bytes).unwrap();
        assert_eq!(interface.ifindex, Some(26));
        assert_eq!(interface.ssid, None);
    }

    #[test]
    fn p2p_device_and_nan_without_ifindex_parse_cleanly_alongside_station() {
        const NL80211_IFTYPE_P2P_DEVICE: u32 = 10;
        const NL80211_IFTYPE_NAN: u32 = 12;

        let p2p_bytes = payload(NL80211_CMD_NEW_INTERFACE, |message| {
            message.attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_P2P_DEVICE);
        });
        let nan_bytes = payload(NL80211_CMD_NEW_INTERFACE, |message| {
            message.attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_NAN);
        });
        let sta_bytes = payload(NL80211_CMD_NEW_INTERFACE, |message| {
            message.attr_u32(NL80211_ATTR_IFINDEX, 24);
            message.attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_STATION);
            message.attr(NL80211_ATTR_SSID, b"OfficeWifi");
        });

        let p2p = parse_interface(&p2p_bytes).expect("P2P_DEVICE without ifindex must parse");
        assert_eq!(
            p2p,
            WirelessInterface {
                ifindex: None,
                iftype: NL80211_IFTYPE_P2P_DEVICE,
                ssid: None,
            }
        );
        let nan = parse_interface(&nan_bytes).expect("NAN without ifindex must parse");
        assert_eq!(
            nan,
            WirelessInterface {
                ifindex: None,
                iftype: NL80211_IFTYPE_NAN,
                ssid: None,
            }
        );
        let sta = parse_interface(&sta_bytes).expect("wlan0 station must parse");
        assert_eq!(
            sta,
            WirelessInterface {
                ifindex: Some(24),
                iftype: NL80211_IFTYPE_STATION,
                ssid: Some(b"OfficeWifi".to_vec()),
            }
        );

        let iftypes: Vec<(u32, u32)> = [p2p, nan, sta]
            .into_iter()
            .filter_map(|iface| iface.ifindex.map(|idx| (idx, iface.iftype)))
            .collect();
        assert_eq!(iftypes, vec![(24, NL80211_IFTYPE_STATION)]);
    }

    #[test]
    fn truncated_attribute_rejects_the_whole_message() {
        let header = GenlMsgHdr {
            cmd: NL80211_CMD_NEW_INTERFACE,
            version: 1,
            reserved: 0,
        };
        let mut bytes = as_bytes(&header).to_vec();
        bytes.extend_from_slice(&8u16.to_ne_bytes());
        bytes.extend_from_slice(&NL80211_ATTR_IFINDEX.to_ne_bytes());
        bytes.extend_from_slice(&[1, 2, 3]);
        assert!(parse_interface(&bytes).is_err());
    }
}
