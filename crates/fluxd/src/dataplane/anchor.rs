//! The TAP anchor netdev (`flux0`) that capture routes hang on.
//!
//! Because the device is non-persistent, its lifetime is bound strictly to the
//! file descriptor held by [`Anchor`]: when `fluxd` dies, the kernel removes
//! `flux0` and flushes every `RTN_LOCAL dev flux0` capture route automatically,
//! leaving the `RTN_UNREACHABLE` floor in force.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use flux_core::admission::ANCHOR;

const IFF_TAP: u16 = 0x0002;
const IFF_NO_PI: u16 = 0x1000;
const IFF_TUN_EXCL: u16 = 0x8000;
const TUNSETIFF: u32 = 0x4004_54ca;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFINDEX: u32 = 0x8933;

/// The netdev every capture route hangs on.
pub(super) struct Anchor {
    _device: OwnedFd,
    control: OwnedFd,
    pub(super) ifindex: u32,
}

/// `struct ifreq`: 16-byte interface name, 24 bytes of request-specific data.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    data: [u8; 24],
}

impl IfReq {
    fn named(name: &str) -> Self {
        let mut request = Self {
            name: [0; 16],
            data: [0; 24],
        };
        let bytes = name.as_bytes();
        assert!(bytes.len() < request.name.len());
        request.name[..bytes.len()].copy_from_slice(bytes);
        request
    }
}

/// Outcome of checking an existing [`Anchor`] netdev.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AnchorHealth {
    /// Netdev is still present at the same `ifindex` and already `IFF_UP`.
    Up,
    /// Netdev was admin-DOWN and has just been brought back `IFF_UP` in place.
    ReUpped,
    /// Netdev disappeared or could not be brought back `IFF_UP`.
    Gone,
}

impl Anchor {
    pub(super) fn open() -> io::Result<Self> {
        let clone_device = |path: &str| fs::OpenOptions::new().read(true).write(true).open(path);
        // Android keeps the clone device at /dev/tun.
        let device =
            OwnedFd::from(clone_device("/dev/tun").or_else(|_| clone_device("/dev/net/tun"))?);

        // Not persistent: the netdev is unregistered when this descriptor
        // closes, whoever closes it.
        let mut request = IfReq::named(ANCHOR);
        request.data[..2].copy_from_slice(&(IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL).to_ne_bytes());
        ioctl(device.as_raw_fd(), TUNSETIFF, &mut request)?;

        // No link-local address, so the kernel never has a reason to send
        // anything on a device nobody reads.
        disable_ipv6_addr_gen()?;

        // SAFETY: plain socket(2); the descriptor is owned at once.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just returned by the kernel and owned by nothing else.
        let control = unsafe { OwnedFd::from_raw_fd(raw) };

        set_anchor_up(&control)?;
        let ifindex = index_of_anchor(&control)?;
        Ok(Self {
            _device: device,
            control,
            ifindex,
        })
    }

    /// Checks whether the netdev this descriptor created still carries the
    /// name AND is administratively `IFF_UP`. If an external tool set `flux0`
    /// DOWN without deleting it, brings it back UP in place so the `ifindex`
    /// stays stable and reports [`AnchorHealth::ReUpped`].
    pub(super) fn ensure_alive_and_up(&self) -> AnchorHealth {
        if index_of_anchor(&self.control).ok() != Some(self.ifindex) {
            return AnchorHealth::Gone;
        }
        match flags_of_anchor(&self.control) {
            Ok(flags) if (flags & libc::IFF_UP as i16) != 0 => AnchorHealth::Up,
            Ok(_) => {
                let _ = disable_ipv6_addr_gen();
                if set_anchor_up(&self.control).is_ok() {
                    AnchorHealth::ReUpped
                } else {
                    AnchorHealth::Gone
                }
            }
            _ => AnchorHealth::Gone,
        }
    }
}

fn flags_of_anchor(control: &OwnedFd) -> io::Result<i16> {
    let mut request = IfReq::named(ANCHOR);
    ioctl(control.as_raw_fd(), SIOCGIFFLAGS, &mut request)?;
    Ok(i16::from_ne_bytes([request.data[0], request.data[1]]))
}

fn set_anchor_up(control: &OwnedFd) -> io::Result<()> {
    let mut request = IfReq::named(ANCHOR);
    ioctl(control.as_raw_fd(), SIOCGIFFLAGS, &mut request)?;
    let flags = i16::from_ne_bytes([request.data[0], request.data[1]]);
    request.data[..2].copy_from_slice(&(flags | libc::IFF_UP as i16).to_ne_bytes());
    ioctl(control.as_raw_fd(), SIOCSIFFLAGS, &mut request)
}

fn index_of_anchor(control: &OwnedFd) -> io::Result<u32> {
    let mut request = IfReq::named(ANCHOR);
    ioctl(control.as_raw_fd(), SIOCGIFINDEX, &mut request)?;
    let ifindex = i32::from_ne_bytes(request.data[..4].try_into().expect("four bytes"));
    u32::try_from(ifindex).map_err(|_| io::Error::other("anchor has no interface index"))
}

/// Sets `addr_gen_mode = IN6_ADDR_GEN_MODE_NONE` (1) on `flux0`. A kernel
/// without IPv6 has no such sysctl file.
fn disable_ipv6_addr_gen() -> io::Result<()> {
    match fs::write(
        format!("/proc/sys/net/ipv6/conf/{ANCHOR}/addr_gen_mode"),
        "1",
    ) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn ioctl(fd: RawFd, request: u32, argument: &mut IfReq) -> io::Result<()> {
    loop {
        // SAFETY: `argument` is a live `struct ifreq`; each request used here
        // reads or writes at most that many bytes. The request type differs
        // between libcs, hence the inferred cast.
        let rc = unsafe { libc::ioctl(fd, request as _, argument as *mut IfReq) };
        if rc >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_request_carries_its_name_nul_terminated() {
        let request = IfReq::named(ANCHOR);
        assert_eq!(&request.name[..ANCHOR.len()], ANCHOR.as_bytes());
        assert!(request.name[ANCHOR.len()..].iter().all(|byte| *byte == 0));
        assert!(ANCHOR.len() < 16);
        assert_eq!(std::mem::size_of::<IfReq>(), 40);
    }
}
