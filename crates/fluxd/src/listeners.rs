//! Direct kernel verification of the engine's four listener sockets (`docs/spec/engine.md`).
//!
//! Instead of dumping every socket in the kernel through `NETLINK_SOCK_DIAG`
//! and cross-checking inodes after the fact, we inspect only `/proc/<pid>/fd`
//! of the exact supervised candidate, duplicate candidate socket descriptors
//! via `pidfd_getfd(2)`, and verify the kernel socket facts directly:
//!
//! * `SO_DOMAIN`, `SO_TYPE`, `SO_PROTOCOL`
//! * `getsockname(2)` exact bound `(addr, port)`
//! * `SO_ACCEPTCONN == 1` for TCP listeners (bound-only TCP is rejected)
//! * `IP_TRANSPARENT == 1` / `IPV6_TRANSPARENT == 1` in production
//!
//! The returned `[OwnedFd; 4]` are handed straight to `dataplane` for atomic
//! `SOCKMAP` registration and then dropped immediately so the engine remains
//! the sole owner of its sockets (allowing kernel auto-eviction on exit).

use std::fs;
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// `pidfd_getfd(2)`. Identical across x86_64 and aarch64 Linux; not every libc
/// version exposes the constant.
pub const SYS_PIDFD_GETFD: libc::c_long = 438;

const IP_TRANSPARENT: libc::c_int = 19;
const IPV6_TRANSPARENT: libc::c_int = 75;

/// One exact listener socket the engine must hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketExpectation {
    /// `libc::IPPROTO_TCP` or `libc::IPPROTO_UDP`.
    pub protocol: u8,
    /// The exact bound address.
    pub addr: IpAddr,
    /// The exact bound port, host byte order.
    pub port: u16,
}

impl SocketExpectation {
    fn domain(&self) -> libc::c_int {
        match self.addr {
            IpAddr::V4(_) => libc::AF_INET,
            IpAddr::V6(_) => libc::AF_INET6,
        }
    }
}

/// Outcome of scanning `/proc/<pid>/fd` against the four expected slots.
#[derive(Debug)]
pub struct ListenerScan {
    pub sockets: [Option<OwnedFd>; 4],
}

impl ListenerScan {
    /// How many of the four expected listener slots matched.
    pub fn verified(&self) -> u8 {
        self.sockets.iter().filter(|slot| slot.is_some()).count() as u8
    }

    /// Consumes the scan, returning all four verified descriptors in slot order
    /// or the count verified so far if any slot is still missing.
    pub fn into_ready(self) -> Result<[OwnedFd; 4], u8> {
        let verified = self.verified();
        match self.sockets {
            [Some(a), Some(b), Some(c), Some(d)] => Ok([a, b, c, d]),
            _ => Err(verified),
        }
    }
}

/// Inspects `/proc/<pid>/fd` via `pidfd_getfd(2)` and returns verified
/// descriptors for every matching slot in `expectations`.
///
/// Benign per-descriptor races (`ENOENT` on `readlink`, `EBADF` on
/// `pidfd_getfd`, `ENOTSOCK` on `getsockopt`) are skipped cleanly. Process- or
/// permission-level errors (`ESRCH`, `EPERM`, `EACCES`, `ENOSYS`) are returned
/// immediately.
pub fn find_verified_listeners(
    pid: i32,
    pidfd: RawFd,
    expectations: &[SocketExpectation; 4],
    require_transparent: bool,
) -> io::Result<ListenerScan> {
    let mut matched: [Option<OwnedFd>; 4] = [None, None, None, None];
    let mut found = 0usize;

    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        let Some(target_str) = target.to_str() else {
            continue;
        };
        if !target_str.starts_with("socket:[") {
            continue;
        }
        let Some(child_fd) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };

        let raw = loop {
            // SAFETY: raw `pidfd_getfd(2)`; a non-negative return value is a fresh
            // descriptor in this process owned by nothing else.
            let rc = unsafe { libc::syscall(SYS_PIDFD_GETFD, pidfd, child_fd, 0usize) };
            if rc >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break rc;
            }
        };
        if raw < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EBADF) {
                // The child closed `child_fd` between readdir and pidfd_getfd.
                continue;
            }
            return Err(err);
        }
        // SAFETY: `raw` is a newly duplicated descriptor owned by this call.
        let dup = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };

        if let Some(slot) =
            matches_slot(dup.as_raw_fd(), expectations, &matched, require_transparent)
        {
            matched[slot] = Some(dup);
            found += 1;
            if found == expectations.len() {
                break;
            }
        }
    }

    Ok(ListenerScan { sockets: matched })
}

fn matches_slot(
    fd: RawFd,
    expectations: &[SocketExpectation; 4],
    matched: &[Option<OwnedFd>; 4],
    require_transparent: bool,
) -> Option<usize> {
    let domain = getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_DOMAIN).ok()?;
    if domain != libc::AF_INET && domain != libc::AF_INET6 {
        return None;
    }

    let sock_type = getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_TYPE).ok()?;
    let protocol = getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_PROTOCOL).ok()?;
    let proto_u8 = match (sock_type, protocol) {
        (libc::SOCK_STREAM, libc::IPPROTO_TCP) => libc::IPPROTO_TCP as u8,
        (libc::SOCK_DGRAM, libc::IPPROTO_UDP) => libc::IPPROTO_UDP as u8,
        _ => return None,
    };

    let (addr, port) = local_socket_addr(fd, domain)?;
    let slot = expectations
        .iter()
        .enumerate()
        .find(|(idx, exp)| {
            matched[*idx].is_none()
                && exp.domain() == domain
                && exp.protocol == proto_u8
                && exp.addr == addr
                && exp.port == port
        })?
        .0;

    if proto_u8 == libc::IPPROTO_TCP as u8
        && getsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN).ok()? != 1
    {
        return None;
    }

    if require_transparent {
        let (level, opt) = if domain == libc::AF_INET {
            (libc::IPPROTO_IP, IP_TRANSPARENT)
        } else {
            (libc::IPPROTO_IPV6, IPV6_TRANSPARENT)
        };
        if getsockopt_i32(fd, level, opt).ok()? != 1 {
            return None;
        }
    }

    Some(slot)
}

fn getsockopt_i32(fd: RawFd, level: libc::c_int, optname: libc::c_int) -> io::Result<i32> {
    let mut val: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `val` and `len` point to writable storage for `getsockopt`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            optname,
            (&mut val as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::c_int>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected getsockopt length",
        ));
    }
    Ok(val)
}

fn local_socket_addr(fd: RawFd, domain: libc::c_int) -> Option<(IpAddr, u16)> {
    let mut storage = MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `storage` and `len` describe writable storage for `getsockname`.
    let rc = unsafe { libc::getsockname(fd, storage.as_mut_ptr().cast(), &mut len) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `getsockname` initialized the first `len` bytes of `storage`.
    let storage = unsafe { storage.assume_init() };
    if libc::c_int::from(storage.ss_family) != domain {
        return None;
    }
    match domain {
        libc::AF_INET => {
            if (len as usize) < size_of::<libc::sockaddr_in>() {
                return None;
            }
            // SAFETY: family checked as AF_INET and length >= sockaddr_in.
            let sin =
                unsafe { *(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            let addr = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some((IpAddr::V4(addr), port))
        }
        libc::AF_INET6 => {
            if (len as usize) < size_of::<libc::sockaddr_in6>() {
                return None;
            }
            // SAFETY: family checked as AF_INET6 and length >= sockaddr_in6.
            let sin6 = unsafe {
                *(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            let addr = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some((IpAddr::V6(addr), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    fn self_pidfd() -> (i32, OwnedFd) {
        // SAFETY: `getpid` has no preconditions.
        let pid = unsafe { libc::getpid() };
        // SAFETY: `pidfd_open(2)` on self has no preconditions.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        assert!(raw >= 0, "pidfd_open(self): {}", io::Error::last_os_error());
        // SAFETY: `raw` is a fresh owned pidfd.
        (pid, unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
    }

    #[test]
    fn finds_own_tcp_and_udp_listeners_on_v4_and_v6() {
        let tcp4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind tcp4");
        let port4_t = tcp4.local_addr().unwrap().port();
        let udp4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp4");
        let port4_u = udp4.local_addr().unwrap().port();
        let tcp6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind tcp6");
        let port6_t = tcp6.local_addr().unwrap().port();
        let udp6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("bind udp6");
        let port6_u = udp6.local_addr().unwrap().port();

        let expectations = [
            SocketExpectation {
                protocol: libc::IPPROTO_TCP as u8,
                addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: port4_t,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_UDP as u8,
                addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: port4_u,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_TCP as u8,
                addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                port: port6_t,
            },
            SocketExpectation {
                protocol: libc::IPPROTO_UDP as u8,
                addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                port: port6_u,
            },
        ];

        let (pid, pidfd) = self_pidfd();
        let scan =
            find_verified_listeners(pid, pidfd.as_raw_fd(), &expectations, false).expect("scan");
        assert_eq!(scan.verified(), 4);
        let sockets = scan.into_ready().expect("all 4 slots ready");
        assert_eq!(sockets.len(), 4);

        // With `require_transparent = true`, plain loopback sockets must be rejected.
        let strict =
            find_verified_listeners(pid, pidfd.as_raw_fd(), &expectations, true).expect("strict");
        assert_eq!(strict.verified(), 0);
        assert!(strict.into_ready().is_err());

        drop((tcp4, udp4, tcp6, udp6));
    }

    #[test]
    fn rejects_bound_but_not_listening_tcp_socket() {
        // SAFETY: plain socket + bind without listen.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0);
        // SAFETY: newly created fd.
        let sock = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: zeroed sockaddr_in filled with loopback + ephemeral port.
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as u16;
        sin.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
        sin.sin_port = 0;
        // SAFETY: `sin` points to a valid `sockaddr_in` for `bind(2)`.
        let rc = unsafe {
            libc::bind(
                sock.as_raw_fd(),
                (&sin as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "bind failed: {}", io::Error::last_os_error());
        let (addr, port) = local_socket_addr(sock.as_raw_fd(), libc::AF_INET).expect("getsockname");

        let exp = SocketExpectation {
            protocol: libc::IPPROTO_TCP as u8,
            addr,
            port,
        };
        let missing = SocketExpectation {
            protocol: libc::IPPROTO_TCP as u8,
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 1,
        };
        let (pid, pidfd) = self_pidfd();
        let scan = find_verified_listeners(
            pid,
            pidfd.as_raw_fd(),
            &[exp, missing, missing, missing],
            false,
        )
        .expect("scan");
        assert_eq!(
            scan.verified(),
            0,
            "bound TCP socket without listen() must not pass SO_ACCEPTCONN"
        );
        drop(sock);
    }
}
