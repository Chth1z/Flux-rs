//! `NETLINK_SOCK_DIAG` flow destruction (`SOCK_DESTROY`, type 21).
//!
//! Withdrawing capture uses `SOCK_DIAG_BY_FAMILY` + `SOCK_DESTROY` for both
//! live TCP client sockets and connected UDP sockets (QUIC / HTTP/3 / DoQ),
//! never `ss -K`.
//!
//! * The kernel filters by state bitmask (`LIVE_TCP_STATES_MASK` for TCP,
//!   `1 << TCP_ESTABLISHED` for connected UDP), so `LISTEN`, `TIME_WAIT` and
//!   unconnected sockets never consume dump bandwidth or datagram budgets.
//! * An incomplete dump (`NLMSG_DONE` missing, `NLM_F_DUMP_INTR` after
//!   retries, truncated) destroys nothing: leak live flows rather than reset a
//!   socket we did not fully identify. Raw netlink bytes stay inside `netlink/` (§5).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use super::wire::{
    feed_dump, DumpAcc, DumpFeed, MessageBuilder, RawMessage, RequestSocket, NLM_F_ACK, NLM_F_DUMP,
    NLM_F_REQUEST,
};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;
const INET_DIAG_REQ_V2_LEN: usize = 56;
const INET_DIAG_MSG_MIN_LEN: usize = 72;
const DIAG_DUMP_DEADLINE: Duration = Duration::from_secs(3);
const DIAG_DUMP_DATAGRAMS: u32 = 1024;
const DIAG_DUMP_ATTEMPTS: usize = 4;

const TCP_ESTABLISHED: u8 = 1;
const TCP_SYN_SENT: u8 = 2;
const TCP_SYN_RECV: u8 = 3;
const TCP_FIN_WAIT1: u8 = 4;
const TCP_FIN_WAIT2: u8 = 5;
const TCP_CLOSE_WAIT: u8 = 8;
const TCP_LAST_ACK: u8 = 9;
const TCP_CLOSING: u8 = 11;

/// Kernel `idiag_states` bitmask for active TCP client connections only.
/// Excludes `TCP_LISTEN` (10), `TCP_TIME_WAIT` (6) and `TCP_CLOSE` (7) in the
/// kernel so heavy `TIME_WAIT` churn cannot starve the dump budget.
const LIVE_TCP_STATES_MASK: u32 = (1u32 << TCP_ESTABLISHED)
    | (1u32 << TCP_SYN_SENT)
    | (1u32 << TCP_SYN_RECV)
    | (1u32 << TCP_FIN_WAIT1)
    | (1u32 << TCP_FIN_WAIT2)
    | (1u32 << TCP_CLOSE_WAIT)
    | (1u32 << TCP_LAST_ACK)
    | (1u32 << TCP_CLOSING);

/// Connected UDP sockets (QUIC/HTTP3/etc.) have `sk_state == TCP_ESTABLISHED`.
const CONNECTED_UDP_STATES_MASK: u32 = 1u32 << TCP_ESTABLISHED;

const OVERFLOWUID: u32 = 65534;
const SOCK_DESTROY_MAX: usize = 4096;

/// How many live sockets a complete dump actually reset.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DestroyReport {
    /// `SOCK_DESTROY` ACKed.
    pub destroyed: u32,
    /// Target vanished between dump and destroy (`ESRCH`/`ENOENT`/`ENODEV`).
    pub already_gone: u32,
}

impl DestroyReport {
    pub fn merge(&mut self, other: Self) {
        self.destroyed = self.destroyed.saturating_add(other.destroyed);
        self.already_gone = self.already_gone.saturating_add(other.already_gone);
    }
}

/// Resets every live TCP and connected UDP flow for which
/// `leaving(uid, protocol, destination, port)` holds.
///
/// Dumps IPv4 and IPv6 TCP and connected UDP using kernel state bitmasks, then
/// destroys only the sockets the predicate names. Incomplete dumps return `Err`
/// and destroy nothing. uid 0 and overflowuid are never targeted.
/// Listen / TIME_WAIT / CLOSE / unconnected UDP sockets are skipped.
/// Does not invoke `ss`.
pub fn destroy_flows_where(
    leaving: impl Fn(u32, u8, IpAddr, u16) -> bool,
) -> io::Result<DestroyReport> {
    let mut socket = RequestSocket::open_nonblocking(libc::NETLINK_SOCK_DIAG)?;
    let mut targets = Vec::new();

    for (protocol, states_mask) in [
        (libc::IPPROTO_TCP as u8, LIVE_TCP_STATES_MASK),
        (libc::IPPROTO_UDP as u8, CONNECTED_UDP_STATES_MASK),
    ] {
        for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
            let items = match dump_flow_family(&mut socket, family, protocol, states_mask) {
                Ok(items) => items,
                Err(error)
                    if error.raw_os_error() == Some(libc::ENOENT)
                        || (protocol == libc::IPPROTO_UDP as u8
                            && error.raw_os_error() == Some(libc::EOPNOTSUPP)) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            for message in items {
                let Some(diag) = parse_diag_flow(&message.payload, protocol) else {
                    continue;
                };
                if !diag.is_resettable_client() {
                    continue;
                }
                let dport = diag.destination_port();
                if diag.destination().is_some_and(|destination| {
                    !destination.is_unspecified() && leaving(diag.uid, protocol, destination, dport)
                }) {
                    targets.push(diag);
                }
            }
        }
    }

    if targets.is_empty() {
        return Ok(DestroyReport::default());
    }

    let mut report = DestroyReport::default();
    for diag in targets.iter().take(SOCK_DESTROY_MAX) {
        let seq = socket.next_seq();
        match socket.ack(
            destroy_request(diag.family, diag.protocol, &diag.sockid, seq),
            seq,
        ) {
            Ok(()) => report.destroyed += 1,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
                ) =>
            {
                report.already_gone += 1;
            }
            // Some kernels enable TCP SOCK_DESTROY without UDP diag destroy.
            // Do not fail the entire sweep when UDP destroy is unsupported.
            Err(error)
                if diag.protocol == libc::IPPROTO_UDP as u8
                    && error.raw_os_error() == Some(libc::EOPNOTSUPP) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(report)
}

/// Incomplete dumps (`NLMSG_DONE` missing, interrupted, truncated) are
/// transient/retryable; hard errors (`ENOENT`, `EPERM`) are not.
pub(crate) fn dump_retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData
            | io::ErrorKind::Interrupted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
    )
}

fn dump_flow_request(family: u8, protocol: u8, states_mask: u32, seq: u32) -> Vec<u8> {
    let mut req = [0u8; INET_DIAG_REQ_V2_LEN];
    req[0] = family;
    req[1] = protocol;
    req[4..8].copy_from_slice(&states_mask.to_ne_bytes());
    MessageBuilder::new(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, seq, &req).finish()
}

fn destroy_request(family: u8, protocol: u8, sockid: &[u8; 48], seq: u32) -> Vec<u8> {
    let mut req = [0u8; INET_DIAG_REQ_V2_LEN];
    req[0] = family;
    req[1] = protocol;
    req[8..56].copy_from_slice(sockid);
    MessageBuilder::new(SOCK_DESTROY, NLM_F_REQUEST | NLM_F_ACK, seq, &req).finish()
}

fn dump_flow_family(
    socket: &mut RequestSocket,
    family: u8,
    protocol: u8,
    states_mask: u32,
) -> io::Result<Vec<RawMessage>> {
    let mut attempts_left = DIAG_DUMP_ATTEMPTS;
    loop {
        attempts_left -= 1;
        match dump_flow_family_once(socket, family, protocol, states_mask) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && attempts_left > 0 => {}
            result => return result,
        }
    }
}

fn dump_flow_family_once(
    socket: &mut RequestSocket,
    family: u8,
    protocol: u8,
    states_mask: u32,
) -> io::Result<Vec<RawMessage>> {
    let seq = socket.next_seq();
    socket.send(&dump_flow_request(family, protocol, states_mask, seq))?;
    let mut acc = DumpAcc::default();
    let deadline = Instant::now() + DIAG_DUMP_DEADLINE;
    let mut datagrams = 0u32;
    loop {
        if datagrams >= DIAG_DUMP_DATAGRAMS || Instant::now() >= deadline {
            return Err(incomplete_diag());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || !poll_readable(socket.as_raw_fd(), remaining)? {
            return Err(incomplete_diag());
        }
        datagrams += 1;
        let messages = match socket.try_recv(seq) {
            Ok(messages) => messages,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        };
        match feed_dump(acc, &messages, false)? {
            DumpFeed::NeedMore(next) => acc = next,
            DumpFeed::Complete(items) => return Ok(items),
        }
    }
}

struct DiagFlow {
    family: u8,
    protocol: u8,
    state: u8,
    sockid: [u8; 48],
    uid: u32,
}

impl DiagFlow {
    /// Whether this socket is a non-root active client flow safe to reset.
    fn is_resettable_client(&self) -> bool {
        if self.uid == 0 || self.uid == OVERFLOWUID || self.destination_port() == 0 {
            return false;
        }
        if self.protocol == libc::IPPROTO_TCP as u8 {
            tcp_is_live_client(self.state)
        } else if self.protocol == libc::IPPROTO_UDP as u8 {
            self.state == TCP_ESTABLISHED
        } else {
            false
        }
    }

    /// The remote port. `struct inet_diag_sockid` opens with sport and dport,
    /// both big-endian.
    fn destination_port(&self) -> u16 {
        u16::from_be_bytes([self.sockid[2], self.sockid[3]])
    }

    /// The remote address, as the family the flow uses on the wire: a
    /// dual-stack socket talking IPv4 reports a mapped address.
    fn destination(&self) -> Option<IpAddr> {
        // `struct inet_diag_sockid`: sport, dport, src[16], dst[16], ...
        let dst = &self.sockid[20..36];
        match i32::from(self.family) {
            libc::AF_INET => {
                let octets: [u8; 4] = dst[..4].try_into().ok()?;
                Some(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            libc::AF_INET6 => {
                let octets: [u8; 16] = dst.try_into().ok()?;
                let address = Ipv6Addr::from(octets);
                Some(match address.to_ipv4_mapped() {
                    Some(mapped) => IpAddr::V4(mapped),
                    None => IpAddr::V6(address),
                })
            }
            _ => None,
        }
    }
}

fn parse_diag_flow(payload: &[u8], protocol: u8) -> Option<DiagFlow> {
    if payload.len() < INET_DIAG_MSG_MIN_LEN {
        return None;
    }
    Some(DiagFlow {
        family: payload[0],
        protocol,
        state: payload[1],
        sockid: payload[4..52].try_into().ok()?,
        uid: u32::from_ne_bytes(payload[64..68].try_into().ok()?),
    })
}

fn tcp_is_live_client(state: u8) -> bool {
    matches!(
        state,
        TCP_ESTABLISHED
            | TCP_SYN_SENT
            | TCP_SYN_RECV
            | TCP_FIN_WAIT1
            | TCP_FIN_WAIT2
            | TCP_CLOSE_WAIT
            | TCP_LAST_ACK
            | TCP_CLOSING
    )
}

fn incomplete_diag() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "incomplete sock_diag dump (no NLMSG_DONE)",
    )
}

fn poll_readable(fd: RawFd, timeout: Duration) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    loop {
        // SAFETY: pfd is valid for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc > 0 {
            return Ok(true);
        }
        if rc == 0 {
            return Ok(false);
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
    use std::net::{TcpListener, UdpSocket};
    use std::time::{Duration, Instant};

    const TCP_TIME_WAIT: u8 = 6;
    const TCP_CLOSE: u8 = 7;
    const TCP_LISTEN: u8 = 10;

    #[test]
    fn live_tcp_states_mask_excludes_listen_time_wait_and_close() {
        assert_eq!(LIVE_TCP_STATES_MASK & (1 << TCP_LISTEN), 0);
        assert_eq!(LIVE_TCP_STATES_MASK & (1 << TCP_TIME_WAIT), 0);
        assert_eq!(LIVE_TCP_STATES_MASK & (1 << TCP_CLOSE), 0);
        for live in [
            TCP_ESTABLISHED,
            TCP_SYN_SENT,
            TCP_SYN_RECV,
            TCP_FIN_WAIT1,
            TCP_FIN_WAIT2,
            TCP_CLOSE_WAIT,
            TCP_LAST_ACK,
            TCP_CLOSING,
        ] {
            assert_ne!(LIVE_TCP_STATES_MASK & (1 << live), 0, "state {live}");
        }
    }

    #[test]
    fn parse_diag_flow_distinguishes_live_tcp_and_connected_udp() {
        let mut payload = vec![0u8; INET_DIAG_MSG_MIN_LEN];
        payload[0] = libc::AF_INET as u8;
        payload[1] = TCP_LISTEN;
        payload[4 + 2..4 + 4].copy_from_slice(&443u16.to_be_bytes());
        payload[4 + 20..4 + 24].copy_from_slice(&[203, 0, 113, 9]);
        payload[64..68].copy_from_slice(&10_123u32.to_ne_bytes());

        let listen = parse_diag_flow(&payload, libc::IPPROTO_TCP as u8).expect("listen");
        assert_eq!(listen.uid, 10_123);
        assert!(!listen.is_resettable_client());

        payload[1] = TCP_ESTABLISHED;
        let est_tcp = parse_diag_flow(&payload, libc::IPPROTO_TCP as u8).expect("est tcp");
        assert!(est_tcp.is_resettable_client());

        let est_udp = parse_diag_flow(&payload, libc::IPPROTO_UDP as u8).expect("est udp");
        assert!(est_udp.is_resettable_client());

        // Unconnected UDP (state=TCP_CLOSE or dport=0) is never resettable.
        payload[1] = TCP_CLOSE;
        let unconn_udp = parse_diag_flow(&payload, libc::IPPROTO_UDP as u8).expect("unconn udp");
        assert!(!unconn_udp.is_resettable_client());

        payload[1] = TCP_ESTABLISHED;
        payload[4 + 2..4 + 4].copy_from_slice(&0u16.to_be_bytes());
        let zero_port = parse_diag_flow(&payload, libc::IPPROTO_UDP as u8).expect("zero port");
        assert!(!zero_port.is_resettable_client());
    }

    #[test]
    fn a_predicate_that_names_nothing_destroys_nothing() {
        match destroy_flows_where(|_, _, _, _| false) {
            Ok(report) => assert_eq!(report, DestroyReport::default()),
            Err(error) => assert!(dump_retryable(&error) || error.raw_os_error().is_some()),
        }
    }

    #[test]
    fn the_destination_is_the_family_on_the_wire() {
        let mut payload = vec![0u8; INET_DIAG_MSG_MIN_LEN];
        payload[0] = libc::AF_INET as u8;
        payload[1] = TCP_ESTABLISHED;
        // sockid starts at 4: sport, dport, src[16], dst[16].
        payload[4 + 20..4 + 24].copy_from_slice(&[203, 0, 113, 9]);
        payload[4 + 2..4 + 4].copy_from_slice(&853u16.to_be_bytes());
        let diag = parse_diag_flow(&payload, libc::IPPROTO_TCP as u8).expect("ipv4");
        assert_eq!(
            diag.destination(),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
        );
        // The port is the second big-endian field of the socket id.
        assert_eq!(diag.destination_port(), 853);

        let v6: Ipv6Addr = "2001:db8::9".parse().unwrap();
        payload[0] = libc::AF_INET6 as u8;
        payload[4 + 20..4 + 36].copy_from_slice(&v6.octets());
        assert_eq!(
            parse_diag_flow(&payload, libc::IPPROTO_TCP as u8)
                .expect("ipv6")
                .destination(),
            Some(IpAddr::V6(v6))
        );

        // A dual-stack socket connected to an IPv4 peer is an IPv4 flow.
        let mapped = Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped();
        payload[4 + 20..4 + 36].copy_from_slice(&mapped.octets());
        assert_eq!(
            parse_diag_flow(&payload, libc::IPPROTO_TCP as u8)
                .expect("mapped")
                .destination(),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
    }

    #[test]
    fn destroys_an_owned_loopback_tcp_by_sockid() {
        use std::io::Write;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let server_port = listener.local_addr().unwrap().port();
        let mut client =
            std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, server_port)).expect("connect");
        let deadline = Instant::now() + Duration::from_secs(2);
        let accepted = loop {
            assert!(Instant::now() < deadline, "accept timed out");
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("accept: {error}"),
            }
        };
        let client_port = client.local_addr().unwrap().port();
        let mut socket =
            RequestSocket::open_nonblocking(libc::NETLINK_SOCK_DIAG).expect("diag socket");
        let items = match dump_flow_family(
            &mut socket,
            libc::AF_INET as u8,
            libc::IPPROTO_TCP as u8,
            LIVE_TCP_STATES_MASK,
        ) {
            Ok(items) => items,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                eprintln!("skipping: no TCP sock_diag handler ({error})");
                return;
            }
            Err(error) => panic!("dump tcp: {error}"),
        };
        let diag = items
            .iter()
            .find_map(|message| {
                let diag = parse_diag_flow(&message.payload, libc::IPPROTO_TCP as u8)?;
                let sport = u16::from_be_bytes(diag.sockid[0..2].try_into().ok()?);
                let dport = u16::from_be_bytes(diag.sockid[2..4].try_into().ok()?);
                (diag.family == libc::AF_INET as u8
                    && tcp_is_live_client(diag.state)
                    && sport == client_port
                    && dport == server_port)
                    .then_some(diag)
            })
            .expect("connected client must appear in a complete TCP dump");
        let seq = socket.next_seq();
        // SAFETY: geteuid has no preconditions.
        let is_root = unsafe { libc::geteuid() } == 0;
        match socket.ack(
            destroy_request(diag.family, diag.protocol, &diag.sockid, seq),
            seq,
        ) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                return;
            }
            Err(error) if error.raw_os_error() == Some(libc::EPERM) && !is_root => {
                return;
            }
            Err(error) => panic!("SOCK_DESTROY: {error}"),
        }
        client
            .set_write_timeout(Some(Duration::from_millis(400)))
            .expect("write timeout");
        let wrote = client.write(&[0x5a; 8]);
        assert!(
            wrote.as_ref().is_err() || matches!(wrote, Ok(0)),
            "destroyed TCP still accepted a write: {wrote:?}"
        );
        drop(accepted);
    }

    #[test]
    fn finds_connected_loopback_udp_in_connected_state_dump() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind server");
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client");
        client.connect(server_addr).expect("connect udp");
        let client_port = client.local_addr().unwrap().port();

        let mut socket =
            RequestSocket::open_nonblocking(libc::NETLINK_SOCK_DIAG).expect("diag socket");
        let items = match dump_flow_family(
            &mut socket,
            libc::AF_INET as u8,
            libc::IPPROTO_UDP as u8,
            CONNECTED_UDP_STATES_MASK,
        ) {
            Ok(items) => items,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EOPNOTSUPP)) => {
                eprintln!("skipping: no UDP sock_diag handler ({error})");
                return;
            }
            Err(error) => panic!("dump udp: {error}"),
        };
        let found = items.iter().any(|message| {
            let Some(diag) = parse_diag_flow(&message.payload, libc::IPPROTO_UDP as u8) else {
                return false;
            };
            let sport = u16::from_be_bytes(diag.sockid[0..2].try_into().unwrap());
            diag.state == TCP_ESTABLISHED
                && sport == client_port
                && diag.destination_port() == server_addr.port()
        });
        assert!(
            found,
            "connected UDP socket must appear in CONNECTED_UDP_STATES_MASK dump"
        );
        drop((client, server));
    }
}
