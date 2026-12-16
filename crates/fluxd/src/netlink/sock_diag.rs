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
//!   socket we did not fully identify. Raw netlink bytes stay inside `netlink/`.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use super::wire::{RequestSocket, SlabMessage, NLM_F_ACK, NLM_F_REQUEST, REQUEST_RCVBUF};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;
const INET_DIAG_REQ_V2_LEN: usize = 56;
const INET_DIAG_MSG_MIN_LEN: usize = 72;
const DIAG_DUMP_ATTEMPTS: usize = 4;
const DIAG_BATCH_SIZE: usize = 128;
const DIAG_SWEEP_DEADLINE: Duration = Duration::from_secs(2);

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
/// Upper bound on sockets destroyed in one sweep; anything above this is
/// explicitly reported in [`DestroyReport::truncated`] rather than silently
/// dropped.
const SOCK_DESTROY_MAX: usize = 32_768;

/// How many live sockets a sweep reset, and whether anything remained undone.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DestroyReport {
    /// `SOCK_DESTROY` ACKed.
    pub destroyed: u32,
    /// Target vanished between dump and destroy (`ESRCH`/`ENOENT`/`ENODEV`).
    pub already_gone: u32,
    /// Targets skipped because the sweep exceeded [`SOCK_DESTROY_MAX`].
    pub truncated: u32,
    /// Targets whose `SOCK_DESTROY` returned an unexpected per-socket error.
    pub failed: u32,
}

impl DestroyReport {
    pub fn merge(&mut self, other: Self) {
        self.destroyed = self.destroyed.saturating_add(other.destroyed);
        self.already_gone = self.already_gone.saturating_add(other.already_gone);
        self.truncated = self.truncated.saturating_add(other.truncated);
        self.failed = self.failed.saturating_add(other.failed);
    }

    /// True whenever at least one leaving socket was truncated or failed reset.
    pub fn incomplete(&self) -> bool {
        self.truncated > 0 || self.failed > 0
    }
}

/// Result of a best-effort destroy sweep: always carries the [`DestroyReport`]
/// for families that succeeded, plus the first dump error if any family failed.
#[derive(Debug, Default)]
pub struct DestroyOutcome {
    pub report: DestroyReport,
    pub dump_error: Option<io::Error>,
}

/// Reusable `NETLINK_SOCK_DIAG` session shared across pre-apply, post-apply,
/// and vanished-source UDP sweeps within one reconciliation.
pub struct Session {
    socket: RequestSocket,
}

impl Session {
    /// Opens a non-blocking `NETLINK_SOCK_DIAG` socket sized with
    /// `REQUEST_RCVBUF` so 128-op `SOCK_DESTROY` batches do not overflow.
    pub fn open() -> io::Result<Self> {
        let mut socket = RequestSocket::open_nonblocking(libc::NETLINK_SOCK_DIAG)?;
        socket.set_rcvbuf(REQUEST_RCVBUF);
        Ok(Self { socket })
    }

    /// Resets every live TCP and connected UDP flow for which
    /// `leaving(uid, protocol, destination, port)` holds.
    ///
    /// * When `require_tcp_uid0_mirror` is `true` (post-apply sweep after
    ///   `DelRule`), TCP targets are only destroyed if a local `uid == 0`
    ///   accepted mirror socket `(dst, dport) -> (src, sport)` exists in the
    ///   same dump — closing the pre-`DelRule` race window without killing
    ///   brand-new Direct TCP reconnects.
    /// * If one `(protocol, family)` dump fails, already-collected targets from
    ///   healthy families are still destroyed and the error is returned in
    ///   [`DestroyOutcome::dump_error`].
    /// * Per-socket errors increment [`DestroyReport::failed`] instead of
    ///   aborting remaining targets; caps above [`SOCK_DESTROY_MAX`] are
    ///   surfaced in [`DestroyReport::truncated`].
    pub fn destroy_flows_where(
        &mut self,
        mut leaving: impl FnMut(u32, u8, IpAddr, u16) -> bool,
        require_tcp_uid0_mirror: bool,
    ) -> io::Result<DestroyOutcome> {
        let mut tcp_targets = Vec::new();
        let mut udp_targets = Vec::new();
        let mut uid0_tcp_mirrors: HashSet<(IpAddr, u16, IpAddr, u16)> = HashSet::new();
        let mut dump_error: Option<io::Error> = None;

        for (protocol, states_mask) in [
            (libc::IPPROTO_TCP as u8, LIVE_TCP_STATES_MASK),
            (libc::IPPROTO_UDP as u8, CONNECTED_UDP_STATES_MASK),
        ] {
            for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
                let items = match dump_flow_family(&mut self.socket, family, protocol, states_mask)
                {
                    Ok(items) => items,
                    Err(error)
                        if error.raw_os_error() == Some(libc::ENOENT)
                            || (protocol == libc::IPPROTO_UDP as u8
                                && error.raw_os_error() == Some(libc::EOPNOTSUPP)) =>
                    {
                        continue;
                    }
                    Err(error) => {
                        let _ = self.socket.reopen();
                        dump_error.get_or_insert(error);
                        continue;
                    }
                };
                for diag in items {
                    if require_tcp_uid0_mirror
                        && protocol == libc::IPPROTO_TCP as u8
                        && diag.uid == 0
                        && tcp_is_live_client(diag.state)
                    {
                        if let (Some(src), Some(dst)) = (diag.source(), diag.destination()) {
                            uid0_tcp_mirrors.insert((
                                src,
                                diag.source_port(),
                                dst,
                                diag.destination_port(),
                            ));
                        }
                        continue;
                    }
                    if !diag.is_resettable_client() {
                        continue;
                    }
                    let dport = diag.destination_port();
                    if diag.destination().is_some_and(|destination| {
                        !destination.is_unspecified()
                            && leaving(diag.uid, protocol, destination, dport)
                    }) {
                        if protocol == libc::IPPROTO_TCP as u8 {
                            tcp_targets.push(diag);
                        } else {
                            udp_targets.push(diag);
                        }
                    }
                }
            }
        }

        if require_tcp_uid0_mirror {
            filter_tcp_by_uid0_mirrors(&mut tcp_targets, &uid0_tcp_mirrors);
        }

        let mut targets = tcp_targets;
        targets.extend(udp_targets);
        let report = destroy_targets(&mut self.socket, &targets);
        Ok(DestroyOutcome { report, dump_error })
    }

    /// Resets selected non-root connected UDP sockets whose local source
    /// address matches any address in `vanished_sources` (used before pruning
    /// vanished uplink IPs from `self4`/`self6` so in-flight connected
    /// UDP/QUIC datagrams cannot hit `SK_PASS` after handover or SLAAC expiry).
    pub fn destroy_connected_udp_from(
        &mut self,
        vanished_sources: &[IpAddr],
        selected_uid: impl Fn(u32) -> bool,
    ) -> io::Result<DestroyOutcome> {
        if vanished_sources.is_empty() {
            return Ok(DestroyOutcome::default());
        }
        let vanished_set: Option<HashSet<IpAddr>> =
            (vanished_sources.len() > 8).then(|| vanished_sources.iter().copied().collect());
        let is_vanished = |src: IpAddr| match &vanished_set {
            Some(set) => set.contains(&src),
            None => vanished_sources.contains(&src),
        };
        let mut targets = Vec::new();
        let mut dump_error: Option<io::Error> = None;

        for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
            let items = match dump_flow_family(
                &mut self.socket,
                family,
                libc::IPPROTO_UDP as u8,
                CONNECTED_UDP_STATES_MASK,
            ) {
                Ok(items) => items,
                Err(error)
                    if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EOPNOTSUPP)) =>
                {
                    continue;
                }
                Err(error) => {
                    let _ = self.socket.reopen();
                    dump_error.get_or_insert(error);
                    continue;
                }
            };
            for diag in items {
                if !diag.is_resettable_client() || !selected_uid(diag.uid) {
                    continue;
                }
                if diag.source().is_some_and(is_vanished) {
                    targets.push(diag);
                }
            }
        }

        let report = destroy_targets(&mut self.socket, &targets);
        Ok(DestroyOutcome { report, dump_error })
    }
}

fn filter_tcp_by_uid0_mirrors(
    tcp_targets: &mut Vec<DiagFlow>,
    uid0_mirrors: &HashSet<(IpAddr, u16, IpAddr, u16)>,
) {
    tcp_targets.retain(|diag| {
        let (Some(src), Some(dst)) = (diag.source(), diag.destination()) else {
            return false;
        };
        uid0_mirrors.contains(&(dst, diag.destination_port(), src, diag.source_port()))
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchDisposition {
    Continue,
    SkipRemainingUdp,
    AbortAll(usize),
}

fn count_remaining_failures(targets: &[DiagFlow], udp_unsupported: bool) -> u32 {
    let count = targets
        .iter()
        .filter(|diag| !(udp_unsupported && diag.protocol == libc::IPPROTO_UDP as u8))
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn fold_batch_results(
    protocol: u8,
    results: &[io::Result<()>],
    report: &mut DestroyReport,
) -> BatchDisposition {
    for (idx, result) in results.iter().enumerate() {
        match result {
            Ok(()) => report.destroyed = report.destroyed.saturating_add(1),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
                ) =>
            {
                report.already_gone = report.already_gone.saturating_add(1);
            }
            Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
                return BatchDisposition::AbortAll(idx);
            }
            Err(error) if error.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                if protocol == libc::IPPROTO_UDP as u8 {
                    // Some kernels enable TCP SOCK_DESTROY without UDP diag
                    // destroy. Stop sending remaining UDP targets without
                    // marking the sweep failed; keep processing TCP.
                    return BatchDisposition::SkipRemainingUdp;
                }
                return BatchDisposition::AbortAll(idx);
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return BatchDisposition::AbortAll(idx);
            }
            Err(_) => {
                report.failed = report.failed.saturating_add(1);
            }
        }
    }
    BatchDisposition::Continue
}

fn destroy_targets(socket: &mut RequestSocket, targets: &[DiagFlow]) -> DestroyReport {
    if targets.is_empty() {
        return DestroyReport::default();
    }
    let mut report = DestroyReport::default();
    let cap = targets.len().min(SOCK_DESTROY_MAX);
    if targets.len() > cap {
        report.truncated = u32::try_from(targets.len() - cap).unwrap_or(u32::MAX);
    }
    let capped = &targets[..cap];
    let deadline = Instant::now() + DIAG_SWEEP_DEADLINE;
    let mut udp_unsupported = false;
    let mut slab = Vec::new();
    let mut entries = Vec::new();

    let mut pos = 0usize;
    while pos < capped.len() {
        let protocol = capped[pos].protocol;
        let limit = (pos + DIAG_BATCH_SIZE).min(capped.len());
        let mut end = pos + 1;
        while end < limit && capped[end].protocol == protocol {
            end += 1;
        }
        if protocol == libc::IPPROTO_UDP as u8 && udp_unsupported {
            pos = end;
            continue;
        }
        if Instant::now() >= deadline {
            report.failed = report
                .failed
                .saturating_add(count_remaining_failures(&capped[pos..], udp_unsupported));
            break;
        }
        slab.clear();
        entries.clear();
        for diag in &capped[pos..end] {
            let seq = socket.next_seq();
            let (offset, len) = destroy_request_into(&mut slab, diag, seq);
            entries.push((offset, len, seq));
        }
        match socket.ack_batch_slab_with_deadline(&slab, &entries, Some(deadline)) {
            Ok(results) => match fold_batch_results(protocol, &results, &mut report) {
                BatchDisposition::Continue => {}
                BatchDisposition::SkipRemainingUdp => {
                    udp_unsupported = true;
                }
                BatchDisposition::AbortAll(idx) => {
                    report.failed = report.failed.saturating_add(count_remaining_failures(
                        &capped[pos + idx..],
                        udp_unsupported,
                    ));
                    break;
                }
            },
            Err(_) => {
                report.failed = report
                    .failed
                    .saturating_add(count_remaining_failures(&capped[pos..], udp_unsupported));
                break;
            }
        }
        pos = end;
    }
    report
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

fn destroy_request_into(slab: &mut Vec<u8>, diag: &DiagFlow, seq: u32) -> (usize, usize) {
    let mut req = [0u8; INET_DIAG_REQ_V2_LEN];
    req[0] = diag.family;
    req[1] = diag.protocol;
    req[8..56].copy_from_slice(&diag.sockid);
    SlabMessage::begin(slab, SOCK_DESTROY, NLM_F_REQUEST | NLM_F_ACK, seq, &req).finish()
}

fn dump_flow_family(
    socket: &mut RequestSocket,
    family: u8,
    protocol: u8,
    states_mask: u32,
) -> io::Result<Vec<DiagFlow>> {
    let mut req = [0u8; INET_DIAG_REQ_V2_LEN];
    req[0] = family;
    req[1] = protocol;
    req[4..8].copy_from_slice(&states_mask.to_ne_bytes());
    let mut flows = Vec::new();
    socket.dump_retry(
        SOCK_DIAG_BY_FAMILY,
        &req,
        DIAG_DUMP_ATTEMPTS,
        &mut flows,
        |kind, payload, out| {
            if kind == SOCK_DIAG_BY_FAMILY {
                if let Some(diag) = parse_diag_flow(payload, protocol) {
                    out.push(diag);
                }
            }
            Ok(())
        },
    )?;
    Ok(flows)
}

#[derive(Clone, Copy)]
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

    /// The local port. `struct inet_diag_sockid` opens with sport and dport,
    /// both big-endian.
    fn source_port(&self) -> u16 {
        u16::from_be_bytes([self.sockid[0], self.sockid[1]])
    }

    /// The remote port. `struct inet_diag_sockid` opens with sport and dport,
    /// both big-endian.
    fn destination_port(&self) -> u16 {
        u16::from_be_bytes([self.sockid[2], self.sockid[3]])
    }

    /// The local address, normalized to the family the flow uses on the wire.
    fn source(&self) -> Option<IpAddr> {
        decode_sockid_addr(self.family, &self.sockid[4..20])
    }

    /// The remote address, as the family the flow uses on the wire: a
    /// dual-stack socket talking IPv4 reports a mapped address.
    fn destination(&self) -> Option<IpAddr> {
        decode_sockid_addr(self.family, &self.sockid[20..36])
    }
}

fn decode_sockid_addr(family: u8, raw: &[u8]) -> Option<IpAddr> {
    match i32::from(family) {
        libc::AF_INET => {
            let octets: [u8; 4] = raw[..4].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        libc::AF_INET6 => {
            let octets: [u8; 16] = raw.try_into().ok()?;
            let address = Ipv6Addr::from(octets);
            Some(match address.to_ipv4_mapped() {
                Some(mapped) => IpAddr::V4(mapped),
                None => IpAddr::V6(address),
            })
        }
        _ => None,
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
        let res =
            Session::open().and_then(|mut s| s.destroy_flows_where(|_, _, _, _| false, false));
        match res {
            Ok(outcome) => assert_eq!(outcome.report, DestroyReport::default()),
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
            .into_iter()
            .find(|diag| {
                let sport = diag.source_port();
                let dport = diag.destination_port();
                diag.family == libc::AF_INET as u8
                    && tcp_is_live_client(diag.state)
                    && sport == client_port
                    && dport == server_port
            })
            .expect("connected client must appear in a complete TCP dump");
        let seq = socket.next_seq();
        // SAFETY: geteuid has no preconditions.
        let is_root = unsafe { libc::geteuid() } == 0;
        let mut slab = Vec::new();
        let (offset, len) = destroy_request_into(&mut slab, &diag, seq);
        match socket.ack(&slab[offset..offset + len], seq) {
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
        let found = items.iter().any(|diag| {
            diag.state == TCP_ESTABLISHED
                && diag.source_port() == client_port
                && diag.destination_port() == server_addr.port()
        });
        assert!(
            found,
            "connected UDP socket must appear in CONNECTED_UDP_STATES_MASK dump"
        );
        drop((client, server));
    }

    #[test]
    fn destroy_report_flags_truncated_or_failed_as_incomplete() {
        let mut r = DestroyReport::default();
        assert!(!r.incomplete());
        r.destroyed = 10;
        r.already_gone = 2;
        assert!(!r.incomplete());
        r.merge(DestroyReport {
            destroyed: 1,
            already_gone: 0,
            truncated: 5,
            failed: 0,
        });
        assert!(r.incomplete());
        assert_eq!(r.truncated, 5);
        assert!(DestroyReport {
            failed: 1,
            ..DestroyReport::default()
        }
        .incomplete());
    }

    #[test]
    fn tcp_uid0_mirror_filter_keeps_dualstack_proxy_and_spares_brand_new_direct() {
        let make_flow = |family: u8, src: IpAddr, sport: u16, dst: IpAddr, dport: u16| {
            let mut sockid = [0u8; 48];
            sockid[0..2].copy_from_slice(&sport.to_be_bytes());
            sockid[2..4].copy_from_slice(&dport.to_be_bytes());
            match src {
                IpAddr::V4(a) => sockid[4..8].copy_from_slice(&a.octets()),
                IpAddr::V6(a) => sockid[4..20].copy_from_slice(&a.octets()),
            }
            match dst {
                IpAddr::V4(a) => sockid[20..24].copy_from_slice(&a.octets()),
                IpAddr::V6(a) => sockid[20..36].copy_from_slice(&a.octets()),
            }
            DiagFlow {
                family,
                protocol: libc::IPPROTO_TCP as u8,
                state: TCP_ESTABLISHED,
                sockid,
                uid: 10_100,
            }
        };

        // Dual-stack AF_INET6 client talking ::ffff:203.0.113.9:443 to sing-box
        // (whose UID-0 accepted socket is AF_INET 203.0.113.9:443 -> 192.0.2.10:50001).
        let proxy_ds = make_flow(
            libc::AF_INET6 as u8,
            IpAddr::V6("::ffff:192.0.2.10".parse().unwrap()),
            50_001,
            IpAddr::V6("::ffff:203.0.113.9".parse().unwrap()),
            443,
        );
        // Brand-new Direct AF_INET client opened right after DelRule (no UID-0 mirror!).
        let direct_v4 = make_flow(
            libc::AF_INET as u8,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            50_002,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            443,
        );

        let mut mirrors = HashSet::new();
        mirrors.insert((
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            443,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            50_001,
        ));

        let mut targets = vec![proxy_ds, direct_v4];
        filter_tcp_by_uid0_mirrors(&mut targets, &mirrors);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].source_port(), 50_001);
    }

    #[test]
    fn fold_batch_results_aborts_on_eperm_and_tcp_eopnotsupp_but_skips_udp_eopnotsupp() {
        let mut r = DestroyReport::default();
        let results = vec![
            Ok(()),
            Err(io::Error::from_raw_os_error(libc::ENOENT)),
            Err(io::Error::from_raw_os_error(libc::EPERM)),
            Ok(()),
        ];
        assert_eq!(
            fold_batch_results(libc::IPPROTO_TCP as u8, &results, &mut r),
            BatchDisposition::AbortAll(2)
        );
        assert_eq!((r.destroyed, r.already_gone, r.failed), (1, 1, 0));

        let mut r = DestroyReport::default();
        let results = vec![
            Ok(()),
            Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP)),
            Ok(()),
        ];
        assert_eq!(
            fold_batch_results(libc::IPPROTO_TCP as u8, &results, &mut r),
            BatchDisposition::AbortAll(1)
        );
        assert_eq!((r.destroyed, r.failed), (1, 0));

        let mut r = DestroyReport::default();
        assert_eq!(
            fold_batch_results(libc::IPPROTO_UDP as u8, &results, &mut r),
            BatchDisposition::SkipRemainingUdp
        );
        assert_eq!((r.destroyed, r.failed), (1, 0));

        let mut r = DestroyReport::default();
        let results = vec![Err(io::Error::new(io::ErrorKind::TimedOut, "timeout"))];
        assert_eq!(
            fold_batch_results(libc::IPPROTO_UDP as u8, &results, &mut r),
            BatchDisposition::AbortAll(0)
        );

        let tcp = DiagFlow {
            family: libc::AF_INET as u8,
            protocol: libc::IPPROTO_TCP as u8,
            state: TCP_ESTABLISHED,
            sockid: [0; 48],
            uid: 10_000,
        };
        let udp = DiagFlow {
            protocol: libc::IPPROTO_UDP as u8,
            ..tcp
        };
        let slice = [udp, tcp, udp];
        assert_eq!(count_remaining_failures(&slice, false), 3);
        assert_eq!(count_remaining_failures(&slice, true), 1);
    }
}
