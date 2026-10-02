//! The data plane: three kernel objects and one reconciliation.
//!
//! * **Admission** — policy-routing rules and one table of `throw`, `local`
//!   and `unreachable` routes, planned by `flux_core::admission`.
//! * **The anchor** — a TAP netdev that exists only while this process holds
//!   its descriptor. Every `local` route hangs on it, so the capture routes
//!   cannot outlive the process that can serve them. What is left when they
//!   go is the floor, which hangs on nothing.
//! * **Steering** — the `sk_lookup` program of `flux_core::steer`, its maps
//!   and its link, likewise held only by descriptors.
//!
//! A policy is put in force with [`Manager::enforce`] and stays in force
//! until [`Manager::withdraw`]. In between, a flow the policy sends to the
//! proxy is delivered to this device or has no route. Whether an engine is
//! there to receive it is not this module's business and changes nothing
//! here: an engine that is starting, being replaced or dead finds the same
//! rules, the same routes and the same anchor.
//!
//! [`Manager`] has one writer, `reconcile`: it dumps what the kernel holds
//! under Flux's tag, plans what should exist, and applies the difference.
//! Cold start, a policy edit, a network change, withdrawal and repairing
//! after a foreign flush are all that one function.
//!
//! One invariant spans transitions: **a flow never changes path mid-life.**
//! Before capture is withdrawn from anything, the live TCP connections that
//! would be stranded half-way between the engine and the network are reset.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use flux_core::admission::Policy;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use platform::{sweep, DataplaneError, Manager};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io;
    use std::net::IpAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use flux_core::admission::{
        self, admits, Network, Observed, Op, Plan, Policy, Route, Uplink, Verdict, ANCHOR,
        PUBLIC_V4, PUBLIC_V6, TCP,
    };
    use flux_core::config::{CaptureConfig, ListMode};
    use flux_core::control_wire::{Counters, UplinkStatus};
    use flux_core::egress::{self, EgressClass};
    use flux_core::steer::{self, Slot};

    use crate::bpf;
    use crate::netlink::{self, sock_diag, DrainResult, EventSocket, Link, Rtnl};

    /// A failure with a stable token for `status` and a sentence for a human.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DataplaneError {
        pub code: String,
        pub detail: String,
    }

    impl DataplaneError {
        fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
            Self {
                code: code.into(),
                detail: detail.into(),
            }
        }

        fn io(operation: &str, error: io::Error) -> Self {
            let errno = error
                .raw_os_error()
                .map(errno_name)
                .unwrap_or_else(|| format!("{:?}", error.kind()));
            Self::new(
                format!("{operation}:{errno}"),
                format!("{operation} failed: {error}"),
            )
        }
    }

    impl std::fmt::Display for DataplaneError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{} ({})", self.code, self.detail)
        }
    }

    /// What `status` reports about the data plane: a projection of the last
    /// reconciliation, never a second source of truth.
    #[derive(Debug, Clone)]
    pub struct DataplaneStatus {
        /// A policy is in force: the kernel is being held to its rules and
        /// its floor.
        pub in_force: bool,
        /// The steering program is attached and the anchor exists, so
        /// capture routes hang on it.
        pub armed: bool,
        /// Selected UIDs in the policy in force.
        pub selected: u32,
        /// Direction of the destination list in force.
        pub cidr_mode: ListMode,
        /// The user's IPv4 prefixes.
        pub cidrs_v4: u32,
        /// The user's IPv6 prefixes.
        pub cidrs_v6: u32,
        /// Addresses of this device the steering program knows.
        pub self_addresses: u32,
        /// `[capture]` roles in force.
        pub capture: CaptureConfig,
        /// The engine's uplink per family.
        pub uplinks: Vec<UplinkStatus>,
        pub warnings: Vec<String>,
    }

    impl Default for DataplaneStatus {
        fn default() -> Self {
            Self {
                in_force: false,
                armed: false,
                selected: 0,
                cidr_mode: ListMode::Blacklist,
                cidrs_v4: 0,
                cidrs_v6: 0,
                self_addresses: 0,
                capture: CaptureConfig::default(),
                uplinks: Vec::new(),
                warnings: Vec::new(),
            }
        }
    }

    pub struct Manager {
        rtnl: Rtnl,
        events: EventSocket,
        steer: Option<Steer>,
        anchor: Option<Anchor>,
        policy: Option<Policy>,
        network: Network,
        /// The class of an interface does not change while it exists, and
        /// asking nl80211 on every route event would be the one expensive
        /// step of a sync.
        classes: BTreeMap<(u32, String), EgressClass>,
        /// What the last flow reset reported, if it reported anything.
        reset_note: Option<String>,
        status: DataplaneStatus,
        test_bypass: bool,
    }

    impl Manager {
        /// Opens the event socket before anything is read, so no change can
        /// fall between the first dump and the subscription (§10.4.1).
        pub fn open() -> io::Result<Self> {
            let events = EventSocket::open()?;
            let rtnl = Rtnl::open()?;
            Ok(Self {
                rtnl,
                events,
                steer: None,
                anchor: None,
                policy: None,
                network: Network::default(),
                classes: BTreeMap::new(),
                reset_note: None,
                status: DataplaneStatus::default(),
                // The daemon E2E exercises engine transactions without root.
                // Release builds cannot enable this seam; the real lifecycle
                // has its own root-only suite.
                test_bypass: cfg!(debug_assertions)
                    && std::env::var_os("FLUX_TEST_SKIP_DATAPLANE").as_deref()
                        == Some(std::ffi::OsStr::new("1")),
            })
        }

        /// Proves this kernel accepts the data plane and changes nothing: the
        /// maps are created and the steering program verified, then all of it
        /// is dropped without ever being attached.
        pub fn probe() -> Result<(), DataplaneError> {
            Steer::load().map(drop)?;
            if !["/dev/tun", "/dev/net/tun"]
                .iter()
                .any(|path| std::path::Path::new(path).exists())
            {
                return Err(DataplaneError::new(
                    "anchor_unavailable",
                    "neither /dev/tun nor /dev/net/tun exists; the kernel has no TUN/TAP driver",
                ));
            }
            Ok(())
        }

        pub fn event_fd(&self) -> RawFd {
            self.events.as_raw_fd()
        }

        pub fn status(&self) -> &DataplaneStatus {
            &self.status
        }

        /// Puts `policy` in force and holds the kernel to it.
        ///
        /// From this call until [`Self::withdraw`], a flow the policy sends
        /// to the proxy is delivered to this device or has no route. An error
        /// says what could not be done; it never means the policy was let
        /// go. Every later network event reconciles against it again.
        pub fn enforce(&mut self, policy: &Policy) -> Result<(), DataplaneError> {
            self.policy = Some(policy.clone());
            if self.test_bypass {
                self.project();
                return Ok(());
            }
            self.sync()
        }

        /// Takes Flux out of the kernel: no rule, no route, no anchor and no
        /// program remain, and every flow is Android's again.
        ///
        /// This is the only way a policy stops being in force while this
        /// process lives. Nothing that goes wrong calls it; only a reason the
        /// configuration gives does.
        pub fn withdraw(&mut self) -> Result<(), DataplaneError> {
            self.policy = None;
            if self.test_bypass {
                self.project();
                return Ok(());
            }
            let result = self.reconcile(None);
            self.anchor = None;
            self.steer = None;
            self.network = Network::default();
            self.project();
            result
        }

        /// Hands the engine's four listeners to the steering program.
        ///
        /// `inodes` are the sockets readiness verified, in slot order. Each is
        /// taken from the engine by descriptor and proven to be that socket
        /// before it is registered, so a descriptor number reused in between
        /// cannot put a different socket in the slot. A registered socket
        /// leaves its slot by itself when the engine closes it or dies.
        pub fn register_listeners(
            &mut self,
            pid: i32,
            pidfd: RawFd,
            inodes: [u32; 4],
        ) -> Result<(), DataplaneError> {
            if self.test_bypass {
                return Ok(());
            }
            let steer = self.steer.as_ref().ok_or_else(steer_missing)?;
            for (slot, inode) in Slot::ALL.into_iter().zip(inodes) {
                let socket = take_socket(pid, pidfd, inode).map_err(|error| {
                    DataplaneError::io(&format!("listener_take:{}", slot.as_str()), error)
                })?;
                steer.register(slot, &socket).map_err(|error| {
                    DataplaneError::io(&format!("listener_register:{}", slot.as_str()), error)
                })?;
            }
            Ok(())
        }

        /// Reacts to rtnetlink. Returns whether anything changed.
        ///
        /// Network facts are synchronised at once, not on a debounce: a
        /// capture route names the source address of the uplink it was
        /// written for, and the kernel refuses to send from an address the
        /// device no longer has. The time between a network changing and
        /// this call is time a selected app spends with no route.
        pub fn on_network_event(&mut self) -> Result<bool, DataplaneError> {
            let changed = match self.events.drain() {
                Ok(DrainResult::Quiet) => false,
                Ok(DrainResult::Changed | DrainResult::Resync) => true,
                Err(error) => return Err(DataplaneError::io("rtnetlink_events", error)),
            };
            if changed && !self.test_bypass && self.policy.is_some() {
                self.sync()?;
            }
            Ok(changed)
        }

        /// Whether the kernel has a way out for uid 0 in either family: the
        /// fact subscription retry waits for (blueprint §29.4).
        pub fn refresh_default_route_ready(&mut self) -> Result<bool, DataplaneError> {
            if self.test_bypass {
                return Ok(true);
            }
            for destination in [IpAddr::V4(PUBLIC_V4), IpAddr::V6(PUBLIC_V6)] {
                let egress = self
                    .rtnl
                    .egress(destination, 0)
                    .map_err(|error| DataplaneError::io("route_query", error))?;
                if egress.is_some() {
                    return Ok(true);
                }
            }
            Ok(false)
        }

        pub fn counters(&self) -> Result<Counters, DataplaneError> {
            match &self.steer {
                Some(steer) => steer
                    .counters()
                    .map_err(|error| DataplaneError::io("counters", error)),
                None => Ok(Counters::default()),
            }
        }

        /// Arms, reads the facts, then reconciles.
        ///
        /// Each step is attempted whatever became of the one before it, and
        /// the first failure is what is reported. A steering program that
        /// will not load, an anchor that will not open and a dump that cannot
        /// be read each cost the capture routes they would have allowed. None
        /// of them costs the floor: the plan is written with whatever anchor
        /// there is and the facts last read, which before the first read are
        /// "no network".
        fn sync(&mut self) -> Result<(), DataplaneError> {
            let armed = self.arm();
            let facts = self.refresh_facts();
            let anchor = self.anchor.as_ref().map(|anchor| anchor.ifindex);
            let written = self.reconcile(anchor);
            self.project();
            armed.and(facts).and(written)
        }

        /// What must exist before a capture route may: the steering program,
        /// attached, and then the anchor.
        ///
        /// In that order, because a `local` route without the program would
        /// hand a captured flow to whatever is bound to its port.
        fn arm(&mut self) -> Result<(), DataplaneError> {
            if self.steer.is_none() {
                self.steer = Some(Steer::start()?);
            }
            // A netdev can be deleted by someone else. A descriptor for one
            // that is gone holds nothing.
            if self.anchor.as_ref().is_some_and(|anchor| !anchor.alive()) {
                self.anchor = None;
            }
            if self.anchor.is_none() {
                self.anchor =
                    Some(Anchor::open().map_err(|error| DataplaneError::io("anchor", error))?);
            }
            Ok(())
        }

        fn refresh_facts(&mut self) -> Result<(), DataplaneError> {
            // Addresses first: the steering program must know an address
            // before a route may name it as a source.
            if let Some(steer) = self.steer.as_mut() {
                let addresses = self
                    .rtnl
                    .addresses()
                    .map_err(|error| DataplaneError::io("address_dump", error))?;
                steer
                    .set_addresses(&addresses)
                    .map_err(|error| DataplaneError::io("self_addresses", error))?;
            }
            self.network = self.read_network()?;
            Ok(())
        }

        /// Takes the kernel from what it holds to the plan for the policy in
        /// force, the facts last read, and the given anchor. `None` plans
        /// without capture routes.
        ///
        /// A write the kernel refuses ends the transition where it stands,
        /// which is a state every flow has an old or a new outcome in — with
        /// one exception. A capture route that is refused does not stop the
        /// writes after it: they are the floor under that destination and the
        /// rules that select it, and without them a flow that should have
        /// been proxied would leave instead of being held.
        fn reconcile(&mut self, anchor: Option<u32>) -> Result<(), DataplaneError> {
            let desired = match &self.policy {
                Some(policy) => admission::plan(policy, &self.network, anchor),
                None => Plan::default(),
            };
            let observed = self
                .rtnl
                .observed()
                .map_err(|error| DataplaneError::io("admission_dump", error))?;
            let ops = admission::transition(&observed, &desired);
            if ops.iter().any(withdraws) {
                self.reset_leaving_flows(&observed, &desired);
            }
            let mut refused = None;
            for op in ops {
                match self.rtnl.apply(op) {
                    Ok(()) => {}
                    Err(error) if captures(&op) => {
                        refused.get_or_insert(DataplaneError::io(op_name(&op), error));
                    }
                    Err(error) => return Err(DataplaneError::io(op_name(&op), error)),
                }
            }
            refused.map_or(Ok(()), Err)
        }

        /// Resets live TCP that `observed` delivers to the engine and
        /// `desired` would not. Best effort: a failure is a warning, because
        /// the alternative to resetting a flow is only that it breaks later.
        fn reset_leaving_flows(&mut self, observed: &Observed, desired: &Plan) {
            let after = desired.observed();
            let leaving = |uid: u32, destination: IpAddr, port: u16| {
                observed.admits(uid, TCP, port, destination)
                    && !after.admits(uid, TCP, port, destination)
            };
            self.reset_note = match sock_diag::destroy_tcp_where(leaving) {
                Ok(report) if report.destroyed + report.already_gone > 0 => Some(format!(
                    "sock_destroy: destroyed={} gone={}",
                    report.destroyed, report.already_gone
                )),
                Ok(_) => None,
                Err(error) if sock_diag::dump_retryable(&error) => Some(
                    "sock_destroy_incomplete: live TCP leaving the proxy was not reset".to_string(),
                ),
                Err(error) => Some(format!("sock_destroy_failed:{error}")),
            };
        }

        /// Asks the kernel how uid 0 — the engine — would reach a public
        /// address in each family.
        fn read_network(&mut self) -> Result<Network, DataplaneError> {
            let mut query = |destination| {
                self.rtnl
                    .egress(destination, 0)
                    .map_err(|error| DataplaneError::io("route_query", error))
            };
            let v4 = query(IpAddr::V4(PUBLIC_V4))?;
            let v6 = query(IpAddr::V6(PUBLIC_V6))?;
            if v4.is_none() && v6.is_none() {
                return Ok(Network::default());
            }
            let links = self
                .rtnl
                .links()
                .map_err(|error| DataplaneError::io("link_dump", error))?;
            let mut network = Network::default();
            if let Some(netlink::Egress {
                ifindex,
                source: IpAddr::V4(source),
            }) = v4
            {
                let (ifname, class) = self.classify(ifindex, &links);
                network.v4 = Some(Uplink {
                    source,
                    ifindex,
                    ifname,
                    class,
                });
            }
            if let Some(netlink::Egress {
                ifindex,
                source: IpAddr::V6(source),
            }) = v6
            {
                let (ifname, class) = self.classify(ifindex, &links);
                network.v6 = Some(Uplink {
                    source,
                    ifindex,
                    ifname,
                    class,
                });
            }
            Ok(network)
        }

        /// Name and class of the interface `ifindex`. A CLAT interface is
        /// classified as the interface it translates for.
        fn classify(&mut self, ifindex: u32, links: &[Link]) -> (String, EgressClass) {
            let Some(link) = links.iter().find(|link| link.ifindex == ifindex) else {
                return (format!("if{ifindex}"), EgressClass::Other);
            };
            let (subject, name, kind) = match egress::clat_base(&link.name) {
                Some(base) => match links.iter().find(|other| other.name == base) {
                    Some(parent) => (parent.ifindex, parent.name.as_str(), parent.kind.as_deref()),
                    None => (link.ifindex, base, link.kind.as_deref()),
                },
                None => (link.ifindex, link.name.as_str(), link.kind.as_deref()),
            };
            let class = *self
                .classes
                .entry((subject, name.to_string()))
                .or_insert_with(|| {
                    let iftype = wireless_iftypes().get(&subject).copied();
                    egress::classify(name, kind, iftype)
                });
            (link.name.clone(), class)
        }

        /// Rebuilds `status` from the state it describes.
        fn project(&mut self) {
            let policy = self.policy.as_ref();
            let capture = policy.map_or_else(CaptureConfig::default, |policy| policy.capture);
            let row = |family: &str, ifindex: u32, name: &str, class: EgressClass| UplinkStatus {
                family: family.to_string(),
                ifindex,
                name: name.to_string(),
                class: class.as_str().to_string(),
                admitted: admits(capture, class),
            };
            let uplinks: Vec<UplinkStatus> =
                self.network
                    .v4
                    .iter()
                    .map(|uplink| row("ipv4", uplink.ifindex, &uplink.ifname, uplink.class))
                    .chain(
                        self.network.v6.iter().map(|uplink| {
                            row("ipv6", uplink.ifindex, &uplink.ifname, uplink.class)
                        }),
                    )
                    .collect();

            let mut warnings = Vec::new();
            if self.test_bypass {
                warnings
                    .push("no data plane: debug-only daemon integration-test bypass".to_string());
            }
            if policy.is_some() {
                for uplink in uplinks.iter().filter(|uplink| !uplink.admitted) {
                    warnings.push(format!(
                        "capture_off: the {} default network is {} and [capture] {} is false; selected apps are not proxied there",
                        uplink.family, uplink.class, uplink.class
                    ));
                }
            }
            warnings.extend(self.reset_note.clone());

            self.status = DataplaneStatus {
                in_force: policy.is_some(),
                // The daemon E2E has no kernel to arm; there a policy in
                // force stands for one.
                armed: if self.test_bypass {
                    policy.is_some()
                } else {
                    self.steer.is_some() && self.anchor.is_some()
                },
                selected: policy.map_or(0, |policy| policy.uids.len() as u32),
                cidr_mode: policy.map_or(ListMode::Blacklist, |policy| policy.cidr_mode),
                cidrs_v4: policy.map_or(0, |policy| policy.cidrs_v4.len() as u32),
                cidrs_v6: policy.map_or(0, |policy| policy.cidrs_v6.len() as u32),
                self_addresses: self
                    .steer
                    .as_ref()
                    .map_or(0, |steer| steer.known.len() as u32),
                capture,
                uplinks,
                warnings,
            };
        }
    }

    /// Removes every rule and route carrying Flux's tag, whoever wrote them,
    /// and says how many writes that took.
    ///
    /// This is what `stop` and `disable` fall back on when there is no daemon
    /// to ask. A daemon that was killed leaves its floor behind on purpose,
    /// and a user who then says "off" must still get "off".
    pub fn sweep() -> Result<usize, DataplaneError> {
        let mut rtnl = Rtnl::open().map_err(|error| DataplaneError::io("rtnetlink", error))?;
        let observed = rtnl
            .observed()
            .map_err(|error| DataplaneError::io("admission_dump", error))?;
        let ops = admission::transition(&observed, &Plan::default());
        for op in &ops {
            rtnl.apply(*op)
                .map_err(|error| DataplaneError::io(op_name(op), error))?;
        }
        Ok(ops.len())
    }

    /// Seams for the device suites, which compile this module into their own
    /// binaries by path.
    #[cfg(test)]
    #[allow(dead_code)]
    impl Manager {
        /// What the kernel holds under Flux's owner tag right now.
        pub fn observed_for_test(&mut self) -> io::Result<Observed> {
            self.rtnl.observed()
        }

        pub fn anchor_ifindex_for_test(&self) -> Option<u32> {
            self.anchor.as_ref().map(|anchor| anchor.ifindex)
        }

        pub fn network_for_test(&self) -> &Network {
            &self.network
        }

        /// Registers sockets this process owns, for suites that stand in for
        /// the engine.
        pub fn register_own_listeners_for_test(&mut self, sockets: [RawFd; 4]) -> io::Result<()> {
            let steer = self
                .steer
                .as_ref()
                .ok_or_else(|| io::Error::other("steer not loaded"))?;
            for (slot, socket) in Slot::ALL.into_iter().zip(sockets) {
                steer
                    .listeners
                    .update(&(slot as u32).to_ne_bytes(), &(socket as u64).to_ne_bytes())?;
            }
            Ok(())
        }
    }

    fn steer_missing() -> DataplaneError {
        DataplaneError::new("steer_not_loaded", "the steering program is not attached")
    }

    /// Whether a write can take capture away from a flow.
    fn withdraws(op: &Op) -> bool {
        match op {
            Op::DelRule(_) => true,
            Op::DelRoute(route) => matches!(route.verdict, Verdict::Local { .. }),
            Op::PutRoute(route) => route.verdict == Verdict::Throw,
            Op::AddRule(_) => false,
        }
    }

    /// Whether a write hangs a capture route.
    fn captures(op: &Op) -> bool {
        matches!(
            op,
            Op::PutRoute(Route {
                verdict: Verdict::Local { .. },
                ..
            })
        )
    }

    fn op_name(op: &Op) -> &'static str {
        match op {
            Op::PutRoute(_) => "route_put",
            Op::DelRoute(_) => "route_del",
            Op::AddRule(_) => "rule_add",
            Op::DelRule(_) => "rule_del",
        }
    }

    // ------------------------------------------------------------- anchor

    /// The netdev capture routes hang on. It exists while `_device` is open,
    /// and the kernel removes every route on it when it goes.
    struct Anchor {
        _device: OwnedFd,
        /// An ordinary socket, for asking about the netdev by name.
        control: OwnedFd,
        ifindex: u32,
    }

    /// `struct ifreq`: a name and a 24-byte union.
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
            request.name[..name.len()].copy_from_slice(name.as_bytes());
            request
        }
    }

    const TUNSETIFF: u32 = 0x4004_54ca;
    const IFF_TAP: i16 = 0x0002;
    const IFF_NO_PI: i16 = 0x1000;
    const SIOCGIFFLAGS: u32 = 0x8913;
    const SIOCSIFFLAGS: u32 = 0x8914;
    const SIOCGIFINDEX: u32 = 0x8933;

    impl Anchor {
        fn open() -> io::Result<Self> {
            let clone_device =
                |path: &str| fs::OpenOptions::new().read(true).write(true).open(path);
            // Android keeps the clone device at /dev/tun.
            let device =
                OwnedFd::from(clone_device("/dev/tun").or_else(|_| clone_device("/dev/net/tun"))?);

            // Not persistent: the netdev is unregistered when this
            // descriptor closes, whoever closes it.
            let mut request = IfReq::named(ANCHOR);
            request.data[..2].copy_from_slice(&(IFF_TAP | IFF_NO_PI).to_ne_bytes());
            ioctl(device.as_raw_fd(), TUNSETIFF, &mut request)?;

            // No link-local address, so the kernel never has a reason to
            // send anything on a device nobody reads. A kernel without IPv6
            // has no such file.
            match fs::write(
                format!("/proc/sys/net/ipv6/conf/{ANCHOR}/addr_gen_mode"),
                "1",
            ) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }

            // SAFETY: plain socket(2); the descriptor is owned at once.
            let raw =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: just returned by the kernel and owned by nothing else.
            let control = unsafe { OwnedFd::from_raw_fd(raw) };

            let mut request = IfReq::named(ANCHOR);
            ioctl(control.as_raw_fd(), SIOCGIFFLAGS, &mut request)?;
            let flags = i16::from_ne_bytes([request.data[0], request.data[1]]);
            request.data[..2].copy_from_slice(&(flags | libc::IFF_UP as i16).to_ne_bytes());
            ioctl(control.as_raw_fd(), SIOCSIFFLAGS, &mut request)?;

            let ifindex = index_of_anchor(&control)?;
            Ok(Self {
                _device: device,
                control,
                ifindex,
            })
        }

        /// Whether the netdev this descriptor created is still the one that
        /// carries the name.
        fn alive(&self) -> bool {
            index_of_anchor(&self.control).is_ok_and(|ifindex| ifindex == self.ifindex)
        }
    }

    fn index_of_anchor(control: &OwnedFd) -> io::Result<u32> {
        let mut request = IfReq::named(ANCHOR);
        ioctl(control.as_raw_fd(), SIOCGIFINDEX, &mut request)?;
        let ifindex = i32::from_ne_bytes(request.data[..4].try_into().expect("four bytes"));
        u32::try_from(ifindex).map_err(|_| io::Error::other("anchor has no interface index"))
    }

    fn ioctl(fd: RawFd, request: u32, argument: &mut IfReq) -> io::Result<()> {
        // SAFETY: `argument` is a live `struct ifreq`; each request used here
        // reads or writes at most that many bytes. The request type differs
        // between libcs, hence the inferred cast.
        let rc = unsafe { libc::ioctl(fd, request as _, argument as *mut IfReq) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // -------------------------------------------------------------- steer

    /// The loaded steering program with its maps and its attachment.
    struct Steer {
        self4: bpf::Map,
        self6: bpf::Map,
        listeners: bpf::Map,
        counters: bpf::Map,
        program: OwnedFd,
        /// The attachment to this network namespace. `None` only for a probe.
        _link: Option<OwnedFd>,
        /// What the two address maps hold. This process is their only writer.
        known: BTreeSet<IpAddr>,
        cpus: usize,
    }

    impl Steer {
        /// Loads and attaches.
        fn start() -> Result<Self, DataplaneError> {
            let mut steer = Self::load()?;
            steer._link = Some(
                bpf::attach_netns(&steer.program)
                    .map_err(|error| DataplaneError::io("steer_attach", error))?,
            );
            Ok(steer)
        }

        /// Creates the maps and has the kernel verify the program.
        fn load() -> Result<Self, DataplaneError> {
            let map = |spec: steer::MapSpec| {
                bpf::Map::create(spec).map_err(|error| {
                    if matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                        DataplaneError::new(
                            "bpf_denied",
                            format!("creating {} was refused: {error}", spec.name),
                        )
                    } else {
                        DataplaneError::io(&format!("map_create:{}", spec.name), error)
                    }
                })
            };
            let self4 = map(steer::SELF4)?;
            let self6 = map(steer::SELF6)?;
            let listeners = map(steer::LISTENERS)?;
            let counters = map(steer::COUNTERS)?;
            let program = steer::program(steer::Maps {
                self4: self4.as_raw_fd(),
                self6: self6.as_raw_fd(),
                listeners: listeners.as_raw_fd(),
                counters: counters.as_raw_fd(),
            });
            let program = bpf::load_sk_lookup(steer::PROGRAM_NAME, &program).map_err(|error| {
                let errno = error
                    .error
                    .raw_os_error()
                    .map(errno_name)
                    .unwrap_or_else(|| "unknown".to_string());
                DataplaneError::new(format!("steer_load:{errno}"), error.to_string())
            })?;
            let cpus =
                bpf::possible_cpus().map_err(|error| DataplaneError::io("cpu_count", error))?;
            Ok(Self {
                self4,
                self6,
                listeners,
                counters,
                program,
                _link: None,
                known: BTreeSet::new(),
                cpus,
            })
        }

        /// Makes the address maps hold exactly `addresses`. Additions come
        /// first: an address missing from the map is the unsafe direction.
        fn set_addresses(&mut self, addresses: &[IpAddr]) -> io::Result<()> {
            let wanted: BTreeSet<IpAddr> = addresses.iter().copied().collect();
            for address in wanted.difference(&self.known) {
                match address {
                    IpAddr::V4(address) => self.self4.update(&address.octets(), &[1])?,
                    IpAddr::V6(address) => self.self6.update(&address.octets(), &[1])?,
                }
            }
            for address in self.known.difference(&wanted) {
                match address {
                    IpAddr::V4(address) => self.self4.delete(&address.octets())?,
                    IpAddr::V6(address) => self.self6.delete(&address.octets())?,
                }
            }
            self.known = wanted;
            Ok(())
        }

        /// Puts `socket` in `slot`, replacing what was there in one step.
        fn register(&self, slot: Slot, socket: &OwnedFd) -> io::Result<()> {
            self.listeners.update(
                &(slot as u32).to_ne_bytes(),
                &(socket.as_raw_fd() as u64).to_ne_bytes(),
            )
        }

        fn counters(&self) -> io::Result<Counters> {
            let mut sums = Vec::with_capacity(steer::COUNTERS.max_entries as usize);
            let mut cells = vec![0u8; self.cpus * 8];
            for index in 0..steer::COUNTERS.max_entries {
                self.counters.lookup(&index.to_ne_bytes(), &mut cells)?;
                sums.push(
                    cells
                        .chunks_exact(8)
                        .map(|cell| u64::from_ne_bytes(cell.try_into().expect("eight bytes")))
                        .fold(0u64, u64::wrapping_add),
                );
            }
            Ok(Counters::from_sums(&sums))
        }
    }

    /// `pidfd_getfd(2)`. The number is the same on every architecture Flux
    /// builds for, and not every libc names it.
    const SYS_PIDFD_GETFD: libc::c_long = 438;

    /// Duplicates the engine's socket with inode `inode` into this process.
    fn take_socket(pid: i32, pidfd: RawFd, inode: u32) -> io::Result<OwnedFd> {
        let wanted = format!("socket:[{inode}]");
        for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
            let entry = entry?;
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            if target.as_os_str() != wanted.as_str() {
                continue;
            }
            let Some(number) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
            else {
                continue;
            };
            // SAFETY: raw pidfd_getfd(2); a non-negative result is a new
            // descriptor in this process that nothing else owns.
            let raw = unsafe { libc::syscall(SYS_PIDFD_GETFD, pidfd, number, 0u32) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: see above.
            let socket = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
            // The engine may have closed and reused that number since the
            // directory was read. The inode is the identity.
            if socket_inode(&socket)? == u64::from(inode) {
                return Ok(socket);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("the engine holds no descriptor for socket inode {inode}"),
        ))
    }

    fn socket_inode(socket: &OwnedFd) -> io::Result<u64> {
        // SAFETY: an all-zero `stat` is a valid buffer for fstat to fill.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid descriptor and a writable `stat`.
        if unsafe { libc::fstat(socket.as_raw_fd(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(stat.st_ino as u64)
    }

    /// nl80211's interface types by ifindex. Empty when there is no wireless
    /// stack to ask; an interface it does not list is simply not Wi-Fi.
    fn wireless_iftypes() -> BTreeMap<u32, u32> {
        let Ok(mut socket) = netlink::GenlSocket::open() else {
            return BTreeMap::new();
        };
        let Ok(Some(family)) = socket.resolve_nl80211() else {
            return BTreeMap::new();
        };
        socket
            .dump_interfaces(family.id)
            .map(|interfaces| {
                interfaces
                    .into_iter()
                    .map(|interface| (interface.ifindex, interface.iftype))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn errno_name(errno: i32) -> String {
        match errno {
            libc::E2BIG => "E2BIG".to_string(),
            libc::EACCES => "EACCES".to_string(),
            libc::EBUSY => "EBUSY".to_string(),
            libc::EEXIST => "EEXIST".to_string(),
            libc::EINVAL => "EINVAL".to_string(),
            libc::ENODEV => "ENODEV".to_string(),
            libc::ENOENT => "ENOENT".to_string(),
            libc::ENOSPC => "ENOSPC".to_string(),
            libc::EOPNOTSUPP => "EOPNOTSUPP".to_string(),
            libc::EPERM => "EPERM".to_string(),
            other => other.to_string(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use flux_core::admission::{
            Family, Prefix, Rule, UidRange, ANSWER_METRIC, FLOOR_METRIC, RULE_PRIORITY, TABLE,
        };

        #[test]
        fn only_writes_that_can_strand_a_flow_ask_for_a_reset() {
            let rule = Rule {
                family: Family::V4,
                priority: RULE_PRIORITY,
                table: TABLE,
                uids: Some(UidRange {
                    first: 10_100,
                    last: 10_100,
                }),
                transport: Some(TCP),
                dport: None,
            };
            let local = Route {
                table: TABLE,
                dst: Prefix::default_of(Family::V4),
                metric: ANSWER_METRIC,
                verdict: Verdict::Local {
                    dev: 7,
                    source: None,
                },
            };
            let throw = Route {
                verdict: Verdict::Throw,
                ..local
            };
            let floor = Route {
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
                ..local
            };
            assert!(withdraws(&Op::DelRule(rule)));
            assert!(withdraws(&Op::DelRoute(local)));
            assert!(withdraws(&Op::PutRoute(throw)));
            // Widening never strands anything, and a floor is never written
            // over an answer or removed from under one.
            assert!(!withdraws(&Op::AddRule(rule)));
            assert!(!withdraws(&Op::PutRoute(local)));
            assert!(!withdraws(&Op::DelRoute(throw)));
            assert!(!withdraws(&Op::PutRoute(floor)));
            assert!(!withdraws(&Op::DelRoute(floor)));
        }

        #[test]
        fn only_a_capture_route_may_be_refused_without_ending_the_transition() {
            let local = Route {
                table: TABLE,
                dst: Prefix::default_of(Family::V4),
                metric: ANSWER_METRIC,
                verdict: Verdict::Local {
                    dev: 7,
                    source: None,
                },
            };
            let throw = Route {
                verdict: Verdict::Throw,
                ..local
            };
            let floor = Route {
                metric: FLOOR_METRIC,
                verdict: Verdict::Unreachable,
                ..local
            };
            assert!(captures(&Op::PutRoute(local)));
            for op in [
                Op::DelRoute(local),
                Op::PutRoute(throw),
                Op::PutRoute(floor),
                Op::DelRoute(floor),
            ] {
                assert!(!captures(&op), "{op:?}");
            }
        }

        #[test]
        fn an_interface_request_carries_its_name_nul_terminated() {
            let request = IfReq::named(ANCHOR);
            assert_eq!(&request.name[..ANCHOR.len()], ANCHOR.as_bytes());
            assert!(request.name[ANCHOR.len()..].iter().all(|byte| *byte == 0));
            assert!(ANCHOR.len() < 16);
            assert_eq!(std::mem::size_of::<IfReq>(), 40);
        }
    }
}
