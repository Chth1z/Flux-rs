//! The `BPF_PROG_TYPE_SK_LOOKUP` steering program, its four maps and its link.
//!
//! Nothing is pinned: every kernel object lives strictly as long as the
//! [`Steer`] struct holds its file descriptors.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
#[cfg(test)]
use std::os::fd::RawFd;
use std::os::fd::{AsRawFd, OwnedFd};

use flux_core::control_wire::Counters;
use flux_core::steer::{self, Slot};

use crate::bpf;

use super::DataplaneError;

/// Failure mode when updating the four `SOCKMAP` listener slots.
pub(super) enum RegisterError {
    /// Updating `slot` failed, and earlier slots were cleanly rolled back
    /// (deleted on cold start, or restored to `fallback` on hot switch).
    Failed { slot: Slot, error: io::Error },
    /// Updating `slot` failed AND restoring `rollback_slot` from `fallback`
    /// also failed, leaving `SOCKMAP` slots inconsistent so the caller must
    /// trigger recovery instead of staying `Active` over empty slots.
    RollbackFailed {
        slot: Slot,
        error: io::Error,
        rollback_slot: Slot,
        rollback_error: io::Error,
    },
}

/// The loaded steering program with its maps and its attachment.
pub(super) struct Steer {
    self4: bpf::Map,
    self6: bpf::Map,
    listeners: bpf::Map,
    counters: bpf::Map,
    _program: OwnedFd,
    _link: Option<OwnedFd>,
    cpus: usize,
    known: BTreeSet<IpAddr>,
}

impl Steer {
    /// Creates the four maps and loads the program without attaching it to a
    /// network namespace. Used by the fallback capability probe when
    /// `unshare(CLONE_NEWNET)` is refused.
    pub(super) fn load() -> Result<Self, DataplaneError> {
        let map = |spec: steer::MapSpec| {
            bpf::Map::create(spec).map_err(|error| {
                let code = if matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                    "bpf_denied"
                } else {
                    "bpf_map"
                };
                DataplaneError::new(
                    code,
                    format!("creating BPF map `{}` failed: {error}", spec.name),
                )
            })
        };
        let self4 = map(steer::SELF4)?;
        let self6 = map(steer::SELF6)?;
        let listeners = map(steer::LISTENERS)?;
        let counters = map(steer::COUNTERS)?;
        let maps = steer::Maps {
            self4: self4.as_raw_fd(),
            self6: self6.as_raw_fd(),
            listeners: listeners.as_raw_fd(),
            counters: counters.as_raw_fd(),
        };
        // Do not gate on `bpf_sk_lookup.ingress_ifindex == lo`: for
        // `RTN_LOCAL dev flux0`, Linux reports `rt_iif == flux0` (not `lo`),
        // and `flux0`'s ifindex changes whenever the anchor is recreated.
        // Keeping the single 5.15+ program avoids version branching and
        // anchor-reload coupling; unsolicited inbound misses cost one hash
        // lookup after established sockets already bypassed `sk_lookup`.
        let program = steer::program(maps);
        let program = bpf::load_sk_lookup(steer::PROGRAM_NAME, &program)
            .map_err(|error| DataplaneError::new("steer_load", error.to_string()))?;
        let cpus =
            bpf::possible_cpus().map_err(|error| DataplaneError::io("possible_cpus", error))?;
        Ok(Self {
            self4,
            self6,
            listeners,
            counters,
            _program: program,
            _link: None,
            cpus,
            known: BTreeSet::new(),
        })
    }

    pub(super) fn start() -> Result<Self, DataplaneError> {
        let mut steer = Self::load()?;
        let link = bpf::attach_netns(&steer._program)
            .map_err(|error| DataplaneError::io("steer_attach", error))?;
        steer._link = Some(link);
        Ok(steer)
    }

    pub(super) fn known_len(&self) -> usize {
        self.known.len()
    }

    /// Whether either the IPv4 or IPv6 self-address map has reached
    /// [`steer::SELF_CAPACITY`] (checked per family, not combined).
    pub(super) fn is_family_at_capacity(&self) -> bool {
        let cap = steer::SELF_CAPACITY as usize;
        let mut v4 = 0usize;
        let mut v6 = 0usize;
        for address in &self.known {
            match address {
                IpAddr::V4(_) => v4 += 1,
                IpAddr::V6(_) => v6 += 1,
            }
            if v4 >= cap || v6 >= cap {
                return true;
            }
        }
        false
    }

    #[cfg(test)]
    pub(super) fn known_clone(&self) -> BTreeSet<IpAddr> {
        self.known.clone()
    }

    /// Inserts any new addresses into `self4` / `self6` without deleting old
    /// entries yet. Runs *before* FIB reconciliation so newly added uplink
    /// addresses are already present before any `RTN_LOCAL ... src` names them.
    pub(super) fn add_addresses(&mut self, addresses: &[IpAddr]) -> io::Result<()> {
        let wanted: BTreeSet<IpAddr> = addresses.iter().copied().collect();
        for address in wanted.difference(&self.known).copied().collect::<Vec<_>>() {
            match address {
                IpAddr::V4(v4) => self.self4.update(&v4.octets(), &[1])?,
                IpAddr::V6(v6) => self.self6.update(&v6.octets(), &[1])?,
            }
            self.known.insert(address);
        }
        Ok(())
    }

    /// Addresses currently in `self4` / `self6` that are absent from both
    /// `addresses` and `protected` — the exact set [`Self::prune_addresses`]
    /// will remove.
    pub(super) fn stale_addresses(
        &self,
        addresses: &[IpAddr],
        protected: &[IpAddr],
    ) -> Vec<IpAddr> {
        stale_addresses(&self.known, addresses, protected)
    }

    /// Removes a precomputed slice of stale addresses from `self4` / `self6`
    /// without recomputing `stale_addresses`.
    pub(super) fn prune_known(&mut self, stale: &[IpAddr]) -> io::Result<()> {
        for &address in stale {
            match address {
                IpAddr::V4(v4) => self.self4.delete(&v4.octets())?,
                IpAddr::V6(v6) => self.self6.delete(&v6.octets())?,
            }
            self.known.remove(&address);
        }
        Ok(())
    }

    /// Removes addresses that are absent from both `addresses` and `protected`
    /// from `self4` / `self6`.
    ///
    /// `protected` holds any source IP still referenced by live `RTN_LOCAL`
    /// routes (such as `self.network`), ensuring a transient route/network
    /// hiccup can never prune an active `RTA_PREFSRC` out from under the BPF
    /// steering program.
    pub(super) fn prune_addresses(
        &mut self,
        addresses: &[IpAddr],
        protected: &[IpAddr],
    ) -> io::Result<()> {
        let stale = stale_addresses(&self.known, addresses, protected);
        self.prune_known(&stale)
    }

    /// Puts `socket` in `slot`, replacing what was there in one step.
    fn register(&self, slot: Slot, socket: &OwnedFd) -> io::Result<()> {
        self.listeners.update(
            &(slot as u32).to_ne_bytes(),
            &(socket.as_raw_fd() as u64).to_ne_bytes(),
        )
    }

    /// Registers all four pre-verified listener descriptors in slot order.
    ///
    /// * On cold start (`fallback == None`), partial failure deletes earlier
    ///   slots so half-registered state is never exposed.
    /// * On hot switch (`fallback == Some(prev)`), partial failure restores
    ///   earlier slots from `prev` instead of deleting them, keeping the still-
    ///   running previous generation serving traffic. If restoring a previous
    ///   slot fails as well, returns [`RegisterError::RollbackFailed`].
    pub(super) fn register_all(
        &self,
        sockets: &[OwnedFd; 4],
        fallback: Option<&[OwnedFd; 4]>,
    ) -> Result<(), RegisterError> {
        for (idx, (slot, socket)) in Slot::ALL.into_iter().zip(sockets.iter()).enumerate() {
            if let Err(error) = self.register(slot, socket) {
                match fallback {
                    Some(previous) => {
                        let mut first_rollback_failure: Option<(Slot, io::Error)> = None;
                        for (rb_idx, &rb_slot) in Slot::ALL[..idx].iter().enumerate() {
                            if let Err(rollback_error) = self.register(rb_slot, &previous[rb_idx]) {
                                first_rollback_failure.get_or_insert((rb_slot, rollback_error));
                            }
                        }
                        if let Some((rollback_slot, rollback_error)) = first_rollback_failure {
                            return Err(RegisterError::RollbackFailed {
                                slot,
                                error,
                                rollback_slot,
                                rollback_error,
                            });
                        }
                    }
                    None => {
                        for &rollback in &Slot::ALL[..idx] {
                            let _ = self.listeners.delete(&(rollback as u32).to_ne_bytes());
                        }
                    }
                }
                return Err(RegisterError::Failed { slot, error });
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn register_raw_for_test(&self, sockets: [RawFd; 4]) -> io::Result<()> {
        for (slot, socket) in Slot::ALL.into_iter().zip(sockets) {
            self.listeners
                .update(&(slot as u32).to_ne_bytes(), &(socket as u64).to_ne_bytes())?;
        }
        Ok(())
    }

    pub(super) fn counters(&self) -> io::Result<Counters> {
        let mut sums = Vec::with_capacity(steer::COUNTERS.max_entries as usize);
        let mut cells = vec![0u8; self.cpus * 8];
        for index in 0..steer::COUNTERS.max_entries {
            self.counters.lookup(&index.to_ne_bytes(), &mut cells)?;
            sums.push(
                cells
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|&cell| u64::from_ne_bytes(cell))
                    .fold(0u64, u64::wrapping_add),
            );
        }
        Ok(Counters::from_sums(&sums))
    }
}

/// Computes addresses present in `known` that are absent from both `current`
/// and `protected`.
pub(super) fn stale_addresses(
    known: &BTreeSet<IpAddr>,
    current: &[IpAddr],
    protected: &[IpAddr],
) -> Vec<IpAddr> {
    let mut keep: BTreeSet<IpAddr> = current.iter().copied().collect();
    keep.extend(protected.iter().copied());
    known.difference(&keep).copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn stale_addresses_never_prunes_protected_live_route_sources() {
        let a4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5));
        let b4 = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        let stale4 = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 9));
        let a6 = IpAddr::V6("2001:db8:1::999".parse::<Ipv6Addr>().unwrap());
        let known = BTreeSet::from([a4, b4, stale4, a6]);

        // Even when `a4` and `a6` vanished from `RTM_GETADDR`, keeping them in
        // `protected` (e.g. still referenced by `self.network`) prevents pruning.
        let stale = stale_addresses(&known, &[b4], &[a4, a6]);
        assert_eq!(stale, vec![stale4]);
    }
}
