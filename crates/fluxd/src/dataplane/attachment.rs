//! LOCAL_OUT attachment seam (blueprint §8.7 steps 8-9) plus leftover clsact
//! cleanup.
//!
//! The unique dataplane returns `Complete` once `fluxrs.ko` is loaded. It does
//! not create veth, pref 100, table 20260, or physical TC. The helpers below
//! recognise leftover `flx_` filters from the previous dataplane so a cold
//! start can delete them.

use flux_core::abi;

use crate::bpf;
use crate::netlink::{self, Filter, FilterIdentity, NetworkSnapshot, RouteNetlink};

use super::{
    expected_stale_filter, tc_filter_conflict, AttachmentProgress, DataplaneError, Manager,
    OwnedFilter, HOST_NAME, PEER_NAME,
};

#[cfg(test)]
use super::FilterSlot;
#[cfg(test)]
use crate::bpf::ProgramIdentity;
#[cfg(test)]
use crate::netlink::TcAttach;

impl Manager {
    /// Starts §8.7 steps 8-9. The unique LOCAL_OUT path is Complete as soon as
    /// the module is loaded. The reactor still calls this seam; it never
    /// sleeps waiting for a TC probe.
    pub fn begin_attachment(&mut self) -> Result<AttachmentProgress, DataplaneError> {
        if self.test_bypass {
            self.status.attachment_ready = true;
            return Ok(AttachmentProgress::Complete);
        }
        if self.kmod.is_some() && self.status.kmod_ready {
            self.status.attachment_ready = true;
            return Ok(AttachmentProgress::Complete);
        }
        Err(DataplaneError::new(
            "dataplane_not_ready",
            "LOCAL_OUT module must be loaded before activation",
        ))
    }

    pub fn attachment_in_progress(&self) -> bool {
        false
    }

    pub fn advance_attachment(&mut self) -> Result<AttachmentProgress, DataplaneError> {
        Ok(AttachmentProgress::Complete)
    }

    pub fn cancel_attachment(&mut self) -> Result<(), DataplaneError> {
        self.status.attachment_ready = false;
        Ok(())
    }

    /// Deletes one recorded filter, if there is still one of ours to delete.
    ///
    /// A record the dump no longer backs is not a failure. §8.5.1: netd deletes
    /// a physical `clsact` every time an interface joins or leaves a network,
    /// which takes the filter underneath it along, so every Wi-Fi handover
    /// empties a slot Flux still has written down. The slot being occupied by
    /// something that is not ours reaches the same conclusion by the rule that
    /// Flux deletes only exact matches: whatever is there, our filter is not.
    /// Reporting either as an error escalates capture-side drift into a global
    /// transaction, which §26 invariant 4 forbids.
    pub(super) fn detach_identity(&mut self, owned: &OwnedFilter) -> Result<(), DataplaneError> {
        let Some(first) = self.dump_recorded_parent(owned)? else {
            return Ok(());
        };
        let Some(second) = self.dump_recorded_parent(owned)? else {
            return Ok(());
        };
        if first != second {
            return Err(DataplaneError::new(
                "tc_filter:ESTALE",
                format!(
                    "{} filter identity changed across the double dump",
                    owned.ifname
                ),
            ));
        }
        let Some(filter) = second.iter().find(|filter| owned.identity.matches(filter)) else {
            return Ok(());
        };
        if !bpf::attached_program_owned(
            filter.prog_id.expect("identity requires id"),
            filter.prog_name.as_deref().expect("identity requires name"),
            filter.prog_tag.expect("identity requires tag"),
        )
        .map_err(DataplaneError::bpf)?
        {
            return Err(DataplaneError::new(
                "tc_filter:ESTALE",
                format!("{} recorded filter program map set changed", owned.ifname),
            ));
        }
        if RouteNetlink::if_nametoindex(&owned.ifname).ok() != Some(owned.identity.ifindex) {
            return Err(DataplaneError::new(
                "tc_filter:ESTALE",
                format!("{} identity changed before delete", owned.ifname),
            ));
        }
        self.route
            .detach_filter(
                owned.identity.ifindex,
                owned.identity.parent,
                owned.identity.handle,
                owned.identity.chain,
                owned.identity.priority,
                owned.identity.protocol,
            )
            .map_err(|error| DataplaneError::io("tc_detach_failed", error))
    }

    /// Dumps the parent a recorded filter hangs from. `None` means the
    /// interface itself is gone, which took every filter on it along.
    fn dump_recorded_parent(
        &mut self,
        owned: &OwnedFilter,
    ) -> Result<Option<Vec<Filter>>, DataplaneError> {
        match self
            .route
            .dump_filters(owned.identity.ifindex, owned.identity.parent)
        {
            Ok(filters) => Ok(Some(filters)),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENODEV) | Some(libc::ENOENT)
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(DataplaneError::io("tc_dump_failed", error)),
        }
    }

    pub(super) fn tc_cleanup_plan(
        &mut self,
        snapshot: &NetworkSnapshot,
        peer_ifindex: Option<u32>,
    ) -> Result<Vec<OwnedFilter>, DataplaneError> {
        let mut owned = Vec::new();
        for link in &snapshot.links {
            let Some(qdisc) = snapshot.qdiscs.iter().find(|qdisc| {
                qdisc.ifindex == link.ifindex && qdisc.kind.as_deref() == Some("clsact")
            }) else {
                continue;
            };
            let qdisc_owned = exact_clsact(qdisc, link.ifindex);

            let mut parents = Vec::with_capacity(2);
            if peer_ifindex == Some(link.ifindex) {
                parents.push(netlink::TC_H_INGRESS);
            }
            if link.name != HOST_NAME && link.name != PEER_NAME && link.name != "lo" {
                parents.push(netlink::TC_H_EGRESS);
            }

            for parent in parents {
                let filters = self
                    .route
                    .dump_filters(link.ifindex, parent)
                    .map_err(|error| DataplaneError::io("tc_dump_failed", error))?;
                for filter in filters {
                    let name = filter.prog_name.as_deref().unwrap_or_default();
                    let fixed_ingress_slot = parent == netlink::TC_H_INGRESS
                        && filter.chain == abi::TC_CHAIN
                        && filter.priority == 1
                        && filter.protocol == netlink::ETH_P_ALL
                        && filter.handle == abi::TC_HANDLE_INGRESS;
                    if !name.starts_with("flx_") && !fixed_ingress_slot {
                        continue;
                    }

                    let expected = qdisc_owned
                        && expected_stale_filter(link, peer_ifindex, parent, &filter, name);
                    let Some(prog_id) = filter.prog_id else {
                        return Err(tc_filter_conflict(link, &filter));
                    };
                    let Some(prog_tag) = filter.prog_tag else {
                        return Err(tc_filter_conflict(link, &filter));
                    };
                    let Some(flags_gen) = filter.flags_gen else {
                        return Err(tc_filter_conflict(link, &filter));
                    };
                    let identity = FilterIdentity {
                        ifindex: link.ifindex,
                        parent,
                        handle: filter.handle,
                        chain: abi::TC_CHAIN,
                        priority: filter.priority,
                        protocol: filter.protocol,
                        prog_id,
                        prog_tag,
                        prog_name: name.to_string(),
                        flags_gen,
                    };
                    if !expected
                        || !identity.matches(&filter)
                        || !bpf::attached_program_owned(prog_id, name, prog_tag)
                            .map_err(DataplaneError::bpf)?
                    {
                        return Err(tc_filter_conflict(link, &filter));
                    }
                    owned.push(OwnedFilter {
                        ifname: link.name.clone(),
                        identity,
                        lower_filters: Vec::new(),
                    });
                }
            }
        }
        owned.sort_by(|left, right| {
            (
                left.identity.ifindex,
                left.identity.parent,
                left.identity.priority,
                left.identity.protocol,
                left.identity.handle,
                left.identity.prog_id,
            )
                .cmp(&(
                    right.identity.ifindex,
                    right.identity.parent,
                    right.identity.priority,
                    right.identity.protocol,
                    right.identity.handle,
                    right.identity.prog_id,
                ))
        });
        Ok(owned)
    }
}

pub(super) fn exact_clsact(qdisc: &netlink::Qdisc, ifindex: u32) -> bool {
    qdisc.ifindex == ifindex
        && qdisc.handle == netlink::TC_CLSACT_HANDLE
        && qdisc.parent == netlink::TC_H_CLSACT
        && qdisc.kind.as_deref() == Some("clsact")
        && !qdisc.options_nonempty
        && !qdisc.ingress_block
        && !qdisc.egress_block
        && !qdisc.unknown_attrs
        && !qdisc.duplicate_attrs
}

#[cfg(test)]
impl Manager {
    pub(super) fn attach_exact(
        &mut self,
        slot: FilterSlot<'_>,
    ) -> Result<OwnedFilter, DataplaneError> {
        let FilterSlot {
            ifname,
            ifindex,
            parent,
            handle,
            priority,
            protocol,
            program_name,
        } = slot;
        if RouteNetlink::if_nametoindex(ifname).ok() != Some(ifindex) {
            return Err(DataplaneError::new(
                "interface_reused",
                format!("{ifname} changed before RTM_NEWTFILTER"),
            ));
        }
        let runtime = self.runtime.as_ref().ok_or_else(|| {
            DataplaneError::new("bpf_runtime_missing", "cannot attach without runtime")
        })?;
        let program = runtime.program_identity(program_name).ok_or_else(|| {
            DataplaneError::new("prog_identity_mismatch", format!("{program_name} absent"))
        })?;
        let before = self
            .route
            .dump_filters(ifindex, parent)
            .map_err(|error| DataplaneError::io("tc_dump_failed", error))?;
        if before.iter().any(|filter| {
            filter.handle == handle
                && filter.chain == abi::TC_CHAIN
                && filter.priority == priority
                && filter.protocol == protocol
        }) {
            return Err(DataplaneError::new(
                "tc_no_usable_pref",
                format!("{ifname} TC identity is already occupied"),
            ));
        }
        self.route
            .attach_filter(TcAttach {
                ifindex,
                parent,
                handle,
                chain: abi::TC_CHAIN,
                priority,
                protocol,
                program_fd: runtime
                    .program_fd(program_name)
                    .expect("identity and fd share a table"),
                program_name,
            })
            .map_err(|error| DataplaneError::io("tc_attach_failed", error))?;

        let owned = self.record_attached_filter(slot, &program)?;
        self.verify_owned_filter(&owned)?;
        self.attached.push(owned.clone());
        Ok(owned)
    }

    fn record_attached_filter(
        &mut self,
        slot: FilterSlot<'_>,
        program: &ProgramIdentity,
    ) -> Result<OwnedFilter, DataplaneError> {
        let FilterSlot {
            ifname,
            ifindex,
            parent,
            handle,
            priority,
            protocol,
            ..
        } = slot;
        let filters = self
            .route
            .dump_filters(ifindex, parent)
            .map_err(|error| DataplaneError::io("tc_dump_failed", error))?;
        let mut matches = filters.iter().filter_map(|filter| {
            let flags_gen = filter.flags_gen?;
            let identity = filter_identity(
                ifindex, parent, handle, priority, protocol, program, flags_gen,
            );
            identity.matches(filter).then_some(identity)
        });
        let Some(identity) = matches.next() else {
            return Err(DataplaneError::new(
                "identity_drift",
                format!(
                    "{ifname} attached filter did not expose a complete identity: dump={filters:?}"
                ),
            ));
        };
        if matches.next().is_some() {
            return Err(DataplaneError::new(
                "identity_drift",
                format!("{ifname} attached filter identity was not unique"),
            ));
        }
        if !bpf::attached_program_owned(program.id, &program.name, program.tag)
            .map_err(DataplaneError::bpf)?
        {
            return Err(DataplaneError::new(
                "identity_drift",
                format!("{ifname} attached program map set is foreign"),
            ));
        }
        Ok(OwnedFilter {
            ifname: ifname.to_string(),
            identity,
            lower_filters: Vec::new(),
        })
    }

    fn verify_owned_filter(&mut self, owned: &OwnedFilter) -> Result<(), DataplaneError> {
        if RouteNetlink::if_nametoindex(&owned.ifname).ok() != Some(owned.identity.ifindex) {
            return Err(DataplaneError::new(
                "interface_reused",
                format!("{} changed before filter verification", owned.ifname),
            ));
        }
        let filters = self
            .route
            .dump_filters(owned.identity.ifindex, owned.identity.parent)
            .map_err(|error| DataplaneError::io("tc_dump_failed", error))?;
        let Some(filter) = filters.iter().find(|filter| owned.identity.matches(filter)) else {
            return Err(DataplaneError::new(
                "identity_drift",
                format!(
                    "{} attached filter identity did not round-trip: expected={:?}, dump={filters:?}",
                    owned.ifname, owned.identity
                ),
            ));
        };
        if !bpf::attached_program_owned(
            filter.prog_id.expect("identity requires id"),
            filter.prog_name.as_deref().expect("identity requires name"),
            filter.prog_tag.expect("identity requires tag"),
        )
        .map_err(DataplaneError::bpf)?
        {
            return Err(DataplaneError::new(
                "identity_drift",
                format!("{} attached program map set is foreign", owned.ifname),
            ));
        }
        Ok(())
    }

    pub(super) fn detach_recorded(
        &mut self,
        ifname: &str,
        parent: u32,
        handle: u32,
    ) -> Result<(), DataplaneError> {
        let Some(index) = self.attached.iter().position(|filter| {
            filter.ifname == ifname
                && filter.identity.parent == parent
                && filter.identity.handle == handle
        }) else {
            return Ok(());
        };
        let owned = self.attached[index].clone();
        self.detach_identity(&owned)?;
        self.attached.remove(index);
        Ok(())
    }
}

#[cfg(test)]
fn filter_identity(
    ifindex: u32,
    parent: u32,
    handle: u32,
    priority: u16,
    protocol: u16,
    program: &ProgramIdentity,
    flags_gen: u32,
) -> FilterIdentity {
    FilterIdentity {
        ifindex,
        parent,
        handle,
        chain: abi::TC_CHAIN,
        priority,
        protocol,
        prog_id: program.id,
        prog_tag: program.tag,
        prog_name: program.name.clone(),
        flags_gen,
    }
}
