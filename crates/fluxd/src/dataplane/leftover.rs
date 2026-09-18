//! Leftover clsact identity: prove ownership from a kernel dump, then delete.
//!
//! Unique capture does not attach TC. Cold start still deletes leftover `flx_`
//! filters from the previous dataplane (§8.5, PHIL-5).

use flux_core::abi;

use crate::bpf;
use crate::netlink::{self, Filter, FilterIdentity, NetworkSnapshot, RouteNetlink};

use super::{
    expected_stale_filter, tc_filter_conflict, DataplaneError, Manager, OwnedFilter, HOST_NAME,
    PEER_NAME,
};

impl Manager {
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
