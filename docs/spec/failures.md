# Failure Matrix and `status` Specification

> **Normative contract** (Parts 23 and 24). If the implementation disagrees with this document, the implementation is wrong. Section numbers are stable and cited from code.
>
> Audience: anyone looking up the meaning of an error code. The normative contract is `blueprint.md`, which is complete on its own.

---

# Part 23: Failure Matrix

Every possible failure point specifies **how it is detected, what action is taken, and what the user sees**. Rule: the "Action" column of every row MUST NOT contain an ambiguous phrase such as "log and continue" (§15.4(1) state honesty).

Tokens that belonged to the retired data planes — `lkm_*`, `rp_filter_conflict`, `veth_*`, `rule_conflict`, `route_table_conflict`, `btf_load`, `prog_load`, `tc_*`, `clsact_*`, `identity_drift`, `too_many_interfaces`, `policy_capacity:kmod_uids` — are no longer produced by anything. A status line carrying one is from an older build.

## 23.1 Startup: not yet active

**What a selected app gets while Flux is not `Active` depends on one thing:
whether a policy is in force** (§2.2). Under the Capability/Bootstrap Gate
(C17), cold start puts **no policy in force** — leaving traffic **Direct** —
until the device is proven capable, `flux.toml` and `packages.list` are valid,
the engine binary is compatible with the host page size, and a valid non-empty
engine candidate exists. Once those conditions are met (including on reboot
when cached/manual nodes are already present), Flux arms the policy **before**
starting `sing-box`, and from that point forward every subsequent failure holds
traffic (**held**, `status.traffic = "held"`): what the policy sends to the
proxy does not leave the device. A row that says "retain" changes nothing for
traffic.

| Failure point | Detection | Action | User-visible result |
|---|---|---|---|
| Second instance | `flock(LOCK_EX\|LOCK_NB)` fails | Immediately `exit(3)` — the code the supervisor treats as "do not restart" (§13.2.2); **touch no object and do not unlink the socket** | Second invocation reports "already running" and names the holder's pid |
| Engine ELF `PT_LOAD` incompatible with host page size | Parse `bin/sing-box` `PT_LOAD` `p_align` and `(p_offset % page_size) == (p_vaddr % page_size)` via `flux_core::elf` against `sysconf(_SC_PAGESIZE)` | Cold start: remain `Inactive` and **do not arm a policy or start the engine**: **Direct** (§3.8). If a policy was already in force (hot binary replacement), retain it: **held** | `status.last_error = "unsupported_page_size:16384"` |
| netns is not the initial netns | Compare `/proc/self/ns/net` with `/proc/1/ns/net` | `Inactive`; create nothing and put no policy in force — nothing written from here would be where the apps are: **Direct** | `"netns_mismatch"` |
| A symlink or a non-directory sits where the state root, `run/`, `config/` or `cache/` must be | `symlink_metadata` on each of the four, every start and every convergence | `Inactive`; **MUST NOT replace, unlink or follow it** — the object is not Flux's (`../engineering.md`, section 5). No configuration is read through it: at a cold start no policy is in force, **Direct**; later, what is in force stays | `"runtime_dir_type:<path> expected directory"` |
| The state root's mode or owner has drifted from `root:root 0700` | the same inspection | **Not a failure.** The four directories are Flux's own (§11.1): restore `0700` and the owner, log one line per repair, continue. An earlier revision refused to run here, on the theory that the user may have loosened the mode deliberately; but `/data/adb` is itself root-only, so the mode protected nothing, and the boot script was tightening it anyway — the refusal contradicted the script and belonged in neither (`../engineering.md`, section 9) | `fluxd.log`: `state root repaired: <path>: mode 0755 restored to 0700` |
| `bpf(2)` is refused when creating a map | `EPERM` / `EACCES` from `BPF_MAP_CREATE` (during isolated capability probe or arming) | Cold start (never armed): `Inactive`, touch nothing in the kernel, no engine started: **Direct** (C17). Once armed: keep existing rules and floor: **held** (§8.7). One retry is queued (§10.5) and each network change tries again | `"bpf_denied"` + the map and errno in the detail |
| A map cannot be created for another reason | errno from `BPF_MAP_CREATE` | Cold start: **Direct**; once armed: **held** | `"map_create:<map>:<errno>"` |
| The verifier refuses the steering program | errno from `BPF_PROG_LOAD` | Cold start: **Direct**; once armed: **held**. The load is repeated once with a log buffer (§12.4) | `"steer_load:<errno>"` + the last 4 KiB of the verifier log in the detail |
| The program cannot be attached to the namespace | errno from `BPF_LINK_CREATE` | Cold start: **Direct**; once armed: **held** | `"steer_attach:<errno>"` |
| Cross-process `pidfd_getfd` capability probe fails | errno from `pidfd_getfd(child_pidfd, fd, 0)` in `fork()` probe (§12) | Cold start: **Direct** (the engine's listeners cannot be registered); once armed: **held** | `"pidfd_getfd:<errno>"` |
| The kernel has no TUN/TAP driver | neither `/dev/tun` nor `/dev/net/tun` exists (`fluxd check` / capability probe) | Cold start: `Inactive`, **Direct**; once armed: **held** | `"anchor_unavailable:<errno>"` |
| The anchor cannot be created: the clone device will not open, the name `flux0` belongs to something else, or it cannot be brought up | errno from `open`, `TUNSETIFF` or `SIOCSIFFLAGS` | Cold start (never armed): drop partial steer objects, leave no floor: **Direct** (C17). Once armed: keep the floor written, no engine started: **held** (§8.7). One retry is queued and each network change tries again. **MUST NOT pick another name or delete the stranger** | `"anchor:<errno>"` |
| The dump of Flux's own rules and routes fails or stays incomplete | netlink error, or a dump still interrupted after 16 reads (§8.9.8) | Nothing is written: a difference cannot be taken from a state that was not read. The kernel keeps what it had — at a cold start nothing, **Direct**, the second published case of §2.2.1; one retry is queued (§10.5) | `"admission_dump:<errno>"` |
| A dump of addresses or links fails or stays incomplete | the same | The facts last read stand — before the first read, "no network" — and the plan is written from them: the floor is there, the capture routes are those of the last known uplink. One retry is queued | `"address_dump:<errno>"` / `"link_dump:…"` |
| The route query fails with something other than "no route" | errno | the same | `"route_query:<errno>"` |
| This device holds more addresses than the self-address map | `E2BIG` from the map update | the same; **the facts are not advanced on a partial set** | `"self_addresses:E2BIG"` |
| A rule or route write is refused | errno in the netlink ACK | The reconciliation stops at that write, and every flow has its old or its new outcome (§10.5). **One kind of write does not stop it**: a refused capture route is recorded and the writes after it go on, because they are the floor under that destination and the rules that select it (§8.7). One retry is queued | `"rule_add:<errno>"` / `"rule_del:…"` / `"route_put:…"` / `"route_del:…"` |
| More than 1024 UID ranges after normalization/subtraction | range count after resolution (`MAX_UID_RANGES`) | Reject the candidate; retain the current policy. At a cold start there is none: **Direct** | `"flux_config_invalid"` + the range count in the detail |
| More than 65 536 prefixes in one family | count | Reject the candidate; **do not silently discard entries**. At a cold start, **Direct** | `"flux_config_invalid"` + the count in the detail |
| `flux.toml` cannot be read, or does not parse (including unknown keys such as `[interfaces]`, `[capture]`, or `hotspot`) | errno from the bounded read; `FluxConfig::parse_with_list_files` | Reject the candidate; retain the current policy. At a cold start there is no configuration to obey: `Inactive`, **Direct** (§11.1) | `"flux_config_unreadable"` / `"flux_config_invalid"` + the file and the reason in the detail |
| `packages.list` is unreadable | errno from `open` | Retain the current policy; at a cold start, `Inactive`, **Direct** | `"packages_list_unreadable"` (`fluxd check` appends `: <errno>`) |
| A configured package is not installed | Table lookup misses after parsing | **Mode-asymmetric (C17):** in `blacklist` mode, **warning only** (`app_not_installed:<pkg>`), and remaining exclusions apply normally. In `whitelist` mode, warn on missing entries and keep valid ones; **reject** only if a non-empty whitelist resolves to zero installed UIDs (retain current policy; cold start: **Direct**) | Warning `app_not_installed:<pkg>`; or `"selector_empty_after_resolve"` when a non-empty whitelist selects zero UIDs |
| A configured package runs as root (`appId` 0) | Composition refuses it (§1.4) | Reject the entire candidate configuration; retain current policy (cold start: **Direct**) — no spelling of the entry can work, so the detail says why rather than suggesting a fix | `"selector_invalid"` + detail identifying the entry |
| A configured package is a platform uid outside `[10000, 19999]` | Same composition, which accepts it | **Warning only.** It is applied; `check` and `status` name the entry and what it costs (uid 1000 breaks Android's connectivity validation while the proxy is down) | warning naming the entry |
| A fakeip range intersects a destination the policy sends direct: a reserved prefix, or one `[cidr]` lists as direct | cross-check of the engine configuration against the policy (§9.0.1) | Reject whichever candidate introduced it; retain what is in force. At a cold start the pair is rejected together and no policy is in force: **Direct** | `"fakeip_bypass_overlap"` + the two ranges in the detail |
| Engine binary is missing, unreadable, or not a valid ELF64 executable (incomplete module installation / test environment) | `open` + header check in `checks::check_engine_binary` | Cold start (never armed): `Inactive`, do not arm a policy: **Direct**. Once armed: retain policy: **held** | `"engine_binary_missing:<path>"` / `"engine_binary_unreadable"` / `"engine_binary_invalid"` |
| `config/template.json` is missing or unreadable | errno from `open` | Cold start (never armed): `Inactive`, **Direct**; hot update (already armed): retain the current generation | `"engine_config_missing"` / `"engine_config_unreadable:<errno>"` |
| The template fails to parse: non-UTF-8, or invalid JSONC syntax | `parse_jsonc` | Cold start (never armed): `Inactive`, **Direct**; hot update: retain the current generation | `"engine_config_invalid"` + specific reason in warnings |
| A template group is empty and there is no node to fill it with (zero nodes available) | `generate_from_template` (§28.2) | Cold start (never armed): `Inactive`, **Direct** — unconfigured bootstrap does not lock out the device before any proxy exists (C17); hot update (already armed): retain the current generation | `"engine_config_unfilled"` + the group tags and the two ways to fill them |
| Nodes are present but no group selects them | `unreferenced_node_tags` on the generated config | **Warning only.** The configuration is valid and the user may mean it; `status` and `check` state that selected apps still egress direct | `"nodes_unreferenced"` |
| The template fails validation: declares an inbound, uses a reserved tag, or is not an object | `build_effective` in `flux-core` | Cold start (never armed): `Inactive`, **Direct**; hot update: retain the current generation | `"flux_config_invalid"` + specific reason in warnings |
| Subscription fetch fails: DNS, TLS, HTTP status, timeout, batch deadline, or total body cap | the fetch itself | Keep the current generation; **retry when rtnetlink reports a usable default route**, never on a fixed interval (§29.4). 4xx and oversize are not retried. A late result whose fetch epoch no longer matches is discarded. With no cached response and no generation ever armed, stay **Direct** until the first valid candidate arrives (C17); once armed, **held**. The fetch itself is the daemon's, uid 0, which no policy selects | `"subscription_fetch_failed:<reason>"` including `deadline_exceeded` |
| Subscription content yields zero non-infrastructure outbounds | count after refinement (§28.4) | Refuse the candidate, keep the current generation (cold start with no prior cache: **Direct**) | `"subscription_empty"` — an error page can be valid JSON and can pass `check` while containing no node |
| `sing-box check` fails | Child exit code + stderr | Cold start (never armed): `Inactive`, **Direct**; hot update: retain the current generation | `"engine_check_failed"` + first several lines of stderr |
| Engine fails to start (after policy has been armed) | pidfd becomes readable immediately | Retry with backoff (1/2/4/8/30 s); **held** meanwhile | `"engine_exited:code=1"` |
| The 4 sockets do not appear (or lack `SO_ACCEPTCONN` / `IP_TRANSPARENT`) before the deadline (after policy has been armed) | Bounded `/proc/<pid>/fd` + `pidfd_getfd` + `getsockopt` backoff (§9.5) | Stop the candidate; `Inactive`, **held**; the engine transaction's recovery and backoff apply (§9.4) | `"engine_not_ready:2/4 sockets"` |
| A verified listener cannot be taken from the engine (`pidfd_getfd` denied or failed) | `pidfd_getfd(2)` / `/proc/<pid>/fd` inspection | Stop the candidate; recovery and backoff as for any engine failure | `"engine_io_error"` / `"listener_take"` |
| A listener is refused by its slot | errno from the SOCKMAP update (earlier slots rolled back) | the same | `"listener_register:<slot>:<errno>"` |
| Withdrawal cannot yet clear every Flux-tagged rule or floor route | Post-withdraw `rtnl.observed()` check | Keep `in_force = true`, `traffic = held`, warn `withdraw_pending`, and retry on rtnetlink / debounce until kernel is verified empty | `"withdraw_incomplete"` |

## 23.2 Runtime: already active

| Failure point | Detection | Action | Data-plane consequence |
|---|---|---|---|
| Engine process exits | pidfd is readable | Restart with backoff → new generation. **Nothing in the kernel is touched**: the rules, the routes and the anchor stay as they are (§8.7) | Its listeners left their slots by themselves. Until the next generation registers, a flow the policy sends to the proxy finds no socket, is dropped and counted as a miss: **held**. A TCP connect begun in that time is carried by the next generation if it arrives before the app gives up (§2.2.2) |
| One engine listener closes while the process remains alive | not signalled: the slot empties itself (§7.4) | none automatic | Admitted flows of that family and transport get no socket and `miss` rises while `status` says `Active`; the hint of §24.4 says so. **Published residual**: this is the engine's defect, and Flux does not restart a living engine on a counter |
| Engine event-loop livelock (listener and process both remain present) | **Undetectable** (§2.2.3(3)) | None | New flows continue to be admitted and stall during this period. **Published residual risk** |
| The network changes: a handover, an address added or removed, a default route moving | rtnetlink | Read the facts and reconcile at once (§8.7). The top-level state does not change | The capture route follows the new uplink. Between an address going and that reconciliation, the old route names a source the device no longer has and the kernel refuses to send from it. A family that lost its uplink keeps its floor: no route until it has one again |
| **netd restarts and flushes every rule** | rule-deletion events | the same reconciliation: the rules are put back | Selected apps are Direct from the flush until the event is handled: the first published case of §2.2.1 |
| A rule of Flux's is deleted by something else | the same | the same | the same |
| A route of Flux's is deleted by something else | route-deletion event | the same | A capture route gone: the floor answers, no route. A floor gone: nothing changes while the capture route above it stands. A `throw` gone: that destination is captured until the route is back |
| **The anchor is deleted by something else** (`ip link del flux0`) | link-deletion event; the anchor's descriptor no longer names a device | Open a new anchor and reconcile: the capture routes are written again on the new device. The steering program and the engine's listeners are untouched | From the deletion until the event is handled the kernel has removed every capture route with the device, and the floor answers: no route |
| A tagged rule or route appears that is in no plan | seen in the next dump | deleted by the next reconciliation, by every selector it was dumped with | Until then it does what it says. It cannot capture — only a `local` route through the anchor does, and only Flux holds the anchor — but a tagged `unreachable` or `throw` is obeyed by the kernel like Flux's own |
| An untagged object sits at Flux's priority or in Flux's table | not looked for | **left alone**: it is somebody else's (§8.3) | none from Flux |
| A reconciliation fails part-way | errno of the failing write | Stop there; keep what the kernel holds; queue one complete reconciliation (§10.5). **MUST NOT withdraw the policy** | Every flow has its old or its new outcome |
| Netlink event socket overflows | `ENOBUFS` / `NLMSG_OVERRUN` | The same reconciliation as any event: nothing was being spliced, so nothing was lost (§10.4.1) | None |
| Live TCP cannot be enumerated completely before capture is withdrawn | incomplete SOCK_DIAG dump | Destroy nothing; proceed with the withdrawal | Those flows break at their next packet instead of being reset now; warning `sock_destroy_incomplete` |
| `SOCK_DESTROY` fails after a complete dump | errno | proceed with the withdrawal | the same; warning `sock_destroy_failed:<error>` |
| The `disable` file metadata is neither success nor `NotFound` | `EIO` / `EACCES` / … | Treat as **Unreadable**, which is not "on": the policy is withdrawn as for a switch that is off, and `status` reports that the path could not be observed (§11.1, §27.1.1) | **Direct.** A switch that cannot be read cannot be shown to be on, and a user who turned it off must not be held by a read error. Not the same as "file absent" |
| Control socket receives a non-root request | `SO_PEERCRED.uid != 0` | Close the connection | Client EOF |
| Control request exceeds 64 KiB | Read length | Close the connection | Same as above |

## 23.3 Stop and crash

| Scenario | Behavior | Residue |
|---|---|---|
| `fluxd stop` | withdraw the policy — which resets the captured flows and deletes every tagged rule and route — release the anchor, drop the steering objects; `SIGTERM` engine → short deadline → `SIGKILL` → confirm via pidfd → exit normally (0) | **None.** service.sh does not restart after exit code 0 |
| `fluxd stop` or `fluxd disable` with no daemon running | nothing holds `run/daemon.lock` | The command removes every tagged rule and route itself (§10.6) and says how many. If a daemon holds the lock and does not answer, nothing is removed: that daemon would put it back | **None.** This is how the floor of a killed daemon is taken away without a reboot |
| Disable the module in the manager | The manager creates `/data/adb/modules/flux-rs/disable`; inotify wakes the daemon, which then behaves as in the next row | Same as the next row; no reboot required |
| `fluxd disable` | Create the same `disable`, take Flux out of the kernel as for `stop`, and stop the engine; the daemon continues running and waiting for commands | **None** |
| `SIGTERM` / `SIGINT` | Same as `stop` | None |
| The reactor receives `SIGKILL` | The kernel unregisters the anchor, and with it every capture route; the steering link, program and maps are released; `PDEATHSIG=SIGKILL` kills the engine | The rules, the `throw` routes and the floor. They capture nothing and release nothing: **what the policy sent to the proxy has no route, and everything else is Direct**. **This is the critical path, and no code of Flux's runs on it** (§8.8) |
| The supervisor restarts the reactor (§13.2.2), after the 1/2/4/8/30 s backoff | The first reconciliation finds the leftovers by their tag and brings the kernel to the plan; if the switch is off, to nothing | None |
| The module is installed or upgraded over a daemon that had been killed | the installer holds the daemon's lock | It removes every tagged rule and route before anything else (§13.2.3); a failure is reported and does not fail the installation | None |
| The supervisor itself is killed | Nothing changes for traffic: the reactor keeps running and keeps the lock, only unsupervised. A later `fluxd daemon` is rejected as a second instance | None |
| Device reboots | No object of Flux's is persistent | None |
| Module is uninstalled | `uninstall.sh` removes `/data/adb/service.d/flux-rs.sh`, synchronously requests `fluxd stop` (best-effort), then deletes only `/data/adb/flux-rs` so credentials are never orphaned on disk after the manager removes the module directory | None once `stop` succeeds (or after the post-uninstall reboot): `stop` removes a dead daemon's leftovers as well as a living one's. **The script itself MUST NOT flush anything** |

**Invariant across the entire table**: `status` MUST NOT report a state cleaner than the one it has proven. "Nothing of Flux remains in the kernel" is a claim about a fresh dump of the tagged objects and the absence of the anchor, and only the reconciliation that just emptied them may make it. If that cannot be shown, `status` MUST NOT make a cleanup claim and MUST include the first concrete error.

---

# Part 24: `status` Output and Error Code Specification

`status` is this product's only diagnostic surface (there is no WebUI, periodic logging, or telemetry). It MUST be sufficient to answer "why did it not take effect"; otherwise the "zero observability" defect from §14.2 returns.

## 24.1 Field specification

```jsonc
{
  "ok": true,
  "version": "1.0.0",                // Sole source is the workspace manifest; an example, not a pin
  "state": "Disabled" | "Inactive" | "Active",
  "traffic": "proxied" | "held" | "direct",   // What a flow the policy sends to the proxy gets right now (§2.2)
  "generation": 7,
  "backoff_seconds": 0,               // Seconds until the next crash-recovery attempt; 0 when none is armed
  "root_manager": {                   // Supplied by service.sh at boot (§13.2.0)
    "name": "kernelsu", "version": "…", "runtime_mode": "lkm"
  },
  "engine": {                         // Tagged enum: {"state":"stopped"} when no child is running
    "state": "running", "pid": 1234,
    "sockets_verified": 4             // Expect 4; fewer than 4 means readiness has not closed (§9.5)
  },
  "policy": {
    "selection": {                    // Deduplicated app count + multi-user UID slots (§27.2.2)
      "mode": "blacklist", "excluded_apps": 0, "uid_slots": 19998
      // or: { "mode": "whitelist", "matched_apps": 17, "uid_slots": 34 }
    },
    "cidr_mode": "blacklist",
    "uid_ranges": 2,                  // Canonical UID ranges written at priority 8990
    "cidrs_v4": 3, "cidrs_v6": 1,     // The user's prefixes; the reserved set is not counted
    "self_addresses": 11              // Addresses of this device the steering program knows
  },
  "nodes": {                          // Assembled node pool and source counts (§28.2)
    "total": 42, "subscriptions": 1, "manual": 2, "refresh_interval": 86400
  },
  "ssid": {                           // The [ssid] dimension of §29; null when its list is empty
    "connected": true,                // A station interface has a BSS; null when nl80211 could not be read
    "paused": false,                  // The dimension is holding Flux Inactive (§29.5)
    "matched_entry": null             // 1-based position in the expanded list of the entry that caused a pause
  },                                  // The SSID itself never appears here (§29.5)
  "network": { "wifi": true, "cellular": true },
  "uplinks": [                         // The kernel's answer for uid 0, per family (§8.6); not a writable policy
    { "family": "ipv4", "ifindex": 22, "name": "wlan0", "class": "wifi", "admitted": true },
    { "family": "ipv6", "ifindex": 22, "name": "wlan0", "class": "wifi", "admitted": true }
  ],
  "counters": {                        // Lookups, summed over CPUs (§6.1); not traffic statistics
    "steered": { "tcp4": 41, "udp4": 96, "tcp6": 12, "udp6": 30 },
    "miss":    { "tcp4": 0,  "udp4": 0,  "tcp6": 0,  "udp6": 0 },
    "error":   { "tcp4": 0,  "udp4": 0,  "tcp6": 0,  "udp6": 0 }
  },
  "warnings": [ /* See 24.3 */ ],
  "hints":    [ /* See 24.4 */ ],
  "last_error": null
}
```

**`traffic` answers the question `state` cannot**: what becomes of a flow the policy sends to the proxy, now. It is derived, never stored:

| `traffic` | When | What the app sees |
|---|---|---|
| `direct` | no policy is in force — `Disabled`, an `[ssid]` pause, or cold-start capability/bootstrap gate not yet satisfied (§23.1, C17) —, or the policy selects no UID (`uid_slots == 0`), or at least one uplink exists and every present uplink has `admitted: false` under `[network]` | Android's own route. Flux is not on the path |
| `proxied` | a policy with `uid_slots > 0` is in force, `state` is `Active`, and at least one uplink is admitted (`!uplinks.is_empty()` and not all `admitted: false`) | the engine |
| `held` | a policy with `uid_slots > 0` is in force and either `state` is not `Active` or `uplinks` is empty (e.g. airplane mode, where `0` `RTN_LOCAL` capture routes exist and the `RTN_UNREACHABLE` floors answer) | a timeout, a reset or "host unreachable": the flow does not leave the device (§2.2.2) |

`state: Inactive` therefore reads two ways, and `traffic` is what tells them apart. A family is not a flow: with `traffic: proxied`, a family that has no uplink still has no route, and the `uplinks` rows say so.

A family with no row in `uplinks` has no route for the engine, so it has no capture route either and the floor answers for it; a row with `admitted: false` is a default network of a class `[network]` turned off, where that family is direct. **The source address of an uplink is deliberately not reported**: it is the device's address on that network, and no diagnosis needs its value.

There is no `abi_magic` and no `sysctl` object: there is no ABI (§6) and no routing or forwarding sysctl bears on the path (Flux writes only §8.9.6 on its own anchor).

The presence of `/data/adb/modules/flux-rs/disable` means the desired state is disabled—that is the manager's own module switch, and `fluxd` watches it with inotify. While the engine is still terminating or convergence remains busy, the top-level state MAY briefly be `Inactive` with a pending warning; it becomes `Disabled` only after completion.

`fluxd` also renders the same state as one line in `module.prop` under `description=` for display in the manager's module list; that is only a **projection**, and the JSON here remains authoritative. An error line there ends with `(apps offline)` exactly when `traffic` is `held` (§27.1.3).

## 24.2 Error code naming rules

`last_error` MUST always use **stable identifiers** in `snake_case`, optionally followed by `:` and a concrete value. This field **MUST NOT** contain free text (free text belongs in `warnings`). The defined set is exactly the values present in the two §23 tables; any addition MUST update §23 at the same time.

Three prefix classes support routing:

| Prefix | Meaning | Example |
|---|---|---|
| `unsupported_*`, `*_denied`, `*_unavailable`, `netns_mismatch` | The device or its policy cannot do this; retrying is useless | `unsupported_page_size:16384`, `bpf_denied` |
| `<operation>:<errno>` | A kernel operation failed and may be retryable | `route_put:ENOBUFS`, `steer_load:EACCES` |
| `*_invalid`, `*_missing`, `*_unfilled` | An authority file is the cause; the detail names the entry | `flux_config_invalid`, whose detail names `[interfaces]` when that deleted table is present |

There is no per-interface array. `status` reports the engine's uplink per family because that is what the kernel was asked; it does not list interfaces, preferences or attachment states, and none exists.

## 24.3 Warnings that MUST be produced

| Condition | Warning |
|---|---|
| A selected package declares `BIND_VPN_SERVICE` (best-effort detection) | `"0:com.foo declares BIND_VPN_SERVICE; its outer socket will be captured"` |
| A selected UID has other shared-UID sibling packages | `"uid 10231 also covers: com.bar, com.baz"` |
| User JSON lacks :53 handling | `"no hijack-dns rule in route.rules; port 53 queries may not be intercepted"` (§1.3.4) |
| System Private DNS is not `off` | `"system private DNS is on; name resolution bypasses Flux"` (§1.3.3 boundary ①) |
| The user set outbound `routing_mark` / `bind_interface` | `"user-set outbound routing_mark/bind_interface: Android network consequences are yours"` |
| One or more generated outbounds disable TLS certificate verification | `"insecure_tls:<count> outbound(s) have tls.insecure = true (TLS certificate verification disabled)"` |
| A family's default network is of a class `[network]` turned off | `"network_off: the ipv4 default network is cellular and [network] cellular is false; selected apps are not proxied there"` |
| A configured package in `[apps]` is not installed | `"app_not_installed:<pkg> (<selector> is not installed)"` (non-fatal in blacklist; fatal in whitelist only if zero UIDs remain) |
| A template regional group matched zero nodes | `"region_empty:<tag>: no nodes matched regional group `<tag>`; pruned from parent selectors or bound to block"` (§28.2) |
| Isolated capability probe fell back because `unshare(CLONE_NEWNET)` was denied | `"probe_unshare_denied: isolated netns capability probe was denied; fell back to unattached checks"` (§12.5) |
| `[network]` wifi and cellular are both false | `"capture_all_off: [network] wifi and cellular are both false; selected apps are never proxied"` |
| `[cidr]` is a whitelist with zero entries | `"cidr_whitelist_empty: [cidr] mode is whitelist with no entries; traffic is direct while port 53 DNS is still routed to the engine"` |
| `[cidr]` is a blacklist that does not cover all of private address space, and the engine configuration has no `ip_is_private` rule | `"private_follows_final: private address space is not listed as direct in [cidr] and template.json has no ip_is_private rule; a selected app's local-network traffic follows the engine's final outbound"` (§11.2.3) |
| Live TCP or connected UDP was reset because capture was withdrawn from it | `"sock_destroy: destroyed=2 gone=0"` |
| A complete `SOCK_DIAG` dump could not be assembled when withdrawing capture | `"sock_destroy_incomplete: live flows leaving the proxy were not all reset"` |
| `SOCK_DESTROY` itself failed after a complete dump | `"sock_destroy_failed:<error>"` |
| Withdrawal left Flux-tagged kernel rules or floor routes pending cleanup | `"withdraw_pending: kernel rules or floor routes could not be cleared yet; retrying"` |
| `[ssid]` has entries but `nl80211` is unavailable or the interface dump failed | `"ssid_unreadable: Wi-Fi state cannot be read; the [ssid] list is not applied"` (§29.5 — activation is not blocked) |
| The `[ssid]` dimension is holding Flux inactive | `"ssid_paused: the connected Wi-Fi network is excluded by [ssid]; Flux resumes when it changes"` |
| `fluxd check` was not run as root | `"kernel_unchecked: the data plane can only be probed as root"` |

## 24.4 Hints that MUST be produced: one sentence per counter class

The opposite of zero observability is not "print more numbers"; it is to **name the class the kernel already counted**. Combinations of counters MUST NOT be used to infer a second cause. Each class produces at most one sentence, independently of the others:

| Counter (generation delta) | Hint |
|---|---|
| any `miss` > 0 | `"admitted flows found no engine listener and were dropped; the engine was restarting or had just exited"` |
| any `error` > 0 | `"the kernel refused to hand admitted flows to the engine; another sk_lookup program may have chosen first"` |
| All generation-delta counters are 0 and `traffic == "proxied"` | `"no selected traffic observed; verify the app list resolves to the UIDs you expect"` |

`steered > 0` does not suppress a `miss` or `error` sentence: those classes can coexist on the same generation. The no-traffic sentence MUST NOT be produced when any generation-delta counter is non-zero or when `traffic != "proxied"` (for example when `uplinks` is empty, `[network]` excludes every active uplink, or zero UIDs are selected). `Response.counters` always reports the cumulative kernel counters since the steering objects were created — restarting from zero only when those objects are recreated (`enable`, after a pause, or at daemon start) — while `hints` evaluates `counters.saturating_sub(counter_baseline)` against the snapshot captured when the current generation committed, so historical `miss` counts from an earlier switch do not stick to a healthy new generation.

A flow refused by the floor is in no counter. It never reached the steering program: the kernel had no route for it, which is why the app is told at once instead of timing out.

---
