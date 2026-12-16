# Failure Matrix and `status` Specification

> **Normative contract.** If the implementation disagrees with this document, the implementation is wrong. Sibling specifications: [`contract.md`](contract.md), [`dataplane.md`](dataplane.md), [`engine.md`](engine.md), [`control.md`](control.md), and [`interaction.md`](interaction.md).

---

## Failure Matrix

Every failure point defines **how it is detected, what action is taken, and what the user observes**. The "Action" column MUST state the exact runtime transition and traffic disposition — never an ambiguous phrase such as `"log and continue"` ([`contract.md`](contract.md)).

Error tokens from retired data planes (`lkm_*`, `rp_filter_conflict`, `veth_*`, `rule_conflict`, `route_table_conflict`, `btf_load`, `prog_load`, `tc_*`, `clsact_*`, `identity_drift`, `too_many_interfaces`, `policy_capacity:kmod_uids`) are never emitted.

### Startup and Pre-Activation

**What a selected application experiences while Flux is not `Active` depends on whether a kernel policy is in force** ([`contract.md`](contract.md)). Under the capability/bootstrap gate, cold start puts **no policy in force** — leaving traffic **Direct** — until the device is proven capable, `flux.toml` and `packages.list` are valid, `bin/sing-box` is compatible with the host page size, and `config/sing-box.json` is present and passes `sing-box check`. Once those gates pass (including on reboot when `config/sing-box.json` is already valid), Flux arms kernel policy **before** starting `sing-box`, and from that point forward every failure holds selected traffic (**held**, `status.traffic = "held"`): packets addressed by the policy do not leave the device. A row stating "retain" preserves whatever policy and generation are currently in force.

| Failure point | Detection | Action | User-visible result |
|---|---|---|---|
| Second daemon instance | `flock(LOCK_EX\|LOCK_NB)` fails | Immediately `exit(3)` — the non-restart exit code recognized by the supervisor ([`control.md`](control.md)); **touch no kernel or filesystem object and do not unlink `control.sock`** | Second invocation reports `"already running"` and names the lock holder's PID |
| Engine ELF `PT_LOAD` incompatible with host page size | Parse `bin/sing-box` `PT_LOAD` `p_align` and `(p_offset % page_size) == (p_vaddr % page_size)` via `flux_core::elf` against `sysconf(_SC_PAGESIZE)` | Cold start: remain `Inactive` and **do not arm a policy or start the engine**: **Direct** ([`contract.md`](contract.md)). If a policy was already in force (hot binary replacement), retain it: **held** | `status.last_error = "unsupported_page_size:16384"` |
| Network namespace is not initial netns | Compare `/proc/self/ns/net` with `/proc/1/ns/net` | `Inactive`; create nothing and put no policy in force: **Direct** | `"netns_mismatch"` |
| A symlink or non-directory occupies the state root, `run/`, `config/`, or `cache/` | `symlink_metadata` on all four paths at startup and on every convergence | `Inactive`; **MUST NOT replace, unlink, or follow it** ([`../engineering.md`](../engineering.md)). No configuration is read through it: cold start stays **Direct**; once armed, existing policy stays in force | `"runtime_dir_type:<path> expected directory"` |
| State-root directory mode or owner drifted from `root:root 0700` | Same `symlink_metadata` inspection | **Not a failure.** All four directories belong to Flux ([`control.md`](control.md)): restore `0700` and `root:root`, log one repair line per path, and continue ([`../engineering.md`](../engineering.md)) | `fluxd.log`: `state root repaired: <path>: mode 0755 restored to 0700` |
| `bpf(2)` denied when creating a map | `EPERM` / `EACCES` from `BPF_MAP_CREATE` (isolated probe or arming) | Cold start (never armed): `Inactive`, touch nothing in the kernel, start no engine: **Direct**. Once armed: retain existing rules and floor: **held** ([`dataplane.md`](dataplane.md)). Queue one retry ([`control.md`](control.md)) and retry on network events | `"bpf_denied"` + map name and errno in detail |
| BPF map creation fails for another reason | errno from `BPF_MAP_CREATE` | Cold start: **Direct**; once armed: **held** | `"map_create:<map>:<errno>"` |
| Kernel verifier rejects steering program | errno from `BPF_PROG_LOAD` | Cold start: **Direct**; once armed: **held**. Repeat load once with verifier log buffer ([`dataplane.md`](dataplane.md)) | `"steer_load:<errno>"` + last 4 KiB of verifier log in detail |
| Steering program cannot attach to netns | errno from `BPF_LINK_CREATE` | Cold start: **Direct**; once armed: **held** | `"steer_attach:<errno>"` |
| Cross-process `pidfd_getfd` capability probe fails | errno from `pidfd_getfd(child_pidfd, fd, 0)` across a forked child ([`contract.md`](contract.md)) | Cold start: **Direct** (engine listeners cannot be extracted); once armed: **held** | `"pidfd_getfd:<errno>"` |
| Kernel lacks TUN/TAP character device | Neither `/dev/tun` nor `/dev/net/tun` exists | Cold start: `Inactive`, **Direct**; once armed: **held** | `"anchor_unavailable:<errno>"` |
| `flux0` anchor cannot be opened, named, or brought up (`flux0` owned by a foreign interface or `TUNSETIFF`/`SIOCSIFFLAGS` fails) | errno from `open`, `TUNSETIFF`, or `SIOCSIFFLAGS` | Cold start (never armed): drop partial steering objects and write no floor: **Direct**. Once armed: keep floor routes in place and start no engine: **held** ([`dataplane.md`](dataplane.md)). Queue one retry and retry on network changes. **MUST NOT pick an alternate interface name or delete the foreign device** | `"anchor_unavailable:<errno>"` |
| Netlink dump of Flux's own rules and routes fails or remains interrupted | Netlink error, or `NLM_F_DUMP_INTR` persists across 16 dump attempts ([`dataplane.md`](dataplane.md)) | Write nothing (diffs require a complete snapshot). Kernel keeps prior state — at cold start nothing (**Direct**, a published boundary in [`contract.md`](contract.md)); queue one retry ([`control.md`](control.md)) | `"admission_dump:<errno>"` |
| Netlink dump of addresses or links fails or remains interrupted | Same | Last verified network facts stand (before first read: `"no network"`), keeping the floor and last known uplink capture routes; queue one retry | `"address_dump:<errno>"` / `"link_dump:<errno>"` |
| Uplink route query fails with an error other than no-route | errno | Same | `"route_query:<errno>"` |
| Device holds more local addresses than the self-address BPF map capacity | `E2BIG` on map update | Same; **facts MUST NOT advance on a truncated self-address set** | `"self_addresses:E2BIG"` |
| A rule or route write is rejected by netlink | errno in netlink ACK | Stop reconciliation at the failing write so every flow sees either old or new state ([`control.md`](control.md)). **Exception**: a rejected capture route is recorded while continuing subsequent writes so the fail-closed floor and rules underneath still apply ([`dataplane.md`](dataplane.md)). Queue one retry | `"rule_add:<errno>"` / `"rule_del:<errno>"` / `"route_put:<errno>"` / `"route_del:<errno>"` |
| More than `1024` canonical UID ranges after resolution/subtraction | Post-resolution range count (`MAX_UID_RANGES`) | Reject candidate and retain current policy; cold start: **Direct** | `"flux_config_invalid"` + range count in detail |
| More than `65536` user CIDR prefixes in one family | Prefix count | Reject candidate without truncating entries; cold start: **Direct** | `"flux_config_invalid"` + count in detail |
| `flux.toml` unreadable or fails parsing (including unknown keys such as `[nodes]`, `[interfaces]`, `[capture]`, or `hotspot`) | Bounded read errno or `FluxConfig::parse_with_list_files` | Reject candidate and retain current policy; cold start: `Inactive`, **Direct** ([`control.md`](control.md)) | `"flux_config_unreadable"` / `"flux_config_invalid"` + file and reason in detail |
| `packages.list` unreadable | `open` / read errno | Retain current policy; cold start: `Inactive`, **Direct** | `"packages_list_unreadable"` (`fluxd check` appends `: <errno>`) |
| Configured package is not installed | Package table lookup miss | **Mode-asymmetric:** in `blacklist` mode, **warning only** (`app_not_installed:<pkg>`), applying remaining exclusions. In `whitelist` mode, warn on missing packages and keep valid ones; **reject** only when a non-empty whitelist resolves to zero installed UIDs (retain current policy; cold start: **Direct**) | Warning `app_not_installed:<pkg>`; or `"selector_empty_after_resolve"` when a non-empty whitelist selects zero UIDs |
| Configured package runs as root (`appId == 0`) | Selector composition rejects UID 0 ([`contract.md`](contract.md)) | Reject entire candidate and retain current policy (cold start: **Direct**) with explicit reason | `"selector_invalid"` + entry detail |
| Configured package resolves to a platform UID outside `[10000, 19999]` | Selector composition | **Warning only.** Apply selection and warn in `check` and `status` (selecting `uid 1000` breaks Android connectivity validation when the proxy is offline) | Warning naming the package and UID |
| Engine FakeIP prefix overlaps a direct destination (reserved prefix or user `[cidr]` direct prefix) | Cross-check of `sing-box.json` FakeIP ranges against policy ([`engine.md`](engine.md)) | Reject whichever candidate introduced the overlap and retain active state; cold start rejects the pair and leaves traffic **Direct** | `"fakeip_bypass_overlap"` + overlapping ranges in detail |
| Engine binary missing, unreadable, or invalid ELF64 executable | `checks::check_engine_binary` | Cold start (never armed): `Inactive`, **Direct**. Once armed: retain policy, **held** | `"engine_binary_missing:<path>"` / `"engine_binary_unreadable"` / `"engine_binary_invalid"` |
| `config/sing-box.json` absent (`ENOENT`) | `ENOENT` on `open` | Cold start (never armed, no running child): **clean unconfigured** `Inactive`, **Direct**, cancelling any stale restart backoff ([`control.md`](control.md)). Already armed (deleted while armed): **fail-closed** — retain current policy and running generation (or remain **held** if no generation is alive) | Cold start: `last_error = null` (`🥱 [IDLE] direct · not configured`); already armed: `"engine_config_missing"` |
| `config/sing-box.json` unreadable (non-`ENOENT` or exceeds size bound) | `open` / bounded read | Cold start (never armed): `Inactive`, **Direct**; already armed: retain current policy and generation | `"engine_config_unreadable:<errno>"` / `"engine_config_too_large"` |
| `config/sing-box.json` fails UTF-8 or JSONC syntax parsing | `parse_jsonc` | Cold start (never armed): `Inactive`, **Direct**; hot reload: retain current generation | `"engine_config_invalid"` + parse reason |
| `config/sing-box.json` fails structural boundary validation (declares `inbounds`, uses reserved tag `flux-in-v4`/`flux-in-v6`, omits or empties `outbounds`, or root is not an object) | `build_effective` in `flux-core` ([`engine.md`](engine.md)) | Cold start (never armed): `Inactive`, **Direct**; hot reload: retain current generation | `"engine_config_invalid"` + specific reason |
| `sing-box check` fails | Child exit status + stderr | Cold start (never armed): `Inactive`, **Direct**; hot reload: retain current generation | `"engine_check_failed"` + bounded stderr excerpt |
| Engine exits immediately after spawn (policy already armed) | `pidfd` readable | Schedule exponential restart backoff (`1/2/4/8/30 s`); traffic remains **held** | `"engine_exited:code=1"` |
| Four transparent listener sockets do not appear (or lack `SO_ACCEPTCONN` / `IP_TRANSPARENT`) within readiness deadline | Bounded `/proc/<pid>/fd` + `pidfd_getfd` + `getsockopt` poll ([`engine.md`](engine.md)) | Terminate candidate; remain `Inactive`, **held** (or roll back to prior live generation on reload) with backoff ([`engine.md`](engine.md)) | `"engine_not_ready:2/4 sockets"` |
| Verified listener cannot be extracted from engine (`pidfd_getfd` error) | `pidfd_getfd(2)` / `/proc/<pid>/fd` inspection | Terminate candidate and apply engine transaction recovery/backoff | `"engine_io_error"` / `"listener_take"` |
| `SOCKMAP` rejects listener registration | `BPF_MAP_UPDATE_ELEM` errno (rolling back earlier slots) | Same | `"listener_register:<slot>:<errno>"` |
| Policy withdrawal cannot yet clear every Flux-tagged rule or floor route | Post-withdraw `rtnl.observed()` verification | Keep `in_force = true` and `traffic = "held"`, emit `withdraw_pending`, and retry via `withdraw_timer` / `rtnetlink` until verified empty | `"withdraw_incomplete"` |

### Active Runtime

| Failure point | Detection | Action | Data-plane consequence |
|---|---|---|---|
| Engine process exits | `pidfd` readable | Restart with `1/2/4/8/30 s` backoff into a new generation. **Kernel rules, routes, floor, and `flux0` anchor remain untouched** ([`dataplane.md`](dataplane.md)) | Closed sockets leave `SOCKMAP` automatically. Until the next generation registers, admitted flows find no listener, drop, and increment `miss`: **held**. In-flight TCP SYN retries succeed once the new generation registers ([`contract.md`](contract.md)) |
| Single engine listener closes while process stays alive | Kernel removes closed socket from `SOCKMAP` ([`dataplane.md`](dataplane.md)); process `pidfd` stays silent | No automatic restart | Admitted flows of that family/protocol miss and increment `miss` while `state` remains `Active`; counter hints surface the condition. **Published residual**: Flux never restarts a live engine on counter heuristics |
| Engine event-loop livelock (process and listeners remain alive) | **Undetectable** ([`contract.md`](contract.md)) | None | Admitted flows stall until user reload/restart. **Published residual** |
| Network handover, address change, or default-route move | `rtnetlink` event | Re-read kernel facts and reconcile immediately ([`dataplane.md`](dataplane.md)); top-level `Active` state does not flap | Capture routes track the new uplink. Any address family without an uplink retains its `RTN_UNREACHABLE` floor |
| **`netd` restarts and flushes policy rules** | `rtnetlink` rule-deletion events | Reconcile immediately and restore Flux rules | Selected apps are briefly Direct between the external flush and reconciliation (published boundary in [`contract.md`](contract.md)) |
| External deletion of a Flux rule | `rtnetlink` rule-deletion event | Same immediate reconciliation | Same |
| External deletion of a Flux route | `rtnetlink` route-deletion event | Same immediate reconciliation | Deleted capture route falls through to the `RTN_UNREACHABLE` floor (no leak); deleted `throw` route temporarily captures that prefix until restored |
| **External deletion of `flux0`** (`ip link del flux0`) | `rtnetlink` link-deletion event / stale anchor ifindex | Open a fresh `flux0` TAP anchor and rewrite capture routes; `sk_lookup` link and `SOCKMAP` listeners remain intact | Kernel drops `dev flux0` capture routes with the deleted link, so the `RTN_UNREACHABLE` floor holds traffic until `flux0` is recreated |
| Unexpected Flux-tagged rule or route not in current plan | Observed in next netlink dump | Deleted by exact dumped selectors on next reconciliation | Active until swept; cannot capture into Flux unless routed via `flux0` |
| Foreign untagged rule or route at Flux priority or in tables `20260`/`20261` | Ignored by tag filter | **Left untouched** ([`dataplane.md`](dataplane.md)) | No action by Flux |
| Mid-reconciliation netlink write failure | Netlink ACK errno | Abort remaining writes (except capture-route errors), retain partial kernel state, and queue one full retry ([`control.md`](control.md)). **MUST NOT withdraw policy** | Every flow observes either prior or target disposition |
| Netlink event socket receive buffer overflow | `ENOBUFS` / `NLMSG_OVERRUN` | Full state dump and level-triggered reconciliation ([`control.md`](control.md)) | None |
| Incomplete `SOCK_DIAG` dump during capture withdrawal | Interrupted or erred `SOCK_DIAG` dump | Skip `SOCK_DESTROY` and proceed with rule/route withdrawal | Existing sockets time out or fail on next packet instead of immediate `ECONNABORTED`/RST; emits `sock_destroy_incomplete` |
| `SOCK_DESTROY` error after complete dump | Netlink ACK errno | Proceed with withdrawal | Same; emits `sock_destroy_failed:<error>` |
| `disable` switch `symlink_metadata` returns neither `Ok` nor `NotFound` | `EIO` / `EACCES` / filesystem error | Treat as `Presence::Unreadable` (not enabled): withdraw policy as when disabled and report unreadable switch ([`control.md`](control.md), [`interaction.md`](interaction.md)) | **Direct** (a user who disabled the module MUST NOT be held offline by a metadata error) |
| Non-root peer connects to `control.sock` | `SO_PEERCRED.uid != 0` | Close connection immediately | Client observes EOF |
| Control request exceeds `64 KiB` | Bounded socket read | Close connection immediately | Client observes EOF |

### Stop, Crash, and Uninstall

| Scenario | Behavior | Kernel / Disk Residue |
|---|---|---|
| `fluxd stop` | Withdraw policy (`SOCK_DESTROY` + delete all `RTPROT_FLUX` rules and routes), close `flux0`, drop BPF link/maps, `SIGTERM` engine → bounded deadline → `SIGKILL` → verify via `pidfd` → exit `0` | **None** (supervisor exits cleanly on `0`) |
| `fluxd stop` or `fluxd disable` when no daemon holds `run/daemon.lock` | CLI acquires lock confirmation and sweeps all `RTPROT_FLUX` rules and routes directly ([`control.md`](control.md)); refuses to touch kernel if an unresponsive daemon still holds `run/daemon.lock` | **None** (clears orphan fail-closed floor without reboot) |
| Toggle module off in root manager | Manager creates `/data/adb/modules/flux-rs/disable`; `inotify` wakes `fluxd`, which withdraws policy and stops engine while staying alive | **None** (no reboot required) |
| `fluxd disable` | Creates `/data/adb/modules/flux-rs/disable`, withdraws policy, and stops engine; daemon remains in event loop | **None** |
| `SIGTERM` / `SIGINT` to reactor | Same bounded graceful teardown as `fluxd stop` | **None** |
| `SIGKILL` to reactor | Kernel closes `flux0` (auto-deleting `RTN_LOCAL dev flux0` capture routes), detaches `sk_lookup` link/prog/maps, and sends `PDEATHSIG=SIGKILL` to `sing-box` | `RTPROT_FLUX` rules, `throw` routes, and `RTN_UNREACHABLE` floors remain: **selected traffic has no route (fail-closed) while unselected apps stay Direct** ([`dataplane.md`](dataplane.md)) |
| Supervisor restarts crashed reactor (`1/2/4/8/30 s` backoff) | First cold-start reconciliation discovers `RTPROT_FLUX` leftovers by tag and converges to target state (or withdraws everything if `disable` is present) ([`control.md`](control.md)) | **None** |
| Module install or upgrade over a killed daemon | Installer holds daemon lock and sweeps `RTPROT_FLUX` rules/routes before seeding ([`engine.md`](engine.md)); cleanup errors warn without aborting flash | **None** |
| Supervisor receives `SIGKILL` while reactor lives | Reactor continues serving traffic and holding `run/daemon.lock` unsupervised; duplicate `fluxd daemon` invocations exit `3` | **None** |
| Device reboot | All kernel rules, routes, TAP devices, and BPF objects are ephemeral | **None** |
| Module uninstall (`uninstall.sh`) | Removes `/data/adb/service.d/flux-rs.sh`, requests best-effort `fluxd stop`, and deletes `/data/adb/flux-rs` so credentials never linger on disk; **script itself never flushes netfilter or routing tables** | **None** once `stop` completes or device reboots |

**Table-wide honesty invariant**: `status` MUST NOT claim kernel cleanup unless a fresh netlink dump of `RTPROT_FLUX` objects and absence of `flux0` prove the kernel empty. While any tagged rule or floor route remains, `withdraw_pending` keeps `traffic = "held"` and surfaces `"withdraw_incomplete"`.

---

## `status` Output and Error Codes

`status` is Flux's primary diagnostic surface and MUST suffice to answer why traffic is proxied, held, or direct without requiring periodic background logs or external telemetry.

### Field Specification

```jsonc
{
  "ok": true,
  "version": "1.0.0",                // Workspace manifest version
  "state": "Disabled" | "Inactive" | "Active",
  "traffic": "proxied" | "held" | "direct",   // Effective disposition for selected flows right now
  "generation": 7,
  "backoff_seconds": 0,               // Seconds until next crash-recovery attempt; 0 when disarmed
  "root_manager": {                   // Captured by service.sh at boot
    "name": "kernelsu", "version": "…", "runtime_mode": "lkm"
  },
  "engine": {                         // Tagged enum: {"state":"stopped"} when no child is running
    "state": "running", "pid": 1234,
    "sockets_verified": 4             // 4 when all transparent listeners are verified and registered
  },
  "policy": {
    "selection": {                    // Deduplicated app count + multi-user UID slots
      "mode": "blacklist", "excluded_apps": 0, "uid_slots": 19998
      // or: { "mode": "whitelist", "matched_apps": 17, "uid_slots": 34 }
    },
    "cidr_mode": "blacklist",
    "uid_ranges": 2,                  // Canonical UID ranges installed at priority 8990
    "cidrs_v4": 3, "cidrs_v6": 1,     // User-configured prefixes (reserved set excluded)
    "self_addresses": 11              // Local device addresses loaded into self-address BPF maps
  },
  "ssid": {                           // Null when [ssid] list is empty
    "connected": true,                // Station interface associated; null when nl80211 is unreadable
    "paused": false,                  // True when [ssid] is holding Flux Inactive
    "matched_entry": null             // 1-based index in expanded [ssid] list causing pause (never the SSID string)
  },
  "network": { "wifi": true, "cellular": true },
  "uplinks": [                        // Kernel uid-0 route answer per family; read-only observation
    { "family": "ipv4", "ifindex": 22, "name": "wlan0", "class": "wifi", "admitted": true },
    { "family": "ipv6", "ifindex": 22, "name": "wlan0", "class": "wifi", "admitted": true }
  ],
  "counters": {                       // Per-CPU sk_lookup counters summed across CPUs (lookups, not bytes)
    "steered": { "tcp4": 41, "udp4": 96, "tcp6": 12, "udp6": 30 },
    "miss":    { "tcp4": 0,  "udp4": 0,  "tcp6": 0,  "udp6": 0 },
    "error":   { "tcp4": 0,  "udp4": 0,  "tcp6": 0,  "udp6": 0 }
  },
  "warnings": [ /* Mandatory warnings below */ ],
  "hints":    [ /* Counter hints below */ ],
  "last_error": null
}
```

**`traffic` reports what `state` alone cannot** — the live disposition of a flow selected by `[apps]` and `[cidr]`, derived rather than stored:

| `traffic` | Condition | Application behavior |
|---|---|---|
| `direct` | No policy is in force (`Disabled`, `[ssid]` pause, or pre-arm capability/unconfigured bootstrap gate), OR `uid_slots == 0`, OR `!uplinks.is_empty()` and every present uplink has `admitted: false` under `[network]` | Native Android routing; Flux is not on the path |
| `proxied` | Policy with `uid_slots > 0` is in force, `state == "Active"`, and at least one present uplink has `admitted: true` | Traffic enters `sing-box` |
| `held` | Policy with `uid_slots > 0` is in force and either `state != "Active"` or `uplinks` is empty (e.g. airplane mode, where zero `RTN_LOCAL` capture routes exist and the `RTN_UNREACHABLE` floors answer) | Immediate host/network unreachable or connection timeout; packets never leak direct ([`contract.md`](contract.md)) |

An address family absent from `uplinks` has no uid-0 default route, so it receives no `RTN_LOCAL` capture route and is answered by its `RTN_UNREACHABLE` floor even while the other family is `proxied`. A row with `admitted: false` indicates an active default network excluded by `[network]`, leaving that family direct. **Uplink source IP addresses MUST NOT be emitted in `status`.**

There is no `abi_magic` and no global `sysctl` object: Flux loads no kernel module and mutates no global routing or forwarding sysctl (setting `addr_gen_mode` only on its own `flux0` anchor; see [`dataplane.md`](dataplane.md)).

When `/data/adb/modules/flux-rs/disable` appears, `state` MAY briefly report `Inactive` while engine termination or kernel withdrawal finishes, transitioning to `Disabled` once teardown is verified complete.

`module.prop` `description=` is a single-line projection of this authoritative snapshot; error lines append `(apps offline)` if and only if `traffic == "held"` ([`interaction.md`](interaction.md)).

### Error Code Naming Rules

`last_error` MUST be `null` or a stable `snake_case` identifier optionally suffixed with `:<detail_token>`. Free-form prose belongs in `warnings`, never in `last_error`. Valid error tokens are strictly those defined in the Failure Matrix above; adding a new token MUST update the Failure Matrix simultaneously.

| Prefix class | Semantics | Examples |
|---|---|---|
| `unsupported_*`, `*_denied`, `*_unavailable`, `netns_mismatch` | Non-retryable host capability or SELinux/namespace restriction | `unsupported_page_size:16384`, `bpf_denied` |
| `<operation>:<errno>` | Kernel syscall or netlink failure (potentially retryable) | `route_put:ENOBUFS`, `steer_load:EACCES` |
| `*_invalid`, `*_missing`, `*_unreadable`, `*_too_large` | Authority file or binary validation error | `flux_config_invalid`, `engine_config_missing` |

### Mandatory Warnings

| Condition | Warning string |
|---|---|
| Selected package declares `BIND_VPN_SERVICE` (best-effort manifest scan) | `"0:com.foo declares BIND_VPN_SERVICE; its outer socket will be captured"` |
| Selected UID is shared by sibling packages | `"uid 10231 also covers: com.bar, com.baz"` |
| `sing-box.json` lacks port-53 DNS interception | `"no hijack-dns rule in route.rules; port 53 queries may not be intercepted"` ([`contract.md`](contract.md)) |
| Android Private DNS is enabled (`hostname` or `opportunistic` active) | `"system private DNS is on; name resolution bypasses Flux"` ([`contract.md`](contract.md)) |
| `sing-box.json` sets outbound `routing_mark` or `bind_interface` | `"user-set outbound routing_mark/bind_interface: Android network consequences are yours"` |
| One or more outbounds set `tls.insecure = true` | `"insecure_tls:<count> outbound(s) have tls.insecure = true (TLS certificate verification disabled)"` |
| Active default uplink belongs to a class disabled in `[network]` | `"network_off: the ipv4 default network is cellular and [network] cellular is false; selected apps are not proxied there"` |
| Configured package in `[apps]` is not installed | `"app_not_installed:<pkg> (<selector> is not installed)"` |
| Isolated `CLONE_NEWNET` capability probe denied, falling back to unattached checks | `"probe_unshare_denied: isolated netns capability probe was denied; fell back to unattached checks"` ([`dataplane.md`](dataplane.md)) |
| `[network]` sets both `wifi` and `cellular` to `false` | `"capture_all_off: [network] wifi and cellular are both false; selected apps are never proxied"` |
| `[cidr]` is a `whitelist` with zero entries | `"cidr_whitelist_empty: [cidr] mode is whitelist with no entries; traffic is direct while port 53 DNS is still routed to the engine"` |
| `[cidr]` blacklist omits private ranges and `sing-box.json` has no `ip_is_private` rule | `"private_follows_final: private address space is not listed as direct in [cidr] and sing-box.json has no ip_is_private rule; a selected app's local-network traffic follows the engine's final outbound"` ([`control.md`](control.md)) |
| Live TCP or connected UDP sockets reset on capture withdrawal | `"sock_destroy: destroyed=2 gone=0"` |
| `SOCK_DIAG` dump incomplete during capture withdrawal | `"sock_destroy_incomplete: live flows leaving the proxy were not all reset"` |
| `SOCK_DESTROY` failed after complete dump | `"sock_destroy_failed:<error>"` |
| Kernel withdrawal still has Flux-tagged rules or floor routes pending | `"withdraw_pending: kernel rules or floor routes could not be cleared yet; retrying"` |
| `[ssid]` is non-empty but `nl80211` is unavailable or unreadable | `"ssid_unreadable: Wi-Fi state cannot be read; the [ssid] list is not applied"` ([`control.md`](control.md) — activation is not blocked) |
| `[ssid]` is holding Flux paused on the current Wi-Fi network | `"ssid_paused: the connected Wi-Fi network is excluded by [ssid]; Flux resumes when it changes"` |
| `fluxd check` executed as non-root | `"kernel_unchecked: the data plane can only be probed as root"` |

### Counter Hints

Counter hints translate kernel `sk_lookup` counter classes directly into one sentence per observed class without multi-counter heuristic guessing:

| Counter condition (current-generation delta) | Hint sentence |
|---|---|
| Any `miss > 0` | `"admitted flows found no engine listener and were dropped; the engine was restarting or had just exited"` |
| Any `error > 0` | `"the kernel refused to hand admitted flows to the engine; another sk_lookup program may have chosen first"` |
| All generation-delta counters are `0` and `traffic == "proxied"` | `"no selected traffic observed; verify the app list resolves to the UIDs you expect"` |

`steered > 0` MUST NOT suppress `miss` or `error` hints when both occurred within the current generation. The zero-traffic hint MUST NOT be emitted when any generation-delta counter is non-zero or when `traffic != "proxied"` (e.g. empty `uplinks`, excluded `[network]`, or `uid_slots == 0`). `Response.counters` reports cumulative kernel totals since the steering BPF maps were created, whereas `hints` evaluates `counters.saturating_sub(counter_baseline)` relative to the baseline captured when the active generation committed, preventing historical misses from sticking after recovery.

Flows rejected by the `RTN_UNREACHABLE` floor never reach `lo` or `sk_lookup`, so they increment no BPF counter and return an immediate routing error to the socket caller.
