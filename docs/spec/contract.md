# Product Contract

> **Normative specification.** Where code and this document disagree, the code is wrong. Where this document and [`../philosophy.md`](../philosophy.md) or [`../engineering.md`](../engineering.md) disagree, those documents govern.

The normative contract lives across six unnumbered, in-place topic files under `docs/spec/`:
`contract.md`, [`dataplane.md`](dataplane.md), [`engine.md`](engine.md), [`control.md`](control.md), [`interaction.md`](interaction.md), and [`failures.md`](failures.md). Settled decisions and rejected routes live in [`../decisions.md`](../decisions.md); open release gates live in [`../roadmap.md`](../roadmap.md).

- **Data plane:** admission is a policy route, delivery is the kernel's loopback (`lo`), and one `sk_lookup` eBPF program assigns each admitted flow to the engine's transparent listener. Flux ships no kernel module, attaches no netfilter or TC hook, and executes no code on packets of established TCP flows.
- **Product invariant:** while a policy is in force, every flow it assigns to the proxy is proxied or does not leave the device. Direct routing is produced only by configuration or absence of an active policy, never by a runtime failure.

**Conventions.** **MUST**, **MUST NOT**, and **SHOULD** follow RFC 2119. Evidence tags are **Verified** (checked against first-party kernel/AOSP source or config), **Measured** (observed on real hardware or a real kernel; baseline device record at [`../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`](../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt)), and **Inferred** (derived from named premises). Unversioned kernel citations refer to `android13-5.15` (`5.15.202`).

## Identity

| Item | Contract |
|---|---|
| Product / module id | `Flux-rs` / `flux-rs` (installed at `/data/adb/modules/flux-rs`) |
| Version | Derived solely from the workspace `Cargo.toml` (see [`engine.md`](engine.md)); never restated literally in specs |
| State root | `/data/adb/flux-rs`, `root:root`, mode `0700` |
| Target ABI / API | `arm64-v8a` / `aarch64-linux-android`, API 31 (compile target, not a runtime gate) |
| Kernel baseline | Linux `5.15` (devices shipping Android 13+). Runtime admission **MUST** test real kernel operations; version-string gating is forbidden |
| Base page size | 4 KiB and 16 KiB: both `fluxd` and `bin/sing-box` **MUST** have `PT_LOAD` alignment `>= 0x4000` and `(p_offset % 0x4000) == (p_vaddr % 0x4000)` congruence at packaging time, checked dynamically against `sysconf(_SC_PAGESIZE)` at runtime |
| Root managers | One shared module envelope for Magisk, KernelSU, and APatch |
| Engine | Zero-patch trimmed official `sing-box` compiled from the upstream commit tarball using only official build tags and linker flags (see [`engine.md`](engine.md)) |
| License | `GPL-3.0-only` for Flux-rs code; third-party dependencies retain their own licenses |
| Kernel interface | Stock UAPI only: rtnetlink, `bpf(2)`, TUN/TAP, `pidfd_getfd`, `NETLINK_SOCK_DIAG`, `nl80211`. No KMI dependency or private kernel ABI |

## Core Requirements

1. Resolve `packageName` (all active Android users) and `userId:packageName` (one user) to canonical disjoint UID ranges via range subtraction, reporting shared-UID merges.
2. Capture IPv4/IPv6 TCP client flows initiated by a selected UID and IPv4/IPv6 UDP datagrams sent by that UID via output route lookup without rewriting, copying, or re-injecting packets. Reset live TCP and connected UDP flows losing capture before withdrawing capture (see [`dataplane.md`](dataplane.md)).
3. Never capture reserved destinations or the device's own addresses; apply `[cidr]` in the direction `cidr.mode` specifies. Private address space is user policy, not reserved. Resolve no domain names in `fluxd`.
4. Capture a selected app's plaintext DNS (including system-resolver queries sent on its behalf) regardless of whether the resolver is private or listed direct, while leaving unselected apps' DNS untouched.
5. Preserve original L3/L4 headers end to end into the `sing-box` TProxy inbounds.
6. Supervise engine `check`, start, candidate switch, exit, and crash recovery.
7. Drive all state transitions from `rtnetlink`, `inotify`, `pidfd`, `signalfd`, the control socket, and `timerfd`. Periodic polling is forbidden (see [`control.md`](control.md) for the bounded one-shot SSID retry timer).
8. Enforce the cold-start capability/bootstrap gate and armed fail-closed semantics: remain Direct before arming when `config/sing-box.json` is absent (clean `Inactive`, `last_error: null`), or when the device is incapable or configuration is invalid (fail-loud Direct with concrete error). Once capable and a valid `config/sing-box.json` passes `sing-box check`, arm policy **before** spawning `sing-box run`, and keep it in force until disabled, stopped, or paused by `[ssid]`.
9. Package a single reproducible module ZIP matching the 16-entry allowlist (see [`engine.md`](engine.md)).
10. Validate user-owned `config/sing-box.json`, inject the two TProxy inbounds and implicit default cache path in memory, and deliver effective JSON exclusively via a sealed anonymous `memfd` — never modifying user files or writing effective JSON to disk.

## Non-Goals

Permanently out of scope: hotspot/tethering forwarded traffic (Android's IPv6 tether offload in `aosp-Connectivity/bpf/progs/offload.c:64-247` redirects established IPv6 TCP and all UDP on TC ingress before routing; `[network] hotspot` **MUST** fail parsing); LAN ingress and bridging; inbound TCP server proxying; ICMP, ICMPv6, ESP, and any transport other than TCP and UDP; VPN TUN nesting, takeover, or bypass; gateway, side-router, container, or multi-netns deployments; kernel modules (`.ko`); `nftables`, `iptables`, netfilter hooks, TPROXY-mark backends, or runtime backend selectors; TC or XDP programs; TUN backends or userspace TCP/IP stacks; any cgroup BPF attach (including child `SETSOCKOPT` and `POST_BIND`); domain, DNS, SNI, rule-set, or node logic inside eBPF; multiple proxy cores or plugins; a Flux-built WebUI or Clash proxy layer; online-learning or traffic-statistics policy; recovery-mode installation; 32-bit, x86, or riscv targets; built-in subscription fetching, URI/provider parsing, node refinement, or template empty-group filling; Go source patches on `sing-box`; broad SELinux policy patches; replacing AOSP BPF programs or flushing system qdiscs/rules; legacy migration/compatibility frameworks; anti-detection stealth against adversarial apps.

## Per-App DNS and Engine-Layer Precision

### System-Resolver Attribution (`fchown`)

**Verified** against AOSP `DnsResolver` and Linux `5.15.202`: `DnsProxyListener` reads the requester's peer UID, `res_send.cpp:789,1092` selects `statp->enforce_dns_uid ? AID_DNS : statp->uid`, and `resolv_tag_socket()` (`resolv_private.h:245-256`) calls `fchown(sock, uid, -1)` (likewise `getaddrinfo.cpp:1330` for `uid > 0 && uid != NET_CONTEXT_INVALID_UID`). Linux updates `sk->sk_uid` in `sockfs_setattr()` on `ATTR_UID` (`net/socket.c:591-605`, commit `86741ec25462`), and output route lookups copy `sk->sk_uid` into `flowi_uid` (`net/core/fib_rules.c:280-281`, `net/ipv4/udp.c:1242`, `net/ipv6/udp.c:1476`, `include/net/route.h:303`, `net/ipv6/tcp_ipv6.c:277`). By contrast, `iptables -m owner` reads `file->f_cred->fsuid` and cannot see `fchown`.

| DNS sender | `flowi_uid` | Captured |
|---|---|---|
| Selected app's own socket (direct `:53`, Cronet) | app UID | yes |
| Selected app via `getaddrinfo()` (plaintext UDP/TCP `:53`) | app UID (via `fchown`) | yes |
| Unselected app | app UID (unmatched) | no |
| System Private DNS (DoT/DoH) | `AID_DNS` (`1051`) | no |
| `sing-box` upstream DNS | `0` (root) | no |
| Any query to a link-local or loopback resolver | — | no |

### Residual DNS Boundaries

All five boundaries below **MUST** be stated plainly in user-facing documentation:

1. **Private DNS (DoT/DoH):** AOSP tags encrypted DNS sockets with `AID_DNS` (`1051`; `DnsTlsSocket.cpp:82`, `DnsTlsTransport.cpp:107`, `PrivateDnsConfiguration.cpp:593`) on shared `:853`/`:443` connections. Flux **MUST NOT** modify `private_dns_mode`. Instead, `flux_core::android` parses `/data/system/users/0/settings_global.xml` without Binder — supporting Android 12+ `ABX\0` binary XML (including Android 14–16 trailing top-level sibling `<namespaceHashes>` after `</settings>`) and plain-text XML fallback. An omitted `private_dns_mode` row resolves to `DefaultOpportunistic` (Android 9+ default); malformed or unreadable files degrade silently. Whenever not `off`, `status` and `check` **MUST** emit the warning `"system private DNS is on; name resolution bypasses Flux"`.
2. **`enforce_dns_uid`:** when an OEM or network sets `ResolverOptionsParcel.enforce_dns_uid`, plaintext DNS uses `AID_DNS` and is silently uncaptured. Flux cannot detect this per packet; domain rules stop matching system-resolver lookups while data flows remain proxied.
3. **mDNS:** `224.0.0.251:5353` and `[FF02::FB]:5353` lie inside reserved multicast (`224.0.0.0/4`, `ff00::/8`) and stay Direct.
4. **Link-local and loopback resolvers:** destinations such as `fe80::1%wlan0` and `127.0.0.53` are reserved and stay Direct. Private RFC 1918 and ULA resolvers (e.g., `192.168.1.1:53`) are **not** in this boundary; port-53 rules route them to lookup table `20261` and into the engine.
5. **Local-only hostnames:** because port-53 queries from selected apps bypass `[cidr]` via table `20261`, names known only to the LAN resolver (router, NAS) go to `sing-box` DNS and resolve only if the user adds explicit `dns.rules` forwarding in `config/sing-box.json`.

### Engine `:53` Handling and `package_name` Rules

Flux **MUST NOT** auto-inject `route.rules` into `config/sing-box.json`. However, `etc/sing-box.example.json` **MUST** include `{"action": "sniff"}` and a `hijack-dns` rule matching `port: 53` or `protocol: dns`, and `fluxd check` **MUST** warn (not reject) when a user config lacks `:53` handling (see [`failures.md`](failures.md)).

Because source IP and port are never rewritten, standalone Android `sing-box` resolves `idiag_uid` (`sock_i_uid(sk)`, which reflects `fchown`) via `NETLINK_SOCK_DIAG` and `/data/system/packages.xml` (**Verified**, `route/network.go:175-192`, `common/process/searcher_android.go`). Users may write `package_name` and `process_name` rules in `route.rules` and `dns.rules`; Flux decides only **whether** to capture and **MUST NOT** inject package rules.

## Selection Identity, Destination Lists, and Capacities

- **UID mapping:** bare `packageName` matches every active Android user (`0`, Work Profile `10`, Private Space `11+`, Dual Apps `95`/`999`, discovered via `/data/user_de/` and `/data/system/users/<id>.xml` without Binder; see [`control.md`](control.md)); `userId:packageName` matches only that user. Kernel identity is `UID = userId * 100000 + appId`.
- **Root and platform UIDs:** `appId` `0` **MUST** be rejected. Other UIDs outside `[10000, 19999]` (e.g., `android` `1000`, `com.android.shell` `2000`) are permitted with a warning in `check` and `status` naming the impact.
- **Blacklist subtraction:** for each active user `u`, `blacklist` mode starts from `[u * 100000 + 10000 ..= u * 100000 + 19999]` and subtracts excluded UIDs. Platform UIDs are never swept in, and newly installed apps are covered immediately without rule churn.
- **Missing packages (mode-asymmetric):** missing packages emit `app_not_installed:<pkg>` and remain non-fatal in `blacklist` mode and when at least one `whitelist` entry resolves. A non-empty `whitelist` resolving to zero installed UIDs **MUST** be rejected with `selector_empty_after_resolve`.
- **Identity limits:** shared UIDs capture every sharing package; `check` and `status` **MUST** list all sharing packages. Isolated (`90000+`), SDK sandbox, and temporary child UIDs are not automatically included. Traffic sent by system services on an app's behalf (`DownloadManager`, `MediaProvider`, Binder-passed sockets) carries the sender's UID and is not captured (plaintext DNS is the sole exception via `fchown`). Selecting a VPN provider captures its outer socket; `check` and `status` warn where detectable.
- **Destination lists (`[cidr]`):** stored as routes in the kernel FIB (longest-prefix match) solely to avoid useless userspace round trips. Two boundaries **MUST** be documented: (1) destination IP only, never domain; (2) evaluated **before** `sing-box` and final — a direct IP is never sent to `sing-box` even if a `sing-box` rule would proxy it (except port-53 lookups, which use table `20261`).

Capacities below are enforced strictly; exceeding any ceiling **MUST** reject the candidate (never truncate):

| Object | Constant | Capacity | Notes |
|---|---|---:|---|
| Config app entries / canonical UID ranges | `MAX_UID_RANGES` (`flux-core/src/admission.rs`) | `1024` | Worst case `1030` rules/family under `R + 6` `FR_ACT_GOTO` |
| User destination prefixes | `MAX_CIDRS` (`flux-core/src/admission.rs`) | `65 536` / family | Compressed by weighted 2-color ORTC before emission |
| Self addresses | `SELF_CAPACITY` (`flux-core/src/steer.rs`) | `1024` / family | Overflow fails sync with `self_addresses:E2BIG` |

## Trust Boundary

Trusted: device root, the root manager, `/data/adb/modules/flux-rs`, the local administrator, and `config/sing-box.json` (treated as code-level configuration; `sing-box check` validates syntax/schema, not sandboxing). A second hostile root is **not** defended against.

An unprivileged local process **cannot** receive a captured flow: `flux_steer` selects only sockets inserted into `flux_listeners` by root, and an empty slot returns `SK_DROP` rather than falling through to ordinary listener tables. An unprivileged process can only bind an unused listener port while no engine holds it (DoS reported in `status`, never traffic diversion).

## Data Path and Failure Semantics

### Packet Path

```text
selected app: connect() / sendmsg()
 └─(1) output route lookup (pref 8990..=8996, tables 20261/20260; see dataplane.md)
        8990 uidrange ∋ sk_uid -> goto 8992 | 8991 from all -> goto 8996
        8992/8993 tcp|udp dport 53 -> 20261 | 8994/8995 tcp|udp -> 20260 | 8996 nop
        throw       -> -EAGAIN, continue to Android netd rules (10000+) -> Direct
        local       -> dev flux0 src <uplink> metric 1 -> lo, RTCF_LOCAL / RTF_LOCAL
        unreachable -> metric 2 -> -EHOSTUNREACH (answers when local route absent)
 └─(2) lo: loopback_xmit preserves dst, headers, and GSO state (no re-route on RX)
 └─(3) RX socket lookup (TCP SYN after ehash miss; UDP after connected-socket miss)
        flux_steer (sk_lookup): dst ∉ self ∧ src ∈ self -> flux_listeners[slot]
        empty slot or bpf_sk_assign failure -> SK_DROP (counted as miss / error)
 └─(4) sing-box TProxy inbound (flux-in-v4 / flux-in-v6)
        TCP dst = accepted socket LocalAddr(); UDP dst = IP(V6)_RECVORIGDSTADDR cmsg
 └─(5) sing-box outbound (uid 0, unselected) -> native Android routing
```

**Verified** (`5.15.202`): `FR_ACT_GOTO` jumps to `rule->target` (`net/core/fib_rules.c:308-323`), `FR_ACT_NOP` advances (`:305-306`), `throw` returns `-EAGAIN` (`:329`), `unreachable` returns `-EHOSTUNREACH` (`net/ipv4/fib_semantics.c:126-129`); `local` assigns `prefsrc` and routes via `lo` with `RTCF_LOCAL`/`RTF_LOCAL` (`net/ipv4/route.c:2812-2830`, `net/ipv6/route.c:1010-1014`); `loopback_xmit` preserves `dst` (`drivers/net/loopback.c:83`); `sk_lookup` runs before the listener hash and after TCP ehash / UDP exact connected-socket lookup (`include/net/inet_hashtables.h:357`, `net/ipv4/udp.c:517-522`, `net/ipv6/udp.c:263-268`).

### Armed Policy Outcomes

Once cold-start prerequisites pass (initial netns, capable kernel/SELinux via isolated probe, valid `flux.toml` and `packages.list`, page-size-compatible `bin/sing-box`, and valid `config/sing-box.json` passing `sing-box check`) with switch on and no `[ssid]` pause, policy enters force **before** spawning `sing-box run` and stays in force across crashes, reloads, bad edits, and `SIGKILL` until switch-off, `stop`, or `[ssid]` pause:

| Flow classification | Outcome |
|---|---|
| Direct (unselected UID, non-TCP/UDP, reserved/self/user-direct, `[network]` class off) | **Direct** — Android's native route |
| Proxied, engine generation committed | **Proxied** |
| Proxied, no generation committed (starting, switching, crashed, rejected candidate) | **Held** — `SK_DROP` (counted as `miss`); never Direct or delivered to a bystander |
| Proxied, no `local` route (daemon dead, anchor unavailable, family has no uplink) | **No route** — `EHOSTUNREACH` from the `unreachable` floor |
| Proxied, engine listener open, event loop wedged | Undetectable (no heartbeat); new flows stall |

User-facing docs **MUST NOT** claim failures fall back to Direct or cannot break connectivity. The accurate statement is: **a selected app is proxied or offline, and `status` says which.**

### Direct, Held, and No-Route Cases

- **No policy in force (nothing in kernel, all Direct):** switch present/unreadable, `stop`, or `[ssid]` pause; before `late_start`; cold-start gate unmet (clean unconfigured `Inactive` with `last_error: null` when `config/sing-box.json` is absent, or fail-loud error token otherwise); foreign netns.
- **Transient Direct windows (published):** (1) `netd` restart flushes all rules with priority `> 0` (`RouteController.cpp:1253-1258`) until the deletion event triggers reconciliation; (2) a kernel-refused write during initial arming leaves unwritten UIDs Direct until retried.
- **Held (`SK_DROP`):** prevents fallback to any bystander wildcard socket bound to the destination port. On IPv4, `SYN` is silently dropped (non-transparent sockets cannot transmit from foreign addresses absent from the `local` table, `net/ipv4/devinet.c:150-168`), so app retransmits connect if the next generation commits in time; on IPv6, `SYN` is refused.
- **No route:** `unreachable` (metric 2) answers immediately with `EHOSTUNREACH`. Between an uplink address vanishing and reconciliation rewriting the `local` route, the kernel fails connects with `ENETUNREACH` (`net/ipv4/route.c:2729-2733`).
- **Lifting a hold:** committing an engine generation turns **Held** into **Proxied**. After daemon death, supervisor restart reconciles; without a supervisor, `fluxd stop`, `fluxd disable`, package install, or reboot removes the tagged floor.

### Published Structural Boundaries

1. **Device-originated only:** forwarded hotspot traffic has no originating socket UID and is bypassed by Android's IPv6 tether offload (`[network] hotspot` is a parse error).
2. **Explicit `oif` (`SO_BINDTODEVICE`, `IP_PKTINFO` / `IPV6_PKTINFO`):** unprivileged since Linux 5.7 (`c427bfec18f2`) and always unprivileged for `*_PKTINFO`. Setting `oif != 0` bypasses **both** `RTN_LOCAL dev flux0` and the `RTN_UNREACHABLE` floor (**Measured** Linux `6.18` `veth`, 2026-12-16): IPv6 fails `RT6_LOOKUP_F_IFACE` and falls through (`-EAGAIN`) to the uplink table; IPv4 `ip_route_output_key_hash_rcu` overrides FIB errors (including `unreachable`/`prohibit`/`blackhole`) with an on-link route out `oif` (escaping directly on `NOARP` cellular `rmnet_data*`/`ccmni*`/`v4-*`, emitting ARP on Ethernet/Wi-Fi).
3. **Post-close TCP `TIME_WAIT` bare `ACK`/`RST`:** `inet_timewait_sock` has no `tw_uid`; late `ACK`/`RST` replies use the per-netns control socket (`UID 0`) and bypass `uidrange`, sending a 0-byte bare packet (no payload, `SYN`, or SNI) onto the uplink (**Measured** SM-S9180 `rmnet_data0` IPv6, 2026-12-16). FakeIP hides the remote IP; literal-IP flows expose `dst:dport`.
4. **`RTM_NEWADDR` arrival race:** briefly between kernel address assignment and insertion into `flux_self4`/`flux_self6`, a flow from the brand-new address is unrecognized by `flux_steer`.
5. **Wedged engine event loop:** undetectable without periodic probes (forbidden). Dead engines automatically vacate `SOCKMAP` slots.
6. **Per-app data usage:** proxied uplink bytes are charged to `UID 0` on the uplink interface; `(app UID, lo)` and interface-less `TrafficStats` record the loopback leg.
7. **`[network]` scope and QoS/DSCP:** `[network]` inspects each family's **default** network only; `[interfaces]` and `[capture]` **MUST** fail parsing. Physical-interface DSCP (`dscpPolicy`) and vendor QoS see only the engine's root socket.
8. **Netfilter and Android cgroup firewall on `lo`:** captured flows traverse `OUTPUT`/`INPUT` and hold a conntrack entry on `lo` (separate from the engine's outbound). Android's cgroup owner firewall still applies on `lo`, except `BACKGROUND_MATCH` is exempted (`netd.c:476`).
9. **Android 18 (`27Q2`) loopback access check (reconsideration trigger):** `netd` egress inspects new loopback flows (`android17-qpr2-release/bpf/progs/netd.c:642-653,806-807,1023-1028`). **Measured** `loopback_permission_enabled_map[0] == false` on Android 16 (SM-S9180); each new flow runs `sk_lookup` twice. Flipping this flag to `true` in Android 18 (`27Q2`) will drop `lo` TCP `SYN`/`SYN-ACK` and UDP for SDK-`27Q2+` apps lacking `USE_LOOPBACK_INTERFACE` and cross-profile loopback traffic across all `lo`-based TProxy architectures (cross-netns `SOCKMAP` is falsified because `SYN-ACK` belongs to the child netns ehash). This flip is the explicit reconsideration trigger ([`../decisions.md`](../decisions.md), [`../roadmap.md`](../roadmap.md)).
10. **Inbound connections from proxied destinations:** a selected app's reply is routed by destination into `local` and fails when the peer lies in a proxied prefix (why private space defaults direct).
11. **Coarse hold & killed-daemon reset:** while held, destinations handed to the engine are held even if `sing-box` would route them `DIRECT`. A `SIGKILL`ed daemon cannot run `SOCK_DESTROY`; the engine dies via `PR_SET_PDEATHSIG` and the floor blocks new flows.
12. **App detectability:** eliminates `TRANSPORT_VPN`, `ProxyInfo`, NAT rewriting, and `NetworkInterface.getNetworkInterfaces()` listing (zero-address `flux0`), but does **not** hide from `SIOCGIFINDEX("flux0")`, `TCP_INFO` (`pmtu=65535/65536`, local microsecond `tcpi_rtt`), FakeIP ranges, exit IP/ASN, or root checks.

### Unselected Traffic Cost

Unselected traffic incurs **zero per-packet cost** and two per-lookup costs: (1) at most `R + 1` rule evaluations per route lookup at `8990..=8991` (`5.4–7.4 ns`/rule, **Measured** SM-S9180); (2) one `flux_steer` run on listener lookups only (TCP `SYN`, unconnected UDP), exiting `SK_PASS` after an inline loopback/link-local check or at most one hash lookup.

### Self-Capture Invariant

Self-capture is structurally unconstructible because policy is an allowlist: `appId` `0` **MUST NEVER** appear in any emitted UID range, and `sing-box` **MUST** run as `UID 0`. Socketless lookups carry `UID 0` (fail-safe non-capture); engine upstream connections and DNS carry `UID 0`; replies to apps hit priority-0 `local` table and carry `UID 0`; and `flux_steer` claims only `dst ∉ self ∧ src ∈ self`.

### Loopback Delivery Properties

| Property | Behavior on `lo` |
|---|---|
| TCP GSO / checksums | 64 KiB superframes cross intact (`NETIF_F_GSO_SOFTWARE`); checksums skipped (`NETIF_F_HW_CSUM`, `NETIF_F_RXCSUM`) |
| UDP `UDP_SEGMENT` | Delivered as individual datagrams (**Measured** SM-S9180) |
| Original destination / source | TCP `LocalAddr()`, UDP `ORIGDSTADDR` cmsg; source = route `prefsrc` unless bound |
| `TIME_WAIT` `SYN` recycling | Recycled through the same lookup (**Measured** SM-S9180) |
| Unconnected UDP write-back socket | Does not pre-empt `sk_lookup` (**Verified** `net/ipv4/udp.c:517-522`) |
| IP fragments | Reassembled before socket lookup (**Measured** Linux `6.18`, IPv4 & IPv6) |
| Empty slot | IPv4 `SYN` dropped; IPv6 `SYN` refused |

## Android Platform Facts

- **`netd`, fwmark, and RPDB:** `netd` packs netId and permission bits into the 32-bit fwmark and installs rules at priorities `10000–32000` (`RouteController.h:34-85`; explicit-network rules at `16000`). Flux **MUST NOT** read/write fwmark, invent a private mark, touch `netd` rules, or assume `main` is the active table. Flux installs at `8990..=8996` and queries routing as `UID 0`. `netd` flushes all priority `> 0` rules on restart; Flux reconciles them back upon rule-delete events.
- **Root cgroup `SOCK_ADDR`:** observed empty in a snapshot, but coexistence with dynamic `flags=0` AOSP attachments cannot be guaranteed. Flux **MUST NOT** attach any cgroup BPF program or move apps/engine between cgroups.
- **CLAT464:** selected IPv4 flows match Flux before `v4-*` (no translation); engine IPv4 outbound egresses via `v4-*` natively. `v4-<base>` inherits `<base>`'s uplink class.
- **VPN / TUN:** Flux precedes `netd`'s VPN rules and does not compose with system VPNs; remove an app from `[apps]` to let it use a VPN. `flux0` is unaddressed and ignored by `netd`.
- **Explicit networks & captive portals:** `android_setsocknetwork()` fwmarks sit below Flux's rules (`16000`), so `sing-box` dials from the default root network and does not inherit the app's netId (`network_strategy` is unavailable in the bare CLI; `SO_BINDTODEVICE` bypasses entirely). `Active` means local capture is armed, **not** that the Internet or proxy is reachable. `module/flux.toml` ships with `list = []` and documents `com.google.android.captiveportallogin` and `com.android.captiveportallogin` commented out in place. A `sing-box` `DIRECT` outbound still creates a new root socket; `type: local` DNS does not inherit Android's per-network DNS. Flux adds no captive-portal mode or gateway polling; protocol and DNS policy stay in `config/sing-box.json`.
- **GKI, OEM, SELinux, root managers:** no device catalogue, no KMI dependency, and no broad sepolicy injection. Activation executes an isolated capability probe (`unshare(CLONE_NEWNET)` thread + cross-process `fork()` `pidfd_getfd`; see [`dataplane.md`](dataplane.md)).
- **4 KiB and 16 KiB page size:** official prebuilt arm64 `sing-box` assets (`v1.14.9`, `v1.15.0-beta.1`, **Verified** 2026-12) still use `p_align = 0x1000` (3/4 segments incongruent at 16 KiB). Both `fluxd` and `bin/sing-box` are built with `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384` (plus `--pack-dyn-relocs=relr --build-id=none` for `sing-box`) and validated via `flux_core::elf::supports_page_size(&bytes, 0x4000)` at packaging time and against `sysconf(_SC_PAGESIZE)` at runtime; mismatch on cold start yields fail-loud Direct with `unsupported_page_size:<ps>`.
- **Network namespace:** `fluxd` and `sing-box` **MUST** run in the initial netns. Startup compares `/proc/self/ns/net` and `/proc/1/ns/net` inodes; mismatch stays `Inactive` Direct with `netns_mismatch` (Magisk's mount namespace is not a netns).

## Kernel Mechanisms

**Verified** across all five stock GKI defconfigs (`android13-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, `android17-6.18`): `CONFIG_BPF_SYSCALL=y`, `CONFIG_IP_MULTIPLE_TABLES=y`, `CONFIG_IPV6_MULTIPLE_TABLES=y`, `CONFIG_INET_UDP_DIAG=y`, `CONFIG_INET_DIAG_DESTROY=y`, `CONFIG_TUN=y` (in 5.15, `SOCKMAP` is built with `CONFIG_BPF_SYSCALL` alone). All five disable `CONFIG_NF_TABLES`, `CONFIG_NFT_TPROXY`, and `CONFIG_NETFILTER_XT_MATCH_ADDRTYPE`; `BPF_PROG_TYPE_NETFILTER` (6.18) lacks `sk_assign` and socket UID helpers.

| Mechanism | 5.15 reference | Purpose | On failure (cold / armed) |
|---|---|---|---|
| Policy rules (`FR_ACT_TO_TBL`, `FR_ACT_GOTO`, `FR_ACT_NOP`; `FRA_UID_RANGE`, `FRA_IP_PROTO`, `FRA_DPORT_RANGE`, `FRA_PROTOCOL`) | `net/core/fib_rules.c:305-323`, `net/ipv4/fib_rules.c:191-199`, `net/ipv6/fib6_rules.c:333-341` | UID admission, unselected skip, proto/port dispatch, ownership | Direct / `Inactive` |
| `RTN_THROW`, `RTN_LOCAL`, `RTN_UNREACHABLE` with metric | `net/ipv4/fib_semantics.c:126-137`, `net/ipv4/route.c:2812`, `net/ipv6/route.c:1010-1099` | Direct, capture, fail-closed floor | Direct / `Inactive` |
| `RTM_GETROUTE` with `RTA_UID` | `net/ipv4/route.c:3305-3335` | Query `UID 0` uplink and `prefsrc` | Direct / no route |
| `NETLINK_GET_STRICT_CHK` | `net/ipv4/fib_frontend.c:913-979` | Protocol-filtered strict dumps | Direct / `Inactive` |
| Non-persistent TUN/TAP | `drivers/net/tun.c:636-686` | `flux0` anchor | `anchor_unavailable:<errno>` (Direct / held) |
| `BPF_PROG_TYPE_SK_LOOKUP` + netns link | `net/core/filter.c:10776-10952`, `kernel/bpf/net_namespace.c:476` | Steering | Direct / held |
| `BPF_MAP_TYPE_SOCKMAP` + `bpf_sk_assign`/`bpf_sk_release` | `net/core/sock_map.c:391,546-549`, `kernel/bpf/verifier.c:490-502` | Referenced listener slots | Direct / held |
| `BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_PERCPU_ARRAY` | — | Self addresses, lookup counters | Direct / held |
| `pidfd_open`, `pidfd_getfd` | `kernel/pid.c:641-688` | Engine lifecycle and listener fd dup | Direct / held |
| `NETLINK_SOCK_DIAG` (`inet_diag`) | — | Listener verification, flow reset dumps | Direct / held |
| `SOCK_DESTROY` | `CONFIG_INET_DIAG_DESTROY` | Reset TCP & connected UDP on withdrawal | Warning only |
| `PR_SET_PDEATHSIG` | — | Engine dies with daemon | Direct / `Inactive` |
| `epoll` / `signalfd` / `inotify` / `timerfd` | — | Event loop | Direct / `Inactive` |
| `nl80211` (generic netlink) | — | Wi-Fi classification & `[ssid]` | No `wifi` class; `[ssid]` inert |

`flux_steer` **MUST NOT** read `bpf_sk_lookup.ingress_ifindex`: it does not exist on 5.15–5.16 (`include/uapi/linux/bpf.h:6263-6278`), and on Linux `6.18.58.1` (**Measured**) `RTN_LOCAL dev flux0` sets `rt_iif` to `flux0` (which changes across anchor recreations), not `lo`.

## Verification Strategy

### Suites and CI

- **Static & cross-build:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --workspace --target aarch64-linux-android`, `cargo-deny`.
- **Host-safe logic:** `cargo test -p flux-core` **MUST** pass on Windows (proving zero `libc`/syscall/I/O coupling). `cargo test -p xtask` validates packaging/release logic.
- **Daemon & real-kernel suites (`crates/fluxd/tests/`):**
  - `daemon_e2e.rs` — unprivileged reactor and engine-transaction tests.
  - `plane.rs` — root-only data-plane suite asserting kernel-observed fates (captured, held, no route, direct) under `FLUX_PLANE_TEST=netns` (Linux/CI) and `FLUX_PLANE_TEST=device` (real baseline kernel).
  - `daemon_netns.rs` — real `fluxd` + real BPF/`flux0`/TProxy data plane in root netns.
  - `singbox_netns.rs` — zero-internet 2-netns `veth` E2E with real `fluxd` and real `sing-box` (`memfd` cold start, `:53` FakeIP v4/v6, TCP+UDP unmapping & write-back, `DIRECT`/unselected bypass, `bbolt` `cache/sing-box.db` handoff, `check` rejection & runtime startup-failure rollback, clean `stop`).
  - `daemon_device.rs` — real `fluxd` + official `sing-box` on a device.
  - `tools/device/device-suites.sh` runs both device suites and restores the installed daemon on every exit path.
- **Shared workflow:** `.github/workflows/verify.yml` runs Windows host-safe `flux-core`, Linux workspace (including `cargo xtask doc-check`, `cargo xtask engine-check`, and root `netns` suites), `cargo-deny`, `shellcheck --shell=sh --severity=warning` over `module/*.sh tools/ci/*.sh` (note: target runtime is BusyBox `ash`, not `shellcheck`), and `sh tools/ci/module-lifecycle-test.sh`. Tagged `.github/workflows/release.yml` calls `verify.yml` with the frozen `ndk_revision`, `go_version`, and `use_freeze: true` (`FLUX_USE_FREEZE=1`) before packaging.
- **ELF & reproducibility:** `flux_core::elf` verifies `0x4000` `PT_LOAD` alignment and congruence on both `fluxd` and Android `bin/sing-box`; two clean-`GOCACHE` packaging builds **MUST** hash identically over the 16-entry allowlist.

### Required `flux-core` Logic Tests

1. `packageName` / `userId:packageName` parsing, multi-user blacklist subtraction, mode-asymmetric missing-package handling, `appId` `0` rejection, shared-UID warnings, and `MAX_UID_RANGES` / `MAX_CIDRS` ceilings.
2. IPv4/IPv6 CIDR canonicalization, reserved set, and private prefixes.
3. `config/sing-box.json` rejects declared `inbounds`, reserved tags (`flux-in-v4`, `flux-in-v6`), and missing/empty `outbounds`; `build_effective` injects exactly two TProxy inbounds.
4. `module/sing-box.example.json` shape (no `inbounds`, no active `clash_api`, non-empty `outbounds`, no empty `selector`/`urltest`, valid member refs, FakeIP clear of reserved/private, includes `sniff` + `hijack-dns`); missing `:53` handler warns rather than errors. (Real `sing-box check` with zero-deprecation gate and synthetic WireGuard `system: false` check lives in `cargo xtask engine-check`.)
5. Admission plan invariants (contiguous UID merging, reserved `throw`, private policy-only, floor strictly paired with `local`, no-uplink floor, `[network]`-off empty table, anchor-removed diff equals `local` routes only, `:53` ignores `[cidr]`).
6. Transition-order property tests (`no_write_ever_gives_a_flow_a_third_outcome`, 2,000 random transitions): no single write produces a third outcome, and a flow proxied by both epochs is never Direct in between.
7. Control wire round-trips and `ArmGate` / `Phase::observe` / `DesiredMode` transitions (including `(Paused, EngineExited)`).
8. SemVer to `versionCode`, `module.prop`, artifact name, and `flux_core::elf` 4 KiB / 16 KiB checks.
9. Strict verifier-like BPF interpreter over `steer::program`: non-Flux flows always `SK_PASS` regardless of `SOCKMAP`; Flux flows steer by `(family, proto)` or `SK_DROP` with balanced socket references.

**Deliberately excluded:** multi-day soaks, OEM qualification matrices, per-commit three-manager device runs, mock kernels, packet-token proof daemons, and flaky CI performance thresholds.

### Standing Verification Rules

1. **Honest status:** `status` **MUST NOT** claim "cleaned", `Inactive`, or "no residue" without a fresh kernel enumeration proving all tagged objects and `flux0` are absent.
2. **Test behavior, not source strings:** execute `flux_steer` in the host interpreter and real kernel verifier; never grep source literals for semantic invariants.
3. **Mechanical doc/CI agreement:** `cargo xtask doc-check` verifies relative markdown links, every live `cargo xtask <sub>` reference (exempting `CHANGELOG.md`, the sole place retired task names may appear), and SHA-pinned workflow `uses:`.
4. **Single normative corpus:** the six in-place files in `docs/spec/` are the sole contract (no ADR directory); [`../guide/architecture.md`](../guide/architecture.md) is the reader-facing projection.

## Pre-Release Acceptance

Tagging a release requires **all** items simultaneously:

1. Device records prove original-destination preservation as observed by the real engine.
2. Repository layout matches [`dataplane.md`](dataplane.md) with no stray code or artifacts.
3. Official `sing-box` commit tarball is verified and built with zero Go patches per [`engine.md`](engine.md); `build-info.toml` matches the shipped binary, revision, tags, linker flags, and Go version; host `sing-box version` matches version and tag set; Android `bin/sing-box` passes `0x4000` `PT_LOAD` alignment and congruence.
4. Runtime checks `bin/sing-box` `PT_LOAD` against `sysconf(_SC_PAGESIZE)` via `flux_core::elf`; `fluxd` is 16 KiB aligned and congruent; mismatch stays fail-loud Direct with `unsupported_page_size:<ps>`.
5. Unselected flows pay only UID comparisons at route lookup, zero per packet, and never enter Flux's tables or daemon.
6. Dual-stack TCP and UDP original destinations match what `sing-box` observes.
7. Fail-closed while armed is measured on a device: missing listener yields no socket (never Direct or bystander); daemon `SIGKILL` leaves `EHOSTUNREACH` for proxied flows while listed-direct and unselected flows remain Direct (**Measured** SM-S9180, [`../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`](../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt)).
8. No VPN TUN is touched; `netd` rules, fwmark, and sysctls are unmodified; added objects are strictly those in [`dataplane.md`](dataplane.md).
9. `stop` and `disable` remove all tagged objects with or without a live daemon; `SIGKILL` removes capture routes and retains the floor; reboot leaves nothing.
10. Magisk, KernelSU, and APatch have each completed one `install -> boot -> status -> disable -> uninstall/reboot` smoke run.
11. Module ZIP and `SHA256SUMS` come from one `xtask` invocation and two clean builds hash identically.
12. Per-app DNS precision is measured on both public and private resolvers, including unselected exclusion and the link-local-v6 (`fe80::`) boundary (**Measured** SM-S9180, [`../decisions.md`](../decisions.md)).
13. `docs/guide/` states all non-goals, the five residual DNS boundaries, the `hijack-dns` requirement, and "a selected app is proxied or offline"; phrases such as "any failure falls back to direct" or "works on all of Android" **MUST NOT** appear.
14. Every open software gap and hardware gate in [`../roadmap.md`](../roadmap.md) is closed.
15. The data plane has been measured on a stock GKI kernel (not only a third-party kernel build).
