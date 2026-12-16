# Data Plane and Repository Structure

> **Normative specification.** Companion to [`contract.md`](contract.md), [`engine.md`](engine.md), [`control.md`](control.md), [`interaction.md`](interaction.md), and [`failures.md`](failures.md). Where code and this document disagree, the code is wrong. **MUST**, **MUST NOT**, and **SHOULD** follow RFC 2119.

## Crate and Module Structure

Three workspace crates, one product binary (`fluxd`), and no abstraction built for a single implementation:

```text
Flux-rs/
├── Cargo.toml                     # members = ["crates/flux-core", "crates/fluxd", "xtask"]
├── Cargo.lock                     # generated locally, gitignored
├── deny.toml                      # license/dependency policy
├── rust-toolchain.toml            # stable channel; targets = ["aarch64-linux-android"]
├── LICENSE / README.md / CHANGELOG.md / THIRD_PARTY_NOTICES.md
├── crates/
│   ├── flux-core/src/             # pure logic: no I/O, no libc/syscalls, no unsafe
│   │   ├── lib.rs
│   │   ├── admission.rs           # B1+ plan (rules, ORTC routes, floors) & transition order
│   │   ├── android.rs             # ABX/XML settings_global parser & VpnService query parser
│   │   ├── bpf.rs                 # eBPF encoding and label-resolving assembler
│   │   ├── cidr.rs                # CIDR canonicalization, reserved & private prefix sets
│   │   ├── config.rs              # flux.toml parse, canonicalize, hard ceilings
│   │   ├── control_wire.rs        # control protocol request/response types (6 ops)
│   │   ├── egress.rs              # uplink class table
│   │   ├── elf.rs                 # pure ELF64 PT_LOAD alignment & congruence check
│   │   ├── engine_config.rs       # JSONC parse, inbound/cache injection, FakeIP & outbounds
│   │   ├── runtime.rs             # DesiredMode, Phase::observe, ArmGate, CommittedView
│   │   ├── selector.rs            # multi-user package/UID range subtraction
│   │   ├── sha256.rs              # pure SHA-256 helper
│   │   ├── snapshot.rs            # TrustedSnapshot + Presence (incomplete != absent)
│   │   ├── ssid.rs                # [ssid] verdict (no SSID bytes on the wire)
│   │   ├── steer.rs               # flux_steer sk_lookup program & map specs
│   │   ├── version.rs             # SemVer to versionCode and artifact name
│   │   └── zip.rs                 # deterministic ZIP writer/reader helpers
│   └── fluxd/                     # Linux/Android runtime binary
│       ├── src/
│       │   ├── main.rs            # CLI dispatch (incl. ui-url, open-ui)
│       │   ├── limits.rs          # runtime timing, capacity & size constants
│       │   ├── layout.rs          # paths, permissions, single-instance lock
│       │   ├── epoll.rs           # epoll, signalfd, timerfd, non-blocking fd helpers
│       │   ├── time.rs            # monotonic/wall time helpers
│       │   ├── ssid.rs            # nl80211 SSID cache, 1-shot timer, pause verdict
│       │   ├── control.rs         # SOCK_SEQPACKET server, client, session FSM
│       │   ├── reactor.rs         # single-threaded level-triggered epoll reconciler
│       │   ├── converge.rs        # policy/engine planning, diagnostics, DirtyFlags, ShutdownPhase
│       │   ├── status_view.rs     # read-only JSON status & module.prop projection
│       │   ├── watch.rs           # inotify WatchSet (root, config/, packages.list, /data/user_de/)
│       │   ├── packages.rs        # stat-cached PackagesCache & PrivateDnsCache, VPN query
│       │   ├── netlink/           # rtnetlink, SOCK_DIAG, genl, wire framing (only here)
│       │   ├── bpf.rs             # raw bpf(2) calls (only here)
│       │   ├── dataplane/         # mod, anchor, probe, steer (3-step self-addr & reconcile)
│       │   ├── listeners.rs       # /proc/<pid>/fd + pidfd_getfd transparent listener check
│       │   ├── engine_process.rs  # sealed memfd config, port draw, check, fork/exec, pidfd
│       │   ├── engine_fsm.rs      # algebraic EngineState FSM
│       │   ├── configuration.rs   # path I/O over flux-core parsers
│       │   ├── install.rs         # stop/sweep, layout init, default seeding & flux.toml check
│       │   ├── supervisor.rs      # fork/execveat/restart policy holding run/supervisor.lock
│       │   ├── logger.rs          # write-time log retention with unlinked-inode recovery
│       │   ├── bugreport/         # diagnostic archive (mod.rs) & shared redactor (redact.rs)
│       │   └── checks.rs          # side-effect-free binary/policy/capability checks
│       └── tests/                 # common/, plane, daemon_netns, singbox_netns, daemon_device, daemon_e2e
├── docs/                          # philosophy.md, engineering.md, decisions.md, roadmap.md, spec/, guide/
├── module/                        # flux.toml, sing-box.example.json, customize/service/uninstall/update-subscription.sh, webroot/
├── tools/                         # ci/ (module-lifecycle-test.sh, setup-go.sh, setup-ndk.sh), device/
└── xtask/src/                     # doc_check, engine_release, freeze, main, package, util (host only)
```

- `fluxd` **MUST** build zero C code and carry no embedded BPF object file or HTTP/TLS dependency.
- Dependency direction: `fluxd -> flux-core`, `xtask -> flux-core`. `flux-core` **MUST NOT** perform I/O, invoke syscalls, contain `unsafe`, or depend on `fluxd`. No platform, testkit, or backend-registry crate and no single-implementation trait abstraction may be added.
- Inside `fluxd`, no module may depend back on `reactor`. Raw netlink framing, sequence numbers, ACKs, and timeouts **MUST** live solely in `fluxd/src/netlink/`. Raw `bpf(2)` **MUST** live solely in `fluxd/src/bpf.rs`. `reactor` calls only `enforce`, `withdraw`, `register_listeners`, and `on_network_event` on `dataplane` — never inspecting `nlmsghdr` or map descriptors.

## BPF Objects

Flux defines **no private kernel ABI**. The steering program and its maps are built from one set of Rust constants in `flux_core::steer` inside the same process. No object is pinned or shared.

| Name | Type | Key | Value | Entries | Writer |
|---|---|---|---|---:|---|
| `flux_self4` | `BPF_MAP_TYPE_HASH` | 4 B (IPv4, network order) | 1 B (unused) | `1024` | daemon |
| `flux_self6` | `BPF_MAP_TYPE_HASH` | 16 B (IPv6) | 1 B (unused) | `1024` | daemon |
| `flux_listeners` | `BPF_MAP_TYPE_SOCKMAP` | `u32` slot | 8 B fd (socket) | `4` | daemon on commit; kernel on close |
| `flux_counters` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `u32` index | `u64` | `12` | `flux_steer` |

- **Indexing:** slot = `family * 2 + transport` (`tcp4 = 0`, `udp4 = 1`, `tcp6 = 2`, `udp6 = 3`). Counter = `outcome * 4 + slot` (`steered = 0`, `miss = 1`, `error = 2`).
- **Lifetime:** maps, program, and netns link are held solely by daemon file descriptors and destroyed automatically when the daemon exits.
- **Counters:** count `sk_lookup` decisions on Flux-owned flows, **not** flows or packets (doubled when `netd` executes its loopback access check; established TCP flows are never looked up again).
- **Forbidden maps:** per-flow maps, per-packet telemetry, ring buffers, and any map written on a non-Flux path.

### Mechanism vs. Policy Separation

Reserved prefixes protect mechanism invariants and are **never** altered by `cidr.mode`:

- **IPv4 reserved:** `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, plus the exact IPv4 listener address `198.51.100.1/32` (`LISTEN_V4`, RFC 5737 TEST-NET-2, chosen clear of `198.18.0.0/15`).
- **IPv6 reserved:** `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`, plus the exact IPv6 listener address `2001:db8:0:1::2/128` (`LISTEN_V6`, RFC 3849).
- **Private prefixes (user policy, not reserved):** `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` (shipped in `module/flux.toml` `cidr.list` with `mode = "blacklist"`).

| Destination | Table `20260` (`blacklist`) | Table `20260` (`whitelist`) | Table `20261` (DNS `:53`) |
|---|---|---|---|
| Reserved | `throw` | `throw` (if inside a proxied ancestor) | `throw` |
| Listed by user | `throw` | `local` + floor | ignored |
| Everything else | `local` default + floor | implicit Direct (no route) | `local` default + floor |

Where a user prefix and a reserved prefix conflict, Direct wins (a `whitelist` entry inside a reserved prefix is omitted; a `whitelist` entry containing one is overridden by the longer `throw`). The device's own addresses never enter Flux's tables: priority-0 `local` matches them first, and `flux_steer` excludes them via `flux_self4`/`flux_self6`.

### Self-Address Synchronization

`flux_self4` and `flux_self6` hold **every** address returned by `RTM_GETADDR` regardless of flags (including tentative, deprecated, and temporary addresses). All of `127.0.0.0/8` is matched by value without relying on kernel dumps. Overflow beyond `SELF_CAPACITY` (`1024`/family) **MUST** fail with `self_addresses:E2BIG` rather than advancing a partial set. Synchronization executes in three ordered steps around reconciliation: (1) insert newly observed addresses; (2) reconcile capture routes; (3) prune vanished addresses only after reconciliation succeeds (preceded by connected-UDP cleanup for vanished sources).

### Generation Counter

A `u64` starting at `1` on each daemon start, strictly monotonic, never reset or reused, and incremented only when `register_listeners` commits a new engine generation (see [`engine.md`](engine.md)). It is never stored in the kernel.

## Data-Plane Algorithms

### Admission (Kernel Policy Routing)

```text
A0  walk FIB rules in ascending priority order:
A1    8990 (proto 202): uid ∈ range                  -> goto 8992
      8991 (proto 202): from all                     -> goto 8996   # unselected skip
      8992 (proto 202): ipproto tcp, dport 53        -> table 20261
      8993 (proto 202): ipproto udp, dport 53        -> table 20261
      8994 (proto 202): ipproto tcp                  -> table 20260
      8995 (proto 202): ipproto udp                  -> table 20260
      8996 (proto 202): from all                     -> nop
A2    in table, LPM on destination, lowest metric first:
        local (metric 1)       -> deliver locally on lo with route prefsrc
        unreachable (metric 2) -> -EHOSTUNREACH (stop lookup)
        throw / miss           -> continue to next rule
A3  netd rules (10000+): Android's native answer
```

A port-53 lookup thrown by table `20261` is reserved and therefore also thrown (or unmatched) by table `20260`.

### Steering (`flux_steer`)

`flux_steer` (`BPF_PROG_TYPE_SK_LOOKUP`) is `107` `Insn` slots with a `16 B` stack frame across all Linux `5.15+` kernels (little-endian targets; word masks use explicit `u32::from_ne_bytes`):

```text
S0  family ∉ {AF_INET, AF_INET6}                           -> SK_PASS
S1  dst ∈ self                                             -> SK_PASS   # local traffic
      inline: IPv4 127.0.0.0/8; IPv6 fe80::/10, ::, ::1
S2  src ∉ self                                             -> SK_PASS   # inbound from network
      inline: IPv4 127.0.0.0/8; IPv6 fe80::/10, ::1 (:: is NOT self)
S3  TCP -> slot = family * 2; UDP -> family * 2 + 1; else  -> SK_PASS
    -- flow belongs to Flux --
S4  sk = flux_listeners[slot]
    if sk == NULL: count(miss, slot)                       -> SK_DROP
S5  r = bpf_sk_assign(ctx, sk, 0); bpf_sk_release(sk)
    if r != 0:     count(error, slot)                      -> SK_DROP
    else:          count(steered, slot)                    -> SK_PASS
```

Because `loopback_xmit` invokes `skb_orphan`, the predicate uses addresses alone: `dst ∉ self ∧ src ∈ self`.

**Program constraints:**
- Single program; no calls, loops, or tail calls; bounded length by construction.
- Exactly three helpers: `bpf_map_lookup_elem`, `bpf_sk_assign`, `bpf_sk_release`.
- Every non-`NULL` `SOCKMAP` reference **MUST** be passed to `bpf_sk_release` exactly once on all paths (`bpf_sk_assign` does not consume it). Never store a socket pointer.
- Non-Flux flows **MUST** exit `SK_PASS` after at most two self-map lookups and zero writes. `SK_DROP` is reserved strictly for `S4` and `S5`.
- **No fetching atomics (`arm64` `5.15` JIT trap):** `BPF_ATOMIC | BPF_FETCH` passes the verifier on `arm64` `5.15` and then fails JIT load with `-524` (`-ENOTSUPP`) (**Measured** SM-S9180 `5.15.211`). The program **MUST NOT** emit fetching atomics (or any atomic); counters use plain load, add, and store on `PERCPU_ARRAY`.

| # | Verifier / assembler rule |
|---:|---|
| 1 | Compare 32-bit loaded address words with `BPF_JMP32` (64-bit immediates sign-extend, breaking `255.x` / `ffxx::`). Keep pointer `NULL` checks 64-bit. |
| 2 | Resolve all jumps via `flux_core::bpf::Assembler` labels; never land inside the second slot of a two-slot `LD_IMM64`. |
| 3 | Test `SOCKMAP` lookup for `NULL` first; release on every non-`NULL` path regardless of `bpf_sk_assign` return value. |
| 4 | Test every map value pointer for `NULL` before dereferencing, including fixed indices into `PERCPU_ARRAY`. |
| 5 | Fully initialize stack keys (all 16 B for IPv6) before calling `bpf_map_lookup_elem`. |
| 6 | Read `struct bpf_sk_lookup` addresses as 32-bit network-order words (four loads for IPv6). |
| 7 | Return only `SK_PASS` or `SK_DROP` on every exit path. |
| 8 | Set `expected_attach_type = BPF_SK_LOOKUP` at load and attach via `BPF_LINK_CREATE` to a netns fd. |
| 9 | Verify loads against a real `5.15` kernel; newer verifiers are strictly more permissive. |

### Listener Liveness (`SOCKMAP`)

The kernel automatically removes a socket from `flux_listeners` when it is closed or unhashed (`net/core/sock_map.c:1507-1539`). `dataplane::register_listeners` locates the four readiness-verified socket inodes under `/proc/<pid>/fd`, duplicates each via `pidfd_getfd`, re-verifies the inode with `fstat`, atomically inserts it via `BPF_MAP_UPDATE_ELEM`, and closes the daemon's duplicate fd. The engine passes no fd and knows nothing about Flux. Rising `miss` counters while `status` is `Active` indicate a listener closed inside a living engine.

### Flow Termination on Withdrawal (`SOCK_DESTROY`)

Because routing changes invalidate cached socket routes, Flux resets live **TCP and connected UDP** (QUIC/HTTP/3/DoQ) flows losing capture via `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY = 20`, `SOCK_DESTROY = 21`; never `ss -K`). Unconnected UDP, `UID 0`, and `OVERFLOWUID` (`65534`) are never targeted. Flows *gaining* capture are left alone.

- **Kernel state masks:** TCP uses `LIVE_TCP_STATES_MASK` (`ESTABLISHED`, `SYN_SENT`, `SYN_RECV`, `FIN_WAIT1`, `FIN_WAIT2`, `CLOSE_WAIT`, `LAST_ACK`, `CLOSING`; excluding `LISTEN`, `TIME_WAIT`, `CLOSE`). Connected UDP uses `1 << TCP_ESTABLISHED`; if the kernel returns `EOPNOTSUPP` for UDP diag/destroy, remaining UDP targets are skipped without aborting TCP.
- **Two-pass withdrawal sweep (`reset_leaving_flows`):** whenever `transition` withdraws capture (deletes a rule, deletes a `local` route, or inserts a `throw`) or deletes foreign `proto 202` rules: (1) before applying writes (when known withdrawal), reset sockets whose `(uid, proto, dst, dport)` is locally captured in `observed` and not in `desired`; (2) after applying writes cleanly, run a second sweep requiring a live `UID 0` accepted TCP mirror `(dst, dport) -> (src, sport)` so the pre-`DelRule` race window is closed without killing brand-new Direct TCP reconnects (when foreign `proto 202` rules were deleted, also include mirror-verified TCP flows outside `desired` without touching unrelated direct UDP sockets).
- **Pre-prune connected UDP sweep (`destroy_connected_udp_from`):** before pruning vanished source addresses from `flux_self4`/`flux_self6`, reset only selected apps' connected UDP sockets still stamped with a vanished source address, preventing post-handover `SK_PASS` without disturbing unselected apps. A retryable dump error skips pruning for that cycle.
- **Bounds and failure handling:** `DIAG_DUMP_ATTEMPTS = 4`, `DIAG_BATCH_SIZE = 128`, `DIAG_SWEEP_DEADLINE = 2 s`, `SOCK_DESTROY_MAX = 32_768`. An incomplete `(protocol, family)` dump destroys nothing for that dump while targets from healthy families still run. Truncation, per-socket failures, and dump errors emit warnings (`sock_destroy_incomplete` or `sock_destroy_failed:<error>`), never fatal errors. `ESRCH`/`ENOENT`/`ENODEV` count as already gone.

## Network Objects and Ownership

| Object | Identity | Lifetime |
|---|---|---|
| Policy rules and routes | `RTPROT_FLUX = 202` (`FRA_PROTOCOL` / `rtm_protocol`) | Until deleted by Flux, `netd` rule flush, or (for `local`) `flux0` teardown |
| Anchor `flux0` | Device name + daemon fd | Daemon fd lifetime |
| `flux_steer`, 4 maps, netns link | Daemon fds | Daemon fd lifetime |

Nothing is pinned or persisted; ownership is always read fresh from the kernel.

### Anchor Device (`flux0`)

- Created via `TUNSETIFF` with `IFF_TAP | IFF_NO_PI` on `/dev/tun` (Android) or `/dev/net/tun`. `TUNSETPERSIST` is **never** issued.
- Zero IPv4/IPv6 addresses. Immediately after creation and before bringing the link up, write `1` to `/proc/sys/net/ipv6/conf/flux0/addr_gen_mode` (absence on IPv4-only kernels is not an error) so no link-local address is generated.
- Brought UP; `fluxd` never reads or writes the fd. Immediately after creating or re-upping `flux0`, drain synchronous kernel (`pid == 0`) `RTM_NEWLINK` and IPv6 `addrconf_add_mroute` (`ff00::/8 table local proto kernel`) notifications for its `ifindex` to avoid a redundant reconciliation pass.
- Closing the last fd (including on `SIGKILL`) unregisters `flux0` (`drivers/net/tun.c:636-686`) and automatically deletes every `local` route referencing it (`net/ipv4/fib_frontend.c:1466-1477`, `net/ipv6/route.c:4851-4910`).
- If `flux0` is already held by another entity, fail with `anchor_unavailable:<errno>`; **MUST NOT** rename or delete it. Each reconciliation verifies `flux0`'s `ifindex` still matches its descriptor and reopens it if deleted externally.

### Policy Rules and Routing Tables

When `R > 0` maximal UID ranges `A-B` are selected, each family installs `R + 6` rules (`0` rules and `0` routes when `R == 0`):

```text
8990: from all uidrange A-B            goto 8992     proto 202   # R rules (R <= 1024)
8991: from all                         goto 8996     proto 202   # unselected UID skip
8992: from all ipproto tcp dport 53    lookup 20261  proto 202
8993: from all ipproto udp dport 53    lookup 20261  proto 202
8994: from all ipproto tcp             lookup 20260  proto 202
8995: from all ipproto udp             lookup 20260  proto 202
8996: from all                         nop           proto 202   # FR_ACT_NOP target
```

`FRA_INVERT` on `uidrange` is forbidden: for `R >= 2` disjoint ranges, multiple negated rules take the union of complements and match every UID. Priorities `8990..=8996` and tables `20260` (traffic) / `20261` (DNS) are fixed — never chosen dynamically — sitting below `netd`'s rules (`10000+`, explicit network `16000`) and outside `netd`'s `1000 + ifindex` tables, leaving `1–8989` free.

**Weighted 2-color ORTC:** when `R > 0` and `[network]` admits a family (`0` routes otherwise), table `20260` emits the minimal FIB cover computed by iterative weighted 2-color ORTC (`w(Direct) = 1`, `w(Proxied) = 2`, implicit `Direct` at `0/0`, adjacent reserved prefixes aggregated first such as `::/128 + ::1/128 -> ::/127`). Table `20261` uses the same shape as `blacklist` with an empty user list.

```text
throw       <prefix>                                metric 1  proto 202   # ANSWER_METRIC
local       <prefix> dev flux0 src <uplink addr>    metric 1  proto 202   # ANSWER_METRIC (with anchor + uplink)
unreachable <prefix>                                metric 2  proto 202   # FLOOR_METRIC
```

- **Destination + metric** is the unique route key. Every `Proxied` prefix has an `unreachable` floor at metric 2 (even without an anchor or uplink); no `Direct` prefix ever has one.
- **`prefsrc` retention:** the kernel rejects an unowned `src` on write, but does **not** remove custom-table capture routes when the address later vanishes (`net/ipv4/fib_semantics.c:1893-1915`, `net/ipv6/route.c:4604-4620`); flows fail with `ENETUNREACH` until reconciliation updates the route.
- **Untagged vs. stale:** objects without `proto 202` are never adopted or deleted. Stale tagged objects (e.g., from legacy priorities `8999`/`9000` or metric-less routes) are removed during reconciliation.

### Uplink Queries and Classification

For each family, `fluxd` sends one `RTM_GETROUTE` (`NLM_F_REQUEST` only) for `192.0.2.1` or `2001:db8:ffff::1` with `RTA_UID = 0`. A unicast reply yields `(oif, prefsrc)`; `ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, or a non-unicast reply means no uplink. Classification (`flux_core::egress`, evaluated in order, cached per interface lifetime):

| First matching evidence | Class |
|---|---|
| `nl80211` `IFTYPE_AP` (`3`), `IFTYPE_AP_VLAN` (`4`), or `IFTYPE_P2P_GO` (`9`) | `downstream` |
| `nl80211` `IFTYPE_STATION` (`2`) or `IFTYPE_P2P_CLIENT` (`8`) | `wifi` |
| Token prefix `ap`, `swlan`, `rndis`, `ncm`, `usb`, `bt-pan`, `bnep` or kind `rndis`, `rndis_host`, `usb`, `bridge` | `downstream` |
| Token prefix `rmnet`, `ccmni`, `pdp`, `wwan`, `seth_lte` or kind `rmnet` | `cellular` |
| `v4-<base>` CLAT interface | class of `<base>` |
| Anything else (including an unknown `wlan0`) | `other` |

`other` and `downstream` are always proxied. A family whose class is disabled by `[network]` receives `0` routes (`network_off`).

### Reconciliation and Transition Order

```text
enforce(policy) / network event (while in_force):
  arm:       attach flux_steer, then open flux0
  facts:     insert new self addresses; query uplinks
  reconcile: dump proto 202 -> plan(policy, facts, anchor) -> transition
             -> pre-apply reset_leaving_flows -> apply writes -> post-apply sweep
  prune:     if reconcile ok: destroy_connected_udp_from(vanished) -> prune vanished

withdraw():
  reconcile against empty plan -> drop flux0 -> drop flux_steer/maps/link
```

- **Cold start:** if `!in_force` and `arm` fails, drop partial steering/anchor state and write **no** floor (fail-loud Direct). Once `ArmGate` passes, `enforce` commits **before** spawning `sing-box run`. Thereafter, if steering or `flux0` fails, rules, `throw` routes, and floors are still written (without `local` routes); if facts fail, the last-read facts (initially "no uplink") are used; if a single `local` route write is refused (vanished `src`), the remaining writes (including its floor and rules) **MUST** continue; any other write error halts the batch, leaving a valid prefix of the transition, and queues one fresh reconciliation.
- **Safety invariants:** `flux_steer` attaches before `flux0` opens; new self addresses are inserted before routes reference them; vanished addresses are pruned only after reconciliation succeeds.
- **Three-phase transition order** (ensuring every intermediate write yields only the old or new epoch outcome; see [`control.md`](control.md)):
  1. **SHRINK** rules to UIDs selected by both epochs (on full teardown, delete jumps before targets: `8990 -> 8992..=8995 -> 8991 -> 8996`).
  2. **CHANGE** tables: put routes longest-prefix first (same length: `throw`, `local`, `unreachable` floor), then delete stale routes shortest-prefix first (same length: `unreachable` floor, `local`, `throw`). Floors always enter **after** `local` and leave **before** `local`.
  3. **GROW** rules (targets before jumps to avoid `FIB_RULE_UNRESOLVED`: `8996 nop -> 8991 goto 8996 -> 8992..=8995 -> 8990 uidrange goto 8992`), then delete stale/foreign `proto 202` rules.
- **Batching and echoes:** writes are sent in homogeneous batches of `RTNL_BATCH_SIZE = 128`. Every `ECHO_DRAIN_STRIDE = 256` ops during reconcile, drain self-echoes (ignoring own `port_id`); any foreign notification/resync sets `pending_foreign_event`. Network events reconcile immediately with no debounce.

### Crash Residue

On abnormal exit (`SIGKILL`), the kernel automatically removes `flux0` (and all `local` routes), releases the BPF link/program/maps, and kills `sing-box` via `PR_SET_PDEATHSIG = SIGKILL`. Tagged rules, `throw` routes, and `unreachable` floors survive, holding proxied flows offline while direct/unselected flows pass. Supervisor restart reconciles incrementally from tagged state; `fluxd stop`, `fluxd disable`, package install, or reboot sweeps all residue when no daemon runs.

### Netlink Wire Encoding

All writes set `NLM_F_REQUEST | NLM_F_ACK` and **MUST** verify `NLMSG_ERROR` (`error == 0`). Request sockets set `NETLINK_CAP_ACK = 10`, `NETLINK_GET_STRICT_CHK = 12`, and `REQUEST_TIMEOUT = 3 s`.

- **Routes (`RTM_NEWROUTE`, `NLM_F_CREATE | NLM_F_REPLACE`):** `rtm_table = RT_TABLE_UNSPEC (0)`, `rtm_protocol = 202`, `rtm_scope = RT_SCOPE_HOST` (`RTN_LOCAL`) or `RT_SCOPE_UNIVERSE` (`RTN_THROW = 9`, `RTN_UNREACHABLE = 7`), `rtm_type = 2 | 9 | 7`. Attributes: `RTA_TABLE = 20260 | 20261`, `RTA_DST` (sent as zeros for `/0`; note dumps **omit** `RTA_DST` on `/0`), `RTA_PRIORITY = 1 | 2` (mandatory on every put/delete; metric `0` wildcard-matches on delete, and legacy IPv4 metric `0` / IPv6 metric `1024` routes are treated as stale), and for `RTN_LOCAL` only: `RTA_OIF = flux0_ifindex`, `RTA_PREFSRC = uplink_addr`. `RTM_DELROUTE` sets `rtm_scope = RT_SCOPE_NOWHERE`; `ESRCH`/`ENOENT` count as success.
- **Rules (`RTM_NEWRULE`, `NLM_F_CREATE | NLM_F_EXCL`):** `fib_rule_hdr` with `table = RT_TABLE_UNSPEC`, `action = FR_ACT_TO_TBL (1) | FR_ACT_GOTO (2) | FR_ACT_NOP (6)`, `flags = 0`, `EEXIST` = success. Attributes: `FRA_PRIORITY = 8990..=8996`, `FRA_PROTOCOL = 202` (`u8`), `FRA_GOTO = 8992 | 8996` (`u32`, `FR_ACT_GOTO` only), `FRA_TABLE = 20260 | 20261` (`u32`, `FR_ACT_TO_TBL` only), `FRA_UID_RANGE = {start, end}` (two inclusive host-order `u32`, `8990` only), `FRA_IP_PROTO = 6 | 17` (`u8`, `8992..=8995`), `FRA_DPORT_RANGE = {53, 53}` (two inclusive host-order `u16`, `8992..=8993`). **MUST NOT** set `FRA_FWMARK`, `FRA_INVERT`, or `iif`. `RTM_DELRULE` **MUST** include every observed selector and action target. On Linux `6.12+`, dumps append `FRA_DPORT_MASK = 0xffff` (attribute `29`, `u16`) to every `FRA_DPORT_RANGE` rule (**Measured** `6.18.58.1`); the parser **MUST** accept `0xffff` as trivial and classify any other mask as a foreign selector.
- **Route query (`RTM_GETROUTE`):** `NLM_F_REQUEST` only, `rtm_dst_len = 32 | 128`, `RTA_DST`, `RTA_UID = 0`. `inet_rtm_getroute` defaults omitted protocol to UDP, so `RTA_UID = 0` is required to avoid matching Flux's own UDP rule (test suites pass `RTA_IP_PROTO` + `RTA_DPORT` for selected UIDs).
- **Dumps:** trusted **only** on `NLMSG_DONE` status `0` with no truncation, overrun, or `NLM_F_DUMP_INTR`. When `NLM_F_DUMP_INTR` appears mid-dump, `netlink/wire.rs` **MUST** keep draining until `NLMSG_DONE` (clearing kernel `nlk->cb_running`) before retrying, up to `DUMP_ATTEMPTS = 16`. Filters: rules (`family`, tag checked in userspace), routes (`family`, `rtm_protocol = 202`), addresses (unfiltered; read `IFA_LOCAL` on IPv4 point-to-point links), links (unfiltered; name + `IFLA_INFO_KIND`).

## Steering Loader and Capability Probe

`flux_core::steer::program` assembles bytecode in memory with live map fds — no `clang`, `libbpf`, BTF, CO-RE, or `vmlinux.h`.

1. **Map creation:** four `BPF_MAP_CREATE` calls (no flags, no pinning, no BTF). `EPERM`/`EACCES` **MUST** report `bpf_denied`.
2. **Program load:** `BPF_PROG_LOAD` with `prog_type = BPF_PROG_TYPE_SK_LOOKUP`, `expected_attach_type = BPF_SK_LOOKUP`, `license = "GPL"`, `prog_name = "flux_steer"`, and **no log buffer**. Only on refusal, retry once with `log_level = 1` and a `64 KiB` buffer; if it still fails, report the **first** attempt's errno as `steer_load:<errno>` with the last `4 KiB` of the verifier log attached.
3. **Attach:** `BPF_LINK_CREATE` targeting `/proc/thread-self/ns/net` with `attach_type = BPF_SK_LOOKUP`. Coexists with other `sk_lookup` programs: returns `SK_PASS` on non-Flux flows; if an earlier program already assigned a socket, `bpf_sk_assign` fails (`error` counter) and the earlier selection stands.
4. **Isolated capability probe (`Manager::probe` / `fluxd check`):** spawn a helper thread calling `unshare(CLONE_NEWNET)`, create the four maps, load and attach `flux_steer` against `/proc/thread-self/ns/net`, open a probe TAP anchor, and `fork()` an async-signal-safe child holding a socket to verify **cross-process** `pidfd_getfd(child_pidfd, fd, 0)` (`pidfd_getfd` against `self` short-circuits `ptrace_may_access` in `kernel/ptrace.c` and skips LSM checks). Exiting the thread leaves zero host residue.

**Loader hardening:** (1) hardcode `__NR_bpf` (`280` `aarch64`, `321` `x86_64`; fail compilation on unaudited architectures); (2) define all UAPI constants explicitly; (3) allocate verifier log buffer only on retry and report original errno; (4) pass only the zero-initialized prefix of `union bpf_attr` used by the command; (5) retry `EINTR`; (6) never gate on kernel version strings; (7) treat `EINVAL` on `SOCKMAP` delete and `ENOENT` on hash delete as already gone.

**No shelling out to `ip`/`tc`:** Android `ip`/`tc` run in `netutils_wrapper`/`netd` SELinux domains that cannot touch Flux's BPF objects without injecting broad sepolicy, and cannot faithfully preserve `RTPROT_FLUX = 202` and full-selector deletes. `bugreport` is the sole component permitted to invoke `ip`/`bpftool` read-only for diagnostics.

## Performance and Power Budget

### Per-Flow Cost

| Flow class | Kernel work | Per-packet cost |
|---|---|---|
| Unselected UID | `<= R` checks at `8990` + 1 `goto 8996` at `8991` per route lookup | none |
| Selected, reserved or listed direct | `8990` + `8994`/`8995` + table `20260` `throw`/miss | none |
| Selected, `[network]` class off | Same, empty table `20260` | none |
| Selected, no uplink or no anchor | Same, `unreachable` floor (`EHOSTUNREACH`) | none (no packet) |
| Selected, DNS (`:53`) | `8990` + `8992`/`8993` + table `20261` | as captured |
| Selected, captured TCP | `8990` + `8994` + table lookup at `connect()`; 1 `flux_steer` run on `SYN` (2 with `netd` loopback check) | plain `lo` only |
| Selected, captured UDP | `8990` + `8995` + table lookup per route lookup; 1 `flux_steer` run per datagram | lookup only |
| Non-Flux listener lookup | 1 `flux_steer` run (inline check or `<= 1` hash lookup -> `SK_PASS`) | none |

**Measured** baselines (details in [`../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`](../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt) and [`../decisions.md`](../decisions.md)): on SM-S9180 (`5.15.211`), `5.4–7.4 ns`/rule across `16–1024` rules; `flux_steer` ARM64 JIT `1,028 B` (4 maps `40 KiB` total); `10,000` non-adjacent v4+v6 CIDR load `637 ms` / no-op `65 ms`; `512` concurrent TCP/UDP `SOCK_DESTROY` across `user 0` and `user 95` in `110 ms`; bulk TCP through capture is indistinguishable from plain `127.0.0.1` loopback (`64 KiB` GSO; on Linux `6.18` netns, `9,092 MiB/s` vs `8,922 MiB/s`). Flux adds no copy; it does not claim zero copy, and **MUST NOT** advertise unmeasured percentage gains.

### Userspace Budget

- Single-threaded reactor; steady-state RSS target `8 MiB` (target, not guarantee).
- Zero periodic idle wakeup (`epoll_wait` + supervisor blocked in `sigwaitinfo`; verified by `tools/device/device-measure.sh idle`).
- No per-packet logging or telemetry; counters are read only on `status`.
- `sing-box` memory and CPU are governed by user configuration and **MUST** be reported separately from `fluxd`.
