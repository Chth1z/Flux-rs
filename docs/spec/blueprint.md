# Flux-rs Design Blueprint

- Specifies: **1.0.0-rc.7**. This is the single normative blueprint and it is edited
  in place; there are no incremental layers (`../README.md`).
- Nature: **the implementation contract.** Where this document and the code
  disagree, the code is wrong. Where this document and `../philosophy.md` or
  `../engineering.md` disagree, this document is wrong.
- Audience: implementers, human or model. It assumes no knowledge of the
  previous repository and requires no earlier document.
- The data plane in three sentences: **admission is a route** (§8.3), delivery
  is the kernel's own loopback (§2.1), and one `sk_lookup` program hands the
  flow to the engine's listener (§7). Flux ships no kernel module, attaches no
  netfilter or TC hook, and runs no code of its own on a packet of an
  established flow.
- The product in one sentence: **while a policy is in force, a flow it sends
  to the proxy is proxied or does not leave the device** (§2.2). Direct is
  something the configuration says, never something a failure produces.
- Two earlier data planes are retired: TC egress into a veth (0.9.0 to rc.3)
  and a `LOCAL_OUT` kernel module (rc.4 to rc.6). Settled decisions and
  rejected routes live in `../decisions.md`; active refactoring and release
  gates live in `../roadmap.md`. Section numbers are stable and never reused.

## How strong is each claim

Two independent dimensions. An assertion carries one word from each column, and
prose that carries neither does not belong in this document (`../README.md`).

| Obligation | Meaning |
|---|---|
| **MUST / MUST NOT** | The contract. Violating it is an implementation defect. |
| **SHOULD** | The default engineering choice; replaceable once the reason is recorded. |

| Evidence | Meaning |
|---|---|
| **Verified** | Checked this round against first-party kernel source, official documentation or official configuration, with the citation given inline. |
| **Measured** | Observed on a real device; the device, kernel version and date are named, and the raw output is in `../../tools/phase0/results/`. |
| **Inferred** | Follows from stated premises, which are named. Never written as though measured. |

RFC 2119 supplies only the first column. The second exists because this project
has twice reached a correct conclusion through a wrong argument, and a reader
who cannot tell a verified claim from an inferred one cannot catch the next one.

Kernel citations without a version are to the Android common kernel
`android13-5.15` at 5.15.202, the baseline of §1.1. "SM-S9180" is the one
measurement device: Android 16, kernel 5.15.211, KernelSU.

Every time a claim in this specification was overturned by source inspection or
device measurement, the correction was recorded in Git history and the enduring
platform anchors distilled into `../decisions.md`. **A conclusion that is right
for the wrong reason is more dangerous than one that is simply wrong**, because
the next decision builds on the reason.

C and Rust in code blocks are signatures and algorithm skeletons meant to remove
ambiguity. Implementers supply bodies, error paths and tests.

# Part 1: The product contract

## 1.1 Identity

| Item | Value |
|---|---|
| Product / repository | `Flux-rs` |
| Version | the workspace manifest is the only source; `versionCode` and the module artifact name are derived from it (§13.4). Never restate a literal version here |
| root module id | `flux-rs` (display `name=Flux-rs`), installed by the manager to `/data/adb/modules/flux-rs` |
| Product state root | `/data/adb/flux-rs`, `root:root 0700` |
| ABI / target | `arm64-v8a` / `aarch64-linux-android`, API 31 |
| Build API level | `aarch64-linux-android` API 31 — a compile target, not a runtime gate |
| Kernel baseline | **5.15** (owner, 2026-08-25). The real gate is a successful load, attach and behaviour at run time; admitting a device by version string is forbidden. Consequence: devices that shipped with Android 12 (GKI 5.10 at most) are out of scope, so the supportable set is roughly devices that shipped with Android 13 or later |
| Base page | Checked dynamically against `bin/sing-box`'s `PT_LOAD` `p_align` and `(p_offset % page_size) == (p_vaddr % page_size)` congruence via `flux_core::elf` (§3.8). Official arm64 assets through `1.14.9` remain `0x1000`-aligned (`4096` only); on an incompatible page size cold start stays Direct with `unsupported_page_size:<ps>` |
| Root manager | one module envelope shared by Magisk, KernelSU and APatch |
| Engine | unmodified official sing-box; builds resolve the latest stable release (§9.7) |
| Licence | Flux-rs's own code is `GPL-3.0-only`; third parties keep theirs |
| Kernel interface | stock UAPI only: rtnetlink, `bpf(2)`, TUN/TAP, `pidfd_getfd`, `sock_diag`, nl80211. Flux ships no kernel object and defines no private kernel ABI (§6), so nothing in it depends on the KMI or on which symbols a vendor exports |

## 1.2 What Flux MUST do

1. Resolve `packageName` (all active Android users) and `userId:packageName`
   (one user) to canonical UID ranges via range-subtraction (§1.4, §11.3), and
   state shared-UID merge semantics openly.
2. Capture IPv4/IPv6 TCP client flows **initiated by** a selected UID and
   IPv4/IPv6 UDP datagrams sent by that UID, by answering the flow's own route
   lookup (§8.3). The app's socket and its packets are left alone: nothing is
   rewritten, copied or re-injected (§2.1). When a flow stops being captured,
   its live TCP is reset before capture is withdrawn (§7.6).
3. Never capture the reserved destinations or the device's own addresses,
   and apply the user's destination list in the direction `cidr.mode` says
   (§11.2.3). The reserved set is what cannot be delivered to a proxy at all;
   private address space is not in it, and is direct where the configuration
   lists it, as the shipped one does. Resolve no domain names.
4. **Per-app DNS, precisely.** A selected app's plaintext DNS — including the
   part the system resolver sends on its behalf — enters the engine wherever
   the resolver is, at a private or a listed-direct address included (§8.3),
   and an unselected app's DNS is untouched. Mechanism and boundaries in §1.3.
5. Preserve the original L3/L4 headers end to end and hand the flow to the
   official sing-box TProxy inbound.
6. Manage the engine's `check`, start, candidate switch, exit and crash
   recovery.
7. Drive every state change from rtnetlink, inotify, pidfd, signalfd, the
   control socket and timerfd. **No periodic polling** (§29.3 records the one
   deliberate exception and why it is not polling).
8. **Obey the configuration without bricking unconfigured or incapable devices
   (C15, C17).** On cold start, stay Direct and fail loudly while the device is
   incapable or no valid non-empty candidate exists (§2.2.1, §23.1). Once
   capable and a valid non-empty candidate is present (including on reboot with
   cached/manual nodes), arm the policy **before** starting `sing-box`; while in
   force, every flow sent to the proxy is proxied or does not leave the device
   until the switch is turned off, `stop` runs, or `[ssid]` pauses (§2.2).
   `status` gives the reason either way.
9. Produce a single clean module ZIP that installs under all three managers.
10. Generate the engine configuration from a user-owned template and an
    optional subscription (§28), never by editing a user-owned file.

## 1.3 Non-goals

LAN ingress, bridging and **hotspot / tethering forwarded traffic** (permanent
boundary, C17: Android's IPv6 tether offload in
`clone/aosp-Connectivity/bpf/progs/offload.c:64-247` redirects established IPv6
TCP and all UDP on TC ingress before routing, and Flux will not disable system
offload or ship an IPv4-only hotspot proxy);
inbound TCP server proxying; ICMP, ICMPv6, ESP and every transport other than
TCP and UDP; nesting inside, taking over, or bypassing a VPN TUN (a selected
app's flow is answered by Flux's rule before netd's VPN rules are consulted;
there is no switch to prefer the TUN, §3.5); gateway, side-router, container and
multi-netns deployments; **a kernel module of any kind**; nftables, iptables, a
netfilter hook, a TPROXY-mark backend or any runtime backend selector; TC or
XDP programs; a TUN backend or a userspace TCP/IP stack; **any cgroup BPF
attach**, including the child `SETSOCKOPT` and `POST_BIND` slots; domain, DNS,
SNI, rule-set, node selection or connection-quality learning inside eBPF;
multiple proxy cores, modes, plugins or a backend registry; a Flux-built WebUI
or a Flux-owned Clash proxy layer; policy invented from online learning or
traffic statistics; recovery-mode installation, 32-bit, x86 or riscv; patching
or rebuilding the official sing-box binary for 16 KiB pages; broad SELinux
patches; replacing AOSP BPF programs or flushing
system qdiscs and rules; detecting, migrating, rejecting or cleaning up an
older Flux installation; pre-building a schema registry, migration framework or
compatibility matrix for a future version.

**`hotspot` capture is permanently out of scope (C17).** Its presence under `[network]` in `flux.toml`
MUST fail parsing, naming the AOSP IPv6 tether-offload boundary (`../decisions.md`).

**Subscription is no longer on this list.** It was excluded from 0.9.1 by
R091-03 as a scope freeze rather than a permanent refusal, and the owner moved
C11 into scope on 2026-08-30; it is specified in §28. A Flux-built WebUI (C8)
and an out-of-the-box control plane (C10) remain excluded, and §28.8 draws the
line between those and the twelve-line redirect that does ship.

**SOCKMAP and `pidfd_getfd` are no longer on this list either.** They were
refused as "listener handoff that turns the engine's lifecycle into a private
ABI". What Flux uses them for is narrower than what was refused: the engine is
asked for nothing and knows nothing, the daemon takes a reference to four
sockets it has already verified, and the map releases each one by itself when
the engine closes it (§7.4). See `../decisions.md`.

### 1.3.1 Per-app DNS works because AOSP already calls `fchown`

**Verified against `clone/aosp-DnsResolver`, line by line: Android already
changes the owner of a plaintext DNS socket to the app that asked for the
resolution.**

- `res_send.cpp:789` and `:1092` —
  `const uid_t uid = statp->enforce_dns_uid ? AID_DNS : statp->uid;`, where
  `statp->uid` is the requesting UID, taken by `DnsProxyListener` from the
  dnsproxyd peer credentials.
- `resolv_private.h:245-256` — `resolv_tag_socket()` calls netd's
  `tagSocket(sock, TAG_SYSTEM_DNS, uid, pid)` and then **immediately performs
  `fchown(sock, uid, -1)`**.
- `binder/android/net/ResolverOptionsParcel.aidl:48-57`, verbatim:

  > "The default behavior is that plaintext DNS queries are sent by **the
  > application's UID using `fchown()`**. DoT are sent with an UID of AID_DNS.
  > … **false: set application uid on DNS sockets (default)**"

On the kernel side, the definition of `sk->sk_uid` includes `fchown` by
construction. Linux commit `86741ec25462` ("net: core: Add a UID field to
struct sock") states that the UID is set when userspace calls **`socket()`,
`fchown()` or `accept()`**; the implementation is `sockfs_setattr()`
synchronising `sock->sk->sk_uid` on `ATTR_UID` (**Verified**,
`net/socket.c:591-605`). Its author, Lorenzo Colitti, is an Android networking
engineer, and the field exists for exactly this kind of attribution.

**Therefore a policy-routing rule that selects on `uidrange` selects the
requesting app's plaintext DNS as well.** A rule compares the flow's
`flowi_uid` (`net/core/fib_rules.c:280-281`), and every output route lookup
fills that field from `sk->sk_uid`: UDP at `net/ipv4/udp.c:1242` and
`net/ipv6/udp.c:1476`, TCP connect at `include/net/route.h:303` and
`net/ipv6/tcp_ipv6.c:277` (**Verified**). The rules of §8.3 therefore reach
system DNS with no reading of a private AOSP map, no change to the engine's
UID and no device-wide `:53` hijack. The one thing DNS gets of its own is a
second rule of the same shape that also names port 53 and points at a table
the user's destination list is not in (§8.3). It selects by the same UID, so
it reaches nobody else's lookups, and it exists so that where a resolver
happens to be cannot decide whether the proxy is asked. netd uses the same
selector for its own per-UID routing, which is why it exists.

Note what the last row of the table below means for self-capture: **the engine
excludes itself structurally.** sing-box runs as root, its own upstream DNS
queries carry uid 0, and §1.4 refuses `appId` 0 outright, so no rule can select
uid 0. So Flux captures the app's system DNS without swallowing the engine's.
A device-wide `:53` hijack needs a dedicated non-root UID to reach the same
place; here it comes for nothing.

| Who sent the DNS | `flowi_uid` at the route lookup | Captured |
|---|---|---|
| Selected app's own socket (Cronet, QUIC-internal DNS, direct `sendto(:53)`) | that app | **yes** |
| Selected app calls `getaddrinfo()`, netd sends plaintext UDP/TCP :53 | **that app**, via netd's `fchown` | **yes** |
| An unselected app's DNS | that app, which no rule selects | no — which is the point |
| Private DNS (DoT/DoH) | `AID_DNS` (1051) | no, see §1.3.3 |
| sing-box's own upstream DNS | root (0) | no — self-capture is structurally impossible |
| Any of the above, addressed to a link-local or loopback resolver | — | no, see §1.3.3 ④ |

**Capturing system DNS device-wide instead** costs three things that must be
accepted together:

1. the engine would need a dedicated non-root UID, because capturing uid-0 `:53`
   would swallow the engine's own upstream DNS into a loop — the alternative
   being to force the user's `dns` to DoH/DoT only, plus a validator to enforce
   it;
2. DNS would become a device-wide behaviour, so **unselected** apps' DNS would
   also traverse the proxy, producing the inverted mismatch of "DNS proxied,
   traffic direct";
3. Private DNS would have to be dealt with. `clone/box4magisk/box/scripts/box.service:50-58`
   runs `settings put global private_dns_mode off` for the duration and restores
   it on stop, because DoT uses port 853 rather than :53 and hijacking 53 cannot
   see it. In other words the complete form of that option includes turning off
   the user's encrypted DNS on their behalf.

### 1.3.2 Why the iptables/TPROXY family cannot do this

The difference is not Android. **The two mechanisms read different fields of
`struct sock`:**

| Mechanism | Field read | Sees netd's `fchown`? |
|---|---|---|
| `iptables -m owner --uid-owner` (`xt_owner`) | `skb->sk->sk_socket->file->f_cred->fsuid` — **the credentials of the process that opened the socket** | **No.** `fchown` changes the inode owner and `sk_uid`, not `f_cred` |
| **`ip rule … uidrange`**, and `bpf_get_socket_uid()` | **`sk->sk_uid`** | **Yes**, by the semantics of commit `86741ec25462` |

AOSP's own test comments state it outright
(`clone/aosp-DnsResolver/tests/resolv_test_utils.h:48-49`):

> "netd calls `fchown()` on the DNS query sockets, and **`iptables -m owner`
> matches the UID of the socket creator, not the UID set by `fchown()`**."

**That one sentence explains the whole ecosystem.** Those root modules did not
*choose* a device-wide `:53` hijack; `xt_owner` left them no choice, because
their per-app matching is structurally blind to DNS. Falling back to port
hijacking is what forces them to accept the inverted mismatch — unselected apps'
DNS proxied too — and to turn off the user's Private DNS. Read the table below
as **different compromises under one constraint**, not as designs to borrow:

| Project | per-app selection | DNS handling | Evidence (first-party source under `clone/`) |
|---|---|---|---|
| AndroidTProxyShell | `-m owner --uid-owner "$uid" -j ACCEPT/RETURN` in `APP_CHAIN` | `DNS_HIJACK_PRE` / `DNS_HIJACK_OUT` are **separate chains**; `redirect2` mode applies a global `--dport 53 -j REDIRECT` on `nat OUTPUT`, letting the core through first | `tproxy.sh:1226/1242`; `tproxy.sh:1342-1372` |
| box_for_magisk | `-m owner --uid-owner` / `--gid-owner`, **OUTPUT side only**; PREROUTING has no owner match at all. Its README says Android iptables cannot match PID, so process matching is done indirectly through GID — a **weaker** identity than ours | Port 53 handling at `box.iptables:458-464` sits **before** the app uid/gid block at 478+, making the rule order explicitly anti-per-app; `CLASH_DNS_LOCAL:568` REDIRECTs all UDP/53 after letting the core through; `box.iptables:177-178` additionally drops all IPv6 DNS unconditionally | `box/scripts/box.iptables` |
| box4magisk | `APP_PROXY_ENABLE` / `APP_PROXY_MODE` / `PROXY_APPS_LIST`, in the same `userID:packageName` form | A separate global switch `DNS_HIJACK_ENABLE` (0 off / 1 tproxy / 2 redirect) plus `DNS_PORT` | `box/scripts/tproxy.conf` |
| CHIZI sing-box eBPF | `uid_bypassed(config)` include/exclude inside the cgroup hook | Attaches at the cgroup2 **root**, so it can see netd's socket, and with `dns_mode: hijack` **skips the UID check entirely for `:53`** — abandoning per-app DNS semantics | `common/ebpf/native/cgroup.bpf.c:491-494` |
| dae / honk | Process identity from `sock_create` / `connect4/6` / `sendmsg4/6` on cgroupv2, maintaining `COOKIE_PID_MAP` | Domain association by intercepting the DNS port; the documentation concedes UDP state is hard to maintain and needs `must_direct` to exempt whole ports | `honk/crates/honk-ebpf/src/cgroup.rs`; dae `docs/en/how-it-works.md` |

**Neither dae's process identity nor CHIZI's view of netd ports to Android
without taking something from it.** Both depend on the cgroup attach types
Android already holds exclusively with `flags=0` (§3.2). CHIZI avoids
self-capture using the **TGID**, which only a hook running in the sending
process's context can read.

**netd does know the requesting UID internally** and uses it to pick a network:
`DnsProxyListener` reads `const uid_t uid = cli->getUid()` and
`NetworkController::getNetworkForDns(netId, uid)` decides between an explicitly
selected network, that UID's VPN if it provides DNS servers, and the default.
VpnService gets per-app DNS from the platform for free this way. **`fchown` puts
the same attribution into the socket's owner**, where the routing code reads
it — netfilter simply reads the wrong field.

### 1.3.3 Four residual DNS boundaries, to be stated plainly

**① Private DNS (DoT / DoH strict mode) is not captured, and Flux does not turn
it off.** AOSP deliberately attributes encrypted DNS to `AID_DNS` (1051) rather
than to the app: `DnsTlsSocket.cpp:82`, `DnsTlsTransport.cpp:107` and
`PrivateDnsConfiguration.cpp:593` all call
`resolv_tag_socket(fd, AID_DNS, NET_CONTEXT_INVALID_PID)`. It runs over :853 or
:443 on long-lived connections shared across apps, so it is inherently not
per-app attributable.

Consequence: with system Private DNS on, resolution leaves over DoT and does not
pass through Flux. That is **good for privacy** — it was already encrypted — but
it means sing-box cannot see the resolution and cannot use its own DNS to decide
the destination IP. `clone/box4magisk/box/scripts/box.service:50-58` handles this
by running `settings put global private_dns_mode off` for the duration.
**Flux MUST NOT do that.** Changing a user's system settings on their behalf is
not ours to do. The correct behaviour is to detect and report: when
`private_dns_mode` is not `off`, `status` says that system encrypted DNS is on
and that name resolution does not pass through Flux, and the user decides.

**② `enforce_dns_uid` destroys the attribution.**
`ResolverOptionsParcel.aidl:48-57` defines an option an OEM or a network
configuration may enable, after which plaintext DNS also uses `AID_DNS`. AOSP's
own comments argue against it ("decreases battery life", "data usage … attributed
to the OS instead of to the requesting app"), so it is rare. System DNS then
carries a UID nobody selected and is not captured — **the behaviour is
non-capture, which is not an error**. Flux has no per-packet view from which to
detect it; the symptom is that domain rules stop applying to lookups made
through the system resolver while the app's own traffic is still proxied.

**③ mDNS is not captured.** `.local` resolution goes to `224.0.0.251:5353` and
`[FF02::FB]:5353`, which fall inside the reserved prefixes `224.0.0.0/4` and
`ff00::/8`, and is therefore direct. That is the correct behaviour.

**④ A resolver at a link-local or loopback address is not captured.** Those
are reserved destinations (§11.2.3). A query to `fe80::1%wlan0`, which some
routers advertise as their resolver, or to a stub on `127.0.0.53`, cannot be
delivered to the engine, and goes where it would go without Flux.

Private address space used to be part of this boundary and no longer is.
While RFC 1918 and ULA were reserved, a Wi-Fi network whose DHCP names the
router itself as the resolver — the common case — had the system resolver's
query leave directly: fakeip never came into play there, and domain rules
acted only on what `sniff` recovered from each connection. **Measured** on
SM-S9180, 2026-10-02, on that revision: a selected UID's lookups returned real
addresses on such a network and the engine's fakeip addresses on cellular,
whose resolvers are public. A name lookup is now selected by its port, into a
table that knows neither the user's list nor any private exception (§8.3).
**Measured** in a network namespace on 6.18, 2026-10-02: a selected UID's UDP
and TCP to port 53 of an address inside a listed-direct prefix are delivered
to the engine, port 443 to the same address is direct, and another UID's
lookup is untouched. Not yet measured on a device (§20 item 12).

What that costs is one thing, and it belongs to the engine's configuration:
a name only the local resolver knows — the router's own hostname, a NAS on the
LAN — is now put to the engine's DNS, which resolves it only if a `dns.rules`
entry sends that name to a resolver that knows it (§9.6).

One further `fchown` site, `getaddrinfo.cpp:1330`, is guarded by
`uid > 0 && uid != NET_CONTEXT_INVALID_UID`. Its semantics match the above and
it changes no conclusion.

### 1.3.4 The engine config must handle :53, and the shipped default does

Because a selected app's DNS arrives at the tproxy inbound, the configuration
MUST tell sing-box what to do with it. Otherwise sing-box forwards it as
ordinary UDP to the original DNS server — functional, but it gives up domain
routing entirely. The standard form is a `hijack-dns` action in `route.rules`,
which is what the sing-box example in `clone/AndroidTProxyShell/README.md` uses:

```jsonc
{
  "route": {
    "rules": [
      { "action": "sniff" },
      { "type": "logical", "mode": "or",
        "rules": [ { "port": 53 }, { "protocol": "dns" } ],
        "action": "hijack-dns" }
    ]
  }
}
```

`hijack-dns` hands the datagram to sing-box's `dns` module, so domain rules,
`dns.rules` and fakeip all take effect — **and only for the selected apps**.
This is the substantive advantage over a device-wide hijack: the scope of DNS
routing and the scope of traffic routing are **exactly the same set**.

Flux MUST NOT inject these rules. Routing and DNS are sing-box's authority
(§9.6). But:

- the shipped `etc/default-template.json` MUST contain both rules, as a working
  starting point (§27.2.3);
- `fluxd check` MUST warn, and MUST NOT refuse to start, when the user's config
  has no `hijack-dns` or equivalent :53 handling (§23);
- `../guide/` must explain what the two rules do.

### 1.3.5 The second layer of precision: `package_name` rules work in sing-box

**Verified against `clone/sing-box-official-1.13.19`, line by line:** the
official Android binary initialises a PackageManager of its own when running
**standalone**, with no GUI or library platform interface:

```go
// route/network.go:175-192
if C.IsAndroid && r.platformInterface == nil {
    packageManager, err := tun.NewPackageManager(...)   // reads /data/system/packages.xml
    ...
    r.packageManager = packageManager
}
```

`route/router.go:130-146` therefore builds a `process.NewSearcher{PackageManager: ...}`, which on Android resolves to `common/process/searcher_android.go`:

```go
_, uid, err := querySocketDiagOnce(family, protocol, source)   // NETLINK_SOCK_DIAG on the source socket
appID := uid % 100000
packageNames = s.packageManager.PackagesByID(appID)
```

Because **the source address is never rewritten**, the source the engine sees is
the app's real IP:port and SOCK_DIAG finds that socket. Therefore:

- users can write **`package_name`** and `process_name` in `route.rules` and
  `dns.rules`, choosing a different outbound or DNS per app;
- **this holds for system-resolver DNS as well.** inet_diag's `idiag_uid` comes
  from `sock_i_uid(sk)`, the inode owner, which is precisely the field `fchown`
  writes — the same chain as `sk_uid` in §1.3.1. So an app's system DNS is
  attributed to that app's package name inside the engine too.

**Measured** on SM-S9180 with the official engine, 2026-10-02: a route rule
naming one installed package matched flows from sockets carrying that package's
UID, and nothing else (`daemon_device` suite,
`tools/phase0/results/2026-10-02-sm-s9180-route-admission-product.txt`).

The two layers of precision divide as follows:

| Layer | Decides | Basis |
|---|---|---|
| Flux, in the kernel's route lookup | **whether** to capture | `uidrange` rules on `sk_uid` |
| sing-box, in userspace | **where it goes** once captured: outbound, DNS server, rule-set | SOCK_DIAG → appId → package name |

Flux MUST NOT inject any `package_name` rule and MUST NOT maintain a package
table on the user's behalf; that is sing-box's authority. `../guide/` should say
the capability exists, because it is the second half of precise routing.

## 1.4 Unit of selection, and the limits of identity

- The configuration unit is either a bare `packageName` — matching **every
  active Android user** (`0`, Work Profile `10`, Private Space `11+`, Dual Apps
  `95`/`999`, discovered from `/data/user_de/` without Binder, §11.3, C17) — or
  an explicit `userId:packageName` targeting only that user. The kernel
  enforcement unit is `UID = userId * 100000 + appId`, emitted as canonical
  disjoint `UidRange` intervals.
- **`appId` 0 is never accepted**, and that single refusal is what the loop
  argument of §2.3 rests on: the engine runs as root, so a uid it cannot be
  named by is a uid it cannot capture itself through.
- **Every other uid `packages.list` names is the user's to select**, including a
  platform one such as `android` (1000) or `com.android.shell` (2000). Ordinary
  apps occupy `[10000, 19999]`; selecting outside it is a deliberate act, so
  `check` and `status` warn, naming the entry and what it costs — for uid 1000,
  that Android's connectivity validation, DHCP and time sync run there and the
  device reports no internet whenever the proxy cannot carry their traffic.
  Flux does not refuse it: the user is root on their own device, and a proxy
  that silently drops the app it was asked to proxy is the failure mode this
  project exists to avoid (`../engineering.md`, section 7).
- **Blacklist mode uses per-user range subtraction over `[10000, 19999]`.** For
  each active user `u`, Flux starts from `[u * 100000 + 10000 ..= u * 100000 +
  19999]` and subtracts excluded UIDs. This never sweeps platform UIDs in,
  covers newly installed apps immediately with zero rule churn, handles
  arbitrary app counts without a 1024-UID ceiling, and typically emits only
  4–32 rules per family.
- **Missing packages are mode-asymmetric (C17).** In `blacklist` mode, a listed
  package absent from `packages.list` emits a non-fatal
  `app_not_installed:<pkg>` warning (allowing cross-ROM defaults such as the
  two captive-portal packages). In `whitelist` mode, missing entries warn while
  valid entries apply; only a non-empty whitelist resolving to zero installed
  UIDs is rejected.
- A shared UID selects every package and process under it, with no way to
  distinguish them per flow. `check` and `status` MUST list every package
  sharing the UID.
- Isolated UIDs (90000+), SDK sandbox UIDs and temporary child UIDs do not
  follow automatically.
- **Traffic sent on an app's behalf is attributed to the sender, not the
  requester.** DNS is the **exception**, because AOSP gives the attribution back
  with `fchown` (§1.3.1); nothing else gets that treatment. A `DownloadManager`
  download, `MediaProvider`, a socket passed across Binder, and connections made
  by system services on an app's behalf all carry the **sending process's UID**,
  and are therefore **not** captured. CHIZI lists the same boundary for its
  package policy. This is an inherent property of UID-level capture rather than
  a defect, and it MUST be stated to users.
- Selecting a VPN provider captures its outer socket, nested. `check` and
  `status` warn where they can, but do not refuse.

## 1.5 Trust and threat boundary

Trusted: device root, the three root managers, the module directory, the local
configuration administrator, and the user's sing-box JSON — treated as trusted
**code-level** configuration, since `sing-box check` validates syntax and
semantics rather than sandboxing anything.

**Not defended against:** a second hostile root, which can rewrite the rules
and routes, write the maps, or attach another `sk_lookup` program after Flux's
and replace its selection.

**An unprivileged local process cannot receive a captured flow.** The listener
is chosen by socket identity from a map only root can write, never by address
and port, and a captured flow that finds the map slot empty gets no socket at
all rather than whichever socket happens to be bound to its port (§7.4). What
such a process can still do is occupy the listener's address and port while no
engine holds them, which keeps the next generation from starting: a denial of
service that `status` names, not a diversion. Random ports and the
SOCK_DIAG/PID/inode cross-check at promotion reduce the probability of a
**non-adversarial** collision and are not presented as more than that.

---

## 1.6 What the kernel's own tables buy here

Three questions with one answer: how precise the routing is, what it costs, and
whether it can carry a large destination list.

### 1.6.1 A large destination list is a routing table

The user's prefixes are routes in Flux's table (§8.3), so the structure that
holds them is the kernel's FIB — the one built to carry a full Internet table.
Compared with what the older Flux offered (`BYPASS_SET_BACKEND=zone|ipset`):

| | iptables jump tree | ipset `hash:net` | **routes in one table** |
|---|---|---|---|
| Cost of reaching the match | walk the chain | walk the chain to `-m set` | **none extra** — the flow's route lookup is already happening |
| Lookup | O(rules) | hash, retried per prefix length | longest-prefix match in the FIB trie |
| Tens of thousands of prefixes | not viable | viable | **viable** |
| Who pays | every packet | every packet | **one lookup per selected flow**; unselected flows never enter the table |

The cap is 65 536 prefixes per family (§1.6.3), a statement about how large a
list Flux is willing to load, not about what the kernel can hold. For scale,
the `chnroute` IPv4 list is roughly ten thousand entries. **Measured**
(`plane` suite, 2026-10-02): a 10 000-prefix list is written by one policy
transaction, answers correctly for a destination inside it and one outside,
and is removed again — 622 ms to load and 543 ms to remove on SM-S9180
(5.15.211), about 180 ms and 170 ms in a network namespace on 6.18. That is
paid once per policy change.

What is paid again is reading the table back: every reconciliation dumps what
Flux owns (§8.7), and with that list loaded the dump and the plan take 21 ms
on the phone and about 30 ms on the development host. A reconciliation
happens per network event, never per flow or per packet.

### 1.6.2 This is not "move routing policy into Flux"

§1.4 confines Flux to coarse UID selection and leaves domains and rules to
sing-box. A large destination list looks like a breach of that, so the framing
has to be exact:

it is not routing policy, it is **avoiding a userspace round trip already known
to be useless**. If a destination would be judged direct by sing-box no matter
what, then capturing it, copying it into userspace and having sing-box send it
again is pure waste. Listed in `[cidr]`, those flows **never leave their
original path**.

The saving is concrete: a user who proxies a browser but whose traffic is mostly
domestic skips the loopback hop, the userspace copy and a second TCP connection
for the majority of it.

**Two semantic boundaries MUST be stated:**

1. **Destination IP only, never domain.** It supplements sing-box's domain rules
   rather than replacing them.
2. **The decision precedes sing-box and is final.** If a domain resolves to a
   direct IP, it is **not captured**, even when the user's sing-box
   configuration wants it proxied. This ordering must be visible in the
   documentation and in diagnostics, or it becomes the "why doesn't my rule
   work" question.

### 1.6.3 Capacity, corrected by measurement

Measured on SM-S9180: `packages.list` holds **429 apps** in the
`[10000, 19999]` range. The original ceiling of 128 selected UIDs made
**selecting every third-party app — the most natural thing a user might ask
for — structurally impossible.**

The capacities are the ones below, and this table is the only place they are
stated in prose; the constants are `MAX_UID_RANGES` and `MAX_CIDRS` in
`flux-core/src/admission.rs` and `SELF_CAPACITY` in `flux-core/src/steer.rs`.

| Object | Capacity | Basis |
|---|---:|---|
| Canonical UID ranges | 1024 | blacklist range subtraction over active users (§1.4) emits ~4–32 ranges even on multi-user devices with >1000 apps; ceiling bounds worst-case rule count (1030 rules/family under the `R + 6` `FR_ACT_GOTO` dispatcher, §8.3) |
| User prefixes | 65 536 per family | §1.6.1; weighted 2-color ORTC compresses redundant subtree routes before emission (§8.3) |
| Addresses of this device | 1024 per family | a phone carries a few dozen; the maps are preallocated, so the figure is also their fixed size |

Contiguous UIDs share an entry rule at priority `8990` (§8.3) that jumps into
four shared protocol/port dispatch rules across `8992..=8995` (while `8991`
skips unselected UIDs straight to `8996`), so each family carries `R + 6` rules
when `R > 0` (and `0` rules when `R == 0`). With range subtraction in blacklist
mode, selecting every app across active users emits one range per user plus one
split per excluded app; the worst case — 1024 disjoint ranges — is 1030 rules
per family (4× fewer than `4R` flat rules).
What a rule costs is §2.2.4.

Exceeding a capacity refuses the candidate policy and keeps the current one
(§11.2.3). Nothing is truncated.

### 1.6.4 The self-address maps hold what the kernel reports, unfiltered

The steering program asks one question of an address: "is this an address of
this device?" (§7). A tentative, deprecated or temporary address is one, so the
maps hold **every** address an `RTM_GETADDR` dump returns, whatever its flags,
and are synchronised in **three steps** around route reconciliation (§8.7):
(1) add newly observed addresses to `flux_self4`/`flux_self6`, (2) reconcile
capture routes to the new uplink `prefsrc`, and (3) prune vanished addresses
only after reconciliation succeeds. Removing an old address *before*
reconciliation would leave an in-flight route naming a source the steering
program no longer recognises. There is no flag filter and no eviction policy to
get wrong.

IPv6 privacy addresses rotate; a rotated-out address leaves the dump and
therefore the map. The capacity of §1.6.3 is two orders of magnitude above
what a phone holds, and a dump that would not fit fails the sync with
`self_addresses:E2BIG` rather than running with a partial set. Between the
kernel assigning a new address (`RTM_NEWADDR`) and the daemon processing that
event, a flow from the brand-new address is temporarily unrecognised (published
race, §2.2.3).

All of `127.0.0.0/8` is treated as this device by value; only `127.0.0.1` is an
address the kernel reports, and the rest of the block must not depend on that.

### 1.6.5 Every acceleration considered, and what came of it

| Technique | Conclusion |
|---|---|
| The older Flux's `PERFORMANCE_MODE` (`-m socket` plus a conntrack `--ctdir REPLY -j ACCEPT` fast path) | **Structurally superseded.** It existed to let established connections skip a chain walk. Here an established flow is an ordinary pair of local sockets: no Flux rule, program or table is consulted for its packets at all (§2.1) |
| The older Flux's `MSS_CLAMP_ENABLE` | **Structurally unnecessary here.** The app's TCP is **terminated** by a local transparent socket, so it travels app → loopback → local socket where the MTU is loopback's 65 536; sing-box to the server is a **separate** connection with a normally negotiated MSS. The app's TCP never crosses the carrier path, so the problem cannot arise. This is an inherent advantage of a terminating proxy over a forwarding one |
| The older Flux's `BLOCK_QUIC` | **Unnecessary, and at the wrong layer.** UDP is captured correctly and QUIC reaches sing-box. Forcing a TCP fallback because an egress lacks UDP relay is **policy**, and belongs in a sing-box route rule (`{"network":"udp","port":443,"outbound":"block"}`), not a Flux switch |
| `sk_msg` / sockmap in-kernel splice | **Rejected on two independent grounds.** It would require sing-box to put its own connected sockets into a sockmap, breaking the unmodified-official-binary rule (§9.7, and §3.8 on why the asset cannot simply be rebuilt); and splice only pays when the data is not transformed, whereas the point of a proxy is usually encryption. The SOCKMAP of §6.1 is not this: it holds four listeners for the lookup program to select, and redirects nothing |
| XDP | Not applicable. XDP is ingress-only and runs before the stack, so it has **no socket context** and cannot see a UID |
| `BPF_PROG_TYPE_SOCK_OPS` | **Forbidden.** It is a cgroup attach type, and §1.3 forbids cgroup attach entirely |
| GSO super-packets | **Already an acceleration, and free.** A captured flow crosses loopback as the superframe the app's stack built. **Measured** on SM-S9180, 2026-10-01: reads of 65 536 bytes at the listener, and bulk throughput not separable from plain `127.0.0.1` (§14.1) |
| per-UID byte and packet counters | **Retired.** No Flux code runs on established packets (§2.1); per-app accounting belongs to sing-box (§1.3.5), while Flux counts steered/miss/error lookups (§6.1) |

# Part 2: The data path and its failure semantics

## 2.1 The path

```
a selected app's socket: connect() / sendmsg()
 └─(1) the kernel's output route lookup for that flow                            §8.3
        rule pref 8990      uidrange ∋ sk_uid                       → goto 8992
        rule pref 8991      from all                                → goto 8996   unselected skip
        rule pref 8992/8993 ipproto tcp | udp, dport 53             → table 20261 a name lookup
        rule pref 8994/8995 ipproto tcp | udp                       → table 20260 anything else
        rule pref 8996      nop
          throw        <what the table sends direct>   → next rule: Android's own answer (Direct)
          local        <what it sends to the proxy>  dev flux0  src <uplink address>   metric 1
                                              → local delivery: out on lo, source = the uplink's address
          unreachable  <the same destination>                                          metric 2
                                              → answers only while the local route is not there: no route
        no UID rule selects the flow (another UID, uid 0) or non-TCP/UDP (ICMP, …)
                                              → pref 8991 jumps to 8996 (or falls past 8995): Android's own answer
 └─(2) loopback: transmitted on lo and received again with headers, GSO state and dst intact
 └─(3) socket lookup on receive
        a TCP SYN, or a UDP datagram no connected socket claims → sk_lookup program flux_steer   §7
          destination is not this device ∧ source is → the engine's listener, from flux_listeners[slot]
          that slot is empty                         → no socket at all, counted
        a later TCP segment → the established-socket hash finds the engine's accepted socket
 └─(4) the official sing-box TProxy inbound (flux-in-v4/v6) accepts or recvmsgs, original destination intact
        - TCP destination = the accepted socket's LocalAddr()
        - UDP destination = the IP(V6)_RECVORIGDSTADDR cmsg
 └─(5) sing-box's ordinary outbound socket (root, uid 0, which no rule selects) → Android routes it natively
        its replies to the app are addressed to the app's own address: ordinary local delivery
```

Four properties hold along the whole path:

- **IP and port are never rewritten**, and no packet is copied, re-injected or
  rebuilt. The packet the engine receives is the one the app's socket sent.
- **Flux decides once per flow, at the two moments the kernel already decides:**
  where the destination is (the route lookup) and which socket a new flow
  belongs to (the socket lookup). A packet of an established TCP flow runs no
  rule, table or program of Flux's.
- **An unselected flow is never looked at as a packet.** Its route lookup passes
  Flux's rules by comparing a UID (§2.2.4), and that is all.
- **Being armed is holding one descriptor.** Every `local` route hangs on the
  anchor `flux0`, which exists only while the daemon holds it open (§8.1).
  Closing it, on purpose or by dying, removes them all in the kernel — and
  leaves under each one the `unreachable` route that hangs on nothing (§8.8).

**Verified** against 5.15.202, step by step:

1. A rule matches on `flowi_uid` (`net/core/fib_rules.c:280-281`) and on the
   flow's transport (`net/ipv4/fib_rules.c:191`, `net/ipv6/fib6_rules.c:333`).
   `FR_ACT_GOTO` advances the scan directly to `rule->target`
   (`net/core/fib_rules.c:308-323`) and `FR_ACT_NOP` continues to the next rule
   (`:305-306`).
   `throw` makes the table answer `-EAGAIN` (`net/ipv4/fib_semantics.c:134-137`,
   `net/ipv6/route.c:1042`), and `fib_rules_lookup` goes on to the next rule on
   exactly that value (`net/core/fib_rules.c:329`). `unreachable` makes it
   answer `-EHOSTUNREACH` (`net/ipv4/fib_semantics.c:126-129`), which ends the
   lookup. A rule that names a destination port compares it with the flow's
   (`net/ipv4/fib_rules.c:198-199`, `net/ipv6/fib6_rules.c:340-341`).
2. An output lookup that resolves to a `local` route takes the route's
   preferred source when the socket has none, sends through the loopback
   device, and marks the route `RTCF_LOCAL` (`net/ipv4/route.c:2812-2830`); such
   a route's input handler is `ip_local_deliver` (`net/ipv4/route.c:1662`).
   IPv6 does the same: device `lo` for `RTF_LOCAL` (`net/ipv6/route.c:1010-1014`),
   input `ip6_input` (`:1086-1099`), preferred source from the route
   (`include/net/ip6_route.h:133-141`).
3. `loopback_xmit` keeps the packet's dst (`drivers/net/loopback.c:83`), so the
   receive side does not route it again (`net/ipv4/ip_input.c:362`,
   `net/ipv6/ip6_input.c:65`) and delivers it locally whatever its destination
   address says.
4. The listener lookup runs attached `sk_lookup` programs before it consults
   the listener hash (`net/ipv4/inet_hashtables.c:348-349`,
   `net/ipv6/inet6_hashtables.c:206-207`); for TCP it is reached only after the
   established-socket lookup has missed (`include/net/inet_hashtables.h:357`).
   UDP runs them after the exact-match pass, which pre-empts only for a
   *connected* socket (`net/ipv4/udp.c:517-522`, `net/ipv6/udp.c:263-268`).

**Measured** end to end on SM-S9180 (5.15.211), 2026-10-01 and 2026-10-02, and
in a network namespace on 6.18: original destination and source intact for
TCP and UDP in both families, replies delivered, superframes crossing whole
(`tools/phase0/results/2026-10-01-sm-s9180-route-admission.txt`,
`2026-10-02-sm-s9180-route-admission-product.txt`). The `unreachable` routes
and the rules for port 53 are later than those device runs: they are
**Measured** in a network namespace on 6.18 only
(`2026-10-02-netns-floor-and-lookups.txt`), and the device run is owed (§20).

## 2.2 A policy in force is obeyed: proxied, or not at all

"Fail-open" was the wrong word for what earlier revisions guaranteed, and
"failure is Direct" was the wrong guarantee. A user who selects an app says
that its traffic is to go through the proxy. Sending that traffic to its real
destination because an engine died, a configuration was being switched or a
daemon was killed does the one thing the user asked not to happen, at the
moment they are least able to notice (C15).

**So the contract has two states and no third.** Under the Capability/Bootstrap
Gate (C17), a policy becomes *in force* at the moment cold-start prerequisites
all hold — initial netns, capable kernel/SELinux (proven by isolated probe),
valid `flux.toml` and `packages.list`, page-size-compatible `bin/sing-box`, and
a valid non-empty engine candidate (including cached/manual nodes on reboot) —
with the switch on and no `[ssid]` pause, **before** starting `sing-box`
(§8.7, §26). Once in force, it remains strictly in force across engine crashes,
reloads, bad updates, and daemon `SIGKILL` until the switch, `stop`, or an
`[ssid]` pause takes it out again. While it is in force:

| What the configuration says about a flow | What becomes of it |
|---|---|
| direct: the UID is not selected, the destination is reserved or listed direct, or `[network]` excludes the default network | **Direct.** Android's own route, exactly as if Flux were not installed. Flux is not on the path |
| to the proxy, and an engine generation is committed | **proxied** |
| to the proxy, and no engine generation is committed: at start, during a switch, after the engine died, on a configuration the engine rejects | **held**: delivered to this device, where nobody receives it. It is dropped or reset and counted as a miss; it is never direct and never another socket's (§2.2.2) |
| to the proxy, and there is nothing to deliver it through: the daemon is dead, the anchor could not be opened, the family has no uplink | **no route**: the kernel refuses it at once with "host unreachable" |
| to the proxy, engine listening, but its event loop is wedged | not detectable here; there is no heartbeat (§2.2.3(3)) |

When no policy is in force, nothing of Flux is in the kernel and every flow
is Direct (§2.2.1).

`../guide/` MUST NOT say "anything that fails stays direct", and MUST NOT say
"no failure can ever break your network". The honest sentence is the product
one: a selected app is proxied or it is offline, and `status` says which.

**There is no verdict of Flux's own to get wrong in either direction.**
"Direct" is always the kernel carrying on with the next rule: `throw`, a rule
that does not match, and a table with no route for the destination all mean
"ask Android". "No route" is always a route of type `unreachable`. Neither is
a branch in code Flux runs.

### 2.2.1 Direct, and why each case is

Each of these is Direct, and each is a state of the kernel's tables rather than
a branch in code Flux runs. They are of two kinds.

**By configuration**, while a policy is in force:

- no rule selects the flow's UID — **this is the unselected floor** (§2.2.4);
- the flow is not TCP or UDP: the rules name both transports and nothing else;
- the destination is reserved, is one of this device's own addresses, or is
  direct by the user's list. Private address space is the user's list's to
  say (§11.2.3), and a name lookup ignores that list (§8.3);
- the default network of that family is of a class `[network]` turned off;
- the socket names an explicit output device via `SO_BINDTODEVICE` or per-packet
  ancillary `IP_PKTINFO` (`ipi_ifindex`) / `IPV6_PKTINFO` (`ipi6_ifindex`). A
  lookup that sets `oif != 0` bypasses **both** armed `RTN_LOCAL dev flux0`
  capture routes **and** the C15 `RTN_UNREACHABLE` floor (**Measured**
  2026-10-01 and Linux 6.18 `veth` wire capture, 2026-12-16): on IPv6
  (`ip6_pol_route`), both `RTN_LOCAL` (`oif = flux0`) and `RTN_UNREACHABLE`
  (`nh_dev = lo`) fail `RT6_LOOKUP_F_IFACE` and fall through (`-EAGAIN`) to
  Android's per-interface uplink table; on IPv4 (`ip_route_output_key_hash_rcu`),
  a non-zero `flowi4_oif` overrides FIB lookup errors (including `unreachable`,
  `prohibit`, and `blackhole` routes and rules) with an on-link route out the
  named device (escaping directly on `NOARP` cellular interfaces such as
  `rmnet_data*` / `ccmni*` / `v4-*` and emitting ARP on Ethernet/Wi-Fi). Since
  Linux 5.7 (commit `c427bfec18f2`), unprivileged processes may call
  `SO_BINDTODEVICE` on interfaces in their namespace, and `IP_PKTINFO` /
  `IPV6_PKTINFO` are always unprivileged. Pure route-admission without cgroup
  or netfilter hooks cannot intercept explicit `oif`-bound sockets (published
  structural boundary, §2.2.3).
- **Post-close TCP `TIME_WAIT` / non-full-socket bare `ACK` or `RST` (0 bytes,
  metadata only).** When a selected client TCP socket closes and enters
  `TCP_TIME_WAIT` (or is already gone), Linux replaces `struct sock` with
  `struct inet_timewait_sock`, which carries no `tw_uid` (`sk_fullsock == false`).
  If a late segment (such as a `FIN` or out-of-window packet) arrives from the
  local engine, `tcp_v4_send_ack()` / `tcp_v4_send_reset()` and
  `tcp_v6_send_response()` emit the reply via the per-netns control socket
  (`sock_net_uid` → UID `0`), bypassing `uidrange` policy rules and sending a
  bare 0-byte `ACK` or `RST` (`src:sport → dst:dport`, zero payload, zero
  `SYN`, zero SNI) onto the physical uplink (**Measured** on `SM-S9180`
  `5.15.211` `rmnet_data0` IPv6, 2026-12-16). On FakeIP flows the destination
  is the local synthetic address (`198.18.0.0/15` / `2001:db8:f::/48`), not
  the remote server; only literal-IP TCP flows expose the destination IP:port.
  Classic `iptables -m owner` shares the same limitation without `CONNMARK`;
  suppressing it would require `fwmark` / `CONNMARK` / per-uplink `tc` egress
  BPF hooks, all prohibited by §3.1.

**Because no policy is in force**, in which case Flux has nothing in the
kernel at all:

- the switch is off, `stop` was given, or `[ssid]` pauses (§26, §29.5). A
  switch file whose state cannot be read counts as off: it cannot be shown to
  be on, and a user who turned it off must not be held by a read error
  (§11.1);
- the daemon has not started yet in this boot. `service.sh` runs at
  late_start; between boot and its first reconciliation nothing selects
  anything (§25);
- cold-start Capability/Bootstrap Gate is not yet met (C17, §23.1): `flux.toml`
  or `packages.list` is unreadable or invalid, no non-empty engine candidate
  exists yet (e.g. fresh install with `engine_config_unfilled`), the engine
  binary is missing or incompatible with the host page size (§3.8), or the
  isolated kernel/SELinux capability probe fails (`bpf_denied`, `steer_*`,
  `anchor_unavailable`, `pidfd_getfd:*`). `status` reports the concrete error
  token and `traffic = "direct"`;
- the daemon is not in the network namespace the apps are in (§3.9).

One case of each kind is narrower than it sounds. **Rules deleted from
outside** — netd flushes every rule above priority 0 when it restarts (§3.1)
— leave the selected UIDs unselected, hence Direct, until the deletion's own
event has been handled, which is the next thing the daemon does. And a
**write the kernel refuses while a policy is first being put in force** ends
that transition where it stands: the UIDs whose rules were not yet written
are still Direct, the error is in `status`, and the next event or the retry
of §10.5 goes again. Both are states in which a selected flow is Direct
without the configuration having said so, and both are published here rather
than papered over. Neither lasts longer than it takes the daemon to be
scheduled, unless the kernel keeps refusing.

### 2.2.2 Held, or no route: what a flow sent to the proxy gets instead of Direct

- **A flow whose listener slot is empty gets no socket.** The steering
  program answers `SK_DROP` (§7), so the lookup ends there instead of falling
  through to the ordinary tables. This matters: a socket bound to the flow's
  port on every address — any app can hold one — is exactly what the ordinary
  tables would find next. **Measured** in a network namespace on 6.18,
  2026-10-02: with the verdict `SK_PASS`, an admitted IPv4 datagram was
  delivered to such a bystander socket. With `SK_DROP`, neither TCP nor UDP in
  either family reaches one, there and on SM-S9180 (5.15.211). The app sees a
  timeout on IPv4 and a reset on IPv6, for the reason given in §2.4. An IPv4
  SYN that is dropped is sent again by the app's own stack, so **a connection
  attempted while there is no engine is carried by the next one**, if it comes
  back before the app gives up (**Measured** in a network namespace on 6.18,
  2026-10-02; the device suite of §15.1 asserts the same and has not yet run
  on this revision).
- **A flow whose capture route is not there is refused by the floor.** Under
  every destination the policy sends to the proxy there is an `unreachable`
  route of a worse metric than the capture route (§8.3). It has no device and
  no source, so nothing takes it away but a write of Flux's, and it answers
  the moment the capture route above it is gone. **Measured** in a network
  namespace on 6.18, 2026-10-02: with the anchor deleted, and with the process
  holding it killed, a selected UID's connect is refused at once with
  `EHOSTUNREACH` in both families, while a listed-direct destination and
  another UID are direct.
- **A capture route that names a source the device no longer has holds the
  flow by itself.** Between an address disappearing and the reconciliation
  that follows, the route is still there and the kernel will not send from an
  address that is not its own (`net/ipv4/route.c:2729-2733`): a connect fails
  with `ENETUNREACH`. **Measured** in a network namespace, 2026-10-02. This
  corrects earlier text that had the kernel remove the route (§8.3).
- **An admitted TCP flow is reset before capture is withdrawn from it** (§7.6).
  A flow MUST NOT change path mid-life: its next segment would otherwise be
  routed to the real destination, which has never heard of the connection.
- **A selection the kernel refuses** (`bpf_sk_assign` failing) is treated as an
  empty slot: no socket, counted as `error`.

Two cases fall outside what Flux can order, and are published rather than
papered over:

- **A killed daemon cannot reset anything.** The kernel removes the capture
  routes with the anchor, and the engine — which dies with the daemon,
  §13.3 — closes its sockets, which ends each proxied TCP flow from the engine's
  side. A segment the app sends in that instant now meets the floor and goes
  nowhere, where earlier revisions let Android route it to the real
  destination. (**Inferred** from §8.8; the suites assert the floor for new
  flows, not for a segment in flight.)
- **UDP is not reset.** A UDP "flow" is only a socket that keeps sending, and
  there is nothing to destroy that the app would not immediately recreate.
  When the configuration makes a destination direct, its next datagram is
  direct. `SOCK_DESTROY` for UDP exists in the kernel; destroying sockets an
  app is still using to no effect is not a guarantee worth the breakage.

**Who lifts a hold.** An engine generation being committed turns "held" into
"proxied" by itself. "No route" after the daemon died lasts until its
supervisor has started another (§13.2.2), which reconciles from what it finds.
When there is to be no other daemon, the user says so: `fluxd stop` and
`fluxd disable` remove what a dead one left (§10.6), and so does a reboot.

### 2.2.3 Boundaries that cannot be removed, and are therefore published

1. **Only flows this device originates (no hotspot / tethering).** A rule
   selects on the UID of the socket asking for a route. A packet forwarded for
   a hotspot client asks through the input path and has no such socket, and
   Android's IPv6 tether offload (`offload.c:64-247`) bypasses routing entirely
   on TC ingress. Hotspot is permanently out of scope (C17); `[network]
   hotspot` is a parse error (§11.2).
2. **Late control packets.** A reset or a final ACK the stack sends after its
   socket is gone is routed with the namespace's root UID
   (`include/net/sock.h:2111-2114`, `net/ipv4/tcp_ipv4.c:814`), that is, by
   Android. No tuple tombstone is kept.
3. **A wedged event loop is undetectable.** If the engine process is alive and
   its listener still exists but the event loop has stopped, this data plane
   cannot tell, and new flows are admitted and stall. There is **no**
   heartbeat, periodic probe or watchdog packet. A dead engine is different:
   its sockets leave their slots by themselves and the daemon is woken by its
   pidfd.
4. **Per-app data usage follows the engine, not the app.** The app's leg is on
   loopback and the only leg on the physical link belongs to the engine, a root
   socket. AOSP keys its per-UID statistics by socket UID and interface
   (`clone/aosp-Connectivity/bpf/progs/netd.c:570`), so proxied bytes appear
   against uid 0 on the uplink. Flux does not falsify TrafficStats to move them
   back. **Measured** on SM-S9180, 2026-10-02, in netd's own accounting maps: a
   400 000-byte download by a selected UID added about 409 000 received bytes
   to (that UID, `lo`) and about 426 000 to (uid 0, the uplink), and no row for
   (that UID, the uplink) exists at all. What a settings screen then shows is
   **Inferred** from that: per-network usage is built from the per-interface
   rows, and loopback is not a network. The map without an interface in its
   key, which `TrafficStats` reads per UID, counts the loopback leg, so an app
   that measures itself still sees its own bytes once. Common to every proxy
   that terminates the flow locally.
5. **`[interfaces]` is deleted, and `[network]` is about the default network.**
   Capture is by app UID, never by interface name: a `flux.toml` that still
   contains `[interfaces]` or `[capture]` MUST fail to parse, naming the table.
   `[network] wifi` / `cellular` decide per family from the class of that
   family's **default** network (§8.6): when the class is turned off, the
   family has no capture route and every selected flow in it is Direct. A
   socket an app bound to a different network through the Android API is not
   told apart (§3.6). The table MUST NOT be a compatibility key.
6. **Proxied traffic loses the app's DSCP marking, and every other per-app
   treatment at the physical interface.** The app's packets never reach a
   physical device, so egress classifiers there — AOSP's `dscpPolicy`
   (`DscpPolicyTracker.java:50-51`), a vendor's accounting or QoS programs —
   see only the engine's root-owned leg.
7. **netfilter sees the loopback leg as a local connection.** A captured flow
   traverses `OUTPUT` and `INPUT` on `lo` once and holds one conntrack entry
   there; the engine's outbound connection is a second, unrelated flow
   (**Inferred** from the path of §2.1). A device whose firewall drops `lo`
   traffic by UID would drop captured flows. **Measured** fine on SM-S9180;
   `observe.sh` section 4 records the chains for any other device.
8. **Android's own cgroup programs run on the loopback leg, with the app's
   UID.** The owner firewall therefore still applies to a captured app — if
   Android blocks the app, the block holds (§3.2) — with one exemption AOSP
   makes for loopback: the background-network restriction
   (`netd.c:476`, `if (skb->ifindex == 1) enabledRules &= ~BACKGROUND_MATCH`).
   A selected app that Android would have cut off for being in the background
   still reaches the proxy. (**Inferred** from that line.)
9. **Android's loopback access check looks at these flows (2027 reconsideration
   trigger).** Since the 25Q4 release train, netd's egress program looks up the
   receiving socket of each new loopback flow (`android17-qpr2-release/bpf/progs/netd.c:642-653, 806-807, 1023-1028`).
   On Android 16 (SM-S9180, **Measured** 2026-10-01 and 2026-12-15),
   `loopback_permission_enabled_map[0]` is `false`, nothing is blocked, and
   each new flow runs `sk_lookup` twice (§6.1). Once a future Android 18
   (`27Q2`) release flips that flag to `true`, netd will drop `lo` TCP
   SYN/SYN-ACK and UDP for SDK-`27Q2+` apps without `USE_LOOPBACK_INTERFACE`
   and cross-profile loopback traffic across **every** `lo`-based Android
   TProxy architecture (including iptables TPROXY and veth). That flip is
   registered as the explicit external reconsideration trigger for this
   backbone (`../decisions.md`, `../roadmap.md`).
10. **A selected app cannot be reached from a destination its policy sends to
    the proxy.** A reply is routed like any other flow of that UID: by
    destination. When the peer's address is one the table delivers locally,
    the reply to a connection the app *accepted* is delivered to this device
    instead of to the peer, and the connection never completes. **Measured**
    in a network namespace on 6.18, 2026-10-02: a neighbour connects to a
    selected UID's listener while its prefix is thrown, and times out once it
    is not. This has always held for public peers. It holds for the local
    network exactly when the configuration does not list private space as
    direct, which is what the shipped one does and the main reason it does
    (§11.2.3). Android solves the same problem for its own VPNs with a bit in
    the socket mark, which Flux does not read (§3.1); the alternative and why
    it was not taken are in `../decisions.md`.
11. **What is held is held whatever it was going to be told.** Flux cannot
    evaluate the engine's rules. A destination handed to the engine is held
    while there is no engine, even if the engine's own rule for it is
    "direct". For a user who takes private space off the direct list, that
    includes the local network.
12. **Unprivileged `SO_BINDTODEVICE`, `IP_PKTINFO` / `IPV6_PKTINFO`, and
    `RTM_NEWADDR` arrival race.** Since Linux 5.7 (`c427bfec18f2`), a non-root
    socket calling `SO_BINDTODEVICE` on the uplink interface — or setting
    per-packet ancillary `IP_PKTINFO` (`ipi_ifindex`) / `IPV6_PKTINFO`
    (`ipi6_ifindex`) — bypasses **both** Flux's `local dev flux0` capture
    routes **and** the C15 `RTN_UNREACHABLE` floor (**Measured** 2026-10-01 and
    Linux 6.18 `veth` wire capture, 2026-12-16; see §2.2.1); Flux does not
    block those syscalls. Likewise, in the brief window between the kernel
    assigning a new IP (`RTM_NEWADDR`) and `fluxd` inserting it into
    `flux_self4`/`flux_self6` (§1.6.4), a flow from that brand-new address is
    temporarily unrecognised by `sk_lookup`.

### 2.2.4 What unselected traffic actually costs

Unselected traffic is **not** untouched, and saying so to users was wrong.
There is no per-packet cost. There are two per-lookup costs:

- **Every route lookup on the device compares the flow's UID against Flux's
  entry rules at priority `8990`** until one jumps to `8992` or priority `8991`
  jumps straight to `8996`: at most `R + 1` rule evaluations per family (`R`
  UID-range rules plus one `goto` skip jump, §1.6.3, §8.3) rather than `4R`.
  **Measured** on SM-S9180, 2026-10-01: 5.4 to 7.4 ns per rule per lookup, from
  16 to 1024 rules. A connected socket pays it when it connects, not per packet;
  an unconnected UDP socket pays it per datagram sent; and a received packet
  that is not matched to an established socket pays it on the input side.
  Android's own rule list, several dozen entries long, is walked the same way.
- **Every listener lookup on the device runs the steering program** while the
  daemon is enabled: an incoming TCP SYN, and a UDP datagram that no connected
  socket claims. For traffic that is not Flux's it exits after inline
  loopback/link-local checks or at most one hash lookup, on finding that the
  destination is this device's (§7). Android's resolver and QUIC stacks use
  connected UDP sockets, which the kernel matches before any program runs.
  (**Inferred** from §7; not measured separately.)

So the honest user-facing sentence is "not taken over, does not enter the
proxy". The sentence "the kernel never even looks at it" is false.

## 2.3 Self-capture is unconstructible, not mitigated

"Could the engine's own outbound traffic be captured again, looping forever?" is
the question every reviewer asks. Comparable projects genuinely need a
self-exclusion mechanism: `clone/bpf2socks/connect_prog.c:226-237` compares
**GIDs** (because app-side UIDs can be shared),
`clone/AndroidTProxyShell/tproxy.sh:1002` uses
`-m owner --uid-owner $CORE_USER --gid-owner $CORE_GROUP -j ACCEPT`, and
`clone/dae/control/kern/tproxy.c:2362-2391` combines a cookie→pid map with
`dae_socket_mark` in a three-way test.

**Flux needs none of them, because the policy is an allowlist rather than a
blocklist.** The argument:

1. Flux's rules name **only selected UIDs**. A flow no rule names is not
   "checked and let through"; Flux's table is never consulted for it.
2. §1.4 refuses `appId` 0. sing-box runs as root, uid 0, so it is
   **structurally incapable of being selected** — no spelling of any entry
   composes to it. The planner MUST never emit a rule whose range contains
   uid 0.
3. A lookup made without a socket — a reset, a reply the stack generates, the
   input path — carries the namespace's root UID. **Failing to resolve a UID
   therefore means no capture, not a wrong capture.** A blocklist inverts
   this: there, a failed resolution means "matched no exclusion" and the flow
   *is* captured, which is what creates the loop.
4. The engine's three kinds of traffic, individually:
   - **upstream proxy connections** (sing-box to the remote server): a root
     socket, uid 0 ⇒ no rule ⇒ Android's route;
   - **upstream DNS**: the same — this is also why §1.3.1 can capture the
     app's system DNS without swallowing the engine's;
   - **replies to the app** (the accepted TCP socket, the UDP write-back
     socket): addressed to the app's own address, which the kernel's `local`
     rule at priority 0 answers before Flux's rules are reached, and sent by
     uid 0 besides.
5. The steering program cannot hand the engine its own traffic either. It
   claims only a flow whose destination is not this device and whose source
   is (§7); the engine's outbound leaves on a physical interface and never
   reaches a local socket lookup, and anything it sends to this device has a
   destination that is this device.

**Self-capture is not "mitigated"; it cannot be constructed.** Flux therefore has
no engine-specific mark, no GID bypass and no upstream-destination exception.
Adding any of them would add cost and configuration surface against a threat
that does not exist.

**One invariant carries the whole argument:** no rule's range may contain uid 0
(enforced by the parser, §11.2), and the engine MUST never run as a selected
app's UID (fixed root, §13.3). Breaking either one is what would open the loop.
A platform uid other than 0 — 1000 or 2000, say — is not part of this argument:
it is not the engine, capturing it loops nothing, and §1.4 leaves that choice to
the user with a warning.

## 2.4 TX to RX is the kernel's loopback

A captured packet has to stop being something the app transmitted and become
something the engine receives. Flux does not do that; `lo` does, as it does for
every local connection on the device. What used to be a catalogue of invariants
a private receive path had to re-establish by hand is now a catalogue of what
the kernel's own path was observed to do.

| Kind | What happens | Evidence |
|---|---|---|
| TCP segmentation offload | the superframe crosses whole; the listener reads up to 65 536 bytes at a time | **Measured** SM-S9180, 2026-10-01; loopback advertises `NETIF_F_GSO_SOFTWARE` (`drivers/net/loopback.c:177-187`) |
| UDP `UDP_SEGMENT` superframe | arrives as the individual datagrams the app asked for | **Measured** SM-S9180, 2026-10-01: four 256-byte datagrams |
| Checksums | neither computed nor verified: loopback advertises `NETIF_F_HW_CSUM` and `NETIF_F_RXCSUM` | **Verified** same lines; consistent with the bulk figures of §14.1 |
| Original destination | TCP: the accepted socket's local name. UDP: the `ORIGDSTADDR` cmsg | **Measured**, both families |
| Source address | the route's preferred source — the uplink's address — unless the socket bound one | **Measured**; **Verified** `net/ipv4/route.c:2812-2816` |
| A second SYN on a 4-tuple still in `TIME_WAIT` | recycled by the kernel through the same lookup | **Measured** SM-S9180, 2026-10-01 |
| The engine holds an unconnected UDP socket bound to the flow's destination (its write-back socket) | the listener still receives every later datagram: an unconnected exact match does not pre-empt the program | **Measured** on 5.15 and 6.18; **Verified** `net/ipv4/udp.c:517-522` |
| IP fragments | reassembled by local delivery before the socket lookup, like any loopback traffic | **Measured** netns 6.18, 2026-12-15 (100% fragmented UDP4 and UDP6 reassembly delivered intact to `sk_lookup`) |
| A socket bound to a device | not captured (§2.2.1) | **Measured** |
| No listener in the slot, IPv4 | the SYN is dropped, not refused: the stack would have to answer from the foreign destination address, and only a transparent socket may send from an address this device does not hold (`net/ipv4/tcp_ipv4.c:798`, `net/ipv4/route.c:2729-2731`) | **Measured** SM-S9180, 2026-10-01 |
| No listener in the slot, IPv6 | refused: IPv6 has no such source check | **Inferred** from source; the suites assert "no socket", not which of the two |

**Why no ordinary socket can stand in for the listener on IPv4.** "An address
this device holds" is decided by the kernel's `local` table alone
(`net/ipv4/devinet.c:150-168`). Flux's `local` routes live in its own table, so
a captured destination never becomes an address of the device: a non-transparent
socket that somehow received a captured SYN could not send the SYN-ACK
(`net/ipv4/inet_connection_sock.c:618-632`, `include/net/inet_sock.h:365`).
IPv6 has no equivalent, and UDP needs no reply at all; for those the guarantee
is the steering program's verdict alone (§2.2.2), which is why that verdict is
a drop and not a pass.

There is no worker, no queue and no scheduling policy on this path, so none of
them can be full, late or in the wrong context.

---

# Part 3: Android platform facts every implementer needs

## 3.1 netd, fwmark and the RPDB

Android's socket fwmark is a packed 32-bit value encoding the netId,
`explicitlySelected`, `protectedFromVpn`, permission bits and vendor bits. netd
implements VPN, explicit network, implicit and default network, and
prohibit/unreachable behaviour with a set of rules keyed on UID ranges, fwmark
and `iif lo`, at priorities 10000 to 32000
(`clone/aosp-netd/server/RouteController.h:34-85`). This is **not** desktop
Linux's three `local` / `main` / `default` rules.

Flux therefore MUST NOT read or write a packet's fwmark, MUST NOT guess a "free"
mark for itself, MUST NOT flush, reorder or reuse a netd rule, and MUST NOT
assume that the `main` table or the current default route is the app's real
network. Three consequences shape the design:

- **Flux's rules sit just below netd's whole block, at 8990..=8996 (§8.3).**
  They are consulted first, they answer only for the flows they select, and
  every other lookup reaches netd's rules unchanged.
- **Network facts are asked, not read.** Which interface the engine would use
  and with which source address is a route query put to the kernel as uid 0
  (§8.6). Reading a routing table and guessing which one netd would pick is
  exactly the assumption this section forbids.
- **netd deletes Flux's rules when it restarts.** Its initialisation flushes
  every rule whose priority is not 0
  (`clone/aosp-netd/server/RouteController.cpp:1253-1258`, called at `:1302`),
  and it restarts whenever `system_server` crashes. This is routine, not an
  attack: the deletion arrives as rule events and the next reconciliation puts
  the rules back (§8.7). **Measured** in a network namespace, 2026-10-02: after
  a foreign delete of every rule at Flux's priority, the selected UID is Direct
  until the event is handled and captured again after it. This is one of the
  two ways a selected flow can be Direct without the configuration having said
  so (§2.2.1).

## 3.2 The root cgroup's SOCK_ADDR slots

**Fact, as measured:** on a clean Phase 0 re-measurement the root cgroup's
`SOCK_ADDR` attach list was **empty**. **Inference, and the reason that fact
changes nothing:** an AOSP program being loaded is not the same as being
attached, the system may still attach dynamically depending on runtime
conditions, and an ancestor holding `flags=0` prevents safe coexistence
regardless.

State the two separately. An earlier draft compressed them into "the root cgroup
is currently full", which the measurement then contradicted — and a reader who
found the fact wrong had no way to see that the conclusion did not depend on it.
The honest form is: **observed empty at the time of measurement; neither
lifecycle nor coexistence can be guaranteed by one snapshot.**

**The product conclusion is unchanged, and is not derived from the snapshot:
Flux attaches no cgroup BPF program of any kind, and moves neither apps nor
sing-box into a cgroup of its own.**

Android's own cgroup programs keep running on a captured flow, and that is the
intended arrangement rather than a side effect. The app's packets leave its
socket through `lo`, so netd's egress program sees them with the app's UID and
applies the owner firewall exactly as it would on any interface
(`clone/aosp-Connectivity/bpf/progs/netd.c:465-476`). **If Android's firewall
drops the app, the drop holds; Flux does not circumvent it.** **Measured** on
SM-S9180, 2026-10-01: netd's egress program runs on captured flows
(`tools/phase0/results/2026-10-01-sm-s9180-route-admission.txt`, section 4).
The two respects in which the loopback leg is treated differently from a
physical one are §2.2.3(8) and (9).

See `../decisions.md` for the source review this rests on.

## 3.4 CLAT464 needs nothing

On an IPv6-only cellular network AOSP's `ClatCoordinator` creates a `v4-*`
raw-IP TUN and translates the IPv4 it carries. Neither end of a captured flow
needs to know:

- A selected app's IPv4 flow is answered by Flux's rule before it would have
  been routed into `v4-*`. It is delivered on loopback as IPv4 and never
  translated.
- The engine's own IPv4 outbound is a root socket Android routes into `v4-*`
  like any other, where it is translated as usual.
- The IPv4 uplink the daemon sees is therefore the `v4-*` interface, with the
  CLAT address as source. Its **class** is that of the interface it translates
  for: `v4-rmnet_data0` is cellular because `rmnet_data0` is (§8.6).

**Flux never deletes, moves or replaces an AOSP filter**, and has no ordering
relationship with CLAT's programs to maintain.

(**Inferred** from §2.1 and §8.6. Not measured: the measurement device's
carrier is native dual-stack. The classification of a `v4-*` name is covered by
host tests.)

## 3.5 VPN and TUN

- **A selected app does not ride a system VPN.** Flux's rules precede netd's
  VPN rules (§3.1), so a selected app's flow is answered before the VPN's UID
  rules are consulted. The two do not compose. An app that must use the system
  VPN is removed from `[apps]`. There is no "VPN first" switch.
- **The engine egresses as root.** What uid 0 would use is what the daemon asks
  the kernel (§8.6), so the capture route's source and the `[network]` class
  are those of the network root sockets use, whatever that is on the device.
- What a VPN provider's own UID sends is that provider's outer socket, and is
  classified on that UID like any other app.
- Always-on and lockdown VPNs remain Android's business.
- **The anchor is a TAP device, and Android is told of it like any other
  link.** Nothing configures it: it has no address and belongs to no netd
  network (**Measured** on SM-S9180, 2026-10-01). Flux reads and writes
  nothing on it; it exists to be a device a route can name (§8.1).

## 3.6 Explicit networks and outbound identity

When an app binds a socket to Wi-Fi or cellular through the Android API, netd
expresses that choice in the socket's fwmark and honours it in rules that come
after Flux's (§3.1). So the socket is captured like any other socket of a
selected app, and what it asked for is not seen:

- the sing-box outbound is a new socket in a root process and **does not
  inherit** the app's netId, VPN protection or per-flow network identity. Flux
  uses whatever network Android selects for that root socket;
- `[network]` judges the class of the **default** network, not of the network
  the app chose (§2.2.3(5));
- this holds for private destinations too, wherever the configuration does
  not list them as direct (§11.2.3). An app that binds a socket to a network
  with no Internet access in order to reach something at a private address on
  it — a device being set up over its own access point, a carrier's MMS
  proxy — is then dialled for by the engine from the default network, and
  fails. The shipped configuration lists private space as direct, and that is
  one of the reasons.

A socket bound with `SO_BINDTODEVICE` is the exception in the other direction:
it is not captured at all (§2.2.1).

Users who need explicit control can use the official CLI's outbound
`bind_interface` or `routing_mark` and own the consequences. `network_strategy`
depends on the Android/Apple graphical client's platform interface; it is not an
automatic network bridge for the bare CLI Flux runs. **Flux does not claim to
preserve the app's Android network selection.**

The platform dependency is explicit in the
[`network_strategy` documentation](https://sing-box.sagernet.org/configuration/shared/dial/#network_strategy)
and in official 1.14.1's
[`common/dialer/default.go`](https://github.com/SagerNet/sing-box/blob/1ac1a339cb1223e9c70eae14c44411c75033c02d/common/dialer/default.go#L99-L124).

### 3.6.1 Campus and captive networks

Admission readiness, Android network validation, and remote service
reachability are separate facts. `Active` means Flux has established its local
capture and listener path; it MUST NOT be described as proof that a proxy
server, DNS server or Internet endpoint is reachable. A route event does not
prove captive authentication has completed, nor does authentication guarantee
a new route event (§29.4).

Android's captive portal UI may bind itself to the network being authenticated.
Capturing that app and replacing its connection with an engine outbound can
change this identity as described above, and C16's port-53 capture otherwise
breaks portal-domain resolution before authentication. The shipped `flux.toml`
starts with `list = []` and documents `com.google.android.captiveportallogin`
and `com.android.captiveportallogin` commented out in place (with missing-package
sibling tolerance so uncommenting both works cleanly across GMS and
AOSP/LineageOS ROMs). When preserving the original Android network context for
an app is required, the user excludes that app from UID selection or lists the
destination as direct. A sing-box `DIRECT` outbound still creates a new
root-owned connection; it is not equivalent to leaving the original flow
uncaptured.

DNS and service routing remain the user's sing-box policy. A rule matching the
original DNS server's destination can forward DNS before `hijack-dns`;
matching the DNS question's domain belongs in `dns.rules` with an explicit
resolver. For the Android bare CLI, `type: local` does not imply access to the
network's Android DNS configuration. A destination the configuration sends
direct never reaches these engine rules; a name lookup always does, whatever
its destination (§1.3.3 ④, §8.3).

Flux adds no captive-network mode, gateway polling or automatic proxy bypass.
The existing SSID pause expresses an explicit user policy, not a diagnosis or
an automatic authentication detector. Protocol choice and upstream routing
stay in the template. The source evidence is preserved in Git history
(`git show 8be517c:docs/history/network-reference-research-2026-09-15.md`).

## 3.7 GKI, OEM, SELinux and root managers

API level, kernel version string, GKI defconfig, OEM backports, SELinux domain
and root provider permissions are independent dimensions, none of which implies
another. Flux **maintains no device catalogue** and never infers a capability
from a string allowlist.

Normal activation runs an isolated capability probe first (creating the real
maps, loading the real program through the real verifier, attaching a netns
link inside an `unshare(CLONE_NEWNET)` thread, opening a probe TAP anchor, and
verifying cross-process `pidfd_getfd` via `fork()`, §12). Under C17, a
capability failure on cold start leaves **no policy in force** (fail-loud
Direct, with the **first concrete error** in `status`); once a policy has been
armed, subsequent runtime failures keep the floor in place (§8.7). Injecting
broad sepolicy to widen device compatibility is forbidden.

**Nothing here depends on the KMI.** Every kernel interface Flux uses is stable
userspace ABI (§1.1), enabled across AOSP stock GKI `5.15`, `6.1`, `6.6`,
`6.12`, and `6.18` (`../decisions.md`). A kernel module's
dependencies are whatever symbols one particular build happened to export, and
that is the property that retired the module: it loaded on the measurement
device's untrimmed third-party kernel and needed eight symbols a stock GKI
build does not export (`../decisions.md`).

## 3.8 4 KiB and 16 KiB

Android 15+ allows a 16 KiB base-page kernel, and the API level does not imply
the page size. Official arm64 `sing-box` CLI assets (verified through `1.14.9`,
2026-12-11) still carry `p_align == 0x1000` (with 3 of 4 `PT_LOAD` segments
violating 16 KiB `(p_offset % page_size) == (p_vaddr % page_size)` congruence),
and `zipalign` cannot modify ELF program headers. Rather than hardcoding
`page_size == 4096`, Flux inspects `bin/sing-box` dynamically at runtime via
`flux_core::elf::supports_page_size` against `sysconf(_SC_PAGESIZE)` — checking
both `p_align >= page_size` and `(p_offset % page_size) == (p_vaddr % page_size)`
(C17). As soon as an official upstream release ships 16 KiB-aligned arm64
binaries, Flux activates on 16 KiB devices automatically without code changes
while preserving C7 (never patching or rebuilding the official engine).

On an incompatible page size, cold start starts no engine, arms no policy
(fail-loud Direct, C17), and reports `unsupported_page_size:<ps>` in `status`.
Packaging measures the selected asset's actual load alignment and records it in
`build-info.toml`.

`fluxd` itself is always built 16 KiB aligned, for installation and diagnostic
hygiene: on a 16 KiB device it runs cleanly to produce a definite diagnosis.

## 3.9 netns

The policy rules, the anchor, the steering link and the sing-box listeners all
live in the current network namespace. `fluxd` and sing-box MUST be in the
initial netns where Android's apps run. At startup, compare the inodes of
`/proc/self/ns/net` and `/proc/1/ns/net`; a mismatch means Inactive with an
error, and nothing is written: a policy put in force in another namespace
would hold nobody. **Magisk's mount namespace is not a network namespace**,
and confusing the two is the likely cause of a mismatch here.

---

# Part 4: Kernel mechanisms this design depends on

Use this table to check a target device item by item. **Every entry MUST be
verified at activation by performing the real call successfully, never by
inspecting a version.** Each mechanism is cited where it lives in the 5.15
baseline; that is evidence that the baseline has it, not a gate.

**The GKI `android13-5.15` defconfig** (`arch/arm64/configs/gki_defconfig`)
carries what the mechanisms need: `CONFIG_BPF_SYSCALL=y`,
`CONFIG_IP_MULTIPLE_TABLES=y`, `CONFIG_IPV6_MULTIPLE_TABLES=y`,
`CONFIG_INET_UDP_DIAG=y`, `CONFIG_INET_DIAG_DESTROY=y`, `CONFIG_TUN=y`
(**Verified**, lines 5, 146, 163, 153, 154, 346). In 5.15 the sockmap is built
with `CONFIG_BPF_SYSCALL` alone (`net/core/Makefile:37`).

| Mechanism | Where in 5.15 | Purpose | Consequence of failure |
|---|---|---|---|
| Policy rules (`FR_ACT_TO_TBL`, `FR_ACT_GOTO` with `FRA_GOTO`, `FR_ACT_NOP`) selecting on `FRA_UID_RANGE`, `FRA_IP_PROTO` and `FRA_DPORT_RANGE`, tagged with `FRA_PROTOCOL`, IPv4 and IPv6 | `net/core/fib_rules.c:305-323`, `net/ipv4/fib_rules.c:191-199`, `net/ipv6/fib6_rules.c:333-341` | select a flow by UID, skip unselected UIDs in one jump, dispatch by transport and port, and own what was written | Inactive overall, and nothing in force |
| `RTN_THROW`, `RTN_LOCAL` and `RTN_UNREACHABLE` routes, told apart by metric, in tables of Flux's own | `net/ipv4/fib_semantics.c:126-137`, `net/ipv4/route.c:2812`, `net/ipv6/route.c:1010-1099` | the three answers a lookup can get | Inactive overall, and nothing in force |
| `RTM_GETROUTE` with `RTA_UID` | `net/ipv4/route.c:3305-3335` | ask the kernel what uid 0 would use | Inactive overall |
| `NETLINK_GET_STRICT_CHK` dumps with a protocol filter | `net/ipv4/fib_frontend.c:913-979` | dump only the routes that carry the tag, and be refused when a request was not understood | Inactive overall |
| TUN/TAP, non-persistent | `drivers/net/tun.c:636-686` | the anchor | Inactive, `anchor_unavailable`; held |
| `BPF_PROG_TYPE_SK_LOOKUP` with a netns link | `net/core/filter.c:10776-10952`, `kernel/bpf/net_namespace.c:476` | steering | Inactive overall; held |
| `BPF_MAP_TYPE_SOCKMAP` holding TCP listeners and UDP sockets, readable from the program as a referenced socket | `net/core/sock_map.c:391`, `:546-549`; `kernel/bpf/verifier.c:490-502` | the listener slots | Inactive overall |
| `bpf_sk_assign()` in `sk_lookup`, `bpf_sk_release()` | `net/core/filter.c:10776-10800` | select the listener | Inactive overall |
| `BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_PERCPU_ARRAY` | — | self addresses, counters | Inactive overall |
| `pidfd_open`, `pidfd_getfd` | `kernel/pid.c:641-688` | engine lifecycle; taking a reference to its listeners | Inactive overall |
| `NETLINK_SOCK_DIAG` (inet_diag) | — | verifying listener readiness | Inactive overall |
| `SOCK_DESTROY` | `CONFIG_INET_DIAG_DESTROY` | resetting flows that lose capture | a warning; the flow breaks later instead (§7.6) |
| `PR_SET_PDEATHSIG` | — | the engine dies with the daemon | Inactive overall |
| `signalfd` / `inotify` / `timerfd` / `epoll` | — | the reactor | Inactive overall |
| nl80211 over generic netlink | — | Wi-Fi class of an uplink (§8.6); the SSID dimension (§29) | no interface is classed Wi-Fi; `[ssid]` is inert |

"Inactive overall" is the state of the engine: no generation is committed.
What it means for the selected apps follows from §8.7 — a failure above the
rules and routes leaves them held, and a kernel that refuses the rules and
routes leaves nothing in force.

**Every one of these — including `FRA_DPORT_RANGE`, `RTN_UNREACHABLE`, and the
isolated `unshare(CLONE_NEWNET)` + cross-process `pidfd_getfd` capability probe
— was exercised successfully on SM-S9180 (5.15.211) on 2026-10-01, 2026-10-02,
and 2026-12-16, and in a network namespace on 6.18** — as root in KernelSU's
domain with SELinux enforcing, with no policy injected
(`tools/phase0/results/2026-12-16-sm-s9180-b1plus-c17.txt`). Magisk and APatch
have not been measured (§20 item 10).

**The context the program reads uses no ingress interface, on 5.15 or later.**
`struct bpf_sk_lookup` ends at `local_port` (`include/uapi/linux/bpf.h:6263-6278`)
on 5.15–5.16; `ingress_ifindex` arrived in Linux 5.17, and **Measured** on Linux
6.18.58.1 (`plane`), a packet delivered locally by `RTN_LOCAL dev flux0` carries
`rt_iif = flux0` (whose `ifindex` changes whenever the anchor is recreated), not
`lo` — so gating on `ingress_ifindex == lo` bypasses steering completely. Flux
therefore loads one version-agnostic 107-slot / `16 B` stack program whose
predicate uses addresses only (§7).

---

# Part 5: Crate and module structure

Three crates, one product binary, and no abstraction built for a single
implementation.

```text
Flux-rs/
├── Cargo.toml                     # [workspace] members = ["crates/flux-core","crates/fluxd","xtask"]
├── Cargo.lock                     # generated locally, not version-controlled
├── rust-toolchain.toml            # stable channel; targets = ["aarch64-linux-android"]
├── LICENSE / README.md / CHANGELOG.md / THIRD_PARTY_NOTICES.md
├── crates/
│   ├── flux-core/                 # pure logic: no libc, no syscalls, testable anywhere
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── config.rs          # unified flux.toml parse, canonicalise, hard ceilings
│   │       ├── selector.rs        # multi-user package/UID range-subtraction, 2A tolerance
│   │       ├── android.rs         # pure ABX/XML settings_global parser & VPN service query parser
│   │       ├── cidr.rs            # CIDR canonicalise, the reserved set, the private prefixes
│   │       ├── admission.rs       # §8.3 plan: rules, routes and floors; §10.5 transition order
│   │       ├── egress.rs          # §8.6 class of an uplink
│   │       ├── elf.rs             # §3.8 pure ELF64 PT_LOAD alignment & congruence check
│   │       ├── bpf.rs             # eBPF instruction encoding and a label-resolving assembler
│   │       ├── steer.rs           # §7 the sk_lookup program and its map shapes
│   │       ├── snapshot.rs        # TrustedSnapshot + Presence (incomplete ≠ absent)
│   │       ├── engine_config.rs   # template validation, empty-region prune/block, assembly
│   │       ├── control_wire.rs    # control protocol request/response types
│   │       ├── runtime.rs         # §26 DesiredMode / Phase::observe / ArmGate / CommittedView
│   │       ├── subscription/      # zero-dep RFC 3986 URI/JSON parse, single-pass refine, assemble_nodes
│   │       ├── ssid.rs            # [ssid] verdict, no SSID bytes on the wire
│   │       └── version.rs         # SemVer to versionCode and artifact name
│   └── fluxd/                     # the Linux/Android runtime: one product binary
│       ├── src/
│       │   ├── main.rs            # CLI dispatch (including ui-url and open-ui)
│       │   ├── limits.rs          # runtime timing, capacity & size constants
│       │   ├── layout.rs          # directories, permissions, single-instance lock
│       │   ├── epoll.rs           # epoll, signalfd, timerfd, non-blocking fd helpers
│       │   ├── ssid.rs            # nl80211 SSID cache, 1-shot timer, pause verdict
│       │   ├── control.rs         # SOCK_SEQPACKET server, client, session FSM
│       │   ├── reactor.rs         # level-triggered epoll reconciler over DesiredMode
│       │   ├── converge.rs        # pure policy/engine planning, diagnostics, DirtyFlags, ShutdownPhase
│       │   ├── status_view.rs     # read-only JSON status & module.prop projection
│       │   ├── watch.rs           # inotify WatchSet: runtime root, config/, packages.list, /data/user_de/
│       │   ├── packages.rs        # stat-cached PackagesCache & PrivateDnsCache, /data/user_de/, check-only VPN query
│       │   ├── netlink/           # rtnetlink, SOCK_DIAG, generic netlink; framing lives here only
│       │   ├── bpf.rs             # raw bpf(2): maps, program load, netns link; nowhere else
│       │   ├── dataplane/         # isolated probe, anchor, steering objects, 3-step self_addr & reconcile
│       │   ├── listeners.rs       # /proc/<pid>/fd + pidfd_getfd transparent listener verification
│       │   ├── engine_process.rs  # sealed memfd config, port draw, check, fork/exec, pidfd signalling & identity
│       │   ├── engine_fsm.rs      # algebraic §9.4 EngineState FSM with ownership-moved PendingSubBytes
│       │   ├── subscription.rs    # SSRF-guarded direct fetch worker + schedule/staging coordinator
│       │   ├── configuration.rs   # path I/O over flux-core parsers
│       │   ├── install.rs         # stop/sweep, layout init, missing-default seeding & flux.toml check
│       │   ├── supervisor.rs      # fork/execveat/restart policy holding run/supervisor.lock; no Flux state
│       │   ├── logger.rs          # write-time log retention with unlinked-inode recovery
│       │   ├── bugreport/         # the diagnostic archive and the shared zero-alloc redactor
│       │   └── checks.rs          # shared binary/policy/capability checks without mutating runtime
│   │   └── tests/
│   │       ├── plane.rs           # the data plane against a real kernel (netns or device)
│   │       ├── daemon_netns.rs    # real daemon + real BPF/flux0/TPROXY data plane in root netns
│   │       ├── singbox_netns.rs   # zero-internet 2-netns veth E2E with real official sing-box
│   │       ├── daemon_device.rs   # the daemon with the official engine, on a device
│   │       └── daemon_e2e.rs      # reactor and engine transactions, unprivileged
├── module/                        # the Magisk/KernelSU/APatch envelope
└── xtask/                         # build, package, release; development host only
```

**Nothing that is built is C, and the build has no object file.** The one eBPF
program is assembled by the daemon at start from `flux-core::steer`, with the
descriptors of the maps it has just created as operands. A clang with a BPF
backend, libbpf headers, BTF and a kernel build tree are not inputs of
anything.

Dependency direction: `fluxd → flux-core`; `xtask → flux-core`. Pure parsing
and text-processing dependencies are declared in `crates/flux-core/Cargo.toml`;
`flux-core` MUST contain no I/O, syscalls or unsafe code and MUST NOT depend on
`fluxd`. No platform, testkit or backend-registry crate may be added,
and **no trait abstraction may be created for a single implementation.**

Module dependencies inside `fluxd`:
`main → {supervisor, reactor} → {limits, layout, control, packages, netlink, bpf,
dataplane, listeners, engine_process, engine_fsm, subscription, configuration,
install, logger}`,
with no reverse edge back to `reactor`. The pure desired-mode precedence,
`ArmGate` and `Phase::observe` projection live in `flux-core::runtime`;
`reactor.rs` is the single-threaded level-triggered reconciler that drives the
data plane and domain FSMs (algebraic `EngineState`, `ControlPool` sessions,
`SsidMonitor`, `SubscriptionManager`) toward `DesiredMode`. The subscription
worker owns only its request and transport. There is no mutable global
coordination state.

**The pure half of the data plane is in `flux-core`, and that is where it is
proven.** `admission::plan` turns a policy and the kernel's facts into the
rules and routes that should exist; `admission::transition` orders the writes
from what does exist; `steer::program` is the program. None of them performs a
syscall, so the properties that matter most — no write ever gives a flow a
third outcome (§10.5), the program never touches a flow that is not Flux's
(§7) — are host tests that run on Windows.

**One boundary inherited from the previous repository.** The old over-design
review found that writing raw rtnetlink messages directly in the daemon — the
sequence-number, ACK and timeout handling in `native_canary_facility.rs` —
violated the deep-module principle. Merging `flux-platform` away did not retire
that finding; it only moved the boundary from a crate to a module:

**Raw netlink message construction, sequence numbers, ACK and timeout handling
belong inside `fluxd/src/netlink/` and nowhere else. Raw `bpf(2)` belongs inside
`fluxd/src/bpf.rs` and nowhere else.** `reactor` sees three typed operations on
the data plane — `enforce`, `withdraw`, `register_listeners` — plus
`on_network_event`, and never an `nlmsghdr` or a map descriptor. That there
are three is the contract of §2.2 in an interface: a policy is put in force,
it is taken out, and in between the only thing that changes is who is
listening.

The test is not module count but what a caller must know. A module is deep when
its interface is much smaller than the knowledge it holds; `enforce` is deep
because the caller needs to know nothing about rule ranges, transition order,
floors, anchors or which flows must be reset first, and a `Capture` trait with
one implementation is shallow because it adds a name without removing anything
a caller must understand (`../engineering.md`, section 1).

---

# Part 6: BPF objects

**Flux defines no ABI.** Earlier revisions carried a C header as the single
source of truth for a map set shared between a C program and its Rust loader,
a magic number to version it, and a tool to compare the two sides. All of it
existed to keep two descriptions of one layout equal. There is now one
description: the program and the maps it uses are built from the same Rust
constants in the same process, and nothing outside that process ever reads
them. The kernel objects below are not pinned, not shared, and not a contract
with anyone.

## 6.1 The map set

| Name | Type | Key | Value | Entries | Written by |
|---|---|---|---|---|---|
| `flux_self4` | `HASH` | 4 bytes, an IPv4 address in network order | 1 byte, unused | 1024 | the daemon, from address dumps (§1.6.4) |
| `flux_self6` | `HASH` | 16 bytes, an IPv6 address | 1 byte, unused | 1024 | the same |
| `flux_listeners` | `SOCKMAP` | `u32` slot | a socket; written as a descriptor, 8 bytes | 4 | the daemon, when an engine generation is committed (§7.4); **the kernel**, when a socket closes |
| `flux_counters` | `PERCPU_ARRAY` | `u32` index | `u64` | 12 | the program |

Slots are `family × 2 + transport`: `tcp4` 0, `udp4` 1, `tcp6` 2, `udp6` 3.
Counters are `outcome × 4 + slot`, with outcomes `steered` 0, `miss` 1,
`error` 2.

- Maps are **not pinned**. They, the program and its link are held only by
  descriptors of the daemon, and are gone when it is.
- **Counters count lookups, not flows and not packets.** One is incremented
  each time the program decides about a flow of Flux's. On a device whose netd
  performs the loopback access check, each new flow is looked up twice
  (§2.2.3(9)); an established TCP flow is never looked up again. They answer
  "is anything being steered" and "did admitted flows find nobody", which are
  the two questions `status` has (§24.4), and they are not traffic statistics.
- Forbidden: a per-flow map; per-packet telemetry; a ring buffer; any map the
  program must write on a path that is not Flux's. Adding a map requires
  stating what a lookup of a flow that is not Flux's would then cost (§2.2.4).

### 6.1.1 Mechanism and policy are separated by where they are written

One set of destinations was doing two unrelated jobs:

| | Internal: a mechanism invariant | External: user policy |
|---|---|---|
| Contents | loopback, link-local, multicast and broadcast, the listener addresses | private address space, chnroute, a CGNAT gateway, whatever the user lists |
| Cost of violation | self-capture, contending with a local service — the mechanism breaks | the user's own trade-off |
| Affected by `cidr.mode` | **never** | yes |

Private address space was on the left of this table until this revision, on
the grounds that proxying it is meaningless. It is on the right now because
that is a judgement and not an invariant: nothing breaks in the mechanism
when a private destination is delivered to the engine, and whether the local
network is direct is the user's to say (C16). The shipped `flux.toml` says it
is (§11.2.3).

Mixing them had concrete costs: the allow-list semantics were ambiguous (does a
listener address belong in the user's allow list?), the fakeip check had to
reason about a union, and listener addresses had to be written in two places.

In the route table the separation needs no tag, because it is the route type
that carries it (§8.3):

| Destination | `blacklist` | `whitelist` |
|---|---|---|
| reserved | `throw` | `throw` |
| listed by the user | `throw` | **`local`**, over a floor |
| everything else | `local` default, over a floor | no route, which is also "carry on" |

The table for name lookups (§8.3) has only the first row and the last column's
opposite: reserved is `throw`, everything else is `local` over a floor,
whatever `cidr.mode` is. The user's list is not in it.

A user entry that lies inside a reserved prefix is left out in `whitelist`
mode: the more specific `local` would otherwise out-match the reserved `throw`.
One that contains a reserved prefix is fine; the longer `throw` wins. Where the
same destination could be planned both ways, not proxying wins.

This split is `../engineering.md` section 1 applied to a table. The reference implementations reach
the same shape by other means: `AndroidTProxyShell/tproxy.sh:980-1012` orders
mechanism before policy by chain position, and
`box4magisk/box/scripts/net.inotify:15-22` inserts local addresses as a separate
anti-loopback rule on a different path from the user's `cn.zone`.

What it buys: the allow-list semantics stop being ambiguous, because reserved
destinations ignore the mode and listener addresses are simply not in the
user's set; and the `[cidr]` documentation shrinks to one sentence, because it
describes user policy only. The fakeip check of §9.0.1 is one sentence too: a
fakeip range that is direct can never work, whoever made it direct.

This device's own addresses are neither: they never enter Flux's table. The
kernel's `local` rule at priority 0 answers for them before Flux's rules are
reached, and the steering program refuses them by the self-address maps.

## 6.5 generation

Monotonically increasing from 1 within a boot, **never reused and never reset**.
A cold daemon start begins at 1. It is a `u64` and cannot wrap within the
product's lifetime. Only the engine candidate switch of §9.4 increments it.

A generation names an engine child and its in-memory configuration snapshot. It is not in
the kernel and no packet carries it: flows of a previous generation end when
the engine that held their other half exits (§9.4), not by comparing numbers
on the packet path.

---

# Part 7: Data-plane algorithms

There are two, and Flux executes only the second.

**Admission** is the kernel's own policy routing over the objects of §8.3. The
algorithm is the one the kernel runs for every route lookup on the device:

```
A0  for each rule in priority order:
A1      rule 8990 (Flux): uid ∈ range                               → goto 8992
        rule 8991 (Flux): from all                                  → goto 8996   (unselected UIDs skip 8992..8995)
        rule 8992 (Flux): proto = tcp ∧ dport = 53                  → table 20261
        rule 8993 (Flux): proto = udp ∧ dport = 53                  → table 20261
        rule 8994 (Flux): proto = tcp                               → table 20260
        rule 8995 (Flux): proto = udp                               → table 20260
        rule 8996 (Flux): nop
        else next rule
A2      in that table, longest prefix match on the destination, lowest metric first:
            local …      → DELIVER LOCALLY, source = the route's
            unreachable  → NO ROUTE: the lookup ends here
            throw        → next rule
            no route     → next rule
A3  netd's rules, 10000 and up: Android's answer
```

A name lookup that table 20261 throws is asked about again by rule 8994 or 8995
and thrown again (or falls out of table 20260): what is reserved in one table is
direct in the other.

**Steering** is the program `flux_steer`, type `sk_lookup`, attached to the
network namespace (`107` `Insn` slots and a `16 B` stack frame across all 5.15+
kernels). It runs when the kernel looks for the socket of a new flow (§2.1 step
3):

```
S0  family ∉ {AF_INET, AF_INET6}                              → PASS
S1  destination ∈ self                                        → PASS   ordinary local traffic
    (by value: IPv4 127.0.0.0/8; IPv6 ::, ::1, fe80::/10)
S2  source ∉ self                                             → PASS   arrived from the network
    (by value: IPv4 127.0.0.0/8; IPv6 ::1, fe80::/10 count as self; :: is not self)
S3  protocol = TCP → slot = family × 2
    protocol = UDP → slot = family × 2 + 1
    otherwise                                                 → PASS
        -- from here the flow is Flux's --
S4  sk = flux_listeners[slot]
    sk = NULL                              count(miss, slot)  → DROP
S5  r = bpf_sk_assign(ctx, sk, 0);  bpf_sk_release(sk)
    r ≠ 0                                  count(error, slot) → DROP
                                           count(steered, slot) → PASS
```

`PASS` without a selection means "carry on with the ordinary lookup"; `PASS`
after S5 means "use the listener". `DROP` means "this flow has no socket",
unless another attached program selected one
(`include/linux/filter.h:1433-1464`).

**S1 and S2 are the whole predicate, and they are about addresses only.** A
packet whose destination is not this device and whose source is can only have
been delivered here by a `local` route for a foreign destination, and Flux's
capture routes are the ones that do that. No UID, port or mark is consulted;
the UID was decided at A1, and by the time a packet reaches a socket lookup
its sending socket has been detached from it (`drivers/net/loopback.c`,
`skb_orphan`).

S2 is what makes an inbound connection from the network untouchable, even in
the instant between an address appearing on an interface and the map learning
it: its source is not this device, whatever its destination looks like.

## 7.1 Constraints on the program

- **One program, no calls between programs, no loops, no tail calls.** Its
  length is bounded by construction and it is assembled from constants.
- **Three helpers**: `bpf_map_lookup_elem`, `bpf_sk_assign`, `bpf_sk_release`.
- The reference a SOCKMAP lookup returns MUST be released exactly once on
  every path, including after a successful assign: `bpf_sk_assign` does not
  consume it (`kernel/bpf/verifier.c:490-502`).
- A socket pointer MUST NOT be stored anywhere.
- A flow that is not Flux's MUST leave after at most two lookups in the
  self-address maps and MUST write nothing (§2.2.4).
- The verdict for a flow that is not Flux's MUST be `PASS`. `DROP` is
  reserved for S4 and S5. This is what makes it impossible for the program to
  break traffic it does not own, and it is asserted over every class of flow by
  an interpreter in the host tests (`flux-core/src/steer.rs`).
- The program MUST NOT use a fetching atomic (§7.5.0). Counters are per-CPU
  and are incremented with a plain load, add and store.

## 7.4 Listener liveness is the slot

**A listener is alive exactly while it is in its slot, and the kernel maintains
that, not Flux.** A socket in a SOCKMAP is removed from it when it is closed or
unhashed (`net/core/sock_map.c:1507-1539`), whoever closes it and however its
owner dies. **Measured** on SM-S9180, 2026-10-01: the slot emptied itself when
the process holding the listener was killed.

There is therefore no synthetic-tuple probe, no liveness lookup on the hot
path, no fault latch and no ring buffer, and there is no moment at which the
program can select a socket that no longer exists.

**How a listener gets into its slot** (`dataplane::register_listeners`):

1. Readiness (§9.5) has named four sockets by inode, in the kernel's own
   words, and matched each to the engine child's descriptors.
2. For each, the daemon finds the descriptor number under `/proc/<pid>/fd`,
   duplicates that descriptor into itself with `pidfd_getfd`, and checks with
   `fstat` that what it received is the socket with that inode. The engine may
   have closed and reused the number in between; the inode is the identity.
3. One `BPF_MAP_UPDATE_ELEM` puts the socket in its slot, replacing whatever
   was there in a single step. The daemon then closes its own duplicate: the
   map's reference is the one that matters, and it lasts exactly as long as
   the engine keeps the socket open.

The engine is asked for nothing, is told nothing, and passes no descriptor to
anybody. `pidfd_getfd` requires only that the daemon may ptrace the engine
(`kernel/pid.c:641`), which a parent that is root may.

**What a miss is.** A flow of Flux's that finds its slot empty is counted and
gets no socket (S4). It happens whenever a policy is in force and no engine
generation is committed: before the first one is ready, between two of them,
and after one has died (§2.2). That is the designed behaviour and the count
says how much traffic met it. A miss counter that keeps rising while `status`
says `Active` would mean a listener closed inside a living engine, which is
the engine's defect and is reported as one (§24.4).

## 7.5.0 A trap that lies past the verifier: arm64 5.15 has no fetching atomics

**Measured 2026-08-25 on SM-S9180 / 5.15.211.**

A `BPF_ATOMIC` instruction carrying the `BPF_FETCH` flag — what C's
`__sync_fetch_and_add` compiles to when its result is used — passes the
verifier on arm64 5.15 and then fails to load with `-524` (`-ENOTSUPP`), in the
JIT. The errno points nowhere near the cause.

**Rule: the program MUST NOT use a fetching atomic.** It uses no atomic at all:
`flux_counters` is per-CPU and per-CPU data cannot contend.

**An implementer will walk into this while debugging**, wanting one global count
to see what is happening. That is the reason to write it down rather than rely
on the design not needing it.

## 7.5.1 Traps of a hand-assembled program

Each of these makes the program **fail to load** rather than behave wrongly,
and the verifier's message usually does not name the real cause. The assembler
in `flux-core/src/bpf.rs` exists to make the first three unwritable.

| # | Trap | Correct form |
|---:|---|---|
| 1 | **A value loaded as a 32-bit word is compared as 64 bits.** An immediate is sign-extended, so an address word with its top bit set — `255.x`, `ffxx::` — never equals it | Compare loaded words with `BPF_JMP32`. NULL tests of a pointer stay 64-bit. A host test steers from and to such addresses |
| 2 | **A jump offset is counted by hand** and lands inside the two-slot `LD_IMM64` that carries a map descriptor | Labels, resolved once the whole program is known; a test checks that every jump lands on an instruction boundary |
| 3 | **A SOCKMAP lookup result is a referenced socket.** Leaving without `bpf_sk_release` is "Unreleased reference"; releasing after a NULL result is rejected too | Test for NULL first, then release on every path that got a socket, whatever `bpf_sk_assign` returned |
| 4 | **A map value pointer's NULL check is never optional**, including a fixed index into a `PERCPU_ARRAY` | Test before the load-add-store of a counter |
| 5 | **A key on the stack must be fully written before the helper reads it** | The IPv6 key is filled word by word from the context before each lookup |
| 6 | **The context is read in words.** The address fields of `struct bpf_sk_lookup` are network-order 32-bit words; IPv6 is four of them | Load each word and store it; do not try to read 16 bytes at once |
| 7 | **The verdict must be `SK_DROP` or `SK_PASS`.** Anything else is rejected at load | The exit paths set one of the two constants |
| 8 | **The program type alone does not make it attachable.** `expected_attach_type` must be `BPF_SK_LOOKUP` at load, and the link is created against a descriptor of the network namespace | `fluxd/src/bpf.rs` sets both; the constants were checked against the UAPI headers by a C program |
| 9 | **Passing on a newer kernel does not mean passing on 5.15**; newer verifiers relaxed many constraints | The suite of §15.1 loads the real program on the 5.15 device, not only in CI |

**Debugging discipline:** when the verifier rejects the program, read the **last
lines** of the log — the point of failure — not the first. The loader asks for
the log only after a refusal, and puts its tail in `status` (§12.4).

## 7.6 A flow never changes path mid-life

**Which path a flow takes is decided when it starts, and Flux never changes it
afterwards; when Flux's policy changes under a live flow, the flow is ended.**

There is no per-socket state to make that true, because none is needed:

- A TCP socket asks for a route when it connects and keeps the answer. Flux's
  rules and routes are consulted at that one moment (§2.1). A flow that was
  direct when it started keeps its route to the network; a flow that was
  captured keeps its route to loopback.
- What can still move a flow is a change to the tables under it: the kernel
  invalidates cached routes when routing changes, and the socket's next packet
  is looked up again. If the new answer is the other path, the packet would go
  where the connection does not exist.

So every transition that takes capture away from anything first **resets the
live TCP flows that are about to lose it** (`dataplane::reset_leaving_flows`):

1. Before applying a set of writes, the daemon has the kernel's current
   objects and the plan it is about to realise. A write "withdraws" if it
   deletes a rule, deletes a `local` route, or puts a `throw`.
2. If any write withdraws, it dumps live TCP sockets and destroys, with
   `SOCK_DESTROY` (inet_diag type 21, never `ss -K`), each one whose
   `(uid, destination)` the current objects deliver locally and the plan does
   not. The same function answers both halves of that test, so "would have
   been captured" is computed, never remembered.
3. Then the writes are applied, in the order of §10.5.

This one mechanism covers deselecting an app, listing a destination as direct,
switching `[cidr]` mode, turning a `[network]` class off, an `[ssid]` pause,
`disable` and `stop`. An engine switch and an engine exit are not on that
list: they withdraw nothing, so there is nothing for Flux to reset, and the
flows end because the engine that held their other half closed it.

Rules of the reset:

- An incomplete dump MUST destroy nothing. Leaking a flow, which then breaks
  by itself, is better than resetting one whose identity was not fully
  collected. The outcome is the warning `sock_destroy_incomplete`.
- uid 0, the overflow UID, and sockets in `LISTEN`, `TIME_WAIT` and `CLOSE`
  are never targeted.
- UDP is not destroyed (§2.2.2).
- A failure is a warning, never an error: the alternative to a reset is only
  that the flow breaks later.
- Flows that *gain* capture are left alone. A flow that was direct and whose
  destination is now captured keeps working on its cached route until the
  tables change again; resetting it would trade a possible later break for a
  certain one. (**Inferred**; such a flow, if re-looked-up, would be delivered
  to loopback mid-stream and reset by the stack. This is the same residue
  every revision has had on selecting an app.)

**Measured** on SM-S9180, 2026-10-02 (`daemon_device`), on the revision that
still withdrew capture for a switch: a flow established before a configuration
reload does not carry data into the next generation, and a new flow after it
does. The suite asserts the same of this revision and has not yet run on it.

Ceilings: at most 1024 selected UIDs (§1.6.3). A candidate configuration that
would exceed that is rejected, and the current policy stays in force.

---

# Part 8: Network objects and ownership

Flux owns three kinds of object in the kernel, and each has one identity that
the kernel itself reports:

| Object | Identity | Lives as long as |
|---|---|---|
| policy rules and routes | the protocol tag 202 on each one (§8.3) | until deleted — by Flux, by netd's flush of the rules, or, for a `local` route, by the kernel when its device goes |
| the anchor `flux0` | its name, and the descriptor the daemon holds | that descriptor (§8.1) |
| the steering program, its maps and its link | descriptors the daemon holds | those descriptors (§6) |

Nothing is pinned, nothing is written to a file, and no list of "what I
created" is remembered across a restart: what Flux owns is what carries its
tag, read from the kernel each time.

## 8.1 The anchor

**Holding one descriptor is being armed.** The anchor is a network device that
exists only while the daemon holds it open; every capture route names it as
its device; so every capture route exists only while the daemon does. It is
opened when a policy is put in force and closed when the policy is withdrawn
(§8.7), and at no other time: whether an engine is running does not move it.

| Property | Value |
|---|---|
| Name | `flux0` |
| Kind | TAP, created with `TUNSETIFF` and `IFF_TAP \| IFF_NO_PI` on `/dev/tun` (Android) or `/dev/net/tun` |
| Persistence | **not persistent**: `TUNSETPERSIST` is never issued |
| Addresses | none, in either family; `addr_gen_mode` is set to 1 so that the kernel generates no link-local address either |
| Link state | up |
| Traffic | none. A `local` route delivers on loopback and uses its device only as an attachment point (§2.1); the daemon never reads or writes the descriptor |

**Why capture cannot outlive the daemon.** A non-persistent TUN/TAP device is
unregistered when its last descriptor is closed (`drivers/net/tun.c:636-686`),
by whatever closes it — `close`, exit, or `SIGKILL`. Unregistering a device
removes every route through it in both families
(`net/ipv4/fib_frontend.c:1466-1477`, `net/ipv6/route.c:4851-4910`). So the one
thing that must never survive the daemon — a route that still says "deliver
locally" with nobody to deliver to — is removed by the kernel as part of the
daemon's death, not by code that would have to run during it. What does
survive is deliberate: the routes that name no device, which are the `throw`
routes and the floor (§8.8).
**Measured** on SM-S9180, 2026-10-01: closing the descriptor, and killing its
holder with `SIGKILL`, each removed the device and the `local` routes; the
`throw` routes stayed. **Measured** in a network namespace on 6.18,
2026-10-02: so do the `unreachable` ones.

A name already taken by a device that is not ours makes `TUNSETIFF` fail, and
the daemon stays unarmed with `anchor:<errno>`: the policy is in force as its
floor alone. It MUST NOT pick another name and MUST NOT delete the stranger.

**A descriptor for a device that is gone holds nothing.** A netdev can be
deleted by anyone who is root, whoever holds a descriptor for it. Every
reconciliation therefore asks whether the device its descriptor created still
carries the name, and opens a new anchor if it does not; the deletion is a
link event, so that reconciliation is the next thing that happens.
**Measured** in a network namespace on 6.18, 2026-10-02: with the anchor
deleted from outside, a selected UID has no route in either family; after the
event is handled there is a new anchor, of a new interface index, and the UID
is captured on it.

A device being a TAP, rather than a `dummy` or a veth, is not incidental: it is
the one kind of device whose lifetime is a file descriptor's.

## 8.3 The rules and the tables

**Admission is these objects and nothing else.**

A flow of a selected app asks one of two questions, dispatched through a
seven-priority `FR_ACT_GOTO` ladder (`8990..=8996`) into two tables:

| Question | Who asks | Dispatch priorities | Table | What decides |
|---|---|---|---|---|
| "what is the address of this name?" | a selected TCP or UDP flow to port 53 | `8990 → 8992` (TCP) / `8993` (UDP) | 20261 | nothing but the reserved set: the engine answers, wherever the question was addressed |
| "where does this go?" | every other selected TCP or UDP flow | `8990 → 8994` (TCP) / `8995` (UDP) | 20260 | the configuration's destination list |

When the effective selection has `R > 0` maximal UID ranges `A–B`, each family
carries `R + 6` rules (`0` rules and `0` routes when `R == 0`):

```text
8990:  from all uidrange A-B goto 8992                     proto 202   # one per maximal range (R rules)
8991:  from all              goto 8996                     proto 202   # unselected UIDs skip 8992..8995
8992:  from all ipproto tcp dport 53 lookup 20261          proto 202
8993:  from all ipproto udp dport 53 lookup 20261          proto 202
8994:  from all ipproto tcp          lookup 20260          proto 202
8995:  from all ipproto udp          lookup 20260          proto 202
8996:  from all              nop                           proto 202   # FR_ACT_NOP jump target
```

(`FRA_INVERT` on `uidrange` cannot replace `8990..8991`: with `R >= 2` disjoint
ranges, `not [A1, B1]` followed by `not [A2, B2]` takes the union of
complements and matches *every* UID.)

Table `20260`, per family (when `R > 0` and `[network]` admits that family's
uplink class; `0` routes otherwise), emits the **minimal FIB cover** computed by
iterative weighted 2-color ORTC (`w(Direct) = 1`, `w(Proxied) = 2`, with an
implicit `Direct` fallback at `0/0` because falling out of table `20260`
continues to `netd`'s rules at `10000+`, and adjacent reserved prefixes
aggregated first, e.g. `::/128 + ::1/128 → ::/127`):

```text
throw       <prefix>                                 metric 1  proto 202   # Direct override under a Proxied ancestor (weight 1)
local       <prefix>  dev flux0  src <uplink addr>   metric 1  proto 202   # Proxied node, with an anchor and an uplink (weight 2: local + floor)
unreachable <prefix>                                 metric 2  proto 202   # the floor under every Proxied node
```

In `blacklist` mode the root `0/0` chooses `Proxied` (`local default` +
`unreachable default`) with `throw` routes only for Direct subtrees not already
merged; in `whitelist` mode `0/0` stays implicit `Direct` (`0` routes at root)
unless a wide listed prefix makes root `Proxied` + complement `throw`s strictly
cheaper, with `throw` routes emitted only where a reserved prefix lies inside a
listed `Proxied` prefix.

Table `20261`, per family (when `R > 0` and `[network]` admits that family; `0`
routes otherwise), is the blacklist shape with an empty user list: aggregated
reserved `throw` routes, and `local default` over `unreachable default`.
`cidr.mode` and the user's prefixes do not appear in it.

What each choice is for:

- **`uidrange`** is the selection (§1.3.1). Contiguous UIDs share one rule,
  because every route lookup on the device walks the rule list (§2.2.4).
- **`ipproto`** confines the selection to the two transports the engine can
  terminate. Without it ICMP would be delivered to a device that has nothing
  to answer it with. **Measured** 2026-10-01: with these rules in place, an
  ICMP lookup for the selected UID is answered by Android.
- **`dport 53`** makes a name lookup a question of its own. A lookup is the
  one flow whose answer decides where other flows go: sent directly to a
  resolver the destination list happens to cover — the router at
  `192.168.1.1`, on almost every Wi-Fi network — it hands the choice of
  addresses to that resolver, and domain rules and fakeip never get a say
  (§1.3.3 ④). The rule is consulted first, at a lower priority value, so
  that a lookup is not answered as traffic. It carries the same UID range and
  therefore selects nobody else's lookups. A reply the app sends to an
  inbound peer is not a lookup: its destination port is the peer's.
- **`throw`** is "this table has no opinion", which is exactly what direct
  means: the lookup carries on with netd's rules as if Flux's rule had not
  matched. It is not a second default route.
- **`local … dev flux0`** makes the kernel deliver the flow on this device
  (§2.1) and ties the route's existence to the anchor's (§8.1).
- **`unreachable`, at a worse metric, is the floor.** It answers only when the
  `local` route to the same destination is not there — no anchor, no uplink in
  the family — and what it answers ends the lookup: the flow has no route and
  does not go on to netd's rules. It names no device and no source, so
  nothing removes it but a write of Flux's. This one route is what turns
  "capture can fail" from "the flow goes direct" into "the flow does not
  leave" (§2.2). It is written under exactly the destinations the
  configuration sends to the proxy, never under a `throw`, and not at all in a
  family whose default network `[network]` turned off.
- **The metric tells an answer from its floor.** The kernel keeps two routes
  to one destination apart by metric and tries the lower first. A put or a
  delete names the metric, so it touches that one route (§8.9.2).
- **`src`** gives an unbound socket the address it would have had on the real
  uplink, so the engine sees the source Android would have used and the app's
  socket reports the same local address it always did. It also makes the route
  honest about families: a family with no uplink has no source and therefore no
  capture route, and the floor answers "no route", which is what the app would
  be told without Flux too. The kernel refuses a `src` the device does not
  hold when the route is written. It does **not** remove the route when the
  address later goes: IPv4 removes only routes in the main table
  (`net/ipv4/fib_semantics.c:1893-1915`), and IPv6 on the baseline clears the
  source only on routes through the device that lost it
  (`net/ipv6/route.c:4604-4620`). What holds the flow in that interval is the
  kernel's refusal to send from an address that is not its own
  (`net/ipv4/route.c:2729-2733`): a connect fails with `ENETUNREACH` until the
  address event has led to the reconciliation that rewrites or removes the
  route (§8.7). **Measured** for IPv4 in a network namespace on 6.18,
  2026-10-02; IPv6 on the baseline is **Inferred** from the source cited.
- **One answer per destination and metric.** Destination and metric together
  are the key, so a destination cannot be planned with two answers of one
  rank; where the user's list and the reserved set would disagree, direct wins
  (§6.1.1).

**The priorities and the table numbers are fixed, and that is what makes
cleanup provable.**

- netd's lowest rule priority is 10000 (`clone/aosp-netd/server/RouteController.h:34`),
  and explicit-network rules (`android_setsocknetwork()`, used by Chrome/Cronet
  and WebRTC) sit at 16000. Priorities `8990..=8996` sit strictly below legacy
  flat `8999`/`9000` rules (so live upgrades install the new dispatcher before
  removing legacy tagged rules) and just below netd's block so explicit-network
  sockets cannot silently leak Direct (`../decisions.md`), leaving `1–8989` free
  for more specific user tools. Flux replaces what Android's default routing
  would have answered, and nothing more specific than that.
- netd's per-interface tables are `1000 + ifindex`
  (`RouteController.h:100`). 20260 and 20261 are far outside them.
- Flux MUST NOT choose any of them dynamically: an object at an address chosen
  at run time cannot be shown to be ours later.

**Ownership is the tag.** Every rule carries `FRA_PROTOCOL = 202` and every
route `rtm_protocol = 202`. What Flux owns is exactly what a dump shows with
that tag; what it deletes, it deletes by naming every selector the object was
dumped with. A rule or route at Flux's priorities or in Flux's tables
**without** the tag is somebody else's and is left alone: it is neither
adopted nor removed, and it cannot make a flow captured that Flux did not
plan, because only a `local` route through the anchor captures and only Flux
holds the anchor.

Objects an earlier revision left in the same boot — a `throw` it wrote with
no metric, a `throw` for a private prefix it reserved, a `local default dev
lo` of the veth data plane — carry the tag, are in nobody's plan, and are
removed by the first reconciliation like any other stale object. That is why
the identity is shared across revisions and not changed with them.

## 8.6 Network facts are asked of the kernel

**Flux does not work out which network is in use. It asks the kernel what the
engine would do, and plans from the answer.**

For each family, one `RTM_GETROUTE` for a public documentation address
(`192.0.2.1`, `2001:db8:ffff::1`) with `RTA_UID = 0` (§8.9.7). The reply is the
kernel's own resolution through every rule netd has installed, for the UID the
engine runs as:

| Reply | Meaning |
|---|---|
| a unicast route with an output interface and a preferred source | that family's **uplink**: the interface and the address the engine's outbound will use |
| `ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, or a route that is not unicast | no uplink in that family |

The destination is a documentation address so that only a default route can
match it, and uid 0 is asked because that is who will actually dial. No
routing table is read, no interface list is filtered, and no `operstate`,
carrier flag or address scope is interpreted.

**The class of an uplink** — what `[network]` speaks about — comes from the
interface the kernel named:

| Evidence, in order | Class |
|---|---|
| nl80211 reports it as a station or P2P client | `wifi` |
| nl80211 reports it as an AP (`IFTYPE_AP`, `IFTYPE_AP_VLAN`) or P2P group owner | `downstream` |
| name or link kind is one a tethering downstream uses (`ap`, `swlan`, `rndis`, `ncm`, `usb`, `bt-pan`, `bnep`; kinds `rndis`, `rndis_host`, `usb`, `bridge`) | `downstream` |
| name or link kind is a cellular one (`rmnet`, `ccmni`, `pdp`, `wwan`, `seth_lte`; kind `rmnet`) | `cellular` |
| a `v4-<base>` CLAT interface | the class of `<base>` (§3.4) |
| anything else, including an interface merely *named* `wlan0` that nl80211 does not know | `other` |

`other` and `downstream` are always proxied: the product sentence is about the
app, not about recognising its uplink. The names are a mechanism table in
`flux-core/src/egress.rs`, not user policy; a missed cellular name means
`cellular = false` still proxies there, so completeness of that table is a
duty of the mechanism. The class of an interface is asked once and remembered
for as long as that interface exists.

`[network]` then decides per family: a family whose uplink is of a class the
user turned off gets no capture route and no floor in either table — it is
direct by configuration (§2.2.3(5)) — and `status` says so with `network_off`.

**Which events re-ask.** The daemon subscribes to link, address, route and rule
changes of both families before it reads anything (§10.4.1). Any of them is a
reason to ask again; none of them is trusted as a value.

## 8.7 One reconciliation

**There is one writer of kernel state, and it does the same thing whatever the
reason it was called**: read what the kernel holds under Flux's tag, compute
what should exist, and apply the difference in the order of §10.5.

```
enforce(policy)  /  a network event while a policy is in force:
    arm:    the steering program is attached, then the anchor is open     (§8.1)
    facts:  add new addresses into self maps, then query uplinks          (§1.6.4, §8.6)
    reconcile(anchor if there is one)
    prune:  if reconcile succeeded, remove vanished addresses from self maps

withdraw():
    reconcile against the empty plan, then let go of the anchor and the program

reconcile(anchor):
    observed = dump of every rule and route tagged 202           (§8.9.8)
    desired  = plan(policy in force, facts last read, anchor)    (§8.3)
    writes   = transition(observed, desired)                     (§10.5)
    if any write withdraws capture: reset the flows it strands   (§7.6)
    apply writes
```

A cold start, a policy edit, a network change, repairing what netd flushed or
somebody deleted, and taking everything out are this function with different
inputs. There is no install path that differs from the repair path, and
therefore no state the repair path has not been exercised from.

**A policy is put in force once and stays there.** The data plane has two
operations a caller can ask for, and no third: `enforce`, which makes a policy
the one the kernel is held to, and `withdraw`, which takes Flux out of the
kernel. Nothing that goes wrong calls `withdraw`. Between the two, every
network event reconciles again, and whether an engine is running changes
nothing here: the engine's listeners are entries in a map (§7.4), not objects
of this reconciliation. On cold start (`!in_force`), if `arm()` itself fails,
`enforce` drops any partial steering/anchor state and writes **no** floor so
incapable devices fail loud Direct (C17); once `in_force` is true, every
subsequent failure keeps the floor strictly in place:

| What fails (once in force) | What is written anyway | What a selected flow gets |
|---|---|---|
| the steering program will not load or attach | rules, `throw` routes, floors. No anchor is opened: a `local` route with no program would hand a captured flow to whatever is bound to its port | no route |
| the anchor cannot be opened | the same | no route |
| the facts cannot be read | the plan for the facts last read; before the first read that is "no network", which has a floor and no capture route | as before, or no route |
| a capture route is refused — its source went away after the facts were read | every write after it: the floor under that destination, the rules that select it | no route for that destination |
| any other write is refused | nothing after it. The kernel holds a prefix of the transition (§10.5) | its old outcome or its new one |

In every row the first error is what `status` reports, and the next event or
the retry of §10.5 reconciles again from what the kernel then holds.

**Cold start (Capability/Bootstrap Gate + Boot/Runtime C15, C17)**, in order:

1. Take the daemon lock. Check the network namespace (§3.9) and the state
   root. A failure here is terminal for this start: nothing is written.
2. **Validate the Capability/Bootstrap Gate (`flux_core::runtime::ArmGate`):**
   - verify `bin/sing-box` exists and passes dynamic ELF page-size alignment
     and congruence (`flux_core::elf`, §3.8);
   - read and resolve `flux.toml` and `packages.list` across active Android
     users (§11.2, §11.3);
   - assemble a valid non-empty engine candidate from `template.json` plus
     manual/cached nodes (§28.2) and pass `sing-box check -c`;
   - pass the isolated kernel/SELinux capability probe (`Manager::ensure_capable`,
     §12).
   If any prerequisite fails while `!ever_armed`, nothing is written to the
   kernel: Flux stays `Inactive`, traffic remains **Direct**, and `status`
   reports the concrete error token (§2.2.1, §23.1). On a configured device
   rebooting with cached or manual nodes, all prerequisites pass immediately
   without waiting for the network.
3. **Put the policy in force**: `enforce`. The steering program is attached,
   the anchor is open, new self addresses are inserted, the rules, the `throw`
   routes, the capture routes and their floors are written, and vanished self
   addresses are pruned. **This is the commit point**, and it comes **before**
   spawning `sing-box run`: from here (`ever_armed = true`) a selected flow the
   policy sends to the proxy is held or has no route across any subsequent
   engine crash, reload error, or daemon `SIGKILL`.
4. Spawn `sing-box run`, and wait for its four sockets to pass SOCK_DIAG plus
   the PID and inode cross-check (§9.5). Until this succeeds the selected apps
   are held, and `status` says `held` and why.
5. **Register the listeners**: the four sockets go into their slots (§7.4).
   The generation is committed, and what was held is proxied.

The order is the safety argument. The program is attached before the anchor
exists, so no captured flow can be found by the ordinary socket tables. New
addresses reach the self maps before any route names one as a source, and
vanished addresses are pruned only after reconciliation succeeds, so the
program never sees a flow of Flux's from an address it does not know. The
capture route is written before its floor (§10.5), so a destination is never
refused for an instant on its way to being captured. And once the device is
proven capable with a real non-empty candidate, step 3 arms C15 before the
engine starts so no boot race or runtime crash leaks traffic Direct.

**Afterwards, the network is followed immediately, not on a debounce.** A
capture route names the source address of the uplink it was written for, and
until it is rewritten a selected app's connect is refused (§8.3). Every
rtnetlink event leads straight to reading the facts and reconciling; the
debounce of §10.4.1 is for configuration files.

**A failed reconciliation is not a reason to let go.** The kernel keeps the
state that was reached, in which each flow has an outcome one of the two
plans gave it (§10.5), the error is reported, and the next event, or the
retry of §10.5, reconciles again. A dump the kernel marks as interrupted —
routine during the burst of changes a network handover is — is read again, up
to sixteen times, before it counts as a failure. **Measured** on SM-S9180,
2026-10-02: a Wi-Fi handover interrupted the address dump; with the retry the
daemon stayed `Active` through both directions of the handover.

**`disable`, `stop` and an `[ssid]` pause** are the three reasons a policy
stops being in force (§26). Each one calls `withdraw`: reconcile to the empty
plan — which resets the flows being stranded and deletes every tagged rule
and route — then release the anchor, drop the steering objects, and stop the
engine. Afterwards nothing of Flux is in the kernel. **Measured** on SM-S9180,
2026-10-02, through the module switch of an installed module with eighteen
selected UIDs: after `disable`, no tagged rule or route in either family, no
anchor, no `sk_lookup` link and no engine; after `enable`, all of them back
and `Active` within a second, on a new generation.

## 8.8 What a crash leaves behind

If `fluxd` dies abnormally, three things happen in the kernel without any code
of Flux's running:

- the anchor is unregistered and **every `local` route goes with it** (§8.1);
- the steering link, program and maps are released with the last descriptor,
  so the program is detached;
- the engine child is killed through `PR_SET_PDEATHSIG=SIGKILL` (§13.3), so its
  listeners close.

What is left is everything that names no device: the rules, the `throw`
routes and **the floor**. That is the policy the dead daemon had in force,
without the part that could deliver anything. A selected UID's lookup enters
Flux's table and finds what the configuration said:

- a destination it sends direct is still thrown, and is Direct;
- a destination it sends to the proxy has lost its `local` route and is
  answered by the floor: **no route**. It does not go on to netd's rules.

**Measured** in a network namespace on 6.18, 2026-10-02 (`plane`): after
`SIGKILL` of a daemon with a policy in force, the anchor and the capture
routes are gone, the rules and every other route are exactly as they were,
the selected UID's TCP and UDP are refused at once with `EHOSTUNREACH` in both
families — its name lookups to a listed-direct resolver included — while a
listed-direct destination and another UID are direct. On SM-S9180 the
revision before this one was measured to leave the rules and `throw` routes
and remove the anchor; the floor has not yet been measured there (§20).

- Flows that were proxied end when the engine's sockets close; §2.2.2 states
  what a segment in flight in that instant does.
- The supervisor restart (§13.2.2) runs the reconciliation of §8.7 from
  whatever it finds. The leftovers are found by their tag and are simply part
  of `observed`: a restart with the same policy writes the capture routes and
  nothing else.
- **A daemon that is not coming back is told so.** If the supervisor is gone
  too, the floor stays until somebody removes it: `fluxd stop` and `fluxd
  disable`, finding no daemon to ask, remove every object that carries the
  tag (§10.6), and installing a module package does the same (§13.2.3). A
  reboot removes it because nothing of Flux's is persistent.

After an uninstall and a reboot, nothing of Flux exists in the kernel.

`status` MUST NOT report a state cleaner than the one it has proven
(§15.4(1)). "Nothing of Flux remains" is a claim about a fresh dump, and is
made only by the reconciliation that just emptied it.

## 8.9 netlink messages, field by field

§12.8 rules out shelling out to `ip`, so these messages are encoded in
`fluxd/src/netlink/route.rs`. This section fixes the **exact fields** so that
no implementer has to guess.

Every attribute is a standard `nlattr` TLV on a 4-byte alignment. Every write
carries `NLM_F_REQUEST | NLM_F_ACK` and **MUST wait for and check
`NLMSG_ERROR`**: success is `error == 0`, and ignoring the ACK is the single
most common way for one of these operations to fail silently.

### 8.9.2 The routes in tables 20260 and 20261

`RTM_NEWROUTE` with `NLM_F_CREATE | NLM_F_REPLACE`: a put, which atomically
replaces a route with the same destination **and metric**.

```text
rtmsg {
  rtm_family   = AF_INET (or AF_INET6)
  rtm_dst_len  = <prefix length>        /* 0 for the default route */
  rtm_table    = RT_TABLE_UNSPEC        /* 0; a table id > 255 MUST travel in RTA_TABLE */
  rtm_protocol = 202                    /* the owner tag */
  rtm_scope    = RT_SCOPE_UNIVERSE (throw, unreachable)  |  RT_SCOPE_HOST (local)
  rtm_type     = RTN_THROW (9)  |  RTN_LOCAL (2)  |  RTN_UNREACHABLE (7)
}
  RTA_TABLE    = 20260 | 20261
  RTA_DST      = <prefix address>       /* sent for the default route too, as zeros */
  RTA_PRIORITY = 1 (throw, local)  |  2 (unreachable)
  RTA_OIF      = <ifindex of flux0>     /* local only */
  RTA_PREFSRC  = <uplink address>       /* local only */
```

**Four traps.** ① The table ids do not fit the 8 bits of `rtm_table`, so they
MUST go in `RTA_TABLE` with `rtm_table` set to `RT_TABLE_UNSPEC`. ② With
`rtm_type = RTN_LOCAL`, `rtm_scope` MUST be `RT_SCOPE_HOST`; `UNIVERSE` returns
`EINVAL`. ③ A dump reports the default route **without** `RTA_DST`; a parser
that requires the attribute never sees its own default route. ④ The metric
MUST be sent on every write. A put replaces the route of that destination and
that metric, so one without a metric would land beside the route it meant to
replace; and a delete that names metric 0 matches a route of any metric. An
IPv4 route of metric 0 is dumped without the attribute, and an IPv6 route
written without one is dumped with 1024: both are what an earlier build left,
and both are stale objects to this one.

`RTM_DELROUTE` carries the same header and attributes with `rtm_scope =
RT_SCOPE_NOWHERE`, so that the delete matches whatever scope the kernel
recorded: a delete compares scope only when one is named. `ESRCH` and `ENOENT`
are success — the kernel removes capture routes by itself when their device
disappears, and that is the state the delete asked for.

### 8.9.3 The rules

`RTM_NEWRULE` with `NLM_F_CREATE | NLM_F_EXCL`; the body is a
`struct fib_rule_hdr`:

```text
fib_rule_hdr {
  family   = AF_INET (or AF_INET6)
  dst_len  = 0, src_len = 0, tos = 0
  table    = RT_TABLE_UNSPEC           /* travels in FRA_TABLE for FR_ACT_TO_TBL */
  action   = FR_ACT_TO_TBL (1) | FR_ACT_GOTO (2) | FR_ACT_NOP (6)
  flags    = 0
}
  FRA_PRIORITY    = 8990..=8996
  FRA_PROTOCOL    = 202                /* u8: the owner tag */
  FRA_GOTO        = 8992 | 8996        /* u32 target priority; FR_ACT_GOTO only (type 4) */
  FRA_TABLE       = 20260 | 20261      /* u32 table id; FR_ACT_TO_TBL only */
  FRA_UID_RANGE   = { start, end }     /* two u32, inclusive, host byte order; 8990 only */
  FRA_IP_PROTO    = 6 | 17             /* u8; 8992..=8995 only */
  FRA_DPORT_RANGE = { 53, 53 }         /* two u16, inclusive, host byte order; 8992..=8993 only */
```

`EEXIST` is success: the kernel permits duplicate rules unless `NLM_F_EXCL` is
given, and a duplicate is not something the plan can express. Adding a
`FR_ACT_GOTO` rule whose target priority does not yet hold at least one rule in
the kernel sets `FIB_RULE_UNRESOLVED`, so rule additions MUST install jump
targets before jumps (`8996` `nop` → `8991` `goto 8996` → `8992..=8995` table
rules → `8990` `uidrange goto 8992`) and full teardown MUST delete jumps before
their targets (`8990` → `8992..=8995` → `8991` → `8996`, §10.5).

**The rules carry no `FRA_FWMARK`, no `FRA_INVERT`, and no interface selector.**
A mark would consume Android fwmark space (§3.1); `iif lo`, which is how netd
expresses "locally generated", is not needed because a forwarded packet's lookup
carries uid 0 and no rule selects that (§2.3).

Deletion uses `RTM_DELRULE` and **MUST carry every selector and action target
the rule was observed with** — priority, action, `FRA_TABLE` or `FRA_GOTO`,
protocol tag, UID range, transport, port range (including any stale tagged rules
left at legacy priorities such as `8999`/`9000`). Priority alone would delete
somebody else's rule. Linux 6.12+ additionally dumps `FRA_DPORT_MASK = 0xffff`
(attribute `29`, `u16`) on every `FRA_DPORT_RANGE` rule (**Measured** on
6.18.58.1); the dump parser MUST accept `0xffff` as trivial while classifying any
non-`0xffff` port mask as a foreign selector.

### 8.9.6 The one sysctl

`/proc/sys/net/ipv6/conf/flux0/addr_gen_mode` is written to `1` right after
the anchor is created and before it is brought up, so that the kernel never
generates a link-local address on a device nobody reads. The file does not
exist on a kernel without IPv6, which is not an error. Nothing is restored on
exit: the device, and its sysctls with it, are gone.

### 8.9.7 The route query

`RTM_GETROUTE` with `NLM_F_REQUEST` only — a question, not a dump:

```text
rtmsg { rtm_family = AF_INET (or AF_INET6), rtm_dst_len = 32 (or 128) }
  RTA_DST = 192.0.2.1 (or 2001:db8:ffff::1)
  RTA_UID = 0
```

The reply is one `RTM_NEWROUTE` carrying `RTA_OIF` and `RTA_PREFSRC`, or an
`NLMSG_ERROR` (§8.6). **Do not omit the transport and expect a neutral
answer about another UID**: `inet_rtm_getroute` defaults the flow's protocol
to UDP when none is given, so a query for a *selected* UID is answered by
Flux's own UDP rule. The engine's UID is selected by no rule, which is why
asking for uid 0 is both the right question and a safe one. (**Measured**
2026-10-01, as a wrong expectation in the probe.)

The suites ask the same question about a selected UID on purpose, with
`RTA_IP_PROTO` and `RTA_DPORT` added, to read the kernel's own word on a
flow's fate: a reply of type `local` is "delivered here", an error of
`EHOSTUNREACH` is the floor, `ENETUNREACH` is no route at all, and a unicast
reply is direct (§15.1). The product never asks it.

### 8.9.8 Dumps

Every dump is taken on a socket with `NETLINK_GET_STRICT_CHK` set, and is
trusted only if it is complete: `NLMSG_DONE` with status 0, no truncation, no
overrun, and no `NLM_F_DUMP_INTR`. **"Not seen" is never "absent."** A dump
that was only interrupted is read again (§8.7); any other incompleteness is an
error.

| Dump | Header | Filter |
|---|---|---|
| rules | `fib_rule_hdr { family }` | none in the kernel; the tag is tested on each reply |
| routes | `rtmsg { family, rtm_protocol = 202 }` | the kernel returns only routes carrying the tag, from every table |
| addresses | `ifaddrmsg {}` | none: every address of the device, whatever its state (§1.6.4). On a point-to-point IPv4 link the device's own address is `IFA_LOCAL`, not `IFA_ADDRESS` |
| links | `ifinfomsg {}` | none: name and `IFLA_INFO_KIND`, for §8.6 |

Under strict checking the kernel rejects a dump request whose header it would
otherwise half-understand, instead of silently returning an unfiltered table —
which is what makes the protocol filter on routes something to rely on.

---

# Part 9: sing-box integration

## 9.0 An address-range collision that silently disables fakeip entirely

Found while porting the older Flux's `conf/template.json`. **It is a design
defect rather than a misconfiguration**, because it arose from two choices that
were each individually reasonable.

> **Resolved by D21 on 2026-08-25.** The section is kept as a record: the symptom
> is "DNS works, the app connects, nothing loads", which is close to impossible
> to diagnose by guesswork.

sing-box's default fakeip ranges are `198.18.0.0/15` for v4 and `fc00::/18` for
v6. Flux's fixed bypass set **at the time** (§11.2, D16) contained:

- `198.18.0.0/15`, because the listener was bound at `198.18.0.2` and the whole
  range was bypassed to prevent self-capture;
- `fc00::/7`, as ULA private space.

**The two overlap exactly.** The consequence is fatal, because the entire point
of fakeip is that the app connects to the fake address and the proxy intercepts
it — and being in Flux's bypass set means **those packets are never captured**.
fakeip fails silently and completely: DNS returns the fake address, the app
connects to it, the packets go direct, and nothing works.

### 9.0.1 Resolution

**First, narrow the listener bypass from a whole prefix to the exact address.**
Bypassing an entire `/15` was excessive: preventing self-capture only requires
that a selected app cannot reach the listener itself. This holds independently of
fakeip.

**Second, move the listener out of the range fakeip conventionally uses.**
fakeip's use of `198.18.0.0/15` is the older, established convention in this
ecosystem and users have muscle memory for it; Flux's original `198.18.0.2` was
merely "some unroutable address" and far more arbitrary. **Flux is the one that
should move.** Now:

| | Was | Is |
|---|---|---|
| v4 listener | `198.18.0.2` | **`198.51.100.1`** (RFC 5737 TEST-NET-2) |
| v4 bypass | `198.18.0.0/15` | **`198.51.100.1/32`** |
| v6 listener | `2001:db8::2` | **`2001:db8:0:1::2`** |
| v6 bypass | `2001:db8::/32` | **`2001:db8:0:1::2/128`** |

The v6 fakeip range instead **MUST avoid ULA in the shipped template**: the
shipped `flux.toml` lists `fc00::/7` as direct, as private space (§11.2.3),
and that should not yield to fakeip. `2001:db8:f::/48` is the recommended
value, and §27.2.3 makes it a checked property of the shipped default.

**Third, and most important: `fluxd check` MUST cross-validate the fakeip ranges
against the bypass set and report an error when they intersect.** The first two
points only make the defaults correct. Users change these ranges, and the symptom
of the collision — "DNS works, the app connects, nothing loads" — is not
diagnosable by inspection. **The automatic check is the actual fix**; the new
defaults merely stop shipping the collision.

That cross-validation applies against every destination that is direct: the
reserved set, and in `blacklist` mode the prefixes the user lists. An earlier
text of this paragraph called an intersection with a listed prefix "the
user's own trade-off" and refused only the reserved set. There is no
trade-off to make: a fakeip address that is direct reaches nothing, whoever
made it direct, and the symptom is the undiagnosable one this section is
about. The implementation has always refused both, and with private space
now a listed prefix rather than a reserved one (§11.2.3) the difference is no
longer academic.

Related cross-checks that belong in the same place: fakeip against a `tun` range
if the user added one; whether `clash_api`'s listen address is loopback; and
whether a large list loaded through a `@file` reference accidentally contains the
fakeip range.

> **Status: landed.** The listener addresses are `LISTEN_V4` and `LISTEN_V6` in
> `crates/flux-core/src/engine_config.rs`, the reserved list is
> `crates/flux-core/src/cidr.rs`, and the fakeip range is in
> `module/template.json`. The cross-validation of the third point runs in
> `fluxd check` and on every policy and engine candidate (§10.5).

## 9.1 The injected inbounds: two per generation, four kernel sockets

| tag | family | listen | listen_port | Notes |
|---|---|---|---|---|
| `flux-in-v4` | IPv4 | `198.51.100.1` | random `actual4` | `type: "tproxy"`, TCP and UDP |
| `flux-in-v6` | IPv6 | `2001:db8:0:1::2` | random `actual6` | `type: "tproxy"`, TCP and UDP |

**Flux injects these; the template MUST NOT declare them.** Generation deep-copies
the user's value, asserts that `inbounds` is absent or an empty array, and writes
the two objects above. It MUST NOT inject `route.rules` and MUST NOT modify the
user's DNS, outbounds or log configuration.

The reason injection wins over prefilling is worth stating, because prefilling
looks more transparent. A prefilled listener address and port would be a fact
living in two places — the template and the daemon — with no mechanism
keeping them equal, so it needs a validator to confirm the template still says
what the data plane believes. Injection makes the question unrepresentable
instead: there is one writer, and the template that could disagree does not exist
(`../engineering.md`, sections 2 & 4). Transparency is served by `fluxd check --dump` printing the exact effective JSON on demand while runtime validation and child startup pass the effective JSON through an immutable sealed `memfd` (`-c /proc/self/fd/3`) without writing it to disk (§9.4, §28.1).

Only these keys may appear in the injected JSON: `type`, `tag`, `listen`,
`listen_port`. `sniff*`, `domain_strategy`, `udp_disable_domain_unmapping`
(removed in 1.13.0), `bind_interface`, `routing_mark` and `reuse_addr` MUST NOT
appear — see §9.2 and §9.3 for why the last three would break delivery.

**Ports:** two distinct random values from `61000..=65535`, generated with
`getrandom()` and fixed for the generation. Android's `ip_local_port_range` is
typically `32768..60999`, so this range does not collide with ephemeral
allocation. **A port is not a credential**; it exists only to avoid collisions,
and §1.5 states what that does and does not defend against.

**Binding a non-local address** works because sing-box's tproxy inbound sets
`IP_TRANSPARENT` or `IPV6_TRANSPARENT` before binding, and
`inet_can_nonlocal_bind()` permits a transparent socket to bind a non-local
address when the process holds `CAP_NET_RAW`, which root does. The documentation
ranges `198.51.100.0/24` (RFC 5737) and `2001:db8::/32` (RFC 3849) were chosen
because they are not routed; the exact listener addresses within them are
reserved destinations (D16, §11.2.3).

Nothing is ever sent *to* a listener's address. The steering program selects
the listener by socket, not by where it is bound (§7), so the address and port
serve only to give the engine four sockets that collide with nothing.

## 9.2 What the listener sockets must be

Three properties, and the official tproxy inbound has all of them without being
asked:

- **Transparent.** A captured flow's destination is not an address of this
  device, and only a socket with `IP_TRANSPARENT` / `IPV6_TRANSPARENT` may
  answer from such an address (§2.4): without it the TCP listener could not
  send a SYN-ACK and the UDP reply socket could not bind. sing-box's
  `redir.TProxy()` sets it before binding.
- **Listening, or unconnected.** `bpf_sk_assign` in `sk_lookup` refuses a
  socket that is reference-counted rather than RCU-freed, and one that is
  connected (`net/core/filter.c:10782-10785`). A TCP listener and a bound,
  unconnected UDP socket are neither.
- **Of the flow's family and transport** (`:10788-10792`), which the four slots
  guarantee by construction.

**`SO_REUSEPORT` is no longer a constraint.** It was one because the TC helper
this project used before refused a reuseport socket on kernels older than 6.5.
The lookup helper has no such check, and takes no socket reference that an
unhashed listener could leak: a listener is RCU-freed, so the SOCKMAP lookup
does not count it (`net/core/sock_map.c:391`) and its slot empties itself when
it closes (§7.4). The engine still sets none:

- **`SO_REUSEPORT` has zero hits across the whole `SagerNet/sing-box@v1.13.19` tree**, re-checked with `rg` inside `clone/`.
- **Official 1.14.1 listener-path review:** Flux's four injected fields leave
  optional interface, mark and reuse settings absent. TCP and UDP both call
  `redir.TProxy`; it sets `SO_REUSEADDR`, transparent socket options and, for
  UDP, original-destination ancillary data. These reviewed paths do not set
  `SO_REUSEPORT`. See
  [`listener_tcp.go:22–74`](https://github.com/SagerNet/sing-box/blob/1ac1a339cb1223e9c70eae14c44411c75033c02d/common/listener/listener_tcp.go#L22-L74),
  [`listener_udp.go:23–54`](https://github.com/SagerNet/sing-box/blob/1ac1a339cb1223e9c70eae14c44411c75033c02d/common/listener/listener_udp.go#L23-L54)
  and [`tproxy_linux.go:14–30`](https://github.com/SagerNet/sing-box/blob/1ac1a339cb1223e9c70eae14c44411c75033c02d/common/redir/tproxy_linux.go#L14-L30).
  This is a source review of the listener path, not an Android execution result.
- User JSON MUST NOT be allowed to influence these two internal inbounds.
- The proof is an actual flow: the device suite of §15.1 runs the official
  engine and requires a captured flow to arrive with its original destination.
  Every selected upstream release must satisfy these socket requirements;
  source findings apply only to the revision reviewed. Version numbers do not
  replace the real engine/device assertions.

## 9.3 Hard constraint: the listener carries no mark and no bind_interface

- `bind_interface`, which is `SO_BINDTODEVICE`, propagates to the TCP child and to the UDP write-back socket, and would force the engine's replies out of the named interface instead of through `lo`, where the app is.
- `routing_mark` is inherited by the accepted child socket (`ireq->ir_mark = inet_request_mark(sk, skb)`), putting a socket whose only job is to talk to a local app under Android's fwmark semantics (§3.1). It has no job here.

The injected inbounds carry neither (§9.1).

## 9.4 The engine candidate switch commits by registering its listeners

1. Allocate a new `generation`, monotonic and never reused within the boot, and two random ports. Assemble the effective JSON in memory, write it into an anonymous `memfd_create(MFD_CLOEXEC | MFD_ALLOW_SEALING)` descriptor sealed with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, duplicate that sealed descriptor to fd `3` in the child's `pre_exec`, and run `sing-box check -c /proc/self/fd/3` against those exact immutable bytes **from the same working directory `run` uses** — writing no candidate file to disk. A check failure drops only the candidate descriptor; **the running engine is not touched at all**.
2. Keep the current generation's in-memory snapshot. **Nothing is taken out of the kernel**: the policy stays in force, with its rules, its capture routes and the anchor where they are (§8.7).
3. Terminate the old child normally: `SIGTERM`, a short deadline, then `SIGKILL`, with pidfd confirming exit. **At most one sing-box runs at any instant.** Its sockets leave their slots as it closes them (§7.4), and the flows it was carrying end with it.
4. Start the candidate child (`sing-box run -c /proc/self/fd/3` over a fresh sealed `memfd` carrying the same verified bytes) and wait for the four sockets of the two inbounds to pass `pidfd_getfd` and kernel socket-option verification (§9.5).
5. **Register the four listeners. That is the commit point of the switch.** From it, new flows enter the new generation. Then mark the candidate current in memory and persist any pending accepted subscription bytes (§28.5) — node credentials never sit at rest in `run/`.
6. If the candidate fails to start, or registering fails, stop it, restart the old generation from its retained in-memory snapshot over a fresh sealed `memfd`, and re-verify and register its four sockets. A failed recovery leaves no engine, the policy in force, and the error in `status`.

Flux does not use sing-box's `SIGHUP`, whose success cannot be confirmed synchronously, and does not run two complete engines in parallel, which would contend over ports, cache, logs and the API.

**Between steps 3 and 5 a selected app's new flows are held, not released.** They are delivered to this device and find no listener (§2.2.2): an IPv4 connection attempt is retried by the app's own stack and carried by the new generation if it arrives in time, an IPv6 one is refused, a datagram is dropped. Earlier revisions withdrew capture for this window and let those flows go direct, for one to several seconds per reload; that was a choice, recorded as an open question, and the owner settled it on 2026-10-02 (C15). Configuration reload is an infrequent control operation, and a short, deterministic interruption for the apps the user chose to proxy fits both the contract and the module's complexity budget better than a dual-child platform would.

## 9.5 Listener readiness without sleeping or parsing logs

Inspect `/proc/<candidate-pid>/fd` of the exact supervised candidate, duplicate candidate socket descriptors through `pidfd_getfd(2)`, and verify the kernel socket facts directly: `SO_DOMAIN`, `SO_TYPE`, `SO_PROTOCOL`, exact `getsockname(2)` address and port, `SO_ACCEPTCONN == 1` for TCP listeners, and `IP_TRANSPARENT == 1` / `IPV6_TRANSPARENT == 1` in production. Because `pidfd_getfd(2)` reads directly from the candidate's descriptor table and checks kernel socket options on the exact descriptors that will be inserted into `SOCKMAP`, readiness requires no system-wide `NETLINK_SOCK_DIAG` scan, rejects non-transparent decoy sockets on the same port, and eliminates TOCTOU between verification and atomic 4-slot registration. The duplicated descriptors are dropped immediately after registration so the engine remains the sole owner and each slot empties itself when the socket closes (§7.4); there is **no periodic socket polling**.

Resetting the flows that are about to lose capture is a separate, one-shot use of `NETLINK_SOCK_DIAG`: dump active TCP client connections (via an active-client `idiag_states` bitmask excluding `LISTEN`/`TIME_WAIT`/`CLOSE`) and connected UDP sockets (`TCP_ESTABLISHED`, covering QUIC/HTTP3), then send `SOCK_DESTROY` (type 21) for the sockets §7.6 names, both before and once after applying the route transition. It MUST NOT be periodic, MUST NOT call `ss`, and MUST destroy nothing when the dump is incomplete.

A timerfd MAY re-check with a bounded backoff while the candidate starts — 10, 20, 40 ms rising to a 250 ms cap, with a total deadline of 5 s — cancelled the moment readiness or failure is decided. It is not steady-state polling and MUST NOT be extended into a health probe.

## 9.6 The boundary around the user's engine configuration

The JSONC reader treats comments as whitespace, retaining line and byte
positions for parser errors. It MUST reject an unterminated block comment and
MUST NOT join tokens across a comment: `1/* note */2` is invalid, never `12`.

At most 8 MiB, and a complete official configuration satisfying:

- `inbounds` absent or an empty array, since the two tproxy inbounds are injected by fluxd alone;
- no tag equal to either injected inbound's tag, `flux-in-v4` or `flux-in-v6`. Only those two are reserved: the mechanism needs its inbounds to be unambiguous and nothing wider. An earlier draft reserved the whole `flux-` prefix, which let a provider naming a node `flux-hk` invalidate the entire generated configuration — external data deciding whether the user's proxy runs (`../engineering.md`, section 1);
- Flux MUST NOT overwrite the user's `dns`, `outbounds`, `route`, `log` or `experimental`. Node filling/appending is specified in §28.2. If `experimental.cache_file.enabled` is true and its `path` is absent or empty, the generated runtime configuration supplies an absolute path at `cache/sing-box.db`; this is the only additional completion of an engine output path. An explicit non-empty path retains its native meaning. The source template is never rewritten;
- the Android consequences of a user's own outbound `routing_mark` or `bind_interface` are the user's to own. Flux warns in `status` and does not build a large, brittle policy validator (`../engineering.md`, section 7).

The shipped default template carries the official direct outbound and a `final`,
no inbound, **and MUST carry the `sniff` and `hijack-dns` route rules of
§1.3.4** — without them a captured `:53` datagram is forwarded as ordinary UDP
and the domain-routing capability is thrown away for nothing. Combined with a
fresh install being disabled, the installation itself takes over no traffic. The
default is a bootstrap starting point, **not a second authoritative copy**: the
user owns it from first edit onward, and §28.1 defines that ownership.

`fluxd check` performs two additional **non-blocking** checks, and `status`
repeats them. If the user's `route.rules` contains no action able to handle
`:53` — `hijack-dns` or an equivalent the user wrote — it warns that selected
apps' DNS will be forwarded verbatim and domain rules will not apply. And if
`flux.toml` does not list all of private address space as direct while no
route rule mentions `ip_is_private`, it warns `private_follows_final`: a
selected app's local-network traffic will follow `route.final`, which is
usually a proxy that cannot reach anybody's local network. **Warn, never
refuse.** A user may genuinely want either, and §23 keeps the line between a
diagnosable difference of intent and an undiagnosable failure. The shipped
template carries a rule for each.

## 9.7 Upstream resolution and build evidence

Flux does not pin sing-box or other dependency versions. A top-level package,
template-check or release operation resolves the latest stable official
sing-box release once. Its Android asset, host validation asset and upstream
source revision all come from that result. The build verifies the official
archive's published size and digest and extracts the binary unchanged:
**no strip, no patch, no re-sign.**

`build-info.toml` is generated for the artifact, recording the resolved engine
version, source revision, asset digests and actual build tools. It describes
what was built; it does not select a version for the next build. The source
tree contains no `engine.lock`. Cached downloads are addressed by the resolved
release; an old cached release is not a substitute for resolving the current
one.

Compatibility is a behaviour contract: the real engine checks the generated
configuration, ELF inspection establishes load alignment for the supported
page size, and the existing listener and data-plane tests establish the
TProxy/original-destination requirements. No version allowlist substitutes for
these properties. The source findings in §9.2 remain evidence for the stated
revision, not a claim about every future release.

Each release page offers the source archive for the same resolved upstream
revision beside the module ZIP, with its build scripts and dependency
manifests. Source identity must follow the packaged engine, even if upstream
publishes a newer release during the build. The archive is not packed into the
module ZIP.

---

# Part 10: The control plane

## 10.1 The state machine

There are exactly three top-level states:

| State | Meaning |
|---|---|
| `Disabled` | the `disable` file is **present** or **unreadable** — the only switch, C9, §27.1. No engine is started and nothing of Flux is in the kernel. Unreadable is not enabled. |
| `Inactive` | the `disable` file is **absent**, and no engine generation is committed: Flux is starting or switching, is blocked by a definite error, or is paused by the `[ssid]` dimension (§29.5). |
| `Active` | an engine generation whose 4/4 sockets were verified is registered with the steering program, and the capture routes hang on the anchor. |

**The state says where the engine is; `traffic` says what that means for the
selected apps** (§24.1), and it has three values of its own:

| `traffic` | When |
|---|---|
| `proxied` | `Active`, `uid_slots > 0`, and at least one uplink is admitted (`!uplinks.is_empty()` and not all `admitted: false`) |
| `held` | a policy with `uid_slots > 0` is in force and either the state is not `Active` or `uplinks` is empty (no active uplink in either family, where `0` `RTN_LOCAL` routes exist and the `RTN_UNREACHABLE` floors answer): what it sends to the proxy has no way out (§2.2) |
| `direct` | no policy is in force — `Disabled`, paused, stopping, or no valid configuration —, or `uid_slots == 0`, or `[network]` turned off every present uplink the device is on |

`Active` says that selected apps *can* be captured, not that each family is:
a family with no uplink has a floor and no capture route, one whose default
network `[network]` turned off has neither, and `status` lists both per family
(§24.1).

An invalid hot candidate **keeps the current `Active` generation** and attaches the candidate error to it. It MUST NOT create a fourth persistent state — a state that exists only to describe a failed attempt is a state every transition afterwards has to account for. A daemon restart re-evaluates from the authority files alone.

## 10.2 Interfaces and state ownership

The interface is the operation and its guarantees, not a second copy of Rust
struct fields. Exact signatures live in the source files named below; changing
a field there must not leave a contradictory pseudo-definition here (`../engineering.md`, section 4).

| Module | Input and ownership | Guarantee visible to its caller |
|---|---|---|
| `flux-core/config.rs`, `selector.rs`, `cidr.rs` | User configuration and package text become validated selections and prefix sets | Pure computation; root appId is excluded; the configured modes, shared UIDs and hard capacities retain the semantics of §1.4 and §11.2 |
| `flux-core/admission.rs` | A policy, the kernel's network facts and the anchor become the rules and routes that should exist; two sets of objects become an ordered list of writes | Pure computation; one answer per destination and metric; a floor under everything sent to the proxy; no write gives any flow an outcome that is neither its old nor its new one (§10.5) |
| `flux-core/steer.rs`, `bpf.rs` | Four map descriptors become the steering program | Pure computation; a flow that is not Flux's passes untouched (§7) |
| `flux-core/subscription/`, `engine_config.rs` | Typed node sources and available provider responses form one ordered pool, then combine with the user template | No I/O; provider cleanup never rewrites manual names; generation changes only permitted fields (§28.2); runtime completion owns the two listener tuples and default cache path (§9.1, §9.6) |
| `fluxd/bpf.rs` | Owns every `bpf(2)` call | Objects live exactly as long as the descriptors returned; nothing is pinned (§12) |
| `fluxd/dataplane/` | Owns the anchor, the steering objects, the policy in force, pending withdrawals and the last-read network facts | One writer of kernel state (§8.7); a policy stays in force from `enforce` until kernel observation confirms `withdraw` removed all Flux-tagged objects; a failure or incomplete `self_addr` sync costs capture routes and never the floor; live TCP and connected UDP flows are reset when losing capture (§7.6) |
| `fluxd/listeners.rs` | Inspects `/proc/<pid>/fd` via `pidfd_getfd(2)` and kernel socket options | Verifies exact `(domain, protocol, addr, port)`, `SO_ACCEPTCONN == 1` for TCP, and `IP_TRANSPARENT`/`IPV6_TRANSPARENT == 1` in production before atomic 4-slot `SOCKMAP` registration (§9.5) |
| `fluxd/engine_process.rs`, `engine_fsm.rs` | Owns sealed `memfd` config delivery, process primitives and a single algebraic `EngineState` FSM with ownership-moved pending subscription bytes | Check the exact sealed bytes that will run (`-c /proc/self/fd/3`), from the same working directory `run` uses, writing no effective JSON file to disk; readiness inspects the candidate's own descriptors directly with bounded backoff; child exit is confirmed before a replacement starts; repeated cancellations never reset the `SIGTERM → SIGKILL` grace deadline (§9.4, §9.5) |
| `fluxd/subscription.rs` | One immutable SSRF-guarded fetch batch/result (validating every redirect hop up to 5 hops) and staging of validated remote responses | At most one blocking worker; it cannot mutate reactor state, cache files or a generation. Pending bytes move by ownership into `EngineSupervisor` when a candidate opens and are dropped automatically on failure or cancellation (§28.6) |
| `fluxd/reactor.rs`, `converge.rs`, `status_view.rs` | Single-threaded level-triggered reconciler over `DesiredMode`, pure convergence planning, and read-only status projection | Converges policy and engine toward `DesiredMode` (`Shutdown > Disabled > SsidPaused > Run`); the network is not a lifecycle mode (§10.4, §26) |
| `fluxd/time.rs` | A timestamp supplied by the caller | Pure formatting shared by logs and diagnostics; neither consumer depends on the reactor to format dates |
| `fluxd/netlink/route.rs` | Typed writes, tagged dumps and route queries | A delete names every selector; an interrupted dump drains to `NLMSG_DONE` before retrying; an incomplete one is an error, never "absent" (§8.9) |
| `fluxd/netlink/sock_diag.rs` | Active-TCP and connected-UDP dumps become the flows to reset via `SOCK_DESTROY` | Incomplete dumps destroy nothing; state masks filter inactive sockets in the kernel (§9.5, §7.6) |
| `flux-core/snapshot.rs` | Dump completeness evidence becomes a TrustedSnapshot; switch observation is Present / Absent / Unreadable | Incomplete dumps cannot be constructed as trusted; Unreadable is not Absent |
| `fluxd/layout.rs` | State paths and bounded file operations | Callers share filesystem operations without depending on a diagnostic command; the switch is three-state (§11.1) |
| `fluxd/watch.rs` | inotify watches on stable parent directories | MOVE_SELF / DELETE_SELF / IGNORED rebuild; overflow rereads every authority |

No module outside the reactor may write its mutable state. Immutable request
and completion values cross the subscription seam; kernel and child resources
stay owned by their corresponding modules. A helper shared by diagnostics and
the reactor belongs below both, not behind a reverse dependency into the event
loop.

## 10.3 Single instance and the control protocol

- The reactor holds `flock(LOCK_EX|LOCK_NB)` on `/data/adb/flux-rs/run/daemon.lock`, and the supervisor holds `flock(LOCK_EX|LOCK_NB)` on `/data/adb/flux-rs/run/supervisor.lock` for its entire lifetime (including crash backoff). A second instance exits immediately **with code 3**, which its supervisor recognises as "do not restart" (§13.2.2): it MUST NOT unlink the control socket, MUST NOT start a second engine, and MUST NOT touch the first instance's objects. **Only the lock owner may inspect or delete a stale control socket** — the alternative is a losing instance destroying a working one's socket on the way out. `fluxd stop` and `fluxd install` wait for both locks to release (signalling an unreachable supervisor via `pidfd_send_signal` after verifying `/proc/<pid>/exe`) so a sleeping supervisor in crash backoff can never resurrect a ghost daemon after stop or upgrade.
- The control socket is `/data/adb/flux-rs/run/control.sock`: `AF_UNIX` with `SOCK_SEQPACKET`, mode `0600`, and every request additionally checks `SO_PEERCRED.uid == 0`.
- Encoding is **one single-line JSON document per SEQPACKET datagram**. SEQPACKET preserves message boundaries by construction, so no length prefix is needed. A datagram is at most 64 KiB. The types live in `flux-core/src/control_wire.rs`, so serialisation is unit-testable on any host.
- **No request_id deduplication cache is needed.** The old v9 protocol maintained a 128-entry `(peer, request_id)` table plus a 30-second duplicate wait for mutating commands. All seven commands here are idempotent by construction — `enable` writes the file and reconverges, `reload` recomputes the desired state, `subscribe` fetches what the sources hold now, `stop` converges to stopped — so replaying one produces the same result as executing it once, and the entire mechanism was deleted. **A new command MUST preserve this property**; if it cannot be made idempotent, deduplication has to come back with it.

```jsonc
// Request — the whole grammar
{ "op": "status" | "check" | "enable" | "disable" | "reload" | "subscribe" | "stop" }
```

**The response schema is specified once, in §24.1**, and is not repeated here.
An earlier draft carried an abbreviated copy in this section; it drifted, naming
a `counts` object where the implementation has `policy`, and omitting fields
added later. A schema with two homes acquires two meanings (`../engineering.md`, section 4), and the one
in a section about the *transport* is the copy nobody updates.

What belongs here is the transport property that §24.1 cannot state: the
response is a single JSON document in one SEQPACKET datagram, so a reader never
has to reassemble it and a truncated response is a delivery failure rather than a
parse ambiguity.

## 10.4 Reactor event sources

One thread, one epoll. The sources:

| Source | What it delivers |
|---|---|
| rtnetlink (`RTNLGRP_LINK`, `IPV4_IFADDR`, `IPV6_IFADDR`, `IPV4_ROUTE`, `IPV6_ROUTE`, `IPV4_RULE`, `IPV6_RULE`) | "something a fact depends on changed". The data plane reads the facts again and reconciles at once (§8.7); the reactor's state machine is not consulted |
| inotify | the `disable` switch in the **module** directory (C9, §27.1.1); atomic replacement of `config/` and the files in it; `/data/system/packages.list` |
| pidfd | sing-box exiting |
| signalfd | `SIGTERM` and `SIGINT` to stop, `SIGHUP` to reload |
| control socket | CLI requests |
| timerfd | configuration debounce (1500 ms trailing, capped at 3 s `DEBOUNCE_MAX_WAIT`), dedicated `withdraw_timer` retry (1500 ms, isolated from configuration edits), readiness backoff, the 1/2/4/8/30 s crash backoff, and the subscription refresh of §29.3 |
| child stdout pipe | output of `sing-box check`, **non-blocking**, with a deadline |
| eventfd | completion of a subscription fetch on its worker thread (§28.3); the reactor never blocks on the network |
| generic netlink (`nl80211`, multicast group `mlme`) | Wi-Fi connect, roam and disconnect for the SSID dimension of §29. Each event is a trigger to re-read `NL80211_CMD_GET_INTERFACE` through the debounce, never a value acted on directly (§29.2). Opened only while `[ssid]` has entries |

There is no data-plane fault source: the kernel removes a dead listener from
its slot by itself (§7.4), and what the program counted is read when `status`
asks.

**No per-second polling, no busy loop, no BPF timer, no periodic counter sampling, no heartbeat.** §29.3 records the one deliberate exception and why a one-shot timer is not polling. Backoff resets once a child has been stable for 60 s, and recovery continues at a low rate for as long as the switch is on: there is **no "failed N times, locked out permanently"** state, because a user who fixes the cause deserves the next attempt to succeed. **Measured** on SM-S9180, 2026-10-02: over 60 s idle on cellular with capture armed, the daemon received no rtnetlink event and its CPU time did not advance.

**Every external command — `sing-box check` is the only one — MUST run as a child process read through an epoll pipe with a deadline. Blocking on `wait()` or on an unbounded netlink `recv` inside the reactor is forbidden**: one hung dump would otherwise freeze every other event source, including the switch.

### 10.4.1 Rules for rtnetlink

Android produces event storms on a network change, and incrementally processing a truncated batch is the standard way to arrive at inconsistent state.

1. **Subscribe before reading.** The event socket is `NETLINK_ROUTE | SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC`, joined to its groups before the first dump is taken, then drained to `EAGAIN`. Reversing that order loses every change occurring between the snapshot and the first delivered event.
2. **An event is a trigger, never a value.** No message is parsed for what changed. Any message, `ENOBUFS`, or `NLMSG_OVERRUN` means the same thing: read the facts again and reconcile (§8.7). There is no increment to splice and therefore none to get wrong; an overflow costs nothing extra, because the full re-read is the only path.
3. **The data plane is not debounced.** Each wakeup empties the socket in one call, without reading the messages, and reconciles once, so a burst collapses by itself into as many reconciliations as there were wakeups. Waiting for a storm to settle would be time a selected app spends with no route on a network that is already up (§8.7).
4. **The 1500 ms trailing debounce is for configuration**: bursts of file events from an editor or an atomic replacement, and Wi-Fi events for the `[ssid]` dimension. Every new distinct event re-arms the deadline up to a 3 s `DEBOUNCE_MAX_WAIT` starvation ceiling so continuous `/data/system` or editor churn cannot defer convergence indefinitely; pending kernel teardown retries (`withdraw_pending`) use a separate `withdraw_timer` so config edits never delay withdrawal. Subscription retry after a network returns (§29.4) also waits for the debounce, because fetching is not urgent in the way capture is.
5. **Writes echo.** The daemon's own writes come back as events, and are handled like any other: one more reconciliation that finds nothing to do. However many there were: **Measured** in a network namespace, 2026-10-02, the twenty thousand events of loading and dropping a 10 000-prefix list overflow the socket's queue and still cost one reconciliation. Emptying the queue in slices instead turns one burst into a reconciliation per slice.

The 1500 ms figure and the practice of distrusting a batch after an overflow
come from `clone/asteriskd/asteriskd_network.c:147-164` (`asteriskd.h:35`),
which tuned the figure against real Wi-Fi to cellular handovers. A rule this
section used to carry —
re-resolving `if_nametoindex()` immediately before every TC operation — had no
subject left: Flux names an interface in exactly one write, the capture route's
device, and that is the anchor it has just created and holds.

## 10.5 Two independent transaction domains

`flux.toml` (policy) and `config/template.json` with its generated output (engine) are two independent authority domains, and Flux **does not attempt a distributed transaction across them**. Changing one triggers only that flow. `reload` processes both in turn, promoting each independently and reporting both in `status`. One succeeding while the other keeps its old state is allowed; **half-applying a policy or half-starting a generation is not.**

**A policy update (D5) touches neither the anchor nor the generation.**
The selected UIDs, `cidr.mode`, both families' prefix lists and the `[network]`
roles constitute one **PolicyEpoch**. A flow has one of three outcomes —
direct, captured, or no route — and at every instant, for every flow, the
kernel MUST give either the outcome of the old epoch or the outcome of the new
one, never a third.

1. Parse, canonicalise, resolve UIDs and check the hard ceilings entirely in
   memory. Any failure keeps the current epoch and reports a candidate error.
2. Check the candidate against the engine configuration in force (§9.0): a
   fakeip range inside a prefix that is direct refuses the candidate.
3. Hand it to the data plane, which plans and reconciles (§8.7).

**The order of the writes is the whole mechanism.** There is no second copy of
the tables to swap to, and none is needed:

```
1. SHRINK   the rules, to the UIDs both epochs select (or, on full teardown,
              delete 8990 → 8992..8995 → 8991 → 8996 so no goto target vanishes early)
2. CHANGE   the tables, under those rules:
              put routes longest-prefix first (at equal length: throw, then local, then floor),
              then delete stale routes shortest-prefix first (at equal length: floor, then local, then throw)
3. GROW     the rules, to the new selection (installing jump targets before jumps:
              8996 nop → 8991 goto 8996 → 8992..8995 table rules → 8990 uidrange goto 8992,
              then deleting any stale foreign/legacy proto-202 rules)
```

Why this order and no other:

- A UID that is **leaving** stops being selected in step 1, before the tables
  mean anything new. It goes from its old outcome straight to Direct, which
  is its new one.
- A UID that is **arriving** is selected only in step 3, once the tables say
  what the new epoch says. It goes from Direct straight to its new outcome.
- A UID that **stays** sees the tables rewritten under it. Each destination
  changes its answer at most once, because a put narrows before a delete
  widens: a `throw` being added takes effect before the `local` it overrides is
  touched, and a `local` being removed goes before the `throw` that shadowed
  it.
- **A floor follows its answer in and precedes it out.** It is put after the
  `local` route it stands under and deleted before it, so it is never the
  only route to a destination that neither epoch leaves to it.

Two orders that look right are **contract defects**, and neither is a
hypothetical: each was implemented, and the property test below failed on it.

- *Add everything new, then remove everything old.* A UID that is leaving
  while the table changes is, for one write, selected under the *new* table,
  which is an outcome neither epoch gave it (seventh random case).
- *Treat a floor as one more route that narrows, like a `throw`: put it
  before the `local` routes, delete it after them.* A destination that is
  captured through the default route before and through its own prefix after
  is, for one write, answered by that prefix's floor alone: "no route", for a
  flow both epochs proxy (third random case, in either half of the mistake).

**This is proven, not argued.** `flux-core::admission` replays two thousand
random transitions between random epochs — selection, mode, prefixes, network
and anchor all varying — applies them one write at a time, and after every
single write checks every probe flow, traffic and name lookups alike, against
the two epochs (`no_write_ever_gives_a_flow_a_third_outcome`). A second test
checks that a plan reached from nothing passes only through states in which a
flow is direct, as it was, or already what the plan says. A third states the
consequence the product rests on by itself: a flow both epochs send to the
proxy is never direct in between.

Existing TCP flows are not re-decided by any of this (§7.6); the flows a
transition strands are reset before its first write.

If a write fails, the kernel holds a prefix of the sequence, which by the
property above is a state where every flow has its old or its new outcome.
The error is recorded, `status` reports it, and **one complete reconciliation
is queued**: it starts from what the kernel then holds, not from where the
failed one stopped. One kind of write is the exception and does not end the
sequence — a capture route the kernel refuses (§8.7). What follows it is the
floor under that destination and the rules that select it, and stopping
before them is the one way a flow that should have been proxied could be left
direct instead of held.

## 10.6 CLI

| Command | Behaviour |
|---|---|
| `fluxd daemon` | invoked by `service.sh`; supervises the reactor, restarting it after a crash (§13.2.2) |
| `fluxd status` | prints the response of §24.1, human-readable or `--json` |
| `fluxd check [--dump]` | read-only validation of both configurations, package resolution, the engine `check`, and — as root — that this kernel accepts the steering objects, which are created and dropped without being attached; `--dump` writes diagnostics to stderr and prints the effective JSON to stdout without leaving a file on disk; changes no state |
| `fluxd ui-url` | reads `config/template.json`'s `experimental.clash_api` and prints only the RFC 3986 percent-encoded controller UI URL to stdout (or exits non-zero when absent/invalid); talks to no daemon |
| `fluxd open-ui` | resolves the same controller UI URL from `config/template.json` and launches Android's intent viewer via `/system/bin/am start --user current -a android.intent.action.VIEW -d <url>` while capturing and suppressing child output (checking for `Error:` without echoing the URL); talks to no daemon |
| `fluxd enable` | deletes the `disable` file and requests activation. **A front end to the switch file** (C9), never a second source of truth |
| `fluxd disable` | creates the `disable` file, takes Flux out of the kernel, stops the engine; the daemon keeps waiting for commands. With no daemon to ask, it removes what a killed one left in force (§8.8) |
| `fluxd reload` | triggers the policy and engine candidate flows. While disabled there is nothing to reload, and it answers with the `check` report |
| `fluxd subscribe` | one refresh of the configured remote sources, and one rotation if the result differs (§28.7) |
| `fluxd stop` | for service and uninstall paths: take Flux out of the kernel, stop the child, exit cleanly with 0. With no daemon to ask, it removes what a killed one left in force, and succeeds only if nothing is left (§8.8) |

`bugreport`, `version` and `install` talk to no daemon and are specified with the rest of the user-visible surface (§27.3.1).

**There is no `toggle`.** A toggle hides the current state from the caller, so two clients racing on it can each invert the other's intent; `enable` and `disable` are idempotent statements of a desired state, which is what §10.3 relies on to need no deduplication. There is also no `action.sh` (§27.1.3).

---

# Part 11: Configuration and persistent state

## 11.1 The authority for each fact

| Path | What it is authoritative for | On failure |
|---|---|---|
| `/data/adb/modules/flux-rs/disable` | The only persistent switch (C9, §27.1.1). **Present** means disabled; **absent** means enabled; **any other metadata failure** is Unreadable. Contents are never read. It lives in the **module** directory, owned by the manager, and is watched via the module directory so a toggle takes effect during the current boot | Unreadable MUST NOT be treated as enabled. Capture does not start. `status` reports that the switch could not be observed |
| `config/flux.toml` and its referenced list files | single English Flux configuration: app selection, destination policy, `[network]`, `[ssid]`, `[nodes]` (`subscriptions`, `list`, `refresh_interval`, `user_agent`, plus optional `[nodes.refine]` and `[nodes.groups]`), and `[log]` (`level`, §11.2, §11.2.4) | invalid at cold start means there is no policy to put in force: Direct, with the reason (§2.2.1); invalid on reload keeps the current policy |
| `config/template.json` | the user-owned engine template (§28.1) | invalid or unfilled at cold start (before first arm) stays Direct under C17 (§23.1); invalid on reload (after arm) keeps the current generation |
| sealed anonymous `memfd` (`-c /proc/self/fd/3`) | in-memory effective configuration passed to `sing-box check` and `sing-box run` during check, start, and rollback (§9.4) | Never written to disk. On cold start, any legacy `run/sing-box.<u64>.json` file left by an earlier build is swept |
| `cache/sing-box.db`, `cache/sources/<source-id>.raw` | persistent machine-managed engine cache and accepted remote subscription responses | Not user-edited; supports offline candidate rebuilds |
| `run/daemon.lock`, `run/supervisor.lock`, `run/control.sock` | single-instance enforcement and IPC | — |

**No last-known-good persistent configuration is kept**, `enabled` is not duplicated into the TOML, and runtime state is never inferred from `module.prop` — that file is an output of the daemon, not an input to it (§27.1.3). The consequence is the one case §2.2.1 names: a `flux.toml` left invalid across a restart of the daemon has no earlier policy to fall back on, and nothing is in force until it is repaired. **Neither the daemon nor installation rewrites an existing user-owned file**: installation seeds defaults only when `flux.toml` or `template.json` is absent (§13.2.3).

Persistent caches live under `cache/` (`cache/sing-box.db` and `cache/sources/<source-id>.raw`); logs (`run/fluxd.log`, `run/service.log`), diagnostic bundles, locks, and `control.sock` live under `run/`. Neither directory is cleared on boot or upgrade, and `backups/` is not pre-created. A live daemon's lock or socket MUST NOT be unlinked as cache cleanup. The engine retains the data root as its working directory so existing explicit relative template paths keep their meaning; its default cache path is completed to `cache/sing-box.db` as specified in §9.6.

After a cold start confirms it has no surviving child of its own, the daemon enumerates and deletes only the regular, root-owned files in `run/` matching exactly the `sing-box.<u64>.json` form — sweeping leftovers from pre-`memfd` upgrades. Anything else in that directory is left alone, because a pattern loose enough to catch a stranger's file is loose enough to delete one.

Permissions: the state root and its subdirectories are `root:root 0700`; user configuration files are `0600`; effective engine configurations exist only in sealed anonymous `memfd` descriptors; the control socket is `0600`.

## 11.2 The `flux.toml` schema

Traffic-selection dimensions share **one idiom**: a mode and a list. Each
defaults to `blacklist` with an empty list. Every legal key — `[apps]`, `[cidr]`,
`[ssid]`, `[network]`, `[nodes]` (`subscriptions`, `list`, `refresh_interval`,
`user_agent`, plus optional `[nodes.refine]` and `[nodes.groups]`), and `[log]`
(`level`) — lives in `config/flux.toml` (§11.2.4) and is shown explicitly in the
shipped English template with zero hidden schema. Its `[apps]` list starts empty
with Android's two captive-portal login packages commented out in place, and its
`[cidr]` list holds the four private prefixes (§11.2.3).

```toml
[apps]
# whitelist = proxy only what is listed; blacklist = proxy everything except
mode = "blacklist"
list = [
  # Uncomment on captive-portal Wi-Fi networks so the system login page stays direct:
  # "com.google.android.captiveportallogin",
  # "com.android.captiveportallogin",
]

[cidr]
# blacklist = listed destinations go direct (the ordinary use)
# whitelist = capture only the listed destinations
# A name lookup (port 53) of a selected app enters the engine either way.
mode = "blacklist"
list = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "@chnroute.txt"]
```

An `[interfaces]` or `[capture]` table MUST fail to parse (§2.2.3(5)).

`[network]` is not a mode/list dimension. It is two role booleans
(`wifi`, `cellular`) whose absence is `true` / `true`.
Unknown keys, `hotspot` (permanently out of scope due to AOSP's IPv6 tether
offload, §1.3), and non-boolean values MUST fail to parse. Names and ifindexes
MUST NOT be representable here. `wifi` and `cellular` speak about the class of
each family's default network (§8.6).

§29.1 adds `[ssid]` as a third traffic-selection dimension in the same shape.

Node inputs live under `[nodes]` (§28.2.2) via two explicit arrays —
`subscriptions` (HTTP(S) subscription URLs only, direct-fetched, no `@file`) and
`list` (manual proxy sharing URIs including `http(s)://`, plus `@file` references,
with no `{ node = ... }` wrapper tables) — alongside `refresh_interval` and
`user_agent`. There is no `[subscription]`, `[nodes] sources`, or `[nodes.fetch]`
table. Optional `[nodes.refine]`, `[nodes.groups]`, and `[log]` sit inside the
same `flux.toml` (§11.2.4).

A missing main file is a configuration error, not an empty configuration:
changing the default app mode MUST NOT make deleting a file silently widen
traffic selection. An explicitly empty, valid main file uses the documented
defaults. Installation supplies the initial file; runtime never recreates it.

### 11.2.1 Why one idiom rather than several switches

The shape is taken from `box_for_magisk`'s `package.list.cfg`, which is **one
list plus one mode line** rather than two lists, and which reuses the same idiom
for package names, Wi-Fi SSIDs and interface toggles. **Uniformity is itself a
user-facing property:** learn it once, apply it everywhere.

**`mode = "blacklist"` with an empty list is the automatic mode**, and it needs
no third enum value. Every third-party app is proxied, and a newly installed one
joins automatically because the inotify watch on `packages.list` already exists
(§29.6). An explicit `auto` would be a second way to express a state the two
existing values already reach, and states reachable two ways drift.

**`bypass` was renamed `[cidr]`** because once a mode exists, "bypass" names only
one of the two directions. The new name also blocks a known misreading head-on:
**this dimension sees destination IPs and never domain names.** Domain routing is
sing-box's job (§1.4).

The whitelist direction costs the data plane nothing: it is the same table
with the listed prefixes delivered and no default route (§6.1.1). But **a single mistyped
entry in whitelist mode sends everything direct, silently**, so `status` MUST
print the mode in force and not merely the entry count.

### 11.2.2 `@file` references

Any list entry beginning with `@` is a file reference: one entry per line, `#`
starting a comment.

Neither a CIDR nor an Android package name can begin with `@`, so no guessing is
involved. **Determining whether an entry is a path by testing whether it parses
as a CIDR is forbidden** — that turns one mistyped CIDR into a silent filename.

Three constraints:

- **No recursion.** A referenced file MUST NOT itself contain `@`. This bounds
  the failure modes and removes cycles and unbounded expansion outright.
- **Paths resolve inside `config/`** and nowhere else. The inotify watch on the
  configuration directory then covers list files for free, with no dynamic watch
  set to maintain.
- **A missing file is a `check` error.** At run time the new policy is refused,
  the current one is kept, and the existing level-triggered convergence retries.

This replaces the `[bypass] files` key of earlier drafts, which split one concept
into two knobs and gave the CIDR dimension a capability the others lacked.

### 11.2.3 Limits

Each TOML file and each referenced list file is at most 256 KiB. At most 1024
canonical UID ranges (`MAX_UID_RANGES`) may be emitted, and each family's
destination list holds at most 65 536 prefixes (§1.6.3). Package strings and
CIDRs MUST be canonical and free of duplicates.

Exceeding a limit is a plain configuration error. Flux **MUST NOT truncate and
MUST NOT partially apply**: a silently truncated selection is a policy the user
never wrote and cannot see.

**The reserved destinations**, never captured whatever the configuration says (§6.1.1). The authoritative list is `crates/flux-core/src/cidr.rs`:

- IPv4: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `198.51.100.1/32` (the listener itself), `224.0.0.0/4`, `255.255.255.255/32`
- IPv6: `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`, `2001:db8:0:1::2/128` (the listener itself)

Every entry is something that cannot be delivered to a proxy at all — this
host, this link, a group — or the one address that must not be (D21). That is
the test for belonging here, and it is why the list is short.

- **The listener reserves its exact address, never a whole prefix** (D21). Reserving the entire `/15` was more than self-capture prevention required — that needs only "a selected app cannot reach the listener itself" — and the excess overlapped exactly with sing-box's conventional fakeip range, silently disabling fakeip altogether (§9.0).
- **A subnet's broadcast address needs no entry.** The kernel's own `local` table holds a `broadcast` route for every connected subnet and is consulted at priority 0, before Flux's rules.

**Private address space is not reserved; it is configured** (C16). RFC 1918 and ULA — `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, the constant `PRIVATE_PREFIXES` — were in the list above until this revision, on the argument that proxying them is meaningless and an `ip_is_private` rule would send them direct anyway. That argument is about what a user is likely to want, which makes it a default and not an invariant, and as an invariant it had a cost nobody chose: a resolver at a private address was beyond the proxy's reach (§1.3.3 ④). So:

- the shipped `flux.toml` lists the four prefixes in `[cidr]`, in `blacklist` mode. A fresh installation leaves the local network alone exactly as before, and the reason is visible in the file the user edits. A host test pins the shipped list to `PRIVATE_PREFIXES`;
- a user who removes them hands private destinations to the engine, whose rules then decide, and takes on three consequences that are published where they belong: a selected app can no longer be reached *from* the local network (§2.2.3(10)), the local network is held with everything else while there is no engine (§2.2.3(11)), and a socket an app bound to a network without Internet is dialled for from the default one (§3.6). `check` adds a fourth when the template has no rule for private destinations (§9.6);
- **a name lookup is not subject to this list in either case** (§8.3). That is the part of the old cost that needed no trade-off to remove.

An installation made before this revision has a `flux.toml` without the four entries, and nothing adds them: the daemon never writes to a user-owned file (§11.1), and an unreleased product carries no compatibility keys. On such an installation private destinations enter the engine from the first start of this revision, and the release notes say so.

**This device's own addresses** are not in Flux's table at all (D20). The kernel's `local` rule answers for them before Flux's rules are reached, and the steering program refuses them by the self-address maps, which hold every address the kernel reports (§1.6.4).

### 11.2.4 Optional advanced policy

`[nodes]` parameters, optional `[nodes.refine]` and `[nodes.groups]`, and `[log]`
live directly inside `config/flux.toml` so users edit only two configuration
files (`flux.toml` and `template.json`). Omitted tables and keys use built-in
defaults. There is no include chain, generic overlay, profile switch or
precedence order; `FluxConfig::parse_with_list_files` parses the single file
into one immutable candidate. Existing configuration-directory inotify events
cover `flux.toml` and referenced `@file` lists.

| Table | Keys and defaults | Effect |
|---|---|---|
| `nodes` | `subscriptions = []`, `list = []`, `refresh_interval = 86400`, `user_agent = ""` | `subscriptions` holds HTTP(S) URLs fetched directly (fixed 10 s timeout, 2 retries); `list` holds manual proxy URIs and `@file` references; `refresh_interval = 0` disables scheduled refresh; empty `user_agent` selects the versioned Flux/sing-box user agent (control bytes rejected) |
| `nodes.refine` | `exclude_pattern`, ordered `rename`, `strip_emoji`, `max_tag_length` | Existing provider-cleanup defaults and order (§28.4); exact default expressions have one home in `flux-core` |
| `nodes.groups` | selector tag → matching expression; absent entries use the built-in regional expressions | Replace the expression for that tag or add a custom tag. Case-insensitive matching follows refinement for provider nodes and observes the unchanged name of manual nodes. It only fills an existing empty template selector/urltest; it never creates or edits menus |
| `log` | `level = "info"` (`off \| error \| warn \| info \| debug`) | Controls `run/fluxd.log` verbosity; rotation is fixed at 4 MiB with 1 retained rotated file, and `level = "off"` creates and writes no `run/fluxd.log` (including forwarded engine output) |

`PROXY`, `GLOBAL` and `AUTO` continue to mean every available node (§28.2), so
they are not expression-driven groups. Invalid expressions are rejected during
configuration parsing even when no remote response is available. Expressions
are compiled once per candidate rather than once per node.

Log rotation happens on writes, not on a timer or only on startup. The logger
defers creating `run/fluxd.log` until the first accepted record and closes any
open descriptor when switched to `off`; a record may cross the 4 MiB threshold
once, and the next write rotates it. Existing bounded diagnostic records remain
bounded. Logger failure is reported through stderr and never changes packet
admission. New settings take effect with the accepted configuration candidate.

These are user trade-offs, not mechanism parameters (`../engineering.md`, section 1). Listener
addresses/ports, capacities, the rule priority and table, self-capture
exclusions, activation ordering and failure guarantees remain internal. DNS, route, TLS, outbound and
engine-log settings use native `template.json` fields without Flux aliases.

## 11.3 Resolving packages without binder

Each line of `/data/system/packages.list` looks like:

```text
com.example.browser 10231 0 /data/user/0/com.example.browser default:targetSdkVersion=34 none 0
```

The second column is the uid under user 0, and `app_id = uid % 100000`. Active
Android user IDs (`0`, Work Profile `10`, Private Space `11+`, Dual Apps
`95`/`999`) are discovered by scanning numeric directory names under
`/data/user_de/` (and `/data/user/`), always including `0`, with zero Binder
dependency (C17). The rules:

1. Read the whole file, at most 8 MiB, and parse both directions: `package -> app_id` and `app_id -> [package]`.
2. For each selector in `[apps]`: a bare `packageName` applies across **all active users** (`UserScope::AllActive`); an explicit `userId:packageName` applies only to `userId` (`UserScope::One(u)`). Refuse `app_id` 0 (§1.4), and compute `uid = userId * 100000 + app_id`. In `blacklist` mode, subtract excluded UIDs from `[u * 100000 + 10000 ..= u * 100000 + 19999]` for each active user `u` (§1.4). An `app_id` outside `[10000, 19999]` resolves and emits a platform-UID warning.
3. **Mode-asymmetric missing-package tolerance (C17):** in `blacklist` mode, a package absent from `packages.list` emits a non-fatal `app_not_installed:<pkg>` warning and remaining exclusions apply. In `whitelist` mode, missing entries warn while valid entries stay active; only a non-empty whitelist resolving to zero installed UIDs fails the candidate (`selector_empty_after_resolve`).
4. Other packages sharing the same `app_id` are listed in the shared-UID warning in `status` (§1.4).
5. inotify watches **`packages.list` itself** (not `/data/system`), plus `/data/user_de/` (emitting a policy reload only when numeric user directories are created, deleted, or moved — zero idle wakeups). Android replaces `packages.list` by renaming a new one over it, and the replaced inode reports that as its own link count changing and then as its removal; any event on the watched file therefore re-arms the watch on the path first, and only then is the file read again, so a replacement landing in between belongs to the new watch. The parent directory `/data/system` is watched only while `packages.list` does not exist. Event, debounce, reconverge.

   Watching the directory instead is correct and wasteful. `/data/system` is not Flux's: Android keeps dozens of unrelated files there, and each write to one of them wakes whoever watches the directory. **Measured** on SM-S9180, 2026-10-02, with the directory watched: ten file events in 120 s, none of them `packages.list`, scheduled the reactor eight times while nothing else happened. With the file watched: twenty such events in 120 s, and the reactor was not scheduled once. On that device's f2fs, a file renamed over a watched one reports `IN_ATTRIB` and then `IN_IGNORED` on the replaced inode.
6. If the file is unreadable or malformed, keep the current policy and report the error. **Do not poll for it to come back**; the inotify watch already covers its return.

The VPN provider warning is best-effort: `check` MAY run one `cmd package` query, and a failure MUST NOT affect any gate. D8 rejected `cmd package` as a *dependency* for the same reason §29.2 rejects binder — it may not be up when needed — and using it for an advisory warning that degrades to silence does not reintroduce that dependency.

---

# Part 12: The steering loader

## 12.1 There is nothing to compile

The steering program is not a C file and not an object. It is a list of
instructions that `flux-core::steer::program` assembles from constants, with
the descriptors of the maps created a moment earlier as its operands, and
`fluxd` hands that list to `BPF_PROG_LOAD`.

What this removes is larger than what it adds. No clang with a BPF backend, no
libbpf headers, no ELF parser, no relocation pass, no BTF, no CO-RE, no
`vmlinux.h`, no embedded artifact whose staleness against its loader has to be
detected, and no second language in the build. What it adds is a small
assembler whose one job is to resolve jump labels (`flux-core/src/bpf.rs`),
and an interpreter in the host tests that is as
strict as the verifier about the things that matter here: clobbered registers,
arithmetic on pointers, dereferencing a possibly-NULL pointer, and leaked
socket references. The program is therefore tested on Windows, with every
class of flow, before any kernel sees it.

A program of this size, with no loops and three helpers, is the case where
writing instructions is simpler than describing them to a compiler. A program
that outgrew that would be an argument for moving the logic out of the kernel,
not for bringing the toolchain back.

## 12.2 Map creation

Four `BPF_MAP_CREATE` calls with the shapes of §6.1, by name
(`flux_self4`, `flux_self6`, `flux_listeners`, `flux_counters`). The shapes
have one home, `flux-core::steer`, used both to create the maps and to index
them; a mismatch between the two is not representable.

No map flags, no pinning, no BTF. `EPERM` or `EACCES` here is reported as
`bpf_denied`: on Android it means the process's SELinux domain may not use
`bpf(2)`, which is a statement about the root manager's policy and not about
the kernel.

## 12.4 Program loading

1. `BPF_PROG_LOAD` with `steer::program(maps)` (107 `Insn` slots, `16 B` stack),
   `prog_type = BPF_PROG_TYPE_SK_LOOKUP`, `expected_attach_type = BPF_SK_LOOKUP`,
   `license = "GPL"`, `prog_name = "flux_steer"`, and **no log buffer**: a
   healthy load pays nothing for one.
2. Only if that is refused, load once more with `log_level = 1` and a 64 KiB
   buffer. If the second attempt succeeds, use it. Otherwise report the errno of
   the **first** attempt — `steer_load:<errno>` — with the last 4 KiB of the
   verifier's log as the detail. The tail is where the rejected instruction is
   named (§7.5.1).

**On failure that tail MUST reach `status` and the log.** On an unfamiliar
device it is the only thing that makes the failure diagnosable at all.

## 12.5 Attaching: a link to the network namespace

`BPF_LINK_CREATE` with the program, a descriptor of `/proc/thread-self/ns/net` as
target and `attach_type = BPF_SK_LOOKUP`. The attachment lasts as long as the
returned descriptor: there is no detach call to forget and no attachment that
can outlive the daemon.

**Isolated capability probe (`Manager::probe` / `fluxd check`):** to prove the
kernel and SELinux accept the entire data plane without perturbing the host
network namespace, `fluxd` spawns a helper thread that calls
`unshare(CLONE_NEWNET)` (using `/proc/thread-self/ns/net` so `BPF_LINK_CREATE`
targets the isolated namespace), creates the four maps, loads and attaches
`flux_steer`, opens a probe TAP anchor, and forks an async-signal-safe child
holding a socket so the parent proves **cross-process** `pidfd_getfd(child_pidfd,
fd, 0)` (note: `pidfd_getfd` against `self` short-circuits `ptrace_may_access`
in `kernel/ptrace.c` and would skip LSM checks). Closing the thread tears down
the isolated namespace with zero host residue.

Several `sk_lookup` programs may be attached to one namespace, and all of them
run (`include/linux/filter.h:1433-1464`). Flux's coexists with others by
construction: it returns `SK_PASS` for every flow that is not its own, so it
cannot make another program's flow fail, and where another program already
selected a socket for a flow that is Flux's, the refused selection is counted
as `error` and the earlier choice stands. A program attached *after* Flux's
can replace its selection; that is a second root, and §1.5 says what is and is
not defended.

## 12.7 Loader hardening

Each item comes from a failure seen on a real Android device — by
`clone/bpf2socks` (`bpf_util.c`) or by this project.

| # | Measure | Why | Source |
|---:|---|---|---|
| 1 | Hardcode `__NR_bpf` per architecture — aarch64 is **280** — and refuse to build for an architecture with no audited number | Android NDK UAPI headers sometimes do not define it, and a wrong number is a silent `ENOSYS` | `bpf_util.c:26-36` |
| 2 | Spell out every UAPI constant used — command, program type, attach type, map types — and check them once against the kernel headers | Same cause: older NDK headers lack some of them. The values were verified by compiling a C program against the UAPI headers | `bpf_util.c:16-24` |
| 3 | **Verifier log retry**: ask for the log only after a refusal, and report the original errno | A log buffer that is too small turns the real error into `ENOSPC`; asking for none first also keeps a healthy start cheap | `bpf_util.c:177-189` |
| 4 | Pass the kernel only the prefix of `union bpf_attr` the command reads, fully initialised | The kernel rejects non-zero bytes past what it knows; a zeroed, exact-size prefix is valid on every version | this project |
| 5 | Retry `EINTR` | A signal during a load is not a failure | this project |
| 6 | **Admit nothing by version.** Every capability decision is "attempt the real operation, report the errno" | BPF feature switches in vendor Android kernels are highly scattered, and a version string does not prove capability. Same reasoning as §3.7 | `bpf2socks` has no version gate anywhere |
| 7 | A SOCKMAP slot whose socket already removed itself answers `EINVAL` to a delete, a hash answers `ENOENT`; both are "already gone" | Otherwise teardown after an engine exit reports an error for the state it wanted | this project, measured |

## 12.8 Why nothing shells out to `ip`

`clone/asteriskd` splits the work: verify through netlink, mutate through the `tc` binary (`asteriskd_runtime.c:3587`, `3605` against `:3824`, `:3834`). Flux uses **netlink for both**, and the reason is a concrete chain of consequences rather than a preference:

On Android, `tc` and `ip` run in the `netutils_wrapper` and `netd` SELinux domains, and stock sepolicy **does not let those domains touch another party's BPF objects**. So asteriskd has to inject policy first:

```text
allow netd * bpf { prog_run map_read map_write }
allow netutils_wrapper * bpf { prog_run map_read map_write }
```

— then search six candidate paths for `magiskpolicy`, `supolicy` or `ksud` (`asteriskd_capability.c:9-12`, `:97-154`), and degrade to a warning when that fails (`:181-206`). **This is exactly the "broad SELinux patch" that §1.3 lists as a non-goal.**

Issuing netlink and `bpf(2)` from `fluxd`'s own process sidesteps the `netutils_wrapper` domain entirely: the only domain needing `bpf` permission is **our own**, and the root domains of the managers already have it. There is a second reason that is Flux's own: a write issued through a tool cannot carry the protocol tag as the kernel will later report it, nor name every selector on a delete, and both are what ownership rests on (§8.3). The price is encoding a handful of messages ourselves (§8.9), and **it leaves the device's security posture unchanged**, which the alternative does not.

**Measured** under KernelSU on SM-S9180 with SELinux enforcing. Magisk and APatch remain to be measured (§20 item 10): their policy paths differ, and "root implies the ability to load BPF" is an assumption until it is a result.

The diagnostic archive is the one place that runs `ip` and `bpftool`, to record what a human would look at (§27.4). Nothing depends on their output, and a missing tool is recorded as a finding.

---

# Part 13: Module packaging and the build

## 13.1 One minimal ZIP

```text
module.prop
skip_mount                  # empty file; no system overlay
customize.sh
service.sh
uninstall.sh
webroot/index.html          # the redirect shell of §28.8, not a WebUI
bin/fluxd
bin/sing-box
etc/default-flux.toml
etc/default-template.json
build-info.toml             # generated evidence of this build's inputs
LICENSE
THIRD_PARTY_NOTICES.md
licenses/{sing-box-LICENSE, DEPENDENCIES.md}
```

**The list is an allowlist, and packaging is built from it rather than by
excluding paths from the working tree.** An exclusion list fails open: a file
added to the tree ships unless someone remembers to exclude it. `xtask` holds
the fifteen names as a constant, and the archive is exactly that list: an
entry that is not on it fails the build. §13.4 makes two consecutive runs
byte-identical so the property is checkable rather than asserted.

**There is no `action.sh`** (§27.1.3). The switch is the manager's own module
toggle, so a second button would be a second way to express one state — and it
would additionally impose a Magisk v28+ floor for no gain.

`module.prop` is generated by xtask: `id=flux-rs`, `name=Flux-rs`,
`author=Flux-rs contributors`, and
`updateJson=https://github.com/Chth1z/Flux-rs/releases/latest/download/update.json`,
with the version and `versionCode` derived from the single version source
(§13.4). Its `description` is one sentence that **MUST NOT overstate the failure
semantics** — §2.2 is the contract it has to be consistent with — and `fluxd`
rewrites that line at runtime to carry live status (§27.1.3).

**Forbidden:** `post-fs-data.sh`, a recovery `META-INF`, a WebUI,
an APK, SEPolicy, multi-ABI directories, a per-file installation hash manifest,
and **a compiled object of any kind other than the two executables** — no
`.o`, and no `.ko`. Flux loads nothing into the kernel that it did not
assemble itself at run time (§12.1).

Since libbpf, libelf and zlib were removed (D10), `licenses/` needs only the
sing-box licence and the Rust dependency licences.

The archive inventory and the installed payload have different purposes.
`customize.sh` checks `arm64` before unpacking `bin/sing-box`, extracts binaries,
lifecycle scripts, module metadata, the redirect page, `build-info.toml`, and
the license files into `/data/adb/modules/flux-rs`, and installs one thin `0755`
launcher at `/data/adb/service.d/flux-rs.sh` delegating to
`/data/adb/modules/flux-rs/service.sh` so `fluxd` starts passively in `Disabled`
even on boots where `disable` is present (allowing subsequent toggles to arm
without a second reboot); default files supply configuration only when absent as
specified in §13.2.3. The engine source archive remains a separate release
artifact (§9.7). No files from the working tree are included by recursive
packaging.

## 13.2 Scripts stay thin

Every script locates itself with `MODDIR=${0%/*}` and MUST NOT hardcode a
manager's temporary directory.

### 13.2.0 The three managers really do differ

| Item | Magisk | KernelSU | APatch |
|---|---|---|---|
| `service.sh` | ✓ | ✓ | ✓ |
| `post-fs-data.sh` | ✓, blocking, 40 s ceiling | **skipped entirely in late-load mode** | ✓ |
| `boot-completed.sh` | **absent** | ✓ | ✓ |

**All startup logic lives in `service.sh` alone.** Flux ships no
`post-fs-data.sh`, which turns out to be exactly right rather than merely
minimal: KernelSU's late-load mode skips it silently, so a module depending on
it fails invisibly on those devices. Magisk has no `boot-completed.sh`, and §11.3
removed the dependency on `sys.boot_completed`, so there is nothing to wait for.

**Manager detection MUST NOT use `MAGISK_VER_CODE`.** KernelSU reports `25200` and `v25.2`, APatch reports `27000` and `v27.0`, and KernelSU's own documentation states plainly that these two variables must not be used to decide whether you are running under KernelSU. Use the positive markers:

```sh
if   [ "$KSU"    = "true" ]; then MANAGER=kernelsu
elif [ "$APATCH" = "true" ]; then MANAGER=apatch
else                              MANAGER=magisk; fi
```

KernelSU additionally exports `KSU_RUNTIME_MODE` as `built-in`, `lkm` or `late-load`. **This value belongs in `status`**: LKM and late-load run on the **vendor's own kernel**, where missing BPF features are substantially more likely, so it is the first thing worth knowing when something fails.

**The BusyBox path differs** — `/data/adb/magisk/busybox` against `/data/adb/ksu/bin/busybox` — and **MUST NOT be hardcoded**. All three managers use BusyBox `ash` in Standalone Mode, so relying on `PATH` to select tools is equally unreliable. `module.prop` MUST use LF line endings, and `id` MUST match `^[a-zA-Z][a-zA-Z0-9._-]+$`.

### 13.2.1 The status display does not depend on a button

`module.prop`'s `description=` is the only graphical status surface this product
has under the no-WebUI constraint, and it MUST be used fully.

An earlier design had `action.sh` write that line when the user pressed the
manager's Action button, exploiting the fact that Magisk re-reads `module.prop`
after the script exits. **That is the wrong writer.** A status line refreshed
only when a button is pressed shows a stale value at every other moment, which
is worse than no status at all — it looks current.

`fluxd` writes it instead, after each pass of the event loop, with three
properties the button-driven version could not have: it compares before writing
and skips an unchanged render; it replaces the file atomically through a
temporary file in the same directory plus `rename`, so the manager never reads a
half-written file; and the render is idempotent, so repeated writes cannot make
`description=` grow without bound. A write failure loses only the status display
and MUST NOT affect the daemon — the file belongs to the manager.

The reference implementation reached the same conclusion: `Flux-original` has its
daemon call `sync_prop` on every state transition (`scripts/log:104-152`), with
the same deduplication, idempotent stripping and atomic replacement.

The formats are specified in §27.1.3, and the split lives in
`flux-core::version` so it can be unit-tested on any host.

```sh
# service.sh (late_start; all logic lives in fluxd)
MODDIR=${0%/*}
exec "$MODDIR/bin/fluxd" daemon
```

The script starts one process and is gone. It does not loop, does not sleep and
does not read an exit code: every one of those depends on the state of the
running system, which is the test (`../engineering.md`, section 9) for what belongs in the binary.

### 13.2.2 The daemon supervises itself

`fluxd daemon` is two processes. The one `service.sh` starts is the
**supervisor**; it acquires `run/supervisor.lock` for its entire lifetime
(including crash-backoff sleeps), opens its own executable inode
(`O_RDONLY | O_CLOEXEC`) at startup, and re-executes that pinned image via
`execveat(AT_EMPTY_PATH)` (falling back to `/proc/self/exe` if blocked by OEM
seccomp/SELinux) — so an in-place module replacement on disk cannot corrupt or
prevent crash recovery — as the **reactor**, with `FLUX_SUPERVISOR=<pid>` in the
environment as the only marker. The reactor is the daemon this document describes
everywhere else: it sets `prctl(PR_SET_NAME, "fluxd")`, takes `run/daemon.lock`,
opens the control socket, owns every kernel object and runs the level-triggered
reconciler of §26. The supervisor owns no Flux state and knows two things — exit
codes and signals.

| Reactor outcome | Supervisor action |
|---|---|
| exit `0` — a requested stop (`fluxd stop`, `SIGTERM`, `SIGINT`) | exit `0`. The boot service ends, as it did before |
| exit `3` — another instance already holds `run/daemon.lock` (§10.3) | exit `3`. Restarting would contend with the instance that is working |
| exit `4` — `SHUTDOWN_INCOMPLETE_EXIT_CODE`: an explicit stop timed out while kernel teardown or child drain remained incomplete | exit `1` without restarting, releasing `supervisor.lock` so a requested stop never resurrects a ghost daemon |
| any other exit code, or death by signal | wait out the backoff, then re-execute. Same schedule as the engine's: 1/2/4/8/30 s, reset once the reactor has lived 60 s (§25) |

**While there is no reactor, its floor is what the selected apps meet** (§8.8).
A reactor that dies leaves its rules and its `unreachable` routes in the
kernel, so the interval the backoff spends is an interval in which the
selected apps are offline, not one in which they are direct. That is why the
schedule matters to a user and not only to a log: the first restart is one
second away.

Signals to the supervisor are forwarded: `SIGTERM` and `SIGINT` start a stop
(`SIGKILL` follows if the reactor has not exited within 10 s, the same deadline
discipline §13.3 applies to the engine), `SIGHUP` is a reload. After a forwarded
stop the supervisor exits with the reactor's status and does not restart.

Constraints, because the supervisor's only virtue is that it cannot fail:

- It MUST NOT open the lock, the socket, netlink, BPF or any file under the state
  root; its whole interface to the reactor is `waitpid` and `kill`. That
  includes what a reactor it had to kill left in the kernel: the next reactor
  reconciles from it, and when there is to be no next one, removing it is
  `fluxd stop`'s job (§10.6), not the supervisor's.
- It MUST NOT poll. It blocks in `sigwaitinfo` on `SIGCHLD`, `SIGTERM`,
  `SIGINT` and `SIGHUP`; the backoff is one `sigtimedwait`, so a stop arriving
  during backoff is honoured immediately rather than after the sleep.
- The reactor starts with default signal dispositions and an empty signal mask;
  the supervisor's blocked set MUST NOT leak through `execve`.
- It writes one line per event to stderr, which `service.sh` has pointed at
  `run/service.log` (after acquiring `run/supervisor.lock`, the supervisor
  truncates `run/service.log` via `O_NOFOLLOW` if it is a regular owned file
  exceeding 64 KiB). It has no other output.

**The reactor does not die with the supervisor.** No `PR_SET_PDEATHSIG` is set on
it: a supervisor killed by hand leaves a working proxy in place, merely
unsupervised, and a later `fluxd daemon` is rejected by the lock exactly as any
second instance is. This is the opposite of the engine's rule in §13.3, for the
opposite reason — the engine owns nothing and an orphan of it only contends for
ports; the reactor owns everything and *is* the instance.

Why not the shell loop this section used to show. Its behaviour depended on the
exit code and on time, so `../engineering.md` section 9 already placed it in the binary; and it had a
defect the move fixes: it restarted on **every** non-zero exit, including "another
instance is already running", so a second `service.sh` invocation looped
forever at eight-second intervals against the instance that was working.

In `ps`, both processes read `fluxd daemon`; the parent is the supervisor.

- **`customize.sh`** checks `arm64` before unpacking `bin/sing-box`, verifies
  payload integrity, extracts binaries, scripts, metadata, and license files,
  installs `/data/adb/service.d/flux-rs.sh` (`0755`) delegating to
  `/data/adb/modules/flux-rs/service.sh`, invokes `fluxd install` (noting on
  upgrade that the previous daemon was stopped until reboot), and runs no BPF
  capability test at install time — capability is decided by activation actually
  working (§3.7), and an install-time test would report a verdict that may not
  hold at boot.
- **`uninstall.sh`** removes `/data/adb/service.d/flux-rs.sh`, requests
  `fluxd stop` synchronously — which takes Flux's own objects out of the kernel
  (§8.7) — and then deletes only `/data/adb/flux-rs` (proceeding even if `stop`
  returns non-zero so credentials under `/data/adb/flux-rs` are never orphaned on
  disk after the manager removes the module directory). It MUST NOT scan for, read
  or delete any older Flux path, and MUST NOT flush anything itself: what is
  Flux's is known to the daemon by its tag, not to a script by its looks (§8.3).

### 13.2.3 Configuration-preserving upgrades

`fluxd install` runs with no network access and starts no engine:

1. Ensure the private state directories (`/data/adb/flux-rs`, `run/`, `config/`,
   `cache/`, mode `0700`) exist without pre-creating `backups/`.
2. Stop any running supervisor/reactor and, while holding the daemon lock, sweep
   every rule and route carrying Flux's tag (`RTPROT_FLUX = 202`, §8.8). A sweep
   error is reported without failing installation; reboot clears the kernel
   either way.
3. Seed `config/flux.toml` and `config/template.json` from `etc/` **only when
   absent**, never overwriting or reformatting an existing user file, and
   validate any existing `config/flux.toml` directly through `FluxConfig` without
   a pre-1.0 TOML migration layer, `advanced.toml` folding, `run/migrations/`,
   or `flux_rs` module takeover. Upgrades preserve the manager's `disable`
   switch, `cache/`, and `run/`.

## 13.3 The child process and orphan prevention

`fluxd` `fork`s and `exec`s the official sing-box directly, never daemonized. The pre-`exec` order is fixed (compare `clone/asteriskd/asteriskd_process.c:332-344`): restore signal dispositions, skipping `SIGKILL` and `SIGSTOP`; `setsid()`; clear supplementary groups; `PR_SET_PDEATHSIG`; **re-check the parent PID**, closing the window where the parent died before PDEATHSIG took effect; prepare fds; `execve`. `setsid()` makes the child a process group leader so the whole group can be signalled.

While the parent is alive, normal termination is `SIGTERM`, a short deadline, then `SIGKILL`, with pidfd confirming the exit.

**PDEATHSIG is `SIGKILL`, not `SIGTERM`** — asteriskd chose the latter. Once the parent has died abnormally nobody is left to enforce a graceful deadline, so a `SIGTERM` the engine ignores or handles slowly leaves an orphan contending for the same ports with whatever engine a supervisor starts next. And this engine **owns no kernel state at all** — no TUN, no BPF, no iptables, only listener sockets — so there is nothing to clean up gracefully and `SIGKILL` is strictly stronger. It also closes the listeners immediately, which empties their slots (§7.4) in the same instant the capture routes disappear (§8.8).

**The child's identity MUST be verified rather than assumed.** Beyond the pid, read `starttime` from `/proc/<pid>/stat` and `/proc/<pid>/exe` to form a composite `(pid, starttime)` identity. When parsing `stat`, **locate fields from the last `)`**, because a comm may contain parentheses, and reject `Z` and `X` states. pid reuse is real on a device that runs for weeks (`asteriskd_process.c:370-390`).

**The engine's stdout and stderr MUST be captured** — piped to fluxd, written to the log, with the last lines retained in `status.last_error`. Discarding them abandons the only engine-side diagnostic other than `sing-box check`, and the hints of §24.4 depend on it.

## 13.4 One version source, and reproducible packaging

The workspace manifest's `[workspace.package].version` is the only version
source. Read its current value from that file rather than copying it here.

Everything else is derived by xtask: `module.prop`'s version line, monotonic
`versionCode`, the ZIP name, and the CLI and build metadata. Version parsing and
arithmetic have one home in `flux-core::version`, with checked arithmetic.
Candidate versions use `major.minor.patch-rc.N`; their module ordering MUST
increase with N, place them below the corresponding final version, and preserve
ordering across patch/minor/major releases. The VCS revision is provenance and
never enters `versionCode`. Development artifact names include the revision,
with a dirty marker when applicable; two different development commits do not
silently produce the same named package. A release uses the versioned artifact
name and a clean source tree. Only a signed `v*` tag triggers the release
workflow, which verifies that the tag with its `v` removed equals the workspace
version. Released tags and artifact identities are immutable; a correction
receives a new version. **No second version file is maintained** (`../engineering.md`, section 4).

`cargo xtask package` is the only packaging entry point, locally and in CI:

1. Start from an empty staging directory.
2. Resolve dependencies without repository version pins. Rust follows `stable`; Cargo dependency requirements are open and its local `Cargo.lock` is generated, not committed. `cargo update` refreshes an existing development resolution. Use the configured NDK targeting `aarch64-linux-android` API 31. No host C compiler is a packaging input: Flux compiles no C (§12.1). Keep the resolved dependencies and tools unchanged within a reproducibility run. `fluxd` carries `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384`, and every `PT_LOAD` is then statically checked for `p_align >= 0x4000`. It is dynamically linked against Bionic so `getaddrinfo` reaches netd. The ZIP ships one `fluxd` file and does not bundle a libc. Remap the workspace path to `/flux-rs`; embed no wall-clock value.
3. Obtain the official engine resolved in §9.7, verify its archive and measure its ELF load alignment. Check the generated default template with the host binary from that same resolved release. Generate `build-info.toml` from these actual inputs; derive the dependency inventory from the local Cargo resolution.
4. Generate `module.prop`.
5. Copy files by the allowlist, normalising line endings to LF and fixing modes.
6. Build the deterministic ZIP (`flux-rs-v<version>-arm64.zip`, or revision-suffixed for development builds) with a fixed entry order, `SOURCE_DATE_EPOCH`, no extra attributes, and deterministic pure-Rust DEFLATE (`miniz_oxide` level 6, falling back to STORE whenever DEFLATE is not strictly smaller).
7. Emit the ZIP and `SHA256SUMS` (plus deterministic `dist/update.json` during `cargo xtask release`, with `SHA256SUMS` covering both the module ZIP and `update.json`, published by `release.yml` alongside `--prerelease` tagging for `-rc.` versions).

Build, artifact reads, staging and clean-build verification MUST agree on
Cargo's resolved target directory, including `CARGO_TARGET_DIR` and Cargo
configuration. Resolve it through `cargo metadata` and pass it explicitly to
the nested build. A binary left in the workspace's default `target/` is never
a fallback. Each reproducibility run uses a fresh, exclusively created target
directory; cleanup is confined to that run's directory. Cargo documents
`target_directory` as an absolute output path in
[`cargo metadata`](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html).

`verify-package` resolves upstream once and reuses those inputs for both clean
builds. Reproducibility means equal inputs produce equal bytes; two builds that
resolve different upstream releases need not be identical. `release` retains
that same result when obtaining the engine's source archive, and it obtains
that result from the freeze list of §13.5 rather than from `/releases/latest`.

No SBOM, signature, per-file hash or layered manifest is produced unless a real distribution channel actually requires one.

## 13.5 Freeze the candidate, then build it

Everyday development tracks current stables: Cargo requirements stay open,
`Cargo.lock` is generated locally and is not committed at the repository root,
CI follows the current stable NDK channel, and `cargo xtask package` /
`verify-package` / `template-check` resolve the current official engine
release. That is a development service.

A rebuild of one issued candidate is a different service. `cargo xtask freeze`
writes `dist/freeze/`: the source commit, a `Cargo.lock` copy, `rustc -vV`,
the NDK revision and its clang identity, the official engine asset URLs and
SHA-256 digests, the GitHub Actions commit SHAs, and the build commands. Workflows MUST pin `uses:` to a
40-character commit SHA; `@main` and `@master` are defects. `cargo xtask
release` consumes that list and MUST NOT contact `/releases/latest`. The
release workflow calls the same verify workflow as CI (`workflow_call`) and
only the publish job has `contents: write`.

The freeze directory may be committed with a signed tag so a later rebuild
has the inputs. It is not an everyday lockfile.

---

# Part 14: Performance and power budget

## 14.1 Static hot-path cost

**There is no hot path of Flux's own.** Cost is paid at two kernel decisions per
flow, not per packet:

| Flow | Work performed, and when |
|---|---|
| Unselected UID — the overwhelming majority of traffic | at each route lookup: at most `R` UID-range comparisons at priority `8990` plus one `goto 8996` skip jump at `8991` (§2.2.4). Per packet: nothing |
| Selected, destination reserved or listed direct | one UID match at `8990`, protocol dispatch at `8994`/`8995`, one lookup in table 20260 ending in `throw` (or falling out to `10000+`). Per packet: nothing |
| Selected, default network's class turned off | the same, finding table 20260 empty: direct. Per packet: nothing |
| Selected, no uplink in the family, or no anchor | the same, ending at the floor: refused. There is no packet |
| Selected, a name lookup | one UID match at `8990`, port-53 dispatch at `8992`/`8993`, and the lookup is in table 20261; otherwise as a captured flow |
| Selected, captured, TCP | `8990` + `8994`, one table lookup, at connect. One run of the steering program for the SYN (two where netd checks loopback access, §2.2.3(9)). Per packet afterwards: **the kernel's loopback path and nothing of Flux's** |
| Selected, captured, UDP | `8990` + `8995` and one table lookup per route lookup of the socket; one run of the steering program per datagram, because a datagram to a listener is a lookup every time |
| Any listener lookup on the device that is not Flux's | one run of the 107-slot steering program ending after an inline loopback/link-local check or one hash lookup (§7) |

**Measured** on SM-S9180 (5.15.211), 2026-10-01
(`tools/phase0/results/2026-10-01-sm-s9180-route-admission.txt`):

- **A rule costs 5.4 to 7.4 ns per route lookup**, from 16 to 1024 rules that
  do not match the caller. The baseline of that harness — a UDP connect and
  disconnect by raw syscall, which is two route lookups — took 2.07 µs with no
  extra rules.
- **Bulk TCP through capture is not separable from plain loopback.** Three
  runs, client to listener: 907, 1654 and 1878 MiB/s captured against 1195,
  1272 and 1541 MiB/s for a connection to `127.0.0.1`. Reads of 65 536 bytes
  show superframes crossing whole. **Do not quote a percentage**: the spread
  between runs is larger than any difference between the two.

What the engine does with the bytes — a userspace copy and, usually,
encryption — dominates all of the above and is not Flux's to measure.

A policy change costs one netlink write per changed object (§8.7), paid in the
daemon and not by any flow.

This document does not claim zero copy. It claims that Flux adds no copy: the
packet the engine reads is the one the app's stack built.

## 14.2 Userspace budget

- The reactor is single-threaded, with at most one blocking subscription worker and a steady-state target RSS of 8 MiB. **This is a target, not a measurement**, and must not be reported as one.
- Without a configured subscription refresh there is no periodic idle action: an epoll wait, plus the supervisor process blocked in `sigwaitinfo` (§13.2.2). A configured refresh uses the one-shot deadline of §29.3. **Measured** on SM-S9180, 2026-10-02: over 300 s idle with capture armed for eighteen selected UIDs, the reactor was not scheduled once — no voluntary and no involuntary context switch, and no CPU tick — and no rtnetlink event arrived (§10.4). What it takes to keep that true is §11.3 rule 5.
- Network, package, configuration and child events, control requests, and explicitly configured subscription deadlines/completions wake the control plane (§10.4). A network event costs a handful of small netlink dumps and two route queries (§8.6, §8.9.8), and a reconciliation that usually writes nothing.
- Production carries no per-packet logging or telemetry. The counters are read only when `status` asks.
- sing-box's memory and CPU are dominated by the user's own configuration and MUST be reported separately. **`fluxd`'s small RSS MUST NOT be used to present the engine's cost as smaller than it is.**

## 14.3 What counts as evidence of efficiency

The evidence is static path counts, algorithmic complexity, allocation lifetimes, copy and wakeup boundaries, and the measurements above with their spread. Phase 0 and pre-release each run **one** short sanity check: unselected traffic does not enter userspace, idle produces no wakeup at all (`tools/phase0/device-measure.sh idle`), and the selection path contains no obvious loop or upload. No multi-day A/B, no per-device performance catalogue, and **no advertised percentage improvement that was never measured.**

---

# Part 15: Verification strategy

## 15.1 Static checks, and which platform proves what

- `cargo fmt --check`; the high-value `cargo clippy` lints; `cargo build --target aarch64-linux-android`.
- `cargo test -p flux-core`, which **MUST run on a Windows host**. That constraint is what keeps the pure logic free of libc and syscalls (§5). The §26 table lives in `runtime.rs` as `step` on this crate; so do the admission planner, its transition order and the steering program, each with the property tests that matter most (§10.5, §7.1).
- **The data plane against a real kernel**: `crates/fluxd/tests/plane.rs`, root only. It plays both ends — a forked child stands in for the engine's four transparent listeners, other children take a UID and connect — and asserts what the kernel did and what the kernel says it would do (§8.9.7), never what the planner intended. A flow has one of four fates there, each with evidence of its own: captured (the engine names the app's address and the original destination), held (the kernel still delivers it here, nobody receives it, a miss is counted), no route (refused at once with `EHOSTUNREACH`), direct (the kernel's answer is one Flux's tables had no part in). Its scenarios follow §2.2 and §8.8 clause by clause: in force before any engine, the engine replaced, the anchor deleted from outside, the daemon killed, the leftovers swept.
  - `FLUX_PLANE_TEST=netns` runs it in a network namespace it creates for itself, with a dummy uplink; nothing outside the namespace is touched. This is how a Linux host and CI run it, and it is the only place the network-change scenarios can be staged.
  - `FLUX_PLANE_TEST=device` runs it in a device's own namespace on its real uplink, for a UID no package holds.

  **Passing on a newer kernel does not mean passing on 5.15.** The namespace run is an early filter on whatever kernel the host has; the verdict on the baseline is the device run. Both load the real program through the real verifier.
- **The daemon with the official engine on a device**: `crates/fluxd/tests/daemon_device.rs` — a policy naming one installed app, the unmodified sing-box, a flow followed through a reload, the engine killed and recovered. While there is no engine it requires every probe to be counted as a miss — a datagram that is counted was delivered here and did not leave — and a connection attempted in the gap to be carried by the next generation.
- `tools/phase0/device-suites.sh` runs both device suites and restores the installed daemon on every exit path.
- CI and release share `.github/workflows/verify.yml` through `workflow_call`. A release is not a shorter subset of CI: it needs the Windows host-safe job, the Linux workspace job with the namespace run of the data-plane suite, `cargo-deny`, and shellcheck / `module_lifecycle_test.sh` before it packages. Development CI may follow current stables; a tagged release passes the freeze list's NDK revision into that same workflow (§13.5).
- Shell: CI runs `shellcheck --shell=sh --severity=warning` over `module/*.sh`. **The target runtime is BusyBox `ash` and shellcheck is not `ash`**, so it checks portability rather than what the target interpreter accepts. Scripts under `tools/**` are outside that scope and are executed by hand on a development host or a device.
- ELF checks: every `PT_LOAD` segment of `fluxd` satisfies `p_align >= 0x4000` and `(p_offset % 0x4000) == (p_vaddr % 0x4000)` via `flux_core::elf`; the official engine's measured alignment and congruence support the product's page size and its asset digest matches the selected upstream release.
- Clean staging from the 15-item allowlist, version consistency, and two packaging runs hashing identically.

## 15.2 Logic tests that MUST exist, all in `flux-core`

1. Canonical `packageName` (all active users) / `userId:packageName` parsing, multi-user blacklist range subtraction, 2A missing-package asymmetry, `appId` 0 rejection, shared-UID warnings, and `MAX_UID_RANGES` / `MAX_CIDRS` ceilings.
2. IPv4 and IPv6 CIDR canonicalisation and the reserved set.
3. The template MUST NOT declare an inbound; the generated config injects exactly two tproxy inbounds, contains **none** of the removed or forbidden keys (§9.1), prunes empty regional groups from parent selectors or binds still-referenced empty groups to `flux-empty-group` (`block`, never `DIRECT`, §28.2).
4. The shipped `etc/default-template.json` has the shape §27.2.3 requires — no inbound, no `clash_api` once parsed (the original's block ships commented out), official upstream SagerNet `.srs` rule-set URLs, a fakeip range clear of the reserved set — and **carries the `sniff` and `hijack-dns` route rules**; a missing `:53` handler produces a warning rather than an error. **The real `sing-box check` against that file (both full 5-region and single-region pruned fills) is `cargo xtask template-check`, not this test**: a flux-core test cannot run the engine binary, and conflating the two overstates what the host suite proves.
5. **The admission plan**: contiguous UIDs share a rule; reserved destinations are `throw` in both modes and private ones only where listed; everything sent to the proxy has a floor under it, and nothing sent direct has one; a family with no uplink has a floor and no capture route, one with its class turned off has neither; a plan without the anchor differs from the one with it by the `local` routes alone, which is exactly what the kernel removes when the anchor goes; a name lookup enters the engine whatever the user's list says.
6. **The transition order**: over random pairs of epochs, no single write gives any flow — traffic or name lookup — an outcome that is neither its old nor its new one, and a flow both epochs send to the proxy is never direct in between (§10.5). The test MUST have been seen to fail on the order it guards against.
7. Control protocol request and response round-trip, and `ArmGate` / §26 state transitions (including `(Paused, EngineExited)`).
8. SemVer to `versionCode`, `module.prop` and the artifact name, plus `flux_core::elf` 4 KiB / 16 KiB `PT_LOAD` alignment and congruence checks.
9. **The steering program**, run by an interpreter that is as strict as the verifier about registers, pointers and socket references: every flow that is not Flux's passes untouched whatever the listener slots hold; a flow that is Flux's is steered by family and transport, or gets no socket (§7).

Items 5, 6 and 9 replaced two tests of an ABI that no longer exists (a C header against its Rust mirror, and a hand-written BTF blob against the compiler's).

## 15.3 Deliberately not done

Multi-day soaks; a qualification catalogue across dozens of OEMs; a three-manager device matrix on every commit; a mock kernel or platform framework; a production canary or proof daemon with packet-token self-consistency proofs; unused tests written for a future backend or compatibility layer; and performance thresholds turned into hard gates CI cannot reproduce stably.

These are a **floor, not a ceiling.** Adding a focused test for an invariant after a real regression is encouraged; what is forbidden is piling tests onto every wrapper, getter and enum, which produces a suite that is expensive to run and proves nothing anyone doubted.

## 15.4 Four rules inherited from the old audits

Four classes of defect from the earlier audits are independent of any particular architecture and will recur under this one. They are **implementation contract**, not advice.

1. **Status reporting MUST be honest.** The old code swallowed every error on the rollback path and then published `attached=false` to the control plane (F-05), and deleted the promote journal even when the restore had failed (F-03). The rule: **`status` MUST NOT report a state cleaner than the one it has proven.** Before claiming "cleaned", "Inactive" or "no residue" there MUST be a fresh actual enumeration — a dump of the tagged rules and routes, the anchor's absence — showing the objects are absent. When that cannot be shown, report the first concrete error instead.
2. **Tests assert against artefacts and behaviour, never against source strings.** The old repository had a token-map test asserting a literal in a C source file (`token_map.rs:907` against `flx_sock_addr.c:409`), which turned red when a helper was renamed (F-10). The rule: the steering program is asserted by executing it, in an interpreter on the host and under the real verifier in the suites of §15.1; grepping source is forbidden.
3. **CI, documentation and the real command set MUST agree mechanically.** The old CI invoked two deleted xtask subcommands while `development.md` and the README still listed retired commands and an obsolete protocol version (F-09, F-13, design audit P0 #4). The rule: a self-check walks every `cargo xtask <sub>` appearing in a workflow or a document and asserts that xtask can resolve it, and the version has exactly one source in the workspace. **This is implemented** as the commands check of `cargo xtask doc-check`. A task that has been retired may still be named only in `CHANGELOG.md`; nowhere else.
4. **One authoritative architecture document.** The old design corpus specified three mutually incompatible attach strategies in a single file — PromoteThenAppend, forbidden DETACH, KD 35 fail-open — so an implementer following any one passage was wrong (design audit P0 #1), and eighteen ADRs had YAML statuses contradicting their own bodies (P1 #20). The rule: **there is no ADR directory.** There is one blueprint, edited in place, with `../guide/architecture.md` as its reader-facing projection. A second document that conflicts with it is deleted, **not annotated with "the later one wins"** (`../README.md`).

---

# Part 20: Pre-release acceptance

Tagging a release requires **all** of the following simultaneously. The list is
a conjunction: a release blocked by one unmet item is blocked, and the remedy is
to meet it rather than to argue it is minor.

1. Device records prove the core seam through **an original destination
   observed by the real engine**, not through a table agreeing with itself.
2. The repository contains only the structure §5 permits, with no old code or
   artefacts.
3. The official sing-box asset is verified against the selected upstream
   release; `build-info.toml` describes the actual binary, source revision and
   tools, and measured ELF alignment supports the product's page size.
4. The runtime checks `bin/sing-box` `PT_LOAD` alignment and offset/vaddr
   congruence dynamically against `sysconf(_SC_PAGESIZE)` via `flux_core::elf`;
   `fluxd`'s own `PT_LOAD` segments are 16 KiB aligned and congruent; on an
   incompatible page size cold start starts no engine and stays fail-loud
   Direct with `unsupported_page_size:<ps>` (§3.8, C17).
5. An unselected flow costs UID comparisons at its route lookup and nothing per
   packet, and never enters Flux's table, program or daemon (§2.2.4).
6. Dual-stack TCP and UDP original destinations agree with what the official
   sing-box actually observes.
7. **No failure releases a selected flow, measured on a device.** While a
   policy is in force and no engine generation is committed — after the
   engine exits, during a switch, before the first one is ready — a flow sent
   to the proxy gets no socket: neither the real destination nor another
   socket on the device. After the daemon itself is killed, such a flow has
   no route, and a listed-direct destination and an unselected UID are still
   direct (§2.2.2, §8.8). Both are **Measured** in a network namespace on
   6.18 and on SM-S9180 (5.15.211, 2026-12-16,
   `tools/phase0/results/2026-12-16-sm-s9180-b1plus-c17.txt`).
8. No VPN TUN is touched; netd's rules, fwmark and sysctls are unmodified; the
   objects Flux adds are exactly those of §8.
9. `stop` and `disable` leave nothing of Flux in the kernel and flush nothing
   that is not Flux's, with or without a daemon to ask; a killed daemon leaves
   nothing that captures and everything that holds; a reboot leaves nothing at
   all (§8.8).
10. Magisk, KernelSU and APatch have each completed one
    `install → boot → status → disable → uninstall/reboot` smoke run.
11. The module ZIP and `SHA256SUMS` come from the same xtask invocation and two
    clean builds agree byte for byte.
12. **DNS precision is measured**: a selected app's system-resolver DNS is
    captured and an unselected app's is not, **on a
    network whose resolver is at a private address as well as on one whose
    resolvers are public** (§1.3.3 ④). Public-resolver capture, bypassed-CIDR
    `dport 53` TCP/UDP capture, direct private-v4 `:53` steering, private-v4-only
    Wi-Fi without link-local-v6 RDNSS through Android's `dnsproxyd`, and the
    link-local-v6 (`fe80::`) §1.3.3 ④ boundary are **Measured** on SM-S9180
    (5.15.211, 2026-12-16; `../decisions.md`).
13. `../guide/` adopts the boundaries of §1.3, §2.2 and §3 verbatim, **stating
    the four residual DNS boundaries of §1.3.3 explicitly** — Private DNS does
    not pass through Flux, `enforce_dns_uid` devices degrade, mDNS is direct, a
    resolver at a link-local address is direct — together with §1.3.4's
    requirement that `hijack-dns` is what makes domain rules take effect, and
    the sentence of §2.2: a selected app is proxied or it is offline. Phrases
    such as "any failure falls back to direct", "any failure falls back
    invisibly" or "works on all of Android" MUST NOT appear.
14. Every open software gap and hardware gate in `../roadmap.md` is closed. The blueprint
    is a target contract, so a release while it is non-empty would ship
    something the contract does not describe.
15. **The data plane has been measured on a stock kernel.** Every measurement
    so far is from one device running a third-party build of 5.15. Nothing in
    the design depends on what that build exports (§3.7), which is the reason
    to expect a stock GKI kernel to behave the same and not a substitute for
    seeing it.

---

# Part 25: Startup timing and boundary conditions

`service.sh` fires at late_start, when Android is not yet ready. This section enumerates every "too early" condition, because **all of them are hit on a real device's first boot** — they are the normal case, not edge cases.

| Timing problem | How it presents | Handling |
|---|---|---|
| `/data` not yet decrypted — FBE, user has not unlocked | `/data/adb/flux-rs` is reachable because `/data/adb` is device-encrypted, but **configuration in the credential-encrypted area would be unreadable** | The state root is fixed at `/data/adb/flux-rs`, in the DE area, so this cannot arise. Placing configuration under `/data/user/0/...` is **forbidden** |
| Daemon not started yet | apps that start before `service.sh` has run are not selected by anything | Nothing Flux can do: there is no policy in force before there is a daemon. Published in §2.2.1; in practice late_start precedes any app's first connection, and that is an observation, not a guarantee |
| Network not up yet | the route query finds no uplink in either family (§8.6) | Nothing to wait for: the policy is put in force with its floors, the engine is started, and the capture routes appear with the network (§8.7). A selected app meanwhile has no route, which is what it would have without Flux. **This is not an error**: `last_error` stays null |
| `packages.list` not yet written | may be absent very early on a first boot | No policy can be resolved, so none is in force: `Inactive` and Direct with the reason recorded; inotify watches its **parent directory** until the file arrives, and the file itself from then on (§11.3) |
| `sys.boot_completed` not set | irrelevant here — §11.3 removed the dependency on binder and `cmd package` | Nothing to wait for. **This is D8's principal benefit**, and it is why no retry state machine exists for startup ordering |
| SELinux still moving permissive to enforcing | a BPF load may succeed then fail, or the reverse | On cold start (before first arm), a probe refusal stays fail-loud Direct with its token; once armed, a runtime failure keeps the floor (`held`, §8.7), and the next rtnetlink or inotify event converges again |
| The engine binary's `PT_LOAD` check | performed dynamically at runtime via `flux_core::elf` against `sysconf(_SC_PAGESIZE)` (§3.8) | Checks both `p_align >= page_size` and `(p_offset % page_size) == (p_vaddr % page_size)`; incompatible cold start stays Direct with `unsupported_page_size:<ps>` (C17) |
| Clock not synchronised | affects log timestamps only | **No decision uses wall-clock time.** The generation is a monotonic counter, not a timestamp |
| Repeated restarts, a crash loop — of the engine under the reactor, or of the reactor under its supervisor (§13.2.2) | backoff of 1/2/4/8/30 s, reset after the child is stable for 60 s; one schedule for both | **There is no "failed N times, locked out permanently".** Recovery continues at a low rate for as long as the switch is on, and `status` exposes `backoff_seconds` so a human can tell the difference between waiting and stuck |

**The correct posture at cold start is the Capability/Bootstrap Gate (C17):** verify netns, engine ELF page compatibility, valid `flux.toml`/`packages.list`, a valid non-empty engine candidate, and isolated kernel/SELinux capability before arming anything — failing loud Direct on any missing prerequisite so an incompatible or unconfigured phone is never locked out. Once all prerequisites pass (including immediately on reboot with cached/manual nodes), arm the policy **before** starting `sing-box` and keep C15 strictly in force across runtime failures, converging level-triggered on every rtnetlink, inotify or timerfd event.

---

# Part 26: The reactor state machine

Three top-level states (§10.1) by event, giving the action. The pure core
(`flux_core::runtime`) defines the level-triggered desired operating mode
`DesiredMode` (`Shutdown > Disabled > SsidPaused > Run`), the `ArmGate`
cold-start boundary, and `Phase::observe` + `project`. `reactor.rs` decodes
events, reconciles the data plane and the single algebraic `EngineState` FSM
toward `DesiredMode`, and projects committed runtime facts directly through
`Phase::observe` — eliminating shadow phase or switch booleans that can drift
from real I/O state.

| Event | `Disabled` | `Inactive` | `Active` |
|---|---|---|---|
| Bootstrap complete | stay Disabled | converge: the sequence of §8.7 | — |
| `enable`, deleting the `disable` file | converge | idempotent, no action | idempotent, no action |
| `disable`, creating the `disable` file | idempotent | **withdraw the policy first**, stop the engine, go Disabled | the same |
| `reload`, or `SIGHUP` | nothing to reload; a control request is answered with the `check` report | converge | converge: the policy domain commits a PolicyEpoch (§10.5), **leaving the anchor untouched**; the engine domain runs the candidate switch of §9.4 |
| `stop`, `SIGTERM`, `SIGINT` | exit cleanly with 0 | **withdraw the policy first**, stop the engine, exit 0 | the same |
| `status`, `check` | read-only | read-only | read-only |
| inotify: `flux.toml`, `template.json`, a `@file` list or `packages.list` changed — once the burst has settled | re-read at the next enable | converge | converge, as for `reload`; only the domain whose input changed has anything to do |
| nl80211: connect, roam or disconnect | ignore | re-read the SSID set (§29.2); if it now pauses, **withdraw the policy**; if it no longer pauses, converge | re-read the SSID set; if it now pauses, **withdraw the policy first**, stop the engine, go Inactive (§29.5); otherwise no action |
| pidfd: engine exited | should not occur | record, restart with backoff (if `Paused`, stay `Paused` with no restart) | go Inactive, restart with backoff, new generation. **Nothing is withdrawn**: what the policy sends to the proxy is held until then (§2.2) |
| timerfd: backoff expired | — | converge | converge |
| timerfd: readiness backoff | — | inspect candidate listeners via `pidfd_getfd` (§9.5) | same |
| rtnetlink: anything | **not in this table** | **not in this table** | **not in this table** |

Internally `Phase` has seven values, because `Inactive` and terminal teardown
states need telling apart: `Inactive` is `Inactive`, `Activating` (an engine
candidate is in flight), `Paused` (`[ssid]`), `Stopping` (while an engine child
is leaving or `withdraw_pending` is clearing), or `Shutdown` (graceful `stop`
complete, projecting to `DisplayKind::Stopped`), alongside `Disabled` and
`Active`. If `EngineSupervisor::poll_active` detects that a committed engine
exited asynchronously before its pidfd turn, the reactor records `engine_exited`,
arms crash backoff, and reconverges immediately rather than stranding in
`Inactive`/`held`. A `reload` that arrives while a candidate
is in flight stays queued behind it; an `enable` that arrives while the engine
is still leaving is honoured when it has left. A policy can be in force in
`Inactive`, `Activating`, `Active`, and `Stopping` (while `withdraw_pending`
holds true), and in no other phase.

**The network is not an event of this machine.** A link, an address, a route or
a rule changing never changes the phase and is never planned: the data plane
reads the facts and reconciles on every such event, in whatever phase it
happens to be, and does nothing if it holds no policy (§8.7). The earlier
revisions needed seven rows here — interface appeared, interface gone, address
changed, capture-side drift, core drift, overflow, topology debounce — and an
invariant to keep two of them apart. All seven were consequences of owning
objects attached to somebody else's interfaces. Flux now owns objects whose
correct state is a pure function of the policy and of what the kernel says
about the network, so "what changed" is not a question anybody has to answer.

**Three invariants:**

1. **A policy leaves the kernel for a reason the configuration gives, and for
   no other.** `DesiredMode::withdraws_policy()` is `true` for exactly three
   modes — `Shutdown`, `Disabled`, and `SsidPaused` — and `false` for `Run`.
   The engine exiting, a candidate failing, or a backoff expiring never
   withdraws the policy. Host tests assert `DesiredMode` precedence,
   `Phase::observe` honesty under pending withdrawals and cancellation stops,
   and `ArmGate` boundaries. **The only way into `Active`** is an engine
   generation's listeners being registered while the capture routes are in
   place (§8.7 step 5).
2. **A policy transaction never changes the top-level state** (§10.5, D5), and
   neither does a network change. Only the switch, an `[ssid]` pause, an engine
   generation switch, or the engine exiting leaves `Active`.
3. **Events arriving during a transaction are neither dropped nor recursed into.** Record them in a pending set and consume them in one convergence after the current transaction ends. Re-entering the reactor from inside a transaction is forbidden.

---

# Part 28: Subscription and configuration generation

> **New numbering in 0.9.5**, folding R092-01, R092-05 and R092-08. C11
> (subscription) moved from deferred into scope with the owner's confirmation on
> 2026-08-30. C8 (a Flux-built WebUI) and C10 (an out-of-the-box control plane)
> **remain deferred** — see `../decisions.md`.

## 28.1 Who owns which file

The engine config is **generated**, not owned. The user edits a template; Flux
produces the effective JSON sing-box actually runs in memory, passes it through
a sealed anonymous `memfd` (`-c /proc/self/fd/3`), and rebuilds it whenever an
input changes.

| Path | Owner | Notes |
|---|---|---|
| `config/flux.toml` | user | single English Flux configuration: traffic-selection dimensions, `[network]`, `[nodes]`, optional `[nodes.refine]`/`[nodes.groups]`, `[log]` |
| `config/template.json` | user | sing-box config template: DNS, route rules, selector skeleton |
| `config/*.txt` | user | list files referenced by `@` (§11.2) |
| `cache/sources/<source-id>.raw` | machine | one accepted raw response per remote source; no separate URL marker |
| sealed anonymous `memfd` (`-c /proc/self/fd/3`) | machine | immutable in-memory effective JSON passed to `sing-box check` and `sing-box run` (§9.4); never written to disk |

The running daemon MUST NOT write to any user-owned path. Installation seeds
defaults only when absent (§13.2.3). Neither operation edits `template.json`
in place or persists a generated engine file to disk.

`config/template.json` carries the same name and meaning as `Flux-original`'s
`conf/template.json`, so a cross-reference between the two projects needs no
explanation. **`Flux-original`'s `config.json` is a machine artifact**, and this
project deliberately does not reuse that name for a user-owned file: one name
meaning opposite things across two closely related projects is worse than a
slightly longer one.

Earlier revisions wrote `run/sing-box.<gen>.json` (0.9.0 `effective-sing-box.<gen>.json`)
during validation and startup; sealed `memfd` delivery retired on-disk effective
files altogether, leaving only cold-start cleanup of any pre-upgrade leftovers
(§11.1) and `fluxd check --dump` on stdout (§10.6).

### 28.1.1 Why the user does not own the engine config

0.9.1 had this relationship backwards: it copied the template once at install
time and handed ownership of the result to the user. The consequence only became
visible on a real device — applying a subscription update meant merging it into
the user's file **by hand with `jq`**. A step that must happen on every
subscription refresh, performed manually, is a missing product feature rather
than a workflow.

The reference implementation resolves it the other way and has for years:
`Flux-original`'s `scripts/updater.sh:139-149` (Phase C) takes the template,
fills each empty selector with the matching regional group, appends the refined
nodes, and writes the runtime config. The user edits only the template.

## 28.2 Generation is a pure function

```
template.json + flux.toml (ordered node sources + optional policy) + available raw responses
  → effective engine JSON (sealed memfd, -c /proc/self/fd/3)
```

Each configured source contributes to one node pool in configuration order;
local files and provider responses retain their own node order. A cached remote
response contributes only to the source whose exact URL determines its identity.
A missing response contributes no nodes and a source-specific diagnostic; it
does not prevent independently available sources from forming a valid candidate.
All inputs converge through this same generation function and the existing
engine transaction, without a separate manual-node activation path.

Names authored in manual inputs and the template remain unchanged. Conflicting
tags are reported with their source positions rather than silently overwritten,
deduplicated or renamed. There is no first-provider-wins rule. The actual engine
validates the combined candidate before a running generation changes.

Generation MUST do exactly two things, matching `updater.sh` Phase C:

1. **Fill.** Every `selector` or `urltest` in the template whose `outbounds` is
   an empty array is filled with the regional group its tag matches. Tags
   `PROXY`, `GLOBAL` and `AUTO` are filled with every node.
2. **Append.** The refined nodes are appended to `outbounds`.

Two consequences follow from one measured fact: **the engine rejects an empty
group outright** — `initialize outbound[N]: missing tags` at both `check` and
`run`, measured against official 1.13.19, whether or not anything references
the group.

- **An empty regional group MUST NEVER fall back to `DIRECT` (C15, C17).** When
  nodes exist overall but a regional group matches none (e.g. an Asia-only plan
  leaving `US` empty), generation **prunes** that empty group's tag from parent
  `selector` / `urltest` menus (and clears stale `"default"` references)
  whenever at least one non-direct sibling remains, and drops unreferenced
  empty groups from `outbounds`. If an empty group is still directly referenced
  (e.g. by a route rule or as the sole member), generation fills it with an
  internal fail-closed `block` outbound (`{"type":"block","tag":"flux-empty-group"}`)
  — **never `DIRECT`** — so selecting a region with zero nodes cannot silently
  leak traffic Direct. Every empty regional group emits a `region_empty:<tag>`
  warning.
- **With no nodes at all the candidate is refused**, naming the empty groups:
  `engine_config_unfilled`. A template is not a configuration. On cold start
  (before any policy has been armed), the Capability/Bootstrap Gate (C17) keeps
  the daemon `Inactive` and traffic **Direct** with `engine_config_unfilled` so
  a fresh install does not lock out the device before the user configures
  `[nodes]`; on a hot update after activation, the current generation
  stays running (§23.1).

**Nodes that no group selects are a warning, not an error** (`nodes_unreferenced`).
The configuration is valid and the user may mean it, but every selected app
still egresses direct, so `status` and `check` say so instead of reporting a
clean Active.

Everything else MUST retain the same JSON value. Comments and formatting are
not part of that value and are not copied into generated JSON.

That last sentence is a testable claim, not a statement of intent: **substitute
the template's `outbounds` back into the generated file and the result MUST be
deeply equal to the template.** An implementation that reorders keys, drops a
comment-stripped field, or normalises a number fails it. This test is required
(§15.2).

### 28.2.1 Subscription parameters

Fetch parameters belong to `[nodes]` (`refresh_interval` and `user_agent`; schema
and defaults in §11.2.4), with a fixed 10 s per-request timeout, 2 retries,
manual HTTP redirect following capped at 5 hops (re-validating every `Location`
target to block non-HTTP(S) schemes and literal loopback, link-local, or private
addresses), and strictly direct transport (`uid 0` — no UID-impersonation proxy
fallback). They apply to every remote entry in `subscriptions`. No remote source
means no fetch, no subscription timer and no remote-response cache. This is the
shipped default. `refresh_interval = 0` disables scheduled refresh, while
explicit refresh and the existing route-recovery event retain their meanings
(§29.4).

One worker handles a finite batch of the configured remote sources. Each request
uses the fixed timeout and retry budget within the 60 s / 8 MiB batch cap.
Results carry source identity and are returned to the reactor; network I/O never
blocks its event loop. A failure at one source does not prevent attempting the
others, and remains visible even when the available pool forms a valid candidate.
There is no independent worker, timer or retry loop for every source.

Introducing a remote source triggers its initial acquisition when no usable
snapshot is available. Ordinary convergence, source reordering and unrelated
network events do not repeat that initial acquisition. Subsequent refreshes
come from the configured cadence, an explicit request or the existing
route-recovery event. An unaccepted response never prevents a new refresh.

### 28.2.2 Explicit subscriptions and manual node list

```toml
[nodes]
subscriptions = ["https://provider.example.invalid/sub"]
list = ["@nodes.txt", "http://user:password@proxy.example.invalid:8080#HTTP"]
```

The parser separates remote subscriptions from manual nodes explicitly without
network I/O or wrapper tables. `subscriptions` accepts only `http://` or
`https://` subscription URLs (rejecting `@file` references and non-HTTP(S) URIs,
deduplicating exact URLs in first-seen order). `list` accepts manual proxy URIs
directly — including `http://` and `https://` without `{ node = ... }` inline
tables — as well as `@file` references using the direct-child, non-recursive
rules of §11.2.2. Subscription sources precede manual nodes in the combined pool.

A local `@file` in `list` contains one manual URI per line, including HTTP(S)
proxy URIs; it does not introduce remote subscriptions. Only whole lines
starting with `#` are comments because a URI fragment is its node name. Empty or
absent `subscriptions` and `list` arrays mean no externally supplied nodes.
Diagnostics identify entry/line positions without printing credentials, URLs or
complete input lines.

The parser preserves the manual node's name and protocol settings. Provider
announcement filters, renaming and truncation MUST NOT alter a node the user
entered explicitly. Region membership may be derived from its name for an
optional regional selector, but no region match is required to use the node.
Sources retain their configured order (§28.2).
No source silently replaces nodes from another. The complete candidate
still goes through official engine validation, including tag collisions.

The original outbound menus remain intact. A matching name places a manual
node in a regional group; otherwise the user can reference its tag in an
existing menu or add an empty `AUTO` selector to receive the entire pool.
Generation never makes that policy choice. The existing `nodes_unreferenced`
warning identifies an appended node that no group selects. A complete template
with its own populated outbounds also remains valid without either external
input.

On cold start, manual nodes can form a generation while the optional remote
fetch is pending or unavailable. The fetch failure remains visible. A later
valid response enters the same candidate transaction. An invalid manual URI
invalidates that candidate; it is never skipped or replaced by a guessed node.
Diagnostics identify the source entry and unsupported field, not the URI or
its credentials.

## 28.3 Subscription input formats

Three content-detected formats (never decided by file extension, URL suffix or
the `Content-Type` header):

- **Already sing-box JSON** — take `.outbounds`. Measured: providers return a
  complete config when the request carries a `sing-box` user agent.
- **Plain-text or base64-encoded URI list** — decode if base64, then parse each
  line as `vmess`, `vless`, `trojan`, `hysteria`, `hysteria2`, `tuic`, `ss`,
  `socks` or `http`.

Manual list entries use the same URI parser directly. `hy2` is an alias of
`hysteria2` (including `mport` converted to sing-box `server_ports`). A URI
conversion MUST preserve protocol semantics: unsupported transports, unknown
`security=` values, or VLESS encryption other than absent/`none` are errors in
the converter, never silently downgraded into ordinary TCP or plaintext.
Hysteria2 authentication is the entire percent-decoded URI userinfo, including
an encoded username/password separator.

URI support is the intersection of an exact conversion and the installed
official engine's capabilities. Engine upgrades need no Flux version allowlist;
the actual engine checks the generated configuration. Native sing-box JSON in
the template or subscription can express features beyond the URI converter.
`snell` was listed here through 0.9.5 and is not: it is Surge-proprietary and
appears nowhere in sing-box, so under §1.1's unmodified official binary a snell
node could never connect.

In a manual list, any unsupported or malformed URI line fails the candidate
explicitly. In a multi-line remote subscription that contains valid proxy nodes,
individual unsupported URI lines are skipped with explicit
`subscription_uri_skipped` warnings (naming line number and reason, never
secrets) so one unsupported scheme does not discard an otherwise healthy
provider list; if zero valid nodes survive, the parse fails naming the first
failing line number and reason.

URI parsing MUST live in `flux-core`: pure logic, no libc, no syscalls.
It therefore has unit tests that run on any development host with no device and
no network. This is a direct improvement on the reference implementation, which
hand-writes a base64 decoder, a URL decoder and a JSON field extractor in awk
(`updater.sh:175-245`) — in Rust all three are library calls, and every
hand-rolled version of them is a source of defects.

## 28.4 Node refinement

This pipeline handles provider output only, using `flux.toml`'s optional `[nodes.refine]` table.
Manual nodes preserve their user-authored names (§28.2.2). Fixed order,
matching `updater.sh` Phase A/B:

1. drop infrastructure types (`selector`, `urltest`, `direct`, `block`, `dns`);
2. discard entries matching `exclude_pattern`;
3. rewrite tags by the `rename` rules;
4. optionally strip emoji;
5. normalise multiplier notation (`$2.0`, `2.0倍率`, `2.0X` all become `2.0x`)
   and collapse runs of whitespace;
6. truncate to `max_tag_length` and deterministically disambiguate colliding
   refined tags within the same remote source (`Tag #2`, `Tag #3`);
7. group using flag emoji, the post-rename pre-cleanup tag, and the final tag
   against the configured matching expressions (§11.2.4), for the fill step of
   §28.2.

**Step 2 is the one that earns its place.** Providers put announcements —
expiry dates, traffic quotas, contact links — into the node list as fake
outbounds. Without this step the user's selector fills up with entries that can
never connect, and every one of them looks like a node.

Generation MUST fail when the refined non-infrastructure outbound count is zero.
A fetch that returned an error page can still be syntactically valid JSON and
can still pass `sing-box check`, while containing no node at all; the count is
what distinguishes the two.

## 28.5 The cache holds the raw response

`cache/sources/<source-id>.raw` stores one accepted response exactly as
received, **before** refinement. The source ID is the lowercase SHA-256 of the
exact configured URL bytes; source-list reordering does not change it, and
changing a URL cannot bind old bytes to a new source. This is an identity key,
not encryption. The cache directory and files retain the private permissions
of §11.1. No separate URL binding file, refined cache or cache index is needed.

Editing advanced refinement or group rules is local: a restart or reload can
rebuild from the same raw content without fetching it again. Manual-only
configuration creates no remote cache. Removed source caches are never inputs;
cleanup is confined to exact owned cache names, including abandoned atomic-write
temporary files, and must not delay activation.

A pending response has precedence over disk for the same source. It is written
by one atomic file replacement only after the combined candidate has passed the
normal validation/activation transaction. An invalid response never replaces
that source's accepted bytes. Cache persistence failure is a diagnostic failure,
not a reason to undo an already committed data plane.

## 28.6 A subscription update must never take the network down

The transaction is the three-stage form of `updater.sh:421-450`, joined to the
existing engine candidate switch (§9.4):

1. the merged result MUST pass the official `sing-box check` before anything is
   deployed; on failure the current generation is kept and the error reported;
2. engine activation uses the existing commit point (§9.4); each accepted source cache uses one atomic replacement (§28.5);
3. if the new content is identical to the current generation, skip the rotation
   entirely rather than restarting the engine for no reason.

This is not a new guarantee. §9.4 already requires it of every candidate switch;
subscription refresh is simply routed through the same transaction rather than
being given a path of its own.

## 28.7 `fluxd subscribe`

Triggers one refresh batch over the configured remote sources and, if the
combined validated configuration changes, one rotation. A source-specific
failure remains visible alongside any usable unchanged cache for that source.

It is the first CLI command added since R091-11 froze the set, and it is added
for the reason that freeze allowed: there is now an implementation behind it.
Refresh is otherwise driven by the timer of §29.3 and by network recovery,
never by polling.

## 28.8 `webroot` is a redirect, not a UI

`Flux-original`'s `webroot/index.html` is 12 lines that redirect to
`http://127.0.0.1:9090/ui/`. **It is not a WebUI.** It is the target of the
button the root manager shows next to a module, and it lands on sing-box's own
`clash_api` interface.

C8 defers *a Flux-built WebUI*. A status card and external-browser launcher is
not a proxy control plane, and its cost is close to zero, so it ships while C8
stays deferred. Navigating the manager's own WebView via
`window.location.replace("http://127.0.0.1:9090/ui/...")` fails or creates a
root-bridge hazard on two independent counts:

- official KernelSU and KernelSU-Next set `android:usesCleartextTraffic="false"`
  on the WebUI activity, so navigating from `https://mui.kernelsu.org` to
  `http://127.0.0.1:9090` fails immediately with `net::ERR_CLEARTEXT_NOT_PERMITTED`;
- managers that permit the navigation without origin scoping (`bmax121/APatch#1697`)
  keep the privileged `window.ksu.exec` root shell bridge injected into the
  third-party `external_ui` scripts loaded from `http://127.0.0.1:9090/ui/`.

`webroot/index.html` therefore **never navigates the WebView away from
`https://mui.kernelsu.org`** and **never reads the controller URL or
`clash_api.secret` into JavaScript**:

- Every manager that opens a `webroot` — KernelSU, APatch, and standalone WebUI
  launchers used with Magisk — exposes `ksu.exec(command, options, callback)`
  (`kernelsu.org/guide/module-webui.html`). Opened from the manager's module
  list, the page runs `fluxd status --json` and renders a compact read-only
  status card (state, traffic, generation, engine, selection, nodes, network,
  steered lookups, uplinks, warnings, and last error, with a `Refresh` button
  and zero write controls).
- In parallel it probes `fluxd ui-url >/dev/null 2>&1` (checking only exit code
  `0`). When the engine is running and `experimental.clash_api` + `external_ui`
  are configured in `config/template.json`, it shows an `Open Clash UI` button
  that invokes `fluxd open-ui` — launching Android's external browser via
  `/system/bin/am start -a android.intent.action.VIEW -d <url>` with nulled
  stdio so the controller address and secret are passed straight to the browser
  without being typed or entering WebView JS, `status --json`, or `bugreport`
  (§27.2.4).

`webroot/index.html` joins the packaging allowlist (§13.1). It is one file with
no assets, and it stays one file: anything beyond the read-only card and
external-browser handoff is the WebUI C8 defers. Flux still enables no control
port by default (§27.2.3), so on a default install this page displays live
status and points at the commented `clash_api` block in `template.json`.

---

# Part 29: Conditional activation

> **New numbering in 0.9.5**, folding R092-07 and the automation half of
> R092-06.

## 29.1 The SSID dimension

Some networks do not want proxying: the home or office network the user already
trusts. `box_for_magisk` covers this with `use_ssid_matching`,
`use_wifi_list_mode` and `wifi_ssids_list` (`settings.ini:204-212`).

```toml
[ssid]
mode = "blacklist"        # blacklist = do not activate on a listed SSID
list = ["MyHome", "@ssid.txt"]
```

This is the third traffic-selection dimension to reuse the same allow/deny
idiom of §11.2, with the same `@file` reference and the same meaning for an
empty list. A user who has understood `[apps]` or `[cidr]` has understood
this one, which is the point of spending a dimension on the same shape
rather than inventing a switch.

An entry matches a connected station interface's SSID **byte for byte**, the
entry taken as UTF-8 — no wildcards, no case folding. A Wi-Fi name is an
identifier the user copies from the phone's own settings, not a pattern, and a
pattern language would turn one stray character into a silent non-match. Only
`NL80211_IFTYPE_STATION` interfaces count: a P2P client or an access point the
phone is hosting is not "the network the user is on". With several connected
station interfaces, the dimension considers the set of their SSIDs.

| `mode` | Flux pauses when |
|---|---|
| `blacklist` | some connected SSID is in the list |
| `whitelist` | Wi-Fi is connected and no connected SSID is in the list |

Neither mode pauses when no Wi-Fi is connected (§29.5): the dimension speaks
only about Wi-Fi networks, so on cellular it has nothing to say.

## 29.2 SSID comes from nl80211, never from binder

Flux MUST read the SSID over generic netlink (`NL80211_CMD_GET_INTERFACE`). It
MUST NOT call into binder and MUST NOT shell out to `dumpsys`.

The reasoning is the same one that rejected `cmd package` in D8: binder may not
be up during `late_start`, so depending on it introduces a start-ordering
dependency and a retry state machine — two mechanisms bought for one field.
Flux already speaks netlink, so another generic netlink family is the capability
it has, not a new one. This is a case where the design can be **cleaner than the
reference implementation** rather than merely equivalent to it.

SSID changes are themselves events: the `NL80211_CMD_CONNECT` and
`NL80211_CMD_DISCONNECT` multicast groups. Nothing here polls.

**How the family is reached.** Generic netlink families have no fixed id, so
Flux resolves `nl80211` once at start through the controller family
(`GENL_ID_CTRL`, `CTRL_CMD_GETFAMILY` with `CTRL_ATTR_FAMILY_NAME`), whose reply
carries the family id and, under `CTRL_ATTR_MCAST_GROUPS`, the id of the `mlme`
multicast group (Verified: `clone/kernel-src/v5.15/include/uapi/linux/genetlink.h`;
`NL80211_MULTICAST_GROUP_MLME` in `nl80211.h:50`). Flux joins that group
**before** the first dump, for the reason §10.4.1 gives for rtnetlink. A kernel
without cfg80211 answers the resolution with `ENOENT`, and the dimension is then
inert (§29.5).

**What the dump says.** `NL80211_CMD_GET_INTERFACE` with `NLM_F_DUMP` answers
one `NL80211_CMD_NEW_INTERFACE` per wireless interface, carrying
`NL80211_ATTR_IFINDEX`, `NL80211_ATTR_IFTYPE` and — for a station, P2P-client or
ad-hoc interface that has a current BSS — `NL80211_ATTR_SSID`, taken from that
BSS's SSID element (Verified: `clone/kernel-src/v5.15/net/wireless/nl80211.c:3612-3633`,
`nl80211_send_iface`). An interface without the attribute is not associated.
Attribute parsing follows the allowlist discipline of §8.9: an unknown attribute
is skipped, a malformed message fails the dump, and a failed dump is
`ssid_unreadable`, never "no Wi-Fi".

**Events are triggers, not values.** `NL80211_CMD_CONNECT`, `ROAM`,
`DISCONNECT`, `DEAUTHENTICATE` and `DISASSOCIATE` arrive on `mlme`. Each one
schedules a fresh dump through the existing debounce, exactly as an rtnetlink
event does (§10.4.1); the SSID is never read out of the event itself, which
would mean two parsers for one fact and a decision taken on a message that may
already be stale.

## 29.3 A one-shot timer is not polling

§10.1 forbids periodic polling. Subscription refresh (§28.7) arms a timerfd for
`nodes.refresh_interval` seconds (under `[nodes]` in `flux.toml`) and re-arms it after a refresh attempt, which needs to be reconciled with
that rule explicitly rather than left to the reader.

The prohibition targets health probes: waking every N seconds to ask whether
something is still true. A refresh timer asks nothing. It performs an action the
user configured, at a time the user chose, and with `refresh_interval = 0` no timer is
armed at all. **Recorded as an explicit exception**, on those grounds.

`cron` is not used. Android ships no `crond`; relying on busybox would add an
external dependency and a second process, whereas a timerfd is already part of
the reactor's event loop and costs nothing new.

## 29.4 Network recovery and configured refresh are independent

A failed fetch MUST NOT create a second retry schedule. A usable default route
returning may trigger one earlier attempt through the existing rtnetlink event.
The user's configured refresh interval (§29.3) continues independently after
success or failure. `refresh_interval = 0` still means no scheduled refresh.

Route presence is not proof of Internet access or completion of a captive
portal login. HTTP/TLS failures MUST NOT disable future configured refreshes
until the route disappears and returns. A user can request an immediate fetch
with `fluxd subscribe`; Flux does not invent a connectivity watchdog to discover
when an external service or authentication session has recovered.

## 29.5 Boundaries

- SSID affects **whether Flux activates**, never what the policy contains. It is
  an input to the top-level state of §26, not to the rules of §8.3.
- When no Wi-Fi is connected, the dimension does not participate in the
  decision. It is not treated as an empty SSID.
- When the SSID cannot be read, Flux MUST treat it as matching no list entry,
  MUST warn, and MUST NOT block activation. An unreadable SSID is a diagnosable
  failure, not a reason to refuse to run (§23, `../engineering.md` section 7).

**What "does not activate" is.** A paused Flux does exactly what the module
switch does when it is turned off (§26, `disable` row): take Flux out of the
kernel, stop the engine, keep waiting for events. It differs in one
thing only — the switch is on, so the top-level state is `Inactive`, and `status`
says why through the `ssid` object of §24.1. The moment the SSID set stops
matching, the ordinary activation of §8.7 runs again from the authority files;
nothing is remembered across a pause. This reuses one transition rather than
adding a fourth state, which §26 forbids.

**The SSID never leaves the daemon.** It appears in no `status` field, no
`module.prop` line, no log line and therefore no bug report. `status` reports
`ssid.connected`, `ssid.paused` and, when a pause is caused by one list entry,
that entry's position in the expanded list — enough to diagnose, because the
user can see the network name on the phone itself. A network name is location
history, and no diagnostic here needs it.

When `[ssid]` is empty the dimension does nothing, reads nothing and subscribes
to nothing; an empty list MUST cost no generic netlink traffic.

## 29.6 What the existing event sources already cover

Flux's event sources all sit on one epoll: signalfd, inotify, rtnetlink, generic
netlink for `nl80211`, pidfd, timerfd, the control socket and the
subscription worker's eventfd (§10.4). The automation below adds **no new
mechanism** — each item connects an event already being watched to a behaviour
the user can observe.

| Automation | Event source |
|---|---|
| A newly installed app is picked up when `mode = "blacklist"` | inotify on `packages.list` |
| Editing the template or a list file regenerates, validates and rotates | inotify on `config/` |
| A failed fetch retries when the network returns | rtnetlink (§29.4) |
| Scheduled subscription refresh | timerfd (§29.3) |
| The capture route follows the default network through a handover | rtnetlink (§8.7) |
| This device's addresses are kept current for the steering program | rtnetlink (§1.6.4) |
| Rules that netd flushed on a restart are put back | rtnetlink (§3.1) |
| Pausing on a listed Wi-Fi network, resuming when it is left | generic netlink `mlme` events (§29.2) |

### 29.6.1 Two automations that are deliberately absent

**Automatic latency-based node selection.** sing-box's `urltest` already does
it. A second implementation would mean a second copy of "which node is usable"
and a synchronisation problem between Flux and the engine.

**A network watchdog that rolls back automatically.** §2.2.3(3) declines this and
the reasoning is unchanged: deciding whether the network is healthy requires active
probing, which misjudges an offline or captive network, and **a rollback that
misjudges turns the proxy off while the user is using it normally** — strictly
worse than having none.

---

- The language a document is written in, and the names of its fields, do not change what it binds.
- There is no ABI source of truth, because there is no ABI (§6). The constants a
  reader will look for are in `crates/flux-core/src/admission.rs` (rule
  priority, table, owner tag, anchor name, capacities) and
  `crates/flux-core/src/steer.rs` (map shapes, slots, counters).
- For terminology, see `../README.md`.
