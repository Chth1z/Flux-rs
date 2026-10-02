# Device tooling

What it takes to learn what a device is like, and to prove the data plane on
it. **For any design claim, read `docs/spec/blueprint.md`**; these tools exist
to check it against a kernel, never to state it.

| Tool | What it does | Changes state |
|---|---|---|
| `observe.sh` | Describes a device: kernel config, policy routing, netfilter on the loopback hop, links, BPF already attached, DNS posture | **no** |
| `build-android.sh` | Cross-builds `fluxd` and the two device suites into `scratch/device/` | build host only |
| `device-suites.sh` | Runs `plane` and `daemon_device` on a device | **yes** — see its header |
| `device-measure.sh` | Measures the installed daemon: idle wakeups and what causes them, its inotify watches, whom Android charges for proxied bytes, the class of each network's resolvers, what the module switch leaves in the kernel, what a selected flow gets while the engine or the daemon is dead | only its `switch`, `hold` and `orphan` subcommands |
| `route-admit-prove.c` | The falsification probe that preceded the data plane: every mechanism it relies on, exercised with objects of its own | yes — see its header |
| `netns/` | Kernel-table experiments that need no device: the floor under a capture route, a forwarded neighbour, replies to an inbound connection. `netns/run.sh` reproduces a results file | **no** — each runs in a network namespace of its own, as root |
| `tether-forward-observe.sh`, `tether-forward-snap.sh` | Hotspot inventory: is a downstream up, do forwarded packets pass `FORWARD` | **no** |

The harnesses of the two earlier data planes — the TC/veth probes `q1` to
`q10` and the `LOCAL_OUT` module stages — were deleted with the code they
measured. They are in `git show 19c526f:tools/phase0/`, and what they found is
in `docs/history/phase0.md` and `docs/history/review-log.md`.

## The two device suites

They are the same two test binaries a Linux host runs, built for Android
(`crates/fluxd/tests/plane.rs`, `crates/fluxd/tests/daemon_device.rs`):

- **`plane`** drives the data plane directly and plays both ends. A forked
  child is the engine — four transparent listeners that report who each flow
  came from and where it was going — and other forked children are apps that
  take a UID and connect. What it asserts is what the kernel did and what it
  says it would do: a policy in force before any engine, capture and every
  boundary of it, name lookups, policy edits, a large destination list, the
  uplink changing and the anchor deleted underneath, the engine replaced,
  withdrawal, a killed daemon and the sweep of what it left.
- **`daemon_device`** runs the real `fluxd daemon` with the official sing-box
  installed on the device, through enable, traffic, reload, engine death and
  stop.

```bash
# WSL or Linux, with an NDK
sh tools/phase0/build-android.sh
```

```bash
adb shell mkdir -p /data/local/tmp/flux-suites
```

```bash
adb push scratch/device/fluxd scratch/device/plane scratch/device/daemon_device tools/phase0/device-suites.sh /data/local/tmp/flux-suites/
```

```bash
adb shell su -c 'sh /data/local/tmp/flux-suites/device-suites.sh'
```

A pass ends with `DEVICE_SUITES_OK` and leaves no rule, route, netdev or BPF
link of Flux's in the kernel. The script stops a running product daemon first
and starts it again on every exit path; it never touches the module switch.

On a Linux host the first suite runs in a network namespace of its own and
touches nothing outside it (`FLUX_PLANE_TEST=netns`, as root). That is the run
CI does. It proves the logic against a real kernel; it does not prove the 5.15
verifier, Android's netd or SELinux, which is why the device run is not
optional (blueprint §15.1).

## `device-measure.sh`

The suites prove behaviour with objects of their own. This measures the
daemon that is actually installed, and each subcommand exists because the
blueprint states a number or a boundary that should be checkable on the next
device:

| Subcommand | The claim it checks |
|---|---|
| `idle [SECONDS]` | §14.2 — an idle daemon is never scheduled. Counts the reactor's context switches, rtnetlink events and log lines, and lists what was written into `/data/system` meanwhile, which is what woke it before §11.3 rule 5 |
| `watches` | §11.3 — the inotify instance watches `packages.list` itself, and this filesystem reports a rename over a watched file on the replaced inode |
| `account UID` | §2.2.3(4) — run before and after a transfer of a few hundred kilobytes by a selected UID: the bytes land on (uid 0, uplink) and (the UID, `lo`). A larger transfer makes Android poll and clear these maps mid-measurement |
| `dns` | §1.3.3 — the class of each network's resolvers. Only a link-local or loopback resolver is out of reach now; a private one marks the networks on which a selected app's lookups used to be direct and should now return the engine's answers |
| `switch` | §8.7 — **changes state**: disables and enables through the module switch, listing Flux's rules, routes, anchor, link and engine at each step |
| `hold` | §2.2.2, §9.4 — **changes state**: kills the engine and follows the kernel's objects and what a selected flow is answered until the next generation is up. Nothing of Flux's may move, and the flow must not leave |
| `orphan` | §8.8 — **changes state**: kills the reactor and shows what it leaves in force until its supervisor has started another: the floor, and no route for a selected flow |

```bash
adb push tools/phase0/device-measure.sh /data/local/tmp/flux-suites/
```

```bash
adb shell su -c 'sh /data/local/tmp/flux-suites/device-measure.sh idle 300'
```

## `observe.sh`

Strictly read-only. Writes nothing, loads nothing, attaches nothing: every
command either reads a file or asks the kernel to describe existing state. Safe
to run on a daily driver.

```bash
adb push tools/phase0/observe.sh scratch/device/fluxd /data/local/tmp/
```

```bash
adb shell 'su -c "FLUX_REDACTOR=/data/local/tmp/fluxd sh /data/local/tmp/observe.sh"' > result.txt
```

Every section names the design claim it exists to check. Keep that mapping
current — a probe whose findings cannot be traced to a claim is just noise.

| Section | Checks |
|---|---|
| 1 | §4 — the kernel options the data plane needs, and the TUN clone device |
| 2 | §3.1, §8.3 — the rule priorities below netd's are free; priority 9000 and table 20260 are unused or Flux's |
| 3 | §3.1 — which fwmark bits Android uses (Flux uses none) |
| 4 | §2.1 — netfilter rules on the loopback hop a captured flow takes |
| 5 | §8.6 — what an uplink can be on this device, and what the kernel answers uid 0 |
| 6 | §3.2, §2.2.3 — BPF already on the path: netns links, cgroup programs, netd's loopback maps |
| 7 | sysctls a reader will ask about. Flux writes one, on its own anchor (§8.9.6) |
| 8 | §1.3 — DNS posture |
| 9 | §11.3 — `packages.list` shape |
| 10 | §3.5, §8.1 — other proxies, a system VPN, a foreign `flux0` |
| 11 | memlock and descriptor limits |

### Redaction

Output is redacted by default, by the same code `fluxd bugreport` uses: host
portions of addresses, MAC addresses and NFLOG cookies are masked, because the
analytical value is in whether an address exists and what scope it has, never
in its value. The script refuses to print in default mode when that redactor
is missing.

`FLUX_PROBE_RAW=1` disables redaction. **Never commit unredacted output** — the
previous repository shipped a device serial number into git history, and that
mistake is why the filter exists. Audit a result before storing it
(`docs/governance.md` GOV-4.3).

## Traps the tooling was bitten by

Worth knowing before writing the next probe:

1. **A route query without a protocol is not a neutral question.**
   `inet_rtm_getroute` substitutes UDP, so the answer is Flux's own UDP rule.
   The neutral question names ICMP, which Flux never claims.
2. **Bionic's `connect()` is not a route lookup.** It asks netd to mark the
   socket first, which costs a hundred times more than the lookup being
   measured. Benchmark with the raw syscall.
3. **`bpftool` prints BTF-typed maps as JSON with the struct's field names**,
   not as hex. A hex parser silently produces nothing.
4. **`loaded_at` is not the attach time.** On Android everything the bpfloader
   pins was loaded seconds after boot; attachment happens later and
   separately. Do not infer occupancy from load time.
5. **A device counter counts what it counts.** The steering counters count
   socket lookups, and netd's loopback check performs one more per new flow
   (blueprint §2.2.3): five flows are not five lookups.

## Results

`results/` holds redacted, analysed snapshots, one file per device and
question. They are the raw evidence behind every "Measured" in the blueprint,
kept so that a later claim can be checked against what was actually observed
rather than what was remembered. Files older than 2026-10-01 describe a data
plane that no longer exists; they stay because the history cites them. A file
named `…-netns-…` comes from a network namespace on a development host: it
says which kernel, and it is evidence about the kernel's tables and the
planner, never about a device.

Findings that changed the design are in `docs/history/review-log.md`.
