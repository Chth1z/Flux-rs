# Engine and Packaging

> **Normative specification.** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHOULD`, and `MAY` in this document are to be interpreted as described in RFC 2119. If the implementation disagrees with this document, the implementation is wrong. Sibling specifications: [contract.md](contract.md), [dataplane.md](dataplane.md), [control.md](control.md), [interaction.md](interaction.md), and [failures.md](failures.md).

## Listener Addresses and FakeIP Collision Resolution

Flux reserves two documentation-range host addresses for its local `sing-box` listeners:

- `LISTEN_V4 = 198.51.100.1` (RFC 5737 TEST-NET-2), bypassed only as `/32`.
- `LISTEN_V6 = 2001:db8:0:1::2` (RFC 3849), bypassed only as `/128`.

The wider `198.18.0.0/15` benchmark range MUST NOT be reserved for listeners so users can assign it to FakeIP. The shipped example configuration (`module/sing-box.example.json`) uses `198.18.0.0/15` for IPv4 FakeIP and `2001:db8:f::/48` for IPv6 FakeIP (avoiding `fc00::/7` ULA so private LAN traffic remains separable).

`fluxd check`, every policy candidate, and every engine candidate MUST cross-validate every declared FakeIP `inet4_range` and `inet6_range` against every direct destination (the kernel reserved set plus user `[cidr]` `blacklist` CIDRs after `@file` expansion). Validation MUST:

1. Reject any FakeIP range that is not a string or is not a canonical CIDR.
2. Perform a symmetric overlap check: neither prefix may intersect or contain the other.
3. Reject overlapping candidates with `fakeip_bypass_overlap`.
4. When no engine generation is currently committed (`current_user` is absent), also drop the candidate policy and record `policy_error` so cold start cannot arm policy against a colliding FakeIP range.

## Injected Inbounds and Listener Sockets

For each engine generation, `fluxd` injects exactly two inbounds tagged with `RESERVED_TAGS = ["flux-in-v4", "flux-in-v6"]`, bound to `198.51.100.1` and `2001:db8:0:1::2` respectively, yielding four kernel sockets (TCP and UDP per address family):

| Key | `flux-in-v4` | `flux-in-v6` | Notes |
| --- | --- | --- | --- |
| `type` | `"tproxy"` | `"tproxy"` | Fixed inbound type. |
| `tag` | `"flux-in-v4"` | `"flux-in-v6"` | Reserved in `RESERVED_TAGS`. |
| `listen` | `"198.51.100.1"` | `"2001:db8:0:1::2"` | Documentation-range host address. |
| `listen_port` | Random `61000..=65535` | Distinct random `61000..=65535` | Drawn via `getrandom()` per generation. |

No other key may appear in either injected inbound. In particular, `fluxd` MUST NOT inject `sniff`, `sniff_override_destination`, `sniff_timeout`, `domain_strategy`, `udp_disable_domain_unmapping`, `bind_interface`, `routing_mark`, or `reuse_addr`. Port numbers lie above Android's `ip_local_port_range` (`32768..60999`), are not credentials, and stay fixed for the lifetime of that generation.

Every verified listener socket MUST satisfy four kernel requirements:

1. `IP_TRANSPARENT` (IPv4) or `IPV6_TRANSPARENT` (IPv6) is enabled before `bind()` so the engine can bind non-local documentation addresses under `CAP_NET_RAW`.
2. TCP sockets are listening (`SO_ACCEPTCONN == 1`); UDP sockets are bound and unconnected (RCU-freed, compatible with `bpf_sk_assign` and `SOCKMAP`).
3. Family and transport match the expected slot, and UDP listeners carry `IP_RECVORIGDSTADDR` or `IPV6_RECVORIGDSTADDR`.
4. Neither `SO_BINDTODEVICE` (`bind_interface`, which forces replies off `lo`) nor `SO_MARK` (`routing_mark`, which is inherited by accepted TCP children via `ireq->ir_mark`) is set. `SO_REUSEPORT` is neither required nor constrained by `sk_lookup`.

## User Engine Configuration Boundary

The user engine configuration lives at `/data/adb/flux-rs/config/sing-box.json`. It is user-owned: `fluxd` MUST NOT rewrite it, and installation MUST NOT seed it.

`fluxd` reads the file through a JSONC reader that replaces `//` and `/* ... */` comments with whitespace while preserving line and byte offsets, rejecting unterminated block comments and comment-based token joining (such as `1/* */2`). The file MUST NOT exceed `MAX_ENGINE_CONFIG_BYTES` (`8 MiB`).

A candidate configuration MUST satisfy:

- Top-level JSON value is an object.
- `inbounds` is absent or an empty array `[]`.
- `outbounds` is a non-empty array (otherwise fail with `EmptyOutbounds`).
- No declared tag matches any entry in `RESERVED_TAGS`.

`fluxd` MUST NOT overwrite user `dns`, `outbounds`, `route`, `log`, or `experimental` sections. Its sole completion rule is: when `experimental.cache_file.enabled` is `true` and `experimental.cache_file.path` is absent or empty, `fluxd` injects the absolute path `<state-root>/cache/sing-box.db`.

The following conditions emit non-blocking warnings and MUST NOT reject the candidate:

- No `route.rules` entry has action `hijack-dns` to handle captured port-53 traffic.
- `flux.toml` omits part of `PRIVATE_PREFIXES` and no route rule uses `ip_is_private` (`private_follows_final`).
- A user outbound sets `routing_mark` or `bind_interface`.
- One or more outbounds enable insecure TLS (reported via `count_insecure_tls_outbounds`).

## Sealed memfd Delivery and Candidate Switch

`fluxd` assigns each engine launch a strictly monotonic `generation` number that is never reused within a boot. Effective JSON MUST NOT be written to disk.

To deliver an effective configuration, `fluxd` MUST:

1. Assemble the effective JSON bytes in memory.
2. Call `memfd_create("flux-singbox-cfg", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL)` (`MFD_NOEXEC_SEAL = 0x0008`, required on Linux 6.3+ when `vm.memfd_noexec = 2`). Only on `EINVAL` (pre-6.3 kernels), retry with `MFD_CLOEXEC | MFD_ALLOW_SEALING`.
3. Write the full byte slice (retrying `EINTR`, failing on a zero-length write) and rewind with `lseek(fd, 0, SEEK_SET)`.
4. Permanently seal the descriptor via `fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)`.
5. Duplicate the descriptor to fd `3` in the child and invoke `sing-box` with `-c /proc/self/fd/3`.

If a candidate's effective JSON (ignoring generation-scoped port assignments) equals the running generation's snapshot, `fluxd` skips the restart. Otherwise, candidate switching MUST follow this sequence:

1. **Pre-flight check:** Run `sing-box check -c /proc/self/fd/3` in the same working directory as `run` (the state root) under `CHECK_DEADLINE = 15 s`. On failure, discard only the candidate and leave the active generation untouched.
2. **Retain snapshot:** Keep the active generation's in-memory snapshot. Kernel policy, rules, routes, and the BPF anchor remain in force throughout the switch.
3. **Stop old child:** Send `SIGTERM`, wait up to `TERMINATE_GRACE = 3 s`, then send `SIGKILL` and wait up to `ENGINE_KILL_WAIT = 2 s` for exit confirmation via `pidfd` (total stop window bounded to `5 s`). At most one `sing-box run` process MAY exist at any instant; `fluxd` MUST NOT use `SIGHUP` or run dual parallel engines.
4. **Start candidate:** Spawn `sing-box run -c /proc/self/fd/3` with a fresh sealed `memfd`. Between stopping the old child and registering the new listeners, selected applications' new flows remain held (never released direct).
5. **Commit point:** Atomically register all four verified listener sockets into `SOCKMAP`.
6. **Rollback:** If candidate spawn, readiness, or `SOCKMAP` registration fails, stop the candidate and restart the previous generation from the retained in-memory snapshot. If recovery also fails, leave no engine running, keep kernel policy in force (held), and record the error in `status`.

## Listener Readiness and Flow Reset

During startup, `fluxd` inspects `/proc/<candidate-pid>/fd` after confirming process identity, duplicates candidate descriptors via `pidfd_getfd(2)`, and verifies `SO_DOMAIN`, `SO_TYPE`, `SO_PROTOCOL`, exact `getsockname(2)` address and port, `SO_ACCEPTCONN == 1` (TCP), and `IP_TRANSPARENT == 1` or `IPV6_TRANSPARENT == 1` (in production builds).

Once all four sockets pass, `fluxd` atomically populates all four `SOCKMAP` slots and immediately closes the duplicated descriptors so `sing-box` remains the sole socket owner and `SOCKMAP` auto-eviction occurs immediately if the child closes a socket or exits.

Readiness probing runs on a bounded one-shot `timerfd` backoff starting at `ENGINE_POLL_INTERVAL = 10 ms`, doubling on each incomplete pass (`10, 20, 40, ... ms`) and capped at `250 ms`. Because `fork` returns before `execv` completes, an early tick may still observe `fluxd` as `/proc/<pid>/exe`; readiness continues retrying until the deadline while catching premature exits via `pidfd`. The total deadline is:

- `READY_DEADLINE = 5 s` for normal starts and restarts.
- `COLD_RULE_SET_READY_DEADLINE = 30 s` when the configuration declares remote `route.rule_set` entries and the configured engine cache database (`sing-box.db` or explicit path) does not yet exist.

The readiness timer MUST be cancelled immediately once the child is ready, exits, or times out. It MUST NOT be used as a steady-state health probe.

Before and after route transitions, `fluxd` performs a one-shot `NETLINK_SOCK_DIAG` dump and issues `SOCK_DESTROY` (netlink message type `21`) for active-client TCP sockets and connected UDP sockets (`TCP_ESTABLISHED`). Flow reset MUST NOT run periodically, MUST NOT shell out to `ss`, and MUST destroy nothing if the diagnostic dump is incomplete.

## Child Process Lifecycle and Orphan Prevention

`fluxd` spawns `sing-box` directly via `fork` and `execv` and MUST NOT daemonize it. Between `fork` and `execv`, the child performs strictly async-signal-safe operations with zero heap allocation in this order:

1. Restore default signal dispositions (skipping `SIGKILL` and `SIGSTOP`) and clear the blocked signal mask.
2. For `run` children: call `setsid()` and clear supplementary groups via raw `SYS_setgroups(0, NULL)` (MUST succeed when `geteuid() == 0`).
3. Call `prctl(PR_SET_PDEATHSIG, SIGKILL)`. The death signal MUST be `SIGKILL`, not `SIGTERM`, because the engine owns no kernel state and must vanish immediately if `fluxd` dies.
4. Re-check `getppid() == parent_pid` to close the pre-`prctl` parent-death window; terminate with `_exit(124)` on mismatch.
5. Relocate `/dev/null`, the merged stdout/stderr pipe write end, and the sealed config `memfd` strictly above fd `3`, `chdir` to the working directory, then `dup2` them onto fd `0` (`/dev/null`), fds `1` and `2` (output pipe), and fd `3` (sealed `memfd`).
6. Mark all descriptors `>= 4` close-on-exec via `SYS_close_range(4, u32::MAX, CLOSE_RANGE_CLOEXEC)` so no caller descriptor leaks across `execv` while the relocated pipe fd stays open for pre-exec failure reporting.
7. Invoke `execv`.

In the parent, `fluxd` closes child-side descriptors immediately and opens `pidfd_open(pid)` (sending `SIGKILL` and reaping if `pidfd_open` fails).

Process identity uses composite `(pid, starttime)` paired with `/proc/<pid>/exe`. When parsing `/proc/<pid>/stat`, `fluxd` MUST locate the **last** `)` character before reading the state and `starttime` fields, and MUST reject states `Z` and `X`. Child stdout and stderr are drained non-blockingly into `fluxd`'s log with a bounded output tail retained for diagnostics.

## Zero-Patch Trimmed Engine Build

Flux ships an unmodified upstream `SagerNet/sing-box` commit archive (`sing-box-<commit>.tar.gz`). **Zero Go source patches** are permitted.

Archive ingestion MUST verify `source_sha256` and `source_size` when pinned, reject `..` path traversal, require the exact `sing-box-<commit>/` root prefix, and confirm the presence of `Makefile`, `go.mod`, `go.sum`, `LICENSE`, `release/DEFAULT_BUILD_TAGS_OTHERS`, and `release/LDFLAGS`.

Go compilation MUST run with `GOTOOLCHAIN=local` and `-mod=readonly -trimpath -buildvcs=false`. Build tags follow a default-deny policy evaluated against upstream `release/DEFAULT_BUILD_TAGS_OTHERS`:

| Category | Tags | Rule |
| --- | --- | --- |
| `REQUIRED_TAGS` | `with_quic`, `with_wireguard`, `with_utls`, `with_clash_api` | MUST be present upstream; missing tag is a hard build error. |
| `CONDITIONAL_TAGS` | `with_gvisor`, `badlinkname`, `tfogo_checklinkname0` | Included if and only if present upstream (`with_gvisor` covers userspace WireGuard `system: false` on 1.14.x and drops automatically on 1.15.0+). |
| All other tags | Any other upstream or custom tag | MUST be excluded. |

Base `-ldflags` MUST concatenate verbatim `release/LDFLAGS` with `-X 'github.com/sagernet/sing-box/constant.Version=<version>' -s -w -buildid=`.

| Target | Key Build Environment / Flags |
| --- | --- |
| Android (`bin/sing-box`) | `CGO_ENABLED=1`, `GOOS=android`, `GOARCH=arm64`, `GOARM64=v8.0`, `CC=aarch64-linux-android31-clang` (API 31) |
| Android `-extldflags` | `'-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--pack-dyn-relocs=relr -Wl,--build-id=none'` |
| Host verification binary | `CGO_ENABLED=0`, exact same build-tag set and base `-ldflags` |

Every packaged build MUST pass six verification gates:

1. **ELF and page alignment:** `bin/sing-box` is ELF64 `aarch64` (`e_machine == 183`) and every `PT_LOAD` segment supports `0x4000` (16 KiB) page-size alignment.
2. **Version and tags:** Host `sing-box version` prints the exact target version and exact order-independent `Tags:` set.
3. **Example and probe validation:** `cargo xtask engine-check` validates `module/sing-box.example.json` against the example contract below, accepts the effective JSON with zero `"deprecated"` occurrences (ASCII case-insensitive), and validates a synthetic `system: false` WireGuard probe when `with_wireguard` is present.
4. **Dual-build reproducibility:** Two builds using clean `GOCACHE` and clean Cargo target directories (rebuilding both `fluxd` and Android `sing-box`, sharing `GOMODCACHE` and one resolved source archive) MUST produce byte-identical ZIP archives.
5. **Build metadata:** `build-info.toml` MUST record `zero_patch = true`, `build_tags`, `upstream_default_tags`, `upstream_ldflags`, `android_extldflags`, `go_version`, `android_api = 31`, version and commit, `source_sha256`, `source_size`, binary digests, segment alignments, `max_page_size`, `version_output`, and tool versions.
6. **GPLv3 Corresponding Source:** `dist/sing-box-v<version>-source.tar.gz` MUST be emitted beside the module ZIP and MUST NOT be placed inside the ZIP.

`module/sing-box.example.json` MUST satisfy all of the following:

- Valid JSONC top-level object with no `inbounds` and no active `experimental.clash_api`.
- Non-empty `outbounds` array containing an official `direct` outbound.
- Every outbound group (`selector`, `urltest`, etc.) has a non-empty `outbounds` array whose members are strings referencing declared outbound tags.
- `route.rules` is an array beginning with a `sniff` action rule and containing a `hijack-dns` action rule.
- `route.rule_set` is an array whose remote URLs come directly from official upstream sources.
- Any FakeIP ranges are canonical CIDR strings that do not overlap any reserved or default direct prefix.

## Module Archive Allowlist and Thin Scripts

The module ZIP MUST contain strictly the following 16 entries in exact order and UNIX mode:

| # | Path | Mode | Notes |
| --- | --- | --- | --- |
| 1 | `module.prop` | `0644` | Generated at package time; MUST NOT exist in the git tree. |
| 2 | `skip_mount` | `0644` | Empty marker; no `system/` overlay. |
| 3 | `customize.sh` | `0755` | Install-time extractor and wrapper. |
| 4 | `service.sh` | `0755` | Shared late-start boot entry. |
| 5 | `uninstall.sh` | `0755` | Cleanup script on module removal. |
| 6 | `webroot/index.html` | `0644` | Sole regular file under `module/webroot/`. |
| 7 | `bin/fluxd` | `0755` | Stripped `aarch64` daemon binary. |
| 8 | `bin/sing-box` | `0755` | Zero-patch trimmed `aarch64` engine binary. |
| 9 | `etc/default-flux.toml` | `0644` | Transient install seed; MUST NOT remain in `$MODPATH/etc/`. |
| 10 | `etc/sing-box.example.json` | `0644` | Reference engine configuration. |
| 11 | `etc/update-subscription.sh` | `0644` | Optional standalone user-run script. |
| 12 | `build-info.toml` | `0644` | Reproducible build evidence. |
| 13 | `LICENSE` | `0644` | Flux-rs license. |
| 14 | `THIRD_PARTY_NOTICES.md` | `0644` | Third-party attributions. |
| 15 | `licenses/sing-box-LICENSE` | `0644` | Upstream `sing-box` license. |
| 16 | `licenses/DEPENDENCIES.md` | `0644` | Generated Rust dependency inventory. |

The archive MUST NOT include `action.sh`, `post-fs-data.sh`, `boot-completed.sh`, recovery `META-INF`, multi-file WebUI assets, APKs, SEPolicy files, multi-ABI directories, per-file hash manifests, `.o`/`.ko` objects, or source tarballs. Text entries use LF line endings, timestamps use `SOURCE_DATE_EPOCH` (default `0`), and compression uses pure-Rust `miniz_oxide` DEFLATE level `6` (falling back to `STORE` if not strictly smaller).

### Root-Manager Detection and Compatibility

All shell scripts use POSIX `sh` compatible with Standalone Mode `ash`, compute `MODDIR=${0%/*}`, and MUST NOT hardcode BusyBox paths. Root-manager detection MUST use positive environment markers and MUST NOT branch on `MAGISK_VER_CODE` (which KernelSU and APatch spoof for compatibility):

| Manager | Detection Marker | Recorded Mode | `service.sh` | Built-in WebUI |
| --- | --- | --- | --- | --- |
| KernelSU | `$KSU = "true"` | `KSU_RUNTIME_MODE` (`built-in`, `lkm`, `late-load`) | Yes (`post-fs-data.sh` skipped in `late-load`) | Yes |
| APatch | `$APATCH = "true"` | `n/a` | Yes | Yes |
| Magisk | Default fallback | `n/a` | Yes (no `boot-completed.sh`) | No (external launcher) |

### Script and Installer Contracts

- **`customize.sh`:** Sets `SKIPUNZIP=1` and `SKIPMOUNT=true`. Extracts and checks `module.prop` first, aborts unless `ARCH = "arm64"`, extracts and verifies every remaining payload entry is non-empty (and `skip_mount` exists), sets `0755` on `bin/*` and `service.sh`, extracts `etc/default-flux.toml` solely into transient `$MODPATH/.install-defaults`, invokes `fluxd install --root ... --defaults ...`, and deletes `.install-defaults`. On upgrades only, preserves an existing `disable` marker; fresh installs omit `disable` so `fluxd` watches passively in `unconfigured_idle` (see [control.md](control.md)). Atomically installs `/data/adb/service.d/flux-rs.sh` (`0:0 0755`) delegating to `$MODDIR/service.sh` (exiting cleanly if `remove` exists; removing itself if `$MODDIR` is absent). MUST NOT run any install-time BPF probe.
- **`service.sh`:** The sole boot stage common to all three managers. Exports `FLUX_ROOT_MANAGER`, `FLUX_ROOT_MANAGER_VERSION`, and `FLUX_ROOT_MANAGER_MODE`; ensures `/data/adb/flux-rs/run` exists (`0700`); appends (never truncates, because `service.sh` and `service.d/flux-rs.sh` may race on enabled boots) a boot header to `run/service.log` (`0:0 0600`); and executes `exec "$MODDIR/bin/fluxd" daemon >>"$LOG" 2>&1`.
- **`uninstall.sh`:** Removes `/data/adb/service.d/flux-rs.sh`, invokes `"$MODDIR/bin/fluxd" stop >/dev/null 2>&1 || true`, removes `/data/adb/flux-rs`, and exits `0`. It MUST NOT flush kernel rules or routes directly.
- **`fluxd install`:** MUST be strictly offline. Creates `0700` state-root directories (no `backups/`), stops any running supervisor and reactor and sweeps `RTPROT_FLUX = 202` state under lock, seeds `config/flux.toml` only when absent, never seeds `config/sing-box.json`, and preserves `disable`, `cache/`, `run/`, and existing user files.

## Versioning, Packaging, Freeze, and Release

`[workspace.package].version` in `Cargo.toml` is the single version source. `module.prop` is generated with `id=flux-rs`, `name=Flux-rs`, `author=Flux-rs contributors`, `updateJson=https://github.com/Chth1z/Flux-rs/releases/latest/download/update.json`, and a checked monotonic `versionCode` satisfying `major.minor.patch-rc.N < major.minor.patch`. Development artifact filenames include the git revision (plus `-dirty` when the working tree is dirty).

### Build and Release Automation

Build automation exposes seven `cargo xtask` subcommands:

| Command | Purpose |
| --- | --- |
| `cargo xtask ci` | Run workspace formatting, clippy (`-D warnings`), tests, and `cargo deny check`. |
| `cargo xtask engine-check` | Build host `sing-box` and validate `module/sing-box.example.json` plus WireGuard probe. |
| `cargo xtask doc-check` | Check relative markdown links, cited `cargo xtask` subcommands, and workflow SHA pins. |
| `cargo xtask package` | Build and assemble the deterministic 16-entry module ZIP and `build-info.toml`. |
| `cargo xtask verify-package` | Run all packaging gates, including dual clean-`GOCACHE` reproducibility. |
| `cargo xtask freeze` | Snapshot toolchain, dependency lockfile, actions, and engine commit into `dist/freeze/`. |
| `cargo xtask release` | Verify a release tag against `dist/freeze/` and emit all signed-release artifacts. |

### Freeze, Release, and Verification Scripts

- `cargo xtask freeze` writes `dist/freeze/` containing `manifest.toml`, `Cargo.lock`, `rustc-vv.txt`, `go-version`, `ndk-revision`, and `source-commit`. Every workflow `uses:` reference MUST pin a 40-character commit SHA.
- `cargo xtask release` requires `<TAG> == v<version>`, loads `dist/freeze/`, verifies the active Go version matches `[toolchain].go_version` and `[actions]` match workflow pins, installs `Cargo.lock`, requires a clean working tree, runs dual-build `verify-package` against the frozen source, and emits `dist/flux-rs-v<version>-arm64.zip`, `dist/sing-box-v<version>-source.tar.gz`, `dist/update.json`, and `dist/SHA256SUMS` (covering the ZIP, source tarball, and `update.json`).
- The release workflow invokes verification with `use_freeze: true` (setting `FLUX_USE_FREEZE=1`, so `engine-check` and `verify-package` resolve from `dist/freeze/` instead of upstream `/releases/latest`), `ndk_revision`, and `go_version`. Only the `publish` job holds `contents: write`. Releases require a signed annotated tag; `-rc.` versions publish with `--prerelease`.
- `tools/ci/setup-go.sh` and `tools/ci/setup-ndk.sh` provision Go and the Android NDK, checking local `PATH` and cache before contacting upstream download endpoints when pinned. `tools/ci/module-lifecycle-test.sh` verifies install, upgrade, uninstall, and `service.d` behavior; `tools/device/` holds on-device acceptance scripts and recorded results.
