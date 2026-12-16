[简体中文](README.md) | **English**

# Flux-rs

Seamlessly redirect your network Flux.

Flux-rs is a transparent per-app proxy module for rooted Android. Traffic splitting happens inside the Linux kernel: selected apps and their plaintext DNS go through policy routing to a bundled [sing-box](https://github.com/SagerNet/sing-box), while unselected apps and direct prefixes stay on Android's native network with the system VPN slot left free.

Once active, selected apps always follow your configuration. During an engine restart or unexpected exit, kernel routes keep them isolated until recovery; turning the switch off removes every rule on the spot.

## Features

- **Per-App Proxy**: Whitelist and blacklist modes across active users (primary, Work Profile, Private Space, Dual Apps, plus mirrored Android 13+ SDK Sandbox UIDs), including plaintext DNS queries (port 53) for selected apps.
- **True Direct & VPN Coexistence**: Unselected apps, listed prefixes, and default private LAN ranges go straight through Android's native network, coexisting with corporate VPNs (the default empty blacklist captures all apps, so exclude your VPN app when running one alongside Flux-rs).
- **Fail-Closed Isolation**: While active, selected apps stay isolated across engine restarts, config errors, or daemon exits, with live status shown in the root manager's module description.
- **Two Clean Configs**: `flux.toml` controls apps, CIDR ranges, Wi-Fi SSIDs, and network type (Wi-Fi / cellular); `sing-box.json` holds your own `sing-box` routing and outbounds, paired with external subscription tools or the bundled `update-subscription.sh`.
- **Native Manager Integration**: Toggle directly with Magisk, KernelSU, or APatch's built-in module switch; includes a read-only status page on managers with WebUI support (KernelSU / APatch; Magisk has no built-in WebUI) and opens external Clash dashboards in the browser when `clash_api` is enabled.

## How It Works

- **Kernel-Level Splitting**: Splitting happens at route-lookup time directly in kernel routing tables (`[cidr]` lists are compressed with ORTC), with zero per-packet overhead for established flows. Selected traffic is handed to `sing-box` transparent listeners via `sk_lookup` eBPF with original addresses and ports intact.
- **Kernel-Owned Isolation & Cleanup**: Capture routes attach to an ephemeral `flux0` device that lives only while `fluxd` runs, layered over an `unreachable` floor route. Even if `fluxd` is killed, the kernel immediately reclaims `flux0` and drops selected apps onto the floor while unselected apps stay online. Every rule and route carries Flux's own tag so teardown removes only its own objects.
- **In-Memory Config & Serial Reload**: For both validation and launch, transparent inbounds are injected in memory and passed to `sing-box` through a read-only `memfd`, leaving credentials solely in your original config file. Because `cache/sing-box.db` (`bbolt`) holds an exclusive file lock, reloads stop the old engine before starting the new one (never running two engines concurrently): routes and floors stay in place, selected traffic is briefly `held` during the swap, `SOCKMAP` updates once new listeners are verified, an abnormal exit within 3 s of commit triggers a one-shot rollback to the previous valid config, and leaving connections are reset on withdrawal.
- **Lean & Event-Driven**: The `fluxd` daemon is written in Rust, calls stock Linux kernel interfaces directly, and wakes only on kernel events. The bundled `sing-box` is compiled from unmodified official source with only the tags needed for transparent proxying.

## Requirements

- Magisk, KernelSU, or APatch
- `arm64-v8a` (`aarch64`)
- Linux 5.15+

## Usage

1. Download `flux-rs-v<version>-arm64.zip` from [Releases](https://github.com/Chth1z/Flux-rs/releases), flash it in your root manager, and reboot once (stays idle and direct until a config is placed).
2. Stage your `sing-box` configuration (routing and outbounds; inbounds are injected automatically) at `/data/adb/flux-rs/config/sing-box.json.draft` (mode `0600`), replace any placeholder node, and then `mv` it atomically to `sing-box.json` (starting from `/data/adb/modules/flux-rs/etc/sing-box.example.json` if needed, so the module does not arm against a placeholder node mid-edit).
3. The module switch is **already enabled** after a fresh install; once `sing-box.json` is moved into place it validates and activates automatically. Adjust `/data/adb/flux-rs/config/flux.toml` as needed.

**Both module toggles and saved config edits take effect immediately.** See the [User Guide](docs/guide/how-to.md) (Chinese) for full examples and troubleshooting, and the [Documentation Index](docs/README.md) (Chinese) for philosophy, specs, and contributor guides.

## License

Flux-rs is licensed under [GPL-3.0-only](LICENSE). The bundled `sing-box` is built with zero patches from official `GPL-3.0-or-later` source; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
