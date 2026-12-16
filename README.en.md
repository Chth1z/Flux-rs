[简体中文](README.md) | **English**

# Flux-rs

Seamlessly redirect your network Flux.

Flux-rs is a transparent per-app proxy module for rooted Android. You choose which apps use the proxy while all other apps, the system VPN, and LAN traffic keep Android's native routing. Turning the switch off removes all rules added by the module.

## Features

- **Per-App Routing**: Supports whitelist and blacklist modes across active users (primary, Work Profile, Private Space, Dual Apps), covering plaintext DNS queries (port 53) for selected apps.
- **Fail-Closed**: While active, traffic from selected apps goes through your configured proxy; during engine restarts or config errors, connections remain isolated and the module description shows the current state.
- **Address Transparency**: Preserves original source and destination addresses and ports, coexisting with Android's VPN slot and LAN traffic.
- **Separate Configs**: Configure policy in `flux.toml` by app, CIDR, Wi-Fi SSID, and network type; manage proxy routing and outbounds directly in `sing-box.json`, optionally using external subscription tools or the bundled `update-subscription.sh`.
- **Manager Integration**: Uses the built-in module switch in Magisk, KernelSU, or APatch, applying saved config changes immediately; includes a read-only status page and opens external Clash dashboards in the browser when `clash_api` is enabled.

## Technology

- `fluxd` is written in Rust and uses Linux policy routing with `sk_lookup` eBPF to direct selected apps' connections to transparent proxy listeners.
- The proxy engine is a trimmed build of official [sing-box](https://github.com/SagerNet/sing-box) source with zero patches.
- Transparent inbounds are injected in memory at startup and delivered to the engine via `memfd`.
- Network and config changes are handled through `rtnetlink`, `nl80211`, `inotify`, and `pidfd`, resetting existing connections when capture is withdrawn.

## Requirements

- Root manager: Magisk, KernelSU, or APatch
- Architecture: `arm64-v8a` (`aarch64`)
- Kernel: Linux 5.15+
- Page size: 4 KiB and 16 KiB

## Quick Start

1. Download `flux-rs-v<version>-arm64.zip` from [Releases](https://github.com/Chth1z/Flux-rs/releases) and flash it in your root manager.
2. Reboot once.
3. Save your `sing-box` configuration (routing and outbounds; inbounds are injected automatically) to `/data/adb/flux-rs/config/sing-box.json`, using `/data/adb/modules/flux-rs/etc/sing-box.example.json` as a starting point if needed.
4. Enable the module switch in your root manager and edit `/data/adb/flux-rs/config/flux.toml` as needed.

See the [User Guide](docs/guide/how-to.md) (Chinese) for detailed configuration and troubleshooting.

## License

Flux-rs is licensed under [GPL-3.0-only](LICENSE). The bundled `sing-box` binary is built with zero patches from official `GPL-3.0-or-later` source; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
