**简体中文** | [English](README.en.md)

# Flux-rs

Seamlessly redirect your network Flux.

Flux-rs 是一个面向已 root Android 的透明分应用代理模块。由你指定需要代理的应用，其余应用、系统 VPN 与局域网流量保持 Android 原有路由；开关关闭后移除自身全部规则。

## 功能

- **分应用代理**：支持白名单与黑名单，覆盖主用户、工作资料、私密空间与双开等活跃用户，并接管选中应用的明文 DNS 查询（端口 53）。
- **持闭保护**：策略生效期间，选中应用的流量经由指定代理转发；引擎重启或配置失效时保持隔离，并在管理器模块描述中显示当前状态。
- **地址透明**：保留连接的原始地址与端口，与系统 VPN 槽位及局域网共存。
- **独立配置**：在 `flux.toml` 中按应用、网段、Wi-Fi 名称与网络类型设置策略；代理路由与节点配置直接写在 `sing-box.json` 中，可配合外部订阅工具或模块附带的 `update-subscription.sh` 维护。
- **管理器集成**：使用 Magisk、KernelSU 或 APatch 自带的模块开关启停，保存配置后即时生效；提供只读状态页，启用 `clash_api` 时可在外部浏览器打开控制面板。

## 技术

- 守护进程 `fluxd` 使用 Rust 编写，基于 Linux 策略路由与 `sk_lookup` eBPF 将选中应用的连接导向透明代理监听。
- 代理引擎基于官方 [sing-box](https://github.com/SagerNet/sing-box) 源码零补丁裁剪编译。
- 启动时在内存中注入透明入站，通过 `memfd` 交付给引擎。
- 通过 `rtnetlink`、`nl80211`、`inotify` 与 `pidfd` 响应网络和配置变化，规则撤出时重置既有连接。

## 环境要求

- Root 管理器：Magisk、KernelSU 或 APatch
- 架构：`arm64-v8a`（`aarch64`）
- 内核：Linux 5.15 及以上
- 页大小：4 KiB 与 16 KiB

## 快速开始

1. 从 [Releases](https://github.com/Chth1z/Flux-rs/releases) 下载 `flux-rs-v<version>-arm64.zip`，在管理器中刷入。
2. 重启一次手机。
3. 将 `sing-box` 配置（包含路由与出站节点，入站由模块自动注入）保存为 `/data/adb/flux-rs/config/sing-box.json`，可参考 `/data/adb/modules/flux-rs/etc/sing-box.example.json`。
4. 在管理器中打开模块开关，按需编辑 `/data/adb/flux-rs/config/flux.toml`。

详细配置与排查见 [使用指南](docs/guide/how-to.md)。

## 许可证

Flux-rs 采用 [GPL-3.0-only](LICENSE) 许可协议。附带的 `sing-box` 二进制基于官方 `GPL-3.0-or-later` 源码零补丁裁剪编译，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
