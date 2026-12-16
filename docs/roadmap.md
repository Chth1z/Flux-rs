# Flux-rs 路线图

> 当前工作区版本：`1.0.0-rc.7`（`versionCode` 10000007）。唯一数据面：**B1+ 加固路由准入**（策略路由 `FR_ACT_GOTO` `8990..=8996` → 加权双色 ORTC 表 `20260`/`20261` `throw`/`local`/`unreachable` 地板 → `flux0` TAP 锚 → `sk_lookup` → 零补丁裁剪官方 `sing-box`）。
>
> 已完成基线：全部 `1.0.0-rc.7` 纯软件合同已闭环（5 表 `config/flux.toml` + `config/sing-box.json`、密封 `memfd` 零落盘配置、生效期持闭地板、能力/未配置引导门控、多用户 UID 范围减法、无 Binder Private DNS ABX/XML 与 `VpnService` 诊断、零补丁裁剪 16 KiB `sing-box` 可复现打包、SM-S9180 `5.15.211` 真机回归与托管 CI 全绿）。历轮架构演进与平台实测档案见 [`decisions.md`](decisions.md) 与 Git 历史。

## 1. 正式 `1.0.0` 发布前剩余硬件与实网门

| 项目 | 现状 | 退出条件 |
|---|---|---|
| Stock GKI 内核真机 | 五代 Stock GKI（5.15–6.18）defconfig 已核对全线满足；全部真机实测目前仅来自一台 SM-S9180 第三方 5.15 构建 | 在一台 Stock GKI 设备上跑通 `tools/device/device-suites.sh`（验收矩阵见 [`spec/contract.md`](spec/contract.md)） |
| 三管理器 smoke | 仅 KernelSU 实测过现行数据面 | Magisk 与 APatch 各一次安装/启停/`bpf(2)`/`pidfd_getfd` 实测 |
| 纯私网 v4 DNS & CLAT 实网 | **纯私网 v4 Wi-Fi DNS（无 `fe80::` RDNSS）与双栈 5G 切换已在 SM-S9180 实测闭合**；CLAT 已由宿主单测覆盖 | 遇到纯 IPv6 + CLAT464 运营商网络时补测 |
| 候选冻结与签署 | 未签署 | 所有者审核后提升至 `1.0.0`、`cargo xtask freeze`（锁定源码 `source_sha256`、`go-version`、NDK、GitHub Actions SHA 与 `Cargo.lock`）、两次干净可复现打包并打签名 `v1.0.0` tag（见 [`spec/engine.md`](spec/engine.md)） |

## 2. 外部重评触发器

- **Android 18（`27Q2`）`loopback_permission_enabled_map`**：`android17-qpr2-release/bpf/progs/netd.c:642-653, 806-807, 1023-1028` 已合入逻辑（Android 16 实测默认 `false`）。若未来正式启用拦截 SDK-`27Q2+` 或跨用户 `lo` 流量，将触发全部 `lo` TProxy 方案的数据面重评（见 [`spec/contract.md`](spec/contract.md)）。
- **官方 `sing-box` 16 KiB ELF 与替代代理内核**：因官方 `1.14.9` / `1.15.0-beta.1` Android 产物仍为 `0x1000` 且携带 10 个未使用标签，Flux 已改为零补丁裁剪 CI 构建（[`spec/engine.md`](spec/engine.md)）并强制 16 KiB `PT_LOAD` 门禁；`mihomo` 与 `oxi-proxy/clash-rs` 的上游重评触发器见 [`decisions.md`](decisions.md)。
