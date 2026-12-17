# Flux-rs 路线图

> 版本唯一真相源为根目录 [`Cargo.toml`](../Cargo.toml) 的 `[workspace.package].version`（模块 `version`、`versionCode` 与产物名均由其派生）。唯一数据面为 **B1+ 加固路由准入**（`FR_ACT_GOTO` `8990..=8996` → 双色 ORTC 表 `20260`/`20261` → `flux0` 锚 → `sk_lookup` → 零补丁裁剪 `sing-box`）。
>
> **已实现并已验证基线**：纯软件合同（[`spec/`](spec/)）已全部闭环——5 表 `flux.toml` + `sing-box.json`、密封 `memfd` 零落盘交付（含 `fluxd check`）、武装期 fail-closed 与冷启动引导门控（含 `SIGKILL` 重启孤儿地板接管）、多用户与 Android 13+ SDK Sandbox UID 范围减法、无 Binder Private DNS / `VpnService` 诊断、零补丁裁剪 16 KiB `sing-box` 可复现打包与宿主/Linux `netns` 回归。SM-S9180（第三方 `5.15.211` / `SELinux Enforcing` / KernelSU `3.3.2`）已在归档提交 `34b8338158ea`（裁剪 `sing-box 1.14.9`、`fluxd` `1,128,264 B` RELR 4/4 `0x4000`）的 5G 双栈 `rmnet_data0`（IPv4 + IPv6）下复测通过 `device-suites.sh`（`DEVICE_SUITES_OK`，覆盖实时 `5.15` `tcp4`/`udp4`/`tcp6`/`udp6` 捕获、正常路径 `fluxd stop` 零残留清扫与 `SIGKILL` 孤儿地板接管、`9,999` 连续 `/24` → `13` 条 `throw`、`10,000` 非邻接 `/24` `313 / 16 / 267 ms` 对比重构前 `452 / 30 / 362 ms`；见 [`tools/device/results/2026-12-17-sm-s9180-b1plus.txt`](../tools/device/results/2026-12-17-sm-s9180-b1plus.txt)），并保留历史微基准与切网快照 [`tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`](../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt)（`0aa6f3a`/`41e3aff`）；历轮决策与实测档案见 [`decisions.md`](decisions.md)。

## 1. 正式版发布前剩余硬件与实网门禁

| 门禁项 | 当前状态 | 退出条件 |
|---|---|---|
| **Stock GKI 内核真机** | **待验证**（五代 Stock GKI `5.15–6.18` defconfig 已核对全线满足；现行真机实测均来自 SM-S9180 第三方 `5.15` 构建） | 在至少一台原生 Stock GKI 设备上跑通 `tools/device/device-suites.sh`（`DEVICE_SUITES_OK`，验收矩阵见 [`spec/contract.md`](spec/contract.md)） |
| **三管理器真机 smoke** | **部分已验证**（KernelSU 已实测闭合；Magisk 与 APatch **待验证**） | 在 Magisk 与 APatch 真机环境各完成一次安装、启停、`bpf(2)` 与跨进程 `pidfd_getfd` 实测 |
| **纯私网 v4 DNS 与 CLAT464 实网** | **部分已验证**（纯私网 v4 Wi-Fi DNS 与双栈 5G 切换已在 SM-S9180 实测闭合；CLAT 已由宿主单测覆盖，纯 IPv6 + CLAT464 实网**待验证**） | 在纯 IPv6 + CLAT464（`v4-rmnet*`）蜂窝网络下完成一次实网回归 |
| **候选冻结与签名发布** | **待执行** | 审核通过后将 [`Cargo.toml`](../Cargo.toml) 提升至正式版，执行 `cargo xtask freeze`（在 `dist/freeze/` 写出 `manifest.toml`，配合仓库根已提交的 `/Cargo.lock` 锁定 `sing-box` `source_sha256`、`go_version`、NDK 与 GitHub Actions commit SHA），通过两次干净可复现打包并推送签名 `v<version>` Git tag（见 [`spec/engine.md`](spec/engine.md)） |

## 2. 外部重评触发器

Android 18（`27Q2`）`loopback_permission_enabled_map`、官方 `sing-box` 16 KiB Android 预编产物与标签演进，以及替代代理内核（`MetaCubeX/mihomo`、`oxi-proxy/clash-rs`）的定量重评前置条件，统一维护于唯一权威位置 [`decisions.md`（第 5 节「外部重评触发器」）](decisions.md)。在对应触发条件满足前维持现行架构不变。
