# Flux-rs 路线图

> 当前工作区版本：`1.0.0-rc.7`（`versionCode` 10000007）。唯一数据面：**B1+ 加固路由准入**（策略路由 `uidrange` + `ipproto` → 表 `20260`/`20261` `throw`/`local`/`unreachable` 地板 → `flux0` TAP 锚 → `sk_lookup` → 官方未修改 `sing-box`）。
>
> 已完成基线：全部 rc.7 纯软件合同已闭环（含 C15 持闭地板、C16 私网配置化与 `:53` 进引擎、C17 能力/引导门控 + 多用户范围减法 + 单文件 `flux.toml` + 动态 ELF 页对齐、无 Binder Private DNS ABX/XML 与 `VpnService` 诊断、SM-S9180 5.15.211 真机回归与托管 CI 5/5 全绿）。

## 1. 深度代码治理（Stage A–D，已全部完成）

基于 2026-12-16 全仓五视角只读深度体检，四阶段治理均已落地并通过 Windows 宿主门禁、WSL2 Linux 6.18 `clippy -D warnings` + `test` + root `netns` 数据面与真实守护进程套件、Android 交叉 `clippy`/`verify-package` 及独立只读复核，各自原子提交：

| 阶段 | 状态 | 核心目标 | 关键落地项 |
|---|---|---|---|
| **Stage A · 数据面、Netlink 与内核真相** | **已完成** | 消灭已实测复现的 Netlink 死锁、策略撤出黑洞与替代判断 | ① `netlink/wire.rs` 遇 `NLM_F_DUMP_INTR` 持续排空至 `NLMSG_DONE` 防 `Rtnl` 永久 `-EBUSY`，复用 `RequestSocket` 单一读缓冲消除 10k 路由抖动；② `dataplane.rs` 引入 `withdraw_pending` 直至观测内核确实清空再报 `Disabled/Direct`，清理粘滞 `reset_note`；③ `sync_with_cold_guard` 在 `address_dump`/`E2BIG` 失败时强制不挂 `RTN_LOCAL`；④ `SOCK_DESTROY` 补齐已连接 UDP（QUIC/HTTP3）、传递活跃状态掩码并做变更后清扫；⑤ 删除可被投毒的 `self.classes` 缓存，补齐 `wwan`/`seth_lte`，修复纯 IPv4 Wi-Fi 关捕获时无上行 IPv6 挂地板；⑥ 删除 `ProbeReady` 与全机 `SOCK_DIAG` 监听扫描，改为 `/proc/<pid>/fd` + `pidfd_getfd` + `getsockopt(IP_TRANSPARENT)` 直接核验并原子注册 `SOCKMAP` |
| **Stage B · 状态机大统一、事件循环与进程监督** | **已完成** | 消除三层状态分裂、100% CPU 死循环、订阅死锁与幽灵复活 | ① 撤销 `runtime::step` + 影子布尔 + 5 字段 `EngineSupervisor` 三层分裂，统一为水平触发 `DesiredState` 对账 + 代数 `EngineState`（拆 `engine_process.rs` / `engine_fsm.rs`），待激活订阅字节按所有权移入活跃事务；② 统一 `epoll` 事件掩码分发，修复 `ControlPool` 断连 100% CPU `EPOLLHUP` 死循环、续写过期截止与客户端 `MSG_TRUNC`；③ 修复 `watch.rs::drain()` 吞错与目录替换失明并删 `module_dir/config` 化石；④ 为 `supervisor` 加锁闭合进程树生命周期，消灭 `stop`/升级/卸载后退避幽灵复活；⑤ 停止 `Logger` 向 `service.log` 无限双写并修 unlinked inode 轮转，按 stat 缓存 `settings_global.xml`；⑥ 删除假 `tests/engine_lifecycle.rs` 阻塞副本，新增不设 `FLUX_TEST_SKIP_DATAPLANE` 的真实 `daemon_netns` 集成测试 |
| **Stage C · 24 小时真实体验、订阅安全与诊断** | **已完成** | 消灭开箱黑洞、首启死锁、明文降级与诊断自残 | ① 默认模板增加 `AUTO`（`urltest`）置顶 `PROXY` 并由 `route_target_only_blocks` 兜底 fail-closed；针对配置了远端 rule set 且 `sing-box.db` 尚未落盘的冷启动采用 30s `COLD_RULE_SET_READY_DEADLINE`（热启动维持 5s）；② 订阅解析与传输安全修复：`security=` 大小写规范化拒未知值防明文降级、`https_only(true)`、`ureq` `.limit(cap)` 非重试 `too_large`、单批墙钟上限、多块 PEM + ASN.1 DER TLV 用户 CA、国旗与原始名归类（尊重 `[nodes.groups]` 覆盖）与按行容错，并支持显式 opt-in `[nodes.fetch] proxy = "auto"`；③ 统一 `checks.rs` 与 `reactor.rs` 候选编译管线 `compile_engine_candidate`（保留失败时的 `source_warnings`），将临时配置迁入 `0700` `run/`；④ 合并 `bugreport.rs` 与 `xtask` ZIP 至 `flux_core::zip`，结构化脱敏 `status.json` + UTF-8 安全日志尾 + 补齐密文/JSON 键/IPv6 `::` 脱敏；⑤ `android.rs` 兼容国行 ROM `private_dns_default_mode="off"` 与多用户 `VpnService`；移除新装预写 `disable` 与首日认证门户缺包假告警；`webroot/index.html` 无 `clash_api` 时渲染只读状态卡片并修 IPv6 `[::1]` URL |
| **Stage D · 历史化石清零与 CI 接缝闭合** | **已完成** | 删尽历代残留负资产并锁进托管 CI | ① 删除 `tools/phase0/route-admit-prove.c`、`tether-forward-*.sh`、`tools/phase0/netns/`、`xtask/src/{sha256,elf,zip}.rs` 转发薄壳，净化 `freeze.rs` 去除本机 NDK/clang 路径泄漏，修复 `daemon_device.rs` 陈旧日志路径（`run/fluxd.log`）；② 在 `.github/workflows/verify.yml` 补齐 `daemon_netns` 真实集成测试与 Android `fluxd --all-targets` clippy 门禁；③ 全量宿主 + Linux 6.18 root `netns` + Android NDK 交叉 `clippy`/`verify-package` + `shellcheck` 验收 |

## 2. 正式 `1.0.0` 发布前剩余硬件与实网门（§20）

| 项目 | 现状 | 退出条件 |
|---|---|---|
| Stock GKI 内核真机（§20 第 15 条） | 五代 Stock GKI（5.15–6.18）defconfig 已核对全线满足；全部真机实测目前仅来自一台 SM-S9180 第三方 5.15 构建 | 在一台 Stock GKI 设备上跑通 `tools/phase0/device-suites.sh` |
| 三管理器 smoke（§20 第 10 条） | 仅 KernelSU 实测过新数据面 | Magisk 与 APatch 各一次安装/启停/`bpf(2)`/`pidfd_getfd` 实测 |
| 纯私网 v4 DNS & CLAT 实网（§20 第 12 条 / §3.4） | 5.15 已测公网 DNS 与表 `20261` 私网 UDP `:53` 捕获；CLAT 已由宿主单测覆盖 | 遇到无 `fe80::` RDNSS 的纯私网 v4 Wi-Fi 与 CLAT 运营商网络时补测 |
| 候选冻结与签署（§13.5 / §20） | 未签署 | 所有者审核后提升至 `1.0.0`、`cargo xtask freeze`、两次干净可复现打包并打签名 `v1.0.0` tag |

## 3. 外部重评触发器

- **Android 18（`27Q2`）`loopback_permission_enabled_map`**：`android17-qpr2-release/bpf/progs/netd.c:642-653, 806-807, 1023-1028` 已合入逻辑（Android 16 默认 `false`）。若未来正式启用拦截 SDK-`27Q2+` 或跨用户 `lo` 流量，将触发全部 `lo` TProxy 方案的数据面重评。
- **官方 `sing-box` 16 KiB ELF**：已通过 `flux_core::elf` 动态校验 `PT_LOAD` 页对齐与同余；一旦上游官方发布满足 16 KiB，Flux 自动生效无需改代码。
