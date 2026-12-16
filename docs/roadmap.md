# Flux-rs 路线图

> 当前工作区版本：`1.0.0-rc.7`（`versionCode` 10000007）。唯一数据面：**B1+ 加固路由准入**（策略路由 `FR_ACT_GOTO` `8990..=8996` → 加权双色 ORTC 表 `20260`/`20261` `throw`/`local`/`unreachable` 地板 → `flux0` TAP 锚 → `sk_lookup` → 零补丁裁剪官方 `sing-box`）。
>
> 已完成基线：全部 rc.7 纯软件合同已闭环（含 C15 持闭地板、C16 私网配置化与 `:53` 进引擎、C17 能力/引导门控 + 多用户范围减法 + 单文件 `flux.toml` + 动态 ELF 页对齐、无 Binder Private DNS ABX/XML 与 `VpnService` 诊断、SM-S9180 5.15.211 真机回归与托管 CI 5/5 全绿）。

## 1. 深度代码治理（Stage A–D，已全部完成）

基于 2026-12-16 全仓五视角只读深度体检，四阶段治理均已落地并通过 Windows 宿主门禁、WSL2 Linux 6.18 `clippy -D warnings` + `test` + root `netns` 数据面与真实守护进程套件、Android 交叉 `clippy`/`verify-package` 及独立只读复核，各自原子提交：

| 阶段 | 状态 | 核心目标 | 关键落地项 |
|---|---|---|---|
| **Stage A · 数据面、Netlink 与内核真相** | **已完成** | 消灭已实测复现的 Netlink 死锁、策略撤出黑洞与替代判断 | ① `netlink/wire.rs` 遇 `NLM_F_DUMP_INTR` 持续排空至 `NLMSG_DONE` 防 `Rtnl` 永久 `-EBUSY`，复用 `RequestSocket` 单一读缓冲消除 10k 路由抖动；② `dataplane.rs` 引入 `withdraw_pending` 直至观测内核确实清空再报 `Disabled/Direct`，清理粘滞 `reset_note`；③ `sync_with_cold_guard` 在 `address_dump`/`E2BIG` 失败时强制不挂 `RTN_LOCAL`；④ `SOCK_DESTROY` 补齐已连接 UDP（QUIC/HTTP3）、传递活跃状态掩码并做变更后清扫；⑤ 删除可被投毒的 `self.classes` 缓存，补齐 `wwan`/`seth_lte`，修复纯 IPv4 Wi-Fi 关捕获时无上行 IPv6 挂地板；⑥ 删除 `ProbeReady` 与全机 `SOCK_DIAG` 监听扫描，改为 `/proc/<pid>/fd` + `pidfd_getfd` + `getsockopt(IP_TRANSPARENT)` 直接核验并原子注册 `SOCKMAP` |
| **Stage B · 状态机大统一、事件循环与进程监督** | **已完成** | 消除三层状态分裂、100% CPU 死循环、订阅死锁与幽灵复活 | ① 撤销 `runtime::step` + 影子布尔 + 5 字段 `EngineSupervisor` 三层分裂，统一为水平触发 `DesiredState` 对账 + 代数 `EngineState`（拆 `engine_process.rs` / `engine_fsm.rs`），待激活订阅字节按所有权移入活跃事务；② 统一 `epoll` 事件掩码分发，修复 `ControlPool` 断连 100% CPU `EPOLLHUP` 死循环、续写过期截止与客户端 `MSG_TRUNC`；③ 修复 `watch.rs::drain()` 吞错与目录替换失明并删 `module_dir/config` 化石；④ 为 `supervisor` 加锁闭合进程树生命周期，消灭 `stop`/升级/卸载后退避幽灵复活；⑤ 停止 `Logger` 向 `service.log` 无限双写并修 unlinked inode 轮转，按 stat 缓存 `settings_global.xml`；⑥ 删除假 `tests/engine_lifecycle.rs` 阻塞副本，新增不设 `FLUX_TEST_SKIP_DATAPLANE` 的真实 `daemon_netns` 集成测试 |
| **Stage C · 24 小时真实体验、订阅安全与诊断** | **已完成** | 消灭开箱黑洞、首启死锁、明文降级与诊断自残 | ① 默认模板增加 `AUTO`（`urltest`）置顶 `PROXY` 并由 `route_target_only_blocks` 兜底 fail-closed；针对配置了远端 rule set 且 `sing-box.db` 尚未落盘的冷启动采用 30s `COLD_RULE_SET_READY_DEADLINE`（热启动维持 5s）；② 订阅解析与传输安全修复：`security=` 大小写规范化拒未知值防明文降级、`https_only(true)`、`ureq` `.limit(cap)` 非重试 `too_large`、单批墙钟上限、多块 PEM + ASN.1 DER TLV 用户 CA、国旗与原始名归类（尊重 `[nodes.groups]` 覆盖）与按行容错；③ 统一 `checks.rs` 与 `reactor.rs` 候选编译管线 `compile_engine_candidate`（保留失败时的 `source_warnings`），将临时配置迁入 `0700` `run/`；④ 合并 `bugreport.rs` 与 `xtask` ZIP 至 `flux_core::zip`，结构化脱敏 `status.json` + UTF-8 安全日志尾 + 补齐密文/JSON 键/IPv6 `::` 脱敏；⑤ `android.rs` 兼容国行 ROM `private_dns_default_mode="off"` 与多用户 `VpnService`；移除新装预写 `disable` 与首日认证门户缺包假告警；`webroot/index.html` 无 `clash_api` 时渲染只读状态卡片并修 IPv6 `[::1]` URL |
| **Stage D · 历史化石清零与 CI 接缝闭合** | **已完成** | 删尽历代残留负资产并锁进托管 CI | ① 删除 `tools/phase0/route-admit-prove.c`、`tether-forward-*.sh`、`tools/phase0/netns/`、`xtask/src/{sha256,elf,zip}.rs` 转发薄壳，净化 `freeze.rs` 去除本机 NDK/clang 路径泄漏，修复 `daemon_device.rs` 陈旧日志路径（`run/fluxd.log`）；② 在 `.github/workflows/verify.yml` 补齐 `daemon_netns` 真实集成测试与 Android `fluxd --all-targets` clippy 门禁；③ 全量宿主 + Linux 6.18 root `netns` + Android NDK 交叉 `clippy`/`verify-package` + `shellcheck` 验收 |

## 2. 深度硬化与基础架构优化（Waves 1–3 与 Phase 2）

在 Stage A–D 之后，围绕第一性原理红队审计与实测归因完成了三轮硬化（Waves 1–3）与 Phase 2 通用架构优化，均经独立对抗复核与多端门禁验证：

| 批次 | 状态 | 核心收益与关键落地项 |
|---|---|---|
| **Wave 1 · 数据面、Netlink 与描述符边界** | **已完成** | `EventSocket` 批写中途自排空防溢出丢事件（保留 `pending_foreign_event`）、`SOCK_DESTROY` 活跃态掩码与变更清扫、`dataplane/` 拆分为 `{mod,anchor,probe,steer}.rs`、3 步 `self_addr` 同步与 `replace_listeners` 失败回滚标记 |
| **Wave 2 · 状态机、控制面与监督进程硬化** | **已完成** | `SsidPaused` 先采纳有效策略再撤出且 `Disable` 关闭 `nl80211`（空闲零唤醒）；`ShutdownPhase::Draining` + `SHUTDOWN_INCOMPLETE_EXIT_CODE = 4` 防监督进程把超时停止误判崩溃重启；`engine_process` 修复闭 stdio `F_DUPFD_CLOEXEC`、原始 `SYS_setgroups` 与 `spawn_check` `pre_exec`；`control.rs` 保留 `SHUT_WR` 半关闭客户端与等待池配额防饥饿；`supervisor` 以 `execveat(AT_EMPTY_PATH)` + `/proc/self/exe` 回退抗原地升级并设 `prctl(PR_SET_NAME, "fluxd")`；`reactor.rs` 拆出 `converge.rs` 与 `status_view.rs` |
| **Wave 3 · 订阅安全与 $O(N)$ 脱敏** | **已完成** | 拒绝 HTML/Clash YAML/无认证远端 HTTP 并严防 VMess/HTTP/Trojan 明文降级；FakeIP 兼查旧式 `dns.fakeip` 与 host-bit 掩码；单遍 $O(N)$ `bugreport` 脱敏（含 Go JSON `\u0026` 与前缀粘连防漏）；$O(K \log K)$ 标签去重；C15 严防省略/空 `route.final` 滑落 `DIRECT`；WS `?ed=<N>`、gRPC `path=`、XML 深度与数字实体修复 |
| **Phase 2 / Wave A · 零分配数据面与最小前缀覆盖** | **已完成** | `cidr::aggregate_v4/v6` $O(N\log N)$ 精确最小前缀覆盖（50k 连续前缀收敛至 39 条内核路由）；排序 `Vec<Route>` 双指针归并 diff + 流式 Netlink dump + slab 批写 + `flux0` 启动回显过滤（50k 非邻接 no-op 分配 283,432 → 142、峰值堆 -65%、`VmHWM` -37%、消灭冷启动 2× 重跑）；`has_possible_withdrawal` 跳过扩容无撤出场景；BPF `sk_lookup` 内联 `::`/`::1`/`fe80::/10` 快通 |
| **Phase 2 / Wave B · 去 `url`/`icu4x`、11× 精修与确定性模糊测试** | **已完成** | 删除 `url` 与 25 个 `idna`/`icu4x` 传递依赖（arm64 stripped `fluxd` 减小 174.5 KiB，`.rodata` -104 KiB），拆分 `flux-core/src/subscription/{mod,uri,refine}.rs`（零依赖 RFC 3986 解析器 + 单遍零 NFA 地区匹配，5,000 节点精修提速 11.3×）；FakeIP 校验统一至 `flux-core::engine_config` 并按聚合前缀消除 `private_space_warning` 误报；拆分并零分配改造 `fluxd/src/bugreport/{mod,redact}.rs`（分配 -96%、提速 2.2×），以确定性步数界替代脆弱墙钟断言（§15.3）；新增 ABX/XML、订阅 URI/精修与脱敏金丝雀三套确定性模糊/性质测试 |
| **Phase 2 / Wave C · 缓存、状态机性质测试与真实引擎 `netns` E2E** | **已完成** | `PackagesCache` 按 stat 缓存 `packages.list`、`ready_deadline_for` 对齐官方默认 `cache.db`、1,000 组确定性事件交错状态机性质测试（捕获并修复 `reactor.rs` 撤出未完成时过早清 `ever_armed` 的隐性缺陷）、全量文档同步，以及零外网真实官方 `sing-box` Linux `netns` 7 场景端到端套件（`singbox_netns`，接入 `verify.yml` CI） |
| **SM-S9180 高强度真机压测与 Android 16 修复** | **已完成** | 在 `SM-S9180`（`5.15.211` / Android 16 / SELinux Enforcing）完成 30s 零唤醒、10k/20k CIDR（no-op 65/93 ms）、50 次 reload（22 ms 均值 / `ΔFD=0`）、512 路跨用户 `SOCK_DESTROY`（110 ms 全清）、C15 零泄漏风暴、ARM64 10 Gbps / +0.11 ms UDP A/B/C 压测、纯私网 v4 DNS、WPA3-SAE `[ssid]`、`execveat` 自愈、`bugreport` 0/7 泄漏与 Wi-Fi ↔ 双栈 5G 切换（765 ms / 1,731 ms）；现场捕获并修复 Android 14–16 `<namespaceHashes>` ABX 解析、高位继承 FD `SYS_close_range` 清理，实测确认 Android 16 休眠/禁用 UID 封禁边界，并在 `§2.2.1` 公开 TCP `TIME_WAIT` 0 字节 `ACK`/`RST` 边界 |
| **RC 历史包袱清理与接口收口** | **已完成** | 删除 pre-1.0 自我迁移层（`migration.rs`、`toml_edit`、`advanced.toml`、`flux_rs` 接管、`--legacy-config`）与 `SYS_setresuid` UID 冒用拉取（`proxy = "auto"`），收敛英文零隐藏键 `flux.toml`（`[network]`、`[nodes] subscriptions/list/refresh_interval/user_agent`、`[log] level`）；统一 `id=flux-rs`、`/data/adb/modules/flux-rs`、`cache/` 与 `run/service.log`（启动 64 KiB 截断 + 纳入 `bugreport`）、`/data/adb/service.d/flux-rs.sh` 薄启动器；激活提交后立即 `unlink` `run/sing-box.<gen>.json`（回滚重建），新增 `fluxd ui-url` 与 `fluxd check --dump`；统一英文 `module.prop` 状态语法，`xtask` 启用确定性 DEFLATE/STORE 压缩并生成 `update.json`（`-rc.` 自动标 `--prerelease`） |
| **Phase 1 · 架构精炼、零落盘密封配置与管理器交互加固** | **已完成** | ① 策略路由升级为 7 级 `FR_ACT_GOTO` 分发器（`8990..=8996`，每族 `R + 6` 条规则，较 `4R` 缩减 4×，严格先目标后跳转防 `FIB_RULE_UNRESOLVED`、兼容 Linux 6.12+ `FRA_DPORT_MASK = 0xffff` 并安全接管旧 `8999`/`9000`）与加权双色 ORTC 最小 FIB 覆盖（`::/127` 保留聚合、空 UID 或被排除族零路由、最长前缀优先写 / 最短前缀优先删）；② `flux_steer` 瘦身至单段版本无关 `107` 槽 / `16 B` 栈；③ 引擎生效配置改经 `memfd_create` + `F_ADD_SEALS`（`-c /proc/self/fd/3`）全程零落盘交付；④ `module.prop` 保留 `\n` 两行分隔、多用户去重 `AppSelectionSummary` 与 `[STOPPED]`/`[IDLE]`/`[PAUSED]`/`[STOPPING]` 精确语义；⑤ `webroot/index.html` 驻留原域渲染状态卡片并新增 `fluxd open-ui`（`am start`，杜绝 KSU 明文 HTTP 拒连与 `window.ksu` 暴露）；⑥ 控制协议升级 `Response.{network,nodes}`、标签枚举 `EngineStatus`、按代差值 `counter_hints`、5 跳 SSRF 重定向防护、独立 `withdraw_timer` + `3s` 防饿死上限，以及 `SHA256SUMS` 覆盖 `update.json` |
| **Phase 2 · 退役内置订阅与零补丁 16 KiB 裁剪引擎构建（P2）** | **进行中** | ① 移除内置订阅拉取/解析/模板填充管线（`flux-core/subscription/`、`fluxd/subscription.rs`、`ureq`/`rustls`/`ring`/`base64`/`regex-lite`、`[nodes]`、`Request::Subscribe`、`NodesStatus`、`cache/sources/`、`flux-empty-group`）；② `config/flux.toml` 收口为 5 张扁平表，`config/template.json` 更名为 `config/sing-box.json`（完整无 `inbounds` 的用户配置，新装不预写，缺失时未武装呈干净 `Inactive`/`Direct` 且 `last_error: None`，已武装删文件严格持闭）；③ ZIP 升级为 16 项白名单，附带 `etc/sing-box.example.json`（1.14 零弃用警告）与可选外部参考脚本 `etc/update-subscription.sh`；④ `xtask` 与 CI 改为从 SHA-256 校验的官方 `sing-box` `<commit>.tar.gz` **零 Go 源码补丁**裁剪构建（默认拒绝无关标签，API 31 + `-Wl,-z,max-page-size=16384,--pack-dyn-relocs=relr`，强制 16 KiB ELF 门禁与双干净 `GOCACHE` 可复现验证），`engine-check` 取代 `template-check` |

## 3. 正式 `1.0.0` 发布前剩余硬件与实网门（§20）

| 项目 | 现状 | 退出条件 |
|---|---|---|
| Stock GKI 内核真机（§20 第 15 条） | 五代 Stock GKI（5.15–6.18）defconfig 已核对全线满足；全部真机实测目前仅来自一台 SM-S9180 第三方 5.15 构建 | 在一台 Stock GKI 设备上跑通 `tools/phase0/device-suites.sh` |
| 三管理器 smoke（§20 第 10 条） | 仅 KernelSU 实测过新数据面 | Magisk 与 APatch 各一次安装/启停/`bpf(2)`/`pidfd_getfd` 实测 |
| 纯私网 v4 DNS & CLAT 实网（§20 第 12 条 / §3.4） | **纯私网 v4 Wi-Fi DNS（无 `fe80::` RDNSS）与双栈 5G 切换已在 SM-S9180 实测闭合**；CLAT 已由宿主单测覆盖 | 遇到纯 IPv6 + CLAT464 运营商网络时补测 |
| 候选冻结与签署（§13.5 / §20） | 未签署 | 所有者审核后提升至 `1.0.0`、`cargo xtask freeze`（锁定源码 `source_sha256`、`go-version`、NDK 与 `Cargo.lock`）、两次干净可复现打包并打签名 `v1.0.0` tag |

## 4. 外部重评触发器

- **Android 18（`27Q2`）`loopback_permission_enabled_map`**：`android17-qpr2-release/bpf/progs/netd.c:642-653, 806-807, 1023-1028` 已合入逻辑（Android 16 默认 `false`）。若未来正式启用拦截 SDK-`27Q2+` 或跨用户 `lo` 流量，将触发全部 `lo` TProxy 方案的数据面重评。
- **官方 `sing-box` 16 KiB ELF 与替代内核**：因官方 `1.14.9` / `1.15.0-beta.1` Android 产物仍为 `0x1000` 且携带 10 个未使用标签，Flux 已改为零补丁裁剪 CI 构建（§9.7）并强制 16 KiB `PT_LOAD` 门禁；`mihomo` 与 `oxi-proxy/clash-rs` 的上游重评触发器见 [`decisions.md`](decisions.md)。
