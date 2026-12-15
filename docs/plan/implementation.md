# 第 17 部分：实施阶段

> 原 `../spec/blueprint.md` 第 17 部分。**章节编号未变**：本文里的 §17.x 就是全仓库引用的那个 §17.x（见 AUTH-1.1）。
>
> 谁读这份：要动手写代码、核对发布进度的人。现行合同只有 `../spec/blueprint.md` 及其指向的交互、失败规格；`history/blueprint-0.9.*.md` 是冻结记录。本文只管**当前进度、顺序、边界与验收**，不得反向创造产品要求。

---

## 17.0 当前实施状态（2026-12-15）

**数据面是「B1+ 加固路由准入」，工作区版本 `1.0.0-rc.7`。** 选中 App 的流由内核自己的策略路由判给本机（按活跃 Android 用户范围减法生成的 `uidrange` + `ipproto` 规则 → 表 20260/20261 里的 `throw` / `local`，每条 `local` 下面垫一条 `unreachable`），经 loopback 原样交付，一段 `sk_lookup` 程序把它交给官方未修改 sing-box 的四个监听 socket。没有内核模块、没有 netfilter 钩子、没有 TC。合同是 `spec/blueprint.md` §2、§6–§8、§10.5、§26。

**2026-12-15 终极方案定稿（C17，§0.6.88）：** 经多代理对抗评审、AOSP 五代 GKI（5.15–6.18）源码核对与 WSL2 6.18 网络命名空间实测，冻结 **B1+（加固路由准入）** 为唯一技术主干，所有者批准并落地 1A–6A 全部决定：① **1A** 冷启动能力/引导门控 fail-loud 直连 + 武装后严格启动/运行期 C15；② **2A** 出厂 `[apps]` 默认排除两个认证门户包 + 黑/白名单缺失包非对称语义；③ **3A** 保持出厂 `[cidr]` 四段私网直连（`:53` 仍进引擎）；④ **4A** 合并 `advanced.toml` 入 `flux.toml`（仅 2 份配置）+ 跨全部活跃 Android 用户（`/data/user_de/`）范围减法；⑤ **5A** 永久移除 `[capture] hotspot`（AOSP IPv6 tether offload 边界）；⑥ **6A** `flux_core::elf` 动态校验 `PT_LOAD` 页对齐与同余（保持官方引擎不变）。另完成三步 `self_addr` 同步、`unshare(CLONE_NEWNET)` + `fork()` 跨进程 `pidfd_getfd` 隔离探针、`reactor.rs` 拆出 `epoll.rs`/`ssid.rs`、空地区组修剪或回落 `flux-empty-group`（`block`，绝不 `DIRECT`），以及默认模板切换官方 SagerNet `.srs` 规则集。

来路：rc.4（2026-09-18，C13）把捕获点从 TC + veth 换成 `LOCAL_OUT` `.ko`；rc.5、rc.6 在那条路上完善。2026-10-01 复核发现那个 `.ko` 需要八个不在 android13-5.15 KMI 清单里的符号，数据面整体替换为路由准入（C14，§0.6.74–§0.6.75），并在 2026-10-02 确立 C15/C16（§0.6.84–§0.6.86）、2026-12-15 确立 C17（§0.6.88）。还剩什么见 `docs/plan/rc7.md`。不实现热点代理、TCX、WebUI、默认控制面、校园网自动旁路，不把 iptables TPROXY 当第二条路径。

| 范围 | 当前状态 | 主要证据 |
|---|---|---|
| Phase 0–8 | 已完成 | 见下方历史阶段；本树 Phase 4–6 见 §0.6.27；WSL Phase 8 与 SM-S9180 KernelSU 开发 ZIP 升级见 §0.6.29，不替代签名候选的 §20 |
| 1.0.0-rc.1 | 已并入 `main` | `0df947e`；产物记录 §0.6.17 |
| rc.2 主题 1：§26 纯函数 | 已落地 | `crates/flux-core/src/runtime.rs`；`cargo test -p flux-core` |
| rc.2 主题 2：ingress 快路径 | 已落地；5.15.211 Phase 4 加载通过 | `bpf/flux.bpf.c` `flx_in` I1b；ABI 未 bump；见 §0.6.19 |
| rc.2 主题 3：attach 模块 | 已落地 | `crates/fluxd/src/dataplane/attachment.rs`；MAP_SPECS 生成 C 占位 |
| 1.0.0-rc.3 | 已命名工作区版本 | 批 0–7 见 `docs/history/rc3.md`；设备 Phase 4–6 见 §0.6.27 |
| 1.0.0-rc.4 | 批 0–6b 通过并在 SM-S9180 全日用安装；批 7 工作区命名未做 | `docs/history/rc4.md`；§0.6.32–0.6.49。S6 为本机 dst 投递。日用路径已切到唯一 LOCAL_OUT（§0.6.48） |
| 1.0.0-rc.5 | 批 0–7 落地。工作区版本 `1.0.0-rc.5`（`versionCode` 10000005）。合同已折 LOCAL_OUT（§0.6.54）；`miss_*` 分计数（§0.6.55）；TX→RX 目录与 `[interfaces]` 非捕获门（§0.6.56）；设备套件在 SM-S9180 对准唯一数据面（§0.6.57）；产品不再嵌入 BPF 分类器（§0.6.58）；命名 §0.6.59 | `docs/history/rc5.md` |
| 1.0.0-rc.6 | 批 0–6 落地。工作区版本 `1.0.0-rc.6`（`versionCode` 10000006）。GOV-1.2 已锁；观察收口（§0.6.62）；拆 attachment（§0.6.63）；删 `[interfaces]`（§0.6.64）；`bpf/` leftover（§0.6.65）；命名与 clippy（§0.6.66）；命名 §0.6.67。SM-S9180 `PHASE_SUITES_OK` 且日用 Active（§0.6.68） | `docs/history/rc6.md` |
| 1.0.0-rc.7 | **B1+ 加固路由准入与 C15/C16/C17 全部代码、文档、5.15 真机回归与托管 CI 已落地，工作区版本 `1.0.0-rc.7`（`versionCode` 10000007）。** Windows、WSL2（6.18 netns）与 SM-S9180（5.15.211 / SELinux Enforcing）`device-suites.sh`（`DEVICE_SUITES_OK`）+ `fluxd install` 实机升级 + `switch/hold/orphan/watches/idle 60` + 多用户（0, 95）全部通过 | `docs/plan/rc7.md`；§0.6.69–§0.6.89；`tools/phase0/results/2026-12-16-sm-s9180-b1plus-c17.txt` |
| 发布剩余 | **尚未具备正式发布结论** | §20 验收见 §17.0.3；rc.7 剩余项见 `docs/plan/rc7.md` 第 3 节 |
| rc.3 主题 | 批 0–7 已落地（合同、TrustedSnapshot、开关三态、WatchSet、ProbeReady、PolicyEpoch 双 bank、Planner Commands、EngineSpec cwd、CLI 退出码、订阅批次预算、typed map、l3_end 解析、fragment 计数名、freeze 清单、诊断 canary）；批 8 可选、未做 | `docs/history/rc3.md` |

### 17.0.1 设计哲学返工清单

rc.2 按 PHIL-1/2/4 与蓝图 §5：不为单一实现预建 trait；非法生命周期组合不可构造；`module.prop` 与 JSON `state` 共用 `CommittedView`；世代只有 `next` + `committed` 一个所有者。完成项归档，不把历史删除线当作当前待办。

### 17.0.2 现行合同与当前实现的差距

合同是目标；下面每一行是合同已经写了、实现还没做到，或者仍待实机/托管环境验证的发布门。**这张表空了才能发布**（§20 第 14 条）。

| 条款 | 合同说什么 | 现状 | 归属 |
|---|---|---|---|
| §1.3.3 ①、§24.3 | 系统 Private DNS 不是 `off` 时 `status` 警告 | 未实现：代码里没有读取 `private_dns_mode` | 实现者；注意不得走 binder（§29.2 同源） |
| §24.3 `BIND_VPN_SERVICE` 警告 | 选中 VPN provider 时尽力警告 | 未实现（D8 之后一直如此） | 实现者，best-effort |
| §1.3.3、§8.3、§20 第 12 条 | 选中应用的名字查询不看名单，一律进引擎 | 5.15 真机实测通过 `plane` 绕过前缀 `:53` 捕获与私网 UDP `:53` 导向（§0.6.89）；无 `fe80::` RDNSS 的纯私网 v4 Wi-Fi 经系统解析器复测待遇到对应路由器补齐 | 遇到纯私网 v4 解析器 Wi-Fi 时补测 |
| §20 第 15 条 | stock GKI 内核上的实测 | 没有这样的设备；全部实测来自一台第三方 5.15 构建 | `plan/rc7.md` 批 B |
| §12.8、§20 第 10 条 | Magisk 与 APatch 下的实测 | 只测过 KernelSU | `plan/rc7.md` 批 C |
| §3.4 CLAT | IPv4 上行是 `v4-*` 时按基础接口归类 | 宿主测试覆盖；测试机运营商是原生双栈，未在 CLAT 网络上实测 | 遇到这样的网络时测 |

校园网仍只有现象记录，没有现场根因，不写进本版合同。

### 17.0.3 1.0.0 候选审核与发布验收

**签署放在远端 CI 与设备 §20 之后。** 取舍标准不变：优先消除重复真相和无效状态。远端 CI、候选 ZIP 真机 §20、三管理器 smoke 仍是发布门。WSL 本地通过不等于远端 CI；旧设备记录不等于这个候选已通过；**rc.6 及以前的设备记录描述的是已删除的数据面，对本候选不构成证据**。rc.3 的控制面加深保留。

| §20 条目 | 当前结论 | 发布前剩余动作 |
|---|---|---|
| 1、6：真实引擎原目的地址 | `plane` 双栈 TCP/UDP 原目的与源地址通过；`daemon_device` 用官方引擎按包名归属通过（SM-S9180，§0.6.82） | 对签署候选 ZIP 重跑 |
| 2：仓库结构 | 三个 crate；构建里没有 C，没有 `.ko`、`.o`；§26、`ArmGate`、`elf`、准入规划与导向程序都在 flux-core；`fluxd` 已拆出 `epoll`/`ssid` | 审核本次模块调整 |
| 3：官方引擎来源 | 沿用上游最新稳定发布解析路径（2026-12 实测 `sing-box 1.14.9`） | 正式版本按同一路径重新解析并冻结 |
| 4：页大小 | 运行期用 `flux_core::elf` 动态校验 `bin/sing-box` 的 `PT_LOAD` 对齐与同余；冷启动不兼容直连报错（C17） | 正式发布说明由所有者审核 |
| 5：未选 UID 的代价 | 每条规则每次路由查找 5.4–7.4 ns，每包为零（SM-S9180 实测，§14.1）；黑名单范围减法典型仅 4–32 条规则/族 | 候选真机短时 sanity check |
| 7：没有任何故障放走选中的流 | **已实测（netns 6.18 + SM-S9180 5.15.211，§0.6.89）：** 武装后引擎不在时保持 `held`、`SK_DROP` 隔离旁观者、在途连接由下一代接住；daemon 被杀后 `RTN_UNREACHABLE` 地板在双栈生效，1000 ms 内监督恢复 | 对签署候选 ZIP 复验 |
| 8：系统共存 | 不碰 netd 的规则、fwmark、sysctl；自己的对象只有带标记的规则与路由、锚、导向程序 | 候选设备前后枚举 diff |
| 9：卸载与残留 | `stop` 与 `disable` 后内核零对象（SM-S9180 `switch` 实测，§0.6.89）；无 daemon 时 `stop` / `disable` 自己清掉地板（5.15 `plane` 实测） | 候选卸载并重启后的残留检查 |
| 10：三个管理器 | 只在 KernelSU 上跑过新数据面 | Magisk、APatch 各一次 smoke |
| 11：可复现打包 | 15 项清单 `verify-package` 在本机 WSL 与托管 CI 均双构建字节一致通过 | 冻结清单后再跑两次干净打包 |
| 12：DNS 精度 | 5.15 真机实测公网解析器捕获、`plane` 绕过前缀 `:53` 捕获、私网 UDP `:53` 导向表 `20261` 及 `fe80::` 链路本地 RDNSS 边界（§0.6.89） | 纯私网 v4 解析器 Wi-Fi（无 `fe80::`）经系统解析器复验 |
| 13：用户边界说明 | 已同步 C17 与诚实边界（`SO_BINDTODEVICE`、Android 18 `27Q2` 观察点） | 所有者审核对外表述 |
| 14：实现差距 | §17.0.2 的表非空 | 逐行清掉或由所有者改合同 |
| 15：stock 内核 | 未测 | 一台 stock GKI 设备上跑两个设备套件 |

审核通过后的顺序：

1. 授权在测试设备安装候选，补齐上表设备证据。本树已在 SM-S9180 跑过两个设备套件（§0.6.82）；候选 ZIP 仍要重跑 §20（§15.1）。
2. 在 workspace manifest 提升到 `1.0.0`，更新经审核的发布说明；不增加依赖版本锁。
3. 在最终提交上跑适用门禁和两次干净打包。
4. 由所有者确定推送、签名 tag 和正式发布时机。

设备授权依据 GOV-1.2。

---

### 17.0.4 rc.2 实施顺序

每一批同步对应条款、代码和必要的指南；每批通过 AGENTS.md 的宿主检查后提交。Linux/Android 相关改动另跑 §15.1。不实现 TCX。

| 顺序 | 实施范围 | 合同位置 | 必须证明的行为 |
|---|---|---|---|
| 1 | 合同更正：§5 模块树、§7.4 故障分类、§14.1 `uid_stats`、§12.5.1 插入点、D23 导出半句 | 蓝图、§0.6.18、本文 | 文档与代码一致；doc-check 绿 |
| 2 | `flux-core::runtime`：Phase / Stimulus / step / CommittedView / Generations | §26、§10.1 | `cargo test -p flux-core` 覆盖 §26 表；capture-side drift 不得 `PublishInactive` |
| 3 | reactor 降为适配器；换代事务、控制会话、订阅调度、世代各归所有者 | §9.4、§10.2、§26 | 用户可见 `module.prop` 词表不变；删除带 sleep 的换代旁路 |
| 4 | clsact attach 模块；MapSet 为 maps 所有者；MAP_SPECS 生成 C 占位 | §12.5.1、§8.5 | 无 `trait Attach`；身份删除仍从内核 dump 证明 |
| 5 | `flx_in` 已建立/分片快路径；Decision CREATE 不变量 | §7.5、§14.1 | 非裸 SYN 不 assign；ABI 不 bump |
| 6 | 工作区版本 `1.0.0-rc.2` | §13.4 | 已改；正式 1.0.0 仍等远端 CI 与 §20 |

PHIL-10：机制参数仍内部生成；不新增周期探测；世代只有一处可写；删除仍靠身份。

---

## 17.1 这份计划的读法

**每个阶段的退出条件都必须由该阶段自己满足。** 这不是废话——旧版 §17 的阶段 0 写着"退出条件：§16 全部关键 seam 通过"，而 §16 里的 Q5 / Q7 / Q8 只能由阶段 5–7 产出的代码来测。那是个循环依赖，照着做会在第一天就卡住。§17.2 是它的修复。

**九条对每个阶段都成立的规则：**

1. **阶段结束时仓库必须可 build、§15.1 对当前平台适用的测试全绿、Linux CI 全绿。** 不允许"下个阶段再修"的破窗。
2. **不为下一阶段预建抽象。** 这条是旧审计"24+ 无人居住的脚手架"（`../spec/blueprint.md` §18.4）的规则化闭环。需要一个 trait 时再抽，不要提前。
3. **发现真实回归时，只为该不变量加一个聚焦测试**，不要顺手补一套。测试数量不是质量指标。
4. **实测结果与蓝图冲突时**：按 GOV-3 的更正协议处理——把"原说法 / 实际 / 处置"写进 `../history/review-log.md`，并**就地改正 `../spec/blueprint.md`**（章节号不动，AUTH-7.2）；**不得静默偏离**。代码与当前合同不一致时，先改合同再改代码。
5. **遇到 GOV-1.2 列出的决策**（改全局系统语义、产品能力边界变化、引入新依赖、放宽失败语义）：**停下，问所有者**，不要自行决定。
6. **改数据面走 GOV-4.2**：没有私有 ABI 可对齐；导向程序先过宿主解释器测试，再过真实 verifier（5.15 设备那一次不能省）；规则与路由的改动先过转移性质测试（§10.5）。
7. **设备测试遵守 GOV-2.3**：每个改设备状态的脚本都要有覆盖全部退出路径的 cleanup，并在结束时打印残留检查。
8. **`../history/rejected-and-deferred.md` §19 里被拒绝的方案不得复活。** 卡住时正确的动作是问，不是去拿一个已被逐条否决的办法。每个阶段的"禁止"小节列的就是该阶段最容易复活的那几条。
9. **禁止把失败掩盖过去。** GOV-5 点名的五种掩盖手段（token map、patch sing-box、加第二后端、加 heartbeat、放宽 fail-closed）在任何阶段都不允许。

**关于"外推范围"**：所有实测结论都来自**一台** SM-S9180 / 5.15.211。`../history/phase0.md` §16.3 给了五层分类（AOSP 强制 / GKI / SoC 厂商 / OEM / 运行期）。把 OEM 层的观察当普适事实是这个项目最容易犯的错，写代码时尤其如此——**不要把任何单机观测值硬编码**。

---

## 17.2 Phase 0 延后问题的归属（历史实施计划）

**以下“剩余”只描述阶段开始时的安排；这些问题现已随 Phase 3–8 完成。当前状态只看 §17.0。**

**已经答完的**（都在 `../history/phase0.md`）：

| 问题 | 结论 | 章节 |
|---|---|---|
| Q1 SK_STORAGE first-decision | ✅ 通过 | §16.6 |
| Q2 listener 身份 / lookup / **assign 成功** | ✅ 通过 | §16.10 |
| Q6 观测半场（`filter INPUT`、egress 基线、sysctl 起点） | ✅ 通过 | §16.9 |
| Q9 per-app DNS（D18 的赌注） | ✅ 通过 | §16.7 |
| Q10 厂商 filter 是否遮挡 | ✅ 通过 | §16.5.4 |
| 产品数据面四个程序过验证器 | ✅ 通过 | §16.8.5 |

**剩下的，以及为什么它们不可能提前做**：

| 问题 | 提前做不了的原因 | 归属 | 在该阶段的具体形式 |
|---|---|---|---|
| **Q8**（对象生命周期半） | 要有 netlink 层才有对象可清 | **阶段 3** | `kill -9 fluxd` 后重启，§8.7 的删除-重建把对象恢复到确定状态；系统 TC/RPDB/VPN 对象逐行 diff 为空 |
| **Q5.1** L2 零改写闭环 | 要有 `bpf_redirect` 与 `flx_in` | **阶段 5** | 不写任何字节即 redirect，配 ingress 的 `bpf_skb_change_type(PACKET_HOST)`，包被 `ip_rcv` 接受。**若失败则 D17 被证伪**，回退到写 dst MAC |
| **Q5.2** L3 补头闭环 | 同上 | **阶段 5** | rmnet 上 `bpf_skb_change_head(14)` + 只写 EtherType 能闭环；headroom 不足时 helper 返回 `-ENOMEM` |
| **Q5.6** sysctl 最小集 | 要有真实包穿过 veth | **阶段 5** | `all.rp_filter` / `flxrs1.accept_local` / `ip_forward` 矩阵。起点值已实测（§16.9.3），**`all.rp_filter` 与 `ip_forward` 开箱都是 0** |
| **Q5.7** 可达性与共存 | 要有 `flx_verify` | **阶段 5** | 存活验证判定我们真的在跑；`TC_ACT_UNSPEC` 之后后续 filter 计数仍在增长 |
| **Q3** TCP 生命周期 | 要有完整数据路径 | **阶段 6** | 握手/重传/FIN/RST/TFO；`accept()` 后 `getsockname()` **逐字节**等于原始目的 |
| **Q4** UDP 原目的 | 同上 | **阶段 6** | 四组（family × connected）`IP_RECVORIGDSTADDR` cmsg 逐字节一致 |
| **Q5.3–5.5** clone / TCP GSO / UDP GSO | 要有真实大流量 | **阶段 6** | 大文件上传触发重传与 GSO；QUIC 客户端触发 `UDP_SEGMENT` |
| **Q6 剩余**（OEM 链是否丢我们的包） | 要有真实捕获流量比对计数增长 | **阶段 6** | 跑一条捕获流量前后各抓一次 `iptables -L -v -n`，逐链比对。**接口维度的隐藏差异已排除**（§16.9.1），剩下的是整体丢弃 |
| **Q8**（流量语义半） | 要有数据面 | **阶段 6** | 残留 TC filter 只造成"新流 direct、已入场流 drop" |
| **Q7** 换代与故障自愈 | 要有 generation 机制 + 数据面 | **阶段 7** | `kill -9` engine 后新连接 100% direct；fault 事件数 O(1) 而非 O(packets) |

**这张表就是每个阶段退出条件的一部分**，不是"有空再跑"的清单。

---

## 17.3 阶段 0 — 实测地基（**已完成**）

**已交付**：`tools/phase0/` 下的 12 个探针与 harness，`../history/phase0.md` 的六节实测记录，`../history/review-log.md` §0.6 的三条推翻。

**退出条件（已满足）**：能推翻主路线的 seam 全部实测通过——出向（Q10 / Q1 / Q9）与入向（Q2）两半都测掉了，数据面四个程序在基线内核上过验证器。**已知能推翻主路线的技术未知项：无。**

**当时留给后续阶段复用的资产。** 下表除 `observe.sh` 外的工具都随它们测量的数据面一起删除了（§0.6.75），原件在 `git show 19c526f:tools/phase0/`；现行工具见 `tools/phase0/README.md`。

| 工具 | 回答什么 | 何时重跑 |
|---|---|---|
| `q1-run-device.sh` | SK_STORAGE 首次决策语义 | 改 §7.3 算法后 |
| `q2-run-device.sh` | listener 4 socket / lookup / **assign 成功** | 候选发布验收；TProxy/listener 行为或设备环境改变后（§9.2） |
| `q9-run-device.sh` | per-app DNS 归属（D18） | 换设备 / 换 Android 版本后 |
| `q10-run.sh` | 厂商 filter 是否遮挡 | 换设备后 |
| `q6-veth-observe.sh` | egress 基线 / OEM 链 / sysctl 起点 / veth 生命周期 | 换设备后，以及阶段 3 的 Q8 |
| `loadall-product.sh` | 数据面过验证器 | **每次改 `flux.bpf.c`**（CI 已自动跑） |
| `secname-*.sh` | 哪些 ELF 段名可加载可挂载 | 改段名时 |
| `btf-inspect.sh` | BTF 前向声明导致的 map 建不出来 | libbpf 报 "can't determine value size" 时 |
| `observe.sh` | 只读设备全景 | 接手新设备第一件事 |

---

## 17.4 阶段 1 — `flux-core` 纯逻辑（**已完成**）

**交付物**：`flux-core` 的全部纯逻辑 + 单测；`xtask`（`abi-check`、`package`）；module staging；官方资产来源校验与实际构建记录。

**必读**：`../spec/blueprint.md` §5（crate 结构）、§6（BPF ABI）、§9.7（上游解析与构建证据）、§15.2（必须保留的八个逻辑测试）。

**退出条件**：

1. **在 Windows 上** `cargo test -p flux-core` 全绿。这条是硬要求：`flux-core` 不得有任何 I/O 或平台依赖，否则后面所有逻辑就只能在设备上调。
2. §15.2 的八个逻辑测试全部存在且通过。
3. 当时的 ABI 核对任务（`xtask` 的 `abi-check`）**真正实现并通过**：用 clang 算出 C 头各结构的偏移，与 Rust 镜像逐字段比对。CI 里那行 `continue-on-error: true` **已按本条删除**，workflow 中不再有任何 `continue-on-error`。该任务与它核对的私有 ABI 一起退役（§0.6.75）。
4. `cargo xtask verify-package` 在一次上游解析和同一工具链下完成两次 clean build，产出的 ZIP hash 一致（可复现构建）。
5. `xtask` 根据官方发布元数据验证实际下载的 archive size 与 SHA-256，原样提取引擎，并在 `build-info.toml` 记录版本、源码提交、archive/binary 摘要与工具链。该记录不决定下次构建使用什么版本。早期固定资产的验证保留在 §16.10。
6. `cargo xtask doc-check` 实现并接入 CI，至少覆盖以下机械检查：`docs/index.md` 的章节映射指向的文件确实存在且真有那个标题；`docs/**` 内部的相对链接可解析；**每个被引用的标识符（`§N`、`PHIL-N`、`GOV-N`、`AUTH-N`）真实存在，且蓝图之外的文档不占用 `§`**；`../history/review-log.md` 的推翻编号连续且与蓝图声称的总数一致。（当时还有一项核对 C 头与 Rust 镜像里 ELF 段名一字不差，随 C 源一起退役。）

   第六项：`DN` / `CN` 的状态登记与文档实际定义的集合**双向相等**，状态取自固定词表，`superseded` 必须写明取代者。

   第七项（§15.4 第 3 条点名要求）：文档与 workflow 里出现的每个 `cargo xtask <sub>` 都是真实存在的任务。已退役的任务只许 `docs/history/` 与 `CHANGELOG.md` 这两处记录继续提它的名字。

   **每一项都是真实抓到过缺陷的检查**，不是假想的整洁度指标：章节映射曾指向已移出的文件；推翻计数曾同时存在 5 / 7 / 8 三个互相矛盾的说法；§18 曾把一个已执行完的迁移计划写成待办，还错称归档目录被 `.gitignore` 排除；标识符检查上线当天就抓出 `AGENTS.md` 引用了一条从没写过的 AUTH-0.5。用 Rust 写在 `xtask` 里，不要写成 PowerShell 脚本——跨平台、CI 天然能跑、且不需要绕执行策略。

   **检查范围是 `docs/`、`tools/` 与根目录的 markdown。** 根目录曾被漏在walk之外，同时携带三条已漂移的断言。

**本阶段答的 Phase 0 问题**：无（纯逻辑，无内核交互）。

**禁止**：

- **`flux-core` 里不得出现任何 I/O、`unsafe`、async、netlink、BPF。** 它存在的意义就是"能在开发机上全速测"。
- 不要为阶段 2 的 reactor 预建 trait 或事件抽象。
- 不要引入新的运行时依赖。依赖清单的变更属 GOV-1.2，要问。

---

## 17.5 阶段 2 — `fluxd` 进程骨架与 engine 生命周期（**已完成**）

**交付物**：目录 layout；`flock` 单实例；控制协议；CLI（`start`/`stop`/`status`/`check`/`bugreport`）；reactor 骨架；engine 候选生命周期（§9.4 的六步换代事务）。

**必读**：`../spec/blueprint.md` §9（sing-box 集成，尤其 §9.4）、§10（reactor）、§11（控制/日志/状态）、§26（reactor 状态机）、`docs/spec/interaction.md`。

**退出条件**：

1. **冷启动与热更新事务在设备上闭环，尚无数据面**：`fluxd` 能拉起官方 sing-box、按 PID + inode 核验 4 个 socket、写 `run/sing-box.<generation>.json`、跑 `sing-box check -c`、换代、优雅停止。
2. **`fluxd` 自己的 socket 核验必须复现 Q2 的结果**（§16.10.2）：4 个 socket，inode 与 `/proc/<pid>/fd` 对得上。这是把 Q2 从"一次性实测"变成"产品自带的持续检查"。
3. 第二个 `fluxd` 实例启动时被 `flock` 拒绝，并给出可读原因。
4. `status` 在无数据面时正确报告 `Inactive` 且**说清原因**（不是空输出）。
5. `bugreport` 产出诊断包，且默认**不含 logcat**（`docs/spec/interaction.md`）。

**本阶段答的 Phase 0 问题**：Q2 的**持续化**（不是重测）。

**禁止**：

- **不要碰内核对象**：不建 veth、不动 TC、不写 sysctl。那是阶段 3。这里最大的诱惑是"反正后面要用，顺手建了"。
- **不要给 sing-box 发 `SIGHUP`**（§9.4 末段已逐条说明理由）。
- **不要注入 §9.1 允许之外的任何 JSON 键**，特别是 `routing_mark` 与 `bind_interface`（§9.3）。
- 不要加 heartbeat 或存活探测心跳。engine 的死活用 pidfd。

---

## 17.6 阶段 3 — netlink 与内核对象所有权（**已完成**）

**交付物**：veth 创建；route/RPDB；自有 veth 的 clsact 生命周期；物理接口上的 filter 挂载与卸载；interface admission；所有权谓词；`rp_filter` 前置检查。

**必读**：`../spec/blueprint.md` §8（网络对象与所有权，全节）、§3.3（接口分类）、§10.4（netlink 事件）、§12.8（为什么不 shell out 到 `ip`/`tc`）、`../history/phase0.md` §16.9。

**退出条件**：

1. **Direct / Active / 冲突 / 恢复四条路径闭环**，`status` 逐 interface 给出原因。
2. **Q8 的对象生命周期半通过**：`kill -9 fluxd` 后重启，§8.7 的删除-重建把所有对象恢复到确定状态；`stop` + 卸载 + 重启后**零 Flux 内核残留**；系统 TC / RPDB / VPN 对象**逐行 diff 为空**。
3. `all.rp_filter != 0` 时**响亮失败并给出诊断**，不是悄悄改全局值（§8.4）。起点已实测为 0（§16.9.3），所以这条要**人为构造**来测。
4. **接口筛选不用 `operstate`**（§16.9.5：RAWIP 接口读出 `unknown`），不用"有地址"（§16.9.5：`wlan0` 有地址但无 clsact）。判据是 `IFF_UP` + scope global 地址 + netd 已建 clsact。
5. **pref 逐接口选取**，不缓存设备级值（§8.5.3 的 2026-08-25 追加段）。

**本阶段答的 Phase 0 问题**：**Q8（对象生命周期半）**。

**禁止**：

- **不得 shell out 到 `ip` / `tc`**（§12.8）。全部走 netlink，消息格式见 §8 的 netlink 规格小节。
- **不得在物理接口上创建或删除 clsact**——复用 netd 的（§8.5.1）。netd 会自己删，删掉的是它的，我们只挂 filter。
- **不得写全局 sysctl**（`all.rp_filter`、`ip_forward`）。要改就是响亮失败 + 问所有者（GOV-5）。
- **不得删除、移动或替换 AOSP 的 filter**（§3.4）。
- 不要硬编码 pref 数值。

---

## 17.7 阶段 4 — BPF 加载器（只加载，不挂载，**已完成**）

**交付物**：手写 ELF 解析、relocation、map 创建（12 张）、`SK_STORAGE` 的手写 BTF、ARRAY_OF_MAPS 内层 map、ringbuf；`fluxd check` 的 BPF 半。

**必读**：`../spec/blueprint.md` §12（BPF 加载与最小依赖，全节，尤其 §12.7 的 11 条加固）、§6（ABI）、§7.5.0（arm64 无带返回值原子操作）、§7.5.1（verifier 陷阱清单）、`../history/phase0.md` §16.8。

**退出条件**：

1. **四个程序全部加载成功、12 张 map 全部按 `maps.rs` 的参数建出**，`fluxd check` 干净通过。**不挂载、不产生任何流量**——本阶段完全可以在不影响设备网络的前提下验收。
2. `fluxd check` **交叉校验 §9.0 的 fakeip 冲突**：用户 JSON 的 fakeip 段与 Flux 的 listener 地址/固定 bypass 不得重叠。
3. ABI magic 不匹配时拒绝加载并给出可读原因。
4. §12.7 的 11 条加固全部落地，特别是 verifier 日志重试与常量回退——`bpftool` 能加载不代表我们的加载器能。
5. 加载器产出的程序与 `bpftool prog loadall` 产出的**指令数一致**（`xlated` 字节数比对，基线值见 §16.8.5）。这条是廉价的正确性交叉验证。

**本阶段答的 Phase 0 问题**：无新增（数据面过验证器已在阶段 0 答完）。

**禁止**：

- **不得使用 libbpf、aya 或任何 BPF 加载库**（§12 的核心决定）。理由是依赖体积与 Android 上的可控性，不是偏好。
- **不得使用带返回值的原子操作**（§7.5.0：arm64 5.15 上加载失败 `-ENOTSUPP`，而 verifier 已通过，errno 毫无指向性）。
- 不得改 `flux.bpf.c` 的段名（`FLUX_SEC_*` 是实测结论，§16.8.2）。
- 不要在这个阶段挂载。挂载有存活验证要求，那是阶段 5。

---

## 17.8 阶段 5 — 挂载、存活验证、skb 回送闭环（**已完成**）

**交付物**：`flx_verify` 存活验证流程（§8.5.4）；四个程序挂载；veth 回送路径打通。

**必读**：`../spec/blueprint.md` §8.5.3 / §8.5.4、§3.3（L2/L3 分支）、§8.4（路由前置条件）、`../history/phase0.md` §16.5.4 / §16.9.3。

**退出条件**：

1. **`flx_verify` 在每个准入接口上计到调用**，然后卸下探测、在同一 pref 换上 `flx_cap_l2`/`flx_cap_l3`。attach 成功**不**等于能工作（§8.5.3 约束 3）。
2. **Q5.1 通过**：L2 路径不写任何字节即 `bpf_redirect`，配 ingress 的 `bpf_skb_change_type(PACKET_HOST)`，包被 `ip_rcv` 接受。**若被 `PACKET_OTHERHOST` 丢弃，D17 被证伪**——按 GOV-3 记录，回退到写 dst MAC，不要绕。
3. **Q5.2 通过**：rmnet 上 `bpf_skb_change_head(14)` + 只写 EtherType 能闭环；headroom 不足时 helper 返回 `-ENOMEM` 而非损坏包。
4. **Q5.6 通过**：跑完 `all.rp_filter` / `flxrs1.accept_local` / `ip_forward` / `arp_filter` 矩阵，确定**真正必需的最小集**。§8.4 的预测是需要 `flxrs1.rp_filter=0` + `accept_local=1` + `all.rp_filter=0`，不需要 `ip_forward` 与 `arp_filter`。**失败时直接上 `pwru` + `kfree_skb_reason`，不要猜**（§8.4 有 dae 的原始 trace 可对照）。
5. **Q5.7 通过**：`TC_ACT_UNSPEC` 之后后续 filter 的计数器仍在增长。

**本阶段答的 Phase 0 问题**：**Q5.1、Q5.2、Q5.6、Q5.7**。

**禁止**：

- **egress"不接管"永远是 `TC_ACT_UNSPEC`**，绝不是 `TC_ACT_OK` 也绝不是 `TC_ACT_PIPE`（`flux.bpf.c` 头部注释给了两条独立理由）。dae 在 23 处返回 `TC_ACT_OK`，在 Linux 路由器上没问题，在这里是 bug。
- **不得靠 dump 推断可达性**，必须用 §8.5.4 的正向存活验证。
- 不得为了让包过去而放宽 sysctl 范围（比如改 `all.*`）。
- 不得占用 pref 1，即使当时空着（§8.5.3 的竞态说明）。

---

## 17.9 阶段 6 — 完整数据路径（**已完成**）

**交付物**：§7.2–7.5 的决策算法全部落地；`bpf_sk_assign` 路径；counters；per-UID 统计（D23）。

**必读**：`../spec/blueprint.md` §7（数据面算法，全节）、§2（失败语义）、§1.6（eBPF 能力边界）、`../spec/failures.md`。

**退出条件**：

1. **双栈 TCP/UDP 端到端 smoke 通过**（这是旧 §17 阶段 4 的原始退出条件）。
2. **Q3 通过**：`accept()` 后 `getsockname()` **逐字节**等于原始目的；旧 flow 无一个字节到达真实目的（用真实目的侧 tcpdump 证明）。
3. **Q4 通过**：四组（family × connected/unconnected）`IP_RECVORIGDSTADDR` cmsg 逐字节一致；回写路径能到达 app。
4. **Q5.3–5.5 通过**：大文件上传触发重传（clone 安全）与 TCP GSO；QUIC 客户端触发 `UDP_SEGMENT`，engine 收到的是一个个 datagram 而不是巨包。
5. **Q6 剩余通过**：跑捕获流量前后各抓一次 `iptables -L -v -n`，逐链比对 drop/reject 计数增长，**单列 OEM 自有链**。若 OEM 链丢我们的包，答案是"该设备不受支持，保持 Direct 并在 `status` 报告"——**绝不是 flush OEM 的防火墙链**（box4magisk 选了后者，与 §1.3 非目标和 §15.4(1) 直接冲突）。
6. **Q8 流量语义半通过**：残留 TC filter 只造成"新流 direct、已入场流 drop"。
7. **Q9 的第 6 条**：用户 JSON 里的 `package_name` 规则命中（前置条件已实测成立，§16.10.5）。

**本阶段答的 Phase 0 问题**：**Q3、Q4、Q5.3–5.5、Q6 剩余、Q8 流量语义半、Q9.6**。

**禁止**：

- **一旦观察到有效的 CAPTURED 决策，之后每个失败都是 `TC_ACT_SHOT`。绝不回退到真实目的。** 这是 admission-bounded fail-open 的全部含义（§2）。
- **绝不对 established/data TCP 包调 `bpf_sk_assign()`**，只对裸 SYN（`flux.bpf.c` 头部给了完整的内核机制理由）。
- 不得用特判端口 53 的方式处理 DNS（D18 已实测成立，不需要特判）。
- 不得为性能牺牲引用配平：每个 `bpf_sk_lookup_*` 在每条分支上恰好释放一次。

---

## 17.10 阶段 7 — 故障、换代与自愈（**已完成**）

**交付物**：`fault_events` ring buffer；fault latch；generation 换代与恢复；`status` 的完整故障矩阵。

**必读**：`../spec/blueprint.md` §2.2（失败语义）、§9.4（换代事务）、§26（reactor 状态机）、`../spec/failures.md`（全文）。

**退出条件**：

1. **Q7 通过**：engine 在 egress 的 `listener_alive()` 与 ingress 的 lookup 之间退出时，只影响已 redirect 的包，下一个新 SYN/datagram 恢复 Direct；`kill -9` engine 后新连接 **100% direct**。
2. **fault 事件数是 O(1) 而非 O(packets)**：latch 抑制 storm，重复/旧事件幂等。
3. 跨 generation 的 in-flight 旧包被送进新 listener 时行为如 D3 所述无害。
4. `../spec/failures.md` 的每一行**都能人为构造并观察到**，`status` 给出的假设与文档一致。
5. current fault 让 fluxd 先 inactive 再重启 generation。

**本阶段答的 Phase 0 问题**：**Q7**。

**禁止**：

- 不得加 heartbeat（GOV-5）。
- 不得放宽 fail-closed 语义来让某个测试变绿。
- 不得让 fault 处理路径自己成为 storm 源（事件要幂等且有 latch）。

---

## 17.11 阶段 8 — 模块封装与发布工程（**实现与设备验证已完成，版本发布未授权**）

**交付物**：三管理器（Magisk / KernelSU / APatch）module lifecycle；以管理器模块开关为唯一开关的 inotify 控制路径与 `module.prop` 状态显示；精确 allowlist 的 release candidate artifact。0.9.1 不包含 `action.sh`、`webroot` 或 Flux WebUI（§13.1）。

**必读**：`../spec/blueprint.md` §13（模块安装与构建）、`docs/spec/interaction.md`、`docs/guide/introduction.md`、GOV-7（发布工程与社区流程）。

**退出条件**：

1. 0.9.0 artifact / checksum / 文档三者一致。
2. 三个管理器上安装、启动、在管理器界面里开关模块（当场生效且 `module.prop` 描述随之更新）、卸载、管理器重启全部闭环；卸载脚本只调 `fluxd stop`、自己不 flush 任何东西，停下之后内核里没有 Flux 的对象（§8.7、§8.8）。
3. `docs/guide/introduction.md` 描述的行为与实际一致——**包括那些"诚实的失败"**：被代理的流量记在系统头上、被委托的流量、做不到时保持 Direct。
4. `bugreport` 的输出满足 `docs/spec/interaction.md` 的隐私约定（默认无 logcat；不泄露第三方包名之外的使用习惯，参见 §16.7.3）。

**禁止**：

- **不得 flush OEM 的防火墙链**（box4magisk 的 `oneplus_a16_fix()` 那条路）。
- 不得在 `post-fs-data.sh` 里做网络操作（§13 给了理由）。
- 不得在模块目录里写 `disable` 与 `module.prop` 的 `description=` 之外的任何东西：那个目录属于管理器。
- 不得让 `module.prop` 写入失败影响 daemon，也不得让它变成状态的第二真相源。

---

## 17.12 CI 与阶段的对应

| CI job | 从哪个阶段起必须绿 |
|---|---|
| `fmt / clippy / test`，含 **netns 里的数据面套件** | 阶段 1；数据面那一步自 rc.7 起 |
| Windows 上的宿主安全门 | 阶段 1 |
| `aarch64-linux-android` 交叉编译与可复现打包 | 阶段 1 |
| `cargo deny` | 阶段 1 |
| `shellcheck` 与模块生命周期合同 | 阶段 8（`module/*.sh` 出现时） |

**数据面那一步取代了原先的 `bpf object` job。** 那个 job 编译 C 分类器、核对 ABI 与 BTF、再用 `bpftool` 把它过一遍 verifier；它第一次启用时就发现四个程序的段名 libbpf 一律拒绝、根本加载不了（§16.8.1），而编译从来不会发现这种问题。同一个教训现在由更强的检查承担：套件加载的是产品真正加载的那段程序，并且接着拿真实的规则、路由与 socket 验证它的行为。
