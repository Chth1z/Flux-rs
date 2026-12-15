# 第 17 部分：实施阶段

> 原 `../spec/blueprint.md` 第 17 部分。**章节编号未变**：本文里的 §17.x 就是全仓库引用的那个 §17.x（见 AUTH-1.1）。
>
> 谁读这份：要动手写代码、核对发布进度的人。现行合同只有 `../spec/blueprint.md` 及其指向的交互、失败规格；`history/blueprint-0.9.*.md` 是冻结记录。本文只管**当前进度、顺序、边界与验收**，不得反向创造产品要求。

---

## 17.0 当前实施状态（2026-12-16）

**数据面是「B1+ 加固路由准入」，工作区版本 `1.0.0-rc.7`。** 选中 App 的流由内核自己的策略路由判给本机（按活跃 Android 用户范围减法生成的 `uidrange` + `ipproto` 规则 → 表 20260/20261 里的 `throw` / `local`，每条 `local` 下面垫一条 `unreachable`），经 loopback 原样交付，一段 `sk_lookup` 程序把它交给官方未修改 sing-box 的四个监听 socket。没有内核模块、没有 netfilter 钩子、没有 TC。产品哲学是 [`../philosophy.md`](../philosophy.md)，系统工程原则是 [`../engineering.md`](../engineering.md)（ENG-1–ENG-11），现行合同是 `spec/blueprint.md` §2、§6–§8、§10.5、§26。

**2026-12-15/16 里程碑（C17 + 批 0/D/E，§0.6.88–§0.6.92）：** 冻结 **B1+（加固路由准入）** 为唯一技术主干，全部纯软件合同差距已清零（含 `flux-core::android` 无 Binder Private DNS ABX/XML 解析与 `BIND_VPN_SERVICE` 诊断告警，托管 CI 5/5 全绿，SM-S9180 5.15.211 真机 `DEVICE_SUITES_OK`）。随后完成一轮 5 视角只读深度体检，分立纯体验向产品哲学 `docs/philosophy.md` 与工程原则 `docs/engineering.md`（`ENG-1`–`ENG-11`）并完成全仓文档治理；在所有者确认哲学与产品边界后，按下方 §17.13 的四阶段路线实施深度代码治理。

来路：rc.4（2026-09-18，C13）把捕获点从 TC + veth 换成 `LOCAL_OUT` `.ko`；rc.5、rc.6 在那条路上完善。2026-10-01 复核发现那个 `.ko` 需要八个不在 android13-5.15 KMI 清单里的符号，数据面整体替换为路由准入（C14，§0.6.74–§0.6.75），并在 2026-10-02 确立 C15/C16（§0.6.84–§0.6.86）、2026-12-15 确立 C17（§0.6.88）。还剩什么见 `docs/plan/rc7.md` 与下方 §17.13。不实现热点代理、TCX、WebUI、默认控制面、校园网自动旁路，不把 iptables TPROXY 当第二条路径。

| 范围 | 当前状态 | 主要证据 |
|---|---|---|
| Phase 0–8 与 rc.1–rc.6 | 已完成并归档 | [`../history/phase0-8-plan.md`](../history/phase0-8-plan.md)；[`../history/rc3.md`](../history/rc3.md)–[`../history/rc6.md`](../history/rc6.md) |
| 1.0.0-rc.7（B1+ / C15–C17 / 批 E） | **全部纯软件合同与 5.15 真机回归 / 托管 CI 5/5 已落地** | [`rc7.md`](rc7.md)；§0.6.69–§0.6.90；`tools/phase0/results/2026-12-16-sm-s9180-b1plus-c17.txt` |
| 深度结构治理（Stage A–D） | **等待所有者确认 `philosophy.md` 后启动** | 下方 §17.13；§0.6.91–§0.6.92 |
| 正式 1.0.0 发布门 | **尚未具备正式发布结论** | §20 验收见 §17.0.3；硬件/管理器剩余项见 `docs/plan/rc7.md` 第 3 节 |

### 17.0.1 设计哲学返工清单

现行全部架构、代码与文档返工统一服从 [`../philosophy.md`](../philosophy.md)（产品哲学）与 [`../engineering.md`](../engineering.md)（ENG-1–ENG-11），重点消除替代判断（ENG-6）、历史化石与无退出条件规则（ENG-8）、重复真相源与非法状态（ENG-2/ENG-4/ENG-5）。已完成返工一律归档，不把历史删除线留作待办。

### 17.0.2 现行合同与当前实现的差距

合同是目标；下面每一行是合同已经写了、实现还没做到，或者仍待实机/托管环境验证的发布门。**这张表空了才能发布**（§20 第 14 条）。

| 条款 | 合同说什么 | 现状 | 归属 |
|---|---|---|---|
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

## 17.1–17.12 历史实施计划（已归档）

`§17.0.4`（rc.2 实施顺序）与 `§17.1–§17.12`（Phase 0–8 历史实施计划）均已完成并随 TC + veth 数据面退出当前路线。按 AUTH-0.3 与 GOV-6.2，正文原样归档至 [`../history/phase0-8-plan.md`](../history/phase0-8-plan.md)，所有历史编号仍可解析，不复用、不重排。

---

## 17.13 深度体检后的结构治理路线（Stage A–D）

在 2026-12-16 五视角只读深度体检（§0.6.91）与 [`../philosophy.md`](../philosophy.md) / [`../engineering.md`](../engineering.md)（§0.6.92）定稿之后，正式进入代码治理前按四阶段顺序收口。每阶段结束必过全部适用宿主门禁、WSL2 Linux `clippy + test + netns plane` 以及 GOV-4.5 独立只读复核；每阶段各自原子提交，先修高危可靠性与数据面不变量，再统一状态机、闭合真实体验、最后大瘦身与补齐 CI 接缝。

| 阶段 | 核心目标 | 哲学与工程依据 | 关键落地项与退出条件 |
|---|---|---|---|
| **Stage A — 数据面、Netlink 与内核真相修复** | 消灭实测复现的内核/Netlink 死锁、策略撤出黑洞与替代判断 | 产品哲学第 2 节、ENG-5、ENG-6 | ① 修复 `netlink/wire.rs` 遇 `NLM_F_DUMP_INTR` 未排空至 `NLMSG_DONE` 即返回导致 `Rtnl` 套接字永久 `-EBUSY`（6.18 实测复现），并在 `RequestSocket` 复用单一读缓冲消除 10k 路由 ~10 GiB 内存抖动；② 修复 `dataplane.rs` `withdraw()` 失败时仍毁锚并清 `policy` 导致孤儿 `RTN_UNREACHABLE` 地板黑洞却虚报 `Disabled/Direct`（引入 `withdraw_pending` 直至观测内核清空，并清掉粘滞 `reset_note`）；③ 修复 `sync_with_cold_guard()` 在 `address_dump`/`E2BIG` 失败时仍安装 `RTN_LOCAL`；④ 补齐已连接 UDP（QUIC/HTTP3）`SOCK_DESTROY`、内核活跃状态掩码过滤与变更后清扫；⑤ 删除可永久投毒的 `self.classes` 缓存，补齐 `wwan`/`seth_lte`，修复纯 IPv4 Wi-Fi 关捕获时无上行 IPv6 挂地板；⑥ 删除 `ProbeReady` 与全机 `SOCK_DIAG` 监听扫描，改为 `/proc/<pid>/fd` + `pidfd_getfd` + `getsockopt(IP_TRANSPARENT)` 直接核验并原子注册 `SOCKMAP`。全部由新 6.18 `netns plane` 反例测试证伪/证实 |
| **Stage B — 状态机大统一、事件循环与进程监督闭环** | 消除三层状态分裂、100% CPU 死循环、订阅死锁与幽灵进程复活 | 产品哲学第 2 节、ENG-2、ENG-3、ENG-4、ENG-5、ENG-6 | ① 撤销 `runtime::step` + ~15 个 `Reactor` 影子布尔 + 5 字段 `EngineSupervisor` 的三层分裂：保留 `flux-core::runtime` 的 `Phase`/`ArmGate`/投影，删除双轨 `runtime::step`，统一为水平触发 `DesiredState` 对账 + 代数 `EngineState`（拆 `engine_process.rs` / `engine_fsm.rs`），待激活订阅字节按 Rust 所有权直接移入活跃事务，编译期消灭孤儿 `pending.generation` 死锁与 `SsidPause` 取消回跳；② 统一 `epoll` 事件掩码分发，修复 `ControlPool` 断连 100% CPU `EPOLLHUP` 死循环、续写过期截止时间与客户端 `MSG_TRUNC` 截断；③ 修复 `watch.rs::drain()` 吞错与目录替换失明并删 `module_dir/config` 化石；④ 为 `supervisor` 加锁闭合进程树生命周期，消灭 `stop`/升级/卸载后退避幽灵复活；⑤ 停止 `Logger` 向 `service.log` 无限双写并修复 unlinked inode 轮转，按 stat 缓存 `settings_global.xml`；⑥ 删除假 `tests/engine_lifecycle.rs` 阻塞副本，新增不跳 `dataplane` 的真实 `daemon_netns` 集成测试 |
| **Stage C — 24 小时真实体验、订阅安全与诊断闭环** | 消灭开箱黑洞、首启死锁、明文降级与诊断自残 | 产品哲学第 1–4 节、ENG-1、ENG-6、ENG-7 | ① 默认模板增加 `AUTO`（`urltest`）置顶 `PROXY` 消除自建 VPS / 非五区节点 `Active` 下 100% `block` 黑洞，并随包预置 3 个官方可复现 `.srs` 种子消灭首启拉取远端规则集撞 5s `READY_DEADLINE` 无限强杀循环；② 订阅解析与传输安全修复：`security=TLS` 大小写明文降级、`https_only(true)`、`ureq` `too_large` 死代码重试、单源墙钟上限、Android DER 用户 CA、先按原始名+国旗归类再去噪去重与按行容错；按所有者裁决落地被墙订阅拉取策略；③ 统一 `checks.rs` 与 `reactor.rs` 候选编译管线并将临时配置从 `/data/local/tmp` 迁入 `0700` `run/`；④ 合并 `bugreport.rs` 第二套 ZIP 至 `flux_core::zip`，结构化脱敏 `status.json` + UTF-8 安全日志尾 + 补齐密文/IP 脱敏；⑤ `android.rs` 兼容国行 ROM `private_dns_default_mode="off"` 与多用户 `VpnService`；移除新装预写 `disable` 与首日缺包假告警；`webroot/index.html` 无 `clash_api` 时渲染已拉取的只读状态页并修 IPv6 `[::1]` URL |
| **Stage D — 历史化石大瘦身、合同压缩与 CI 接缝闭合** | 清除历代残留负资产并把真实接缝锁进 CI | ENG-8、ENG-9、GOV-4 | ① 删除已淘汰原型与残留化石：`tools/phase0/route-admit-prove.c`（2,010L）、`tether-forward-*.sh`、`tools/phase0/netns/`、`layout::clean_stale_subscription_temps`、`customize.sh` 有缺陷的 `uname -r` 算术门控、`xtask/src/{sha256,elf}.rs` 重复实现与 `freeze.rs` 本机路径泄漏；② 折叠压缩 `blueprint.md` 20 处已退役章节墓碑与空跳转章（全部 `§` 编号保持稳定可查）；③ 在 `.github/workflows/verify.yml` 补齐 `daemon_netns` 真实集成测试与 Android `--all-targets` clippy 门禁；最终 5/5 托管 CI 与真机回归验收 |

> 约束：进入 Stage A 之前，必须先由所有者确认 [`../philosophy.md`](../philosophy.md) 与 Stage C 的唯一产品边界问题（被墙订阅抓取策略）。未经所有者确认，不启动 Stage A 代码改动。
