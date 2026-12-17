# 架构

> 给实现者的架构概览（非权威说明）：说明系统为什么这样设计，而非具体操作步骤。技术合同在 [`../spec/contract.md`](../spec/contract.md)（及其余 `docs/spec/` 规范文件），已否决路线与平台实测锚点在 [`../decisions.md`](../decisions.md)；本文与合同冲突时，以合同为准。

## 形状

**准入是一条路由。** 一条流要不要进代理，由内核自己的策略路由在它问「这个目的地怎么走」的那一刻决定。Flux 不在包的路径上放任何东西。

```text
┌──────────────────────────────────────────────────────────────┐
│ 被选中的 app                                                  │
└───────────────────────────┬──────────────────────────────────┘
                            │ connect() / sendmsg()：内核查路由
┌───────────────────────────▼──────────────────────────────────┐
│ 策略路由（内核自己的规则表与 FIB）                              │
│      0:  local 表 —— 目的是本机地址，到此为止                   │
│   8990:  uidrange A-B → goto 8992              ← Flux 入口    │
│   8991:  from all     → goto 8996（未选 UID 一步跳过）          │
│   8992/8993: ipproto tcp|udp dport 53 → 表 20261（名字查询）   │
│   8994/8995: ipproto tcp|udp          → 表 20260（其余流量）   │
│            throw <保留前缀 / ORTC 直连子树>    → 往下走        │
│            local <前缀> dev flux0 src <上行地址> → 本机交付     │
│            unreachable <前缀>（metric 更差）   → 此路不通：地板│
│   8996:  nop                                                  │
│  10000+: netd 的规则 —— Android 原本的答案                     │
└───────────────────────────┬──────────────────────────────────┘
                            │ 判给本机的包走 loopback，头部一个字节不动
┌───────────────────────────▼──────────────────────────────────┐
│ socket 查找处的 sk_lookup 程序 flux_steer                      │
│   目的不是本机地址 ∧ 源是本机地址 → 这是 Flux 判进来的流        │
│       slot 里有监听 socket → 交给它                            │
│       slot 是空的          → 这条流得不到任何 socket，计数     │
│   其它一切 → 放行，内核照常查找                                 │
└───────────────────────────┬──────────────────────────────────┘
                            │
┌───────────────────────────▼──────────────────────────────────┐
│ sing-box tproxy inbound（零补丁裁剪官方构建，IP_TRANSPARENT）  │
└──────────────────────────────────────────────────────────────┘
```

内核里属于 Flux 的东西只有三样，每一样的生死都绑在 daemon 持有的描述符或一个标记上：

| 对象 | 是什么 | 归属怎么认 |
|---|---|---|
| **准入** | 按活跃 Android 用户（`/data/user_de/` 与 `/data/user/`）范围减法生成的 7 级 `FR_ACT_GOTO` 规则梯（`8990..=8996`，每族 `R + 6` 条规则，第三方应用同步镜像 SDK Sandbox `20000..=29999`，空黑名单单用户仅 1 条 `10000..=29999`），外加两张经加权双色 ORTC 压缩最小 FIB 覆盖的表：`throw` 表示「不归我管，往下走」，`local` 表示「交给本机」，`unreachable` 是垫在每条 `local` 下面的地板 | 每条规则与路由都带协议标记 202。Flux 只删内核报告带这个标记的对象，不按名字、不按位置、不按「我记得建过」 |
| **锚** | 一个非持久的 TAP 设备 `flux0`。所有 `local` 路由都挂在它上面 | daemon 持有它的 fd。**锚在，流被交给本机；锚不在，内核连同 `local` 路由一起收走，地板作答**——不管是主动放手还是被杀。地板不挂在任何设备上，只有 Flux 自己的写入能拿走它 |
| **导向** | 一段挂在网络命名空间上的 `sk_lookup` 程序和四个 map（本机地址 ×2、监听 socket、计数器） | 全部只由 fd 持有，没有 pin。引擎的监听 socket 关闭或进程死掉时，自己从 slot 里消失 |

没有内核模块，没有 netfilter 钩子，没有 TC，没有 veth，没有 fwmark，没有 iptables，没有改任何 sysctl。未选中的应用付出的全部代价是它的路由查找比较 `8990` 处的几段 UID 范围并在 `8991` 一次跳过协议/端口规则（实测每条规则 5.4–7.4 ns，每次查找一次，不是每个包一次）；ICMP 与其它协议同样不会进入 Flux 的路由表。

## 为什么是这个形状

三条事实排除了替代方案，前两条来自第一手源码和真机实测，第三条来自 2026-10-01 的复核：

1. **UDP 的原始目的地址在 cgroup hook 里拿不回来。** `IP_RECVORIGDSTADDR` 这个 cmsg 是内核在 `udp*_recvmsg` 里读包自己的 IP 头产生的；`BPF_CGROUP_UDP4_RECVMSG` 程序只能改写交还给用户态的 sockaddr。所以任何「既保留真实目的地址、又不改引擎」的设计，都必须让真实的包头到达 listener。
2. **一次性的 cgroup 快照建立不了安全的所有权边界。** Android 会动态 attach cgroup 程序，而一个 `flags=0` 的祖先会阻止后代共存。所以 Flux 从不 attach cgroup BPF，也不去争那些槽位。
3. **内核模块在 GKI 上不是一条能走的路。** rc.4 到 rc.6 的数据面是一个 `LOCAL_OUT` 模块。复核时发现它需要八个不在 android13-5.15 KMI 清单里的符号（`ip6_input`、`in6addr_loopback` 和六个 `nf_tproxy_*`），而 GKI 构建默认裁掉清单外的导出。它在测试机上能加载，是因为那台机器跑的是一个没裁剪的第三方内核——这对 stock 内核什么也说明不了（[`../decisions.md`](../decisions.md)）。

把这三条放在一起，问题就变成：**内核自己有没有一个地方，已经在按「谁、去哪」做决定，而且允许 root 往里写？** 有，就是策略路由：规则能按 UID 段和传输协议选流，`local` 路由能把任意目的地判给本机，loopback 原样送达，`sk_lookup` 能在 socket 查找时指定接收者。这些全是稳定的用户态接口（rtnetlink 与 `bpf(2)`），不依赖任何内核符号。

这个组合查过同类项目，没有先例：已调研的同类 Android 代理项目里没有任何一个挂 `sk_lookup` 程序，`uidrange` 规则和 `throw` 路由只在 AOSP netd 自己手里出现。没有先例意味着风险自担，所以每一条边界都有实测（见 [`../spec/contract.md`](../spec/contract.md) 与 [`../spec/dataplane.md`](../spec/dataplane.md)）。

之前的两代数据面——TC egress → veth → `bpf_sk_assign`，以及 `LOCAL_OUT` 模块——为什么各自被换掉，见 [`../decisions.md`](../decisions.md)。

## crate

| crate | 内容 | 约束 |
|---|---|---|
| `flux-core` | 统一配置解析（5 张扁平表）、多用户范围减法 selector 与去重应用计数（`AppSelectionSummary`）、CIDR 最小前缀覆盖与保留集、**`FR_ACT_GOTO` 准入规划 + 加权双色 ORTC 最小路由覆盖 + 排序双指针归并 diff（`admission`）、107 槽导向程序与宿主解释器（`steer`、`bpf`）、动态 ELF 页校验（`elf`）、Android 诊断解析（`android`）**、出口分类、wire 类型、版本算术与 `module.prop` 投影、JSONC 解析/入站注入/统一 FakeIP 与 `outbounds` 校验（`engine_config`）、SSID 判定、目标模式/相位投影与冷启动门控（`runtime::DesiredMode`、`Phase::observe`、`ArmGate`） | 无 `libc`、无系统调用、`unsafe` 禁止。测试在任何主机上跑 |
| `fluxd` | 水平触发对账 reactor + `converge`/`status_view`/`epoll`/`ssid`/`limits` 模块、流式零分配 netlink、`bpf(2)`、`pidfd_getfd` 监听核验（`listeners`）、stat 缓存的 `PackagesCache`/`PrivateDnsCache`、分模块的跨进程隔离探针与数据面唯一写入者（`dataplane/{mod,anchor,probe,steer}`，含 3 步 `self_addr` 同步）、密封匿名 `memfd_create` 零落盘配置交付与代数引擎状态机（`engine_process`/`engine_fsm`）、零分配诊断打包与脱敏（`bugreport/{mod,redact}`）、持 `supervisor.lock` 的监督进程 | 唯一碰内核的 crate；无 HTTP/TLS 客户端或 C/asm 加密依赖 |
| `xtask` | 构建、打包、冻结清单、发布、文档机检 | 只在开发主机上跑，不发布 |

`fluxd → flux-core`，`xtask → flux-core`，永不反向。`fluxd` 构建里没有一行 C。没有 platform、testkit、backend-registry 这类 crate，也没有为单一实现准备的 trait 抽象层。

**纯逻辑与内核之间的那条线是承重的。** 「应该存在哪些规则和路由」（`admission::plan`）与「按什么顺序写才不会让任何一条流得到第三种判决」（`admission::transition`）是纯函数，在宿主上用性质测试检查；导向程序的每一条指令由 `steer::program` 生成，宿主上的解释器对寄存器、指针和 socket 引用的要求与 verifier 一样严。`fluxd` 只负责把计划变成 netlink 报文和 `bpf(2)` 调用：原始 netlink 报文的构造只在 `fluxd/src/netlink/`，原始 `bpf(2)` 只在 `fluxd/src/bpf.rs`。

**数据面只有一个写入者，也只有一个函数。** `dataplane::Manager::reconcile` 读出内核里带 Flux 标记的全部对象，算出应该存在的，写入差异。冷启动、改策略、换网络、让策略生效、撤回、被别人 flush 之后的修复，都是这同一个函数——没有第二条需要保持正确的拆除路径（见 [`../spec/dataplane.md`](../spec/dataplane.md)）。它对外只有两个动作：`enforce`（让一份策略生效）和 `withdraw`（把 Flux 从内核里拿出来）。出错不会触发后者。

## 配置边界与生效注入

```mermaid
flowchart LR
    C[config/flux.toml] --> P[策略候选（5 张扁平表）]
    S[config/sing-box.json] --> V[JSONC 解析 / 边界校验]
    V --> I[注入 flux-in-v4 / flux-in-v6 与默认 cache 路径]
    I --> E[密封 memfd 交付 check / run 事务]
```

`fluxd` **不**内置订阅拉取、URI 解析、节点精修或模板空组填充。`config/flux.toml` 只含 5 张扁平表（`[apps]`、`[cidr]`、`[ssid]`、`[network]`、`[log]`）；`config/sing-box.json` 由用户直接提供（完整 `sing-box` JSONC、不含 `inbounds`、非空 `outbounds`）。需要订阅转换或定时更新的用户可使用外部工具或模块附带的可选独立示例脚本 `/data/adb/modules/flux-rs/etc/update-subscription.sh`（不被 `fluxd` 运行或调度）。

`configuration` 是运行、诊断和安装共用的配置读取边界。`logger` 按 `[log] level`（`off | error | warn | info | debug`）过滤并在首次实际写入时惰性创建 `run/fluxd.log`（`off` 不创建或写入文件，固定 4 MiB 轮转并保留 1 份）。`layout` 统一私有路径（`/data/adb/modules/flux-rs`、`config/`、`cache/`、`run/`）和原子替换。安装器（`fluxd install`）不停止旧进程也不清扫内核标记对象，仅初始化目录、仅在缺失时经同目录临时文件 + `hard_link` 原子写入默认 `flux.toml`（**不**预写 `sing-box.json`），并以 `O_NOFOLLOW` 直接只读校验现有 `flux.toml`，不维护历史配置迁移层。

`cache/` 与 `run/` 跨重启保留，分别存放持久化引擎缓存（`cache/sing-box.db` 与 rule-set 缓存，无 `cache/sources/`）与运行期锁/日志/IPC。

生效配置全程在内存组装后通过密封匿名内存描述符 `memfd_create`（优先 `MFD_NOEXEC_SEAL`，`EINVAL` 回退；`-c /proc/self/fd/3`）交给 `sing-box check` 与 `sing-box run`，**绝不在磁盘写出含节点凭据的生成文件**（调试可用 `fluxd check --dump` 在 stdout 查看；冷启动仅清扫旧版升级遗留的 `sing-box.<u64>.json`）。

`webroot/index.html` 驻留管理器原域展示实时状态卡片并通过 `fluxd open-ui` 拉起外部浏览器，绝不在特权 WebView 内跳转明文 `http://` 或读取凭据。sing-box 的工作目录仍是数据根；`check` 与 `run` 共用这份 cwd，只为未明确指定的已启用缓存补全 `cache/sing-box.db`，避免改变用户原有相对路径的意义。

CLI 退出码把三件事拆开（见 [`../spec/interaction.md`](../spec/interaction.md)）：请求未送达、权威开关文件已写、运行态已达目标。`stop` 仅在 `daemon.lock` 未持有时把通信失败当成幂等成功，并在那时自己清掉被杀的 daemon 留在内核里的规则与路由。

开发打包解析当前官方 `sing-box` 稳定版源码 tarball 并以白名单标签零补丁重编；仓库根已提交单一 `/Cargo.lock` 并对全部 Cargo 构建启用 `--locked`，候选/发行再通过 `cargo xtask freeze` 写入 `dist/freeze/manifest.toml`（锁定 `source_sha256`、`go_version`、NDK 与 Actions pin），`release` 不在 job 里选 latest（见 [`../spec/engine.md`](../spec/engine.md)）。

## 两个进程

`/data/adb/service.d/flux-rs.sh` 薄启动器委托调用 `/data/adb/modules/flux-rs/service.sh`（模块关闭开机时 `fluxd` 同样在 `Disabled` 下静默监听 `disable` 开关）。`service.sh` 把 stderr 指向 `run/service.log`，只启动一个进程就退场。

- **监督进程**：全程持有 `run/supervisor.lock`（覆盖退避睡眠窗口，确保 `fluxd stop`/升级/卸载绝不与退避复活竞态），持锁后若 `run/service.log` 超过 64 KiB 则安全截断。它在启动时打开自身二进制 inode（`O_RDONLY | O_CLOEXEC`）并通过 `execveat(AT_EMPTY_PATH)`（被 OEM SELinux/seccomp 拒绝时回退 `execve("/proc/self/exe")`）重新执行为 **reactor**（原地升级替换二进制后仍可正常崩溃恢复），之后只等它退出并转发信号。
- **reactor**：启动时调用 `prctl(PR_SET_NAME, "fluxd")` 保持 `/proc/<pid>/comm` 一致，持 `run/daemon.lock`、开控制 socket、拥有全部内核对象、跑水平触发对账循环。杀掉监督进程不影响代理——reactor 拥有一切，它就是那个实例（见 [`../spec/control.md`](../spec/control.md)）。
- **退出与退避**：reactor 崩溃时监督进程按 1/2/4/8/30 s 退避重启（期间选中的应用面对地板，所以第一档 1 s 对用户有意义）；以 `0` 退出（`fluxd stop` 干净完成）时跟着退出 `0`；以 `3` 退出（锁已被别的实例持有）或以 `4` 退出（`SHUTDOWN_INCOMPLETE_EXIT_CODE`，显式停止排空超时仍留待撤出策略）时均**不重启**，原样返回退出码并释放 `supervisor.lock`。

## 失败语义

整个系统最重要的一条规则（见 [`../spec/contract.md`](../spec/contract.md) 与 [`../spec/failures.md`](../spec/failures.md)）：**冷启动能力/引导门控直连，武装之后严格 fail-closed——配置送往代理的流要么被代理，要么不出本机。**

冷启动时先过 `ArmGate`：初始 netns、`bin/sing-box` 动态 ELF 页对齐与同余校验（`flux_core::elf`）、有效 `flux.toml` 与多用户 `packages.list`、存在且有效的 `config/sing-box.json`（含通过 `sing-box check`），以及独立 `unshare(CLONE_NEWNET)` + `fork()` 跨进程 `pidfd_getfd` 能力探针。任一项未满足时保持不写入内核（直连；`sing-box.json` 尚未放置时为干净的未配置 `Inactive`，`last_error: None`），不把不兼容或未配置的手机锁断网。

一旦全部满足，Flux **先武装策略与地板，再启动 `sing-box`**。此后除非开关关闭、`stop` 或 `[ssid]` 暂停，否则任何引擎崩溃、热更新失败、删除 `sing-box.json` 或进程被杀都严格 fail-closed。

| 配置对这条流怎么说 | 它的结局 |
|---|---|
| 直连：未选中、目的在保留集或用户的直连名单里、`[network]` 关掉了默认网络的类别 | **直连**——Android 原本怎么走就怎么走，Flux 不在路径上 |
| 走代理，且有一代引擎在收 | 被代理 |
| 走代理，但没有引擎在收：启动中、换代中、引擎死了、配置被引擎拒绝 | **被留住**：交给本机，没有人接，丢弃或重置并计数。决不交给别的 socket，也决不回落到真实目的 |
| 走代理，但连交给本机都做不到：daemon 死了、锚开不了、这个地址族没有上行 | **无路由**：内核当场拒绝 |

没有第三个产品选项，也没有「失败就直连」这一档：用户选中一个应用，说的就是它的流量要走代理，在引擎坏掉的那一刻把流量送去真实目的地，恰好是用户唯一明确不要的事（[`../philosophy.md`](../philosophy.md)、[`../decisions.md`](../decisions.md)）。没有策略生效时——开关关着、被暂停、冷启动时配置本身无效——内核里没有 Flux 的任何对象，一切直连。

四个结构性的保证，都不是靠检查实现的：

- **daemon 被杀，捕获跟着消失，地板留下。** 锚随 fd 一起被内核收走，挂在它上面的 `local` 路由一并消失；每条 `local` 下面那条 metric 更差的 `unreachable` 不挂在任何设备上，于是轮到它作答。配置说直连的仍然直连，配置说走代理的无路由。监督进程重启 reactor 后，同一次收敛把捕获路由写回去。
- **引擎的生死不碰内核里的任何对象。** 引擎的监听 socket 只是 map 里的四个条目，关闭时自己离开；规则、路由、锚都不动。所以换代期间发起的连接被留住，由下一代接住，而不是趁机直连。
- **任何一次写入之后，每条流要么是旧结局要么是新结局。** 转移顺序是先收窄规则、再改表（按最长前缀优先放路由：同前缀长度先 `throw`、再 `local`、再地板；再按最短前缀优先删陈旧路由：同前缀长度先删地板、再删 `local`、再删 `throw`）、最后按「先跳转目标后 `goto`」的顺序放宽规则（见 [`../spec/control.md`](../spec/control.md) 与 [`../spec/dataplane.md`](../spec/dataplane.md)）。直觉上的「先加后删」或把地板当成 `throw` 排都会在中间制造第三种结局，两次都是性质测试找出来的。
- **一条流不会中途换路。** 任何会把捕获从活着的 TCP 或已连接 UDP（QUIC）连接脚下撤走的写入之前，先用 `SOCK_DESTROY` 重置这些连接，让应用立刻重连，而不是挂在一条半截的路径上（见 [`../spec/dataplane.md`](../spec/dataplane.md)）。

## 状态

reactor 是单线程 epoll，没有周期性轮询，也没有后台订阅工作线程。事件源：rtnetlink、inotify、pidfd、signalfd、控制 socket、timerfd（防抖、独立 `withdraw_timer`、就绪/崩溃退避、SSID 重试），以及 `[ssid]` 非空时的 nl80211 generic netlink。空闲时没有任何唤醒。

三个对外状态：`Disabled`、`Inactive`、`Active`。策略先生效——导向程序挂上、锚建立、规则与路由写好——然后才轮到引擎；进入 `Active` 的唯一途径是一代引擎的四个监听 socket 经过 `pidfd_getfd` 身份核对、登记进 slot。`Inactive` 因此有两种读法，`status` 的 `traffic` 字段把它们分开：`held`（策略生效、没有引擎，选中的应用被留住）与 `direct`（没有策略生效）。

内部不存在平行的影子状态：reactor 依据三项权威输入派生出唯一的 `DesiredMode`（`Shutdown > Disabled > SsidPaused > Run`），引擎生命周期由单一的代数枚举 `EngineState` 表达，对外状态与 `module.prop` 统一经 `Phase::observe` 从已提交事实实时投影（见 [`../spec/control.md`](../spec/control.md)）——只要仍有引擎退场或未验证清零的策略撤回（`withdraw_pending`），绝不谎报 `Disabled` 或 `Paused`。撤回策略只允许发生在 `Shutdown`、`Disabled` 与 `SsidPaused` 三种目标模式下，引擎崩溃或热切换绝不撤回。

**网络变化不是状态机的刺激。** 换网、断网、地址变化只让 `reconcile` 重新读一次事实并写入差异；`Active` 不因此离开。一个地址族没有上行，就没有它的捕获路由，地板作答——和没装 Flux 时应用在那个地址族上没有路由是同一件事。连着 `[ssid]` 列出的 Wi-Fi 时，Flux 走的是开关关掉时那一次转移，只是状态报 `Inactive` 并说明原因。

`[network]` 的 `wifi` / `cellular` 按该地址族**默认网络**的类别独立判定：默认网络是蜂窝而 `cellular = false`，这个地址族既不挂捕获路由也不放地板，选中的应用在那里直连，`status` 会写明；无默认上行的地址族保留其 `RTN_UNREACHABLE` 地板。热点代理因 AOSP IPv6 tether offload 的永久边界已移出产品范围（`hotspot` 键解析拒绝）。`self_addr` 同步严格按「先加新地址 → reconcile → 成功后删旧地址」三步执行，避免换网窗口误放。

`Active` 只描述本地机制就绪；网络策略与可达性证据见 [`network-policy.md`](network-policy.md)。
