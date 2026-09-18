# 架构

> **投影。** 给实现者的一页定向图：系统为什么长这个样子，而不是怎么操作它。合同是 [`../spec/blueprint.md`](../spec/blueprint.md)；本文与它冲突时，错的是本文。

蓝图只有一份，没有增量层。曾经叠在基线上的两份增量已折入正文，原件冻结在 [`../history/`](../history/)；每个退役的 `R09x` 编号现在由哪一节承载，见蓝图开头的对照表（`../authoring.md` AUTH-7.2）。

## 形状

```text
┌──────────────────────────────────────────────────────────────┐
│ 被选中的 app                                                  │
└───────────────────────────┬──────────────────────────────────┘
                            │ connect() / sendmsg()
┌───────────────────────────▼──────────────────────────────────┐
│ NF_INET_LOCAL_OUT（GKI 代 fluxrs.ko）                         │
│   sk_uid 二分；命中后再看旁路前缀 / 本机地址                   │
│                                                               │
│   未选中 / 旁路 / live=0 ──────────────► NF_ACCEPT（直连）     │
│   选中 ────────────────────────────────► NF_STOLEN            │
└───────────────────────────┬──────────────────────────────────┘
                            │ workqueue（离开 LOCAL_OUT 栈）
                            │ GSO → skb_gso_segment；linearize → skb_gso_reset
                            │ checksum → scrub → loopback 本机 dst → nf_tproxy
┌───────────────────────────▼──────────────────────────────────┐
│ ip_local_deliver / ip6_input                                  │
│   TCP SYN / UDP ─► 赋给官方 TPROXY listener                   │
│   已建立 TCP ───► 内核按原四元组找到已 accept 的子套接字       │
└───────────────────────────┬──────────────────────────────────┘
                            │
┌───────────────────────────▼──────────────────────────────────┐
│ sing-box tproxy inbound（官方二进制，IP_TRANSPARENT）           │
└──────────────────────────────────────────────────────────────┘
```

没有 veth，没有物理口 TC 捕获，没有 pref 100 / table 20260。`[interfaces]` 已从 schema 删除，出现即解析失败。冷启动仍按身份删 leftover `flxrs*` / `flx_` 过滤，因为用户会从旧 ZIP 升级。

## 为什么是这个形状

两条事实——都来自第一手源码和真机实测——排除了所有替代方案：

1. **UDP 的原始目的地址在 cgroup hook 里拿不回来。** `IP_RECVORIGDSTADDR` 这个 cmsg 是内核在 `udp*_recvmsg` 里读包自己的 IP 头产生的；`BPF_CGROUP_UDP4_RECVMSG` 程序只能改写交还给用户态的 sockaddr。所以任何"既保留真实目的地址、又不改引擎"的设计，都必须让真实的包头到达 listener。
2. **一次性的 cgroup 快照建立不了安全的所有权边界。** Phase 0 的干净快照里 root cgroup 没有任何 `SOCK_ADDR` attach，尽管 AOSP 的程序已经加载；Android 可以动态 attach 它们，而一个 `flags=0` 的祖先会阻止后代共存。所以 Flux 从不 attach cgroup BPF，也不去争那些槽位。

内核 `nf_tproxy` 同时满足两条：它把 listener 赋给 skb，再从本机入口交给栈，一个 L3/L4 字节都不碰。捕获点在 `LOCAL_OUT`，身份是 socket UID，不是出接口上的 clsact。投递必须离开 `LOCAL_OUT` 调用栈（workqueue + 本机 dst）；在钩子里直接 `ip_local_deliver` 已证伪（§0.6.34）。

曾经的 TC egress → 专用 veth → `bpf_sk_assign` 是上一版唯一数据面。C13 把它换成这条路。算法正文标 superseded，编号不删。

## crate

| crate / 树 | 内容 | 约束 |
|---|---|---|
| `flux-core` | 配置、selector、CIDR、ABI 镜像、kmod UAPI、wire 类型、版本算术、节点解析/组装、订阅精修、SSID 判定、§26 Planner | 无 `libc`、无系统调用、`unsafe` 禁止。测试在任何主机上跑 |
| `fluxd` | reactor、netlink、GKI 代模块加载、leftover 清理、引擎监督、监督进程 | 唯一碰内核的 crate |
| `kmod/` | GKI 代 `fluxrs.ko`：`LOCAL_OUT`、sk_uid、`nf_tproxy`、`/dev/fluxrs` | 不是 crate；Ylarod DDK 按代编译；`fluxd` 用 `finit_module` 加载 |
| `xtask` | 构建、打包、冻结清单、发布、文档机检 | 只在开发主机上跑，不发布 |

`fluxd → flux-core`，`xtask → flux-core`，永不反向。没有 platform、testkit、backend-registry 这类 crate，也没有为单一实现准备的 trait 抽象层。

两条内部边界是承重的，继承自旧仓库的过度设计审查：原始 netlink 报文的构造只在 `fluxd/src/netlink/`，原始 `bpf(2)` 只在 `fluxd/src/bpf/`（批 6 之前仍为 leftover 程序身份服务）。调用方看到的是 `load_module`、`set_uids`、`set_listeners`、按身份 `delete_link`，从来不是 `nlmsghdr`。热路径调不到 `create_veth`。

模块接口与状态归属见蓝图 §10.2；不为单一实现引入公开 trait。加载器自己执行内核前置检查，所以 `fluxd check`、守护进程和设备测试走同一条规则。时间格式化由日志和诊断共用的 `time` 模块提供，诊断代码不再反向依赖 reactor。

## 节点来源共享一条生成路径

```mermaid
flowchart LR
    C[flux.toml 与可选 advanced.toml] --> P[一次解析的不可变候选]
    P --> M[有序手工节点与远端来源]
    F[单个抓取 worker] --> R[待验证响应]
    K[来源标识对应的原始缓存] --> R
    M --> N[统一节点池]
    R --> N
    N --> T[原始模板填充与运行参数补全]
    T --> E[现有 engine 检查和激活事务]
    E --> K
```

来源类型在解析边界决定，不靠抓取失败后猜格式。HTTP 订阅和 HTTP 手工代理有明确写法；本地节点文件只贡献手工节点。清洗与分组正则随候选编译，手工名保留。来源顺序和身份属于纯逻辑层。

`configuration` 是运行、诊断和安装共用的配置读取边界。`subscription` 管理有界的单个抓取批次和候选快照（批次墙钟 60s、总正文 8 MiB，不是每源 8 MiB）；reactor 只协调一次引擎事务。迟到结果按 fetch epoch 丢弃。缓存以准确 URL 的 SHA-256 命名，移除正文与 URL 标记的双文件一致性问题。只有接受后的原始响应才持久化，没有缓存索引或精修缓存。

`logger` 自己持有文件、字节计数和保留策略，在写入时轮转。`layout` 统一私有路径和原子替换。安装器持有 daemon 的同一把锁，使用 `flux-core::migration` 准备两个 TOML 文档，验证和备份后先写进阶文件，再写主文件；运行循环不承担迁移工作。

`run/` 跨重启保留，集中机器产物。sing-box 的工作目录仍是数据根；`check` 与 `run` 共用这份 cwd，只为未明确指定的已启用缓存补全绝对路径，避免改变用户原有相对路径的意义。

CLI 退出码把三件事拆开（`docs/spec/interaction.md` §27.3.4）：请求未送达、权威开关文件已写、运行态已达目标。`stop` 仅在 `daemon.lock` 未持有时把通信失败当成幂等成功。

开发打包仍解析当前官方 engine；候选/发行先 `cargo xtask freeze` 再构建，`release` 不在 job 里选 latest（§13.5）。

## 两个进程

`service.sh` 只启动一个进程就退场。那个进程是**监督进程**：它把自己的二进制（`/proc/self/exe`）重新执行一遍作为 **reactor**，然后只做两件事——等它退出、转发信号。reactor 才是蓝图其余部分描述的那个守护进程：持 `run/daemon.lock`、开控制 socket、拥有全部内核对象、跑状态机。reactor 崩了，监督进程按 1/2/4/8/30 s 退避重启它；reactor 以 0 退出（`fluxd stop`），监督进程跟着退出；reactor 以 3 退出（锁已被别的实例持有），监督进程不重启。杀掉监督进程不影响代理——reactor 拥有一切，它就是那个实例（§13.2.2）。

## 失败语义

整个系统最重要的一条规则：

| 时机 | 失败时 |
|---|---|
| 还没有 `NF_STOLEN`：未选中、旁路、`live=0`、无 listener ioctl | `NF_ACCEPT`——这条流 / 这个报文直连 |
| 已经 `NF_STOLEN` | 必须投递给本机 TPROXY，或丢掉。禁止再从 App 的 socket 漏到原目的 |

没有第三个产品选项。入场之后回落到真实目的地址会泄漏用户要求代理的流量。队列满时钩子 `NF_DROP` 并计入 `miss_queue`，选中流量不漏到 WAN。

关闭 `/dev/fluxrs`（含 `SIGKILL` fluxd）把 `live` 清零，钩子回到 `NF_ACCEPT`。

## 状态

reactor 是单线程 epoll，没有周期性轮询。事件源：rtnetlink、inotify、pidfd、signalfd、控制 socket、timerfd、订阅工作线程的 eventfd，以及 `[ssid]` 非空时的 nl80211 generic netlink（§10.4）。

三个顶层状态：`Disabled`、`Inactive`、`Active`。进入 `Active` 的唯一途径是引擎 4/4 套接字就绪、且 `/dev/fluxrs` 已打开、`steal_ready`、listener ioctl 已写。离开它的第一个动作永远是清 UID / `live` 语义上的停偷。连着 `[ssid]` 列出的 Wi-Fi 时，Flux 走的就是开关关掉时那一次转移——停引擎、留模块、等事件——只是状态报 `Inactive` 并说明原因（§29.5）。

捕获不再挂在物理口 `clsact` 上，所以 netd 删 clsact **不再**是日用的捕获侧漂移。leftover `flx_` 过滤仍按身份删除，不按「我们记得建过」。

**定时计划也有唯一来源。** 用户配置派生出订阅刷新计划，timer 直接执行这份计划；抓取失败不取消计划，重设间隔不回读旧策略。路由恢复可额外触发一次抓取，但路由状态不等于校园认证或互联网可达性。`Active` 只描述本地机制就绪；网络策略与可达性证据见 [`network-policy.md`](network-policy.md)。
