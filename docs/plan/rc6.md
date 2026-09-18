# 1.0.0-rc.6 交付路径

> 计划层（AUTH-0）。落地前与代码不一致时，以本文的目标形状为准；落地后合同进 `spec/`，本文归档或删除。
>
> 不换捕获点：`LOCAL_OUT` + `sk_uid` + 内核 `nf_tproxy` 仍是唯一数据面。
>
> **本轮主题：把 `.ko` 之后的架构收成四个面，把死路从代码、观察和门禁里挖净。**
>
> 所有者 2026-09-19 锁定 GOV-1.2（§1）。无 ADB：本 RC 只跑宿主门禁，全量实机测试放在 rc.6 命名之后集中做。

---

## 0 身份

| 项 | 值 |
|---|---|
| 设计对照 | `docs/plan/rc5.md`（批 0–7 已落地；工作区 `1.0.0-rc.5`） |
| 设计日期 | 2026-09-19 |
| 工作区版本 | `1.0.0-rc.6` |
| 正式 1.0.0 门 | 仍在本 RC **之后**。签署动作另请 GOV-1.2（设备安装 + 对外发布） |

仍禁止：TUN、cgroup、打补丁的引擎、用户可见 `backend=`、iptables/fwmark、物理口 TC/TCX 复活、把两个捕获身份糊进一个钩子。失败仍是 Direct，不回退 veth。

本文件吸收 rc.5 之后几次会话的结论：所有者口中的「分流器」是进 sing-box **之前**的准入（App / CIDR / SSID / 曾经的接口），不是引擎里的 route / DNS / outbound。

---

## 1 已锁定的 GOV-1.2（2026-09-19）

本项目是 rc 测试、尚未发行。所有者选定**激进策略**：重大变革不考虑配置兼容，以失败信息和文档通知。后续发行后同样不维护旧键。

### 1.1 `[interfaces]`：删除，出现即失败

捕获身份是 UID，不是网卡名。该表从 schema 去掉。`flux.toml` 里若仍有 `[interfaces]`，解析失败并点名「已删除，按 App UID 捕获，删掉该表」。不降为兼容键，不搬进 `advanced.toml`，不在 kmod 里按 `state->out` 接回去。

### 1.2 上行类别：本 RC 不买

「只在 Wi-Fi 代理 / 蜂窝直连」仍无法用 `[ssid]` 表达（无 Wi-Fi 时该维不发言）。本轮不增加 `[uplink]`，也不做 kmod-fine 出接口 ioctl。热点仍是第二条捕获身份，见 §5。

### 1.3 VPN：公开为边界，不提供开关

选中 App 与系统 VPN 不叠加：`LOCAL_OUT` 在包进入 VPN TUN 之前按 UID 判定。需要走系统 VPN 的 App 从 `[apps]` 去掉。不提供「VPN 优先」开关。使用者通常也不会叠两套。

合同：就地改 §3.5（AUTH-7.2）；§1.3 非目标里「nesting inside / taking over a VPN TUN」保留，并写明选中流量不会到达该 TUN。

---

## 2 四个面（目标形状）

| 面 | 在哪 | 唯一问题 |
|---|---|---|
| **admission 准入** | kmod `LOCAL_OUT`，每包 | 这个包属不属于勾选 App（再加 CIDR 旁路） |
| **capture 交付** | kmod worker | TX skb 如何变成可被本机 TPROXY 收下的 RX skb。出口只有投递或丢并计数 |
| **split-engine 引擎** | 官方 sing-box | route / DNS / outbound。Flux 不进入 |
| **glue 粘合** | fluxd | 把世界译成三个面的输入：ioctl、生成配置、`SOCK_DESTROY` |

**「分流器」= admission（加 glue 里的策略解析），不是 split-engine。** apps / cidr / ssid（以及可能的 uplink）决定进不进引擎；规则和节点永远是 sing-box 的。

### 2.1 每包还是整机

- 能在一个 skb 上一次比较答完、答错机制会坏 → **kmod 每包**。今天恰好三样：UID、bypass、listener 是否存在。
- 跨包、跨时间、要解析用户文本 → **fluxd 整机**。`[ssid]`、订阅、世代、`SOCK_DESTROY`、包名、leftover。
- 新维度先问整机暂停能不能表达。能，就进 fluxd（零每包、零 ABI）。不能，才考虑新 ioctl。

H0–H4 顺序是接口的一部分：未选中地板「不解析 L3」依赖 UID 先于任何 L3。本 RC 不动这个顺序。任何新维度必须说明插在 H 几之后，且未选中成本为零。

### 2.2 观察一个家

`GET_STATUS` 是唯一数据面 UAPI。`control_wire::Counters` 不得再同时住 kmod 六字段和 BPF 十八个恒零槽；`counter_hints` 不得再用 `admit_tcp+admit_udp` 去猜 listener。目标：`KmodCounters` 与 ioctl 一字不差；每个 `miss_*` 一句唯一的话；删 BPF fault ring（`TOK_BPF_RING` 等的是一个永不发生的事件）。不加 per-flow ringbuf。

crate 名 `flux-core` / `fluxd` 不改（D11：Windows 可测纯逻辑 vs Linux 守护进程，不是因为 BPF）。

---

## 3 缝怎么改（工程，GOV-1.1）

**reactor 里不应出现任何「内核对象应该长什么样」的知识。** 它对 dataplane 只学：`load` / `publish(PolicyEpoch)` / `arm` / `disarm` / `status`。kmod 就绪是布尔（fd 已开 + `steal_ready`），不是附着状态机。删除 `tc_verify_timer`、`handle_tc_verify`、立刻 `Complete` 的 `attachment.rs`、日志里的 Phase 6 TC。

**`bpf/` 缩成 leftover 身份，不要缩过头。** 删 ELF 解析、map 创建、BTF、ringbuf。保留 `bpf(2)` 只读包装 + 名字表，按内核 dump **现证**所有权再删 `flx_`（PHIL-5）。目标接口近似 `purge_leftovers`。不留假 `trait Dataplane`（一个 adapter 不是缝）。`netlink/` 仍是原始报文的唯一构造处。

**ioctl 顺序写进类型，不靠注释：** `SET_BYPASS` 先于 `SET_UIDS`；取消勾选先改 UID 再 `SOCK_DESTROY`；`publish_active` 必须重发 `SET_UIDS`。`PolicyEpoch` 只能经一个构造函数产生。

**GOV-4.2 真相源：** 活着的 ABI 是 `kmod/fluxrs.h` ↔ `flux-core::kmod_uapi`。`abi-check` 对 `fluxrs.h`；`flux_abi.h` 只留 leftover 名字。按 GOV-3 在 `review-log` 留痕。

Linux clippy 靠删死代码变绿，禁止 `#[allow(dead_code)]` 充绿。

---

## 4 批次

每一批结束宿主门禁绿。不为下一批预建 trait。批与条款一起改（AUTH-7.2），章节号不重排。无 ADB，设备套件本 RC 只保证能编。

| 顺序 | 做什么 | 退出条件 |
|---|---|---|
| **0** | 本文；GOV-1.2 锁定；进度指向本文件 | §1 已锁；四个面写清 |
| **1** | 观察收口：`KmodCounters`；删 BPF 十八槽与跨字段 hint；拆 fault ring | `status` / JSON 只投影 `GET_STATUS`；hints 一句对一个 `miss_*` |
| **2** | reactor 去掉 TC 附着：删 `attachment.rs`、`tc_verify_*`、Phase 6 TC 日志 | dataplane 对 reactor 只剩四动作一快照；`begin_attachment` 不存在 |
| **3** | `bpf/` 缩成 leftover；GOV-4.2 迁到 kmod UAPI | 产品编译路径无 ELF/map/BTF/ringbuf；leftover 仍按身份删；`abi-check` 对 `fluxrs.h` |
| **4** | 删除 `[interfaces]`；`status` 去掉 `ifaces` 策略投影；§3.5 写成 VPN 不叠加 | 该表导致解析失败并点名；出厂模板无此表；`interfaces_ignored` 不存在 |
| **5** | 命名与注释对齐；Linux clippy `-D warnings` 靠删除变绿 | CoreDrift / `capture_interface_ready` 等名与事实相符 |
| **6** | 工作区命名 `1.0.0-rc.6` | 已落地 §0.6.67。`Cargo.toml` / 派生 `module.prop` 同源。未改数据面 |

批 0 不改运行中数据面。

---

## 5 延期，并留下缝

| 项 | 为什么现在不做 | 将来插在哪 |
|---|---|---|
| 热点 / USB / 蓝牙共享 | 第二个捕获身份，不是 UID 的扩展。承诺前必须先用只读探针证伪：硬件 / eBPF tether offload 是否让包不到 `NF_INET_FORWARD` | 同一 `.ko` 第二只 `nf_hook_ops`，同一 fd 绑 `live`，**独立 ioctl 与独立计数**。探针为假则写成永久边界，不写钩子 |
| 上行类别 §1.2② | 等所有者要 | `[uplink]` 与 `[ssid]` 同形，都是 §26 `Inactive` 输入 |
| kmod-fine 出接口 §1.2③ | ② 不够再评估 | 第五 ioctl；H2 与 H3 之间一次查表 |
| 正式 1.0.0 | 发布工程门，不是架构改造 | RC6 清理完成后具备条件；签署另请 GOV-1.2 |

热点与「只在 wlan 代理」不要共用一张表：下游出网口经常是蜂窝，复用本机出口名单会把客户端误判成直连。

---

## 6 禁止（本 RC 最容易伪装成架构）

- 把 `[interfaces]` 搬进 `advanced.toml`，或降回兼容键/警告。该表只许解析失败。
- 按 `skb->dev` 或（未买 §1.2③ 时）`state->out` 过滤。
- 在同一个钩子里放 UID 和转发身份。
- 在证伪 tether offload 之前承诺热点。
- 复活 TC / veth / TCX / iptables / fwmark / cgroup / TUN。
- 把 kmod 字段别名到 BPF 名；用 `admit==0` 推断 listener。
- `#[allow(dead_code)]` 充绿。
- leftover 退化成「名字看起来像我们的」。
- 重命名 crate；改官方 sing-box。
- 自行完成 1.0.0 签署。
- 删或重排 `§` 编号。

## 7 PHIL-10

1. 不把网卡名、队列长度、stage、ifindex 暴露成用户可编的机制旋钮。
2. 观察用类型收口，不靠再加 hint 规则。
3. `attachment_ready`、interfaces 策略这类名与事实不符的字段让无效状态可表示——接到本路或删掉。
4. 不加心跳、周期 `SOCK_DIAG`、上行类型轮询。
5. 捕获是否发生只以 `GET_STATUS` + 钩子行为为准。
6. 删 leftover 仍按内核身份。
7. 未选中地板仍是 UID 未命中即 `NF_ACCEPT`，不为新维度解析 L3。
8. 探索只组合仍存在的内核能力；不把已删除的 veth 从参考实现搬回来。
