# 1.0.0-rc.5 交付路径

> 计划层（AUTH-0）。落地前与代码不一致时，以本文的目标形状为准；落地后合同进 `spec/`，本文归档或删除。
>
> rc.4 已经把**唯一数据面**换成 `LOCAL_OUT` `.ko` + 内核 `nf_tproxy`。对本机勾选 App 的原包，这是已知最短解。rc.5 **不换捕获点**。
>
> **本轮主题：完善、优化、更深层次的思考。** 三件事一起做：把旧路从代码和合同里挖干净；在这条 TX→RX 通路上创新与测量；按根因修缺陷。禁止用「再换一条钩子」假装创新。

---

## 0 身份

| 项 | 值 |
|---|---|
| 设计对照 | `docs/plan/rc4.md`（C13 已锁定，日用已装：§0.6.48） |
| 设计日期 | 2026-09-18 |
| 工作区版本 | 仍是 `1.0.0-rc.3`（rc.4 批 7 命名未做；本 RC 末批命名 `1.0.0-rc.5`） |
| 正式 1.0.0 门 | 改到 **rc.5 完成之后** |

仍禁止：TUN、cgroup、打补丁的引擎、用户可见 `backend=`、iptables/fwmark 兜底、LAN/热点第三入口、物理口 TCX。失败仍是 Direct，不回退 veth。热点是**新捕获身份**（源 IP/MAC / 转发），不在本 RC 开口。

## 1 rc.4 留下的双真相（完善：消灭它）

运行中的包已经走 LOCAL_OUT。仓库里仍有第二条「现行」叙述：

| 层 | 仍把 veth/TC 当现在的事 |
|---|---|
| 代码 | 批 2 已删创建路径（§0.6.53）。批 5 已把 Phase 3/5/6/7 对准 LOCAL_OUT。批 6 产品不再嵌入 BPF 分类器 |
| 合同 | 批 3–4b 已折：LOCAL_OUT 主文、`miss_*`、§2.4 TX→RX、`[interfaces]` 非捕获门 |
| 投影 | `architecture.md` 画 LOCAL_OUT；`status` 不再把 interfaces mode 写成捕获策略 |
| 观察 | 已改（§0.6.52）：`status` 打印 kmod `seen`/`stolen`/`miss`；`stolen>0` 不再谎称 listener 不在 |

这不是风格问题。PHIL-4：同一事实两个可写的家，下一个会话会按旧文把 veth 接回去。

## 2 本路上的技术创新与更深探索

捕获点、`nf_tproxy`、fd 绑 `live` 已经定了。创新不在「再找一个更早的钩子」，而在把 **TX skb 变成可被本机 TPROXY 收下的 RX skb** 做成可陈述、可测量、不可表示错误的机制。

本项目里「创新」的合格形状（PHIL-8）：组合内核里已有的能力，接到产品那句话上，并用设备证伪假的更短路。不合格：发明 GKI 里不存在的 helper、在模块里做规则引擎、把两个身份糊进一个钩子。

### 2.1 已锁定、不再当探索题

- 不在 `LOCAL_OUT` 栈上调用 `ip_local_deliver` / `ip6_input`（§0.6.39）。worker + 本机 dst 是形状，不是绕法。
- 每个选中数据包仍须 `NF_STOLEN`：App 的 socket 一直是发送方。探索的是查找/线性化/排队的成本，不是少偷。
- 不在 kmod 做 SK_STORAGE / DRAINING 第二份策略。取消勾选的根因是分裂的 TCP，对策是 `SOCK_DESTROY`。
- 不为热点去挂 `NF_INET_FORWARD`。

### 2.2 值得挖的问题（先问，再写进合同）

每一项必须能回答 PHIL-10，且带 GOV-2 证据。证伪了就进 `review-log`，不要留半截 `#if`。未测百分比不进蓝图（§14.3）。

| 问 | 允许的答案形状 | 禁止的答案 |
|---|---|---|
| TX→RX 还缺哪些不变量？ | 目录：GSO/UFO、`CHECKSUM_PARTIAL`、encapsulation、IPv6 扩展头、`IP6CB.nhoff`、分片。每条有「做了什么 / 测了什么 / 失败时哪个计数」 | 再遇到一种包就加一个 `if` |
| 出接口策略在 LOCAL_OUT 上是什么意思？ | 已落地 §0.6.56：`state->out` 才是路由后出接口；`skb->dev` 在 `LOCAL_OUT` 通常未设。产品句是 UID，不按网卡过滤。`[interfaces]` 解析但不执行 | 再挂物理口 clsact；在 `skb->dev` 上过滤；假装 `status` 里的 interfaces 仍是捕获门 |
| 选中路径的钱花在哪？ | 设备上拆：钩子、排队、`linearize`、checksum、`nf_tproxy` lookup、`ip_local_deliver`。对照的是本路各段，不是已删除的 veth | 把未选中地板的「噪声内更便宜」写成加速宣传 |
| 排队能否更短，仍不在钩子里投递？ | 测量 `schedule_work` vs 其它**进程上下文**投递；队列满必须可见 | `local_bh_disable` 后在 `LOCAL_OUT` 里投递；无测量加大 `STEAL_QMAX` |
| `nf_tproxy` 每包 lookup 能否更便宜？ | listener 已在 ioctl 里；ESTABLISHED 查找是否可少做、引用如何放。要对照内核 TPROXY 的所有权，不能自己缓存一个会 stale 的 `struct sock *` | 把 listener sock 存成模块全局裸指针当快路径 |
| 未选中 UID 表：二分是否仍是地板？ | 1024 项二分已为 ABI 上限服务。只有测量证明热点在未选中路径，才考虑更短的结构 | 为「看起来更快」改回开寻址或加 LRU |

GSO 复位（`linearize` 之后 `skb_gso_reset` 再 `checksum_help`，§0.6.48）挡住了 `skb_warn_bad_offload`。UDP `UDP_SEGMENT` 还要把超级帧拆成原来的数据报（`skb_gso_segment`），不能只复位。探索的是**同一目录里还没写上的行**。

### 2.3 优化怎么才算优化

未选中地板已测：相对 sendto 噪声不可分（`tools/phase0/results/2026-09-18-sm-s9180-local-out-floor.txt`）。本 RC 的性能工作在**选中手交**：少一次无意义的 linearize、少一次失败后的黑洞、让队列满和 checksum 失败出现在 `status` 里。

优化落地的判据：改完之后，同一设备上选中路径的失败计数下降或分段耗时下降，且未选中路径不回归。否则回滚，记证伪。

## 3 清理、质量、根因（完善）

### 3.1 清理遗留，避免屎山

删的是 **创建旧对象的能力**，不是 **按身份清 leftover 的能力**（PHIL-5、§8.7 步骤 2）。冷启动仍须能从内核认出并删掉 `flxrs*` / pref 100 / `flx_` 过滤，因为用户会从 rc.3 ZIP 升级。

BPF 分类器不再是数据面。产品二进制不再为一条走不到的路嵌入程序。算法正文从合同现行条款里撤出（章节号不重排，标明 superseded），需要查阅时去 `history/` 与当时的 `bpf/flux.bpf.c`。

### 3.2 代码质量

- `bpf_ready`、BPF `Counter`、TC Phase 套件这些名字要改到与对象一致，或删掉。
- Linux clippy 与设备 Phase 套件必须测**现在的**对象，禁止 skip 当通过。
- 产品只承认 `FLUXRS_STAGE=6`。S2–S5 是证伪台阶，不得再作为可装默认。

### 3.3 从根因修，不打补丁

| 现象 | 不是根因 | 根因 | 做法 |
|---|---|---|---|
| `status` 说没在捕获 | 改文案 | 观察语言仍是 BPF `Counter`，kmod 被塞进旧槽 | `GET_STATUS` 原样投影；禁止用 `admit==0` 推断 listener |
| TSO 大包丢 | 对 GSO 特判 drop | `linearize` 不清 `gso_size`，`checksum_help` 拒绝 | 已修：复位是 TX→RX 不变量（§0.6.48） |
| UDP GSO 合成巨包 | 测试改成收一个 1024 字节 | `skb_gso_reset` 丢掉分段；QUIC/TPROXY 要的是原来的数据报 | 批 5：worker `skb_gso_segment` 后再投递 |
| reload 后选中 App Direct | 加大 connect 超时 | `publish_inactive` `CLEAR_UIDS`，`publish_active` 只翻 userspace `active` | 批 5：`publish_active` 再 `SET_UIDS` |
| 取消勾选后半截流量直连 | 在 kmod 做 DRAINING | 不偷之后旧 TCP 仍发往原目的 | 讲清 §7.6；`SOCK_DESTROY` 失败必须可见；不完整 dump 仍一张都不拆 |
| 队列满时选中包「有时直连」 | 加大队列 | `STEAL_QMAX` 时曾 `NF_ACCEPT`，选中流量静默漏到 WAN | 批 4：`miss_queue` + `NF_DROP`（PHIL-6） |
| `miss_listener` 一个桶 | 再加日志 | checksum / 无 listener / dst / 非 transparent 混在一起 | ioctl 拆原因，或至少分计数 |
| Phase 5/6 绿 | 继续 skip | 套件描述的是已删除的 TC 对象 | 批 5：ioctl / origdst / GSO / 无 veth；禁止 skip 当绿 |
| `disable` 后仍有 fluxd | 再杀一次 | 开关文件与进程生命周期不是同一事实 | 查 `service.sh` / 监督进程；不要用心跳巡检（PHIL-3） |
| **status** 仍显示 interfaces 策略 | 在 UI 里删掉这行 | 旧数据面按出接口 attach；kmod 未执行 | 批 4b：`[interfaces]` 不是捕获门；非空清单 `interfaces_ignored`；不在 `skb->dev` 上过滤（LOCAL_OUT 时它还不是出接口） |

## 4 批次

每一批结束宿主门禁绿；改设备状态另要既有授权。不为下一批预建 trait。批与条款一起改（AUTH-7.2），章节号不重排。探索项证伪了就停在那一批，不把 `#if` 带进下一批。

| 顺序 | 做什么 | 退出条件 |
|---|---|---|
| **0** | 本文；进度指向本文件 | 主题含完善、优化、本路更深探索。**不改运行中数据面** |
| **1** | 观察只有一个家：`fluxd status` / hints 投影 kmod `GET_STATUS` | 已落地 §0.6.52。`stolen`/`selected_seen`/`miss_*` 不再冒充 BPF `assigned`/`admit` |
| **2** | 删除创建 veth/物理 TC/RPDB 100/table 20260/`rp_filter` 启动门的代码。保留按身份清 leftover | 已落地 §0.6.53。`Manager` 热路径调不到 `create_veth`。`bpf_ready` 改为 `kmod_ready` |
| **3** | 合同与投影折成现行通路。veth 算法条款标明 superseded，不删号 | 已落地 §0.6.54。读者不必叠 C13 夹注。`guide/architecture.md` 画 LOCAL_OUT。`doc-check` 绿 |
| **4** | 钩子加深：失败原因、队列溢出可见、只编 stage 6、§7.6 只讲 `SET_UIDS`+`SOCK_DESTROY` | 已落地 §0.6.55。`miss_listener` / `miss_queue` / `miss_prepare` / `miss_dst` 分计数；队列满 `NF_DROP`；设备上取消勾选 `sock_destroy: destroyed=2 gone=0` |
| **4b** | 本路探索：TX→RX 目录、出接口语义、选中路径分段成本、投递调度（仍禁止钩子内 deliver） | 已落地 §0.6.56。目录为蓝图 §2.4。`[interfaces]` 从捕获语义删除（非空则 `interfaces_ignored`）。选中分段 ns 噪声内不可分。保持 `schedule_work` |
| **5** | 设备套件对准唯一数据面 | 已落地 §0.6.57。SM-S9180 `PHASE_SUITES_OK`。Phase 3：无 `flxrs*`、`steal_ready`。Phase 5：`SET_BYPASS` 四分组。Phase 6：IPv4 origdst + UDP GSO 四段 + 官方引擎（uid 2000 IPv6 `ENETUNREACH` 打印跳过）。Phase 7：origdst、世代隔离、SIGKILL Direct。根因：`ENOENT` 重试、UDP `skb_gso_segment`、`publish_active` `SET_UIDS` |
| **6** | 产品不再嵌入走不到的 BPF 分类器 | 已落地 §0.6.58。`FLUX_BUILD_BPF` 不是日用/`package` 前提。现行 `LiveControl` 不含 `flxrs0_ifindex`/`flxrs1_ifindex`。`fluxd check` 不再 `BPF_PROG_LOAD`。SM-S9180 `PHASE_SUITES_OK` |
| **7** | 工作区命名 `1.0.0-rc.5` | `Cargo.toml` / `module.prop` 同源。不在本批改数据面 |

## 5 禁止（本 RC 最容易伪装成创新）

- 为「少一次排队」把投递搬回 `LOCAL_OUT` 钩子。
- 为「粘性」在 kmod 做 SK_STORAGE / DRAINING。
- 为 LAN/热点对称去挂 `FORWARD`。
- 把 listener `struct sock *` 做成跨 ioctl 的裸缓存。
- 把 TC 套件 skip 留到 1.0.0。
- 用户可见 `backend=`，或「先加载 BPF 看看」。
- 用周期 `SOCK_DIAG` / `pidof fluxd` 当死亡检测。
- 改官方 sing-box；把模板 `log.level` 当数据面证据。
- 未测量就宣称选中路径更快。

## 6 PHIL-10

1. 不新增用户可编的钩子参数、队列长度、stage。
2. 观察映射用类型收掉，而不是再加 hint 规则。
3. `bpf_ready`、接口策略这类名与事实不符的字段让无效状态可表示——接到本路或删掉。
4. 不为 leftover fluxd 加轮询；查开关与监督进程的事件。
5. 捕获是否发生只以 `GET_STATUS` + 钩子行为为准。选中成本只以本路分段为准。
6. 删 leftover 仍按内核身份，不按「我们记得建过」。
7. 队列满对选中流量是 `NF_DROP` + `miss_queue`，禁止再 `NF_ACCEPT` 漏到 WAN。
8. 不把 iptables TPROXY、dummy `netif_rx`、cgroup 快照、已删除的 veth 从参考实现搬回来。探索只组合仍存在的内核能力。
