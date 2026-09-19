# 1.0.0-rc.7 交付路径

> 计划层（AUTH-0）。落地前与代码不一致时，以本文的目标形状为准；落地后合同进 `spec/`，本文归档或删除。
>
> 不换捕获点：`LOCAL_OUT` + `sk_uid` + 内核 `nf_tproxy` 仍是唯一数据面。热点若成立，是**同一个 `.ko` 的第二只 `nf_hook_ops`**，不是第二条数据面。
>
> **本轮主题：把「勾选 App 的流量」扩成三个捕获身份——本机 Wi-Fi、本机蜂窝、下游转发——用 `[capture]` 三个角色布尔表达，网卡名与 ifindex 一个都不交给使用者。**
>
> 所有者 2026-09-19 锁定 GOV-1.2（本文第 1 节）。上一轮 SM-S9180 全量实机套件已跑通（§0.6.68）。

---

## 0 身份

| 项 | 值 |
|---|---|
| 设计对照 | `docs/plan/rc6.md`（批 0–6 已落地；工作区 `1.0.0-rc.6`；SM-S9180 `PHASE_SUITES_OK`，§0.6.68） |
| 设计日期 | 2026-09-19 |
| 工作区版本 | 仍是 `1.0.0-rc.6`。`1.0.0-rc.7` 在本轮**最后一批**才命名，且那一批不改数据面 |
| 立案记录 | §0.6.69 |
| 正式 1.0.0 门 | 仍在本 RC **之后**。签署动作另请 GOV-1.2（设备安装 + 对外发布） |

仍禁止：TUN、cgroup、打补丁的引擎、用户可见 `backend=`、iptables/fwmark、物理口 TC/TCX 复活、`[interfaces]` 以任何形态回来、把两个捕获身份糊进一个 `nf_hook_ops`。失败仍是 Direct。

---

## 1 已锁定的 GOV-1.2（2026-09-19）

激进无兼容不变：产品未发行，重大变革不做配置兼容键，只以**解析失败并点名**加文档通知。

### 1.1 产品句子扩宽一次（PHIL-0）

PHIL-0 的句子是「勾选 App 的流量」。热点把它扩成**第二个身份**：下游客户端的转发流量没有 `sk_uid`，判据是「这个包正在被本机转发」。这是产品能力边界的变化，不是 UID 的推广，因此写在这里而不是当作实现细节。扩宽只发生一次，粒度只有整表开关：本 RC **没有** MAC / CIDR 客户端名单，**没有** per-app 上行矩阵，**没有** UID×上行矩阵。

### 1.2 `[capture]`：角色，不是名字

一张用户表，三个角色布尔：

```toml
[capture]
wifi = true
cellular = true
hotspot = false
```

- 表缺席 = 上面这三个默认值。`wifi` / `cellular` 开是**今天的行为**；`hotspot` 关是**新身份不惊吓使用者**。
- `[ssid]` 保留，正交：它是具名网络的整机暂停，与本表不是一回事。
- VPN **不是第四个键**：选中包在进 TUN 之前就被偷走，没有开关可给（本文 1.5）。
- wifi / cellular 的机制是 kmod **在 UID 命中之后**看 `nf_hook_state->out` 的**类别**，不是 `[ssid]` 那样的整机暂停——双网并存或热点 WAN 会把整机暂停耦合错。
- 未选中地板不变：UID 未命中即 `NF_ACCEPT`，**零** L3 解析、**零** 类别查表。
- glue 拥有 `ifindex → {wifi, cellular, downstream, other}`。使用者永远不打 `wlan0` / `rmnet_data0`。
- 被关掉的类别是 `NF_ACCEPT` + `miss_uplink`（可诊断），**不是静默 Direct**。
- Wi-Fi / 蜂窝两位**不等热点探针**：批 2 独立落地。

### 1.3 热点：先证后写，否则写成永久边界

成功判据是**探针优先**，两条出口都算把问题答完：

| 批 1 结论 | 批 3 做什么 |
|---|---|
| 客户端包到达 `NF_INET_FORWARD` | 同一个 `.ko` 上第二只 `nf_hook_ops`，同一个 fd 绑 `live`，**独立 ioctl、独立偷包队列、独立计数** |
| 包永不到 FORWARD（硬件 / eBPF tether offload） | 在合同里写**永久边界**，`status` 陈述事实，**不挂假钩子**、不占那个 ioctl 号 |

- **不为了造出 FORWARD 而关掉 tether offload**：那改的是整机热点功耗与吞吐。
- USB / 蓝牙共享与 Wi-Fi 热点是**同一个身份**（下游 FORWARD），不是第三张表。设备能探的都探；探不到的介质写进 `status` 的边界，不为它另开一张表。
- 不与 netdev 名共用这张表；不在一只钩子里混 UID 与转发身份。
- 不对真实 App 的 TCP 额外 `SOCK_DESTROY`，除了现有产品路径本来就要做的那次（§7.6）。

### 1.4 引擎门：本机两个 inbound 不变

- 本机 UID（Wi-Fi + 蜂窝被偷）继续用 `flux-in-v4` / `flux-in-v6`，四个内核 socket，§9.1 不动。
- FORWARD 钩子若存在，**另注入** `flux-in-tether-v4` / `flux-in-tether-v6`，让 sing-box 能把热点和 App 路由成两回事。
- **不**把 wifi 与 cellular 拆成更多 inbound（那是 12 个 socket）。
- 官方 sing-box 不打补丁。Flux 不看 SNI、不看载荷。本 RC 不加 per-flow ringbuf、不加 per-UID 偷包清单。

### 1.5 VPN 仍是边界

选中 App 与系统 VPN 不叠加（rc.6 已写进 §3.5）。本轮的新说法只有一句：tun/未知出口归类为 `other`，而 `other` **仍然捕获**——这正是「选中包不会到达那个 TUN」从另一头的同一句话。不提供「VPN 优先」开关。

### 1.6 观察仍只有一个家

`GET_STATUS` 仍是唯一数据面 UAPI。C 结构**在末尾追加**（GOV-4.2：`kmod/fluxrs.h` ↔ `flux-core::kmod_uapi` 一字不差）。已有 `LOCAL_OUT` 字段含义不变，仍指本机 UID 路径。不把 kmod 字段别名到 BPF 名，不用跨字段推断。

---

## 2 目标形状

### 2.1 三个捕获身份

| 身份 | 钩子 | 判据 | 用户开关 | 默认 |
|---|---|---|---|---|
| 本机 UID × Wi-Fi | `LOCAL_OUT` | `sk_uid` 命中，且出口类别 `wifi` | `[capture] wifi` | 开（今天的行为） |
| 本机 UID × 蜂窝 | `LOCAL_OUT` | `sk_uid` 命中，且出口类别 `cellular` | `[capture] cellular` | 开（今天的行为） |
| 下游转发 | `FORWARD`（第二只钩子，批 3 且探针为真） | 这个包正在被本机转发；无 UID | `[capture] hotspot` | 关 |

第四行不是身份，是兜底类：出口类别 `other`（tun、未知、尚未进 map 的 ifindex）与 `downstream`（本机自己发给下游客户端的包）在 `LOCAL_OUT` 上**与今天一致，仍捕获**。`hotspot` 键只管 FORWARD 那只钩子，不为 `LOCAL_OUT` 的 `downstream` 再开第四个开关。

`other` 与「查表未命中」故意同值（`FLUXRS_CLASS_OTHER == 0`）：两者处置相同，区别不可表示。

### 2.2 H 顺序与插入点

H 标签不重排，`H0`–`H4` 的含义与今天逐字相同（§7 与 §14 里现有的「H1 miss」「Inferred from H3」不动）。新的一步叫 **H2b**，插在 H2 之后、H3 之前：

```
H0  live == 0                                        -> NF_ACCEPT
H1  sk / overflowuid / SET_UIDS 二分未命中             -> NF_ACCEPT   (零 L3，零类别查表)
H2  reserved / self-addr / SET_BYPASS 命中             -> NF_ACCEPT
H2b capture_all == 0 时查 state->out->ifindex 的类别：
      cls == WIFI && !wifi      -> miss_uplink++;    -> NF_ACCEPT
      cls == CELLULAR && !cell  -> miss_uplink++;    -> NF_ACCEPT
H3  listeners 未设 / 非 TCP·UDP v4·v6                 -> NF_ACCEPT
H4  selected_seen++；队列满 miss_queue++ -> NF_DROP；否则 -> NF_STOLEN
```

- `capture_all = wifi && cellular`，是 kmod 内部由 `SET_CAPTURE` 派生的一位。默认配置下 **H2b 一次查表都不做**，未选中与已选中成本都不变。
- 身份取 `nf_hook_state->out`，也就是 `skb_dst(skb)->dev`（§2.2.3(5) 已 **Verified**）。不看 `skb->dev`：在 `LOCAL_OUT` 它通常还没设。
- 类别表按 ifindex 排序、二分、RCU 保护，上限 256 条，与 UID 表同形。

第二只钩子（批 3 且探针为真）自己一套，不与 H 共用一行代码：

```
F0  live == 0 || tether_enabled == 0                 -> NF_ACCEPT
F1  tether listeners 未设                             -> NF_ACCEPT
F2  非 TCP·UDP v4·v6                                  -> NF_ACCEPT
F3  reserved / self-addr / SET_BYPASS 命中             -> NF_ACCEPT
F4  tether_seen++；队列满 tether_miss_queue++ -> NF_DROP；否则 -> NF_STOLEN
W'  独立 worker 出口：tether_stolen / tether_miss_listener
    / tether_miss_prepare / tether_miss_dst
```

F3 与 H2 共用同一张 `SET_BYPASS` 表，理由分两半：`RESERVED` 与 self-addr 那一半是**机制**（FORWARD 上没有 UID 可收窄，客户端打客户端、客户端打本机 AP 地址只能靠目的地址挡住，否则成环）；用户 `POLICY` 那一半共用是一个取舍，写进合同时点名。共用的是**目的地址**表，不是客户端来源名单。

`hotspot = false` 时 FORWARD 上**没有钩子**（不注册），转发路径成本为零。fluxd 死亡走的是既有语义：`live = 0`，两只钩子都 `NF_ACCEPT`，不在 fd release 路径上再做一次 `nf_unregister_net_hook`。

### 2.3 userspace 与 kmod 的分界

| 谁 | 拥有什么 |
|---|---|
| kmod | 每包能一次比完的三件事加一件：UID、bypass、**出口类别**、listener。类别表与 `capture` 两位是发布进来的快照，kmod 不认识网卡名 |
| glue（fluxd） | `[capture]` 解析；`ifindex → class` 的构造与发布；热点钩子的武装；tether inbound 的注入；`status` 投影 |
| 引擎 | route / DNS / outbound。两个或四个 tproxy inbound 之后的一切 |

rc.6 的判据照用：能在一个 skb 上一次答完、答错机制会坏 → kmod 每包；跨包跨时间、要解析用户文本 → fluxd 整机。出口类别落在前者，因为它必须逐包回答；`[capture]` 的文本解析落在后者。

### 2.4 `GET_STATUS` 布局草图

只追加，不重排，不改已有字段含义：

```c
struct fluxrs_status {
	/* rc.6 原样，含义仍是本机 UID 路径 */
	__u32 live;
	__u32 steal_ready;
	__u64 selected_seen;
	__u64 stolen;
	__u64 miss_listener;
	__u64 miss_queue;
	__u64 miss_prepare;
	__u64 miss_dst;
	/* rc.7 批 2 追加 */
	__u64 miss_uplink;         /* UID 命中，但出口类别被 [capture] 关掉 */
	__u32 capture_wifi;        /* 已发布的策略位，回显给 status */
	__u32 capture_cellular;
	__u32 egress_map_count;    /* kmod 手上类别表的条数 */
	/* rc.7 批 3 追加，仅探针为真 */
	__u32 tether_armed;        /* 1 = FORWARD 钩子已注册 */
	__u64 tether_seen;
	__u64 tether_stolen;
	__u64 tether_miss_listener;
	__u64 tether_miss_queue;
	__u64 tether_miss_prepare;
	__u64 tether_miss_dst;
};
```

`56`（今天）→ `80`（批 2，末尾 4 字节是对齐填充，批 3 的 `tether_armed` 正好填进去）→ `128`（批 3），全程 8 字节对齐。**结构变大会改掉 `GET_STATUS` 的 ioctl 号**，因为 `_IOR` 把 size 编进号里：`0x8038_4604` → `0x8050_4604` → `0x8080_4604`。这是好事：旧 `fluxd` 对新 `.ko` 拿到 `ENOTTY`，而不是读回半个结构。`kmod_uapi` 的 `c_layout_matches_the_kernel_header` 同批更新 size 与号。

`counter_hints`：五个新 miss 类别各一句唯一的话（`miss_uplink`、`tether_miss_listener`、`tether_miss_queue`、`tether_miss_prepare`、`tether_miss_dst`）。**不**用 `tether_seen == 0` 反推 offload——那是 rc.6 禁掉的跨字段推断；`status` 只陈述 `tether_armed` 与 `tether_seen` 两个事实，offload 那句话写在合同边界与 `guide/` 里。

`status` 投影（§27，批 2/3）：`capture` 三个布尔、`uplinks` 一张 `ifindex / 名字 / 类别` 列表（glue 的 map，便于使用者当场看出 `rmnet_data0` 被归成什么）、热点一行状态。列表是派生物，删掉能从 rtnetlink + nl80211 重建（PHIL-4）。

---

## 3 缝怎么改（工程，GOV-1.1）

### 3.1 kmod UAPI：6 号与 7 号，8 号有条件

现有 1–5 号不动。新号从 6 开始：

```c
#define FLUXRS_CLASS_OTHER      0u   /* 查表未命中同值：仍捕获 */
#define FLUXRS_CLASS_WIFI       1u
#define FLUXRS_CLASS_CELLULAR   2u
#define FLUXRS_CLASS_DOWNSTREAM 3u
#define FLUXRS_EGRESS_MAX     256u

struct fluxrs_class_ent {          /* 8 字节 */
	__u32 ifindex;
	__u8  cls;                 /* FLUXRS_CLASS_* */
	__u8  pad[3];
};

/* FLUXRS_SET_EGRESS_MAP 的头部。同一个用户缓冲里紧随其后：
 * ent[count]。ioctl size 只编码头部，与 FLUXRS_SET_BYPASS 同形。
 */
struct fluxrs_egress_map {
	__u32 count;
};

struct fluxrs_capture {
	__u32 wifi;                /* 1 偷；0 -> NF_ACCEPT + miss_uplink */
	__u32 cellular;
};

struct fluxrs_tether {             /* 批 3，且探针为真 */
	__u32 enabled;             /* 1 注册 FORWARD 钩子；0 注销 */
	__u32 pad0;
	struct fluxrs_listeners listeners;   /* flux-in-tether-v4 / -v6 */
};

#define FLUXRS_SET_EGRESS_MAP \
	_IOW(FLUXRS_IOCTL_MAGIC, 6, struct fluxrs_egress_map)   /* 0x4004_4606 */
#define FLUXRS_SET_CAPTURE \
	_IOW(FLUXRS_IOCTL_MAGIC, 7, struct fluxrs_capture)      /* 0x4008_4607 */
#define FLUXRS_TETHER_SET \
	_IOW(FLUXRS_IOCTL_MAGIC, 8, struct fluxrs_tether)       /* 0x4024_4608 */
```

- `struct fluxrs_capture` **没有** `hotspot` 位：热点的开关是 8 号 ioctl 的 `enabled`。三个键是一个策略事实（`flux.toml`），glue 把它投影成**两只钩子各自的一次发布**——一个 ioctl 不同时喂两个身份。
- **顺序写进类型**，不靠注释：`SET_EGRESS_MAP` 必须先于收紧的 `SET_CAPTURE`。反过来会有一个窗口，蜂窝还没进 map、类别算成 `other`、于是照旧被偷——使用者要的是「蜂窝不代理」。与 `SET_BYPASS` 先于 `SET_UIDS` 同一条纪律，同一个构造函数（`PolicyEpoch`）负责，不给第二条发布路径。
- 探针为假时**不实现也不占 8 号**：没有假钩子，就没有假 ioctl。
- `abi-check` 同批扩：`fluxrs.h` ↔ `kmod_uapi` 的新结构、新号、新 size 一字不差（GOV-4.2），并按 GOV-3 在 `review-log` 留痕。

### 3.2 glue 分类器

- 事实来源只有事件，**没有轮询**（PHIL-3）：rtnetlink `RTM_NEWLINK` / `RTM_DELLINK`（含 `IFLA_LINKINFO` 的 kind）、`RTM_NEWADDR`（CLAT `v4-*`），nl80211 的 `NL80211_CMD_NEW_INTERFACE` / `CONNECT` / `DISCONNECT`（iftype `STATION` 与 `AP`）。`netlink/` 仍是原始报文的唯一构造处。
- 判据：nl80211 已关联的 STATION ⇒ `wifi`；蜂窝 netdev 与其 CLAT `v4-*` ⇒ `cellular`；AP / rndis / usb / bt-pan ⇒ `downstream`；其余（含 `tun*`）⇒ `other`。
- **不把某一家 OEM 的名字当唯一探测器**：用一小张 kind / 前缀的**机制表**（与 `gki_line.rs` 的 token 表同性质，不是用户策略），条目如 `rmnet*` `rmnet_data*` `ccmni*` `pdp_ip*` `v4-*` `ap*` `swlan*` `rndis*` `usb*` `bt-pan`。漏一条蜂窝名字的后果是「`cellular = false` 却仍然代理」，所以这张表的完整性是机制责任，不是使用者的。
- 分类函数是 `(ifname, kind, nl80211 iftype, parent) → class` 的纯函数，住 `flux-core`，Windows 上可测；I/O 留在 `fluxd`。
- §26 的接口刺激从「clsact 重挂」改成 **ifindex 类别更新**：事件只导致一次 `SET_EGRESS_MAP` 重发，不导致相位跳转。

### 3.3 模板注入（批 3，条件）

- tether inbound 与本机那两个同法注入（§9.1）：只允许 `type` / `tag` / `listen` / `listen_port` 四个键，地址沿用同两个文档前缀，端口是 `61000..=65535` 里另抽的两个、与本机那一对互不相同。不注入 `route.rules`，不改用户的 DNS / outbound / log。
- `RESERVED_TAGS` 固定为**四个**精确 tag（`flux-in-v4` / `flux-in-v6` / `flux-in-tether-v4` / `flux-in-tether-v6`），与热点开关无关。否则同一份模板会随策略位在「合法」与「非法」之间摆动——§9.6 收窄成精确匹配时拒绝的正是这类由外部/运行时决定合法性的设计。
- 路由靠 inbound 的 tag，不靠监听地址，所以两对 inbound 复用同两个文档地址不引入新事实。

### 3.4 批 4 的遗留（同一个 RC，GOV-1.1）

| 位置 | 现在说的 | 应该说的 |
|---|---|---|
| `README.md` | 「eBPF」、`TC_ACT_UNSPEC` 是活着的产品 | `LOCAL_OUT` 的 `.ko`；失败是 `NF_ACCEPT` / Direct |
| `docs/guide/introduction.md` | 「内核内的 eBPF 程序」、拿 clsact 讲故事 | 同上；`-rs` 那段改成 LKM 的说法 |
| `reactor::start_phase6_attachment` | 名字还是 TC 附着阶段 | 就绪只是 fd + `steal_ready`，改名到事实 |
| §26 的 `CurrentGenerationFault` / `StaleOrDuplicateFault` | 等已删除的 BPF fault ring | 等不到的刺激删掉，或接到真实来源 |
| `InterfaceGone { last_active_iface }` | TC 语言，暗示「最后一张活着的网卡」 | 接口事件是 ifindex 类别更新，不是 clsact 重挂 |
| `docs/plan/implementation.md` §17.0.3 | Phase 7 未跑 / attach 模块 | 动到该文件时就手改到事实 |

- leftover `flx_` 的**身份**删除保留（PHIL-5，旧 ZIP 升级），不许缩成「名字看起来像我们的」。
- Linux clippy `-D warnings` 靠删死代码变绿，产品死代码不加 `#[allow(dead_code)]`。
- 小的可选项：`SOCK_DESTROY` dump 完整性。不是主题，做不完不拖批次。

### 3.5 合同会动哪几条（随批落地，AUTH-7.2；本批不改蓝图）

| 条款 | 怎么动 | 哪一批 |
|---|---|---|
| §1.3 非目标第一项（Hotspot / tethering / forwarded traffic） | 仅探针为真时把「热点」移出非目标，并写清粒度只有整表开关 | 3 |
| §2.2.3(1) | 「热点是第二身份，且在本 RC 之外」改成已落地的第二只钩子，或改成**永久边界** | 3 |
| §2.2.3(5) | 「Flux 不按 `state->out` 过滤」改成：名字仍不是身份，**类别**在 UID 命中之后被查一次；`[interfaces]` 仍解析失败 | 2 |
| §7 的 H 序 | 加 `H2b`；`H0`–`H4` 含义与编号不动 | 2 |
| §9.1 | 两个 inbound 之外，武装时另注入两个；`RESERVED_TAGS` 四个 | 3 |
| §24 计数与 hints | 新 miss 类别各一句 | 2、3 |
| §26 | 接口刺激改为 ifindex 类别更新；删等不到的 fault 刺激 | 2、4 |
| §27 | `[capture]` 的用户可见语义与 `status` 投影 | 2、3 |
| §5 模块树、§12.5.1 | 第二只 `nf_hook_ops` 与独立 worker 出口 | 3 |

解析失败与警告的分界（PHIL-6：只在失败既静默又不可诊断时拒绝启动）：

| 输入 | 处置 |
|---|---|
| `[interfaces]` 仍在 | 解析失败并点名（rc.6 已落地，不改） |
| `[capture]` 里出现未知键（`vpn` / `wlan0` / `ssid` / `uplink`…） | 解析失败，点名该键并列出三个角色。名字表就是 `[interfaces]` 的复活，让它不可表示（PHIL-2） |
| 值不是布尔（`wifi = "yes"` / `= 1`） | 解析失败并点名 |
| `[capture]` 缺席 | 三个默认值，不警告（就是今天的行为） |
| 三个全 `false` | **不失败**：`miss_uplink` 上升、`status` 一行警告。症状可以顺着计数走回原因 |
| `hotspot = true` 而批 1 证明包不到 FORWARD | **不失败**、不挂假钩子：`status` 陈述边界，什么也不偷。键保留 |

---

## 4 批次

每一批结束宿主门禁绿。不为下一批预建 trait。批与条款一起改（AUTH-7.2），章节号不重排。

| 顺序 | 做什么 | 退出条件 |
|---|---|---|
| **0** | 本文；GOV-1.2 锁定；进度与路由指向本文 | 本文第 1 节已锁；三个身份、H2b 插入点、6/7/8 号 ioctl 与 `GET_STATUS` 布局写清；`plan/implementation.md` §17.0、`docs/README.md`、`AGENTS.md` 已指向本文；§0.6.69 已追加。**未改数据面**，未改蓝图 |
| **1** | SM-S9180 **只读** FORWARD / offload 探针（Wi-Fi 热点；若所有者有线则加 USB） | `tools/phase0/` 下纯 ASCII 脚本，开头写 blast radius（GOV-2.3），cleanup trap 覆盖正常退出 / 异常 / `INT` / `TERM` 并保证退出时热点关闭。**禁止 `dumpsys` / binder**（§29 与 SSID 同源）。测的是**增量**：下游与上行 `ip -s link`、`/proc/net/nf_conntrack` 客户端元组、`/sys/fs/bpf/tethering/` 是否挂着 offload 对象；`iptables-save -c` 只作 AOSP 链的旁证，不是通过判据。被动计数说不清时，允许一只**只计数、不 `NF_STOLEN`** 的 FORWARD 探针钩子（与 rc.4 stage 探针同形），用完即卸。结论只有两种并写进 `results/`（脱敏规则与 `bugreport` 共用）：包到 FORWARD ⇒ 批 3 写钩子；不到 ⇒ 批 3 写边界。不关 offload、不改 SoftAP 的 SSID/密码、不 `setenforce 0` |
| **2** | `LOCAL_OUT` 出口类别 map + `[capture] wifi/cellular` + `miss_uplink`。与热点探针**互不依赖** | 6/7 号 ioctl 与 `fluxrs.h` ↔ `kmod_uapi` 一字不差，`abi-check` 绿；默认配置 `capture_all == 1` 且 H2b 零查表；未选中地板仍零 L3；关掉的类别是 `NF_ACCEPT` + `miss_uplink` 且 hint 唯一；`SET_EGRESS_MAP` 先于收紧的 `SET_CAPTURE` 由类型保证；未知键 / 非布尔解析失败并点名；`status` 能列出 ifindex→类别 |
| **3** | 热点：第二只钩子 + 独立队列与计数 + tether inbound，**仅当批 1 为真**；否则永久边界 + `status` | 为真：FORWARD 钩子独立注册/注销，`hotspot = false` 时不注册；`live == 0` 两只钩子都 ACCEPT；tether 计数独立且 hint 唯一；四个 inbound、八个 socket，`RESERVED_TAGS` 四个；S6 的 TX→RX 序列对 FORWARD 的 RX skb 是否够用，以**实测**写进记录（不是假设），回程路径同样实测。为假：§1.3 / §2.2.3(1) 写成永久边界，`hotspot` 键保留、`status` 陈述、不挂钩子、不占 8 号 |
| **4** | glue / 投影遗留（本文 3.4） | `README.md` 与 `introduction.md` 不再把 eBPF / `TC_ACT_UNSPEC` 当活路径；`start_phase6_attachment` 与 `InterfaceGone` 的名字对事实；等不到的 fault 刺激删掉；§17.0.3 就手改正；leftover 仍按身份删；Linux clippy 靠删除变绿 |
| **5** | 设备：Phase 3/5/6/7 不回归；上行切换；热点路径或已写下的边界 | `device-phase-suites.sh` 仍 `PHASE_SUITES_OK`；Wi-Fi⇄蜂窝切换下 `[capture]` 的两位按预期生效、`miss_uplink` 只在该动的时候动；热点为真则客户端流量经引擎并有 `tether_stolen`，为假则记录边界证据；`rmmod` 干净、无 `flxrs*` |
| **6** | 工作区命名 `1.0.0-rc.7`，**单独一个提交** | `Cargo.toml` 与派生 `module.prop` 同源（`versionCode` 10000007）；蓝图页眉、§17.0、本文身份表、README、CHANGELOG 同步。**那个提交不含数据面改动** |

批 0 不改运行中数据面。批 1 会改设备持续状态（开热点）：所有者已授权 rc.7 落热点，因此开热点属本轮范围，但脚本仍必须退出即关。

### 4.1 标成推理的东西（GOV-2）

批 1 已把前两条从推理收成实测（§0.6.73）。其余在批 3 之前仍是推理，不得写成「热点偷包在 SM-S9180 上已经能用」：

- 「Samsung 的 IPA / eBPF tether offload 会让客户端包不到 `NF_INET_FORWARD`」——**证伪**。热点开、offload 钉仍在、WAN 为蜂窝/IPA 时，iptables `tetherctrl_FORWARD` 与 ip6tables FORWARD 随客户端 ICMP/TCP 增量。
- 「AOSP 的 BPF tether offload 只接管 conntrack 已建的流，首包仍走 FORWARD」——未单独拆「首包 vs 已建」。已证明**至少有一部分**客户端包（含 ICMP 与随后的 TCP HEAD）打到 FORWARD；不需要为了造出 FORWARD 去关 offload。
- 「S6 的 TX→RX 序列（linearize / GSO reset / checksum / scrub / 本机 dst / assign）对 FORWARD 的 RX skb 同样够用，worker 可复用」——推理，批 3 **测量**。
- 「tproxy socket 以原目的地址为源回程，内核把回包正常路由回下游客户端」——推理，批 3 实测。
- 「USB / 蓝牙共享与 Wi-Fi 热点在 FORWARD 上是同一个身份」——机制上同一只钩子；某介质设备上探不到就是边界，不是第三张表。本轮只测了 Wi-Fi SoftAP。

---

## 5 延期，并留下缝

| 项 | 为什么现在不做 | 将来插在哪 |
|---|---|---|
| per-app 上行矩阵（某个 App 只在 Wi-Fi 代理） | 用户表会从三个布尔变成 UID×类别的二维表，机制侧每包多一次二维查表，收益未被要求 | H2b 那一次查表换成 `(uid, cls)`；用户表形状要先在 §27 定 |
| UID×上行矩阵、12 socket 的 inbound 拆分 | 本 RC 锁定不做：wifi/cellular 拆成独立 inbound 只为引擎侧的表达力，而表达力已由 route 规则提供 | 若真要，走 §9.1 的注入表，不走 kmod |
| 未分类出口的计数（`other` 且有限制生效时被偷了多少） | 需要一个新计数与新语义，而症状已经能靠 `status` 里那张 ifindex→类别表当场看出来 | `fluxrs_status` 末尾再追加一个字段 + 一句 hint |
| per-UID 偷包清单 / per-flow ringbuf | 观察只有一个家；这两样都是第二条观察通路 | 不留缝，刻意如此 |
| MAC / CIDR 客户端名单 | 热点粒度本 RC 只有整表开关 | FORWARD 钩子的 F3 之后加一张来源表 + 第九号 ioctl |
| TCX | 与唯一数据面无关；`rejected-and-deferred.md` §22 的理由不变（且不许照抄无 anchor 的先例） | 不在本 RC 的任何批 |
| 正式 1.0.0 | 发布工程门，不是架构改造 | 本 RC 完成后具备条件；签署另请 GOV-1.2 |

---

## 6 禁止（本 RC 最容易伪装成架构）

- 让使用者写网卡名：`[capture]` 只有三个角色布尔；名字表就是 `[interfaces]` 复活，仍只许解析失败。
- 在同一个 `nf_hook_ops` 里放 UID 与转发身份，或让一个 ioctl 同时喂两个身份。
- 探针之前把热点写成事实，或探针为假之后挂一只只会 `NF_ACCEPT` 的假钩子充数。
- 为读热点状态去 `dumpsys` 或走 binder（§29：SSID 同源，只走 netlink）。
- 为了造出 FORWARD 流量而关掉 tether offload。
- 把 `hotspot` 做成整机暂停，或把 `[capture]` 与 `[ssid]` 合成一张表。
- 被关掉的类别静默 Direct（必须 `NF_ACCEPT` + `miss_uplink`）。
- 让 Wi-Fi / 蜂窝两位等热点探针。
- 为新维度在 UID 未命中时解析 L3 或查类别表。
- 把 wifi/cellular 拆成更多 inbound；改官方 sing-box；看 SNI 或载荷。
- 把 kmod 字段别名到 BPF 名；用 `tether_seen == 0` 之类跨字段推断替代一句 hint。
- leftover 退化成「名字看起来像我们的」；`#[allow(dead_code)]` 充绿。
- 复活 TC / veth / TCX / iptables / fwmark / cgroup / TUN；重命名 crate。
- 删或重排 `§` 编号与 `H` 标签；自行完成 1.0.0 签署。

---

## 7 PHIL-10

1. **内部不变量没有外移**：使用者只有三个角色布尔；ifindex、netdev 名、类别 token 表、队列长度、端口都留在里面。上一轮证伪的 `[interfaces]` 恰好是反面，仍然删除。
2. **守卫数**：三个布尔只需要「是不是布尔」这一条，而它由 schema 而不是校验器回答。`[uplink] names = [...]` 那种形状要守：名字存在、确实是上行、重连后还在、不是 AP、不是 tun、不是 CLAT 父口——六条。选零守卫的那个。
3. **让错误写不出来**：类别是 glue 从内核事件生成的枚举，使用者无法书写；tether 端口与 tag 是注入产生的，模板没有能与数据面相左的那一行；`GET_STATUS` 变大连带改掉 ioctl 号，于是新旧不匹配是 `ENOTTY`，不是读回半个结构。
4. **没有新的周期唤醒**：类别表由 rtnetlink 与 nl80211 事件填。批 1 的探针是所有者手跑的一次性脚本，不是产品里的定时器。
5. **一个事实一个家**：`[capture]` 的家是 `flux.toml`，投影成两次 ioctl；类别表的家是内核的 netdev / nl80211 状态，glue 派生、kmod 持有副本、重发即重建；tether inbound 由「是否武装」派生。删掉派生物都能重建。
6. **删除靠身份**：leftover `flx_` 仍按内核 dump 现证再删，不缩成名字前缀。本轮没有新增「删别人对象」的动作；第二只钩子是自己注册的，注销只碰自己。
7. **硬失败是否真的不可诊断**：`[capture]` 未知键 / 非布尔、`[interfaces]` 残留——拒绝，否则捕获范围静默变成另一件事；被关掉的类别、三个全 `false`、探针为假仍写 `hotspot = true`——警告并继续，症状都能顺着 `miss_uplink` 或 `status` 走回原因。
8. **取原则不取权宜**：热点问题的做法取自 AOSP offload 自己的设计（先测内核到底怎么走），不是抄某个项目「把 offload 关掉让 netfilter 看得见」的权宜；TCX 仍延期，也不引入无 anchor 的那个先例。
