# 独立复核记录与更正对照

> 原 blueprint.md 第 0 部分。**章节编号未变**：本文里的 §N.x 就是全仓库引用的那个 §N.x（见 AUTH-1.1）。
>
> 谁读这份：有人质疑某条断言的依据时，来查它是源码、实测还是推理。本文是历史证据与更正记录，不单独创造当前产品要求；0.9.1 规范性合同是冻结的 `docs/spec/blueprint.md` 加 `docs/history/blueprint-0.9.1.md`。

---

# 第 0 部分：独立复核与本文的修正

## 0.1 我采纳前两版蓝图的什么

**采纳核心数据路径**：

> 受支持的 Android 物理 egress TC 按 socket UID + 目的 CIDR 做粗分流 → 命中 packet 经无地址专用 veth 回送 → veth peer TC ingress 用 `bpf_sk_assign()` 交给**官方未修改** sing-box 的 TProxy inbound。

这是硬约束下唯一可行的组合，理由不是"eBPF 越多越好"，而是三条互相咬合的事实：

1. **UDP 原目的无法用 cgroup SOCK_ADDR 恢复。** `IP_RECVORIGDSTADDR` 的 cmsg 由内核在 `udp*_recvmsg` 中**从 skb 的 IP 头**生成（`ip_cmsg_recv_offset` 读 `ip_hdr(skb)->daddr`），而 `BPF_CGROUP_UDP4_RECVMSG` hook 只能改写返回给用户态的 peer sockaddr。旧仓库的 token 方案因此对 UDP 是**伪证明**：map 自洽，engine 读到的 cmsg 仍是 token。任何"保留真实原目的且不改 engine"的方案都必须让**真实 IP/port header 抵达 TProxy listener**。
2. **cgroup SOCK_ADDR 槽位是一个"随时可能被占、且占用时机不可预测"的共享资源。**

   > **2026-08-25 实测更正。** 这一条我原先写的是"Android 15/16 已用 flags-0 **永久独占** root cgroup 的 SOCK_ADDR 槽位"，依据是归档的 `sm-s9180-sock-addr-occupancy-2026-08.md`。**在同一台设备上复测，该表述不成立**：`bpftool cgroup show` 对 `/sys/fs/cgroup`、`/sys/fs/cgroup/apps`、`/sys/fs/cgroup/system` 以及 `bpftool cgroup tree` 全树遍历，**返回的 attach 列表全部为空**；同时 `bpftool prog show` 显示 **8 个 `cgroup_sock_addr`、2 个 `cgroup_skb`、2 个 `cgroup_sockopt`、2 个 `cgroup_sock` 程序确实已加载**。参见 §16.2。
   >
   > 真实机制是：AOSP 的 bpfloader 在开机时**只 load + pin，不 attach**；attach 发生在对应功能被激活的时刻。所以槽位占用是**动态的**，不是常驻的。

   这**削弱**了"槽位被占死"的说法，但**不改变结论**，理由反而更强了一层：一个只在 netd 激活某功能时才出现的冲突，比常驻冲突**更难处理**——它意味着产品可能在安装时工作正常，几小时后因为系统启用了某个特性而**静默失效**，且失效时机不可预测、不可复现。`hierarchy_allows_attach()` 对 flags-0 祖先拒绝后代同类型 attach 这条内核规则依然成立，只是触发时刻不确定。

   可行的替代只剩"抢占 netd 槽位"（CHIZI/bpf2socks 的做法，会静默关掉 Android 自己的 connect hook）或"detach-promote-append"（无人实现，且 netd 重启即打架）。**产品不能建立在抢系统槽位、或建立在一个随时可能被系统收回的共享资源上。** 因此 0.9.0 **禁止任何 cgroup attach**。

   注意第 1 条**不依赖**本条。即使槽位永远空着，UDP 原目的仍然无法用 cgroup 方案恢复——那是内核机制问题，与占用无关。**第 1 条单独就足以否决 cgroup 路线。**
3. **TC + `bpf_sk_assign` 不改写 IP/port**，只把 socket 关联到 skb，由内核 local-route 交付。这正是官方 sing-box 能读到真实目的的机制根源。

**采纳失败语义框架**：admission-bounded fail-open。未入场的新 TCP 首 SYN / 当前 UDP datagram 在**可检测的 redirect 前**失败走 Direct；越过 admission boundary 后的内部失败只能 drop/reset，绝不中途 direct 泄漏。这是可实现且诚实的合同。

**采纳产品身份与范围收缩**：单一 `fluxd` + 官方零 patch sing-box；不做 nftables/TUN/SOCKMAP/多后端/远程订阅/WebUI/机型 catalog。

## 0.2 我独立核验的地基事实

| 断言 | 结论 | 依据 |
|---|---|---|
| `bpf_sk_assign()` 只在 TC ingress 合法，且在 6.5 之前**拒绝 `SO_REUSEPORT` socket**（`-ESOCKTNOSUPPORT`） | **已核验** | uapi 文档 + `net/core/filter.c`；SO_REUSEPORT 支持由 Lorenz Bauer 2023 系列（6.5）加入，**5.10/5.15 没有**。→ 注入的 inbound 必须不带 `SO_REUSEPORT`（见 §9.2）。 |
| `bpf_sk_storage_get/delete` 与 `bpf_sk_fullsock` 在 `BPF_PROG_TYPE_SCHED_CLS/ACT` 可用 | **已核验** | `tc_cls_act_func_proto` 与 ebpf-docs 的 SCHED_ACT/SCHED_CLS helper 列表。 |
| `skb->sk` 在 TC 是 `PTR_TO_SOCK_COMMON_OR_NULL`；`bpf_sk_fullsock()` 返回 `PTR_TO_SOCKET` 且**不取引用计数**；`bpf_sk_storage_get` 的 `arg2` 接受它 | **已核验** | Linux commit `46f8bc92758c`（引入 `__sk_buff->sk` + `bpf_sk_fullsock`，明示不 acquire reference）；`bpf_sk_storage_get_proto.arg2_type = ARG_PTR_TO_SOCKET`。 |
| `BPF_MAP_TYPE_SK_STORAGE` 创建**强制要求 BTF**（`btf_key_type_id`/`btf_value_type_id` 非零、`max_entries==0`、`BPF_F_NO_PREALLOC`、`key_size==sizeof(int)`） | **已核验** | `bpf_sk_storage_map_alloc_check()`。→ 决定了加载器必须提供 BTF（见 §12.3）。 |
| `CONFIG_VETH=y` 在 arm64 GKI `gki_defconfig`（android12-5.10 与 android13-5.15 均为 built-in） | **已核验** | `kernel/common` arm64 `gki_defconfig`。veth 不是可选模块，无需 `system_dlkm` 赌运气。 |
| sing-box listen 字段**确实**支持 `bind_interface`/`routing_mark`/`reuse_addr`（1.12.0 起） | **已核验**（推翻我最初的怀疑） | 官方 `configuration/shared/listen` 文档。→ sentinel 方案技术上可行，我出于简化而删除，不是因为不可行（§0.3 D2）。 |
| sing-box 1.13.0 **移除**了 inbound 上已弃用的 `sniff`/`sniff_override_destination`/`domain_strategy`/`udp_disable_domain_unmapping` | **已核验** | 同上文档的 deprecation 说明。→ 注入的 inbound **禁止**包含这些键。 |
| sing-box TProxy 的 UDP 回写会**新建一个 socket、以 `IP_TRANSPARENT` 绑定原目的地址**再发给客户端 | **已核验** | 官方 issue #3646 明确描述该行为并记录"原目的端口被本机其他进程占用 → `address already in use`"。→ 必须把**本机自有地址**纳入 bypass（§0.3 D7）。 |
| `cls_bpf` direct-action 返回 `TC_ACT_UNSPEC` 会**继续**同一 chain 的后续 classifier；`TC_ACT_OK` 会**终止** classifier chain | **已核验** | `cls_bpf_classify()` 对 `TC_ACT_UNSPEC` 执行 `continue`；`__tcf_classify()` 只在 `err >= 0` 时返回。→ egress"不接管"必须用 `TC_ACT_UNSPEC`，否则跳过 AOSP CLAT/OEM 后续程序。 |
| `cls_bpf` 在 **ingress** 会 `__skb_push(skb, skb->mac_len)` 后再运行程序 | **已核验** | `cls_bpf_classify()`。→ ingress 程序看得到完整以太头。 |
| `bpf_skb_change_head()` 的设计用途正是"L3 skb 补 MAC 头以便 redirect 进 L2 设备"，且**不需要重置 GSO** | **已核验** | 该 helper 源码注释原文。→ rmnet raw-IP / CLAT TUN 的处理方式被上游背书。 |
| `eth_type_trans()` 会按目的 MAC 重新判定 `pkt_type`；不等于设备 MAC 即 `PACKET_OTHERHOST`，而 `ip_rcv()` 直接丢弃 `PACKET_OTHERHOST` | **已核验** | `eth_type_trans()` / `ip_rcv_core()`。→ 必须处理 `pkt_type`；**D17 选择在 ingress 用 `bpf_skb_change_type(PACKET_HOST)` 修正，而不是在 egress 改写 MAC**（§8.2）。 |
| `IN_DEV_RPFILTER` 取 `max(all.rp_filter, dev.rp_filter)`，而 `IN_DEV_ACCEPT_LOCAL` 取 `or(all, dev)` | **已核验** | `include/linux/inetdevice.h` 的 `IN_DEV_MAXCONF` / `IN_DEV_ORCONF`。→ **只在 `flxrs1` 设 `rp_filter=0` 不够**；见 §8.4，这是前两版蓝图的实现级漏洞。 |

## 0.3 我对前两版蓝图的修正（D1–D23）

以下每条都是**本文与旧蓝图的实质差异**，实现者必须按本文执行。

### 0.3.0 D 条目状态登记

引用一条 D 之前先看这张表。**没有它，一条已被取代的决定和一条现行决定在文档里长得一模一样**——这正是 agent 会反复重新推导已经辩论完的问题的原因。`doc-check` 校验：每个定义过的 D 都在表里、状态取自固定词表、`superseded` 必须指出被谁取代。

状态词表：`current`（仍然生效）、`superseded`（已被取代，必须写明取代者）、`deferred`（决定推迟）、`executed`（一次性动作，已完成）。

| # | 状态 | 取代者 |
|---|---|---|
| D1 | superseded | C14（包的路径上不再有分类器；选流是 §8.3 的规则，§0.6.75） |
| D2 | current | — |
| D3 | superseded | C14（没有 veth，也没有内部以太头，§2.4） |
| D4 | superseded | §8.7、§8.8（「启动时按身份清除再重建」保留为按标记的同一次收敛；TC 程序与 map 的回收不复存在） |
| D5 | superseded | §10.5（「不动 `active`、不回滚、幂等收敛」保留；「先加后减」被 §0.6.76 证伪） |
| D6 | superseded | §2.4（Flux 不解析包；分片与整条流同路，由本机交付重组） |
| D7 | superseded | D20、D21（地址前缀方案作废；防自环结论保留） |
| D8 | current | — |
| D9 | superseded | §1.4（经 §0.6.5 第 30 条放宽：只拒绝 uid 0，平台 uid 显式写名字可选并告警；黑名单展开仍限 `[10000, 19999]`） |
| D10 | superseded | §12.1（「不链接 libbpf」保留并更进一步：构建里没有 C、没有 clang、没有 ELF，程序由 Rust 逐条指令组出） |
| D11 | current | — |
| D12 | superseded | §6.1（「计数只在事件边沿、不记 PII」保留；现在是十二格的导向计数） |
| D13 | executed | 清库重建已完成（C1），是一次性动作而非持续约束 |
| D14 | current | — |
| D15 | superseded | C14（Flux 不写任何包，§2.1） |
| D16 | superseded | D21（收窄为 listener 精确 /32 与 /128） |
| D17 | superseded | C14（§8.2 已退役：没有 veth，也就没有 `pkt_type` 要修） |
| D18–D19 | current | — |
| D20 | superseded | §1.6.4、§1.6.3a（「本机地址用专用 HASH」保留；LPM trie 的版本门随 trie 一起退役） |
| D21 | current | — |
| D22 | superseded | §11.2（容量结论保留；`.srs` 输入方案未进入 schema） |
| D23 | superseded | §1.6.6（包的路径上没有可以计数的程序；按应用的用量是引擎的事） |

### 0.3.1 D1–D18：与旧蓝图的实质差异

| # | 旧蓝图做法 | 本文做法 | 理由 |
|---|---|---|---|
| **D1** | egress 对每个 packet 做 `bpf_sk_lookup_tcp()` 反向查找 app full socket，再取 SK_STORAGE | 直接 `bpf_sk_fullsock(skb->sk)` 取 full socket | 省掉每包一次 socket hash 查找；并消除"反查到错误 socket / `sk_bound_dev_if` 不匹配导致查不到"的正确性风险。已核验 helper 可用且不需 release。 |
| **D2** | 每 generation 注入 **4 个** inbound（actual v4/v6 + sentinel v4/v6，8 个 kernel socket），sentinel 带随机 `routing_mark` 作特权守卫 | 只注入 **2 个** inbound（`flux-in-v4` / `flux-in-v6`，4 个 kernel socket），删除 sentinel、mark、reject rule 与 egress 的第二次 lookup | sentinel 防御的是"恶意本地 app 抢绑"，而两版蓝图都在威胁模型里**明确声明不抵抗**该攻击。它保护的性质（liveness / 换代 fail-open）由 actual listener 的 lookup 已经完全提供。删掉去掉 2 个 inbound、4 个 socket、1 个 mark、1 条 route rule、1 次热路径 lookup 和整套 mark 语义。 |
| **D3** | 内部以太头 source MAC 由 generation 一一编码（46 bit），boot 内禁止复用，ingress 逐包比对 | **不做 generation 编码**，不比对 MAC；来源边界就是设备本身。（本条最初还保留了"写固定 MAC pair"，后被 **D17 进一步取消**——egress 完全不写 MAC） | 该编码只防"换代瞬间 in-flight 的旧 packet 被错送给新 engine"。其后果是无害的：旧 SYN 被新 engine 当作一条新连接；旧 established 数据包在 ingress 不 assign、内核查不到 socket 直接 RST。用 46-bit 编码方案 + 逐包 6 字节比对换这个，是负收益。 |
| **D4** | `flx_in` 内置由 `anchor_probe` 控制的 dead branch，使 program 持有全部 map 引用；crash 后从 TC program ID "reclaim" root maps，不可核验时禁止 detach | **删除 anchor 分支与 reclaim 机制**。daemon 启动时删除全部精确自有残留对象并重建 | reclaim 保护的是"已入场 TCP 的 SK_STORAGE 不丢失"，但 fluxd 死亡时 engine 因 `PDEATHSIG=SIGKILL` 必然一起死，那些 flow 已经无处可去。真正承担 fail-open 的是 **redirect 前的 listener lookup**（engine 没了 → lookup miss → 新流 Direct），它与 reclaim 无关。且 anchor 方案依赖"编译器不消除 dead branch"，还要用 `BPF_OBJ_GET_INFO_BY_FD` 事后验证——这是脆弱且不必要的复杂度。 |
| **D5** | policy 热更新流程：publish `active=0` → 改 map → publish `active=1`；失败用内存快照回滚 | policy 热更新**不动 `active`**：先加（新 SELECTED / 新 bypass），后减（旧 UID 降级 DRAINING / 删旧 bypass）；失败不回滚，由 level-triggered reconcile 重算收敛 | 旧做法让"用户增删一个 app"这种低风险操作把**所有在场 TCP 连接的 packet 打成 drop**（`active=0` 期间 CAPTURED 必须 SHOT）。而 map 非原子更新的唯一后果是"窗口内的**新**连接看到混合策略"——新连接无论走 direct 还是 proxy 都是良性的。同时删掉快照/回滚代码，改用幂等收敛。 |
| **D6** | 所有 IPv4 fragment / IPv6 Fragment Header 一律 Direct | ① 已有决策的 socket **不解析 L4** 直接按决策处理，因此已入场 TCP 的 fragment 跟随决策进入代理；② selected+active 的 UDP fragment 先按目的做 LPM bypass，未命中则 **drop**，绝不 direct | 旧规则是**数据泄漏**：一条已被代理的 TCP 流一旦发生 IP 分片，分片会被送到真实目的地。UDP 同理（首片进代理、后续片直连，既泄漏又破流）。修正后既无泄漏，又顺带让 CAPTURED 快路径省掉 L4 解析。 |
| **D7** | 固定 bypass 只有回环/链路本地/多播 | 当时追加 `198.18.0.0/15`、`2001:db8::/32` 并把本机地址写进 bypass；**地址前缀方案随后被 D20/D21 与 R091-07/R091-08 覆盖**：listener 只保留精确地址，本机地址进入独立 HASH | 已核验 sing-box TProxy 回写会 `IP_TRANSPARENT` 绑定原目的；若 app 访问本机自有地址上的服务而被捕获，回写 bind 会与真实本地服务**端口冲突**（官方 issue #3646）。捕获本机地址本身也毫无意义。 |
| **D8** | package→UID 用 Android PackageManager 命令接口（`cmd package`），并解析 manifest 拒绝声明 `BIND_VPN_SERVICE` 的包 | 只读 `/data/system/packages.list` + `uid = user_id*100000 + app_id`；VPN provider 只在 `status`/`check` 里**告警**，不做硬门禁 | `cmd package` 走 binder，`service.sh` 在 late-start 运行时 `system_server` 可能未就绪，会引入启动顺序依赖与重试状态机。`packages.list` 是纯文件读取、可 inotify、无 binder。manifest 权限门禁需要 binder + 权限模型，而它防的只是"用户主动选了 VPN app"这一配置误用。 |
| **D9** | 未限制可选 UID 范围 | **硬性只接受 app_id ∈ [10000, 19999]**（Android `FIRST_APPLICATION_UID..LAST_APPLICATION_UID`）；拒绝 root/system/isolated/sdk-sandbox | 结构性保证 engine（root，uid 0）永远不在 `uid_policy` 中，无需任何"自排除"逻辑；同时防止用户误选 `system_server` 这类会把设备打死的 UID。**已被 §0.6.5 第 30 条放宽**：结构性那半只需要拒绝 uid 0，后半是替 root 用户做决定，改为告警。 |
| **D10** | `build.rs` 用锁定版 `libbpf-rs`/`libbpf`，为 Android 静态构建 libbpf/libelf/zlib | **不链接 libbpf**（只 vendor 它的 header-only 宏，见 §12.1）。BPF 由 clang 编译，object 内嵌；加载器是 in-tree 的最小 Rust 实现（裸 `bpf(2)` + 自建 BTF blob + 按 map 符号名重定位） | ① 为 `aarch64-linux-android` 交叉构建 elfutils/libelf 是已知痛点；② 我们自著全部 ABI，不用 CO-RE，libbpf 的 99% 功能是负担；③ 本仓库现有 `crates/flux-platform/src/bpf/sys.rs`（661 行）已在同类设备上证明裸 syscall 路径可行；④ 交付物变成"纯 Rust + libc 单二进制"。 |
| **D11** | 只有一个 product crate `fluxd` | 三个 crate：`flux-core`（纯逻辑、无 libc、可在 Windows 上 `cargo test`）+ `fluxd`（Linux/Android 运行时）+ `xtask`（构建打包） | 开发主机是 Windows。单 crate 意味着**本地一条单元测试都跑不了**（整个 crate 会拉进 Linux 专有代码）。`flux-core` 承载配置解析、CIDR canonicalize、UID 计算、effective JSON 生成、版本推导等全部纯决策逻辑，这些恰好是最值得单测的部分。删除旧 `flux-platform`/`flux-testkit`。 |
| **D12** | 生产环境零 counter，只有 fault ringbuf | 增加 1 张 `PERCPU_ARRAY`（32 × u64），**只在决策/丢弃/故障事件上**自增，不在稳态每包上自增；`fluxd status` 读出 | "完全无可观测性"是真实的可用性缺陷：用户报"不生效"时无任何定位手段。per-CPU 自增在事件边上的成本是纳秒级且无锁。禁止 per-flow / PII / 地址级记录。 |
| **D13** | 删除工作树与 `.git`，`git init` 全新历史 | ~~保留仓库与历史~~ → **所有者 2026-08-25 决定：按旧蓝图执行，删除 `.git` 后重新 `git init`** | 我原本建议保留历史（删 `.git` 不可逆且对产品零收益：历史不进 ZIP、不影响 fresh-install 语义）。所有者选择干净重建。技术设计完全不受影响；唯一后果是旧实现与审计出处只能从 §18.1 的仓库外归档目录查证，**因此归档步骤从"建议"升级为"必须"**。 |
| **D14** | "新代码不得复制旧生产实现" | 数据面、策略/generation 机制**必须重写**；但 §18.3 列出的低层平台原语（rtnetlink 编解码、TC filter netlink、`bpf(2)` 封装、SEQPACKET、pidfd/进程、inotify、epoll）**应当移植并复审** | "全部从零"会把几千行已经调通的机械正确代码重写一遍，重新引入同类 bug。审计发现的缺陷集中在策略/抽象层，不在这些原语。 |
| **D15** | egress 直接写包 / 原位覆盖以太头 | 对 skb 的任何写入**必须**先经 `bpf_skb_store_bytes()` 或 `bpf_skb_pull_data()`，禁止对可能 clone 的 skb 做裸直写 | TCP 重传路径的 skb 是 `skb_clone()` 的，共享数据缓冲区；裸直写会**破坏仍在写队列里的原始 skb**。两个 helper 都会经 `skb_ensure_writable()`/`bpf_try_make_writable()` 解共享。 |
| **D16** | listener 绑定非本地地址但未把该地址纳入 bypass | 当时把 `198.18.0.0/15` 与 `2001:db8::/32` 放进固定 bypass；**D21/R091-08 已收窄为当前 listener 的精确 `/32` 与 `/128`** | 防自环结论保留，整段前缀方案作废。 |
| **D17** | egress 改写内部以太头的 dst/src MAC 以满足 `eth_type_trans()` | **egress 不改写 MAC**；ingress 调 `bpf_skb_change_type(skb, PACKET_HOST)`。control 结构删掉 `peer_mac`/`host_mac` | 见 §8.2 的对照表。结果：**L2 捕获稳态零 packet 写入、零 clone 复制**（TCP 重传 skb 是 clone，写它必然触发 `skb_ensure_writable()` 复制一份）；L3 只写 2 字节 EtherType；control 结构 104 → 96 字节。上游先例见 dae 的 `tproxy_dae0peer_ingress`。 |
| **D18** | 系统 DNS 不在捕获范围（前两版蓝图与我前几轮的结论都错） | **系统 DNS 精准 per-app 捕获，零额外机制。** 因为 AOSP 用 `fchown()` 把明文 DNS socket 的 owner 改成发起解析的 app，而 `bpf_get_socket_uid()` 读的 `sk->sk_uid` 跟随 `fchown` | 见 §1.3.1–§1.3.4。这是本轮最重要的发现：`xt_owner` 读 `f_cred->fsuid` 所以看不到，eBPF 读 `sk_uid` 所以看得到——**整个 iptables 生态被迫全设备劫持 :53 的根因就在这里**。连带作废了前几轮设想的 `cookie_tag_map` 路线（不再需要读 AOSP 私有 map）与"engine 换专用 UID"的前提。 |

## 0.3a 定稿轮新增的决定（D19–D23，2026-08-25 所有者拍板）

D1–D23 是对**前两版蓝图**的修正。以下五条是本轮实测与调研之后新增或改变的决定，全部已由项目所有者确认。

| # | 决定 | 依据 |
|---|---|---|
| **D19** | **不给 sing-box 打补丁。** 永久使用官方未修改的二进制 | 打补丁确实会让若干问题**结构性变简单**——cgroup hook 可以绕开 TC pref 冲突、`rp_filter`、raw-IP 补头三个难点，token 地址方案也随之可行（CHIZI 的分支正是如此）。**但那不是"更容易"，是"另一种难"**：他们自己的文档里有内核崩溃规避、按版本拒启动、mode × ipv6_mode 矩阵，且仍标注为实验性。决定性的权衡是：**厂商 TC 冲突是可检测、可按接口降级的局部问题，而维护一个 sing-box fork 是永久且无界的承诺**；加上用户信任面应当落在官方签名二进制上。代价也要诚实记下：拿不到他们 `testing-observability` 分支的指标（§1.5.6 的 per-UID 计数是我们这一半的对称补偿），且不能直接复用 `bypass_rule_set`——**但后者有解**，见 D22 |
| **D20** | 本机地址从 bypass 的 `LPM_TRIE` **移出**，改用专用的精确 `HASH` map（`self_addr_v4/v6`）；CIDR 仍用 LPM，**任何有效策略**在 6.6.0–6.6.46 上都拒绝激活（R091-07），不是只 gate “大列表” | 两条理由叠加。① **更好的设计**：本机地址永远是全长前缀，用 trie 做精确匹配本就是浪费，而 `HASH` 删除干净，对 IPv6 隐私地址轮换尤其重要。② **规避内核崩溃**：CHIZI 的文档记录了 LPM trie 在 6.6.0–6.6.46 的 UBSAN 崩溃，而 `android15-6.6` 就在支持范围内——**症状是设备重启，不是功能失效**。这是全设计里唯一允许按内核版本 gate 的地方，因为崩溃无法安全探测 |
| **D21** | listener 地址移出 sing-box 的 fakeip 惯用段：`198.18.0.2` → **`198.51.100.1`**，`2001:db8::2` → **`2001:db8:0:1::2`**；固定 bypass 只收**确切地址**，不再收整个前缀 | 移植旧版模板时发现的**设计缺陷**。fakeip 默认用 `198.18.0.0/15`，而旧的 listener 保留把整个 `/15` 放进了 bypass —— 于是**每个 fakeip 地址都不会被捕获，fakeip 静默完全失效**（DNS 正常、应用连得上、什么都打不开）。惯例是他们的且更早，所以该让的是 Flux。同时认识到"防自环只需 bypass listener 本身"，收窄前缀这一条独立成立。**真正的解法是第三条**：`fluxd check` 必须交叉校验 fakeip 段与 bypass 集是否相交（§9.0.1） |
| **D22** | 支持**大规模 CIDR bypass**（`FLUX_LPM_MAX_ENTRIES` 128 → 65536）。当时曾提议用 `rule-set decompile` 从 `.srs` 展开 CIDR；**该输入方案未进入当前 schema，已由 R091-04 覆盖**，0.9.1 只接受 `bypass_cidrs` | `LPM_TRIE` 被内核强制 `NO_PREALLOC`，所以 `max_entries` 只是上限、未用不占内存；容量结论保留，但 `.srs` 转换会制造第二配置来源与额外生命周期，当前不实现 |
| **D23** | 新增 **per-UID 字节/包计数**（`uid_stats`，`PERCPU_HASH`），只在已捕获的包上更新 | 现有 counters 只在决策边沿递增，能回答"有没有在工作"但不能回答"哪个应用走了多少"，而后者是用户最常问的问题之一，也是"系统统计翻倍"（§2.2.3(4)）的直接补偿。成本可控：被捕获的包已付了一次 redirect，再加一次 per-CPU hash 是边际的，**未选中流量一行都不碰**。明确不记目的地址、端口、时间序列——**不保存任何能重建访问历史的东西**。导出为 Prometheus 文本格式，但**不开 HTTP 端口**（Android loopback 不按应用隔离，指标会暴露"哪些应用在被代理"） |

### 容量与 map 集的连带变化

D20 与 D23 把 map 集从 9 张变成 12 张，容量也随实测调整（§1.5.3）：

| 常量 | 原 | 现 | 依据 |
|---|---:|---:|---|
| `FLUX_UID_SELECTED_MAX` | 128 | 1024 | 实测一台真机 `[10000,19999]` 内有 **429** 个 app，原值让"全选"结构上不可能 |
| `FLUX_UID_POLICY_MAX_ENTRIES` | 512 | 4096 | 必须容纳 selected + 一个 boot 内累积的 draining（后者永不删除） |
| `FLUX_LPM_MAX_ENTRIES` | 128 | 65536 | D22 |
| ~~`FLUX_LPM_SELF_ADDR_RESERVE`~~ | 32 | **取消** | D20：本机地址不再与 LPM 共用容量 |
| `FLUX_SELF_ADDR_MAX_ENTRIES` | — | 256 | D20 新增 |
| `FLUX_UID_STATS_MAX_ENTRIES` | — | 4096 | D23 新增，与 `uid_policy` 对齐 |

`FLUX_ABI_MAGIC` 因此从 `0xF10C0902` 提到 **`0xF10C0903`**。

## 0.4 我保留的旧蓝图关键结论

- **4 KiB base page only**。官方 `sing-box-1.13.19-android-arm64` 资产四个 `PT_LOAD` 的 `p_align` 全为 `0x1000`，不满足 AOSP 16 KiB ELF 要求。0.9.0 在 `sysconf(_SC_PAGESIZE) != 4096` 时保持 Inactive/Direct，不启动 engine、不建数据面。不重编上游、不用 app 兼容模式冒充原生支持。
- **`TC_ACT_UNSPEC` / capture filter 可达性**合同；“必须是枚举首位”的旧表述已由 R091-05 覆盖。
- **map-in-map + freeze 的不可变 control snapshot 发布协议**（§6.4）。
- **generation 单调、pointer swap 是唯一 commit point**（§9.4）。
- **不 attach cgroup、不写 Android fwmark、不动 netd RPDB、永不删除物理接口的 `clsact`**；自有 `flxrs1` 随 veth 生命周期管理（R091-05）。
- **Phase 0 先于清库与编码**。

## 0.5 克隆源码复核（2026-08-25）

七个同类/上游项目已浅克隆到仓库外可丢弃目录 `clone/`（已加入 `.gitignore`，**永不进入产品树**）：`CHIZI-0618/AndroidTProxyShell`、`CHIZI-0618/box4magisk`、`taamarin/box_for_magisk`、`CHIZI-0618/sing-box@testing-ebpf-cilium`（commit `45a5bd8`）、`SagerNet/sing-box@v1.13.19`、`daeuniverse/dae`、`daeuniverse/honk`。下表是**逐行读源码**得到的事实，取代前几节里基于文档/搜索的间接引用。

### 0.5.1 官方 sing-box `v1.13.19`：本设计依赖的四点全部成立

| 断言 | 源码位置 | 结论 |
|---|---|---|
| tproxy listener 设置 `IP_TRANSPARENT`（v6 时另设 `IPV6_TRANSPARENT`），UDP 另设 `IP_RECVORIGDSTADDR`（v6 时另设 `IPV6_RECVORIGDSTADDR`） | `common/redir/tproxy_linux.go:15-32` | 成立 |
| **整个代码树没有任何 `SO_REUSEPORT` / `ReusePort`** | 全树 `rg` 零命中 | **§9.2 的硬约束成立**：5.15 的 `bpf_sk_assign()` 不会返回 `-ESOCKTNOSUPPORT` |
| TCP 原目的 = accepted conn 的 `LocalAddr()` | `protocol/redirect/tproxy.go:77` | 成立 |
| UDP 原目的 = `IP(V6)_RECVORIGDSTADDR` cmsg | `protocol/redirect/tproxy.go:95` → `common/redir/tproxy_linux.go:46-59` | 成立 |
| UDP 回写新建 socket 并 **bind 原目的地址** + `IP_TRANSPARENT` | `protocol/redirect/tproxy.go:136-149`（`ListenPacket(..., destination.String())` + `redir.TProxyWriteBack()`） | 成立 → **D7 的本机地址 bypass 是必需的**，否则原目的落在本机地址上时 bind 会与真实本地服务撞端口 |
| `ListenOptions` 含 `BindInterface` / `RoutingMark` / `ReuseAddr` / `NetNs` | `option/inbound.go:66-88` | 成立（§9.3 禁止对注入 inbound 使用前两者的理由不变） |

**一处需要修正的细节**：`redir.TProxy()` 第 16 行**无条件**设置 `SO_REUSEADDR`。所以 §9.1 里"禁止设置 `reuse_addr`"在效果上是多余的——sing-box 自己一定会设。真正重要的只有"不得有 `SO_REUSEPORT`"，而这一条由全树零命中保证。保留"不注入该键"是为了让 effective JSON 最小，不是为了改变 socket 行为。

### 0.5.2 CHIZI sing-box eBPF 分支：确认它在 Android 上是"抢占 netd 槽位"

这是对 §0.1(2) 最重要的一手验证。`common/ebpf/loader.go:207-218`：

```go
func attachProgramRaw(target int, program *CiliumEBPF.Program, attachType CiliumEBPF.AttachType) error {
    const allowMulti = 2
    err := rawAttachProgram(target, program, attachType, allowMulti)   // 先试 BPF_F_ALLOW_MULTI
    if err == nil { return nil }
    if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EPERM) &&
        !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EOPNOTSUPP) {
        return err
    }
    return rawAttachProgram(target, program, attachType, 0)            // 回落 flags=0
}
```

当 Android 在 root cgroup **动态 attach 了 netd 的 `flags=0` 程序时**，这条路径必然走完全程：`link.AttachRawLink` 失败 → MULTI 因 flags 不匹配返回 `EPERM` → **`flags=0` 覆盖掉 netd 的程序**。Phase 0 干净快照为空，不能把这个条件写成常驻占用（R091-06）。`common/ebpf/cgroup_attachment.go:42` 的清理只 detach 名字前缀为 `sb_ebpf_` 的程序：

```go
if strings.HasPrefix(info.Name, "sb_ebpf_") { ... rawDetachProgram(...) }
```

**netd 的 `connect4/6`、`sendmsg4/6`、`recvmsg4/6` 被替换后不会被恢复，直到 netd 自己重启。** 这不是旧版本遗留——上面是 cilium 重构后的当前 commit。他们的 `common/ebpf/README.md` 全文没有出现 `netd`、`occupancy conflict`、`replace existing program` 之类的说明，即该行为未在文档中披露。

**这条证据把"抢占槽位"从二手笔记升级为一手源码事实，是 0.9.0 禁止任何 cgroup attach 的直接依据（§3.2、§19）。**

### 0.5.3 CHIZI 如何拿到系统 DNS：cgroup root + 端口 53 越过 UID 策略

`common/ebpf/native/cgroup.bpf.c:491-494`（`sendmsg`/`connect` 三处同构）：

```c
bool force_dns     = port == 53U && config->dns_mode == SB_EBPF_DNS_MODE_HIJACK;
bool intercept_dns = port == 53U && config->dns_mode != SB_EBPF_DNS_MODE_OFF;
if (port == 53U && config->dns_mode == SB_EBPF_DNS_MODE_OFF) return 1;
if (!force_dns && uid_bypassed(config)) return 1;      /* hijack 模式下 :53 跳过 UID 判定 */
```

组合起来是：**在 cgroup2 root 上 attach（因此看得见包括 netd 在内的所有 socket）+ `dns_mode: hijack` 时让端口 53 完全跳过 UID include/exclude**。这正是 §21.1 的选项 B（全设备 DNS 劫持），只是实现在 cgroup 层而不是 iptables 层。它**没有**做到 per-app DNS——它是放弃了 DNS 的 per-app 语义。

自环防护上他们用的是 **TGID/PID**（`cgroup_program.go` 的 `selfTGID`，配 `config->engine_pid`），因为 cgroup hook 有进程上下文。**TC egress 没有这个上下文**（packet 可能在 softirq 中发出，`bpf_get_current_pid_tgid()` 不可用），所以我们若要做选项 B，只能靠专用非 root UID——这是 cgroup hook 相对 TC 的一项真实优势，也是 §21.1 里选项 B 代价的根源。

他们自己的发布说明同样承认 per-app 边界：「包名策略只保证由目标 UID 直接创建的 socket。系统 DNS、DownloadManager、isolated process、SDK sandbox 等代发流量可能属于其他 UID」。

### 0.5.4 AndroidTProxyShell：`local default dev lo` 在 Android 上是生产验证过的

`tproxy.sh:1401-1418` / `1420-1435`：

```sh
ip  rule  add fwmark "$MARK_VALUE"  table "$TABLE_ID" pref "$TABLE_ID"
ip  route replace local 0.0.0.0/0 dev lo table "$TABLE_ID"
ip -6 rule  add fwmark "$MARK_VALUE6" table "$TABLE_ID" pref "$TABLE_ID"
ip -6 route replace local ::/0 dev lo table "$TABLE_ID"
```

三点可迁移结论：

1. **`local <default> dev lo` 的本地交付技巧在 rooted Android 上是生产做法**，不是纸面推断。§8.3 因此风险很低。
2. **他们创建的链全部挂在 `mangle PREROUTING` 与 `mangle OUTPUT`，从不碰 `filter INPUT`**（链清单见 `tproxy.sh:968`）。他们的本机流量路径是 OUTPUT 打 mark → 策略路由送到 `lo` → 从 `lo` 重新入栈 → PREROUTING 的 TPROXY → **INPUT**。既然无需在 INPUT 开口就能工作，说明 **Android 默认的 `filter INPUT` 不会丢弃这类本地交付流量**。这实质性降低了 §16 Q6 的风险，但**不是完全证明**：他们的包 `iif = lo`，我们的包 `iif = flxrs1`，Android 可能有 `-i lo` 的快捷放行。Q6 仍要在设备上核。
3. **他们从不设置 `rp_filter` 或 `accept_local`**（全脚本只写 `ip_forward` / `ipv6 forwarding`）。原因在内核里：`__fib_validate_source()` 有一条 `dev_match = dev_match || (res.type == RTN_LOCAL && dev == net->loopback_dev)` 的早退分支——**包从 `lo` 进来就直接过关**。我们的包从 `flxrs1` 进来，走不到这条分支，所以 §8.4 的 `rp_filter` 依赖是**本设计独有的新风险，没有任何现有项目替我们验证过**。Phase 0 Q5 必须实测。

另外两点对照：

- `tproxy.sh:1045-1046` 的 `BYPASS_IP` 链有 `-m addrtype --dst-type LOCAL -p udp ! --dport 53 -j ACCEPT`，即**显式绕过发往本机地址的流量**——独立印证了 D7。
- `tproxy.sh:1002` 用 `-m owner --uid-owner "$CORE_USER" --gid-owner "$CORE_GROUP" -j ACCEPT` 排除内核自身，并在 `xt_owner` 不可用时回落到 `ROUTING_MARK`；`1370-1371` 在全局 DNS 劫持前先按 uid/gid 放行 core。**全设备 DNS 劫持必须配 core 自排除**，再次印证 §21.1 选项 B 的代价。
- `tproxy.sh:1272-1279` 用 `CONNMARK --mark "$mark/0xff"` 并注释「PREROUTING 阶段加上 /$mark 掩码识别被 MIUI 染色的连接」——OEM 会往连接上盖自己的 mark。这是"不占用 Android fwmark"（§3.1）的又一条现实依据。

### 0.5.5 dae / honk：进程身份来自 cgroup hook，Android 上不可移植

`honk/crates/honk-ebpf/src/cgroup.rs`（dae `tproxy.c` 的 Rust 移植）里 `cgroup_sock(sock_create)`、`cgroup_sock_addr(connect4/6)`、`cgroup_sock_addr(sendmsg4/6)` 五个程序**只做一件事**：`update_map_elem_by_cookie(cookie)` 后返回 `CGROUP_ALLOW`，用来维护 `COOKIE_PID_MAP`。dae 的 `docs/en/how-it-works.md` 也写明进程名靠"在 cgroupv2 挂载点监控 socket/connect/sendmsg 系统调用"获得。

**结论**：dae 的 per-process 能力依赖的正是 Android 会动态占用、且无法建立稳定生命周期所有权的那些 attach type。它的 TC 数据面原语（TC → veth → `bpf_sk_assign`）可以借鉴，它的进程身份机制不能。

### 0.5.6 AOSP DnsResolver / netd：per-app DNS 的源码链（D18 的依据）

克隆了 `platform/packages/modules/DnsResolver`、`platform/packages/modules/Connectivity`、`platform/system/netd`。完整论证在 §1.3.1–§1.3.4，此处只列证据位置：

| 事实 | 位置 |
|---|---|
| 明文 DNS 用**请求者 UID**，除非 `enforce_dns_uid` | `aosp-DnsResolver/res_send.cpp:789`、`:1092` |
| `resolv_tag_socket()` 在 tag 之后**执行 `fchown(sock, uid, -1)`** | `aosp-DnsResolver/resolv_private.h:245-256` |
| 官方文档口径："plaintext DNS queries are sent by the application's UID using `fchown()`"，默认 `false: set application uid on DNS sockets` | `aosp-DnsResolver/binder/android/net/ResolverOptionsParcel.aidl:48-57` |
| **`iptables -m owner` 看不到 `fchown` 后的 UID** | `aosp-DnsResolver/tests/resolv_test_utils.h:48-49` |
| DoT/DoH 刻意归属 `AID_DNS` | `aosp-DnsResolver/DnsTlsSocket.cpp:82`、`DnsTlsTransport.cpp:107`、`PrivateDnsConfiguration.cpp:593` |
| netd 侧 tag 回调（`TAG_SYSTEM_DNS`） | `aosp-netd/server/main.cpp:92-95`、`FwmarkServer.cpp:297` |
| 内核语义：`sk_uid` 随 `socket()` / `fchown()` / `accept()` 更新 | Linux commit `86741ec25462`（`sockfs_setattr()`） |

### 0.5.7 bpf2socks / asteriskd：另一条路，以及从中直接照搬的工程细节

`clone/bpf2socks` 的架构是 cgroup connect 改写到 token/本地地址 → **用户态 bridge**（`bridge_tcp.c` 1161 行 + `bridge_udp.c` 3282 行）→ SOCKS5。两点直接相关：

- 它的 bridge socket **设置了 `SO_REUSEPORT`**（`bridge.c:95`、`:125`、`:152`、`:189`），并配一个 `SEC("sk_reuseport")` 程序（`tc_redirect.bpf.c:660`）在 reuseport 组内选 socket。**这条路与 `bpf_sk_assign` 互斥**：6.5 之前 assign 对 reuseport socket 直接返回 `-ESOCKTNOSUPPORT`（§0.2）。所以"engine listener 不得有 SO_REUSEPORT"不是我们的偏好，而是两种架构的分岔点。
- 全树**没有** `bpf_sk_assign` / `bpf_redirect` / `bpf_sk_lookup`（`rg` 零命中）。它选择了在用户态复制字节，我们选择把 skb 直接交给内核 socket。前者多两次拷贝加一次上下文切换。
- 它用**legacy `struct bpf_map_def SEC("maps")`**（`tc_redirect.bpf.c:113-137`）在 Android 上加载成功——独立印证了 §12.2「C 只声明 map 符号、参数真相源在 Rust 侧」这条路可行，不必依赖 BTF map 定义。

**从这两个项目直接照搬进本蓝图的具体条目**（每条都已落到相应章节）：

| 来源 | 照搬到 |
|---|---|
| TC filter 所有权按 `{TCA_BPF_ID, TCA_BPF_TAG, TCA_BPF_NAME, FLAGS, FLAGS_GEN}` 五路精确匹配（`asteriskd_tc_netlink.c:170-177`） | §8.5 的 ownership 谓词 |
| netlink dump 属性 allowlist + 未知/重复即 foreign（`:141-157`） | §8.5 |
| 双次 dump 比对的 TOCTOU 守卫（`bpf_util.c:411-454`） | §8.5 |
| `clsact` 带 `TCA_INGRESS_BLOCK`/`EGRESS_BLOCK` 判 foreign（`asteriskd_tc_netlink.c:333-341`） | §8.5 |
| 只在独占创建时才删 `clsact`（`asteriskd_tc_plan.c:36-46`） | §8.5（我们更严：**永不删**） |
| 1500 ms 尾随 debounce + overrun 触发全量重 dump（`asteriskd_network.c:147-164`） | §10.4.1 |
| 每次 TC 操作前重新 `if_nametoindex`（`asteriskd_runtime.c:3806`） | §10.4.1 |
| verifier log 因缓冲不足重试并恢复原 errno（`bpf_util.c:177-189`） | §12.7 第 3 条 |
| `__NR_bpf` / 常量的按架构兜底（`bpf_util.c:16-36`） | §12.7 第 1–2 条 |
| ELF sanity gate + `R_BPF_64_64` + map 名绑定表（`bpf_object.c:23-172`、`:250-257`） | §12.7 第 4–5 条 |
| `BPF_PROG_GET_FD_BY_ID` 后复核 id（`bpf_util.c:352-370`） | §12.7 第 6 条 |
| 能力判定=真实 attach 再 detach，绝不查版本（`connect_prog.c:1980-2013`） | §3.7、§12.7 第 10 条 |
| child exec 前的固定顺序 + parent PID 复查 + `(pid, starttime)` 复合身份（`asteriskd_process.c:332-390`） | §13.3 |
| readiness = "已验证的进程拥有那个特定端口"，不是"进程活着"（`asteriskd_process.c:572-666`） | §9.5 |
| effect journal 的 `probe_original`/`apply`/`verify`/`undo` 与**重入时复用原始基线**（`asteriskd_effect_journal.c:84-109`、`:157-184`） | §15.4(1)；我们因为每次重建 veth 而不需要基线，但规则同源 |
| 抽象 unix socket 作为自清理的单实例锁（`asteriskd_control.c:56`） | §10.3 记为**已评估的替代方案**：我们用 `flock` 是为了让 socket 路径可被 `uninstall.sh` 检查；抽象 socket 的自清理优点已由 §8.7 步骤 2 的"启动即删残留"覆盖 |

**明确不照搬的**：shell out 到 `tc`（§12.8）、token 地址改写、`SO_REUSEPORT` 分片、用户态 pump、`IPPROTO_RAW` 兜底、丢弃 IPv6 DNS、":53 覆盖一切 bypass"、删除 Android tethering offload filter、手写 BPF 汇编器、"永不重启"策略。理由见 §19。

### 0.5.8 dae 的 TC 数据面逐项对照（revision `caa6f5e`）

**与本设计一致的部分（可作为先例引用）**：

| 项 | dae 源码 | 与本设计的关系 |
|---|---|---|
| 不改写目的地址 | `tproxy.c:2455-2456` 注释原文："We cannot modify the dest address here." | 一致。**注意 dae 的英文文档 `docs/en/how-it-works.md:36` 仍写着 WAN egress 会改写目的并关闭 checksum，与当前 C 代码矛盾。引用 dae 时只引 C，不引该文档。** |
| WAN（本机流量）在 **TC egress** 捕获，`bpf_redirect(dae0, 0)` 后在 **peer ingress** `bpf_sk_assign` | `tproxy.c:1518-1522`、`2822-2845` | 与 §2.1 完全同构 |
| `bpf_sk_assign` **只对 UDP 与 TCP `SYN && !ACK`**，established TCP 直接回栈 | `tproxy.c:551-555`；`2836-2839` 注释："Established TCP can return to the stack without bpf_sk_assign." | 与 §7.5 的 I3 else 分支完全一致——这是一次独立印证，不是巧合 |
| `bpf_skb_change_type(skb, PACKET_HOST)` 在 peer ingress | `tproxy.c:2833` | **D17 的直接先例** |
| L3 链路用 `bpf_skb_change_head` 补 14 字节以太头，`h_proto` 取自 `skb->protocol` | `tproxy.c:1628-1644` | 与 §3.3 的 `flx_cap_l3` 一致 |
| L2/L3 由链路 `EncapType` 决定，不猜 | `control_plane_core.go:348-363`（`none/ipip/ppp/tun` → L3，`ether` → L2） | 与 §8.6 按 ARPHRD 分类一致 |
| TC 程序里**没有任何** checksum helper | 全 `control/kern/` 无 `bpf_csum_diff` / `bpf_l3_csum_replace` / `bpf_l4_csum_replace` | 印证 §0.2 的推理：不改 L3/L4 就不需要动 checksum，`CHECKSUM_PARTIAL` 能穿过 veth |
| map 满时 fail-closed（宁可 drop 也不泄漏） | `tproxy.c:2287-2302` | 与 §2.2.2 同一取向 |

**本设计比 dae 简单的地方（读者对照时会问"return leg 去哪了"）**：

dae 把 listener 放在**独立 netns `daens`** 里，所以回程必须再穿一次 veth——它为此维护 `redirect_track` map（`tproxy.c:120-127`）保存原接口与 MAC，并在 `tproxy_dae0_ingress` 里恢复 MAC、按 `from_wan` 决定 `BPF_F_INGRESS`（`tproxy.c:2952-2980`）。**0.9.0 把 engine 放在与 app 相同的初始 netns（§3.9），回程就是普通本地路由经 `lo`**，因此不需要 `redirect_track`、不需要 MAC 恢复、不需要第二个 redirect 方向。这是"同 netns"这个决定换来的实质简化。

**两条硬教训**：

- **`bpf_redirect_peer` 不要用**，而且**比我原先以为的更彻底**。我此前只把它记成"因 CVE-2025-37959 被 dae 禁用（`netns_utils.go:220`、`bpf_utils.go:496-514`）的待评估优化"。逐行读内核后它其实**结构上就不适用**：`BPF_F_PEER` 分支要求 ① `skb_at_tc_ingress(skb)` 且 ② 目标设备在**不同** netns（v6.1 `net/core/filter.c:2458-2471`），我们是 egress 侧 + 同 netns，两条都不满足。dae 源码自己也写了"NOT supported in egress direction"（`tproxy.c:1518-1523`）。**结论：这不是延期项，是不存在的选项**，必须为每个捕获包预算一次完整 `dev_queue_xmit` + backlog/NAPI 跳（已计入 §14.1）。
- **关于 `skb->mark` 的一处更正。** 我此前（D3、§7.5）写过"veth 会 scrub 掉 mark"，**这对本设计的拓扑是错的**。`____dev_forward_skb()` 调 `skb_scrub_packet(skb, xnet)`，而 `skb_scrub_packet` 只在 `xnet == true` 时清 `skb->mark`（v6.1 `net/core/skbuff.c:5518-5523`）；`xnet` 由 `!net_eq(dev_net(dev), dev_net(skb->dev))` 算出。**同 netns 的 veth ⇒ `xnet == false` ⇒ mark 保留。** dae 需要 netkit 的 `scrub=NONE`（`netns_utils.go:219`）是因为它**跨 netns**，我们不跨。

  结论不变但理由要换：我们**不用** mark 跨 hook 传信息，原因是 ① 根本不需要传（设备本身就是 provenance 边界）；② 用 mark 就要占 Android 的 fwmark 位空间（§3.1）。**不是因为传不过去。** 这一条必须写清楚，否则实现者会基于错误前提做决策。

- **`nf_reset_ct()` 与 `skb_dst_drop()` 无条件执行**（同一函数内）。后果：conntrack 在 veth peer 的 PREROUTING **重新建立**，因此 netfilter 对每条被代理的流会看到两次，Android 的流量统计除了 §2.2.3(4) 的双 leg 之外还有一层 conntrack 重复计数。这是 TPROXY 类方案的共性，不特殊处理。

### 0.5.9 内核源码逐行核对轮：三处推翻、一处升级为日常事件

最后一轮把 v5.10 / v6.1 / v6.6 / v6.12 的相关源文件与四个 GKI 分支的 `gki_defconfig` 拉下来逐行读，另外读了 `aosp-netd` 与 `aosp-Connectivity` 的路由/TC/CLAT 侧。产出分四类：

**(a) 推翻了我此前写下的三处论证**（结论都还成立，但理由是错的，已就地更正）：

| 我原来的说法 | 实际 | 处理 |
|---|---|---|
| "veth 会 scrub 掉 `skb->mark`"（D3、§7.5） | 只在**跨 netns** 时清；同 netns 保留 | 上一节已更正。结论保留，理由换成"不需要 + 不占 fwmark 位" |
| "`bpf_redirect_peer` 是被 CVE 挡住的待评估优化" | egress + 同 netns，**结构上不可用** | 已从 §22.2 延期表移出，改写进 §19 与 §22.3 |
| "重定向到 `lo` 的问题是 blast radius" | `loopback_xmit()` 调 `skb_dst_force()`，`ip_route_input()` 被跳过，包按 output rtable 的 `dst->input` **直接丢弃**——机制上根本不成立 | §19 已换成决定性理由 |

**(b) 一条从"异常"升级为"日常"的运维事实**：netd 在每次 interface 加入/离开网络时删 `clsact`，netd 重启还会清空所有 interface 的 clsact（§8.5.1）。这改变了 §26 状态机的形状——必须把捕获侧漂移与核心漂移分成两条路径，否则每次 Wi-Fi 重连都会让全设备代理流量瞬断。

**(c) 把若干"估计"换成一手依据**：netd 的 `ip rule` 最低 priority 是 10000 且路由表偏移 1000（⇒ 我们的 pref 100 / table 20260 安全，§8.3）；AOSP 的 TC 优先级占用表（§8.5.2）；四个 GKI 分支的 config 逐项核对且 `CONFIG_NETKIT` 全部缺失（§4）；`bpf_sk_assign` 的 reuseport 拒绝行为在 6.5 前后的确切差异（§9.2）。

**(d) 一条明确评估后拒绝的重构提议**：因为 `skb->sk` 确实活到 veth peer ingress，理论上可以"egress 无条件 redirect、全部策略收进 ingress"。拒绝理由见 §19——那要求把未选中流量也 redirect 一遍再原路送回，等于放弃"未选流量只付 1 helper + 1 hash miss"这条性能地基。

同一轮还确认了两件已有设计的正确性：`flx_cap_l2`/`flx_cap_l3` 的拆分是**强制**的（§3.3.1，否则蜂窝数据全丢且无计数器），以及 rp_filter / accept_local 的马丁源丢包在本拓扑下是**必然**而非概率事件（§8.4）。

### 0.5.10 TC attach 策略的同类实现对照：我的核心问题没有先例

针对 §8.5.3 发现的 pref 冲突，把语料里**所有真正 attach TC filter 的项目**逐个读了 attach 层。

| 项目 | pref 怎么定 | 冲突怎么处理 | attach 后验证什么 | TCX | 不接管时返回 |
|---|---|---|---|---|---|
| **dae** | 硬编码（LAN egress 1 / ingress 2、WAN egress 2 / ingress 1，`control_plane_core.go:474-724`） | 先 `FilterDel` 再 `FilterAdd`，`EEXIST` 当成功 | **不验证** | 无 | **`TC_ACT_OK` 23 处** / `TC_ACT_PIPE` 4 处 |
| **honk** | 不自己设，交给 aya | 交给 aya | 只记 link id | 无 | `TC_ACT_PIPE` 为主 |
| **chizi**（Android） | 默认常量 **1**，可配置（`shared_network_tc.go:27`） | 先 `FilterList`，**只**在 handle 相同时报错 | 重新 `FilterList` 确认可见 | **有，TCX 优先 + clsact 回落** | **`TC_ACT_UNSPEC`** |
| **asteriskd**（Android） | 硬编码 `pref 1 / handle 1`（`asteriskd.h:2567`） | **探测到该槽位被外人占用就拒绝启动**（`asteriskd_tc_plan.c:129-135`，`"foreign TC resource collision"`） | **netlink dump 复核自有 filter 的身份**（object id / tag / name / da 标志） | 无 | `TC_ACT_PIPE`（bpf2socks） |
| **mihomo**（已移除的历史组件） | 硬编码 0 / 1 | 不检查，`FilterAdd` 失败即启动失败 | 不验证 | 无 | `TC_ACT_OK` 几乎所有分支 |
| **AOSP** | 跨子系统协调的固定值 1–5 | `NLM_F_EXCL｜NLM_F_CREATE`，且 `tcm_handle = TC_H_UNSPEC`（**让内核分配 handle**） | 不验证执行 | 无 | — |

**四条"无先例"的结论**（宁可知道没人解决过，也不要假定有人解决过）：

1. **动态选 pref：没有任何项目做。** 全部硬编码或交给用户配置。
2. **验证程序是否真的执行：没有任何项目做。** asteriskd 最接近，但它复核的是**身份**（"我装的那条还在不在、是不是我的"），不是**执行**（"包有没有真的进来"）。这两者在被前面的 filter 遮挡时给出完全相反的答案——身份检查会通过。
3. **检测"同 pref、不同 handle 的外来 filter 在我们之前跑"：没有先例。** chizi 只比 handle，asteriskd 只比一个精确的 `(pref, handle)` 元组。
4. **TCX 的相对定位：没有先例。** chizi 是唯一用 TCX 的，但它的 `link.AttachTCX` **不带任何 `BPF_F_BEFORE`/`BPF_F_AFTER`**（`shared_network_tcx.go:91-95` 实测无 anchor 参数）。

**三条可以直接拿来用的：**

**(a) chizi 给了 `TC_ACT_UNSPEC` 一个我没记录过的独立理由。** 我原先的理由只有"`TC_ACT_OK` 会终止 chain，跳过 AOSP CLAT 与 OEM filter"。chizi 的注释补上了 TCX 侧：

```c
// TCX only continues with later TCX programs and the legacy clsact chain for
// TC_ACT_UNSPEC. TC_ACT_PIPE stops the TCX program array before being mapped
// to "next", which can skip tethering programs attached after sing-box.
#define SB_SHARED_ACT_CONTINUE TC_ACT_UNSPEC
```

也就是说在 TCX 上 **`TC_ACT_PIPE` 同样会截断**，只有 `TC_ACT_UNSPEC` 会继续走到后续 TCX 程序与 legacy clsact 链。这条让 §7 的"不接管一律 `TC_ACT_UNSPEC`"从"clsact 时代的正确选择"升级为"clsact 与 TCX 两条路径下都唯一正确"，因此 §22.2.1 的 TCX 分支**不需要改任何返回值**。

**(b) dae 在 Android 上会遮挡系统 filter，我们的分歧是对的。** `dae/control/kern/tproxy.c` 里 `return TC_ACT_OK` 出现 **23 次**、`TC_ACT_PIPE` 4 次。在 Linux 路由器上无害；搬到 Android 就会跳过 AOSP CLAT 与全部 OEM 程序。这是 §0.5.8"只引 dae 的 `control/kern/*.c` 当机制参考、不照搬其策略"的又一个具体例证。

**(c) asteriskd 的身份复核值得叠加，但不能替代存活验证。** 它在 attach 之后用 `RTM_GETTFILTER` dump 比对 object id、program tag、bpf name 与 `da` 标志（`asteriskd_tc_netlink.c:119-177`）。这抓的是"我们的 filter 被人替换/删除"，与 §8.5.4 抓的"我们的 filter 在但跑不到"是**两类不同故障**，两者都要有。前者本设计已由 §8.5 的所有权谓词 + `RTM_NEWTFILTER` 监视覆盖。

**(d) 一处刻意与 AOSP 不同**：AOSP 用 `tcm_handle = TC_H_UNSPEC` 让内核分配 handle，代价是**它无法凭 handle 认出自己的 filter**。我们固定 `handle 0x1`（探测用 `0x3`），正是为了让所有权谓词能精确自证（§8.5、§8.9.5）。这个分歧是有意的。

**唯一没能核实的**：`accept_local` / `rp_filter` 在各厂商内核上的实际默认值（AOSP 自己从不设置这四个 sysctl，值完全来自厂商 defconfig 与 `init.rc`），以及模块 SELinux 域能否写 `/proc/sys/net/ipv4/conf/*/accept_local`。两者都已在 Phase 0 有对应条目，处置方式是运行时读取 + 失败即响亮报错。

---


---

## 0.6 2026-08-25 下半场：实测又推翻了三条，其中两条是我自己写的

实测前的五条分布在：§0.2 一条（"推翻我最初的怀疑"，sing-box `listen` 字段确实支持那三个键）、§0.5 开头一条（cgroup `SOCK_ADDR` 槽位"永久独占"的表述不成立）、§0.5.9(a) 三条。**给出位置而不只给数字，是为了让这个计数能被对着文档数出来**——它此前写成"七次"，而按标注实际只有五条。

这一轮由 Phase 0 的 Q1 / Q9 / Q6 实测引出，同样按"原说法 / 实际 / 处置"记，编号接着上面的五条。

| # | 原说法 | 实际 | 处置 |
|---|---|---|---|
| 6 | §16.1 Q6：AOSP 默认 `filter INPUT` 应当放行本地交付流量，**但残余风险是 Android 可能有 `-i lo` 的快捷放行**，使得 `iif = flxrs1` 的包待遇不同 | `filter INPUT` 的七条 target **全部是 `in *`**，且七条计数与 policy 计数逐字相同。没有任何接口维度的分支 | 残余风险**消除**（§16.9.1）。`iif = lo` 与 `iif = flxrs1` 走同一条路径。Q6 剩下的问题收窄为"OEM 是否整体丢弃"，需数据面在位 |
| 7 | §8.5.3：三星的 `semUidBPF` 占据 egress pref 1 —— 行文让人读成**设备级**事实 | 同一台设备上，三个 `rmnet_data*` 的 egress 与 ingress **一个 filter 都没有**。占位是**按接口**的；程序名后缀 `_tsm_ether` 本身就说明它只服务 `ARPHRD_ETHER` | §8.5.3 加了实测追加段。硬性要求：**逐接口 dump、逐接口选 pref、逐接口做 §8.5.4 存活验证**，禁止把可用 pref 缓存为设备级的一个值 |
| 8 | §7.x 数据面被描述为"论证上可实现"，其中 `sk_storage` / `sk_assign` 引用配平 / `skb_change_head` 等难点只有推理支撑 | **四个程序全部在基线 5.15.211 上通过验证器并 JIT 成功**（§16.8.5）。同时发现四个程序的 ELF 段名 libbpf 一律拒绝，**根本加载不了** | 段名缺陷已修（§16.8）。数据面从"论证"升级为"实测可验证"。`bpftool prog loadall` 进 CI 作为最便宜的验证器门 |

### 0.6.1 0.9.1 文档一致性更正（2026-08-29）

0.9.0 蓝图保持冻结。以下更正的完整覆盖范围与验收条件见 `../history/blueprint-0.9.1.md` 的冲突裁决登记表；这里仅保留“原说法 / 实际 / 处置”的历史索引。

| # | 原说法 | 实际 | 处置 |
|---|---|---|---|
| 9 | capture filter 必须是 dump 中 first-applicable | 前置 OEM filter 返回 `TC_ACT_UNSPEC` 时，后续 Flux filter 仍可达；Q10 已实证 | R091-05 改为身份/排序 + 正向存活验证，兼容字段只表示“已验证可达” |
| 10 | 物理 `clsact` 缺失或被删后由 Flux 重建 | 物理 `clsact` 属于 netd；抢建会破坏所有权边界 | R091-05 改为 `netd_clsact_missing` 排除并等待 `RTM_NEWQDISC` |
| 11 | disable/stop/uninstall 会同步拆除全部对象 | 当前实现先 inactive 并停 engine，同 boot 可保留精确自有对象；卸载后由重启清除非持久对象 | R091-09 明确同步承诺与不承诺事项 |
| 12 | 0.9.x 有 subscription、默认 zashboard | 默认配置无远程内容；订阅命令不存在 | R091-03 冻结产品范围，不预建未来 seam。（本行原本还断言"当前包含 `action.sh`"，已由下方第 19 行推翻） |
| 13 | 配置存在多套路径、`bypass_v4/v6`、`bypass.files` 或 `.srs` 输入 | 当前 authority file 与 parser 只有 R091-04 的路径和 `apps`/`bypass_cidrs` schema | R091-04 统一路径、schema 与 fresh-install 状态 |
| 14 | 逐文件 sidecar hash 与管理器版本资格矩阵是当前安装合同 | 当前发布路径是精确文件 allowlist + 归档级 `SHA256SUMS`，安装器只做最小检查 | R091-12 对齐实际供应链边界；文件数随第 19 行的 `action.sh` 移除变为 14 |
| 15 | Phase 0 后的 Q3–Q8 仍待实现 | Phase 1–8 与对应设备测试均已进入仓库 | R091-13 以 `plan/implementation.md` §17.0 作为当前进度真相 |
| 16 | 本地 socket 已独立版本化，CLI 含 `explain/watch/subscribe` | 现有 wire 无独立版本字段，当前 CLI 不含后三个命令 | R091-11 不为唯一 adapter 预建协议框架 |
| 17 | 每个开发平台都无条件运行 `cargo test --workspace` | Windows 会编译到 Linux/Android-only device binaries，并在 `std::os::fd`/`libc` 处失败；CI 的完整 workspace 门在 Linux | R091-15 把 host-safe、Linux CI 与 Android device suite 分层，三层互不冒充 |
| 18 | R091-03 初稿把 C8/C10/C11 写成 0.9.1 的范围结论，读起来像 agent 自行取消了这三项能力 | 这三项是 0.9.0 §21 的**所有者确认项**，移出交付范围属 GOV-1.2 的产品能力边界变化，不在 §1.1 的自决授权内 | 所有者 2026-08-29 确认：**WebUI、代理控制面默认体验、订阅转换三项都在后续版本做，0.9.1 不做**。R091-03 与 §21.1/§22.2 改写为"已确认的延期项"而非范围永久收缩；仍禁止现在预建 seam |
| 19 | 运行时开关是 `/data/adb/flux-rs/disable`，与管理器的模块开关"互不相干"；管理器开关只能下次启动生效，于是需要 `action.sh` 提供一个即时按钮 | 参考实现 `Flux-original` 用 `inotifyd` 直接监听**管理器自己的**模块目录（`flux_service.sh:57`、`dispatcher:187-190` 的 `disable:d`→start / `disable:n`→stop），管理器开关因此当场生效，整个项目没有 `action.sh`。两个 disable 文件是自造的解释负担，而 `action.sh` 是为绕开它引入的第三个入口，还额外背上 Magisk v28+ 的依赖 | 所有者 2026-08-29 确认改用原版模型：**开关合并为 `/data/adb/modules/flux_rs/disable`**，`fluxd` 的既有 inotify 改watch 模块目录；删除 `action.sh`（allowlist 15→14）；`fluxd enable/disable` 写同一个文件；fresh install 由 `customize.sh` 在 `$MODPATH` 建 `disable`，装完即在管理器里显示为禁用。见 R091-03、R091-04 |
| 20 | `module.prop` 的 `description=` 由 `action.sh` 在按钮被按下时刷新 | 状态显示不该依赖用户按按钮：不按就永远是旧值。原版由守护进程在每次状态转移时 `sync_prop`（`scripts/log:104-152`），并且做了去重、幂等剥离和 mktemp+`mv` 原子替换三件事 | `fluxd` 每次事件循环唤醒后重写，渲染结果不变则不写；剥离与合成逻辑放在 `flux-core::version` 以便任意主机测试（R091-15）。写失败只丢状态显示，不影响 daemon |
| 21 | 默认 `sing-box.json` 必须是"只有 direct outbound + final + 两条规则"的极简形状 | 所有者要求与原版 Flux 对齐。极简形状本身没有保护任何不变量；真正必须成立的是"不抢 inbound、不开控制端口、每个 selector 能解析、fakeip 不落在固定 bypass 里"四条 | 模板改用原版形状，`xtask` 的校验从枚举允许的键改为检查这四条性质加两条路由规则（R091-03） |
| 22 | 原版模板的 fakeip `inet6_range: fc00::/18` 可以直接用 | `FIXED_BYPASS_V6` 含 `fc00::/7`（ULA 属私网，必须直连），`fc00::/18` 整个落在里面。IPv6 fakeip 会被判 bypass 走直连，DNS 正常、应用连得上、什么都打不开——D21 的 v6 翻版 | 模板改用 `2001:db8:f::/48`，与 `checks.rs` 既有测试用的已知良好值一致；`fluxd check` 的 `fakeip_bypass_overlap` 本来就会拒绝原值 |

首次真机端到端验证的完整记录见 §0.6.4。

### 0.6.2 三条附带的平台事实

这些不是推翻，是原先根本没写、而实现者一定会踩的。

| 事实 | 依据 | 为什么会踩 |
|---|---|---|
| **arm64 5.15 不实现带返回值的 BPF 原子操作** | §16.6.3。`__sync_fetch_and_add` 取返回值 → `BPF_ATOMIC \| BPF_FETCH` → 加载失败 `-ENOTSUPP(524)`，**而 verifier 已经通过**（167 条指令零抱怨） | errno 毫无指向性，日志形状会让人以为是逻辑问题。调试时随手加一个全局计数器就中招。已写成 §7.5.0 的硬规则 |
| **`operstate` 对 RAWIP 接口读出 `unknown`** | §16.9.5。`rmnet_data0` 承载默认路由、流量在跑，`operstate` 仍是 `unknown` | 任何 `operstate == "up"` 的过滤会漏掉**全部蜂窝接口**，而那是 `flx_cap_l3` 唯一的适用对象。已写进 §3.3 |
| **`SEC("action")` 会骗过"加载成功"** | §16.8.2。它选中 `BPF_PROG_TYPE_SCHED_ACT`，加载成功但 `tc filter ... bpf da` 直接 `EINVAL` | 只看加载结果会误判为可用段名 |

### 0.6.3 一条被实测**加强**而非推翻的论断

D18（per-app DNS 零额外机制）此前只有源码链支撑（§1.3.1 的 `netd` → `fchown()` → `sk->sk_uid` → `bpf_get_socket_uid()`）。§16.7 的实测结果：明文 :53 上出现的是 `com.android.vending`（UID 10265）这样的 **app UID**，而 netd 自己的 **1051 出现零次**。

值得单独说的是**为什么这条证据强**：同一次测量的对照组（:443）显示各 app 逐一正确归属，所以 :53 的结果不是孤立巧合，而是整条 UID 归属路径在这台设备上都准。源码分析预测了什么，实测就看到了什么。

同时实测暴露了一个源码分析**没有覆盖**的边界：`private_dns_mode` 的**默认值是 `opportunistic`**，语义是"先试 DoT，上游拒绝才回落明文"。所以可捕获的 DNS 量**取决于对端 DNS 服务器**，不取决于我们。这不是缺陷而是边界（§1.3.3 边界①），但它意味着**同一份配置在两个网络上的 DNS 行为可以完全不同**，`status` 必须让用户看得出来。

### 0.6.4 首次真机端到端验证（2026-08-29，SM-S9180 / 5.15.211 / KernelSU 3.2.5）

0.9.1 合同第一次在真实设备上跑通完整数据路径，用的是产品本身而不是探针：模块 ZIP 安装 → 真实机场订阅转成 authority file → 五个选中 app 的流量经官方未修改 sing-box 出网。

| 断言 | 实测结果 |
|---|---|
| 动态 per-interface pref，避开 1 | `rmnet_data0/1/8` 与 `wlan0` **全部取 pref 2** |
| Q10：三星 `semUidBPF` 占 pref 1 不遮挡后续 filter | `wlan0` 在 Samsung pref 1 之后取 pref 2，`flx_verify` 判定 **reachable**。**这是产品自身而非探针的首次实证** |
| `ifaces[].pref` 与三态 `first_applicable`（R091-05） | status 逐接口输出 `pref 2` 与 `reachable` / `reachability unverified` |
| 两个不同随机 listener 端口（R091-08） | 每代候选各抽一对，如 `62909/61793`、`61786/65467` |
| 动态 self-address 注入 | 收敛过程中 9 → 12 条，随接口地址变化 |
| `bpf_sk_assign` 无泄漏 | `tcp 36 captured / assigned 36`、`udp 40 captured / assigned 40`，**捕获数与 assign 数逐一相等** |
| engine 候选失败不改变顶层承诺 | 配置有误时连续 14 代候选失败，顶层稳定 `Inactive` + 精确 `engine_exited:code=1`，backoff 正常，从未谎报 Active |
| `module.prop` 实时状态（R091-04） | 依次显示 `🤯 [Inactive] engine_exited:code=1` → `🥰 [Active] gen 18 · 5 apps · rmnet_data0, rmnet_data1, rmnet_data8, wlan0` |
| 官方 engine 收到原始目的 | engine 日志 `inbound/tproxy[flux-in-v4]: inbound connection from 192.168.128.135:51072`，随后 `outbound/hysteria2[香港01]` |

**暴露的一个真实缺口**：`fluxd check` 通过不代表 engine 能启动。`sing-box check` 接受了 `detour` 指向裸 direct outbound 的 DNS server，`start` 阶段却拒绝（`detour to an empty direct outbound makes no sense`）。Flux 的处置是正确的——候选失败、保持 `Inactive`、报出精确原因、按 backoff 重试——但文档不能把 `check` 说成"通过就一定能跑"，`check` 是**配置合法性**门，不是启动保证。

**第二个缺口**：fresh install 落地为"管理器里已禁用"，而被禁用的模块不会执行 `service.sh`，所以没有 daemon 在监听开关。**首次启用因此仍需重启一次**；此后的开关才即时生效。`customize.sh` 必须说清这一点。

### 0.6.5 0.9.5 实现期更正（2026-08-31 起）

合同折叠完成后，实现批次对照合同时发现的更正。编号接 §0.6.1。

| # | 原说法 | 实际 | 处置 |
|---|---|---|---|
| 23 | §28.3 把 `snell` 列入订阅 URI 的可解析协议集 | Snell 是 Surge 私有协议，`clone/sing-box-official-1.13.19/` 全树零引用；按 §1.1 的"官方未修改二进制"，一个 snell 节点永远连不上，解析它只会造出一个必然过不了 `sing-box check` 的候选。批次 C 的实现者（codex）发现并拒绝自行改合同，是对的 | 2026-08-31 从 §28.3 与解析器移除。不支持的 scheme **让整份解析失败并报行号与 scheme**，不静默跳过——静默丢掉的节点是用户付了钱却看不见的缺失；操作上零成本，因为 §28.6 无论如何保留当前代 |
| 24 | §28.8 说 webroot 跳转 URL"带上安装时生成的 secret"，在 `check` 发现未配置 `clash_api` 时显示说明 | 0.9.5 的 §27.2.3 默认模板不含 `clash_api`，安装时**不存在任何 secret**；§27.1.2 又只允许 Flux 在模块目录写 `disable` 与 `description=` 两处，静态页面无处可读。这句是 R092 时期"模板可带默认密码"设想的残留，折叠时被原样带过来了 | 2026-09-04 就地改 §28.8：页面在被打开时通过管理器的 WebUI 桥接（KernelSU、APatch 与 Magisk 侧的独立启动器都暴露同一个 `ksu.exec`）运行 `fluxd status --json` 并读取当前代的 `experimental.clash_api`，据此跳转或说明缺了哪个前提。`fluxd` 不加命令、不为它写文件 |
| 25 | §13.2 的 `service.sh` 用一个 shell 循环监督 `fluxd daemon`：非零退出就按 1/2/4/8 s 退避重启；§14.2 把它写成"a supervisor shell blocked in `wait`" | 这个循环的行为取决于退出码和时间，按 PHIL-7 的判据本就属于二进制（§17.0.1 第 5 项）。而且它有缺陷：对**任何**非零退出都重启，包括"另一个实例已在运行"——第二次执行 `service.sh` 会以 8 秒间隔永远重试，对着正在工作的实例撞 | 所有者 2026-09-05 在三个选项里选定"收进二进制"。§13.2.2：`fluxd daemon` 成为监督进程，重新执行 `/proc/self/exe` 作为 reactor；reactor 持锁、开 socket、拥有全部内核对象；监督进程只认退出码与信号——`0` 退出、`3`（锁已被持有）退出不重启、其余按引擎同一张 1/2/4/8/30 s 表重启并在稳定 60 s 后重置。不给 reactor 设 PDEATHSIG：监督进程被杀只是失去监督，代理继续工作。§23.1 第二实例的退出码从 1 改为 3，`service.sh` 变成一行 `exec` |
| 26 | §23.1：状态根、`run/`、`config/` 的模式不是 0700 时 daemon 拒绝激活（`runtime_dir_mode`），"不自动 chmod，用户可能是故意改的" | 这三个目录是 Flux 自己创建、自己拥有的对象（§11.1），不是用户的文件；`/data/adb` 本身就是 root 专属，这个模式几乎不保护任何东西；而 `service.sh` 每次开机本来就 `chmod 0700` 一遍——开机静默改正、运行中却拒绝，两头矛盾，且 shell 在做本该由二进制做的事（PHIL-7） | 所有者 2026-09-05 在三个选项里选定"Flux 拥有自己的状态根"。`Layout::ensure()` 在每次启动与收敛时恢复 `root:0700` 并记一行日志；`service.sh` 只保证目录存在；唯一仍拒绝的是路径上是符号链接或非目录（`runtime_dir_type`）——那是外来对象，Flux 不替换不跟随（PHIL-5）。§23.1 两行改写 |
| 27 | §9.6：模板里任何 `flux-` 前缀的 tag 都被拒绝 | 机制真正需要的只是两个注入 inbound 的 tag 不被撞。前缀保留把外部数据也卷进来：订阅提供方把一个节点命名为 `flux-hk`，整份生成配置就失效——外部数据决定用户的代理能不能跑（PHIL-1） | 所有者 2026-09-05 选定收窄为精确匹配：只有 `flux-in-v4` / `flux-in-v6` 两个 tag 被拒绝，其余归用户与提供方。§9.6 改写，`RESERVED_TAG_PREFIX` 变为 `RESERVED_TAGS` |
| 28 | §28.2：只填 `outbounds` 为空数组的 selector/urltest；出厂 `PROXY=["DIRECT"]` 是为了让未订阅的 `check` 能过 | 原版 Flux 的 `PROXY` 指向空的地区组（HK/TW/JP/SG/US），填充发生在那些空组上，所以从来不会「Active 却全直连」。0.9.5 把模板简化成 `PROXY`/`GLOBAL` 两个组之后，占位 `DIRECT` 让填充规则看不见空位。2026-09-06 真机：29 个节点已追加、`route.final` 仍是 PROXY、状态已是 Active，流量全部 DIRECT，没有警告 | 2026-09-06 所有者定「模板按旧版来」。出厂模板换回原版形状（五个地区组 + `PROXY` 作为它们的菜单），另加一个 `AUTO` urltest 兜住命名不含地区的机场。旧版的地区组是空的，它能这样是因为 `updater.sh` 保证引擎先看到填好的配置；Flux 未订阅时把模板原样交给引擎，而**空组对引擎是致命的**——实测 1.13.19 的 `check` 与 `run` 都报 `initialize outbound[N]: missing tags`。所以各组出厂带 `DIRECT` 占位，§28.2 把「只有 `DIRECT`」视为空位，且**填不出成员就原样保留**（否则会把配置整份打死）。**同日被第 29 条取代** |
| 30 | D9 与 §1.4：硬性只接受 `app_id ∈ [10000, 19999]`，理由写的是「结构性保证 engine（root，uid 0）永远不在 `uid_policy` 中」外加「防止用户误选 system_server 把设备打死」 | 前半句真正需要的只是**拒绝 uid 0**——引擎固定以 root 运行，1000/2000 都不是它，选中它们不会造成回环。后半句是替用户做决定：他本来就是 root，而「用户点名要代理的东西被静默丢掉」正是本项目要避免的失败模式（PHIL-6）。2026-09-06 实测：所有者往清单里写了 `com.android.shell`（uid 2000），整份策略被拒、生效的仍是上一份，浏览器因此不走代理，而报错既没点名条目也没说清原因。另外数据面并不检查这个范围（`flux.bpf.c` 只用 `OVERFLOWUID`），`flux_abi.h` 的常量是给黑名单展开用的 | 所有者 2026-09-06 选定放宽：只永久拒绝 `app_id == 0`（以及会跨用户的 `app_id >= 100000`）；`packages.list` 里的其它 uid 显式写名字即可选中，`check` 与 `status` 点名警告，uid 1000 额外说明「代理不可用时 Android 会判定无网络」。黑名单展开仍只覆盖 `[10000, 19999]`，平台 uid 只能靠写名字进来。§1.4、§1.3.1、§7.4、§11.3 与 `flux_abi.h` 注释同步改写：承重的不变量从「范围」收窄为「uid 0」 |
| 29 | 第 28 条的处置：靠 `DIRECT` 占位与 `AUTO`，让未订阅的模板仍能交给引擎跑起来 | 所有者当日指出：「未订阅时把模板原样交给 sing-box」这条逻辑本身不对。占位与 `AUTO` 都是为了迁就它才存在的——**模板不是配置**。承认这一点之后，出厂文件就能与原版逐字一致（只留四处被迫的差异），不需要占位，也不需要 `AUTO` | 2026-09-06：§28.2 增加两条，都从同一个实测事实推出（空组对引擎致命）：① 某地区一个节点都没匹配上时该组变 `DIRECT`——不能让一个用不上的组把整份配置打死；② **一个节点都没有时整份候选被拒**（`engine_config_unfilled`，点名等待中的组与两种填法），冷启动停在 Inactive + Direct 并说明原因，而不是进入崩溃重启循环。另加告警 `nodes_unreferenced`：配置里有节点但没有任何组引用它们时，`check` 与 `status` 明说「被选中的应用仍然直连」。`xtask template-check` 随之改成两段：未填必须被拒，填上每个地区一个合成节点后官方 sing-box 必须接受 |

### 0.6.6 0.9.5 真机回归（2026-09-06，SM-S9180 / 5.15.211 / KernelSU 3.3.0 lkm）

从 `b4f367b` 打的 `Flux-rs-v0.9.0-arm64.zip`（sha256 `b129b812bedd47dedf4737a103b99f6f8271b937b3ca69a6e58a9fd7cf4b0a35`）卸载 0.9.1 形态后重装。卸载后重启：`/data/adb/flux-rs` 不在，`ip`/`tc` 无 `flxrs*`、无 pref 100、无 table 20260（§20 第 9 条，KernelSU 这一台）。安装日志打印新的三步引导，落地为禁用；`config/flux.toml` 是五个顶层表且带 `[ssid]`。

**订阅抓取在设备上结构性失败，下列「精修 / 填组」行用的是宿主机抓到的 `subscription.raw` 加 `subscription.url` 归属文件，其余都是设备上的守护自己做的。** 原因见本节末。

| 断言 | 实测结果 |
|---|---|
| 监督进程 + reactor 父子关系；锁在子进程 | `ps`：监督 2456（后为 2592）ppid 1、`fluxd daemon`；reactor 2549 / 2729 为其子。`run/daemon.lock` 写的是子进程 pid |
| `service.log` 开机三行、无循环 | boot 三行之后是事件行；无 `while`/`sleep` 痕迹 |
| 三个接口 `pref 2`、`reachable` | 蜂窝：`rmnet_data0/1/9`；重启后含 Wi-Fi：`rmnet_data1`、`rmnet_data8`、`wlan0`（`flx_cap_l2`）皆 `pref 2` / `reachable` |
| 捕获数 = assign 数 | `tcp 36 captured / 0 direct, udp 46 captured; assigned 36 tcp / 46 udp`（后 `status --json`：`admit_*` 与 `in_assign_*` 相等） |
| 真流量走节点 | 引擎日志 47 条 `outbound/hysteria2[香港01丨直连]: outbound connection to api.twitter.com:443` |
| `module.prop` 状态行 | `🥰 [Active] gen 3 · 5 apps · rmnet_data0, rmnet_data1, rmnet_data9` |
| 改模板无关字段换代；再 reload 不换代 | `log.level` error→info：generation 2→3，引擎 pid 变；不变模板再 `reload`：仍 generation 3、同一引擎 pid |
| 精修 + 填组（缓存喂入后） | 默认模板的 `PROXY=["DIRECT"]` **不会被填**（见缺口 2）。把 `PROXY` 置空后再 reload：generation 2，`PROXY` 29 成员，垃圾标签（流量/到期/官网）为零，注入 inbound `flux-in-v4`/`flux-in-v6` |
| 第二次 `fluxd daemon` 立刻以 3 退出并点名持锁 pid | 退出码 3，文案 `another fluxd instance holds the lock; not restarting`，点名 `run/daemon.lock` 里的 reactor |
| `kill -9` reactor：监督 pid 不变、1 s 后新 reactor | `service.log`：`reactor killed by signal 9; restarting in 1 s`；监督仍 2456；新 reactor 22313；引擎重启。代号从 1 重开（§10.6：守护重启删除产物、从权威文件重建） |
| `kill -9` 监督：reactor 与代理继续；再起被拒 | 监督死后 reactor 挂到 pid 1；`status` 仍 Active；再 `fluxd daemon` 以 3 退出并点名新锁持有者 |
| 管理器开关不重启 | `ksud module disable`：6 s 内 `Disabled`、引擎停、`😴 [Disabled]`；`enable`：新一代 Active，三接口就绪 |
| `clash_api` 空 secret 只告警 | `fluxd check` 退出 0，警告 `clash_api_secret_missing`；`status.warnings` 同一条 |
| `[ssid]` 为空时 `status.ssid` 为 null，reactor 无 `NETLINK_GENERIC` | `status --json` 的 `ssid` 空；`/proc/<reactor>/net/netlink` 协议 16 无该 pid |
| `[ssid]` blacklist 命中当前 Wi-Fi：暂停；删掉该项：恢复 | 干净 reactor 上：`wifi: connected · paused by [ssid] blacklist (entry 1)`，引擎停，`module.prop`：`😴 [Inactive] paused on this Wi-Fi network`。清空 list 后 generation 2、Active，三接口含 `wlan0` 再达 `reachable` |
| SSID 字节不进 `status` / `module.prop` / `fluxd.log` | 三处零命中当前 SSID 字符串；日志只写「1 associated station interface(s); [ssid] blacklist matched entry 1; paused」 |
| `bugreport` 不含权威文件与订阅 token | 默认写当前目录失败（见缺口 3）。`-o /data/local/tmp` 的 zip：无 `template.json` / `flux.toml` / `sing-box.<gen>.json`，无订阅 token/主机，目的域名为 `[domain-redacted]`。**引擎日志里的节点名未抹**（58 处 `outbound/hysteria2[…]`） |

未跑：批次 C 的设备侧 `fluxd subscribe`（抓取本身失败）；KernelSU WebUI 按钮（需人手）；Phase 3–7 设备套件；Magisk / APatch smoke（§20 第 10 条）。

**缺口 1 — 静态链接下订阅抓取永远解析不出域名。** `.cargo/config.toml` 给 `aarch64-linux-android` 加了 `+crt-static`；`llvm-readelf` 看产物是 `EXEC`、无 `INTERP`、无 `NEEDED`。Android 的 `getaddrinfo` 靠动态链接器注入 `libnetd_client` 才能问 netd；静态二进制没有这条注入，也没有 `/etc/resolv.conf`。root 下 `ping` 同一主机能解析，`fluxd` 报 `subscription_fetch_failed:io` / `failed to lookup address information: No address associated with hostname`（`failures.md` 承诺的类别是 `:dns`）。**处置（2026-09-06，所有者授权自行抉择）：去掉 `+crt-static`，动态链接 Bionic。** 自己实现 `dnsproxyd` 会把未文档化的 netd 协议变成产品依赖；写成发布边界等于 0.9.5 的订阅在唯一目标 OS 上不可用。§13.4 写明这一点。

**缺口 2 — 出厂模板的 `PROXY=["DIRECT"]` 挡住填组。** 见 §0.6.5 第 28、29 条。原版 Flux 没遇到，是因为它的 `PROXY` 指向空的地区组，不是 `DIRECT`。**处置：模板与原版逐字一致；没有节点可填时整份候选被拒，不再把模板交给引擎。**

**缺口 3 — `fluxd bugreport` 默认写 `.`。** root shell 的 cwd 是只读的 `/`，无 `-o` 时 `Read-only file system`。**处置：默认写到状态根。**

**附带观察（未升格为合同更正）。** reactor 经 `/proc/self/exe` 再执行后 `ps` 显示 `exe daemon`，不是第二个 `fluxd daemon`。`kill -9` reactor 之后立刻切默认路由到 `wlan0`，同一进程内收敛卡在 `tc_filter:ESTALE`（`recorded filter is no longer exact-owned`），`disable`/`enable` 清不掉，重启后消失——像进程内记录与内核对象对不上，不是设备上的永久残留。

**2026-09-06 补测（`eed47c6`，同一台设备）。** 动态链接后的 zip（sha256 `84adaede…ddb39dc`，`NEEDED`: `libdl.so`、`libc.so`）重装并重启：冷缓存 `fluxd subscribe` 在设备上抓取成功（`subscription cache committed atomically`，18665 字节），`last error: none`。出厂 `PROXY=["DIRECT"]` 的模板生成 32 个 outbound、`PROXY` 29 成员。内容不变的第二次 `subscribe` 不换代。`ps` 现为两个 `fluxd daemon`。无 `-o` 的 `bugreport` 写到 `/data/adb/flux-rs/`。

**2026-09-07 原版模板逐字复测（第 29 条之后，同一台设备）。** 出厂模板与原版逐字一致（五个空地区组、无 `AUTO`、无占位）。① 未订阅（`url = ""`）：`fluxd check` 以 `engine_config_unfilled` 失败并点名 `groups HK, TW, JP, SG, US`；重启后停在 `Inactive` / `generation 0`，`module.prop` 显示 `🤯 [Inactive] engine_config_unfilled`，**设备上零个 `sing-box` 进程**，日志里只有 `engine candidate rejected: engine_config_unfilled` 逐事件重试，没有崩溃重启循环。② 填回订阅 URL 后 `reload`：Active、generation 1、37 个 outbound，`HK` 7、`JP` 8、`SG` 8、`US` 6、**`TW` 因为该机场没有台湾节点变成 `DIRECT`**，`PROXY`/`GLOBAL` 原样；真流量 `tcp 25/25`、`udp 30/30`，无 `nodes_unreferenced` 告警。

顺带（非本次改动引入）：冷启动候选被拒时 `status` 的 `policy` 行显示 `0 selected`，因为 §8.7 规定这种情况只做残留清理、不建 BPF 运行时——策略确实没进内核。任何冷启动配置错误都是这个表现。

**2026-09-07 dashboard 注释块实测（同一台设备）。** 出厂状态：`fluxd check: ok`，不再有 `clash_api_secret_missing`——注释块对解析器完全惰性。取消注释并填入一个测试 secret 后：`check: ok`、`reload` 换代、引擎带 `clash_api` 起来；`/version` 带正确 secret 返回 `{"meta":true,"premium":true,"version":"sing-box 1.13.19"}`，不带或带错 secret 均 401；`/ui/` 返回 200，zashboard 按 `external_ui_download_detour: PROXY` 经代理下载到 `/data/adb/flux-rs/zashboard`（引擎 cwd 就是状态根）。换回出厂模板并 `reload` 后端口关闭（curl 得 `000`），说明前置逗号写法取消注释即为合法 JSON，且开与关都可逆。

**2026-09-07 放宽 appId 范围后实测（第 30 条，同一台设备）。** 所有者的 18 项清单（含 `com.android.shell`，uid 2000）应用成功：`policy: apps whitelist (18 selected)`，`last error: none`，并带一条点名警告 `0:com.android.shell is uid 2000, a platform uid rather than an app: …`。端到端判别：`curl http://icanhazip.com` 以 root（uid 0，永不可选）执行返回本地出口 `123.151.200.37`，以 shell（uid 2000，已选中）执行返回节点出口 `8.216.47.244`，同时 `admit_tcp`/`in_assign_tcp` 从 149 同步涨到 150。清单里两个本机未安装的包（`com.openai.chatgpt`、`proton.android.pass`）仍按 §11.3 第 3 条整份拒绝，报错各自点名——修复前它只报「app id 2000 is out of range」，既不点名也不说原因，用户改完配置只会看到「浏览器还是不走代理」。同一条 `cn`/`cnip` 规则让 `ifconfig.me` 在两侧都返回本地出口，那是模板的设计行为而不是失效。

**2026-09-06 旧版形状首测（模板换回原版 + `AUTO` + `DIRECT` 占位，已被上一段取代）。** 清掉订阅缓存、装回出厂模板后重启：开机自行抓取订阅并 Active（generation 1，38 个 outbound）。填充结果：`AUTO` 29 个节点，`HK` 7、`JP` 8、`SG` 8、`US` 6，**`TW` 保留 `DIRECT`**——这个机场没有台湾节点，填不出成员就原样保留；`PROXY`（`AUTO, HK, TW, JP, SG, US`）与 `GLOBAL` 是写好的菜单，未被改动。真流量：`tcp 35 captured / assigned 35`、`udp 41 / 41`，引擎日志新增 `outbound/hysteria2[香港01丨直连]`，即 `route.final` → `PROXY` → 首成员 `AUTO` 走到了真节点，不再是静默直连。

### 0.6.7 一次 Wi-Fi 切蜂窝打死整个代理（2026-09-07，SM-S9180 / 5.15.211 / KernelSU 3.3.0 lkm）

§0.6.6 末尾那条「附带观察（未升格为合同更正）」不是残留，是 bug。所有者报「手机使用流量时 flux 报错」，现场就是它：`state: Inactive`、`engine: not running`、`last error: tc_filter:ESTALE`、`warning: recorded filter is no longer exact-owned`、`ifaces` 为空数组，自当日 07:34 起持续四小时；`fluxd reload` 每次复现同一条；`rmnet_data0` 的 egress 上一条 filter 都没有，clsact 还在。

**根因。** `admit_interfaces` 在接纳接口之前，先删掉自己记录在「已不在候选集里」的接口上的 egress filter，走 `detach_identity`。后者把「两次 dump 里都找不到自己记录的那条 filter」判为 `tc_filter:ESTALE` 并抛出，`?` 让它穿过 `converge_inner` 成为 `status.error`，reactor 于是打出 `data-plane convergence blocked`、停引擎、进 Inactive。但接口离网时 netd 会删掉它的 clsact（§8.5.1），filter 随之消失——所以这条错误**不会自行清除**：记录指向的对象已经不存在，此后每次收敛都在同一处失败，`ifaces` 因此连一条都产不出来。这正是 §26 不变量 4 禁止的「把 capture-side drift 升格为全局事务」，代价也正是那条不变量预告的那一个：一次 Wi-Fi 切换掐断全设备的代理流量。

**复现（修复前二进制，蜂窝 → Wi-Fi → 蜂窝）。**

| 步骤 | 实测 |
|---|---|
| 蜂窝下 Active，`svc wifi enable` | 四接口，`wlan0 active (flx_cap_l2, pref 2, reachable)` |
| `svc wifi disable`（切回流量） | 15 秒内 `Inactive` / `engine: not running` / `last error: tc_filter:ESTALE`，`ifaces` 空 |
| `fluxd reload` | 日志再打一条 `data-plane convergence blocked: tc_filter:ESTALE`，状态不变 |
| `kill -9 <reactor pid>` | 新 reactor 立即 Active、三个 rmnet `reachable`——**唯一坏掉的是进程内那条记录** |

**处置（代码改，合同不改；§8.5.1 与 §26 早已写明该怎么做）。** `detach_identity` 不再把「记录对不上」当失败：dump 里没有自己那条 filter，就是没有可删的东西——被 netd 带走，或槽位已被别人占据，两种情况下要删的对象都不在，而 Flux 只删逐项精确匹配的自有对象；接口本身已经消失（dump 报 `ENODEV`/`ENOENT`）同理。仍然报错的只剩三种，它们都意味着那条 filter **还在**：两次 dump 之间身份变了、程序 map 集变了、删除本身失败。另外给这三条 ESTALE 文案补上接口名——修复前那句 `recorded filter is no longer exact-owned` 不带任何接口信息，是这次定位里最慢的一段。

**验证（修复后二进制，同一台设备，替换 `bin/fluxd` 后重启走真实开机路径）。**

| 断言 | 实测 |
|---|---|
| 开机在蜂窝上 Active | `generation 1`、引擎 pid 2773、`rmnet_data0/1/9` 皆 `reachable` |
| 开 Wi-Fi | `wlan0 active`，`rmnet_data0` 因默认路由归 Wi-Fi 退出候选集，`last error: none` |
| 关 Wi-Fi（即复现步骤） | **`Active` 不变、`generation 1` 不变、引擎 pid 2773 不变**，`last error: none`，三个 rmnet 重新 `active` |
| 连续三轮开关 | 同上；`admit_tcp` 81→88、`admit_udp` 111→113 持续增长，`drop_inactive` / `drop_stale_gen` / `egress_listener_miss` 全为 0 |
| 日志 | 修复后 113 行里 `ESTALE` 与 `data-plane convergence blocked` 各 0 条（最后一条 `04:08:23Z` 属修复前的复现） |

门禁：`cargo fmt --check`、`fluxd` + `flux-core` 181 项测试、aarch64 与宿主 `clippy -D warnings`、`template-check`、`doc-check` 全过。

**打包安装复验（`c6a3c6a`，同一台设备）。** `cargo xtask package` 产物 `Flux-rs-v0.9.0-arm64.zip`（sha256 `566f10c89de5…c58504fa`，provenance 干净、无 `-dirty`，`NEEDED`: `libdl.so`/`libc.so`）经 `ksud module install` 装入 `modules_update`、重启后落到 `modules/flux_rs`。`bin/fluxd` sha256 `1d99dec31946…25812c19` 与 ZIP 内一致。开机 Active；两轮 `svc wifi disable` 切回蜂窝：`Active` / `generation 1` / 引擎 pid 2766 全程不变，`admit_*` 与 `in_assign_*` 相等，`last_error` 空，日志里自本次开机起零条 `ESTALE` 与 `convergence blocked`（最后一条仍是修复前复现的 `04:08:23Z`）。

**附带观察。** 卡死那四个小时里，日志被 652 条 `BPF fault: generation=6 … reason=1` 加同样多的 `ignored stale/repeated BPF fault` 刷到 600 KB。这不是第二个 bug：代 6 被冻结后，属于它的旧 TCP 流仍在发包，而 §7.4 规定旧代事件「只清 latch 然后忽略」，清掉的 latch 让下一个包再报一次。§7.4 承诺的是「稳态无事件风暴」，而这个状态本不该稳态存在——修复后 113 行日志里 `BPF fault` 为 0。

### 0.6.8 1.0.0 候选设计与实现复核（2026-09-15，Windows / WSL）

**范围与判断。** 从 `aa4715d09af0a45e68ce40123b54a6971f267ebf` 的干净工作树开始，在 `codex/v1.0.0-review` 准备本地审核改动。读取哲学、治理、作者规则、蓝图、交互合同、架构和使用指南、实施计划与历史记录，再核对纯逻辑、BPF loader、数据面收敛、引擎事务、订阅 worker、检查命令、打包和 CI 的对应实现。结论是保留 UID/TC + 官方引擎、一个 reactor 协调两个事务域的主路线；改进集中在减少重复真相和错误的职责归属。所有者在审阅过程中重申：**优雅、简洁高效，尽可能从根本上避免问题，不做层层兜底和门禁。** 这是本轮取舍依据，符合 PHIL-1、PHIL-2、PHIL-4、PHIL-6。

**原说法 / 实际 / 处置。**

| 项目 | 原说法或实现；实际证据 | 处置与根因 |
|---|---|---|
| 首次使用 | 指引要求先 `check` 通过再启用；但默认模板需要首次订阅才能填满，且 `check` 是只读命令。保存配置后要求手工 `check → reload` 也与现有 inotify 自动处理重复 | §27.5、README、指南和安装提示统一为填写配置 → 管理器启用并首次重启 → 查看状态。完整候选由已有启动事务验证；`check` 是诊断工具。消除人工前置条件，激活事务的失败语义保持不变 |
| JSONC | 删除注释会把 `1/* comment */2` 拼成 `12`，接受 `{} /* unfinished`，并把跨行注释后的错误从第 4 行报成第 3 行；两个聚焦测试在旧实现上均失败 | 注释按原字节跨度替换为空白，保留 CR/LF 和字符串内容；未闭合块注释由 JSON 解析器拒绝。错误状态在词法转换处消除，§9.6 记录语义 |
| 构建目录 | Cargo 按环境或配置选择输出目录，xtask 却从仓库 `target/` 取二进制并清理该目录；两次“干净构建”可能读取同一旧文件 | 由 `cargo metadata` 提供产物根，显式传给编译并从该目录读取；复现运行各用新建目录。删除旧的清理仓库交叉编译目录函数，避免猜路径和复用旧产物。真实 Cargo fixture 验证配置及环境变量两条路径；§13.4 对齐 |
| 内核兼容性归属 | §1.6.3a 已要求避开 LPM 崩溃窗口，代码却只在 reactor 解析策略时检查；`check` 和直接调用 loader 的设备测试能绕过它。旧版本解析还会把 vendor 后缀中的数字当作补丁号 | 将既有排除规则收归 BPF loader，调用方无需记住先检查；解析版本主段，不增加型号列表或额外检查层。受影响 release 搭配空 ELF 的测试在解析/系统调用前返回原稳定错误 token；修复版本仍进入正常 ELF 解析 |
| BPF 产物测试 | 开启 `FLUX_BUILD_BPF=1` 后，原测试断言 `flx_cap_l2` 为 992 条指令，实际为 1235；数字源自 `a648cd4` 的 Phase 4。普通测试用空占位物，BPF CI 又只 build，断言一直未执行 | 用程序名、段名、ABI 与 map 引用集合替换精确指令数；现有 BPF CI 编译步骤改为运行同一组真实产物测试。算法或编译器变化不再要求维护第二组数字；真实装载/挂载仍由相应验证器及设备测试证明 |
| 架构文档和依赖 | §10.2 的伪 Rust 定义已经与实际字段、UID 范围和接口不同；§5 的依赖清单、单 `Runtime` 描述与订阅实现不符；bugreport 为格式化时间反向依赖 reactor | §10.2 改为模块输入、所有权和对调用方的保证，确切类型回到源文件。时间算法及原测试移到两方共用的 `time`；不引入公开 trait 或框架。§5、§14.2 按真实所有权和 worker 模型说明 |
| 其它文档事实 | README 仍描述已不存在的 Action 开关；指南把 `clash_api` 告警写成硬要求；治理文档宣称 Windows fluxd 没有测试；§12.1 宣称 CI 锁定 clang 并比对独立 BPF 哈希，§13.4 又称不重映射路径 | 修正为实际 WebUI 跳转、告警和平台测试范围；复现限定于同一工具链，路径按既有仓库映射和新的目标映射处理。未增加跨编译器一致性承诺或测试层 |

**PHIL-10 复核。** 机制仍由内部生成和拥有，用户只决定策略；新增逻辑处理外部文本和 Cargo 输出，没有把内部值交给用户维护。构建路径和类型定义各归唯一来源，日志与诊断没有反向依赖。生产侧没有新增预检阶段、周期探针或兜底重试；既有内核排除规则只有一处。清理只涉及本次独占创建的构建工作目录，内核对象删除仍依赖当前身份。没有新增运行期硬失败类别，也没有从参考项目搬入兼容层。xtask 复用工作区已有的 `serde_json`，锁文件只新增这一依赖边，没有引入新第三方包。BPF 源码与热路径未改，未把设计预算或指令数当作实测吞吐提升。

**验证环境。** Windows 宿主；WSL 内核 `6.18.33.2-microsoft-standard-WSL2`，Rust/Cargo `1.93.0`，系统 clang `21.1.8`，NDK `27.3.13750724`。WSL 构建目录均在 `/tmp`；Android 构建使用 NDK linker，BPF 使用系统 clang。

| 验证 | 当次结果与范围 |
|---|---|
| `cargo fmt --all -- --check`、`git diff --check`、UTF-8/LF/no BOM | 通过；仅规范化本轮改动文件 |
| Windows `cargo test -p flux-core` / `-p xtask` / `-p fluxd --bin fluxd` | 104 / 34 / 8 项通过；只代表 host-safe 范围 |
| WSL `cargo clippy --workspace --all-targets -- -D warnings` | 通过，嵌入真实 BPF 对象 |
| WSL `cargo test --workspace` | 104 + 79 + 34 = 217 项单元测试通过；daemon_e2e 和 engine_lifecycle 全场景通过；Phase 3–7 设备用例按预期跳过 |
| WSL `FLUX_BUILD_BPF=1 cargo test -p fluxd --bin fluxd bpf::` | 14 项通过，包含真实 ELF、map 重定位、内核排除规则与 ABI 拒绝路径 |
| Android `cargo clippy -p fluxd --target aarch64-linux-android --all-targets -- -D warnings` | 通过，嵌入真实 BPF 对象；不是 Android 执行结果 |
| `cargo xtask abi-check` / `btf-check` | 7 个结构、40 个字段偏移、34 个数值定义、28 个枚举成员、28 个字符串定义通过；`flux_decision` BTF size 16 与各字段偏移一致 |
| `cargo xtask template-check` | 官方 sing-box 1.13.19 接受填充后的默认模板；未填充模板不进入引擎 |
| shellcheck / `tools/phase8/module_lifecycle_test.sh` | 通过；以非 root WSL 用户执行时 fixture 的 `chown root` 报权限不足，因此不将此结果计作设备 root 权限或管理器安装验收 |
| `cargo xtask doc-check` | 通过：章节、链接、引用、ABI section 名、历史编号、xtask 命令及文档路由检查 |
| `cargo xtask verify-package` | 最终安装提示修改后重跑，两次独立完整交叉构建 ZIP 字节一致；15 个 allowlist 文件，包内安装脚本与默认配置逐字节匹配工作树 |

**本地审核产物。** `dist/Flux-rs-v0.9.0-arm64.zip`，SHA-256 **`b6b1a50b29149b5d9a3c32a45d5fab5e8a32c5d11dbd14590eab16f95da4ded8`**，与 `dist/SHA256SUMS` 一致。最终两次构建目录为 `/tmp/flux-rs-v1-review/xtask/verify-package-533-0/run1` 和 `run2`，成功后由打包工具清理。官方 engine 的 archive/binary 大小和 SHA-256 均符合 `engine.lock`；4 个 LOAD 段为 `0x1000`；fluxd 的 4 个 LOAD 段均 ≥ `0x4000`。

产物版本仍取现有 workspace 的 `0.9.0`；构建标识为 `aa4715d09af0a45e68ce40123b54a6971f267ebf-dirty`，代表本地待审工作树，**不是正式 1.0.0 发布物**。本轮没有运行远端 CI、设备装载/转发或三管理器真机验收，也没有重新生成对应源码发布物；旧设备记录不替代候选证据。审核与发布的剩余动作统一在 §17.0.3。

### 0.6.9 独立节点输入与配置职责（2026-09-15）

**所有者要求。** 手工分享链接可以单独使用，也可以与可选订阅混用；配置按职责保持简洁。所有者随后明确保留 `module/template.json` 原有的 `outbounds`，并取消 sing-box 及任何依赖的版本固定。Astra / low 子代理负责代码，主代理负责设计、复核与分批提交。示例与测试全部使用占位值，未保存或连接对话中的真实节点。

| 原说法 / 实现 | 实际问题 | 处置 |
|---|---|---|
| 节点只从订阅或用户写好的 JSON 获得 | 有手工链接仍要制造订阅来源；缺远端缓存成为启动前置条件 | `[nodes] list` 复用现有 `@file` 规则，配置解析后即是节点值；手工节点和当前 URL 对应的订阅快照进入同一个 `assemble_nodes` 和引擎候选事务 |
| 订阅抓取、重命名和截断都平铺在 `[subscription]` | 远端名称整理与网络参数混在一起，也不应处理用户亲自命名的节点 | 清洗选项移入 `[subscription.refine]`，内部分为 `SubscriptionConfig` / `RefinementConfig`；手工名字保真。无双语法、无自动改写配置，指南说明一次性迁移 |
| 草案把默认 PROXY 改成所有节点菜单 | 超出了所有者保留原菜单的意图 | 在提交前恢复全部原始 outbounds；无地区节点可由用户显式引用或使用已有空 AUTO 语义，生成器仍只填空和追加 |
| 不认识的传输参数静默落成 TCP | 一份外观已转换的配置实际改变了协议 | 未实现的 transport / VLESS encryption 明确报错；HY2 保留完整解码后的 userinfo，支持 hy2 别名，拒绝无法准确表达的 pinSHA256 / mport。此处是外部格式转换边界，不新增运行期兜底 |
| 读取旧缓存早于采用新响应；共享错误是带 token 的字符串 | 无法读取的旧缓存能挡住有效新响应；错误再次包装会丢失 too_large 分类 | pending 响应先行，仅无响应时读取 URL 绑定缓存；共享 `(token, detail)`，检查与运行采用同一选择规则 |
| TOML 语法错误直接显示解析器原文 | 行内节点的凭据会随出错行进入诊断 | 入站解析只生成固定语法说明及行列位置，不复制源文本；不是在日志出口再加脱敏层 |
| 引擎与构建工具要求固定版本 | 与所有者最新版本策略冲突 | §9.7、§13.4 先改为上游解析与实际构建证据；构建实现仍待下一批完成，差距登记于 §17.0.2。本条不声称解除版本固定已实现 |

**验证。** Windows 最终 `cargo fmt --all -- --check`、flux-core 109 / xtask 34 / fluxd bin 8 项测试、doc-check、diff-check 通过。子代理在 WSL 完成 workspace clippy、workspace 单元和 daemon_e2e / engine_lifecycle 集成测试、Android all-targets clippy；复核补丁后重跑 core 和 checks 聚焦回归及两种 clippy。坏缓存用真实目录读取错误复现，新响应仍能生成候选；超限错误保留具体分类。未进行设备或校园网测试。

**哲学复核。** 节点来源增加，生成/验证/换代路径仍是一条；已有列表文件机制和配置目录事件直接复用；外部数据在解析边界保真或拒绝，没有增加守护进程、联网探针或备用激活模式。模板保持用户权威，手工名字不受机场规则改写。

### 0.6.10 刷新计划独立于网络恢复（2026-09-15）

| 原说法 / 实现 | 实際问题 | 处置 |
|---|---|---|
| 抓取失败就取消订阅 timer，只等默认路由恢复 | 校园认证放行并不保证默认路由再次出现；用户已配置的刷新计划也随一次失败消失 | 删除失败标志对计划的阻断。失败后继续按已配置 interval 刷新，默认路由恢复是额外触发，不增加第二个 timer 或联网探针 |
| 重设 timer 时回读 `current_policy` | 新 interval 已进入派生 schedule，旧 policy 尚未提交；1 秒改为 0 后仍有一次旧计划抓取 | timer 只读当前派生的 `subscription_schedule`，移除旧策略回读与重复配置解析 |
| 订阅快照选择和错误分类放在 checks，文件读取也由诊断模块提供 | 运行时从诊断模块获得输入，职责方向颠倒 | 快照/错误归入 `subscription`，有界文件读取归入现有 `layout`；调用方共用原逻辑，无新模块或抽象层 |

**回归证据。** `daemon_e2e` 使用本机 loopback 的不可用端口，不访问外网：失败后观察至少两次计划抓取，原引擎仍运行；把 interval 改成 0 后不再出现计划抓取，手动 subscribe 仍立即触发。该场景先复现旧 interval 问题，修复后整套 daemon 场景通过。WSL fluxd bin 81 项、Linux/Android all-target clippy 通过；主代理 Windows fmt、core 109 / xtask 34 / fluxd bin 8、doc-check、diff-check 通过。

这是独立可复现的调度缺陷修正，**不是校园网已修复的证明**。没有现场网络和设备执行证据；校园网分层判断仍以所有者提供的开关现象和源码分析为限。

### 0.6.11 上游解析、构建记录与网络设计（2026-09-15）

所有者明确要求 sing-box 和依赖均不锁版本。版本选择回到上游，构建记录只说明这次实际用了什么，不参与下一次选择。

| 原说法 / 实现 | 实际问题 | 处置 |
|---|---|---|
| engine.lock 决定 engine 版本；Cargo/Rust/NDK/CI action 固定版本 | 与所有者的版本策略不符，旧版本还会限制对当前配置能力的判断 | 删除 engine.lock，Cargo 开放依赖且不跟踪本地 Cargo.lock，Rust 跟随 stable，CI action 使用上游维护分支，NDK 从稳定频道可用包中解析 |
| host 模板检查、Android 打包和源码下载可以各自选择输入 | latest 在执行中变化会产生来源不同的检查、二进制与源码；GitHub release 的 target_commitish 还可能只是移动分支 | 一个 Release 拥有一次解析结果；通过 tag 取得实际 commit，host/Android/source 与双构建共用；构建工具生成 build-info.toml 替换原 ZIP 的 engine.lock，仍为 15 项 |
| 缓存目录按文件名复用；临时解压由调用方管理 | 上游同名资产重新上传后旧缓存可能一直校验失败，临时文件清理也成为调用顺序负担 | archive 按官方发布 digest 寻址并验证 size/hash，每次从已验证 archive 提取；Artifact 拥有临时目录并在生命周期结束时清理 |
| 工具读取 TOML 文档时使用 Value::FromStr | 更新到 TOML 1.x 后该接口解析单值，原 Cargo.toml/Cargo.lock 文档读取失败 | 改为 toml::from_str 文档解析；不保留按版本分支的兼容层 |
| 校园网认证、默认路由恢复、本地 Active 被混作同一种联网状态 | 认证可能只改变网关权限和 Android 网络能力；引擎 DIRECT 新建 root socket，不继承原应用绑定的 Network | §3.6.1 分开三种状态和两种流量路径；复用应用/CIDR/SSID 策略，不增加猜测认证状态的探针或自动旁路 |
| 把 local DNS 或 network_strategy 当作裸 CLI 自动使用 Android 当前网络的方式 | 当前普通 CLI 路径读取 resolv.conf；network_strategy 依赖图形客户端平台接口 | 追踪 1.14.1 实现并记录源码范围；校园域名解析放在用户 dns.rules，保留原网络身份由捕获前旁路表达 |

**源码核对。** [`网络参考研究`](network-reference-research-2026-09-15.md) 记录当前官方 1.14.1、Clash-Config 对应提交、Hysteria2 auth/混淆与 VLESS 参数边界，以及 DNS 和 TProxy listener 路径。它们是对应修订的源码证据，不是现场连通性结论。`module/template.json` 与本轮基准 `aa4715d` 完全一致，未改原有 outbounds。

**代码代理复验。** Astra low 在 WSL 的已安装 Rust stable 1.97.0、NDK 27.3.13750724、host clang 21.1.8 上完成：flux-core 109 / fluxd bin 81 / xtask 37 项，完整 daemon_e2e 与 engine_lifecycle，Linux workspace Clippy 和 Android all-targets Clippy。实际官方 1.14.1 host 模板检查通过，Android archive 验证和单次含真实 BPF 的 release 编译/15 项打包通过。ShellCheck 覆盖模块及 CI 脚本；NDK 选择用已安装 preview 与稳定可用包的模拟列表验证，没有安装工具链。

宿主生命周期夹具整体通过，但非 root WSL 中的 root chown 操作未成功；这项结果不证明 Android 安装后的 root 所有权。最终干净提交的双构建、对应源码及主代理独立检查另行补记。

### 0.6.12 构建头文件的版本来源（2026-09-15）

复核完整编译输入时，发现上一批仍遗漏了 `bpf/vendor/libbpf/VERSION` 所记录的固定 1.6.3 头文件。它虽不参与运行时链接，仍是被仓库固定的第三方构建依赖。

| 原说法 / 实现 | 实际问题 | 处置 |
|---|---|---|
| Rust、引擎和工具链解除固定即可覆盖全部依赖 | BPF 编译命令显式优先读取 vendored 的三个 libbpf 头文件 | 删除该固定副本及 VERSION；使用 host clang 的标准 include 搜索路径，构建环境提供 libbpf 开发头文件。CI 已安装 libbpf-dev，无新增下载器或路径开关 |
| Cargo 只跟踪仓库内 include 目录 | 改用系统头文件后，升级它们不一定触发 BPF 重编译 | 使用 clang 的 -MD 依赖输出，包括系统头文件，向 Cargo 注册实际路径；编译器负责决定来源，Flux 不复制 include 搜索算法 |
| BSD 许可全文只放在 vendored 目录 | 删除目录后还需要让编译进模块的头文件许可随二进制交付 | 将原通知全文移入现有 THIRD_PARTY_NOTICES.md，仍使用原有 15 项包结构 |

**验证范围。** 本机系统 libbpf-dev 为 `1:1.6.3-1ubuntu1`，这是当次环境记录，不是项目要求。Astra low 已完成真实 BPF 编译、ABI/BTF 核对、14 项 BPF 测试，以及嵌入真实 BPF 的 Linux workspace / Android all-targets Clippy；daemon_e2e 与 engine_lifecycle 同样通过。实际 Cargo 构建输出包含三个系统 libbpf 头文件的依赖路径。

依赖路径转译用实际 clang -MD 输出验证：在含空格、`#`、`$` 的目录和头文件上运行当前解析代码，确认路径正确还原且均真实存在。`$$` 按 Make 语法还原为 `$`；没有另增下载或版本兼容分支。

上一提交 `7e79c379a0e70424dfcd867bcbeb27d6decc152a` 的主代理本地 `release v0.9.0` 已完成两次独立构建与对应源码获取，ZIP 摘要为 `36d34bc9d74acefb2cc15f81214baa0b2005ff67e24f08d3ae06f7725e7bda92`。此处仅记录先前验证范围；头文件来源调整后的候选将重新打包。

### 0.6.13 1.0.0 待审候选的软件与整包复验（2026-09-15）

**最终代码提交：`5fa639cf77cbf884d36e2115c7caa4b5dd260390`，构建时工作区干净。** workspace 仍为 0.9.0，等待所有者审核后再提升版本；本轮命令只在本地准备产物，没有创建 tag 或发布。

| 检查 | 当次结果与范围 |
|---|---|
| Windows 主代理 | Rust stable 1.97.0；fmt、flux-core 109 / xtask 37 / fluxd bin 8、doc-check、diff-check 通过。首次因离线缓存缺少新依赖失败，补齐缓存后通过，没有回退依赖版本 |
| Linux 与 Android | Astra low 的 workspace Clippy、Android all-targets Clippy、daemon_e2e、engine_lifecycle 与真实 BPF 14 项通过；头文件调整后的范围见 §0.6.12。主代理另行通过 ABI 7 structs / 40 offsets / 34 numeric / 28 enum / 28 string 与 BTF 核对 |
| 脚本 | ShellCheck 覆盖 module 与 CI 脚本；宿主生命周期夹具通过。非 root chown 的证据限制见 §0.6.11 |
| 官方配置检查 | 当次解析 sing-box 1.14.1；原始模板的未填充节点组被生成器拒绝，填充后由同版本官方 host 二进制 check 接受 |
| 最终双构建 | 主代理执行本地 `cargo xtask release v0.9.0`，使用两个全新 Cargo 目标目录、同一次 engine 解析和同一组本地依赖。两次完整 Android release 构建的 ZIP SHA-256 一致 |
| 整包核对 | 15 项顺序与 allowlist 一致，ZIP CRC 通过；默认模板与基准 aa4715d 逐字节相同；fluxd 内含上述干净 commit 标识；官方 engine 二进制 hash 与 build-info 相符；节点配置与 BSD 通知均在包内 |
| 对应源码 | commit 根目录及 Makefile / go.mod / go.sum / LICENSE 均匹配同次解析；模块与源码两个 SHA256SUMS 条目经独立重新计算一致 |

当次工具是 Rust/Cargo 1.97.0、host clang 21.1.8、NDK 27.3.13750724（Android clang 18.0.4）、API 31。fluxd 四个 LOAD 均 ≥ 0x4000，官方 Android sing-box 四个 LOAD 为 0x1000。版本与段数量是本次证据，不是下一次依赖选择条件。

| 本地产物 | 字节数 | SHA-256 |
|---|---:|---|
| `dist/Flux-rs-v0.9.0-arm64.zip` | 85,040,020 | `de86f27e6017e20c57f346e9f3deb15502909e04175fa0b1a69711c89bb6661d` |
| `dist/sing-box-v1.14.1-source.tar.gz` | 1,982,381 | `8420c7723828a8d9d062c3fafee28c7b7e0d20a4c904fa7ff283f6e884edd537` |

引擎上游提交为 `1ac1a339cb1223e9c70eae14c44411c75033c02d`；Android archive SHA-256 为 `34e2373cfcdd17ef3a0cac13d7f9f971e206257413a9f7b1da63ea02bcf88aab`，原样提取的 engine binary SHA-256 为 `0fa62ee4c9fd5c962952da6ca171d45771bdb376fcc03a092247e0684f7cbf38`。其余实际输入记录在包内 build-info.toml。

**未覆盖的范围。** 没有远端 CI 执行、没有安装到测试设备，也没有校园网现场测试。1.14.1 TProxy 源码路径核对不替代 Android 的真实 socket assign 与原目的地址断言。正式发布剩余项集中在 §17.0.3，不能据本次宿主结果宣称校园网已修复或 1.0.0 已验收。

### 0.6.14 所有者审核后的产品设计收敛（2026-09-16）

**这是设计修订记录，尚未交付对应代码。** 所有者确认以 `id=Flux-rs` 作为 Rust 版本独立身份，不要求维护或迁移旧版 shell Flux；认可统一节点来源、可选进阶配置、增量升级、运行产物集中与旧版风格状态展示，并要求进一步考虑适合极客用户的选项。所有者最初指定主代理负责设计、Cursor Grok 4.6 Extra High 执行；控制与下载通道失败后，授权主代理自行执行。没有通过 Cursor 派发实现任务。当前实施范围见 §17.0.4。

| 原说法 | 复核与决定 | 处置 |
|---|---|---|
| 手工 `[nodes]` 与单个 `[subscription]` 分开，进阶配置不另建文件 | 所有者认可用统一来源表达用户意图，并将低频策略分到可选进阶文件 | 就地修改 §11.2、§28.2；每个字段只归一个文件。HTTP 订阅和 HTTP 代理有真实语法重叠，提供显式 node 条目，禁止解析失败后的类型猜测 |
| 默认 whitelist 可在读取失败后退回空配置 | 新默认是 blacklist；若沿用空配置退回，就会扩大应用选择。源码依据：`crates/fluxd/src/checks.rs:115` 的 missing-file 分支与 `crates/flux-core/src/config.rs:240` 的默认值 | §11.2 区分缺失文件与有效空文件；§13.2.3 要求迁移保留旧隐式默认。此处为设计推理，代码待改 |
| 安装器只在文件缺失时复制，已经能够保留升级设置 | 能保留文件，但不能迁移结构；旧版确有配置迁移。源码：`module/customize.sh:92`、`clone/Flux-original/customize.sh:122` | 增加 §13.2.3：一次性 Rust 迁移保留显式值、旧语义与原始备份；守护进程继续只读配置 |
| `subscription.raw` 配合 `subscription.url` 绑定来源 | 两个文件只为表达一项来源关系，URL 标记、提交顺序与失效清理分散在 reactor。源码：`crates/fluxd/src/reactor.rs:3130`、`:3261` | §28.5 使用来源标识作为缓存路径，只保留原始响应；保留离线重建能力，取消双文件绑定机制 |
| 日志在根目录，超过 4 MiB 时启动轮转 | 程序长时间运行时不会因此轮转。源码：`crates/fluxd/src/reactor.rs:4170`；引擎工作目录也是数据根，见 `crates/fluxd/src/engine.rs:177` | 默认产物集中 `run/`，日志大小与保留份数成为进阶策略并在写入时执行；缺省 engine cache 路径在生成时补全，显式路径保留 |
| 治理说明称 stable 和 Cargo.lock 固定 | 与所有者的不锁版本要求及已实现的 §9.7/§13.4 冲突 | 就地修正 GOV-7.3；不重写之前构建的历史证据 |

进阶策略范围为抓取周期/超时/重试/User-Agent、原有名称清洗、节点分组匹配、Flux 日志保留。分组表达式只填充模板已有的空组，不创建新菜单；原始 `module/template.json` 及其 outbounds 不改。运行目录、配置、安装与版本合同均已就地更新，指南将在对应实现完成时同步，避免把未来配置冒充当前使用方法。

### 0.6.15 统一来源与增量升级的实现复核（2026-09-16）

**实现范围。** `nodes.sources` 合并手工 URI、直接子文件和多个 HTTP(S) 订阅；`advanced.toml` 独占抓取、清洗、分组和日志策略。主配置缺失与有效空文件分开处理。配置 I/O、纯迁移、来源快照和日志分别由独立模块负责；reactor 继续复用原有候选提交事务，不增加另一套激活流程。远端响应以 URL 的 SHA-256 作为缓存文件身份，取代原来两个文件维护的 URL 绑定。仅在候选被接受后发布缓存，迟到响应受当前来源集合约束。

所有者已明确批准不锁版本的 `toml_edit` 依赖。安装器先停止共享 daemon 并持有实例锁，准备并验证迁移结果、保留原始字节，再发布两个配置文件；已是当前结构的文件保持字节不变。运行产物归 `run/`，日志在写入时轮转，生成配置补全缺省 engine cache 路径。包内保留许可证，安装只解压运行所需文件。模板文件与原 outbounds 未改，SHA-256 仍为 `c930a02a3c23b747b92086545df74eb82cdc3e8049e48e6b6b4819106fe5d219`。

| 最初实现或说法 | 复核发现 | 处置 |
|---|---|---|
| 没有旧字段就不需要迁移 | 旧 Rust 的 apps-only 或空文件也继承旧 whitelist 默认；仅凭文档内容无法辨别 | 用正向确认的旧 Rust 模块身份传入迁移依据；完成后的 `nodes.sources` 是重试依据，不另造版本标记 |
| pending 响应存在就等待提交 | 重名候选被拒后，未接受响应会挡住用户修复后的重新抓取 | 只有已绑定引擎事务的 pending 响应阻塞下一批；未接受候选可被后续请求替换 |
| 收敛时发现缺缓存就抓取 | `interval=0` 时普通 reload 也可能反复发起初始请求 | 来源引入事件负责一次初始采集；定时、手动和网络恢复触发沿用各自明确语义 |
| Rust 模块改 id，只需保留配置与开关 | 推理：两份 service 会竞争同一实例锁；旧卸载脚本仍会删除共享数据根。依据为旧 `module/service.sh` 与 `module/uninstall.sh` 的既有入口 | 成功迁移并继承开关后，移除正向确认的旧 Rust 模块的两个入口并设置 manager remove 标记；当前模块身份完整优先，包括明确的 enabled 状态。未触及旧 shell Flux |

管理器的 disable/remove 与卸载入口语义核对了 [Magisk](https://topjohnwu.github.io/Magisk/guides.html)、[KernelSU](https://kernelsu.org/guide/module.html)、[APatch](https://apatch.dev/apm-guide.html) 官方模块指南。身份退休属于安装时的一次所有权移交，不引入运行时兼容分支。

**软件验证。** Windows 的 fmt、flux-core 121 项、xtask 35 项、fluxd bin 8 项和 doc-check 通过。WSL 的 workspace Clippy（warnings 为错误）及完整 workspace 测试通过：core 121、fluxd 89、xtask 35；daemon_e2e 与 engine_lifecycle 完整流程通过。新增真实本地 HTTP 多来源场景覆盖重名修复后再抓取、换序复用缓存、同结果不换代、坏响应保留已接受缓存、迟到结果不复活已删除来源和 interval=0 的普通 reload 行为。Android all-targets Clippy 使用现有 NDK 27.3 通过；shell 语法和 ShellCheck 通过。宿主生命周期脚本已用真实 ZIP 和 Rust 安装器复验：首次安装、升级字节保持、可选文件缺省、残留目录、迁移失败不发布、旧 Rust 身份退休及其重试、当前开关优先与错配身份不触碰均通过。

版本仍未提升为正式 1.0.0。本条不包含新候选整包构建、远端 CI、校园网或设备运行的验收结论；后续证据单独追加，旧设备结果不替代当前候选。

### 0.6.16 准备首个 1.0.0 RC（2026-09-16）

主要实现已提交为 `baf15d8`。接口与产品范围收敛后，将 workspace 的唯一版本提升为 `1.0.0-rc.1`，用于所有者审核；没有创建正式 1.0.0 标签或公开发布。`versionCode`、模块元数据与文件名继续从该字段派生，正式版本排序在同版本 RC 之后。

收尾复核补齐了来源缓存的中断写入清理：与删除来源缓存共用一处文件所有权判断，只删除当前用户拥有、名称准确匹配的普通文件；仍有效的原始缓存、符号链接、目录、锁和相似名称均保留。它在已有配置收敛中执行，不增加定时任务。

本次版本及缓存改动之后，Windows fmt、core 121 / xtask 35 / fluxd bin 8 项测试和 doc-check 通过；WSL workspace Clippy 与完整测试通过，fluxd 单元测试增至 90 项，daemon_e2e 和 engine_lifecycle 完整流程通过。设备套件仍按预期跳过。整包复现及最终产物证据将在构建完成后追加。

### 0.6.17 首个 RC 的整包复现与产物核验（2026-09-16）

**构建身份。** 干净提交 `160699aca2f8279204a85f3a68607b9c91cbd406`，workspace 版本 `1.0.0-rc.1`。本地执行 `cargo xtask release v1.0.0-rc.1` 完成双构建和对应源码准备；该命令没有创建 Git tag、推送或发布。随后只补充文档，因此本条记录的二进制仍明确属于这个构建提交。

**两次完整构建。** 同一次操作解析官方最新稳定 sing-box 1.14.1，将该解析结果及本地 Cargo 解析复用于 `/tmp` 下两个独立构建目录。两次都从空的交叉编译目录构建 daemon 和真实 BPF 对象，最终 ZIP 逐字节一致。这证明本次固定输入下可复现，不保证未来重新解析上游后仍输出同一字节，也不构成任何仓库版本锁。

| 本地产物 | 字节数 | SHA-256 |
|---|---:|---|
| `dist/Flux-rs-v1.0.0-rc.1-arm64.zip` | 85,235,158 | `13ee2d434f6a817aff12208d0f0d1e70375769420bedec857bd9aa7bfcbac836` |
| `dist/sing-box-v1.14.1-source.tar.gz` | 1,982,381 | `8420c7723828a8d9d062c3fafee28c7b7e0d20a4c904fa7ff283f6e884edd537` |

`dist/SHA256SUMS` 覆盖上述两个文件。原始构建日志保留在本地 `dist/rc1-build.log`，整包审计结果为 `dist/rc1-artifact-audit.json`；这些产物不提交到 Git，关键信息已记录于本条。

- ZIP 恰有 §13.1 的 16 项，顺序、权限和 CRC 通过；没有 `scratch/`、开发目录或本地配置。
- `module.prop` 为 `id=Flux-rs`、`version=v1.0.0-rc.1`、`versionCode=10000001`；二进制包含上述完整构建提交。
- `fluxd` 为 AArch64 动态 ELF，2,594,216 字节，四个 LOAD 段均为 `0x4000`，包含一个 ELF BPF 对象；摘要为 `f2c92a479539df08acba0175b7bb5d07644d64d90b389d76c417e73d23c6918b`。
- 官方 engine 未修改，Android 二进制摘要与下载验证记录一致；其四个 LOAD 段均为 `0x1000`。产品仍只支持 4 KiB 页，Flux 自身的较高对齐不扩大这个边界。
- sing-box 源码归档根目录与解析出的上游提交 `1ac1a339cb1223e9c70eae14c44411c75033c02d` 一致；`build-info.toml` 记录资产、编译器、Rust/Cargo 和 NDK 的实际版本。
- 包内三个默认配置与仓库文件逐字节一致；原 template 摘要仍为 `c930a02a3c23b747b92086545df74eb82cdc3e8049e48e6b6b4819106fe5d219`。官方 host 引擎接受填入合成节点后的生成配置，未填模板按设计拒绝。
- 依赖许可证清单包含本次批准的 `toml_edit`；未将本地 Cargo.lock 提交到仓库。当前主机没有 `cargo-deny`，本轮未运行它，供应链 CI 结果仍待补齐。

最终 RC 的 Android all-targets Clippy 也通过。此处没有真机安装、BPF 运行、校园网络连通或三管理器设备验收证据；所有者审核和设备验证仍按 §17.0.3 保留为发布前动作。

### 0.6.18 D23 导出半句与代码对齐（2026-09-17）

**原说法：** D23（§0.3a）写“导出为 Prometheus 文本格式，但不开 HTTP 端口”。

**实际：** `uid_stats` 在 captured E2 上更新（§7.3、§14.1）。仓库没有 Prometheus 文本导出路径，也没有为此打开的端口；`status` 没有 per-UID 字段。

**处置：** 就地改正现行蓝图 §1.6.6：计数留在 map 里，不新开导出面。不把这句话算进 §0.6 的 8 次推翻（那张表只计测量轮）。不改 D23 原文。不 bump ABI。不实现 TCX。

### 0.6.19 rc.2 I1b 在 5.15.211 过 verifier（2026-09-17）

**原说法：** rc.2 落地 `flx_in` I1b 后，5.15 verifier 仍待真机。

**实测：** SM-S9180 / `5.15.211-Qkernel-g7a72da9438` / KernelSU 3.3.0。工作区 `1.0.0-rc.2` 的 Phase 4 `Runtime::load_embedded` 加载 12 maps + 4 未 attach 程序（含 `flx_in` tag `81e4c260027b3671`，612 input insns）后精确卸载。随后 `fluxd disable`，Phase 5 RAWIP/crash cleanup 与 Phase 6 官方 sing-box 双栈 origdst / uid_stats / DRAINING 通过；套件结束后无 `flxrs*`、无 pref 100、无 table 20260、无 `flx_` filter。再 `fluxd enable`。

**处置：** 记为这条工作树的设备证据，不是候选 ZIP 的 §20，也不是正式 1.0.0。ABI 仍为 `0xF10C0904`。未跑 Phase 7，未装候选 ZIP。

### 0.6.20 §10.5 窗口理论推翻（2026-09-17）

**原说法：** 蓝图 §10.5 写 add-before-subtract 窗口是安全的，因为只影响尚无 decision 的流。

**实际：** 更宽或更早都不是旧策略，也不是新策略。`cidr_mode` 对着新旧前缀并集发布时，黑名单 A → 白名单 B 会把 A\B 的目的误捕获；白名单 A → 黑名单 B 会把 A\B 误直连；新 UID 在新 bypass 写入前可见时，两端都该 Direct 的目的会被捕获。TCP 首 SYN 把该结果写入 `SK_STORAGE`，窗口短推不出影响短。审计甲 R01 / 审计乙 A02。

**处置：** 就地改正 §10.5 / §6.4 / §7.2 / §8.5 TOCTOU；`flux-core::policy_epoch` 用四条反例固定合同。不把这句话算进 §0.6 的 8 次推翻（那张表只计测量轮）。生产路径本批不改；仍执行 add-then-subtract 的代码相对新合同是错的，由后续批次收口。不 bump ABI。不实现 TCX。

### 0.6.21 SOCK_DIAG 阻塞 recv 不能被 disable 打断（2026-09-17）

**原说法：** §9.5 的 5 s timerfd 加上“非阻塞、无 sleep”的 `probe_ready` 足以在候选启动期间保持 reactor 可抢占。

**实际：** `find_inode` 每次打开阻塞、无超时的 `NETLINK_SOCK_DIAG` socket，`recv` 直到 `NLMSG_DONE`。timerfd 不能打断这次 `recv`；半份 dump 被当成“socket 不存在”。审计甲 R03 / rc.3 I6。

**处置：** 就地改正 §9.5 / §10.4：`ProbeReady` 把非阻塞 SOCK_DIAG 放进 epoll，每个 datagram 走与 §8.5 相同的完整性门。没有 `NLMSG_DONE` 是 Incomplete，不是 absent。生产路径不再从 reactor 调用阻塞 `find_inode`。不 bump ABI。不实现 TCX。

### 0.6.22 PolicyEpoch 双 bank 落地（2026-09-17）

**原说法：** §10.5 已禁止 add-then-subtract，但 `apply_policy` 仍先加后减；E1 未选路径不读 control。

**实际：** 同一 `cidr_mode` 对着新旧前缀并集可见，就是第三态。要把 UID / LPM / self-address 与 `cidr_mode` 收成一次 leaf 交换，E1 必须知道当前 bank。把 `uid_policy` 做成 `ARRAY_OF_MAPS` 会在未选路径再付一次 inner-map；两张同型 HASH 加常量 if/else 不会。`BPF_MAP_FREEZE` 不可逆，所以预留 leaf 是运行时池，不是解冻复用。审计甲 R01 / rc.3 I3。

**处置：** ABI `0xF10C0905`：`policy_bank` 占用原 `pad1[8]` 的首字节，结构仍 96。`apply_policy` 写入 inactive bank 后一次 `control_root` 交换；`publish_inactive` 禁止 `MAP_CREATE`，池空则为 `inactive_publish_failed`。§14.1 改为未选流量付身份 helpers + 一次 control 快照 + 一次 HASH miss。Phase 4–6 设备重跑需 GOV-1.2。不实现 TCX。

### 0.6.23 Planner 驱动 Commands 落地（2026-09-17）

**原说法：** `runtime::step` 是 reactor 的适配器；§26 表支配副作用。

**实际：** `note_stimulus` 只对 `IgnoreUnexpected` 打日志，从不执行 effects。enable/disable/reload/SIGHUP/debounce 一律 `converge()`。纯函数测试全绿不能证明运行代码遵循那张表。审计乙 A01 / rc.3 I1。

**处置：** `plan(Model, Stimulus) -> (Model, Commands)`。reactor 执行 Commands；`converge()` 只是激活/策略执行器。capture-side drift 产出 `ReattachCaptureLocally`，不得 `PublishInactive`。删除 `note_stimulus`。不 bump ABI。不实现 TCX。

### 0.6.24 EngineSpec / CLI / 订阅预算 / typed map（2026-09-17）

**原说法：** check 与 run 是同一份候选；CLI stop 在 daemon 未响应时成功是幂等。

**实际：** `spawn_check` 不 `chdir` 到 `EngineSpec.workdir`，相对资源 check≠run。`stop` 把任何通信错误当成功。订阅每源 8 MiB 且无批次墙钟。`as_bytes<T>` 接受任意 `Copy`。审计甲 R08 余 / R09–R12 / R16。

**处置：** check 与 run 共用 workdir。`stop` 仅在锁未持有时对通信失败返回 0。fetch 批次 60s + 总正文 8 MiB；4xx/过大不重试；过期 epoch 丢弃。map 更新核对 spec 尺寸；`MapPod` 封闭 `as_bytes`。`Ipv4Cidr`/`Ipv6Cidr`/`AppSelector` 字段私有。不 bump ABI。不实现 TCX。

### 0.6.25 l3_end / fragment 计数 / change_type（2026-09-17）

**原说法：** L4 在 `data_end` 内即可；IPv6 见 Fragment 即 fragment；`drop_udp_frag` 名写 UDP。

**实际：** 声明包尾之外的 skb 尾随字节可被当成 TCP/UDP 头。IPv6 快路径不要求 8 字节 `frag_hdr`。`bpf_skb_change_type` 失败后仍 assign。审计乙 B01–B04 / rc.3 I8。

**处置：** 每个头同时 ≤ `l3_end` 与 `data_end`。IPv6 fragment 要完整 8 字节头。计数槽 6 改名为 `DROP_SELECTED_FRAGMENT` / JSON `drop_selected_fragment`。change_type 失败 `IN_DROP_PARSE` + `SHOT`。不 bump ABI。5.15 四 entry 与 Phase 6 设备重跑需 GOV-1.2。不实现 TCX。

### 0.6.26 发行冻结与诊断 canary（2026-09-17）

**原说法：** 开发跟踪 latest 与发行重建是同一条路；`release.yml` 是较短的 CI 子集；`bugreport -o` 写入已存在目录。

**实际：** `cargo xtask package` 每次解析 `/releases/latest`。release job 再解析一次。工作流用 `@main`/`@master`。诊断 ZIP 不遮罩 URL userinfo / Authorization，用户指定目录可被覆盖。审计甲 R13–R15 / rc.3 I7。

**处置：** `cargo xtask freeze` 写出 `dist/freeze/`（源码 SHA、Cargo.lock 副本、工具链、NDK、clang、engine URL+摘要、bpftool、Actions SHA）。`release` 只消费该清单。CI 与 release 共用 `verify.yml`。诊断 canary 用虚构秘密；`-o` 排他创建 `0700`。不提交仓库根 `Cargo.lock`。不 bump ABI。不实现 TCX。

### 0.6.27 rc.3 本树 Phase 4–6 在 5.15.211 重跑（2026-09-17）

**原说法：** PolicyEpoch 双 bank、更严 `l3_end` 解析、`change_type` fail-closed 之后，5.15 verifier 与 origdst 仍待真机。

**实测：** SM-S9180 / `5.15.211-Qkernel-g7a72da9438` / KernelSU 3.3.0。先 `fluxd disable` 再 `fluxd stop`。Phase 4 `Runtime::load_embedded` 加载 12 maps + 4 未 attach 程序（`flx_in` tag `81e4c260027b3671`，612 input insns）后精确卸载。Phase 5 RAWIP/crash cleanup 与 Phase 6 官方 sing-box 双栈 origdst / uid_stats / DRAINING / package_name route 通过。残留检查无 `flxrs*`、无 pref 100、无 table 20260、无 `flx_` filter。再 `fluxd enable` 并拉起 daemon，收敛到 `Active` generation 1。

**处置：** 记为这条工作树的设备证据，不是候选 ZIP 的 §20，也不是正式 1.0.0。ABI 仍为 `0xF10C0905`。未跑 Phase 7，未装候选 ZIP。不实现 TCX。

### 0.6.28 工作区命名为 1.0.0-rc.3（2026-09-17）

**原说法：** rc.3 批 0–7 已落地，但 workspace 仍写 `1.0.0-rc.2`，因此没有可引用的 rc.3 版本身份。

**实际：** 所有者要求在本会话收尾命名。`[workspace.package] version` 改为 `1.0.0-rc.3`；`versionCode` 仍由公式派生（`10000003`）。未创建 Git tag、未推送、未签署正式 `1.0.0`。批 8 性能未做。

**处置：** 蓝图页眉、`plan/implementation.md` §17.0、`plan/rc3.md` 身份表与 CHANGELOG 同步到该版本。Phase 8 宿主生命周期与候选 ZIP 设备升级的证据另记。不实现 TCX。

### 0.6.29 rc.3 Phase 8 与 KernelSU 开发 ZIP 升级（2026-09-17）

**原说法：** Phase 8 宿主脚本与这条 rc.3 树的模块 ZIP 升级仍待做。

**实测：** WSL 非 root 跑 `shellcheck --shell=sh --severity=warning module/*.sh tools/phase8/module_lifecycle_test.sh` 与 `sh tools/phase8/module_lifecycle_test.sh`，结果 `module lifecycle test: OK`。fixture 的 `chown root` 报权限不足，不计作设备 root 或管理器安装验收。

开发 ZIP `Flux-rs-v1.0.0-rc.3-g0fd405ea98ca3c80a5b414c9d9e27ea7c0ae2d65-arm64.zip`（源码 `0fd405e`），SHA-256 `9299ab55eacc94ba059fc1cc2aae6dfb74a8afa3bccd13782858b39918a54328`；包内 `module.prop` 为 `version=v1.0.0-rc.3`、`versionCode=10000003`；ZIP 恰 16 项 allowlist。

SM-S9180 / `5.15.211-Qkernel-g7a72da9438` / KernelSU 3.3.0。安装前生产为 rc.1、`Active` generation 1。`ksud module install` 走升级路径（customize.sh 未打印 fresh-install 禁用提示）；`config/flux.toml`、`advanced.toml`、`template.json` 的 SHA-256 与安装前一致；模块无 `disable`。重启后 `modules_update/Flux-rs` 被消费，现行 `module.prop` 为 rc.3 / 10000003，daemon 收敛到 `Active` generation 1，engine pid 3315、4/4 sockets verified，接口可 capture。

**处置：** 记为这条开发 ZIP 的 KernelSU 升级证据，不是签名 tag、不是 §20、不是 Magisk/APatch。未跑 Phase 7，未做卸载残留。不实现 TCX。

### 0.6.30 所有者锁定 rc.4 唯一数据面为 LOCAL_OUT `.ko`（2026-09-18）

**原说法：** 产品身份是 eBPF-only；TC egress → 专用 veth → `bpf_sk_assign` 是唯一候选（§21 定稿第 1 条、§19「保留 iptables TPROXY 作为兜底」）。`.ko` 因生命周期与 KMI 被标为比 TCX / `SOCK_DESTROY` 更贵的可选项，不是本版范围。

**实际：** 所有者确认：(1) 「昂贵」指对象不随 fd 消失、KMI 矩阵、开机 `insmod` 变砖面，不是选中路径变慢；(2) 可接受工程量，目标是最短交付；(3) 这是 `1.0.0-rc.4` 要做的内容。当场选择：`NF_INET_LOCAL_OUT` `.ko` + `sk_uid` + 内核 `nf_tproxy` 为**唯一**数据面；失败 Direct；范围是本次讨论里仍有效的优化（`SOCK_DESTROY` 做；INGRESS/dummy/kfunc-from-TC 因删除 veth 而不做；LAN/TCX 仍延期；禁止 iptables 兜底）。

**处置：** C13 记入 §21.0。目标形状与批次在 `plan/rc4.md`。正式 1.0.0 签署改到 rc.4 之后。蓝图 §1–§8 随各批就地改，不在批 0 把现行实现判成违约。不实现 TCX。不写全局 `rp_filter`。

### 0.6.31 rc.4 模块按 GKI 代通用，不按测试机内核树（2026-09-18）

**原说法：** `plan/rc4.md` 批 1 把第一份 `.ko` 对准 SM-S9180 的 `5.15.211-Qkernel` 内核树；GKI 矩阵当成后续包装。

**实际：** 所有者要求与 Re-Kernel 相同：同一内核代通用。Re-Kernel 的匹配是 `uname -r` → `androidN-X.Y`，ZIP 里放 `rekernel-android13-5.15*`，`insmod` 失败则该机不可用（`template/customize.sh:5-32`，`post-fs-data.sh:10-16`）。它能跨机，是因为只使用 GKI 导出的 netfilter 注册函数，并且不偷包。

**处置：** 就地改 `plan/rc4.md` §4.1。源码目录 `kmod/`。批 1 只链接 `nf_register_net_hooks` / `nf_unregister_net_hooks` / `misc_register` / `misc_deregister`。`nf_tproxy_get_sock_*` 不作为链接依赖。加载仍由 `fluxd` 做，不在 `post-fs-data` `insmod`（PHIL-6/7；Re-Kernel 开机 `insmod` 是反例）。本会话 adb 无设备，未做 `finit_module`。

### 0.6.32 rc.4 批 1：GKI 代 `.ko` 在 SM-S9180 上 `finit_module` 成功（2026-09-18）

**原说法：** DDK `android13-5.15` 的 vermagic（`5.15.202-android13-5.15.202_r00-dirty`）对不上本机 `uname`（`5.15.211-Qkernel-g7a72da9438`）和厂商模块（`5.15.189-android13-8-…-abS9180ZHU7FZDP`），`finit_module` 可能直接 `EINVAL`；未改 vermagic 字符串当产品路径。

**实测：** 对着 DDK kdir（`Module.symvers` + UTS `5.15.202-android13-5.15.202_r00-dirty`）和 clang-r450784e（与 kdir `CONFIG_CC_VERSION_TEXT` 同一把）编出 `fluxrs.ko`。未定义符号只有 GKI 侧 `nf_register_net_hooks` / `nf_unregister_net_hooks` / `misc_register` / `misc_deregister` 以及 `init_net` / `_printk` / `noop_llseek` / CFI·hwcap；没有 `nf_tproxy_*`。SM-S9180 / KernelSU 3.3.0 / Enforcing。`finit_module`（aarch64 NR 273）errno 0，dmesg `fluxrs: loaded (bypass only)`，`/dev/fluxrs` 为 `crw-------` minor 102，`lsmod` 见 `fluxrs`，模块 taint `O`。随后 `ksud insmod` 得到 EEXIST（已在），并写 `without vermagic mismatch`。未打开控制节点时 ping，卸载打印 `seen=0`；持有 fd 时 ping，卸载打印 `seen=32`。第二次 open 得 EBUSY；`kill -9` 持有者后可再打开。测完 `delete_module`，未改正在跑的 TC+veth 数据面，未把 loader 接到 `dataplane::Manager`。未改 vermagic 字节。

**处置：** 批 1 的加载证伪点在本机关闭。剩余证伪点是未选中地板（批 2）和运行期解析 `nf_tproxy`（批 3）。`.ko` 不进 git。不实现 TCX。

### 0.6.33 rc.4 批 2：LOCAL_OUT 未选中地板未明显差于现行路径（2026-09-18）

**原说法：** 未选中预算改成 LOCAL_OUT 上一次 `sk_uid` + 一次哈希未命中 + `NF_ACCEPT`。必须在本机对照现行 TC E1 实测；明显更差则停。

**实测：** 钩子补上 `sk_fullsock` + `sk->sk_uid` + 空表哈希未命中；未定义符号相对批 1 没有增加。SM-S9180、uid 0、对默认路由 via 的 UDP `sendto` 50000×5。`off` 中位 24825 ns/pkt，`ko` 中位 23594 ns/pkt，跑间波动约 1.4 µs，分不出钩子本身。`tc` 臂无效：`fluxd enable` 没有回到 Active。Disable 停掉了当时唯一还能跑的 generation 1 引擎（pid 3315）；盘上政策已是 `flux_config_invalid`（`nodes.sources` 第 3 条 unsupported vless encryption），冷启动填不出引擎配置。事后 daemon 已用 KernelSU 环境拉起，状态 Inactive，无 `flx_`、无 `flxrs*`。数字见 `tools/phase0/results/2026-09-18-sm-s9180-local-out-floor.txt`。未写百分比。

**处置：** 不因地板停 rc.4。批 3 继续做命中路径。测量脚本在已有 `last_error` 时拒绝再 `disable`。不实现 TCX。

### 0.6.34 rc.4 批 3：LOCAL_OUT 同步投递证伪失败，偷包路径撤回（2026-09-18）

**原说法：** 运行期 `__symbol_get` 解析 `nf_tproxy_*`（不写链接依赖），在 `LOCAL_OUT` 命中后 `assign_sock` 并把原包交给官方 TPROXY listener。

**实测：** `__symbol_get` 在 SM-S9180 上成功，dmesg `nf_tproxy symbols resolved`，`.ko` 的 UNDEF 仍无 `nf_tproxy_*`。随后在钩子里对命中包同步调用 `ip_local_deliver` / 再改 `netif_rx(lo)`：用户态 `sendto` 挂死，`open /dev/fluxrs` 也曾挂死；所有者报告开机进系统后卡死并重启。仓库内**没有** `service.sh`/`post-fs-data` `insmod`，`fluxd` 的 `kmod` 也未接到 `dataplane::Manager`，故重启后模块不应自动装上——若仍循环重启，先取 `last_kmsg` / `pstore` 核对是否另有原因。

**处置：** 立即撤回钩子内同步投递；`kmod/fluxrs_hook.c` 回到只 `NF_ACCEPT`（可计数、可 ioctl 配 UID/listener，但 `steal_ready` 恒 0）。批 3 在设计出**离开 LOCAL_OUT 调用栈**的投递（例如 workqueue，并写清与 socket/BH 锁序）并在本机证伪前，禁止再装带偷包的 `.ko`。符号解析代码可留作批 3 续作。不实现 TCX。不回退 iptables。

### 0.6.35 rc.4 批 3：未 scrub 的延迟投递仍在 worker 崩；捕获与交付拆开（2026-09-18）

**原说法：** 离开 `LOCAL_OUT` 调用栈之后，workqueue 里可以直接 `nf_tproxy` + `ip_local_deliver`。

**实测：** 带完整偷包的 `.ko` 经 `ksud insmod` 装上（`nf_tproxy symbols resolved`，`loaded (deferred steal)`）。自写 NDK prove 在 `/data/local/tmp` 对 `IP_TRANSPARENT` 得 `EPERM`（官方 `sing-box` 同机可绑 `198.51.100.1`，故不是内核关了 TRANSPARENT）。随后 `nsenter -m -n` 进正在跑的 `sing-box` 的 mount/net 再跑 prove——不该做。`/proc/last_kmsg`：`Workqueue: events fluxrs_steal_workfn.cfi_jt [fluxrs]` → `fluxrs_steal_v4`；任务表见 `fluxrs-steal-pr` uid 0 与 2000。手机硬重启。重启后模块未自动装上，SELinux Enforcing。线程对了，skb 仍是 TX 形态；CFI 间接调 `__symbol_get` 来的 `nf_tproxy_*` 同列嫌疑。

**处置：** C13 的捕获点（`LOCAL_OUT` + `sk_uid`）保持。默认 `FLUXRS_STAGE=0` 只 `NF_ACCEPT`。交付改编译期台阶 S2–S5：先 `STOLEN`+`kfree`，再 lookup+put，再 `skb_scrub_packet`+assign，最后才 `ip_local_deliver`。禁止再把 deliver 放进 `LOCAL_OUT` 钩子；禁止 `nsenter` 进 Magisk/KSU daemon 命名空间；禁止把 NDK `setsockopt(IP_TRANSPARENT)` 当合同探针（listener 用官方 sing-box）。未接入 `dataplane::Manager`。不实现 TCX。不回退 iptables。

### 0.6.36 rc.4 批 3 S2：`NF_STOLEN` + worker `kfree` 后 sendto 立即返回（2026-09-18）

**原说法：** 钩子里 orphan + 入队 + `NF_STOLEN`，worker 只丢包，发送路径应能完成。

**实测：** `FLUXRS_STAGE=2`，UNDEF 无 `nf_tproxy_*` / `ip_local_deliver`。`ksud insmod`。`/dev/fluxrs` 需 `u:r:ksu:s0`（`runcon`；`u:r:shell:s0` 对 0600 节点 `EACCES`）。uid 2000 对 `203.0.113.1:9` 的 UDP `sendto` 立即返回；`seen=1 stolen=1`。uid 0 第一次被空哈希槽误判为命中（`uid_selected(0)` 把 0 当空槽），补上 uid 0 / overflowuid 拒绝后 `seen=1 stolen=1`，uid 0 不再计数。`rmmod` 干净。机器未挂。

**处置：** S2 关闭。S3 只做 lookup+put+`kfree`，不 assign、不 deliver。

### 0.6.37 rc.4 批 3 S3：无 `__nocfi` 的 lookup 重启；`__nocfi` 后 lookup 能活（2026-09-18）

**原说法：** workqueue 里 `rcu_read_lock` + `__symbol_get` 得到的 `nf_tproxy_get_sock_*` 再 `sock_gen_put`/`kfree`，不 assign、不 deliver，足以证明 CFI 间接调用能否活。

**实测：** `FLUXRS_STAGE=3` `FLUXRS_NOCFI=0`：`ksud insmod` 后一次 uid 2000 `sendto`，adb 约 8s 后空输出退出 255，设备消失并重启；重启后模块未自动装上。`FLUXRS_STAGE=3` `FLUXRS_NOCFI=1`（`FLUXRS_CFI_WRAP` 套在 lookup / `steal_one` / `steal_workfn`）：同一命令路径 `sendto` 立即返回；`steal_ready=1 seen=1 stolen=0 miss=1`（当时没有 TPROXY listener，lookup 跑完未命中）；uid 0 不计数。`rmmod` 干净。UNDEF 仍无 `nf_tproxy_*` 链接名。

**处置：** S3 关闭。阶段 ≥3 的证伪构建使用 `FLUXRS_NOCFI=1`。树上默认仍是 `FLUXRS_STAGE=0`。S4 才 `skb_scrub_packet` + `assign_sock`，仍禁止 `ip_local_deliver`。未接入 `dataplane::Manager`。

### 0.6.38 rc.4 批 3 S4：`skb_scrub_packet` + assign 后 kfree，不投递（2026-09-18）

**原说法：** lookup 命中之后把 TX skb 做成 RX（`skb_linearize` / `skb_scrub_packet(skb,false)` / checksum）再 `nf_tproxy_assign_sock`，然后 `kfree`，仍不调用 `ip_local_deliver`。

**实测：** `FLUXRS_STAGE=4` `FLUXRS_NOCFI=1`。UNDEF 有 `skb_scrub_packet`、`skb_checksum_help`、`sock_edemux`，无 `nf_tproxy_*` / `ip_local_deliver` / `ip6_input`。官方 `sing-box` 无凭据 TPROXY 绑 `198.51.100.1:61235` 与 `2001:db8:0:1::2:61235`（与正在跑的 61234 错开）。uid 2000 UDP `sendto` 立即返回；`seen=1 stolen=1 miss=0`。uid 0 不计数。IPv6 `sendto` 未发出（无路由，`SEND6 rc=-1`）。`rmmod` 干净。机器未挂。

**处置：** S4 关闭。S5 才允许 worker 调 `ip_local_deliver` / `ip6_input`。未接入 `dataplane::Manager`。

### 0.6.39 rc.4 批 3 S5：scrub 之后直接 `ip6_input` 仍崩；交付停在 TX→RX 之后（2026-09-18）

**原说法：** S2–S4 通过后，worker 在 assign 之后调 `ip_local_deliver` / `ip6_input`，官方 TPROXY 应看到 origdst 双栈。

**实测：** `FLUXRS_STAGE=5` `FLUXRS_NOCFI=1`。UNDEF 有 `ip_local_deliver`、`ip6_input`、`skb_scrub_packet`，无 `nf_tproxy_*` 链接名。官方 `sing-box` TPROXY 已在 61235 监听。`ksud insmod` 后 prove（uid 2000 `sendto`，含一次 IPv6）约 8s 空输出退出 255，设备重启。`/proc/last_kmsg`：`Unable to handle kernel NULL pointer dereference at virtual address 00000000000000b8`；`pc ip6_protocol_deliver_rcu+0x50`，`lr ip6_input+0x54`；`Workqueue: events fluxrs_steal_workfn.cfi_jt [fluxrs]` → `fluxrs_steal_one`；`Kernel panic - not syncing: Oops: Fatal exception in interrupt`（worker 里 `local_bh_disable`）。任务表见 `fluxrs-stage-pr` uid 0/2000。`skb_scrub_packet` 会 `skb_dst_drop`；`ip6_input` 随后从空 dst 取 `idev`。重启后模块未自动装上。IPv4 投递是否单独能活未再测——计划要求 S5 不过就停。

**处置：** S5 证伪。默认树仍 `FLUXRS_STAGE=0`。禁止再把 `ip_local_deliver`/`ip6_input`/`netif_rx` 当作下一次「换个参数再试」。是否允许自有 dummy 上第二次 `ip_rcv` 升为 **GOV-1.2**，不在当场发明第三条热路径。未接入 `dataplane::Manager`。不实现 TCX。不回退 iptables。

### 0.6.40 rc.4：第二次 `ip_rcv` 不做；补本地 dst，不换通路（2026-09-18）

**原说法：** S5 不过则把「自有 dummy 上第二次 `ip_rcv`」做成 GOV-1.2 选项。

**判定：** 所有者把通路选择交给实现。最优雅且最短的仍是 C13：`LOCAL_OUT` 分类 + 内核 `nf_tproxy` + **一次**本机投递。S5 证伪的是「`skb_scrub_packet` 丢掉 dst 之后直接 `ip6_input`」（`ip6_protocol_deliver_rcu` 要 `ip6_dst_idev`），不是「必须再进一次 `ip_rcv`」。dummy 的 TX 是黑洞（§8.2）；要靠它回送就得 `netif_rx`/`INGRESS`，把 `rp_filter` / martian / 专用 `iif` 整笔买回来，比 C13 更长也更脏。`lo` 当回送仍拒绝（§19：`skb_dst_force` + `iif lo` 会命中全部本机流量）。

**处置：** 不注入 dummy，不回退 veth，不写 iptables/fwmark。S6 在 scrub 之后给 skb 挂上 **loopback 的本机 dst**（只借 `idev`，不 `netif_rx(lo)`、不装 `iif lo` 规则），再 `ip_local_deliver` / `ip6_input`。默认仍 `FLUXRS_STAGE=0`。未接入 `dataplane::Manager`。

### 0.6.41 rc.4 批 3 S6：官方 TPROXY 双栈 origdst 通过（2026-09-18）

**原说法：** scrub 之后挂上 loopback 本机 dst，再 `ip_local_deliver` / `ip6_input`，官方未修改 sing-box TPROXY 应看到原目的。

**实测：** `FLUXRS_STAGE=6` `FLUXRS_NOCFI=1`。UNDEF 有 `ip_route_output_flow`、`ip6_route_output_flags`、`dst_release`、`ip_local_deliver`、`ip6_input`，无 `nf_tproxy_*` 链接名。`ksud insmod` 成功（这些路由符号本机有）。uid 2000 UDP：IPv4 `sendto` 立即返回，`stolen` 增加；官方 `sing-box` 日志 `inbound/tproxy[flux-in-v4]: inbound packet connection to 203.0.113.1:9`。随后 IPv6 `sendto` 到 `2001:db8::1:9` 同样立即返回；日志 `inbound/tproxy[flux-in-v6]: inbound packet connection to [2001:db8::1]:9`。uid 0 不计数。`rmmod` 干净。临时 v6 源地址与 `wlan0` 表路由已删。机器未挂。未测 TCP。

**处置：** UDP 原头双栈手交关闭。捕获点仍是 `LOCAL_OUT` + `sk_uid`。交付是 scrub + 本机 dst + `nf_tproxy` assign + `LOCAL_IN` 入口，没有第二次 `ip_rcv`、没有 dummy 注入、没有 `iif lo` 规则。树上默认仍 `FLUXRS_STAGE=0`。仍不接入 `dataplane::Manager`。不实现 TCX。不回退 iptables。

### 0.6.42 rc.4 批 3：TCP origdst 双栈 + kmod UAPI（2026-09-18）

**原说法：** S6 的 UDP 原头已通，同一条 scrub + 本机 dst + `nf_tproxy` assign + `ip_local_deliver`/`ip6_input` 也应把 TCP SYN 交给官方 TPROXY，且 `fluxd` 应能用与内核头相同的 ioctl 编码写 listener/UID。

**实测：** 官方未修改 sing-box TPROXY 仍绑 `198.51.100.1:61235` 与 `[2001:db8:0:1::2]:61235`。uid 2000：IPv4 UDP `inbound packet connection to 203.0.113.1:9`；IPv4 TCP `inbound connection to 203.0.113.1:9`。IPv6 UDP 同 §0.6.41。第一次 IPv6 TCP：`stolen` 加 1、`miss=0`，listener **没有** `inbound connection to [2001:db8::1]:9`——TX TCP 把 `skb->cb` 当 `tcp_skb_cb`，`ip6_input_finish` 读 `IP6CB(skb)->nhoff` 才能派发到 `tcp_v6_rcv`；UDP IPv6 的 nhoff 已由 `ip6_xmit` 写好，IPv4 TCP 走 `ip_hdr->protocol`，所以前两路能过、IPv6 TCP 不能。补上 `memset(IP6CB)` + `nhoff = offsetof(ipv6hdr, nexthdr)`（仍不进 `ip6_rcv`）后再测：IPv6 TCP `inbound connection to [2001:db8::1]:9`，`stolen` 增量与 IPv4 TCP 同形。uid 0 不计数。`rmmod` 干净。机器未挂。`flux-core::kmod_uapi` 的 ioctl 号与 28/260/32 布局对上 `kmod/fluxrs.h`；`fluxd::kmod::LoadedModule` 已有 `set_listeners` / `set_uids` / `clear_uids` / `status`。Makefile 与 WSL 构建脚本默认 `FLUXRS_STAGE=6` `FLUXRS_NOCFI=1`；`live=0` 直到打开 `/dev/fluxrs`。未接入 `dataplane::Manager`。

**处置：** TCP/UDP 原头双栈手交在 SM-S9180 关闭。产品 `.ko` 默认即 S6。ioctl 编码进 flux-core，加载器能说话，数据面仍不切 `Manager`（批 4 拆 veth）。ioctl 表 64 UID，ABI `UID_SELECTED_MAX=1024`，接线时再对齐。不实现 TCX。不回退 iptables。

### 0.6.43 rc.4 批 4：唯一数据面接到 `dataplane::Manager`（2026-09-18）

**原说法：** 拆除 veth、物理口 TC、RPDB 100 / table 20260、`rp_filter` 启动门。`fluxd` 加载 `.ko`，ioctl 写 UID/listener；失败 Direct，不回退 TC+veth。

**实测（宿主）：** `Manager` 冷启动仍按所有权谓词删 leftover `flxrs*` / pref 100 / table 20260，但 `converge(true)` 只 `finit_module` + 打开 `/dev/fluxrs`。`steal_ready=0` → `lkm_tproxy_symbol` 并放开 fd。`apply_policy` 只 `SET_UIDS`（超过 64 → `policy_capacity:kmod_uids`）。`prepare_generation` `SET_LISTENERS`。`begin_attachment` 在已加载模块时直接 Complete。`publish_inactive` `CLEAR_UIDS`，fd 仍握着。钩子对固定旁路前缀与 ABI listener 主机 `NF_ACCEPT`（与 `FIXED_BYPASS_*` 锁步；用户 CIDR / self-addr 尚未 ioctl）。Phase 3 断言无 `flxrs*`；Phase 5/6 的 TC/L2/RAWIP 套件改为跳过（CIDR/DRAINING 不在 kmod）。蓝图 §8.7/§8.8 与 `failures.md` `lkm_*` 已改。未在仍握着 `/dev/fluxrs` 的运行中 `fluxd` 上重跑设备 Phase 3（不 disable、不 nsenter、不 `setenforce 0`）。

**处置：** 批 4 代码路径已切到唯一 LOCAL_OUT。双数据面禁止。下一批是 `SOCK_DESTROY`。用户 CIDR ioctl 与 UID 64 vs 1024 仍未对齐。不实现 TCX。不回退 iptables。

### 0.6.44 rc.4 批 5：取消勾选发 `SOCK_DESTROY`（2026-09-18）

**原说法：** 取消勾选后 `SET_UIDS` 去掉该 UID，再对完整 dump 里 `idiag_uid` 匹配的活 TCP 发 netlink type 21。dump 不全则一条都不拆。禁止 `ss -K`。uid 0 / overflowuid / LISTEN / TIME_WAIT / CLOSE 不碰。UDP 不拆。

**实测（宿主）：** `apply_policy` 先 `SET_UIDS`，再对离开 `SELECTED` 的 UID 调 `destroy_tcp_for_uids`。不完整 dump（无 `NLMSG_DONE`、`NLM_F_DUMP_INTR`、截断）返回 `Err` 且销毁循环未进入；`dump_retryable` 写成 `sock_destroy_incomplete:`，硬错误写成 `sock_destroy_failed:`。Windows 宿主门禁绿（`sock_diag` 不编进该目标）。WSL：dump/解析/uid 0 跳过通过；对自建 loopback 一条 4 元组发 type 21 得 `EOPNOTSUPP`（该内核有 inet_diag dump、无 `SOCK_DESTROY`），测试在该 errno 上返回而非失败。未对设备上真实 App 连接发销毁。

**处置：** 批 5 控制面已进树。下一批是 ZIP 内 `.ko`。用户 CIDR ioctl 与 UID 64 vs 1024 仍未对齐。不实现 TCX。不回退 iptables。

### 0.6.45 rc.4 批 6：ZIP 带 GKI 代 `.ko`，`check` 写 vermagic（2026-09-18）

**原说法：** 三管理器仍一份信封；ZIP 按 GKI 代放入 `fluxrs-androidN-X.Y.ko`；`customize.sh` / `service.sh` 不 `insmod`；`fluxd check` 在 vermagic 对不上时给出可执行原因。失败 Direct，token 能动手。

**实测（宿主）：** `flux-core::modinfo` 从 ELF `.modinfo` 读 `vermagic=`。DDK `5.15.202-android13-…` 与本机 `5.15.211-Qkernel` 判为同一 GKI 代（警告，不是错误）——与 §0.6.32 `finit_module` 仍成功一致。跨代是 `check` 错误。`lkm_finit` 的 detail 附 vermagic 与 `uname -r`。`package` 在十六项固定 allowlist 之后按名排序追加 `kmod/*.ko`；无文件且未设 `FLUX_KMOD_STUB` 则拒绝打包。CI `verify-package` 设 `FLUX_KMOD_STUB=1` 只为信封可复现，桩模块不能 `finit`。`customize.sh` 抽出 `kmod/*` 且要求至少一份 `fluxrs-android*.ko`。未跑 `verify-package` 全量交叉构建（需 NDK）。未改正在跑的设备 `fluxd`。

**处置：** 批 6 信封与诊断已进树。签名发布必须放入 DDK 编出的 `.ko`，禁止带桩。用户 CIDR ioctl 与 UID 64 vs 1024 在 §0.6.46 对齐。不实现 TCX。不回退 iptables。

### 0.6.46 rc.4 批 6b：UID 1024 与 `SET_BYPASS`（2026-09-18）

**原说法：** `SET_UIDS` 容量与 ABI `UID_SELECTED_MAX=1024` 锁步。用户 CIDR 与 self-addr 经一次 ioctl 进钩子，语义与 `bypass_hit()` 相同：`RESERVED` / self-addr 永远直连；`POLICY` 跟 `cidr_mode`。未选中路径不解析目的地址。

**实测（宿主）：** `fluxrs_uids` 变为 4100 字节，`SET_UIDS=0x50044602`。UID 表改为排序后二分，避免 1024 项开寻址放不下。`SET_BYPASS` 头 20 字节，后接前缀与本机地址；内核按 prefixlen 分桶二分做最长匹配，RCU 换表。`apply_policy` 先 `SET_BYPASS` 再 `SET_UIDS`，后者失败则把旁路表写回上一 epoch。`policy_capacity:kmod_uids` 不再作为现行 token。钩子仍硬编码 `FIXED_BYPASS_*` 与 ABI listener。未在设备上重编或重装 `.ko`（驻留 fluxd 仍握 `/dev/fluxrs`，不 disable）。Phase 5/6 的 TC 套件仍跳过。

**处置：** 唯一数据面的 UID/CIDR 合同缺口已在树里补上。产品 `.ko` 需 DDK 按本批头文件重编后才带 `SET_BYPASS`。下一批是工作区命名 `1.0.0-rc.4`。不实现 TCX。不回退 iptables。

### 0.6.47 rc.4 批 6b：SM-S9180 上 `SET_BYPASS` 四分组通过（2026-09-18）

**原说法：** 新 `.ko` 的 `SET_UIDS`（1024）与 `SET_BYPASS` 在设备上应按 `cidr_mode` 决定是否进入 `selected_seen`；未选中仍不解析目的。失败则 Direct，不回退 veth。

**实测：** SM-S9180 / `5.15.211-Qkernel` / KernelSU。模块目录已有 `disable`，但残留两个 `fluxd daemon`（未持有 `/dev/fluxrs`）。为独占控制节点杀掉它们，未改 `disable`、未 nsenter、未 `setenforce 0`。DDK `android13-5.15` 编出 stage 6 / NOCFI 1，`ksud insmod` 成功，`nf_tproxy` 运行期解析。uid 2000 UDP 到 `203.0.113.1:9`（lo /32）：空 blacklist `seen 0→1`；blacklist `203.0.113.0/24` 命中 `1→1`；whitelist 仅 `8.8.8.8/32` `1→1`；whitelist `203.0.113.0/24` `1→2`。`BYPASS_OK`。`rmmod` 干净。未跑官方 TPROXY origdst（`stolen` 因无 listener 仍为 0，`miss_listener` 随两次捕获增加）。未把 `.ko` 装进 Magisk 模块目录，未交叉编译新 `fluxd`。

**处置：** 新 UAPI 在这台 5.15 上能装、能按 CIDR 决定捕获。日用路径仍要新 `fluxd` + 模块 `kmod/` 里的这份 `.ko`。不实现 TCX。不回退 iptables。

### 0.6.48 rc.4：日用机全量安装；TX GSO 在 `checksum_help` 上丢包（2026-09-18）

**原说法：** 新 `fluxd` 与 stage-6 `.ko` 装进 KernelSU 模块目录并启动 daemon 后，勾选 App 的原包应进官方 TPROXY。

**实测：** SM-S9180 / `5.15.211-Qkernel` / KernelSU。去掉 `disable`，`bin/fluxd` 换成带 `SET_BYPASS` 的交叉编译，`kmod/fluxrs-android13-5.15.ko` 放入模块目录，`setsid fluxd daemon`。`check: ok`；`Active`；引擎 4/4 套接字；日志 `steal armed`；无 `flxrs*` veth。`GET_STATUS.stolen` 被现状映射成 `status` 的 `assigned tcp`（`admit_*=0`），所以会误报 `engine listener is absent`——计数是 kmod 的 `stolen`/`miss_listener`，不是 BPF。

第一份产品 `.ko` 在 worker 里 `skb_checksum_help` → `skb_warn_bad_offload`（`net/core/dev.c:3285`）。`skb_linearize` 不清 `gso_size`；TSO 大包 `checksum_help` 返回 `-EINVAL`，按 `miss_listener` 丢掉。握手类小包仍能 `stolen`。

补上 `linearize` 之后 `skb_gso_reset` 再 `checksum_help`，DDK 重编装上。新模块后 `stolen` 从 10 升到 42 且 `miss=0`；`dmesg` 里最后一次 `skb_warn_bad_offload` 仍是旧模块（uptime 12733s，当时 17641s）。模板 `log.level` 为 `error`，本代 `sing-box` stdout 没有 `inbound/tproxy` 行（与 9 月 6 日 INFO 日志不同），不能用引擎日志当手交证据。未 nsenter、未 `setenforce 0`。未改工作区版本号。

**处置：** 日用路径已切到唯一 LOCAL_OUT。GSO 复位留在 `fluxrs_prepare_rx`。`status` 的 kmod 计数映射仍会骗人，下一步再改 userspace。不实现 TCX。不回退 iptables。

### 0.6.49 rc.4 收口：唯一数据面日用已通；命名批不做（2026-09-18）

**原说法：** 批 7 是工作区命名 `1.0.0-rc.4` 与候选设备回归。

**判定：** 所有者确认本阶段完成并提交。即将开启 rc.5，暂定为在 LOCAL_OUT 唯一数据面基础上继续完善（含 `status` 计数映射等）。本提交不改工作区版本号。不实现 TCX。不回退 iptables。

### 0.6.50 rc.5：完善路径立案（2026-09-18）

**原说法：** 在 C13 唯一数据面上继续完善：加深通路、清理 rc.4 遗留、代码质量与性能、按根因修缺陷。

**判定：** 计划为 `docs/plan/rc5.md`。不换捕获点，不回退 veth，不把 skip 的 TC 套件当绿。第一件产品债是观察语言仍是 BPF `Counter`（§0.6.48）。合同与 `guide/architecture.md` 仍把 veth/TC 写成现行。正式 1.0.0 门改到 rc.5 之后。不实现 TCX。不回退 iptables。

### 0.6.51 rc.5：本路创新与更深探索纳入主题（2026-09-18）

**原说法：** rc.5 只做完善（清遗留、按根因修）。本机 LOCAL_OUT 已是最短解，不再换捕获点。

**判定：** 所有者要求本轮同时包含技术创新、优化和更深层次思考，仍锁在这条 TX→RX 通路上。创新合格形状写进 `plan/rc5.md` §2：TX→RX 不变量目录、出接口在 `skb->dev` 上的语义、选中路径分段成本、进程上下文投递调度；禁止钩子内 deliver、禁止 kmod DRAINING、禁止为热点挂 `FORWARD`。证伪进 `review-log`，未测百分比不进合同。增加批 4b。不实现 TCX。不回退 iptables。

### 0.6.52 rc.5 批 1：`status` 投影 `GET_STATUS`（2026-09-18）

**原说法：** `fluxd status` 把 kmod `stolen` 塞进 BPF `assigned tcp`，`admit_*=0` 时谎称 listener 不在。观察应只有一个家：`GET_STATUS` 的 `selected_seen` / `stolen` / `miss_listener`。

**实测：** `Counters` 增加同名字段；kmod `counters()` 不再别名到 `in_assign_tcp` / `egress_listener_miss`。`stolen>0` 时不走「engine listener is absent」。宿主 `status_hints_follow_the_documented_counter_combinations` 锁住组合。SM-S9180 换新 `fluxd` 后 `Active`、引擎 4/4、`kmod: seen 43, stolen 20, miss 0`，无 `traffic: assigned` 行，无 listener-absent hint。未 nsenter、未 `setenforce 0`。未改 `.ko`。

**处置：** 批 1 观察语言已切到 kmod。下一批删创建 veth / 物理 TC 的代码，保留 leftover 清理。不实现 TCX。不回退 iptables。

### 0.6.53 rc.5 批 2：删除创建 veth/TC 的能力（2026-09-18）

**原说法：** `Manager` 热路径仍含 `create_veth` / peer clsact / pref 100 / table 20260 / `validate_rp_filter` / `ensure_inactive_runtime`。`bpf_ready` 名不副实。冷启动仍须按身份清 leftover。

**实测：** 删除创建路径与物理 TC attach/verify。`begin_attachment` 在模块已加载时 Complete。`bpf_ready`/`topology_ready` 并为 `kmod_ready`。`RouteNetlink::create_veth` 等创建原语仅 `cfg(test)`。leftover 仍按别名/`flx_`/pref 100/table 20260 删除。SM-S9180 换新 `fluxd` 后 `Active`、引擎 4/4、`kmod: seen 25, stolen 13, miss 0`；无 `flxrs*`。未 nsenter、未 `setenforce 0`。未改 `.ko`。Phase 5/6 仍 skip。产品二进制仍嵌入未走的 BPF 对象（批 6）。

**处置：** 批 2 创建旧对象的能力已从热路径拿掉。下一批折合同与 `guide/architecture.md`。不实现 TCX。不回退 iptables。

### 0.6.54 rc.5 批 3：合同与投影折成 LOCAL_OUT（2026-09-18）

**原说法：** 运行中的包已经走 `LOCAL_OUT`，蓝图 §2 / §7.3–§7.5 / §8.1–§8.6 / §10.1 和 `guide/architecture.md` 仍把 TC egress → veth → `bpf_sk_assign` 写成现行。读者必须叠 C13 夹注才能读对。AUTH-7.2：就地改，不删号。

**判定：** §2.1 路径改为 `LOCAL_OUT` + worker + `nf_tproxy` + loopback 本机 dst。§2.2 准入边界改为 `NF_STOLEN`；Direct 是 `NF_ACCEPT`；队列满今日仍 `NF_ACCEPT`（选中泄漏，批 4 计数）。§7 开口写 H0–H4 / W；E0–E5、`listener_alive`、`flx_in` 标明 superseded。§7.6 现行是 `SET_UIDS` + `SOCK_DESTROY`；SK_STORAGE `DRAINING` 是 leftover。§8.1–§8.6 / §8.9 / §12.5 标明 MUST NOT 创建，冷启动仍按身份删除。§10.1 / `interaction.md` `Active` 不再要 `flx_verify`。`failures.md` §23 停/崩溃与 BPF 启动行标明 leftover。`architecture.md` 重画 LOCAL_OUT；`introduction.md` 的 `status` 示例改为 `kmod` 行。未改 `.ko`，未重装设备。未做批 4 的 `miss_*` 拆分。

**处置：** 读者不必再叠 C13 才能知道现行通路。下一批是钩子失败分类、队列可见、设备上 `SOCK_DESTROY`。不实现 TCX。不回退 iptables。

### 0.6.55 rc.5 批 4：`miss_*` 分计数、队列 `NF_DROP`、设备 `SOCK_DESTROY`（2026-09-18）

**原说法：** `miss_listener` 一个桶混了 checksum / 无 listener / dst。队列满 `NF_ACCEPT` 让选中流量静默漏到 WAN。产品只承认 stage 6。取消勾选必须有可见的 `SOCK_DESTROY` 结果。

**实测：** `GET_STATUS` 扩到 56 字节：`miss_listener` / `miss_queue` / `miss_prepare` / `miss_dst`。队列满 `miss_queue++` 后 `NF_DROP`。Makefile 默认 stage 6；非 6 须 `FLUXRS_ALLOW_STAGE_PROVE`。SM-S9180 换新 `.ko`+`fluxd`：`Active`、引擎 4/4、`kmod: seen 27, stolen 19, miss 0, queue 0, prepare 0, dst 0`，无 `flxrs*`。从 whitelist 暂时去掉一个已选 UID 再 `reload`：`sock_destroy: destroyed=2 gone=0`；随后名单复原，`18 selected, 0 draining`。未 nsenter、未 `setenforce 0`。未测人为灌满 `STEAL_QMAX`。Phase 5/6 仍 skip。

**处置：** 钩子失败可按类计数。下一批 4b 是 TX→RX 目录、出接口语义、选中路径分段。不实现 TCX。不回退 iptables。

### 0.6.56 rc.5 批 4b：TX→RX 目录；`[interfaces]` 不是捕获门（2026-09-18）

**原说法：** 本路探索要把 TX→RX 不变量写成目录；`[interfaces]` 要么接到 UID 之后的 `skb->dev`，要么从产品语义删除；选中路径要有分段数字或明确噪声内不可分；调度若不变要写明原因。

**判定：** 目录进蓝图 §2.4（GSO 复位、`CHECKSUM_PARTIAL`、`IP6CB.nhoff`、分片、封装、禁止钩子内 deliver）。在 `NF_INET_LOCAL_OUT`，`state->out` 才是路由后的出接口，`skb->dev` 通常尚未设置（`__ip_local_out` / `ip_output`）。按 `skb->dev` 过滤会滤错身份。产品句是 UID 不是网卡，因此不在 `state->out` 上过滤。`[interfaces]` 仍解析；非空清单警告 `interfaces_ignored`，不改变 steal。`status` 人读行不再打印 interfaces mode；`module.prop` RUNNING 不再拼物理口名。未选中地板已测，选中各段 ns 与 sendto 噪声不可分（§14.3）。保持 `schedule_work`：S5 证伪的是空 dst，不是 workqueue。未改 `.ko`。未 nsenter、未 `setenforce 0`。

**处置：** 4b 退出条件已写进合同。下一批是设备套件对准唯一数据面（Phase 5/6 禁止 skip 当绿）。不实现 TCX。不回退 iptables。

### 0.6.57 rc.5 批 5：设备套件对准 LOCAL_OUT（2026-09-18）

**原说法：** Phase 5/6 在 `FLUX_PHASE*_DEVICE_TEST=1` 时仍打印 skip 并当作绿。套件描述的是已删除的 TC/veth/RAWIP 对象。Phase 7 把 leftover `flxrs*` 缺席当成成功。

**判定：** skip 当绿是假门禁。SM-S9180 / KernelSU 上 `device-phase-suites.sh` 跑通 Phase 3/5/6/7（先 disable 产品 fluxd，结束 trap 拉回）：Phase 3 kill-9 恢复且无 `flxrs*`；Phase 5 `SET_BYPASS` 四分组 `seen 0→1 / 1→1 / 1→1 / 1→2`；Phase 6 IPv4 origdst + UDP GSO 四段 256 字节 + 官方 sing-box origdst（uid 2000 对 `2001:db8:0:2::77` 为 `ENETUNREACH`，IPv6 origdst 跳过并打印，不是整套 skip）；Phase 7 origdst、世代隔离、SIGKILL 后 `GET_STATUS` Direct、backoff 恢复。未 nsenter、未 `setenforce 0`。

套件还证伪了三条会把「绿」写成假的根因，并改了产品路径：

1. `finit_module` 成功后立刻 `open /dev/fluxrs` 得 `ENOENT`，随后 `delete_module`。快速卸载再装时 devtmpfs 滞后。现对 `ENOENT` 有界重试；`EEXIST`+`EBUSY` 不再卸别人的模块。
2. `linearize` + `skb_gso_reset` 让 checksum 过关，但 UDP `UDP_SEGMENT` 变成一个巨包。worker 先 `skb_gso_segment`（GKI `__skb_gso_segment`），再按数据报投递。IPv4 投递前清 `IPCB`。
3. `publish_inactive` `CLEAR_UIDS` 后，`publish_active` 只翻 userspace `active`。世代切换后选中 App Direct。`publish_active` 再 `SET_UIDS` 上一份清单。

**处置：** 批 5 退出条件已在设备上兑现。下一批是产品不再嵌入走不到的 BPF 分类器。不实现 TCX。不回退 iptables。

### 0.6.58 rc.5 批 6：产品不再嵌入 BPF 分类器（2026-09-18）

**原说法：** 日用 `fluxd` 仍 `include_bytes!` 编译好的 TC 分类器；`FLUX_BUILD_BPF=1` 是交叉构建和 `package` 的前提。`last_control` 仍是带 `flxrs0_ifindex` 的 `abi::Control`。`fluxd check` 对空对象做 `BPF_PROG_LOAD` 并当成能力门。

**判定：** 唯一数据面从不加载该 ELF。嵌入它是第二条可走的路。现行快照是 `SET_LISTENERS` / `SET_UIDS` / `SET_BYPASS`，redirect 目标不属于这条路。`fluxd/bpf/` 仍用 `bpf(2)` 认 leftover `flx_` 的 id/tag。`FLUX_BUILD_BPF=1` 只服务 leftover 分类器的 CI 与 Phase 4。

**处置：** 产品与 `package` 不再编、不再嵌 `flux.bpf.o`。`LiveControl` 不含 ifindex。`check` 只核对 `.ko` 与引擎。SM-S9180 无嵌入分类器的 `fluxd` 仍 `PHASE_SUITES_OK`，日用 Active，`stolen` 上升。下一批是工作区命名 `1.0.0-rc.5`。不实现 TCX。不回退 iptables。

### 0.6.59 rc.5 批 7：工作区命名 `1.0.0-rc.5`（2026-09-18）

**原说法：** rc.4 批 7 与 rc.5 批 7 都还没把 workspace 从 `1.0.0-rc.3` 改名，因此没有可引用的 rc.5 版本身份。

**实际：** `[workspace.package] version` 改为 `1.0.0-rc.5`；`versionCode` 仍由公式派生（`10000005`）。`module.prop` 由该源生成，不另维护。未创建 Git tag、未推送、未签署正式 `1.0.0`。未改数据面。

**处置：** 蓝图页眉、`plan/implementation.md` §17.0、`plan/rc5.md` 身份表、README 与 CHANGELOG 同步到该版本。正式 1.0.0 的 §20 仍在 rc.5 之后。不实现 TCX。

### 0.6.60 rc.6：架构收口立案（2026-09-19）

**原说法：** rc.5 完成后直接走正式 1.0.0 签署门。`[interfaces]` 仍是四个同形维度之一。reactor / `bpf/` / `Counters` 的 TC·BPF 语言只是命名滞后。

**实际：** 唯一数据面已是 LOCAL_OUT；所有者口中的分流器是进引擎之前的准入，不是 sing-box。`[interfaces]` 今日只警告不执行。SSID 结构上无法表达「只在 Wi-Fi 代理」。UID-only 偷包发生在系统 VPN TUN 之前，与旧 wlan-only TC 的叠加行为不同。reactor 仍有 `tc_verify_timer` 与恒 `Complete` 的 attachment；`Counters` 仍混住 kmod 六字段与 BPF 十八个恒零槽。

**处置：** 计划为 `docs/plan/rc6.md`。不换捕获点。工程清理（观察收口、拆 attachment、`bpf/` 缩成 leftover、ABI 真相源迁到 `fluxrs.h`）属 GOV-1.1。三项产品取舍等 GOV-1.2：`[interfaces]` 降为兼容键（推荐）/ 是否买 userspace 上行类别 / VPN 不叠加写入边界。不把假开关搬进 `advanced.toml`。热点仍要先证伪 tether offload，本 RC 不写 `FORWARD`。正式 1.0.0 门改到 rc.6 清理之后。不实现 TCX。不回退 iptables。

### 0.6.61 rc.6：GOV-1.2 锁定（2026-09-19）

**原说法：** `[interfaces]` 推荐降为永久兼容键；上行类别本 RC 可不买；VPN 组合推荐写成边界。

**实际：** 所有者当场选定激进策略：产品未发行，后续重大变革也不做配置兼容，以失败信息和文档通知。`[interfaces]` **删除**，出现即解析失败。上行类别本 RC 不买。VPN：选中 App 不进系统 TUN，无开关；使用者通常不叠 VPN，按推荐 ① 写入合同。无 ADB，全量实机测试放在 rc.6 完成之后。

**处置：** `docs/plan/rc6.md` §1 改为已锁定。批次按删除该表、不买 `[uplink]`、就地改 §3.5 执行。不实现 TCX。不回退 iptables。

### 0.6.62 rc.6 批 1：观察收口到 `GET_STATUS`（2026-09-19）

**原说法：** `Counters` 同时住 kmod 六字段和 BPF 十八个恒零槽；`counter_hints` 用 `admit_tcp+admit_udp` 猜 listener；reactor 等 BPF fault ring。

**实际：** 唯一数据面计数是 `GET_STATUS`。混住恒零槽会让 JSON 假装还有第二条观察。fault ring 在产品路径上永不投递。

**处置：** `Counters` 只投影 `selected_seen` / `stolen` / `miss_*`。每个 miss 一句 hint，禁止跨字段推断。拆 `TOK_BPF_RING`。`DesiredPolicy` 去掉未执行的 interfaces 字段。合同 §24.1 / §24.4 同步。不实现 TCX。不回退 iptables。

### 0.6.63 rc.6 批 2：reactor 去掉 TC 附着状态机（2026-09-19）

**原说法：** reactor 仍有 `tc_verify_timer` 与恒 `Complete` 的 `begin_attachment`；dataplane 对 reactor 暴露附着进度。

**实际：** 唯一数据面就绪是 kmod fd + `steal_ready`。等 TC 存活探针是在等永不发生的事件。

**处置：** 删除 `attachment.rs`、`tc_verify_*`、Phase 6 TC 日志与 `begin_attachment`。leftover 身份删除迁到 `leftover.rs`。`start_phase6_attachment` 在 `kmod_ready` 时直接 `publish_active`。合同 §12.5.1 与模块树同步。不实现 TCX。不回退 iptables。

### 0.6.64 rc.6 批 4：删除 `[interfaces]`；VPN 不叠加（2026-09-19）

**原说法：** `[interfaces]` 仍解析并警告 `interfaces_ignored`；`status` 仍投影 `ifaces[]`；§3.5 按旧 TC「VPN TUN 上的原包」写。

**实际：** 捕获身份是 UID。该表不执行。UID-only 偷包发生在系统 VPN TUN 之前。所有者锁定激进策略：出现即失败，无兼容键。

**处置：** schema 去掉该表；解析失败点名「已删除，按 App UID 捕获」。出厂 `flux.toml` 无此表。`status` 去掉 `ifaces`。§2.2.3(5)、§3.5、§11.2、§27.2 就地改写。不买 `[uplink]`。不实现 TCX。不回退 iptables。

### 0.6.65 rc.6 批 3：`bpf/` 缩成 leftover；GOV-4.2 迁到 `fluxrs.h`（2026-09-19）

**原说法：** 产品 `fluxd` 仍带 ELF 解析、`BPF_MAP_CREATE`、手写 BTF、ringbuf 加载器；`abi-check` 只核对 `flux_abi.h`；CI `bpf::` 测嵌入对象的 loader 合同。

**实际：** 唯一捕获不加载分类器。`bpf/` 只应按身份删 leftover `flx_`。活着的 UAPI 是 `kmod/fluxrs.h`。

**处置：** 删 ELF/map/BTF/ringbuf 模块；`attached_program_owned` 保留。`abi-check` 同时核对 `fluxrs.h` ↔ `kmod_uapi` 与 leftover `flux_abi.h` ↔ `abi.rs`。CI 编译 leftover 对象供 verifier，不再跑 `bpf::` loader 测试。Phase 4 二进制只保证能编。不实现 TCX。不回退 iptables。

### 0.6.66 rc.6 批 5：命名对齐；clippy 靠删除变绿（2026-09-19）

**原说法：** `DataplaneStatus` 同时有 `kmod_ready` 与 `attachment_ready`；`bpf/sys.rs` 仍能 `BPF_MAP_CREATE` / `BPF_PROG_LOAD`；`CoreDrift` 注释写 `flxrs0`/`flxrs1`。

**实际：** 唯一就绪是 `/dev/fluxrs` + `steal_ready`。产品路径不创建 map、不加载分类器。核心漂移是控制节点或 leftover 身份，不是 veth。

**处置：** 去掉 `attachment_ready` 与 fault-ring 空方法；`sys.rs` 只留身份查询。`LiveControl` 只记 steal 是否武装。Linux clippy `-D warnings` 靠删除变绿，不加 `#[allow(dead_code)]`。不实现 TCX。不回退 iptables。

### 0.6.67 rc.6 批 6：工作区命名 `1.0.0-rc.6`（2026-09-19）

**原说法：** rc.6 批 6 还没把 workspace 从 `1.0.0-rc.5` 改名，因此没有可引用的 rc.6 版本身份。

**实际：** `[workspace.package] version` 改为 `1.0.0-rc.6`；`versionCode` 仍由公式派生（`10000006`）。`module.prop` 由该源生成，不另维护。未创建 Git tag、未推送、未签署正式 `1.0.0`。未改数据面。

**处置：** 蓝图页眉、`plan/implementation.md` §17.0、`plan/rc6.md` 身份表、README 与 CHANGELOG 同步到该版本。正式 1.0.0 的 §20 仍在远端 CI 与设备验收之后。不实现 TCX。

### 0.6.68 rc.6：SM-S9180 全量实机验收（2026-09-19）

**原说法：** rc.6 批 0–6 只跑宿主门禁；全量实机测试放在命名之后。日用 `flux.toml` 若仍有 `[interfaces]`，解析失败并点名，但尚未在设备上兑现。

**实测：** SM-S9180 / 5.15.211-Qkernel / KernelSU。WSL 交叉编出工作区 `1.0.0-rc.6` 的 `fluxd` 与 stage-6 `fluxrs-android13-5.15.ko`，覆盖进已装模块。带 `[interfaces]` 的日用配置使 `check` 以 `flux_config_invalid` 点名失败，引擎不起、不装 `.ko`。删掉该表后 `reload` 为 Active（18 selected，4/4 sockets）。`device-phase-suites.sh`：Phase 3 kill-9 恢复且无 `flxrs*`；Phase 5 `SET_BYPASS` 四分组 `seen 0→1 / 1→1 / 1→1 / 1→2`；Phase 6 IPv4 origdst + UDP GSO + 官方 sing-box origdst（uid 2000 对文档前缀为 `ENETUNREACH`，IPv6 origdst 跳过并打印）；Phase 7 origdst、世代隔离、SIGKILL 后 `GET_STATUS` Direct。`PHASE_SUITES_OK`。恢复后 Active，`stolen` 上升，`miss_*` 为 0，无 `flxrs0`/`flxrs1`。未 nsenter、未 `setenforce 0`。未打 tag、未推送、未签署正式 `1.0.0`。

**处置：** rc.6 宿主门禁与本机设备套件已兑现。正式 1.0.0 仍走远端 CI、候选 ZIP 的 §20、三管理器 smoke。不实现 TCX。不回退 iptables。

### 0.6.69 rc.7：捕获身份与 `[capture]` 立案（2026-09-19）

**原说法：** rc.6 之后直接走正式 1.0.0 签署门。上行类别（「只在 Wi-Fi 代理 / 蜂窝直连」）本 RC 不买，`[interfaces]` 被删除后这一维无处表达。热点是延期项，承诺之前必须先证伪 tether offload。`README.md` 与 `guide/introduction.md` 的 eBPF / `TC_ACT_UNSPEC` 只是命名滞后。

**实际：** 上行维度的失败在于**用网卡名表达策略**，不在于这一维本身；换成角色布尔后它与 UID 正交、每包只多一次「UID 命中之后」的类别查表，默认配置下一次也不查。热点不是 UID 的推广，是 PHIL-0 那句产品话的**第二个身份**（下游转发包没有 `sk_uid`），因此它扩宽产品边界，属 GOV-1.2。offload 的证伪只需只读证据（`ip -s link` 增量、`/sys/fs/bpf/tethering/`、`/proc/net/nf_conntrack` 客户端元组；`iptables-save -c` 仅旁证；禁止 `dumpsys`。被动计数说不清时才允许只计数、不 `NF_STOLEN` 的 FORWARD 探针钩子），不需要先挂产品钩子。「Samsung IPA / eBPF tether offload 让包不到 `NF_INET_FORWARD`」目前是**推理**，未实测。`reactor::start_phase6_attachment`、§26 里等已删 BPF fault ring 的刺激、`InterfaceGone { last_active_iface }` 与 `plan/implementation.md` §17.0.3 仍是 TC 语言。

**处置：** 计划为 `docs/plan/rc7.md`，本条是它的立案记录。所有者当日锁定 GOV-1.2：激进无兼容不变（`[interfaces]` 出现即解析失败，不设兼容键）；新增 `[capture]` 一张表、三个角色布尔 `wifi` / `cellular` / `hotspot`，缺席即 `true` / `true` / `false`，未知键与非布尔值解析失败并点名；机制是 kmod 在 UID 命中之后看 `nf_hook_state->out` 的类别（新的 `H2b`，`H0`–`H4` 含义不变），被关掉的类别是 `NF_ACCEPT` + `miss_uplink`，不静默 Direct；未选中地板仍是零 L3、零类别查表；`ifindex → {wifi, cellular, downstream, other}` 由 glue 从 rtnetlink 与 nl80211 事件构造，使用者不写网卡名，`other` 与查表未命中同值且仍捕获。热点走探针优先：只读探针证明包到 FORWARD 则在同一 `.ko` 上加第二只 `nf_hook_ops`（同一 fd 绑 `live`，独立 ioctl、独立队列、独立计数）并另注入 `flux-in-tether-v4` / `flux-in-tether-v6`；证明不到则写永久边界，不挂假钩子、不占那个 ioctl 号。不为造出 FORWARD 而关 offload。USB / 蓝牙共享与 Wi-Fi 热点同一身份，不是第三张表。VPN 仍是边界、不是第四个键。`GET_STATUS` 仍是唯一数据面 UAPI，只在 C 结构末尾追加（`56` → `80` → `128` 字节，ioctl 号随 size 改变，旧 `fluxd` 得到 `ENOTTY`），新 ioctl 号从 6 开始，`SET_EGRESS_MAP` 必须先于收紧的 `SET_CAPTURE`。本 RC 不做 per-app 上行矩阵、UID×上行矩阵、12 socket 的 inbound 拆分、MAC/CIDR 客户端名单、per-flow ringbuf。批 0 不改数据面、不改蓝图；条款随各批就地改（AUTH-7.2），章节号不重排。不实现 TCX。不回退 iptables。

### 0.6.70 rc.7 批 2：`[capture]` wifi/cellular 与 H2b（2026-09-19）

**原说法：** 批 2 尚未开工。§2.2.3(5) 写「不按 `state->out` 过滤」。§26 `InterfaceGone { last_active_iface }` 会在最后一张物理网卡消失时离开 Active。`GET_STATUS` 仍是 56 字节。

**实际：** 类别查表发生在 UID 命中之后、只在 `capture_all == 0` 时；默认配置零查表。名字仍不是身份。`last_active_iface` 是 clsact 语言，LOCAL_OUT 不因丢网卡而冻结偷包。

**处置：** schema 增加 `[capture]`；`flux-core::egress` 纯函数分类；`SET_EGRESS_MAP`（6）先于收紧的 `SET_CAPTURE`（7）；`GET_STATUS` 追加到 80 字节（`0x8050_4604`）。关掉的类别 `NF_ACCEPT` + `miss_uplink`。`status` 投影三个布尔与 ifindex→类别表。§2.2.3(5)、§7 H2b、§11.2、§14.1、§24、§26、§27 就地改。热点键保留、本批不占 8 号 ioctl。批 1 设备库存仍缺 ADB。不实现 TCX。不回退 iptables。

### 0.6.71 rc.7 批 4：投影遗留对齐 unique 路径（2026-09-19）

**原说法：** `README.md` 与 `guide/introduction.md` 仍把 eBPF / `TC_ACT_UNSPEC` 写成活产品。`reactor::start_phase6_attachment` 名字是 TC 附着阶段。§26 仍有 `CurrentGenerationFault` / `StaleOrDuplicateFault`，等已删除的 BPF fault ring。`plan/implementation.md` §17.0.3 写 Phase 7 未跑、attach 在独立模块。

**实际：** unique 捕获就绪只是 `/dev/fluxrs` + `steal_ready`。ringbuf 不是 epoll 源。SM-S9180 rc.6 已跑 Phase 7（§0.6.68）。leftover `flx_` 身份删除仍从 dump 证明，没有缩成名字匹配。

**处置：** README / introduction 改到 `LOCAL_OUT` `.ko` 与 `NF_ACCEPT` Direct。函数改名为 `publish_when_kmod_ready`。两个 ringbuf 刺激与 `ClearLatchOnly` 从 §26 表和 `runtime.rs` 删除；§12.6 标明 leftover。§17.0.3 就手改到 Phase 7 已跑、kmod unique、leftover 在 `leftover.rs`。Linux clippy `-D warnings` 靠删除 `clone_on_copy` 与死刺激变绿，产品路径不加 `#[allow(dead_code)]`。批 1 设备库存与批 3 热点仍缺 ADB。不实现 TCX。不回退 iptables。

### 0.6.72 rc.7 批 1：SM-S9180 热点关着时的只读库存（2026-09-19）

**原说法：** 批 1 设备库存未跑。Samsung IPA / eBPF tether offload 会让客户端包不到 `NF_INET_FORWARD` 是推理。

**实测：** SM-S9180 / 5.15.211-Qkernel / sdk 36 / Enforcing。`ip_forward=0`，`ap0`/`swlan0`/`wlan1`/`rndis0`/`usb0`/`bt-pan` 均不存在。`/sys/fs/bpf/tethering/` 在热点关闭时仍挂着 AOSP offload map 与 8 个 `schedcls` 程序（钉于 2026-09-18 14:29）。`/sys/fs/bpf` 另有 Samsung `semSmartHS` 的 `swlan` 分类器对象，当时无对应 netdev。iptables `tetherctrl_FORWARD` 本机累计 IPv4 25864 包 / 约 25 MiB，IPv6 为 0——说明这一次开机里曾经有 IPv4 共享流量走过 iptables FORWARD，不能证明现在的新客户端流仍打到 `NF_INET_FORWARD`，也不能证明 IPA 把钩子上的包抽空。`nf_conntrack` 603 行，抽样不像热点客户端。未 `dumpsys`、未关 offload、未开 SoftAP、未挂钩子。数字见 `tools/phase0/results/2026-09-19-sm-s9180-tether-forward-observe.txt`。

**处置：** 库存不是批 3 的通过/失败。第二次跑需要热点开着且有客户端流，再看下游/上行 `ip -s link` 增量与 conntrack；仍说不清才允许只计数、不 `NF_STOLEN` 的 FORWARD 探针钩子，用完即卸。不实现 TCX。不回退 iptables。

### 0.6.73 rc.7 批 1：客户端包到达 SM-S9180 的 `NF_INET_FORWARD`（2026-09-19）

**原说法：** Samsung IPA / eBPF tether offload 会让客户端包不到 `NF_INET_FORWARD`（推理）。AOSP BPF offload 只接管已建流、首包仍走 FORWARD（推理）。

**实测：** SM-S9180 热点开着，`ip_forward=1` / `ip6_forward=1`，下游 `swlan0` UP，WAN 是蜂窝（`wlan0` DOWN，`rmnet_ipa0` + `rmnet_data0`）。`/sys/fs/bpf/tethering/` 仍钉着 22 个 AOSP offload 对象。客户端（Lineage lilac，user，无 su）已关联 SoftAP。时钟原为 2024-02-18，用 `IAlarmManager.setTime` 校到 2026-09-19 CST，并打开 `auto_time`。随后 `ping -c 15 1.1.1.1` 15/15、`ping6` 8/7、`curl -I http://example.com` HTTP 200。同一窗口内主机 `tetherctrl_FORWARD` IPv4 与 ip6tables FORWARD 随 `swlan0` / `rmnet_data0` 上升（IPv4 ping 窗 +76 包，IPv6 ping 窗 ip6 +31 包，HTTP 窗 IPv4 +30 包）。swlan `/24` 在 `nf_conntrack` 里约 352 条。未关 offload、未 `dumpsys` 主机、未挂钩子。数字见 `tools/phase0/results/2026-09-19-sm-s9180-tether-forward-increment.txt`。

**处置：** 批 1 通过判据成立：客户端包到达 `NF_INET_FORWARD`。offload 钉存在但没有把包从 netfilter FORWARD 抽空。批 3 写第二只 `nf_hook_ops` 与两个 tether inbound，不写永久边界，不占「假钩子」。不需要只计数探针钩子。不为造出 FORWARD 而关 offload。不实现 TCX。不回退 iptables。

### 0.6.74 交接；rc.4–rc.6 的 `.ko` 依赖 KMI 之外的符号（2026-10-01）

**原说法：** §0.6.31、§0.6.32：模块「按 GKI 代通用」；DDK 对 android13-5.15 编出的 `.ko` 在 SM-S9180 上 `finit_module` 成功，由此把「同一 GKI 代都能加载」当作已证，C13 据此把它定为唯一数据面。

**实际：** 所有者 2026-10-01 移交项目，授权接手者全面接管并大幅修改、自由使用 adb；不 push。接手当天对照 android13-5.15 common（5.15.202）的 KMI 清单复核那个 `.ko`：55 个未定义符号里，`ip6_input`、`in6addr_loopback` 不在 GKI 构建使用的 38 份符号清单的并集（8589 个符号）里；经 `__symbol_get` 在运行期解析的六个 `nf_tproxy_*`（`get_sock_v4/v6`、`handle_time_wait4/6`、`laddr4/6`）也不在。`build.config.gki.aarch64:59` 默认 `TRIM_NONLISTED_KMI=1`，清单外的导出会被裁掉；构建所用 DDK kdir 的 `CONFIG_TRIM_UNUSED_KSYMS` 未设，所以编译和 `modpost` 都不报错。测试机跑的是第三方构建的内核（`/proc/version` 是 CI runner 构建；同机 vendor 模块带的是 `5.15.189-android13-8`），`/proc/kallsyms` 有 19102 个 `__ksymtab_` 项，是 GKI 并集的两倍多。**所以 §0.6.32 证明的是「这台没裁剪的内核能加载」，对 stock GKI 什么也没证明。** stock GKI 上未实测：没有这样的设备。数字见 `tools/phase0/results/2026-10-01-sm-s9180-route-admission.txt` 第 1 节。

同一次复核另见一处与 KMI 无关的缺陷：`fluxrs_set_uids` 先 `WRITE_ONCE(uid_n, 0)`，再 `memcpy` 覆盖 `uid_sorted`，最后写回 `uid_n`，而钩子里的 `uid_selected` 对同一张表无锁二分。每次改 UID 名单都有一段所有选中 UID 都查不中的窗口；窗口里已被偷的 TCP 流的后续包按 `NF_ACCEPT` 发往真实目的。这正是 §7.6 禁止的「流中途换路」。

**处置：** 内核模块这条路退役，不修补：补上八个符号的唯一办法是让用户换内核，那不是这个产品。C13 由 C14 取代（§0.6.75）。§0.6.31、§0.6.32 的结论作废，记录保留。不回退 TC + veth（§0.6.30 的理由仍成立），不回退 iptables。

### 0.6.75 数据面换成「准入即路由」+ `sk_lookup` 导向（C14，2026-10-01）

**原说法：** §19 拒绝过 `BPF_PROG_TYPE_SK_LOOKUP`（「netns 级 hook，会介入设备上所有入站 socket 查找」）和「SOCKMAP / `pidfd_getfd` listener handoff」（「把官方 engine 的生命周期变成 Flux 私有 ABI」），并断言「重定向到 `lo` ingress + `iif lo` 规则机制上根本不成立」。历次设计都默认捕获必须有一个在包路径上的分类器：先是 TC egress，后是 `LOCAL_OUT` 钩子。

**实际：** 这三条各自都对，但都只对它当时评估的那个用法成立。

- 那条 `lo` 的否决针对的是「把一个本应出网的包事后重定向到 `lo`」：包带着出网的 dst 进入接收路径，被按 `dst->input` 丢弃。如果**路由查找本身**就回答 `local`，包从一开始拿到的就是本机交付的 dst（`net/ipv4/route.c:2812-2830`、`:1662`），`loopback_xmit` 保留它，接收侧不再路由（`drivers/net/loopback.c:83`、`net/ipv4/ip_input.c:362`）。同一个事实，从拦路变成了铺路。
- `sk_lookup` 确实对每次监听 socket 查找都运行。风险面由程序的形状决定：判据只有「目的不是本机 ∧ 源是本机」，不属于 Flux 的流在至多两次哈希查找后放行，放行以外的判决只留给已经判定属于 Flux 的流（§7.1）。这一条由宿主上的解释器对每一类流断言。
- 被拒绝的 handoff 是「让引擎配合交出 fd」。现在引擎什么都不知道：daemon 对已经核对过身份的四个 socket 各取一个引用放进 SOCKMAP，socket 关闭时内核自己把它移出（§7.4）。

内核自己的策略路由就是那个「按谁、去哪做决定」的地方：`uidrange` + `ipproto` 规则选流，表里 `throw` 表示不归我管、`local` 表示交给本机。分类不需要 Flux 的任何代码在包的路径上。

**实测：** 证伪探针 `tools/phase0/route-admit-prove.c` 在 SM-S9180（5.15.211）上用它自己的对象（探测 UID、文档前缀、自己的表与优先级）逐条验证：规则与路由的判定、TAP 锚随 fd 生灭、loopback 交付保留原始头与整个 GSO 超帧、`sk_lookup` + SOCKMAP 选择、`TIME_WAIT` 复用、从另一进程取监听 socket、`SIGKILL` 后路由随锚消失。`ROUTE_ADMIT_OK`，零失败。探针自己的两处错误预期记在结果文件第 5 节：不带协议的 `route get` 被内核按 UDP 回答；没有监听者时 SYN 是被丢弃而不是被拒绝。每多一条规则，每次路由查找多 5.4–7.4 ns（16 到 1024 条）。结果：`tools/phase0/results/2026-10-01-sm-s9180-route-admission.txt`。

**先例检索（GOV-2.4）：** `clone/` 里没有任何项目挂 `sk_lookup` 程序；`uidrange` 规则与 `RTN_THROW` 路由只在 AOSP netd 自己的代码里出现（`clone/aosp-netd/server/RouteController.cpp`）。这个组合没有先例，风险自担，所以每条边界要么有实测，要么明确标为推理（§2.2.3、§2.4）。

**处置：** C14 取代 C13。删除 `kmod/`、`bpf/`、ioctl UAPI、leftover 身份与清理、手写 BTF、ELF 段名表，以及 `flux-core` 的 `abi`、`btf`、`gki_line`、`kmod_uapi`、`modinfo`、`parse_bounds`、`policy_epoch`；`xtask` 的 ABI 与 BTF 核对任务和 CI 的 `bpf` job 随之退役。新增 `flux-core::admission`（规划与转移）、`flux-core::bpf` 与 `flux-core::steer`（程序与宿主解释器）；`fluxd::dataplane` 是唯一写入者。构建里不再有 C；`tools/phase0/route-admit-prove.c` 是独立的探针，不参与构建。§19、§22 加了现行处置。`[capture] wifi/cellular` 的判定依据从「每个包的出接口」变为「该地址族默认网络的类别」（§2.2.3(5)），已在 `plan/rc7.md` 向所有者说明；`hotspot` 键保留、未实现、会警告。工作区版本改为 `1.0.0-rc.7`：从这个提交打出的包里没有 `.ko`，不能再叫 rc.6。不回退 iptables。

### 0.6.76 转移顺序：「先加后删」会制造第三种判决（2026-10-01）

**原说法：** D5：策略热更新「先加后减」——先写入新的选中项与新旁路，再移除旧的；窗口内新连接看到混合策略是良性的。新数据面最初的转移顺序照此写成六段：加规则 → 放 `throw` → 放 `local` → 删 `local` → 删 `throw` → 删规则。

**实际：** 性质测试 `admission::tests::no_write_ever_gives_a_flow_a_third_verdict`（2000 组随机的新旧状态，每写一步对 6 个 UID × 2 种传输 × 18 个目的地重新求值）第一次运行就失败。反例的形状：一个 UID 正在被选中，同时名单从黑名单换成白名单。规则先加，于是这个 UID 在表还是旧内容（`local default`）时就被选中，它去往白名单之外目的地的流被捕获——旧状态下它不被捕获（没选中），新状态下也不被捕获（不在白名单里）。「混合策略」不是良性的：它是新旧两份配置都没有授权的判决。反向同样成立：离开的 UID 在规则还在时看到新表。

**处置：** 转移改为三段（§10.5，`admission::transition`）：**收窄**——规则先缩到新旧都选中的 UID；**改表**——先放 `throw` 再放 `local`，先删 `local` 再删 `throw`；**放宽**——规则再扩到新的选择。离开的 UID 在表有新含义之前就不再被选中；到来的 UID 在表已经是新内容之后才被选中；留下的 UID 看每个目的地至多变一次。同一条测试现在通过；另一条（`reaching_the_plan_from_nothing_never_overshoots_it`）断言冷启动途中不会捕获到最终计划不捕获的流。D5 的「先加后减」作废，「不动 `active`、失败不回滚、幂等收敛」保留。GOV-4.2 把「改了 `transition` 而没让这条测试先红一次，等于没测」写成规则。

### 0.6.77 slot 为空时的判决：`SK_PASS` 改为 `SK_DROP`（2026-10-02）

**原说法：** 导向程序对任何流都返回 `SK_PASS`：找不到监听者时只计一次 miss，交还给内核的普通查找，理由是「这样程序不可能弄坏任何流量」。蓝图草稿据此写「被准入的流在没有监听者时被丢弃」，证据是探针里 IPv4 TCP 的 SYN 无人应答。

**实际：** 写合同时问了一句「普通查找会找到什么」。答案是任何绑在该端口、所有地址上的 socket——任何 App 都可以开一个。先写下预期「旁观者会收到这条流」再去测（GOV-2.3）：

- IPv4 TCP：**预期落空**，旁观者没有收到。原因不在程序：Flux 的 `local` 路由在自己的表里，不在内核的 `local` 表里，被捕获的目的地址不算本机地址，非透明 socket 发不出以它为源的 SYN-ACK（`net/ipv4/devinet.c:150-168`、`net/ipv4/inet_connection_sock.c:618-632`）。
- IPv4 UDP：**交付给了旁观者**（网络命名空间，6.18）：`v4: an admitted datagram was handed to a bystander`。UDP 不需要回包。
- IPv6 没有等价的源地址检查，同样只靠程序的判决。

所以「没有监听者就没有 socket」在 `SK_PASS` 下只对 IPv4 TCP 成立，而且是靠一个与程序无关的事实碰巧成立。

**处置：** S4（slot 为空）与 S5（`bpf_sk_assign` 被拒）的判决改为 `SK_DROP`；不属于 Flux 的流仍然只可能得到 `SK_PASS`，由宿主解释器在 slot 全空时对九类流断言（`only_a_flow_of_its_own_is_ever_denied_a_socket`）。多个程序并存时，`SK_DROP` 只在没有任何程序选中 socket 时生效（`include/linux/filter.h:1433-1464`）。`plane` 套件在两个地址族上各放 TCP 与 UDP 旁观者，断言它们什么也收不到；6.18 上通过。§1.5、§2.2.2、§2.4、§7 就地改写：§1.5 现在可以说「无特权的本地进程收不到被捕获的流」，此前不能。5.15 设备上尚未用这一版程序重跑（§0.6.81）。

### 0.6.78 网络切换会打断 dump；同步失败不再解除武装（2026-10-02）

**原说法：** 新数据面最初的规则：任何一次同步失败都解除武装（放掉锚），理由是「状态不明时回到 Direct 最安全」。rtnetlink dump 带 `NLM_F_DUMP_INTR` 视为失败。

**实测：** SM-S9180，蜂窝在线时打开 Wi-Fi。切换期间地址表在变，`RTM_GETADDR` 的 dump 被内核标记为中断：`network sync failed: address_dump:InvalidData (… interrupted=true …)`。daemon 随即解除武装，`status` 变 `Inactive`，三秒后的下一个事件才重新武装。也就是说每次换网，所有选中的应用都直连几秒——恰好是用户最不希望直连的时刻。

**实际：** 两个判断都错。被打断的 dump 在网络切换时是常态，不是故障，重读即可。同步失败也不意味着内核状态不明：转移的每一步之后，每条流都是「被代理」或「未被触碰」之一（§0.6.76），停在半路是安全的；主动解除武装反而把一次瞬时的 netlink 错误放大成全体直连。

**处置：** 被标记中断的 dump 重读，至多 16 次，之后才算失败。同步失败不再改变任何东西：内核保持已到达的状态，错误上报，下一个事件或重试再收敛（§8.7）。武装是唯一的例外，它全有或全无：武装那一次收敛失败就放掉锚并告知调用者。数据面事件不走 1500 ms 去抖，到达即同步（§10.4.1）。修正后在同一台设备上两个方向各切换一次：全程 `Active`，日志里没有新的 `network sync failed`，离开的 TCP 流被 `SOCK_DESTROY` 重置（`destroyed=2`、`destroyed=8`）。切换后引擎自己的上游连接要十几秒才恢复（引擎日志 `context deadline exceeded`），这是引擎的行为，与上一代数据面相同。

### 0.6.79 `main` 上的两个既有缺陷；§26 表按真实词汇重写（2026-10-02）

**原说法：** rc.6 的验收记录（§0.6.68）称宿主门禁全绿。§26 的 Planner「驱动 reactor」（§0.6.23）：`plan` 返回带身份的 Command，适配器执行。

**实测（WSL，提交 `19c526f`，未改动）：**

- `cargo test -p fluxd --test daemon_e2e` 失败于冷启动场景的断言：`daemon_e2e.rs:220:13: engine must be running`。后面的场景——包括 disable/enable——从未执行到。Linux 上的 `cargo test --workspace` 因此是红的；Windows 宿主门禁不跑这个套件，所以没人看见。
- `fluxd disable` 完成后再 `fluxd enable`：六秒后仍是 `Inactive`、`engine: not running`。Planner 的阶段停在 `Stopping` 没有回到 `Disabled`，而 `Enable` 在 `Stopping` 下是「保持」。从管理器里关掉再打开模块，代理不会回来，直到重启 daemon。

**实际：** 表与适配器之间隔着一层只有一部分被用到的词汇（`CommandId`、`Model`、`CommandKind` 的若干变体、`freezes_capture`、`needs_converge`、`fault_is_current`）。reactor 实际使用的刺激与命令比表里定义的少，多出来的是为已经删除的 TC 附着状态机与 fault ring 准备的。第二个缺陷就藏在这层间接里。

**处置：** §26 重写为一张六个阶段 × 十种刺激的表，`flux_core::runtime::step(phase, stimulus) -> Option<Step>`：每一格都写出，三个不可能出现的组合返回 `None`，适配器记录并忽略。命令只有五个：`Converge`、`Disarm`、`StopEngine`、`RestartEngine`、`Exit`。网络变化不是刺激——它只让数据面重新收敛，`Active` 不因此离开。引擎退出把 `Stopping` 带回 `Disabled`，`Enable` 从那里起步。`daemon_e2e` 的期望改到现行模型，全部场景通过；`daemon_device` 取代 Phase 3–7 的五个设备套件。两个缺陷都与被替换的数据面无关，记在这里是因为它们在同一次工作里被发现并修掉。

### 0.6.80 蓝图按新数据面重发；保真核对与一并发现的失实之处（2026-10-02）

**原说法：** 蓝图 1.0.0-rc.6 版：数据面是 `LOCAL_OUT` `.ko`，§6 是 BPF ABI，§7 是出入口算法，§8 是 veth、TC 身份与 `rp_filter`，§12 是 BPF 构建与加载器。

**处置：** 蓝图就地重写为 1.0.0-rc.7（AUTH-7.2），4519 行变为 3991 行，章节号一个没动。只描述已删除机制的章节保留编号、写明去向：§1.6.3a、§1.6.6、§3.3、§3.3.1、§6.2–§6.4、§7.2、§7.3、§7.5、§8.2、§8.4、§8.4.1、§8.5（含 §8.5.0–§8.5.4）、§8.9.1、§8.9.4、§8.9.5、§12.3、§12.5.1、§12.6。旧文本在 `git show 19c526f:docs/spec/blueprint.md`。`spec/failures.md` 重写，`spec/interaction.md` 就地改。

**保真核对（AUTH-7.3）：** `cargo xtask fidelity` 报告 114 项只在旧版出现：证据引用 34、交叉引用 25、标识符 12、常量 43。逐项按它所在的旧章节归类：

- **随章节退役，主题不复存在。** §3.3.1 的 L3 分支（`ClatCoordinator.java:471`、`clatd.c:248-270`、`tcutils.cpp:478-512`、`net/core/filter.c:2144-2165` 与 `:3729-3758`、`net/core/dev.c:4170`、`include/linux/if_arp.h:44-60`、`attach.rs:657-690`）；§8.5–§8.5.4 的 TC 身份、netd 删 `clsact`、AOSP 占用的 pref（`ClatCoordinator.java:107-109` 与 `:473-479`、`ConnectivityService.java:974` 与 `:12231-12240`、`BpfUtils.java:57-61`、`TcUtils.h:28-37`、`NetworkController.cpp:152-164`、`RouteController.cpp:1201-1229`、三处 `asteriskd_tc_netlink.c`、`bpf_util.c:411-454`，以及 `0x1` / `0x2` / `0x3` 句柄和一组行号常量）；§8.4、§8.4.1 的 `rp_filter`（`netns_utils.go:433-473`、`tproxy.sh:1414-1415`、两个示例地址）；§7.5 的 ingress 算法（`ip_input.c:538-540`、D3、Q3）；§8.9.4、§8.9.5 的 qdisc 与 filter 报文（一组 `0xffff…` 常量）；§12.3 的 BTF 魔数 `0xeb9f`；§12.5 的 TC attach；§2.4 旧版对 `LOCAL_OUT` 交付不变量的历史引用（§0.6.34–§0.6.56 中的九条）与 `4 µs`；§6.1.1 的 `bpf/flux.bpf.c:420-439`；§1.6.6 的 D23 及其两处治理引用；C13、D15、D17。
- **章节还在，所支撑的事实没了。** §10.4.1 的「每次 TC 操作前重新解析 `if_nametoindex`」（`asteriskd_runtime.c:3806`、`:3818`）：Flux 不再按名字操作任何接口。§12.7 的七行加载器加固（ELF 完整性门、重定位、`GET_FD_BY_ID` 后复核 id、截断的枚举、名字前缀过滤、pin、`tc_checksum_flags.h`）：没有 ELF、没有按 id 取对象、没有枚举、没有 pin；留下的七行是仍然适用的。§9.2 的 `bpf_sk_assign` 拒绝 `SO_REUSEPORT`（`net/core/filter.c:7167-7186`）：那是 TC helper 的限制，查找 helper 没有，§9.2 写明了为什么不再是约束。§9.0.1 的 ABI 魔数 `0xF10C0903`；§1.6.3 的 `uid_policy` 预分配 `256 KB`；§7.5.0 引用的旧程序 verifier 日志（`limit 1000000`）；§8.3 旧规则与路由的三个常量；§3.4、§3.8 里的 TC 句柄；§9.1 的 RFC 2544——顺手纠正：监听地址所在的文档段是 `198.51.100.0/24`（RFC 5737），旧文写的是 D21 之前的段。
- **写法变了，值没变。** `65536` 现在写作 `65 536`。
- **结论反转，正文里说明了。** §1.6.4：旧文要求本机地址按标志过滤（不收 `tentative`、`dadfailed`），那是给「旁路集」定的规则。现在这张表回答的问题是「这是不是本机的地址」，漏掉一个地址才是不安全的方向，所以原样收下内核报告的全部地址。已知代价：DAD 失败的地址仍在表里，选中应用去往真正持有该地址的那台主机的流会被放行给普通查找而不是交给引擎，随后被拒绝。未实测。

没有一项是不小心丢的。

**重写时发现的失实之处**，逐一按「错的是代码还是合同」处置：

- 合同要求而代码没做：§3.9 的网络命名空间身份检查（已实现，`netns_mismatch`）；`fluxd reload` 在停用时「重新校验并报告」，实际丢弃了结果（现在返回 `check` 的报告）。
- 代码与合同措辞不一：`module.prop` 的四条状态文案与 §27.1.3 逐字不同（代码改到与合同一致）。
- 合同自己的错：§10.3 的请求语法漏了 `subscribe`；§29.6.1 引用「§8.3 拒绝过」，实际在 §2.2.3(3)。
- 代码里的引用指向不存在或已退役的章节：`§1.5.3`（应为 §1.6.3）、三处 `§27.6`（诊断包是 §27.4）、四处 `§8.5`（dump 完整性现在是 §8.9.8）、`§7.2`、`§7.4`、`§9.2` 各一处。已全部改到现行章节。
- 回归：删掉网络刺激之后，一次失败的导向程序加载不再随网络事件重试（已修：数据面有错时，rtnetlink 事件会排一次策略重试）。
- 此前任何版本都没写的边界：发往保留地址的 DNS 不被捕获（§1.3.3 ④）。它不是新数据面带来的，是「保留目的永不捕获」一直以来的推论。
- 用户文档里的一句旧话：「系统流量统计会翻倍」。那是 TC 数据面的性质（应用那一段也在物理接口上被计数）。现在应用那一段在 loopback 上，物理接口上只有引擎的 root socket，所以被代理的流量记在系统头上而不在应用头上（§2.2.3(4)，推理，未实测）。README 与指南已改。

### 0.6.81 新数据面的设备回归：测了什么，是哪一版（2026-10-02）

**原说法：** 设备套件通过，即视为这个数据面在 5.15 上成立。

**实测（SM-S9180 / 5.15.211 / KernelSU，构建 A——判决还是 `SK_PASS` 的那一版）：** `plane` 套件 `PLANE_OK`：双栈 TCP 与 UDP 被捕获，源地址与原目的不变；名单内的目的、别的 UID、uid 0 都不被触碰；本机地址上的服务照常可达；选中项增减、黑白名单互换；解除与重新武装；引擎被杀后被准入的流不再到达引擎；武装中的 daemon 被 `SIGKILL` 后锚与捕获路由消失、四条规则留下、探测 UID 直连。`daemon_device` 用官方 sing-box：`DAEMON_DEVICE_OK`——引擎按包名归属了流（即它看到的源是应用自己的地址），reload 之后旧流不再传数据，引擎被杀后捕获撤回、世代恢复，退出后无残留。新 `fluxd` 随后作为日用数据面启动：18 个选中 UID，每个地址族 30 条规则，表里是保留前缀的 `throw` 与一条 `local default`；选中 UID 的 HTTPS 经代理返回 204，同一 UID 的 ICMP 直连；`fluxd stop` 之后规则 0、路由 0、锚不存在。空闲 60 秒：没有 rtnetlink 事件，reactor 的 CPU 时间没有前进一个 tick。上下文切换次数只读了一次，没有取差值，所以**不能**据此说「零唤醒」。

**实测（网络命名空间，6.18，构建 B——提交的这一版）：** `PLANE_OK`，含 §0.6.77 的旁观者断言。一万条前缀的名单：加载约 180 ms，撤销约 170 ms；名单在时，每次收敛重读一遍表约 30 ms。这个场景还找出一个缺陷：事件 socket 每次只读 64 条就返回，加载与撤销产生的两万条回声要分很多次读完，每一次都触发一次收敛。改为一次读空且不解析消息之后，一次收敛了结；套件对此有断言。

**没有测到的：** 构建 B 没有上过设备——它准备好时手机已经断开。所以 5.15 的 verifier 是否接受改了判决的程序、旁观者断言、大名单在手机上的耗时，都还没有设备结果。两版程序的差别是两条退出路径上放进 R0 的常量，这是「预期能过」的理由，不是证据（§7.5.1 第 9 条）。stock GKI、Magisk、APatch、CLAT 网络同样未测。原始记录：`tools/phase0/results/2026-10-02-sm-s9180-route-admission-product.txt`，其中标明了每一节对应哪一版构建。

**处置：** 设备重跑列为 rc.7 剩余工作的第一项（`plan/rc7.md` 第 3 节），在它通过之前 §20 不签。手机上目前运行的是构建 A 的 `fluxd`；模块目录里还留着 rc.6 的 `kmod/` 与 `module.prop`，如何重装等所有者决定（GOV-1.2）。

### 0.6.82 提交版上机：5.15 接受新程序；空闲并非零唤醒（2026-10-02）

**原说法：** §0.6.81：提交版（判决 `SK_DROP`、大名单场景、事件一次排空）没有上过设备，「预期能过」不是证据。蓝图 §14.2 写「空闲时没有任何周期性动作」。§2.2.3(4) 的流量记账、§1.3.3 ④ 的私网解析器边界都标着推理。§11.3 规定 inotify 监视 `packages.list` 的**父目录**，理由是文件被原子替换、只看 inode 会跟丢。

**实测（SM-S9180 / 5.15.211 / KernelSU 3.3.0，构建 `fc0fde6a04d6`，官方 sing-box 1.14.1）：**

- `device-suites.sh`：`DEVICE_SUITES_OK`。5.15 的 verifier 接受了判决为 `SK_DROP` 的程序；引擎死后，绑在目的端口上的 TCP 与 UDP 旁观者在两个地址族上都收不到任何东西；一万条前缀加载 622 ms、撤销 543 ms、名单在时每次收敛重读 21 ms；两万条回声一次排空。
- 把这一版换成手机上的日用 daemon 之后，走真实的模块开关：`disable` 后带标记的规则与路由为零、锚不存在、`sk_lookup` link 为零、引擎已退出；`enable` 在一秒内回到 `Active`（新的世代），对象全部回来。`main` 上这一步是坏的（§0.6.79）。`fluxd check` 以 root 通过。
- 换网两个方向：全程 `Active`，`network sync failed` 为零。
- **流量记账**（netd 自己的 BPF 记账表，40 万字节的代理下载，两轮）：（应用 UID，`lo`）接收约 40.9 万字节，（uid 0，上行口）接收约 42.6–43.7 万字节，（应用 UID，上行口）这一行根本不存在。不带接口维度的那张表（`TrafficStats` 读它）把 loopback 那一段记在应用头上。
- **私网解析器**：蜂窝的解析器是公网地址，选中 UID 的解析拿到 fakeip；那个 Wi-Fi 的解析器是私网地址，同一个 UID 的解析拿到真实地址，UDP 导向计数不动，而它的 TCP 连接照常被导向。
- **空闲**：60 秒 reactor 自愿上下文切换 +2，120 秒 +4，期间没有 rtnetlink 事件、没有日志、CPU 时间不增加。用 `inotifyd` 以 daemon 自己的掩码监视 `/data/system` 再测 120 秒：10 个文件事件（`screen_on_time`、`notification_policy.xml`、一个三星的电池数据库），没有一个是 `packages.list`，reactor 被调度 8 次。

**实际：** 前四项把推理变成了实测，结论不变。最后一项推翻了「空闲零唤醒」：唤醒不是 Flux 的周期动作，是别人往 Flux 监视的目录里写文件。`/data/system` 是 Android 自己最忙的目录之一，监视它等于订阅了系统的全部琐事。§11.3 的理由也只对了一半：被替换的 inode 并不会「跟丢」——改名覆盖会让它的链接数变化（`IN_ATTRIB`），随后被删除（`IN_DELETE_SELF`），这两个事件正好就是「它被替换了」。

**处置：** `packages.list` 改为监视文件本身：这个 inode 上的任何事件都先在路径上重新挂监视，再让调用方重读文件，所以夹在中间的又一次替换归新的监视报告；只有文件不存在时才退回监视父目录，等它出现。已被换掉的监视描述符上迟到的事件一律忽略，不再触发重建。四条测试在真实文件系统上断言：邻居文件的写入不会让 inotify fd 可读；按 Android 的方式连续替换三次，每次都被发现且监视跟到新文件；原地改写同样被发现；文件消失后退回父目录、再出现时切回。§11.3、§25 就地改写。§2.2.3(4)、§1.3.3 ④、§1.6.1、§2.2.2、§8.7 的证据标签改为实测。修正后的空闲数字见 §0.6.83。原始记录：`tools/phase0/results/2026-10-02-sm-s9180-route-admission-committed.txt`。

### 0.6.83 空闲零唤醒：修正之后的设备数字（2026-10-02）

**原说法：** §0.6.82：`packages.list` 改为监视文件本身之后，空闲时不应再被 `/data/system` 里别的文件吵醒；尚无设备数字。

**实测（SM-S9180 / 5.15.211，构建 `bf9d32410f6e`，作为日用 daemon，18 个选中 UID，蜂窝）：** `device-suites.sh` 再次 `DEVICE_SUITES_OK`。daemon 的 inotify 实例只挂着三个 inode：`packages.list` 本身、`config/`、模块目录；`/data/system` 不在其中（`/proc/<pid>/fdinfo`）。120 秒：`/data/system` 里有 20 个符合旧掩码的文件事件，reactor 自愿上下文切换 +0。300 秒：自愿 +0、非自愿 +0、CPU 时间一个 tick 都没动、rtnetlink 事件 0、日志 0 行。同一台机器的 f2fs 上，把一个文件改名覆盖到被监视的文件上，被替换的 inode 报告 `IN_ATTRIB` 与 `IN_IGNORED`。

**没有测到的：** 真实的 `packages.list` 被 Android 替换的那一刻——没有为此在所有者的手机上装卸应用。替换路径由宿主上真实文件系统的测试覆盖（§0.6.82）。

**处置：** §14.2 的空闲结论改为这次的实测值：五分钟内 reactor 一次都没有被调度。顺带修掉回归脚本的一处疏漏：从 Windows `adb push` 的文件不带可执行位，文档里的步骤照做会被脚本以「missing」拒绝；`device-suites.sh` 现在自己 `chmod`。提交版现为那台手机的日用 daemon；模块目录里 rc.6 的 `kmod/` 与 `module.prop` 仍在，是否重装成干净的包由所有者决定（GOV-1.2）。

### 0.6.84 「失败即直连」被推翻：策略生效期间，要么代理，要么不通（C15，2026-10-02）

**原说法：** 历版蓝图 §2.2（上一版标题 "Failure is admission-bounded, not fail-open"）：没有捕获路由回答时一律 Direct；引擎退出、换代、配置被引擎拒绝、daemon 被杀，选中应用的新连接都直连。§8.8：被杀的 daemon 留下的规则与 `throw` 路由「什么也不捕获，新流 Direct」。§0.6.78：「武装是唯一的例外，它全有或全无：武装那一次收敛失败就放掉锚」。`plan/rc7.md` 3.2 把「换代窗口里新连接走哪」列为待所有者决定。

**所有者的决定（2026-10-02）：** 「我倾向于"遵守配置文件"，例如流量应该走代理，那么无论如何都不能让他直连，哪怕中断。」

**实际：** 这不是在原合同上加一个「kill switch」选项，是原合同保证错了东西。用户勾选一个应用，说的是它的流量要走代理；因为引擎死了、配置在切换、daemon 被杀而把这些流量送去真实目的地，恰好做了用户唯一明确不要的事，而且发生在用户最不可能察觉的时刻。直连应当只有两个来源：配置自己说直连，或者根本没有一份可遵守的有效配置。

机制只多一样东西。每个被配置送往代理的目的之下，除了 metric 1 的 `local … dev flux0`，再放一条 metric 2 的 `unreachable`（地板）。它不挂在任何设备上，也没有源地址，所以除了 Flux 自己的写入，没有什么能把它带走：锚消失时内核连带删掉的只有 `local`，地板随即作答。其余都是把已有的东西摆对位置：

- 策略自第一份有效配置起「生效」，直到开关关闭、`stop` 或 `[ssid]` 暂停；只有这三件事撤回它（`runtime::step` 里 `Withdraw` 只出现在这三种刺激的格子里，宿主测试对整张表断言）。
- 武装（先挂导向程序，再开锚）是「让策略生效」的一步，与引擎无关。引擎退出、换代、候选失败都不碰内核里的任何对象；监听 socket 自己离开 slot，被准入的流得到 `SK_DROP`（§0.6.77）。
- `enforce` 的每一步不管前一步成败都要尝试：导向程序加载不了、锚开不了、事实读不到，丢掉的只是它们本来能支撑的捕获路由，地板照写。被内核拒绝的捕获路由不让后面的写入停下。

**先红后绿（GOV-4.2）。** 地板让转移顺序多了两段，两种「看起来对」的排法都被性质测试打回：

- 把地板当成另一条收窄的路由、和 `throw` 一样排在 `local` 之前：`no_write_ever_gives_a_flow_a_third_outcome` 失败。反例：`(10004, tcp, 203.0.113.12)` 新旧两边都是 Captured，却在 `PutRoute 203.0.113.12/30 metric 2 unreachable` 之后、对应的 `local` 写入之前是 Blocked。
- 删除时先删 `local` 再删地板：同一条测试失败，一个从「代理」变成「直连」的目的在两次删除之间被地板拒绝。

现行顺序：规则收窄 → 放 `throw` → 放 `local` → 放地板 → 删地板 → 删 `local` → 删 `throw` → 规则放宽。同一个前缀上 `throw` 与 `local` 同为 metric 1，一次写入原子替换，所以一个目的在「代理」与「直连」之间只变一次。新增的性质测试 `what_both_states_send_to_the_proxy_never_goes_direct_in_between` 断言新旧两边都送往代理的流中途从不直连。

**实测（网络命名空间，6.18，`tools/phase0/netns/floor.sh` 与 `plane` 套件）：**

- 一张表里 metric 1 的 `local default dev <TAP>` 加 metric 2 的 `unreachable default`：设备在时选中 UID 的连接被本机交付；删掉设备后 `local` 消失、地板留下，连接立刻被拒（`EHOSTUNREACH`，两个地址族），被 `throw` 的目的与别的 UID 照常出网；再删掉地板才回到出网。
- `plane`：策略先于任何引擎生效时选中 UID 的流被留在本机；引擎被杀后同样被留住，绑在目的端口上的旁观者什么也收不到，内核里的规则、路由、锚与引擎死前逐条相同；此时发起的 IPv4 连接由下一代引擎接住；锚被外部删除后在下一次事件里重开，捕获路由挂回新设备；daemon 被 `SIGKILL` 后选中 UID 的 TCP 与 UDP 两个地址族都是「无路由」，名单直连的目的与别的 UID 直连；`dataplane::sweep()` 之后什么也不剩。

**没有测到的：** 这一版没有上过设备。5.15 上 `RTN_UNREACHABLE` 与 metric 的行为、带端口选择器的规则、`daemon_device` 里「引擎被杀期间每个探测包都计为 miss、期间发起的连接由下一代接住」的断言，都还没有设备结果。`device-measure.sh` 为此加了 `hold` 与 `orphan` 两个子命令，尚未运行。

**处置：** C15 登记为现行（`rejected-and-deferred.md` §21）。代码：`admission` 增加 `Verdict::Unreachable`、metric 与三种结局（Direct / Captured / Blocked）；`dataplane::Manager` 的对外操作收成 `enforce` 与 `withdraw` 两个；`runtime` 的 `Disarm` 改名 `Withdraw`，引擎退出不再带它；`status` 新增 `traffic` 字段（`proxied` / `held` / `direct`），失败时 `module.prop` 的状态行以「选中的应用已断网」结尾；没有 daemon 可问时 `fluxd stop` 与 `fluxd disable` 自己清掉带标记的规则与路由，安装器同样；监督进程不碰内核状态，这一点没有变。蓝图 §1.2、§2.2、§2.2.1、§2.2.2、§3.8、§8.3、§8.7、§8.8、§9.4、§10.5、§10.6、§25、§26 与 `spec/failures.md`、`spec/interaction.md` 就地改写。§0.6.78 里「武装全有或全无」一句作废，其余保留。

这个决定带来三个后果，都是合同的一部分而不是缺陷，写在这里是因为它们会被用户遇到：出厂 `[apps]` 是空的黑名单，也就是选中全部应用，所以启用时没有可用节点等于全机断网，直到配置修好或关掉开关（`interaction.md` §27.5 把「先填节点、再开开关」写成了步骤）；页面大小不受支持的设备上引擎起不来，选中的应用被留住而不是直连；冷启动时 `flux.toml` 本身无效则没有策略可生效，仍然直连——没有「上一次有效的配置」这回事，daemon 不落盘任何策略。

### 0.6.85 更正：源地址消失时，内核并不删除捕获路由（2026-10-02）

**原说法：** 蓝图 §8.3（`fc0fde6` 版）："When the address later goes, IPv4 removes the route and IPv6 clears its source"；§8.9.2："the kernel removes capture routes by itself when their device or their source address disappears"。`plane` 套件据此在清空上行地址之后期望「无路由」。

**实测（网络命名空间，6.18）：** `ip -4 addr flush` 之后，表 20260 里的 `local default dev flux0 src <旧地址>` 还在；选中 UID 的连接失败于 `ENETUNREACH`，不是 `EHOSTUNREACH`。套件第一次按「无路由」断言时就红在这里。

**实际：** 对照 5.15 源码。IPv4 删除地址时清理以它为首选源的路由，走的是 `fib_sync_down_addr`，它只把 `fib_tb_id` 等于 main 表（或该设备所属 l3mdev 表）的路由标记为失效（`net/ipv4/fib_semantics.c:1893-1915`）；Flux 自己表里的路由不受影响。IPv6 在 5.15 上只清同一设备上路由的首选源（`net/ipv6/route.c:4604-4620`），捕获路由挂在锚上，不在此列。流之所以没有出去，是因为内核拒绝以一个已不属于本机的地址为源发包（`net/ipv4/route.c:2729-2733`）。设备消失时路由随之消失那一半是对的，§0.6.75 的探针测过。

**处置：** 结论「地址消失后、下一次收敛之前，选中的流出不去」不变，理由换成对的那个。蓝图 §2.2.2、§8.3、§8.7、§8.9.2 就地更正；`plane` 的断言改为「被留住」并保留这个场景。地板对这种情况不起作用也不需要起作用：捕获路由还在，查找到不了 metric 2。

### 0.6.86 保留集收窄；私网地址段成为配置；名字查询按端口进引擎（C16，2026-10-02）

**原说法：** 保留集内建 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` 与 `fc00::/7`，「保留目的永不捕获」。§1.3.3 ④ 据此公布边界：解析器在私网地址上的网络，系统解析器的明文查询直连（§0.6.82 在设备上测到：同一个选中 UID 在蜂窝上拿到 fakeip，在路由器当解析器的 Wi-Fi 上拿到真实地址）。`rejected-and-deferred.md` §19 否决过「特判 `dport == 53`」，理由之一是它会覆盖用户显式 bypass。`plan/rc7.md` 3.2 把私网解析器的 DNS 列为待所有者决定。

**所有者的决定（2026-10-02）：** 「我倾向于 flux 能够掌控所有流量，通过规则对流量进行分流，也就是所有流量先进 flux 再用规则分流走下一步。」

**实际：** 这句话里有两件事，要分开回答。

*目的地。* 保留集原先混着两类东西：交不到代理手里的目的（本机、环回、链路本地、组播、广播、监听地址），和「通常不想代理」的目的（私网）。前一类是机制的边界，后一类是策略，策略不该内建。保留集收窄为前一类；私网四段成为 `flux_core::cidr::PRIVATE_PREFIXES`，由 `[cidr]` 决定去留。

出厂配置仍把这四段列为直连，原因是一条实测出来的副作用：选中 UID 接受入站连接之后，回包按目的地址判，对端地址不被 `throw` 时回包被本机交付，连接建立不起来（`tools/phase0/netns/inbound.sh` 第 0–2 步）。把私网默认送进引擎，等于默认让局域网设备连不进选中的应用。Android 为自己的 VPN 解决这个问题用的是 fwmark 里的 protect 位，实验第 3 步证实可行，没有采用，评估全文在 `rejected-and-deferred.md` §22.2.3。另一条代价与 C15 相乘：被送进引擎的目的在没有引擎时被留住，哪怕引擎对它的规则本来是直连（蓝图 §2.2.3 第 11 条）。所以字面意义上的「全部先进引擎」是一个删掉四行配置就能得到的选择，不是出厂默认；这个默认值是否要改，由所有者定（GOV-1.2）。

*名字。* 私网成为配置之后，原先的边界 ④ 就不再是机制的必然，而变成了「名单管不管名字查询」的选择。让它管，结果是解析器恰好在哪决定域名规则生不生效，这正是所有者说的问题一。选中 UID 发往 53 端口的 TCP 与 UDP 现在由优先级 8999 的一组规则送进表 20261，那张表只有保留前缀的 `throw` 与每个地址族一条默认的 `local` 加地板，没有用户名单。判据是同一个 UID，不是全设备劫持；导向程序仍然不看端口。§19 那一行的处置已补。

**实测（网络命名空间，6.18，`plane`）：** 选中 UID 发往名单直连前缀内某地址 53 端口的 UDP 与 TCP 被引擎收到，同一地址的 443 端口直连，另一个 UID 的同一查询直连；daemon 被杀后那条名字查询是「无路由」。规则数：每段 UID 每个地址族 4 条（两种传输 × 两个问题），1024 个互不相邻的 UID 是每族 4096 条。

**没有测到的：** 设备上经系统解析器（netd `fchown` 过的 socket）的名字查询是否同样被 8999 的规则选中——规则比较的是同一个 `flowi_uid`，预期成立，未测。5.15 对 `FRA_DPORT_RANGE` 的支持来自源码（4.17 引入），未在设备上验证。

**处置：** C16 登记为现行。`flux.toml` 出厂 `[cidr]` 列出四个私网段，注释写明删掉它们的代价；已有安装的 `flux.toml` 没有这四行，升级后私网目的会进引擎，安装器不改用户文件（蓝图 §11.2.3），发行说明须写明。`fluxd check` 与 `status` 新增警告 `private_follows_final`：私网不在直连名单里、模板又没有 `ip_is_private` 规则时，局域网流量会跟着 `route.final` 走。fakeip 交叉校验的范围随之说清：与保留集或与名单直连的前缀相交都拒绝（代码历来如此，`failures.md` 那一行此前只写了保留集）；打包时的模板检查同样对着保留集加四个私网段，因为那是出厂配置。蓝图 §1.2、§1.3.1、§1.3.3、§8.3、§9.0.1、§11.2.3 就地改写。

### 0.6.87 热点：两条推理证实，IPv6 一半读源码后判为走不通；本轮不实现（2026-10-02）

**原说法：** `plan/rc7.md` 3.1 的三条推理全部标着「未测」：输入路径上的 `local` 路由能把转发包变成本机交付；程序能认出「来自下游」；引擎的回包能回到客户端。同节还有一句：流被接管之后在本机终结，tether offload 无从接管。

**实测（网络命名空间，6.18，`tools/phase0/netns/floor.sh` B 段）：** `iif <下游接口>` 的规则指向一张 `local default` 加地板的表：邻居要求转发的 TCP 连接被本机的透明监听 socket 接住，监听方看到的对端是邻居的地址、本地地址是原目的，应答回到邻居，两个地址族都成立；设备消失后只剩地板，邻居立刻被拒。邻居连本机自己的地址不受影响。第一、三条推理在没有 offload 的环境里成立。

**读源码（`clone/aosp-Connectivity/bpf/progs/offload.c:64-247`）：** IPv6 的 tether offload 程序挂在下游接口的 TC ingress，在任何路由查找之前运行。它对带 SYN、FIN、RST 的 TCP 包放手（`:119`），其余——已建立连接的 TCP 段与全部 UDP——只要源、目的都是全球单播且 `tether_upstream6_map` 里有这个下游的条目，就直接 `bpf_redirect` 到上行接口（`:246`）。那张表的键是（入接口，源 /64，目的 MAC），没有按目的或按流的例外。所以 IPv6 上规则只看得到握手包：SYN 被本机交付、引擎应答，客户端随后的 ACK 与数据被 offload 送去真实目的地，那边不认识这条连接。「接管之后 offload 无从接管」对 IPv6 是错的。IPv4 的 offload 表按连接跟踪里已建立的转发流逐条下发，被本机终结的流不会出现在其中，这一句对 IPv4 仍是推理。

另两条事实：netd 的共享规则在优先级 21000（`RouteController.h:52`），Flux 的规则在它之前；客户端的 DNS 发往手机自己的下游地址，由 dnsmasq 以 `AID_DNS_TETHER`（1052）代为上行（`TetherController.cpp:81`），所以客户端的名字查询是本机 UID 1052 的出向流，现有的名字查询规则加一个 UID 就能覆盖。

**处置：** 所有者 2026-10-02 说热点「可以考虑在这一次任务中加上」；本轮没有加。理由：IPv6 这一半在不改动 Android 的 offload 表的前提下走不通，那张表属于 Tethering 模块，`plan/rc7.md` 第 1 节有「不为了造出 FORWARD 而关掉 tether offload」的所有者决定；只做 IPv4 的热点是一个需要所有者拍板的产品形状（客户端的 IPv6 流量直连，等于双栈客户端大半不走代理）；而且任何一半都必须有一台接入热点的客户端设备才能验证，本轮手机不在线。`plan/rc7.md` 3.1 按这次的结果重写，列出待决定的问题。`hotspot` 键的现状不变：接受、无效果、会警告。


### 0.6.88 2026-12-15 终极技术架构多代理对抗审视与 B1+ 方案定稿（C17）

**背景与方法。** 依据 `docs/philosophy.md` 与外部工程基准（同等证据门槛、零沉没成本豁免、区分事实/推论/建议、显式重评触发器、独立只读评审），组织多代理团队围绕「2026 年底 Android 5.15–6.18 透明分应用代理的最优最小技术主干」开展全栈调研、上游源码核对与 WSL2 6.18.58.1 实测。

**关键事实核对（均来自一手工件与实测）：**

1. **上游内核与平台（2026-12）：** 核对 AOSP Stock GKI `android13-5.15`、`android14-6.1`、`android15-6.6`、`android16-6.12`、`android17-6.18` 五代 `gki_defconfig`：`CONFIG_BPF_SYSCALL=y`、`CONFIG_IP_MULTIPLE_TABLES=y`、`CONFIG_IPV6_MULTIPLE_TABLES=y`、`CONFIG_TUN=y`、`CONFIG_INET_UDP_DIAG=y`、`CONFIG_INET_DIAG_DESTROY=y` 全线开启；`CONFIG_NF_TABLES`、`CONFIG_NFT_TPROXY`、`CONFIG_NETFILTER_XT_MATCH_ADDRTYPE` 五代全线关闭。`BPF_PROG_TYPE_NETFILTER`（6.18）不支持 `sk_assign` 与 socket UID helper。
2. **数据面实测对比（WSL2 6.18.58.1 独立网络命名空间）：**
   - **B1（现行 RouteAdmit `8999/9000` + TAP `flux0` 默认 MTU `1500` + `sk_lookup` + `SOCKMAP`/`pidfd_getfd`）**：TCP 吞吐 `9,092 MiB/s`（CPU `103.9 ms`，64 KiB GSO v4/v6，与裸 `127.0.0.1` 的 `8,922 MiB/s` 持平）；分片 UDP4 与 UDP6 100% 在本机交付前由内核重组并完整投递至 `sk_lookup`（将 §2.4 从推理升格为 netns 实测）；`SIOCSIFMTU=65536` 在 TAP 上被内核拒为 `EINVAL`（上限 `65521`），且默认 MTU `1500` 下 IPv6 已自动取 `lo` 的 `65536`。
   - **B2（RouteAdmit + `iptables mangle PREROUTING -i lo TPROXY`）**：吞吐持平（`9,175 MiB/s`），但 `SIGKILL` 后若本机新增 IP，残留 `FLUX_LO` 规则会静默黑洞**未选中**应用的本机连接；且与 `netd` 竞争 `*mangle` 整表锁，在 `27Q2` 亦无免疫。否决。
   - **B3（TUN）**：进入 gVisor 之前已慢 `2.4x–9.2x`，且在现行 AOSP `netd.c:891-948`（`ingress_should_discard` 等仅豁免 `lo`）上直接断裂。否决。
   - **B4（veth + iif + `sk_lookup`）**：在 `all.rp_filter=1` 时失效，且 `27Q2` 下 `uid 0` 回包同样受限。否决。
   - **数据规则降级至优先级 `17500`**：Chrome/Cronet 与 WebRTC 调用 `android_setsocknetwork()`（命中 `16000` 显式网络规则），会 100% 漏走代理。否决，优先级锁定 `8999/9000`。
   - **未特权 `SO_BINDTODEVICE`（Linux 5.7+ commit `c427bfec18f2`）**：netns 6.18 实测证实普通 UID 绑定 `oif` 后绕过不带 `oif` 的路由表或直接走指定接口，记录为诚实公开边界。
3. **2027 显式重评触发器（Android 18 / `27Q2`）：** `android17-qpr2-release/bpf/progs/netd.c:642-653, 806-807, 1023-1028` 已合入 `loopback_permission_enabled_map[0]` 门控（现行 Android 16 设备 SM-S9180 上为 `false`）；一旦未来系统开启，目标 SDK `27Q2+` 且无 `USE_LOOPBACK_INTERFACE` 权限的应用与跨用户 `lo` 流量将被拦截，影响**全部**基于 `lo` 的 Android TProxy 方案；跨 netns `SOCKMAP` 逃生舱在实测中亦被证伪（SYN-ACK 属于子 netns 的 ehash）。列为明确外部重评触发器。
4. **SM-S9180 只读核实与上游 `sing-box 1.14.9`：** 手机存在多用户 `0` 与 `95`（Samsung Dual Messenger，`/data/user_de/` 可直接枚举，旧版仅扫描用户 0 漏掉了用户 95）；`com.google.android.captiveportallogin` UID 为 `10178`（落入 `[10000, 19999]`）；官方 `sing-box 1.14.9`（2026-12-11）仍为 `p_align = 0x1000`（4 个 `PT_LOAD` 中 3 个不满足 16 KiB 同余），而 `"type": "block"` 仍受支持且未废弃。
5. **工程加固发现：** ① `pidfd_getfd(self)` 在 `kernel/ptrace.c` 会对同线程组短路跳过 LSM，隔离探针必须使用 `fork()` 跨进程 `pidfd_getfd` + `unshare(CLONE_NEWNET)`；② `self_addr` 同步必须采用「先加新地址 → reconcile → 后删旧地址」三步避免换网窗口误放；③ 蓝图 §1.3.5 残留与 C16 矛盾的旧段落、reactor 存在 `Command::RestartEngine` 遗漏与 `(Paused, EngineExited)` 误重启。

**处置（C17，所有者 2026-12-15 批准 1A–6A 全部决定并授权执行）：** 冻结 **B1+（加固路由准入）** 为唯一技术主干，全面落地六项产品决定（1A 能力/引导门控 + 严格启动/运行期 C15、2A 默认排除两个认证门户包 + 黑/白名单缺失包非对称语义、3A 保持出厂 `[cidr]` 四段私网直连、4A 合并 `advanced.toml` 入 `flux.toml` + 裸包名跨全部活跃用户范围减法、5A 永久移除 `[capture] hotspot`、6A `flux_core::elf` 动态 ELF 页对齐与同余校验 + 保持官方未修改引擎）及六项架构加固（三步 `self_addr`、跨进程隔离探针、`reactor.rs` 按职责拆出 `epoll.rs`/`ssid.rs`、空地区组修剪或回落内部 `block` 绝不 `DIRECT`、官方上游 SagerNet `.srs` 规则集）。记录见 `rejected-and-deferred.md` C17。


### 0.6.89 2026-12-16 SM-S9180（5.15.211）B1+ / C15 / C16 / C17 真机回归与在线升级实证

**范围与构建。** 在 SM-S9180（Android 16 / SDK 36 / `5.15.211-Qkernel` / SELinux Enforcing `u:r:ksu:s0` / KernelSU 3.3.2 lkm / 官方未修改 `sing-box 1.14.1`）上完成 `tools/phase0/device-suites.sh`（commit `0aa6f3a91883`）与真实生产升级 + `device-measure.sh`（commit `41e3aff9f632`）。脱敏原始记录：`tools/phase0/results/2026-12-16-sm-s9180-b1plus-c17.txt`。

**实测结果：**

1. **`device-suites.sh` 一次通过 `DEVICE_SUITES_OK`：**
   - 隔离能力探针（线程 `unshare(CLONE_NEWNET)` + `/proc/thread-self/ns/net` + 双栈 FIB/规则 + 异步信号安全 `fork()` 跨进程 `pidfd_getfd`）在 5.15.211 + SELinux Enforcing 下通过且不污染 `init_net`。
   - **C15 首次在 5.15 真机闭合：** 武装先于引擎阶段双栈 `held`；引擎被替换/强杀期间 `SK_DROP` 隔离旁观者且在途 TCP 连接由下一代接住；`fluxd` 被 `SIGKILL` 后 `RTN_UNREACHABLE` 地板在双栈 TCP/UDP 及 `:53` 全部返回 `no route`，直连 CIDR 与未选 UID 保持直连，`sweep` 清理干净。
   - **C16 `FRA_DPORT_RANGE = 53` 首次在 5.15 真机闭合：** 发往直连前缀的 UDP/TCP `:53` 被表 `20261` 捕获，同前缀 `:443` 与未选 UID 的 `:53` 均直连。
   - `10,000` 前缀加载 `452 ms`、复检 `30 ms`、卸载 `362 ms`；`daemon_device` 真实引擎按包名归属、热切换断流重置、`SIGKILL` 持闭与退避自愈全部通过。
2. **生产机 `fluxd install` 无感升级与意外收获：**
   - 从 `bf9d32410f6e` 升级至 `41e3aff9f632`：`install` 停旧 daemon（内核零残留）、将实机 `config/advanced.toml`（78 字节）折叠入 `config/flux.toml`、原字节备份至 `run/migrations/advanced.toml.original` 并退役 `advanced.toml`，重启 1 秒进入 `Active` / `traffic: proxied`，`fluxd check` 以 root 返回 `check: ok`。
   - **多用户自动补漏：** 发现 `/data/user_de` 存在用户 `0` 与 `95`（三星应用分身），白名单覆盖从旧版 18 个 UID 自动扩展为 **36 个 UID（30 ranges，含 64 条用户 95 规则）**。
   - **空地区组防漏实效：** 生产订阅恰巧不含 `SG` 节点，新逻辑当场发出 `region_empty:SG` 告警并从父选择器修剪，消除了此前静默回落 `DIRECT` 的隐患。
3. **`device-measure.sh` 与真实路由器 DNS 观测：**
   - `switch`：120/120 规则与 13/2/2（v4）、10/2/2（v6）路由在 `disable` 后全部清零，`enable` 后 0 秒恢复 `Active`。
   - `hold`：强杀 `sing-box` 期间内核对象零变动，状态保持 `traffic: held`（`engine_exited:signal=9`），1000 ms 内自动恢复 `Active`（gen 3）。
   - `orphan`：强杀 reactor 后实证保留 120/120 规则与每族 2 条 `unreachable` 地板（`0 local`、`anchor absent`、`sk_lookup 0`、`engine gone`），1000 ms 内监督进程拉起并恢复 `Active`。
   - `watches` & `idle 60`：精确监听 5 处（含 `packages.list` 本身及 `/data/user_de`、`/data/user`，不监听 `/data/system`），60 秒内 4 次 rtnetlink 仅引起 2 次 voluntary 上下文切换、0 CPU ticks、0 日志写入，忽略 `/data/system` 无关文件写入。
   - **双栈家用路由器 DNS 实证：** 该 `wlan0` 路由器同时通告 `link-local-v6`（`fe80::`，健康 64/64）与 `private-v4`（已被 Android 标为 `BROKEN`），系统解析器走 `fe80::` 直接证实了蓝图 §1.3.3 ④ 的链路本地解析器边界；同时从选中 UID 2000 直接向私网地址发 UDP `:53` 立刻命中表 `20261`（`steered udp4: 0 -> 1`）。

4. **托管 GitHub Actions CI（5/5 全绿，Run `49596562691`，commit `b32718f`）：** 在 `ubuntu-26.04`（`rustc 1.100.0`、`promote_secondaries=0`）与 `windows-latest` 托管 runner 上，全部 5 个作业（`fmt / clippy / test` 含 `plane` netns、`doc-check` 与官方 `sing-box` 模板校验；`host-safe gate on Windows`；`aarch64-linux-android` 含 NDK 交叉编译、15 项清单双构建字节一致 `verify-package` 与产物上传；`cargo deny`；`shellcheck` 含 `module_lifecycle_test.sh`）一次通过。顺带暴露并修复了 5 项托管环境差异（`rustls 0.23.49` ring 弃用告警、`rustc 1.100` `as_chunks` clippy lint、`foldhash` Zlib 许可、ANSI 颜色下 `plane` 路径解析，以及 `promote_secondaries=0` 下 `self_addr` 三步切换测试子网）。

**处置：** 更新 `blueprint.md` §4、§20 第 7/12 条、`plan/implementation.md` §17.0.2/§17.0.3 与 `plan/rc7.md` 第 2/3 节，关闭批 0（5.15 设备重跑）与批 D（托管 CI 全线验证）。


### 0.6.90 2026-12-16 批 E 收口：无 Binder Private DNS 与 `BIND_VPN_SERVICE` 诊断告警

**核对一手 AOSP 源码：**

1. `frameworks/libs/modules-utils/java/com/android/modules/utils/{BinaryXmlSerializer,BinaryXmlPullParser,FastDataInput}.java` 与 `SettingsProvider/.../SettingsState.java`：Android 12+ 将 `/data/system/users/0/settings_global.xml` 序列化为 `ABX\0`（大端序、事件字节低 4 位为 `XmlPullParser` token、高 4 位为 `TYPE_*`、字符串表 `0xFFFF` interning + Java Modified UTF-8）；每个设置项为 `<setting name="..." value="..." defaultValue="..." />`。
2. `PackageManagerShellCommand.java`（`runQueryIntentServices`）+ `ResolveInfo.java` + `ServiceInfo.java`：`cmd package query-services --user 0 -a android.net.VpnService` 逐条输出 `Service #N:` 块，其 `ServiceInfo:` 内含 `packageName=<pkg>` 与 `permission=android.permission.BIND_VPN_SERVICE`。

**落地与约束：**

- 新增纯逻辑模块 `crates/flux-core/src/android.rs`（零 `unsafe`、零 I/O、零新增依赖）：实现 `parse_private_dns_mode`（完整支持 ABX `ABX\0` 与明文 XML，校验标签深度平衡与 `<settings>` 根，缺省/损坏/非 Android 宿主静默降级 `None`）及 `parse_vpn_service_packages` / `vpn_provider_warnings`。
- `fluxd` 在 `status` 与 `check` 按需直读 `/data/system/users/0/settings_global.xml`（上限 4 MiB），不增设 inotify 监听、不轮询、零空闲唤醒；daemon `check` 去重告警。
- `fluxd check`（仅 CLI `full_check`，不进入 reactor `quick_check`）按 §11.3 执行单次有界（2s 超时、512 KiB 输出上限、非阻塞排空并在超时时 kill+reap）`cmd package query-services --user 0 -a android.net.VpnService`，结合 `/data/user_de` / `/data/user` 多用户目录存在性发出 `{user}:{pkg} declares BIND_VPN_SERVICE; its outer socket will be captured` 告警；任何失败静默降级，永不阻断任何门禁。

**处置：** 更新 `blueprint.md` §5、`plan/implementation.md` §17.0.2 与 `plan/rc7.md` 第 2/3 节；至此 `1.0.0-rc.7` 全部纯软件合同差距已清零，剩余仅为外部硬件与管理器实测门（批 B、批 C）。


### 0.6.91 2026-12-16 最高设计哲学重立、五视角只读深度体检与全仓文档治理

**起因。** 批 E 收口后，所有者指示在启动下一阶段代码打磨前，先参照 NextIME 的思想对齐与文档治理方法论，从多角度深入体检现存隐性债务，并先重立 `docs/philosophy.md` 作为最高指引、完成全仓文档治理。

**五视角只读深度体检（基于 `main @ b5a0d78`，含 Linux 6.18 实测复现）：**

- 暴露 10 类「替代判断（proxy judgment）」、15 项 P0/P1 隐患（含 `netlink/wire.rs` 中途遇 `NLM_F_DUMP_INTR` 致 `Rtnl` 永久 `-EBUSY`、`dataplane.rs` `withdraw()` 失败遗留孤儿 `RTN_UNREACHABLE` 地板黑洞却虚报 `Disabled/Direct`、`sync_with_cold_guard()` 失源仍挂 `RTN_LOCAL`、QUIC/UDP 未重置、`ControlPool` 断连触发 100% CPU `EPOLLHUP` 死循环、孤儿 `pending.generation` 锁死订阅与 `SsidPause` 取消回跳、无锁幽灵 `supervisor` 复活、自建 VPS / 非五区节点 `Active` 下 100% `block` 黑洞、首启远端 `.srs` 撞 5s `READY_DEADLINE` 无限强杀、`security=TLS` 大小写明文降级与诊断自残等），并形成四阶段结构治理路线（记入 `plan/implementation.md` §17.13）。本轮严格不改任何 `crates/flux-core`、`crates/fluxd` 或 `module/` 生产代码，待所有者确认哲学与唯一产品边界后再启动 Stage A。

**哲学重立与文档治理落地：**

1. **重立 [`../philosophy.md`](../philosophy.md)（中文最高指引）：** 完整保留 `PHIL-0`–`PHIL-11` 编号兼容（全仓百余处引用零断链），清除 TC/veth/0.9.x 历史化石；将 `PHIL-0` 升格为「流量主权与 Flux-rs 的本质」；新增 **`PHIL-12` 以真实事实为证，拒绝替代判断**、**`PHIL-13` 每条防御规则都必须知道何时退出；删减优于堆叠** 与 **`PHIL-14` 冲突裁决次序**（五级不可颠倒次序：流量主权与边界诚实 → 确定性可恢复与干净退场 → 以真实事实为证 → 本质简洁与删减优先 → 零空闲开销与克制的产品范围）。
2. **治理规范与指南同步：** `governance.md` 清理 TC/veth 与 `NFLOG cookie` 化石、更新 `flux_core::elf` 门禁并新增 **`GOV-4.5` 重大重构的双阶段独立只读复核**；`authoring.md` 同步哲学语言规则与 `AUTH-4.3` 禁止散文手写易腐总数、更新目录树；`index.md`、`docs/README.md`、`AGENTS.md`（≤ 80 行）与 `docs/guide/{introduction,architecture,network-policy,dev-setup}.md` 全线去化石并补齐 2026-12-16 真机事实。
3. **历史计划归档与合同勘误：** 按 AUTH-0.3 / GOV-6.2 将 `plan/implementation.md` 原 `§17.0.4` 与 `§17.1–§17.12`（Phase 0–8 / rc.2）原文归档至 `docs/history/phase0-8-plan.md`；`blueprint.md` 移去过时的「8 次推翻」散文整数与退役小节误引（`§3.3.1`、`§8.5`、`advanced` 残留）；`.github/workflows/verify.yml` 清除退役 `R091-15` 注释。
4. **机械校验升级与死工具退场（PHIL-13）：** 退役并删除仅用于 0.9.5 一次性全文重写的 `xtask/src/fidelity.rs`（迁入 `RETIRED_TASKS`）以及硬编码旧散文数字的 `check_overturns`；将 `cargo xtask doc-check` 升级为对活跃文档真实核验 `§N.M` 子节存在性与禁止活跃合同误引已退役小节，并把 `.github/workflows/` 纳入 `R09x` 源码禁引检查。

**处置：** 以上哲学、治理规范与工具链升级经独立只读复核与全套门禁后本地提交，等待所有者确认 `docs/philosophy.md` 及唯一产品边界裁决（被墙订阅抓取策略）后启动 Stage A。


### 0.6.92 2026-12-16 产品哲学与工程原则分立、语体分界与「透明 / 可检测性」实测核对

**起因。** 所有者审阅 `§0.6.91` 产出的 `docs/philosophy.md` 后指出三点核心方向：① 产品哲学应与工程原则彻底分开，不同身份的文档必须有不同的语气与写法（对标 NextIME 的纯体验哲学）；② Flux 的核心价值是「诚实」与「透明」；③ 追问「透明能否做到让 App 无法发现」，要求与团队深入思考并先把哲学定稿。

**「对 App 透明 / 可检测性」一手核对与 Linux 6.18 实测：**

1. **B1+ 真正消除的检测面（Verified）：** `ConnectivityManager` 无 `TRANSPORT_VPN`、`ProxyInfo`/`http.proxyHost` 为空；应用 `getsockname()` 见真实上行地址、`getpeername()` 见原始目的地址；Android 11–16 SELinux 对 `untrusted_app` 封禁 `RTM_GETLINK`、`/proc/net/dev`、`/sys/class/net/` 与 `RTM_GETRULE`，Bionic `getifaddrs()` 仅走 `RTM_GETADDR`，而 `flux0` 禁用链路本地地址且零 IP，故 **`NetworkInterface.getNetworkInterfaces()` 中连 `flux0` 都不出现**；未选应用零触碰。
2. **客观存在且绝不伪造隐身的物理与系统边界（Verified + Measured 6.18）：** ① AOSP `unpriv_sock_ioctls` 允许普通应用调 `SIOCGIFINDEX("flux0")` / `SIOCGIFNAME` 扫描接口名（拒绝随机改名，违背 `GOV-7.3` 且破坏排障审计）；② Linux 6.18 实测应用侧 `TCP_INFO`：`pmtu = 65535/65536`、`tcpi_rtt = 21 µs`（v4）/ `56 µs`（v6），对比远端 TLS 握手 `30–300 ms` 形成 `100×–10,000×` L4/L7 时延比，属所有本地终结透明代理的物理规律；③ 默认 `template.json` 对 `proxy` 规则集启用 `dns_fakeip`（`198.18.0.0/15` + `2001:db8:f::/48`）；④ 出口 IP/ASN/地域差异与 Root 环境本身独立存在。结论：**透明 = 对应用无侵入 + 对用户清澈可见，绝不承诺反检测隐身；当「隐身」要求说谎或越界时，诚实无条件优先。**

**文档分立与编号治理落地：**

- **重写 [`../philosophy.md`](../philosophy.md)**（纯中文零技术黑话、无编号前缀）：聚焦流量主权、诚实的契约（生效后宁断不漏、如实相告、干净退场）、透明的本分与边界、冲突裁决与 24 小时真实手机反例。
- **新建 [`../engineering.md`](../engineering.md)**（注册命名空间 `ENG-1`–`ENG-11`，服从产品哲学、位于蓝图上游）：承接机制/策略、不可构造、事件驱动、唯一真相、此刻核验、拒绝替代判断、硬拒绝边界、规则退场与奥卡姆删减、Shell/二进制边界与设计评审清单。
- **退役 `PHIL-0`–`PHIL-14`**（仿照 `R09x-NN` 先例在 `docs/index.md` 立对照表，全部既有 `docs/history/` 历史引用永久可解析；活跃文档与源码中的全部引用迁至 `ENG-N` / `philosophy.md`）；`docs/authoring.md` 新增 `AUTH-6.2` 八类文档语体与越界红线矩阵；`xtask/src/doc_check.rs` 切换 `ENG` 注册并机械拦截活跃文档与源码中任何残留 `PHIL-N`。
