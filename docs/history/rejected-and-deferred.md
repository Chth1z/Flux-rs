# 被拒方案、延期项与待确认事项

> 原 blueprint.md 第 19、21、22 部分。**章节编号未变**：本文里的 §N.x 就是全仓库引用的那个 §N.x（见 AUTH-1.1）。
>
> 谁读这份：有人提议「为什么不做 X」时，来查 X 是否已被评估过。本文保留 0.9.0 的决策历史，并投影 0.9.1 的当前处置；规范性合同是冻结的 `docs/spec/blueprint.md` 加 `docs/history/blueprint-0.9.1.md`。

---

# 第 19 部分：被拒绝的替代方案

| 方案 | 否决依据 |
|---|---|
| cgroup SOCK_ADDR + token 地址（旧仓库路线） | UDP 原目的的 cmsg 由内核在 recvmsg **之后**从 skb 生成，SOCK_ADDR hook 无法恢复 → 对官方 engine 是伪证明；Phase 0 干净快照虽未见 attach，但系统可动态以 flags-0 attach，使生命周期共存不可保证（R091-06） |
| child cgroup `SETSOCKOPT`/`POST_BIND` provenance | 同一 flags-0 祖先规则阻止；且引入 Android 版本分叉与 SELinux/OEM cgroup 权限不确定性 |
| 抢占 netd 的 cgroup 槽位（CHIZI / bpf2socks 做法） | 会静默关掉 Android 自己的 connect hook；netd 重启即互相替换。产品不能建立在此之上 |
| eBPF 分类 + iptables/nftables TPROXY | 静态 netfilter/mark/RPDB 对象不随 fd 消失，daemon `SIGKILL`/掉电后形成不可证明的黑洞窗口；且必须占用 Android packed fwmark |
| 在 ingress 用 `skb->mark` + `fwmark` 规则代替专用设备 | 需要占用 Android fwmark 位；且 Android 的 `tcp_fwmark_accept` 会把 mark 传播到 request sock，行为难以论证 |
| 重定向到 `lo` ingress + `iif lo` 规则 | **机制上根本不成立**：`loopback_xmit()` 会调 `skb_dst_force()`（v6.1 `drivers/net/loopback.c:84`），于是 `skb_valid_dst()` 为真、`ip_rcv_finish_core()` **跳过** `ip_route_input()`，包会按一个 *output* rtable 的 `dst->input` 被丢弃。veth 之所以可行，恰恰是因为 `skb_scrub_packet()` 会 `skb_dst_drop()`。次要理由：`iif lo` 在 netd 的语义里表示"本机产生"，那条规则会命中**全部**出向流量 |
| 把策略全部收进 ingress、egress 做无条件 redirect | 技术上可行（`skb->sk` 确实活到 veth peer ingress，见 §7.5 的不变量表），但它要求**把未选中的流量也 redirect 一遍**再判断，然后还得原路送回去——那就需要 dae 的 `redirect_track` + 反向 redirect + MAC 恢复。代价是彻底放弃"未选流量只付 1 helper + 1 hash miss"这条性能地基（§14.1），换来的只是少一个 hook。**明确评估后拒绝** |
| ingress 先 `bpf_skc_lookup_tcp` 找 established 再 assign（CHIZI 的形态） | 自包含性更好，但**每个已建立连接的包都要多一次 socket 查找 + 一次 assign**；而 §7.5 的不变量表已证明"不 assign、交给内核按 tuple 查"是正确的，且 dae 在生产上依赖同一条路径。稳态热路径的成本差异是决定性的 |
| 保留 iptables TPROXY 作为兜底后端 | 被重新提议过，理由是"多一条代码路径换任何设备都能用"。仍然拒绝：兜底后端要用 fwmark + iptables，正是 §3.1 与 §19 其它行要避免的东西；且它把一次 seam 失败变成长期双实现维护。产品身份就是 eBPF-only |
| `BPF_PROG_TYPE_SK_LOOKUP` | netns 级 hook，会介入设备上**所有**入站 socket 查找；风险面远大于设备级 TC filter |
| TUN 后端 | 全部流量进用户态栈，copy/wakeup/协议复杂度更高 |
| SOCKMAP / `pidfd_getfd` listener handoff | 需要 fd 发现、reload ABI、跨进程权限，把官方 engine 的生命周期变成 Flux 私有 ABI |
| sentinel listener + 随机 `SO_MARK`（前两版蓝图） | 技术上可行（listen 字段确实支持 `routing_mark`），但它防的是文档自己声明不抵抗的威胁；liveness/换代性质由 actual listener lookup 已完全提供 |
| generation 编码的 handoff MAC | 只防换代瞬间 in-flight 包的无害错送，代价是 46-bit 编码方案 + 每包比对 |
| anchor dead-branch + TC program ID reclaim | 依赖"编译器不消除 dead branch"，且保护的状态在 engine 已死时无价值 |
| TCP cookie `LRU_HASH` flow map | 容量满会驱逐仍活跃的 flow，可能让已入场连接中途 direct |
| heartbeat / 周期 counter / packet telemetry ringbuf | 增加周期唤醒与热路径状态，且不解决 post-redirect 的原子回退问题 |
| libbpf / libbpf-rs 作为加载器 | 需为 Android 交叉构建 elfutils/libelf/zlib；我们不用 CO-RE，其 99% 功能是负担 |
| aya-ebpf 写 BPF | 需要 nightly Rust；且其 `SkStorage` API 目前只覆盖 sock_addr context，不覆盖 TC |
| 多后端 fallback | 把一次 seam 失败变成长期双实现维护 |
| 首发做远程 subscription | 额外引入 TLS/重试/信任/promotion 面，不属 eBPF 核心闭环 |
| `bpf_redirect_peer` 省一跳 | **对本设计结构上不可用**，不只是 CVE 问题。`bpf_redirect` 的 `BPF_F_PEER` 分支要求 ① `skb_at_tc_ingress(skb)` 且 ② 目标设备在**不同** netns（v6.1 `net/core/filter.c:2458-2471`）。我们是 egress 侧 + 同 netns，两条都不满足。dae 自己的注释也写了"NOT supported in egress direction"（`tproxy.c:1518-1523`），并额外因 **CVE-2025-37959** 把它 gate 在 kernel ≥ 6.8。**因此必须为每个被捕获的包预算一次完整的 `dev_queue_xmit` + backlog/NAPI 跳**，不要规划这项优化 |
| flush OEM 的 `fw_*` / `oplus_*` filter 链让 TPROXY 工作 | box4magisk 的 `oneplus_a16_fix()`（`box.service:72-79`）就是这么做的。清空系统防火墙链违反 §1.3 非目标与 §15.4(1)。遇到这种设备保持 Direct 并报告 |
| 写全局 `net.ipv4.conf.all.rp_filter=0` | dae 这么做（`netns_utils.go:440`）。在用户手机上静默削弱全局安全 sysctl 不可接受，且崩溃后无法证明该恢复成什么值（§8.4） |
| 运行期关闭系统 Private DNS | box4magisk 这么做（`box.service:50-58`）。0.9.0 不替用户关掉加密 DNS |
| 引用 dae 的 `how-it-works.md` 作为 WAN 行为依据 | 该文档说 WAN egress 改写目的并关闭 checksum，与 `caa6f5e` 的 C 代码矛盾（§0.5.8）。只引 C |
| 全设备劫持 :53（box 系 / CHIZI `dns_mode: hijack`） | D18 之后完全不必要，且会让未选中 app 的 DNS 也走代理（反向错配），还要替用户关掉 Private DNS |
| 读 netd 的 `cookie_tag_map` 拿 DNS 归属 | D18 之后不必要。`fchown` 已把同一信息放进 `sk_uid`，无需碰 AOSP 私有 map、无需过 `fs_bpf_netd_*` SELinux、无跨版本 pin 名漂移 |
| 在 BPF 里特判 `dport == 53`（旧实现 `dport_is_dns`、CHIZI `force_dns`） | D18 之后 DNS 就是普通 UDP，没有任何理由特判端口。特判反而会覆盖用户显式 bypass（§1.3.4） |
| 运行期 `settings put global private_dns_mode off` | 见 §1.3.3 边界①。改用 `status` 检测并提示 |
| 用户态 packet pump（bpf2socks 的 bridge 架构） | `clone/bpf2socks` 的 `bridge_tcp.c` + `bridge_udp.c` 合计 4400+ 行用户态转发，且其 bridge socket 设了 `SO_REUSEPORT`（`bridge.c:95/125/152/189`）——那会让 6.5 之前的 `bpf_sk_assign` 直接返回 `-ESOCKTNOSUPPORT`。我们把 skb 直接 assign 给官方 engine，不引入第二个用户态栈 |

**1.0.0-rc.4 对上表两行的现行处置（C13，2026-09-18）：** 「保留 iptables TPROXY 作为兜底后端」与「多后端 fallback」仍然拒绝。被取代的只是「产品身份就是 eBPF-only」——唯一数据面改为 `NF_INET_LOCAL_OUT` LKM + 内核 `nf_tproxy`，由 `fluxd` 加载；失败则 Direct，不回退 TC+veth，也不写 xtables/fwmark。目标形状见 `plan/rc4.md`。

**1.0.0-rc.7 对上表三行的现行处置（C14，2026-10-01）：** 三行的结论被取代；表中原文保留，它是当时对当时那个用法的评估，那个评估本身没有错。

- 「`BPF_PROG_TYPE_SK_LOOKUP`」现在是导向机制。当时担心它介入设备上所有入站 socket 查找；现行程序对不属于 Flux 的流只做至多两次哈希查找并一律放行，放行以外的判决只留给已判定属于 Flux 的流（蓝图 §7.1），由宿主解释器逐类断言。
- 「SOCKMAP / `pidfd_getfd` listener handoff」被拒绝的是让引擎配合交出 fd 的私有协议。现行做法不需要引擎知情：daemon 对已经核对过身份的 socket 各取一个引用，socket 关闭时内核自己把它移出 slot（§7.4）。
- 「重定向到 `lo` ingress + `iif lo` 规则」的否决理由——loopback 保留 dst、接收侧不再路由——正是现行交付路径成立的原因。区别在于现在是**路由查找本身**回答 `local`，包一开始拿到的就是本机交付的 dst，而不是事后重定向一个带着出网 dst 的包（§2.1）。

其余各行不变：iptables/nftables TPROXY、多后端、TUN、任何 cgroup attach 仍然拒绝。rc.4 那一段里的「唯一数据面改为 LKM」由 C14 取代，理由见 `review-log.md` §0.6.74；记录见 §0.6.75。

**1.0.0-rc.7 对上表一行的现行处置（C16，2026-10-02）：** 「在 BPF 里特判 `dport == 53`」一行的结论被部分取代，表中原文保留。仍然成立的是前半句：导向程序不看端口，现在也不看。被取代的是「没有任何理由特判端口」与「特判会覆盖用户显式 bypass」。私网地址段从保留集移进配置之后（C16），出厂配置把它列为直连，而路由器自己当解析器的网络上，选中应用的名字查询正落在这段地址里：让目的地名单决定「代理有没有被问到」，等于让解析器恰好在哪决定域名规则生不生效。现行做法是选中 UID 发往 53 端口的 TCP 与 UDP 由一组优先级更高的规则送进另一张表，那张表里没有用户名单（蓝图 §8.3）。判据仍是同一个 UID，所以碰不到别人的查询，全设备劫持 :53 那一行的否决理由不受影响。用户名单管的是「流量去哪」，不再管「名字问谁」；代价写在蓝图 §1.3.3：只有本地解析器认识的名字，要靠引擎的 DNS 规则回落。记录见 `review-log.md` §0.6.86。

**2026-12-15 多代理对抗评审与实测增补（C17，见 `review-log.md` §0.6.88）：** 在 WSL2 6.18.58.1 网络命名空间与 AOSP `android13-5.15`–`android17-6.18` 五代 GKI 配置上重新以同等门槛比较了五条替代方案，全部维持拒绝并记录重评触发器：

- **B2（RouteAdmit + `iptables mangle PREROUTING -i lo TPROXY`）**：虽吞吐与现行方案持平（`9,175 MiB/s`），但五代 stock GKI 全线关闭 `CONFIG_NF_TABLES`/`CONFIG_NFT_TPROXY`/`CONFIG_NETFILTER_XT_MATCH_ADDRTYPE`；`SIGKILL` 后若本机新增地址，残留 `FLUX_LO` 规则会黑洞未选中应用的本机连接；与 `netd` 竞争 `*mangle` 整表锁；且对 Android 18（`27Q2`）`loopback_permission` 毫无免疫。拒绝。
- **B3（TUN 后端）**：进入用户态协议栈之前内核转发已慢 `2.4x–9.2x`，且在现行 `netd.c:891-948`（仅豁免 `lo`）上断裂。维持拒绝。
- **B4（veth + iif + `sk_lookup`）**：在 `all.rp_filter=1` 下失效，且对 `27Q2` `uid 0` 回包无豁免。拒绝。
- **将 Flux 数据规则降级至优先级 `17500`**：Chrome/Cronet 与 WebRTC 使用 `android_setsocknetwork()` 命中 `16000` 显式网络规则，会 100% 绕过代理。拒绝，规则优先级维持 `8999/9000`。
- **`BPF_PROG_TYPE_NETFILTER`（6.18）**：内核校验器拒绝 `sk_assign` 与 socket UID 类 helper，不可用于分应用透明代理。拒绝。
- **热点代理（`[capture] hotspot`）**：因 AOSP IPv6 tether offload（`offload.c:64-247`）在路由查找前把已建立 IPv6 连接与全部 UDP 直接重定向至上行，且不破坏系统 offload 是既定底线，所有者批准永久移出产品范围（C17）。

---

# 第 21 部分：需要项目所有者确认的事项

> 本节记录 0.9.0 当时的确认过程。0.9.0 §18 的清库步骤已经完成且在 0.9.1 被列为禁止重放的历史操作（R091-13）；下面的“仍需授权”不能当作当前命令执行。

确认本蓝图等于确认以下六条：

1. 0.9.0 采用 **TC egress → 专用 veth → TC ingress `bpf_sk_assign` → 官方 sing-box TProxy** 作为唯一候选，并先做非破坏性 Phase 0。
2. fail-open 仅覆盖可检测的 redirect 前、未入场的新 TCP / 当前 UDP；越过 admission 后的内部失败允许 drop/reset；engine event-loop 活锁不自动识别；fragment / 未知 layout / Android 改路由到未 attach 的 interface 完全回到 Android 路径。
3. actual listener 的 synthetic tuple **不是** owner proof；0.9.0 不抵抗恶意本地进程在 listener 关闭竞态中用 `IP_FREEBIND` 抢绑；随机端口与 PID/inode 核验只降低非对抗碰撞。
4. 自动恢复是 event-driven 且无周期探测：进程退出、network/config/package 变化立即处理，部分 listener 故障在下一个相关 packet 触发自愈；完全无流量时的内部故障与 event-loop 活锁不可见。
5. 官方 sing-box 资产只有 4 KiB LOAD 对齐，因此 0.9.0 只支持 4 KiB base-page 设备；不重编上游，不以 app 兼容模式冒充原生 16 KiB 支持。
6. Phase 0 通过后**仍需第二次明确授权**才执行 §18 的清理重建。

## 21.0 C 条目状态登记

引用一条 C 之前先看这张表。状态词表与 §0.3.0 相同：`current`、`superseded`（须写明取代者）、`deferred`、`executed`。`doc-check` 校验完整性与词表。

| # | 状态 | 说明 |
|---|---|---|
| C1 | executed | 清库重建已完成，新历史始于 `fe77bc7` |
| C2–C7 | current | — |
| C8 | deferred | **仅指 Flux 自建 WebUI**，仍推迟。0.9.5 规范的 `webroot` 是一个把管理器入口重定向到用户自有控制面的十余行外壳，不是自建 UI（§28） |
| C9 | current | 开关＝管理器自己的模块开关 |
| C10 | deferred | **仅指开箱即用的代理控制面**，仍推迟。0.9.5 不默认启用 `clash_api`，也不打包任何 UI |
| C11 | current | 订阅转换由 0.9.5 规范（§28）。所有者 2026-08-30 确认从推迟转入本版范围 |
| C12 | current | — |
| C13 | superseded | C14（那个 `.ko` 依赖 KMI 之外的符号，`review-log.md` §0.6.74） |
| C14 | current | 1.0.0-rc.7：策略路由准入 + `sk_lookup` 导向，无内核模块。见 `review-log.md` §0.6.75 |
| C15 | current | 1.0.0-rc.7：策略生效期间，送往代理的流要么被代理，要么不出本机；此前各版的「失败即直连」作废。见 `review-log.md` §0.6.84；冷启动能力/引导门控由 C17 细化 |
| C16 | current | 1.0.0-rc.7：保留集只留交不到代理手里的目的；私网地址段是配置；名字查询按端口进引擎。见 `review-log.md` §0.6.86 |
| C17 | current | 2026-12-15 终极主干 B1+ 冻结与六项产品决定（1A–6A）：冷启动能力/引导门控直连 + 武装后严格 C15、默认排除认证门户包 + 黑白名单缺失包非对称语义、保留出厂私网直连、合并 `advanced.toml` 为 2 份配置 + 跨全活跃用户范围减法、永久移除 `hotspot`、动态 ELF 页对齐校验；并登记 Android 18 (`27Q2`) 显式重评触发器。见 `review-log.md` §0.6.88 |

## 21.1 确认项：全部已关闭（2026-08-25 定稿）

**本节不再有待确认事项。** 0.9.0 原始结论保留在冻结蓝图；下表投影这些项目在 0.9.1 的当前处置。

编号用 `C`（confirmation）而不是 `Q`，是为了和 §16 的 Phase 0 证伪问题 `Q1–Q10` 区分开——两套编号此前共用 `Q` 前缀，引用时会歧义。

| # | 问题 | 结论 |
|---|---|---|
| **C1** | 仓库策略 | 删除 `.git` 并重新 `git init`。**已执行**，新历史始于 `fe77bc7`；旧仓库归档在工作区之外 |
| **C2** | 系统 DNS 处理 | 精准 per-app 捕获，零额外机制（D18）。`fchown` 已把归属放进 `sk_uid`。残余边界只有 Private DNS / `enforce_dns_uid` / mDNS 三条 |
| **C3** | 内核基线 | `5.15`。首发 Android 12 设备不在支持范围 |
| **C4** | Phase 0 设备 | SM-S9180（Android 16 / **5.15.211** / KernelSU）。它恰好就是基线内核，且实测发现**Android 版本与内核版本解耦**（升级机型），这本身成了 §16.3.5 的关键论据 |
| **C5** | 控制协议编码 | SEQPACKET 上的单行 JSON。0.9.1 只有 CLI 一个真实客户端，不新增独立 `wire_version` 或未来 UI registry（R091-11） |
| **C6** | 文档语言 | 中文为主、专有名词保留英文（AUTH-6）。文档已按读者拆分（`docs/README.md`） |
| **C7** | **是否给 sing-box 打补丁** | **不打**（D19）。永久使用官方未修改二进制 |
| **C8** | WebUI | **后续版本做，0.9.1 不做**（所有者 2026-08-29 确认）。0.9.1 不包含 Flux WebUI，也不默认托管或下载第三方 UI（R091-03） |
| **C9** | 开关机制 | **管理器自己的模块开关**（`/data/adb/modules/flux_rs/disable`）是唯一状态，`fluxd` 用 inotify 监听它，当场生效不需重启；无 `action.sh`，无第二个开关文件。`module.prop` 的 `description=` 由 `fluxd` 重写作状态显示（所有者 2026-08-29 确认，R091-04） |
| **C10** | 代理控制面 | **后续版本做，0.9.1 不做**（所有者 2026-08-29 确认）。0.9.1 默认配置无 `clash_api`、zashboard 或远程内容；用户可在自有配置中启用回环 + secret 的 `clash_api`（R091-03） |
| **C11** | 订阅 | **后续版本做，0.9.1 不做**（所有者 2026-08-29 确认）。目标形态是类似 `Flux-original` 的订阅转换（URI 列表 → outbound）；0.9.1 不做订阅、转换或自动替换用户配置，也不为它预建 seam（R091-03、R091-14） |
| **C12** | 诊断包是否含 `logcat` | **默认不含**，`--with-logcat` 显式开启并警告。理由：`logcat -b all` 含通知内容、Wi-Fi BSSID（可定位）、蜂窝小区、账号名、其它应用自己打的日志，且**无法脱敏**——那是几千个应用产生的无结构文本。Android 自己把 `READ_LOGS` 定为 signature 级权限正是因为这个 |
| **C14** | rc.7 数据面 | **准入即路由**（2026-10-01）。选中 UID 的 TCP/UDP 由 `uidrange` + `ipproto` 规则送进一张只有 `throw` 与 `local` 的表；判给本机的流经 loopback 原样交付，一段 `sk_lookup` 程序把它交给未修改的官方 sing-box。没有内核模块、netfilter 钩子、TC、fwmark、iptables。捕获路由挂在 daemon 持有 fd 的 TAP 上，daemon 死则捕获随之消失。取代 C13 的依据是所有者 2026-10-01 的移交授权（全面接管，技术与架构求最优）；所有者审阅本分支时可以推翻。热点仍在范围内、尚未实现。计划：`plan/rc7.md` |
| **C15** | 失败语义 | **遵守配置：要么代理，要么不通**（所有者 2026-10-02：「流量应该走代理，那么无论如何都不能让他直连，哪怕中断」）。策略自第一份有效配置起生效，直到开关关闭、`stop` 或 `[ssid]` 暂停。其间引擎未就绪、被替换、崩溃、配置被引擎拒绝、daemon 被杀，配置送往代理的流都不直连：有引擎接就被代理，没有就被留在本机或得到「无路由」。直连只有两个来源：配置自己说直连（未选中、名单直连、`[capture]` 关掉了该类网络），以及没有可遵守的有效配置。机制是每个送往代理的目的之下一条 metric 更差的 `unreachable` 路由，它不挂在任何设备上，所以 daemon 死后仍在；数据面的武装与引擎脱钩。`status` 新增 `traffic` 字段，失败时管理器里的状态行写明选中的应用已断网。取代此前各版蓝图 §2.2 的「失败即 Direct」。蓝图 §2.2、§8.3、§8.7、§8.8 |
| **C16** | 捕获范围 | **先进 Flux，再由规则分流**（所有者 2026-10-02：「所有流量先进 flux 再用规则分流走下一步」）。保留集收窄为交不到代理手里的目的：本机、环回、链路本地、组播、广播、监听地址。RFC 1918 与 ULA 不再内建直连，是否直连由 `[cidr]` 决定。选中应用的名字查询（53 端口，TCP 与 UDP）不看目的地名单，一律进引擎，§1.3.3 ④ 的边界随之缩到链路本地与环回的解析器。**出厂 `flux.toml` 把四个私网段列为直连**，理由是入站连接的回包（§22.2.3）；这个默认值属于出厂配置，所有者可以改。蓝图 §1.3.3、§8.3、§11.2.3 |
| **C17** | B1+ 终极方案与 1A–6A 决定 | **冻结 B1+（加固路由准入）为唯一技术主干**（所有者 2026-12-15 批准全部 1A–6A 与工程加固，见 `review-log.md` §0.6.88）：① **1A** 冷启动硬件/能力缺失或零节点未配置态 fail-loud 直连，一旦具备能力与非空有效候选（含带缓存重启），先武装策略与地板再启动 `sing-box` 并全程严格持闭（C15）；② **2A** 出厂 `[apps]` 默认排除两个认证门户包，黑名单缺包仅警告 `app_not_installed:<pkg>`，白名单仅在非空解析出 0 UID 时拒绝；③ **3A** 保持出厂 `[cidr]` 四个私网段直连（`:53` 仍进引擎）；④ **4A** 合并 `advanced.toml` 入 `flux.toml`（仅 2 份配置），裸包名匹配全部活跃 Android 用户（`/data/user_de/`）并以范围减法生成内核规则；⑤ **5A** 永久移除 `[capture] hotspot`（AOSP IPv6 offload 永久边界）；⑥ **6A** 用 `flux_core::elf` 动态校验 `PT_LOAD` 页对齐与偏移/虚址同余，保持 C7 官方未修改引擎。外部重评触发器：若未来 Android 18（`27Q2`）正式启用 `loopback_permission_enabled_map`，需在更高层重新评估数据面 |
| **C13** | rc.4 数据面 | **`NF_INET_LOCAL_OUT` 的 `.ko` 是唯一捕获路径**（所有者 2026-09-18）。按 `sk_uid` 分类，内核 `nf_tproxy` 交给未修改官方 sing-box；删除 veth 与物理口 TC 捕获。`fluxd` 加载模块，控制 fd 关闭后钩子必须 `NF_ACCEPT`。`insmod` 失败则 Direct，不回退 TC+veth。同 RC 做 `SOCK_DESTROY`。不做 INGRESS/dummy、不做 iptables TPROXY、不把 LAN/TCX 塞进这条通路。计划：`plan/rc4.md` |

### 定稿状态

**下面三行是 2026-08-25 定稿时的历史快照；当前进度以 `plan/implementation.md` §17.0 为准。**

- 当时 Phase 0 的**观测半场**已完成（§16.2），Q10 已通过；此后 Phase 1–8 与对应设备验证均已进入仓库，不再使用“Q1–Q9 待做”描述当前状态。
- 已无任何已知的、能推翻主路线的技术未知项。
- 清库重建**已执行**，不再需要第二次授权。

C13（2026-09-18）把主路线从 TC+veth 换成 LKM `LOCAL_OUT`。批 1 加载证伪点已在 SM-S9180 关闭（§0.6.32）。批 2 未选中地板未测出明显更差（§0.6.33）。批 3：`nf_tproxy` 运行期解析已通；S2–S4 通过（§0.6.36–0.6.38）；**LOCAL_OUT 内同步投递**（§0.6.34）、**未 scrub 的 workqueue 投递**（§0.6.35）与 **scrub 后无 dst 的 `ip6_input`**（§0.6.39）均证伪。**第二次 `ip_rcv` / dummy 注入不做**（§0.6.40）。S6 在 scrub 后挂 loopback 本机 dst 再投递：官方 TPROXY **UDP origdst 双栈通过**（§0.6.41）；IPv6 TCP 另需把 TX `tcp_skb_cb` 收成 `IP6CB->nhoff`（§0.6.42）。**UDP+TCP origdst 双栈通过。** 默认 `FLUXRS_STAGE=6` `FLUXRS_NOCFI=1`。ioctl UAPI 已进 flux-core。**批 4：`dataplane::Manager` 已接唯一 LOCAL_OUT 路径**（§0.6.43）。**批 5：取消勾选走 `SOCK_DESTROY`（type 21），禁止 `ss -K`；dump 不全则不拆。** **批 6：ZIP 带 GKI 代 `.ko`；`fluxd check` 写 vermagic；`customize.sh` 不 `insmod`。** **批 6b：`SET_UIDS` 对齐 ABI 1024；`SET_BYPASS` 发布用户 CIDR 与 self-addr。** 不回退 iptables。

C14（2026-10-01）把主路线从 LKM `LOCAL_OUT` 换成策略路由准入 + `sk_lookup` 导向。上一段记的 rc.4 各批结论描述的是已删除的数据面，保留为记录，不再是现行事实。

C15、C16（2026-10-02）改的是合同，不是主路线：数据面仍是 C14 的那一个，多了地板路由与名字查询的一组规则。两条都在网络命名空间（6.18）里实测过，记录在 `tools/phase0/results/2026-10-02-netns-floor-and-lookups.txt`；5.15 设备上尚未重跑（`plan/rc7.md` 第 3 节）。上面第 2 条确认项里的「fail-open 仅覆盖……」描述的是 0.9.0 的合同，由 C15 取代。

仍然成立的约束：Phase 0 断言失败若需要改全局系统语义或放弃某类设备，属**范围变更**，回 GOV-1.2 找所有者。

---

# 第 22 部分：延期项与它们的 seam（"一次做到位"的自检）

这一节保留 0.9.0 对延期项的评估。0.9.1 采用 R091-14 的更严格规则：**不为单一生产实现或假想未来客户端预建公开 seam**；下表的插入点只是重新评估时的方向，不是当前接口承诺。

## 22.1 已因本轮调研收进 0.9.0

| 项 | 原本状态 | 现在 |
|---|---|---|
| 系统 DNS 精准 per-app 捕获 | 判为不可能 → 延期 | **收进**（D18，§1.3.1）。零额外机制 |
| `package_name` 级路由与 DNS 规则 | 未考虑 | **收进为文档能力**（§1.3.5）。不需要 Flux 写代码 |
| L2 捕获稳态零 packet 写入 | 每包一次 12 字节写 | **收进**（D17，§8.2） |
| 事件级 per-CPU counters | 无可观测性 | **收进**（D12，§6.1） |
| fragment 不再泄漏已捕获流 | 全部 direct（泄漏） | **收进**（D6，§7.3） |
| 本机地址动态 bypass | 未考虑 | **收进**（D7，§11.2） |

## 22.2 现在不做，且不会导致返工（附 seam）

本节列的是**推迟**，不是拒绝——被永久拒绝的方案在 §19，永远不做的在 §22.3。这里每一项都给出了将来插进哪个 seam，正是因为它们可能会被做。其中订阅（C11）与 WebUI / 控制面（C8、C10）所有者已确认后续版本要做，当前状态以 §21.0 的登记为准。

判据是**不返工**：现在不做，将来做的时候也不必回头拆掉已经写好的东西。这与"预建空接口"正好相反——延期不等于现在留脚手架。

| 项 | 为什么现在不做 | 将来插进哪个 seam（不改动其它模块） |
|---|---|---|
| 远程 subscription | 引入 HTTP/TLS 信任面、重试、节点合并和第二配置来源；**所有者已确认后续版本要做**（C11），0.9.1 不做，也绝不自动替换用户配置 | 开工那个版本时围绕“输入 → candidate → 用户确认/promotion”设计，领域知识取自 `Flux-original`；当前不预建 `subscribe` 命令、trait 或 schema registry |
| 热点 / tethering / LAN 下游代理 | 分类依据从"socket UID"变成"源 IP/MAC"，是一条**新的捕获入口**，但复用同一套 veth + assign 机制 | 新增第三个 entry `flx_cap_lan`，attach 在下游 interface 的 **ingress**（不是 egress），按源 CIDR/MAC 判定后走同一个 `handoff()`。`flux_control` 加一张源 LPM map。ABI magic 随之 bump |
| 被动入站 TCP（把手机当服务端） | 需要反向的 listener 归属与 NAT 语义，且不是"透明代理"这个产品的问题 | 无既有 seam。若真要做，属新产品线，不是升级 |
| 分片 UDP 的续传 | 极罕见（QUIC 置 DF 并做 PMTU；DNS 超 MTU 会退 TCP）。0.9.0 的处置是 **drop 而非泄漏**（§7.3），语义已经正确，只是可用性差一点 | 在 `flux_decision` 之外加一张 `{sk, ip_id} → 决策` 的小 map，只在首片命中时写入。热路径不受影响 |
| 多代理核心 / 多后端 | 一次 seam 失败换来长期双实现维护（§19） | 无 seam，且刻意如此 |
| WebUI / 代理控制面默认体验 | **所有者已确认后续版本要做**（C8、C10）；0.9.1 默认配置不启用 `clash_api`，也不打包或下载任何 UI | 做那个版本时，第二个真实客户端出现会同时触发 R091-11 的协议兼容窗口；在此之前用户可自行配置回环监听 + 非空 secret 与任意外部 UI |
| 管理器 App | 当前只有 CLI 一个 adapter，没有真实兼容需求 | 出现第二客户端时先定义兼容窗口，再显式升级协议；不能假称当前 wire 已版本化 |
| 16 KiB base page | 由固定 engine 资产的 `p_align` 决定，不是我们能选的（§3.8） | 官方资产达到 `p_align >= 0x4000` 后改 `engine.lock` 与一处 page-size 判定 |
| **TCX attach（6.6+）** | 见下方专门说明——它现在是**优先级最高的延期项**，因为它同时消灭两整类失败 | 在 §12.5 的 attach 层加一个分支：探测到 `BPF_LINK_CREATE` 支持 `BPF_TCX_INGRESS`/`BPF_TCX_EGRESS` 就用 link，否则回落 clsact filter。所有权谓词换成 link id。四个 BPF 程序与全部 map **一行不改** |

### 22.2.1 为什么 TCX 是延期项里唯一值得优先做的

2026-08-25 的实测把 TCX 的价值从"少一类运维噪音"提升到"消灭两整类失败"：

| 它消灭的失败类 | 在 clsact 上的表现 |
|---|---|
| **netd 删 qdisc 连带删我们的 filter**（§8.5.1） | 每次 Wi-Fi 重连 / 蜂窝切换 / netd 重启都发生，需要 §26 不变量 4 那套局部重挂逻辑 |
| **厂商占据更低的 pref 把我们挡在 chain 之外**（§8.5.3） | tc 的 pref 最小是 1，被占了就**无法排到前面**，只能靠 §8.5.4 检测出来然后放弃该 interface |

TCX 是**独立的 attach 点**，不挂在 qdisc 上，所以 `tcQdiscDelDevClsact` 碰不到它；而且它用 `BPF_F_BEFORE` / `BPF_F_AFTER` 相对**现有条目**定位，legacy clsact 整体在这套序列里只算一个条目——也就是说在 6.6+ 上我们**可以排到厂商 clsact filter 之前**，§8.5.3 的整个困境直接消失。

**但它不能替代 5.15 上的方案**，理由是 §16.3.5 那条实测事实：本机是 **Android 16 跑 5.15 内核**。内核版本不跟随系统版本，升级机型会长期停在 5.10/5.15/6.1。所以：

- clsact 路径 + §8.5.3 动态选 pref + §8.5.4 存活验证是**必须实现的主路径**，不是兜底。
- TCX 是**能力探测后的优选路径**，只在 6.6+ 上生效，且**探测方式是尝试 `BPF_LINK_CREATE` 是否成功，不是读 `uname -r`**（§16.3.5）。
- 两条路径共用同一批程序与 map，差异只在 attach 层与所有权谓词。§8.5.4 的存活验证**两条路径都要跑**——TCX 也可能被别人抢先。

**实现 TCX 分支时必须比唯一的先例做得更好。** chizi 是语料里唯一用了 TCX 的项目，但它的 `link.AttachTCX` 调用**不带任何 `BPF_F_BEFORE` / `BPF_F_AFTER` anchor**（`shared_network_tcx.go:91-95`，实测无 anchor 参数）。不带 anchor 就是"追加到末尾"，那正好放弃了 TCX 唯一比 clsact 强的地方——**相对定位**。我们做 TCX 的**全部理由**就是要排到厂商前面，所以：

- attach 时**必须**带 `BPF_F_BEFORE`，anchor 指向现有条目（legacy clsact 整体算一个条目）。
- 若内核拒绝该 anchor 组合，**回落到 clsact 路径**，不要退化成"无序追加的 TCX"——那既没有 clsact 路径的 pref 可选性，又没有 TCX 的定位能力，是两头落空。
- 返回值**一行不用改**：chizi 的注释证明 `TC_ACT_UNSPEC` 在 TCX 上同样是唯一能让链继续的值，`TC_ACT_PIPE` 会截断 TCX 程序数组（§0.5.10(a)）。

### 22.2.2 1.0.0-rc.7 对本节的现行处置（2026-10-01）

- **TCX 一项关闭，不是延期。** 它要消灭的两类失败——netd 删 qdisc 连带删 filter、厂商占住更低的 pref——都属于「在物理接口上挂分类器」。现行数据面不在任何接口上挂东西（蓝图 §12.5.1），两类失败不复存在。
- **热点的插入点变了。** 不再是 `flx_cap_lan` 加 `flux_control` 里的一张源 LPM map，而是 `iif <下游接口>` 的规则加第二组监听 slot，全部是推理、尚未证伪，见 `plan/rc7.md` 3.1。它在 rc.7 的范围内，尚未实现。2026-10-02 补：其中两条推理已在网络命名空间里证实，另从 AOSP 源码读出 IPv6 这一半走不通的原因，见 `review-log.md` §0.6.87。
- 「分片 UDP 的续传」「16 KiB base page」两行里提到的 `flux_decision`、`engine.lock` 已不存在。分片由本机交付在 socket 查找之前重组（蓝图 §2.4，推理，未实测）；16 KiB 仍由官方引擎资产的对齐决定（§3.8）。

### 22.2.3 入站连接的回包：评估过、没有采用的豁免（2026-10-02）

**事实（实测，网络命名空间 6.18，`tools/phase0/netns/inbound.sh`）。** 选中 UID 的监听 socket 接受一个入站连接之后，它发出的回包——SYN-ACK 以及之后的每一个包——和这个 UID 的任何出向流一样被 UID 规则选中，进 Flux 的表，按目的地址判。对端的地址如果不被 `throw`，回包就被本机交付，对端永远收不到 SYN-ACK：

| 步骤 | 表里的内容 | 邻居连选中 UID 的服务 | 邻居连另一个 UID 的服务 |
|---|---|---|---|
| 0 | 没有 Flux 的对象 | 通 | 通 |
| 1 | 选中该 UID，`192.168.0.0/16` 被 `throw` | 通 | 通 |
| 2 | 去掉那条 `throw` | **不通**（`ip route get` 对回包的回答是 `local … dev lo table 20260`） | 通 |
| 3 | 同 2，规则加 `fwmark 0x0/0x20000`，入站包打标并由 `tcp_fwmark_accept` 继承 | 通；该 UID 普通的出向流仍被本机交付 | — |

所以「把私网地址段送进引擎」有一个与引擎无关的代价：局域网里的设备连不进选中的应用（投屏、文件互传、应用自己开的本地服务）。这是出厂 `flux.toml` 把四个私网段列为直连的原因（C16）。

**第 3 步是 Android 自己的解法。** netd 给每个网络的入站包打上带 `protectedFromVpn` 位的 fwmark（`clone/aosp-netd/server/RouteController.cpp:483-503`），`tcp_fwmark_accept` 让被接受的连接继承它，VPN 的 UID 规则用掩码把带这一位的流排除在外（`:516-527`；位布局 `include/Fwmark.h:27-30`，第 17 位）。实验照做，入站连接恢复。

**没有采用，理由三条。** ① 蓝图 §3.1 的硬约束：Flux 不读也不写 fwmark。那是 netd 的命名空间，每一位的含义归 netd 定，随 Android 版本变。② netd 解析器替应用发 DNS 的 socket 同样带这一位（`server/NetworkController.cpp:209-212`），按这一位豁免会把选中应用经系统解析器的名字查询一并放走，正好抵消 C16 的另一半。③ 被 VPN 应用 `protect()` 过的 socket 也带这一位。要把这三种来源分开就得再加判据，一条豁免会变成三条规则的组合，每一条都在读别人的私有约定。

**处置：** 不采用。边界写进蓝图 §2.2.3 第 10 条：目的地址被配置送往代理的对端，连不进选中的应用。出厂名单覆盖私网，所以默认情况下局域网入站照常；把私网从名单里删掉的用户，注释与指南里写明了这条代价。

**重新评估的条件：** 如果要把「局域网流量默认也进引擎」做成出厂默认，这是必须先解决的问题，而且解法不能读 fwmark。目前没有已知的、只凭路由规则的选择器就能认出「这是被接受连接的回包」的办法。

## 22.3 刻意不做，且将来也不做

nftables/iptables 后端、TUN 后端、cgroup attach、SOCKMAP/FD handoff、机型 catalog、eBPF 内域名/规则集、在线学习、flush 系统防火墙链、写全局安全 sysctl、替用户关 Private DNS。理由分散在 §1.3、§3、§19，都不是"暂时不做"。

**rc.7 更正（2026-10-01）：** 上面清单里的「SOCKMAP/FD handoff」不再成立，见第 19 部分之后的 C14 处置。清单里其余各项不变，并新增一项：内核模块（`review-log.md` §0.6.74）。

**`bpf_redirect_peer` 也属于这一类，且更彻底：它不是"我们选择不做"，而是不存在的选项。** 它要求 TC ingress **且**目标设备在不同 netns，本设计是 egress 侧 + 同 netns，两条都不满足（§19）。它一度被我记为延期优化，那是错的。

## 22.4 这一节的判据

一个延期项合格，当且仅当满足全部三条：① 它不在任何 packet 热路径上，或它在热路径上但只新增一个独立分支；② 它插入的 seam 在 0.9.0 里**已经存在且已被使用**（不是为它预留的空抽象）；③ 加入它不需要修改 `flux_abi.h` 之外的任何既有不变量（若需要改 ABI，则必须 bump `FLUX_ABI_MAGIC`，这是允许的）。

这三条是 0.9.0 当时的延期评估准则，不是要求 0.9.1 现在预建 seam。未来若重启任一延期项，必须按当时的真实需求另立增量修订；其中热点代理仍明确需要 ABI 变更。

---
