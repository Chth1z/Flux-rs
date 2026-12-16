# 架构决策与平台事实档案

> 本文只保留**仍然影响后续架构与工程判断**的核心决定、已永久否决的路线、实测平台锚点与重评触发器。早期 0.9.x 逐轮复核日志、旧数据面实现记录与阶段交接保留在 Git 历史中（`git show 8be517c:docs/history/`）。

## 1. 现行架构定型（B1+ 加固路由准入）

- **唯一数据面**：内核策略路由（按活跃 Android 用户范围减法生成的 `uidrange` + `ipproto` 规则，优先级 `8999` 捕获 `:53`、`9000` 捕获一般流量）→ 表 `20260`/`20261`（保留集与用户直连 `throw` + `RTN_LOCAL dev flux0 src <uplink>` metric 1 + `RTN_UNREACHABLE` 地板 metric 2）→ 经 `lo` 原样交付 → 单段运行期生成的 `sk_lookup` BPF 程序交由官方未修改 `sing-box` 的四个透明监听 socket。零 C 编译、零内核模块、零 netfilter/TC 钩子、零 VPN、零未选应用路径触碰。
- **生效期严格持闭 + 冷启动能力/引导门控**：硬件/SELinux 不兼容或零节点未配置态 fail-loud 直连，避免首装锁死手机；一旦具备能力且候选有效（含带缓存重启），先武装规则与 `RTN_UNREACHABLE` 地板再启引擎，此后全程持闭至开关关闭、`stop` 或 `[ssid]` 暂停。无 daemon 时 `stop`/`disable` 自行清掉带 `RTPROT_FLUX`（`202`）标记的对象。
- **配置与多用户边界**：仅两份用户文件——`config/flux.toml`（英文零隐藏键模板，不带 pre-1.0 迁移层）与 `config/template.json`；`[network]` 仅 `wifi`/`cellular` 两布尔；裸包名经 `/data/user_de/` 覆盖全部活跃 Android 用户，`[apps]` 出厂 `mode = "blacklist"`、`list = []`（两项系统认证门户包附于注释说明供用户自选），保留四段私网直连（用户可删），`:53` 强制进表 `20261` 由引擎接管。生成配置 `run/sing-box.<gen>.json` 仅在 `check`/启动及回滚时落盘，提交激活后立即 `unlink`；`webroot/index.html` 经 `fluxd ui-url` 跳转而不读取含节点密钥的运行配置；持久化缓存独立置于 `cache/`（`sing-box.db`、`sources/<sha256>.raw`），`/data/adb/service.d/flux-rs.sh` 薄启动器确保模块关着开机时 `fluxd` 仍静默监听 `disable` 开关。
- **官方引擎与动态页对齐**：永远原样分发官方未修改 `sing-box`（从不打补丁或重编）；运行期由 `flux_core::elf` 按宿主 `sysconf(_SC_PAGESIZE)` 动态校验 `PT_LOAD` 对齐与同余。
- **订阅拉取边界（严格直连）**：`[nodes] subscriptions` 远端订阅始终由 `fluxd`（`uid 0`）直接拉取，超时 `10s`、重试 `2` 次内置固定。曾试验过的 `[nodes.fetch] proxy = "auto"`（`SYS_setresuid` 冒用选中应用 UID 走本地代理拉取）已永久移除：首个订阅的冷启动本无代理可借，而冒用其他应用 UID 既违背 `philosophy.md §1`（将至多 8 MiB 订阅流量记入无辜应用账下），又在 Android 16 真机上受 OEM 冻结器制约。

## 2. 已永久否决的路线（禁止复活）

| 被否决方案 | 实测/源码证伪依据 |
|---|---|
| **TC + veth + `bpf_sk_assign`**（rc.1–rc.3） | 物理口需挂载点探测与 `rp_filter`/L2-L3 补头；在 `all.rp_filter=1` 上失效；未选流量也要经过分类器 |
| **`LOCAL_OUT` `.ko` 内核模块**（rc.4–rc.6） | 需 8 个不在 `android13-5.15` KMI 白名单中的未导出符号，且强绑定 GKI vermagic/CFI 矩阵 |
| **`iptables` / `nftables` TPROXY 与 `fwmark` 第二后端** | 5 代 Stock GKI（5.15–6.18）全线关闭 `CONFIG_NF_TABLES`/`NFT_TPROXY`；`iptables mangle` 与 `netd` 争抢整表锁，且 `SIGKILL` 后新增本机 IP 会黑洞未选应用；规则降级至优先级 `17500` 会漏掉调用 `android_setsocknetwork()`（优先级 `16000`）的 Chrome/WebRTC |
| **TUN / VpnService** | 霸占 Android 唯一 VPN 槽位，使银行/办公软件可见 `TRANSPORT_VPN`；gVisor 前已慢 2.4×–9.2×，且现行 AOSP `netd.c` 仅豁免 `lo` |
| **cgroup BPF attach** | 与 Android 系统既有 cgroup2 BPF 治理层级冲突，无干净共存边界 |
| **热点共享代理（`hotspot`）** | 源码核对 `aosp-Connectivity/bpf/progs/offload.c:64-247` 证实 IPv6 tether offload 挂在下游 TC ingress，在路由查找前直接 `bpf_redirect` 已建立流至上行；不篡改系统 offload 表即无法代理 IPv6 热点，永久划为非目标 |
| **修改/重编 `sing-box`、强清 OEM 防火墙链、心跳轮询、反检测随机改名/伪造时延** | 违背产品哲学「诚实、克制、不越界」与工程原则「不轮询、不替系统改全局状态」 |
| **`SYS_setresuid` 冒用应用 UID 拉取订阅（`proxy = "auto"`）与 pre-1.0 自我迁移层（`migration`/`toml_edit`）** | 冒用应用 UID 污染被借用应用的系统流量统计，且在 Android 16 真机上被 `netd` + Samsung `semUidBPF`/Freecess 拦截未安装、无 `3003` 及无存活进程的休眠/禁用应用；尚未发布 `1.0.0` 前维护自我兼容迁移层与双套目录名徒增 ~1,000 行复杂度，均已移除 |

## 3. 核实过的平台与实测锚点

- **五代 Stock GKI defconfig（Verified, 2026-12）**：`android13-5.15`、`android14-6.1`、`android15-6.6`、`android16-6.12`、`android17-6.18` 全线开启 `CONFIG_BPF_SYSCALL`、`CONFIG_IP_MULTIPLE_TABLES`、`CONFIG_IPV6_MULTIPLE_TABLES`、`CONFIG_TUN`、`CONFIG_INET_UDP_DIAG`、`CONFIG_INET_DIAG_DESTROY`；五代全线关闭 `CONFIG_NF_TABLES`、`CONFIG_NFT_TPROXY`、`CONFIG_NETFILTER_XT_MATCH_ADDRTYPE`。6.18 `BPF_PROG_TYPE_NETFILTER` 不支持 `sk_assign` 与 socket UID helper。
- **SM-S9180 真机实测（Measured, 5.15.211 / Android 16 / SELinux Enforcing / KernelSU 3.3.2）**：
  - 基线记录 `tools/phase0/results/2026-12-16-sm-s9180-b1plus-c17.txt` 与 2026-12-16 Phase 2 高强度真机压测（`183d0c9` + 官方 `sing-box 1.14.9`）：`device-suites.sh` 全绿（`DEVICE_SUITES_OK`）；未选 UID 每条规则查找代价 5.4–7.4 ns、每包为零；`flux_steer` ARM64 JIT `1,028 B`（4 张 BPF map 合计 `40 KiB`）；30 秒静默 `Δutime=Δstime=Δvcs=Δnvcs=0`（`VmRSS` `2.40 / 2.48 MiB`）。
  - 规模与耐久：`9,999` 连续 `/24` 聚合为 `16` 条路由；`10,000` 非邻接 v4+v6 CIDR 加载 `637 ms` / no-op `65 ms`（`VmHWM 7.45 MiB`）；`20,000` 非邻接加载 `1,805 ms` / no-op `93 ms`（`VmHWM 9.90 MiB`）；连续 50 次 `reload` 均值 `22 ms`、`ΔFD=0`、`VmRSS` 不涨反降；`512` 路跨 `user 0` 与双开 `user 95` TCP/UDP 并发 `SOCK_DESTROY` `110 ms` 全清（`0` 残留、`64/64` 旁观者 0 误杀）。
  - 数据面零抖动 A/B/C（同机隔离 `veth`）：未选直连 4 流 TCP `22.12 Gbps`、`sk_lookup + sing-box DIRECT` `7.70–14.53 Gbps`（TCP p50 `+0.79 ms`、UDP 64B `+0.11 ms`）、`SOCKS5` 4 流 `10.02 Gbps`（UDP `1200B` `0.00%` 丢包、`1000/1000` TProxy 源址写回）；C15 连环 `SIGKILL`/断 `flux0`/损坏配置风暴下 `direct_leak=0`；纯私网 v4 Wi-Fi DNS（`192.168.16.1:53`，无 `fe80::` RDNSS）经表 `20261` 与 `dnsproxyd` 返回 FakeIP；Wi-Fi → 双栈 5G `rmnet_data0` 切换 `765 ms`（切回 `1,731 ms`，零陈旧 IPv6 `src` 残留）；WPA3-SAE `nl80211` `[ssid]` 暂停/恢复、原地 `execveat` 自愈（`0` AVC）、`bugreport --with-logcat` 脱敏（`0/7` 泄漏）全部实证。
  - **真机捕获的 4 项 Android 16 / Linux 5.15 实情与处置**：① `settings_global.xml`（ABX）在 `</settings>` 后附带同级顶层 `<namespaceHashes>`，已修复 `flux_core::android` 解析；② `adbd`/shell 启动继承的高位非 `CLOEXEC` FD（`fd=22`）已用 `SYS_close_range` 清理；③ Android 16 `netd` + Samsung `semUidBPF`/Freecess 封禁未安装 UID、无 `3003` App 及无存活进程（`live_procs == 0`）的禁用/休眠 App（`EPERM`/`ETIMEDOUT`/`dnsproxyd` 拒答），直接促成彻底退役 `SYS_setresuid` UID 冒用拉取（`proxy = "auto"`），回归纯直连拉取；④ 客户端 TCP 关闭进入 `TCP_TIME_WAIT` 后 `inet_timewait_sock` 无 `tw_uid`（经 `uid 0` 控制 socket 发出），若收到晚到 `FIN` 会向物理上行泄出 1 个 0 字节裸 `ACK`/`RST`（无载荷/SYN/SNI，FakeIP 隐藏真实域名 IP），与 `iptables -m owner` 同源，已在 `§2.2.1` 公开。
  - Android 16 `loopback_permission_enabled_map`（`bpftool map dump`）实测为 `false`。
- **Linux 6.18 网络命名空间实测（Measured, 2026-12）**：B1+ TCP 吞吐 9,092 MiB/s（与裸 `127.0.0.1` 的 8,922 MiB/s 持平，64 KiB GSO v4/v6）；分片 UDP4/UDP6 100% 在本机交付前重组并抵达 `sk_lookup`；源地址被删时内核不自动删除自定义表里的捕获路由（源码见 `fib_semantics.c:1893-1915`、`net/ipv6/route.c:4604-4620`），流因无效源地址被拒；普通 UID 调用 `SO_BINDTODEVICE`（Linux 5.7+ `c427bfec18f2`）或 `sendmsg(IP_PKTINFO/IPV6_PKTINFO)` 指定物理上行 `oif` 时，在 `veth` 抓包实测中可同时绕过已武装 `RTN_LOCAL dev flux0` 与 C15 `RTN_UNREACHABLE` 地板——IPv6 因 `RT6_LOOKUP_F_IFACE` 回落至上行路由表直出，IPv4 因 `ip_route_output_key_hash_rcu` 对 `flowi4_oif != 0` 覆写全部 FIB 错误（含 `unreachable`/`prohibit`/`blackhole` 路由与规则）为直出链路路由并在 `NOARP` 蜂窝口（`rmnet_data*`/`ccmni*`/`v4-*`）直接明文出网，属纯策略路由无 cgroup/netfilter 钩子架构的结构性公开边界（`§2.2.1`）。
- **App 可检测性边界（Verified + Measured 6.18, 2026-12）**：B1+ 彻底消除 `TRANSPORT_VPN`、`ProxyInfo`、NAT 地址改写；Android 11–16 SELinux 对 `untrusted_app` 封禁 `RTM_GETLINK`/`/proc/net/dev`/`/sys/class/net/`，Bionic `getifaddrs()` 仅走 `RTM_GETADDR`，因 `flux0` 零地址且禁用链路本地生成，故 **`NetworkInterface.getNetworkInterfaces()` 中不出现 `flux0`**。但对抗性 SDK 仍可通过：① `unpriv_sock_ioctls` 的 `SIOCGIFINDEX("flux0")`/`SIOCGIFNAME`；② 应用侧 `TCP_INFO` 实测 `pmtu=65535/65536`、`tcpi_rtt=21 µs`（v4）/ `56 µs`（v6）对比远端 TLS 握手 `30–300 ms`（本地终结物理规律）；③ 默认模板对 `proxy` 规则集启用的 FakeIP（`198.18.0.0/15`、`2001:db8:f::/48`）；④ 出口 IP/ASN 与 Root 环境本身察觉。因此 Flux 只承诺无侵入透明与对用户诚实，绝不承诺反检测隐身。
- **关键内核/AOSP 纠偏（Verified）**：① `pidfd_getfd(self)` 对同线程组短路跳过 LSM，隔离能力探针必须 `fork()` 跨进程验证；② Android 12+ `/data/system/users/0/settings_global.xml` 使用 `ABX\0` 二进制 XML，由纯 Rust `flux_core::android` 零 Binder 解析；③ Android 18（`27Q2`）`netd.c` `loopback_permission_enabled_map` 为明确的未来架构重评触发器（跨 netns `SOCKMAP` 逃生舱已实测证伪，SYN-ACK 归属子 netns ehash）。
