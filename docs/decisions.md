# 架构决策与平台事实档案

> 本文只保留**仍然影响后续架构与工程判断**的核心决定、已永久否决的路线、实测平台锚点、内核陷阱与外部重评触发器。早期 `0.9.x` 逐轮复核日志、旧数据面实现记录与阶段交接保留在 Git 历史中（`git show 8be517c:docs/history/`）。

## 1. 现行架构定型

### 1.1 数据面（B1+ 加固路由准入）

- **7 级 `FR_ACT_GOTO` 规则分发器（`8990..=8996`）**：按活跃 Android 用户范围减法在 `8990` 生成 `R` 条 `uidrange -> goto 8992` 入口规则；未选应用命中 `8991 -> goto 8996` 一步跳过 4 条协议/端口规则，每族合计 `R + 6` 条规则（`R = 1024` 时较 `4R` 平铺缩减 `4×`）。
- **加权双色 ORTC 路由表（`20260` 流量 / `20261` DNS）**：
  - 按 `w(Direct) = 1, w(Proxied) = 2` 计算最小 FIB 覆盖，`::/128 + ::1/128 -> ::/127` 保留聚合；空 UID 选集发 `0` 条路由，`[network]` 严格按地址族独立排除（当前族默认上行命中被禁用类别时该族发 `0` 条路由；无默认上行的族保留 `RTN_UNREACHABLE` 地板）。
  - 表内由 `throw`、`RTN_LOCAL dev flux0 src <uplink>`（`metric 1`）与 `RTN_UNREACHABLE` fail-closed 地板（`metric 2`）构成。
- **单段 `sk_lookup` Loopback 转向**：数据包经 `lo` 原样本机交付至运行期生成的版本无关 `107` 槽 / `16 B` 栈 `sk_lookup` BPF 程序（`flux_steer`），转向零补丁裁剪官方 `sing-box` 的 4 个透明监听 socket（规范见 [`spec/dataplane.md`](spec/dataplane.md)）。
- **零侵入边界**：`fluxd` 零 C/TLS 依赖、零 `.ko` 内核模块、零 netfilter/TC 钩子、零 VPN 槽位占用、零未选应用每包触碰。

### 1.2 生效期严格 fail-closed 与冷启动门控

- **冷启动能力与未配置门控**：硬件或 SELinux 不兼容、或冷启动未放置 `config/sing-box.json`（`!armed` 且缺失时为干净的 `Inactive` / `direct`、`last_error: null`）时保持直连，避免首装锁死设备。
- **武装后全程 fail-closed**：一旦具备内核能力且 `config/sing-box.json` 有效（含已配置设备的重启），先装入策略路由与 `RTN_UNREACHABLE` 地板再启引擎；此后全程 fail-closed（包括运行期删掉或改坏 `sing-box.json`），直至模块开关关闭、`fluxd stop` 或 `[ssid]` 条件暂停。
- **无守护进程兜底清场**：守护进程未运行时，`fluxd stop` 与 `fluxd disable` 直接按 `RTPROT_FLUX`（`202`）标记扫清内核残留规则与路由（规范见 [`spec/control.md`](spec/control.md)、[`spec/failures.md`](spec/failures.md)）。

### 1.3 配置、密封 `memfd` 交付与多用户隔离

- **两份用户文件**：
  - `config/flux.toml`：仅 5 张扁平表 `[apps]`、`[cidr]`、`[ssid]`、`[network]`、`[log]`（无 `[nodes]`，英文零隐藏键模板，不带 pre-1.0 迁移层）。
  - `config/sing-box.json`：完整无 `inbounds` 的用户 `sing-box` JSONC；新装**不**预写，模块目录提供只读示例 `/data/adb/modules/flux-rs/etc/sing-box.example.json` 与可选用户自运行脚本 `etc/update-subscription.sh`。
- **多用户与出厂策略**：`[network]` 仅 `wifi` / `cellular` 两布尔；裸包名经 `/data/user_de/` 与 `/data/user/`（交叉核对 `/data/system/users/<id>.xml`）覆盖全部活跃 Android 用户，并对第三方应用 `app_id ∈ [10000, 19999]` 同步镜像 Android 13+ SDK Sandbox UID（`app_id + 10000`，即 `20000..=29999`，空黑名单合并为单条 `10000..=29999` 规则）；`[apps]` 出厂 `mode = "blacklist"`、`list = []`（两项系统认证门户包附于注释说明供自选）；默认保留四段私网直连（用户可删），`:53` 强制进表 `20261` 由引擎接管。
- **密封 `memfd` 零落盘配置**：
  - 注入 `flux-in-v4`/`flux-in-v6` 与默认缓存路径后的生效配置全程经 `memfd_create`（优先 `MFD_NOEXEC_SEAL`，`EINVAL` 回退）加 `F_ADD_SEALS`（`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`）以 `-c /proc/self/fd/3` 传给 `sing-box check` 与 `sing-box run`。
  - 不在 `run/` 落盘任何含节点凭据的生成文件（`fluxd check` 同样经内存 `run_check_bytes` 传入密封 `memfd`，即使 `run/` 缺失或只读也可校验；`memfd` 交付已在 `SM-S9180` `SELinux Enforcing` 实测并通过，归档快照见第 3.2 节 `2a3bb06eef40`）。
- **状态投影、WebUI 与目录职责**（规范见 [`spec/interaction.md`](spec/interaction.md)）：
  - `module.prop` 保留 `\n` 转义分隔符（KernelSU / APatch 经 `java_properties` 渲染为两行）并按去重应用数展示选择摘要。
  - `webroot/index.html` 在 `https://mui.kernelsu.org` 原域渲染只读状态卡片，并经 `fluxd open-ui`（`am start --user current`）拉起外部浏览器，不在特权 WebView 内跳转 `http://127.0.0.1` 或向 JS 暴露 `clash_api.secret`。
  - 持久化缓存独立置于 `cache/`（存放 `sing-box.db` 与 rule-set 缓存，无 `cache/sources/`）；`/data/adb/service.d/flux-rs.sh` 薄启动器确保禁用开机时 `fluxd` 仍静默监听 `disable` 开关。

### 1.4 零补丁裁剪 16 KiB 官方引擎构建

- **零 Go 源码补丁重编**：因官方预编 `sing-box` Android 产物仍为 4 KiB 页对齐且携带大量无关标签，`xtask` / CI 从 SHA-256 校验的官方 `SagerNet/sing-box` `<commit>.tar.gz` **零源码补丁**编译（`-mod=readonly`、`GOTOOLCHAIN=local`、`-trimpath`、`-buildvcs=false`）。
- **白名单标签与 16 KiB 链接参数**：
  - 仅启用必需标签 `with_quic,with_wireguard,with_utls,with_clash_api` 及上游条件伴随标签 `with_gvisor,badlinkname,tfogo_checklinkname0`。
  - Android 目标使用 `aarch64-linux-android31-clang`（API 31，与 `fluxd` 一致）及 `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--pack-dyn-relocs=relr -Wl,--build-id=none`。
- **可复现与页大小双门禁**：打包期强制 `flux_core::elf::supports_page_size(&bytes, 0x4000)` 与两次干净 `GOCACHE` 构建字节一致校验；运行期按宿主 `sysconf(_SC_PAGESIZE)` 动态复核。若上游缺陷无法仅靠官方构建标签或链接器参数解决，必须回推上游或重评引擎，禁止携带 Go 源码补丁（规范见 [`spec/engine.md`](spec/engine.md)）。

## 2. 已永久否决的路线

| 方案 | 证伪依据与退出原因 |
|---|---|
| **TC + veth + `bpf_sk_assign`**（rc.1–rc.3） | 物理口需挂载点探测与 `rp_filter`/L2-L3 补头；在 `all.rp_filter=1` 上失效；未选流量也要经过分类器 |
| **`LOCAL_OUT` `.ko` 内核模块**（rc.4–rc.6） | 依赖 8 个不在 `android13-5.15` KMI 白名单中的未导出符号，且强绑定 GKI `vermagic`/CFI 矩阵 |
| **`iptables` / `nftables` TPROXY 与 `fwmark` 第二后端** | 5 代 Stock GKI（5.15–6.18）全线关闭 `CONFIG_NF_TABLES`/`NFT_TPROXY`；`iptables mangle` 与 `netd` 争抢整表锁且 `SIGKILL` 后新增本机 IP 会黑洞未选应用；规则降级至优先级 `17500` 会漏掉调用 `android_setsocknetwork()`（优先级 `16000`）的 Chrome/WebRTC |
| **TUN / VpnService** | 霸占 Android 唯一 VPN 槽位，使银行/办公应用可见 `TRANSPORT_VPN`；gVisor 前已慢 `2.4×–9.2×`，且现行 AOSP `netd.c` 仅豁免 `lo` |
| **cgroup BPF attach** | 与 Android 系统既有 cgroup2 BPF 治理层级冲突，无干净共存边界 |
| **热点共享代理（`hotspot`）** | 源码核对 `aosp-Connectivity/bpf/progs/offload.c:64-247` 证实 IPv6 tether offload 挂在下游 TC ingress，在路由查找前直接 `bpf_redirect` 已建立流至上行；不篡改系统 offload 表即无法代理 IPv6 热点，永久划为非目标 |
| **给 `sing-box` 打源码补丁、强清 OEM 防火墙链、心跳轮询、反检测随机改名/伪造时延** | 违背 [`philosophy.md`](philosophy.md)「诚实、克制、不越界」与 [`engineering.md`](engineering.md)「不轮询、不替系统改全局状态」（仅允许零补丁使用官方构建标签与链接器参数重编） |
| **`fluxd` 内置订阅拉取/解析/模板填充器（`5,042` 行 Rust + `ureq`/`rustls`/`ring`/`base64`/`regex-lite`）** | 因 `sing-box` 不内置 `outbound_providers` 而膨胀成半个 `sub-store`；已彻底退役，改为静态 `config/sing-box.json` + 可选外部脚本 `etc/update-subscription.sh`（0 隐藏契约、0 HTTP/TLS 依赖、0 `ring` C/asm） |
| **直接切换至 `MetaCubeX/mihomo v1.19.35`（现阶段）** | 2026-12 源码与 WSL2 `6.18.58.1` 实测证伪：后置 `IP_TRANSPARENT` 致非本机 VIP `EADDRNOTAVAIL` 变 0 监听僵尸；官方 Android 按 API 34 链接；`!cmfa` 暴露无校验 `POST /upgrade` 与 `PUT/PATCH /configs`；`-tags cmfa` 禁用 `IsSafePath` 并使 `systemResolver=nil`；`COMPATIBLE`/`udp:false` 静默直连泄漏；远端 `proxy-providers` 28-type 黑名单含 `direct`/`tailscale`/`easytier`/`zerotier`；`dns/`/`tunnel/`/`hub/` 零单测；`packet.go:68` 锁泄漏；净代码仅省 `~2.6–3.5k` 生产行（重评条件见第 5 节） |
| **`sing-box` 白名单外的无关构建标签** | `with_tailscale`/`with_ccm`/`with_ocm`/`with_cloudflared`/`with_usbip`/`with_openvpn`/`with_openconnect`/`with_ikev2`/`with_acme`/`with_dhcp` 与透明代理核心无关，却占官方产物 `47.1%` 函数与 `42.0%` `.text`，默认全部拒绝 |
| **`SYS_setresuid` 冒用应用 UID 拉取订阅（`proxy = "auto"`）与 pre-1.0 自我迁移层（`migration`/`toml_edit`）** | 冒用 UID 污染被借用应用的系统流量统计，且在 Android 16 真机上被 `netd` + Samsung `semUidBPF`/Freecess 封禁未安装、无 `3003` 及无存活进程的休眠/禁用应用；正式 `1.0.0` 前维护自我迁移层与双套目录徒增 `~1,000` 行复杂度，均已连同内置订阅管线一并退役 |
| **`FRA_INVERT` 反向 `uidrange` 规则与管理器 WebView 内 `location.replace("http://127.0.0.1:...")` 直跳** | 多用户或多排除拆出 `R >= 2` 段区间时多条 `not uidrange` 取并集恒真、吞没全部 UID（故采用 `8990..=8996` `FR_ACT_GOTO`）；官方 KernelSU/KSU-Next WebView 设 `usesCleartextTraffic="false"` 直接报 `ERR_CLEARTEXT_NOT_PERMITTED`，而放行跳转的 WebView 会将 `window.ksu.exec` Root 桥暴露给外部面板脚本（`bmax121/APatch#1697`） |

## 3. 核实过的平台与实测锚点

### 3.1 五代 Stock GKI 内核配置（`Verified`, 2026-12）

- **五代全线开启**：`android13-5.15`、`android14-6.1`、`android15-6.6`、`android16-6.12`、`android17-6.18` 均启用 `CONFIG_BPF_SYSCALL`、`CONFIG_IP_MULTIPLE_TABLES`、`CONFIG_IPV6_MULTIPLE_TABLES`、`CONFIG_TUN`、`CONFIG_INET_UDP_DIAG`、`CONFIG_INET_DIAG_DESTROY`。
- **五代全线关闭**：均关闭 `CONFIG_NF_TABLES`、`CONFIG_NFT_TPROXY`、`CONFIG_NETFILTER_XT_MATCH_ADDRTYPE`；Linux `6.18` 的 `BPF_PROG_TYPE_NETFILTER` 仍不支持 `sk_assign` 与 socket UID helper。

### 3.2 SM-S9180 真机实测（`Measured`, `5.15.211` / Android 16 / `SELinux Enforcing` / KernelSU `3.3.2`）

- **最新真机回归与空载**：
  - 最新干净提交快照见 [`tools/device/results/2026-12-17-sm-s9180-b1plus.txt`](../tools/device/results/2026-12-17-sm-s9180-b1plus.txt)（归档提交 `2a3bb06eef40`、`rustc 1.97.0`、NDK `27.3.13750724`、`fluxd` `1,153,640 B` 4/4 `PT_LOAD` `0x4000` 同余、裁剪 `sing-box 1.14.9` `42,539,752 B` 7 标签，运行期间暂停并恢复 Android Doze）：`device-suites.sh` 全部通过（`PLANE_OK` + `DAEMON_DEVICE_OK` → `DEVICE_SUITES_OK`，含 `SIGKILL` 后 `PlaneState::Orphaned` 孤儿地板接管与清扫）。本次实测上行为单栈 IPv4 `wlan0`（`v6 None`，已验证缺失 IPv6 上行时的 `RTN_UNREACHABLE` 地板 `[2001:db8:ffff::9]:443: no route`）；实时 `5.15` `tcp6`/`udp6` 捕获未在本次运行覆盖，仍以 WSL2 `6.18` `netns` 与重构前双栈快照 `0aa6f3a`（`2026-12-16`）为锚点；Stock GKI、Magisk/APatch 与 CLAT464 仍为**待验证**。
  - 保留历史双栈快照 [`tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`](../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt)（重构前提交 `0aa6f3a`/`41e3aff` + 官方 `sing-box 1.14.1`）以供查阅此前双栈 IPv6 与 `device-measure.sh` 记录；另在 `183d0c9` + 官方 `sing-box 1.14.9`（早于 `498c836`/`66a4a3c`/`c9df190`，未单独入库原始日志）跑过 `device-suites.sh`（`DEVICE_SUITES_OK`）。下文未在 `2a3bb06eef40` 重跑的微基准与实网切网数字均属 `2026-12-16` 历史基线参考。
  - 历史基线空载：未选 UID 每条规则查找 `5.4–7.4 ns`、每包开销为零；`flux_steer` ARM64 JIT `1,028 B`（4 张 BPF map 共 `40 KiB`）；30 秒静默 `Δutime=Δstime=Δvcs=Δnvcs=0`（`VmRSS` `2.40 / 2.48 MiB`）；`loopback_permission_enabled_map`（`bpftool map dump`）实测为 `false`。
- **规模与耐久**：
  - `2a3bb06eef40` 实测：`9,999` 连续 `/24` 聚合为 `13` 条 IPv4 `TABLE` `throw` 路由（与 Linux `6.18` 一致；重构前为 `16` 条）；`10,000` 非邻接 `/24`（打包 netlink slab）加载 **`319 ms`** / 复核 **`16 ms`** / 删除 **`268 ms`**（对比重构前 `0aa6f3a` `452 / 30 / 362 ms`）。
  - 历史基线（`2026-12-16`）：`10,000` 非邻接 v4+v6 CIDR 加载 `637 ms` / no-op `65 ms`（`VmHWM 7.45 MiB`）；`20,000` 非邻接加载 `1,805 ms` / no-op `93 ms`（`VmHWM 9.90 MiB`）。（Linux 6.18 离线基准证实 `flux-core` 规划仅占 `< 0.3%` 且 netlink 严格线性，2.83× 增幅属设备 / 5.15 侧现象。）
  - 连续 50 次 `reload` 均值 `22 ms`、`ΔFD=0`、`VmRSS` 不涨反降；`512` 路跨 `user 0` 与双开 `user 95` TCP/UDP 并发 `SOCK_DESTROY` `110 ms` 全清（`0` 残留、`64/64` 旁观者 `0` 误杀）。
- **吞吐、故障注入与实网切换**：
  - 同机隔离 `veth` 下未选直连 4 流 TCP `22.12 Gbps`；`sk_lookup + sing-box DIRECT` `7.70–14.53 Gbps`（TCP p50 `+0.79 ms`、UDP 64B `+0.11 ms`）；`SOCKS5` 4 流 `10.02 Gbps`（UDP `1200B` `0.00%` 丢包、`1000/1000` TProxy 源址写回）。
  - 连环 `SIGKILL`/断 `flux0`/损坏配置风暴下 `direct_leak=0`；纯私网 v4 Wi-Fi DNS（`192.168.16.1:53`，无 `fe80::` RDNSS）经表 `20261` 与 `dnsproxyd` 返回 FakeIP。
  - Wi-Fi → 双栈 5G `rmnet_data0` 切换 `765 ms`（切回 `1,731 ms`，零陈旧 IPv6 `src` 残留）；WPA3-SAE `nl80211` `[ssid]` 暂停/恢复、原地 `execveat` 自愈（`0` AVC）与 `bugreport --with-logcat` 脱敏（`0/7` 泄漏）全部实证。
- **Android 16 `semUidBPF` / Freecess 封禁实证**：
  - 真机实测 Android 16 `netd` + Samsung `semUidBPF`/Freecess 直接拦截未安装 UID、无 `3003` 组应用及无存活进程（`live_procs == 0`）的休眠/禁用应用（报 `EPERM`、`ETIMEDOUT` 或 `dnsproxyd` 拒答）。
  - 该发现先终结了 `SYS_setresuid` UID 冒用拉取（`proxy = "auto"`），随后整个内置订阅拉取/解析/模板填充管线一并退役，收敛为静态 `config/sing-box.json` + 可选外部脚本 `etc/update-subscription.sh`。

### 3.3 Linux 6.18 网络命名空间实测（`Measured`, 2026-12）

- **吞吐与分片重组**：B1+ TCP 吞吐 `9,092 MiB/s`（与裸 `127.0.0.1` 的 `8,922 MiB/s` 持平，64 KiB GSO v4/v6）；分片 UDP4/UDP6 `100%` 在本机交付前重组并抵达 `sk_lookup`。
- **源地址删除与跨命名空间 `SOCKMAP`**：源地址被删时内核不自动删除自定义表内的捕获路由（源码见 `fib_semantics.c:1893-1915`、`net/ipv6/route.c:4604-4620`），流因无效源地址被拒；跨 `netns` `SOCKMAP` 逃生舱已实测证伪（SYN-ACK 归属子 `netns` `ehash`）。

### 3.4 App 可检测性边界（`Verified` + `Measured` 6.18, 2026-12）

- **已消除的常规指纹**：无 `TRANSPORT_VPN`、无 `ProxyInfo`、无 NAT 地址改写；Android 11–16 SELinux 封禁 `untrusted_app` 访问 `RTM_GETLINK`、`/proc/net/dev` 与 `/sys/class/net/`，Bionic `getifaddrs()` 仅走 `RTM_GETADDR`，因 `flux0` 零地址且禁用链路本地，`NetworkInterface.getNetworkInterfaces()` 中不出现 `flux0`。
- **诚实公开的可观测信号**（Flux 只承诺无侵入透明与对用户诚实，绝不承诺反检测隐身）：
  - `unpriv_sock_ioctls` 允许的 `SIOCGIFINDEX("flux0")` / `SIOCGIFNAME`；
  - 应用侧 `TCP_INFO` 实测 `pmtu=65535/65536`、`tcpi_rtt=21 µs`（v4）/ `56 µs`（v6）对比远端 TLS 握手 `30–300 ms`（本地终结物理规律）；
  - 示例配置对 `proxy` 规则集启用的 FakeIP（`198.18.0.0/15`、`2001:db8:f::/48`），以及出口 IP/ASN 与 Root 环境本身。

### 3.5 官方 `sing-box` 16 KiB ELF 与裁剪实测（`Verified` + `Measured`, 2026-12）

- **官方预编产物剖析**：
  - `SagerNet/sing-box` 官方 `android-arm64` 产物 `v1.14.9`（`83,375,512 B` / `79.51 MiB`）与 `v1.15.0-beta.1`（`80,643,896 B`）全部 4 个 `PT_LOAD` 段均为 `p_align = 0x1000`（3/4 违反 16 KiB 同余，无法在 16 KiB 页 Android 15/16/17 内核 `execve`）。
  - `.rela.dyn` 含 `377,836 / 377,837` 条未打包 `R_AARCH64_RELATIVE`（`8.65 MiB`，Android 11+ / API 30+ 支持标准 `DT_RELR`）；10 个未使用标签占 `48,260 / 102,513` 个函数（`47.1%`）与 `12.09 / 28.75 MiB` `.text`（`42.0%`）。
- **零补丁裁剪实测**：
  - 按 [`spec/engine.md`](spec/engine.md) 构建 `v1.14.9`（NDK `r27d` API 31，7 标签含 `with_gvisor`），Android 产物降至 `40.57–41.19 MiB`（`go1.27.5` 下 `42,539,752 B`，缩减 `-48.2%..49.0%`，模块整包 ZIP `14.73 MiB` `-42.9%`）。
  - 4/4 `PT_LOAD` 均为 `0x4000` 同余，`RELRSZ = 81,680 B`（重定位段缩减 `111×`），双干净 `GOCACHE` 字节完全一致；宿主空载 `VmRSS` 从 `56.24 MiB` 降至 `37.03 MiB`（`-34.1%`）。
  - 不含 `with_gvisor`（6 标签，`1.15+` 预览）为 `37.29 MiB`；在 `1.14.9` 上 WireGuard `system: false` 实测仍需 `with_gvisor`。

## 4. 已验证内核与 Android 陷阱（勿重蹈覆辙）

| 陷阱 | 现象与根因 | 处置或公开边界 |
|---|---|---|
| **`pidfd_getfd(self)` LSM 短路** | 内核对同线程组 `same_thread_group()` 短路跳过 `security_ptrace_access_check()` / SELinux / OEM LSM，自检假绿而接管真实子进程时 `EACCES` | 隔离能力探针必须 `fork()` 跨进程验证 `pidfd_getfd`（[`spec/dataplane.md`](spec/dataplane.md)） |
| **`ABX\0` 尾随 `<namespaceHashes>`** | Android 14–16 `settings_global.xml`（`ABX\0` 二进制 XML）在 `</settings>` 后附带同级顶层 `<namespaceHashes>` | `flux_core::android` 无 Binder 解析器已兼容合法尾随兄弟节点并拒绝截断/伪造文档 |
| **arm64 5.15 fetching-atomic `-ENOTSUPP`** | Linux `5.15` arm64 BPF JIT 不支持带返回值的原子指令（`BPF_FETCH`），加载即报 `-524`（`-ENOTSUPP`） | `flux_steer` 禁止发出任何原子指令；计数器使用 `PERCPU_ARRAY` 普通 `load64` / `add_imm` / `store64`（[`spec/dataplane.md`](spec/dataplane.md)） |
| **`NLM_F_DUMP_INTR` 与半截 dump 残流** | 并发路由变更触发 `NLM_F_DUMP_INTR`；若中途放弃未读完的 netlink dump，同一 socket 下次请求直接报 `-EBUSY` | 必须读尽至 `NLMSG_DONE` 并重试（最多 16 次），异常中断时自动重开请求 socket；未完备快照绝不驱动删除 |
| **`FRA_INVERT` 多区间并集恒真** | `R >= 2` 段不连续 UID 区间时，多条 `not uidrange` 规则取逻辑或恒真，吞没系统与未选 UID | 永久禁用 `FRA_INVERT`，统一使用 `8990..=8996` 正向 `FR_ACT_GOTO` 分发器 |
| **`sing-box` `box.go:603..659` 监听绑定窗口** | `sing-box check -c` 仅执行 `box.New`；`Start()` 中 `cache-file` 在 `box.go:603` 打开、`inbound` 在 `619` 绑定 4 个 `tproxy` socket、`clash_api` 在 `659` 最后绑定 | `pidfd_getfd` 就绪探测在 `619..659` 即可看到 4/4 socket；运行期启动回滚测试须用 `box.go:603` 前置确定性失败夹具，生产监督通过 `pidfd` 捕获后置崩溃并回滚或退避 |
| **`TCP_TIME_WAIT` 裸 0 字节 `ACK`/`RST`** | 客户端关闭后 `inet_timewait_sock` 不携带 `tw_uid`（按 `uid 0` 控制 socket 发出），收到晚到 `FIN` 时绕过 `uidrange` 向物理上行发出 1 个 0 字节裸 `ACK`/`RST` | 无应用载荷、无 SYN/SNI（FakeIP 亦隐藏真实域名 IP），与 `iptables -m owner` 同源，已在 [`spec/contract.md`](spec/contract.md) 公开 |
| **`SO_BINDTODEVICE` / `IP(V6)_PKTINFO` `oif != 0` 绕过** | 普通 UID（Linux 5.7+ `c427bfec18f2`）显式指定物理上行 `oif` 时，IPv6 因 `RT6_LOOKUP_F_IFACE` 回落上行表，IPv4 因 `ip_route_output_key_hash_rcu` 对 `flowi4_oif != 0` 覆写全部 FIB 错误（含 `unreachable` 地板）并在 `NOARP` 蜂窝口直出 | 纯策略路由无 cgroup/netfilter 钩子架构的结构性公开边界，已在 [`spec/contract.md`](spec/contract.md) 诚实声明 |
| **继承高位非 `CLOEXEC` FD** | `adbd` 或管理器 shell 启动时可能泄漏高位打开描述符（真机曾捕获 `fd=22`），导致锁或管道生命周期被子进程意外延长 | `supervisor` 与 `reactor` 入口及 `fork` 子进程执行 `SYS_close_range` 统一清理高位继承 FD |
| **`rt_iif` 为 `flux0` 而非 `lo`** | `RTN_LOCAL dev flux0` 本机交付在 Linux `6.18.58.1` 上的 `bpf_sk_lookup.ingress_ifindex`（`rt_iif`）为随锚重建变化的 `flux0` ifindex，而非 `lo` | 否决 `ingress_ifindex == lo` 过滤，统一保持单段 `107` 槽地址判定 BPF 程序 |
| **Linux 6.12+ `FRA_DPORT_MASK = 0xffff`** | Linux `6.12+` 回读单端口 `FRA_DPORT_RANGE` 规则时额外附带 `FRA_DPORT_MASK = 0xffff`（`attr 29`） | netlink 规则解码器显式接纳等价全 `1` 掩码，避免误判为外部异己规则触发死循环重写 |
| **`sing-box` `contextjson` 键名大小写折叠** | SM-S9180 真机实测 `sing-box 1.14.9`（Go `strings.EqualFold`）：仅 `type` 鉴别键区分大小写，`Inbounds`、`DNS`、`Servers`、`Inet4_Range` 等结构体字段均折叠解码并生效 | `flux_core::engine_config` 按 Go `EqualFold`（ASCII 小写 + `U+017F` `ſ→s` + `U+212A` `K→k`，采用末键胜出 `next_back`）匹配全部被检结构键并校验所有折叠副本（[`spec/engine.md`](spec/engine.md)） |

## 5. 外部重评触发器

以下条件满足前维持现行架构与零补丁裁剪 `sing-box` 路线，不做投机性预研或双栈并存：

1. **Android 18（`27Q2`）`loopback_permission_enabled_map`**：
   - `android17-qpr2-release/bpf/progs/netd.c:642-653, 806-807, 1023-1028` 已合入校验逻辑（Android 16 真机实测默认 `false`）。
   - 若未来正式启用并拦截 SDK-`27Q2+` 或跨用户 `lo` 流量，将触发全部基于 `lo` 本机交付的数据面重评（跨 `netns` `SOCKMAP` 已证伪，见 [`spec/contract.md`](spec/contract.md)）。
2. **官方 `sing-box` 16 KiB ELF 与标签演进**：若上游官方 `android-arm64` 发布改为原生 `0x4000`（16 KiB）`PT_LOAD` 同余且提供精简标签产物，或 `1.15+` 正式移除 `DEFAULT_BUILD_TAGS_OTHERS` 中的 `with_gvisor` 依赖，可按 [`spec/engine.md`](spec/engine.md) 的条件标签规则自动收缩或复评预编产物直引。
3. **`MetaCubeX/mihomo`**（须上游**同时满足** 4 项条件后方可重评）：
   - ① TProxy 监听器在 `net.ListenConfig.Control` 内前置设置 `IP_TRANSPARENT` / `IPV6_TRANSPARENT`（无需 `ip_nonlocal_bind=1`）；
   - ② 提供独立于 `cmfa` 的 CLI 只读/嵌入 API 开关（关闭 `PUT/PATCH /configs`、`POST /upgrade`、`POST /restart` 而不禁用 `IsSafePath` 或系统 DNS）；
   - ③ `proxy-providers` 改为出站类型白名单并补齐 `dialer-proxy` 环检，同时修复 `packet.go:68` 锁泄漏与 `tunnel.go:691` `udp:false` 静默直连泄漏；
   - ④ 官方提供 `android23+`（或 `android31+`）16 KiB 对齐产物。
4. **`oxi-proxy/clash-rs`**（须**同时满足** 4 项条件后方可重评）：① 达到 `v1.0` 稳定版；② 提供官方 `aarch64-linux-android` 发布；③ 原生支持 Base64/URI `proxy-providers`；④ 将 TProxy UDP 写回从 `SOCK_RAW` / `IPPROTO_RAW` 改为 `IP_TRANSPARENT` `SOCK_DGRAM`。
