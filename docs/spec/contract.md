# Flux-rs 产品合同

> **规范性合同** · 状态：**已实现** · 本文使用 **必须 / 禁止 / 应 / 不应 / 可**（对应 RFC 2119 / BCP 14 `MUST / MUST NOT / SHOULD / SHOULD NOT / MAY`）与 **已实现 / 已验证 / 拟 / 待验证**；平台事实按 **Verified / Measured / Inferred** 标注。
> 配套规范：**contract.md** · [`dataplane.md`](dataplane.md) · [`engine.md`](engine.md) · [`control.md`](control.md) · [`interaction.md`](interaction.md) · [`failures.md`](failures.md) · 代码与本文冲突时以本文为准。

本文与 [`../philosophy.md`](../philosophy.md) 或 [`../engineering.md`](../engineering.md) 冲突时，以后两者为准。已定型决策与否决路线见 [`../decisions.md`](../decisions.md)，未闭合发布门禁见 [`../roadmap.md`](../roadmap.md)。

- **数据面概述**：准入由内核策略路由完成，交付经内核回环（`lo`）完成，单个 `sk_lookup` eBPF 程序将已准入流交给引擎透明监听器。Flux 不附带内核模块，不挂载 netfilter 或 TC 钩子，在已建立 TCP 流的后续数据包上不执行任何自有代码。
- **核心产品不变量**：策略生效期间，凡被分配给代理的流，要么经代理出网，要么不能离开设备。直连（Direct）仅来自配置或策略未生效，绝非运行期故障的产物。
- **引用约定**：未注明版本的内核源码引用均指向 `android13-5.15`（`5.15.202`）；最新真机实测记录位于 [`../../tools/device/results/2026-12-17-sm-s9180-b1plus.txt`](../../tools/device/results/2026-12-17-sm-s9180-b1plus.txt)（归档实证提交 `2a3bb06eef40`，裁剪 `sing-box 1.14.9`，SM-S9180 单栈 IPv4 `wlan0` / `v6 None`），并保留 [`../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`](../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt)（重构前提交 `0aa6f3a`/`41e3aff`，官方 `sing-box 1.14.1`）作为此前双栈 IPv6 与 `device-measure.sh` 历史基线。

## 标识与范围

| 项目 | 合同要求 |
|---|---|
| 产品 / 模块 ID | `Flux-rs` / `flux-rs`（安装路径 `/data/adb/modules/flux-rs`） |
| 版本号 | 仅由工作区 `Cargo.toml` 派生（见 [`engine.md`](engine.md)）；规范正文**禁止**硬编码当前版本号 |
| 状态根目录 | `/data/adb/flux-rs`，属主 `root:root`，权限 `0700` |
| 目标 ABI / API | `arm64-v8a` / `aarch64-linux-android`，API 31（编译目标，非运行期门禁） |
| 内核基线 | Linux `5.15`（出厂 Android 13 及以上）。运行期准入**必须**实测真实内核调用，**禁止**按版本号字符串放行 |
| 基础页大小 | 4 KiB 与 16 KiB：`fluxd` 与 `bin/sing-box` 打包期**必须**满足 `PT_LOAD` 对齐 `>= 0x4000` 且 `(p_offset % 0x4000) == (p_vaddr % 0x4000)` 同余；运行期按 `sysconf(_SC_PAGESIZE)` 动态校验 |
| Root 管理器 | Magisk、KernelSU、APatch 共用同一模块包结构 |
| 代理引擎 | 零补丁裁剪官方 `sing-box`：由上游提交源码包编译，仅使用官方构建标签与链接器参数（见 [`engine.md`](engine.md)） |
| 许可证 | Flux-rs 自有代码为 `GPL-3.0-only`；第三方依赖保留各自许可证 |
| 内核接口 | 仅使用标准 UAPI：`rtnetlink`、`bpf(2)`、TUN/TAP、`pidfd_getfd`、`NETLINK_SOCK_DIAG`、`nl80211`；无 KMI 依赖，无私有内核 ABI |

## 核心要求

1. 将 `packageName`（全部活跃 Android 用户）与 `userId:packageName`（指定用户）通过区间减法解析为规范的不相交 UID 区间，并报告共享 UID 合并情况。
2. 通过出站路由查找捕获已选 UID 发起的 IPv4/IPv6 TCP 客户端流及发出的 IPv4/IPv6 UDP 数据报，不改写、不拷贝、不重注入数据包；撤回捕获前**必须**重置正在失去捕获的活跃 TCP 与已连接 UDP 流（见 [`dataplane.md`](dataplane.md)）。
3. **禁止**捕获保留目的地址或本机自身地址；按 `cidr.mode` 指定的方向应用 `[cidr]`。私有地址空间属于用户策略，不属于保留集。`fluxd` 不解析任何域名。
4. 精确捕获已选应用的明文 DNS（含系统解析器代发的查询），无论解析器位于公网、私网还是用户直连列表；未选应用的 DNS 保持不受影响。
5. 端到端保留原始 L3/L4 报文头，交付给 `sing-box` TProxy 入站。
6. 管理引擎的 `check`、启动、候选切换、退出与崩溃恢复。
7. 全部状态迁移由 `rtnetlink`、`inotify`、`pidfd`、`signalfd`、控制套接字与 `timerfd` 驱动。**禁止**周期性轮询（有界一次性 SSID 重试定时器见 [`control.md`](control.md)）。
8. 实施冷启动能力/引导门禁与武装后 fail-closed 语义：武装前若 `config/sing-box.json` 缺失（干净 `Inactive`，`last_error: null`）、设备不具备能力或配置无效（显式报错直连），保持直连；一旦具备能力且有效 `config/sing-box.json` 通过 `sing-box check`，**必须**在启动 `sing-box run` **之前**武装策略，并保持生效直至禁用、`stop` 或 `[ssid]` 暂停。
9. 产出单一、可复现的模块 ZIP，严格符合 16 项白名单（见 [`engine.md`](engine.md)）。
10. 校验用户拥有的 `config/sing-box.json`，在内存中注入两个 TProxy 入站与隐式默认缓存路径，并仅通过密封匿名 `memfd` 交付生效 JSON；**禁止**修改用户文件或将生效 JSON 写入磁盘。

## 非目标

以下能力永久不在范围内：

- **转发与非客户端流量**：热点/网络共享转发流量（Android IPv6 tether offload 在 `aosp-Connectivity/bpf/progs/offload.c:64-247` 于 TC ingress 阶段、路由查找之前重定向已建立 IPv6 TCP 与全部 UDP；`[network] hotspot` **必须**解析失败）；局域网入站与桥接；入站 TCP 服务端代理。
- **非 TCP/UDP 传输**：ICMP、ICMPv6、ESP 及除 TCP/UDP 外的任何传输层协议。
- **VPN 与多拓扑**：VPN TUN 嵌套、接管或绕过；网关、旁路由、容器或多 netns 部署。
- **替代内核路径**：任何 `.ko` 内核模块；`nftables`、`iptables`、netfilter 钩子、TPROXY-mark 后端或运行期后端选择器；TC 或 XDP 程序；TUN 后端或用户态 TCP/IP 栈；任何 cgroup BPF 挂载（含子级 `SETSOCKOPT` 与 `POST_BIND`）。
- **eBPF 策略与多核**：在 eBPF 内实现域名、DNS、SNI、rule-set 或节点逻辑；多代理内核或插件体系。
- **界面、订阅与补丁**：Flux 自建 WebUI 或 Clash 代理层；内置订阅拉取、URI/provider 解析、节点精炼或模板空组填充；对 `sing-box` 携带 Go 源码补丁；基于在线学习或流量统计生成策略。
- **平台与兼容**：Recovery 模式安装；32 位、x86 或 riscv 目标；宽泛 SELinux 策略补丁；替换 AOSP BPF 程序或清空系统 qdisc/规则；旧版迁移或兼容框架。
- **对抗隐身**：面向对抗性应用的反检测隐身承诺。

## 按应用 DNS 与引擎层精细路由

### 系统解析器归属（`fchown`）

**Verified**（AOSP `DnsResolver` 与 Linux `5.15.202`）：`DnsProxyListener` 读取请求方对端 UID，`res_send.cpp:789,1092` 选择 `statp->enforce_dns_uid ? AID_DNS : statp->uid`，`resolv_tag_socket()`（`resolv_private.h:245-256`）调用 `fchown(sock, uid, -1)`（`getaddrinfo.cpp:1330` 在 `uid > 0 && uid != NET_CONTEXT_INVALID_UID` 时同理）。

Linux 在 `sockfs_setattr()` 处理 `ATTR_UID` 时同步更新 `sk->sk_uid`（`net/socket.c:591-605`，commit `86741ec25462`），出站路由查找将其写入 `flowi_uid`（`net/core/fib_rules.c:280-281`、`net/ipv4/udp.c:1242`、`net/ipv6/udp.c:1476`、`include/net/route.h:303`、`net/ipv6/tcp_ipv6.c:277`）。
相比之下，`iptables -m owner` 读取 `file->f_cred->fsuid`，无法感知 `fchown`。

| DNS 发送方 | `flowi_uid` | 是否捕获 |
|---|---|---|
| 已选应用自有套接字（直连 `:53`、Cronet） | 应用 UID | 是 |
| 已选应用调用 `getaddrinfo()`（明文 UDP/TCP `:53`） | 应用 UID（经 `fchown`） | 是 |
| 未选应用 | 应用 UID（未命中规则） | 否 |
| 系统 Private DNS（DoT/DoH） | `AID_DNS`（`1051`） | 否 |
| `sing-box` 上游 DNS | `0`（root） | 否 |
| 发往链路本地或回环解析器的任何查询 | — | 否 |

### 五项残余 DNS 边界

用户文档**必须**明确说明以下五项边界（四项不捕获边界与一项本地域名后果）：

1. **Private DNS（DoT/DoH）**：AOSP 将加密 DNS 套接字标记为 `AID_DNS`（`1051`；`DnsTlsSocket.cpp:82`、`DnsTlsTransport.cpp:107`、`PrivateDnsConfiguration.cpp:593`），复用共享的 `:853`/`:443` 连接。Flux **禁止**修改 `private_dns_mode`。
   `flux_core::android` 无 Binder 解析 `/data/system/users/0/settings_global.xml`：支持 Android 12+ `ABX\0` 二进制 XML（含 Android 14–16 位于 `</settings>` 后的顶层同级 `<namespaceHashes>`）与纯文本 XML 回退。
   缺失 `private_dns_mode` 行时按 `DefaultOpportunistic`（Android 9+ 默认值）处理；格式损坏或不可读时静默退化。只要结果不为 `off`，`status` 与 `check` **必须**输出告警 `"system private DNS is on; name resolution bypasses Flux"`。
2. **`enforce_dns_uid`**：当 OEM 或网络启用 `ResolverOptionsParcel.enforce_dns_uid` 时，明文 DNS 也使用 `AID_DNS` 且静默不被捕获。Flux 无法逐包检测该情形；表现为系统解析查询不再命中域名规则，而数据流仍走代理。
3. **mDNS**：`224.0.0.251:5353` 与 `[FF02::FB]:5353` 落在保留组播段（`224.0.0.0/4`、`ff00::/8`），保持直连。
4. **链路本地与回环解析器**：如 `fe80::1%wlan0` 与 `127.0.0.53` 属于保留前缀，保持直连。私有 RFC 1918 与 ULA 解析器（如 `192.168.1.1:53`）**不在**此边界内；端口 53 规则将其送入表 `20261` 并进入引擎。
5. **仅限本地解析的主机名**：由于已选应用的端口 53 查询经表 `20261` 绕过 `[cidr]`，仅局域网解析器知晓的名称（如路由器、NAS）会进入 `sing-box` DNS；如需解析，用户**必须**在 `config/sing-box.json` 的 `dns.rules` 中显式转发。

### 引擎 `:53` 处理与 `package_name` 规则

Flux **禁止**向 `config/sing-box.json` 自动注入 `route.rules`。但 `etc/sing-box.example.json` **必须**包含 `{"action": "sniff"}` 与匹配 `port: 53` 或 `protocol: dns` 的 `hijack-dns` 规则；当用户配置缺少 `:53` 处理时，`fluxd check` **必须**发出告警而非拒绝启动（见 [`failures.md`](failures.md)）。

由于源 IP 与端口从未被改写，独立运行的 Android `sing-box` 通过 `NETLINK_SOCK_DIAG`（读取反映 `fchown` 的 `idiag_uid` = `sock_i_uid(sk)`）与 `/data/system/packages.xml` 解析包名（**Verified**，`route/network.go:175-192`、`common/process/searcher_android.go`）。用户**可**在 `route.rules` 与 `dns.rules` 中编写 `package_name` 与 `process_name` 规则；Flux 仅决定**是否**捕获，**禁止**注入包名规则。

## 选择身份、目的列表与容量上限

- **UID 映射**：裸 `packageName` 匹配全部活跃 Android 用户（`0`、工作资料 `10`、私密空间 `11+`、应用双开 `95`/`999`，无 Binder 扫描 `/data/user_de/` 与 `/data/user/` 并核对 `/data/system/users/<id>.xml`，见 [`control.md`](control.md)）；`userId:packageName` 仅匹配指定用户。内核身份为 `UID = userId * 100000 + appId`。
- **root 与平台 UID**：`appId` `0` **必须**拒绝。`[10000, 19999]` 之外的其他 UID（如 `android` `1000`、`com.android.shell` `2000`）允许选择，但 `check` 与 `status` **必须**告警并说明影响（且**禁止**对其做 SDK Sandbox 镜像）。
- **SDK Sandbox 镜像与黑名单区间减法**：对第三方应用 `appId ∈ [10000, 19999]`，Flux **必须**同步镜像 Android 13+ SDK Runtime 沙箱 `appId + 10000`（即 `20000..=29999`，AOSP `Vpn.java` / `ConnectivityService` 同语义；去重应用计数 `AppSelectionSummary` 仍仅按基础 `appId` 统计）。对每个活跃用户 `u`，`blacklist` 模式从 `[u * 100000 + 10000 ..= u * 100000 + 29999]` 减去被排除 UID 及其镜像（空列表合并为每用户 1 条区间规则；不卷入 `0..=9999` 平台 UID，且新安装应用无需增改规则即可立即生效）。
- **缺失包（模式不对称）**：缺失包输出告警 `app_not_installed:<pkg>`（在 `blacklist` 模式下，若标准认证门户两个包 `com.google.android.captiveportallogin` / `com.android.captiveportallogin` 中已安装其一，缺席的兄弟包静默免警）；在 `blacklist` 模式或 `whitelist` 至少命中一个已安装包时为非致命。非空 `whitelist` 解析后得到零个已安装 UID 时，**必须**拒绝并返回 `selector_empty_after_resolve`。
- **身份边界**：共享 UID 会捕获该 UID 下全部包，`check` 与 `status` **必须**列出全部共享包名。应用 Zygote（`90000..=98999`）、隔离进程（`99000..=99999`，均无 `AID_INET` 联网权限）与临时子 UID 保持排除。注意 `sing-box` 自身的 `package_name` 匹配基于 `uid % 100000`，因此 SDK Sandbox（`20000..=29999`）流量进入引擎后仍按域名/IP/`final` 规则转发，但未必映射回宿主包名。系统服务代发流量（`DownloadManager`、`MediaProvider`、跨 Binder 传递的套接字）携带发送方 UID，不被捕获（明文 DNS 是经 `fchown` 的唯一例外）。选中 VPN 应用会捕获其外层套接字，`fluxd check` **应**在可检测时告警（见 [`control.md`](control.md)）。
- **目的列表（`[cidr]`）**：以路由形式写入内核 FIB（最长前缀匹配），仅用于避免已知无意义的用户态往返。文档**必须**明确两项边界：（1）仅限目的 IP，不包含域名；（2）评估位于 `sing-box` **之前**且为最终决定——直连 IP 即使命中 `sing-box` 代理规则也不会进入引擎（端口 53 查询除外，其走表 `20261`）。

以下容量上限**必须**严格执行；超限时**必须**拒绝整个候选配置，**禁止**截断：

| 对象 | 常量 | 上限 | 说明 |
|---|---|---:|---|
| 配置应用条目 / 规范 UID 区间 | `MAX_UID_RANGES`（`flux-core/src/admission.rs`） | `1024` | `R + 6` `FR_ACT_GOTO` 下最坏每族 `1030` 条规则 |
| 用户目的前缀 | `MAX_CIDRS`（`flux-core/src/admission.rs`） | `65 536` / 族 | 下发前经加权双色 ORTC 压缩 |
| 本机自身地址 | `SELF_CAPACITY`（`flux-core/src/steer.rs`） | `1024` / 族 | 溢出时同步失败并返回 `self_addresses:E2BIG` |

## 信任边界

受信任对象：设备 root、root 管理器、`/data/adb/modules/flux-rs`、本地管理员及 `config/sing-box.json`（视为代码级配置；`sing-box check` 仅校验语法与 schema，不提供沙箱隔离）。**不**防御第二个恶意 root。

非特权本地进程无法窃取已捕获流：`flux_steer` 仅从 root 写入的 `flux_listeners` 中按套接字身份选取目标，空槽返回 `SK_DROP` 而不回落至普通监听表（唯一极短例外见下方 `RTM_NEWADDR` 到达竞态）。非特权进程仅能在无引擎占用时抢占监听端口（属拒绝服务，由 `status` 报告，不会造成流量劫持）。

## 数据路径与失败语义

### 报文路径

```text
已选应用: connect() / sendmsg()
 └─(1) 出站路由查找（优先级 8990..=8996，表 20261/20260；见 dataplane.md）
        8990 uidrange ∋ sk_uid -> goto 8992 | 8991 from all -> goto 8996
        8992/8993 tcp|udp dport 53 -> 20261 | 8994/8995 tcp|udp -> 20260 | 8996 nop
        throw       -> -EAGAIN，继续匹配 Android netd 规则（10000+）-> Direct
        local       -> dev flux0 src <uplink> metric 1 -> lo, RTCF_LOCAL / RTF_LOCAL
        unreachable -> metric 2 -> -EHOSTUNREACH（local 路由缺失时生效）
 └─(2) lo: loopback_xmit 保留 dst、报文头与 GSO 状态（接收侧不重查路由）
 └─(3) 接收侧套接字查找（TCP SYN 未命中 ehash；UDP 未命中已连接套接字）
        flux_steer (sk_lookup): dst ∉ self ∧ src ∈ self -> flux_listeners[slot]
        空槽或 bpf_sk_assign 失败 -> SK_DROP（计入 miss / error）
 └─(4) sing-box TProxy 入站（flux-in-v4 / flux-in-v6）
        TCP 目的 = accepted socket LocalAddr()；UDP 目的 = IP(V6)_RECVORIGDSTADDR cmsg
 └─(5) sing-box 出站（uid 0，未选中）-> Android 原生路由
```

**Verified**（`5.15.202`）：
- `FR_ACT_GOTO` 跳转至 `rule->target`（`net/core/fib_rules.c:308-323`），`FR_ACT_NOP` 顺序前进（`:305-306`），`throw` 返回 `-EAGAIN`（`:329`），`unreachable` 返回 `-EHOSTUNREACH`（`net/ipv4/fib_semantics.c:126-129`）。
- `local` 赋予 `prefsrc` 并以 `RTCF_LOCAL`/`RTF_LOCAL` 经 `lo` 发送（`net/ipv4/route.c:2812-2830`、`net/ipv6/route.c:1010-1014`）；`loopback_xmit` 保留 `dst`（`drivers/net/loopback.c:83`）。
- `sk_lookup` 在监听哈希之前、TCP ehash 与 UDP 已连接精确查找之后运行（`include/net/inet_hashtables.h:357`、`net/ipv4/udp.c:517-522`、`net/ipv6/udp.c:263-268`）。

### 武装后策略结果

当冷启动全部前置条件满足（初始 netns、隔离探针确认内核/SELinux 能力、有效 `flux.toml` 与 `packages.list`、页大小兼容的 `bin/sing-box`、有效且通过 `sing-box check` 的 `config/sing-box.json`），且开关开启、无 `[ssid]` 暂停时，策略在启动 `sing-box run` **之前**进入生效态，并跨越崩溃、重载、错误编辑与 `SIGKILL` 保持生效，直至开关关闭、`stop` 或 `[ssid]` 暂停：

| 流分类 | 结果 |
|---|---|
| 直连（未选 UID、非 TCP/UDP、保留/本机/用户直连、`[network]` 类别关闭） | **Direct** — Android 原生路由 |
| 代理，且已提交引擎代次 | **Proxied** |
| 代理，且无已提交代次（启动中、切换中、崩溃、候选被拒） | **Held** — `SK_DROP`（计为 `miss`）；不直连，也不交付旁观套接字 |
| 代理，且无 `local` 路由（守护进程死亡、锚不可用、该族无上行） | **No route** — `unreachable` 地板返回 `EHOSTUNREACH` |
| 代理，引擎监听开启但事件循环卡死 | 不可检测（无心跳）；新流停滞 |

用户文档**禁止**宣称故障会自动回落直连或永不影响联网。准确表述为：**被选中的应用要么经代理出网，要么离线，具体状态见 `status`。**

### 直连、隔离（Held）与无路由情形

- **策略未生效（内核零残留，全部直连）**：`disable` 存在或不可读、`stop`、`[ssid]` 暂停；`late_start` 之前；冷启动门禁未通过（`config/sing-box.json` 缺失时为干净未配置 `Inactive` 且 `last_error: null`，其余为显式错误码）；处于非初始 netns。
- **短暂直连窗口（已公开）**：（1）`netd` 重启会清空全部优先级 `> 0` 的规则（`RouteController.cpp:1253-1258`），直至删除事件触发重新调和；（2）首次武装期间内核拒绝某次写入时，尚未写入的 UID 暂为直连直至重试完成。
- **隔离（`SK_DROP`）**：防止回落至绑定同端口的任意通配旁观套接字。IPv4 下 `SYN` 被静默丢弃（非透明套接字无法以不在 `local` 表的外部地址发包，`net/ipv4/devinet.c:150-168`），若下一代次及时提交，应用重传可继续连上；IPv6 下 `SYN` 被拒绝。
- **无路由**：`unreachable`（metric `2`）立即返回 `EHOSTUNREACH`。在上行地址消失至调和改写 `local` 路由之间，内核以 `ENETUNREACH` 拒绝连接（`net/ipv4/route.c:2729-2733`）。
- **解除隔离**：提交引擎代次使 **Held** 转为 **Proxied**。守护进程死亡后由监督进程重启调和；无监督进程时，`fluxd stop`、`fluxd disable`、重装模块包或重启会清除带标记地板。

### 已公开结构性边界

1. **仅限本机发起流**：热点转发流无发起套接字 UID，且被 Android IPv6 tether offload 绕过（`[network] hotspot` 解析报错）。
2. **显式 `oif`（`SO_BINDTODEVICE`、`IP_PKTINFO` / `IPV6_PKTINFO`）**：自 Linux `5.7`（`c427bfec18f2`）起 `SO_BINDTODEVICE` 可由非特权进程调用，`*_PKTINFO` 始终非特权。
   设置 `oif != 0` 会**同时**绕过 `RTN_LOCAL dev flux0` 与 `RTN_UNREACHABLE` 地板（**Measured**，Linux `6.18` `veth`，2026-12-16）：
   - IPv6 因 `RT6_LOOKUP_F_IFACE` 失败回落（`-EAGAIN`）至上行表。
   - IPv4 `ip_route_output_key_hash_rcu` 将 FIB 错误（含 `unreachable`/`prohibit`/`blackhole`）覆写为从 `oif` 直出的链路路由（在 `NOARP` 蜂窝口 `rmnet_data*`/`ccmni*`/`v4-*` 直接出网，在以太网/Wi-Fi 发送 ARP）。
   - 因此 Flux 防护的是**合作应用**免于意外泄漏，而非主动调用 `SO_BINDTODEVICE` / `*_PKTINFO` 绕过策略路由的对抗性应用。
3. **关闭后 TCP `TIME_WAIT` 裸 `ACK`/`RST`**：`inet_timewait_sock` 无 `tw_uid`；迟到 `ACK`/`RST` 回复经每 netns 控制套接字（`UID 0`）发出并绕过 `uidrange`，向上行发送 0 字节裸包（无载荷、无 `SYN`、无 SNI；**Measured**，SM-S9180 `rmnet_data0` IPv6，2026-12-16）。FakeIP 隐藏远端 IP；字面 IP 流会暴露 `dst:dport`。
4. **`RTM_NEWADDR` 到达竞态**：内核分配新地址与写入 `flux_self4`/`flux_self6` 之间的极短窗口内，`flux_steer` 暂不识别该新源地址，可能返回 `SK_PASS`（理论上 UDP 报文可落向绑定同端口的通配旁观套接字）。因 `bpf_sk_lookup.ingress_ifindex` 直到 Linux `5.17` 才引入，为维持单一 `107` 槽 `5.15+` 版本无关程序，此竞态保留为已公开边界（见下方「依赖的内核机制」）。
5. **引擎事件循环卡死与 `disable` 瞬时 `EIO`**：在**禁止**周期探测的前提下，事件循环卡死不可检测（引擎进程死亡则自动清空 `SOCKMAP` 槽位）。另当 `/data/adb/modules/flux-rs/disable` 的 `symlink_metadata` 返回非 `ENOENT` 错误（如瞬时 `EIO`）时，为避免用户关闭开关后被永久断网，Flux 将其视为 `Presence::Unreadable`（非启用）并撤回策略（见 [`failures.md`](failures.md)）。
6. **按应用流量统计**：代理后的上行字节计入上行接口上的 `UID 0`；`(app UID, lo)` 与无接口维度的 `TrafficStats` 记录回环段。
7. **`[network]` 作用域与 QoS/DSCP**：`[network]` 仅检查各族**默认**网络；`[interfaces]` 与 `[capture]` **必须**解析失败。物理接口 DSCP（`dscpPolicy`）与厂商 QoS 仅能看到引擎的 root 套接字。
8. **`lo` 上的 netfilter 与 Android cgroup 防火墙**：已捕获流在 `lo` 上经过 `OUTPUT`/`INPUT` 并持有独立于引擎出站的 conntrack 条目。Android cgroup 属主防火墙在 `lo` 上继续生效，但豁免 `BACKGROUND_MATCH`（`netd.c:476`）。
9. **Android 18（`27Q2`）回环访问检查（重评触发器）**：`netd` 出站程序检查新回环流（`android17-qpr2-release/bpf/progs/netd.c:642-653,806-807,1023-1028`）。Android 16（SM-S9180）上 **Measured** `loopback_permission_enabled_map[0] == false`，每条新流执行两次 `sk_lookup`。
   若 Android 18（`27Q2`）将该标志翻转为 `true`，将在所有基于 `lo` 的 TProxy 架构上丢弃缺少 `USE_LOOPBACK_INTERFACE` 的 SDK-`27Q2+` 应用及跨用户资料的回环 TCP `SYN`/`SYN-ACK` 与 UDP（跨 netns `SOCKMAP` 已证伪，因 `SYN-ACK` 归属子 netns ehash）。
   该翻转为明确外部重评触发器（见 [`../decisions.md`](../decisions.md)、[`../roadmap.md`](../roadmap.md)）。
10. **来自代理目的地的入站连接**：已选应用的回复按目的地址路由至 `local`，当对端位于代理前缀内时连接失败（这也是私网默认直连的原因）。
11. **粗粒度隔离与强杀重置**：隔离期间，交给引擎的目的地即使在 `sing-box` 内规则为 `DIRECT` 也会被隔离。遭 `SIGKILL` 的守护进程无法执行 `SOCK_DESTROY`；引擎经 `PR_SET_PDEATHSIG` 终止，地板拦截新流。
12. **应用可检测性**：消除了 `TRANSPORT_VPN`、`ProxyInfo`、NAT 改写及 `NetworkInterface.getNetworkInterfaces()` 暴露（零地址 `flux0`），但**不**隐藏于 `SIOCGIFINDEX("flux0")`、`TCP_INFO`（`pmtu=65535/65536`、微秒级本地 `tcpi_rtt`）、FakeIP 网段、出口 IP/ASN 或 root 检测。

### 未选流量开销

未选流量**零逐包开销**，仅有两项按查找开销：（1）每次路由查找在 `8990..=8991` 至多评估 `R + 1` 条规则（**Measured** SM-S9180：`5.4–7.4 ns`/条）；（2）仅在监听查找（TCP `SYN`、未连接 UDP）运行一次 `flux_steer`，经内联回环/链路本地检查或至多一次哈希查找后返回 `SK_PASS`。

### 自捕获不可构造性

由于策略是白名单，自捕获在结构上不可构造：`appId` `0` **禁止**出现在任何下发 UID 区间中，且 `sing-box` **必须**以 `UID 0` 运行。无套接字查找携带 `UID 0`（默认不捕获）；引擎上游连接与 DNS 携带 `UID 0`；发往应用的回复命中优先级 `0` 的 `local` 表且携带 `UID 0`；`flux_steer` 仅接管 `dst ∉ self ∧ src ∈ self`。

### 回环交付特性

| 特性 | `lo` 上行为 |
|---|---|
| TCP GSO / 校验和 | 64 KiB 超级帧整帧通过（`NETIF_F_GSO_SOFTWARE`）；跳过校验和（`NETIF_F_HW_CSUM`、`NETIF_F_RXCSUM`） |
| UDP `UDP_SEGMENT` | 按单个数据报交付（**Measured** SM-S9180） |
| 原始目的 / 源地址 | TCP 为 `LocalAddr()`，UDP 为 `ORIGDSTADDR` cmsg；未绑定时源为路由 `prefsrc` |
| `TIME_WAIT` `SYN` 复用 | 通过同一查找路径回收复用（**Measured** SM-S9180） |
| 未连接 UDP 写回套接字 | 不抢占 `sk_lookup`（**Verified**，`net/ipv4/udp.c:517-522`） |
| IP 分片 | 在套接字查找前重组完成（**Measured**，Linux `6.18`，IPv4/IPv6） |
| 空槽 | IPv4 丢弃 `SYN`；IPv6 拒绝 `SYN` |

## Android 平台事实

- **`netd`、fwmark 与 RPDB**：`netd` 将 netId 与权限位打包进 32 位 fwmark，规则位于 `10000–32000`（`RouteController.h:34-85`，显式网络规则位于 `16000`）。Flux **禁止**读写 fwmark、虚构私有 mark、改动 `netd` 规则或假定 `main` 为活动表。Flux 位于 `8990..=8996` 并以 `UID 0` 查询路由。`netd` 重启会清空优先级 `> 0` 的全部规则，Flux 收到删除事件后自动补回。
- **根 cgroup `SOCK_ADDR`**：快照观测为空，但无法保证与动态 `flags=0` 的 AOSP 挂载共存。Flux **禁止**挂载任何 cgroup BPF 程序，也**禁止**在 cgroup 间迁移应用或引擎。
- **CLAT464**：已选 IPv4 流在进入 `v4-*` 前被 Flux 捕获（不经翻译）；引擎 IPv4 出站原生走 `v4-*`。`v4-<base>` 继承 `<base>` 的上行类别。
- **VPN / TUN**：Flux 位于 `8990..=8996`，优先于 `netd` 的 `SECURE_VPN`（`12000`/`13000`）、`PROHIBIT_NON_VPN`（`12500`，Always-on VPN「阻止未经 VPN 的连接」）与 `BYPASSABLE_VPN`（`20000+`）规则。未选应用经 `8991 -> 8996` 正常进入系统 VPN；**已选应用及其 `:53` DNS 会先命中 Flux 并经 `sing-box`（`UID 0`）走底层物理上行，从而绕过 `PROHIBIT_NON_VPN` 锁死**，仅命中 `throw` 的网段（如 RFC 1918 内网）继续落入系统 VPN。因出厂 `[apps]` 为空黑名单，需走系统 VPN 的应用及 VPN 应用本身**应**加入排除列表。`flux0` 无地址且被 `netd` 忽略。
- **显式网络与认证门户**：`android_setsocknetwork()` 的 fwmark 规则位于 `16000`（低于 Flux），因此 `sing-box` 从默认 root 网络拨号，不继承应用 netId（裸 CLI 不支持 `network_strategy`；`SO_BINDTODEVICE` 则完全绕过）。`Active` 仅表示本地捕获已武装，**不**证明互联网或代理可达。
  `module/flux.toml` 默认 `list = []`，并在注释中提供 `com.google.android.captiveportallogin` 与 `com.android.captiveportallogin`。`sing-box` 的 `DIRECT` 出站仍新建 root 套接字；`type: local` DNS 不继承 Android 每网络 DNS。Flux 不添加门户模式或网关轮询，协议与 DNS 策略留在 `config/sing-box.json`。
- **GKI、OEM、SELinux 与 Root 管理器**：不维护设备目录，无 KMI 依赖，**禁止**注入宽泛 sepolicy。激活前运行隔离能力探针（`unshare(CLONE_NEWNET)` 线程 + 跨进程 `fork()` `pidfd_getfd`，见 [`dataplane.md`](dataplane.md)）。
- **4 KiB 与 16 KiB 页大小**：官方预编译 arm64 `sing-box`（`v1.14.9`、`v1.15.0-beta.1`，**Verified** 2026-12）仍为 `p_align = 0x1000`（3/4 段在 16 KiB 下不同余）。
  `fluxd` 与 `bin/sing-box` 均以同一组链接参数 `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--pack-dyn-relocs=relr -Wl,--build-id=none` 构建（`.cargo/config.toml` 提供裸 `cargo` 便捷默认值，但会被 `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS` 整体覆盖，仍以 `cargo xtask` 与 ELF 校验为准），打包期以 `flux_core::elf::supports_page_size(&bytes, 0x4000)` 校验，运行期按 `sysconf(_SC_PAGESIZE)` 校验；冷启动不兼容时显式报错直连，返回 `unsupported_page_size:<ps>`。
- **网络命名空间**：`fluxd` 与 `sing-box` **必须**运行于初始 netns。启动时比对 `/proc/self/ns/net` 与 `/proc/1/ns/net` 的 inode；不一致则保持 `Inactive` 直连并报告 `netns_mismatch`（Magisk 挂载命名空间不是 netns）。

## 依赖的内核机制

**Verified**（五代 stock GKI defconfig：`android13-5.15`、`android14-6.1`、`android15-6.6`、`android16-6.12`、`android17-6.18`）：
均开启 `CONFIG_BPF_SYSCALL=y`、`CONFIG_IP_MULTIPLE_TABLES=y`、`CONFIG_IPV6_MULTIPLE_TABLES=y`、`CONFIG_INET_UDP_DIAG=y`、`CONFIG_INET_DIAG_DESTROY=y`、`CONFIG_TUN=y`（`5.15` 下 `SOCKMAP` 仅依赖 `CONFIG_BPF_SYSCALL`）；均关闭 `CONFIG_NF_TABLES`、`CONFIG_NFT_TPROXY` 与 `CONFIG_NETFILTER_XT_MATCH_ADDRTYPE`。`6.18` 下 `BPF_PROG_TYPE_NETFILTER` 缺少 `sk_assign` 与 socket UID helper。

| 机制 | `5.15` 参考位置 | 用途 | 失败后果（冷启 / 已武装） |
|---|---|---|---|
| 策略规则（`FR_ACT_TO_TBL`、`FR_ACT_GOTO`、`FR_ACT_NOP`；`FRA_UID_RANGE`、`FRA_IP_PROTO`、`FRA_DPORT_RANGE`、`FRA_PROTOCOL`） | `net/core/fib_rules.c:305-323`、`net/ipv4/fib_rules.c:191-199`、`net/ipv6/fib6_rules.c:333-341` | UID 准入、未选跳过、协议/端口分发、归属标记 | 直连 / 保留既有策略（`held`） |
| 带 metric 的 `RTN_THROW`、`RTN_LOCAL`、`RTN_UNREACHABLE` | `net/ipv4/fib_semantics.c:126-137`、`net/ipv4/route.c:2812`、`net/ipv6/route.c:1010-1099` | 直连、捕获、fail-closed 地板 | 直连 / 保留既有策略（`held`） |
| 带 `RTA_UID` 的 `RTM_GETROUTE` | `net/ipv4/route.c:3305-3335` | 查询 `UID 0` 上行与 `prefsrc` | 直连 / 无路由（`held`） |
| `NETLINK_GET_STRICT_CHK` | `net/ipv4/fib_frontend.c:913-979` | 按协议过滤的严格转储 | 直连 / 保留既有策略（`held`） |
| 非持久 TUN/TAP | `drivers/net/tun.c:636-686` | `flux0` 锚设备 | `anchor_unavailable:<errno>`（直连 / `held`） |
| `BPF_PROG_TYPE_SK_LOOKUP` + netns link | `net/core/filter.c:10776-10952`、`kernel/bpf/net_namespace.c:476` | 流导向 | 直连 / `held` |
| `BPF_MAP_TYPE_SOCKMAP` + `bpf_sk_assign`/`bpf_sk_release` | `net/core/sock_map.c:391,546-549`、`kernel/bpf/verifier.c:490-502` | 带引用的监听槽位 | 直连 / `held` |
| `BPF_MAP_TYPE_HASH`、`BPF_MAP_TYPE_PERCPU_ARRAY` | — | 本机地址、查找计数 | 直连 / `held` |
| `pidfd_open`、`pidfd_getfd` | `kernel/pid.c:641-688` | 引擎生命周期与监听 fd 复制（配合 `/proc/<pid>/fd`） | 直连 / `held` |
| `NETLINK_SOCK_DIAG`（`inet_diag`） | — | 撤回流重置转储（监听校验改经 `/proc/<pid>/fd` + `pidfd_getfd`） | 仅告警（跳过重置） |
| `SOCK_DESTROY` | `CONFIG_INET_DIAG_DESTROY` | 撤回时重置 TCP 与已连接 UDP | 仅告警 |
| `PR_SET_PDEATHSIG` | — | 随守护进程退出终止引擎 | 直连 / 拒绝启动（`held`） |
| `epoll` / `signalfd` / `inotify` / `timerfd` | — | 事件循环 | 进程退出（已武装则地板留存 `held`） |
| `nl80211`（generic netlink） | — | Wi-Fi 分类与 `[ssid]` | 无 `wifi` 类；`[ssid]` 告警 `ssid_unreadable` 且不暂停 |

`flux_steer` **禁止**读取 `bpf_sk_lookup.ingress_ifindex`：`5.15–5.16` 不存在该字段（`include/uapi/linux/bpf.h:6263-6278`），且在 Linux `6.18.58.1`（**Measured**）上 `RTN_LOCAL dev flux0` 将 `rt_iif` 设为随锚重建变化的 `flux0`，而非 `lo`。

## 验证策略

### 测试套件与 CI

- **静态与交叉编译**：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo build --workspace --target aarch64-linux-android`、`cargo-deny`。
- **宿主机安全逻辑**：`cargo test -p flux-core` **必须**在 Windows 上通过（证明零 `libc`/系统调用/I/O 耦合）；`cargo test -p xtask` 验证打包与发布逻辑。
- **守护进程与真实内核套件（`crates/fluxd/tests/`）**：
  - `daemon_e2e.rs`：非特权 reactor 与引擎事务测试。
  - `plane.rs`：root 数据面套件，断言内核实际结果（captured / held / no route / direct），支持 `FLUX_PLANE_TEST=netns`（Linux/CI）与 `FLUX_PLANE_TEST=device`（真实基线内核）。
  - `daemon_netns.rs`：root netns 中真实 `fluxd` + 真实 BPF/`flux0`/TProxy 数据面测试。
  - `singbox_netns.rs`：离线双 netns `veth` 端到端测试，运行真实 `fluxd` 与真实 `sing-box`（`memfd` 冷启、`:53` FakeIP v4/v6、TCP+UDP 解映射与写回、`DIRECT`/未选绕过、`bbolt` `cache/sing-box.db` 交接、`check` 拒绝与运行期启动失败回滚、干净 `stop`）。
  - `daemon_device.rs`：真机运行真实 `fluxd` 与官方 `sing-box`。
  - `tools/device/device-suites.sh` 运行两套真机测试并在所有退出路径恢复已安装守护进程。
- **共享工作流**：`.github/workflows/verify.yml` 运行 Windows `flux-core`、Linux 工作区（含 `cargo xtask doc-check`、`cargo xtask engine-check` 与 root `netns` 套件）、`cargo-deny`、`shellcheck --shell=sh --severity=warning`（覆盖 `module/*.sh tools/ci/*.sh`；注意目标运行时是 BusyBox `ash`，非 `shellcheck`）及 `sh tools/ci/module-lifecycle-test.sh`。
  打标触发的 `.github/workflows/release.yml` 传入冻结的 `ndk_revision`、`go_version` 与 `use_freeze: true`（`FLUX_USE_FREEZE=1`）调用 `verify.yml`。
- **ELF 与可复现性**：`flux_core::elf` 校验 `fluxd` 与 Android `bin/sing-box` 的 `0x4000` `PT_LOAD` 对齐与同余；两次干净 `GOCACHE` 打包**必须**在 16 项白名单上哈希完全一致。

### 必需的 `flux-core` 逻辑测试

1. `packageName` / `userId:packageName` 解析、多用户黑名单区间减法、模式不对称缺失包处理、`appId` `0` 拒绝、共享 UID 告警及 `MAX_UID_RANGES` / `MAX_CIDRS` 上限。
2. IPv4/IPv6 CIDR 规范化、保留集与私有前缀集。
3. `config/sing-box.json` 拒绝声明 `inbounds`、保留标签（`flux-in-v4`、`flux-in-v6`）及缺失/空 `outbounds`；`build_effective` 精确注入两个 TProxy 入站。
4. `module/sing-box.example.json` 结构（无 `inbounds`、无启用 `clash_api`、非空 `outbounds`、无空 `selector`/`urltest`、引用有效、FakeIP 避开保留/私网、含 `sniff` 与 `hijack-dns`）；缺失 `:53` 处理时告警而非报错。（真实 `sing-box check` 零弃用门禁与合成 WireGuard `system: false` 检查位于 `cargo xtask engine-check`。）
5. 准入计划不变量（相邻 UID 合并、保留 `throw`、私网仅属策略、地板与 `local` 严格配对、无上行地板、`[network]` 关闭空表、去锚差集仅含 `local`、`:53` 忽略 `[cidr]`）。
6. 迁移顺序属性测试（`no_write_ever_gives_a_flow_a_third_outcome`，2,000 次随机迁移）：任意单次写入**禁止**产生第三种结果，且前后均代理的流在中间**禁止**直连。
7. 控制协议编解码往返，以及 `ArmGate` / `Phase::observe` / `DesiredMode` 状态迁移（含 `(Paused, EngineExited)`）。
8. SemVer 到 `versionCode`、`module.prop`、产物名，以及 `flux_core::elf` 4 KiB / 16 KiB 校验。
9. 针对 `steer::program` 的严格类验证器 BPF 解释器：非 Flux 流无论 `SOCKMAP` 内容如何均返回 `SK_PASS`；Flux 流按 `(family, proto)` 导向或 `SK_DROP`，且套接字引用计数严格平衡。

**刻意排除**：多日浸泡测试、OEM 认证矩阵、每次提交三管理器真机矩阵、Mock 内核、报文令牌自证守护进程及 CI 易抖动性能阈值。

### 常设验证纪律

1. **诚实状态**：未经新鲜内核枚举证明所有带标记对象与 `flux0` 均已消失，`status` **禁止**宣称“已清理”、`Inactive` 或“无残留”。
2. **测行为不测源码字面**：在宿主机解释器与真实内核验证器中执行 `flux_steer`；**禁止**用源码字符串匹配验证语义不变量。
3. **文档与 CI 机械一致**：`cargo xtask doc-check` 校验相对 Markdown 链接与 `#fragment` 锚点、`docs/README.md` 索引覆盖、`docs/spec/` 禁用 RFC 同义词、重复工作区版本号、受跟踪文件卫生（含 Windows/POSIX/WSL 本机路径）、全部活跃 `cargo xtask <sub>` 引用（`CHANGELOG.md` 豁免，是退役任务名唯一允许出现处）及工作流 SHA 固定 `uses:`。
4. **单一规范语料**：`docs/spec/` 下六份原地维护文件为唯一技术合同（不设 ADR 目录）；[`../guide/architecture.md`](../guide/architecture.md) 为面向读者的非权威说明。

## 发布前验收

打发布标签**必须**同时满足以下全部 15 项（**已验证** / **部分已验证** / **待验证** 按当前归档证据标注；最新 SM-S9180 快照 [`../../tools/device/results/2026-12-17-sm-s9180-b1plus.txt`](../../tools/device/results/2026-12-17-sm-s9180-b1plus.txt) 来自归档实证提交 `2a3bb06eef40`（`fluxd` `1,153,640 B` 4/4 `0x4000`、裁剪 `sing-box 1.14.9`、`DEVICE_SUITES_OK`、`9,999` 连续 `/24` → `13` 条 `throw`、`10,000` 非邻接 `/24` `319 / 16 / 268 ms`），为单栈 IPv4 `wlan0`（`v6 None`）；未在本次运行覆盖的双栈 IPv6 捕获与 `device-measure.sh` 记录保留于 [`../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`](../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt)（`0aa6f3a`/`41e3aff`））：

1. **已验证（`2a3bb06eef40`，SM-S9180 单栈 IPv4）**：真机记录通过真实裁剪 `sing-box 1.14.9` 观测到的原始目的地址证明核心接缝（[`2026-12-17-sm-s9180-b1plus.txt`](../../tools/device/results/2026-12-17-sm-s9180-b1plus.txt)）。
2. **已验证**：仓库布局符合 [`dataplane.md`](dataplane.md)，无遗留旧代码或杂项产物。
3. **已验证**：官方 `sing-box` 提交源码包经校验并按 [`engine.md`](engine.md) 零补丁编译；`build-info.toml` 与产物、修订、标签、链接器参数及 Go 版本一致；宿主 `sing-box version` 匹配版本与标签集；Android `bin/sing-box` 通过 `0x4000` `PT_LOAD` 对齐与同余。
4. **已验证**：运行期通过 `flux_core::elf` 按 `sysconf(_SC_PAGESIZE)` 校验 `bin/sing-box` `PT_LOAD`；`fluxd` 满足 16 KiB 对齐与同余（`2a3bb06eef40`：`1,153,640 B`，4/4 `PT_LOAD` `0x4000`）；不兼容时冷启动显式报错直连（`unsupported_page_size:<ps>`）。
5. **已验证（`2a3bb06eef40` 行为；时延基线 `0aa6f3a`）**：未选流仅在路由查找时付出 UID 比较开销，零逐包开销，不进入 Flux 路由表或守护进程（[`2026-12-17-sm-s9180-b1plus.txt`](../../tools/device/results/2026-12-17-sm-s9180-b1plus.txt) 复验未选 UID/root 直连；单条 `5.4–7.4 ns` 历史基准见 [`../decisions.md`](../decisions.md)）。
6. **部分已验证（IPv4 `2a3bb06eef40`；`5.15` IPv6 捕获待双栈复测，基线 `0aa6f3a`）**：双栈 TCP 与 UDP 原始目的地址与 `sing-box` 实际观测一致（`2a3bb06eef40` 已在 SM-S9180 复验 IPv4 TCP/UDP 及缺失 IPv6 上行时的 `RTN_UNREACHABLE` 地板 `[2001:db8:ffff::9]:443: no route`；实时 `5.15` `tcp6`/`udp6` 捕获仍以 WSL2 `6.18` `netns` 与重构前双栈快照 [`2026-12-16-sm-s9180-b1plus-c17.txt`](../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt) 为锚点）。
7. **已验证（`2a3bb06eef40`，SM-S9180）**：真机实测武装后 fail-closed：缺监听返回无套接字（不直连、不落旁观者）；`SIGKILL` 后代理流返回 `EHOSTUNREACH` 且 `PlaneState::Orphaned` 孤儿地板接管生效，直连与未选流仍直连（[`2026-12-17-sm-s9180-b1plus.txt`](../../tools/device/results/2026-12-17-sm-s9180-b1plus.txt)）。
8. **已验证**：不触碰 VPN TUN；不修改 `netd` 规则、fwmark 与系统 sysctl；新增对象严格限于 [`dataplane.md`](dataplane.md) 所列集合。
9. **部分已验证（`2a3bb06eef40` 套件清扫与孤儿地板；`disable`/重启基线 `41e3aff`）**：无论守护进程是否存活，`stop` 与 `disable` 均清除全部带标记对象；`SIGKILL` 清除捕获路由并保留地板；重启后零残留（`2a3bb06eef40` 已在 SM-S9180 复验 `SIGKILL` 孤儿地板、`Orphaned` 接管与清扫；`disable` 开关与重启真机冒烟随第 10 项在三管理器上复验）。
10. **待验证**：Magisk、KernelSU、APatch 三者各自完成一次 `install -> boot -> status -> disable -> uninstall/reboot` 冒烟（当前仅 KernelSU 3.3.2 完成历史基线及 `2a3bb06eef40` `device-suites.sh`；Magisk 与 APatch 待验证）。
11. **已验证**：模块 ZIP 与 `SHA256SUMS` 来自同一次 `xtask` 调用，且两次干净构建字节完全一致。
12. **部分已验证（`2a3bb06eef40` `:53` 捕获与排除；私网/`fe80::` 实网基线 `0aa6f3a`/`41e3aff`）**：在公网与私网解析器上均实测按应用 DNS 精度，含未选排除与链路本地 IPv6（`fe80::`）边界（`2a3bb06eef40` 已在 SM-S9180 复验 TCP/UDP `:53` 捕获与未选排除；私网 v4 Wi-Fi 解析器与 `fe80::` 边界见 [`../decisions.md`](../decisions.md)）。
13. **已验证**：`docs/guide/` 完整说明非目标、五项残余 DNS 边界、`hijack-dns` 要求及“被选中的应用要么经代理出网，要么离线”；**禁止**出现“任何失败自动回落直连”或“兼容所有 Android”等表述。
14. **待验证**：[`../roadmap.md`](../roadmap.md) 中全部未闭合硬件与发布门禁均已关闭。
15. **待验证**：数据面已在原生 stock GKI 内核上实测（当前真机实测仅来自第三方编译内核）。
