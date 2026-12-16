# Flux-rs 数据面与仓库结构

> **规范性合同** · 状态：**已实现** · 本文使用 **必须 / 禁止 / 应 / 不应 / 可**（对应 RFC 2119 / BCP 14 `MUST / MUST NOT / SHOULD / SHOULD NOT / MAY`）与 **已实现 / 已验证 / 拟 / 待验证**；平台事实按 **Verified / Measured / Inferred** 标注。
> 配套规范：[`contract.md`](contract.md) · **dataplane.md** · [`engine.md`](engine.md) · [`control.md`](control.md) · [`interaction.md`](interaction.md) · [`failures.md`](failures.md) · 代码与本文冲突时以本文为准。

## Crate 与模块结构

工作区仅含三个 crate、一个产品二进制（`fluxd`），不创建仅为单一实现服务的抽象层：

```text
Flux-rs/
├── Cargo.toml                     # members = ["crates/flux-core", "crates/fluxd", "xtask"]
├── Cargo.lock                     # 本地生成，gitignored
├── deny.toml                      # 许可证与依赖策略
├── rust-toolchain.toml            # stable 通道；targets = ["aarch64-linux-android"]
├── LICENSE / README.md / README.en.md / CHANGELOG.md / THIRD_PARTY_NOTICES.md
├── crates/
│   ├── flux-core/src/             # 纯逻辑：零 I/O、零 libc/syscall、零 unsafe
│   │   ├── lib.rs
│   │   ├── admission.rs           # B1+ 计划（规则、ORTC 路由、地板）与迁移顺序
│   │   ├── android.rs             # ABX/XML settings_global 解析器与 VpnService 查询解析器
│   │   ├── bpf.rs                 # eBPF 编码与标签解析汇编器
│   │   ├── cidr.rs                # CIDR 规范化、保留前缀集与私有前缀集
│   │   ├── config.rs              # flux.toml 解析、规范化与硬上限
│   │   ├── control_wire.rs        # 控制协议请求/响应类型（6 项操作）
│   │   ├── egress.rs              # 上行接口分类表
│   │   ├── elf.rs                 # 纯 ELF64 PT_LOAD 对齐与同余校验
│   │   ├── engine_config.rs       # JSONC 解析、入站/缓存注入、FakeIP 与 outbounds 校验
│   │   ├── runtime.rs             # DesiredMode、Phase::observe、ArmGate、CommittedView
│   │   ├── selector.rs            # 多用户包名/UID 区间减法
│   │   ├── sha256.rs              # 纯 SHA-256 辅助实现
│   │   ├── snapshot.rs            # TrustedSnapshot + Presence（不完整 != 不存在）
│   │   ├── ssid.rs                # [ssid] 判定（线协议不携带 SSID 字节）
│   │   ├── steer.rs               # flux_steer sk_lookup 程序与 map 规格
│   │   ├── version.rs             # SemVer 到 versionCode 与产物名
│   │   └── zip.rs                 # 确定性 ZIP 只写辅助
│   └── fluxd/                     # Linux/Android 运行时二进制
│       ├── src/
│       │   ├── main.rs            # CLI 分发（含 ui-url、open-ui）
│       │   ├── limits.rs          # 运行期定时、容量与尺寸常量
│       │   ├── layout.rs          # 路径、权限与单实例锁
│       │   ├── epoll.rs           # epoll、signalfd、timerfd 与非阻塞 fd 辅助
│       │   ├── time.rs            # 单调/墙钟时间辅助
│       │   ├── ssid.rs            # nl80211 SSID 缓存、一次性定时器与暂停判定
│       │   ├── control.rs         # SOCK_SEQPACKET 服务端、客户端与会话 FSM
│       │   ├── reactor.rs         # 单线程水平触发 epoll 调和器
│       │   ├── converge.rs        # 策略/引擎计划、诊断、DirtyFlags、ShutdownPhase
│       │   ├── status_view.rs     # 只读 JSON 状态与 module.prop 投影
│       │   ├── watch.rs           # inotify WatchSet（根目录、config/、packages.list、settings_global.xml、/data/user_de/ 与 /data/user/）
│       │   ├── packages.rs        # 带 stat 缓存的 PackagesCache、PrivateDnsCache 与 VPN 查询
│       │   ├── netlink/           # rtnetlink、SOCK_DIAG、genl 与线帧封装（仅限此目录）
│       │   ├── bpf.rs             # 原始 bpf(2) 调用（仅限此文件）
│       │   ├── dataplane/         # mod、anchor、probe、steer（三步自身地址同步与调和）
│       │   ├── listeners.rs       # /proc/<pid>/fd + pidfd_getfd 透明监听校验
│       │   ├── engine_process.rs  # 密封 memfd 配置、端口抽取、check、fork/exec、pidfd
│       │   ├── engine_fsm.rs      # 代数化 EngineState FSM
│       │   ├── configuration.rs   # 封装 flux-core 解析器的路径 I/O
│       │   ├── install.rs         # stop/清扫、目录初始化、默认文件投放与 flux.toml 校验
│       │   ├── supervisor.rs      # 持有 run/supervisor.lock 的 fork/execveat/重启监督
│       │   ├── logger.rs          # 写时日志保留与已 unlink inode 恢复
│       │   ├── bugreport/         # 诊断归档（mod.rs）与共享脱敏器（redact.rs）
│       │   └── checks.rs          # 无副作用的二进制/策略/能力检查
│       └── tests/                 # common/、plane、daemon_netns、singbox_netns、daemon_device、daemon_e2e
├── docs/                          # README.md、philosophy.md、engineering.md、decisions.md、roadmap.md、spec/、guide/
├── module/                        # flux.toml、sing-box.example.json、customize/service/uninstall/update-subscription.sh、webroot/
├── tools/                         # ci/（module-lifecycle-test.sh、setup-go.sh、setup-ndk.sh）、device/
└── xtask/src/                     # doc_check、engine_release、freeze、main、package、util（仅宿主机）
```

- `fluxd` **必须**零 C 编译，且**禁止**携带内嵌 BPF 对象文件或 HTTP/TLS 依赖。
- 依赖方向：`fluxd -> flux-core`、`xtask -> flux-core`。`flux-core` **禁止**执行 I/O、调用系统调用、包含 `unsafe` 或依赖 `fluxd`。**禁止**新增平台抽象 crate、testkit、后端注册表或单实现 trait 抽象。
- `fluxd` 内部**禁止**反向依赖 `reactor`。原始 netlink 封装、序列号、ACK 与超时**必须**仅存于 `fluxd/src/netlink/`；原始 `bpf(2)` **必须**仅存于 `fluxd/src/bpf.rs`。`reactor` 仅通过 `Manager` 的类型化方法（`ensure_capable`/`cached_probe_warnings`、`enforce`、`hold_existing_policy`、`withdraw`、`register_listeners` [无 `fallback` 回滚参数]、`on_network_event(allow_withdraw)`、`counters`、`status`、`withdraw_pending`）调用 `dataplane`，不接触 `nlmsghdr` 或 map 描述符。

## BPF 对象

Flux **不**定义私有内核 ABI。导向程序及其 map 在同一进程内由 `flux_core::steer` 的同一套 Rust 常量构建；所有对象均不 pin、不跨进程共享。

| 名称 | 类型 | 键 | 值 | 条目数 | 写入方 |
|---|---|---|---|---:|---|
| `flux_self4` | `BPF_MAP_TYPE_HASH` | 4 B（IPv4，网络字节序） | 1 B（未用） | `1024` | 守护进程 |
| `flux_self6` | `BPF_MAP_TYPE_HASH` | 16 B（IPv6） | 1 B（未用） | `1024` | 守护进程 |
| `flux_listeners` | `BPF_MAP_TYPE_SOCKMAP` | `u32` 槽位 | 8 B fd（套接字） | `4` | 提交时守护进程；关闭时内核 |
| `flux_counters` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `u32` 索引 | `u64` | `12` | `flux_steer` |

- **索引编码**：槽位 = `family * 2 + transport`（`tcp4 = 0`、`udp4 = 1`、`tcp6 = 2`、`udp6 = 3`）；计数索引 = `outcome * 4 + slot`（`steered = 0`、`miss = 1`、`error = 2`）。
- **生命周期**：map、程序与 netns link 仅由守护进程文件描述符持有，进程退出时由内核自动销毁。
- **计数口径**：统计 Flux 所属流的 `sk_lookup` 决策次数，**非**流数或包数（当 `netd` 执行回环访问检查时会加倍；已建立 TCP 流不再触发查找）。
- **禁止的 map**：逐流 map、逐包遥测、ring buffer 及任何在非 Flux 路径上写入的 map。

### 机制与策略分离

保留前缀保护机制不变量，**禁止**受 `cidr.mode` 影响：

- **IPv4 保留集**：`0.0.0.0/8`、`127.0.0.0/8`、`169.254.0.0/16`、`224.0.0.0/4`、`255.255.255.255/32`，外加精确 IPv4 监听地址 `198.51.100.1/32`（`LISTEN_V4`，RFC 5737 TEST-NET-2，刻意避开 `198.18.0.0/15`）。
- **IPv6 保留集**：`::/128`、`::1/128`、`fe80::/10`、`ff00::/8`，外加精确 IPv6 监听地址 `2001:db8:0:1::2/128`（`LISTEN_V6`，RFC 3849）。
- **私有前缀（用户策略，非保留集）**：`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`（随 `module/flux.toml` 默认置于 `mode = "blacklist"` 的 `cidr.list`）。

| 目的前缀 | 表 `20260`（`blacklist`） | 表 `20260`（`whitelist`） | 表 `20261`（DNS `:53`） |
|---|---|---|---|
| 保留集 | `throw` | `throw`（若位于代理祖先下） | `throw` |
| 用户列表 | `throw` | `local` + 地板 | 忽略 |
| 其余全部 | `local` 默认 + 地板 | 隐式直连（无路由） | `local` 默认 + 地板 |

当用户前缀与保留前缀冲突时，直连优先（落入保留前缀内的 `whitelist` 条目会被省略；包含保留前缀的 `whitelist` 条目由更长的 `throw` 覆盖）。本机自身地址永不写入 Flux 表：优先级 `0` 的 `local` 表先命中，`flux_steer` 另通过 `flux_self4`/`flux_self6` 排除。

### 本机地址同步

`flux_self4` 与 `flux_self6` 无过滤保存 `RTM_GETADDR` 返回的**全部**地址（含 tentative、deprecated、temporary）。整个 `127.0.0.0/8` 按值匹配，不依赖内核转储。超出 `SELF_CAPACITY`（`1024`/族）时**必须**返回 `self_addresses:E2BIG` 并拒绝推进部分集合。同步按三步围绕调和执行：（1）插入新增地址；（2）调和捕获路由；（3）仅在调和成功后裁剪消失地址（裁剪前先清理消失源的已连接 UDP）。

### 代次计数

单调递增 `u64`，每次守护进程启动从 `1` 开始，**禁止**重置或复用，仅在 `register_listeners` 提交新引擎代次时递增（见 [`engine.md`](engine.md)）；不写入内核。

## 数据面算法

### 准入（内核策略路由）

```text
A0  按优先级升序遍历 FIB 规则：
A1    8990 (proto 202): uid ∈ range                  -> goto 8992
      8991 (proto 202): from all                     -> goto 8996   # 未选 UID 跳过
      8992 (proto 202): ipproto tcp, dport 53        -> table 20261
      8993 (proto 202): ipproto udp, dport 53        -> table 20261
      8994 (proto 202): ipproto tcp                  -> table 20260
      8995 (proto 202): ipproto udp                  -> table 20260
      8996 (proto 202): from all                     -> nop
A2    表内按目的最长前缀匹配，metric 最小优先：
        local (metric 1)       -> 携带 prefsrc 经 lo 本机交付
        unreachable (metric 2) -> -EHOSTUNREACH（终止查找）
        throw / miss           -> 继续下一条规则
A3  netd 规则（10000+）：Android 原生结果
```

被表 `20261` `throw` 的端口 53 查询必属保留集，因此在表 `20260` 中同样被 `throw` 或未命中。

### 导向（`flux_steer`）

`flux_steer`（`BPF_PROG_TYPE_SK_LOOKUP`）在全部 Linux `5.15+` 内核上为固定 `107` 条 `Insn` 槽位与 `16 B` 栈帧（小端目标，掩码显式使用 `u32::from_ne_bytes`）：

```text
S0  family ∉ {AF_INET, AF_INET6}                           -> SK_PASS
S1  dst ∈ self                                             -> SK_PASS   # 本机普通流量
      内联：IPv4 127.0.0.0/8；IPv6 fe80::/10、::、::1
S2  src ∉ self                                             -> SK_PASS   # 网络入站流量
      内联：IPv4 127.0.0.0/8（IPv6 全部经 flux_self6 查询；不内联 fe80::/10 以防局域网对端伪造本机源）
S3  TCP -> slot = family * 2；UDP -> family * 2 + 1；其余  -> SK_PASS
    -- 此后属于 Flux 流 --
S4  sk = flux_listeners[slot]
    if sk == NULL: count(miss, slot)                       -> SK_DROP
S5  r = bpf_sk_assign(ctx, sk, 0); bpf_sk_release(sk)
    if r != 0:     count(error, slot)                      -> SK_DROP
    else:          count(steered, slot)                    -> SK_PASS
```

由于 `loopback_xmit` 调用 `skb_orphan`，谓词仅依赖地址：`dst ∉ self ∧ src ∈ self`。

**程序约束：**

- 单一程序，无子调用、无循环、无尾调用，长度由构造保证有界。
- 仅使用三个 helper：`bpf_map_lookup_elem`、`bpf_sk_assign`、`bpf_sk_release`。
- 每次非 `NULL` 的 `SOCKMAP` 查找结果在所有路径上**必须**恰好调用一次 `bpf_sk_release`（`bpf_sk_assign` 不消费引用）；**禁止**存储套接字指针。
- 非 Flux 流**必须**在至多两次自身地址 map 查找与零写入后返回 `SK_PASS`；`SK_DROP` 仅限 `S4` 与 `S5`。
- **禁止取值原子指令（`arm64` `5.15` JIT 陷阱）**：`BPF_ATOMIC | BPF_FETCH` 在 `arm64` `5.15` 上能通过验证器，但随后在 JIT 加载阶段以 `-524`（`-ENOTSUPP`）失败（**Measured** SM-S9180 `5.15.211`）。程序**禁止**发出任何取值原子指令（及任何原子指令）；计数器使用 `PERCPU_ARRAY` 普通 load-add-store。

| # | 验证器 / 汇编器规则 |
|---:|---|
| 1 | 32 位加载的地址字**必须**用 `BPF_JMP32` 比较（64 位立即数会符号扩展，破坏 `255.x` / `ffxx::`）；指针 `NULL` 检查保持 64 位。 |
| 2 | 所有跳转经 `flux_core::bpf::Assembler` 标签解析，**禁止**落入双槽 `LD_IMM64` 的第二槽。 |
| 3 | 先对 `SOCKMAP` 查找结果做 `NULL` 检查；无论 `bpf_sk_assign` 返回何值，非 `NULL` 路径均**必须**释放。 |
| 4 | 所有 map 值指针解引用前**必须**判空，包括 `PERCPU_ARRAY` 固定索引。 |
| 5 | 调用 `bpf_map_lookup_elem` 前**必须**完整初始化栈键（IPv6 全部 16 B）。 |
| 6 | 按 32 位网络字节序字读取 `struct bpf_sk_lookup` 地址（IPv6 为 4 次加载）。 |
| 7 | 每条退出路径**必须**仅返回 `SK_PASS` 或 `SK_DROP`。 |
| 8 | 加载时设置 `expected_attach_type = BPF_SK_LOOKUP`，并通过 `BPF_LINK_CREATE` 挂载至 netns fd。 |
| 9 | **必须**在真实 `5.15` 内核上验证加载；新版验证器显著更宽松。 |

### 监听存活（`SOCKMAP`）

套接字关闭或 unhash 时，内核自动将其移出 `flux_listeners`（`net/core/sock_map.c:1507-1539`）。监听校验直接扫描 `/proc/<pid>/fd` 并用 `pidfd_getfd` 复制四个候选描述符（不经 `SOCK_DIAG` 枚举），`dataplane::register_listeners` 复核套接字属性后以 `BPF_MAP_UPDATE_ELEM` 写入槽位并立即关闭守护进程副本 fd（无 `replace_listeners` / `fallback` 路径）。引擎无需传递 fd，也无需知晓 Flux。`Active` 状态下 `miss` 持续上升表明存活引擎内部关闭了监听器。

### 撤回时的流终止（`SOCK_DESTROY`）

路由变更会失效套接字缓存路由，因此 Flux 通过 `NETLINK_SOCK_DIAG`（`SOCK_DIAG_BY_FAMILY = 20`、`SOCK_DESTROY = 21`；**禁止**调用 `ss -K`）重置正在失去捕获的活跃 **TCP 与已连接 UDP**（QUIC/HTTP/3/DoQ）流。**禁止**针对未连接 UDP、`UID 0` 与 `OVERFLOWUID`（`65534`）；正在*获得*捕获的流保持不动（TCP 会因 `rt_genid` 失效并在下一非 `SYN` 包触发重置；已连接 UDP/QUIC 则静默迁移至代理，属已公开行为）。

- **内核状态掩码**：TCP 使用 `LIVE_TCP_STATES_MASK`（`ESTABLISHED`、`SYN_SENT`、`SYN_RECV`、`FIN_WAIT1`、`FIN_WAIT2`、`CLOSE_WAIT`、`LAST_ACK`、`CLOSING`；排除 `LISTEN`、`TIME_WAIT`、`CLOSE`）。已连接 UDP 使用 `1 << TCP_ESTABLISHED`；若内核对 UDP diag/destroy 返回 `EOPNOTSUPP`，跳过其余 UDP 目标但不中断 TCP。
- **两阶段撤回清扫（`reset_leaving_flows`）**：每当 `transition` 撤回捕获（删除规则、删除 `local` 路由或写入 `throw`）或删除外部 `proto 202` 规则时：
  1. 写入前（存在已知撤回时）重置 `(uid, proto, dst, dport)` 在 `observed` 捕获而在 `desired` 不捕获的套接字。
  2. 写入无错完成后执行第二遍，TCP 目标要求存在存活的 `UID 0` 已接受镜像 `(dst, dport) -> (src, sport)`，以闭合 `DelRule` 前竞态窗口而不误杀新建直连 TCP 重连（删除外部 `proto 202` 规则时，另纳入 `desired` 之外且经镜像校验的 TCP 流，不触碰无关直连 UDP）。
- **裁剪前已连接 UDP 清扫（`destroy_connected_udp_from`）**：从 `flux_self4`/`flux_self6` 裁剪消失源地址前，仅重置已选应用中仍绑定消失源地址的已连接 UDP 套接字，防止切换后出现 `SK_PASS` 且不扰动未选应用；遇到可重试转储错误时跳过本轮裁剪。
- **边界与失败处理**：`DIAG_DUMP_ATTEMPTS = 4`、`DIAG_BATCH_SIZE = 128`、`DIAG_SWEEP_DEADLINE = 2 s`、`SOCK_DESTROY_MAX = 32_768`。不完整的 `(protocol, family)` 转储不对该转储销毁任何套接字，健康族目标仍继续执行；截断、单套接字失败与转储错误输出告警（`sock_destroy_incomplete` 或 `sock_destroy_failed:<error>`），**禁止**视为致命错误。`ESRCH`/`ENOENT`/`ENODEV` 计为已消失。

## 网络对象与归属

| 对象 | 归属标识 | 生命周期 |
|---|---|---|
| 策略规则与路由 | `RTPROT_FLUX = 202`（`FRA_PROTOCOL` / `rtm_protocol`） | 直至被 Flux 删除、`netd` 清空规则，或（`local`）`flux0` 销毁 |
| 锚设备 `flux0` | 设备名 + 守护进程 fd | 守护进程 fd 生命周期 |
| `flux_steer`、4 张 map、netns link | 守护进程 fd | 守护进程 fd 生命周期 |

所有对象均不 pin、不落盘；归属始终从内核实时读取。

### 锚设备（`flux0`）

- 在 `/dev/tun`（Android）或 `/dev/net/tun` 通过 `TUNSETIFF`（`IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL`）创建；**禁止**调用 `TUNSETPERSIST`。`IFF_TUN_EXCL`（`0x8000`）防止静默附着到外部已存在的持久 `flux0`（否则 `SIGKILL` 后内核不会注销该设备，`local` 路由会残留在 `sk_lookup` 解绑之后）。
- 零 IPv4/IPv6 地址。创建后、拉起链路前，**必须**向 `/proc/sys/net/ipv6/conf/flux0/addr_gen_mode` 写入 `1`（无 IPv6 内核缺失该文件不视为错误），阻止生成链路本地地址。
- 拉起为 UP；`fluxd` 从不读写该 fd。创建或重新拉起 `flux0` 后，立即排空该 `ifindex` 同步产生的内核（`pid == 0`）`RTM_NEWLINK` 与 IPv6 `addrconf_add_mroute`（`ff00::/8 table local proto kernel`）通知，避免冗余调和。
- 关闭最后一个 fd（含 `SIGKILL`）会自动注销 `flux0`（`drivers/net/tun.c:636-686`）并删除全部引用它的 `local` 路由（`net/ipv4/fib_frontend.c:1466-1477`、`net/ipv6/route.c:4851-4910`）。
- 若 `flux0` 已被外部占用（含持久 TAP），`IFF_TUN_EXCL` 返回 `anchor_unavailable:EBUSY`；**禁止**改名或删除外部设备。每次调和校验 `flux0` 的 `ifindex` 是否仍与描述符一致，遭外部删除时重新打开，重新拉起前同样写入 `addr_gen_mode = 1`。

### 策略规则与路由表

当选中 `R > 0` 个最大 UID 区间 `A-B` 时，每族安装 `R + 6` 条规则（`R == 0` 时 `0` 条规则、`0` 条路由）：

```text
8990: from all uidrange A-B            goto 8992     proto 202   # R 条规则（R <= 1024）
8991: from all                         goto 8996     proto 202   # 未选 UID 跳过
8992: from all ipproto tcp dport 53    lookup 20261  proto 202
8993: from all ipproto udp dport 53    lookup 20261  proto 202
8994: from all ipproto tcp             lookup 20260  proto 202
8995: from all ipproto udp             lookup 20260  proto 202
8996: from all                         nop           proto 202   # FR_ACT_NOP 目标
```

**禁止**在 `uidrange` 上使用 `FRA_INVERT`：当存在 `R >= 2` 个不相交区间时，多条取反规则取补集之并集，会匹配全部 UID。优先级 `8990..=8996` 与表号 `20260`（普通流量）/ `20261`（DNS）为固定值，**禁止**动态分配；位于 `netd` 规则（`10000+`，显式网络 `16000`）之前、`netd` `1000 + ifindex` 表号之外，并保留 `1–8989` 空闲。

**加权双色 ORTC**：当 `R > 0` 且该地址族未被 `[network]` 排除时（否则 `0` 条路由；`[network]` 严格按地址族独立判定，无默认上行的族保留其 `RTN_UNREACHABLE` 地板），表 `20260` 输出迭代加权双色 ORTC 计算的最小 FIB 覆盖（`w(Direct) = 1`、`w(Proxied) = 2`，`0/0` 隐式 `Direct`，先聚合相邻保留前缀如 `::/128 + ::1/128 -> ::/127`）。表 `20261` 采用空用户列表的 `blacklist` 形态。

```text
throw       <prefix>                                metric 1  proto 202   # ANSWER_METRIC
local       <prefix> dev flux0 src <uplink addr>    metric 1  proto 202   # ANSWER_METRIC（有锚且有上行）
unreachable <prefix>                                metric 2  proto 202   # FLOOR_METRIC
```

- **目的 + metric** 为唯一路由键。每个 `Proxied` 前缀**必须**配对 metric `2` 的 `unreachable` 地板（即使无锚或无上行）；`Direct` 前缀**禁止**配对地板。
- **`prefsrc` 滞留**：写入时内核拒绝非本机 `src`，但地址随后消失时内核**不会**自动删除自定义表中的捕获路由（`net/ipv4/fib_semantics.c:1893-1915`、`net/ipv6/route.c:4604-4620`）；调和更新前流返回 `ENETUNREACH`。
- **无标记与陈旧对象**：不带 `proto 202` 的对象**禁止**接管或删除；陈旧带标记对象（如历史 `8999`/`9000` 优先级或无 metric 路由）在调和时清除。

### 上行查询与分类

每族发送一次 `RTM_GETROUTE`（仅 `NLM_F_REQUEST`），查询 `192.0.2.1` 或 `2001:db8:ffff::1`（`RTA_UID = 0`）。单播回复给出 `(oif, prefsrc)`（拒绝链路本地 `prefsrc`）；`ENETUNREACH`、`EHOSTUNREACH`、`EACCES`、`EADDRNOTAVAIL`、`ENODEV` 或非单播回复表示无上行。`Manager` 通过 `LinkCache`（缓存 `links` 与 `iftypes`）与 `nl80211` family ID 在仅策略变更或 no-op 调和间复用分类结果，并在收到 `rtnetlink` `Changed`/`Resync` 事件或未知 `ifindex` 时失效重读。分类规则（`flux_core::egress`，按序匹配）：

| 首个命中证据 | 类别 |
|---|---|
| `nl80211` `IFTYPE_AP`（`3`）、`IFTYPE_AP_VLAN`（`4`）或 `IFTYPE_P2P_GO`（`9`） | `downstream` |
| `nl80211` `IFTYPE_STATION`（`2`）或 `IFTYPE_P2P_CLIENT`（`8`） | `wifi` |
| 令牌前缀 `ap`、`swlan`、`rndis`、`ncm`、`usb`、`bt-pan`、`bnep` 或 kind `rndis`、`rndis_host`、`usb`、`bridge` | `downstream` |
| 令牌前缀 `rmnet`、`ccmni`、`pdp`、`wwan`、`seth_lte` 或 kind `rmnet` | `cellular` |
| `v4-<base>` CLAT 接口 | `<base>` 的类别 |
| 其余全部（含 `nl80211` 未知的 `wlan0`） | `other` |

`other` 与 `downstream` 始终代理；被 `[network]` 禁用的类别对应族下发 `0` 条路由（`network_off`）。

### 调和与迁移顺序

```text
enforce(policy) / 网络事件（in_force 为真时）:
  arm:       挂载 flux_steer，再打开 flux0
  facts:     插入新增本机地址；查询上行
  reconcile: 转储 proto 202 -> plan(policy, facts, anchor) -> transition
             -> 写入前 reset_leaving_flows -> 应用写入 -> 写入后二次清扫
  prune:     若调和成功：destroy_connected_udp_from(vanished) -> 裁剪消失地址

withdraw():
  按空计划调和 -> 释放 flux0 -> 释放 flux_steer/maps/link
```

- **冷启动与孤儿地板接管（`PlaneState::Orphaned`）**：`Manager::open()` 启动时枚举一次现有 `RTPROT_FLUX = 202` 对象（`test_bypass` 跳过）：若为空或返回 `EACCES`/`EPERM`，进入 `Disarmed`；若发现任意残留规则或路由（例如上次反应器遭 `SIGKILL`），**必须**直接接管为 `PlaneState::Orphaned`（`in_force = true`、`armed = false`、`cold_start = false`、`withdraw_pending = false`），并让反应器将 `ever_armed` 置为 `true`；若遇其他瞬时错误则返回 `Err` 交监督进程退避重试。仅在 `Disarmed`（`cold_start = true`）且 `arm` 或首次 `reconcile` 失败时，丢弃部分状态并保持直连；`Orphaned` 或已武装态下任何瞬时失败**禁止**触发撤回。`ArmGate` 通过后，`enforce` 在启动 `sing-box run` **之前**提交。此后若导向或 `flux0` 失败，仍写入规则、`throw` 与地板（无 `local`）；若网络事实读取失败（`read_network`），按 `Network::default()`（无上行）且置 `anchor = None` 调和（保留地板、不沿用可能陈旧的上行与捕获路由）；若单条 `local` 路由被拒（`src` 消失），**必须**继续写入其余项（含地板与规则）；其余写入错误中止当前批次，保留合法迁移前缀，并排队一次新鲜调和。
- **安全顺序不变量**：`flux_steer` 先于 `flux0` 挂载；新增本机地址先于引用它的路由写入；消失地址仅在调和成功后裁剪。
- **三阶段迁移顺序**（保证任意中间写入仅产生旧或新 epoch 结果；见 [`control.md`](control.md)）：
  1. **SHRINK**：将规则收缩至前后 epoch 共选 UID（全量撤回时先删跳转再删目标：`8990 -> 8992..=8995 -> 8991 -> 8996`）。
  2. **CHANGE**：写入路由按前缀从长到短（同长：`throw` -> `local` -> `unreachable` 地板）；删除陈旧路由按前缀从短到长（同长：`unreachable` 地板 -> `local` -> `throw`）。地板始终**晚于** `local` 写入、**早于** `local` 删除。
  3. **GROW**：扩展规则（先建目标再建跳转以避免 `FIB_RULE_UNRESOLVED`：`8996 nop -> 8991 goto 8996 -> 8992..=8995 -> 8990 uidrange goto 8992`），随后删除陈旧/外部 `proto 202` 规则。
- **批处理与回声**：按同类批次 `RTNL_BATCH_SIZE = 128` 发送写入。每 `ECHO_DRAIN_STRIDE = 256` 次操作排空自身回声（忽略自身 `port_id`）；收到外部通知或 resync 时标记 `pending_foreign_event`。网络事件立即调和，不做防抖。

### 崩溃残留

异常退出（`SIGKILL`）时，内核自动移除 `flux0`（及全部 `local` 路由）、释放 BPF link/程序/map，并经 `PR_SET_PDEATHSIG = SIGKILL` 终止 `sing-box`。带标记规则、`throw` 与 `unreachable` 地板保留，使代理流保持离线而直连/未选流正常通过。监督进程重启后基于带标记状态增量调和；无守护进程时由 `fluxd stop`、`fluxd disable`、模块安装或重启清扫残留。

### Netlink 线格式编码

全部写入设置 `NLM_F_REQUEST | NLM_F_ACK`，按同类操作打包为单次 `sendto` slab（每包 `<= 128` 条操作且 `<= 16 KiB`，避免 Android 4 KiB 页碎片下触发 `order-4` 分配失败），并**必须**逐条校验 `NLMSG_ERROR`（`error == 0`，支持 `u32::MAX -> 1` 回绕安全的 `O(1)` 序列号索引与 `nlmsg_pid` 校验）。请求套接字设置 `NETLINK_CAP_ACK = 10`、`NETLINK_GET_STRICT_CHK = 12`、`REQUEST_TIMEOUT = 3 s`，接收缓冲优先 `SO_RCVBUFFORCE` 并回退 `SO_RCVBUF`；非阻塞发送对 `EINTR` 与 `EAGAIN`/`WouldBlock` 重试并等待 `POLLOUT`。

- **路由写入（`RTM_NEWROUTE`，`NLM_F_CREATE | NLM_F_REPLACE`）**：`rtm_table = RT_TABLE_UNSPEC (0)`，`rtm_protocol = 202`，`rtm_scope = RT_SCOPE_HOST`（`RTN_LOCAL`）或 `RT_SCOPE_UNIVERSE`（`RTN_THROW = 9`、`RTN_UNREACHABLE = 7`），`rtm_type = 2 | 9 | 7`。
  - 属性：`RTA_TABLE = 20260 | 20261`（表号 `> 255` **必须**走属性）；`RTA_DST`（`/0` 写全零，注意内核转储 `/0` 时会**省略** `RTA_DST`）；`RTA_PRIORITY = 1 | 2`（每次写入/删除**必须**显式携带，metric `0` 删除会通配匹配；历史 IPv4 metric `0` / IPv6 metric `1024` 视为陈旧）。
  - 仅 `RTN_LOCAL` 携带 `RTA_OIF = flux0_ifindex` 与 `RTA_PREFSRC = uplink_addr`。
  - `RTM_DELROUTE` 设 `rtm_scope = RT_SCOPE_NOWHERE`；`ESRCH`/`ENOENT` 视为成功。
- **规则写入（`RTM_NEWRULE`，`NLM_F_CREATE | NLM_F_EXCL`）**：`fib_rule_hdr` 设 `table = RT_TABLE_UNSPEC`、`action = FR_ACT_TO_TBL (1) | FR_ACT_GOTO (2) | FR_ACT_NOP (3)`、`flags = 0`，`EEXIST` 视为成功。
  - 属性：`FRA_PRIORITY = 8990..=8996`、`FRA_PROTOCOL = 202`（`u8`）、`FRA_GOTO = 8992 | 8996`（`u32`，仅 `FR_ACT_GOTO`）、`FRA_TABLE = 20260 | 20261`（`u32`，仅 `FR_ACT_TO_TBL`）、`FRA_UID_RANGE = {start, end}`（两个闭区间主机序 `u32`，仅 `8990`）、`FRA_IP_PROTO = 6 | 17`（`u8`，`8992..=8995`）、`FRA_DPORT_RANGE = {53, 53}`（两个闭区间主机序 `u16`，`8992..=8993`）。
  - **禁止**设置 `FRA_FWMARK`、`FRA_INVERT` 或 `iif`。`RTM_DELRULE` **必须**携带观测到的全部选择器与动作目标。
  - Linux `6.12+` 转储每条 `FRA_DPORT_RANGE` 规则时会附加 `FRA_DPORT_MASK = 0xffff`（属性 `29`，`u16`；**Measured** `6.18.58.1`）；解析器**必须**接受 `0xffff` 为平凡掩码，并将其余掩码归类为外部选择器。
- **路由查询（`RTM_GETROUTE`）**：仅 `NLM_F_REQUEST`，`rtm_dst_len = 32 | 128`、`RTA_DST`、`RTA_UID = 0`。`inet_rtm_getroute` 在省略协议时默认 UDP，因此**必须**传入 `RTA_UID = 0` 以免命中 Flux 自身 UDP 规则（测试套件查询已选 UID 时额外传入 `RTA_IP_PROTO` 与 `RTA_DPORT`）。
- **严格转储**：仅在 `NLMSG_DONE` 状态为 `0` 且无截断、无溢出、无 `NLM_F_DUMP_INTR` 时可信。中途出现 `NLM_F_DUMP_INTR` 时，`netlink/wire.rs` **必须**持续排空至 `NLMSG_DONE`（清除内核 `nlk->cb_running`）后再重试，最多 `DUMP_ATTEMPTS = 16` 次。

| 转储 | 请求头 | 过滤与备注 |
|---|---|---|
| 规则 | `fib_rule_hdr { family }` | 内核不过滤；用户态检查 `FRA_PROTOCOL = 202` |
| 路由 | `rtmsg { family, rtm_protocol = 202 }` | 内核仅返回跨全部表的 `proto 202` 路由 |
| 地址 | `ifaddrmsg {}` | 不过滤；IPv4 点对点链路读取 `IFA_LOCAL` 而非 `IFA_ADDRESS` |
| 链路 | `ifinfomsg {}` | 不过滤；读取名称与 `IFLA_INFO_KIND` |

## 导向加载器与能力探针

`flux_core::steer::program` 在内存中结合实时 map fd 直接汇编字节码——无需 `clang`、`libbpf`、BTF、CO-RE 或 `vmlinux.h`。

1. **创建 map**：四次 `BPF_MAP_CREATE`（无标志、不 pin、无 BTF）；`EPERM`/`EACCES` **必须**报告 `bpf_denied`。
2. **加载程序**：首次 `BPF_PROG_LOAD` 设 `prog_type = BPF_PROG_TYPE_SK_LOOKUP`、`expected_attach_type = BPF_SK_LOOKUP`、`license = "GPL"`、`prog_name = "flux_steer"`，**不带**日志缓冲区。仅在被拒时以 `log_level = 1` 与 `64 KiB` 缓冲区重试一次；仍失败时以**首次** errno 报告 `steer_load:<errno>`，并附带验证器日志末尾 `4 KiB`。
3. **挂载**：`BPF_LINK_CREATE` 指向 `/proc/thread-self/ns/net`，`attach_type = BPF_SK_LOOKUP`。与其他 `sk_lookup` 程序共存：非 Flux 流返回 `SK_PASS`；若更早程序已选中套接字，`bpf_sk_assign` 失败（计入 `error`）并保留既有选择。
4. **隔离能力探针（`Manager::probe` / `fluxd check`）**：先执行**跨进程** `fork()` `pidfd_getfd(child_pidfd, fd, 0)` 探针（对 `self` 调用会在 `kernel/ptrace.c` 短路 `ptrace_may_access` 并跳过 LSM 检查）；再派生辅助线程调用 `unshare(CLONE_NEWNET)`，创建四张 map，加载并将 `flux_steer` 挂载至 `/proc/thread-self/ns/net`，打开探针 TAP 锚设备并演练策略规则/路由写入，线程退出后宿主机零残留。若 `unshare(CLONE_NEWNET)` 被内核或 SELinux 拒绝，探针**必须**回退为不改动 `init_net` 的非挂载检查（仅运行 `Steer::load()` 与 `/dev/tun` 可打开性检查，跳过 `BPF_LINK_CREATE`、`TUNSETIFF` 与策略规则/路由演练）并发出告警 `probe_unshare_denied`（该告警由 `ensure_capable()` 缓存并经 `cached_probe_warnings()` 暴露给 `fluxd check`）。

| # | 加载器加固项 |
|---:|---|
| 1 | 硬编码 `__NR_bpf`（`aarch64` 为 `280`，`x86_64` 为 `321`；未审计架构编译失败）。 |
| 2 | 显式定义全部 UAPI 常量，不依赖旧版 NDK 头文件。 |
| 3 | 仅在重试时分配验证器日志缓冲区，并保留首次 errno（避免 `ENOSPC` 掩盖根因）。 |
| 4 | 仅传递命令实际读取的、已零初始化的 `union bpf_attr` 前缀。 |
| 5 | 对 `EINTR` 重试。 |
| 6 | **禁止**按内核版本号字符串放行。 |
| 7 | 将 `SOCKMAP` 删除的 `EINVAL` 与 hash 删除的 `ENOENT` 视为“已不存在”。 |

**禁止调用 `ip`/`tc` 子进程**：Android 下 `ip`/`tc` 运行于 `netutils_wrapper`/`netd` SELinux 域，若不注入宽泛 sepolicy 无法触碰 Flux 的 BPF 对象，且无法可靠保留 `RTPROT_FLUX = 202` 与全选择器删除。`bugreport` 是唯一允许只读调用 `ip`/`bpftool` 的组件。

## 性能与功耗预算

### 逐流开销

| 流类别 | 内核开销 | 逐包开销 |
|---|---|---|
| 未选 UID | 每次路由查找 `<= R` 次 `8990` 检查 + 1 次 `8991 goto 8996` | 无 |
| 已选，保留或用户直连 | `8990` + `8994`/`8995` + 表 `20260` `throw`/miss | 无 |
| 已选，`[network]` 类别关闭 | 同上，表 `20260` 为空 | 无 |
| 已选，无上行或无锚 | 同上，`unreachable` 地板（`EHOSTUNREACH`） | 无（无报文） |
| 已选，DNS（`:53`） | `8990` + `8992`/`8993` + 表 `20261` | 同已捕获流 |
| 已选，已捕获 TCP | `connect()` 时 `8990` + `8994` + 查表；`SYN` 执行 1 次 `flux_steer`（`netd` 回环检查时为 2 次） | 仅普通 `lo` |
| 已选，已捕获 UDP | 每次路由查找 `8990` + `8995` + 查表；每数据报 1 次 `flux_steer` | 仅查找 |
| 非 Flux 监听查找 | 1 次 `flux_steer`（内联检查或 `<= 1` 次哈希查找 -> `SK_PASS`） | 无 |

**Measured** 基线（详见 [`../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`](../../tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt) 与 [`../decisions.md`](../decisions.md)）：

- SM-S9180（`5.15.211`）：`16–1024` 条规则下每条 `5.4–7.4 ns`；`flux_steer` ARM64 JIT `1,028 B`（4 张 map 共 `40 KiB`）。
- 规模与重置：`10,000` 条非邻接 v4+v6 CIDR 加载 `637 ms` / no-op `65 ms`；跨 `user 0` 与 `user 95` 并发 `512` 路 TCP/UDP `SOCK_DESTROY` 耗时 `110 ms`。
- 吞吐与拷贝：捕获态大块 TCP 与裸 `127.0.0.1` 回环不可区分（`64 KiB` GSO；Linux `6.18` netns 下 `9,092 MiB/s` 对 `8,922 MiB/s`）。Flux 不增加拷贝，但不宣称零拷贝，且**禁止**宣传未经实测的百分比提升。

### 用户态预算

- 单线程 reactor；稳态 RSS 目标 `8 MiB`（目标值，非保证值）。
- 零周期性空闲唤醒（`epoll_wait` + 监督进程阻塞于 `sigwaitinfo`；由 `tools/device/device-measure.sh idle` 验证）。
- 无逐包日志或遥测；计数器仅在 `status` 查询时读取。
- `sing-box` 的内存与 CPU 由用户配置主导，**必须**与 `fluxd` 分开报告。
