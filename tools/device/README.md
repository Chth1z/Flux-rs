# 真机观测与验证工具（`tools/device/`）

本目录存放用于摸清目标 Android 设备内核实情、并在真实设备上验证 Flux 数据面与守护进程闭环的工具脚本。**一切设计契约以 [`../../docs/spec/`](../../docs/spec/) 为唯一规范真源**；此处脚本仅用于在真机内核上核验规范条款是否成立，本身不定义规范。

| 工具 | 作用 | 是否改动系统运行态 |
|---|---|---|
| `observe.sh` | 只读采集设备画像：内核配置、策略路由、回环跳点上的 netfilter、网络接口、已挂载 BPF 程序与 map、DNS 姿态、`root_manager` 与 Doze 状态 | **否** |
| `device-suites.sh` | 在真机上完整运行 `plane` 与 `daemon_device` 两套集成测试 | **是**（见脚本头部说明） |
| `device-measure.sh` | 测量设备上已安装的守护进程：静默唤醒与归因、`inotify` 监控项、Android 流量计费归属、各网络 DNS 解析器类别、模块开关退场干净度、引擎或守护进程死亡期间被选流量的实际返回结果 | 仅 `switch`、`hold`、`orphan` 三个子命令会改动状态 |

早期历史数据面与预研探针（TC/`veth` 探针 `q1..q10`、`LOCAL_OUT` 内核模块阶段脚本、C 证伪探针 `route-admit-prove.c`、热点探测脚本 `tether-forward-*.sh` 及早期独立 `netns/` 脚本）在 `crates/fluxd/tests/plane.rs` 与 `daemon_netns.rs` 直接覆盖对应不变量后已全部退役清理；历史记录保留在 Git 提交历史中，仍然支配现行架构的平台事实见 [`../../docs/decisions.md`](../../docs/decisions.md)。

## 两套真机测试套件

真机运行的正是与 Linux 宿主机同源的两套集成测试二进制（`crates/fluxd/tests/plane.rs`、`crates/fluxd/tests/daemon_device.rs`）：

- **`plane`**：直接驱动数据面并同时扮演两端——`fork` 出的一个子进程充当引擎（挂载 4 个透明监听套接字，回报每条连接来自哪个源地址、原本发往哪个目的地址），其余 `fork` 子进程切换至目标应用 UID 发起真实连接。套件逐项断言内核实际转发与路由查询结果：引擎启动前策略先行在位、捕获命中与全部直连边界、端口 `53` 域名查询、策略热改、大规模目的前缀表、上行切换与底层 `flux0` 锚被删自愈、引擎换代、策略撤出，以及守护进程被强杀后的孤儿地板与清扫恢复。
- **`daemon_device`**：驱动真机上真实安装的 `fluxd daemon` 与 `sing-box` 二进制，端到端走完启用、真实流量转发、配置热重载、引擎强杀恢复与优雅停止闭环。

在 Windows、WSL2 或 Linux 宿主机（已配置 Android NDK）上通过 `cargo xtask build-device` 交叉构建并推送执行。产物默认写入 `<target_dir>/xtask/device`（可通过 `FLUX_DEVICE_OUT` 覆盖）；在 WSL2 下建议将 `CARGO_TARGET_DIR` 指向 Linux 文件系统（如 `/tmp/flux-android`）以避免跨文件系统开销：

```bash
# 交叉编译 fluxd、plane、daemon_device，并校验全部 3 个 ELF 的 16 KiB PT_LOAD 对齐
CARGO_TARGET_DIR=/tmp/flux-android FLUX_DEVICE_OUT=/tmp/flux-device cargo xtask build-device
```

```bash
adb shell mkdir -p /data/local/tmp/flux-suites
```

```bash
adb push /tmp/flux-device/fluxd /tmp/flux-device/plane /tmp/flux-device/daemon_device tools/device/device-suites.sh /data/local/tmp/flux-suites/
```

```bash
adb shell su -c 'sh /data/local/tmp/flux-suites/device-suites.sh'
```

全部通过时脚本末尾输出 `DEVICE_SUITES_OK`，且不在内核中遗留任何属于 Flux 的规则、路由、虚拟网卡或 BPF 链接。脚本启动前会先暂停设备上正在运行的生产守护进程，并在所有退出路径上恢复拉起，全程不触碰管理器模块开关文件。运行期间请保持设备亮屏唤醒或退出 Android Doze（轻度/深度 Doze 下 `FIREWALL_CHAIN_DOZABLE` 会对探测 UID `19990` 直接返回 `EPERM`）。

在 Linux 宿主机（含托管 CI）上，`plane`、`daemon_netns` 与 `singbox_netns` 以 root 身份运行于各自独立的网络命名空间（`FLUX_PLANE_TEST=netns`），不触碰宿主机网络栈。宿主机 `netns` 能端到端证明规划逻辑与真实内核数据面闭环，但**不能替代**对 Android `5.15` BPF verifier、`netd` 交互与 `SELinux Enforcing` 策略的真机实证——因此真机运行 `device-suites.sh` 是不可省略的发布门禁（见 [`../../docs/spec/contract.md`](../../docs/spec/contract.md)）。

## `device-measure.sh`（真机在位测量）

测试套件用自建测试对象证明机制正确性；`device-measure.sh` 则直接测量真机上实际安装运行的守护进程，每个子命令对应规范中的一项量化预算或行为边界：

| 子命令 | 核验的规范条款 |
|---|---|
| `idle [SECONDS]` | [`../../docs/spec/dataplane.md`](../../docs/spec/dataplane.md) —— 空闲守护进程零轮询唤醒：统计观测窗口内反应堆的上下文切换次数、`rtnetlink` 事件数与新增日志行数（兼容 `fluxd.log` 缺失或轮转），并列出同期 `/data/system` 与 `/data/system/users/0` 下发生写入的系统文件 |
| `watches` | [`../../docs/spec/control.md`](../../docs/spec/control.md) —— 列出 `packages.list`、`/data/system`、`/data/system/users`、`/data/system/users/0`、`settings_global.xml`、`/data/user`、`/data/user_de` 及模块/配置目录的 inode，并观测 `inotify` 实例与原子重命名替换事件 |
| `account UID` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md) —— 校验纯数字 UID，使用 `bpftool -j`（带回退）在被选 UID 传输数百 KiB 流量前后采样对比，核验流量字节在 Android 内核计费 map 中记入 `(uid 0, uplink)` 与 `(UID, lo)`（单次流量过大可能触发系统后台轮询清零统计表，宜控制在数百 KiB） |
| `dns` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md) —— 枚举各活跃网络的 DNS 解析器地址类别：仅链路本地（`fe80::/10`）或回环解析器位于策略捕获之外，私网 IPv4/IPv6 解析器均经表 `20261` 送入引擎 |
| `switch` | [`../../docs/spec/dataplane.md`](../../docs/spec/dataplane.md) —— **改动运行态**：通过管理器 `disable` 开关执行禁用与重新启用，在每一步枚举内核中的 Flux 规则、路由、`flux0` 锚、BPF 链接与引擎进程（收到 `INT`/`TERM` 时自动尝试恢复启用） |
| `hold` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md)、[`../../docs/spec/engine.md`](../../docs/spec/engine.md) —— **改动运行态**：强杀引擎子进程并持续观测直至下一代次就绪期间的内核对象与被选流返回结果——内核规则与地板保持在位，被选流量不会直连漏出 |
| `orphan` | [`../../docs/spec/dataplane.md`](../../docs/spec/dataplane.md) —— **改动运行态**：强杀反应堆进程，观测监督进程拉起新实例前内核保留的孤儿保护态（fail-closed 地板仍在位，被选应用无路由而不漏直连） |

```bash
adb push tools/device/device-measure.sh /data/local/tmp/flux-suites/
```

```bash
adb shell su -c 'sh /data/local/tmp/flux-suites/device-measure.sh idle 300'
```

## `observe.sh`（只读设备画像）

严格只读：不写任何文件、不加载任何 BPF 程序、不挂载任何钩子，所有命令仅读取系统只读信息或请求内核枚举现状，可安全在主力日常手机上随时执行。

```bash
adb push tools/device/observe.sh /tmp/flux-device/fluxd /data/local/tmp/
```

```bash
adb shell 'su -c "FLUX_REDACTOR=/data/local/tmp/fluxd sh /data/local/tmp/observe.sh"' > result.txt
```

输出按 11 个分节逐一对齐设计规范中的前置假设（无法映射到具体规范假设的采集项不应塞入探针）。分节 `0` 额外记录 `doze_light`/`doze_deep` 状态，并优先通过 `daemon.lock` 对应运行中 `fluxd` 的 `/proc/<pid>/environ` 识别 `root_manager`（未运行时再回退到 `$KSU`/`$APATCH`）；分节 `5` 通过 `ip -4/-6 route get <dst> uid 0` 查询默认上行（UID `0` 位于 Flux `8990` `uidrange` 规则之外，且 Android 内置 `iproute2-ss171113` 不支持 `proto`/`ipproto`/`dport`）：

| 分节 | 核验内容 |
|---|---|
| `1` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md) —— 数据面所需的内核编译选项与 TUN 克隆设备节点 |
| `2` | [`../../docs/spec/dataplane.md`](../../docs/spec/dataplane.md) —— `netd` 之前的策略路由优先级空闲情况；优先级 `8990..=8996` 与表 `20260`/`20261` 是否未被外部占用（或仅归属 Flux） |
| `3` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md) —— Android 系统使用的 `fwmark` 位域结构（Flux 自身零 `fwmark` 占用） |
| `4` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md) —— 被捕获流经回环跳点（`lo`）上的系统 `netfilter` 规则 |
| `5` | [`../../docs/spec/dataplane.md`](../../docs/spec/dataplane.md) —— 当前设备可能出现的上行接口形态及内核对 `uid 0` 的路由回答 |
| `6` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md) —— 路径上已有的系统 BPF 对象：`netns` 链接、cgroup BPF 程序及 `netd` 的回环权限 map |
| `7` | [`../../docs/spec/dataplane.md`](../../docs/spec/dataplane.md) —— 相关网络 `sysctl` 现状（Flux 仅在自有 `flux0` 锚上写一项 `addr_gen_mode`） |
| `8` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md) —— 系统私人 DNS 与解析器姿态 |
| `9` | [`../../docs/spec/control.md`](../../docs/spec/control.md) —— `/data/system/packages.list` 与多用户目录形态 |
| `10` | [`../../docs/spec/contract.md`](../../docs/spec/contract.md)、[`../../docs/spec/dataplane.md`](../../docs/spec/dataplane.md) —— 其他透明代理模块、系统 `VpnService` 或外部同名 `flux0` 占用检查 |
| `11` | `RLIMIT_MEMLOCK` 与文件描述符上限 |

### 默认脱敏与入库红线

`observe.sh` 默认复用与 `fluxd bugreport` 同源的脱敏器对输出进行过滤：IP 地址主机位、MAC 地址与 NFLOG cookie 均被掩码脱敏（架构分析只需知道地址是否存在及其作用域，无需暴露具体地址值）。默认模式下脚本在开始采集前即校验 `FLUX_REDACTOR` 是否可执行，缺失时立即以退出码 `78` 拒绝执行。

设置 `FLUX_PROBE_RAW=1` 会关闭脱敏。**禁止向 Git 提交任何未经脱敏的原始采集输出**——早期历史仓库曾发生设备序列号随探针文本入库的事故，脱敏强制门禁正是为此而设；任何实测快照在写入 `results/` 前均必须人工通读复核。

## 工具曾踩过的测量陷阱

编写或解读真机探针时应注意以下五项实测陷阱：

1. **Android 内置 `/system/bin/ip`（`iproute2-ss171113`）不支持 `proto`/`ipproto`/`dport` 参数，且未指定协议时内核默认代入 UDP。** Linux 内核 `inet_rtm_getroute` 未收到 `FRA_IP_PROTO` 时默认代入 UDP——对已被 Flux 选中的应用 UID 执行 `ip route get <dst> uid <UID>` 会直接命中 Flux 的表 `20260` UDP 捕获规则（`device-measure.sh` 正是利用这一点观测 `hold`/`orphan` 路由答案）；而对 `uid 0` 查询 `ip -4/-6 route get <dst> uid 0` 天然落在 Flux `8990` `uidrange` 规则之外，无需也不能传 `ipproto`。`fluxd` 自身不调用 `ip` 命令，而是经原始 netlink 显式携带 `FRA_IP_PROTO` 发送 `RTM_GETROUTE`。
2. **Bionic 的 `connect()` 耗时不等于内核路由查找耗时。** Android Bionic `connect()` 会先经本地套接字请求 `netd` 为 socket 打 `fwmark`，该跨进程 RPC 开销比内核 FIB 规则查找高出两个数量级；微基准测量路由查找代价时必须直接调用原始系统调用。
3. **`bpftool` 对携带 BTF 类型信息的 map 默认按结构体字段名输出 JSON，而非十六进制字节流。** 只按十六进制解析的脚本在 BTF map 上会静默读出空结果。
4. **`bpftool` 显示的 `loaded_at` 不是挂载生效时间。** Android 开机数秒内 `bpfloader` 就会把所有系统 BPF 程序加载并 pin 入 `/sys/fs/bpf`，而实际挂载（attach）发生在后续独立阶段；切勿凭 `loaded_at` 推断某个钩子早已挂载在路径上。
5. **计数器只统计它所在钩子的触发次数。** Flux 的 `sk_lookup` 计数器统计的是内核套接字查找次数，而 Android `netd` 的回环权限检查在每条新流建立时还会额外触发一次查找（见 [`../../docs/spec/contract.md`](../../docs/spec/contract.md)）——因此 5 条新连接在计数器上并不等于 5 次查找。

## 实测快照归档（`results/`）

`results/` 保存经过脱敏与人工核对的真机基线实测记录，当前保留两份 SM-S9180 快照：[`results/2026-12-17-sm-s9180-b1plus.txt`](results/2026-12-17-sm-s9180-b1plus.txt)（重构后干净提交 `2a3bb06eef40`、裁剪 `sing-box 1.14.9`，单栈 IPv4 `wlan0` / `v6 None`）与 [`results/2026-12-16-sm-s9180-b1plus-c17.txt`](results/2026-12-16-sm-s9180-b1plus-c17.txt)（保留以供查阅此前 `0aa6f3a`/`41e3aff` 双栈 IPv6 捕获与 `device-measure.sh` 记录）。`2026-12-16` 之前的旧阶段快照已从工作树移除并保留在 Git 历史中；所有影响架构取舍的真机结论均已提炼沉淀至 [`../../docs/decisions.md`](../../docs/decisions.md)。
