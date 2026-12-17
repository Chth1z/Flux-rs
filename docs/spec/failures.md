# Flux-rs 故障矩阵与 `status` 规范

> **规范性合同** · 状态：**已实现** · 本文使用 **必须 / 禁止 / 应 / 不应 / 可**（对应 RFC 2119 / BCP 14 `MUST / MUST NOT / SHOULD / SHOULD NOT / MAY`）与 **已实现 / 已验证 / 拟 / 待验证**；平台事实按 **Verified / Measured / Inferred** 标注。
> 配套规范：[`contract.md`](contract.md) · [`dataplane.md`](dataplane.md) · [`engine.md`](engine.md) · [`control.md`](control.md) · [`interaction.md`](interaction.md) · **failures.md** · 代码与本文冲突时以本文为准。

## 故障矩阵

每一个故障点均规定**检测方式、处置动作与用户可见结果**。表中“处置动作”列**必须**写明精确的运行态迁移与流量去向，**禁止**出现“记录日志并继续”之类含糊表述（状态诚实原则，见 [`contract.md`](contract.md)）。

已退役历史数据面的错误码（`lkm_*`、`rp_filter_conflict`、`veth_*`、`rule_conflict`、`route_table_conflict`、`btf_load`、`prog_load`、`tc_*`、`clsact_*`、`identity_drift`、`too_many_interfaces`、`policy_capacity:kmod_uids`）在现行实现中**禁止**产出。

### 启动与激活前

当 Flux 不处于 `Active` 时，被选应用的流量去向取决于**内核策略是否已挂入生效**（见 [`contract.md`](contract.md)）：

- **首次武装前（能力与未配置引导门控）**：冷启动在证实设备具备完整内核能力、`flux.toml` 与 `packages.list` 合法、`bin/sing-box` 满足宿主内存页对齐且 `config/sing-box.json` 存在并通过 `sing-box check` 之前，**禁止**向内核挂入任何策略，被选应用保持 **Direct**（直连）。
- **武装生效后（全程 fail-closed）**：一旦上述条件满足（含已放置合法 `config/sing-box.json` 的设备开机重启），Flux **必须**在启动 `sing-box` **之前**先向内核写入规则与 `RTN_UNREACHABLE` 地板；此后任何故障均将被选流量锁定为 **held**（`status.traffic = "held"`，报文不出本机）。表中写明“保留现行策略/代次”的行均维持当时已在位的策略与活跃代次不变。

| 故障点 | 检测方式 | 处置动作 | 用户可见结果 |
|---|---|---|---|
| 第二个守护进程实例并发启动 | `flock(LOCK_EX\|LOCK_NB)` 失败 | 立即 `exit(3)`（监督进程识别该退出码并**禁止**重启，见 [`control.md`](control.md)）；**禁止**触碰任何内核或文件系统对象，且**禁止** `unlink` `control.sock` | 第二次调用报告 `"already running"` 并给出持锁 PID |
| 引擎 ELF `PT_LOAD` 与宿主页大小不兼容 | `flux_core::elf` 对照 `sysconf(_SC_PAGESIZE)` 校验 `bin/sing-box` 各 `PT_LOAD` 段的 `p_align` 与 `(p_offset % page_size) == (p_vaddr % page_size)` | 冷启动：保持 `Inactive`，**禁止**武装策略或启动引擎，流量 **Direct**（见 [`contract.md`](contract.md)）。若策略已在位（热替换二进制）：保留现行策略，流量 **held** | `status.last_error = "unsupported_page_size:16384"` |
| 进程不在初始网络命名空间 | 比对 `/proc/self/ns/net` 与 `/proc/1/ns/net` | 保持 `Inactive`；不创建任何对象、不挂入策略，流量 **Direct** | `"netns_mismatch"` |
| 状态根目录、`run/`、`config/` 或 `cache/` 被符号链接或非目录占用 | 启动及每次收敛时对四路径执行 `symlink_metadata` | 保持 `Inactive`；**禁止**替换、`unlink` 或跟随符号链接（见 [`../engineering.md`](../engineering.md)），不经其读取配置：冷启动保持 **Direct**，已武装则保留现行策略 | `"runtime_dir_type:<path> expected directory"` |
| 状态根目录及子目录权限或属主偏离 `root:root 0700` | 同上 `symlink_metadata` 检查 | **非故障。** 四个目录均归 Flux 自有（见 [`control.md`](control.md)）：恢复 `0700` 与 `root:root`，每个修复路径记一行日志后继续收敛（见 [`../engineering.md`](../engineering.md)） | `fluxd.log`：`state root repaired: <path>: mode 0755 restored to 0700` |
| 创建 BPF map 时 `bpf(2)` 被拒绝 | 隔离能力探针或武装阶段 `BPF_MAP_CREATE` 返回 `EPERM` / `EACCES` | 冷启动（未武装）：保持 `Inactive`，不改动内核、不启引擎，流量 **Direct**。已武装：保留既有规则与地板，流量 **held**（见 [`dataplane.md`](dataplane.md)）；排入一次重试（见 [`control.md`](control.md)）并在网络事件时再试 | `"bpf_denied"`（详情含 map 名与 errno） |
| BPF map 因其他原因创建失败 | `BPF_MAP_CREATE` 返回其他 errno | 冷启动：**Direct**；已武装：**held** | `"map_create:<map>:<errno>"` |
| 内核校验器拒绝 `sk_lookup` 导向程序 | `BPF_PROG_LOAD` 返回 errno | 冷启动：**Direct**；已武装：**held**。附带校验器日志缓冲重试加载一次（见 [`dataplane.md`](dataplane.md)） | `"steer_load:<errno>"`（详情附最后 4 KiB verifier 日志） |
| 导向程序无法挂载到网络命名空间 | `BPF_LINK_CREATE` 返回 errno | 冷启动：**Direct**；已武装：**held** | `"steer_attach:<errno>"` |
| 跨进程 `pidfd_getfd` 能力探针失败 | `fork()` 子进程探针中 `pidfd_getfd(child_pidfd, fd, 0)` 返回 errno（见 [`contract.md`](contract.md)） | 冷启动：**Direct**（无法提取引擎透明监听套接字）；已武装：**held** | `"pidfd_getfd:<errno>"` |
| 隔离 `unshare(CLONE_NEWNET)` 能力探针被拒 | 辅助线程 `unshare(CLONE_NEWNET)` 返回 errno（见 [`dataplane.md`](dataplane.md)） | **非致命降级**：回退为不改动 `init_net` 的非挂载检查（`Steer::load()` + `/dev/tun` 可打开性，跳过 `BPF_LINK_CREATE`、`TUNSETIFF` 与规则/路由演练），并缓存告警供 `check`/`status` 展示 | 告警 `"probe_unshare_denied: unshare(CLONE_NEWNET) refused (<errno>); skipped isolated attach, anchor ioctl, and policy-rule checks"` |
| `SIGKILL` 后重启发现残留 `RTPROT_FLUX = 202` 对象 | `Manager::open()` 启动枚举发现非空带标记规则或路由（见 [`dataplane.md`](dataplane.md)） | 直接接管为 `PlaneState::Orphaned`（`in_force = true`、`ever_armed = true`、`cold_start = false`）；即使配置缺失/损坏也**禁止**撤回地板或谎报 `direct` | 流量 **held**（`unconfigured_idle = false`）；配置修复或关开关/`stop`/`[ssid]` 暂停后解除 |
| 内核缺失 TUN/TAP 字符设备 | `/dev/tun` 与 `/dev/net/tun` 均不存在 | 冷启动：`Inactive`、**Direct**；已武装：**held** | `"anchor_unavailable:<errno>"` |
| `flux0` 锚无法打开、命名或拉起（含 `flux0` 已被外部接口占用，或 `TUNSETIFF`/`SIOCSIFFLAGS` 失败） | `open`、`TUNSETIFF` 或 `SIOCSIFFLAGS` 返回 errno | 冷启动（未武装）：丢弃半成品引导对象且不写地板，流量 **Direct**。已武装：保留已写入的地板且不启引擎，流量 **held**（见 [`dataplane.md`](dataplane.md)）；排入一次重试并随网络事件再试。**禁止改用其他接口名或删除外部设备** | `"anchor_unavailable:<errno>"` |
| Flux 自有规则与路由的 Netlink dump 失败或持续被中断 | Netlink 报错，或连续 16 次读取仍带 `NLM_F_DUMP_INTR`（见 [`dataplane.md`](dataplane.md)） | **禁止**基于残缺快照做差分写入；内核保持原状——冷启动时为空（**Direct**，属 [`contract.md`](contract.md) 公开边界），排入一次重试（见 [`control.md`](control.md)） | `"admission_dump:<errno>"` |
| 本机地址或链路 Netlink dump 失败或持续被中断 | 同上 | 按 `Network::default()`（无上行）且置 `anchor = None` 调和（保留地板、不沿用可能陈旧的上行与捕获路由），排入一次重试 | `"address_dump:<errno>"` / `"link_dump:<errno>"` |
| 上行路由查询返回非“无路由”错误 | `RTM_GETROUTE` 返回 errno | 同上 | `"route_query:<errno>"` |
| 本机地址数量超出自身地址 BPF map 容量 | 更新 map 返回 `E2BIG` | 同上；**禁止在截断的自身地址集上推进网络事实** | `"self_addresses:E2BIG"` |
| 规则或路由写入被 Netlink 拒绝 | Netlink ACK 返回 errno | 在失败处中止本次调和，使每条流要么命中旧状态要么命中新状态（见 [`control.md`](control.md)）。**唯一例外**：捕获路由写入被拒时记录错误并继续后续写入，确保其下的 fail-closed 地板与选择规则生效（见 [`dataplane.md`](dataplane.md)）。排入一次重试 | `"rule_add:<errno>"` / `"rule_del:<errno>"` / `"route_put:<errno>"` / `"route_del:<errno>"` |
| 规范化/范围减法后 UID 区间数超过 `1024` | 解析后区间数超出 `MAX_UID_RANGES` | 拒绝候选并保留现行策略；冷启动保持 **Direct** | `"flux_config_invalid"`（详情含区间数） |
| 单地址族用户 CIDR 前缀数超过 `65536` | 前缀计数超出上限 | 拒绝候选，**禁止**静默截断条目；冷启动保持 **Direct** | `"flux_config_invalid"`（详情含条目数） |
| `flux.toml` 不可读或解析失败（含 `[nodes]`、`[interfaces]`、`[capture]`、`hotspot` 等未知键） | 有界读取 errno 或 `FluxConfig::parse_with_list_files` 失败 | 拒绝候选并保留现行策略；冷启动保持 `Inactive`、**Direct**（见 [`control.md`](control.md)） | `"flux_config_unreadable"` / `"flux_config_invalid"`（详情含文件与原因） |
| `packages.list` 不可读 | `open` / 读取返回 errno | 保留现行策略；冷启动保持 `Inactive`、**Direct** | `"packages_list_unreadable"`（`fluxd check` 附加 `: <errno>`） |
| 配置的包名未安装 | 包表查找未命中 | **按模式非对称处置**：`blacklist` 下仅发告警 `app_not_installed:<pkg>`，其余排除项照常生效；`whitelist` 下对缺失包告警并保留有效包，仅当非空 `whitelist` 解析出零个已安装 UID 时拒绝候选（保留现行策略；冷启动 **Direct**） | 告警 `app_not_installed:<pkg>`；非空 `whitelist` 全空时为 `"selector_empty_after_resolve"` |
| 配置的包运行于 root（`appId == 0`） | 选择器合成拒绝 UID 0（见 [`contract.md`](contract.md)） | 拒绝整份候选并保留现行策略（冷启动 **Direct**），详情写明原因 | `"selector_invalid"` + 条目详情 |
| 配置的包解析为 `[10000, 19999]` 之外的系统平台 UID | 选择器合成发现系统 UID | **仅告警并照常应用。** 在 `check` 与 `status` 指明条目与代价（例如代理 `uid 1000` 会在代理断连时破坏 Android 系统网络连通性校验） | 点名该包与 UID 的告警 |
| 引擎 FakeIP 网段与直连目的前缀（机制保留前缀或 `[cidr]` 直连前缀）重叠 | 对照策略交叉校验 `sing-box.json` 的 FakeIP 前缀（见 [`engine.md`](engine.md)） | 拒绝引入重叠的候选并保留现行在位状态；冷启动成对拒绝并保持 **Direct** | `"fakeip_bypass_overlap"`（详情列出冲突前缀对） |
| 引擎二进制缺失、不可读或非合法 ELF64 可执行文件 | `checks::check_engine_binary` 检查失败 | 冷启动（未武装）：保持 `Inactive`、**Direct**。已武装：保留现行策略、**held** | `"engine_binary_missing:<path>"` / `"engine_binary_unreadable"` / `"engine_binary_invalid"` |
| `config/sing-box.json` 缺失（`ENOENT`） | `open` 返回 `ENOENT` | 冷启动（未武装且无运行中引擎子进程）：进入干净未配置态 `Inactive`、**Direct**，并取消任何残留退避计时器（见 [`control.md`](control.md)）。已武装（运行中删除）：**严格 fail-closed**——保留现行策略与存活代次（无存活代次则维持 **held**） | 冷启动：`last_error = null`（`🥱 [IDLE] direct · not configured`）；已武装：`"engine_config_missing"` |
| `config/sing-box.json` 不可读（非 `ENOENT` 或超出体积上限） | `open` / 有界读取报错 | 冷启动（未武装）：`Inactive`、**Direct**；已武装：保留现行策略与代次 | `"engine_config_unreadable:<errno>"` / `"engine_config_too_large"` |
| `config/sing-box.json` 非合法 UTF-8 或 JSONC 语法错误 | `parse_jsonc` 失败 | 冷启动（未武装）：`Inactive`、**Direct**；热更新：保留现行代次 | `"engine_config_invalid"` + 解析原因 |
| `config/sing-box.json` 违反结构边界（声明 `inbounds`、占用保留标签 `flux-in-v4`/`flux-in-v6`、`outbounds` 缺失或为空、顶层非对象） | `flux-core` 中 `build_effective` 失败（见 [`engine.md`](engine.md)） | 冷启动（未武装）：`Inactive`、**Direct**；热更新：保留现行代次 | `"engine_config_invalid"` + 具体原因 |
| `sing-box check` 校验失败或超时 | 子进程退出码非零 / 超时 `15 s` + stderr | 冷启动（未武装）：`Inactive`、**Direct**；热更新：保留现行代次 | `"engine_check_failed"` / `"engine_check_timeout"` + 有界 stderr 尾部摘要 |
| 引擎子进程拉起或停止确认失败 | `fork`/`execv` 失败，或 `SIGTERM`/`SIGKILL` 后 `5 s` 仍未退出 | 拉起失败保持 **held** 退避；停止超时保持 `Stopping`（`StopStage::Overdue`，**禁止**恢复为 `Running`），流量 **held** | `"engine_spawn_failed"` / `"engine_stop_failed"` |
| 引擎启动后立即退出（此时策略已武装） | `pidfd` 立即变为可读 | 按 `1/2/4/8/30 s` 指数退避重启；期间流量 **held** | `"engine_exited:code=1"` |
| 4 个透明监听套接字未在就绪截止前全部出现（或缺少 `SO_ACCEPTCONN` / `IP_TRANSPARENT`） | 有界 `/proc/<pid>/fd` + `pidfd_getfd` + `getsockopt` 轮询超时（见 [`engine.md`](engine.md)） | 终止候选进程；冷启动保持 `Inactive`、**held**（热重载则回滚至原存活代次）并进入退避（见 [`engine.md`](engine.md)） | `"engine_not_ready:2/4 sockets"` |
| 已核验的监听套接字无法从引擎提取（`pidfd_getfd` 失败） | `pidfd_getfd(2)` / `/proc/<pid>/fd` 报错 | 终止候选进程并执行引擎事务恢复与退避 | `"engine_io_error"` / `"listener_take"` |
| `SOCKMAP` 拒绝写入监听套接字 | `BPF_MAP_UPDATE_ELEM` 返回 errno（回滚已写入槽位） | 同上 | `"listener_register:<slot>:<errno>"` |
| 策略撤回后尚未清净全部带 Flux 标记的规则或地板路由 | 撤回后 `rtnl.observed()` 复核非空 | 保持 `in_force = true` 与 `traffic = "held"`，发出 `withdraw_pending` 告警，经 `withdraw_timer` / `rtnetlink` 持续重试直至内核核实清空 | `"withdraw_incomplete"` |

### 活跃运行期

| 故障点 | 检测方式 | 处置动作 | 数据面后果 |
|---|---|---|---|
| 引擎进程异常退出 | `pidfd` 可读 | 按 `1/2/4/8/30 s` 退避拉起新代次。**内核规则、路由、地板与 `flux0` 锚保持不动**（见 [`dataplane.md`](dataplane.md)） | 关闭的监听套接字由内核自动移出 `SOCKMAP`。新代次注册前，被准入流查无监听套接字而被丢弃并计入 `miss`（**held**）；应用尚未放弃的 TCP SYN 重传在新代次就绪后即可接通（见 [`contract.md`](contract.md)） |
| 引擎进程存活但单个监听套接字被关闭 | 内核自动清空对应 `SOCKMAP` 槽位（见 [`dataplane.md`](dataplane.md)）；进程 `pidfd` 无事件 | 不自动重启 | 对应地址族/协议的准入流查无套接字，`miss` 上升而 `state` 仍为 `Active`，计数器提示（`hints`）点明原因。**公开残余边界**：属引擎自身缺陷，Flux 不凭计数器启发式杀活进程 |
| 引擎事件循环活锁（进程与监听套接字均存活） | **不可检测**（见 [`contract.md`](contract.md)） | 无自动动作 | 新流持续准入并在引擎侧停滞，需用户重载或重启。**公开残余风险** |
| 网络切换、地址增删或默认路由迁移 | `rtnetlink` 事件 | 立即重读内核事实并调和（见 [`dataplane.md`](dataplane.md)），顶层 `Active` 状态不抖动 | 捕获路由跟随新上行；失去上行的地址族保留 `RTN_UNREACHABLE` 地板，恢复上行前无直连泄漏 |
| **`netd` 重启并清空策略规则** | `rtnetlink` 规则删除事件 | 立即调和并补回 Flux 规则 | 从外部清空到调和写回之间被选应用短暂直连（[`contract.md`](contract.md) 公开边界） |
| 外部进程删除单条 Flux 规则 | `rtnetlink` 规则删除事件 | 立即调和补回 | 同上 |
| 外部进程删除单条 Flux 路由 | `rtnetlink` 路由删除事件 | 立即调和补回 | 捕获路由被删时落入下方 `RTN_UNREACHABLE` 地板（不漏）；`throw` 路由被删时对应直连前缀在补回前暂时被捕获 |
| **外部删除 `flux0` 锚**（如 `ip link del flux0`） | `rtnetlink` 链路删除事件 / 锚描述符失效 | 重新打开新 `flux0` TAP 锚并重写捕获路由；`sk_lookup` 链接与 `SOCKMAP` 监听套接字保持不动 | 链路删除瞬间内核连带移除 `dev flux0` 捕获路由，地板立即兜底拒发，重建完成前零直连泄漏 |
| 出现不在当前规划内的带 Flux 标记规则或路由 | 下次 Netlink dump 观测到多余标记对象 | 按 dump 所得完整选择器在本次调和中精确删除 | 清扫前按其自身语义生效（除非指向 `flux0`，否则无法将流量引入 Flux） |
| Flux 优先级或表 `20260`/`20261` 内存在无 Flux 标记的外部对象 | 标记过滤直接忽略 | **原样保留、禁止触碰**（见 [`dataplane.md`](dataplane.md)） | Flux 不施加任何影响 |
| 调和中途某次 Netlink 写操作失败 | Netlink ACK 返回 errno | 停止后续写入（捕获路由写错除外），保留内核已写入部分并排入一次完整重试（见 [`control.md`](control.md)）；**禁止因此撤回策略** | 每条流观察到旧状态或新状态之一 |
| Netlink 事件套接字接收缓冲溢出 | `ENOBUFS` / `NLMSG_OVERRUN` | 触发与常规事件一致的全量 dump 水平调和（见 [`control.md`](control.md)） | 无状态丢失 |
| 撤回捕获时 `SOCK_DIAG` 枚举未完整结束 | `SOCK_DIAG` dump 中断或报错 | 跳过 `SOCK_DESTROY`，继续执行规则与路由撤回 | 既有连接在下一报文时失败而非当场收到复位；产出告警 `sock_destroy_incomplete` |
| 完整 dump 后 `SOCK_DESTROY` 调用报错 | Netlink ACK 返回 errno | 继续执行撤回 | 同上；产出告警 `sock_destroy_failed:<error>` |
| `disable` 开关 `symlink_metadata` 既非成功亦非 `NotFound` | `EIO` / `EACCES` 等文件系统错误 | 视为 `Presence::Unreadable`（非启用）：按关开关撤回内核策略并在 `status` 报告开关不可读（见 [`control.md`](control.md)、[`interaction.md`](interaction.md)） | **Direct**（已关开关的用户**禁止**因元数据读错被永久断网） |
| 非 root 进程连接 `control.sock` | `SO_PEERCRED.uid != 0` | 立即关闭连接 | 客户端读到 EOF |
| 控制请求体积超过 `64 KiB` | 有界读取超限 | 立即关闭连接 | 客户端读到 EOF |

### 停止、崩溃与卸载

| 场景 | 行为 | 内核 / 磁盘残留 |
|---|---|---|
| `fluxd stop` | 撤回策略（`SOCK_DESTROY` + 删除全部 `RTPROT_FLUX` 规则与路由）、关闭 `flux0`、释放 BPF 链接与 map、`SIGTERM` 引擎 → 短截止期 → `SIGKILL` → 经 `pidfd` 确认退出 → 正常退出 `0` | **无残留**（监督进程见退出码 `0` 正常结束） |
| 无守护进程持锁时执行 `fluxd stop` 或 `fluxd disable` | CLI 确认 `run/daemon.lock` 未被持有后，自行清扫全部 `RTPROT_FLUX` 规则与路由（见 [`control.md`](control.md)）；若锁仍被无响应守护进程持有则拒绝动内核 | **无残留**（无需重启即可清除被杀守护进程留下的 fail-closed 地板） |
| 在管理器中关闭模块开关 | 管理器创建 `/data/adb/modules/flux-rs/disable`；`inotify` 唤醒 `fluxd` 撤回策略并停引擎，守护进程留在事件循环待命 | **无残留**（无需重启） |
| `fluxd disable` | 创建同一 `disable` 文件，撤回策略并停引擎，守护进程继续待命 | **无残留** |
| 反应器收到 `SIGTERM` / `SIGINT` | 执行与 `fluxd stop` 相同的有界优雅退场 | **无残留** |
| 反应器收到 `SIGKILL` | 内核自动注销 `flux0`（连带删除全部 `RTN_LOCAL dev flux0` 捕获路由）、释放 `sk_lookup` 链接/程序/map，并由 `PDEATHSIG=SIGKILL` 同步杀死 `sing-box` | 保留 `RTPROT_FLUX` 规则、`throw` 路由与 `RTN_UNREACHABLE` 地板：**被选应用无路由（fail-closed 不漏），未选应用保持 Direct**（见 [`dataplane.md`](dataplane.md)） |
| 监督进程按 `1/2/4/8/30 s` 退避重启崩溃的反应器 | 首轮调和凭 `RTPROT_FLUX` 标记找回残留并收敛至目标规划（若 `disable` 在位则彻底清空）（见 [`control.md`](control.md)） | **无残留** |
| 在守护进程被强杀后刷入或升级模块 | 安装器**禁止**停止守护进程或清扫 `RTPROT_FLUX` 规则与路由，仅初始化目录并只读校验或原子种子化 `flux.toml`（见 [`engine.md`](engine.md)） | 既有 fail-closed 地板保持在位，直至重启或显式执行 `fluxd stop` / `fluxd disable` |
| 监督进程自身被 `SIGKILL` 而反应器存活 | 流量不受影响：反应器继续持锁运行（仅失去崩溃自动拉起）；后续重复执行 `fluxd daemon` 因锁冲突以退出码 `3` 拒绝 | **无残留** |
| 设备重启 | Flux 创建的全部内核规则、路由、TAP 设备与 BPF 对象均为非持久化内存态对象 | **无残留** |
| 卸载模块（`uninstall.sh`） | 移除 `/data/adb/service.d/flux-rs.sh`，尽力同步请求 `fluxd stop`，随后仅删除 `/data/adb/flux-rs` 以防节点凭据滞留磁盘；**卸载脚本自身禁止执行任何整表 flush** | `stop` 成功（或卸载后重启完成）后**无残留** |

**全表诚实不变量**：除非一次全新的 `RTPROT_FLUX` 对象枚举与 `flux0` 缺席检查证实内核确已清空，否则 `status` **禁止**宣称清理完成。只要仍有任一标记规则或地板路由待清除，`withdraw_pending` **必须**保持 `traffic = "held"` 并报告 `"withdraw_incomplete"`。

## `status` 输出结构与错误码规范

`status` 是 Flux 的核心可观测面（无后台遥测、无周期心跳日志），**必须**足以独立回答“流量此刻为何被代理、隔离或直连”。

### JSON 字段定义

```jsonc
{
  "ok": true,
  "version": "0.0.0",                 // 唯一来源为工作区 Cargo.toml [workspace.package].version（此处仅为结构示例）
  "state": "Disabled" | "Inactive" | "Active",
  "traffic": "proxied" | "held" | "direct",   // 当前被策略选中的流量实际得到的处置
  "generation": 7,
  "backoff_seconds": 0,               // 距离下一次崩溃恢复重试的秒数；未武装退避时为 0
  "root_manager": {                   // 由 service.sh 在启动时采集传入
    "name": "kernelsu", "version": "…", "runtime_mode": "lkm"
  },
  "engine": {                         // 标签枚举：无子进程运行时为 {"state":"stopped"}
    "state": "running", "pid": 1234,
    "sockets_verified": 4             // 就绪时为 4；小于 4 表示就绪核验尚未闭合
  },
  "ui_available": false,              // 引擎运行且存在有效回环 clash_api.external_controller 时为 true
  "policy": {
    "selection": {                    // 去重应用计数 + 多用户展开 UID 槽位数
      "mode": "blacklist", "excluded_apps": 0, "uid_slots": 40000
      // 或: { "mode": "whitelist", "matched_apps": 17, "uid_slots": 68 }
    },
    "cidr_mode": "blacklist",
    "uid_ranges": 2,                  // 写入优先级 8990 的规范化 UID 区间数
    "cidrs_v4": 3, "cidrs_v6": 1,     // 用户配置的前缀数（不含机制保留前缀集）
    "self_addresses": 11              // 已载入自身地址 BPF map 的本机地址数
  },
  "ssid": {                           // [ssid] 列表为空时为 null
    "connected": true,                // station 接口已关联 BSS；nl80211 不可读时为 null
    "paused": false,                  // [ssid] 维度当前是否正将 Flux 保持在暂停态
    "matched_entry": null             // 触发暂停的展开列表 1-based 下标（禁止出现 SSID 明文）
  },
  "network": { "wifi": true, "cellular": true },
  "uplinks": [                        // 内核按地址族对 uid 0 给出的路由答案（只读观测，非可写配置）
    { "family": "ipv4", "ifindex": 22, "name": "wlan0", "class": "wifi", "admitted": true },
    { "family": "ipv6", "ifindex": 22, "name": "wlan0", "class": "wifi", "admitted": true }
  ],
  "counters": {                       // 跨 CPU 汇总的 sk_lookup 查找次数（非字节流量统计）
    "steered": { "tcp4": 41, "udp4": 96, "tcp6": 12, "udp6": 30 },
    "miss":    { "tcp4": 0,  "udp4": 0,  "tcp6": 0,  "udp6": 0 },
    "error":   { "tcp4": 0,  "udp4": 0,  "tcp6": 0,  "udp6": 0 }
  },
  "warnings": [ /* 见下方必选告警表 */ ],
  "hints":    [ /* 见下方计数器提示表 */ ],
  "last_error": null
}
```

`traffic` 回答单靠 `state` 无法区分的问题——被 `[apps]` 与 `[cidr]` 选中的流量此刻究竟如何处置（实时派生，从不持久化存储）：

| `traffic` | 判定条件 | 被选应用观察到的行为 |
|---|---|---|
| `direct` | 内核未挂入策略（`Disabled`、`[ssid]` 暂停，或首次武装前的能力/未配置引导门控），或策略未选中任何 UID（`uid_slots == 0`），或存在上行且当前全部上行均在 `[network]` 下为 `admitted: false`（`direct` 描述的是**现存**默认上行的处置；缺失默认上行的地址族仍按下方规则保留各自 `RTN_UNREACHABLE` 地板） | 走 Android 原生路由，Flux 不在路径上 |
| `proxied` | `uid_slots > 0` 的策略已在位、`state == "Active"`，且至少存在一条 `admitted: true` 的上行 | 流量进入 `sing-box` |
| `held` | `uid_slots > 0` 的策略已在位（含 `PlaneState::Orphaned`），且 `state != "Active"` 或 `uplinks` 为空（如飞行模式下无 `RTN_LOCAL` 捕获路由，由 `RTN_UNREACHABLE` 地板应答） | 立即返回主机/网络不可达或连接超时，报文**禁止**直连出网（见 [`contract.md`](contract.md)） |

未出现在 `uplinks` 中的地址族在内核中无 `uid 0` 默认路由，因此也没有 `RTN_LOCAL` 捕获路由；`[network]` 严格按地址族独立判定，无论另一地址族是 `proxied` 还是被 `[network]` 排除（例如 `wifi = false, cellular = true` 且仅存在 IPv4 Wi-Fi 时），该缺失族自身仍保留 `RTN_UNREACHABLE` 地板。`admitted: false` 表示当前默认上行属于被 `[network]` 关闭的网络类别，该地址族下发 `0` 条路由保持直连。**`status` 禁止输出上行网卡的源 IP 地址。**

输出中无 `abi_magic` 亦无全局 `sysctl` 字段：Flux 不加载内核模块，也不修改任何全局路由或转发 `sysctl`（仅在自有 `flux0` 锚上设置 `addr_gen_mode`，见 [`dataplane.md`](dataplane.md)）。

当 `/data/adb/modules/flux-rs/disable` 刚出现而引擎终止或内核撤回尚未完成时，`state` **可**短暂呈 `Inactive` 并带待完成告警，核实退净后转为 `Disabled`。`module.prop` 中的 `description=` 仅为上述 JSON 的单行投影，当且仅当 `traffic == "held"` 时错误行末尾附加 `(apps offline)`（见 [`interaction.md`](interaction.md)）。

### 错误码命名规则

`last_error` **必须**为 `null` 或稳定的 `snake_case` 标识符（**可**后接 `:` 与具体参数值），**禁止**填入自由文本（自由说明文本归入 `warnings`）。除上表主要错误码外，辅助内部/探针/控制错误码同样遵守本命名规则（包括 `runtime_dir_unusable:<path>:<errno>`、`probe_thread:<errno>`、`probe_panic`、`pidfd_probe_pipe:<errno>`、`pidfd_probe_read:<errno>`、`pidfd_open:<errno>`、`pidfd_getfd_stat:<errno>`、`rtnetlink:<errno>`、`rtnetlink_events:<errno>`、`counters:<errno>`、`wireless_iftypes:<errno>`、`steer_not_loaded`、`daemon_stopping`、`enable_failed`、`disable_failed`）；新增任何错误码**必须**同步更新本文：

| 前缀类别 | 语义 | 示例 |
|---|---|---|
| `unsupported_*`、`*_denied`、`*_unavailable`、`netns_mismatch` | 设备能力、SELinux 或命名空间硬限制，原地盲目重试无效 | `unsupported_page_size:16384`、`bpf_denied`、`anchor_unavailable:EBUSY` |
| `<operation>:<errno>` | 内核系统调用或 Netlink 操作失败，可能随环境恢复而重试成功 | `route_put:ENOBUFS`、`steer_load:EACCES` |
| `*_invalid`、`*_missing`、`*_unreadable`、`*_too_large` | 权威配置文件或引擎二进制校验失败 | `flux_config_invalid`、`engine_config_missing` |

### 必选告警列表

以下条件触发时**必须**产出对应英文告警字符串：

| 触发条件 | 告警文本 |
|---|---|
| 被选包声明了 `BIND_VPN_SERVICE`（尽力清单扫描） | `"0:com.foo declares BIND_VPN_SERVICE; its outer socket will be captured"` |
| 被选 UID 由多个 `sharedUserId` 兄弟包共享 | `"<selector> shares its UID with com.bar, com.baz: they are proxied together"`（或 `"excluded together"`） |
| `sing-box.json` 缺少端口 `53` DNS 接管规则 | `"no hijack-dns rule in route.rules; port 53 queries may not be intercepted"`（见 [`contract.md`](contract.md)） |
| 系统私人 DNS（Private DNS）未关闭 | `"system private DNS is on; name resolution bypasses Flux"`（见 [`contract.md`](contract.md)） |
| 用户在出站上自行设置了 `routing_mark` 或 `bind_interface` | `"user-set outbound routing_mark/bind_interface: Android network consequences are yours"` |
| 一个或多个出站设置了 `tls.insecure = true` | `"insecure_tls:<count> outbound(s) have tls.insecure = true (TLS certificate verification disabled)"` |
| 某地址族当前默认上行属于被 `[network]` 关闭的类别 | `"network_off: the ipv4 default network is cellular and [network] cellular is false; selected apps are not proxied there"` |
| `[apps]` 中配置的包未安装 | `"app_not_installed:<pkg> (<selector> is not installed)"` |
| 隔离 `unshare(CLONE_NEWNET)` 能力探针被拒，回退为非挂载检查 | `"probe_unshare_denied: unshare(CLONE_NEWNET) refused (<errno>); skipped isolated attach, anchor ioctl, and policy-rule checks"`（见 [`dataplane.md`](dataplane.md)） |
| `[network]` 的 `wifi` 与 `cellular` 同时为 `false` | `"capture_all_off: [network] wifi and cellular are both false; selected apps bypass Wi-Fi and cellular (other/downstream uplinks remain proxied)"` |
| `[cidr]` 为 `whitelist` 且条目数为零 | `"cidr_whitelist_empty: [cidr] mode is whitelist with no entries; traffic is direct while port 53 DNS is still routed to the engine"` |
| `[cidr]` 黑名单未覆盖全部私网段且 `sing-box.json` 无 `ip_is_private` 规则 | `"private_follows_final: private address space is not listed as direct in [cidr] and sing-box.json has no ip_is_private rule; a selected app's local-network traffic follows the engine's final outbound"`（见 [`control.md`](control.md)） |
| 撤回捕获时重置了活动 TCP 或已连接 UDP 套接字 | `"sock_destroy: destroyed=2 gone=0"` |
| 撤回捕获时 `SOCK_DIAG` 快照未完整拼齐 | `"sock_destroy_incomplete: live flows leaving the proxy were not all reset"` |
| 完整枚举后 `SOCK_DESTROY` 报错 | `"sock_destroy_failed:<error>"` |
| 策略撤回后仍有带 Flux 标记的规则或地板路由待清空 | `"withdraw_pending: kernel rules or floor routes could not be cleared yet; retrying"` |
| `[ssid]` 非空但 `nl80211` 不可用或接口枚举失败 | `"ssid_unreadable: Wi-Fi state cannot be read; the [ssid] list is not applied"`（见 [`control.md`](control.md)，不阻断激活） |
| `[ssid]` 维度正使 Flux 在当前 Wi-Fi 下保持暂停 | `"ssid_paused: the connected Wi-Fi network is excluded by [ssid]; Flux resumes when it changes"` |
| 以非 root 身份运行 `fluxd check` | `"kernel_unchecked: the data plane can only be probed as root"` |

### 计数器提示（`hints`）

计数器提示将内核 `sk_lookup` 已统计的计数类别直接翻译为每个类别至多一句诊断说明，**禁止**跨多个计数器做二次猜测推理：

| 计数器条件（当前代次增量） | 提示文本 |
|---|---|
| 任一槽位 `miss > 0` | `"admitted flows found no engine listener and were dropped; the engine was restarting or had just exited"` |
| 任一槽位 `error > 0` | `"the kernel refused to hand admitted flows to the engine; another sk_lookup program may have chosen first"` |
| 当前代次全部计数增量均为 `0` 且 `traffic == "proxied"` | `"no selected traffic observed; verify the app list resolves to the UIDs you expect"` |

`steered > 0` **禁止**压制同一代次内曾发生过的 `miss` 或 `error` 提示；当任一代次增量非零或 `traffic != "proxied"`（如 `uplinks` 为空、`[network]` 排除了全部活跃上行或 `uid_slots == 0`）时，**禁止**产出“未观测到被选流量”提示。`Response.counters` 始终报告自引导 BPF map 创建以来的内核累计值，而 `hints` 按当前活跃代次提交时捕获的 `counter_baseline` 计算 `counters.saturating_sub(counter_baseline)`，防止旧代次切换期间的历史 `miss` 粘滞在已恢复健康的新代次上。

被 `RTN_UNREACHABLE` 地板直接拒绝的流从未抵达 `lo` 或 `sk_lookup`，因此不计入任何 BPF 计数器，调用方套接字会立即收到内核路由不可达错误而非静默超时。
