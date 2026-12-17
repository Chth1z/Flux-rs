# Flux-rs 控制面与配置规范

> **规范性合同** · 状态：**已实现** · 本文使用 **必须 / 禁止 / 应 / 不应 / 可**（对应 RFC 2119 / BCP 14 `MUST / MUST NOT / SHOULD / SHOULD NOT / MAY`）与 **已实现 / 已验证 / 拟 / 待验证**；平台事实按 **Verified / Measured / Inferred** 标注。
> 配套规范：[`contract.md`](contract.md) · [`dataplane.md`](dataplane.md) · [`engine.md`](engine.md) · **control.md** · [`interaction.md`](interaction.md) · [`failures.md`](failures.md) · 代码与本文冲突时以本文为准。

## 生命周期状态机

对外线协议仅暴露三个顶层状态（`Disabled`、`Inactive`、`Active`）与三个 `traffic` 取值（`proxied`、`held`、`direct`）。被拒绝的热重载候选**禁止**引入第四种状态：`fluxd` 保持 `Active` 与已提交代次，并附加 `last_error`。

内部反应器将期望模式、生命周期阶段、引擎监督与停机排空分离为四个代数状态：

- **`DesiredMode`**（严格优先级 `Shutdown > Disabled > SsidPaused > Run`）：`Shutdown`、`Disabled`、`SsidPaused`、`Run`。`withdraws_policy()` 当且仅当处于 `Shutdown`、`Disabled` 或 `SsidPaused` 时为 `true`。
- **`EngineState`**（7 变体）：`Idle`、`Running`、`Checking`（保留可选的 `active`、`active_lost` 与 `active_term_sent_at`，使并发 `SIGTERM` 取消时总停止等待保持在 `5 s` 内）、`AwaitingArm`（无 `active` 字段）、`Stopping`（使用 `StopStage::{Grace, KillWait, Overdue}`，停止确认超时后**禁止**回退为 `Running`）、`Starting`、`AwaitingRegister`。
- **`ShutdownPhase`**（`Running` | `Draining { deadline }`）：初始预算为 `SHUTDOWN_DRAIN_BUDGET = 6 s`。处于 `Draining` 时再次调用 `begin()` **禁止**延长截止时间。仅当引擎空闲、无待完成撤回且挂起控制响应均已刷出时，以 `0` 退出；截止时间届满仍未完成时，反应器**必须**以 `SHUTDOWN_INCOMPLETE_EXIT_CODE = 4` 退出。

内部 `Phase`（7 变体）向对外线协议的投影如下：

| 内部 `Phase` | 线协议 `state` | `DisplayKind` | `engine.running` | 策略是否允许生效 |
| --- | --- | --- | --- | --- |
| `Disabled` | `Disabled` | `Disabled` | `false` | 否 |
| `Shutdown` | `Inactive` | `Stopped` | `false` | 否 |
| `Stopping` | `Inactive` | `Stopping` | `false` | 仅在撤回未完成期间 |
| `Paused` | `Inactive` | `Paused` | `false` | 否 |
| `Inactive` | `Inactive` | `Starting` / `Failed` | `false` | 是 |
| `Activating` | `Inactive` | `Starting` / `Failed` | `false` | 是 |
| `Active` | `Active` | `Running` | `true` | 是 |

`traffic` 投影规则（见 `flux_core::control_wire::Traffic::of` 与 [`failures.md`](failures.md)）：`!in_force`、已知选中覆盖为空（`Some(0)`），或存在上行且当前全部上行均被 `[network]` 排除（`admitted == false`）时为 `direct`；否则若覆盖未知（`None`，如 `PlaneState::Orphaned`、读错或待撤回）恒为 `held`；已知 `Some(n)`（`n > 0`）且 `state == "Active"` 且 `uplinks` 非空为 `proxied`；其余情形（`state != "Active"`，或 `Active` 且 `uplinks` 为空如飞行模式）为 `held`。

**`unconfigured_idle`（冷启动未配置空闲）：**

- 当 `!ever_armed && !has_child` 且 `config/sing-box.json` 缺失（`engine_config_missing`）时，反应器进入 `unconfigured_idle`：顶层 `Inactive`、`traffic = direct`、`last_error = null`、零内核策略，并调用 `cancel_backoff()`。
- 一旦 `ever_armed` 为 `true` 或存在引擎子进程，`sing-box.json` 缺失或被删除**必须** fail-closed：保留已提交策略与代次，并记录 `engine_config_missing`。

以下三条生命周期不变式**必须**在任意时刻成立：

1. **独占撤回：** 仅有 `disable`（存在或不可读）、`stop`/`SIGTERM`/`SIGINT` 与 `[ssid]` 暂停可撤回内核策略；仅在确认干净卸载后才将 `ever_armed` 重置为 `false`。
2. **策略生效范围：** 内核策略仅可在 `Inactive`、`Activating`、`Active` 以及 `Stopping`（撤回待完成期间）生效。
3. **网络中性：** 网络变化事件仅触发策略与上行调和，不属于生命周期事件，**禁止**撤回策略或改变 `DesiredMode::Run`。

| 事件 | 效果 |
| --- | --- |
| `disable` 出现或不可读 | `DesiredMode::Disabled`；进入 `Stopping`，撤回策略、停引擎、关闭 `nl80211`，收敛至 `Disabled` |
| `disable` 移除 | 重读权威文件并收敛至 `Run`（若 `[ssid]` 命中则为 `SsidPaused`） |
| `stop` / `SIGTERM` / `SIGINT` | 进入 `ShutdownPhase::Draining`（`6 s`，不可延长）；撤回、停引擎、取消退避，退出 `0` 或 `4` |
| `[ssid]` 暂停裁决 | `DesiredMode::SsidPaused`；撤回策略、停引擎，进入 `Paused`（线协议 `Inactive` / `direct`） |
| `Active` 期间有效候选编辑 | 执行 `sing-box check`；提交前保持既有策略与代次；原子切换（见 [`engine.md`](engine.md)） |
| `Active` 期间无效候选编辑 | 保留既有策略与代次；附加错误；保持 `Active` |
| 引擎子进程意外退出 | 策略保持生效（`held`）；按崩溃退避（`1/2/4/8/30 s`）重启 |

## 状态归属与双事务域

每份状态仅有一个权威写入者：

| 状态 | 唯一写入者 |
| --- | --- |
| `/data/adb/modules/flux-rs/disable` | Root 管理器开关、`fluxd enable`、`fluxd disable` |
| `config/flux.toml`、`config/*.txt`、`config/sing-box.json` | 用户（对 `fluxd` 只读） |
| 内核 FIB 规则、路由、BPF 锚点、`SOCKMAP` | `fluxd` 数据面模块（标记 `RTPROT_FLUX = 202`） |
| 引擎子进程生命周期（`EngineState`） | `EngineSupervisor` |
| `nl80211` 传输与暂停裁决 | `SsidMonitor` |
| `DesiredMode`、`Phase`、`ShutdownPhase`、定时器、`unconfigured_idle` | `Reactor` |
| `module.prop` 的 `description` | `fluxd`（仅输出，原子重命名，去重） |

策略（`flux.toml` + `@file` 列表 + `packages.list`）与引擎（`sing-box.json` + 注入后的生效 JSON）构成两个独立事务域，二者之间无分布式事务。`PolicyEpoch` 更新既不触碰 BPF 锚点也不触碰引擎代次（唯一的冷启动耦合是：无已提交引擎时 `fakeip_bypass_overlap` 会抑制候选策略，见 [`engine.md`](engine.md)）。

每次内核 `PolicyEpoch` 切换**必须**按 `SHRINK -> CHANGE -> GROW` 顺序执行（详细规则优先级见 [`dataplane.md`](dataplane.md)）：

1. **`SHRINK` 规则**（卸载顺序：`8990 -> 8992..8995 -> 8991 -> 8996`）。
2. **`CHANGE` 路由表：** 插入按最长前缀优先（`throw`、`local`、`floor`）；删除按最短前缀优先（`floor`、`local`、`throw`）。
3. **`GROW` 规则：** `8996`（`nop`）`-> 8991`（`goto 8996`）`-> 8992..8995 -> 8990`（`uidrange goto 8992`），随后删除陈旧的 `RTPROT_FLUX = 202` 规则。

任何中间写入都**禁止**让选中流量落入旧代次与新代次之外的第三种结果。某条捕获路由写入失败时**禁止**中止序列，以确保底层的 `floor` 路由与选择规则仍能落盘。

## 反应器事件循环与定时器

反应器在单线程内围绕单个 `epoll` 实例运行，使用连续稳定 token（**禁止**使用原始 fd 编号）。**禁止**执行周期轮询、忙等循环、BPF 定时器、心跳或连续失败 N 次后永久锁死；**禁止**阻塞在 `wait()` 或无界 netlink `recv()` 上。

监听的描述符：

- **`rtnetlink`：** 在初始转储前订阅 `RTNLGRP_LINK`、`IPV4_IFADDR`、`IPV6_IFADDR`、`IPV4_ROUTE`、`IPV6_ROUTE`、`IPV4_RULE` 与 `IPV6_RULE`。仅作触发器（不作值），不做防抖；每次唤醒排空整个队列；自身写入产生的回显触发幂等调和。
- **`inotify`：** 监听模块目录及其父目录、`config/` 及其中文件、`packages.list` 与 `settings_global.xml` 各自的 inode（共享同一无竞态 `FileWatch` / `arm_file` 辅助，仅在文件缺失时回退监听父目录，避免监听 `/data/system/users/0` 目录被无关系统设置写入唤醒）、`/data/user_de/`、`/data/user/` 及 `/data/system/users/`（若存在）。收到 `MOVE_SELF`、`DELETE_SELF`、`IGNORED` 时重建监听；队列溢出时重读全部监听输入。
- **`pidfd` 与子进程管道：** 串行单引擎子进程（活动或事务中，任意时刻至多一个 `sing-box run`）与 `sing-box check` 的退出通知及非阻塞合并 stdout/stderr 管道；读到 EOF 或错误时**必须**立即从 `epoll` 摘除管道 fd，防止水平触发 `EPOLLHUP`/`EPOLLERR` 空转。
- **`signalfd`：** 接收 `SIGTERM`、`SIGINT`（停机）与 `SIGHUP`（重载）。
- **`control.sock`：** 监听套接字及活动对端连接。
- **`nl80211`：** 通用 netlink `mlme` 套接字，仅在 `[ssid]` 非空且 Flux 启用时打开。

所有定时器均为一次性 `timerfd`：

| 定时器 / 常量 | 时长 | 语义 |
| --- | --- | --- |
| `DEBOUNCE` | `1500 ms` | 配置、包数据库与 Wi-Fi 抖动的尾部防抖 |
| `DEBOUNCE_MAX_WAIT` | `3 s` | 自 `debounce_first_armed` 起的硬上限（排空时重置），防止持续抖动饿死 |
| `WITHDRAW_RETRY_DELAY` | `250 ms` 起指数退避（停机外上限 `30 s`） | 独立 `withdraw_timer`，与 `DEBOUNCE` 隔离；停机外按 `250, 500 ms, 1, 2, 4, 8, 30 s` 退避；在 `DesiredMode::Run` 下**禁止**撤回（由反应器按 `DesiredMode` 决定调和或撤回，停机排空另由独立 `shutdown_timer` 计时） |
| `SSID_RETRY_DELAY` | `5 s` 起指数退避（上限 `60 s`） | 瞬时 `nl80211` 读取或转储失败后的延迟重试（永久错误 `EPERM`/`EACCES`/`EPROTONOSUPPORT` 不做无限重试） |
| `BACKOFF_STEPS` | `1, 2, 4, 8, 30 s` | 引擎与反应器的崩溃重启退避；连续运行 `BACKOFF_RESET_AFTER = 60 s` 后重置 |
| `SHUTDOWN_DRAIN_BUDGET` | `6 s` | `ShutdownPhase::Draining` 的不可延长排空上限 |

## 进程监督

`fluxd daemon` 以双进程运行：仅负责进程监督的 supervisor 与受监督的 reactor（环境变量 `FLUX_SUPERVISOR=<pid>`）。reactor 启动时通过 `SYS_close_range(3, u32::MAX, 0)` 关闭继承的高位描述符，调用 `prctl(PR_SET_NAME, "fluxd")`，且**禁止**设置 `PR_SET_PDEATHSIG`，使正常工作的 reactor 在 supervisor 死亡后仍可存活。

supervisor 启动时**必须**：

1. 调用 `SYS_close_range(3, u32::MAX, 0)` 关闭继承描述符并准备状态根目录。
2. 以 `flock(LOCK_EX | LOCK_NB)` 获取并全程持有 `run/supervisor.lock`（含退避等待期间）。争锁失败时仅以只读方式读取 `run/daemon.lock` 记录 PID 并以 `3`（`LOCK_HELD_EXIT_CODE`）退出。
3. 以 `O_NOFOLLOW` 检查 `run/service.log`：若为大于 `64 KiB` 的 root 属主常规文件，则截断。
4. 以 `O_RDONLY | O_CLOEXEC` 打开 `/proc/self/exe` 固定自身可执行 inode，防止升级就地替换导致 `ENOENT`。

supervisor **禁止**对 `daemon.lock` 加锁，**禁止**打开 `control.sock`、netlink、BPF 或任何配置与状态文件。

在 `fork` 出的子进程中（使用预先构造的 `argv`/`envp`，零堆分配）：重置受监督信号的处置与掩码，调用 `SYS_close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` 将 `>= 3` 的描述符标记为 close-on-exec，再调用 `SYS_execveat(exe_fd, "", argv, envp, AT_EMPTY_PATH)`；若 LSM 或 seccomp 拒绝 `execveat`，回退执行 `execve("/proc/self/exe", ...)`。

supervisor 在 `sigwaitinfo` / `sigtimedwait` 上阻塞等待 `{SIGCHLD, SIGTERM, SIGINT, SIGHUP}`（无轮询）。转发 `SIGHUP`，并转发 `SIGTERM`/`SIGINT`（等待 `STOP_GRACE = 10 s` 后升级为 `SIGKILL`）。

| Reactor 结果 | 是否正在停止 | Supervisor 动作 | Supervisor 退出码 |
| --- | --- | --- | --- |
| 退出 `0` | 任意 | 不重启 | `0` |
| 退出 `3`（`LOCK_HELD_EXIT_CODE`） | 任意 | 不重启 | `3` |
| 退出 `4`（`SHUTDOWN_INCOMPLETE_EXIT_CODE`） | 任意 | 不重启 | `4` |
| 其他退出或信号 | 否 | 按 `BACKOFF_STEPS` 重启（`60 s` 重置） | -- |
| 其他退出 `c` / 信号 | 是 | 不重启 | `c` / `1` |
| 退避期间收到停止信号 | -- | 取消退避，不重启 | `0` |

## 单实例与控制协议

单实例通过非阻塞 `flock(LOCK_EX | LOCK_NB)` 分别锁定 `run/supervisor.lock`（supervisor）与 `run/daemon.lock`（reactor）。获取锁失败的进程**必须**以 `3` 退出，**禁止** unlink `control.sock` 或修改任何内核对象；仅有持锁者可清理陈旧套接字。

`fluxd stop` 等待两把锁全部释放；对不可达的 supervisor 或卡死的 reactor（例如 `control.sock` 无响应但仍持有 `run/daemon.lock`），仅在校验 `/proc/<pid>/exe` 并经 `pidfd` 绑定其 `(dev, ino)` 后发送 `SIGTERM` / 升级 `SIGKILL` 终止，待锁确认释放后再直接清扫内核残留对象；若目标仍无法终止（如不可中断 `D` 态），`fluxd disable` 与 `fluxd stop` **必须**报错并返回非零退出码，**禁止**在应用仍处 `held` 时返回 `0`（`fluxd install` 不停止运行中的守护进程，也不等待或获取这两把锁，见 [`engine.md`](engine.md)）。

控制端点为 `run/control.sock`：`AF_UNIX`、`SOCK_SEQPACKET`、权限 `0600`。反应器**必须**拒绝任何 `SO_PEERCRED.uid != 0` 的对端。每条消息为单行 JSON 数据报，最大 `64 KiB`。CLI 调用强制超时 `CLI_REQUEST_TIMEOUT = 30 s`。

线协议恰好提供六个幂等操作：`status`、`check`、`enable`、`disable`、`reload`、`stop`。不设 `toggle` 操作，也不设 `request_id` 去重缓存。CLI 子命令包括 `daemon`、`status`、`check`（支持可选 `--root <dir>`、`--sing-box <path>` 与 `--dump`，复用同一候选校验管线）、`ui-url`、`open-ui`、`reload`、`stop`、`enable`、`disable`、`bugreport` 与 `version`（完整输出与退出码文法见 [`interaction.md`](interaction.md)）。

## 权威文件、权限与持久状态

固定状态根目录位于设备加密存储（DE）`/data/adb/flux-rs`（**禁止**使用 `/data/user/0/`）：

| 路径 | 角色与规则 |
| --- | --- |
| `/data/adb/modules/flux-rs/disable` | 三态模块开关（存在 = 禁用，缺失 = 启用，不可读 = 非启用；从不读取内容） |
| `config/flux.toml` | 策略配置（用户所有；仅首次安装时写入默认种子） |
| `config/sing-box.json` | 引擎配置（用户所有；从不预置） |
| `config/*.txt` | 供 `@file` 引用的同目录列表文件 |
| `cache/` | `sing-box.db` 与远程 rule-set 缓存 |
| `run/` | `daemon.lock`、`supervisor.lock`、`control.sock`、`fluxd.log`、`service.log` 与 bugreport 包 |

权限与残留约束：

- 状态根目录及所有子目录**必须**为 `root:root 0700`；配置文件与 `control.sock` **必须**为 `0600`。
- 生效引擎 JSON 仅存在于密封 `memfd`，不落盘任何持久化 last-known-good 配置文件。
- 冷启动仅清扫 root 属主的常规文件 `run/sing-box.<u64>.json` 残留。
- `module.prop` 仅作输出（原子重命名、去重、幂等）。
- `/data/adb/modules/flux-rs/etc/update-subscription.sh` 为可选独立参考脚本，由用户手动运行；`fluxd` **禁止**执行、调度或管理它。

## 策略配置模式与硬限制

`config/flux.toml` 严格包含五个扁平表：

- `[apps]`：`mode`（`"whitelist"` | `"blacklist"`），`list`（包名条目与 `@file`）。
- `[cidr]`：`mode`（`"whitelist"` | `"blacklist"`），`list`（规范 CIDR 与 `@file`）。
- `[ssid]`：`mode`（`"whitelist"` | `"blacklist"`），`list`（精确 SSID 字符串与 `@file`）。
- `[network]`：`wifi`（bool）、`cellular`（bool）；省略该表时默认均为 `true`。
- `[log]`：`level`（`"off"` | `"error"` | `"warn"` | `"info"` | `"debug"`，默认 `"info"`）。

未知键、重复键与非规范 CIDR **必须**拒绝整个候选。`@file` 条目仅在 `config/` 内解析（**禁止**路径穿越），每行一条，支持 `#` 注释，**禁止**递归，文件缺失即报错，且**禁止**猜测字面量是值还是路径。

超限输入**必须**整份拒绝，**禁止**截断：

| 资源 | 上限 |
| --- | --- |
| `flux.toml` 及每个 `@file` | `256 KiB` |
| `sing-box.json` | `8 MiB` |
| `/data/system/packages.list` | `8 MiB` |
| `/data/system/users/0/settings_global.xml` | `4 MiB` |
| `cmd package` 建议性 VPN 查询输出 | `512 KiB` |
| `control.sock` 数据报 | `64 KiB` |
| `bugreport` 中的第三方 `module.prop`（`MAX_MODULE_PROP_BYTES`） | `16 KiB` |
| UID 区间数（`MAX_UID_RANGES`） | `1024` |
| 每个地址族的 CIDR 前缀数 | `65536` |
| `[ssid]` 条目数（`MAX_SSIDS`） | `1024` |
| `@file` 引用文件总数（`MAX_LIST_FILES`） | `64` |
| `@file` 展开后总字节数（`MAX_EXPANDED_LIST_BYTES`） | `8 MiB` |
| `run/fluxd.log` 轮转阈值 | `4 MiB` + 1 份轮转文件（`level = "off"` 不创建也不写入） |

保留前缀（**禁止**被捕获）：

- **IPv4：** `0.0.0.0/8`、`127.0.0.0/8`、`169.254.0.0/16`、`198.51.100.1/32`、`224.0.0.0/4`、`255.255.255.255/32`。
- **IPv6：** `::/128`、`::1/128`、`fe80::/10`、`ff00::/8`、`2001:db8:0:1::2/128`。

`PRIVATE_PREFIXES`（默认写入随包 `flux.toml`，不属于保留前缀）：`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`。

## 多用户包名解析

`fluxd` 不经 Binder，直接读取 `/data/system/packages.list`（`<= 8 MiB`），按 `app_id = uid % 100000` 提取应用 ID。

活跃 Android 用户发现规则：

- 扫描 `/data/user_de/` 与 `/data/user/` 下的纯数字目录（拒绝前导零、常规文件与悬空符号链接；始终包含用户 `0`）。
- 对所有 `id != 0`，当 `/data/system/users` 存在时，**必须**验证 `/data/system/users/<id>.xml` 为常规文件，以排除孤立用户目录。

解析与展开规则：

- 裸 `packageName` 展开至全部活跃用户；`userId:packageName` 仅作用于该 `userId`。
- 解析出 `app_id == 0` 的条目**必须**拒绝；UID 按 `userId * 100000 + app_id` 计算。
- `blacklist` 模式从 `[u * 100000 + 10000 ..= u * 100000 + 29999]` 中扣减排除 UID 及其 SDK Sandbox 镜像（`app_id ∈ [10000, 19999]` 同步镜像 `app_id + 10000`）；超出 `[10000, 19999]` 的 UID 发出警告且**禁止**镜像。
- 缺失包容忍按模式不对称：`blacklist` 发出 `app_not_installed:<pkg>` 警告并继续；`whitelist` 在仍有命中时发出警告并继续，仅当非空白名单解析为零个 UID 时以 `selector_empty_after_resolve` 失败。
- 两个包共享同一 `app_id` 时发出警告。

建议性 `cmd package` VPN 检测仅在 `fluxd check` 中运行（`pidfd` + `poll` 有界等待，输出上限 `512 KiB`）。建议性 Private DNS 检查读取 `/data/system/users/0/settings_global.xml`（`<= 4 MiB`）。

## 启动时序与引导门禁

`fluxd` **禁止**等待 `sys.boot_completed`，且**禁止**基于墙钟时间做生命周期决策（仅使用单调 `generation` 与单调 `Instant`）。

在 `!ever_armed` 的冷启动阶段，写入任何内核策略规则前**必须**全部通过以下引导检查：

1. 网络命名空间及实时内核 / SELinux 能力校验成功。
2. `bin/sing-box` 的 ELF `PT_LOAD` 对齐支持 `sysconf(_SC_PAGESIZE)`（否则以 `unsupported_page_size:<ps>` 失败）。
3. `config/flux.toml` 与 `/data/system/packages.list` 解析并校验通过。
4. `config/sing-box.json` 存在、通过结构与 FakeIP 捕获校验，**且**通过 `sing-box check`（见 [`contract.md`](contract.md)）。

**启动孤儿接管**：若启动时 `Manager::open()` 在内核中观测到任何残留的 `RTPROT_FLUX = 202` 规则或路由（例如上一次反应器遭 `SIGKILL`），数据面直接进入 `PlaneState::Orphaned`，反应器将 `ever_armed` 置为 `true`（`traffic = held`、`unconfigured_idle = false`），即使配置缺失或损坏也**禁止**在 `DesiredMode::Run` 下撤回地板，也**禁止**谎报 `direct`（见 [`dataplane.md`](dataplane.md)）。

武装前任一前提失败时，流量保持 `direct`（`sing-box.json` 缺失时 `last_error = null`，其余情况报告明确错误）。一旦武装成功，内核策略先于 `sing-box` 启动安装，并在运行期故障中保持 fail-closed，直至 `DesiredMode::withdraws_policy()` 确认完成撤回。开机时缺少上行或 `packages.list` 延迟创建，守护进程均在 `rtnetlink` 与 `inotify` 上静默等待。

## Webroot 状态卡片与启动器

`webroot/index.html` 是 `module/webroot/` 下唯一文件（零外部资源）。**禁止**将管理器特权 WebView 从 `https://mui.kernelsu.org` 导航至其他源（避免明文拒绝与 root 桥接暴露，Verified），也**禁止**将控制器 URL 或 `experimental.clash_api.secret` 暴露给 JavaScript、`status --json` 或 `bugreport`。

页面通过 `window.ksu.exec` 调用 `fluxd status --json` 渲染只读状态卡片并提供 `Refresh` 按钮（零写入控件）。`Response.ui_available` 仅在引擎处于 `running` 且已提交配置包含有效回环 `experimental.clash_api.external_controller` 时为 `true`；页面**必须**以 `status.ui_available` 控制 `Open Clash UI` 按钮显隐（未配置 `clash_api` 时保持隐藏，**禁止**仅凭引擎运行态展示），点击执行 `fluxd open-ui`。

`fluxd open-ui` 在 Rust 内部解析控制器 URL（仅接受 `IpAddr` 或 `"localhost"`，将 `0.0.0.0` 映射为 `127.0.0.1`、`::` 映射为 `::1`；若 `external_controller` 为非回环地址则向 stderr 输出告警并继续），生成仅含 fragment 的 `http://{authority}:{port}/ui/#/setup?hostname={h}&port={port}`（**省略 `secret`**，避免密钥泄漏至 HTTP 请求行、`Referer`、`logcat` `dat=` 或浏览器历史），并执行 `/system/bin/am start --user current -a android.intent.action.VIEW -d <url>`，捕获并抑制输出，同时检查 stdout 与 stderr 是否包含 `Error:` 且不回显 URL。`fluxd ui-url` 使用同一构造器在终端打印该 URL。

| `fluxd open-ui` 退出码 | 含义 |
| --- | --- |
| `0` | Android intent 启动成功，stdout/stderr 无 `Error:` |
| `1` | Activity Manager 启动失败、报告 `Error:` 或配置不可读/JSONC 非法 |
| `3` | 未配置 `experimental.clash_api` |
| `4` | `external_controller` 地址无效（stderr 不回显原始地址） |
| `5` | 未配置 `experimental.clash_api.external_ui`（不做 HTTP 探测；stderr 不回显原始地址） |

## 条件 SSID 激活

`[ssid]` 执行精确 UTF-8 逐字节比对，不支持通配符与大小写折叠。仅检查 `NL80211_IFTYPE_STATION` 接口：当主 Wi-Fi 上行的 `ifindex`（`primary_wifi_ifindex`）出现在已关联 station 中时，仅评估该接口的 SSID；否则评估全部已关联 station。

- `blacklist`：任一被评估 station SSID 命中列表则暂停。
- `whitelist`：至少连接一个 station 且无任一命中列表则暂停。
- 未连接任何 Wi-Fi station 时，**禁止**暂停激活。

传输与事件驱动规则：

- 使用 `NETLINK_GENERIC` `nl80211`（`GENL_ID_CTRL` 解析 `mlme` 组播组），**禁止**使用 Binder 或 `dumpsys`。
- 仅在 `[ssid]` 非空且 Flux 启用时打开传输；`[ssid]` 清空或 Flux 禁用时**必须**立即关闭。
- 若内核缺少 `nl80211`，`[ssid]` 保持惰性（`connected: null`、`paused: false`），并按当前策略记住初始化失败，直至策略变更或触发重试。
- `mlme` 套接字**必须**在首次 `NL80211_CMD_GET_INTERFACE` 转储前加入组播组。
- 六条 `mlme` 命令作为变更触发器：`NL80211_CMD_ASSOCIATE`、`NL80211_CMD_DEAUTHENTICATE`、`NL80211_CMD_DISASSOCIATE`、`NL80211_CMD_CONNECT`、`NL80211_CMD_ROAM`、`NL80211_CMD_DISCONNECT`。进入暂停保持 `DEBOUNCE`；**从暂停恢复（`paused: true -> false`）零防抖立即调和**，缩短离开受排除 Wi-Fi 后的直连窗口。转储后排空若发现期间发生 Wi-Fi 变化，安排一次后续防抖。

错误恢复与隐私边界：

- 组播事件套接字读错时，`SsidMonitor` **必须**立即丢弃事件描述符（从 `epoll` 摘除以防自旋），并对瞬时错误按 `5 s..60 s` 指数退避安排一次性重试（永久错误 `EPERM`/`EACCES`/`EPROTONOSUPPORT` 停止重试）。
- `dump_interfaces` 瞬时失败时，**必须**保留先前的 `paused` 裁决与 `matched_entry`，将 `connected` 置为 `null`，并按 `5 s..60 s` 指数退避安排一次性重试。**禁止**周期轮询。
- 暂停复用与 `disable` 相同的卸载路径：撤回内核策略并停止引擎。
- 原始 SSID 字节**禁止**离开守护进程评估栈帧（**禁止**出现在 `status`、`module.prop`、日志或 `bugreport` 中）；仅暴露 `connected`、`paused` 与 `matched_entry`（列表索引）。
- 基于延迟的自动选节点（归 `sing-box` `urltest` 负责）与自动回滚网络看门狗有意不予提供。
