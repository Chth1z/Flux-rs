# Flux-rs 交互与控制接口规范

> **规范性合同** · 状态：**已实现** · 本文使用 **必须 / 禁止 / 应 / 不应 / 可**（对应 RFC 2119 / BCP 14 `MUST / MUST NOT / SHOULD / SHOULD NOT / MAY`）与 **已实现 / 已验证 / 拟 / 待验证**；平台事实按 **Verified / Measured / Inferred** 标注。
> 配套规范：[`contract.md`](contract.md) · [`dataplane.md`](dataplane.md) · [`engine.md`](engine.md) · [`control.md`](control.md) · **interaction.md** · [`failures.md`](failures.md) · 代码与本文冲突时以本文为准。

面向使用者的入门与排障指南见 [`../guide/introduction.md`](../guide/introduction.md)、[`../guide/architecture.md`](../guide/architecture.md) 与 [`../guide/how-to.md`](../guide/how-to.md)。

## 模块开关与实时状态面板

### 单一开关真相源

```text
/data/adb/modules/flux-rs/disable
present     = 目标状态为禁用（收敛期间可短暂呈 Inactive；撤回完成后为 Disabled）
absent      = 目标状态为启用（随后按现场证据呈 Inactive 或 Active）
unreadable  = 视为未启用：禁止武装或保留任何内核策略，`status` 报告观测失败
```

该文件即 Magisk、KernelSU 与 APatch 在用户拨动模块开关时创建与删除的同一个 `disable` 文件（**已实现**）：

- Flux **禁止**维护第二套开关：`/data/adb/flux-rs/disable` 不存在，`flux.toml` 亦无 `enabled` 键。
- 安装期在 `/data/adb/service.d/flux-rs.sh` 写入 `0755` 薄启动委托脚本（调用 `/data/adb/modules/flux-rs/service.sh`）。即使开机时 `disable` 已存在（此时管理器跳过模块自身的 `service.sh`），`fluxd` 仍以 `Disabled` 被动启动并通过 `inotify` 监听 `disable`，后续在管理器中重新打开开关无需二次重启即可当场生效。
- `fluxd` 通过 `inotify` 监听模块目录：
  - `disable` 出现：立即撤回内核策略（重置正被代理的连接并删除全部带 Flux 标记的规则与路由），随后终止引擎子进程；守护进程留在事件循环中静默待命。
  - `disable` 消失：重读权威配置并执行收敛。
- `fluxd enable` 与 `fluxd disable` 读写同一文件，命令行与管理器界面始终一致。

“立即禁用”**必须**意味着彻底退场：被代理的活动流被重置，所有带 Flux 协议标与表号的规则和路由（含 fail-closed 地板）全部删除，`flux0` 锚设备释放，`sk_lookup` 导向程序解绑，引擎进程终止（见 [`dataplane.md`](dataplane.md)）。禁用态的 Flux 在内核中不留任何对象；清理**必须**仅凭内核回报的 Flux 自有标记精确匹配，**禁止**按固定位置或接口名称误删外部对象（见 [`dataplane.md`](dataplane.md)）。

模块开关是释放已武装策略下被选应用的唯一用户入口：

- 在开关开启且策略已武装期间，被选应用要么经代理解析与转发，要么断网（见 [`contract.md`](contract.md)），任何运行期故障均**禁止**放回直连。
- 当代理配置或上游节点损坏而用户急需恢复直连网络时，在管理器中关闭开关即可一键当场退净。
- 若反应器（reactor）崩溃，监督进程重启后的首轮调和**必须**优先服从 `disable`（见 [`control.md`](control.md)）；若反应器已卡死无响应（例如 `control.sock` 不可达但仍持 `run/daemon.lock`），在 root shell 执行 `fluxd disable` **必须**先落盘 `disable`，经 `pidfd` 与可执行文件身份核验主动终止卡死反应器并直接清扫内核残留对象（若仍无法终止，**必须**输出错误并返回非零，**禁止**在应用仍被隔离时返回 `0`）；若无持锁守护进程，直接清扫内核残留对象（见 [`dataplane.md`](dataplane.md)、[`control.md`](control.md)）。

### 模块目录写入边界

`/data/adb/modules/flux-rs/` 归 Root 管理器所有。运行期 Flux **必须**仅写入 `disable` 与 `module.prop` 中的 `description=` 行；**禁止**创建、移动或删除模块目录，且**禁止**改动 `module.prop` 的任何其他键值。

### `module.prop` 状态投影语法

模块不提供 `action.sh`（复用管理器原生开关，不依赖 Magisk v28+ Action 按钮）。`fluxd` 将当前运行态投影写入 `module.prop` 的 `description=` 行，使管理器模块列表直接充当实时状态面板：

```text
description=Seamlessly redirect your network Flux.\n🥰 [RUNNING] proxied · blacklist (all apps)
```

`\n`（`DESCRIPTION_BREAK`，字面量反斜杠与 `n` 两个字符）在同一物理行内分隔基础简介与实时状态：KernelSU（`ksud`）与 APatch 按 `java_properties` 将 `\n` 解析为两行卡片（Magisk 原样显示）。基础简介**必须**仅陈述模块用途，**禁止**夹带定位宣传词（`"unmodified"`、`"official"`、`"eBPF"`）或夸大 [`contract.md`](contract.md) 所界定的故障边界。

每条渲染状态**必须**遵守单一英文不变量语法：
`<emoji> [<STATE>] <traffic> · <detail>`（`RUNNING` 末尾**可**附加 ` · <note>`），其中槽位 1 的 `<traffic>` **必须**恒为 `"proxied"`、`"held"` 或 `"direct"`，内部错误码**必须**转为人类可读短语（如 `invalid config`、`engine exited`、`missing sing-box.json`、`invalid sing-box.json`，**禁止**直接暴露原始 `snake_case` 错误码或 PID）：

| 运行态 | `module.prop` 渲染文本 |
|---|---|
| `Active`，存在已准入上行且 `selected > 0` | `🥰 [RUNNING] proxied · whitelist (<matched> app/apps)`，或 `🥰 [RUNNING] proxied · blacklist (all apps)`（`excluded_apps == 0`），或 `🥰 [RUNNING] proxied · blacklist (<excl> excluded)`；末尾**可**附 ` · reload failed: <reason>` 或 ` · <N> warning(s)` |
| `Active`，未选中任何应用（`selected == 0`，无错误） | `🥱 [IDLE] direct · no apps selected` |
| `Active`，无活跃上行（`uplinks` 为空，如飞行模式，无错误） | `🥱 [IDLE] held · no active uplink`（`selected > 0`，地板生效）或 `🥱 [IDLE] direct · no active uplink` |
| `Active`，当前全部上行均被 `[network]` 排除 | `😴 [PAUSED] direct · network disabled` / `Wi-Fi disabled` / `cellular disabled` / `network excluded` |
| `Inactive`，未配置冷启动（`traffic == direct`，`config/sing-box.json` 缺失，`last_error == null`） | `🥱 [IDLE] direct · not configured`（`last_error` 保持 `null`） |
| `Inactive`，存在具体错误 | `traffic == held` 时为 `🤯 [ERROR] held · <humanized reason> (apps offline)`；否则为 `🤯 [ERROR] <traffic> · <humanized reason>`（见 [`failures.md`](failures.md)） |
| `Inactive`，正在收敛或切换引擎代次 | `traffic == held` 时为 `🤔 [STARTING] held · reloading`；否则为 `🤔 [STARTING] <traffic> · applying config` |
| `Inactive`，因当前 Wi-Fi 命中 `[ssid]` 暂停（见 [`control.md`](control.md)） | `😴 [PAUSED] <traffic> · Wi-Fi excluded`（`blacklist`）或 `😴 [PAUSED] <traffic> · Wi-Fi not in whitelist`（`whitelist`）——**禁止**输出 Wi-Fi 名称 |
| `Stopping` | `withdraw_pending && traffic == held` 且带错误时为 `🤯 [ERROR] held · <humanized reason> (apps offline)`；否则为 `🤔 [STOPPING] <traffic> · disabling` / `pausing` / `shutting down` / `stopping engine` |
| `Disabled`，引擎已停止 | `😴 [DISABLED] direct · module disabled`（当 `disable` 元数据为 `Presence::Unreadable` 时为 `🤯 [ERROR] direct · switch unreadable`） |
| `Stopped`，优雅停机完成 | `😴 [STOPPED] direct · daemon stopped` |

投影语义与写入约束如下：

- **纯投影无第二状态机**：上述标签仅投影三态运行模型；`RUNNING` **必须**同时具备 [`control.md`](control.md) 定义的 `Active` 证据、至少一条已准入上行以及 `selected > 0`（而非仅凭子进程 PID 存活），且不宣称远端互联网可达。
- **故障代价明示**：按 [`contract.md`](contract.md)，策略在位期间发生故障将使被选应用断网，故在 `ERROR` 行上当且仅当 `traffic == held` 时**必须**附加 `(apps offline)`（`IDLE` / `STARTING` / `STOPPING` 非错误行已通过槽位 1 的 `held` 标明，不重复附加该后缀）；冷启动能力不满足或未配置引导态尚未挂入策略（见 [`failures.md`](failures.md)），**禁止**附加该后缀。
- **多用户去重应用计数**：`<matched>` 与 `<excl>` **必须**统计去重后的 Android 应用（`appId`）数量，而非多用户展开后的 UID 槽位数（`PolicyCounts.selection`），避免 `user 0` 与工作资料/双开分身重复放大应用数。
- **热重载失败保留运行态**：`Active` 代次遇到被拒绝的候选更新时**必须**保持 `RUNNING` 并追加 ` · reload failed: <reason>`；代次编号仅在 `fluxd status` 中展示。
- **原子幂等落盘**：写入 `module.prop` 前**必须**先比对内容，未变化则跳过写入；写入时**必须**使用同目录临时文件加 `rename` 原子替换，并保持幂等改写（重复刷新**禁止**令 `description=` 无限增长）。写入失败仅影响状态展示，**禁止**中断守护进程运行。

## 配置文件与目录所有权

### 路径拓扑与读写归属

```text
/data/adb/service.d/flux-rs.sh       0755 启动委托脚本，转调 /data/adb/modules/flux-rs/service.sh

/data/adb/modules/flux-rs/
├── disable                          管理器持有；唯一启停开关
├── etc/
│   ├── sing-box.example.json        只读 sing-box 1.14 零弃用示例配置
│   └── update-subscription.sh       可选独立用户自运行订阅更新参考脚本
└── webroot/index.html               驻留管理器原域的只读状态卡片与外部面板拉起页

/data/adb/flux-rs/
├── config/                          用户权威配置目录；运行期守护进程只读
│   ├── flux.toml                    单一英文键名 Flux 配置（5 张扁平表，零隐藏键）
│   ├── sing-box.json                不含 inbounds 的完整用户 sing-box JSONC（新装不预写）
│   └── *.txt                        以 @ 前缀引用的列表文件
├── cache/                           守护进程与引擎管理的持久化缓存
│   └── sing-box.db                  默认引擎缓存（及 sing-box 远端 rule-set 缓存）
└── run/                             运行期文件锁、控制套接字、日志与诊断包
    ├── fluxd.log                    当前守护进程日志（4 MiB 上限，保留 1 份轮转文件）
    ├── service.log                  监督进程 stderr 日志（启动时截断上限 64 KiB）
    ├── daemon.lock
    ├── supervisor.lock
    └── control.sock
```

`/data/adb/flux-rs/` 下不存在 `disable`，且不预建 `backups/`。`config/` 下的一切归用户所有；`cache/` 与 `run/` 归守护进程管理：

- `config/flux.toml`：仅包含 5 张扁平表——`[apps]`、`[cidr]`、`[ssid]`、`[network]`（`wifi`、`cellular`）与 `[log]`（`level`，见 [`control.md`](control.md)）。**无 `[nodes]` 表**；未知键（含已退役的 `[nodes]`、`[interfaces]`、`[capture]` 或 `hotspot`，见 [`contract.md`](contract.md)）及 `[network]` 下的非布尔值**必须**拒绝解析。
- `config/sing-box.json`：**不含 `inbounds`** 且 `outbounds` 非空的完整用户 `sing-box` JSONC 配置。**新装不预写**：在用户放入前，冷启动保持干净的未配置 `Inactive` / `Direct` 状态（`last_error: null`）；一旦武装生效，删除 `config/sing-box.json` **必须**严格 fail-closed（见 [`failures.md`](failures.md)）。
- 密封匿名 `memfd`（`-c /proc/self/fd/3`）：在内存中向 `config/sing-box.json` 注入 `flux-in-v4` / `flux-in-v6` 与默认缓存路径后生成的生效配置，通过不可变密封 `memfd_create` 描述符（`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`，优先 `MFD_NOEXEC_SEAL`，遇 `EINVAL` 回退）直接传给 `sing-box check` 与 `sing-box run`，校验、激活与回滚全程**禁止**在磁盘落盘（见 [`engine.md`](engine.md)；冷启动仍清理早期版本遗留的 `run/sing-box.<u64>.json`）。

运行中的守护进程**禁止**写入 `config/` 下的任何文件。安装流程仅在 `config/flux.toml` 缺失时种子化默认 `flux.toml`（**禁止**预写 `sing-box.json`，**禁止**覆盖已有用户文件），并直接校验既有 `flux.toml`，不设 TOML 迁移层（见 [`engine.md`](engine.md)）。`flux.toml` 缺失属于配置错误（不同于显式留空的合法文件）；首次武装前 `sing-box.json` 缺失属于正常未配置态而非错误。

`cache/` 与 `run/` 在重启与升级时保留。引擎进程工作目录固定为 `/data/adb/flux-rs`（见 [`engine.md`](engine.md)）：用户显式填写的相对路径按该目录解析；当 `experimental.cache_file.enabled` 为 `true` 且 `path` 省略、为空串或为 `null` 时，默认补全为 `/data/adb/flux-rs/cache/sing-box.db`。

### `flux.toml` 模式与规则

所有流量选择维度统一采用 `{ mode, list }` 结构（完整解析与容量上限见 [`control.md`](control.md)）。全部合法键均显式出现在出厂 `flux.toml` 中，零隐藏键：

```toml
[apps]
mode = "blacklist"
list = [
  # Uncomment on captive-portal Wi-Fi networks so the system login page stays direct:
  # "com.google.android.captiveportallogin",
  # "com.android.captiveportallogin",
]

[cidr]
mode = "blacklist"
list = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]

[ssid]
mode = "blacklist"
list = []

[network]
wifi = true
cellular = true

[log]
level = "info"       # off | error | warn | info | debug
```

规范条款：

- 未知键**必须**拒绝解析，并在错误详情中提示最接近的合法键名。
- `[network]` **必须**仅接受布尔类型的 `wifi` 与 `cellular`；整表省略时默认为 `true` / `true`。填写接口名（`wlan0`）、`hotspot`（因 AOSP IPv6 tether offload 永久划出范围，见 [`contract.md`](contract.md)）或额外角色（`vpn`）**必须**判定为解析失败。`wifi` 与 `cellular` 同时为 `false` 合法：此时不准入任何上行类别，`status` 产出 `capture_all_off` 告警。
- `[apps]` 中的裸包名 `packageName` **必须**作用于**全部活跃 Android 用户**（`0`、Work Profile、Private Space、双开应用）；显式 `userId:packageName` 仅作用于指定用户（见 [`control.md`](control.md)）。第三方应用（`appId ∈ [10000, 19999]`）同步镜像 Android 13+ SDK Sandbox UID（`appId + 10000`）；`blacklist` 模式从各活跃用户的 `[10000, 29999]` 区间中减去排除项及其镜像。
- 包选择器与 CIDR **必须**规范化、去重且不超过容量上限。
- `blacklist` 模式下未安装的包仅产生非致命告警 `app_not_installed:<pkg>`。`whitelist` 模式下未安装包产生告警而其余有效项照常生效；仅当非空 `whitelist` 解析后命中零个已安装 UID 时**必须**拒绝该候选配置（见 [`failures.md`](failures.md)）。共享 UID（`sharedUserId`）连带命中的兄弟包**必须**在 `check` 与 `status` 中显式列出。
- `[apps]`、`[cidr]` 或 `[ssid]` 中以 `@` 开头的条目表示 `config/` 下的直接子文件名（每行一项，`#` 开头为注释）。**是否按文件引用解析必须仅由前导 `@` 决定**，**禁止**在 CIDR 解析失败后回退尝试文件名。
- `mode = "blacklist"` 配空 `list` 即自动全选模式，不设第三种 `mode` 枚举值。
- 省略 `[cidr]` 或 `mode = "blacklist"` 配空 `list` 时，除机制保留前缀外的全部目的地址（含私网地址段）均进入引擎。出厂 `default-flux.toml` 将四段私网前缀（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`）列为直连配置而非硬编码后门（见 [`control.md`](control.md)）。目的端口 `53`（TCP/UDP DNS）无论 `[cidr]` 如何配置**必须**一律进入引擎（见 [`dataplane.md`](dataplane.md)）。
- `[log] level` 接受 `"off"`、`"error"`、`"warn"`、`"info"`（默认）或 `"debug"`。日志轮转固定上限 `4 MiB` 并保留 `1` 份历史文件；`"off"` **禁止**创建或写入 `run/fluxd.log`。
- **`status` 必须打印当前生效的 `mode`，禁止仅打印条目数量。**
- 历史或已退役键（`apps`、`bypass_cidrs`、`bypass_v4`、`bypass_v6`、`bypass.files`、`[capture]`、`[interfaces]`、`[nodes]`、`[nodes.refine]`、`[nodes.groups]`、`[nodes.fetch]`、`{ node = ... }`、`enabled`）不存在且**必须**拒绝解析。

### 引导引擎配置与参考文件

新装**禁止**预写 `/data/adb/flux-rs/config/sing-box.json`。模块在 `/data/adb/modules/flux-rs/etc/`（权限 `0644`）释放两份只读参考文件：

- `etc/sing-box.example.json`（仓库源 `module/sing-box.example.json`）：零弃用警告的 `sing-box 1.14` JSONC 示例，包含国内外 DNS 分流、FakeIP、`clash_mode`、`http_clients` + `route.default_http_client`、上游官方 SagerNet `.srs` 规则集（`SagerNet/sing-geosite`、`SagerNet/sing-geoip`）及最小非空 `outbounds`（`DIRECT`、选择 `["EXAMPLE-NODE"]` 的 `PROXY` 与指向 RFC 5737 占位地址 `192.0.2.1:1080` 的 `EXAMPLE-NODE`）。
- `etc/update-subscription.sh`（仓库源 `module/update-subscription.sh`）：可选、独立、由用户自行运行的 POSIX `sh` 参考脚本（`fluxd` **禁止**调用或定时调度），演示使用 `curl` 拉取远端 `sing-box` JSON 订阅（可选经 `jq` 剔除 `inbounds`）、当 `fluxd` 可执行且 `config/flux.toml` 存在时调用 `fluxd check --root <dir> --sing-box <candidate>` 复用单一校验管线（即使无 `jq` 也在覆盖前拒绝含 `inbounds` 或 FakeIP 冲突的候选；否则回退至 `sing-box check`）、备份 `sing-box.json.bak` 并原子替换 `/data/adb/flux-rs/config/sing-box.json`。

`module/sing-box.example.json` **必须**同时满足以下四项不变量（`cargo xtask engine-check` 使用零补丁裁剪宿主 `sing-box` 二进制逐项强校验，且 stdout/stderr 出现 `deprecated` 即判定失败）：

| 约束 | 原因 |
|---|---|
| **禁止**声明 `inbounds` | Flux 在运行期注入 `flux-in-v4` 与 `flux-in-v6`；用户声明 `inbounds` 会抢占或绕过透明监听端口 |
| **禁止**默认启用 `experimental.clash_api` | 示例默认不开控制端口；文件末尾仅保留带风险注释的示例块供用户按需取消注释 |
| `outbounds` 非空，无空 `selector`/`urltest` 组且全部成员引用可解析 | `sing-box` 直接拒绝空出站组；Flux 不做节点合成或空组裁剪 |
| FakeIP 网段不与保留前缀及 `default-flux.toml` 默认直连私网前缀重叠 | 出厂 `[cidr]` 将整段 ULA `fc00::/7` 直连；若 FakeIP 与之重叠会导致 FakeIP 流量直连出网而静默破坏 IPv6 FakeIP。重叠判定**必须**基于解析后的前缀对保留集合与 `PRIVATE_PREFIXES` 做对称区间检测（`flux_core::cidr::overlaps`） |

用户直接持有 `config/sing-box.json`：Flux 在内存中解析 JSONC，注入 `flux-in-v4` / `flux-in-v6` 及启用 `cache_file` 且 `path` 为空时的默认 `cache/sing-box.db` 路径，经密封匿名 `memfd`（`-c /proc/self/fd/3`）交付 `sing-box check` 与 `sing-box run`（可通过 `fluxd check --dump` 按需打印生效 JSON），磁盘上的 `config/sing-box.json`（含注释与排版）分毫不动。

### 可选 `clash_api` 与 Webroot 状态卡片

Flux 不内置任何第三方 Clash 面板压缩包。`webroot/index.html` 是严格驻留于管理器 WebView 原域（`https://mui.kernelsu.org`）的单文件自包含页面：

- 从管理器模块卡片打开时，调用 `fluxd status --json` 渲染只读实时状态摘要（运行态、流量处置、代次、引擎 PID 与套接字数、应用选择摘要、网络策略、引导计数、上行列表、告警与最近错误，配 `Refresh` 按钮）。
- 当且仅当 `status.ui_available == true` 时显示 `Open Clash UI` 按钮（由 `fluxd` 结合引擎运行态与有效回环 `clash_api` 配置计算，未配置面板时不展示）；点击后调用 `fluxd open-ui`（若配置失效则按退出码 `3`/`4`/`5`/`1` 在页内给出诊断说明），通过 `/system/bin/am start --user current -a android.intent.action.VIEW -d <url>` 拉起系统外部浏览器。
- 特权 WebView **禁止**导航跳转至明文 `http://` 地址，且**禁止**将控制器 URL、`clash_api.secret` 或节点凭据读入 WebView JavaScript 上下文（`open-ui` 退出码 `4`/`5` 的 stderr 同样**禁止**回显原始 `external_controller` 地址，见 [`control.md`](control.md)）。`clash_api.secret` **禁止**出现在 `status --json`、`bugreport`、`ui-url` 或 `open-ui` 启动 URL 中。

示例配置在 `experimental` 末尾附有注释态 `clash_api` 块（`secret` 留空）并就地注明两项风险：Android 上任何持有 `INTERNET` 权限的应用均可访问 `127.0.0.1`，空 `secret` 等同向本机全体联网应用开放代理控制权；而 `external_ui_download_url` 会让 `sing-box` 在运行期经代理下载并解压无哈希校验的压缩包至 `/data/adb/flux-rs`。

当用户启用 `experimental.clash_api` 时：

- `external_controller` **应**仅监听回环地址；
- `secret` **应**设置为非空密钥；
- 面板下载、TLS、更新与访问控制由用户自行负责。

**`fluxd check` 对非回环控制端口或空 `secret` 发出告警，但禁止拒绝启动，亦禁止篡改用户配置文件。** 按 [`failures.md`](failures.md)，不安全的控制端口属于可在 `status` 中直观可见、由用户在 `sing-box` 权限边界内自主纠正的意图差异（见 [`engine.md`](engine.md)），而非静默数据面故障。

## CLI 与控制套接字

### 命令集

| 命令 | 行为 |
|---|---|
| `fluxd daemon` | 前台监督进程，负责拉起并在崩溃后退避重启反应器（见 [`control.md`](control.md)；无 `start` 或 `run` 别名） |
| `fluxd status [--json]` | 输出人类可读状态或原始 JSON 状态快照 |
| `fluxd check [--root <dir>] [--sing-box <path>] [--dump]` | 只读校验 `flux.toml`、包名解析、`sing-box.json`（传入 `--sing-box <path>` 时校验指定候选文件）以及（root 下）当前内核数据面能力；`--dump` 将诊断输出至 stderr，并将美化后的生效 JSON（含节点凭据）打印至 stdout，全程不落盘 |
| `fluxd ui-url` | 读取 `config/sing-box.json` 的 `experimental.clash_api`，仅向 stdout 打印仅含 fragment 且**省略 `secret`** 的外部面板 URL（`http://{authority}:{port}/ui/#/setup?hostname={h}&port={port}`；仅接受 `IpAddr` 或 `"localhost"`，`0.0.0.0 -> 127.0.0.1`、`:: -> ::1`；非回环地址向 stderr 告警并继续；退出码 `0`）；缺失退出 `3`，控制器地址非法退出 `4`（不回显原始地址），未配置 `external_ui` 退出 `5`（不回显原始地址），文件不可读或 JSONC 非法退出 `1` |
| `fluxd open-ui` | 按与 `ui-url` 相同的规则解析面板 URL（缺失或非法时同样返回 `3`/`4`/`5`/`1`），并通过 `/system/bin/am start --user current -a android.intent.action.VIEW -d <url>` 拉起外部浏览器，捕获输出检查 `Error:` 且不回显 URL（URL 本身不含 `secret`，避免泄漏至 `logcat` 与浏览器历史） |
| `fluxd enable` | 删除 `/data/adb/modules/flux-rs/disable` 并请求收敛 |
| `fluxd disable` | 创建 `disable`，从内核撤回 Flux 并停止引擎；守护进程无响应但仍持 `run/daemon.lock` 时经身份核验主动终止卡死反应器并直接清扫内核残留对象（若仍无法清扫则返回非零）；无持锁进程时直接清扫残留（见 [`control.md`](control.md)、[`dataplane.md`](dataplane.md)） |
| `fluxd reload` | 独立调和策略候选与引擎候选；处于禁用态时返回与 `check` 相同的校验诊断 |
| `fluxd stop` | 从内核撤回 Flux、停止引擎子进程并退出守护进程；无守护进程持有 `run/daemon.lock` 时直接清扫遗留内核对象 |
| `fluxd bugreport` | 生成默认脱敏的诊断 ZIP 归档 |
| `fluxd version` | 打印产品版本号与构建提交标识 |
| `fluxd help` / `-h` / `--help` | 打印命令行用法摘要并退出 `0`（各子命令的 `-h`/`--help` 在执行任何写入前退出） |

另保留两个内部管道子命令供模块与诊断脚本调用（非面向用户接口）：`fluxd install --root <abs> --defaults <abs>`（由 `customize.sh` 调用，见 [`engine.md`](engine.md)）与 `fluxd __redact-stdin`（由 `tools/device/observe.sh` 复用共享脱敏器）。除上述公开与内部子命令外，其余子命令（如已退役的 `subscribe`，或未设的 `explain`、`watch`）以及多余的未知参数均**必须**返回退出码 `2`；**现行文档禁止引用不存在的子命令。**

### 控制套接字协议

`/data/adb/flux-rs/run/control.sock` 是权限 `0600`、仅允许 root 连接的 Unix 域 `SOCK_SEQPACKET` 套接字，承载 6 类幂等控制请求：`status`、`check`、`enable`、`disable`、`reload` 与 `stop`。

幂等性是协议的承重不变量：重放任意请求**必须**产生与单次执行一致的系统状态，因此协议无需维护请求 ID 去重缓存（见 [`control.md`](control.md)），任何新增控制操作**必须**保持幂等。响应携带工作区 `Cargo.toml` 的产品 `version`，不单设 `wire_version`（CLI 与守护进程在同一模块包内原子同装）。

### `status` 人类可读输出下限

`fluxd status` 人类可读输出**必须**至少包含：

- 顶层状态：`Disabled | Inactive | Active`；
- 当前被选流量的实时处置结果：`proxied`、`held` 或 `direct`（见 [`failures.md`](failures.md)）；
- 当前代次编号（`generation`）与崩溃退避剩余秒数（`backoff`）；
- Root 管理器名称、版本与运行模式；
- 引擎 PID 与已核验透明监听套接字数量（就绪时为 `4`）；
- 生效模式与计数：去重后命中/排除的应用数、展开后的 UID 槽位数、规范化 UID 区间数、按地址族统计的用户 CIDR 数，以及已载入 BPF 的本机自身地址数；
- 当 `[ssid]` 非空时：Wi-Fi 是否已关联以及 `[ssid]` 是否正暂停 Flux，且**禁止**打印 Wi-Fi 名称（见 [`control.md`](control.md)）；
- `[network]` 布尔开关（`network: wifi ..., cellular ...`）及按地址族查询得到的 `uid 0` 上行接口名、类别与被 `[network]` 关闭时的 `"not proxied"` 标记（无上行的地址族不输出行，其缺席本身即信息）；
- 非零后的 `sk_lookup` 引导计数（见 [`failures.md`](failures.md)）：各槽位 `steered` 与汇总的 `miss`、`error`（`miss.total()`、`error.total()`；分槽位 `miss`/`error` 见 `--json`）；
- 当前活跃告警、计数器提示（`hints`）与首个具体错误码 `last_error`。

流量捕获严格按应用 UID 与目的地址，从不按网卡挂载：人类可读输出**禁止**打印逐网卡挂载行、**禁止**打印 `[interfaces]` 模式，且**禁止**打印上行网卡的源 IP 地址。

`Active` **必须**同时满足：`sk_lookup` 导向程序与 `flux0` 锚在位，且当前引擎代次的 4 个透明监听套接字已经 `pidfd_getfd` 核验并写入 `SOCKMAP`（见 [`engine.md`](engine.md)、[`control.md`](control.md)）。网络切换**不**退出 `Active`：捕获路由跟随默认网络迁移，无上行的地址族由其 `RTN_UNREACHABLE` 地板应答（见 [`dataplane.md`](dataplane.md)）。

### 进程退出码

CLI 退出码不等同于 `Response.ok`，三类结果严格区分：

| 结果类别 | 退出码 | 含义 |
|---|---|---|
| 请求未送达存活守护进程 | `1` | 套接字缺失、超时或协议错误。`disable` / `stop` 在对端无响应时先对经身份核验的持锁反应器执行主动终止；仅当 `run/daemon.lock` 确认释放且孤儿内核对象清扫成功时返回 `0`，否则返回非零 |
| 权威开关文件已更新 | `0`（若运行态仍在收敛则输出提示） | `enable` / `disable` 已更新 `/data/adb/modules/flux-rs/disable`，目标状态**可**仍在异步收敛 |
| 同步请求已完成 | `Response.ok == true` 为 `0`，否则为 `1` | `reload`、`check` 与 `status` 直接反映 `Response.ok` |

`status` 退出 `0` 不代表远端互联网连通。在 `run/daemon.lock` 仍被持锁进程占据期间（例如无法终止的反应器），`stop` 与 `disable` **必须**返回非零，且**禁止**越过活跃持锁进程私自删除内核规则或路由。

## 诊断归档包（`bugreport`）

默认情况下，`fluxd bugreport` 生成脱敏 ZIP 诊断包：

- 收录 `status`、`version`、Root 管理器元数据、`run/fluxd.log` 与 `run/service.log`（归档内为 `service.log.txt`）有界日志尾部、内核实时策略规则、Flux 路由表、`flux0` 锚与 BPF 链接状态，以及脱敏后的配置结构摘要；
- **禁止**收录原始 `flux.toml`、原始 `sing-box.json`、`clash_api.secret` 或生效引擎 JSON；
- 默认对 IP 地址、CIDR、MAC、SSID、URL 用户信息与查询串、`Authorization`/密码/令牌赋值、多行 PEM 块以及除标准路由组名外的自定义节点标签执行确定性一致脱敏（网络接口名如 `wlan0`、`rmnet_data0` 有意保留，以支持 `observe.sh` 与上行诊断）；
- 默认不包含 `logcat`；仅显式传入 `--with-logcat` 时收录并输出隐私提示；
- 仅显式传入 `--raw` 时关闭地址与令牌脱敏并输出提示；
- 默认写入 `/data/adb/flux-rs/run/`（不用进程当前工作目录，因为 root shell 的 `cwd` 常为只读 `/`）；显式指定 `-o <dir>` 时**必须**以 `0700` 独占新建目录，目标路径已存在时**必须**拒绝。

除非一次全新的内核枚举证实带 Flux 标记的对象确实为零，否则诊断包**禁止**宣称内核已清理（`"cleaned"`）。

## 首次安装与使用流程

全新安装按以下确定性顺序运行：

1. `customize.sh` 确保 `config/`、`run/`、`cache/`（`0700`）存在，安装 `/data/adb/service.d/flux-rs.sh`（`0755`），向 `/data/adb/modules/flux-rs/etc/` 释放 `etc/sing-box.example.json` 与 `etc/update-subscription.sh`（`0644`），先将 `etc/default-flux.toml` 解压至 `$MODPATH/.install-defaults/default-flux.toml` 供 `fluxd install` 仅在 `config/flux.toml` 缺失时种子化默认配置（**不**预写 `config/sing-box.json`），随后移除 `$MODPATH/.install-defaults/default-flux.toml` 与 `.install-defaults` 目录。
2. 覆盖升级不会停止运行中的旧守护进程或清扫内核规则（保持既有代理与 fail-closed 状态直至重启），同时完整保留用户已有的 `disable` 开关与 `config/` 下全部文件。开机时 `/data/adb/service.d/flux-rs.sh` 即使在 `disable` 存在时也会被动拉起 `fluxd`（处于 `Disabled` 并以 `inotify` 监听 `disable`）；启用状态下若 `config/sing-box.json` 尚未放置，能力与引导门控（见 [`failures.md`](failures.md)）保持干净的未配置 `Inactive` / **Direct** 状态（`last_error: null`，`🥱 [IDLE] direct · not configured`）并监听 `config/`。
3. 刷入模块并完成**唯一一次**重启后，用户将不含 `inbounds` 的完整 `sing-box` JSONC 先写入 `/data/adb/flux-rs/config/sing-box.json.draft`（权限 `0600`，例如复制 `/data/adb/modules/flux-rs/etc/sing-box.example.json` 并替换为真实节点），编辑完成后再原子重命名为 `sing-box.json`（或运行可选脚本 `etc/update-subscription.sh`）；`fluxd` 经 `inotify` 自动感知并收敛，无需第二次重启。
4. 武装前，`fluxd` 先核验内核能力并用 `sing-box check` 校验合成后的生效配置（见 [`engine.md`](engine.md)）。冷启动期间若 `sing-box.json` 缺失、非法或设备内核不兼容，Flux 保持 `Inactive` 且流量维持 **Direct**（缺失时 `last_error: null`，其余填具体错误码）。一旦设备能力与配置校验通过（含此后每次开机重启），Flux **必须**在拉起 `sing-box` **之前**先武装内核策略与 fail-closed 地板，并在引擎崩溃、热重载失败、`sing-box.json` 被删及反应器崩溃期间全程维持 fail-closed，直至开关关闭、`stop` 或命中 `[ssid]` 暂停（见 [`contract.md`](contract.md)）。
5. 用户可通过 `fluxd status`、管理器 `module.prop` 状态行或原域 Webroot 卡片确认引擎与各地址族上行状态，并用 `fluxd check`（或 `fluxd check --dump`）执行零网络 I/O 的只读预检。

```sh
FLUXD=/data/adb/modules/flux-rs/bin/fluxd
$FLUXD status
$FLUXD check       # 只读配置与内核能力预检（--dump 向 stdout 打印生效 JSON）
```

当合法配置解析出的选中 UID 槽位数为零（`uid_slots == 0`）时，`status` **必须**显式报告选中数为 `0`，且无论引擎是否运行，`traffic` **必须**报告为 `"direct"`，**禁止**描述为 `"proxied"`。
