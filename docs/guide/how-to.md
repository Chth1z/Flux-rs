# 怎么装、怎么配、出问题怎么办

> **投影。** 本文只讲怎么做，不讲为什么这么设计——那些在 [`introduction.md`](introduction.md)（对用户）和 [`architecture.md`](architecture.md)（对实现者）。
>
> 确切条款——开关语义、配置 schema、命令集、`status` 的最低信息、诊断包的隐私约定——在 [`../spec/interaction.md`](../spec/interaction.md) §27。与它冲突时，错的是本文。

## 装之前确认三件事

- 手机已 root：Magisk、KernelSU 或 APatch 三者之一
- 内核 5.15 或更新
- arm64 处理器

版本号只是入场券。装上之后 Flux 会**实际做一遍**所需的每项内核操作，做不到就明确告诉你是哪一项——不是查版本号了事。Flux 不带内核模块，不需要特定厂商的内核：它用的是内核自带的策略路由和 `bpf(2)`。

## 装完之后

**刷入后只需重启一次，无需手动二次重启。** 安装脚本会在校验 `arm64` 后解压文件、把许可证释放到模块目录，并在 `/data/adb/service.d/flux-rs.sh` 安装薄启动器转发至 `/data/adb/modules/flux-rs/service.sh`——因此即便模块处于关闭状态开机，`fluxd` 也会在后台以 `Disabled` 静默监听 `disable` 开关，日后重新打开无需二次重启。新安装时尚未配置节点，冷启动门控会自动停留在 `Inactive`、报告 `engine_config_unfilled`（管理器显示 `🥱 [IDLE] direct · no nodes configured`）并**保持全部流量直连**，同时持续监听配置目录；保存节点配置后几秒内自动验证并生效。

### 1. 填好两份配置文件

都在 `/data/adb/flux-rs/config/`（只有这两份用户文件，英文注释列出全部合法键，零隐藏配置）：

| 文件 | 干什么 |
|---|---|
| `flux.toml` | 选哪些应用（支持全部活跃用户）、哪些目的地址保持直连、在哪些 Wi-Fi 上暂停、代理哪一类网络（`[network]`）、远端订阅与手工节点（`[nodes]`，以及可选 `[nodes.refine]` / `[nodes.groups]`）和日志级别（`[log]`） |
| `template.json` | 代理配置的**模板**：DNS、路由规则、官方 SagerNet `.srs` 规则集、节点分组骨架 |

**提示：** 如果忘了先填节点就打开开关，冷启动引导门控会报错（`engine_config_unfilled`）并保持直连，不会把手机锁断网；但一旦填入节点并成功武装，此后每次重启和运行期间都会严格遵守「要么代理，要么断网」，不会悄悄回落直连。

**你编辑模板，不编辑引擎实际跑的那份。** Flux 拿模板加上手工节点和可用订阅内容在内存中组装完整配置，通过密封的匿名内存描述符（`memfd_create`，`-c /proc/self/fd/3`）直接交给 `sing-box check` 与 `sing-box run`，**全程不把含节点密钥的生成配置写入磁盘**。运行中的 daemon 只读取 `config/`；持久化缓存在 `cache/`（`sing-box.db`、`sources/<sha256>.raw`），锁、控制 socket、日志（`run/fluxd.log`、`run/service.log`）与默认诊断包在 `run/`，两者均跨重启保留；不要删除运行中 daemon 的锁和 socket。

这样订阅更新才不需要你手工合并——填空和追加节点是 Flux 的活。

### 2. 在管理器里打开它

**开关就是你 root 管理器里那个模块开关**，Flux 不另做一个。管理器拨动开关时会写一个文件，Flux 直接盯着它，所以**关掉当场生效，不用重启**。管理器原本"下次启动不加载"的意思照旧成立，只是现在它同时也立刻停。

因此没有额外的 Action 按钮要点。命令行 `fluxd enable` / `fluxd disable` 改的是同一个文件，不会出现命令行和管理器界面各说各话。

> 刷入模块后重启一次，让 `fluxd` 启动并开始监听配置目录；之后改配置或拨动开关均当场生效，无需再重启。

首次启动会先校验设备能力（隔离网络命名空间探针与 `sing-box` 动态 ELF 页对齐检查），再把可用节点组成完整配置，交给官方 sing-box 检查。如果设备不兼容或尚未配置任何节点，Flux 停在 `Inactive`、报告具体原因并**保持直连**；一旦具备能力且非空候选有效（包括之后重启时已有的手工节点或本地订阅缓存），Flux 会**先武装策略与地板，再启动引擎**，其间及之后任何引擎崩溃或热更新错误都会保持选中的应用断网而不直连。订阅可选：只用手工节点也能运行；远端订阅由 Flux 自己（`uid 0`）直接拉取，不受选中应用断网策略影响。

## 看它有没有在工作

不用开终端：管理器里这个模块的描述保留两行布局（`module.prop` 内以 `\n` 转义分隔，KernelSU / APatch 经 `java_properties` 渲染为两行）与统一英文状态语法 `<emoji> [<STATE>] <traffic> · <detail>`（第一槽固定显示 `proxied` / `held` / `direct`）：

```
Seamlessly redirect your network Flux.
🥰 [RUNNING] proxied · blacklist (all apps)
```

出问题时它会用可读原因说明情况，例如武装后引擎异常退出显示 `🤯 [ERROR] held · engine exited (apps offline)`，冷启动尚未填节点显示 `🥱 [IDLE] direct · no nodes configured`，飞行模式无上行显示 `🥱 [IDLE] held · no active uplink`，`[ssid]` 或 `[network]` 暂停显示 `😴 [PAUSED] direct · Wi-Fi excluded`（白名单未命中为 `Wi-Fi not in whitelist`），模块停用显示 `😴 [DISABLED] direct · module disabled`，守护进程显式停止显示 `😴 [STOPPED] direct · daemon stopped`。结尾的 `(apps offline)` 只在选中的应用确实被留住（`traffic == held`）时出现；没有它，说明当前未接管任何应用。

`RUNNING` 表示本地接管已就绪，不证明节点或互联网可达。配置更新被拒绝时，正在运行的旧代可继续显示 `RUNNING` 并附上 ` · reload failed: <reason>`（或有告警时附上 ` · N warning(s)`）。

要更细的就跑 `fluxd status`。第二行 `traffic` 直接回答选中的应用现在是走代理（`proxied`）、被留住（`held`）还是直连（`direct`）；下面按地址族列出当前被代理的上行网络，以及某一类网络为什么没被代理——完整示例与怎么读见 [`introduction.md`](introduction.md#状态会直接列出覆盖面)。

需要诊断配置和设备能力时运行 `fluxd check`（它只检查、不下载订阅；`engine_config_unfilled` 表示手工节点和已有缓存仍无法填充分组）。如需查看注入入站并补全缓存路径后的完整生成配置，可运行 `fluxd check --dump`（诊断写入 stderr，完整 JSON 输出到 stdout 且含节点凭据，磁盘不留文件）。启用前无需先跑 `check`，启动过程会验证完整配置。

## 出问题怎么自救

**选中的应用上不了网，先看管理器里那行状态。** 写着 `ERROR] held · … (apps offline)`，就是代理用不了、Flux 按你的配置把它们留住了：修好它说的那一项，或者走下面第 1 条。

三条路从轻到重，**任何一条都不需要电脑**：

1. **在管理器里关掉这个模块。** 当场生效，不用重启：正在被代理的连接被重置（应用会立刻重连，走原路），Flux 的规则、路由和程序全部从内核里撤走，引擎停止。关掉之后内核里没有任何 Flux 的东西，所有应用直连。等价命令是 `fluxd disable`。
2. **卸载模块。** 脚本先同步执行 `fluxd stop`——和上一条撤得一样干净——仅在确认停妥清净后才删除状态根，然后按管理器要求重启。
3. **管理器安全模式 / 关闭全部模块。** 这条**必定恢复**，是最终保证。你应该在装之前就知道它存在。

第 1 条现在只需拨一下管理器里的开关——这是把开关合并进管理器那个文件之后最直接的收益：手机上没有终端也能立刻停用。

**daemon 被强杀时，选中的应用断网，而不是直连。** 代理路径挂在一个只在 daemon 活着时存在的设备上；进程一死，内核自己把它收走，留下的规则和"此路不通"的路由继续拦着选中的应用，没选中的应用不受影响。监督进程一秒后就会把 daemon 拉起来，它启动后做的第一件事是服从开关：开着就恢复代理，关着就把留下的东西清干净。

如果连监督进程也没了（两个进程都被杀），管理器里的开关就没有人响应。这时在 root 终端里运行 `fluxd disable` 或 `fluxd stop`：发现没有 daemon 可问，它们会自己把留下的规则和路由清掉；重启手机同样会清掉。Flux 只碰带自己标记的对象，从不 flush 系统的规则或路由。

## 代理本身怎么配

Flux 只负责"挑出哪些应用的流量"。挑出来之后怎么走——用哪个服务器、按什么规则——由 [sing-box](https://github.com/SagerNet/sing-box) 负责，Flux **原封不动**用官方版本，不打补丁。

### 订阅与手工节点分开声明

`flux.toml` 的 `[nodes]` 将远端订阅 URL 与手工节点列表清晰分开：

```toml
[nodes]
subscriptions = [
  "https://provider.example.invalid/subscription",
]
list = [
  "@nodes.txt",
  "http://user:password@proxy.example.invalid:8080#HTTP",
]
refresh_interval = 86400   # 秒；0 关闭定时刷新（仍可手动 subscribe 或在网络恢复时重试）
user_agent = ""            # 空字符串使用内置 Flux/sing-box UA
```

`subscriptions` 仅接收 `http://` 或 `https://` 订阅链接（由 `fluxd` 直接拉取，超时固定 10 秒、重试 2 次，不支持 `@文件`，重复 URL 自动去重并保留首次顺序）。`list` 接收手工分享链接（包含 `http://`、`https://`、`socks5://`、`hysteria2://`、`vless://` 等，无需任何内联表包装）以及 `@nodes.txt` 本地文件引用。订阅节点排在手工节点之前；手工节点保持原名，不经过机场公告过滤或改名。来源间重名会报告冲突位置，不自动覆盖或重命名。

`nodes.txt` 在同一个 `config/` 目录，每行一条手工 URI：

```text
# 只有整行注释；链接内部 # 后面是节点名
hysteria2://user%3Apassword@proxy.example.invalid:443?sni=front.example.invalid#US-LA-hy2
```

文件只能是 `config/` 的直接子文件，不能递归引用。粘贴原始 URI，不要连同 Markdown 链接包装一起复制。

**自带 `AUTO` 测速组与五个地区组，空地区组绝不静默直连。** 自带模板的 `PROXY` 将 `AUTO`（`urltest` 自动选最快可用节点）置于五个地区组之前，并使用官方 SagerNet `.srs` 规则集。无论多地区机场订阅还是单个欧洲自建 VPS，填入后立刻可用。当个别地区组没有匹配节点时，Flux 会从 `PROXY`/`GLOBAL` 父菜单中自动修剪该空组，若该组仍被直接引用则绑定到内部 `flux-empty-group`（`block` 出站，绝不回落 `DIRECT`），同时在 `status` 里发出 `region_empty:<组名>` 警告。

分享 URI 支持主流协议（含 `vless`/`vmess`/`trojan`/`ss`/`hysteria`/`hysteria2`/`tuic`/`https`/`http`/`socks5`/`socks5h`、Hysteria2 `mport` 端口跳跃、WS 路径内 `?ed=<N>` early-data 提取、gRPC `path=` 回退、纯文本或 base64 订阅列表，以及多行列表中单条不支持协议的告警跳过）；HTML 错误页、Clash YAML、无认证远端 HTTP 及无法安全转换的字段（如未知 `security=`、非 `none` VLESS 加密、VMess 未知 TLS 类型、Hysteria2 `pinSHA256`）会被拒绝，绝不静默降级为明文。原生 sing-box JSON 则由实际安装的官方引擎校验。

### 常用选择与可选进阶表（全部在 `flux.toml` 内）

三个选择维度——`[apps]`、`[cidr]`、`[ssid]`——都采用 `mode` + `list` 写法（均支持 `@文件`）。`[apps]` 默认采用**跨全部活跃 Android 用户**（主用户 `0`、工作资料、私密空间、双开应用）的范围减法黑名单，出厂 `list = []`，并在注释中附上 Android 两个认证门户包（`com.google.android.captiveportallogin` 与 `com.android.captiveportallogin`）及说明供需要登录公共门户 Wi-Fi 的用户取消注释：

- 写裸包名（如 `"com.example.bank"`）匹配全部活跃用户；写 `"10:com.example.bank"` 仅匹配指定用户 `10`。
- 黑名单里写了未安装的包名只会发出 `app_not_installed:<包名>` 警告，不会阻断启动；白名单里只有当非空清单解析出 0 个已安装 UID 时才报错。

需要只选少量应用时，显式填写白名单：

```toml
[apps]
mode = "whitelist"
list = ["com.example.browser"]   # 或 "0:com.example.browser" 仅限主用户
```

缺失 `flux.toml` 是配置错误；删除文件不会让默认黑名单扩大接管。

`[network]` 决定代理哪一类网络，只有两个布尔，不写网卡名：

```toml
[network]
wifi = true        # 默认网络是 Wi-Fi 时代理
cellular = true    # 默认网络是蜂窝时代理
```

整张表可以省略，省略即上面的默认值。写入 `hotspot` 或网卡名会被解析拒绝（热点因 Android IPv6 tether offload 的永久边界不在范围内）。判断依据是**当前默认网络**的类别：比如 `cellular = false` 时，手机走蜂窝的这段时间里选中的应用直连，`status` 会写明原因；连回 Wi-Fi 后自动恢复代理。它和 `[ssid]` 是两件事——`[ssid]` 是在指定名字的 Wi-Fi 上整体暂停。

`[cidr]` 出厂时列着四个私有地址段：

```toml
[cidr]
mode = "blacklist"
list = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
```

意思是选中的应用访问局域网不经过代理，局域网里的设备也连得进这些应用。这四行是配置，不是内建规则：删掉它们，局域网地址就和别的地址一样进代理，由 `template.json` 里的规则决定去向（自带模板的规则是直连）。代价是两条——局域网设备连不进选中的应用；代理用不了时局域网同样不通——`fluxd check` 会在模板没有对应规则时提醒你。

不管名单怎么写，选中应用的 DNS 查询（53 端口）总是进代理：名单决定"流量去哪"，不决定"名字问谁"。

`[cidr]` 清单可以很大：每一条都是内核路由表里的一条路由，查找不随条目数变慢。上万条的直连名单（例如按国家划分的地址表）可以直接放进 `@文件`。

以下可选进阶表可直接写在 `flux.toml` 末尾（省略项全部使用内置默认值）：

```toml
[nodes.refine]
strip_emoji = false
max_tag_length = 64
rename = [{ match = "旧名称", replace = "新名称" }]

[nodes.groups]
HK = "香港|Hong Kong|HK"

[log]
level = "info"     # off | error | warn | info | debug（轮转固定 4 MiB / 保留 1 份；off 不创建或写入 run/fluxd.log）
```

分组优先识别国旗 emoji 与去噪截断前的原始名称，不区分大小写；写了某个地区就替换该地区规则，其余内置规则保留。只填现有空分组，不创建菜单。`PROXY`、`GLOBAL`、`AUTO` 始终收全部节点。日志在实际写入时按 4 MiB 阈值自动轮转并保留 1 份历史文件，`level = "off"` 时不落盘任何日志。

DNS、路由、TLS、出站和引擎日志直接使用 `template.json` 的原生字段；不在 `flux.toml` 里重复包装。

### 升级与运行文件

安装器先停止运行中的旧守护进程并清理内核标记对象（提示重启后新守护进程生效），确保 `config/`、`run/`、`cache/` 目录存在，仅在缺失时写入默认 `flux.toml` 与 `template.json`（从不覆盖或改写用户已有文件），并直接校验现有 `flux.toml`。

每个远端来源只有一个 `cache/sources/<来源标识>.raw`，没有配套 URL 文件或清洗结果缓存。来源换序可复用缓存，换 URL 不会串用旧响应。名称整理和分组修改可以离线重建。只有通过正常验证和激活的响应才替换缓存；某个来源失败仍会尝试其余来源，错误会继续显示。

`fluxd subscribe` 手动刷新所有远端来源；默认每天刷新一次（`refresh_interval = 86400`）。失败不会取消非零刷新计划。生成结果相同则不重启引擎，候选检查不通过则保留当前代。

模块 ID 为 `flux-rs`（显示名 `Flux-rs`，`module.prop` 内置 `updateJson`），命令位于 `/data/adb/modules/flux-rs/bin/fluxd`。许可证文件在安装时一并释放至模块目录；运行日志是 `run/fluxd.log`，监督进程事件日志是 `run/service.log`（启动时超过 64 KiB 自动截断，并经脱敏纳入 `fluxd bugreport`），默认引擎缓存是 `cache/sing-box.db`。模板里显式指定的非空缓存路径及其它相对路径保持原有含义。

要用外部控制面板，就在模板里启用 `clash_api`（含 `external_ui`）。建议控制器监听回环且 secret 非空；Flux 会对不符合这两项的配置给出告警。管理器里的 WebUI 按钮打开 `webroot/index.html`，页面始终驻留管理器原域渲染只读的实时运行状态卡片（含 `Refresh`），并在引擎运行且配置了 `clash_api` + `external_ui` 时显示 `Open Clash UI` 按钮，调用 `fluxd open-ui` 拉起系统外部浏览器打开面板（命令行也可用 `fluxd ui-url` 输出编码后的面板链接；特权 WebView 绝不跳转明文 `http://`，也不读取生成配置或 `clash_api.secret`，secret 同样绝不进入 `status --json` 或 `bugreport`）。

开启后在校园网无法联网，或希望借鉴 Clash-Config 的 DNS、分流策略时，见 [`校园网排查与参考配置适配`](network-policy.md)。

哪些能力现在还没有、为什么被否决以及下一步治理路线，见 [`../decisions.md`](../decisions.md) 与 [`../roadmap.md`](../roadmap.md)。
