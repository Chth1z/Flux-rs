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

**刷入后只需重启一次，无需手动二次重启。** 新安装时尚未配置节点，Flux 的冷启动门控会自动停留在 `Inactive`、报告 `engine_config_unfilled` 并**保持全部流量直连**，同时持续监听配置目录；保存节点配置后几秒内自动验证并生效。

### 1. 填好两份配置文件

都在 `/data/adb/flux-rs/config/`（只有这两份用户文件，不再拆分 `advanced.toml`）：

| 文件 | 干什么 |
|---|---|
| `flux.toml` | 选哪些应用（支持全部活跃用户）、哪些目的地址保持直连、在哪些 Wi-Fi 上暂停、代理哪一类网络（`[capture]`）、统一节点来源，以及可选的 `[nodes.fetch]` / `[nodes.refine]` / `[nodes.groups]` / `[log]` |
| `template.json` | 代理配置的**模板**：DNS、路由规则、官方 SagerNet `.srs` 规则集、节点分组骨架 |

**提示：** 如果忘了先填节点就打开开关，冷启动引导门控会报错（`engine_config_unfilled`）并保持直连，不会把手机锁断网；但一旦填入节点并成功武装，此后每次重启和运行期间都会严格遵守「要么代理，要么断网」，不会悄悄回落直连。

**你编辑模板，不编辑引擎实际跑的那份。** Flux 拿模板加上手工节点和可用订阅内容，生成 `run/sing-box.<代数>.json` 交给 sing-box。运行中的 daemon 只读取 `config/`；安装升级时可进行一次结构迁移并保留原件。日志、缓存、生成配置和默认诊断包归 `run/`。它跨重启保留；不要删除运行中 daemon 的锁和 socket。

此前 Rust 版本若使用 `flux_rs` 模块 id，本次安装会迁移到 `Flux-rs`，保留配置和管理器开关，并把旧 Rust 模块交给管理器在重启时移除。旧模块的启动、卸载入口会先退出，避免再次运行旧程序或删除已经移交的配置。旧版 shell Flux 不参与这次迁移。

这样订阅更新才不需要你手工合并——填空和追加节点是 Flux 的活。

### 2. 在管理器里打开它

**开关就是你 root 管理器里那个模块开关**，Flux 不另做一个。管理器拨动开关时会写一个文件，Flux 直接盯着它，所以**关掉当场生效，不用重启**。管理器原本"下次启动不加载"的意思照旧成立，只是现在它同时也立刻停。

因此没有额外的 Action 按钮要点。命令行 `fluxd enable` / `fluxd disable` 改的是同一个文件，不会出现命令行和管理器界面各说各话。

> 刷入模块后重启一次，让 `fluxd` 启动并开始监听配置目录；之后改配置或拨动开关均当场生效，无需再重启。

首次启动会先校验设备能力（隔离网络命名空间探针与 `sing-box` 动态 ELF 页对齐检查），再把可用节点组成完整配置，交给官方 sing-box 检查。如果设备不兼容或尚未配置任何节点，Flux 停在 `Inactive`、报告具体错误并**保持直连**；一旦具备能力且非空候选有效（包括之后重启时已有的手工节点或本地订阅缓存），Flux 会**先武装策略与地板，再启动引擎**，其间及之后任何引擎崩溃或热更新错误都会保持选中的应用断网而不直连。订阅可选：只用手工节点也能运行；订阅由 Flux 自己去拉，不算选中的应用，不受断网策略影响。

## 看它有没有在工作

不用开终端：管理器里这个模块的描述就是实时状态。

```
Seamlessly redirect your network Flux.
🥰 [RUNNING] PID: 1234 · 黑名单 · 排除清单 3 项
```

出问题时它会说是哪一种问题，比如武装后引擎故障显示 `🤯 [FAILED] engine_exited:code=1 · 选中的应用已断网`，冷启动尚未填节点显示 `🤯 [FAILED] engine_config_unfilled`（无断网后缀，此时为直连），停用时显示 `😴 [STOPPED] 已停用`。结尾那半句只在选中的应用确实被留住（`traffic == held`）时出现；没有它，说明这次失败没有接管任何应用。

`RUNNING` 表示本地接管已就绪，不证明节点或互联网可达。配置更新被拒绝时，正在运行的旧代可继续显示 `RUNNING` 并附上更新错误。

要更细的就跑 `fluxd status`。第二行 `traffic` 直接回答选中的应用现在是走代理（`proxied`）、被留住（`held`）还是直连（`direct`）；下面按地址族列出当前被代理的上行网络，以及某一类网络为什么没被代理——完整示例与怎么读见 [`introduction.md`](introduction.md#状态会直接列出覆盖面)。

需要诊断配置和设备能力时运行 `fluxd check`。它只检查、不下载订阅；`engine_config_unfilled` 表示手工节点和已有缓存仍无法填充分组。启用前无需先跑这条命令，启动过程会验证完整配置。

## 出问题怎么自救

**选中的应用上不了网，先看管理器里那行状态。** 写着 `FAILED … 选中的应用已断网`，就是代理用不了、Flux 按你的配置把它们留住了：修好它说的那一项，或者走下面第 1 条。

三条路从轻到重，**任何一条都不需要电脑**：

1. **在管理器里关掉这个模块。** 当场生效，不用重启：正在被代理的连接被重置（应用会立刻重连，走原路），Flux 的规则、路由和程序全部从内核里撤走，引擎停止。关掉之后内核里没有任何 Flux 的东西，所有应用直连。等价命令是 `fluxd disable`。
2. **卸载模块。** 脚本先 `fluxd stop`——和上一条撤得一样干净——再删除状态根，然后按管理器要求重启。
3. **管理器安全模式 / 关闭全部模块。** 这条**必定恢复**，是最终保证。你应该在装之前就知道它存在。

第 1 条现在只需拨一下管理器里的开关——这是把开关合并进管理器那个文件之后最直接的收益：手机上没有终端也能立刻停用。

**daemon 被强杀时，选中的应用断网，而不是直连。** 代理路径挂在一个只在 daemon 活着时存在的设备上；进程一死，内核自己把它收走，留下的规则和"此路不通"的路由继续拦着选中的应用，没选中的应用不受影响。监督进程一秒后就会把 daemon 拉起来，它启动后做的第一件事是服从开关：开着就恢复代理，关着就把留下的东西清干净。

如果连监督进程也没了（两个进程都被杀），管理器里的开关就没有人响应。这时在 root 终端里运行 `fluxd disable` 或 `fluxd stop`：发现没有 daemon 可问，它们会自己把留下的规则和路由清掉；重启手机同样会清掉。Flux 只碰带自己标记的对象，从不 flush 系统的规则或路由。

## 代理本身怎么配

Flux 只负责"挑出哪些应用的流量"。挑出来之后怎么走——用哪个服务器、按什么规则——由 [sing-box](https://github.com/SagerNet/sing-box) 负责，Flux **原封不动**用官方版本，不打补丁。

### 一个节点来源列表

`flux.toml` 的 `[nodes]` 同时接收订阅和手工节点：

```toml
[nodes]
sources = [
  "https://provider.example.invalid/subscription",
  "@nodes.txt",
]
```

只用手工节点就删除订阅项；只用订阅就删除本地文件项。也可以直接放完整的 `hysteria2://…`、`vless://…` 等分享链接。多个订阅按来源顺序合并，相同 URL 只取第一次；手工节点保持名称，不经过机场公告过滤或改名。来源间重名会报告冲突位置，不自动覆盖或重命名。

`nodes.txt` 在同一个目录，每行一条手工 URI：

```text
# 只有整行注释；链接内部 # 后面是节点名
hysteria2://user%3Apassword@proxy.example.invalid:443?sni=front.example.invalid#US-LA-hy2
```

文件只能是 `config/` 的直接子文件，不能递归引用。粘贴原始 URI，不要连同 Markdown 链接包装一起复制。

HTTP(S) 字符串代表订阅。手工 HTTP 代理用明确的对象写法：

```toml
[nodes]
sources = [{ node = "http://user:password@proxy.example.invalid:8080#HTTP" }]
```

本地节点文件里的 HTTP URI 本来就是手工节点，无需额外包装。

**自带 `AUTO` 测速组与五个地区组，空地区组绝不静默直连。** 自带模板的 `PROXY` 将 `AUTO`（`urltest` 自动选最快可用节点）置于五个地区组之前，并使用官方 SagerNet `.srs` 规则集。无论多地区机场订阅还是单个欧洲自建 VPS，填入后立刻可用。当个别地区组没有匹配节点时，Flux 会从 `PROXY`/`GLOBAL` 父菜单中自动修剪该空组，若该组仍被直接引用则绑定到内部 `flux-empty-group`（`block` 出站，绝不回落 `DIRECT`），同时在 `status` 里发出 `region_empty:<组名>` 警告。

分享 URI 支持主流协议（含 `vless`/`vmess`/`trojan`/`ss`/`hysteria`/`hysteria2`/`tuic`/`https`/`http`/`socks5`/`socks5h`、Hysteria2 `mport` 端口跳跃、WS 路径内 `?ed=<N>` early-data 提取、gRPC `path=` 回退、纯文本或 base64 订阅列表，以及多行列表中单条不支持协议的告警跳过）；HTML 错误页、Clash YAML、无认证远端 HTTP 及无法安全转换的字段（如未知 `security=`、非 `none` VLESS 加密、VMess 未知 TLS 类型、Hysteria2 `pinSHA256`）会被拒绝，绝不静默降级为明文。原生 sing-box JSON 则由实际安装的官方引擎校验。

### 常用选择与可选进阶表（全部在 `flux.toml` 内）

三个选择维度——`[apps]`、`[cidr]`、`[ssid]`——都采用 `mode` + `list` 写法。`[apps]` 默认采用**跨全部活跃 Android 用户**（主用户 `0`、工作资料、私密空间、双开应用）的范围减法黑名单，出厂默认排除 Android 两个认证门户包（`com.google.android.captiveportallogin` 与 `com.android.captiveportallogin`）：

- 写裸包名（如 `"com.example.bank"`）匹配全部活跃用户；写 `"10:com.example.bank"` 仅匹配指定用户 `10`。
- 黑名单里写了未安装的包名只会发出 `app_not_installed:<包名>` 警告，不会阻断启动；白名单里只有当非空清单解析出 0 个已安装 UID 时才报错。

需要只选少量应用时，显式填写白名单：

```toml
[apps]
mode = "whitelist"
list = ["com.example.browser"]   # 或 "0:com.example.browser" 仅限主用户
```

缺失 `flux.toml` 是配置错误；删除文件不会让默认黑名单扩大接管。

`[capture]` 决定代理哪一类网络，只有两个布尔，不写网卡名：

```toml
[capture]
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
[nodes.fetch]
interval = 0       # 关闭定时刷新，仍可手动刷新或在网络恢复时重试
timeout = 10
retries = 2
user_agent = ""    # 空值使用内置 UA
proxy = "direct"   # direct（默认直连）或 auto（预留回退预算，直连失败且代理已就绪时以 AID_INET 权限的选中应用 UID 经代理回退）

[nodes.refine]
strip_emoji = false
max_tag_length = 64
rename = [{ match = "旧名称", replace = "新名称" }]

[nodes.groups]
HK = "香港|Hong Kong|HK"

[log]
max_size_mib = 4
retain = 1
```

分组优先识别国旗 emoji 与去噪截断前的原始名称，不区分大小写；写了某个地区就替换该地区规则，其余内置规则保留。只填现有空分组，不创建菜单。`PROXY`、`GLOBAL`、`AUTO` 始终收全部节点。日志在实际写入时轮转，`retain = 0` 仅留当前文件。

DNS、路由、TLS、出站和引擎日志直接使用 `template.json` 的原生字段；不在 `flux.toml` 里重复包装。

### 升级与运行文件

安装器保留当前配置和模板。旧版配置的 `nodes.list`、`subscription.url` 以及此前拆分出来的 `config/advanced.toml` 会自动合并进统一的 `flux.toml`（并在确认发布后退役旧 `advanced.toml`）；旧的隐式 whitelist 在可识别的旧安装上被显式保留。迁移前的原件保存在 `run/migrations/`，失败时提示冲突字段。已经使用新结构的配置保持字节不变。模板始终原样保留。

**从更早的候选版升级要看一眼 `[cidr]`。** 私有地址段以前是内建直连，现在由 `[cidr]` 决定。安装器不改你的 `flux.toml`，所以旧文件里没有那四行：升级之后局域网地址会进代理。想保持局域网直连，把上一节那四个前缀加进 `[cidr]` 的 `list`。

每个远端来源只有一个 `run/cache/sources/<来源标识>.raw`，没有配套 URL 文件或清洗结果缓存。来源换序可复用缓存，换 URL 不会串用旧响应。名称整理和分组修改可以离线重建。只有通过正常验证和激活的响应才替换缓存；某个来源失败仍会尝试其余来源，错误会继续显示。

`fluxd subscribe` 手动刷新所有远端来源；默认每天刷新一次。失败不会取消非零刷新计划。生成结果相同则不重启引擎，候选检查不通过则保留当前代。

模块 ID 为 `Flux-rs`，命令位于 `/data/adb/modules/Flux-rs/bin/fluxd`。许可证和构建说明随发行 ZIP 提供，设备只安装运行所需文件及配置参考；运行日志是 `run/fluxd.log`，默认引擎缓存是 `run/cache/sing-box.db`。模板里显式指定的非空缓存路径及其它相对路径保持原有含义。

要用外部控制面板，就在模板里启用 `clash_api`。建议控制器监听回环且 secret 非空；Flux 会对不符合这两项的配置给出告警。管理器里那个按钮会在启用 `clash_api` 时直接跳过去（URL 自带 secret）；未启用时则直接渲染只读的实时运行状态摘要。

开启后在校园网无法联网，或希望借鉴 Clash-Config 的 DNS、分流策略时，见 [`校园网排查与参考配置适配`](network-policy.md)。

哪些能力现在还没有、为什么被否决以及下一步治理路线，见 [`../decisions.md`](../decisions.md) 与 [`../roadmap.md`](../roadmap.md)。
