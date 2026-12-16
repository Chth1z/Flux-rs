# 使用指南

本指南介绍 Flux-rs 的安装、配置、状态查看、控制面板与故障恢复。

## 1. 安装与首次启动

### 环境要求

- Root 管理器：Magisk、KernelSU 或 APatch
- 架构：`arm64-v8a`（`aarch64`）
- 内核：Linux 5.15 及以上

启动时模块会先通过隔离探针检测当前设备是否具备所需内核能力，如果缺少某项能力会直接提示原因并保持直连。

### 安装步骤

1. 从 Releases 下载 `flux-rs-v<version>-arm64.zip`，在管理器中刷入。
2. **重启一次手机**。之后切换开关或修改配置均即时生效，无需再次重启。
3. 首次安装不会自动生成 `sing-box.json`，且模块开关**默认已开启**。在放入该文件前，模块处于空闲直连状态（`IDLE`），手机可正常联网。
4. 先将配置草稿写入 `/data/adb/flux-rs/config/sing-box.json.draft`（见下文），编辑完成并替换占位节点后再原子重命名为 `sing-box.json`；配置校验通过后会自动生效，无需手动拨动开关。

> 一旦有效配置生效并启动代理，后续重启或运行期间都会进入故障隔离模式（Fail-closed）：引擎崩溃、配置被删除或热更新出错时，选中应用会保持隔离而不回落直连，直到修复配置或关闭开关。

## 2. 目录与配置文件

用户数据全部保存在 `/data/adb/flux-rs/`：

| 路径 | 说明 |
| --- | --- |
| `config/flux.toml` | 分流策略配置（应用、网段、Wi-Fi、网络类型、日志级别） |
| `config/sing-box.json` | 完整的 `sing-box` JSONC 配置（不含 `inbounds`） |
| `cache/` | `sing-box` 持久化缓存（默认 `sing-box.db` 与规则集缓存） |
| `run/` | 运行时锁文件、控制套接字、日志（`fluxd.log`、`service.log`）与诊断包 |

模块自身目录 `/data/adb/modules/flux-rs/` 内附带两份参考文件：

- `etc/sing-box.example.json`：可直接复制修改的示例配置。
- `etc/update-subscription.sh`：可选的独立订阅拉取脚本（需手动运行）。

### 2.1 分流策略（`flux.toml`）

`flux.toml` 包含五张扁平表，完整默认模板如下（支持未知键严格校验，保存后自动热重载）：

```toml
[apps]
# whitelist：仅代理列表中的应用；blacklist：除列表外全部代理
# 裸包名匹配全部活跃用户；"用户ID:包名" 仅匹配指定用户（如 "10:com.example.app"）
# 支持 "@文件名" 引用 config/ 下的同名文本文件（每行一项，"#" 开头为注释）
mode = "blacklist"
list = [
  # 公共 Wi-Fi 登录页卡住时，可取消以下两行注释：
  # "com.google.android.captiveportallogin",
  # "com.android.captiveportallogin",
]

[cidr]
# blacklist：列表内网段直连；whitelist：仅代理列表内网段
# 须使用规范 CIDR，支持 "@文件名"
# 若使用 CGNAT 或 Tailscale 且希望直连，可追加 "100.64.0.0/10"
mode = "blacklist"
list = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]

[ssid]
# 精确匹配 Wi-Fi 名称，支持 "@文件名"；非 Wi-Fi 时忽略
# blacklist：连入列表中的 Wi-Fi 时暂停
# whitelist：连入 Wi-Fi 时仅在列表中的 SSID 运行（蜂窝网络保持启用；空列表停用 [ssid] 监听而非暂停）
mode = "blacklist"
list = []

[network]
# 按当前默认网络类型开关（设为 false 时该网络直连而非断网；省略则均为 true）
wifi = true
cellular = true

[log]
# 可选：off | error | warn | info | debug（单文件 4 MiB 自动轮转，保留 1 份）
level = "info"
```

使用要点：

- **多用户与 SDK Sandbox**：自动覆盖主用户、工作资料、私密空间与双开（可用 `pm list users` 查看 `userId`），并对第三方应用（`app_id` `10000..=19999`）同步镜像 Android 13+ SDK Sandbox UID（`app_id + 10000`，即 `20000..=29999`；应用计数仍按去重 `app_id` 展示）。隔离进程（`99000..=99999`）与应用 Zygote（`90000..=98999`）无联网权限，保持排除。黑名单中出现未安装的包名只会发出告警（若标准认证门户两个包中已装其一，缺席兄弟包静默免警）；白名单中仅当非空列表未匹配到任何已安装应用时才报错。
- **公司 VPN 共存**：出厂 `[apps]` 为空黑名单（全选第三方应用）。若需同时使用公司 VPN 等系统专网，请将 VPN 应用包名加入 `[apps]` 黑名单，否则其外层隧道套接字会被 Flux 接管。
- **局域网与 DNS**：默认四段私有地址让选中应用可直接访问局域网（投屏、打印机、路由器后台），也允许局域网设备回连；删除它们后，局域网流量会交给 `sing-box.json` 处理。无论 `[cidr]` 如何设置，选中应用的明文 DNS 查询（端口 53）都会交给 `sing-box`（详细边界见第 5 节）。
- **SSID 语法限制**：`[ssid]` 仅做精确字节匹配；不支持以 `@` 开头的名称（行内或 `@file` 中均保留为文件引用），`@file` 内也不支持以 `#` 开头或带首尾空白的名称。
- **配置文件缺失与失效语义**：删除 `flux.toml` 会被视为配置错误，不会扩大接管范围。策略武装后，**被选中的应用要么经代理出网，要么离线**，绝不因故障静默回落直连。
- **网络类型**：`[network]` 仅支持 `wifi` 与 `cellular`；设为 `false` 会令对应网络保持直连而非断网。

### 2.2 代理引擎（`sing-box.json`）

Flux-rs 不改写你的 `sing-box.json`，也不在磁盘保存含节点密钥的生成文件。启动时会在内存中自动注入双栈透明代理入站（`flux-in-v4`、`flux-in-v6`）和默认缓存路径，因此你的配置只需满足：

- 合法的 `sing-box` JSONC 对象；
- 不声明 `inbounds`（也不使用保留标签 `flux-in-v4` / `flux-in-v6`）；
- 包含非空的 `outbounds`；
- 建议在 `route.rules` 中包含 `sniff` 与 `hijack-dns` 规则以接管端口 53 查询；若启用 FakeIP，网段须避开保留地址及直连私网段（例如 IPv6 使用 `2001:db8:f::/48` 而非 `fc00::/7`，否则 `fluxd check` 会因重叠拒绝；`[cidr]` 为 `whitelist` 时需将 FakeIP 网段纳入列表）。

常见准备方式：

**方式一：从示例复制编辑（推荐）**

因首次安装后开关默认已开启，请先复制到临时文件名 `.draft`，替换示例占位节点（`192.0.2.1:1080`）后再原子重命名，避免尚未填写真实节点即触发激活：

```sh
cp /data/adb/modules/flux-rs/etc/sing-box.example.json /data/adb/flux-rs/config/sing-box.json.draft
chmod 600 /data/adb/flux-rs/config/sing-box.json.draft
# 编辑 sing-box.json.draft，将 EXAMPLE-NODE 替换为真实节点，然后：
mv /data/adb/flux-rs/config/sing-box.json.draft /data/adb/flux-rs/config/sing-box.json
```

也可直接粘贴由 `sub-store` 等工具导出的 `sing-box` 配置并删除 `inbounds`。

**方式二：手动运行可选订阅脚本**

如果订阅源直接提供 `sing-box` JSON，可在终端（需 `curl`，可选 `jq`；原生 Android 不自带 `curl`，可借助 Termux 等环境）通过 `SUB_URL` 手动执行（避免订阅链接留在位置参数中）：

```sh
SUB_URL="https://provider.example.invalid/sing-box.json" sh /data/adb/modules/flux-rs/etc/update-subscription.sh
```

脚本会限制单次下载不超过 8 MiB，存在 `jq` 时自动移除顶层 `inbounds`，通过 `sing-box check` 校验后备份旧文件为 `sing-box.json.bak` 并原子替换（传入 `--reload` 可主动触发重载）。

## 3. 启停与状态查看

### 开关

直接使用 Magisk、KernelSU 或 APatch 自带的模块开关启停，保存配置与切换开关均即时生效，无需重启。命令行 `fluxd enable` / `fluxd disable` 操作的是同一个开关。

### 管理器状态行

管理器中的模块描述会实时显示当前状态，格式为：

```text
Seamlessly redirect your network Flux.
🥰 [RUNNING] proxied · blacklist (all apps)
```

常见状态说明：

| 状态 | 含义 |
| --- | --- |
| `🥰 [RUNNING] proxied · ...` | 代理已就绪并接管选中应用（仅表示本地路径就绪，不代表远端节点一定连通） |
| `🥱 [IDLE] direct · ...` | 未放置 `sing-box.json` 或尚未接管任何应用，当前保持直连 |
| `🥱 [IDLE] held · no active uplink` | 当前无可用上行网络（如飞行模式），选中应用保持隔离 |
| `😴 [PAUSED] direct · ...` | 被 `[ssid]` 或 `[network]` 规则暂停，当前保持直连 |
| `😴 [DISABLED] direct · module disabled` | 模块开关已关闭 |
| `😴 [STOPPED] direct · daemon stopped` | 守护进程已手动停止 |
| `🤯 [ERROR] held · ... (apps offline)` | 发生异常，选中应用处于隔离状态；按提示修复配置或关闭开关即可 |
| `🤯 [ERROR] direct · ...` | 未武装（冷启动）时发生能力或配置错误，当前保持直连；按提示修复即可 |

热更新被拒绝时，旧配置会继续运行，并在状态行末尾附带 `reload failed: <原因>`；存在非致命提示时会附带 `N warning(s)`。

### 常用命令

以下命令需在 root 终端执行：

```sh
FLUXD=/data/adb/modules/flux-rs/bin/fluxd
```

| 命令 | 说明 |
| --- | --- |
| `$FLUXD status` | 查看详细状态（`traffic`、当前上行网络、计数与最近错误）；加 `--json` 输出 JSON |
| `$FLUXD check` | 只读校验配置与设备能力（不联网） |
| `$FLUXD check --dump` | 在 `stdout` 输出注入入站后的完整生效 JSON（含节点凭据，不落盘） |
| `$FLUXD reload` | 手动重载配置（通常保存文件后会自动触发） |
| `$FLUXD enable` / `disable` | 打开或关闭模块开关 |
| `$FLUXD stop` | 停止守护进程并清理模块规则 |
| `$FLUXD bugreport` | 生成默认脱敏的诊断 ZIP（不含原始配置；加 `--with-logcat` 附带系统日志） |
| `$FLUXD ui-url` / `open-ui` | 输出或通过外部浏览器打开 Clash 面板地址 |

## 4. 控制面板（Clash UI）

如需使用图形化控制面板，在 `sing-box.json` 的 `experimental` 中启用 `clash_api` 与 `external_ui`（建议监听回环地址 `127.0.0.1` 并设置非空 `secret`）。

在管理器中点击模块的 WebUI 入口（KernelSU / APatch 支持；Magisk 无内置 WebUI），会打开只读状态页；引擎运行且配置了面板时，点击 `Open Clash UI` 即可在外部浏览器中打开控制面板。为避免密钥进入 `logcat`、HTTP 请求行或浏览器历史，`fluxd open-ui` 与 `ui-url` 仅输出 `#/setup?hostname=...&port=...`（**不包含 `secret`**），首次打开面板时按提示填入一次即可。

## 5. 校园网、认证门户与 DNS

需要网页登录的公共 Wi-Fi（校园网、酒店、机场）在认证完成前无法连通代理。遇到登录页打不开时，可选以下任一做法：

- **临时关闭开关**：登录完成后再打开，最适合一次性网络。
- **放行认证应用**：取消 `flux.toml` 中 `captiveportallogin` 两行注释（或补充你的 ROM 所用认证应用包名）。
- **按 Wi-Fi 暂停**：将该 Wi-Fi 名称加入 `flux.toml` 的 `[ssid]` 黑名单。

### DNS 边界（不接管 / 需留意）

- **系统私人 DNS（DoT / DoH）**：归属系统解析服务 `AID_DNS`（`1051`），Flux 不接管也不篡改系统设置；Android 默认的「自动」模式会触发 `status`/`check` 提示（`1 warning`）。
- **OEM / 网络 `enforce_dns_uid`**：若系统或网络强制将明文解析归属 `AID_DNS`，查询会绕过 Flux 而数据流仍走代理（无法逐包检测）。
- **mDNS 组播**：`224.0.0.251:5353` 与 `[ff02::fb]:5353` 落在保留组播段，保持直连。
- **链路本地与回环解析器**：如 `fe80::1%wlan0` 与 `127.0.0.53` 属保留前缀，保持直连（私网解析器如 `192.168.1.1:53` **会**进入 `sing-box`）。
- **仅限本地解析的主机名**：路由器、NAS、校园内网等名称会进入 `sing-box` DNS，需在 `dns.rules` 中显式转发给本地解析器。

若在校园网遇到复杂 DNS 或规则集问题，请参阅 [校园网排查与配置适配](network-policy.md)；其余非目标与设计文档见 [文档导航](../README.md)。

## 6. 升级与故障恢复

### 升级

在管理器中直接刷入新版本 ZIP 即可。安装器会保留原有的开关状态、`flux.toml` 与 `sing-box.json`，按提示重启一次完成升级。

### 故障恢复

若选中应用无法联网，先查看管理器中的状态行提示。三种恢复方式从轻到重，均无需电脑：

1. **关闭模块开关**：当场移除全部规则与路由、停止引擎并重置旧连接，所有应用立即恢复直连（等价于 `fluxd disable`）。
2. **卸载模块**：移除启动器、停止服务并删除 `/data/adb/flux-rs/`，随后按管理器提示重启。
3. **管理器安全模式 / 禁用全部模块**：兜底恢复方式。

若守护进程与监督进程同时被强杀，可在 root 终端运行 `fluxd disable` 或 `fluxd stop` 直接清理残留规则，或重启手机。
