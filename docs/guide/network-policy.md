# 校园网排查与参考配置适配

本文回答两个问题：开启 Flux 后校园网不可用时，怎样区分问题所在；怎样把外部配置的思路用于自己的 `sing-box.json`。它是操作指南，机制边界以 [`contract.md`](../spec/contract.md)、[`engine.md`](../spec/engine.md) 与 [`control.md`](../spec/control.md) 为准。

## 先区分已知事实与待验证原因

当前已知的现象是：**关闭 Flux 可以联网，开启 Flux 不能联网。** 目前没有校园网测试环境。这个现象将范围缩小到启用后经过的路径，但不足以判断是接管、DNS、认证还是节点协议。

`Active` 表示本地接管路径和引擎监听已就绪，不表示远端节点或互联网已经可达。

| 当时的证据 | 下一步看什么 | 能回答什么 |
|---|---|---|
| `Inactive`，`traffic: held`，带 `steer_*`、`anchor*`、`rule_*`、`route_*` 或 `listener_*` 错误 | `fluxd status` 的具体错误 | 接管/监听没有建立，选中的应用被留住；不先猜 DNS |
| `Inactive`，`traffic: held`，带 `engine_config_*` 或 `engine_check_failed` | `config/sing-box.json` 语法、是否声明了 `inbounds`、`outbounds` 是否为空、引擎检查错误 | 配置文件本身是否有效，是否缺少远端 rule-set 依赖 |
| `Active`，`status` 的 `uplink` 行是校园 Wi-Fi 且没有 `not proxied`，应用仍失败 | 引擎当时的 DNS、拨号、规则集下载错误与所选 outbound | 本地路径之后是哪一步失败 |
| 只在未认证时失败 | 认证应用是否被选中、认证目标是否依赖校园 DNS/原网络绑定 | 认证流量是否需要保留原始路径 |
| 认证后只有部分节点失败 | 同一应用、同一目标、同一校园网络上不同节点的结果 | 是否与 UDP/QUIC 或特定服务器有关；一次切换成功仍不是协议限制的证明 |

Hysteria2 使用 QUIC/UDP；校园网限制 UDP 是一个需要现场比较的假设。添加更多 DNS 备用地址不能证明或解决这类协议限制，也不能仅凭“换 TCP 能通”就归因于所有校园网都封 UDP。

现场恢复条件具备后，保留同一时段的 `fluxd status` 和 `fluxd bugreport`。诊断包默认脱敏；不需要提供完整节点 URI。将 Flux 开/关、是否已认证、所选节点和成功/失败的目标对应起来，再做一次只改变一个变量的比较。

## 认证流量由谁处理

认证页面有时绑定到正在认证的 Wi-Fi 网络。sing-box 的 DIRECT 出站会新建 root 进程的连接，不能继承原应用的 Android Network 身份。

**需要认证的网络（校园网、酒店、机场的登录页）在认证之前，代理本身是不通的。** 出厂 `flux.toml` 默认 `list = []`，并在 `[apps]` 注释中预先写好了 Android 的两个认证门户包（`com.google.android.captiveportallogin` 与 `com.android.captiveportallogin`，已在 SM-S9180 实测确认其 UID 落入 `[10000, 19999]`）及死锁说明；取消这两行注释后，系统自带认证门户的 DNS 和连接就会走原路并保留对目标 Wi-Fi 的网络绑定。若个别厂商 ROM 使用了其它包名弹出登录页，或者需要通过浏览器手动打开校园网认证页，可用三种做法（按改动从小到大）：

- **认证时把开关关掉，认证完再打开。** 一次性的网络用这个最省事。
- **把该 ROM 实际负责认证的应用补充进 `[apps]` 黑名单**：未安装的包名只会给出 `app_not_installed:<包名>` 警告，不会影响启动。
- **在这个 Wi-Fi 上整体不启用 Flux**：使用已有的 `[ssid]` 黑名单。这是你选择的长期策略，不是自动认证修复。

需要让一个已知目的地址保持原始路径：使用 `[cidr]` 的直连名单。出厂名单里已经有四个私有地址段，校园网的认证网关和内网服务通常落在其中，它们的连接走原路；链路本地和本机地址永不捕获。注意名单只管连接，不管 DNS 查询（见下一节）。

这些方式不要求增加“校园网模式”或第二个开关。不要在没有现场依据时把整个校园网、系统 UID 或所有 UDP 自动旁路。

## DNS 应在正确的层处理

**不要把 `type: local` 等同于 Android 系统 DNS。** 本次核对的 1.13.19 与 1.14.1 普通 bare CLI 路径读取 `/etc/resolv.conf`；它没有图形客户端提供的 Android DNS bridge，也不从 Android 当前网络的 LinkProperties 取得服务器。具体源码范围见研究记录末尾的 1.14.1 补充。

**选中应用的 DNS 查询总是进代理，不管解析器在哪。** 很多校园网和家用路由器下发的 DNS 服务器是 `10.x`、`192.168.x` 这样的地址。更早的版本里私有地址永不捕获，发往它们的查询因此直连到校园解析器（2026-10-02 在一个解析器位于私网地址的家用 Wi-Fi 上实测如此：选中应用解析到的是真实地址而不是 fakeip）。现在不是了：选中应用发往 53 端口的查询按端口选中，不看目的地址，也不看 `[cidr]` 名单（见 [`contract.md`](../spec/contract.md) 与 [`dataplane.md`](../spec/dataplane.md)），由 `sing-box.json` 里的 `hijack-dns` 交给 sing-box 的 DNS 模块，fakeip 和域名规则在这类网络上与在蜂窝上表现一致。

这一机制已在 Linux 6.18 网络命名空间与 SM-S9180（5.15.211，2026-12-16，见 [`../decisions.md`](../decisions.md) 与 `tools/device/results/2026-12-16-sm-s9180-b1plus-c17.txt`）实测验证，涵盖纯私网 v4、无 `fe80::` RDNSS 的路由器经 `dnsproxyd` 返回 FakeIP，以及 `fe80::` 链路本地解析器边界。

随之而来的是「开了 Flux 之后解析不到校园域名」现在**会**发生：只有校园解析器认识的名字，代理的 DNS 答不出来，除非你在 `sing-box.json` 里告诉它去问谁（下表第二行）。校园网本身仍未实测。

两种常见意图应分开表达：

| 意图 | 放在哪里 |
|---|---|
| 保持发往已知 DNS 服务器的原始查询目标 | 在现有 `hijack-dns` 前，按目的 IP/端口配置 sing-box DIRECT，查询由引擎原样转发给那台服务器。Flux 的 `[cidr]` 名单管不到 DNS 查询；要保留原应用的网络身份，只能把那个应用排除在 `[apps]` 之外 |
| 某些校园域名必须问校园 DNS | 在 `dns.servers` 声明已确认可用的服务器，用 `dns.rules` 按查询域名选择它；对后续连接再配置对应路由 |

`route.domain_suffix` 配合 `protocol: dns` 不能代替第二行：DNS sniff 并不会把问题中的域名写入路由层的目标域名字段。也不要猜一个公共 DoH 地址就把它叫作校园 DNS。

认证完成可能只改变网关侧权限和 Android 的 VALIDATED 能力，默认路由不一定变化。Flux 不内置订阅刷新，也不通过持续联网探测来猜认证状态；如需在认证后更新订阅，请手动运行外部工具或 `etc/update-subscription.sh`。

## Clash-Config 可以怎样应用

[Niklaus88/Clash-Config](https://github.com/Niklaus88/Clash-Config) 已经提供 sing-box 配置。研究时的配置声明需要 1.14.0+；当日最新稳定版是 1.14.1，其中 `http_clients` 和 `route.default_http_client` 已可表达。Flux 每次构建解析官方最新稳定版，兼容性由实际引擎和行为断言验证。

**可应用的是 DNS 与路由策略；原有 outbound 菜单保持不变。** 具体取舍如下：

| 内容 | 在 Flux 中如何使用 |
|---|---|
| 新式 DNS server、按域名分流、独立节点域名解析器 | 放在现有 `dns` 与解析设置中；保留你认可的校园/本地解析路径 |
| `http_clients`、规则集下载策略、remote binary rule-set | 使用支持它们的实际引擎；保持下载出口与节点启动依赖清晰 |
| 按服务划分的规则 | 将规则的 outbound 指向你已有的 `PROXY`、`DIRECT` 或地区组；不用搬来另一套菜单 |
| TUN、`auto_route`、`strict_route`、额外 mixed 入站 | 不能整段导入；Flux 的捕获入口由自身生成 |
| Clash YAML 的字段和覆盖配置的 JS | 不能直接放进 sing-box JSON；只借鉴明确的策略意图 |
| STUN 端口阻断、检测网站特判、全局 IPv4-only | 仅在你确实需要且理解影响时采用；不能推导出“所有应用零泄漏”，也不是校园网通用修复 |

适配步骤：

1. 保留自己的 `sing-box.json` 及其 `outbounds`。
2. 选取确实需要的 DNS、rule-set、HTTP client 与路由规则；规则引用改为现有 tag，删去对上游独有菜单的引用。
3. 配置不声明 `inbounds`。FakeIP 地址避开保留地址和你的直连名单；示例配置满足这个要求。出厂的直连名单里有 `fc00::/7`，所以不要直接复制落在它里面的 IPv6 fakeip 范围，`fluxd check` 会拒绝这种重叠。
4. 保存后由 Flux 的候选事务交给实际引擎检查；诊断时运行 `fluxd check`。检查通过只证明配置接受，实际域名解析、规则集下载和校园网络连通还需观察。

远端 rule-set 也是启动依赖。若校园环境无法获取它，可以用 sing-box 原生的本地 rule-set 文件；这不需要 Flux 再维护一套规则下载器或备用状态。

本次只做来源核对和适配设计，没有把上游整份配置写入示例配置。完整上游对照研究原件保留在 Git 历史（`git show 8be517c:docs/history/network-reference-research-2026-09-15.md`）。
