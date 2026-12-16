**简体中文** | [English](README.en.md)

# Flux-rs

Seamlessly redirect your network Flux.

Flux-rs 是一个面向已 root Android 的透明分应用代理模块。它在 Linux 内核里完成分流：选中的应用与明文 DNS 经策略路由交给内置的 [sing-box](https://github.com/SagerNet/sing-box)，未选中的应用与直连流量直接走回 Android 原生网络，系统 VPN 槽位保持空闲。

规则生效后，选中的应用始终按你的配置转发；引擎重启或进程异常退出时，流量由内核路由自动隔离，待恢复后继续；关闭开关，全部规则当场撤回。

## 功能

- **分应用代理**：支持白名单与黑名单，自动覆盖主用户、工作资料、私密空间与双开等活跃用户（含 Android 13+ SDK Sandbox 镜像 UID），并接管选中应用的明文 DNS 查询（端口 53）。
- **真直连与 VPN 共存**：未选中的应用、指定网段和默认局域网段直接走原生网络，可与公司 VPN 等系统专网并行使用（出厂为空黑名单，若同时使用公司 VPN 请将 VPN 应用加入排除列表）。
- **故障隔离**：策略生效后，引擎重启、配置出错或守护进程退出期间，选中应用保持隔离，并在管理器模块描述中实时显示当前状态。
- **两份清晰配置**：`flux.toml` 控制应用、网段、Wi-Fi 名称与网络类型（Wi-Fi / 蜂窝）；`sing-box.json` 直接放你自己的 `sing-box` 路由与节点配置，可配合外部订阅工具或模块附带的 `update-subscription.sh` 使用。
- **管理器原生集成**：使用 Magisk、KernelSU 或 APatch 自带的模块开关启停；在支持 WebUI 的管理器（KernelSU / APatch；Magisk 无内置 WebUI）提供只读状态页，启用 `clash_api` 时可在外部浏览器打开控制面板。

## 原理

- **内核路由分流**：分流在路由查找阶段完成，由内核路由表直接匹配目标网段（`[cidr]` 规则经 ORTC 压缩后写入），已建立的连接零逐包开销；选中流量经 `sk_lookup` eBPF 导向 `sing-box` 透明监听，保留原始地址与端口。
- **内核级隔离与清理**：捕获路由绑定在随守护进程 `fluxd` 存活的虚拟设备 `flux0` 上，下方铺设 `unreachable` 路由。即便进程被强杀，内核也会立刻回收 `flux0` 并把选中应用落入隔离，未选应用照常联网。所有规则与路由均带专属标记，停用时仅清理自身对象。
- **内存配置与串行重载**：校验与启动时均在内存中为 `sing-box` 注入透明入站并经只读 `memfd` 直传，节点凭据只留在你的原始配置文件中。因 `cache/sing-box.db`（`bbolt`）独占文件锁，重载采用先停旧后启新的单引擎串行切换：路由与地板全程就位，切换瞬间选中流量短暂隔离（`held`），核验新监听就绪后写入 `SOCKMAP`；若新代次提交后 3 秒内异常退出则自动单次回滚至上一有效配置，规则撤回时主动重置旧连接。
- **精简与事件驱动**：守护进程 `fluxd` 使用 Rust 编写，直接调用标准 Linux 内核接口，基于内核事件唤醒；内置的 `sing-box` 基于官方源码按需裁剪、零补丁编译。

## 要求

- Magisk、KernelSU 或 APatch
- `arm64-v8a`（`aarch64`）
- Linux 5.15 及以上

## 使用

1. 从 [Releases](https://github.com/Chth1z/Flux-rs/releases) 下载 `flux-rs-v<version>-arm64.zip`，在管理器中刷入并重启一次（放入配置前保持空闲直连）。
2. 将 `sing-box` 配置（含路由与出站节点，入站由模块自动注入）先写入 `/data/adb/flux-rs/config/sing-box.json.draft`（权限 `0600`），编辑完成并替换示例占位节点后，再原子重命名为 `sing-box.json`（可从 `/data/adb/modules/flux-rs/etc/sing-box.example.json` 复制起步，避免未替换占位节点前即触发激活）。
3. 首次安装后模块开关**默认已开启**，保存 `sing-box.json` 后会自动校验并生效；按需编辑 `/data/adb/flux-rs/config/flux.toml` 即可。

**开关切换与配置保存均即时生效。** 完整配置示例与排查见 [使用指南](docs/guide/how-to.md)；设计哲学、技术合同与开发文档索引见 [文档导航](docs/README.md)。

## 许可证

Flux-rs 采用 [GPL-3.0-only](LICENSE) 许可协议。内置的 `sing-box` 基于官方 `GPL-3.0-or-later` 源码零补丁裁剪编译，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
