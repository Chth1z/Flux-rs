# Flux-rs 引擎与打包规范

> **规范性合同** · 状态：**已实现** · 本文使用 **必须 / 禁止 / 应 / 不应 / 可**（对应 RFC 2119 / BCP 14 `MUST / MUST NOT / SHOULD / SHOULD NOT / MAY`）与 **已实现 / 已验证 / 拟 / 待验证**；平台事实按 **Verified / Measured / Inferred** 标注。
> 配套规范：[`contract.md`](contract.md) · [`dataplane.md`](dataplane.md) · **engine.md** · [`control.md`](control.md) · [`interaction.md`](interaction.md) · [`failures.md`](failures.md) · 代码与本文冲突时以本文为准。

## 监听地址与 FakeIP 冲突消解

Flux 为本地 `sing-box` 监听器保留两个文档地址段的主机地址：

- `LISTEN_V4 = 198.51.100.1`（RFC 5737 TEST-NET-2），仅以 `/32` 放行直连。
- `LISTEN_V6 = 2001:db8:0:1::2`（RFC 3849），仅以 `/128` 放行直连。

**禁止**将更宽的 `198.18.0.0/15` 基准测试地址段保留给监听器，以便用户将其分配给 FakeIP。

随包附带的示例配置（`module/sing-box.example.json`）在 IPv4 上使用 `198.18.0.0/15`，在 IPv6 上使用 `2001:db8:f::/48`（避开 `fc00::/7` ULA，使私有局域网流量保持可区分）。

`fluxd check`、每次策略候选与每次引擎候选，都**必须**通过模式感知的 `validate_fakeip_captured` 校验所有声明的 FakeIP `inet4_range` 与 `inet6_range`（全部结构键匹配遵循 Go `strings.EqualFold`，含 ASCII 小写及 `U+017F` `ſ→s`、`U+212A` `K→k`，并校验全部折叠副本以防混合大小写键绕过）：

1. 拒绝任何非字符串或非法 CIDR 格式的 FakeIP 地址段（示例配置严格要求规范 CIDR；运行期 `MaskedRuntime` 接受可掩码规范化的合法 CIDR）。
2. **禁止**与内核保留前缀集相交或相互包含（任何模式下均适用）。
3. `cidr.mode == "blacklist"` 时，**禁止**与展开 `@file` 后的用户直连前缀相交或相互包含；`cidr.mode == "whitelist"` 时，每个 FakeIP 前缀**必须**被聚合后的用户列表完全覆盖（否则 `UncoveredV4`/`UncoveredV6`，避免 FakeIP 流量静默直连）。
4. 存在冲突或未覆盖时，**必须**以 `fakeip_bypass_overlap` 拒绝该候选。
5. 若当前无已提交引擎代次（`current_user` 缺失），同时丢弃候选策略并记录 `policy_error`，防止冷启动在存在 FakeIP 冲突时武装策略。

## 注入入站与监听套接字

每个引擎代次由 `fluxd` 注入恰好两个入站，标签取自 `RESERVED_TAGS = ["flux-in-v4", "flux-in-v6"]`，分别绑定 `198.51.100.1` 与 `2001:db8:0:1::2`，产生四个内核套接字（每个地址族各含 TCP 与 UDP）：

| 键 | `flux-in-v4` | `flux-in-v6` | 说明 |
| --- | --- | --- | --- |
| `type` | `"tproxy"` | `"tproxy"` | 固定入站类型 |
| `tag` | `"flux-in-v4"` | `"flux-in-v6"` | 位于 `RESERVED_TAGS` 保留集 |
| `listen` | `"198.51.100.1"` | `"2001:db8:0:1::2"` | 文档地址段主机地址 |
| `listen_port` | `61000..=65535` 随机端口 | 另一互异随机端口 | 每代通过 `getrandom()` 抽取 |

两个注入入站对象均**禁止**包含上述四键之外的任何键。尤其**禁止**注入以下键：

- `sniff`、`sniff_override_destination`、`sniff_timeout`
- `domain_strategy`、`udp_disable_domain_unmapping`
- `bind_interface`、`routing_mark`、`reuse_addr`

端口号高于 Android 默认 `ip_local_port_range`（`32768..60999`，Verified）；端口不是凭据，且在该代次生命周期内保持不变。

每个监听套接字的引擎侧要求（与下方 `listeners.rs` 运行期核验范围区分）：

1. 在 `bind()` 之前启用 `IP_TRANSPARENT`（IPv4）或 `IPV6_TRANSPARENT`（IPv6），使引擎可在 `CAP_NET_RAW` 下绑定非本地文档地址（生产构建由 `listeners.rs` 核验）。
2. TCP 套接字处于监听态（`SO_ACCEPTCONN == 1`，由 `listeners.rs` 核验）；UDP 套接字为已绑定且未连接状态（RCU 释放，兼容 `bpf_sk_assign` 与 `SOCKMAP`，Verified）。
3. 地址族、类型、传输层协议及 `getsockname(2)` 地址端口与目标槽位一致（由 `listeners.rs` 核验），且 UDP 监听器由 `sing-box` 启用 `IP_RECVORIGDSTADDR` 或 `IPV6_RECVORIGDSTADDR`。
4. **禁止**在注入入站中设置 `bind_interface`（`SO_BINDTODEVICE` 会迫使回包离开 `lo`，Verified）或 `routing_mark`（`SO_MARK` 会经 `ireq->ir_mark` 被已接受的 TCP 子套接字继承，Verified）。`listeners.rs` 运行期不重复查询 `RECVORIGDSTADDR`/`getpeername`/`SO_BINDTODEVICE`/`SO_MARK`（以零补丁官方 `sing-box` 合同与 `sk_lookup` 身份校验为准）；`sk_lookup` 既不要求也不受限于 `SO_REUSEPORT`。

## 用户引擎配置边界

用户引擎配置位于 `/data/adb/flux-rs/config/sing-box.json`，归用户所有：`fluxd` **禁止**改写该文件，安装流程**禁止**预置该文件。

`fluxd` 使用 JSONC 读取器解析该文件：将 `//` 与 `/* ... */` 注释替换为空白并保留行号与字节偏移；拒绝未闭合块注释及借助注释拼接词法单元（例如 `1/* */2`）。文件大小**禁止**超过 `MAX_ENGINE_CONFIG_BYTES`（`8 MiB`）。

`fluxd` 对所有被检结构键（`inbounds`、`outbounds`、`tag`、`dns`、`fakeip`、`enabled`、`inet4_range`、`inet6_range`、`type`、`route`、`rules`、`action`、`ip_is_private`、`rule_set`、`experimental`、`cache_file`、`path`、`tls`、`insecure`）按 Go `strings.EqualFold`（ASCII 小写 + `U+017F` `ſ→s` + `U+212A` `K→k`，末键胜出）匹配并校验全部折叠副本（`headers.User-Agent` 等用户映射键保持原样）。候选配置**必须**满足以下条件：

- 顶层 JSON 值为对象。
- `inbounds` 缺失或为空数组 `[]`。
- `outbounds` 为非空数组（否则以 `EmptyOutbounds` 失败）。
- 全文不存在与 `RESERVED_TAGS` 任一项同名的标签。

`fluxd` **禁止**覆盖用户的 `dns`、`outbounds`、`route`、`log` 或 `experimental` 区块。唯一允许的自动补全规则为：当 `experimental.cache_file.enabled` 为 `true` 且 `experimental.cache_file.path` 缺失或为空时，注入绝对路径 `<state-root>/cache/sing-box.db`。

下列情形仅输出非阻塞警告，**禁止**因此拒绝候选：

- `route.rules` 中缺少 `hijack-dns` 动作规则来处理被捕获的 53 端口流量。
- `flux.toml` 省略了部分 `PRIVATE_PREFIXES` 且无路由规则匹配 `ip_is_private`（`private_follows_final`）。
- 用户出站设置了 `routing_mark` 或 `bind_interface`。
- 存在一个或多个启用不安全 TLS 的出站（通过 `count_insecure_tls_outbounds` 报告）。

## 密封 memfd 交付与候选切换

`fluxd` 为每次引擎启动分配严格单调递增的 `generation` 编号，同一次开机内**禁止**复用。生效后的完整 JSON **禁止**落盘（包括 CLI `fluxd check`，统一经 `run_check_bytes` 通过密封 `memfd` 传入，即使 `run/` 缺失或只读亦可校验）。

交付生效配置时，`fluxd` **必须**按以下顺序执行：

1. 在内存中拼装生效 JSON 字节序列。
2. 调用 `memfd_create("flux-singbox-cfg", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL)`（`MFD_NOEXEC_SEAL = 0x0008`，Linux 6.3+ 启用 `vm.memfd_noexec = 2` 时必需，Verified）；仅当返回 `EINVAL`（6.3 之前内核）时回退为 `MFD_CLOEXEC | MFD_ALLOW_SEALING`。
3. 写完整个字节切片（遇 `EINTR` 重试，零字节写入直接失败），再以 `lseek(fd, 0, SEEK_SET)` 回到起始偏移。
4. 通过 `fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)` 永久密封。
5. 在子进程中将该描述符复制到 fd `3`，并以 `-c /proc/self/fd/3` 启动 `sing-box`。

若候选配置的生效 JSON（忽略每代随机分配的端口）与当前运行代次的快照字节相等，`fluxd` 跳过重启。否则，候选切换**必须**遵循以下步骤：

1. **预检：** 在与 `run` 相同的工作目录（状态根目录）中运行 `sing-box check -c /proc/self/fd/3`，超时为 `CHECK_DEADLINE = 15 s`。失败时仅丢弃候选，保持当前活动代次不变。
2. **保留快照：** 在内存中保留当前活动代次快照。整个切换期间，内核策略、规则、路由与 BPF 锚点保持生效。
3. **停止旧子进程：** 因 `cache/sing-box.db`（`bbolt`）持有独占文件锁，任意时刻最多可存在一个 `sing-box run` 进程；`fluxd` **禁止**使用 `SIGHUP` 或并行运行双引擎。发送 `SIGTERM` 并最多等待 `TERMINATE_GRACE = 3 s`；随后发送 `SIGKILL` 并经 `pidfd` 最多等待 `ENGINE_KILL_WAIT = 2 s` 确认退出（总停止窗口上限 `5 s`）。若确认超时，保持 `EngineState::Stopping`（`StopStage::Overdue`，`has_child() == false`），**禁止**将已发送 `SIGKILL` 的子进程恢复为 `Running`。
4. **启动候选：** 使用新的密封 `memfd` 启动 `sing-box run -c /proc/self/fd/3`。在旧子进程停止与新监听器注册完成之间，选中应用的新建流量短暂保持隔离（`held`），**禁止**放行直连。
5. **提交点：** 就绪验证通过后，将四个已验证监听套接字写入 `SOCKMAP`。
6. **回滚（含提交后 `PostStart` 单次回滚）：** 若候选启动、就绪或 `SOCKMAP` 注册失败，停止候选并从内存中保留的上一代快照重启旧代次。此外，当候选替换了不同的已提交 `Some(U1)` 且在 `committed_at` 后 `3 s` 内以非 `SIGKILL`/`SIGTERM` 方式异常退出（例如 `clash_api` 端口冲突或出站 `PostStart` 失败）时，`fluxd` **必须**消费 `previous_user` 执行一次无定时器的单次回滚并保留新代次的错误信息（触发新代次、禁用、停机或 `[ssid]` 暂停时清空，防止循环回滚）。若恢复亦失败，则不运行引擎、保持内核策略生效（`held`），并在 `status` 中记录错误。

## 监听器就绪与流重置

启动期间，`fluxd` 在确认进程身份后扫描 `/proc/<candidate-pid>/fd`，经 `pidfd_getfd(2)` 复制候选描述符，并校验：

- `SO_DOMAIN`、`SO_TYPE`、`SO_PROTOCOL` 与目标槽位一致。
- `getsockname(2)` 返回的地址与端口精确匹配。
- TCP 满足 `SO_ACCEPTCONN == 1`。
- 生产构建下满足 `IP_TRANSPARENT == 1` 或 `IPV6_TRANSPARENT == 1`。

四个套接字全部通过后，`fluxd` 原子写入全部四个 `SOCKMAP` 槽位，并立即关闭复制出的描述符，使 `sing-box` 保持唯一所有者；一旦子进程关闭套接字或退出，内核即可立即从 `SOCKMAP` 自动驱逐。

就绪探测使用有界一次性 `timerfd` 退避：

- 初始间隔 `ENGINE_POLL_INTERVAL = 10 ms`，每次未完成加倍（`10, 20, 40, ... ms`），上限 `250 ms`。
- 因 `fork` 在 `execv` 完成前即返回，早期探测可能仍观察到 `/proc/<pid>/exe` 指向 `fluxd`；此时继续重试至截止时间，同时通过 `pidfd` 捕获提前退出。
- 常规启动与重启总截止时间为 `READY_DEADLINE = 5 s`。
- 若配置声明了远程 `route.rule_set`（`has_remote_rule_set`），总截止时间恒为 `COLD_RULE_SET_READY_DEADLINE = 30 s`（不以 `sing-box.db` 文件体积 `> 0` 猜测缓存是否预热，避免 `bbolt` 刚写元数据页即陷入 `5 s` 杀进程死循环；缓存已热时监听一旦绑定仍立即提交）。
- 子进程就绪、退出或超时后，**必须**立即取消就绪定时器；**禁止**将其用作稳态健康探针。

在路由切换前后，`fluxd` 执行一次性 `NETLINK_SOCK_DIAG` 转储，并对活跃客户端 TCP 套接字及已连接 UDP 套接字（`TCP_ESTABLISHED`）发送 `SOCK_DESTROY`（netlink 消息类型 `21`）。流重置**禁止**周期执行，**禁止**调用外部 `ss`，且在诊断转储不完整时**禁止**销毁任何套接字。

## 子进程生命周期与防孤儿

`fluxd` 直接通过 `fork` 与 `execv` 拉起 `sing-box`，**禁止**将其守护进程化。在 `fork` 与 `execv` 之间，子进程**必须**按以下顺序仅执行异步信号安全、零堆分配的操作：

1. 恢复默认信号处置（跳过 `SIGKILL` 与 `SIGSTOP`）并清空阻塞信号掩码。
2. 仅对 `run` 子进程：调用 `setsid()`，并通过原始 `SYS_setgroups(0, NULL)` 清空附加组（`geteuid() == 0` 时**必须**成功）。
3. 调用 `prctl(PR_SET_PDEATHSIG, SIGKILL)`。死亡信号**必须**是 `SIGKILL` 而非 `SIGTERM`，因为引擎不持有内核状态，一旦 `fluxd` 异常退出**必须**立即消亡。
4. 复核 `getppid() == parent_pid` 以关闭 `prctl` 前父进程已退出的竞态窗口；不匹配时以 `_exit(124)` 退出。
5. 将 `/dev/null`、合并后的 stdout/stderr 管道写端及密封配置 `memfd` 全部重定位至严格大于 fd `3` 的编号，`chdir` 进入工作目录，再依次 `dup2` 至 fd `0`（`/dev/null`）、fd `1` 与 `2`（输出管道）、fd `3`（密封 `memfd`）。
6. 调用 `SYS_close_range(4, u32::MAX, CLOSE_RANGE_CLOEXEC)` 将所有 `>= 4` 的描述符标记为 close-on-exec，防止调用方描述符泄漏，同时保留重定位后的管道写端用于 `execv` 失败上报。
7. 调用 `execv`。

父进程**必须**立即关闭子进程侧描述符并调用 `pidfd_open(pid)`；若 `pidfd_open` 失败，立即发送 `SIGKILL` 并回收子进程。

进程身份采用复合键 `(pid, starttime)` 配合 `/proc/<pid>/exe`。解析 `/proc/<pid>/stat` 时**必须**定位**最后一个** `)` 字符再读取状态与 `starttime` 字段，并拒绝 `Z` 与 `X` 状态。子进程合并后的 stdout/stderr 经非阻塞管道读入 `fluxd` 日志，并保留有界尾部供诊断输出。

## 零补丁裁剪引擎构建

Flux 打包未经修改的上游 `SagerNet/sing-box` commit 归档（`archive/<commit>.tar.gz`，解压目录为 `sing-box-<commit>/`），**禁止**对 Go 源码打任何补丁。

归档校验**必须**：

- 在已固定时校验 `source_sha256` 与 `source_size`。
- 拒绝 `..` 路径穿越，要求唯一根目录前缀为 `sing-box-<commit>/`。
- 确认存在 `Makefile`、`go.mod`、`go.sum`、`LICENSE`、`release/DEFAULT_BUILD_TAGS_OTHERS` 与 `release/LDFLAGS`。

Go 编译**必须**启用 `GOTOOLCHAIN=local` 与 `-mod=readonly -trimpath -buildvcs=false`。构建标签采用默认拒绝策略，对照上游 `release/DEFAULT_BUILD_TAGS_OTHERS` 判定：

| 类别 | 标签 | 规则 |
| --- | --- | --- |
| `REQUIRED_TAGS` | `with_quic`, `with_wireguard`, `with_utls`, `with_clash_api` | 上游**必须**存在；缺失为硬构建错误 |
| `CONDITIONAL_TAGS` | `with_gvisor`, `badlinkname`, `tfogo_checklinkname0` | 当且仅当上游存在时启用（`with_gvisor` 用于 1.14.x 用户态 WireGuard `system: false`，1.15.0+ 自动移除） |
| 其余所有标签 | 任何其他上游或自定义标签 | **禁止**启用 |

基础 `-ldflags` **必须**将上游 `release/LDFLAGS` 原文与 `-X 'github.com/sagernet/sing-box/constant.Version=<version>' -s -w -buildid=` 拼接：

| 目标 | 关键构建环境 / 参数 |
| --- | --- |
| Android（`bin/sing-box`） | `CGO_ENABLED=1`、`GOOS=android`、`GOARCH=arm64`、`GOARM64=v8.0`、`CC=aarch64-linux-android31-clang`（API 31） |
| Android `-extldflags` | `'-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,--pack-dyn-relocs=relr -Wl,--build-id=none'` |
| 宿主机校验二进制 | `CGO_ENABLED=0`，使用完全相同的构建标签集与基础 `-ldflags` |

每次打包构建**必须**通过六道校验门禁：

1. **ELF 与页对齐：** `bin/sing-box` 为 ELF64 `aarch64`（`e_machine == 183`），且每个 `PT_LOAD` 段满足 `0x4000`（16 KiB）页对齐。
2. **版本与标签：** 宿主机 `sing-box version` 输出精确的目标版本与与顺序无关的精确 `Tags:` 集合。
3. **示例与探针校验：** `cargo xtask engine-check` 按下方示例合同校验 `module/sing-box.example.json`，确认生效 JSON 无任何 `"deprecated"`（ASCII 大小写不敏感）诊断；当启用 `with_wireguard` 时同时校验合成的 `system: false` WireGuard 探针。
4. **双构建可复现：** 使用两个干净的 `GOCACHE` 与 Cargo 目标目录（同时重编 `fluxd` 与 Android `sing-box`，共享 `GOMODCACHE` 与同一份已解析源码归档）产出的 ZIP **必须**逐字节一致。
5. **构建元数据：** `build-info.toml` **必须**记录 `zero_patch = true`、`build_tags`、`upstream_default_tags`、`upstream_ldflags`、`android_extldflags`、`go_version`、`android_api = 31`、版本与 commit、`source_sha256`、`source_size`、二进制摘要、段对齐、`max_page_size`、`version_output` 及工具版本。
6. **GPLv3 对应源码：** **必须**在模块 ZIP 同目录输出 `dist/sing-box-v<version>-source.tar.gz`，**禁止**放入 ZIP 内部。

`module/sing-box.example.json` **必须**全部满足：

- 合法 JSONC 顶层对象，无 `inbounds`，无启用的 `experimental.clash_api`。
- 非空 `outbounds` 数组，且包含官方 `direct` 出站。
- 每个出站组（如 `selector`、`urltest`）具有非空 `outbounds` 字符串数组，且所有成员均指向已声明的出站标签。
- `route.rules` 为数组，首条为 `sniff` 动作规则，且包含 `hijack-dns` 动作规则。
- `route.rule_set` 为数组，其远程 URL 直接指向官方上游来源。
- 若存在 FakeIP 地址段，**必须**为规范 CIDR 字符串，且不与任何保留前缀或默认直连前缀重叠。

## 模块归档白名单与薄脚本

模块 ZIP **必须**严格按单一白名单真源（`xtask/package-allowlist.txt`）规定的以下顺序与 UNIX 权限仅包含 16 个条目：

| # | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| 1 | `module.prop` | `0644` | 打包时生成；**禁止**存在于 Git 仓库中 |
| 2 | `skip_mount` | `0644` | 空标记文件；无 `system/` 覆盖 |
| 3 | `customize.sh` | `0755` | 安装期解包与调用封装 |
| 4 | `service.sh` | `0755` | 统一 late-start 启动入口 |
| 5 | `uninstall.sh` | `0755` | 模块卸载清理脚本 |
| 6 | `webroot/index.html` | `0644` | `module/webroot/` 下唯一常规文件 |
| 7 | `bin/fluxd` | `0755` | 裁剪后的 `aarch64` 守护进程 |
| 8 | `bin/sing-box` | `0755` | 零补丁裁剪 `aarch64` 引擎二进制 |
| 9 | `etc/default-flux.toml` | `0644` | 临时安装种子；**禁止**残留在 `$MODPATH/etc/` |
| 10 | `etc/sing-box.example.json` | `0644` | 参考引擎配置 |
| 11 | `etc/update-subscription.sh` | `0644` | 可选独立脚本（用户手动运行） |
| 12 | `build-info.toml` | `0644` | 可复现构建证据 |
| 13 | `LICENSE` | `0644` | Flux-rs 许可证 |
| 14 | `THIRD_PARTY_NOTICES.md` | `0644` | 第三方声明 |
| 15 | `licenses/sing-box-LICENSE` | `0644` | 上游 `sing-box` 许可证 |
| 16 | `licenses/DEPENDENCIES.md` | `0644` | 生成的 Rust 依赖清单 |

**禁止**包含 `action.sh`、`post-fs-data.sh`、`boot-completed.sh`、recovery `META-INF`、多文件 WebUI 资源、APK、SEPolicy 文件、多 ABI 目录、逐文件哈希清单、`.o`/`.ko` 目标文件或源码归档。

确定性 ZIP 约束：文本条目使用 LF 换行；时间戳取 `SOURCE_DATE_EPOCH`（默认 `0`）；压缩采用纯 Rust `miniz_oxide` DEFLATE 6 级（若未严格更小则回退 `STORE`）。

### Root 管理器识别与兼容性

所有 Shell 脚本**必须**为兼容 Standalone Mode `ash` 的 POSIX `sh`，以 `MODDIR=${0%/*}` 计算目录，**禁止**硬编码 BusyBox 路径。管理器识别**必须**使用正向环境变量，**禁止**依据 `MAGISK_VER_CODE` 分支（KernelSU 与 APatch 为兼容性会伪报该值，Verified）：

| 管理器 | 识别标记 | 记录模式 | `service.sh` | 内置 WebUI |
| --- | --- | --- | --- | --- |
| KernelSU | `$KSU = "true"` | `KSU_RUNTIME_MODE`（`built-in` / `lkm` / `late-load`） | 支持（`late-load` 跳过 `post-fs-data.sh`，Verified） | 有 |
| APatch | `$APATCH = "true"` | `n/a` | 支持 | 有 |
| Magisk | 默认回退 | `n/a` | 支持（无 `boot-completed.sh`，Verified） | 无（需外部启动器） |

### 脚本与安装器合同

**`customize.sh`：**

- 设置 `SKIPUNZIP=1` 与 `SKIPMOUNT=true`；先解压并校验 `module.prop`，非 `ARCH = "arm64"` 立即中止。
- 一次批量解压其余载荷并逐项校验非空（`skip_mount` 校验存在）；设置 `bin/*`、`service.sh` 与 `uninstall.sh` 为 `0755`。
- 仅将 `etc/default-flux.toml` 解压到临时目录 `$MODPATH/.install-defaults`，调用 `fluxd install --root ... --defaults ...`，随后删除 `.install-defaults`。
- 若既有模块目录存在 `disable`（含悬空符号链接），一律保留（即使 `flux.toml` 被删后的修复安装）；全新安装不创建 `disable`，使 `fluxd` 处于被动 `unconfigured_idle`（见 [`control.md`](control.md)）。
- 原子写入 `/data/adb/service.d/flux-rs.sh`（`0:0 0755`）转发至 `$MODDIR/service.sh`（若存在 `remove` 则静默退出；若 `$MODDIR` 不存在则自我删除）。
- **禁止**在安装期执行任何 BPF 探针。

**`service.sh`：**

- 作为三大管理器唯一共同支持的启动阶段。
- 导出 `FLUX_ROOT_MANAGER`、`FLUX_ROOT_MANAGER_VERSION` 与 `FLUX_ROOT_MANAGER_MODE`。
- 确保 `/data/adb/flux-rs/run` 存在（`0700`）；向 `run/service.log`（`0:0 0600`）**追加**启动头（**禁止**截断，因启用状态下 `service.sh` 与 `service.d/flux-rs.sh` 可能并发触发）。
- 执行 `exec "$MODDIR/bin/fluxd" daemon >>"$LOG" 2>&1`。

**`uninstall.sh`：**

- 删除 `/data/adb/service.d/flux-rs.sh`，执行 `"$MODDIR/bin/fluxd" stop >/dev/null 2>&1 || true`，删除 `/data/adb/flux-rs`，返回 `0`。
- **禁止**直接清空内核规则或路由。

**`fluxd install`：**

- **必须**完全离线运行。
- 创建 `0700` 状态根目录及子目录（不创建 `backups/`）。
- **禁止**停止运行中的监督进程或反应器，亦**禁止**清扫 `RTPROT_FLUX = 202` 残留（保留升级暂存至重启前的 fail-closed 状态，避免引入明文直连窗口及新二进制对旧控制套接字的 `Request::Stop` 耦合）。
- 以 `O_NOFOLLOW` 只读校验既有的 `config/flux.toml`（非法或非常规文件直接失败且不改动任何文件）；仅在 `config/flux.toml` 缺失时，经同目录临时文件（`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`、`0600`）写完并 `fsync` 后通过 `hard_link` 原子发布，随后删除临时文件并 `fsync` 父目录（若遇 `AlreadyExists` 并发创建，则以 `O_NOFOLLOW` 重读并校验既有文件，永不覆盖）；**禁止**预置 `config/sing-box.json`；保留 `disable`、`cache/`、`run/` 与既有用户文件。

## 版本、打包、冻结与发布

根目录 `Cargo.toml` 的 `[workspace.package].version` 是唯一版本真源。`module.prop` 固定生成：

- `id=flux-rs`、`name=Flux-rs`、`author=Flux-rs contributors`
- `updateJson=https://github.com/Chth1z/Flux-rs/releases/latest/download/update.json`
- 经过单调性校验的 `versionCode`，满足 `major.minor.patch-rc.N < major.minor.patch`

开发构建产物文件名包含 Git 修订号（工作区脏时附加 `-dirty`）。

### 构建与发布自动化

自动化入口提供八个 `cargo xtask` 子命令：

| 命令 | 用途 |
| --- | --- |
| `cargo xtask ci` | 运行格式检查、clippy（`-D warnings`）、工作区测试、`doc-check` 与 `cargo deny check` |
| `cargo xtask engine-check` | 构建宿主机 `sing-box`，校验 `module/sing-box.example.json` 与 WireGuard 探针 |
| `cargo xtask doc-check` | 检查相对 Markdown 链接与锚点、`docs/README.md` 覆盖、`docs/spec/` 禁用同义词、重复版本号、`cargo xtask` 引用、workflow SHA 固定及已跟踪文件卫生 |
| `cargo xtask build-device` | 交叉构建 Android `fluxd` 与两套真机测试二进制（`plane`、`daemon_device`），校验三者 16 KiB `PT_LOAD` 对齐并输出至 `FLUX_DEVICE_OUT`（默认 `<target_dir>/xtask/device`） |
| `cargo xtask package` | 构建并组装确定性 16 条目模块 ZIP 与 `build-info.toml` |
| `cargo xtask verify-package` | 执行全部打包门禁，含双干净 `GOCACHE` 可复现构建 |
| `cargo xtask freeze` | 将工具链、Actions 与引擎 commit 快照至 `dist/freeze/manifest.toml` |
| `cargo xtask release` | 对照 `dist/freeze/` 校验发布标签并产出全部正式发布产物 |

### 冻结、发布与校验脚本

- `cargo xtask freeze` 写入 `dist/freeze/manifest.toml`（不写出冗余旁路文件；工作区根目录已提交单一 `/Cargo.lock` 真相源，所有 Cargo 构建、校验与测试均无条件传入 `--locked`）。工作流中所有 `uses:` **必须**固定为 40 位 commit SHA。
- `cargo xtask release` 要求 `<TAG> == v<version>`，加载 `dist/freeze/manifest.toml`，校验 `source_commit` 为 40 位小写 SHA-1、是 `HEAD` 的祖先且 `HEAD` 相对它仅改动 `dist/freeze/`（避免把自身清单纳入哈希的不可能不动点），校验 `[toolchain].rustc_verbose`（忽略 `host:` 行以支持跨宿主一致对比）、`[toolchain].go_version`、`[ndk].revision`、`[clang].android_version` 及工作流 pin 与 `[actions]` 一致，要求工作区干净，并基于冻结源码与仓库根 `/Cargo.lock`（`--locked`）执行双构建 `verify-package`。
- 发布产物包括 `dist/flux-rs-v<version>-arm64.zip`、`dist/sing-box-v<version>-source.tar.gz`、`dist/update.json` 与 `dist/SHA256SUMS`（覆盖 ZIP、源码归档与 `update.json`）。
- 发布工作流直接解析 `dist/freeze/manifest.toml` 中的 `ndk_revision`、`go_version` 与 `[toolchain].rustc_verbose` 的 `release:` 版本号（校验非空单行安全字符），以 `use_freeze: true`（设置 `FLUX_USE_FREEZE=1`，使 `engine-check` 从 `dist/freeze/` 而非上游 `/releases/latest` 解析）、`skip_package: true`（跳过重复的 `verify-package`，由 `publish` 独立执行冻结双构建）、`ndk_revision`、`go_version` 与 `rust_version`（经 `RUSTUP_TOOLCHAIN` 固定编译器版本）调用校验工作流并在 `publish` 中安装同一冻结 Rust 工具链。仅 `publish` 任务持有 `contents: write`。发布**必须**使用已签名附注标签；含 `-rc.` 的版本以 `--prerelease` 发布。
- `tools/ci/setup-go.sh` 与 `tools/ci/setup-ndk.sh` 负责准备 Go 与 Android NDK（固定版本时优先检查本地 `PATH` 与缓存）。
- `tools/ci/module-lifecycle-test.sh` 验证安装、升级、卸载与 `service.d` 行为；`tools/device/` 存放真机验收脚本与记录结果。
