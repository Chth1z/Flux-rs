# 1.0.0-rc.7 交付路径

> 计划层（AUTH-0）。这里只写还没发生的事；已发生的在 `history/review-log.md`，合同在 `spec/`，产品哲学在 [`../philosophy.md`](../philosophy.md)，系统工程原则在 [`../engineering.md`](../engineering.md)（ENG-1–ENG-11）。
>
> **2026-12-15 更新（C17，§0.6.88）：** 经多代理对抗评审与 WSL2 6.18 实测，冻结 **B1+（加固路由准入）** 为唯一技术主干，所有者已拍板 1A–6A 全部决定并完成软件落地（`[capture]` 收口为 `wifi`/`cellular` 两个角色布尔，永久移出热点；合并 `advanced.toml` 入 `flux.toml`；冷启动能力/引导门控直连 + 武装后严格 C15；多用户范围减法；默认排除认证门户包；空地区组修剪或回落 `block`；动态 ELF 页对齐校验；官方 SagerNet `.srs` 规则集）。
>
> **2026-12-16 更新（哲学重立与深度治理路线，§0.6.91–§0.6.92）：** 全部纯软件合同已闭合（含批 E）；在正式 1.0.0 硬件门之前，已完成产品哲学与工程原则分立、全仓文档治理，并规划了四阶段深度结构治理（见 [`implementation.md`](implementation.md) §17.13），待所有者确认哲学与产品边界后执行。

---

## 0 身份

| 项 | 值 |
|---|---|
| 工作区版本 | `1.0.0-rc.7`（`versionCode` 10000007） |
| 产品哲学与工程原则 | [`../philosophy.md`](../philosophy.md)（零术语体验宪章）；[`../engineering.md`](../engineering.md)（ENG-1–ENG-11） |
| 合同 | `spec/blueprint.md` 已按 B1+ / C15 / C16 / C17 就地改写 |
| 立案与演进记录 | §0.6.69（立案）、§0.6.74–§0.6.87（C14–C16）、§0.6.88–§0.6.92（C17、真机、批 E、哲学与工程分立） |
| 正式 1.0.0 门 | 仍在本 RC 与 §17.13 结构治理 **之后**。签署动作另请 GOV-1.2（设备安装 + 对外发布） |

仍禁止：内核模块、netfilter 钩子、TUN、cgroup attach、打补丁的引擎、用户可见 `backend=`、iptables/fwmark、物理口 TC/TCX、`[interfaces]`、`[capture] hotspot` 复活。

---

## 1 已锁定的产品边界（2026-09-19 + 2026-12-15 C17）

- **`[capture]` 是两个角色布尔**（`wifi`、`cellular`），缺席即 `true` / `true`。`hotspot` 与未知键、网卡名、非布尔值一律解析失败并点名（热点因 AOSP IPv6 tether offload 成为永久边界，§1.3）。
- **VPN 不是第三键**：选中的 App 不进系统 VPN，没有开关可给（§3.5）。
- `[ssid]` 保留，与 `[capture]` 正交：它是具名网络的整机暂停。
- **两份用户配置**：`config/flux.toml` 与 `config/template.json`（可选 `[nodes.fetch/refine/groups]`、`[log]` 直接写在 `flux.toml` 内；升级自动迁移并退役旧 `advanced.toml`）。
- **冷启动能力/引导门控 + 武装后严格 C15**：硬件/SELinux 不兼容或零节点未配置态 fail-loud 直连；一旦具备能力且非空候选有效（含带缓存重启），先武装策略与地板再启动 `sing-box`，此后全程持闭至开关关闭、`stop` 或 `[ssid]` 暂停。
- **多用户语义与 2A 默认**：裸包名匹配全部活跃 Android 用户（`/data/user_de/`），`u:pkg` 指向单用户；出厂排除两个认证门户包，黑名单缺包仅警告 `app_not_installed:<pkg>`。
- **空地区组绝不回落 `DIRECT`**：存在节点时从父选择器修剪空地区组，仍被直接引用的组回落内部 `flux-empty-group`（`block`），并发出 `region_empty:<tag>` 警告。
- **动态 ELF 页对齐校验**：运行期通过 `flux_core::elf` 校验 `bin/sing-box` 的 `PT_LOAD` `p_align >= page_size` 且偏移/虚址同余，保持 C7 官方未修改引擎。

---

## 2 已经做完的

| 做了什么 | 记录 |
|---|---|
| 数据面替换：策略路由准入 + TAP 锚 + `sk_lookup` 导向；删除 `kmod/`、`bpf/`、ioctl UAPI | §0.6.74–§0.6.83 |
| C15（地板路由、武装与引擎脱钩、`traffic` 字段、无 daemon 清理）与 C16（私网配置化、`:53` 进引擎） | §0.6.84–§0.6.86 |
| AOSP IPv6 tether offload 源码核对（`offload.c:64-247`）与热点边界定性 | §0.6.87 |
| **C17（B1+ 终极方案与 1A–6A 全面落地）**：能力/引导门控（`ArmGate`）、多用户范围减法与 2A 认证门户默认、2 份配置统一与旧 `advanced.toml` 升级折叠、永久移除 `hotspot`、`flux_core::elf` 动态页校验、三步 `self_addr`、`unshare(CLONE_NEWNET)` + `fork()` 跨进程 `pidfd_getfd` 隔离探针、`reactor.rs` 拆出 `epoll.rs`/`ssid.rs`、空地区组修剪/`block`、官方 SagerNet `.srs` 规则集、15 项打包清单、`tools/ci/setup-ndk.sh` 与托管 CI 适配 | §0.6.88 |
| **批 0 与批 D（SM-S9180 5.15.211 真机回归 + 托管 CI 5/5 全绿）**：`device-suites.sh`（`DEVICE_SUITES_OK`）、`fluxd install` 实机迁移（折叠 `advanced.toml`）、多用户 `0`+`95` 实机生效、`region_empty:SG` 自动修剪、`switch` / `hold` / `orphan` / `watches` / `idle 60` 与双栈路由器 DNS 边界实证；GitHub Actions `verify.yml` Run `49596562691`（`route-admission`）与 Run `49597735443`（`main`）均 5/5 全绿并上传可复现候选 ZIP | §0.6.89；`tools/phase0/results/2026-12-16-sm-s9180-b1plus-c17.txt` |
| **批 E（剩余两项纯软件告警闭合）**：`flux-core::android` 纯 Rust 零依赖解析 `/data/system/users/0/settings_global.xml`（Android 12+ ABX `ABX\0` 与明文 XML）在 `status`/`check` 按需报 §1.3.3 ① Private DNS 告警（零 Binder、零轮询、零空闲唤醒）；`fluxd check` 执行单次有界（2s / 512 KiB）`cmd package query-services` best-effort 报选中包的 §24.3 `BIND_VPN_SERVICE` 告警 | §0.6.90 |
| **产品哲学与工程原则分立 + 全仓文档治理**：重写纯体验向、零术语的产品哲学 `docs/philosophy.md`（诚实、透明与物理边界、流量主权、冲突裁决），独立沉淀 `docs/engineering.md`（ENG-1–ENG-11）与八类文档语体规范（AUTH-6.2），退役旧 `PHIL` 编号并由 `doc-check` 强约束，增补 GOV-4.5 双阶段独立只读复核，归档 Phase 0–8 历史计划并升级 `doc-check` 实查活跃 `§N.M` 子节 | §0.6.91–§0.6.92 |

---

## 3 还没做的（剩余验收门）

每一批结束宿主门禁绿；设备批次按 `tools/phase0/device-suites.sh` 的规矩跑（GOV-2.3）。代码层四阶段结构治理见 [`implementation.md`](implementation.md) §17.13；外部硬件与管理器验收门如下：

| 顺序 | 做什么 | 退出条件 |
|---|---|---|
| **Stage A–D** | **深度结构治理（数据面正确性 → 控制面收口 → 体验与安全闭环 → 化石删减与 CI 闭合）** | 见 `implementation.md` §17.13；待所有者确认 `docs/philosophy.md` 后启动 |
| **B** | **一台 stock GKI 内核的设备** | §20 第 15 条。目前全部实测来自 SM-S9180 上的第三方 5.15 构建。五代 stock GKI（5.15–6.18）defconfig 已核对全线满足，仍需真机证据 |
| **C** | **三个管理器的 smoke** | §20 第 10 条。Magisk 与 APatch 下 `bpf(2)` 与跨进程 `pidfd_getfd` 的 SELinux 许可需真机实测（§12.8） |

---

## 4 外部重评触发器与延期缝

| 项 | 状态与触发条件 |
|---|---|
| **Android 18 (`27Q2`) `loopback_permission_enabled_map`** | `android17-qpr2-release/bpf/progs/netd.c:642-653, 806-807, 1023-1028` 已合入逻辑，现行 Android 16 为 `false`。若未来正式启用导致 SDK-`27Q2+` 或跨用户 `lo` 被拦，将触发数据面架构重评（影响全部 `lo` TProxy 方案） |
| **官方 `sing-box` 16 KiB ELF** | 已通过 `flux_core::elf` 动态解锁；一旦上游 arm64 发布达到 16 KiB 对齐与同余，Flux 自动支持，无需改代码（同步可向上游提交 1 行构建修复 PR） |
| per-app 上行矩阵 | 维持延期；规则仍按 UID 段，表按类别分两张 |
| 正式 1.0.0 | 发布工程门；完成第 3 节并签署后由所有者打签名 `v1.0.0` tag |

---

## 5 禁止（本 RC 最容易伪装成架构）

- 让使用者写网卡名或恢复 `[interfaces]` / `[capture] hotspot`。
- 为读网络或热点状态去 `dumpsys` 或走 binder（§29：只走 netlink / 文件系统）。
- 把内核模块、netfilter 钩子、iptables/fwmark、物理口 TC/TCX 或 TUN 后端请回来。
- 修改或重编官方 sing-box（C7）。
- 删或重排 `§` 编号；未经所有者授权自行 `git push`、操作手机或完成 1.0.0 签署。
