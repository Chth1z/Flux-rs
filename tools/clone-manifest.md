# 研究用克隆清单

`clone/` 是**开发辅助资产**：设计里几乎每一条关于 AOSP、内核和同类实现的断言，依据都在这里。

**但第三方源码不进 git。** 进 git 的是这份清单——它能把 `clone/` 完整重建，同时避免三件事：仓库膨胀（约 80 MB）、许可证与来源混杂、以及"新代码抄了旧第三方实现"的嫌疑。`clone/` 由 `.gitignore` 排除。

重建：`tools/reclone.sh`（在 WSL 或 Linux 上跑）。

## 清单（截至 2026-08-25）

固定 commit 是有意的：内核与 AOSP 的语义随版本变，`§4.2.3` 这样的引用只有在 commit 固定时才有意义。

| 目录 | 仓库 | commit |
|---|---|---|
| `aosp-Connectivity` | `https://android.googlesource.com/platform/packages/modules/Connectivity` | `2519a78731` |
| `aosp-DnsResolver` | `https://android.googlesource.com/platform/packages/modules/DnsResolver` | `4d70e9efa5` |
| `aosp-netd` | `https://android.googlesource.com/platform/system/netd` | `e11b8688b1` |
| `sing-box-official-1.13.19` | `https://github.com/SagerNet/sing-box` | `b5ebaa1fc0` |
| `chizi-sing-box-ebpf-cilium` | `https://github.com/CHIZI-0618/sing-box` | `45a5bd8d6c` |
| `dae` | `https://github.com/daeuniverse/dae` | `caa6f5e917` |
| `honk` | `https://github.com/daeuniverse/honk` | `131e71b8db` |
| `asteriskd` | `https://github.com/Asterisk4Magisk/asteriskd` | `0e6705e424` |
| `bpf2socks` | `https://github.com/Asterisk4Magisk/bpf2socks` | `885a313abe` |
| `bpfmatcher` | `https://github.com/Asterisk4Magisk/bpfmatcher` | `b814407819` |
| `AndroidTProxyShell` | `https://github.com/CHIZI-0618/AndroidTProxyShell` | `4b6ddd8779` |
| `box4magisk` | `https://github.com/CHIZI-0618/box4magisk` | `1aabf31ad8` |
| `box_for_magisk` | `https://github.com/taamarin/box_for_magisk` | `a87244943a` |
| `mihomo` | `https://github.com/MetaCubeX/mihomo` | `f295ba6da4` |
| `tun2socks` | `https://github.com/xjasonlyu/tun2socks` | `d24a73449e` |
| `hev-socks5-tunnel` | `https://github.com/heiher/hev-socks5-tunnel` | `0428c4ebb0` |
| `Vector` | `https://github.com/JingMatrix/Vector` | `5e4dcb92a1` |
| `NeoZygisk` | `https://github.com/JingMatrix/NeoZygisk` | `ec29fb101d` |
| `Flux-original` | `https://github.com/Chth1z/Flux` | `c978b75d87` |

### 不是 git 仓库的三个目录

它们是按需抓取的文件集合，`reclone.sh` 会重新下载：

| 目录 | 内容 |
|---|---|
| `kernel-src/` | `raw.githubusercontent.com/torvalds/linux/<tag>/...` 下的相关内核源文件，按 `v5.10` / `v5.15` / `v6.1` / `v6.6` / `v6.12` 分目录。**引用内核源必须带版本**，因为语义会变。`v5.15` 只有 `net/wireless/nl80211.c` 与 `include/uapi/linux/{nl80211,genetlink}.h`，供 §29 的 SSID 读取引用 |
| `gki/` | 四个 GKI 分支的 arm64 `gki_defconfig`（`android12-5.10` / `android13-5.15` / `android14-6.1` / `android15-6.6`） |
| `mihomo-ebpf-historical/` | mihomo 后来移除的 eBPF 组件，从历史 commit 取出 |

## 各项在设计里的用处

| 目录 | 支撑了什么 |
|---|---|
| `aosp-netd`、`aosp-Connectivity` | **现行数据面的平台事实**：netd 的 `ip rule` 底线 10000 与逐接口路由表、netd 初始化时 flush 所有非零优先级规则、netd 自己也用 `RTN_THROW`（蓝图 §3.1、§8.3）；cgroup 出口程序在 loopback 上豁免后台限制、按 socket UID 与接口计流量、25Q4 起的 loopback 访问检查（§2.2.3）。历史上还支撑过 fwmark 位布局、netd 增删 `clsact`、AOSP TC 优先级占用、CLAT 是 `ARPHRD_NONE`（已退役的 TC 数据面） |
| `aosp-DnsResolver` | **D18 的源码链**：`fchown()` 把 DNS socket 归属改回 app |
| `sing-box-official-1.13.19` | tproxy 合同四点逐行证实；全树零 `SO_REUSEPORT` |
| `chizi-sing-box-ebpf-cilium` | 打补丁路线的对照（D19）。历史：`TC_ACT_UNSPEC` 在 TCX 上同样必要、LPM trie 在 6.6.0–6.6.46 的崩溃（D20，现行数据面不建 trie） |
| `dae`、`honk` | 自捕获排除的对照（§2.3）。历史：TC → veth → `sk_assign` 原语，也反证了 `TC_ACT_OK` 在 Android 会遮挡系统 filter |
| `asteriskd`、`bpf2socks` | 加载器加固清单（§12.7）；「不 shell 出去调 `ip`」的反面对照（§12.8）。历史：TC 槽位冲突的 "fail closed" 对照 |
| `Vector`、`NeoZygisk` | 发布工程与社区流程的研究样本；当前只采纳 §13 列出的最小路径，其余仍是候选 |
| `Flux-original` | 历史参考：订阅转换与节点精修的领域知识（URI 列表 → outbound、机场公告条目过滤、按地区分组）。**C11 订阅功能已在 1.0 前退役**（见 §28），现改为静态 `config/sing-box.json` + 可选外部脚本 `etc/update-subscription.sh` |
| `kernel-src`、`gki` | §4 的内核机制清单与 config 核对（现行数据面引用的 5.15 行号来自完整的 android13-5.15 树，不在这份按需抓取的集合里；蓝图开头写明了版本）；`v5.15/net/wireless/nl80211.c` 证实 `NL80211_CMD_GET_INTERFACE` 对已关联的 STATION 接口带 `NL80211_ATTR_SSID`（§29.2） |
| `mihomo`、`tun2socks`、`hev-socks5-tunnel` | 反例：确认它们是 TUN/用户态栈方案，**没有 eBPF 数据面**，不必在那里花时间 |

## 引用规矩

`docs/README.md` 要求每条断言可追溯。引用这里的源码时：

- 给 `目录/文件:行号`。
- **内核源必须带版本**：`v6.1 net/core/filter.c:2144`，不是 `filter.c:2144`。
- 引用 dae 时**只引 `control/kern/*.c`**：它的 `docs/en/how-it-works.md` 关于 WAN 改写目的与关闭 checksum 的描述与当前代码矛盾。
