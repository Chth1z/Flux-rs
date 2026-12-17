# 开发环境与门禁

> 开发机搭建指南（非权威说明）：照着做即可跑完全部门禁、交叉构建模块包并在真机上做回归。门禁分层见 [`../spec/contract.md`](../spec/contract.md)，三地实证与复核纪律见 [`../engineering.md`](../engineering.md)；与它们冲突时，以合同和原则为准。
>
> 本文描述的是**当前实际在用的**那套配置（Windows 11 + WSL2 Ubuntu），不是唯一可行的配置。纯 Linux 主机把 WSL 那一节直接当本机做即可。

## 三层，各自能跑什么

| 层 | 能跑 | 跑不了 |
|---|---|---|
| Windows 主机 | `cargo fmt`、`flux-core` 与 `xtask` 的全部单测、`fluxd --bin` 的宿主安全子集、`cargo xtask doc-check` | 任何 `fluxd` 的 Linux 代码、集成测试、aarch64 链接（需要 NDK linker） |
| WSL / Linux | 上面全部，加 `cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（含无特权 `daemon_e2e` 集成套件）、**以 root 在网络命名空间里跑真实数据面与守护进程**（`plane`、`daemon_netns` 及真实官方引擎 `singbox_netns`）、aarch64 clippy、`engine-check`、`verify-package`、shellcheck、模块生命周期测试 | 5.15 的 verifier、Android 的 netd 与 SELinux、nl80211 路径（WSL 内核没有 cfg80211） |
| 真机（adb + root） | `plane` 与 `daemon_device` 两个设备套件，官方 sing-box | — |

**Windows 的绿色不能替代 Linux CI，两者都不能替代真机**（见 [`../spec/contract.md`](../spec/contract.md)）。数据面尤其如此：导向程序在 6.x 内核上通过 verifier，不代表它在 5.15 上通过（见 [`../spec/dataplane.md`](../spec/dataplane.md)）。

## Windows 主机

1. 装 rustup。`rust-toolchain.toml` 跟随 `stable` 通道，包含 `rustfmt`、`clippy`、`aarch64-linux-android` target；不固定 Rust 版本。用 `rustup update stable` 更新已安装的通道。Cargo 依赖采用主版本脱字符约束（如 `"1"`、`"0.2"`、`"0.9"`，拒绝 `"*"` 通配符），仓库根提交单一 `Cargo.lock` 作为唯一依赖锁文件真相源，CI 与 `xtask` 全部无条件使用 `--locked`；需要升级依赖时显式运行 `cargo update` 并连同 `Cargo.lock` 一起提交。
2. 装 Git。仓库文件一律 **LF、无 BOM、UTF-8**；`.gitattributes` 已对全部文本强制 `eol=lf`。
3. 装 `rg`（ripgrep）用于快速检索文档与代码。
4. **不要用 Windows PowerShell 5.1 读写含中文的文件**——5.1 版按 GBK 解释无 BOM 文件，写会毁字、读会数错行。用编辑器、`rg` 或 UTF-8 Python 脚本；PowerShell 5.1 不支持 `&&`/`||`（请用 `;` 并检查 `$LASTEXITCODE`）也没有 heredoc，提交说明请用 `git commit -F <file>`。
5. **WSL2 构建目录与 `scratch/`：** 在 WSL2 中构建时始终设置 `CARGO_TARGET_DIR=/tmp/flux-linux`（交叉构建用 `/tmp/flux-android`），不要在仓库根下向 Windows 的 `target/` 写入；本地凭据与临时测试数据放进已 gitignore 的 `scratch/`（详见下文）。

宿主门禁：

```sh
cargo fmt --all -- --check
cargo test -p flux-core
cargo test -p xtask
cargo test -p fluxd --bin fluxd
cargo xtask doc-check
```

## WSL（Ubuntu）

一次性安装：

```sh
# Rust：与 Windows 侧同一份 rust-toolchain.toml 生效
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# 其余门禁工具
sudo apt-get install -y shellcheck unzip curl jq iproute2
# Go（用于 engine-check / verify-package 零补丁裁剪编译官方 sing-box）
sh tools/ci/setup-go.sh
```

**`fluxd` 不需要 clang、libbpf 或 bpftool。** `fluxd` 构建里没有 C（不再依赖 `ring`）：导向程序是 `flux-core` 用 Rust 逐条指令组出来的（见 [`../spec/dataplane.md`](../spec/dataplane.md)），宿主测试用同一个 crate 里的解释器检查它，真实内核里的 verifier 由 `plane` 套件去碰。`engine-check` 与 `verify-package` 使用 `tools/ci/setup-go.sh` 提供的 Go 工具链从官方 `sing-box` 源码 tarball 零补丁编译（`GOTOOLCHAIN=local`）。

**NDK**：Android 交叉构建使用 `ANDROID_NDK_HOME` 指向的安装，需提供 API 31 的 arm64 编译器/链接器（`fluxd` 与 `sing-box` 均传入 16 KiB 对齐、`DT_RELR` 与 `--build-id=none` 链接参数；`sing-box` 以 `CGO_ENABLED=1` 交叉编译用作 `CC`）；不检查固定修订号。开发 CI 获取最新稳定版；发行 CI 使用 freeze 清单里的修订。本机使用自己安装的版本。例如本机已有目录如下，按实际安装路径修改：

```sh
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/27.3.13750724
export PATH="$HOME/.cargo/bin:$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
```

`~/.cargo/bin` 放在前面：非登录 shell 不 source `~/.cargo/env`。`.cargo/config.toml` 已把 `aarch64-linux-android` 的 linker 指向 `aarch64-linux-android31-clang`，PATH 对了就能找到。

**target 目录**：从 WSL 构建 `/mnt/d` 上的仓库时，用 `CARGO_TARGET_DIR=/tmp/flux-linux`（Linux）和 `/tmp/flux-android`（aarch64），避免和 Windows 的 `target/` 互相覆盖，也避开跨文件系统的构建开销。`verify-package` 同样尊重该设置；它在解析出的目标目录下创建两个独立、全新的构建目录，完成后只清理自己创建的目录。

Linux 门禁：

```sh
cd /path/to/Flux-rs
CARGO_TARGET_DIR=/tmp/flux-linux   cargo clippy --workspace --all-targets -- -D warnings
CARGO_TARGET_DIR=/tmp/flux-linux   cargo test --workspace
CARGO_TARGET_DIR=/tmp/flux-android cargo clippy -p fluxd --target aarch64-linux-android --all-targets -- -D warnings
shellcheck --shell=sh --severity=warning module/*.sh tools/ci/*.sh
CARGO_TARGET_DIR=/tmp/flux-linux   sh tools/ci/module-lifecycle-test.sh
```

最后一行也要带上 target 目录：这个测试会自己 `cargo build` 一个宿主 `fluxd` 来跑真实的安装流程，不带就会建到 Windows 的 `target/` 里去。

`cargo test --workspace` 里 `daemon_e2e` 会真的起一个 `fluxd daemon`（测试二进制自己冒充 sing-box），跑完应无残留：`pgrep -a fluxd` 为空。这套不需要 root，也不碰内核里的数据面。`plane`、`daemon_netns`、`singbox_netns` 与 `daemon_device` 在没设对应环境变量时只打印 `skipped`。

**数据面与真实守护进程，在自己造的网络命名空间里**（需要 root 和 `/dev/net/tun`）：

```sh
CARGO_TARGET_DIR=/tmp/flux-linux cargo test -p fluxd --test plane --test daemon_netns --test singbox_netns --no-run
sudo env FLUX_PLANE_TEST=netns /tmp/flux-linux/debug/deps/plane-<hash>
sudo env FLUX_PLANE_TEST=netns /tmp/flux-linux/debug/deps/daemon_netns-<hash>
# 可选：复用 engine-check 编译出的宿主 linux-amd64 sing-box 跑零外网全链路端到端套件
# sudo env FLUX_PLANE_TEST=netns FLUX_SING_BOX_BIN=/path/to/sing-box /tmp/flux-linux/debug/deps/singbox_netns-<hash>
```

套件先 `unshare` 进一个新的网络命名空间，在里面造一条假上行，然后做产品做的每一件事：加载并挂上导向程序、写规则与路由、建锚，再用真实的 socket 断言内核把谁交给了谁。命名空间之外什么都不碰，进程退出后什么都不剩。通过时分别输出 `PLANE_OK` 与 `DAEMON_NETNS_OK`（真实引擎套件输出 `SINGBOX_NETNS_OK`）。CI 的 `verify.yml` 跑的是同一批二进制。

其余任务：

```sh
cargo xtask engine-check     # 零补丁编译宿主 sing-box 并校验 module/sing-box.example.json（零弃用警告）
cargo xtask build-device     # 交叉构建 Android fluxd、plane 与 daemon_device 并校验 16 KiB 对齐
cargo xtask freeze           # 写出 dist/freeze/manifest.toml；配合根 Cargo.lock 供发行重建消费
cargo xtask verify-package   # 两次干净交叉构建（fluxd + 16 KiB sing-box），字节一致才算过；产物在 dist/
```

`verify-package` 每次顶层操作解析一次官方 `sing-box` 最新稳定版源码 tarball，两次干净构建（各自独立 `GOCACHE`，共享 `GOMODCACHE`）共用这次解析并强制检查 16 KiB ELF 对齐。下载按实际 commit 缓存；包内 `build-info.toml` 记录引擎来源、源码摘要、构建标签、Go 版本与构建工具，`licenses/DEPENDENCIES.md` 记录本次 Rust 依赖。不同时间解析到不同上游版本时，产物不要求相同；验证的是同样输入的可复现性。`cargo xtask release` 不走这条路：它只消费 `dist/freeze/`。

## 真机

- 设备须 root（Magisk / KernelSU / APatch），内核 ≥ 5.15，arm64。全部实测结论目前来自一台 SM-S9180 / 5.15.211 / KernelSU，而且那台机器跑的是第三方构建的内核；**一台 stock GKI 内核的设备是最缺的验证资源**（见 [`../roadmap.md`](../roadmap.md)）。
- Windows 侧装 platform-tools，`adb devices` 能看到设备；shell 命令用 `adb shell su -c '...'`。
- 装卸模块、重启、开关 VPN 都是改所有者日用机的持久状态，**先取得授权**。
- 两个设备套件的构建与运行：

  ```sh
  # WSL/Linux（或已配 NDK 的 Windows）：交叉构建 fluxd 与两个套件，默认输出到 <target_dir>/xtask/device/（可用 FLUX_DEVICE_OUT 覆盖）
  CARGO_TARGET_DIR=/tmp/flux-android cargo xtask build-device
  ```

  ```sh
  adb shell mkdir -p /data/local/tmp/flux-suites
  adb push /tmp/flux-android/xtask/device/fluxd /tmp/flux-android/xtask/device/plane /tmp/flux-android/xtask/device/daemon_device tools/device/device-suites.sh /data/local/tmp/flux-suites/
  adb shell su -c 'sh /data/local/tmp/flux-suites/device-suites.sh'
  ```

  脚本的开头写明了它碰什么：只碰带 Flux 标记的规则、路由、锚与导向程序，只用一个没有任何包持有的探测 UID，目的地址只用文档保留前缀。产品 daemon 在运行时它会先 `fluxd stop`，结束或中断时原样拉起；它不改 `disable` 开关。`plane` 测内核里的每一条边界；`daemon_device` 用设备上已安装的官方 sing-box 走完整的 daemon 生命周期。全部通过时最后一行是 `DEVICE_SUITES_OK`，并且内核里没有任何 Flux 的对象残留。
- 只读地看一台设备的现状（规则、表、netfilter、BPF 挂载点、sysctl）：`tools/device/observe.sh`。它不写任何东西，输出默认脱敏。
- 量已安装的 daemon 本身：`tools/device/device-measure.sh`。空闲时有没有被唤醒、被什么唤醒（`idle`），inotify 挂在哪些 inode 上（`watches`），被代理的流量 Android 记在谁头上（`account`），当前网络的解析器是不是私网地址（`dns`），以及会改动状态的 `switch`、`hold`、`orphan` 三个子命令（见 [`../../tools/device/README.md`](../../tools/device/README.md)）。规范里这几条带数字的结论都能用它在下一台设备上复测。
- 把结果存进仓库之前必须脱敏审计：不留序列号、公网地址、SSID、包名之外的身份信息。

## `scratch/`

仓库根下的 `scratch/` 被 gitignore：存订阅链接、含凭据的设备配置与一次性脚本。**永远不要 `git add` 它，不要把它的内容引进任何文档。**

## 发布

发布只由签名的 `v*` tag 触发（`.github/workflows/release.yml`），tag 去掉 `v` 后必须等于 `Cargo.toml` 的 `[workspace.package] version`。tag 树里必须带 `dist/freeze/`（`cargo xtask freeze` 的产物）。签名密钥归所有者，不在任何机器的仓库目录里。发布前的门禁见 [`../spec/contract.md`](../spec/contract.md)。
