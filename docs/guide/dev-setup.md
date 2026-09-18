# 从零搭一台能跑全部门禁的开发机

> **投影，how-to。** 写给下一个接手的人（或下一台机器）：照着做能在一个下午内跑完 `AGENTS.md` 列的全部门禁、交叉构建模块包、在真机上做回归。规则与理由不在这里——门禁的分层在 `../spec/blueprint.md` §15.1，验证纪律在 `../governance.md` GOV-4。与它们冲突时，错的是本文。
>
> 本文描述的是**当前实际在用的**那套配置（Windows 11 + WSL2 Ubuntu），不是唯一可行的配置。纯 Linux 主机把 WSL 那一节直接当本机做即可。

## 三层，各自能跑什么

| 层 | 能跑 | 跑不了 |
|---|---|---|
| Windows 主机 | `cargo fmt`、`flux-core` 与 `xtask` 的全部单测、`fluxd --bin` 的宿主安全子集、`cargo xtask doc-check` | 任何 `fluxd` 的 Linux 代码、集成测试、aarch64 类型检查（`ring` 要交叉编译器） |
| WSL / Linux | 上面全部，加 `cargo clippy --workspace -D warnings`、`cargo test --workspace`（含两套 fake-engine 集成套件）、aarch64 clippy、BPF 编译、`abi-check` / `btf-check` / `template-check`、`verify-package`、shellcheck、模块生命周期测试 | Phase 3–7 真机套件、nl80211 路径（WSL 内核没有 cfg80211） |
| 真机（adb + root） | Phase 3–7 套件、`../plan/device-regression-0.9.5.md` 的整张表 | — |

**Windows 的绿色不能替代 Linux CI，两者都不能替代真机**（§15.1）。

## Windows 主机

1. 装 rustup。`rust-toolchain.toml` 跟随 `stable` 通道，包含 `rustfmt`、`clippy`、`aarch64-linux-android` target；不固定 Rust 版本。用 `rustup update stable` 更新已安装的通道。Cargo 依赖没有版本上界，`Cargo.lock` 是不提交的本地解析结果；已有工作区用 `cargo update` 更新依赖。
2. 装 Git。仓库文件一律 LF、无 BOM；`.gitattributes` 已对脚本、`module/**`、BPF 源与 lock 文件强制 `eol=lf`。
3. 装 `rg`（ripgrep）。文档与代码里的章节引用靠它查。
4. **不要用 PowerShell 读写含中文的文件**——5.1 版按 GBK 解释无 BOM 文件，写会毁字、读会数错行。用编辑器或 `rg`；`.ps1` 脚本保持纯 ASCII。提交说明用 `git commit -F <file>`，PowerShell 没有 heredoc。

宿主门禁：

```
cargo fmt --all -- --check
cargo test -p flux-core && cargo test -p xtask && cargo test -p fluxd --bin fluxd
cargo xtask doc-check
```

## WSL（Ubuntu）

一次性安装：

```sh
# Rust：与 Windows 侧同一份 rust-toolchain.toml 生效
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# BPF 编译与 ABI 核对：带 bpf 后端的 clang；libbpf 头文件只用其 header-only 子集
sudo apt-get install -y clang llvm libbpf-dev
# clang -target bpf 不搜 x86_64 的多架构 include 目录，<linux/types.h> 找不到 <asm/types.h>
sudo ln -sfn /usr/include/x86_64-linux-gnu/asm /usr/include/asm
# 其余门禁工具
sudo apt-get install -y shellcheck unzip curl bpftool
```

`bpftool` 只用于验证器门（`bpftool prog loadall`）；Ubuntu 的 `/usr/sbin/bpftool` 在 WSL 内核上通常能用。开发 CI 从上游获取当前版本构建；发行工作流改读 freeze 清单里的 tag。本机不必装与 CI 相同的版本。

**NDK**：Android 交叉构建使用 `ANDROID_NDK_HOME` 指向的安装，需提供 API 31 的 arm64 编译器；不检查固定修订号。开发 CI 获取最新稳定版；发行 CI 使用 freeze 清单里的修订。本机使用自己安装的版本。例如本机已有目录如下，按实际安装路径修改：

```sh
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/27.3.13750724
export PATH="$HOME/.cargo/bin:$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
```

顺序有讲究：`~/.cargo/bin` 在前（非登录 shell 不 source `~/.cargo/env`），NDK 的 clang 在后，别让它遮住宿主的 clang——BPF 目标要用宿主那个。`.cargo/config.toml` 已把 `aarch64-linux-android` 的 linker 指向 `aarch64-linux-android31-clang`，PATH 对了就能找到。

**target 目录**：从 WSL 构建 `/mnt/d` 上的仓库时，用 `CARGO_TARGET_DIR=/tmp/flux-linux`（Linux）和 `/tmp/flux-android`（aarch64），避免和 Windows 的 `target/` 互相覆盖，也避开跨文件系统的构建开销。`verify-package` 同样尊重该设置；它在解析出的目标目录下创建两个独立、全新的构建目录，完成后只清理自己创建的目录。

Linux 门禁：

```sh
cd /mnt/d/Github/Flux-rs
CARGO_TARGET_DIR=/tmp/flux-linux   cargo clippy --workspace --all-targets -- -D warnings
CARGO_TARGET_DIR=/tmp/flux-linux   cargo test --workspace
CARGO_TARGET_DIR=/tmp/flux-android cargo clippy -p fluxd --target aarch64-linux-android --all-targets -- -D warnings
shellcheck --shell=sh --severity=warning module/*.sh
sh tools/phase8/module_lifecycle_test.sh
```

`cargo test --workspace` 里 `daemon_e2e` 与 `engine_lifecycle` 会真的起一个 `fluxd daemon`（测试二进制自己冒充 sing-box），跑完应无残留：`pgrep -a fluxd` 为空。未设 `FLUX_PHASE{3..7}_DEVICE_TEST=1` 时 Phase 3–7 只打印 `skipped`。

BPF 与 leftover 分类器 CI（不是日用/`package` 前提）：

```sh
cargo xtask abi-check        # clang 核对 fluxrs.h 与 leftover flux_abi.h
cargo xtask btf-check        # 手写 BTF 对照 clang 的 .BTF（需 FLUX_BUILD_BPF 的 clang）
FLUX_BUILD_BPF=1 cargo build -p fluxd --bin fluxd   # 编译 leftover 分类器对象，供 verifier
cargo xtask template-check   # 官方 sing-box 校验默认模板
cargo xtask freeze           # 写出 dist/freeze/；发行重建只消费这份清单
cargo xtask verify-package   # 两次干净交叉构建，字节一致才算过；产物在 dist/
```

`verify-package` 每次顶层操作解析一次官方 sing-box 最新稳定发布，两次干净构建共用这次解析。下载按实际发布缓存；包内 `build-info.toml` 记录引擎来源、摘要和构建工具，`licenses/DEPENDENCIES.md` 记录本次 Rust 依赖。不同时间解析到不同上游版本时，产物不要求相同；验证的是同样输入的可复现性。`cargo xtask release` 不走这条路：它只消费 `dist/freeze/`。

## 真机

- 设备须 root（Magisk / KernelSU / APatch），内核 ≥ 5.15，arm64。全部实测结论目前来自一台 SM-S9180 / 5.15.211 / KernelSU；**第二台不同 SoC、不同 OEM 的设备是最缺的验证资源**（GOV-2.2）。
- Windows 侧装 platform-tools，`adb devices` 能看到设备；shell 命令用 `adb shell su -c '...'`。
- 装卸模块、重启、开关 VPN 都是改所有者日用机的持久状态，**先取得授权**（GOV-1.2）。
- Phase 3–7 套件用 `FLUX_PHASE{3..7}_DEVICE_TEST=1` 门控，测的是唯一 `LOCAL_OUT` 路径。与运行中的实例冲突：先 `fluxd disable`。Phase 3：无 `flxrs*` / pref 100 / table 20260，有 `/dev/fluxrs` 且 `steal_ready`。Phase 5：`SET_BYPASS` 四分组。Phase 6：origdst、UDP GSO、官方 sing-box。Phase 7：世代恢复与 SIGKILL 后 Direct（`GET_STATUS`），不以 leftover veth 缺席当成功。跑完残留检查为空，再 `fluxd enable`。`tools/phase0/device-phase-suites.sh` 按这个顺序执行。
- 完整回归步骤见 `../plan/device-regression-0.9.5.md`。

## `scratch/`

仓库根下的 `scratch/` 被 gitignore：存机场订阅链接、含凭据的设备配置、一次性脚本。**永远不要 `git add` 它，不要把它的内容引进任何文档。**

## 发布

发布只由签名的 `v*` tag 触发（`.github/workflows/release.yml`），tag 去掉 `v` 后必须等于 `Cargo.toml` 的 `[workspace.package] version`。tag 树里必须带 `dist/freeze/`（`cargo xtask freeze` 的产物）。签名密钥归所有者，不在任何机器的仓库目录里。发布前的十四条门禁见 `../spec/blueprint.md` §20。
