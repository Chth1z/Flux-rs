# Flux-rs 文档导航与编写规范

本目录按一个问题分层：**这份文档和代码不一致时，谁错了？**

## 目录与权威

| 路径 | 身份 | 不一致时谁错 | 语言与语体 |
|---|---|---|---|
| [`philosophy.md`](philosophy.md) | **产品哲学**（最高指引） | 工程与合同错 | 中文日常散文，零代码/内核术语，不随版本漂移 |
| [`engineering.md`](engineering.md) | **工程原则** | 合同错（服从产品哲学） | 中文 + 原样技术标识符，冷峻可证伪的工程戒律 |
| [`spec/`](spec/) | **技术合同**（`blueprint.md`、`interaction.md`、`failures.md`） | **代码错** | 英文 RFC 2119 规范语体，零故事、零修辞 |
| [`guide/`](guide/) | **用户与维护指南** | 文档错 | 中文，按用途分篇（概念说明 vs 操作步骤） |
| [`roadmap.md`](roadmap.md) | **路线图** | 尚未发生的事 | 中文施工单，完工即移除，不冒充永久规范 |
| [`decisions.md`](decisions.md) | **决策与边界档案** | 已核实事实与否决记录 | 中文纪实，保留影响后续决策的结论与实测锚点 |

> **历史资料留在 Git。** 早期 0.9.x 增量蓝图、已淘汰的 TC+veth / `.ko` 阶段计划与历史会话交接已从工作树移除，完整原件永久保留在 Git 历史中（`git log -- docs/`）。

## 按任务查阅

- **理解产品灵魂与体验红线**：[`philosophy.md`](philosophy.md)
- **评审架构或动手改代码**：[`engineering.md`](engineering.md)
- **查某模块的规范合同**：[`spec/blueprint.md`](spec/blueprint.md)（主蓝图）、[`spec/interaction.md`](spec/interaction.md)（§27 交互与 CLI）、[`spec/failures.md`](spec/failures.md)（§23–§24 失败矩阵与错误码）
- **查已否决方案与真机平台锚点**：[`decisions.md`](decisions.md)
- **查当前治理路线与 1.0.0 剩余门禁**：[`roadmap.md`](roadmap.md)
- **面向用户的安装与排障**：[`guide/introduction.md`](guide/introduction.md) · [`guide/how-to.md`](guide/how-to.md) · [`guide/network-policy.md`](guide/network-policy.md)
- **面向维护者的架构与开发机搭建**：[`guide/architecture.md`](guide/architecture.md) · [`guide/dev-setup.md`](guide/dev-setup.md) · [`../tools/phase0/README.md`](../tools/phase0/README.md)

## 写作与语体纪律

**一句话要承担什么责任，决定了它该怎样写。**

- **不混语体**：不要把内核标识符写进 [`philosophy.md`](philosophy.md)；不要在 [`spec/`](spec/) 里写教学故事或模糊词（`gracefully`、`properly`）；不要在 [`guide/`](guide/) 里发明合同之外的隐含承诺。
- **不维护译本**：每份文档只用最准确的单一语言编写，杜绝手工翻译带来的静默分叉。中文工程文档中，内核/AOSP/协议原词（如 `RTPROT_FLUX`、`RTN_UNREACHABLE`、`sk_lookup`、`pidfd_getfd`）保留英文原样，方便直接检索源码；面向用户的中文文案尽量不出现内部标识符。
- **不写易腐数字**：不要在散文里手写“引用 1158 处”“共推翻 8 次”这类会随提交立刻过期的总数。
- **标注证据等级**：涉及内核或平台事实时，严格区分 **Verified**（核对过一手源码/官方文档）、**Measured**（在命名设备/内核上实测且原始记录位于 `tools/phase0/results/`）与 **Inferred**（基于明示前提的推论，绝不冒充实测）。
- **章节号稳定**：`spec/` 里的 `§N.M` 被数百处源码注释引用，就地改写内容而不重排或复用已发布章节号。

## 决策权限与复核门

- **需所有者拍板的红线**：更改全局系统语义（全局 sysctl、`settings put global`、篡改 `netd`）、放宽生效期 fail-closed、引入新运行时依赖、对真机执行破坏性安装或签署对外发布（`git push` / 签名 tag）。其余实现与重构可按 [`philosophy.md`](philosophy.md) 与 [`engineering.md`](engineering.md) 自主裁决。
- **重大重构复核**：涉及数据面、状态机、安全边界或大范围删减的重构，完成实现后须经独立只读复核（只查不改、零未解 P0/P1），并跑通适用门禁（宿主单测、WSL2 Linux `clippy -D warnings` + `test` + `netns` 数据面套件、`cargo xtask doc-check`）。

## 唯一真相源

| 主题 | 唯一权威位置 |
|---|---|
| 产品体验与价值次序 | [`philosophy.md`](philosophy.md) |
| 系统工程戒律 | [`engineering.md`](engineering.md) |
| 实现合同 | [`spec/blueprint.md`](spec/blueprint.md)、[`spec/interaction.md`](spec/interaction.md)、[`spec/failures.md`](spec/failures.md) |
| 准入常量（优先级、表号、协议标、锚名） | `crates/flux-core/src/admission.rs` |
| 导向程序与 BPF map 形状 | `crates/flux-core/src/steer.rs` |
| ELF 页对齐与 Android 诊断解析 | `crates/flux-core/src/elf.rs`、`crates/flux-core/src/android.rs` |
| 脱敏实测原始数据 | `tools/phase0/results/`（只增不改） |
| 上游对照源码重建清单 | `tools/clone-manifest.md` + `tools/reclone.sh` |
