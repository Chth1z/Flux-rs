# 标识符索引

本文是**标识符的唯一权威**：每个前缀归谁、每个号定义在哪、新号怎么发、引用怎么写。

要找"我该读哪份文档"去 [`README.md`](README.md)；要找"文档架构与语言规则"去 [`authoring.md`](authoring.md) AUTH-0。

`cargo xtask doc-check` 机器校验本文的每一张表。这不是形式：**这套规则被违反过两次，两次都发生在写规则的人手里**——`ux.md` 用自己的 §1–§8 与蓝图冲突了很久没人发现；`philosophy.md` 刚立完"编号全局唯一"就自己占了 §0–§7，还留下一处指向已不存在的 §8 的悬空引用。靠人读规则不够。

---

## 1 命名空间注册表

**`§` 只属于蓝图。** 任何其它文档的章节都必须用自己的前缀，因此一个裸引用永远只有一种读法。

| 前缀 | 含义 | 定义在 | 分配者 | 稳定性 |
|---|---|---|---|---|
| `§N[.N…]` | 蓝图部分与章节 | 见第 4 节映射表——编号跟着内容走，因此 §0 在 `history/`、§17 在 `plan/` | 蓝图作者 | 全局稳定，发布后不复用、不重排 |
| `R09x-NN` | 某版本的增量修订项 | `history/blueprint-0.9.x.md` | 已冻结 | **已退役**：不再新发；代码里不得引用（GOV-6.2，doc-check 强制），文档里残留的由 §0 前的对照表映射到承载它的 § |
| `ENG-N` | 系统工程原则（机制/策略、类型、事实核验、删减、评审清单） | `engineering.md` | 工程原则文档 | 稳定；推翻要走 GOV-3 |
| `PHIL-N` | 历史合集版设计哲学编号（`PHIL-0`–`PHIL-14`） | 见下方已退役对照表 | 已冻结 | **已退役**：产品哲学（`philosophy.md`）与工程原则（`engineering.md`）分立后不再新发；活跃文档与代码不得引用（`doc-check` 强制），历史档案通过下表解析 |
| `GOV-N[.N]` | 治理手册的章节 | `governance.md` | 治理手册 | 稳定 |
| `AUTH-N[.N]` | 制作规范的章节 | `authoring.md` | 制作规范 | 稳定 |
| `DN` | 被推翻的结论 / 设计决定记录 | `history/review-log.md` | 复核记录 | 只增不改 |
| `CN` | 需所有者确认的事项 | `history/rejected-and-deferred.md` | 决策记录 | 只增不改 |
| `QN` | Phase 0 的证伪问题 | `history/phase0.md` | 已冻结 | 不再新增 |

未注册的前缀不得使用。要开一个新命名空间，先在本表加一行。

### 已退役 `PHIL-0`–`PHIL-14` 对照表

历史档案（`docs/history/`）中出现的 `PHIL-N` 均指向产品哲学与工程原则分立前的编号，按本表解析（不复用、不重排，GOV-6.2）：

| 退役编号 | 现行归宿 |
|---|---|
| `PHIL-0` | [`philosophy.md`](philosophy.md) 第 1–3 节（流量主权、诚实与透明） |
| `PHIL-1` | `ENG-1`（机制不是策略） |
| `PHIL-2` | `ENG-2`（不可构造优于事后校验） |
| `PHIL-3` | `ENG-3`（订阅事件，永不轮询） |
| `PHIL-4` | `ENG-4`（唯一真相源；其余皆可重建） |
| `PHIL-5` | `ENG-5`（所有权靠此刻核验，不靠记账） |
| `PHIL-6` | `ENG-7`（仅对静默且不可诊断的故障硬拒绝） |
| `PHIL-7` | `ENG-9`（Shell 只装，二进制来跑） |
| `PHIL-8` | `ENG-10`（借鉴同类：取原则，弃权宜） |
| `PHIL-9`、`PHIL-10` | `ENG-11`（原则边界与设计评审清单） |
| `PHIL-11` | `GOV-3`（更正协议） |
| `PHIL-12` | `ENG-6`（以真实事实为证，拒绝替代判断） |
| `PHIL-13` | `ENG-8`（防御规则须有退场条件；删减优于堆叠） |
| `PHIL-14` | [`philosophy.md`](philosophy.md) 第 4 节（冲突裁决） |

## 2 分配规则

- **号一旦发布就不复用。** 内容作废时保留编号，正文改成"已废弃，见 §X"，不删除留空。
- **插入新内容用新的子编号**（`§2.2.1`、`§2.2.2`），不重排既有编号。
- **拆分文件时编号跟着内容走。** `§2.2.1` 落在哪个文件都指同一件事——这条是拆分能安全进行的唯一前提。
- **规范性变更就地改蓝图**，不新开增量层（AUTH-7.2）。
- 全量再版（如 0.9.5）**折叠修订项但保留章节号**。代码里有数百处 `§` 引用，重编号会让历史 commit 静默指向别的东西。
- **`DN` / `CN` 引用前先看状态登记**（§0.3.0、§21.0）。已 `superseded` 的决策不得当作现行合同引用。

## 3 引用怎么写

| 写 | 不写 | 为什么 |
|---|---|---|
| `§2.2.1` | `blueprint.md §2.2.1` | `§` 已经限定了命名空间，文件名是冗余的，而且文件会移动 |
| `ENG-1` | `engineering.md §1` | 后者会与蓝图 §1 冲突 |
| `GOV-3` | `governance.md §3` | 同上 |
| `§2.2，经 R091-01 修订` | 直接引 `R091-01` | 读者需要知道原条款在哪 |

被引用的编号必须真实存在。`doc-check` 覆盖 `docs/`、`tools/` 与根目录的 markdown，把悬空的 `ENG-`/`GOV-`/`AUTH-` 引用与活跃文档/代码里残留的退役 `PHIL-`/`R09x` 编号当作缺陷报出来；同时对**活跃文档**（`docs/spec/`、`docs/guide/`、`docs/plan/`、`docs/*.md`、`AGENTS.md`、`README.md`）里的 `§N.M` 子编号核验目标标题真实存在，且禁止活跃合同在无历史语境下误引已退役小节（`docs/history/` 保留历史原貌，仅核对顶层部分号与已冻结编号范围）。

## 4 章节编号 → 文件

蓝图命名空间的权威映射。`doc-check` 逐行验证：文件存在，且真的带着那个 `# 第 N 部分` 标题。

| 部分 | 内容 | 文件 |
|---|---|---|
| §0 | 独立复核与更正对照 | `history/review-log.md` |
| §1 | 产品合同 | `spec/blueprint.md` |
| §2 | 数据路径与失败语义 | `spec/blueprint.md` |
| §3 | Android 平台事实 | `spec/blueprint.md` |
| §4 | 内核机制依赖清单 | `spec/blueprint.md` |
| §5 | crate 与模块结构 | `spec/blueprint.md` |
| §6 | BPF 对象（map 集；无私有 ABI） | `spec/blueprint.md` |
| §7 | 数据面算法 | `spec/blueprint.md` |
| §8 | 网络对象与所有权 | `spec/blueprint.md` |
| §9 | sing-box 集成 | `spec/blueprint.md` |
| §10 | 控制面 | `spec/blueprint.md` |
| §11 | 配置与持久状态 | `spec/blueprint.md` |
| §12 | 导向程序的加载器 | `spec/blueprint.md` |
| §13 | 模块封装与构建 | `spec/blueprint.md` |
| §14 | 性能与能效预算 | `spec/blueprint.md` |
| §15 | 验证策略 | `spec/blueprint.md` |
| §16 | Phase 0 十问 + 实测 + 外推分层 | `history/phase0.md` |
| §17 | 实施阶段 | `plan/implementation.md` |
| §18 | 从旧仓库过渡 | `history/migration.md` |
| §19 | 被拒绝的替代方案 | `history/rejected-and-deferred.md` |
| §20 | 发布前最终验收 | `spec/blueprint.md` |
| §21 | 需要所有者确认的事项 | `history/rejected-and-deferred.md` |
| §22 | 延期项与它们的 seam | `history/rejected-and-deferred.md` |
| §23 | 失败矩阵 | `spec/failures.md` |
| §24 | `status` 输出与错误码规格 | `spec/failures.md` |
| §25 | 启动时序与边界条件 | `spec/blueprint.md` |
| §26 | reactor 状态机 | `spec/blueprint.md` |
| §27 | 交互合同 | `spec/interaction.md` |
| §28 | 订阅与配置生成 | `spec/blueprint.md` |
| §29 | 条件激活（SSID） | `spec/blueprint.md` |

§17.0.4 与 §17.1–§17.12 为已完成的旧阶段（Phase 0–8 / rc.2）计划，正文已按 AUTH-0.3 归档至 `history/phase0-8-plan.md`；`plan/implementation.md` 只保留现行状态（§17.0）、归档指针与后续结构治理路线（§17.13）。

§27 是 0.9.0 编号空间之后新开的一部分。这些条款此前住在 `docs/ux.md`，用它自己的 §1–§8 与蓝图冲突——`rg "§3"` 会返回两个不相干的东西。拆分时并入了全局编号。

§28 与 §29 由 0.9.5 新开：折叠 R092-01/05（订阅）与 R092-07（SSID）时，这两块内容在 0.9.0 的编号空间里没有归宿，而按第 2 节规则不能塞进别人的子编号。

## 5 真相源

| 主题 | 唯一真相源 |
|---|---|
| 产品合同 | `spec/blueprint.md`，唯一一份 |
| 产品哲学与体验价值裁决 | `philosophy.md`（最高指引，零技术术语） |
| 系统工程原则与设计评审清单 | `engineering.md`（`ENG-1`–`ENG-11`，服从产品哲学） |
| 准入对象（规则优先级、表号、所有权标记、锚名、容量） | `../crates/flux-core/src/admission.rs` 的常量。没有私有内核 ABI（§6） |
| 导向程序与 map 形状 | `../crates/flux-core/src/steer.rs`：程序与 map 由同一份常量在同一进程里生成 |
| 引擎二进制页对齐检查 | `../crates/flux-core/src/elf.rs`：按宿主实际页大小解析 `PT_LOAD` 的 `p_align` 与偏移/虚址同余（§3.8） |
| Android 系统诊断解析（Private DNS ABX/XML 与 `VpnService`） | `../crates/flux-core/src/android.rs`（§1.3.3、§11.3、§24.3） |
| engine 资产选择 | 上游最新稳定发布，解析规则在 §9.7；包内 `build-info.toml` 记录本次实际结果 |
| 实测数据 | `../tools/phase0/results/`，只增不改 |
| 研究引用的第三方源码 | `../tools/clone-manifest.md` + `../tools/reclone.sh` 重建 `clone/` |
| 标识符与编号 | 本文 |
