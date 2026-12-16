# Flux-rs 文档导航与编写规范

本页是 `docs/` 的唯一目录与文档维护约定。同一契约只设一个维护位置；本页只给路径与规则，不复制条款、版本号或提交哈希。

## 按任务查阅

- **原则与取舍**：[产品哲学](philosophy.md) · [工程原则](engineering.md) · [决策、实测与陷阱](decisions.md) · [路线图](roadmap.md)
- **技术合同**：[产品合同](spec/contract.md) · [数据面](spec/dataplane.md) · [引擎与打包](spec/engine.md) · [控制面与配置](spec/control.md) · [交互契约](spec/interaction.md) · [故障矩阵与状态](spec/failures.md)
- **使用与开发**：[产品介绍](guide/introduction.md) · [使用指南](guide/how-to.md) · [架构概览](guide/architecture.md) · [校园网与 DNS 适配](guide/network-policy.md) · [开发环境与门禁](guide/dev-setup.md) · [真机工具](../tools/device/README.md)

## 文档职责、权威与语体

| 类别 | 位置 | 冲突裁决 | 语体 |
| --- | --- | --- | --- |
| 产品哲学 | `philosophy.md` | 最高；其余文档与代码冲突时改后者 | 叙事与价值判断，可用场景说明 |
| 工程原则 | `engineering.md` | 位于哲学下游、合同上游 | 原则与戒律，简短可执行 |
| 技术合同 | `spec/*.md` | 代码与合同冲突时，错的是代码 | 紧凑正式书面语，明确条件与例外 |
| 决策与陷阱 | `decisions.md` | 事实锚点；被新实测推翻时就地更新 | 表格与短条目，只写可复核依据 |
| 路线图 | `roadmap.md` | 仅列未决门禁，不代表既有能力 | 状态表，不写已关闭历史流水 |
| 使用与开发指南 | `guide/*.md` | 非权威说明；与合同冲突时，以合同为准 | 面向读者与操作步骤的日常书面语 |

现行 `docs/` 文档统一以中文编写（根目录 `README.en.md` 为唯一英文镜像，`CHANGELOG.md`、`LICENSE` 与 `THIRD_PARTY_NOTICES.md` 保留英文），内核、AOSP、协议、路径与代码标识符保留英文原词；`docs/spec/` 章节不编节号，过程性历史保留在 Git。

## 规范性与证据用语

| 用语 | 对应 / 含义 | 使用要求 |
| --- | --- | --- |
| **必须 / 禁止** | RFC 2119 / BCP 14 `MUST / MUST NOT` | 强制要求，禁止以“严禁/绝不/须/不得”混写 |
| **应 / 不应** | `SHOULD / SHOULD NOT` | 例外必须写明前提与替代保障 |
| **可** | `MAY` | 允许的选择，写明未启用时的默认行为 |
| **已实现 / 已验证** | 事实状态（相对 **拟 / 待验证**） | 区分代码现状、已实测与未落地/缺证据项 |
| **Verified / Measured / Inferred** | 平台事实等级 | 源码核验 / 真实内核实测 / 前提推导 |

## 审稿双检验

修订规范条款前必须同时通过两问：

1. **动机清晰**：不了解项目历史的读者，能否看出这条约束保护了什么？
2. **判定唯一**：两位独立实现者只读条款，能否得出完全一致的行为？
