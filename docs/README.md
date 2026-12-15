# 文档导航

这里回答"我该读哪一份"。标识符、编号与真相源在 [`index.md`](index.md)；文档架构与语言规则在 [`authoring.md`](authoring.md) AUTH-0。

## 目录即权威等级

每个目录回答同一个问题：**这份文档和代码不一致时，谁错了？**

| 位置 | 层 | 不一致时 | 语言 |
|---|---|---|---|
| `philosophy.md` | 产品哲学（最高指引） | 工程与合同都错（体验承诺高于一切实现） | 中文（零术语） |
| `engineering.md` | 工程原则（`ENG-1`–`ENG-11`） | 合同错（服从产品哲学，约束蓝图与代码） | 中文 |
| `governance.md`、`authoring.md` | 过程 | 过程错 | 中文 |
| `spec/` | **合同** | **代码错** | 英文 |
| `guide/` | 投影 | 文档错，改文档 | 中文 |
| `history/` | 记录 | 都不错，它只记录当时发生了什么；只增不改 | 保持原样 |
| `plan/` | 计划 | 描述还没发生的事；做完即清理 | 中文 |

## 按你要做的事挑

| 你要做的事 | 读这个 |
|---|---|
| **我是用户，这东西是干什么的** | **`guide/introduction.md`**（不含术语） |
| **理解 Flux 的产品灵魂与价值取舍** | **`philosophy.md`**（零术语，诚实、透明、流量主权与冲突裁决） |
| **评审或提出一个架构/工程设计** | **`engineering.md`**（`ENG-1`–`ENG-11`，先过 `ENG-11` 评审清单） |
| **动手重构或查看下一阶段代码路线** | **`plan/implementation.md`**（§17 当前状态、阶段 A–D 路线与退出门槛） |
| **1.0.0-rc.7 边界与剩余外部硬件门** | **`plan/rc7.md`**（stock GKI 真机、Magisk/APatch smoke） |
| 查阅 1.0.0-rc.6 架构收口 | `history/rc6.md`（批 0–6 已落地；它描述的 `.ko` 数据面已被 rc.7 取代） |
| 查阅 1.0.0-rc.5 完善路径 | `history/rc5.md`（批 0–7 已落地） |
| 查阅 1.0.0-rc.4 唯一数据面 | `history/rc4.md`（批 0–6b 已落地；批 7 命名未做） |
| 查阅 1.0.0-rc.3 核心与架构升级 | `history/rc3.md`（批 0–7 已落地） |
| 实现某个模块 | `spec/blueprint.md`，从头读到尾。它是完整合同，不需要再叠任何东西 |
| 了解技术架构 | `guide/architecture.md` |
| 怎么装、怎么配、出问题怎么办 | `guide/how-to.md` |
| 校园网开 Flux 后不可用、参考配置如何适配 | [`guide/network-policy.md`](guide/network-policy.md) |
| 新机器上把全部门禁跑起来 | `guide/dev-setup.md` |
| 上机跑测试 | `../tools/phase0/README.md`（现行的两个设备套件）；当年十问的记录在 `history/phase0.md`，0.9.5 的整张回归表在 `history/device-regression-0.9.5.md` |
| 查一个错误码的含义 | `spec/failures.md` |
| 改用户看得见的东西 | `spec/interaction.md`（§27） |
| 质疑某条断言的依据 | `history/review-log.md` |
| 提议「为什么不做 X」 | `history/rejected-and-deferred.md`（大概已经评估过了） |
| 对照 clone 里各项目的哲学与技术边界 | [`history/clone-philosophy-tech-tradeoffs-2026-09-17.md`](history/clone-philosophy-tech-tradeoffs-2026-09-17.md) |
| 搞清楚什么该问所有者 | `governance.md` |
| 写或改这些文档 | `authoring.md`；引用与编号看 `index.md` |
| **引用某个 §、发一个新号** | **`index.md`** |

## 合同只有一份

[`spec/blueprint.md`](spec/blueprint.md)，从头读到尾就是全部合同，**不需要再叠任何东西**。

它一度是三层：冻结的 0.9.0 基线加两份增量修订，读者要在脑子里叠"§8.5，经 R091-05 修订，再经 R092-11 修订"。0.9.5 把三层折成一份，两份增量移入 [`history/`](history/) 冻结为记录，增量机制废除（AUTH-7.2），`R09x-NN` 编号退役——代码里的引用已全部改写成 `§`，并由 `doc-check` 的 citations 检查守住。

**章节号一个都没变。** 折叠动的是层次，不是编号：`§2.2.1` 折叠前后指同一件事，全仓引用无一断裂。

## 为什么这么拆

两条判据叠加，先后有序。

**先按权威等级拆**，也就是上面那张表：合同、投影、记录、计划混在一个目录里，读者无法从文件名判断"违反它意味着什么"。目录名承载这个信息，放错位置就变得显眼——这是 ENG-2「不可构造优于事后校验」用在文档上。

**再按读者拆**，不按篇幅拆：如果两块内容总是被同一个人在同一次工作中一起读，它们就该在同一个文件里。技术核心（§1–§15、§20、§25、§26）是一张互相引用的密网——§2.2 的失败语义靠 §7 的程序判决与 §8.1 的锚成立，§10.5 的转移顺序靠 §8.3 的对象形状成立——实现者会把它们一起读，所以不再往下拆。

完整论证见 AUTH-0 与 AUTH-1。
