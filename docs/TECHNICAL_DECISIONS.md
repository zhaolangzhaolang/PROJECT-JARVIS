# 技术决策记录

状态说明：Accepted 为已确认；Proposed 为提案；Open 为待验证；Rejected 为不采用。

## TD-001：JARVIS 自有核心
状态：Accepted
决定：任务、记忆、权限、审计和模型路由由 JARVIS 自己掌握。

## TD-002：本地 + 云端混合
状态：Accepted
决定：本地承担轻量控制、存储和设备集成；复杂推理优先使用云端。
原因：目标电脑为 16 GB RAM、GTX 1060 6 GB，且日常同时运行多款应用。

## TD-003：云端优先，不把本地大模型作为首版前提
状态：Accepted
决定：首版不要求本地常驻大型模型，避免与现有应用争抢内存。

## TD-004：SQLite 作为首选本地结构化存储
状态：Proposed
决定：优先评估 SQLite 存储任务、配置索引和结构化记忆。
验证要求：测试事务原子性、并发审批消费、幂等约束、WAL/锁行为、崩溃恢复、迁移、备份恢复和 Windows 资源占用；验证前不升级为 Accepted。

## TD-005：OpenClaw / Personal Jarvis 作为候选而非既定底座
状态：Open
决定：比较并复用合适组件，不在完成代码与安全审查前绑定。

## TD-006：Tauri + Python
状态：Open
决定：作为候选组合，不提前锁定；比较启动时间、内存、打包和维护成本。

## TD-007：分级权限和逐动作审批
状态：Accepted（设计原则）
决定：按影响和可逆性分级；高影响动作逐次确认。尚未实现。

## TD-008：项目资料库是跨会话事实来源
状态：Accepted
决定：经确认的项目决策写入仓库；新会话先读取状态、下一步和相关设计文档。

## TD-009：JARVIS Core 显式控制循环
状态：Proposed
决定：采用理解、计划、校验、授权、执行、验证、持久化的显式可恢复控制循环。
验证要求：P1 dry-run 原型通过计划校验、策略拦截、审批失效、状态持久化、重启恢复和结果验证后再决定。

## TD-010：单机事务型存储与数据分层
状态：Proposed
决定：P1 优先验证 SQLite；任务事件与安全审计分表，记忆正文与来源分离，附件内容与元数据分离；秘密只存系统安全存储。
验证要求：完成 schema、备份恢复、迁移、隐私删除和目标 Windows 设备资源测试。

## TD-011：协议机器可读 schema
状态：Proposed
决定：协议 V0.1 以 JSON Schema Draft 2020-12 作为首版机器可读草案，定义 Request、Plan、PlanStep、SkillManifest、SkillInvocation、SkillResult、ApprovalTicket 和 TaskEvent。
验证要求：选定校验库，执行正反例、format、边界值和模糊输入测试；跨字段业务规则仍由 Core 实现。

## TD-012：SQLite 初始迁移脚本
状态：Proposed
决定：建立 database/001_initial_schema.sql 作为 P1 初始数据库结构草案，包含会话、请求、任务、步骤、任务事件、审批、安全审计、产物和迁移记录。
验证要求：在隔离测试数据库执行并验证外键、事务、并发审批消费、幂等、崩溃恢复和 migration 行为；不得直接在用户正式环境执行。

## TD-013：Evidence Signing 与 Owner Authentication 密钥隔离
状态：Proposed（架构边界已确认；密钥托管方案 Open）

决定：
- Trust Root 历史检查点使用独立的 Evidence Signing Key，不复用 Owner Authentication Challenge Key，也不复用 publisher release-signing key。
- 密码学协议放在独立的纯函数/协议模块；Core runtime 负责注入签名提供器和受信公钥来源；SQLite Repository 只负责事务性保存事件与检查点引用，不持有私钥、不调用 OS 密钥 API。
- 首阶段只实现可注入的测试签名提供器与离线验证；生产 OS-backed provider、私钥生成/导入、备份恢复和独立 checkpoint retention 暂不实现。
- 不把私钥、可导出私钥字节或 bearer secret 放入 SQLite、Git、日志、模型上下文或 Skill Worker。
- 单纯保存签名和公钥在同一 SQLite 数据库不构成独立信任锚；验证公钥必须来自数据库信任边界之外的固定/受保护来源，且已签名 checkpoint 必须独立留存。

原因：
- `owner_identity.py` 明确不存储/生成私钥；其 Challenge Domain 专用于 Owner Authentication。
- `owner_auth.py` 的 AuthenticatedPrincipal 是 Core 内存授权上下文，不是签名密钥托管接口。
- `runtime.py` 当前是显式 CLI 诊断/初始化入口，尚无长期运行的服务容器或 OS key provider 生命周期。
- `SQLiteTaskRepository` 是事务型数据访问层，不应承担密钥托管或平台 API 职责。

建议依赖方向：
`Core Runtime / composition root → Evidence Signing Provider Protocol`
`Core Runtime → checkpoint orchestration → canonical evidence functions`
`checkpoint orchestration → SQLite repository (persist/read evidence only)`
`OS-backed provider → platform secure storage (future adapter; injected, never imported by repository)`

验证要求：
1. 测试 provider 可在隔离测试中签名/验证，但测试私钥只在测试进程内生成。
2. 相同 canonical checkpoint 在不同运行中产生相同待签名字节；签名 envelope 严格校验 domain、schema、key fingerprint 和 signature。
3. Owner Authentication 与 Evidence Signing 使用不同 domain、key identity 和生命周期；测试拒绝跨域复用。
4. Repository 测试证明数据库只保存公钥标识、签名和 checkpoint 元数据，不保存私钥材料。
5. OS provider 缺失、密钥不可用、密钥撤销或独立 anchor 缺失时，检查点创建/验证失败关闭。
6. 独立 retention 与受信公钥来源落实前，不宣称能够抵御完整数据库回滚/重写。

未决事项：
- Windows Credential Manager / CNG / DPAPI 与 Linux Secret Service / TPM 等候选的可用性、保护级别和恢复语义需逐平台研究，不能仅凭 API 名称假定等价。
- 需要决定 checkpoint 的独立备份介质、恢复流程、多设备一致性与密钥轮换授权。



## 第 73 阶段：Decision History Governance Audit V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit.py`，对多设备便携式 Decision History 与其 pairwise comparison 生成可离线重放的治理审计报告。

- 每份输入历史先由既有 verifier 完整重放，清单绑定精确 history digest、stream ID、generation count 与 history head。
- 每份比较报告必须由既有跨设备 verifier 重放，并且嵌入的左右历史字节必须与清单中的原始字节完全一致。
- 只有清单内不同历史组成的预期 pair 才可比较；拒绝自比较、清单外比较和重复 pair。
- 只有所有不同历史 pair 均有比较证据，才允许报告 `CONSISTENT_WITH_SUPPLIED_EVIDENCE`；缺少 pair 时报告 `INSUFFICIENT_COMPARISON_EVIDENCE`。
- 语义分歧报告 `DIVERGENCE_REQUIRES_HUMAN_REVIEW`；共同前缀上的单边进展报告 `PROGRESSION_REQUIRES_HUMAN_REVIEW`。
- 报告嵌入原始历史与比较 payload，使用严格 JSON、重复键/非有限数拒绝和确定性重放验证。

边界：该模块只审计调用方提供的离线证据，不认证 reviewer 身份或裁决权限，不建立可信时间、外部 custody、历史完整性或 anti-rollback；不选择权威历史、不合并或修改来源、不授权或执行恢复。更长的决策历史不代表更权威。

同时加固第 69 阶段 Audit History Governance Audit：拒绝自比较/非预期 pair，并对输入 payload 列表执行严格类型检查，避免无关比较污染完整性判断。


## 第 74 阶段：Decision History Governance Audit Decision Record V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision.py`，为第 73 阶段跨设备决策历史治理审计生成独立、可离线验证的人工审查记录。

- 内嵌完整治理审计 payload，并在验证时重新执行审计重放。
- 绑定 audit digest、disposition、历史数量、比较数量、缺失 pair 数量及是否需要人工审查。
- 决策类别限定为确认发现、请求更多证据、保留分歧历史、保持历史分离、无解决关闭审查；不提供“选择权威历史”等操作。
- reviewer label、理由和带时区时间均作为调用方声明记录；严格校验字段、重复 JSON 键、非有限数、规范 JSON 和摘要。
- 离线 verifier 重建全部绑定字段并精确比较记录，拒绝篡改或非规范载荷。

边界：记录不认证审查者身份、裁决权限或可信时间；不建立外部 custody、历史完整性或 anti-rollback；不选择/合并/修改历史，不授权或执行恢复。记录中的决定只是可重放的审查陈述，不是系统执行许可。


## 第 75 阶段：Decision Governance Audit Decision History V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_history.py`，将第 74 阶段人工审查记录组织为可移植、可离线重放的 generation chain。

- 每一代嵌入精确的第 74 阶段 decision record payload，并重新验证其完整治理审计。
- 事件绑定 generation、caller timestamp、decision record digest、前序 event digest 与当前 event digest。
- verifier 检查 generation 连续性、链连接、每条决策记录、head digest、history digest、严格 JSON 与规范序列化。
- 限制最大 10,000 条记录和 96 MiB；拒绝空历史、错误类型、重复 JSON 键、非有限数、非规范载荷和链篡改。

边界：该链仅证明提交的确切有序记录集合，不证明历史完整、作者身份、审查权限、可信时间、外部 custody 或 anti-rollback；更长历史不自动更权威，也不选择设备历史、不合并来源、不授权恢复。


## 第 76 阶段：Decision Governance Audit Decision History Cross-Device Comparison V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_governance_audit_decision_comparison.py`，对不同设备的第 75 阶段审查决定历史进行离线语义比较。

- 先完整验证双方 decision history，并要求 stream ID 不同。
- 逐代重放嵌入的审查记录，比较 decision、audit disposition、历史/比较数量、缺失 pair 数、人工审查标志及 rationale。
- 忽略设备本地 stream ID、时间戳、reviewer label 和精确 payload 字节差异。
- 输出 `IDENTICAL`、`LEFT_AHEAD`、`RIGHT_AHEAD` 或 `DIVERGENT`，并记录共同语义前缀长度。
- 比较报告嵌入双方精确历史字节，离线 verifier 重新验证来源历史并精确重建报告。

边界：语义相同不证明 reviewer 身份或决策权限；较长历史不自动权威或完整；不认证外部 custody、可信时间或 anti-rollback，不选择权威设备、不合并/修改历史、不授权或执行恢复。


## 第 77 阶段：Decision Evidence Unified Review Interface V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review.py`，为第 76 阶段跨设备比较报告提供统一、可离线重放的审查投影。

- 重新验证嵌入的跨设备比较、两份 decision history 及其每代人工审查记录。
- 汇总两侧 stream ID、历史摘要、代数、逐代决策、审计 disposition、最新决定与是否需要人工复核。
- 比较结果不是 `IDENTICAL`，或任一侧的嵌套审计 disposition 不是 `CONSISTENT_WITH_SUPPLIED_EVIDENCE` 时，标记需要人工复核。
- 报告嵌入精确比较 payload，使用严格 JSON、重复键/非有限数拒绝、规范序列化和确定性重放验证。
- 对嵌入大小进行预检，并限制报告最大 96 MiB。

边界：该接口只整理调用方提供的离线证据；不认证 reviewer 身份、裁决权限、可信时间、外部 custody、历史完整性或 anti-rollback。人工复核标志不是授权。模块不选择权威历史、不合并或修改来源、不授权或执行恢复。


## 第 78 阶段：Governance Decision Evidence Review Export Bundle V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_bundle.py`，为第 77 阶段统一审查报告提供便携式导出、导入和离线验证入口。

- 导出前完整验证统一审查报告，封装其精确字节、SHA-256 摘要、比较 disposition 与人工复核标志。
- 导入时执行严格 UTF-8/JSON、重复键与非有限数拒绝、Base64 校验、摘要绑定和规范 JSON 检查；返回原始审查报告字节，不静默重写。
- 独立 bundle verifier 在导入后重新播放完整 review 及嵌套比较、历史和审查证据。
- 传输包最大 96 MiB，并在嵌套验证前预检 Base64 扩展和元数据预算。

边界：bundle 摘要是无密钥 SHA-256，不认证作者、可信时间、外部 custody、历史完整性或 anti-rollback。Import 只验证传输封装，不应被当作完整证据验证；必须调用 bundle verifier。导出、导入和验证均不选择权威历史、不合并或修改来源、不授权或执行恢复。


## 第 79 阶段：Governance Review Evidence Manifest & Inventory V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory.py`，用于将多份便携式统一审查证据包组织为可离线重放的清单。

- 每个成员必须先通过第 78 阶段 bundle verifier，清单记录精确 bundle 摘要、review 摘要、比较 disposition 和人工复核标志。
- 清单内嵌每个 bundle 的原始字节；离线 verifier 会重新验证所有 bundle 并精确重建整个清单。
- 拒绝重复 bundle；按 bundle digest 排序，使相同输入集合不受调用顺序影响。
- 限制最多 32 个 bundle、聚合输入及输出最大 96 MiB，并在嵌套验证前预检 Base64 扩展和元数据预算。

边界：清单只覆盖调用方提交的证据集合，不证明集合完整、来源身份、可信时间、外部 custody 或 anti-rollback。成员被清单收录不意味着任何设备或审查记录具有权威性。该模块不合并 bundle、不选择权威历史、不授权或执行恢复。


## 第 80 阶段：Governance Review Inventory Cross-Device Reconciliation V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_comparison.py`，对两份设备提交的审查证据清单进行只读成员集合比较。

- 双方清单先分别通过第 79 阶段完整 verifier，所有内嵌 bundle 也会被重放验证。
- 以精确 bundle 字节摘要比较成员，输出 shared、left-only、right-only digest 清单和计数。
- 分类为 `SAME_MEMBERSHIP`、`LEFT_SUPERSET`、`RIGHT_SUPERSET`、`OVERLAPPING_DIVERGENT` 或 `DISJOINT`。
- 比较报告内嵌双方清单原始字节，离线 verifier 重新验证两侧并精确重建报告。
- 输入和输出受 96 MiB 上限约束，并在嵌套验证前检查编码膨胀和元数据预算。

边界：superset 只表示提交证据包的集合包含关系，不意味着更新、更完整或更权威。摘要不认证来源身份、可信时间、外部 custody、清单完整性或 anti-rollback。该模块不合并清单、不选择权威设备、不修改证据、不授权或执行恢复。


## 第 81 阶段：Governance Inventory Reconciliation Review Record V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record.py`，为第 80 阶段跨设备证据清单比较生成独立、可移植的人工审查记录。

- 内嵌双方精确 inventory comparison payload；验证时重新播放双方清单及其全部嵌套 bundle。
- 绑定比较摘要、比较 disposition、共同/单边成员数量和人工复核标志。
- 决策类别限定为确认发现、请求更多证据、保留双方清单、保持清单分离或无解决关闭审查。
- reviewer label、理由和带时区时间作为调用方声明记录；严格验证字段、重复 JSON 键、非有限数、规范 JSON 和摘要。
- 对嵌入大小进行预检，并限制记录最大 96 MiB。

边界：审查记录不认证 reviewer 身份、裁决权限或可信时间；不建立外部 custody、清单完整性或 anti-rollback。审查结论不是执行许可，不选择权威设备或清单、不合并或修改证据、不授权或执行恢复。


## 第 82 阶段：Governance Inventory Review Record Export Bundle V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle.py`，为第 81 阶段人工审查记录提供标准化便携导出、导入和离线验证。

- 导出前完整验证审查记录及其嵌套跨设备清单比较、两侧清单和全部审查 bundle。
- Bundle 封装审查记录精确字节、SHA-256 摘要、决定、比较 disposition、人工复核标志和审查记录摘要。
- Import 严格校验 UTF-8/JSON、重复键、非有限数、Base64、摘要、字段类型和规范 JSON，返回原始审查记录字节，不静默重写。
- 独立 bundle verifier 重新播放完整审查记录，并将决定、比较状态、摘要和安全标志与外层 bundle 元数据逐项绑定。
- 最大 96 MiB，并在嵌套验证前预检 Base64 扩展和元数据预算。

边界：无密钥 SHA-256 不认证作者、审查者身份、裁决权限、可信时间、外部 custody、历史完整性或 anti-rollback。Import 只验证传输封装，不能代替完整离线 verifier。该 bundle 不选择权威清单、不合并或修改证据、不授权或执行恢复。


## 第 83 阶段：Governance Review Record Bundle Inventory V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory.py`，将多份第 82 阶段便携审查记录 Bundle 组织为可移植、可离线验证的清单。

- 每个成员必须先通过第 82 阶段 bundle verifier，验证审查记录、跨设备比较、双方清单及所有嵌套证据。
- 清单记录精确 bundle 摘要、review record 摘要、审查决定、比较 disposition 和人工复核标志。
- 清单嵌入每个 Bundle 的原始字节；验证时重放所有成员并精确重建规范清单。
- 拒绝重复 Bundle，按精确 Bundle digest 排序，确保输入顺序不影响结果。
- 限制最多 32 个 Bundle、聚合输入及输出最大 96 MiB，并在嵌套验证前预检 Base64 扩展和元数据预算。

边界：清单只代表调用方提交的成员集合，不证明审查者身份、决定权限、可信时间、外部 custody、集合完整性或 anti-rollback。收录不使任何审查决定或来源成为权威。模块不合并 Bundle、不选择权威清单、不授权或执行恢复。


第 83 阶段补充加固：离线 verifier 在 Base64 解码和嵌套 bundle 验证之前，先拒绝空清单、超过 32 个成员、非字符串成员以及超出输入预算的编码清单，避免不必要的解码与嵌套工作。


## 第 84 阶段：Governance Review Record Bundle Inventory Cross-Device Reconciliation V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison.py`，对两份设备提交的第 83 阶段审查记录 Bundle 清单执行只读成员集合比较。

- 双方清单先分别通过完整 verifier，重放其中每份第 82 阶段 Bundle、审查记录及其全部嵌套证据。
- 以精确 Bundle 字节摘要计算 shared、left-only 和 right-only 成员及计数。
- 分类为 `SAME_MEMBERSHIP`、`LEFT_SUPERSET`、`RIGHT_SUPERSET`、`OVERLAPPING_DIVERGENT` 或 `DISJOINT`。
- 比较报告嵌入双方清单原始字节；离线 verifier 重放双方并精确重建规范报告。
- 输入和输出最大 96 MiB，并在嵌套验证前预检编码膨胀和元数据预算。

边界：比较只覆盖调用方提交的两份清单。superset 不代表更新、更完整或更权威；无密钥摘要不认证来源、reviewer 身份、决定权限、可信时间、外部 custody 或 anti-rollback。该模块不合并清单、不选择权威设备、不修改 Bundle、不授权或执行恢复。


## 第 85 阶段：Governance Review Record Bundle Inventory Comparison Decision Record V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision.py`，为第 84 阶段跨设备审查记录 Bundle 清单比较生成独立、可移植的人工裁决记录。

- 内嵌双方精确比较报告；离线验证时重放双方清单、每份审查 Bundle 和全部嵌套证据。
- 绑定比较字节摘要、比较 disposition、共同/单边 Bundle 数量及人工复核标志。
- 决策类别限定为确认发现、请求更多证据、保留双方清单、保持清单分离或无解决关闭审查。
- reviewer label、理由和带时区时间作为调用方声明记录；验证拒绝重复 JSON 键、非有限数、错误字段、超限输入和非规范/篡改记录。
- 元数据和嵌入大小在重放嵌套比较前预检；记录最大 96 MiB。

边界：该记录不认证 reviewer 身份、决定权限或可信时间，不建立外部 custody、清单完整性或 anti-rollback。裁决不代表权威设备选择，不合并或修改 Bundle，不构成恢复授权，也不执行恢复。


## 第 86 阶段：Governance Review Record Bundle Inventory Comparison Decision Export Bundle V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_bundle.py`，为第 85 阶段人工裁决记录提供标准化便携导出、导入和离线验证。

- 导出前完整验证裁决记录及其跨设备比较、双方清单、每份审查 Bundle 和全部嵌套证据。
- Bundle 封装裁决记录精确字节、SHA-256 摘要、决定、比较 disposition、人工复核标志及裁决记录内容摘要。
- Import 严格校验 UTF-8/JSON、重复键、非有限数、Base64、摘要、字段类型和规范 JSON，并返回原始裁决记录字节。
- 独立 Bundle verifier 重新播放完整裁决记录，并将外层决定、比较状态、摘要和安全标志与已验证记录逐项绑定。
- 最大 96 MiB，并在嵌套验证前预检 Base64 扩展和元数据预算。

边界：无密钥 SHA-256 不认证作者、reviewer 身份、裁决权限、可信时间、外部 custody、清单完整性或 anti-rollback。Import 只验证传输封装，不能代替完整离线 verifier。该 Bundle 不选择权威设备或清单、不合并或修改证据、不授权或执行恢复。


## 第 87 阶段：Governance Review Record Bundle Inventory Comparison Decision History V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history.py`，将第 86 阶段便携裁决 Bundle 组织为有序、可离线重放的哈希链接历史。

- 每个成员必须先通过第 86 阶段完整 verifier，重新验证裁决记录、跨设备比较、双方清单及所有嵌套证据。
- 每条历史记录绑定严格递增的序号、前序 entry digest、裁决 Bundle 原始字节和摘要、决定、比较 disposition 及人工复核标志。
- 每条 entry 使用规范 JSON SHA-256 digest 链接前一条；history head 和整体摘要绑定全部成员与顺序。
- 验证时重放每个嵌套 Bundle，重新构造每个 entry 与整个 history，并要求输入字节完全符合规范序列化。
- 拒绝重复 Bundle、重复 JSON 键、非有限数、错误序号/链接、摘要不匹配、超限成员数和超限编码体积。
- 限制最多 64 条，整体最大 96 MiB；数量、成员类型和 Base64 体积在嵌套 verifier 前预检。

边界：顺序由调用方提供，不证明真实时间顺序。无密钥摘要链可检测局部编辑，但不能防止整份历史被替换、截断、回滚或恢复旧备份；不认证 reviewer 身份、决定权限、可信时间、外部 custody 或历史完整性。历史更长不代表更权威、更完整或更新。模块不选择权威设备/清单、不合并证据、不授权或执行恢复。


## 第 88 阶段：Governance Review Record Bundle Inventory Comparison Decision History Comparison V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison.py`，对两份已验证的第 87 阶段裁决历史进行离线跨设备比较。

- 双方历史在比较前分别通过完整 verifier，递归重放每条裁决 Bundle 及其所有嵌套证据。
- 比较精确历史字节摘要、历史 head、记录数量、共同前缀长度，以及双方共享/独有的 Bundle 摘要集合。
- 分类包括 `IDENTICAL_HISTORY`、`SAME_MEMBERSHIP_DIFFERENT_ORDER`、`LEFT_PREFIX_OF_RIGHT`、`RIGHT_PREFIX_OF_LEFT`、`SHARED_DIVERGENT_BRANCH` 和 `DISJOINT_HISTORIES`。
- 报告封装双方原始历史字节；Verifier 重放双方历史并精确重建规范比较报告。
- 输入和输出最大 96 MiB，并在嵌套历史验证前预检输入体积和 Base64 膨胀。

边界：比较只覆盖调用方提供的两份历史。前缀关系不证明真实时间先后、更新、完整性或权威性；共享成员不证明共享可信来源或 custody。无密钥摘要不能防止整份历史替换、截断或回滚。该模块不选择权威设备/历史、不合并历史、不授权或执行恢复。


## 第 89 阶段：Governance Decision History Comparison Decision Record V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision.py`，为第 88 阶段跨设备裁决历史比较提供独立的人工审查记录。

- 内嵌双方精确比较报告字节，并绑定报告摘要、两侧历史摘要、比较 disposition、历史数量、共同前缀及共享/独有成员计数。
- 决策类别限定为确认分歧、请求更多证据、保留双方历史、保持历史分离或无解决关闭审查。
- 记录调用方提供的 reviewer label、带时区时间和理由；限制字段长度并严格验证决策枚举。
- 离线验证时重放双方历史及所有嵌套证据，重新计算比较并精确重建裁决记录。
- 拒绝重复 JSON 键、非有限数、错误字段、无时区时间、非法决定、超限输入及篡改记录；最大 96 MiB，并在嵌套验证前预检体积。

边界：reviewer label、时间、决定和理由均为调用方声明，不认证身份、权限或可信时间，也不建立外部 custody、历史完整性或 anti-rollback。裁决不选择权威历史、不合并或修改证据、不授权或执行恢复。


## 第 90 阶段：Governance Decision History Comparison Decision Portable Bundle V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle.py`，将第 89 阶段人工审查记录封装为可携带的离线 Bundle。

- Export 前完整验证第 89 阶段审查记录，保留其精确原始字节，并绑定外层 SHA-256、内部记录摘要、决定、reviewer label、比较 disposition 和双方历史摘要。
- Import 严格检查格式、schema、重复 JSON 键、非有限数、Base64、大小限制、摘要和规范 JSON；Import 只验证传输封装，不代表嵌套审查记录或历史证据已验证。
- 独立 Bundle Verifier 重放第 89 阶段审查记录、双方历史比较及嵌套证据，并重新构建外层元数据，确保绑定一致。
- 最大 96 MiB；输入编码体积在嵌套验证前预检。

边界：外层及内部 SHA-256 均为无密钥摘要，不认证作者、reviewer 身份、裁决权限、可信时间、外部 custody、历史完整性或 anti-rollback。便携 Bundle 不选择权威历史、不合并证据、不授权或执行恢复。


## 第 91 阶段：Governance Decision History Comparison Decision Bundle Inventory V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory.py`，为第 90 阶段便携裁决审查 Bundle 建立离线 Inventory。

- 每份输入 Bundle 均通过第 90 阶段完整 verifier，递归验证审查记录、双方历史比较和嵌套证据。
- 每个条目绑定精确 Bundle 字节 SHA-256、内部审查记录摘要、decision、reviewer label、比较 disposition 和人工审查标志。
- 以精确 Bundle 摘要稳定排序，拒绝重复 Bundle；最多 32 份，整体最大 96 MiB。
- Inventory 同时保存规范化清单和所有原始 Bundle 字节的 Base64 表示；Verifier 重放所有 Bundle 并精确重建清单。
- 拒绝重复 JSON 键、非有限数、错误字段、非法 Base64、数量/体积超限和篡改。

边界：Inventory 只覆盖调用方提交的精确 Bundle 集合。无密钥 SHA-256 不认证作者、reviewer 身份、决定权限、可信时间、外部 custody、完整性或 anti-rollback；成员关系不使任何决定或来源成为权威。模块不合并 Bundle、不选择权威 Inventory、不授权或执行恢复。


## 第 92 阶段：Governance Decision Review Bundle Inventory Cross-Device Comparison V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_history_comparison_decision_bundle_inventory_comparison.py`，对两份第 91 阶段 Inventory 执行离线跨设备比较。

- 比较前分别完整重放两份 Inventory，递归验证每个便携裁决审查 Bundle 及其嵌套证据。
- 绑定双方 Inventory 原始字节摘要、Bundle 数量、共同成员和左右独有成员摘要及数量。
- 分类：`IDENTICAL_INVENTORY`、`SAME_MEMBERSHIP_DIFFERENT_MANIFEST`、`LEFT_STRICT_SUBSET_OF_RIGHT`、`RIGHT_STRICT_SUBSET_OF_LEFT`、`SHARED_DIVERGENT_MEMBERSHIP`、`DISJOINT_INVENTORIES`。
- 比较报告封装双方原始 Inventory 字节；Verifier 重放双方 Inventory 并精确重建规范报告。
- 输入/输出最大 96 MiB，严格字段、重复 JSON 键拒绝、Base64校验及规范序列化验证。

边界：集合包含关系不证明时间先后、更新、完整性或权威性；共享 Bundle 摘要只证明字节相同，不证明来源或 custody 可信。无密钥摘要不能防止整个 Inventory 被替换、截断或回滚。本模块不选择权威设备/Inventory、不合并、不授权或执行恢复。


## 第 93 阶段：Governance Decision Review Bundle Inventory Comparison Decision Record V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record.py`，将第 92 阶段跨设备 Inventory Comparison 固化为可离线验证的人工审查记录。

- 嵌入比较报告精确原始字节，并绑定其 SHA-256、双方 Inventory 摘要、Bundle 数量、共同/独有成员数量及比较 disposition。
- 记录有限决定枚举、调用方提供的 reviewer label、带时区 ISO-8601 时间和非空理由。
- Verifier 重放嵌入比较报告、双方 Inventory 及所有嵌套 Bundle 证据，并精确重建规范审查记录。
- 拒绝重复 JSON 键、非有限值、错误字段、非法决定、无时区时间、非法 Base64、超限输入和篡改；最大 96 MiB，并在嵌套验证前预检大小。

边界：reviewer label、决定、理由和时间均为调用方声明；不认证审查者身份、权限或可信时间。SHA-256 无密钥，不提供外部 custody、完整性或 anti-rollback 保证。审查记录不选择权威 Inventory、不合并或修改证据、不授权或执行恢复。


## 第 94 阶段：Governance Decision Review Inventory Comparison Decision Record Portable Bundle V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle.py`，为第 93 阶段 Decision Record 提供便携传输封装。

- 导出前完整验证审查记录、跨设备比较、双方 Inventory 和所有嵌套 Bundle 证据。
- 保留审查记录精确原始字节，并绑定外层字节摘要、内部记录摘要、decision、reviewer label、时间、disposition、双方 Inventory 摘要及成员数量。
- Import 严格验证传输Envelope：格式/schema、精确字段、重复 JSON 键、非有限值、Base64、摘要、体积限制及规范 JSON；Import 明确不验证嵌套审查记录。
- 独立 Bundle Verifier 重新验证嵌套 Decision Record 和完整比较证据，并重建外层 Bundle 元数据，要求精确字节一致。
- 最大 96 MiB；导出前对 Base64 扩展和元数据开销进行大小预检。

边界：无密钥 SHA-256 不认证作者、reviewer 身份、决定权限、可信时间、外部 custody、完整性或 anti-rollback。Import 成功仅代表传输封装通过验证；必须调用完整 Bundle Verifier 才能确认嵌套证据。该 Bundle 不选择权威 Inventory、不合并、不授权或执行恢复。


## 第 95 阶段：Governance Decision Record Portable Bundle Inventory V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory.py`，为第 94 阶段便携 Decision Record Bundle 建立离线 Inventory。

- 每份 Bundle 均通过第 94 阶段完整 Verifier，递归验证 Decision Record、跨设备比较、双方 Inventory 和所有嵌套 Bundle 证据。
- 每个清单条目绑定精确 Bundle 字节摘要、内部/外层记录摘要、decision、reviewer label、caller-supplied 时间、比较 disposition、双方 Inventory 摘要和人工审查标志。
- Inventory 最多 32 份、整体最大 96 MiB；按精确 Bundle 字节 SHA-256 稳定排序，拒绝重复 Bundle。
- Inventory 同时保存规范化条目和原始 Bundle 字节 Base64；Verifier 预检数量、编码/解码总体积，重放所有 Bundle 并精确重建清单。
- 拒绝重复 JSON 键、非有限数、错误字段、非法/非规范 Base64、数量/体积超限和篡改。

边界：Inventory 仅覆盖调用方提交的精确 Bundle 集合。SHA-256 无密钥，不认证作者、reviewer 身份、决定权限、可信时间、外部 custody、完整性或 anti-rollback；reviewer label 和时间仍是调用方声明。成员关系不产生权威性。本模块不合并 Bundle、不选择权威 Inventory、不授权或执行恢复。


## 第 96 阶段：Governance Decision Record Bundle Inventory Cross-Device Comparison V0.1

新增 `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_review_inventory_review_record_bundle_inventory_comparison_decision_record_bundle_inventory.py`，对两份第 95 阶段 Decision Record Bundle Inventory 执行只读、离线、确定性比较。

- 比较前分别完整验证两份 Inventory，递归重放其全部便携 Bundle、Decision Record 及嵌套证据。
- 绑定双方 Inventory 原始字节 SHA-256、Bundle 数量，以及 shared、left-only、right-only 精确 Bundle 摘要和计数。
- 分类为 `IDENTICAL_INVENTORY`、`LEFT_STRICT_SUBSET_OF_RIGHT`、`RIGHT_STRICT_SUBSET_OF_LEFT`、`SHARED_DIVERGENT_MEMBERSHIP` 或 `DISJOINT_INVENTORIES`。第 95 阶段按精确 Bundle 摘要排序并规范化构建清单；在同一 schema/算法下，相同成员集合只能产生相同规范 Inventory，因此不单列“相同成员、不同 manifest”状态；若完整验证后出现该矛盾，比较将拒绝输入。
- 比较报告嵌入双方 Inventory 原始字节；Verifier 重放双方 Inventory 并精确重建规范报告。
- 最大 96 MiB；嵌套验证前预检输入和 Base64 体积，拒绝重复 JSON 键、非有限值、非法/非规范 Base64、错误字段、超限和篡改。

边界：子集关系不证明时间先后、更新、完整性或权威性；共享摘要只证明字节相同，不认证来源、reviewer、可信时间或外部 custody。无密钥 SHA-256 不防止整个 Inventory 被替换、截断或回滚。本模块不选择权威 Inventory、不合并证据、不授权或执行恢复。


## CI 修复：Lifecycle Audit 紧凑比较引用 V0.2

第 65 阶段 Lifecycle Governance Audit 新版输出使用 schema `0.2`：只保存一次原始 Bundle 字节；比较清单保存比较摘要、左右 Bundle digest、disposition 和共同前缀计数。Verifier 根据精确 Bundle 引用重新构建每份 pairwise comparison，并完整重放后精确比较规范报告。这样避免 Audit 同时重复保存 Bundle 原文与已嵌入相同 Bundle 的 Comparison 原文，降低多层证据嵌套造成的指数级字节膨胀。

Verifier 继续接受并完整重放旧 schema `0.1`（其中包含原始 comparison payload），以保持既有便携证据可读。该优化不改变审查结论、授权边界或信任假设；SHA-256 仍不认证作者、可信时间、外部 custody 或 anti-rollback。


### PR #3 follow-up — bounded pairwise audit replay

- Schema 0.2 comparison reconstruction is now lazy: exact bundle references are resolved once, then each pairwise comparison is rebuilt and verified as the audit builder consumes it.
- The audit builder retains only compact comparison metadata and bounded pair identifiers; it does not retain all reconstructed comparison payloads at once.
- The comparison inventory count is preflighted against the 32-bundle maximum (496 pairs), and the iterator must yield exactly the declared count.
- Legacy schema 0.1 remains list-based and continues to replay its embedded comparison payloads for compatibility.
- This reduces transient memory amplification; it does not add source authentication, trusted time, external custody, or anti-rollback guarantees.


### PR #3 follow-up — encoded-size preflight and legacy compatibility

- The portable audit-history builder now validates every supplied audit payload as non-empty bytes and sums its Base64 encoded length before invoking any nested audit verifier or allocating encoded strings. The final canonical JSON size check remains authoritative because event metadata also contributes to the output size.
- The aggregate governance audit builder performs the same early Base64 budget check for bundle payloads; legacy schema 0.1 additionally accounts for its embedded pairwise comparison payloads. Schema 0.2 comparison replay remains streamed and does not retain reconstructed comparison payloads.
- Regression tests prove that over-budget inputs are rejected before nested verification begins, and that a canonical legacy schema 0.1 report still verifies after schema 0.2 becomes the writer format.
- These are bounded-work and compatibility improvements only; they do not add authenticated identity, trusted time, external custody, completeness, or anti-rollback guarantees.
