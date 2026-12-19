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
