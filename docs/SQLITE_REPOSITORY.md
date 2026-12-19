# SQLite Migration Runner 与 Task Repository V0.1

状态：首版实现已提交，需由 GitHub Actions 执行隔离测试；尚未在用户 Windows 主机运行。

## 1. Migration runner
实现位于 `jarvis_core/sqlite_store.py`：
- 仅接受版本控制中的 Migration 对象；按版本排序，拒绝重复/非正版本。
- SHA-256 基于 SQL UTF-8 原文计算，已应用迁移的名称或 checksum 变化会拒绝启动。
- 每个 migration 使用 `BEGIN IMMEDIATE`，逐条使用 `sqlite3.complete_statement` 分割并执行；DDL 与 migration 元数据在同一事务提交。
- 执行失败回滚 DDL 和版本记录；重复运行相同 migration 是幂等的。
- 不允许在已有事务中启动迁移。
- 连接工厂开启并验证外键、设置有限 busy timeout，并检查 JSON 函数可用。

迁移 SQL 是可信的仓库代码，不得接受模型或用户提供的 SQL。当前 migration runner 还未包含目录自动发现、备份编排和 schema downgrade；上线前需补充。

## 2. SQLiteTaskRepository
- `transition` 在一个短事务内读取当前状态/version，调用纯函数状态机，使用 status + version 条件更新，并追加 TaskEvent；可选 Audit Record 与二者同事务提交。
- 当 `audit_required=True` 时，缺少审计记录会在开始事务前拒绝。
- 事件序号由数据库当前最大 sequence + 1 推导，并通过 `UNIQUE(task_id, sequence)`、event_id 主键和写事务竞争保护。
- 审批消费采用条件 UPDATE：仅 approved 且未过期的票据可转为 consumed；审计写入失败会回滚票据消费。
- 所有数据库操作参数化；模型、技能和网络调用不得放在事务中。

## 3. 当前限制
- 此版不包含任务/会话创建服务、恢复扫描、执行器 invocation/outbox、审批摘要规范化计算或密钥管理。
- SQLiteTaskRepository 是 Core 内部模块，不提供给技能使用。
- Audit fail-closed 目前落实于调用方明确标记 `audit_required` 的事务 API；未来应由不可由模型修改的 Core Policy 自动决定是否必须审计，不能让不可信调用方自行降级。
- append-only 目前由 Repository API 约束和数据库主键/唯一约束支持，尚未加 UPDATE/DELETE trigger；保留/删除策略确定后再实施触发器。
- 并发测试当前在单连接隔离测试中验证事务语义；多连接竞争与锁超时测试仍需补充。
- 审批参数/目标/数据范围摘要仍必须由 Core 规范化后计算，当前仓库 API 只消费数据库中已存储的审批记录，不接受调用方摘要作为执行授权证明。
- 不代表具备真实技能执行能力，也未在用户电脑安装或运行。
