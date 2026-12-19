# SQLite Migration Runner 与 Task Repository V0.2

状态：已实现首版持久化、事务审计和重启隔离恢复；CI 正在验证新增并发/恢复测试。未在用户 Windows 主机运行。

## 1. Migration runner
实现位于 `jarvis_core/sqlite_store.py`：
- 仅接受版本控制中的 Migration 对象；按版本排序，拒绝重复/非正版本和跳号。
- SHA-256 基于 SQL UTF-8 原文计算，已应用迁移的名称或 checksum 变化会拒绝启动。
- 每个 migration 使用 `BEGIN IMMEDIATE`，逐条使用 `sqlite3.complete_statement` 分割并执行；DDL 与 migration 元数据在同一事务提交。
- 执行失败回滚 DDL 和版本记录；重复运行相同 migration 是幂等的。
- 不允许在已有事务中启动迁移。
- 连接工厂开启并验证外键、设置有限 busy timeout，并检查 JSON 函数可用。

迁移 SQL 是可信的仓库代码，不得接受模型或用户提供的 SQL。目录自动发现、备份编排和 schema downgrade 尚未实现。

## 2. SQLiteTaskRepository
- `transition` 在一个短事务内读取当前状态/version，调用纯函数状态机，使用 status + version 条件更新，并追加 TaskEvent 与必需 Audit Record；三者同事务提交。
- 每次持久化任务状态转换都必须带审计记录，API 不再提供可由调用方关闭的 `audit_required` 开关。
- Transition Audit 必须绑定同一 task、step、correlation_id，且 action 为 `task.transition`；审计写入失败时状态和事件回滚。
- 事件序号在 `BEGIN IMMEDIATE` 事务内计算，并通过 `UNIQUE(task_id, sequence)`、event_id 主键和写锁保护。
- 审批消费采用条件 UPDATE：仅 approved 且未过期的票据可转为 consumed；Audit 必须绑定同一 approval、task、step，且 action 为 `approval.consume`；审计写入失败会回滚票据消费。
- 新增双连接并发测试：两个独立 SQLite 连接同时消费同一审批，预期恰好一个成功、另一个被拒绝。

## 3. Restart recovery
`recover_interrupted_tasks` 在单一事务中：
1. 查找状态为 running/verifying 的任务。
2. 将任务转为 paused，并递增乐观锁版本。
3. 将其 running/verifying 步骤标记为 interrupted。
4. 写入恢复 TaskEvent 和必需的 Audit Record。
5. 任一更新或审计失败，整批事务回滚。

恢复只负责隔离不确定任务，不推断外部副作用成功或失败，也不自动重放。后续必须由独立 reconciliation 流程检查执行器记录和外部系统状态，之后才允许继续或取消。

## 4. 当前限制
- 此版不包含执行器 invocation/outbox、执行器心跳、恢复扫描的进程启动集成或外部状态核对。
- Audit fail-closed 仍依赖 Core 内部调用方正确设置 `audit_required`；下一步必须由不可由模型修改的 Policy 自动决定受保护操作是否强制审计。
- append-only 目前由 Repository API 和主键/唯一约束支持，尚未加 UPDATE/DELETE trigger；需先定义保留、脱敏和删除策略。
- 审批参数/目标/数据范围摘要仍需由 Core 规范化计算；当前接口不把数据库中的 digest 当成充分授权证明。
- 多连接审批消费 race test 已加入；还需覆盖任务版本竞争、事件序号竞争和 busy timeout。
- 不代表具备真实技能执行能力，也未在用户电脑安装或运行。
