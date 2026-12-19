# SQLite Migration Runner 与 Task Repository V0.3

状态：SQLite 持久化、强制事务审计、重启隔离恢复和持久化 invocation/outbox 首版已实现。自动测试已覆盖迁移、事务、并发审批和崩溃隔离；当前 outbox 不连接真实执行器。

## 1. Migration runner
实现位于 `jarvis_core/sqlite_store.py`：
- 仅接受版本控制中的 Migration 对象；按版本排序，拒绝重复/非正版本和跳号。
- SHA-256 基于 SQL UTF-8 原文计算，已应用迁移的名称或 checksum 变化会拒绝启动。
- 每个 migration 使用 `BEGIN IMMEDIATE`，逐条使用 `sqlite3.complete_statement` 分割并执行；DDL 与 migration 元数据在同一事务提交。
- 执行失败回滚 DDL 和版本记录；重复运行相同 migration 是幂等的。
- 连接工厂开启并验证外键、设置有限 busy timeout，并检查 JSON 函数可用。
- 新增 `database/002_execution_outbox.sql`，保存技能 invocation 和执行 outbox。

## 2. SQLiteTaskRepository 与审计
- `transition` 每次状态变更必须携带同 task/step/correlation 的 Audit Record；不允许调用方关闭审计。
- 审批消费仅允许 approved 且未过期的票据，Audit 必须绑定确切 approval/task/step。
- 状态、TaskEvent 和 Audit Record 在同一事务提交；审计失败整笔回滚。
- 双连接同时消费同一审批的测试验证恰好一个成功。
- 事件序号在 `BEGIN IMMEDIATE` 事务内计算，并通过唯一约束和写锁保护。

## 3. Invocation 与 Outbox（首版持久化）
- `prepare_invocation` 验证任务正在运行、步骤 ready、skill ID/version 与步骤登记一致、幂等键一致；规范化 input JSON 并计算 SHA-256。
- Invocation 与 pending outbox、审计记录在同一事务写入；在持久化成功前不允许任何执行器派发。
- `claim_next_outbox` 只领取 pending 项，且任务必须仍为 running、未请求取消；领取时将 invocation 标为 dispatching、step 标为 running，并写审计。
- `acknowledge_dispatch` 只记录执行器已接收，不代表动作已完成；状态为 accepted，结果仍为空。
- Outbox claim 有唯一 claim token，不能重复领取；当前没有真实 dispatcher，也没有技能代码被调用。

## 4. Restart recovery
`recover_interrupted_tasks` 在单一事务中：
1. running/verifying task 转 paused，version + 1。
2. 正在 dispatching/accepted/running 的 invocation 转 unknown；claimed outbox 转 unknown；关联 step 转 unknown。
3. 没有活动 invocation 的 running/verifying step 转 interrupted。
4. 写入恢复 TaskEvent 和 Audit Record。
5. 任一更新或审计失败，整批事务回滚。

未知 invocation 永不自动重新入队。外部状态核对完成前，不得继续执行。尚未领取的 pending outbox 在任务 paused 时不会被 claim；恢复任务前仍须重新验证权限与审批有效性。

## 5. 当前限制
- 没有真实 dispatcher、执行器心跳、技能结果回传、取消信号、外部状态核验或完成状态提交。
- `claim_next_outbox` 只是数据库领取记录，不代表已调用外部执行器；真实派发必须先接入 Core Policy、审批重验、Capability token 和执行器隔离。
- 当前 Core 尚未实现技能 Manifest 注册表、执行权限凭据和审批摘要规范化，因此不得把 outbox 接到真实副作用技能。
- 目录自动发现、备份编排、数据库加密、审计保留/脱敏策略仍未完成。
- 未在用户 Windows 主机运行或安装。
