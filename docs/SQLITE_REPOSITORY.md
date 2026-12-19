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


## 6. Action Snapshot 持久化与审批绑定（首版）
- Migration 004 新增 `action_snapshots`，保存快照身份、完整规范化 JSON 与 SHA-256 digest；approvals 增加 snapshot_id / snapshot_digest。
- `persist_action_snapshot` 在数据库事务内核验 task/step/session 归属，保存 Snapshot 并写入 Audit。
- `create_bound_approval` 从已保存 Snapshot 创建 pending 审批，字段由快照派生，不接受调用方另行传入目标/参数摘要；审批创建与 Audit 同事务。
- `consume_approval` 对已绑定快照的票据检查引用和 digest 一致性。
- 旧式 snapshot_id 为 NULL 的审批仍兼容，迁移不破坏现有记录。
- 尚未实现审批用户确认接口；尚未将审批消费、Invocation 与 Outbox 合并为一个原子事务；尚未在 claim 阶段重验权限/Registry/manifest，也没有 capability token。

## 7. 显式审批决策与完整绑定复核
- `decide_approval` 只允许 pending 票据进入 approved/rejected；过期票据写入 expired 并记录审计。
- 决策 Audit 绑定 actor、approval、task、step、snapshot 和 decision。
- 决策及消费阶段都会重算 snapshot JSON digest，并对比审批字段，防止快照内容或审批行字段漂移。
- 审批决策不等于执行授权；Invocation/Outbox 仍未与审批消费形成单事务。

## 8. 原子审批消费与执行入队
- `consume_approval_and_prepare_invocation` 是带审批动作进入执行队列的唯一新入口；只接受绑定 Snapshot 的 approved 且未过期票据。
- 校验快照内容摘要、approval 行字段、task/step/skill/version、规范化 input digest、deadline、task running 且未取消、step ready 与幂等键一致。
- 单个 SQLite 写事务依次消费审批、插入 Invocation、插入 pending Outbox、写入消费审计与 Invocation 准备审计。
- 失败整体回滚；成功只表示已可靠入队，不表示已派发或执行完成。
- 旧 `consume_approval` 与 `prepare_invocation` 为历史/低层接口，不能被新的审批型执行路径分别调用来替代此原子方法。

## 9. One-time Execution Capability
- Migration 005 的 `execution_capabilities` 只保存 token SHA-256，不保存 bearer token 明文。
- `issue_execution_capability` 将能力绑定 consumed approval、prepared invocation、pending outbox、snapshot digest、skill/version、operation、target、parameters/data-scope digest 与 deadline。
- `consume_execution_capability` 只允许精确 invocation 的一次性兑换；兑换时重新验证 approval、snapshot 完整性及 capability/invocation 字段一致性。
- Capability 是短期、单次、最小权限的执行凭据，不是通用系统权限；任何字段漂移都拒绝。
- 当前签发是单独事务，尚未与审批消费/Invocation/Outbox 入队合并；尚无真实 Dispatcher，因此不得宣称已具备执行器级隔离。

## 10. Atomic Approved Execution Bundle
- 新版 `consume_approval_and_prepare_invocation` 可同时签发 Capability。调用方传入 `capability_id` 与精确 `capability_audit` 时，审批消费、Invocation、Outbox、Capability hash 记录及所有审计都在同一个 SQLite 写事务中完成。
- Token 采用密码学随机值；仅保存 SHA-256 hash，明文只在事务提交成功后返回一次。
- Capability 到期时间不晚于审批过期时间或 Invocation deadline。
- 任一绑定校验、唯一约束或审计失败都会整体回滚。未传 capability_id 的调用仍保留旧返回值/行为，以支持非此执行路径的历史测试；正式审批执行路径应强制启用 Capability 参数。
