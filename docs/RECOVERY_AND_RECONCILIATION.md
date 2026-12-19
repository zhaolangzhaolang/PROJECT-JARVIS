# Restart Recovery 与 Reconciliation 设计 V0.2

## 已实现的隔离恢复
`SQLiteTaskRepository.recover_interrupted_tasks`：
- running/verifying task 转 paused，version + 1。
- dispatching/accepted/running invocation 转 unknown；claimed outbox 转 unknown；相关 step 转 unknown。
- 没有活动 invocation 的 running/verifying step 转 interrupted。
- 任务状态、步骤状态、invocation/outbox 状态、TaskEvent 和 Audit Record 在同一事务提交。
- 审计失败或任一写入失败，所有更新回滚。
- unknown invocation 永不自动重放或重新入队。

## Durable Invocation / Outbox
- `prepare_invocation` 在调用执行器前先持久化 invocation + pending outbox + 审计。
- `claim_next_outbox` 使用 `BEGIN IMMEDIATE` 领取单个 pending 项，绑定 claim token，任务必须处于 running 且未请求取消。
- 领取后 invocation=dispatching、step=running；领取动作与审计同事务。
- 执行器 ACK 只表示接收成功，不代表动作完成。
- 如果进程在 claim 后、dispatch 前崩溃，或 dispatch 后、ACK 前崩溃，重启时都必须按 unknown 处理；不得自动再发一次。
- 尚未 claim 的 pending outbox 没有派发记录，任务恢复为 paused 后不会被领取；恢复执行前仍需重新验证权限和审批。

## 后续 Reconciliation 必须满足
1. 查询 Core invocation/outbox 中的执行记录和幂等键。
2. 获取技能执行器的最后心跳、启动/停止确认和结果证据。
3. 对外部系统进行只读核验；无法核验时保持 unknown。
4. 不能仅凭模型回答或技能自报“成功”作为证据。
5. 对有副作用的动作，只有可信证据足以确定结果时才能归类 succeeded/failed；否则保留 unknown 并要求用户决策。
6. 恢复后重新校验原审批是否仍有效；审批过期、参数/目标/范围变化必须重新审批。
7. Reconciliation 本身写入事件和审计，且不在数据库事务中执行网络调用。

## 禁止
- 自动重放 running/dispatching/accepted/interrupted/unknown invocation。
- 把 timeout、断连或进程崩溃解释成操作未发生。
- 将 executor ACK 误认为动作完成。
- 将未经核实的外部副作用标记为已完成。

## 原子审批执行入队（新增）
- Snapshot-bound approval 的消费、Invocation 创建、pending Outbox 入队与两条 Audit 已合并到 `consume_approval_and_prepare_invocation` 的同一事务。
- 入队成功仅表示 Core 已持久化执行意图；Dispatcher 仍需在事务外领取并执行，ACK 仍不等于完成。
- 失败回滚审批消费，避免出现审批已 consumed 但无 Invocation/Outbox 的孤儿状态。

## Capability 生命周期补充
- Migration 005 新增一次性 Capability ledger；token hash 入库，明文只返回一次。
- Capability 绑定一个 consumed approval 与一个 prepared invocation，且只允许一次兑换。
- 兑换阶段再次核验 Snapshot 和 Invocation，不信任签发后未验证的数据库字段。
- 签发与审批消费/入队目前仍为两个事务；若进程在两者之间崩溃，Dispatcher 必须拒绝无 Capability 的 pending 项并进入人工/受控恢复流程。

## 原子授权包
- 审批消费、Invocation/Outbox 创建、Capability 签发及相关审计现已提供同事务路径；只有 COMMIT 成功才返回 bearer token。
- 崩溃恢复不会遇到“审批已消费但缺少 Capability”的正常中间态；事务提交后仍须由 Dispatcher 校验 Capability，尚未执行任何外部动作。
