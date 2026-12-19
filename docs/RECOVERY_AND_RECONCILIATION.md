# Restart Recovery 与 Reconciliation 设计 V0.1

## 目标
进程崩溃后，JARVIS 必须保守处理不确定的执行结果。数据库中的 running/verifying 不能被当作“操作尚未发生”，也不能直接重放。

## 已实现的隔离恢复
`SQLiteTaskRepository.recover_interrupted_tasks`：
- 只扫描 running/verifying task。
- 任务状态更新为 paused，version + 1。
- 正在运行或验证中的 step 标记为 interrupted。
- 任务状态、步骤状态、TaskEvent 和 Audit Record 在同一个 SQLite 事务提交。
- 审计失败或任一写入失败，所有更新回滚。
- 恢复事件记录 side_effects_reconciled=false；不声称外部状态已经核实。
- 重复调用不会再次修改已经 paused 的任务。

## 后续 Reconciliation 必须满足
1. 查询 Core invocation/outbox 中的执行记录和幂等键。
2. 获取技能执行器的最后心跳、启动/停止确认和结果证据。
3. 对外部系统进行只读核验；无法核验时保持 unknown。
4. 不能仅凭模型回答或技能自报“成功”作为证据。
5. 对有副作用的动作，只有可信证据足以确定结果时才能归类 succeeded/failed；否则保留 unknown 并要求用户决策。
6. 恢复后重新校验原审批是否仍有效；审批过期、参数/目标/范围变化必须重新审批。
7. Reconciliation 本身写入事件和审计，且不在数据库事务中执行网络调用。

## 禁止
- 自动重放 running/interrupted/unknown step。
- 把 timeout、断连或进程崩溃解释成操作未发生。
- 因为 task 已 paused 就允许直接恢复到 running。
- 将未经核实的外部副作用标记为已完成。
