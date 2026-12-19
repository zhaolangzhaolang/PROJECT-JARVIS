# JARVIS Task State Machine V0.1

状态：首版纯函数实现；尚未接入 SQLite、任务服务或真实执行器。  
实现：`jarvis_core/task_state.py`  
测试：`tests/test_task_state.py`

## 1. 原则
- 任务状态只由 JARVIS Core 修改；模型与技能只能返回数据，不能直接改状态。
- 所有持久化迁移必须在数据库事务内执行，并使用 `version` 乐观锁。
- 不允许跳过审批、验证或策略检查。
- 终态 `completed`、`failed`、`cancelled` 不可重新打开。
- 进程重启时，不得自动重放正在执行或正在验证的步骤。

## 2. 状态
`queued` → `understanding` → `planning` → (`awaiting_approval` →) `ready` → `running` → `verifying` → (`running` 下一步骤 / `awaiting_approval` /) `completed`

异常路径可进入 `paused`、`failed` 或 `cancelled`。审批拒绝由 Core 终止或取消任务；协议首版没有单独的 rejected task 状态。

## 3. 允许的迁移

| 当前状态 | 允许目标 |
|---|---|
| queued | understanding, paused, failed, cancelled |
| understanding | planning, paused, failed, cancelled |
| planning | awaiting_approval, ready, paused, failed, cancelled |
| awaiting_approval | ready, paused, failed, cancelled |
| ready | running, paused, failed, cancelled |
| running | verifying, awaiting_approval, paused, failed |
| verifying | running, awaiting_approval, paused, failed, completed |
| paused | queued, understanding, planning, awaiting_approval, ready, running, verifying, failed, cancelled |
| failed / cancelled / completed | 无 |

`paused → running/verifying` 必须显式传入 `recovery_verified=True`，表示 Core 已核对中断期间的外部状态和副作用。

## 4. 并发版本
`transition_task` 要求调用者传入 `expected_version` 与数据库读取的 `current_version`。两者不一致即返回 `TASK_VERSION_CONFLICT`。成功迁移的新版本为当前版本 + 1。持久化层必须使用条件更新，例如：

`UPDATE tasks SET status=?, version=version+1 WHERE task_id=? AND version=?`

并检查影响行数恰好为 1。纯函数本身不提供数据库并发保护。

## 5. 取消语义
- 未开始执行的任务可以立即进入 `cancelled`。
- `running` / `verifying` 任务只能记录 `cancel_requested=True`，不能假装已经停止。
- 执行器必须确认停止；若存在不确定副作用，Core 必须先核对，再最终标记 `cancelled`。
- 从重启恢复的 `paused` 任务，如果标记 `recovery_required=True`，取消也必须先完成副作用核对。
- 取消外部请求不等于撤销已经发生的外部副作用；最终报告必须区分已停止、已核对和无法确认。

## 6. 重启恢复
- `running` / `verifying` 在重启时变为 `paused`，版本 +1，并设置恢复核对要求。
- 已经 `paused` 的任务继续保持 paused，并要求显式恢复决策。
- `ready` 等未开始执行的任务不自动启动，只保持状态，等待 Core 调度。
- 终态保持不变。
- 后续 repository 层还必须把未完成的 task step 标记为 `interrupted` 或 `unknown`，核对执行器记录和外部状态；不得盲目重放。

## 7. 稳定错误码
- `TASK_STATE_UNKNOWN`
- `TASK_VERSION_INVALID`
- `TASK_VERSION_CONFLICT`
- `TASK_TERMINAL_IMMUTABLE`
- `TASK_TRANSITION_INVALID`
- `TASK_RECOVERY_REQUIRED`
- `TASK_CANCEL_NOT_REQUESTED`
- `TASK_CANCEL_NOT_CONFIRMED`

## 8. 当前边界
此模块只返回状态决策，不保存数据、不发事件、不写审计、不调用技能，也不控制 Windows。SQLite repository 后续必须把状态更新、task event 和必要 audit event 放在同一事务里；审计失败时关键安全操作 fail closed。
