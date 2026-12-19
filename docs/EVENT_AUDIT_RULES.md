# JARVIS Task Event 与 Security Audit 规则 V0.1

状态：纯函数校验首版已实现；持久化追加、事务和审计存储尚未实现。  
实现：`jarvis_core/event_log.py`  
测试：`tests/test_event_log.py`

## 1. 两类记录的职责
- Task Event：记录任务业务进度，例如任务创建、状态迁移、步骤开始/完成、暂停、恢复和取消。
- Audit Record：记录安全与权限事实，例如策略允许/拒绝、审批创建/批准/消费、技能调用、取消和恢复核验。
- 两者用途不同，不能把业务事件当成安全审计，也不能用审计日志代替任务状态。

## 2. Task Event 校验
每个 TaskEvent 必须通过协议 Schema，并由 Core 检查：
- event.task_id 必须等于当前任务。
- sequence 必须等于该任务已提交最大 sequence + 1。
- event_id 不得重复。
- step_id 若存在，必须属于同一 task。
- timestamp 必须是有效且带时区的 ISO-8601 时间。
- payload 是数据，不是可执行指令；不得据此扩大权限。

sequence 的最终唯一性必须由数据库约束 `UNIQUE(task_id, sequence)` 和事务保护；纯函数校验不能替代数据库并发控制。

## 3. Audit Record 校验
Audit Record 与现有 SQLite `audit_events` 表字段对齐，检查：
- 字段集合准确，避免意外写入密钥或完整私人正文。
- actor_type、policy_decision 必须使用已定义枚举。
- actor_id、action、result、correlation_id 必须存在。
- task_id/step_id 关系正确；step 必须属于对应 task。
- 可选 target_ref、approval_ref、error_code 必须为非空字符串或 null。
- timestamp 必须有效且带时区。

审计数据应尽量记录引用、摘要和稳定错误码，而非复制敏感正文、凭据或整个文件内容。

## 4. Fail-closed
当某项操作按策略要求必须写审计时，只有在审计记录被确认持久化提交后，才允许继续执行受保护动作。若 audit_required=true 且 audit_committed=false，Core 必须抛出 `AUDIT_WRITE_FAILED` 并阻止动作。

注意：纯函数只能判断调用方提供的“已提交”结果；它不能证明数据库事务真的提交。最终保证必须来自 Repository：在同一事务中写入必要状态变更、Task Event 和 Audit Record，任一步失败则整体回滚。

## 5. Repository 层必须落实
- 通过事务追加 Task Event，sequence 由数据库中当前最大值 + 1 计算并受唯一约束保护。
- event_id 全局唯一；重复事件拒绝，不静默覆盖。
- 关键状态变更与对应 Task Event 同事务提交。
- 需要审计的安全动作与 Audit Record 同事务提交。
- 审计不可写时，审批消费、技能调用授权、权限变更等受保护动作 fail closed。
- 事件和审计原则上追加式；更正采用新事件，不直接改写历史记录。
- 用户隐私删除与安全审计保留策略需要单独设计，避免在本模块中擅自永久保留敏感正文。

## 6. 稳定错误码
- `EVENT_TASK_MISMATCH`
- `EVENT_SEQUENCE_INVALID`
- `EVENT_ID_DUPLICATE`
- `EVENT_STEP_MISMATCH`
- `EVENT_TIMESTAMP_INVALID`
- `AUDIT_RECORD_INVALID`
- `AUDIT_STEP_MISMATCH`
- `AUDIT_TIMESTAMP_INVALID`
- `AUDIT_WRITE_FAILED`

## 7. 当前边界
本模块只校验结构与关联，不写数据库、不提供不可篡改存储、不保证事务提交，也不执行技能。下一阶段必须在 SQLite Repository 中落实事务、唯一约束、并发竞争和 fail-closed 行为，并通过故障注入测试。
