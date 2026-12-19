# JARVIS Core 跨字段校验规则 V0.1

状态：Proposed  
范围：定义 JSON Schema 之外由 JARVIS Core 负责的语义、关联、权限和状态校验。本文是实现与测试依据，不代表这些校验已实现。

## 1. 设计原则
- JSON Schema 只负责单个对象的结构、类型、枚举和局部格式。
- Core 必须在持久化或执行前完成跨对象校验；不得因为模型输出通过 Schema 就认为计划可信。
- 所有模型输出、技能返回值、外部文件内容均视为不可信输入。
- 校验失败默认拒绝（fail closed），记录稳定错误码与最小必要审计信息。
- 权限来自 Core Policy，不来自模型 Plan 或 Skill Manifest 自我声明。

## 2. Request 约束
- request_id、session_id 必须唯一且关联到真实 session。
- source、privacy 必须与 session 创建时的来源和隐私模式一致；不得通过请求字段把 local_only 降级为 standard。
- max_steps、max_runtime_seconds 必须同时满足 schema 上限和 Core Policy 上限。
- allowed_scopes 只能缩小已授予范围，不能自行创建权限；拒绝通配符、根目录全盘等超宽授权表达。
- deadline 必须是有效带时区时间，且晚于接收时间；运行预算不得超过 deadline。
- attachment 的 artifact_id 必须存在，sha256 必须与受管产物实际内容一致。

## 3. Plan 与 PlanStep 约束
- plan.request_id 必须等于当前 Request.request_id。
- steps 数量不得超过 Request.constraints.max_steps 和 Core Policy 上限。
- step_id 在 Plan 内唯一；depends_on 不得重复、不得引用自身，所有依赖必须指向同一 Plan 内存在的 step_id。
- 依赖图必须无环；执行顺序必须满足拓扑关系。
- 每个 skill_id + skill_version 必须命中已注册且已批准启用的 Skill Manifest；不得静默切换版本。
- PlanStep.input 必须通过该 Manifest 的 input_schema 校验。
- expected_effect 不得低估技能实际行为；可能产生副作用的技能不能标记为 read_only。
- 模型不能提供权限授予、风险等级、审批豁免或最终 policy decision。

## 4. Skill Manifest 与 Invocation 约束
- Manifest 仅声明能力，不授予权限；第三方技能默认无网络、无任意文件系统访问。
- Manifest 的 read_only、has_side_effects、reversible 等声明必须与经过审查的技能实现相符；不一致时禁用技能。
- Invocation 的 task_id、step_id、skill_id、skill_version 必须与 Core 当前任务步骤完全一致。
- Invocation.input 必须与已验证的 PlanStep.input 相同，或由 Core 执行明确记录的规范化变换。
- capability_token_ref 必须由 Core 签发，并限制到单一任务/步骤/技能/操作/资源范围/有效期；技能不能自行扩大范围。
- invocation_id 和 idempotency_key 必须唯一；重复请求不得造成重复副作用。
- invocation.deadline 不得晚于 task deadline，且不得超过 Manifest.max_timeout_seconds。

## 5. Skill Result 约束
- result.invocation_id 必须与当前 Invocation 精确匹配。
- started_at、finished_at 必须有效，finished_at 不得早于 started_at，且不得超出执行 deadline（允许记录 timeout/unknown 的特殊终态）。
- status 与 error 必须一致：success 不应携带失败 error；failure/timeout 应提供稳定错误信息；unknown 不得被当成 success。
- output 必须通过该技能注册的 output schema；evidence 必须可追溯到实际执行结果。
- side_effects 必须与 Manifest 声明及 Core 预期相符；出现未声明副作用时暂停任务并升级审查。
- 验证失败时不得提交任务成功状态。

## 6. Approval 约束
- Approval 必须绑定 task_id、step_id、skill_id、operation、target_ref、target_digest、parameters_digest、data_scope_digest。
- Core 计算摘要；不得信任模型或技能提供的摘要值。
- 审批展示内容必须由绑定动作生成，不能仅展示模型自然语言摘要。
- 批准后任何目标、参数、技能版本、操作或数据范围变化，原审批立即失效并重新审批。
- 审批必须未过期、状态为 approved，并通过条件更新原子消费；一次性消费成功后才允许执行。
- 审批消费与相应 audit event 必须在同一短事务内提交。
- L3 高风险操作不得通过长期通用授权或批量审批绕过逐次确认。

## 7. Task 状态与恢复
- 状态转换只能由 Core 状态机执行；模型和技能不能直接修改任务状态。
- 终态 completed、failed、cancelled 不得直接恢复为 running。
- paused 或重启后发现的 interrupted/unknown 步骤，必须先核对外部状态和副作用，再决定继续、补偿或终止。
- 任何可能产生副作用的步骤在结果不确定时不得自动重放。
- 状态更新使用 version 乐观并发控制或等效事务保护，拒绝过期写入。

## 8. Event 与 Audit 约束
- task event sequence 在每个 task 内严格递增，event_id 全局唯一。
- step_id 若存在，必须属于同一 task。
- task_events 记录业务进度；audit_events 记录权限、审批、执行主体和安全决策，两者不可混为一表。
- 关键状态变化、审批创建/批准/消费/拒绝、技能调用、取消、恢复和策略拒绝必须留审计记录。
- 审计写入失败时，对需要审计的动作 fail closed。

## 9. 建议错误码
REQUEST_SCOPE_ESCALATION、REQUEST_BUDGET_EXCEEDED、PLAN_REQUEST_MISMATCH、PLAN_STEP_LIMIT_EXCEEDED、PLAN_DEPENDENCY_INVALID、PLAN_DEPENDENCY_CYCLE、SKILL_NOT_REGISTERED、SKILL_VERSION_MISMATCH、SKILL_INPUT_INVALID、INVOCATION_BINDING_MISMATCH、CAPABILITY_SCOPE_DENIED、INVOCATION_DEADLINE_INVALID、RESULT_INVOCATION_MISMATCH、RESULT_TIME_INVALID、RESULT_SCHEMA_INVALID、RESULT_SIDE_EFFECT_UNDECLARED、APPROVAL_BINDING_MISMATCH、APPROVAL_EXPIRED、APPROVAL_ALREADY_CONSUMED、TASK_TRANSITION_INVALID、TASK_RECOVERY_REQUIRED、EVENT_SEQUENCE_INVALID、AUDIT_WRITE_FAILED。

## 10. 实施顺序
1. 纯函数校验：Request、Plan、依赖 DAG、Manifest 与 Invocation 绑定。
2. 结果校验：Result 时间、schema、side effects。
3. 审批校验：摘要绑定、过期、一次性消费和同事务审计。
4. 状态机：合法迁移、并发版本、暂停/恢复/重启核对。
5. 事件与审计：序号、归属、追加式写入和 fail-closed。
6. 在真实技能执行前，所有步骤先运行 dry-run 测试；不直接对用户 Windows 环境试错。
