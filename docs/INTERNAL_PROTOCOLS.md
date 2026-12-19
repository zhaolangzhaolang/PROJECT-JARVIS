# JARVIS 内部协议设计（V0.1 提案）

最后更新：2026-12-19  
状态：协议草案；字段与 schema 尚未进入实现冻结。

本文件定义 Core、模型适配器、技能适配器和用户审批界面之间的内部契约。目标是让各模块可替换，同时确保权限与任务控制始终由 JARVIS Core 掌握。

## 1. 协议总原则

1. 所有对象带 `schema_version`，采用向后兼容的演进策略。
2. 所有 ID 使用不可预测的唯一标识；时间统一使用 UTC ISO 8601。
3. 模型输出、技能输出和外部内容都视为不可信输入，必须验证。
4. 模型只能提交计划草案；策略等级、审批要求和可执行状态由 Core 计算。
5. 技能只能执行 Core 发出的、范围明确的单步调用。
6. 对副作用不明的操作，结果必须标记 `unknown`，不能盲目重试。
7. 错误使用稳定错误码；用户可见文案与机器可读错误分离。
8. 所有跨进程调用都有超时、请求 ID 和可追踪的任务/步骤关联。

## 2. Request：用户请求对象

Core 接收用户输入后规范化为 Request。原始用户内容与 Core 解析出的字段分开保存。

```json
{
  "schema_version": "0.1",
  "request_id": "req_01J...",
  "session_id": "ses_01J...",
  "source": "desktop_text",
  "user_goal": "整理项目资料并生成摘要",
  "constraints": {
    "allowed_scopes": ["jarvis_project_workspace"],
    "deadline": null,
    "privacy": "standard",
    "max_steps": 8,
    "max_runtime_seconds": 180
  },
  "attachments": [],
  "created_at": "2026-12-19T12:00:00Z"
}
```

字段约束：
- `source`：desktop_text / desktop_voice / mobile / api 等受控枚举。
- `allowed_scopes`：由用户设置或当前会话授权提供，不能由模型自行扩大。
- `privacy`：standard / private / local_only。local_only 请求不得路由到云端模型。
- `max_steps` 和 `max_runtime_seconds` 由 Core 设置上限，模型不得提高。
- 附件只保存引用、哈希、来源和必要元数据；内容按需读取。

## 3. Plan：模型提出的计划草案

模型返回计划草案，Core 校验后才创建可执行步骤。模型不得返回或决定 `approval_status`、`policy_decision`、授权令牌或任意 shell 命令。

```json
{
  "schema_version": "0.1",
  "plan_id": "pln_01J...",
  "request_id": "req_01J...",
  "summary": "读取指定资料并生成摘要",
  "steps": [
    {
      "step_id": "stp_001",
      "description": "读取已授权项目目录中的 Markdown 文件",
      "skill_id": "filesystem.read_text",
      "skill_version": "1",
      "input": {
        "scope_id": "jarvis_project_workspace",
        "relative_paths": ["README.md", "docs/CURRENT_STATUS.md"]
      },
      "depends_on": [],
      "expected_effect": "read_only",
      "verification": {
        "type": "result_schema_valid",
        "required_fields": ["files"]
      }
    }
  ]
}
```

校验规则：
- 每个技能 ID 必须存在于 Core 注册表且版本兼容。
- 输入必须通过技能声明的 JSON Schema。
- 依赖必须存在、无环，且顺序可执行。
- 路径、URL、仓库、收件人等资源标识必须落在授权范围内。
- 步骤数、并发数、运行时长不得超过 Core 预算。
- `expected_effect` 仅作模型意图描述；真实风险由 Core 根据技能、参数、目标和上下文重新计算。
- 缺少可验证的成功条件时，要求重新规划或向用户澄清。

## 4. Skill Manifest：技能注册声明

技能安装/注册时提供 manifest。manifest 是能力描述，不是权限授予。Core 可以拒绝注册不符合策略的技能。

```json
{
  "manifest_version": "0.1",
  "skill_id": "filesystem.read_text",
  "skill_version": "1.0.0",
  "provider": "jarvis_builtin",
  "description": "读取用户明确授权范围内的文本文件",
  "entrypoint": {
    "transport": "stdio",
    "protocol_version": "0.1"
  },
  "input_schema": {
    "type": "object",
    "required": ["scope_id", "relative_paths"],
    "properties": {
      "scope_id": {"type": "string"},
      "relative_paths": {
        "type": "array",
        "items": {"type": "string"},
        "maxItems": 20
      }
    },
    "additionalProperties": false
  },
  "output_schema_ref": "jarvis://schemas/skill-result/0.1",
  "permissions": [
    {"type": "filesystem.read", "scope": "declared_scope_only"}
  ],
  "behavior": {
    "read_only": true,
    "has_side_effects": false,
    "reversible": true,
    "supports_cancel": true,
    "idempotent": true,
    "max_timeout_seconds": 15,
    "max_concurrency": 1
  },
  "data_handling": {
    "network_access": false,
    "sends_data_to_external_services": false
  },
  "verification_methods": ["file_count", "content_hash"],
  "publisher": {
    "kind": "builtin",
    "identity": "PROJECT-JARVIS"
  }
}
```

关键规则：
- `permissions` 是技能申请的权限范围，Core 策略仍可缩小或拒绝。
- manifest 不允许声明“自动批准”或自行设定 L1/L2/L3。
- 第三方技能默认无网络、无任意文件系统访问；只有按步骤发放的能力令牌才能访问资源。
- manifest 变更、版本变化或来源变化都触发重新审查。
- 生产环境还需签名/来源校验；V0.1 不假设仅靠 manifest 即可建立信任。

## 5. Skill Invocation / SkillResult：单步执行契约

Core 对技能发出单步调用：

```json
{
  "schema_version": "0.1",
  "invocation_id": "inv_01J...",
  "task_id": "tsk_01J...",
  "step_id": "stp_001",
  "skill_id": "filesystem.read_text",
  "skill_version": "1.0.0",
  "input": {
    "scope_id": "jarvis_project_workspace",
    "relative_paths": ["README.md"]
  },
  "capability_token_ref": "cap_opaque_short_lived",
  "idempotency_key": "tsk_01J_stp_001_attempt_1",
  "deadline": "2026-12-19T12:00:15Z",
  "trace_id": "trc_01J..."
}
```

技能返回：
```json
{
  "schema_version": "0.1",
  "invocation_id": "inv_01J...",
  "status": "success",
  "output": {
    "files": [
      {
        "relative_path": "README.md",
        "content_ref": "artifact_01J...",
        "sha256": "..."
      }
    ]
  },
  "evidence": [
    {"type": "file_read", "resource_ref": "jarvis_project_workspace/README.md"}
  ],
  "side_effects": [],
  "error": null,
  "started_at": "2026-12-19T12:00:01Z",
  "finished_at": "2026-12-19T12:00:02Z"
}
```

状态枚举：`success` / `failure` / `timeout` / `cancelled` / `unknown`。

约束：
- 技能不得自行调用其他技能或扩展当前调用范围。
- `capability_token_ref` 是短时、单任务/单步骤、最小权限凭据；实际令牌不得写入日志。
- Core 校验 invocation ID、schema、时间和结果大小。
- 超时不代表操作一定没有发生；若技能存在副作用且无法确认，结果设为 unknown。
- Core 负责最终验证，不因技能返回 success 就自动判定任务完成。

## 6. Approval：逐动作审批票据

审批界面展示人类可理解的动作预览；Core 创建不可由模型伪造的审批请求。用户批准后产生一次性票据。

```json
{
  "schema_version": "0.1",
  "approval_id": "apr_01J...",
  "task_id": "tsk_01J...",
  "step_id": "stp_009",
  "action": {
    "skill_id": "filesystem.write_text",
    "operation": "replace_file",
    "target_ref": "jarvis_project_workspace/docs/REPORT.md",
    "parameters_digest": "sha256:...",
    "data_scope_digest": "sha256:..."
  },
  "risk_assessment": {
    "level": "L3",
    "reasons": ["replace_existing_file"],
    "reversibility": "backup_available"
  },
  "display": {
    "title": "替换项目报告",
    "summary": "将用新内容替换指定报告，执行前会创建备份。",
    "target_label": "docs/REPORT.md"
  },
  "expires_at": "2026-12-19T12:05:00Z",
  "status": "pending"
}
```

用户决定：
- approve：只批准该票据绑定的动作。
- reject：拒绝该动作。
- expire：到期自动失效。
- revoke：执行前撤销。

票据约束：
- 绑定 task_id、step_id、skill_id、operation、目标、参数摘要、数据范围摘要和有效期。
- 任一绑定字段变化，原票据失效。
- 一次性消费；执行开始前由 Core 原子地标记为 consumed。
- 票据不可转让、不可跨任务复用、不可由模型或技能自行创建。
- 用户批准的是界面明确展示的动作，不是对整段计划或未来未知动作的笼统授权。
- 若用户批准后计划发生变化，必须重新展示并审批。

## 7. Task Event：任务事件与审计

任务状态通过事件推进。事件追加写入，不直接覆盖历史；当前状态可由事件归约得到并缓存。

```json
{
  "schema_version": "0.1",
  "event_id": "evt_01J...",
  "task_id": "tsk_01J...",
  "step_id": "stp_001",
  "sequence": 12,
  "event_type": "step.verification_passed",
  "actor": {
    "type": "core",
    "id": "jarvis.core"
  },
  "timestamp": "2026-12-19T12:00:03Z",
  "payload": {
    "verification_method": "content_hash",
    "result": "passed"
  },
  "correlation_id": "trc_01J..."
}
```

建议事件类型：
- `task.created` / `task.planned` / `task.paused` / `task.cancel_requested` / `task.cancelled`
- `policy.allowed` / `policy.denied` / `approval.requested` / `approval.granted` / `approval.rejected` / `approval.expired` / `approval.consumed`
- `step.started` / `step.succeeded` / `step.failed` / `step.timed_out` / `step.outcome_unknown`
- `step.verification_passed` / `step.verification_failed`
- `task.completed` / `task.failed` / `task.recovered`

审计不得保存秘密令牌或不必要的完整私人内容。事件序号必须在任务范围内单调递增；同一任务的事件写入应具备事务性。

## 8. 错误对象

统一错误对象：
```json
{
  "code": "SKILL_TIMEOUT",
  "category": "execution",
  "message_key": "error.skill_timeout",
  "retryable": false,
  "details_ref": null
}
```

初始错误码类别：
- `REQUEST_INVALID`：请求结构或输入无效。
- `PLAN_INVALID`：计划结构、依赖或 schema 校验失败。
- `SKILL_NOT_FOUND` / `SKILL_VERSION_UNSUPPORTED`。
- `POLICY_DENIED` / `APPROVAL_REQUIRED` / `APPROVAL_EXPIRED` / `APPROVAL_MISMATCH`。
- `SKILL_TIMEOUT` / `SKILL_CRASHED` / `SKILL_RESULT_INVALID`。
- `MODEL_UNAVAILABLE` / `MODEL_OUTPUT_INVALID`。
- `RESOURCE_BUDGET_EXCEEDED` / `TASK_CANCELLED` / `OUTCOME_UNKNOWN`。
错误详情按最小必要原则保存，用户界面不直接暴露堆栈或秘密。

## 9. 通信传输建议（暂定）

V0.1 原型优先考虑 Core 内部 Python 类型 + JSON Schema 验证；若技能独立进程，优先评估标准输入/输出（stdio）请求/响应协议，避免首版开放本地网络端口。若未来采用 localhost HTTP，必须有强认证、请求防重放、严格绑定 127.0.0.1 和端口访问控制。

此处是候选方向，不是最终技术选型；需用 Windows 实测进程管理、崩溃恢复、内存与调试体验。

## 10. P1 协议验收测试

1. 模型提交未知 skill_id：Core 拒绝，不执行。
2. 模型试图指定 L1 或把 L3 改成自动批准：字段拒绝或忽略，策略由 Core 重算。
3. 输入多余字段、类型错误、路径越界：schema/资源策略拒绝。
4. 审批后更改目标或参数：旧票据失效。
5. 同一审批票据并发提交两次：最多一个调用成功消费。
6. 技能超时但副作用状态未知：标记 unknown，不自动重试。
7. 技能返回伪造 invocation_id 或无效结果：拒绝结果并审计。
8. 任务取消后：不再启动后续步骤；已发出操作的取消状态需核实。
9. 事件重复或乱序：按序号与幂等规则处理，不破坏任务状态。
10. 审计存储不可用或策略引擎故障：副作用步骤 fail closed。

## 11. 尚待确定

- JSON Schema 的正式版本与校验库。
- ID 生成格式与数据库唯一约束。
- capability token 的具体实现与 Windows 安全存储。
- stdio 与后续 RPC 传输的最终选择。
- 事件保留期限、导出格式和隐私删除策略。
- 第三方技能签名、沙箱和供应链验证流程。

在这些项目通过原型和威胁建模前，本协议维持 V0.1 提案状态。
