# JARVIS 协议 JSON Schema V0.1

最后更新：2026-12-19  
状态：首版机器可读草案；尚未绑定具体校验库，也未通过实现测试。

机器可读定义位于 `schemas/protocol-v0.1.schema.json`，采用 JSON Schema Draft 2020-12，集中定义：
- Request
- Plan / PlanStep
- SkillManifest
- SkillInvocation
- SkillResult
- ApprovalTicket
- TaskEvent

## 使用约束

1. Schema 只验证结构、类型、长度、枚举和局部字段约束；它不能替代 Core 的业务校验。
2. Core 仍须验证 ID 关联、任务状态迁移、依赖图无环、步骤预算、技能注册状态、授权范围、审批摘要、审批有效期和一次性消费。
3. JSON Schema 的 `format: date-time` 是否执行严格校验，取决于所选验证器配置；实现时必须启用格式断言或在 Core 另行校验 UTC 时间。
4. Plan 与 SkillManifest 中的 `input` / `input_schema` 有意保持开放对象；具体结构由对应技能的独立 schema 约束，不能据此接受任意字段。
5. Schema 不定义模型可以提供的权限决策。审批等级、策略结果、授权令牌和最终执行状态由 Core 生成。
6. `additionalProperties: false` 用于固定协议对象，防止模型悄悄夹带未经定义的控制字段。
7. ID 规则当前只限制字符集与长度，不承诺 UUID/ULID 格式；生成算法待原型阶段决定。
8. 本文件为 Draft 2020-12 草案；在选定 Python 校验库后，必须运行正例、反例、格式校验和模糊输入测试。

## 当前已知的边界

- Schema 无法证明两个 step_id 不重复，也无法单独证明 depends_on 无环；由 Core 做跨字段/跨记录校验。
- Schema 无法验证审批摘要确实对应实际参数；Core 必须对规范化动作参数计算摘要并逐字段比较。
- Schema 无法保证 approval 一次性消费；由数据库事务与唯一约束保证。
- Schema 无法判定技能是否可信或是否超出真实文件路径范围；由注册表、策略引擎和运行时隔离负责。
- 对未知副作用的执行结果必须标记 `unknown`；不得因为 schema 验证成功就自动重试。

## 状态

本次将协议从“只有文字示例”推进到机器可读 schema 草案，但不代表协议冻结或功能已经实现。
