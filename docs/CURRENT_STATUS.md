# 当前项目状态

最后更新：2026-12-19  
阶段：P0 — 核心引擎实现与技术验证  
整体状态：架构、协议、首版校验层、纯函数任务状态机及事件/审计校验已实现；SQLite migration runner、事务型 Task Repository、重启隔离恢复和持久化 invocation/outbox 已实现首版。最新 CI run 50500745395：72/72 项测试通过。尚未接入真实模型、真实技能或用户 Windows 主机。

## 产品与架构已确认
- JARVIS 是用户的统一 AI 工作入口，语音优先、文字并行。
- 采用本地 + 云端混合架构，复杂推理优先云端；当前主机资源有限，不常驻大型本地模型。
- 自研 JARVIS Core 管理任务、记忆、权限、审批、审计和模型路由；第三方项目/模型/技能仅为可替换能力来源。
- 模型只提出理解和计划；Core 独立验证、判权、调度、执行、核验和记录。
- 高影响动作必须逐次确认；审批绑定任务、步骤、技能、操作、目标、参数摘要、数据范围和有效期。
- 当前阶段只实现不执行系统操作的纯函数模块；未安装或修改用户电脑。

## 目标电脑基线
- Windows 11；Intel Core i7-10700F，8 核 16 线程。
- 16 GB DDR4 2666 MT/s；NVIDIA GTX 1060 6 GB。
- 已知内存压力较高；SSD 容量和主板/内存具体型号尚未确认。

## 已完成设计与资产
- 核心引擎、内部协议、数据模型与存储设计 V0.1。
- `schemas/protocol-v0.1.schema.json`：八类协议对象的 JSON Schema Draft 2020-12 定义。
- `database/001_initial_schema.sql`：SQLite 初始结构。\n- `database/002_execution_outbox.sql`：技能 invocation 与执行 outbox 表。
- `jarvis_core/sqlite_store.py`：SQLite migration runner、任务状态/事件/审计事务写入、审批原子消费、重启恢复、invocation/outbox 持久化与领取。
- `tests/test_sqlite_store.py`：migration checksum/回滚、任务状态与事件审计原子性、审批消费原子性测试。
- `docs/SQLITE_REPOSITORY.md`：持久化实现边界与剩余风险。
- `docs/RECOVERY_AND_RECONCILIATION.md`：重启隔离恢复、outbox 崩溃窗口和后续外部状态核对规则。
- `docs/CORE_VALIDATION_RULES.md`：Core 跨字段、权限、审批和状态校验规则。
- `docs/TASK_STATE_MACHINE.md`：任务状态迁移、并发版本、取消和重启恢复规则。
- `docs/EVENT_AUDIT_RULES.md`：任务事件与安全审计的职责、校验和 fail-closed 规则。
- `jarvis_core/event_log.py`：TaskEvent/Audit Record 纯函数校验及审计提交 fail-closed 检查。
- `jarvis_core/validation.py`：首版纯函数请求/计划/技能/审批/结果校验。
- `jarvis_core/task_state.py`：纯函数任务状态机。
- `tests/test_protocol_schema.py`、`tests/test_database_schema.py`、`tests/test_core_validation.py`、`tests/test_task_state.py`、`tests/test_event_log.py`：自动测试。
- `.github/workflows/tests.yml`：GitHub Actions 自动测试工作流。

## Core Validation Engine 当前能力
- Request：校验协议结构、session 归属、隐私模式一致、授权 scope 子集、步骤/运行预算和 deadline。
- Plan：校验 Request 关联、步骤预算、step ID 唯一、依赖引用有效、依赖 DAG 无环、技能注册/启用/版本、Manifest 结构、技能权限和 input schema。
- SkillInvocation：校验 task/step/skill/version/input 与已验证步骤绑定，并校验 Core capability 引用和 deadline/技能超时。
- SkillResult：校验 invocation 关联、时间顺序、status/error 一致性和只读技能不得报告副作用。
- ApprovalTicket：校验任务/步骤归属、批准动作字段完全匹配、状态为 approved、审批未过期。
- 所有校验失败抛出带稳定错误码的 CoreValidationError；不执行技能、不访问文件、不产生副作用。

## Task State Machine 当前能力
- 明确合法状态迁移；阻止跳过审批/验证阶段的非法转换。
- completed、failed、cancelled 是不可重新打开的终态。
- 每次状态迁移使用 expected_version/current_version 乐观锁检查，防止过期写入。\n- SQLite Repository 对每次任务状态转换强制要求同 task/step/correlation 的 Audit Record，不允许调用方关闭审计；审批审计绑定精确 approval/task/step。
- 执行中的取消只记录取消请求，必须等待执行器确认停止，并核对可能副作用后才能最终取消。
- 重启时 running/verifying 转入 paused 并要求外部状态核对；不自动重放不确定步骤。
- 恢复后的 paused 任务在未核对副作用前也不能直接取消完成或恢复执行。
- 当前模块只返回决策，不持久化状态、不发事件、不写审计。

## 自动验证状态
- 最新代码测试 CI run：50499737026；提交：d26278f87ba3c294523990f381cde140f0331c21。
- GitHub Actions job 成功；日志显示 53 项测试全部通过。
- 测试组成：Core validation 11 项、SQLite schema 5 项、协议 Schema 8 项、Task State Machine 18 项、Event/Audit 11 项。
- 状态机测试覆盖：正常生命周期、审批门、非法转换、终态保护、版本冲突、暂停恢复、重启隔离、取消确认和副作用核对。
- CI 只证明已覆盖案例在 GitHub 隔离环境通过，不代表系统整体安全或已具备实际执行能力。

## 未完成 / 风险
- Task State Machine 已由 SQLiteTaskRepository 调用；状态、Task Event 与可选 Audit Record 在同一事务提交。
- `recover_interrupted_tasks` 已在单事务中将 running/verifying task 转 paused、step 标记 interrupted，并写入 TaskEvent + Audit；外部状态核对、执行器 outbox/心跳和幂等恢复仍未实现。
- Skill Manifest 正式注册表、签名验证和供应链审查尚未实现。
- Capability 安全 token 的签发、存储、撤销和一次性消费尚未实现。
- Approval 持久化原子消费与 audit 同事务提交已实现首版；双连接同时消费同一审批的 race test 已通过 CI。
- Task Event/Audit 已有 SQLite 持久化；状态/事件/审计同事务回滚已覆盖故障测试。多连接竞争与数据库层 append-only trigger 尚未实现；fail-closed 仍依赖 Core Policy 正确传入 audit_required。
- Migration runner 已实现逐条执行、事务内 checksum 记录、重复迁移与 checksum 漂移拒绝；目录自动发现、备份编排、数据库加密策略尚未实现。
- Invocation/outbox 只实现数据库持久化与 claim/ACK 状态，不存在真实 dispatcher 或技能执行器。\n- 尚无真实模型适配器、任务服务、技能执行器、语音入口或桌面壳。
- Python/通信方式/Windows 安全存储、资源基线、开源候选审查仍待完成。

## 重要限制
- 当前模块只做数据与状态决策，不执行技能，不代表可以控制电脑。
- Schema + 语义校验通过不等于权限已授予；实际执行前仍需 Core Policy、能力凭据和审计事务。
- 不在用户 Windows 主机运行代码，除非先说明风险、范围并取得明确同意。

## 2026-12-19 本轮补充
- 新增 `jarvis_core/task_state.py` 和 `tests/test_task_state.py`。
- 新增 `docs/TASK_STATE_MACHINE.md`。
- CI run 50499545893：42/42 测试通过。
\n## 2026-12-19 本轮补充 — SQLite 持久化首版\n- 新增 `jarvis_core/sqlite_store.py` 与 `tests/test_sqlite_store.py`。\n- Migration runner 使用 `BEGIN IMMEDIATE`，逐条执行 SQL，DDL 与 SHA-256 migration 记录同事务提交；失败回滚。\n- Repository 首版实现任务状态乐观锁更新、Task Event 追加、Audit Record 同事务提交和审批票据原子消费。\n- 首轮 CI 63 项测试中 62 项通过；剩余 1 项是测试把 Core validation 的重复 ID 拒绝误期待为 SQLite IntegrityError，已修正断言并触发新 CI（run 50500080766 已成功，63/63）。\n- 当前实现未在用户 Windows 电脑运行；没有真实技能执行能力。\n\n## 2026-12-19 本轮补充 — 恢复与并发保护\n- 新增 `SQLiteTaskRepository.recover_interrupted_tasks`：running/verifying 任务隔离为 paused，执行中步骤标记 interrupted，任务状态、步骤、恢复事件和审计同事务提交。\n- 新增恢复审计失败回滚测试，run 50500311801 已通过；\n- 新增双 SQLite 连接并发消费同一审批的 race test，run 50500336529 正在执行。\n- 新增 `docs/RECOVERY_AND_RECONCILIATION.md`，明确未知副作用不能自动重放。\n\n## 2026-12-19 本轮补充 — 强制审计绑定\n- 移除 transition 的可选 `audit_required` 开关；所有持久化状态转换必须携带审计记录。\n- 审计记录必须与任务、步骤、correlation_id 对齐；审批消费审计必须绑定确切 approval/task/step。\n- 新增错误绑定测试；CI run 50500491727：69/69 测试通过。\n\n## 2026-12-19 本轮补充 — Durable Invocation / Outbox\n- 新增 migration `database/002_execution_outbox.sql`，持久化 invocation 与 outbox。\n- 新增 prepare、claim、executor ACK 记录接口；ACK 不代表动作完成。\n- 崩溃恢复时 dispatching/accepted/running invocation 标记 unknown，claimed outbox 标记 unknown，相关 step 标记 unknown；绝不自动重发。\n- CI run 50500745395：72/72 测试通过。\n- 真实 dispatcher、Core Policy gate、审批重验、Capability token 和执行器隔离仍未实现，当前不得接入真实副作用技能。\n