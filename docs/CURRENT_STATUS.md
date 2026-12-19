# PROJECT JARVIS — 当前项目状态

最后更新：2026-12-19
阶段：P0 — Core 持久化与安全执行边界
最新代码 CI：run 50500745395，72/72 项测试通过。

## 产品方向
- JARVIS 是统一 AI 工作入口，语音优先、文字并行。
- 自研 JARVIS Core 管理任务、记忆、权限、审批、审计和模型路由；外部模型、工具和开源项目是可替换能力。
- 模型负责理解与提出计划；Core 独立校验、判权、调度、执行、核验和记录。
- 本地 + 云端混合；当前电脑资源有限，不常驻大型本地模型。
- 高影响动作逐次确认；审批绑定任务、步骤、技能、操作、目标、参数摘要、数据范围和有效期。
- 未经明确同意，不在用户 Windows 主机安装、运行或修改系统。

## 目标电脑基线
- Windows 11；Intel Core i7-10700F，8 核 16 线程。
- 16 GB DDR4 2666 MT/s；NVIDIA GTX 1060 6 GB。
- 内存压力较高；SSD 容量和主板/内存具体型号未知。

## 已完成设计
- `docs/CORE_ENGINE_DESIGN.md`：Core 控制循环与边界。
- `docs/INTERNAL_PROTOCOLS.md`：Request、Plan、Skill、Invocation、Approval、Event 协议。
- `docs/DATA_MODEL_AND_STORAGE.md`：数据模型、SQLite、密钥与备份原则。
- `docs/TASK_STATE_MACHINE.md`：任务状态、乐观锁、取消和恢复。
- `docs/EVENT_AUDIT_RULES.md`：事件与安全审计职责。
- `docs/SQLITE_REPOSITORY.md`：数据库实现与边界。
- `docs/RECOVERY_AND_RECONCILIATION.md`：崩溃恢复与未知副作用核对。

## 已实现代码
- `schemas/protocol-v0.1.schema.json`：JSON Schema Draft 2020-12 协议定义。
- `database/001_initial_schema.sql`：核心数据表。
- `database/002_execution_outbox.sql`：Invocation 与 Execution Outbox 表。
- `jarvis_core/validation.py`：Request/Plan/Skill/Invocation/Result/Approval 纯函数校验。
- `jarvis_core/task_state.py`：任务状态机、版本冲突、取消和重启隔离规则。
- `jarvis_core/event_log.py`：TaskEvent/Audit Record 纯函数校验。
- `jarvis_core/sqlite_store.py`：
  - 逐条执行 SQL 的 migration runner、SHA-256 checksum、版本连续性检查和事务回滚。
  - 任务状态/version 乐观锁更新；TaskEvent 与强制 Audit Record 同事务提交。
  - 审批条件消费；审计绑定精确 approval/task/step，审计失败整体回滚。
  - 重启恢复：running/verifying task 转 paused；执行中的 invocation/step 转 unknown；无活动 invocation 的 step 转 interrupted。
  - Invocation 先持久化，再写 pending outbox；claim/ACK 状态和审计事务化。
- `tests/`：协议、数据库、校验、状态机、事件审计、迁移、事务、审批并发、outbox 和恢复测试。
- `.github/workflows/tests.yml`：GitHub Actions 自动测试。

## 最新自动验证
- GitHub Actions run `50500745395` 成功，72/72 项测试通过。
- 覆盖 migration checksum/回滚/版本跳跃、事务原子性、强制审计绑定、审批双连接竞争、Invocation/Outbox、重启未知状态处理。
- CI 只证明这些案例在 GitHub 隔离环境通过，不代表系统整体安全，也不代表已具备实际电脑控制能力。

## 当前明确未实现
- 没有真实 Outbox Dispatcher；claim/ACK 只是持久化状态接口，不会调用外部技能。
- 没有真实技能执行器、执行器沙箱、心跳、结果回传或取消信号。
- Core Policy 尚未完整接入 prepare/claim；审批摘要规范化与派发前重验尚未完成。
- Capability token 的签发、存储、撤销和一次性消费尚未实现。
- 外部系统只读核验和 reconciliation 尚未实现。
- 没有真实模型适配器、语音入口、桌面壳或手机端。
- 备份编排、数据库加密策略、审计保留/脱敏策略和多连接事件竞争测试仍待完成。

## 安全边界
- 未经授权，任何技能都不能执行真实副作用。
- Executor ACK 只表示接收，不代表动作成功。
- 崩溃、超时、断连导致结果不确定时必须标记 unknown，不自动重放。
- SQLite Repository 只由 Core 持有；模型和技能不得直接访问数据库。
- 目前没有在用户 Windows 主机安装或运行代码。
