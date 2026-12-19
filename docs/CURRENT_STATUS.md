# 当前项目状态

最后更新：2026-12-19  
阶段：P0 — 核心引擎实现与技术验证  
整体状态：已完成核心架构与协议设计；首版纯函数 Core Validation Engine 已提交，并在 GitHub Actions 隔离环境通过 24 项自动测试。尚未连接真实模型、真实技能或用户 Windows 主机。

## 产品与架构已确认
- JARVIS 是用户的统一 AI 工作入口，语音优先、文字并行。
- 采用本地 + 云端混合架构，复杂推理优先云端；当前主机资源有限，不常驻大型本地模型。
- 自研 JARVIS Core 管理任务、记忆、权限、审批、审计和模型路由；第三方项目/模型/技能仅为可替换能力来源。
- 模型只提出理解和计划；Core 独立验证、判权、调度、执行、核验和记录。
- 高影响动作必须逐次确认；审批绑定任务、步骤、技能、操作、目标、参数摘要、数据范围和有效期。
- 当前阶段只实现不执行系统操作的纯函数校验；未安装或修改用户电脑。

## 目标电脑基线
- Windows 11；Intel Core i7-10700F，8 核 16 线程。
- 16 GB DDR4 2666 MT/s；NVIDIA GTX 1060 6 GB。
- 已知内存压力较高；SSD 容量和主板/内存具体型号尚未确认。

## 已完成设计与资产
- 核心引擎、内部协议、数据模型与存储设计 V0.1。
- `schemas/protocol-v0.1.schema.json`：八类协议对象的 JSON Schema Draft 2020-12 定义。
- `database/001_initial_schema.sql`：SQLite 初始结构草案；生产 migration runner 尚未实现。
- `docs/CORE_VALIDATION_RULES.md`：Core 跨字段、权限、审批和状态校验规则。
- `jarvis_core/validation.py`：首版纯函数校验层。
- `tests/test_protocol_schema.py`、`tests/test_database_schema.py`、`tests/test_core_validation.py`：自动测试。
- `.github/workflows/tests.yml`：GitHub Actions 自动测试工作流。

## Core Validation Engine 当前能力
- Request：校验协议结构、session 归属、隐私模式一致、授权 scope 子集、步骤/运行预算和 deadline。
- Plan：校验 Request 关联、步骤预算、step ID 唯一、依赖引用有效、依赖 DAG 无环、技能注册/启用/版本、Manifest 结构、技能权限和 input schema。
- SkillInvocation：校验 task/step/skill/version/input 与已验证步骤绑定，并校验 Core capability 引用和 deadline/技能超时。
- SkillResult：校验 invocation 关联、时间顺序、status/error 一致性和只读技能不得报告副作用。
- ApprovalTicket：校验任务/步骤归属、批准动作字段完全匹配、状态为 approved、审批未过期。
- 所有校验失败抛出带稳定错误码的 CoreValidationError；不执行技能、不访问文件、不产生副作用。

## 自动验证状态
- 最新 CI run：50499179403，提交：02af0c080fcc6a868905c33c58b2bdc0218df532。
- GitHub Actions job 成功；日志明确显示 24 项测试全部通过。
- 测试组成：Core 11 项、SQLite 5 项、协议 Schema 8 项。
- 本次新增验证包含：有效技能计划、依赖环拒绝、未注册技能拒绝、技能输入 schema 拒绝、请求 scope 越权、隐私不一致、Invocation 与 PlanStep 不匹配、Result 关联错误/只读副作用、审批目标被替换、审批过期。
- CI 只证明已覆盖案例在 GitHub 隔离环境通过，不代表系统整体安全或已具备实际执行能力。

## 未完成 / 风险
- Core Validation 仍是首版；需增加正向 Invocation/Result 样例、更多时间/预算/ID/跨任务关联边界测试。
- Skill Manifest 的启用状态目前由传入 registry metadata 提供；正式注册表、签名验证和供应链审查尚未实现。
- Capability 当前验证引用与绑定字段；安全 token 的签发、存储、撤销、一次性消费尚未实现。
- Approval 当前只做纯函数校验；持久化原子消费、并发竞争保护、审批与 audit 同事务提交尚未实现。
- Task 状态机、事件序号、审计 fail-closed、恢复与幂等尚未实现。
- SQL migration runner、数据库备份/恢复和加密策略尚未实现。
- 尚无真实模型适配器、任务服务、技能执行器、语音入口或桌面壳。
- Python/通信方式/Windows 安全存储、资源基线、开源候选审查仍待完成。

## 重要限制
- 当前 Core 只做数据校验，不执行技能，不代表可以控制电脑。
- JSON Schema + 语义校验通过不等于权限已授予；实际执行前仍需 Core Policy、能力凭据和审计事务。
- 不在用户 Windows 主机运行代码，除非先说明风险、范围并取得明确同意。

## 2026-12-19 本轮补充
- 新增 `jarvis_core` 包及纯函数 Validation Engine。
- 增加 SkillManifest 结构校验、Plan 与 Manifest/input schema 对照。
- 增加 ApprovalTicket 的精确动作绑定、批准状态与过期校验。
- 最新 CI run 50499179403：24/24 测试通过。
