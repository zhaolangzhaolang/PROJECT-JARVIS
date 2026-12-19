# 开发日志

## 2026-12-19 — 自动测试准备与协议测试修复
- 重新读取 GitHub 上的协议 schema、SQL、测试脚本和项目状态文件。
- 发现协议测试中把实例错误地包装成包含 $ref 的 JSON 对象，导致负例测试并非针对预期对象；修复为直接校验请求实例。
- 将过宽的异常断言改为 jsonschema.ValidationError；增加非法枚举和非法时间格式测试。
- 新增 .github/workflows/tests.yml：Python 3.12、安装 jsonschema、运行 unittest discover。
- 查询 GitHub Actions runs 返回 0 条记录；尚未获得 CI 运行结果，不能声称测试通过。
- 数据库测试脚手架与 SQL 尚未在 SQLite 引擎执行。

## 2026-12-19 — 第一轮协议与数据库一致性审查
- 重新读取 GitHub 中的 JSON Schema、SQL 和项目状态文档。
- 发现 Request.user_goal 与 SQL 仅有 user_goal_ref 的存储缺口；新增 user_goal 正文列，保留可选引用字段。
- 发现 ApprovalTicket 的 target_ref 与 SQL target_digest 不匹配；新增 target_ref，并统一三类摘要字段采用 sha256: 前缀。
- 审批表新增 approved_by、approved_at，并加入状态与批准元数据的一致性约束。
- 移除 SQL 文件内部 BEGIN/COMMIT；迁移运行器必须逐条执行语句，并在同一事务内写入版本、文件 checksum 和时间，避免 DDL 已提交但 migration 记录缺失。
- 明确本轮属于静态设计审查和文本修订；SQL 仍未在 SQLite 执行，未声称测试通过。

## 2026-12-19 — 协议 JSON Schema 与 SQL 初始草案
- 新增 schemas/protocol-v0.1.schema.json，采用 JSON Schema Draft 2020-12 草案，覆盖 Request、Plan、PlanStep、SkillManifest、SkillInvocation、SkillResult、ApprovalTicket、TaskEvent。
- 新增 docs/PROTOCOL_SCHEMAS_V0.1.md，说明 Schema 与 Core 跨字段/权限校验的边界。
- 新增 database/001_initial_schema.sql，定义 P1 最小会话、请求、任务、步骤、事件、审批、审计、产物和迁移表。
- 重新读取 GitHub 文件并对 JSON 文件执行语法解析；SQL 已确认完整写入，但尚未在 SQLite 引擎执行。
- Schema、SQL 和 SQLite 选型均保持 Proposed；没有安装依赖、没有创建实际数据库、没有修改用户 Windows 设备。

## 2026-12-19 — 数据模型与存储设计 V0.1
- 新建数据模型与存储设计提案，定义核心逻辑表和数据分层。
- 明确 task_events 与 audit_events 分离；记忆正文与来源分离；附件内容与数据库元数据分离。
- 设计事务边界、审批原子消费、幂等约束、崩溃恢复、unknown 结果处理、密钥安全、备份/迁移和隐私删除原则。
- SQLite 维持首选候选 Proposed；没有实现数据库、没有安装软件、没有修改用户 Windows 设备。

## 2026-12-19 — 内部协议设计 V0.1
- 定义 Request、模型 Plan、Skill Manifest、单步 Skill Invocation/Result、逐动作 Approval Ticket、Task Event 和统一错误对象。
- 明确技能 manifest 是能力声明而非权限授予；模型不得指定审批等级；审批绑定具体参数/目标并一次性消费。
- 定义协议验收测试，覆盖越权拒绝、审批篡改、并发消费、技能超时 unknown、取消、伪造结果和 fail-closed。
- 传输层暂以进程内调用/stdio 为候选，不提前开放 localhost 网络端口。

## 2026-12-19 — 核心引擎设计 V0.1
- 用户确认采用自研 JARVIS 核心、接入开源项目能力的总体路线。
- 定义控制循环、任务状态机、技能/模型边界、安全审批、持久化审计、资源治理和 P1 验收标准。
- 将 P1 收敛为文字请求 + 单模型适配器 + 模拟技能（dry-run）+ 策略检查 + 任务持久化/取消/审计/恢复。
- 明确模型只能提出理解和计划，权限与任务状态由 Core 控制；第三方 Agent 不得绕过 Core 直接操作设备。

## 2026-12-19 — 项目资料库初始化
- 创建 GitHub 私有仓库 zhaolangzhaolang/PROJECT-JARVIS。
- 创建 README 与首版项目文档，记录产品定位、硬件基线和安全要求。
- 明确目前处于 P0；没有安装软件，没有修改用户 Windows 设备。
