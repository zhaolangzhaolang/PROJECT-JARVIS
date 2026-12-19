# 开发日志

## 2026-12-19 — CI 验证与测试扩展
- GitHub Actions 已成功触发，排除此前“无运行记录”的问题。
- 首轮基础测试日志发现：SQLite 迁移测试误将文件末尾注释视为未完成 SQL；协议测试对 date-time 格式的预期与校验器实际行为不一致。
- 修复 SQLite 测试辅助迁移函数对尾随注释的处理。
- 在提交 0d24c2c 上，数据库测试 5 项全部通过：迁移元数据写入、外键拒绝孤儿任务、摘要格式约束、迁移失败回滚、审批只能消费一次。
- 协议测试增加八类定义存在性检查，以及无效日历日期、缺失时区等负例。
- 发现 jsonschema 默认 date-time checker 未拒绝某些无效日历日期；提交 23d45c0 增加基于 Python datetime 解析的严格检查器。
- 最新 CI run 50498767221（提交 3ffc692）已完成并成功：13 项测试全部通过（5 项 SQLite、8 项协议测试）。八类协议对象均有有效样例，并全部通过未知字段拒绝测试；严格时间戳检查器通过无效日历日期与缺失时区负例。
- 测试均在 GitHub Actions 隔离环境执行；未在用户 Windows 设备安装软件或运行项目程序。

## 2026-12-19 — 第一轮自动测试基础设施
- 新增 .github/workflows/tests.yml，配置 Python 3.12、jsonschema 依赖与 unittest 自动测试。
- 在提交 3e1c79a 上，8 项基础测试全部通过。
- 更早提交的失败运行用于定位测试脚本问题，不能视为当前版本测试结果。

## 2026-12-19 — 第一轮协议与数据库一致性审查
- 重新读取 GitHub 中的 JSON Schema、SQL 和项目状态文档。
- 发现 Request.user_goal 与 SQL 存储字段缺口；新增正文列，保留可选引用字段。
- 发现 ApprovalTicket 的 target_ref 与 SQL target_digest 不匹配；新增 target_ref，并统一摘要字段采用 sha256: 前缀。
- 审批表新增 approved_by、approved_at，并加入状态与批准元数据的一致性约束。
- 移除 SQL 文件内部 BEGIN/COMMIT；迁移运行器必须逐条执行语句，并在同一事务内写入版本、文件 checksum 和时间。

## 2026-12-19 — 协议 JSON Schema 与 SQL 初始草案
- 新增 schemas/protocol-v0.1.schema.json，采用 JSON Schema Draft 2020-12 草案，覆盖 Request、Plan、PlanStep、SkillManifest、SkillInvocation、SkillResult、ApprovalTicket、TaskEvent。
- 新增 docs/PROTOCOL_SCHEMAS_V0.1.md，说明 Schema 与 Core 跨字段/权限校验的边界。
- 新增 database/001_initial_schema.sql，定义 P1 最小会话、请求、任务、步骤、事件、审批、审计、产物和迁移表。

## 2026-12-19 — 数据模型与存储设计 V0.1
- 定义核心逻辑表和数据分层；明确 task_events 与 audit_events 分离、记忆正文与来源分离、附件内容与元数据分离。
- 设计事务边界、审批原子消费、幂等约束、崩溃恢复、unknown 结果处理、密钥安全、备份/迁移和隐私删除原则。
- SQLite 维持首选候选 Proposed；尚未实现数据库。

## 2026-12-19 — 内部协议设计 V0.1
- 定义 Request、模型 Plan、Skill Manifest、单步 Skill Invocation/Result、逐动作 Approval Ticket、Task Event 和统一错误对象。
- 明确技能 manifest 是能力声明而非权限授予；模型不得指定审批等级；审批绑定具体参数/目标并一次性消费。
- 传输层暂以进程内调用/stdio 为候选，不提前开放 localhost 网络端口。

## 2026-12-19 — 核心引擎设计 V0.1
- 用户确认采用自研 JARVIS 核心、接入开源项目能力的总体路线。
- 定义控制循环、任务状态机、技能/模型边界、安全审批、持久化审计、资源治理和 P1 验收标准。
- 将 P1 收敛为文字请求 + 单模型适配器 + 模拟技能（dry-run）+ 策略检查 + 任务持久化/取消/审计/恢复。

## 2026-12-19 — 项目资料库初始化
- 创建 GitHub 私有仓库 zhaolangzhaolang/PROJECT-JARVIS。
- 创建 README 与首版项目文档，记录产品定位、硬件基线和安全要求。
- 明确目前处于 P0；没有安装软件，没有修改用户 Windows 设备。
