# 开发日志

## 2026-12-19 — 数据模型与存储设计 V0.1
- 新建《JARVIS 数据模型与存储设计 V0.1》提案。
- 将持久化内容划分为运行状态、任务事件、安全审计、授权/能力目录、记忆来源和文件产物索引。
- 定义 sessions、requests、tasks、task_steps、task_events、approvals、skills、skill_versions、model_provider_refs、memories、memory_sources、artifacts、audit_events、schema_migrations 等逻辑表。
- 明确 task_events 与 audit_events 分离；记忆正文与来源分离；附件实际内容与数据库元数据分离。
- 设计事务边界、审批原子消费、幂等约束、崩溃恢复、unknown 结果处理、密钥安全、备份/迁移和隐私删除原则。
- SQLite 维持首选候选 Proposed；没有实现数据库、没有安装软件、没有修改用户 Windows 设备。

## 2026-12-19 — 内部协议设计 V0.1
- 新建《JARVIS 内部协议设计 V0.1》。
- 定义 Request、模型 Plan、Skill Manifest、单步 Skill Invocation/Result、逐动作 Approval Ticket、Task Event 和统一错误对象。
- 明确技能 manifest 是能力声明而非权限授予；模型不得指定审批等级；审批绑定具体参数/目标并一次性消费。
- 定义协议验收测试，覆盖越权拒绝、审批篡改、并发消费、技能超时 unknown、取消、伪造结果和 fail-closed。
- 传输层暂以进程内调用/stdio 为候选，不提前开放 localhost 网络端口。
- 以上为设计提案；没有安装软件或修改用户 Windows 设备。

## 2026-12-19 — 核心引擎设计 V0.1
- 用户确认采用“自研 JARVIS 核心、接入开源项目能力”的总体路线。
- 新建核心引擎提案，定义控制循环、任务状态机、技能/模型边界、安全审批、持久化审计、资源治理和 P1 验收标准。
- 将 P1 收敛为文字请求 + 单模型适配器 + 模拟技能（dry-run）+ 策略检查 + 任务持久化/取消/审计/恢复。
- 明确模型只能提出理解和计划，权限与任务状态由 Core 控制；第三方 Agent 不得绕过 Core 直接操作设备。
- 没有安装软件或修改用户电脑。

## 2026-12-19 — 项目资料库初始化
- 用户创建 GitHub 私有仓库 `zhaolangzhaolang/PROJECT-JARVIS`。
- 通过已连接 GitHub 工具确认仓库存在、私有、默认分支为 `main`。
- 创建 README 与首版项目文档，记录产品定位、硬件基线和安全要求。
- 明确目前处于 P0；没有安装软件，没有修改用户 Windows 设备。
