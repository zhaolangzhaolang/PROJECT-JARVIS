# 当前项目状态

最后更新：2026-12-19  
阶段：P0 — 核心架构设计与技术验证  
整体状态：核心引擎、内部协议、数据存储、机器可读协议 schema 和初始 SQL 均形成 V0.1 草案；尚未开始运行时实现或在用户电脑安装。

## 已确认
- 产品定位：私人 AI 智能中枢，语音优先，文字并行。
- 采用本地 + 云端混合架构，复杂推理优先云端。
- JARVIS 自有核心管理记忆、任务、权限和审计；开源项目作为可替换能力来源，而非系统底座。
- 核心引擎采用显式、可恢复的控制循环；模型只提出理解和计划，不拥有权限、不直接执行系统操作。
- 高影响操作必须确认；审批绑定具体任务、步骤、动作、目标、参数和有效期。
- 规划八大中心：大脑、语音、记忆、任务、技能、安全、主动监控、系统面板。

## 目标电脑基线
- Windows 11；Intel Core i7-10700F，8 核 16 线程。
- 16 GB DDR4 2666 MT/s；NVIDIA GeForce GTX 1060 6 GB。
- 已知内存压力较高；SSD 容量和主板/内存具体型号尚未确认。

## 已完成
- 创建 GitHub 私有仓库和项目资料库。
- 建立核心引擎、内部协议、数据模型与存储设计 V0.1 提案。
- 新增 schemas/protocol-v0.1.schema.json，覆盖八类内部协议对象；JSON 文本解析验证通过。
- 新增 docs/PROTOCOL_SCHEMAS_V0.1.md，说明 schema 与 Core 额外校验的边界。
- 新增 database/001_initial_schema.sql，形成 SQLite 初始结构草案；本轮修正请求正文列、审批目标与摘要字段、批准人和批准时间；仍未在 SQLite 引擎执行。
- 第一轮静态一致性审查发现并修复：Request.user_goal 与 SQL requests.user_goal_ref 不匹配；ApprovalTicket.action.target_ref 与 SQL 仅存 target_digest 不匹配；摘要前缀格式不一致；缺少批准人/批准时间字段；迁移脚本事务与 migration 元数据写入边界不清。
- JSON Schema Draft 2020-12、SQLite 和初始 SQL 均保持 Proposed。
- 没有安装软件、没有修改 Windows、没有创建实际数据库。

## 未完成 / 风险
- Schema 尚未使用正式验证库执行正反例与 format 测试。
- SQL 尚未在 SQLite 引擎执行，外键、事务、JSON 函数和并发行为未实测。
- 当前 SQL 以迁移运行器为事务所有者；运行器必须逐条执行语句并在同一事务写入 checksum 元数据，尚未实现。
- 审批原子消费、事件顺序、幂等和崩溃恢复尚未实现。
- 跨字段业务校验仍由未来 Core 实现。
- Python 与其他运行时、进程通信方式、SQLite 参数仍未决定。
- 开源候选代码/许可证审查、Windows 后台与语音能力、资源占用均未实测。
- 数据库加密、Windows 安全存储、备份保留和隐私删除期限仍需决策。

## 重要限制
机器可读 schema 和 SQL 草案不等于已通过验证，更不等于已实现功能。静态审查不等于运行测试。未在用户 Windows 设备执行的测试不得标记为通过。

## 2026-12-19 本轮补充
- 第一轮静态一致性审查已修正 SQL 请求正文、审批目标/摘要、批准人/批准时间及迁移事务边界。
- 新增 tests/test_protocol_schema.py 与 tests/test_database_schema.py 测试脚手架。
- 注意：测试脚手架尚未执行；Schema/SQL 均未宣称通过运行测试。
