# 下一步工作

## 当前优先级：P0 技术验证与核心设计
1. 等待并检查最新 GitHub Actions run 50498596633；读取测试逐项输出，修复真实失败项。
2. 为 Plan、PlanStep、SkillManifest、SkillInvocation、SkillResult、ApprovalTicket、TaskEvent 增加代表性正反例，不能只验证定义存在。
3. 扩展数据库测试：审批过期、审批参数/目标摘要绑定、并发重复消费、审批消费与审计事件同事务提交。
4. 实现生产级 SQLite migration runner：逐条执行 SQL、同一事务写入 migration checksum 元数据；禁止用会隐式提交的 executescript 代替事务控制。
5. 编写 Core 层跨字段校验：依赖图无环、ID 关联、任务状态迁移、预算限制、授权范围和审批摘要匹配。
6. 编写技能超时 unknown、取消、崩溃恢复、审计故障 fail-closed、备份恢复和 migration 中断测试。
7. 继续核实 Personal Jarvis 与 OpenClaw 的规范上游、当前版本、许可证、Windows 路径和真实安全边界；只作为可替换能力来源。
8. 对比 Python 单体核心与其他轻量运行时；在隔离环境测量冷启动、空闲 RAM、峰值 RAM 和进程回收，不先锁定桌面壳。
9. P1 dry-run 原型范围：文字请求、单模型适配器、模拟技能、策略检查、任务持久化、取消、审计和重启恢复。
10. 任何在用户 Windows 主机上的安装、运行、启动项或系统改动都须先说明并取得明确同意。

## P1 原型暂不包含
- 真实高影响 Windows 自动化。
- 多 Agent 并行自主执行。
- 常驻大型本地模型。
- 自动发送邮件/消息、付款、发布或删除重要数据。
- 全息 HUD、复杂语音唤醒和手机远程控制。

## 本阶段禁止事项
- 不在用户电脑安装候选软件或运行未经审查脚本。
- 不修改系统设置、启动项、防火墙或安全策略。
- 不申请不必要的管理员权限。
- 不让第三方 Agent 绕过 JARVIS Core 直接控制电脑。
- 不把 API Key、令牌或私人资料提交到仓库。

## 交接说明
新会话开始时，先读取 README.md、docs/CURRENT_STATUS.md、docs/NEXT_STEPS.md，以及当前阶段相关设计文档。若聊天上下文与仓库记录冲突，先指出冲突并核实；不得默默覆盖已确认决定。
