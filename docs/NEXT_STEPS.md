# 下一步工作

## 当前优先级：P0 — 把纯校验层推进为可测试的 Core 基础设施
1. 补充 Invocation 与 Result 正向样例、任务 deadline、技能 timeout、错误状态一致性和跨任务/步骤绑定测试。
2. 为 Core Validation 增加 Approval 参数摘要和数据范围摘要的 Core 侧计算接口；明确规范化 JSON 编码，不能信任调用方传入的 digest。
3. 设计并实现纯函数 Task State Machine：合法状态转换、终态保护、暂停/恢复/unknown 规则和版本并发控制。
4. 设计追加式 Task Event 与 Audit Event API；关键安全动作必须在审计失败时 fail closed。
5. 实现生产级 SQLite migration runner：逐条执行 SQL、单一事务写入 migration checksum，验证中断回滚和重复迁移。
6. 实现审批持久化原子消费：状态条件更新、过期检查、并发重复消费拒绝、审批消费与 audit event 同事务提交。
7. 将 Core 纯函数接入本地 SQLite repository 和 dry-run task service；暂不调用真实技能。
8. 加入可重复的资源基线测试，记录隔离环境冷启动、峰值内存和 CPU；不要将云端 runner 数据误当作用户电脑性能。
9. 完成后再选择一个纯模拟技能，演示 Request → Plan → Validate → Approval → Dry-run → Verify → Audit 的完整链路。
10. 任何用户 Windows 主机安装、运行、启动项或系统改动都须事先说明并取得明确同意。

## P1 dry-run 原型暂不包含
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
新会话开始时，先读取 README.md、docs/CURRENT_STATUS.md、docs/NEXT_STEPS.md 和当前阶段设计文档。若聊天上下文与仓库记录冲突，先指出冲突并核实；不得默默覆盖已确认决定。
