# 下一步工作

## 当前优先级：P0 — 持久化与事件审计
1. 设计 Task Event / Audit Event 的纯函数校验与追加规则：任务归属、step 归属、event ID 唯一、sequence 严格递增。
2. 设计事件和状态更新的原子提交接口；关键安全动作审计失败时 fail closed。
3. 实现生产级 SQLite migration runner：逐条执行 SQL、单一事务写入 migration checksum，验证中断回滚和重复迁移。
4. 实现 SQLite Task Repository：状态条件更新与 version 乐观锁、任务事件追加、审计事件追加；状态变更与事件必须同事务。
5. 实现重启扫描：running/verifying task 转 paused，未完成 step 标记 interrupted/unknown；先核对执行器记录和外部状态，不自动重放。
6. 实现审批持久化原子消费：状态条件更新、过期检查、并发重复消费拒绝、审批消费与 audit event 同事务提交。
7. 为审批参数摘要、目标摘要和数据范围摘要建立 Core 侧规范化计算接口，不能信任调用方传入的 digest。
8. 将纯函数接入本地 SQLite repository 和 dry-run task service；暂不调用真实技能。
9. 加入可重复资源基线测试，记录隔离环境冷启动、峰值内存和 CPU；不要将云端 runner 数据误当作用户电脑性能。
10. 完成后再选择一个纯模拟技能，演示 Request → Plan → Validate → Approval → Dry-run → Verify → Audit 的完整链路。
11. 任何用户 Windows 主机安装、运行、启动项或系统改动都须事先说明并取得明确同意。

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
