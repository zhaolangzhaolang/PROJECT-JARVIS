# PROJECT JARVIS — 下一步工作

## 当前阶段：P0 安全执行边界（不连接真实副作用）

### 1. Core Policy 与审批绑定
1. 定义不可由模型修改的 Policy Decision API；调用方不能自行降低审计或审批等级。
2. 将 Skill Manifest、invocation 输入 schema、权限 scope 与 invocation 绑定。
3. 为目标、参数、数据范围定义 Core 侧规范化摘要计算；不信任调用方传入的 digest。
4. 将审批票据精确绑定 invocation/task/step/skill/version/operation/target/参数摘要/数据范围/有效期。
5. 在 prepare 和 claim 两个阶段重新核验授权；审批过期或任何绑定字段变化都拒绝派发。
6. Policy、审批、审计任一组件不可用时 fail closed。

### 2. Capability 与执行器边界
1. 实现短期、单次、最小权限 Capability token；凭据只由 Core 签发和撤销。
2. 定义执行器 IPC 协议；技能不能直接访问 SQLite、任意文件或任意网络。
3. 执行器隔离、超时、取消、心跳、ACK、结果回传和证据格式都必须可验证。
4. ACK 只代表接收；只有可信结果证据经过 Core 验证后才能标记 succeeded。
5. 网络或进程中断统一进入 unknown，并触发 reconciliation；不自动重放。

### 3. Dry-run 端到端闭环
- 构建纯模拟技能，不访问 Windows 文件、鼠标键盘、网络或外部账户。
- 验证 Request → Plan → Validate → Policy → Approval → Invocation → Outbox → Dry-run → Verify → Audit。
- 加入审批参数变更、重复派发、并发 claim、执行器崩溃、超时、取消和恢复测试。
- 只有这条链路稳定后，才评估一个低风险只读技能。

### 4. 可靠性与资源
- 增加多连接 TaskEvent sequence/event_id 竞争测试和 busy timeout 测试。
- 定义数据库备份/恢复演练、审计保留与脱敏策略。
- 记录真实用户主机资源基线前，先获得明确授权；GitHub runner 的资源数据不能代表用户电脑。
- 不在当前 16 GB RAM 电脑常驻大型本地模型。

## 暂不做
- 真实高影响 Windows 自动化。
- 自动发送邮件/消息、付款、发布或删除重要数据。
- 多 Agent 并行自主执行。
- 常驻大型本地模型。
- 全息 HUD、复杂语音唤醒和手机远程控制。

## 本阶段禁止事项
- 不在用户电脑安装候选软件或运行未经审查脚本。
- 不修改系统设置、启动项、防火墙或安全策略。
- 不申请不必要的管理员权限。
- 不让第三方 Agent 绕过 JARVIS Core 直接控制电脑。
- 不把 API Key、令牌或私人资料提交到仓库。

## 交接说明
新会话先读取 README.md、docs/CURRENT_STATUS.md、docs/NEXT_STEPS.md 和当前阶段设计文档。若聊天上下文与仓库记录冲突，先指出并核实，不得默默覆盖已确认决定。
