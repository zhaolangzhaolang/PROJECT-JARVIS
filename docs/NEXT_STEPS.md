# PROJECT JARVIS — 下一步工作

## 当前阶段：P0 Core Policy 与 Capability 安全集成

### 1. 建立可信 Core Registry / Session Context
1. 将 Skill Manifest 版本、启用状态、来源、签名/哈希和输入 Schema 存入 Core Registry。
2. 建立 Core-owned 会话权限与 privacy grant；模型和技能不能写入或扩大授权。
3. 第三方技能默认禁用；如后续启用，先完成来源、依赖、签名、stdio 隔离和审批审查。

### 2. 把 Policy 接入持久化执行路径
1. prepare 阶段由 Core Registry 装配可信 manifest、session grants 和 privacy context。
2. Policy 计算 canonical action snapshot：target、parameters、data scope、skill/version、operation。
3. 审批必须绑定同一个 action snapshot；审批票据中的摘要不能由模型或调用方指定。
4. Policy decision、action snapshot、approval reference、Invocation 与 Outbox 的创建必须在事务中一致提交。
5. claim 阶段重新检查 task running、cancel_requested=0、manifest 版本、权限、审批有效期和 action digest。
6. Policy/审批/审计任何一步失败，禁止领取和派发。

### 3. Capability Token
1. 设计短期、单次、最小权限凭据，绑定 invocation/task/step/skill/version/operation/target/digests/deadline。
2. Token 只由 Core 签发；执行器只能获得短期引用或一次性凭据，不得访问 SQLite。
3. 重复消费、过期、参数变化、目标变化、权限撤销均拒绝。
4. 先做内存/数据库单元测试，不实现真实系统控制。

### 4. Dry-run 端到端闭环
- 纯模拟技能，无文件、鼠标键盘、网络或外部账户访问。
- 验证 Request → Plan → Validate → Policy → Approval → Capability → Invocation → Outbox → Dry-run → Verify → Audit。
- 覆盖参数篡改、审批过期、重复 token、并发 claim、崩溃、取消、恢复和审计失败。

## 暂不做
- 真实高影响 Windows 自动化。
- 自动发送邮件/消息、付款、发布或删除重要数据。
- 多 Agent 并行自主执行。
- 常驻大型本地模型、复杂 HUD、语音唤醒和手机远程控制。

## 本阶段禁止事项
- 不在用户电脑安装候选软件或运行未经审查脚本。
- 不修改系统设置、启动项、防火墙或安全策略。
- 不申请不必要的管理员权限。
- 不让第三方 Agent 绕过 JARVIS Core 直接控制电脑。
- 不把 API Key、令牌或私人资料提交到仓库。

## 交接说明
新会话先读取 README.md、docs/CURRENT_STATUS.md、docs/NEXT_STEPS.md 和当前阶段设计文档。CI 失败必须先修复并重新验证，不得只更新文档宣称成功。
