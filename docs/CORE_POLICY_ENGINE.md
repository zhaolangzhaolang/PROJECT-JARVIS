# Core Policy Engine V0.1

状态：纯函数策略评估器已实现并通过单元测试；尚未接入 SQLite invocation/outbox 的生产执行路径。当前仍无真实 Dispatcher。

## 核心原则
- Policy 由 JARVIS Core 持有；模型输出、技能自报和用户请求中的“允许”字段都不是授权证据。
- 策略输入来自 Core 已验证的 Skill Manifest、会话隐私模式、Core 权限授予、具体 operation/target/parameters 和审批票据。
- 策略不可用、输入无效、摘要不一致时 fail closed。
- 第三方技能默认拒绝；如显式启用，必须使用 stdio 隔离传输，并且每次动作要求审批。
- 通配符 scope 默认拒绝，只有 Core policy 显式允许时才接受。

## 当前决策规则
| 条件 | 决策 |
|---|---|
| 缺少 manifest 声明的精确 type + scope 权限 | denied |
| 操作在 Core blocked_operations 中 | denied |
| 配置 allowed_operations 时，操作不在 allowlist | denied |
| local_only 会话遇到网络或外传 | denied |
| private 会话遇到向外部服务发送数据 | denied |
| 本地、只读、无网络、无外传 | L1，默认 allowed |
| 可逆且幂等的副作用 | L2，必须审批 |
| 不可逆、非幂等、外传或其他高风险 | L3，默认 denied；仅在 Core policy 显式开启 allow_l3_with_approval 后才可进入审批 |
| 第三方技能 | 默认 denied；显式启用后也必须审批，且 transport 必须 stdio |

## Canonical action digests
`jarvis_core/policy.py` 提供：
- `canonical_json`：键排序、紧凑 UTF-8 JSON；拒绝 NaN/Infinity 和非 JSON 数据。
- `sha256_digest`：对规范化 JSON 计算 SHA-256。
- `evaluate_action`：验证 manifest、权限、隐私、操作 allow/deny list 和风险等级。
- 审批 action 精确绑定 skill_id、operation、target_ref、parameters_digest、data_scope_digest。
- data_scope 必须与 manifest 声明的权限 scope 完全一致，避免调用方缩小/伪造审计摘要。
- target_digest 独立计算，用于 Core 内部记录；ApprovalTicket 协议目前仍以精确 target_ref + parameters/data-scope digest 绑定。

## 重要边界
- 该模块目前是纯函数；它不持有权威 Skill Registry、会话授权数据库或审批记录。
- 不能把调用方随意传入的 manifest/policy/grants 当成可信根。正式集成时必须由 Core Registry/Session Store 装配这些数据。
- 不能把 PolicyDecision 对象直接当作执行凭据。
- 当前 `prepare_invocation` 与 `claim_next_outbox` 尚未在同一事务流程中强制调用本策略评估器；真实派发前必须完成这一集成。
- 不得将 outbox 连接到真实副作用技能。

## 下一步集成要求
1. 建立 Core-owned Skill Registry（manifest 内容、版本、启用状态、来源/签名校验）。
2. 建立不可由模型写入的 session permission grant 与 privacy context。
3. Policy 在 prepare 阶段计算 action digests 并持久化不可变快照。
4. Approval 记录必须由 Core 读取并与同一 action snapshot 比对；不得信任用户/模型传入的 digest。
5. claim 阶段在派发前重新验证任务状态、取消标志、审批有效性、manifest 版本和 action digest。
6. Policy decision 与审计在同一事务持久化；失败则不创建可派发 outbox 项。
7. 再实现短期单次 Capability token；仅 token 通过验证的执行器才能收到 Invocation。
