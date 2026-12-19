# PROJECT JARVIS — 下一步工作

## 当前阶段：P0 Core Registry / 权限 / Policy 集成

### 已完成的基础层
- Migration 003：Skill Registry 与 Session Permission Grants。
- 技能登记只能进入 staged/pending_review；尚无验证/启用接口。
- 会话授权支持精确 scope 授予、读取、撤销；授权/撤销与 Audit 同事务。
- 最新 GitHub Actions run 50501778058：97/97 项测试通过。

### 1. Scope 类型化与资源规范化（首版已实现）
- 新增 `jarvis_core/resource_scope.py`：workspace URI、POSIX、Windows drive、UNC 路径和 HTTP(S) URL 的规范化。
- 文件路径拒绝相对路径、`..`、ADS、保留设备名、NUL 和尾随点/空格歧义。
- 路径 containment 按组件计算，防止 `Reports` 与 `Reports-old` 前缀混淆。
- Policy 要求 target 位于技能声明 scope 内，且 Session grant 覆盖技能完整声明 scope。
- URL 凭据/fragment 拒绝；host、默认端口、路径、query 规范化；网络资源精确匹配。
- 新增资源与 Policy 边界测试；最新 CI run 50502253974：118/118 项通过。
- 重要限制：尚未解析 Windows symlink/junction/reparse point、mount point 或 TOCTOU；真实执行器必须在打开时做基于句柄的物理路径验证。URL 连接层仍需 DNS/私网地址/重定向防护。

### 2. 下一项：Windows 物理路径与 reparse-point 安全设计
1. 设计以授权根目录句柄为锚点的逐级打开流程。
2. 检查并拒绝未授权 symlink/junction/reparse point 跳转。
3. 处理大小写敏感目录、卷映射和 UNC 边界。
4. 用临时目录和模拟执行器测试 TOCTOU 与路径替换；不触碰用户真实文件。
5. 任何物理身份无法确认时 fail closed。

### 2. Skill Manifest 信任验证
1. 对内置技能采用固定信任根与构建制品哈希校验。
2. 第三方技能后续采用签名/来源证明、依赖锁定、漏洞检查和人工审核。
3. 验证证据、工具版本、签名 key ID、制品 digest 和验证时间必须记录。
4. Manifest 声明字段不是身份凭据；未经 verifier 验证不得 enabled。
5. 暂不提供手动把 verification_status 改为 verified 的通用 API。

### 3. Policy 与持久化执行路径集成
1. Policy 只从 Registry 读取 enabled + verified Manifest。
2. 授权只从当前 Session 的 active grants 读取，模型不能传 grants。
3. prepare 阶段生成并保存不可变 action snapshot。
4. 审批绑定 action snapshot 与风险等级；消费审批与 Invocation/Outbox 创建需同事务。
5. claim 阶段再次检查 task 状态、取消标志、权限、manifest digest、审批有效期和 snapshot。
6. 任何策略/审批/审计不可用都禁止派发。

### 4. Capability Token
1. Core 签发短期、一次性、最小权限 capability。
2. 绑定 invocation/task/step/skill/version/operation/target/parameters/data-scope/deadline。
3. 重复消费、过期、撤销、参数或目标变化全部拒绝。
4. 凭据不进入普通日志或 Git；执行器拿不到 SQLite 连接。

### 5. Dry-run 端到端闭环
- 只使用模拟技能，不触碰真实文件、鼠标键盘、网络或外部账户。
- 完成 Request → Plan → Validate → Registry → Session Grants → Policy → Approval → Capability → Outbox → Dry-run → Verify → Audit。
- 完成并发、崩溃恢复、取消、审批过期、篡改、审计失败测试。

## 暂不做
- 真实高影响 Windows 自动化。
- 自动发送消息/邮件、付款、发布或删除重要数据。
- 多 Agent 并行自主执行。
- 常驻大型本地模型、复杂 HUD、语音唤醒和手机远程控制。

## 安全禁区
- 不在用户电脑安装候选软件或运行未经审查脚本。
- 不修改系统设置、启动项、防火墙或安全策略。
- 不申请不必要的管理员权限。
- 不允许第三方 Agent 绕过 JARVIS Core。
- 不把 API Key、令牌或私人资料提交到仓库。
