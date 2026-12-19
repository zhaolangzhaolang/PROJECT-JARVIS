# Core Registry 与 Session Permission Store V0.1

状态：SQLite migration 003 与 Core Repository 基础 API 已实现。技能只能登记为 staged/pending_review；当前没有任何自动激活接口。会话权限授予/撤销与审计同事务提交。

## 1. Skill Registry

表：`skill_registry`

主键：`(skill_id, skill_version)`

持久化字段：
- 完整 Manifest JSON 与 Core 计算的 SHA-256 digest
- publisher kind、来源引用
- verification_status：pending_review / verified / rejected
- lifecycle_status：staged / enabled / disabled / revoked
- 创建者与时间

### 注册规则
- `stage_skill_manifest` 先通过协议 SkillManifest 校验。
- Core 对规范化 Manifest JSON 自行计算摘要，不接受调用方提供摘要。
- API 永远只写入 `pending_review + staged`。
- 注册记录和 `skill.registry.stage` 审计必须同事务提交。
- 审计失败则登记回滚。
- `get_enabled_skill_manifest` 只返回同时满足 enabled + verified 的条目。
- 数据库 CHECK 约束阻止未 verified 的条目进入 enabled/disabled/revoked 生命周期状态。

### 重要安全边界
- Manifest 的 publisher 字段是声明，不是身份认证。
- 当前没有签名验证、来源证明、依赖锁定、包哈希校验或代码审查流水线。
- 当前没有验证/启用 API；任何新技能都保持 staged，不得派发。
- 不能把数据库中写入 verification_status='verified' 当成已完成密码学验证。后续必须实现 Core 内部 verifier，验证签名/来源/制品哈希并记录证据，才能开放激活流程。
- 第三方技能仍默认不可执行；stdio 只是未来隔离要求，不等于沙箱。

## 2. Session Permission Store

表：`session_permission_grants`

每条授权绑定：
- session_id
- permission_type
- scope
- granted_by / granted_at
- revoked_by / revoked_at

Repository API：
- `grant_session_permission`
- `revoke_session_permission`
- `get_active_session_permissions`

安全属性：
- 只返回未撤销授权。
- 同一 session 的相同 permission type + scope 不允许重复存在活动授权。
- 授权和撤销都必须带精确 target_ref、Core actor、policy decision 的审计记录。
- 写入与审计在一个事务；审计失败则授权变更回滚。
- 撤销通过追加 revoked_by/revoked_at 实现，不删除历史授权记录。

### 当前边界
- Repository API 是 Core 内部接口，不是用户授权界面。
- 尚无 UI/语音确认、授权范围解析、授权期限、自动过期、批量撤销或跨会话继承。
- 不允许把模型给出的 permissions 列表直接传给 Policy；必须由 Core 从当前 session 的 grant 表读取。
- 权限 scope 仍是精确字符串比较；路径/URL/资源规范化与父子路径 containment 需要单独设计，当前不可用字符串前缀模拟授权。

## 3. Migration

新增 `database/003_core_registry.sql`。
Migration runner 按版本顺序、checksum、BEGIN IMMEDIATE 事务应用。
本次 migration 不修改历史 migration 001/002。

## 4. 下一阶段
1. 定义 scope 类型化与 canonical resource identity（文件路径、URL、应用资源等分别处理）。
2. 建立内部 verifier：签名、来源、制品哈希、依赖和版本策略。
3. 设计显式用户授权流程与有效期。
4. 将 Registry 和 Session Store 作为 Policy 的唯一可信输入。
5. 将 action snapshot、审批和 invocation 原子绑定。
6. 再实现一次性 Capability Token。
