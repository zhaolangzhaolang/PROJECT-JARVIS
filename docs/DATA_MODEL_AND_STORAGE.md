# JARVIS 数据模型与存储设计（V0.1 提案）

最后更新：2026-12-19  
状态：设计提案；未实现、未做崩溃/并发/性能实测。SQLite 仍为首选候选，不是最终技术决定。

## 1. 设计目标与边界

本设计为 P1 dry-run 核心提供最小、可恢复、可审计的持久化基础。首版目标是单用户、单台 Windows 电脑、低并发、离线可查询；不把数据库设计成多用户云服务。

必须满足：
- 任务状态可追踪，事件历史可解释。
- 审批票据一次性消费，不能因并发或重启重复执行。
- 幂等键、事务和唯一约束共同防止重复处理。
- 崩溃后不盲目重放有副作用或结果未知的步骤。
- 记忆、附件、审计和秘密分开管理。
- 用户可以查看、导出、修改和删除 JARVIS 管理的记忆。
- 备份可验证、可恢复；迁移可追踪、可测试。
- 数据库不可用、策略状态不明或审计无法写入时，副作用操作 fail closed。

数据库只负责持久化和一致性，不授予任何技能权限，也不替代 Core 策略引擎。

## 2. 首版存储选型

### SQLite：首选候选

适合当前单机、单用户、低并发的原因：
- 无需独立数据库服务，部署和维护成本低。
- 事务、唯一约束、外键和索引足以支持首版任务/事件模型。
- 备份、迁移和诊断工具成熟。
- 不需要常驻额外数据库进程，较符合当前 16 GB RAM 设备的资源约束。

建议原型配置（须在实现中验证）：
- 启用外键约束（foreign_keys）。
- 评估 WAL 模式以改善读写并发；WAL 不代表可以让多个设备安全共享同一数据库文件。
- 对关键事务明确同步/持久性策略，不为追求速度而降低安全性。
- 设置 busy timeout；遇到锁冲突应有限等待并返回可诊断错误，不无限重试。
- 使用参数化 SQL；禁止拼接不可信输入。
- 数据库连接由 Core 管理，技能不直接访问数据库。

### 不适用边界与升级条件

SQLite 不作为多台机器通过网络共享写入的数据库，也不适合未来高并发、多用户服务。若出现多个独立 Core 实例、远程协作写入、持续锁竞争或数据规模/运维需求明显增长，再评估 PostgreSQL 等服务型数据库。上层 Repository 接口应避免把业务逻辑绑死在 SQLite 专有行为上。

## 3. 数据分层

将持久化内容分为五类：

1. **运行状态**：sessions、requests、tasks、task_steps。
2. **事实事件**：task_events（任务过程）与 audit_events（安全审计）分开。
3. **授权与能力目录**：approvals、skills、skill_versions、model_provider_refs。
4. **用户记忆与来源**：memories、memory_sources。
5. **文件与产物索引**：artifacts；实际文件内容放在受控工作目录，不把大型二进制塞进数据库。

秘密（API Key、OAuth refresh token、密码、能力令牌）不属于上述普通业务数据，不存入 SQLite 明文列、Git、日志或模型上下文。

## 4. 核心表建议

以下是逻辑模型，不是最终 SQL。字段、类型、索引和删除策略必须在 JSON Schema 与原型测试后冻结。

| 表 | 主要字段/用途 | 关键约束 |
|---|---|---|
| sessions | session_id、created_at、last_active_at、source、privacy_mode | ID 唯一；只保存必要会话元数据 |
| requests | request_id、session_id、user_goal_ref、constraints_json、created_at | session 外键；原文按隐私策略保存或仅存引用 |
| tasks | task_id、request_id、status、created_at、updated_at、deadline、version | request 外键；状态受 Core 状态机约束 |
| task_steps | step_id、task_id、ordinal、skill_id、skill_version、status、input_ref、attempt_count、idempotency_key | task 外键；(task_id, ordinal) 唯一；幂等键唯一范围需明确 |
| task_events | event_id、task_id、sequence、step_id、event_type、payload_json、created_at | (task_id, sequence) 唯一；追加写入，不覆盖历史 |
| approvals | approval_id、task_id、step_id、action_digest、target_digest、data_scope_digest、expires_at、status、consumed_at | 绑定具体动作；一次性消费需事务保护 |
| skills | skill_id、display_name、provider、enabled、trust_state | skill_id 唯一；manifest 不等于授权 |
| skill_versions | skill_id、version、manifest_digest、schema_refs、reviewed_at、status | (skill_id, version) 唯一；版本变更需重新审查 |
| model_provider_refs | provider_id、model_id、non_secret_config_json、privacy_class、enabled | 只存非秘密配置与安全引用 |
| memories | memory_id、kind、content或content_ref、sensitivity、created_at、updated_at、status | 用户可见、可导出、可删除；敏感度明确 |
| memory_sources | source_id、memory_id、source_type、source_ref、captured_at、provenance_json | 记忆与来源分离，支持追溯与删除 |
| artifacts | artifact_id、relative_path、sha256、size_bytes、media_type、created_at、retention_class | 文件路径限定在受控根目录；内容不默认入库 |
| audit_events | audit_id、actor、action、target_ref、policy_decision、approval_ref、result、timestamp、correlation_id | 追加写入；最小化敏感数据 |
| schema_migrations | version、name、checksum、applied_at | 版本单调；每次迁移记录校验摘要 |

### 两类事件不能混为一谈

- task_events 回答“任务发生了什么”，用于状态归约、重启恢复和用户查看任务过程。
- audit_events 回答“谁请求了什么、Core 如何判权、是否审批、执行结果如何”，用于安全审计与追责。

二者可通过 task_id、step_id、correlation_id 关联，但不可为了省表而合并。事件 payload 不应默认复制完整请求正文、文件内容或秘密。

### 记忆与来源必须分离

一条记忆可能来自用户明确告知、任务结果或用户确认的摘要。memory_sources 记录来源、时间和引用，便于用户核对、修正和删除。不得把模型推断未经确认地伪装成用户事实。删除记忆时，应按来源关系检查是否还存在副本；审计只保留满足安全需要的最小事件元数据，并采用脱敏或 tombstone 方式避免复原已删除正文。

### 文件内容与元数据分离

数据库只保存 artifact 元数据和受控相对路径。实际文件放在 JARVIS 管理的工作目录，路径必须规范化并限制在根目录内，防止路径穿越。文件写入采用临时文件、校验、原子替换及必要备份；数据库记录与文件操作之间设计恢复标记，避免出现“数据库说成功但文件未写入”或相反的静默不一致。

## 5. 事务与一致性规则

以下操作必须处于明确事务边界内：

- 创建任务：写 request、task、初始 task_event，全部成功或全部回滚。
- 状态迁移：检查允许的前置状态，递增 task version，追加事件并更新状态投影。
- 审批消费：校验未过期、未消费、绑定摘要一致；原子更新为 consumed 并创建可执行 invocation 记录。并发请求最多一个成功。
- 幂等控制：同一逻辑步骤/尝试的幂等键必须有唯一约束；重复请求返回既有结果或冲突，不重复产生副作用。
- 完成提交：保存结果引用、验证结论、任务事件和审计事件；关键写入失败时不得把任务报告为已完成。
- 取消：先持久化 cancel_requested，再阻止后续步骤启动；已发出的外部操作需核验实际取消结果。

不要在持有数据库事务锁期间执行网络请求、等待模型响应或运行长时间技能。采用“短事务写入意图 → 事务外执行 → 短事务记录结果”的模式。

## 6. 崩溃恢复与未知结果

启动时扫描非终态任务和未完成 invocation：
1. 读取最近持久化状态及事件序号。
2. 将崩溃时处于 running、且无法证明没有副作用的步骤标记为 interrupted/unknown（内部恢复状态可映射到现有状态机）。
3. 对只读、可安全重试步骤，也必须先按幂等策略和预算判断。
4. 对有副作用或结果未知的步骤，先执行只读核验或要求用户介入；禁止自动盲目重放。
5. 写入 task.recovered 等事件，并向用户报告恢复结论。
6. 审批票据过期即失效；重启不能延长有效期或恢复已消费票据。

若数据库损坏、迁移失败或事件序号不一致，Core 进入只读/安全停止状态；不得绕过审计继续执行副作用操作。

## 7. 密钥、隐私与数据库保护

- API Key、OAuth token、密码和短期 capability token 使用 Windows Credential Manager、DPAPI 或经审查的安全存储方案；SQLite 仅保存不透明引用。
- 绝不把秘密写入 Git、日志、错误详情、崩溃转储或模型提示。
- SQLite 默认不提供透明的数据库文件加密。若需要静态加密，必须单独评估维护活跃、许可证、密钥管理和恢复流程；不能把“文件夹权限”误称为数据库加密。
- 本地文件目录设置最小 Windows ACL；工作目录与备份目录分开。
- local_only 请求不得发送给云端模型；provider 路由必须在调用前执行隐私策略检查。
- 日志默认记录 ID、状态、摘要和错误码，不记录完整私人正文。
- 提供用户可理解的记忆查看、编辑、导出和删除流程；删除范围包括数据库记录、索引、受控文件副本及可定位的来源副本。
- 备份中的已删除数据有保留窗口，需在隐私说明中明确备份轮换与彻底清除时限。

## 8. 备份、恢复与迁移

### 备份
- 优先使用 SQLite Online Backup API 或受支持的一致性快照方式。
- 不把运行中的数据库文件简单复制作为唯一备份；WAL 模式下还要正确处理 WAL/快照一致性。
- 备份文件应加密并限制访问；备份密钥与备份文件分开保存。
- 设置保留轮换策略，至少区分近期自动备份与用户主动导出。
- 备份必须包含数据库和必要的 artifact 文件清单/校验值；恢复时核对 SHA-256。
- 定期执行恢复演练，确认备份真的可用，而不是只确认文件存在。

### 迁移
- 每次 schema 变更增加递增 migration，记录版本、checksum 和应用时间。
- 迁移前做一致性检查并创建可恢复备份。
- 迁移在事务支持范围内原子执行；失败时保持旧版本可用。
- 不允许应用启动时静默丢弃未知字段或删除用户数据。
- 为空库升级、旧版本升级、中途失败重试和备份恢复编写自动化测试。

## 9. 删除、保留与审计的平衡

数据按类别设置保留策略：
- 临时会话上下文：短期保留，按用户设置清理。
- 任务与步骤：用户可查看和导出；清理时保留必要的最小审计索引。
- 记忆正文：用户可编辑/删除；来源引用一并检查。
- 审计事件：按安全需要设置期限，尽量不包含正文；删除请求与法定/安全保留边界需在产品设置中透明说明。
- artifacts：按任务和用户指定保留期清理；删除前检查是否被其他任务/记忆引用。

不能承诺从所有备份中即时物理擦除；必须定义备份过期轮换周期，并向用户明确说明。

## 10. P1 最小实现范围

P1 只实现足以验证控制循环的最小集合：
- sessions（可简化）
- requests
- tasks
- task_steps
- task_events
- approvals
- schema_migrations
- audit_events（最小字段）
- artifacts（仅引用与元数据，按需）

memories、复杂 skill marketplace、模型供应商管理界面和多设备同步放到后续阶段；但 schema 不应阻碍扩展。

## 11. 验收测试

1. 创建任务时任一写入失败，不能留下半个任务。
2. 两个并发审批消费请求，最多一个成功。
3. 重复幂等键不会重复执行或重复提交副作用。
4. 任务事件 sequence 唯一且单调；重复事件不能覆盖历史。
5. 在步骤执行前、执行中、执行后模拟进程崩溃，恢复状态符合安全规则。
6. 副作用步骤结果 unknown 时不自动重放。
7. 审计写入失败时副作用调用被拒绝。
8. 外键约束开启，孤儿步骤/审批记录不能写入。
9. 迁移中断后可恢复，且用户数据不丢失。
10. 备份恢复后任务、审批状态和 artifact 哈希一致。
11. 删除记忆后，主数据库和可定位来源不再暴露正文；备份保留行为符合明示期限。
12. 在目标 Windows 电脑测量空闲 RAM、任务峰值 RAM、CPU、数据库锁等待和恢复时间。

## 12. 未决问题

- Python SQLite 驱动与事务 API 的选择。
- WAL、synchronous、busy_timeout 的具体配置和实测。
- 数据库静态加密方案是否必要及其密钥恢复设计。
- Windows Credential Manager 与 DPAPI 的封装方式。
- 任务事件和安全审计的保留期限。
- artifact 文件目录、ACL、原子写入和备份协同方案。
- P1 是否需要独立 sessions 表，或先以轻量会话 ID 实现。

以上均保持提案状态。完成 schema、原型和 Windows 实测后，再更新技术决策记录。

## 9. Skill provenance and trust-root persistence (Migration 006)

Migration `database/006_skill_provenance.sql` adds:

- `skill_trust_roots`: publisher ID, Ed25519 public key, SHA-256 fingerprint, validity interval and trusted/revoked state. Private signing keys are never stored here.
- `skill_trust_root_events`: append-only add/revoke history.
- `skill_provenance_records`: immutable release statement, signature envelope, exact Manifest/artifact digests, signer key reference, verifier identity/version, decision, findings and evidence digest.
- `skill_registry.artifact_digest` and `skill_registry.provenance_id`: optional bindings from a registered skill version to exact package bytes and evidence.

Trust-root identity fields cannot be updated, roots cannot be deleted, event/evidence rows cannot be updated or deleted. Revocation is a controlled status transition with a corresponding event in the same future repository transaction. The migration establishes database constraints, not the authorization boundary: only a future Core-owned trust manager may write these tables.

The V0.1 schema currently supports Ed25519 only. `jarvis_core/provenance.py` validates canonical JSON, Base64 encoding/length, public-key fingerprints and evidence digests. It does not perform signature verification, artifact acquisition, safe archive extraction, or activation. A row in these tables must not be treated as verified merely because its fields validate.

Migration `database/007_trust_root_revocation.sql` additionally makes key revocation irreversible and constrains encoded Ed25519 key/signature lengths. A rotated key is a new trust-root identity; a revoked key is never reactivated.

The maintained `cryptography` dependency is now used by `jarvis_core/provenance.py` to verify Ed25519 signatures over canonical signed-release statements and to check publisher/key identity plus trust-root validity. This verifies a publisher's signed claim, not the downloaded package itself; Core must still hash the exact quarantined artifact and compare its embedded Manifest before any verification decision.
