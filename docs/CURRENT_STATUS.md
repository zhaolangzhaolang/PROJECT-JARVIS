# PROJECT JARVIS — Current Status

Last aligned: 2026-12-22

## Highest-priority direction

**Build JARVIS First, Let JARVIS Grow.** Deliver a useful conversational JARVIS before expanding elaborate internal governance machinery. The complex nested Governance Decision Reconciliation / Lifecycle Audit / History / Comparison evidence chain is **DEFERRED** and is not an MVP prerequisite.

No code in that module is to be deleted until a dependency and safety audit maps imports, runtime callers, tests, schemas/migrations, persisted-data compatibility and its security responsibilities. Core permissions, policy, explicit approvals, fail-closed behavior, task-state integrity, minimal security audit, isolation and rollback must remain intact.

## Current truth

- **Product direction:** private, owner-controlled intelligent agent; text is an initial surface, not the destination. See `docs/PRODUCT_STRATEGY.md`.
- **Engineering phase:** P0 bounded stabilization.
- **Main branch CI:** **FAILED** — latest confirmed run `50775438454` on main commit `74a4f49be64e127c4ff1405a4a3551c1848d0c94`.
- **Immediate priority:** bounded dependency/safety inventory of the deferred complex governance module, then focused main CI stabilization and M1 conversational JARVIS. Do not continue extending the governance PR as the next workstream.
- **Governance PR run:** `50940981958` also failed; it is not evidence that main is healthy.
- **Model provider:** not selected. No paid production call until explicit owner selection and spend-cap approval.
- **Product milestones:** M1–M6 only, defined in `docs/PRODUCT_STRATEGY.md`.
- **Engineering phases:** P0–P9 only, defined in `docs/ROADMAP.md`.
- **Deferred capability:** complex nested governance decision/history/comparison/audit evidence chain; no code deletion before dependency and safety review.

## Main CI evidence

Run `50775438454`: MSIX manifest success; package wheel success; Windows package smoke success; main test job failure; Windows-native job cancelled. This is not a green baseline. The previous full test run recorded 74 errors, including governance evidence size-limit failures. Fetch and inspect the exact failed-job logs for run 50775438454 before changing code.

## Governance PR evidence (not the main baseline)

Run `50940981958`: packaging, Windows package smoke, MSIX and shard plan succeeded; Linux test shards 0 and 3 failed; Windows-native shard 2 failed; remaining shards were cancelled after failures. Observed errors include decision-record/comparison evidence size limits. A Windows stack ended in nested governance verification/canonical JSON hashing and an access violation. This indicates expensive nested verification and a platform failure; it does not prove an infinite loop or one unique root cause.

## P0 scope and stop conditions

P0 is limited to two focused engineering days and three deliverables: diagnose/repair main CI; align authoritative documents; stop adding governance evidence layers. No new Inventory/Comparison/Decision/Bundle phase is in scope.

## Confirmed product gaps

No real model adapter; no production conversational entry point; no durable owner-controlled memory product flow; no verified real read-only skill end-to-end; no voice interface or desktop shell; no production self-upgrade system. Prototypes, contracts, mock skills and design documents are not delivered product capabilities.

## Safety boundary

No real Worker/Shell/IPC/system-level execution, unrestricted network execution, privileged Windows changes or production Core self-modification is authorized.

## Historical implementation archive

The detailed historical notes below are retained for traceability, not as a statement that every item is current, production-ready or validated by the latest CI. The current truth is the summary above.

# PROJECT JARVIS — 当前项目状态

最后更新：2026-12-20
阶段：P0 — Core 安全执行边界
最新完整 CI：run 50524275293 的五个 jobs 全部成功（Linux tests、Windows native、MSIX manifest、Linux wheel/sdist smoke、Windows wheel/sdist smoke）。

## 产品方向
- 自研 JARVIS Core 管理任务、记忆、权限、审批、审计和模型路由；外部模型与工具是可替换能力。
- 模型负责理解和提出计划；Core 独立校验、判权、调度、执行、核验和记录。
- 本地 + 云端混合；当前 16 GB RAM 电脑不常驻大型本地模型。
- 高影响动作逐次确认；模型不得自我授权，技能不得自行扩权。
- 未经明确同意，不在用户 Windows 主机安装、运行或修改系统。

## 已实现
- 协议 Schema：`schemas/protocol-v0.1.schema.json`。
- Migration 001/002：核心数据表、Invocation 与 Execution Outbox。
- `jarvis_core/validation.py`：Request/Plan/Skill/Invocation/Result/Approval 校验。
- `jarvis_core/task_state.py`：状态机、版本冲突、取消和恢复规则。
- `jarvis_core/event_log.py`：TaskEvent/Audit Record 校验。
- `jarvis_core/sqlite_store.py`：
  - 逐条 SQL migration、checksum、连续版本和事务回滚。
  - 任务状态、TaskEvent、强制 Audit 同事务写入。
  - 审批原子消费与精确 audit 绑定。
  - 重启恢复：活动 invocation 转 unknown，不自动重放。
  - Invocation/Outbox 持久化、claim/ACK。
  - Outbox 领取仅允许 task 仍 running 且未请求取消；暂停/取消任务不能领取新动作。
- Migration 003：`database/003_core_registry.sql`，新增 Skill Registry 与 Session Permission Grants。
- `jarvis_core/sqlite_store.py`：新增 Core-owned skill manifest staging、会话权限授予/撤销/读取 API；登记与授权变更必须和审计同事务提交。
- 技能注册 API 只能写入 staged/pending_review，尚无验证/启用接口；会话权限只读取未撤销 grant。
- `docs/CORE_REGISTRY_AND_SESSION_PERMISSIONS.md`：记录注册中心、权限账本和信任验证边界。
- `jarvis_core/secure_file_access.py`：Windows 安全文件后端 Protocol、能力探测与句柄身份 fail-closed 校验；当前不执行文件打开。
- `jarvis_core/windows_native_probe.py`：实验性 CreateFile3 原语探测与只读 no-redirect 打开，仅供 Windows CI 验证；明确不支持 root-relative open，不是完整安全后端。
- `jarvis_core/windows_nt_relative_probe.py`：实验性 NtCreateFile + RootDirectory + OBJ_DONT_REPARSE 单目录组件相对打开探针；包含已打开目录/文件句柄的 FileId/Volume/Reparse 属性查询、硬链接拒绝、单组件只读文件打开和最大 1 MiB 的句柄读取；已验证根目录 symlink、目录 symlink、NTFS Junction、文件 symlink 拒绝；持有根/子目录句柄期间对应对象重命名失败；并发 rename/symlink 替换期间成功读取只返回授权目录标记内容，分享冲突/重解析/名称消失均按 fail-closed 处理。已增加并通过 NTFS-only 卷能力门禁（从已打开句柄查询文件系统名称、卷序列号与 reparse 支持标志）；已验证攻击者预先持有子目录 DELETE 句柄时相对打开返回 sharing violation 并 fail closed，释放后可正常打开；仍未完成 Volume Mount Point/未知 tag 全矩阵和 Core 执行集成，不是完整安全后端。
- `docs/WINDOWS_SECURE_FILE_ACCESS_DESIGN.md`：Windows 句柄锚定、Reparse Point、TOCTOU、卷/文件身份、硬链接与 Windows CI 验收矩阵。
- `jarvis_core/resource_scope.py`：文件系统/URL 资源规范化与 fail-closed scope containment。
  - 支持 workspace URI、POSIX、Windows drive、UNC 和 HTTP(S) URL。
  - 拒绝路径穿越、ADS、设备名、相对路径、URL 凭据、fragment 和编码后的 `..`。
  - Windows 路径按组件比较；Policy 要求目标位于技能声明 scope 内，Session grant 覆盖完整声明 scope。
  - URL query 只保存排序后的 SHA-256 身份摘要，不在审批/审计中保存原始 query 值。
- `jarvis_core/policy.py`：纯函数 Core Policy 评估器。
  - Canonical JSON + SHA-256 参数/数据范围摘要。
  - 精确权限 type/scope 检查，通配符默认拒绝。
  - local_only/private 外传保护。
  - 操作 allowlist/blocklist。
  - L1/L2/L3 风险分类；L2 需审批，L3 默认拒绝，第三方技能默认拒绝。
  - 审批精确绑定 skill/operation/target/parameters/data-scope。
- `tests/`：目前包括 Policy 和 Outbox 状态门禁测试。
- `docs/CORE_POLICY_ENGINE.md`：策略规则和集成边界。

- `jarvis_core/action_snapshot.py`：新增不可变 ActionSnapshot，固定 task/step/session、skill/version、manifest digest、operation、target、参数摘要、数据范围摘要、隐私、风险、可逆性、Policy decision 与创建时间；SHA-256 快照摘要可重算验证；审批绑定必须精确匹配全部字段。
- `tests/test_action_snapshot.py`：新增快照确定性、篡改拒绝、拒绝决策不可快照、审批字段篡改/缺失/多余字段拒绝及时间戳校验。

## 验证状态
- 先前稳定基线：72/72 项通过（run 50500745395）。
- Policy 首版基础测试通过（run 50501056910）。
- 修复 Outbox 查询：只有 task.status=running 且 cancel_requested=0 才能领取；暂停/取消任务不能派发新动作（run 50501156315 成功）。
- 增加审批风险等级防降级校验；审批票据的 risk_level/reversibility 必须与 Core 重新计算结果一致。
- Registry 基础测试 run 50501778058：97/97 项通过。
- 资源规范化初次测试发现 Windows 保留设备名检测缺陷及 URL traversal 测试预期不一致，均已修复。
- 资源规范化 CI run 50502253974：118/118 项测试通过。
- Windows Secure File Access 契约 CI run 50502535460：133/133 项测试通过；包含能力缺失、reparse/network/case-sensitive 根目录、越卷、越根、写入和硬链接拒绝测试。
- Windows 原生探针 CI run 50504009259：Linux `test` 与 Windows `windows-native` 均成功；Windows 共 148 项测试通过，覆盖 CreateFile3 no-redirect、NtCreateFile RootDirectory 相对打开、多级目录句柄、根/文件/目录 symlink 拒绝、硬链接拒绝、句柄 volume/file ID/reparse 属性查询、最大 1 MiB 只读句柄读取、持有根/子目录句柄时重命名被阻止，以及 100 次并发替换尝试期间 25 次读取未越界。
- Windows mount point / 未知 Reparse Tag 的显式拒绝规则已加入 `windows_nt_relative_probe.py`；run 50505672320 的 Windows/Linux job 均成功（155 项测试），但这轮尚未覆盖真实创建 Volume Mount Point 的内核级测试。
- Action Snapshot 首版代码已提交；其新测试 CI 尚待完成。Snapshot 目前是纯函数对象，尚未持久化，也未与 Approval/Invocation 同事务绑定。
- 不会把失败的 CI 隐去；以最新完整测试结果为准。

## 尚未实现 / 不可误认为已完成
- Policy 与资源规范化目前仍是纯函数模块，尚未接入 prepare/claim 的权威执行路径。
- Registry/Session Store 基础持久化已完成；尚无签名 manifest 校验、制品哈希信任链和启用工作流。
- Action Snapshot 纯函数首版已实现；尚未将其与审批、Invocation/Outbox 在数据库事务中绑定。
- 尚无 Capability token 的签发、撤销、单次消费。
- Windows Secure File Access 目前只有设计、接口契约和实验性 CreateFile3 / NtCreateFile 原语；没有完整 native backend。CreateFile3 需要 Windows 11 24H2+（build 26100+）且 API 导出可用，但它不是 root-relative open。NtCreateFile + OBJ_DONT_REPARSE 在 Windows 11 build 26200 + 本地 NTFS 有 Microsoft Q&A 实测证据，但仍需项目自己的 Windows CI 验证，不能外推为通用安全保证。
- `.github/workflows/tests.yml` 新增 `windows-2025` job，对 CreateFile3 普通文件/路径 symlink，以及 NtCreateFile 相对句柄普通子目录/最终 symlink 组件执行 Windows 原生集成测试；不支持时显式 skip，不算通过。
- 模拟/契约测试和 CreateFile3 primitive 测试均不能替代完整 Windows 内核级 TOCTOU / root containment 验证。
- 文件系统检查目前仅为词法身份判断；真实执行器尚未实现基于句柄的 symlink/junction/reparse point 防护及 TOCTOU 安全打开。
- 尚无真实 Dispatcher、技能执行器、沙箱、结果回传、取消/心跳协议或外部核验。
- 没有真实模型适配器、语音入口、桌面壳或手机端。
- 没有在用户 Windows 主机安装或运行代码。

## 安全边界
- 目前 outbox 仅是持久化与领取记录，不会调用真实技能。
- Executor ACK 只代表接收，不代表动作成功。
- 崩溃、超时、断连导致结果不确定时必须标记 unknown，不自动重放。
- SQLite Repository 只由 Core 持有；模型和技能不得直接访问数据库。


- Migration 004：`database/004_action_snapshots.sql` 新增不可变 Action Snapshot 持久化表，并为 approvals 增加 snapshot_id / snapshot_digest 精确绑定字段。
- `SQLiteTaskRepository.persist_action_snapshot`：验证快照摘要、task/step/session 归属后，与审计同事务持久化。
- `create_bound_approval`：从持久化快照生成 pending 审批，绑定 snapshot ID/digest 与参数/数据范围摘要；审计同事务提交。
- `consume_approval`：对绑定快照的审批额外核验快照记录与摘要一致性；旧版未绑定快照票据兼容。

- `SQLiteTaskRepository.decide_approval`：新增明确批准/拒绝/过期处理；决策人、决策结果、精确审批和快照均写入 Audit，同一事务更新审批状态；拒绝/过期审批不可再次决策。
- 消费审批时重新计算快照 JSON 的 SHA-256，并核对审批行的 task/step/skill/operation/target/参数/数据范围字段，阻止数据库记录与快照脱节。

- `consume_approval_and_prepare_invocation`：新增单事务闭环；校验已批准且未过期的 Snapshot 审批、快照完整性、任务/步骤状态、技能身份、输入参数摘要和 deadline；同一事务消费审批、创建 Invocation、写入 pending Outbox，并写入两条 Audit。任何校验/插入/审计失败全部回滚。
- 新增测试覆盖成功原子闭环，以及输入参数与审批快照不一致时审批保持 approved、Invocation/Outbox 均不落库。

- Migration 005：`database/005_execution_capabilities.sql` 新增一次性执行能力表；只存随机 bearer token 的 SHA-256，不存明文 token。
- `issue_execution_capability`：仅对 consumed approval + prepared invocation + pending outbox 签发，绑定 snapshot digest、skill/version、operation、target、参数/数据范围摘要和最早到期时间。
- `consume_execution_capability`：一次性兑换；兑换时重新核对审批状态、快照内容 digest、Capability 全部绑定字段及 Invocation 输入摘要；篡改即拒绝。
- 当前 Capability 签发是审批/Invocation/Outbox 原子事务之后的独立事务；若中间崩溃，Outbox 不会自动派发，仍须 fail closed。尚无 Dispatcher/真实技能执行器。

- 正在合并授权链：`consume_approval_and_prepare_invocation` 增加可选 Capability 签发参数。启用该参数时，审批消费、Invocation、Outbox、Capability hash 记录及三类审计记录在同一个 `BEGIN IMMEDIATE` 事务中提交；明文 bearer token 仅在提交成功后返回一次。新增完整成功与 Capability 审计失败全回滚测试，CI 验证中。

- 新增 capability-gated `claim_next_outbox` 路径：生产默认拒绝无 Capability 的待执行项；持有一次性 bearer token 时，在同一事务内验证 consumed approval、Snapshot digest/字段、Invocation 输入摘要与有效期，消费 Capability、领取 Outbox、推进 Invocation/Step，并写入审计。旧无凭证路径仅可由显式 `allow_legacy_test_only=True` 调用。
- 当前尚未在 claim 事务中重验 Registry verified/enabled Manifest digest 和 Session grants；在完成这项校验前仍不能连接真实技能执行器。

- Capability-gated Outbox claim 已增加 Registry 与 Session Grant 的实时重验：必须找到当前 `verified + enabled` 的精确 skill/version；重新计算 Manifest JSON digest 并与 Action Snapshot 的 manifest_digest 比较；读取 Snapshot 所属 session 的活动 grants，逐项确认 grants 覆盖 Manifest 完整权限 scope，且目标位于声明 scope 内。任一检查失败，Capability 保持 issued、Outbox 保持 pending、Invocation 保持 prepared（事务回滚）。
- CI Run `50507995014` 双平台成功：Linux 180 项通过（15 项 Windows 专项跳过），Windows 180 项通过。
- 当前仍没有可信的 Registry verifier/enable 工作流；Registry 行必须由可信审核流程进入 verified/enabled。当前没有生产技能可因此自动启用，也没有真实 Dispatcher/Worker。

- CI Run `50508150442`：Linux 181 项通过（15 项 Windows 专项跳过），Windows 181 项通过；验证 Manifest 在审批后被篡改时 Dispatcher 拒绝领取，Capability/Outbox 保持未消费状态。

## Skill Provenance foundation
- 新增 `schemas/provenance-v0.1.schema.json`：TrustRoot、SignedReleaseStatement、VerificationRecord；V0.1 固定 Ed25519，不接受算法协商。
- Migration 006：公开信任根、追加式信任根事件、不可变 Provenance Record，以及 Registry 的 artifact digest/provenance ID 绑定字段。
- `jarvis_core/provenance.py`：规范化 JSON、SHA-256、严格 Base64 长度/编码、公钥指纹和证据摘要校验。
- `tests/test_provenance.py`：信任根指纹、证据篡改、签名编码长度等测试。
- CI Run `50510373354`：Linux 188 项通过（15 项 Windows 专项跳过），Windows 188 项通过。
- 当时的限制说明已由下方后续实现更新：Ed25519 验签已实现；但制品隔离接收、证据持久化、来源验证与可信激活仍未完成。

- Ed25519 验签现已通过成熟 `cryptography` 库执行：验证 canonical statement 签名、publisher/key fingerprint 绑定、trust root status 和有效期；无 crypto 依赖时 fail-closed。
- Migration 007 让信任根撤销不可逆，替换密钥必须登记为新 key identity；并限制公钥/签名 Base64 编码长度。
- CI Run `50510727459`：Linux 192 项通过（15 项 Windows 专项跳过），Windows 192 项通过。
- **仍未实现**：隔离区制品接收/哈希/安全解包、Manifest 与制品内容比对、可信来源验证工作流、provenance record 原子写入与审计、用户审核和技能 enable API。当前没有生产技能可启用。

- 新增 `docs/ARTIFACT_QUARANTINE_DESIGN.md`：定义 `.jskill` ZIP + detached signature、严格路径/压缩格式白名单、32 MiB 包/64 MiB 展开总量等初始限制，以及只读检查和 Windows 隔离区要求。

## Read-only Skill Artifact Inspector

- 新增 `jarvis_core/artifact_inspection.py`：对内存中的 .jskill ZIP 包执行只读检查，不解压、不导入、不运行技能代码。
- 检查包大小、条目数、单文件/总展开量、压缩比、路径深度和文件名长度；拒绝加密、data descriptor、ZIP64、多磁盘、非白名单压缩、特殊文件、路径穿越、Windows 保留名称、重复/case-fold/Unicode NFC 冲突、嵌套 ZIP 和异常布局。
- 比较 ZIP local/central header 的 flags、compression、CRC、大小；实际流式读取每个条目，校验展开大小与 CRC。
- Manifest 使用严格 UTF-8、重复 JSON key/NaN/Infinity 拒绝、固定 SkillManifest schema 校验和 canonical SHA-256。
- `verify_and_inspect_skill_archive` 先验证 Ed25519 签名，再校验精确包摘要和 Manifest 摘要，并绑定 skill_id、skill_version、publisher identity。
- 测试 `tests/test_artifact_inspection.py` 覆盖路径穿越、Windows backslash、Unicode collision、symlink、local-header tamper、嵌套包、压缩比、扩展量、Manifest 篡改和签名身份错配。
- CI Run `50511550343`：Linux 212 项通过（15 项 Windows 专项跳过），Windows 212 项通过。
- **仍未实现**：上传接收器、Core-owned 文件隔离区、Windows ACL/安全文件落盘、持久化 provenance record + audit 原子事务、Registry verified/enable 工作流。当前 Inspector 只处理最大 32 MiB 的内存 bytes，不能视为安装或启用功能。

## Core-owned Artifact Provenance Ingestion

- Added `SQLiteTaskRepository.add_skill_trust_root`: schema/fingerprint validation and trust-root row + append-only event + mandatory audit in one transaction.
- Added `get_skill_trust_root`: exact publisher/fingerprint lookup; revoked status remains visible to the verifier.
- Added `ingest_verified_skill_artifact`: bounded in-memory archive inspection and Ed25519 signature verification, then an atomic transaction that re-reads the trust root, re-verifies the signature, creates or validates a staged Registry row, persists immutable provenance evidence, binds the artifact digest/provenance ID, and writes mandatory audit.
- ZIP inspection runs outside the SQLite write lock. Signature is checked again inside `BEGIN IMMEDIATE`, preventing a concurrent trust-root revocation from racing the commit.
- Rejections include trust-root absence/revocation/expiry, digest or identity mismatch, release replay, registry conflict and invalid state.
- Audit failure rolls back the registry/provenance writes. Successful ingestion marks verification as `verified` but lifecycle remains `staged`; no enable API is added and enabled-skill lookup remains empty.
- New tests: `tests/test_artifact_ingestion.py` covers successful atomic persistence, audit rollback, revoked key, byte tampering, replay, and trust-root audit rollback.
- CI Run `50512015659`: Linux 218 passed (15 Windows-only tests skipped); Windows 218 passed.
- **Still not implemented:** filesystem quarantine/ACLs/extraction, owner review UI/API, Registry enable flow, production Windows secure file backend, real dispatcher or worker.

## Immutable Skill Owner Review

- Added migration `008_skill_owner_reviews.sql`: one immutable review decision per exact provenance record, bound to skill ID/version, Manifest digest, artifact digest and provenance evidence digest. Database triggers prohibit review update/delete.
- Added `record_skill_owner_review`: under `BEGIN IMMEDIATE`, it re-reads verified provenance and Registry state, checks every digest and the exact reviewer/evidence audit target, then inserts the review and mandatory audit atomically.
- Added `get_skill_owner_review` for reading the decision.
- Both `approved` and `rejected` are terminal for that exact evidence. A second decision is rejected. A new release/evidence record is required for a new review.
- Review approval does **not** change Registry lifecycle: it remains `staged`. No enable API, worker launch, or execution permission is added.
- Tests cover approval without enable, terminal rejection, duplicate decision rejection, mismatched audit target and audit failure rollback.
- CI Run `50512357134`: Linux 222 tests passed (15 Windows-only tests skipped); Windows 222 tests passed.
- **Important remaining boundary:** `reviewer_id` is supplied by the Core caller. There is not yet a user-facing authenticated owner-review UI/API or an identity/role authorization subsystem. This repository method is not by itself proof that the caller is the owner.

## Core Owner Identity Foundation

- Added migration `009_owner_identity.sql`.
- `core_owner_identities` stores one active Ed25519 owner public key and Core-computed fingerprint. Private keys are never stored in SQLite. Public-key material is immutable; revocation is irreversible; identity rows cannot be deleted.
- `owner_auth_challenges` stores canonical domain-separated challenge JSON, nonce hash, issue/expiry timestamps and one-time consumption outcome. Challenge content is immutable and can only transition from unused to consumed once.
- Added `jarvis_core/owner_identity.py`: strict Base64/key length checks, SHA-256 fingerprint, 32-byte random nonce, timezone-aware challenge with TTL capped at 180 seconds, fixed audience/domain, and Ed25519 signature verification.
- Added tests for valid signatures, cross-challenge replay, wrong fingerprint, malformed keys/signatures, TTL/timezone, one-active-owner constraint, immutable keys, irreversible revocation and one-time challenge consumption.
- CI Run `50512907437`: Linux 230 tests passed (15 Windows-only skips); Windows 230 tests passed.
- **Not yet a complete login system:** no owner enrollment/bootstrap service, Windows Credential Manager/DPAPI private-key adapter, repository challenge issue/redeem transaction, authenticated principal/session, or authorization gate for owner review. Do not expose owner actions yet.
- Full design: `docs/OWNER_IDENTITY_DESIGN.md`.

## Owner authentication repository transactions

- Added atomic `issue_owner_auth_challenge` and `redeem_owner_auth_challenge` methods to `SQLiteTaskRepository`.
- Challenge issue requires an active owner and persists challenge + mandatory audit atomically. Core derives the exact challenge audit target.
- Redemption re-reads challenge and owner identity inside `BEGIN IMMEDIATE`; verifies canonical challenge JSON, audience/domain, nonce hash, identity binding, expiry, active owner status, fingerprint and Ed25519 signature.
- Successful, invalid-signature and expired attempts are each consumed once and audited atomically. Replays fail closed. Audit failure rolls back challenge creation/consumption.
- CI Run `50513288569`: Linux 236 passed (15 Windows-only skips); Windows 236 passed.
- Still not implemented: authenticated principal/session, request authorization middleware, owner role gate on owner-review API, first-run bootstrap/enrollment, Windows Credential Manager/DPAPI private-key storage, recovery/rotation.

## Short-lived owner principal and review authorization gate

- Added `OwnerAuthenticationService` and immutable in-memory `AuthenticatedPrincipal` in `jarvis_core/owner_auth.py`. A principal is created only after successful repository challenge redemption; lifetime is five minutes.
- Added privileged `record_skill_owner_review_as_owner`. It derives reviewer ID from the principal, requires matching user audit identity, checks principal expiry and rechecks current active owner key inside the review transaction.
- Raw review persistence is now a private repository method. Owner key revocation immediately invalidates a principal for review.
- Tests cover successful principal issuance, failed signature, expiry, forged actor and revocation.
- CI Run `50513755078`: Linux 241 passed (15 Windows-only skips); Windows 241 tests passed.
- Not implemented: first-run bootstrap/enrollment, Windows Credential Manager/DPAPI private-key storage, recovery/key rotation, general request middleware, owner-authenticated UI/API. Principal is an in-process Core trust object only; do not expose to untrusted code.

- Additional hardening: challenge redemption rejects attempts before `issued_at`; regression test passed on both platforms in CI Run `50513875349`.

## Owner enrollment and key storage design

- Added `docs/OWNER_ENROLLMENT_AND_KEY_STORAGE_DESIGN.md`: local-only first-run enrollment state machine, named-pipe/loopback boundary, Windows Credential Manager primary storage, DPAPI fallback constraints, failure compensation, recovery/rotation requirements and security tests.
- No enrollment service, desktop setup UI, Windows vault adapter, or recovery workflow exists yet. Existing owner identity still requires an already-enrolled public key.
- Sealed in-memory owner principals against ordinary direct construction; this is not a substitute for process isolation. New CI verification is pending.

## Owner key-vault interface foundation

- Added `jarvis_core/key_vault.py` with a minimal Core-only OS vault protocol and an explicitly non-production in-memory test double.
- CI Run `50514716885`: Linux 245 passed (15 Windows-only skips); Windows 245 passed.
- Windows Credential Manager/DPAPI adapter, local first-run coordinator/UI, and recovery/rotation are not implemented.

## Windows Credential Manager adapter

- Implemented `jarvis_core/windows_credential_vault.py` with native `CredWriteW/CredReadW/CredDeleteW/CredFree` calls through ctypes. It uses current-user Generic Credentials, fingerprint-derived target names, 32-byte Ed25519 private-key blobs, and no plaintext fallback.
- Same-key writes are idempotent; conflicting data, malformed fingerprint/key, missing/corrupt credentials and API failures fail closed.
- Added fake-API contract tests and real Windows-runner current-user write/read/delete integration test.
- CI Run `50515058601`: Linux and Windows jobs succeeded; 251 tests ran on each platform.
- The adapter is not wired into application startup or enrollment. No first-run coordinator/UI, DB-vault compensation, recovery or rotation exists.

## Core-internal owner enrollment foundation

- Added `register_owner_identity` to atomically persist the first owner public key and mandatory audit; existing or revoked owner rows permanently block re-enrollment.
- Added `OwnerEnrollmentCoordinator` to generate the key, store/read back the private key through KeyVault, verify the derived public key/fingerprint, require an injected local confirmation gate, and register only the public key.
- Vault cleanup is attempted on pre-commit failure; cleanup failure is reported explicitly. Audit failure rolls back the owner row.
- CI Run `50515382163`: Linux and Windows jobs succeeded; 258 tests on each platform.
- Still missing: actual trusted desktop confirmation gate, Windows named-pipe IPC, first-run UI, startup integration, credential health/recovery and key rotation. Do not expose the coordinator remotely or to untrusted modules.

## Windows Named Pipe IPC foundation

- Added `jarvis_core/windows_named_pipe.py`: fixed pipe name, explicit current-user + LocalSystem DACL, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, message-mode transport, 64 KiB cap and expected client PID check.
- Strict JSON parser rejects duplicate keys, non-finite numbers, invalid UTF-8 and non-object payloads. Protocol failures disconnect the client.
- Windows-native smoke test validates pipe creation and first-instance exclusion. CI Run `50515989175`: Linux and Windows succeeded; 267 tests per platform.
- Not production-ready: no trusted launcher, process-handle lifetime pinning, logon SID DACL, overlapped I/O/timeouts, request dispatcher, desktop UI or enrollment wiring. No enrollment operation is exposed.
- Detailed design: `docs/WINDOWS_NAMED_PIPE_IPC_DESIGN.md`.

## Windows IPC hardening update

- Named-pipe DACL now grants the current logon-session SID plus LocalSystem, rather than the broad account SID. TokenGroups parsing uses native alignment and strict bounds checks.
- Added Windows native logon SID extraction test and retained native pipe creation/first-instance test.
- CI Run `50516950599`: Linux 268 tests (18 Windows-only skipped), Windows 268 tests; both jobs passed.
- Added `docs/TRUSTED_DESKTOP_LAUNCHER_DESIGN.md`: launcher must only start a signed binary from a protected installation, use CreateProcessW with exact application path/no shell/no inherited handles, retain PROCESS_INFORMATION.hProcess, and never re-adopt a process by PID after losing the handle.
- No trusted launcher, signed package, desktop binary, process supervisor, or UI exists yet. The named-pipe server remains transport primitives only and must not expose owner enrollment.


## Windows packaging architecture decision

- Added docs/WINDOWS_PACKAGING_SIGNING_UPDATE_DESIGN.md. Preferred first production target: per-user MSIX packaged Win32 desktop app, full-trust/medium-integrity, no Windows service and no elevated Core.
- Proposed package contains Jarvis.Core.exe and Jarvis.Desktop.exe. Packaged startup task starts Core only when user enables it; Core owns secrets/database/policy and launches UI as a supervised child.
- Immutable binaries remain in the protected package install location. Mutable state uses a dedicated per-user LocalAppData\JARVIS directory; owner private key remains in Windows Credential Manager.
- Defined dev vs CI vs release signing, package integrity verification, SBOM/digests, publisher pinning, update and migration gates. No release signing credential or certificate is selected or purchased.
- This is design only: no MSIX manifest, desktop binary, package build, signature or installer exists.


## 2026-12-20 — MSIX manifest prototype

- Added `packaging/msix/AppxManifest.xml` with placeholder package/publisher identity, Core and Desktop application declarations, and a Core startup task disabled by default.
- The prototype requests no optional capabilities. Referenced executables/assets are intentionally absent; no package can be installed from this skeleton.
- Added `scripts/validate_msix_manifest.py` to fail closed on unexpected identity, application declarations, startup-task state, and capability additions.
- Added a Windows CI job to run structural validation and confirm the Windows SDK MakeAppx tool is available.
- Added packaging README documenting non-installing status and signing boundaries.
- CI run `50518777051`: Linux `test`, Windows `windows-native`, and Windows `msix-manifest` jobs all passed. This is structural validation only; no MSIX package was built or schema-validated.
- Added `jarvis_core/runtime.py` and `jarvis_core/__main__.py`: `python -m jarvis_core --version` and explicit-path, read-only `health --database PATH`. Health checks reject missing paths and symlinks, enforce SQLite query-only mode, run quick_check, and compare the complete migration history against trusted repository SQL.
- Added `tests/test_runtime.py` for no-side-effect version/missing-path behavior, read-only health checks, migration drift, missing schema, symlink rejection, and stable exit codes. The new runtime changes are committed but their CI run is pending.
- No database initializer, skill dispatch, network listener, named-pipe server, startup task, installer, certificate, or Windows-device change was created.

 
## 2026-12-20 — Runtime health and explicit database initialization

- Runtime health-check correction was validated by CI run `50519208876`: Linux tests, Windows-native suite, and MSIX structural gate all completed successfully.
- Added explicit `init --database PATH`. It requires an existing parent directory, uses exclusive file creation, refuses existing files/symlinks, applies only version-controlled migrations through the existing migration runner, and attempts identity-checked cleanup if initialization fails.
- Added tests for successful init + subsequent read-only health, overwrite refusal, missing parent, failed-migration cleanup, and CLI argument requirements.
- The new initialization commits are awaiting their own CI run; do not treat the earlier run as validation of these commits.
- Initialization does not enroll an owner, store keys, enable skills, start IPC, launch Desktop, or create startup tasks.


## 2026-12-20 — Core lifecycle state model

- CI run `50519519293` completed successfully: Linux isolated tests, Windows-native suite, and MSIX structural gate all passed for the explicit database initializer regression correction.
- Added `jarvis_core/lifecycle.py`: a side-effect-free in-memory lifecycle state machine covering stopped, starting, ready, degraded, stopping, and failed states; required readiness checks; invalid transition rejection; recovery from failed checks; and controlled restart after failure.
- Added `tests/test_lifecycle.py` covering transitions, readiness gating, degraded recovery, defensive snapshots, and restart behavior.
- Lifecycle model is not wired to database startup, owner enrollment, skills, IPC, model calls, desktop launch, background services, or machine startup.
- Lifecycle code/test commits have their own CI runs pending; no claim of validation for those commits until the latest run is fully green.


## Lifecycle CI confirmation

- CI run `50519660007` completed successfully for the lifecycle implementation commit: Linux tests, Windows-native tests, and MSIX structural validation all passed. The subsequent lifecycle test commit also passed its Linux test job in run `50519671995`.
- The latest full three-job run for the lifecycle module is `50519660007`; lifecycle tests are included in the later successful test commit as well.


## 2026-12-20 — Operational event serialization foundation

- Added `jarvis_core/operational_log.py` with a pure JSON event builder/serializer: bounded envelope, severity, event/component identifiers, correlation ID, timezone-aware timestamp, strict detail-field allowlist and 2048-byte serialized cap.
- Sensitive/free-form fields (including password/token/credential/private-key-like names, prompt/body/content/path) are rejected; detail values are constrained identifiers or bounded duration integers.
- Added eight tests for JSON round-trip, privacy-field rejection, free-form/oversized values, invalid identifiers/severity/time, duration bounds, mutation revalidation and absence of an output sink.
- This module creates no handler, file, network sink or worker. It is operational telemetry, not immutable security audit. CI runs `50519915415` and `50519919384` both completed successfully across Linux isolated tests, Windows-native tests, and the MSIX structural gate.


## 2026-12-20 — Core supervisor foundation

- Added `jarvis_core/supervisor.py`: fixed trusted readiness-check composition over `CoreLifecycle`; every check must return exactly `True`, exceptions and other values fail closed, and all checks are still evaluated for diagnostics.
- Startup events use the bounded operational event serializer and correlation ID. Exception messages and tracebacks are not recorded. Invalid correlation metadata is rejected before lifecycle mutation.
- Added explicit in-memory `stop()` transition and ten supervisor tests for ready/degraded outcomes, sanitized exceptions, invalid results/metadata, restart and snapshot behavior.
- Supervisor does not discover or execute untrusted callbacks and starts no external services. The corrected test commit is `57874c16c660396d062105d7c7e0fbadb6094c08`; its CI run is `50520154027` and was still running when this status was written. An earlier test revision failed due to an event-index assertion and was corrected; do not treat that earlier run as green.


- Follow-up CI review found a supervisor implementation defect: the lifecycle snapshot method was referenced without calling it. Corrected in commit `7feb838b320ce39455ee019029fd410dd125d7ff`; CI run `50520233103` is the authoritative validation run and was still in progress at this update. Earlier supervisor CI runs failed and are not counted as successful.


- The snapshot-call correction passed its initial runtime path but CI then exposed one remaining test assertion still pointing at the startup event instead of the check event. Corrected in test commit `44e3cca525c9d5df4cd58d7dd03dd43778bfce7d`; latest validation run `50520294269` is queued/in progress. Supervisor is not yet CI-green.


## 2026-12-20 — Readiness adapters implemented; CI validation pending

- Added `jarvis_core/readiness.py` with explicit-path, read-only database readiness and detached local policy-snapshot validation.
- Database readiness delegates only to `check_database`; it does not initialize, create, discover, or mutate a database. Policy readiness uses a closed field allowlist and rejects malformed values and allow/block conflicts; it performs no filesystem or network access.
- Added tests for healthy and missing databases, database byte/mtime preservation, explicit-path binding, policy snapshot detachment, malformed configuration and absence of filesystem side effects.
- Code commit: `b66cfc33af6ce0ab6d0c99501d83477fc8aeaf90`; test commit: `4963f7ebf6d15e43ecacacad1e4a19caefd9c13b`. CI run lookup for the test commit has not yet returned a run; do not count this phase as CI-green until the workflow is located and all jobs pass.


## 2026-12-20 — Explicit read-only diagnostics CLI implemented

- Confirmed readiness-adapter CI run `50520652185`: Linux isolated tests, Windows-native tests and MSIX structural gate all succeeded.
- Added a bounded explicit policy-file loader: no-follow open where supported, regular-file requirement, 64 KiB limit, strict UTF-8 JSON, duplicate-key rejection, finite JSON validation and closed policy schema.
- Added `jarvis-core diagnose --database PATH --policy PATH`. It composes the two Core-owned readiness adapters through the supervisor, outputs lifecycle state and sanitized events, and uses exit codes 0 (ready), 4 (degraded), 3 (invalid/unavailable inputs).
- The command is explicit and read-only. It starts no services, creates no database, discovers no default paths, and activates no skills/plugins/models/IPC/desktop/workers.
- Added tests for policy file size, duplicate keys, symlinks, healthy diagnostics, degraded missing-database behavior, explicit arguments, invalid policy and database byte/mtime preservation.
- Diagnostic implementation/test CI is pending: latest test commit `accfdde395eae0dfd76d58cb9e0067dbb2f9a58b`, run `50520847810`. Earlier implementation commits have independent runs; only the final code+tests run should be treated as authoritative.


- Follow-up CI exposed a Windows-only policy symlink rejection gap: Windows reparse metadata was not detected by the first implementation. The loader now rejects Path.is_symlink(), symbolic-link mode, reparse attributes and nonzero reparse tags, and verifies file identity before/after opening. Corrected code commit: 0a026a87da5e4ff8fdff45f2f13718fed961536d.
- Authoritative diagnostics validation run 50520961278 (head commit 0a026a87da5e4ff8fdff45f2f13718fed961536d) completed successfully: Linux isolated tests, Windows-native tests and MSIX structural gate all passed.
- Explicit read-only diagnostics CLI phase is now CI-green. Note: the MSIX job validates the prototype manifest and MakeAppx availability only; it is not a package build or installation test.


## 2026-12-20 — Versioned diagnostic report schema implemented

- Added jarvis_core/diagnostic_report.py with schema version 1, exact fields, UTC timestamp, correlation binding, stable status/reason codes, boolean check map and bounded validated operational events.
- Serializer enforces event/report correlation consistency, readiness/check consistency, read-only and no-services-started invariants, exact schema fields and a 16 KiB output cap.
- Updated diagnose CLI to emit the versioned report rather than an ad hoc JSON object. Output remains stdout-only.
- Added tests for deterministic serialization, ready/degraded reports, invalid snapshots, unsupported schema, unknown fields, mismatched correlation, inconsistent check/status claims, service-activation tampering and event-count limits.
- Current implementation/test commits: 8161fb5, d0aaf37, 7a5f908 and d86fcd3. CI run association for the final report test commit is being located; do not mark this report-schema phase green yet.


- Final report-schema validation run 50521155991 completed successfully: Linux isolated tests, Windows-native tests and MSIX structural gate all passed. The versioned diagnostic report phase is CI-green.


## 2026-12-20 — Package-resource migration lookup

- Added all nine trusted SQL migrations under `jarvis_core/migrations/`; runtime discovery now uses `importlib.resources.files("jarvis_core")` rather than assuming the repository-root `database/` directory exists after installation.
- Kept the root `database/` copies for repository tooling and test fixtures. Added a regression test that compares the ordered migration metadata/checksums from packaged resources against the source-tree copy.
- Added setuptools `pyproject.toml` metadata, explicit runtime dependencies, a `jarvis-core` console entry point, and package-data inclusion for SQL migrations.
- Added a wheel-content validator and a dedicated CI job to build a wheel and prove that all nine packaged SQL files are present and byte-identical to the source-tree copies.
- The wheel/Windows/Linux validation is pending; do not treat this phase as complete until the latest workflow run is inspected and green.


## 2026-12-20 — Installed-wheel smoke test and complete runtime resources

- The first installed-wheel smoke test exposed a genuine packaging omission: the runtime imports protocol and provenance schemas from the top-level schemas/ directory. Merely packaging SQL migrations was insufficient.
- Added package copies of both canonical JSON schemas under jarvis_core/schemas/; validation.py, provenance.py and artifact_inspection.py now load these through importlib.resources.
- Expanded package-data and wheel integrity validation to cover all nine SQL migrations and both JSON schemas, comparing each packaged resource byte-for-byte with their canonical source-tree copies.
- Added an isolated installed-wheel smoke test. It runs outside the checkout with Python isolated mode, imports runtime and schema consumers, explicitly initializes a temporary SQLite database, then checks it read-only.
- CI run 50522019855: Linux tests, Windows-native tests, MSIX structural gate, wheel build, resource parity, isolated install and installed-wheel runtime smoke test all passed.
- Package metadata now identifies the development version as 0.1.0.dev0, matching the runtime's 0.1.0-dev display version.


## Python wheel 与 Windows 安装验证（2026-12-20）
- CI run `50522159656` 的 Linux tests、Windows-native tests、MSIX manifest structural gate、Linux wheel build/resource parity/isolated install/runtime smoke，以及 Windows wheel build/isolated install/runtime smoke 五个 jobs 全部 completed/success。
- Windows 安装 smoke 在 checkout 外以 isolated target 安装 wheel，并执行 runtime/schema imports、显式 SQLite 初始化与只读 health 验证。
- 这只证明纯 Python wheel 在 Linux/Windows CI 环境可安装和运行；不代表 MSIX 已构建、签名或安装，也未触碰用户电脑。
- 新增 sdist 资源完整性校验脚本，并把 sdist 构建与验证加入 Linux package CI；该新 gate 尚待 CI 验证。

- 进一步加入 sdist 重建验证：从已验证的 sdist 解包到临时目录，重新构建 wheel，验证其 9 个 migration + 2 个 schema 资源与 canonical source 一致，再安装到隔离 target 并运行完整 runtime smoke。该新 CI step 尚待验证。


## 完整分发链验证（CI run 50522530683）
- 最新该 run 的五个 jobs 全部 completed/success：Linux tests、Windows-native tests、MSIX manifest structural gate、Linux package/sdist rebuild smoke、Windows installed-wheel smoke。
- Linux package job 已成功从 sdist 重建 wheel，验证 9 个 SQL migrations + 2 个 JSON schemas 与 canonical source 字节一致，并隔离安装、执行 runtime/database smoke。
- 下一步将同一 sdist 重建与安装 smoke 扩展到 Windows CI；对应代码提交 `76661f9ecbe451ffdf41f25a0d49dc90e4e38cc8` 的验证尚待完成。


## 2026-12-20 — Linux + Windows sdist 重建验证完成
- CI run `50522770914` 的五个 jobs 全部 completed/success：Linux tests、Linux package-wheel、Windows-native、MSIX manifest structural gate、Windows package smoke。
- Linux 与 Windows package job 均成功构建 sdist + wheel，从 sdist 解包重建 wheel，逐字节核对 9 个 SQL migrations 与 2 个 JSON schemas，隔离安装重建 wheel，并在 checkout 外运行 runtime/database smoke。
- Windows 原生完整测试套件也成功；MSIX job 仍仅代表 manifest 结构与 MakeAppx 可用性检查，不代表实际 MSIX 构建/签名/安装。
- 纯 Python wheel/sdist 跨平台分发验证阶段完成；没有在用户设备安装或运行程序。


## Windows 进程句柄监督原语（CI 验证中）
- 新增 `jarvis_core/windows_process_monitor.py`：只接管调用方转移的真实进程 HANDLE，不接收 PID、不调用 OpenProcess、不创建进程、不接受可执行路径。
- 使用注入式 Win32 API seam；有限等待（最多 60 秒）、仅在 WAIT_OBJECT_0 后读取退出码、拒绝 STILL_ACTIVE 矛盾状态，并提供幂等 close 与上下文管理。
- API 错误采用 fail-closed 状态并尽力清理；CloseHandle 失败时保留所有权状态，允许显式重试。当前尚无生产 launcher 或真实进程创建路径。
- 新增 `tests/test_windows_process_monitor.py` 覆盖句柄/超时校验、退出、API 失败、清理和关闭语义。实现与测试提交：`3ef0d120177d726d7682981c20583a965ef3baec`、`ccf660216d1b4918719b09d12f2aeb13e7867733`；CI 待验证。


## Windows process-handle monitor — CI verified
- CI run `50523306227` completed with all five jobs successful: Linux isolated tests, Linux sdist/wheel rebuild and installed runtime smoke, Windows-native full suite, Windows sdist/wheel rebuild and installed runtime smoke, and MSIX manifest structural gate.
- The process-monitor fake-adapter contract tests are included in the passing Linux and Windows suites. This validates the abstraction and its tested ownership/error semantics, not a real child-process integration or a production launcher.
- The MSIX job remains structural validation plus MakeAppx availability; no package build, signature, installation, or user-device changes occurred.


## Win32 adapter binding tests (CI pending)
- Added an injectable Kernel32 function-table seam to `_WindowsProcessApi`; production construction still loads `Kernel32.dll` only on Windows.
- Added fake-kernel tests for ctypes signatures, HANDLE/timeout marshaling, exit-code output pointer handling, and `CloseHandle` dispatch. These tests exercise the adapter binding contract without loading Kernel32 or creating a process.
- Code/test commits: `c07d1beed40d0217c85f77b26e8a7ea8ae6589b1`, `8361c235e9255105c36804c9895646e575335abb`. CI run `50523548481` is queued; validation is pending.


## Win32 adapter binding tests — CI passed; error-path tests pending
- CI run `50523548481` completed with all five jobs successful: Linux tests, Linux sdist/wheel rebuild and installed runtime smoke, Windows-native full suite, Windows sdist/wheel rebuild and installed runtime smoke, and MSIX manifest structural gate.
- The fake-Kernel32 binding test passed on Linux and Windows, validating ctypes signatures and wait/exit-code/close marshaling without launching a process.
- Added follow-up tests for `WAIT_FAILED`, `GetExitCodeProcess` failure, and `CloseHandle` failure, including last-error propagation. These are in commits `9c303f9` and `e196e04`; their CI validation is pending.


## Process-handle ownership boundary — concurrency CI passed; cleanup retry test queued
- CI run `50524152038` completed successfully across all five jobs. The added concurrent wait/close test passed: close cannot release a HANDLE while a blocking wait owns the monitor lock.
- Added a further test in commit `419483c06d6e9d967c0b57b71c176c07c46b24e4`: when wait fails and best-effort CloseHandle also fails, the monitor retains HANDLE ownership; a later explicit close retry releases it exactly once.
- CI run `50524275293` (run 663) is queued for this latest cleanup-retry test; do not treat it as validated until all jobs complete.
- No process creation, PID reopening, arbitrary executable launch, IPC activation, or user-device changes are introduced.


## Process-handle cleanup retry CI passed; avoid implicit CloseHandle retry
- CI run `50524275293` completed successfully across all five jobs. The new wait-failure + cleanup-close-failure test passed, verifying the HANDLE remains owned for an explicit retry.
- Review identified a subtle edge: if the final CloseHandle itself fails after a signaled wait, the generic wait error handler could call CloseHandle a second time immediately. The implementation now handles wait/exit-query failures separately from CloseHandle failure; a failed final close is reported as `PROCESS_HANDLE_CLOSE_FAILED` without an implicit second close attempt, and ownership remains recorded for an explicit retry.
- Added test commit `8d77ab5d96d79eb79577b6d10cf87cf2de729a7d` to verify this behavior. CI for this change is pending.



## Process monitor exit/handle state refinement — CI queued
- Added regression coverage for exit-code query failure combined with cleanup-close failure, including retained ownership and explicit retry; also verifies that wait is rejected while the monitor is in a failed ownership state.
- Added coverage for repeated CloseHandle failure after process exit. The implementation now preserves the distinct `exited_handle_owned` state across explicit close retries instead of collapsing a confirmed-exited process into generic `failed`.
- Relevant commits: `46b25a1b78be916a5f241b20e265734f587647de`, `1a77fbe994037b8e97a1cf8444703f4e22ea876b`, `67b6672d30149f82051ac5a07ee9a0873a03506e`.
- CI run `50524990372` (run 676) is queued. The preceding runs `50524507588`, `50524520368`, `50524789810`, and `50524797906` failed before any job steps were exposed; no logs were available, so those runs do not establish a code/test failure or success.
- No process creation, arbitrary executable launch, IPC server, enrollment, desktop startup, or user-device modification has been introduced.



## Process monitor cached exit result — CI pending
- Further review found that when the OS had signaled process exit and the exit code was read successfully, but CloseHandle failed, a later explicit close could release the HANDLE while leaving the successful wait result unavailable to callers.
- The monitor now retains the observed exit code separately from HANDLE ownership. After explicit cleanup succeeds, a subsequent `wait()` returns the cached EXITED result without another Win32 wait/query call. While the HANDLE is still retained after close failure, repeated wait remains rejected.
- Implementation commit: `325607ff7f61d13d462e4ce6d84d8e967f2b48f8`; regression test commit: `7f718ffc58d1747713695ec4ce979ad847ecc24f`.
- No workflow run was returned yet for the latest test commit; validation remains pending.



## Explicit HANDLE ownership reporting — CI pending
- Added a read-only `handle_owned` property so callers can distinguish resource ownership from lifecycle/error state. This matters because `failed` can mean either cleanup succeeded (no HANDLE retained) or cleanup failed (HANDLE still retained for explicit retry).
- Added assertions across normal close, timeout, signaled exit, exit-close failure, wait/exit-query cleanup failure, explicit retry and context-manager cleanup. The context-manager normal-exit test verifies deterministic HANDLE release.
- Commits: `50e8631b3409a4a065c3bec14251a1ff952a3f5f`, `e2376f023892fc7ff49933cada04ca52bda41518`, `657427648acc1e5c7a167752b6f3e1d26052079b`.
- No workflow run has been returned for the latest test commit. Validation is pending; run `50524990372` remains a pre-step failure with null steps and unavailable logs.


## Latest CI retry — still failing before job steps
- Commit `657427648acc1e5c7a167752b6f3e1d26052079b` triggered run `50525407239` (run 687). All five jobs initially completed as failure with `steps: null` and no downloadable logs.
- A failed-job rerun was requested successfully. The rerun again showed immediate failures for `msix-manifest`, `windows-native`, and `windows-package-smoke`; `package-wheel` and `test` remained queued at the latest poll. No job exposed execution steps.
- This remains an Actions execution/initialization blocker; it is not evidence of a test assertion failure. The code changes remain unvalidated.


## Ownership-transfer and context-manager exception semantics — CI pending
- Fixed a constructor ownership ambiguity: the native API adapter and synchronization lock are now initialized before the monitor records the supplied HANDLE as owned. If default adapter initialization fails, construction does not take ownership and does not attempt to close the caller's HANDLE.
- Context-manager cleanup now preserves a body exception as the primary exception when CloseHandle also fails, while chaining the cleanup error as its explicit cause. The HANDLE remains recorded as owned for a later explicit retry.
- Added regression tests for adapter-construction failure, body-exception/cleanup-failure chaining, and retained ownership in the failed state.
- Commits: 5aeea4fab7a0fb0169724f3cc13ce92924038760, b4e7c8f7fea73e9c47b5e170e5d55abd7c571860.
- Latest known run 50525506522 again initially failed all five jobs before steps/logs. A failed-job rerun was accepted; all five jobs were queued at the latest poll. Validation is pending.

- Follow-up poll: all five rerun jobs completed as failure with null steps. Fetching the test job log returned HTTP 404 BlobNotFound. The rerun therefore still provides no application-level diagnostic evidence.


## Process monitor transition audit — additional regression coverage
- Completed the state/ownership transition review. Timeout preserves the owned/waitable handle; successful signal + exit-code query releases it and caches EXITED; final close failure retains the confirmed-exited handle for explicit retry; wait/query failures enter failed and retain ownership only when cleanup fails; explicit close moves retained failed handles to closed. A closed or failed monitor cannot wait again.
- Added tests for explicit close after timeout (without falsely marking the process exited) and repeated explicit close failures in the unexited failed state, including successful third-attempt cleanup.
- Test commit: 41622949fa954b05855b636e793bc7c7a51795b0. Workflow lookup for push and pull_request returned no run; validation remains pending. The previously known run 50525506522 ended with all five jobs failing before steps, and logs returned 404 BlobNotFound.
- No production process creation, launcher, IPC server, owner enrollment, desktop startup, or skill/model execution was enabled.

- Latest docs-triggered Actions run 50525948268 (run 705) also completed all five jobs as failure with null steps/logs. The workflow itself is confirmed active and its push/pull_request/workflow_dispatch triggers are present; fetching the test-job log again returned 404 BlobNotFound. This narrows the issue to Actions run/job provisioning or log availability, but does not identify a root cause.


## Wait-failure cleanup diagnostics refinement — CI pending
- A final error-path review found that automatic CloseHandle failure during wait/exit-query error cleanup was silently swallowed. The monitor correctly retained HANDLE ownership, but the primary API error did not reveal that explicit cleanup retry was still required.
- The primary wait/query exception remains the causal exception. When best-effort cleanup also fails, a stable, non-sensitive exception note now records `PROCESS_HANDLE_CLOSE_FAILED` and that HANDLE ownership remains retained for explicit retry.
- Added a regression test that verifies the primary API failure remains the cause, cleanup failure is visible through the stable note, state remains failed/owned, and a later explicit close releases the HANDLE.
- Code commit: `e6729b7623e2c17fd8c6eb387bbfc77231e0246a`; test commit: `86932fad75fa002af3aea11a5b1fcdcd2f00fc50`.
- CI run `50526133703` was still initializing at the latest poll: three jobs had failed with null steps/logs and two remained queued. No test execution or pass is claimed. Prior runs repeatedly show the same pre-step failure pattern and log download 404 `BlobNotFound`.

- Final poll of run `50526133703`: all five jobs reached `completed/failure`; every job still had `steps: null` and `logs_url: null`. This confirms the run did not expose application-level test execution evidence.


## Constructor ownership-transfer boundary hardening
- A deeper ownership audit identified a narrow partial-initialization edge case: the constructor assigned `_handle` before assigning all remaining state fields. Although ordinary assignments are not expected to fail, an exceptional late initialization failure could make a partially constructed object appear to own the caller's HANDLE.
- Reordered initialization so all dependencies, lock and state/result fields are established first; assigning `_handle` is now the final initialization operation. Ownership transfers only after the object is otherwise fully initialized.
- Added a regression test that injects a simulated failure while initializing the result field and verifies `_handle` has not yet been assigned and no close was attempted; the caller therefore retains ownership.
- Code commit: `6a1654091d038a82ee0c49a51a737fb2d0d2703e`; test commit: `11c23c05c53adeb57b8e418b396a3ae6ddc823de`.
- Runs `50526291745` and `50526302252` continue showing the same pre-step Actions failure pattern (jobs fail with null steps/log URLs); the second run was still partially queued at the latest poll. No tests are claimed to have executed.

- Final poll of run `50526302252`: all five jobs completed as failure, each with `steps: null` and `logs_url: null`; no test step was exposed.


## Public repository and CI recovery — 2026-12-20
- Repository visibility was changed to Public. Standard GitHub-hosted runners are now provisioned for the Ubuntu and Windows jobs; this is directly confirmed by Actions run #968 reaching actual runner steps after the earlier billing-gated pre-step failures.
- Run #968 is diagnostic, not green: the MSIX manifest job passed. The other jobs executed and exposed code/test maintenance issues, including missing pytest in the CI test dependency list and stale packaging/migration expectations (the project now ships 11 migrations). Additional failures remain under investigation; no full-suite pass is claimed.
- CI corrections committed: install pytest in both OS test jobs; update the installed-wheel smoke check to expect 11 migrations; update SQLite migration tests to account for migration 011 and use a true version gap.
- Run #971 is currently executing against these corrections. Its result must be checked before claiming CI recovery is complete.
- Public-repository safety note: .gitignore now excludes common local secrets, keys, databases, logs, backups, and generated state for future commits. This does not remove already-tracked files or sanitize historical commits. The earlier keyword scan was limited and is not a complete history or Actions-log secret audit.


## First fully provisioned CI run after public visibility — Run #971
- GitHub-hosted Ubuntu and Windows runners now provision jobs and execute workflow steps; the earlier billing/pre-step block is no longer the observed failure mode.
- package-wheel passed, including sdist rebuild, packaged migration/schema verification, isolated wheel installation and installed-wheel smoke test. msix-manifest passed. windows-package-smoke completed its substantive build/rebuild/install/smoke steps successfully; cleanup was still finishing at the time of inspection.
- Both test jobs executed 486 tests and reported 6 failures plus 2 errors. The remaining diagnostics are concentrated in TaskCoordinator rollback/priority event validation, module lifecycle degraded-vs-failed state, and process-session/handle teardown test behavior. These are being investigated as code/test issues, not hidden by weakening assertions.
- No full CI pass is claimed. Keep real process/worker activation disabled until lifecycle and ownership failures are resolved and verified.


## 2026-12-20 — CI baseline restored; next architecture boundary
- Latest verified GitHub Actions run #984 (run ID `50572553078`), for commit `a4ea630126fbd08a6da1b50bddf3baf4b85ef384`, completed successfully: all five jobs passed.
- Linux full suite: 486 passed. Windows full suite: 486 passed. Wheel packaging, Windows package rebuild/install smoke, and MSIX manifest validation also passed.
- Follow-up fixes covered durable scheduler claim rollback/resource release, schema-valid priority audit identifiers, module dependency failure states, and supervisor wait-timeout test semantics.
- This supersedes earlier CI notes describing Runs #971/#965 as the latest state; those are historical diagnostics only.
- Architecture review confirms there is currently no model provider adapter/router or unified tool catalog in `jarvis_core/`. Added `docs/MODEL_PROVIDER_ROUTING_DESIGN.md` as the proposed V0.1 trust and routing contract.
- Next work: implement pure metadata validation and deterministic provider selection, then a fake adapter/response validator. No credentials, network calls, real provider SDKs, or model-driven tool execution are part of this step.
- Real Worker/process/IPC activation remains disabled. The provider layer must not own permissions, approvals, capability tokens, SQLite, or dispatch.


## Model Provider Routing V0.1 — pure selection layer added (CI pending)
- Added `jarvis_core/provider_routing.py`: immutable provider metadata, typed endpoint/data-classification enums, strict model/capability/modality validation, opaque credential-reference identifiers, and deterministic Core-owned provider selection.
- Routing filters disabled providers, unsupported model/modality/capabilities, and egress-ineligible endpoint classes. Private data is limited to local/test endpoints; local-only data is limited to local endpoints. Preference order, numeric priority, and provider ID provide deterministic tie-breaking.
- Added `tests/test_provider_routing.py` for preference/priority ordering, disabled providers, egress restrictions, capability filtering, duplicate identities, secret-like credential values, and immutability.
- This is a pure selection primitive only: no provider SDK, HTTP/network I/O, secret retrieval, retry/fallback execution, streaming, or Runtime integration. It cannot call tools or grant permissions.
- Commits: `19dfb7d007d253f5dc9c06a100e8bf432da145f5`, `c52e578b5c2d01d45f46314c12ea40a2989b53bc`, `b72bb55b2474c32737945d2b86709bfedd21c6f0`.
- No Actions run was returned for the latest code commit at the time of this update; test status is pending and no pass is claimed.


## Fake Provider and Response Validation V0.1 — implementation added; CI pending
- Added `jarvis_core/provider_inference.py`: immutable inference request/response records, a provider adapter Protocol, deterministic `FakeProviderAdapter`, and Core-side response validation.
- Validation checks request/provider/model correlation, timezone-aware timestamps, start/completion ordering, completion and delivery deadlines, supported finish reasons, and UTF-8 output byte limits (maximum request limit 1 MiB).
- Fake adapter returns only a supplied fixture; it performs no I/O, network access, credential lookup, tool invocation, or execution.
- Converted `tests/test_provider_routing.py` from pytest-style functions to `unittest.TestCase`, because the repository Actions workflow runs `python -m unittest discover`; this ensures the routing tests are actually discovered by CI.
- Added `tests/test_provider_inference.py` using unittest discovery. Added rejection of secret-like credential reference values in provider metadata.
- Commits: `482d6751d5d79afc3331d730e3f31c70b034b578`, `a13a9ea9f9962869a85ce8749b651127c3b58cd0`, `11eb6a0cb13d35c5dc15dfd64fae778854838793`, `e3388b156b0077b7bf898548afce6eb93efe6e9e`.
- No Actions run was returned for the latest test commit at inspection time; CI is pending. No test pass is claimed.
- Important: this is a protocol/fixture milestone only. Real provider adapters, credentials, HTTP, Runtime integration, streaming, and model-proposed tool execution remain disabled.


## Provider Routing + Fake Inference CI verified — 2026-12-20
- GitHub Actions Run #998 (`50573122646`), head `9cc9c1da5b2d3cac41ac468e72f10ea3d639c178`, completed successfully. All five jobs passed: `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, and `msix-manifest`.
- This run includes the provider routing and fake inference code/tests already on main. It establishes CI success for those changes; it does not establish real provider connectivity or runtime execution.
- Added `jarvis_core/provider_registry.py`: thread-safe in-memory registry, duplicate protection, deterministic immutable snapshots, versioned replace/enable/disable, explicit remove/get behavior.
- Added `tests/test_provider_registry.py` and `docs/PROVIDER_REGISTRY_DESIGN.md`.
- Registry is metadata-only and process-local. It performs no persistence, credential lookup, network calls, health probes, provider invocation, or tool execution.
- Provider Registry V0.1 has been committed, but its own test run is pending. Do not claim its tests pass until a new Actions run completes successfully.


## Provider Registry V0.1 — CI verified; 2026-12-20
- Registry implementation: `jarvis_core/provider_registry.py`; tests: `tests/test_provider_registry.py`; contract: `docs/PROVIDER_REGISTRY_DESIGN.md`.
- Registry is thread-safe, in-memory and metadata-only. It supports duplicate-safe registration, versioned replacement and enable/disable, explicit removal/lookups, deterministic immutable snapshots, and monotonic registry revisions.
- GitHub Actions Run #1000 (`50573247294`) completed successfully for the registry test commit; Run #999, #1001, #1002 and #1003 also completed successfully for the associated code/docs commits. No failed jobs reported in these runs.
- This validates the registry changes through repository CI; it does not provide persistence, credentials, network access or provider execution.

## Core Inference Request Builder V0.1 — implementation added; CI pending
- Added `jarvis_core/inference_request_builder.py`, `tests/test_inference_request_builder.py`, and `docs/INFERENCE_REQUEST_BUILDER_DESIGN.md`.
- Builder selects against one immutable Provider Registry snapshot and creates a bounded typed envelope carrying the route decision, registry revision, schema identifier, data classification and untrusted message records.
- It enforces timezone-aware future deadlines, output budget via the existing inference request contract, bounded UTF-8 input bytes, message count/type, a closed set of untrusted message sources, and schema identifier syntax.
- User input, assistant history and retrieved context are all marked untrusted. Caller-supplied system/developer roles are not accepted.
- No adapter invocation, network, credential lookup, retry/fallback, tool execution, capability issuance or approval changes are performed.
- Latest builder hardening commit: `04439969fc86dd18d1299e515f7d522b2a2840df`. Its Actions result is pending; no pass is claimed yet.


## Core Inference Request Builder V0.1 — CI verified; 2026-12-20
- Builder and tests: `jarvis_core/inference_request_builder.py`, `tests/test_inference_request_builder.py`; design: `docs/INFERENCE_REQUEST_BUILDER_DESIGN.md`.
- GitHub Actions Runs #1004–#1009 completed successfully for builder code, tests, validation hardening, and documentation commits.
- Builder uses a single immutable registry snapshot, deterministic egress-aware routing, future timezone-aware deadline, bounded input/output, schema ID syntax, and closed-set untrusted message sources.
- Additional hardening enforces source type and bounded message-count parameter types.

## Structured Response Validator V0.1 — implementation added; CI pending
- Added `jarvis_core/structured_response_validator.py`, `tests/test_structured_response_validator.py`, and `docs/STRUCTURED_RESPONSE_VALIDATOR_DESIGN.md`.
- Validates response correlation/deadline/output bound through the existing inference validator, exact schema ID, complete finish reason, JSON object root, duplicate-key rejection, required/declared field types, additional-field policy and bounded nesting.
- Rejects authority-shaped fields (tool calls, capabilities, approvals, permissions, execution directives) at any nesting level. Non-standard JSON constants are rejected.
- Returned JSON data is recursively frozen (read-only mappings and tuples), not merely top-level immutable.
- No tools are executed and no capabilities/approvals are issued. The response remains untrusted data even after schema validation.
- Validator implementation and test commits are in Actions runs #1010–#1015; some were queued/running at the time of this update. No CI pass is claimed yet.


## 2026-12-20 — Structured validator CI diagnosis and fake pipeline
- Runs #1015–#1018 exposed a Python SyntaxError in the strict JSON parser: escaped newline characters had been committed literally. This was a source syntax issue, not a failed validation assertion.
- Corrected the parser call in commit `b34a74f8b838bba15a5d105ea97d46492a691bfc`; CI for that correction is pending.
- Added an offline end-to-end test `tests/test_fake_inference_pipeline.py` and design note `docs/FAKE_INFERENCE_PIPELINE_DESIGN.md`: registry → bounded request builder → FakeProviderAdapter → structured response validator.
- The pipeline test verifies valid fake output and rejection of model-supplied tool-call authority fields. The adapter receives only an InferenceRequest.
- Hardened builder message-count parameter validation order and bounds.
- Runs #1019–#1022 are pending/in progress at this update; do not claim the validator or full fake pipeline is CI-green until these runs complete successfully.


## 2026-12-20：Provider Inference 与 Orchestrator 阶段

- Provider Registry、Inference Request Builder、Structured Response Validator 和 Fake Inference Pipeline 已加入。
- GitHub Actions run 50573646065（run #1023）在修复结构化响应解析文件中的转义换行语法错误后，五个 jobs 全部成功：Linux tests、Windows native、package wheel、Windows package smoke、MSIX manifest。该 run 验证了修复后的分支状态；此前 #1015–#1022 的失败是修复前提交，不代表修复后仍失败。
- 新增 `jarvis_core/inference_orchestrator.py`：Core 单次同步编排，执行 provider 路由、构造有界请求、只解析并调用被选中的 adapter 一次、严格验证响应。
- 新增 `tests/test_inference_orchestrator.py` 与 `docs/INFERENCE_ORCHESTRATOR_DESIGN.md`。
- Orchestrator 不做重试/回退、不加载凭据、不联网、不持久化、不调用工具、不签发权限；Adapter 异常文本被替换为稳定错误码，避免敏感内容泄露。
- Orchestrator 相关最新提交：`0c8d0b95e501e0602e26190c5d18b94722ff46d9`；该提交及之后的 Actions 验证尚待完成，不能视为 CI 已通过。


## Core Runtime Inference Integration V0.1 — 2026-12-20

- Orchestrator CI validation completed: run #1029, commit `0c8d0b95e501e0602e26190c5d18b94722ff46d9`, all five jobs successful. Runtime integration work therefore proceeds from a green orchestrator baseline.
- `CoreRuntimeComposition` now owns an in-memory `ProviderRegistry`. Provider metadata registration is allowed only while Core is STOPPED; callers receive immutable registry snapshots rather than the mutable registry object.
- Added `run_inference(...)`, gated on Core READY. It delegates to the Core orchestrator, using call-scoped adapter injection and returning only validated structured results.
- Added runtime composition tests for READY gating, successful FakeProviderAdapter round trip, registration lifecycle, and unregistered-provider rejection without adapter invocation.
- This remains offline/fake-only: no real SDK/HTTP, credential resolution, persistent provider config, retries/fallback, tool execution, or model-generated authority.
- Runtime integration commit: `b5ff39a0632068e39fb555e11c7a0ae7e71f068f`; tests commit: `ade119d700cc4d43409c2cedca3b6d842b01f5dc`. CI for these commits and the documentation update is pending; do not treat as passed until the latest Actions matrix completes.


## 2026-12-20 — Inference Audit V0.1 (CI verification pending)

- Added `jarvis_core/inference_audit.py`: immutable, strictly bounded metadata events and a thread-safe append-only in-memory ledger.
- Runtime now reserves audit capacity before inference; a full ledger refuses the attempt before adapter invocation. Success and failure outcomes are recorded through the Core boundary.
- Events contain only safe identifiers, registry revision, data classification, Core timestamp, bounded byte counts and stable outcome codes. Prompt text, raw model output, credentials, capability/approval data, tool proposals and exception text are excluded.
- Added ledger unit tests and runtime success/failure audit assertions. Added `docs/INFERENCE_AUDIT_DESIGN.md`.
- This is in-memory metadata audit only, not a durable compliance log; no database migration or external sink was added.
- GitHub Actions must complete the full Linux/Windows/package matrix before this milestone is marked verified. No local test execution is claimed.


## 2026-12-20 — Inference Audit V0.1 verified; Provider Health V0.1 submitted

- Inference Audit correction commit `df0e5027bfcc46b9e7583a4edcb65d37349be084` passed GitHub Actions run #1044: all five jobs succeeded (Linux tests, Windows native, package wheel, Windows package smoke, MSIX manifest).
- Earlier audit commits #1038–#1043 included intermediate failures while implementation/tests were being assembled; the final corrected commit #1044 is green.
- Added `jarvis_core/provider_health.py`: immutable health observations, explicit freshness evaluation, bounded failure counts and outcome codes, stale-observation rejection, thread-safe sorted snapshots and monotonic revisions.
- Added `tests/test_provider_health.py` and `docs/PROVIDER_HEALTH_DESIGN.md`.
- Provider Health V0.1 is an in-memory metadata primitive only. No active probes, provider calls, persistence, background task, routing side effects or automatic fallback are implemented.
- Provider Health Actions verification is pending at this documentation update; do not claim it green until the full matrix completes.


## Provider Configuration Persistence V0.1 — implementation submitted; CI pending
- GitHub Actions runs #1045–#1049 all completed successfully; Provider Health V0.1 is now verified across the full five-job matrix.
- Added Migration 012 for a global provider snapshot revision and normalized provider metadata rows.
- Added `SQLiteProviderConfigStore`: atomic whole-snapshot replacement, expected-revision compare-and-swap, strict JSON field validation, reconstruction through `ModelProvider`, and fail-closed corruption checks.
- Persisted fields are provider ID, endpoint class, model IDs, capabilities, modalities, enabled state, priority and per-provider config revision.
- Deliberately excluded credential references as well as all credential values; loaded providers have `credential_ref=None`.
- Added dedicated tests for round-trip, omission of credential references, stale revision conflict, duplicate IDs, invalid input and transaction rollback.
- This is a storage primitive only: Runtime startup hydration, STOPPED-only registry synchronization and audit binding are not yet integrated. No secret resolution, network, provider invocation, automatic fallback or tool execution.
- Provider configuration Actions validation is pending; inspect all runs and fix any genuine failures before claiming completion.


## Provider Configuration Persistence — CI diagnosis and corrections
- Initial runs #1050–#1060 were not green. The failures exposed a migration-test fixture that incorrectly expected migration 013 to be a gap after Migration 012 was added, plus migration-count expectations in the installed-wheel smoke check; those packaging expectations have been updated to 12.
- Corrected the migration gap test to skip version 13 and reject version 14.
- Fixed a real provider-store integrity-check defect: loaded provider IDs are now compared against each corresponding provider row (rather than the singleton revision row).
- Added explicit tests proving provider ID and per-provider revision binding corruption fail closed.
- Latest corrective commits: `2b034773b1ff246f29b8364359d95ebb5aa5b8ba`, `1d60f17b2e9671f41cce27d505132352d1c05b25`, `fc9bd986bc126acecee19079a14ab72bf0ec4e13`. Their Actions results must be inspected; no green CI claim yet.


## 2026-12-20 — Provider Configuration Runtime integration (CI pending)
- Added explicit SQLite store binding to Core Runtime before first start.
- Startup hydration is part of readiness; storage errors/corruption prevent READY.
- Added STOPPED-only compare-and-swap snapshot replacement and atomic registry publication.
- Durable mode disables legacy in-memory-only provider registration to prevent persistence bypass.
- Added bounded metadata-only in-memory configuration audit. Credential references remain excluded from persistence and audit.
- Registry now supports atomic complete-snapshot replacement.
- Runtime integration tests added. Check Actions runs for commits `0b70cb0`, `3559dfa`, and `82424db`; do not claim full verification until all five CI jobs pass.

- CI caught an integration-boundary issue: the store's write result initially returned the caller's in-memory credential handle even though the database omitted it. Corrected in `9d8d2d6`: the write result now mirrors the persisted representation and clears `credential_ref` before Runtime publishes it. The corrective Actions run is pending; prior runtime test failure is not being hidden.


## 2026-12-20 — Provider configuration CI verified; credential boundary V0.1 added
- Provider configuration Runtime integration passed all five Actions jobs on run #1072; documentation commit run #1073 also passed all five jobs.
- CI had caught credential_ref leaking back through the provider store write return value; fixed by returning the persisted representation with credential_ref=None. Final verified code includes this correction.
- Added `jarvis_core/credential_boundary.py` and focused tests: scoped, one-shot, <=15-minute provider-inference permits; provider/revision/request binding; expiry, replay and capacity fail-closed behavior.
- The broker issues/consumes authorization metadata only. It does not resolve, store, return or transmit secrets. New credential-boundary CI is pending.

- Credential permit ledger hardening: removed unbounded replay-history storage; consumed permits are deleted, replay is rejected as unknown, and expired outstanding permits are reclaimed on next issuance. Regression coverage added; latest Actions verification pending.


## 2026-12-20 — Credential provisioning reference gate V0.1 (CI pending)
- Added `jarvis_core/credential_provisioning.py`: process-local binding registry for opaque provider credential handles, gated by an injected trusted confirmation verifier.
- A verifier must return exactly `True`; denial or verifier failure fails closed. Rebinding requires a new confirmation; revoke advances revision; registry capacity is bounded.
- The module accepts reference IDs only, not secret values. It has no UI, OS keychain, DPAPI, persistence, secret retrieval, network, or Runtime/orchestrator integration.
- Added `tests/test_credential_provisioning.py` for confirmation, denial, verifier failure, secret-like input, disabled provider, rebind, revoke and capacity.
- Credential provisioning CI is pending; prior credential-boundary code runs #1080–#1082 passed all five jobs. Documentation-only updates #1083/#1084 were still running at last check.


## 2026-12-20 — One-time provisioning confirmation and Windows storage threat model
- Hardened the trusted confirmation contract from reusable verify to atomic `consume_confirmation`; the external trusted authority must bind and consume the confirmation ID for the exact provider/reference pair. Model and adapter code are not valid authorities.
- Added regression coverage for confirmation replay rejection.
- Added `docs/WINDOWS_PROVIDER_SECRET_STORAGE_THREAT_MODEL.md`: compares Windows Credential Manager and DPAPI CurrentUser, documents same-user malware limits, profile/password-reset recovery risks, ACL/path concerns, memory/logging controls and required implementation gates.
- No real secrets, Windows credential APIs, persistence or resolver integration have been implemented. CI for the new hardening commits is pending.


## 2026-12-20 — Credential provisioning CI verified; Windows storage decision documented
- Credential provisioning hardening runs #1092–#1095 completed successfully across all five Actions jobs (Linux tests, Windows native, package wheel, Windows package smoke and MSIX manifest). Run #1091 was an intermediate failure caused by the test fake still using the old reusable-verification method; the implementation/test contract was corrected to atomic one-time `consume_confirmation` and later full-matrix runs are green.
- Added `docs/WINDOWS_PROVIDER_SECRET_STORAGE_DECISION.md`: selects Windows Credential Manager generic credentials as the proposed first backend, with current-user/logon-context scope, 2,048-byte application limit, explicit same-user malware limitation, rotation/revocation rules and implementation gates.
- Added `docs/WINDOWS_CREDENTIAL_MANAGER_ADAPTER_CONTRACT.md`: defines the Windows-only native adapter interface, identity checks, buffer ownership, stable error codes and native CI acceptance tests.
- These are design documents only. No Windows Credential Manager/DPAPI calls, secret storage, secret resolver, credential UI or real provider network invocation exists. The next implementation is a fake-injected adapter contract and Windows-only native tests; real secret onboarding remains blocked pending review.


## 2026-12-20 — Credential Manager contract prototype submitted (CI pending)
- Added `jarvis_core/windows_credential_manager.py`: a Windows-platform-guarded, injected-native-API contract wrapper with user SID/logon-session pinning, identity checks at each operation boundary, strict provider target names, a 2,048-byte cap, mutable-buffer handling and stable redacted failures.
- Added `tests/test_windows_credential_manager.py` with a fake native API. These tests validate Core-side contract behavior only; no native Windows API was called and no real secret was stored.
- Write operations wipe the adapter-owned temporary copy. Read operations return a bounded mutable buffer to the future Core resolver and wipe malformed buffers.
- The actual CredWriteW/CredReadW/CredDeleteW adapter, trusted confirmation UI, Core-only resolver and real provider calls remain unimplemented. GitHub Actions verification is pending.


## Windows Credential Manager native boundary — 2026-12-20
- Added `jarvis_core/windows_credential_manager_native.py`: lazy Windows-only Advapi32 implementation using generic CredWriteW/CredReadW/CredDeleteW and CredFree.
- Credentials use CRED_PERSIST_SESSION; no machine-wide persistence or fallback store.
- Identity derives from process-token user SID plus AuthenticationId (logon-session LUID), rechecked immediately before each native operation.
- Native read allocations are freed in finally; wrapper wipes its adapter-owned write copy and malformed read buffers. Python cannot guarantee erasure of every transient copy.
- Added Windows-only integration tests with unique CI fixture targets; Linux remains contract/fake-only.
- No provider credential resolver, Core integration, real API key, or model network call exists yet.
- Validation at documentation update: prior contract suite run 50576855160 (#1108) passed all five jobs. Native implementation runs #1109–#1112 were queued/in progress; do not treat them as passed until all jobs complete.


## 2026-12-20 — Windows Credential Manager Native Adapter V0.1 verified

- Latest head Actions run #1126 (`50596580559`, commit `6330171717804f8a3e19fd0a03870e4411e113f7`) completed successfully: all five jobs passed — `windows-native`, `windows-package-smoke`, `package-wheel`, `test`, and `msix-manifest`.
- The Windows-native integration tests now pass after correcting the TokenStatistics information-class constant/structure name collision in ctypes. The wrapper also preserves the generic error contract for non-native adapter exceptions.
- Run #1125 was an intermediate failure; it is superseded by the successful final-head run #1126 and is retained as history.
- The native adapter uses current-user/logon-session scoped Windows Credential Manager generic credentials with session persistence and bounded values. This is CI verification on GitHub-hosted Windows, not a claim of testing on the user's PC.
- Still absent: Core credential resolver, permit consumption integration, secret onboarding UI, rotation workflow, real provider API keys, external model/network calls, and Runtime integration. No real provider request has been made.


## Core Credential Resolver V0.1 — implementation submitted; CI pending

- Added `jarvis_core/credential_resolver.py`: Core-side resolver checks exact provider ID, opaque credential reference, provider configuration revision, request ID, current binding and binding revision before consuming the one-shot permit and reading from the Windows Credential Manager adapter.
- Extended `CredentialAccessPermit` and its receipt with a binding revision. Existing broker callers remain source-compatible with revision 0; the resolver requires a real matching binding revision.
- Added a short-lived `CredentialLease` with context-manager cleanup and best-effort zeroing of its mutable bytearray. The exposed view is read-only; Python cannot guarantee erasure or prevent retained views.
- The resolver rechecks binding state after native read and wipes the result if a concurrent revoke/rebind is detected.
- Added focused resolver tests and `docs/CORE_CREDENTIAL_RESOLVER_DESIGN.md`.
- Implementation commits: `1e69cc5` (resolver), `f55d15c` (tests), `f18e221` (design), `1f32d26` (permit binding revision). Actions runs #1129–#1132 were queued/in progress at the time of this update; no CI pass is claimed yet.
- No secret onboarding UI, persistent bindings, rotation workflow, Runtime activation, provider SDK/HTTP/network calls or real model requests have been added.


## Core Credential Resolver V0.1 — CI verified

- Final documentation/head commit `b5d1a2670d3f8c72c792dcb22ea74e0a216523d0` passed GitHub Actions run #1134 (`50596800758`): all five jobs successful — `windows-native`, `windows-package-smoke`, `package-wheel`, `test`, and `msix-manifest`.
- The final-head test suite passed, including the new resolver tests. Intermediate runs #1130/#1131 failed because they checked out earlier commits before the broker's `binding_revision` extension landed; the later final-head run #1134 includes the complete change set and passed.
- Resolver checks exact current binding/reference/revision, provider configuration revision and request ID; consumes the one-shot permit before native read; rechecks binding after read and wipes the secret buffer if a concurrent binding change is detected.
- `CredentialLease` provides context-manager cleanup and best-effort zeroing. This reduces secret lifetime but is not a memory-isolation guarantee; Python cannot prevent retained views or guarantee erasure of every copy.
- No actual provider API secret onboarding, external model request, network transport, Runtime activation or model-adapter credential exposure has been enabled.


## 2026-12-20 — Credential Access Audit V0.1 verified

- Credential Access Audit V0.1 的最终修正提交 `3757f5370756bdee7f28b32787a023ebbc529d5d` 已通过 GitHub Actions run `50596960491` 的五个 jobs：`test`、`windows-native`、`package-wheel`、`windows-package-smoke`、`msix-manifest`。
- 审计账本为有界、追加式、进程内、只含元数据；记录 request/provider/config revision/binding revision/read/timestamp/allowlisted outcome，不记录 credential reference、permit ID、secret bytes、prompt、模型输出或异常文本。
- 容量耗尽时拒绝新增记录；secret-shaped identifiers 被拒绝。
- **集成限制仍在：**目前仅有 `ensure_capacity()` + `append()`，尚不是并发安全的原子容量预留；尚未接入 Credential Resolver，也没有 Runtime/持久化集成。不得把当前审计模块描述成已覆盖真实凭据读取。
- Resolver 的 revoke/rebind 与 lease 生命周期仍有并发边界：读取后复核可检测读取期间的变更，但不能宣称撤销与 lease 返回完全原子；后续必须由 Core-owned invocation seam 限定 lease 生命周期并明确锁顺序。


## 2026-12-20 — Atomic Credential Audit + Resolver integration CI verified

- [x] Audit ledger V0.2 增加并发安全的原子容量预留：`reserve()`、单次 `commit()`、`release()`；预留计入容量，禁止并发超额占用。
- [x] 增加并发预留、跨账本、重复消费、非法提交和容量耗尽测试。
- [x] `CoreCredentialResolver` 增加可选 Core-owned audit ledger 接入：读取前预留审计容量；先校验绑定和一次性 permit，再读取 Windows Credential Manager；读取后复核绑定；提交成功/失败的固定审计 outcome。
- [x] 审计容量耗尽时在 native read 前 fail closed；成功审计提交失败时 wipe secret buffer 并拒绝返回 lease。
- [x] 最新完整 head `78e19c361a4b5ada381bf960a3feb6f0292baecf` 通过 Actions run #1148 (`50597321266`) 五个 jobs：`test`、`windows-native`、`package-wheel`、`windows-package-smoke`、`msix-manifest` 全部成功。
- [x] 原子 reservation 本身的测试/实现由 run #1144 (`50597177301`) 五个 jobs 全部成功验证；最终 resolver 集成 head 则由 #1148 验证。
- **限制：**Resolver 的 audit 参数目前可选；没有注入 ledger 的调用仍然是未审计路径。后续任何 Core 生产调用必须强制提供 ledger，或由 Core-owned invocation facade 固定注入。当前未接入 Runtime。
- **限制：**Resolver 仍返回短期 `CredentialLease`，尚未限制调用方把 lease 长期保留；读取后 binding recheck 不能保证 revoke 与 lease 使用完全原子。下一阶段必须设计 Core-owned invocation seam 和锁顺序。
- **未启用：**真实 provider SDK/HTTP、外网、真实模型请求、API onboarding、Runtime activation、Worker/IPC、自动 fallback。


## 2026-12-20 — Core-Owned Credential Invocation Seam V0.1 verified

- Implemented `jarvis_core/credential_invocation.py` as a Core-owned synchronous facade. It requires the credential broker, binding registry, native store adapter and metadata-only audit ledger; audit is mandatory on this path.
- The facade reserves audit capacity before secret-store access, holds the binding-registry guard across permit consumption, native read, binding revalidation, audit commit, trusted synchronous operation and lease cleanup. It never returns a lease or borrowed secret view.
- Binding-registry guarded operations reject same-thread reentrant bind/revoke attempts, preserving the revoke/invoke linearization boundary.
- Callback results are restricted to safe immutable primitive values and recursively nested tuple/frozenset values with a depth bound; awaitables and generators are rejected. This reduces accidental escape but is not a sandbox: a trusted callback could still encode/copy secret material, so only internal Core-owned callables are permitted.
- Tests cover revoke-first, invoke-first, rebind during native read, callback exception cleanup, audit capacity/commit failures, permit scope, retained-view zeroization, async/generator rejection and repeated concurrent invoke/revoke deadlock checks.
- Final head `da6c89c74738d144e03f38c4f07b05f45058f907` passed all five GitHub Actions jobs in run #1163 (`50597943485`): `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, `msix-manifest`.
- Limitations: binding guard uses a registry-wide process-local lock, so concurrent invocations across providers are serialized. Python buffer wiping remains best-effort, not guaranteed memory erasure. Legacy `CoreCredentialResolver.resolve()` still returns a lease for compatibility and must not be used by production invocation paths; production should use this mandatory-audit facade.
- Not enabled: Runtime integration, provider SDK/HTTP/network, real model requests, onboarding UI, rotation workflow, automatic fallback, Worker/process/IPC. No real provider request was made.


## 2026-12-20 — Credentialed Fake Inference Bridge V0.1 verified

- Added `jarvis_core/credentialed_fake_inference.py`: an explicitly offline/test-only bridge that invokes the mandatory-audit `CoreCredentialInvoker` and permits only the exact built-in `FakeProviderAdapter` class.
- The bridge checks provider enablement, opaque credential reference, request/provider/model correlation and adapter type before consuming the permit or reading the native store.
- The secret view remains inside the trusted Core callback and is never passed to the adapter. The fake adapter receives only the bounded `InferenceRequest`; its response is converted to immutable fields and validated by Core before return.
- Added tests for successful audited invocation, custom/real adapter rejection before native read, request/provider mismatch, invalid response correlation and wrong-scope permit rejection.
- Final head `4b5b1046a93b7405dbc3c74ee8ca405e8847579e` passed all five GitHub Actions jobs in run #1170 (`50598214913`): `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, `msix-manifest`.
- **Scope limitation:** this is a fake-only proof of the credential lifetime boundary, not a usable provider transport. It accepts a bare `InferenceRequest` and does not yet bind the call to a Core-built `CoreInferenceEnvelope`/data-classification decision. It must not be used as a production invocation API. The next stage must consume a Core-owned envelope and re-check the selected provider/config revision and egress classification.
- **Not enabled:** Runtime integration, provider SDK/HTTP/network, external model calls, API onboarding, automatic fallback, Worker/process/IPC. No real model request was made.


## 2026-12-20 — CoreInferenceEnvelope + Registry pinning verified

- The fake-only inference bridge now accepts a Core-built `CoreInferenceEnvelope` rather than a bare `InferenceRequest`.
- Before credential access, the bridge checks provider/model/config-revision correlation, current registry revision and exact current provider record, plus data-classification egress policy.
- `ProviderRegistry.guard()` pins one immutable registry snapshot for the entire fake inference operation, preventing provider configuration changes between validation and response validation.
- Added regression coverage for stale registry snapshots, provider mismatch, cloud egress denial, and registry-update blocking during an in-flight guarded operation.
- Final head `626db2b8085e636ae440ebd26e170a62f46e52` passed GitHub Actions run #1182 (`50598740552`): all five jobs succeeded — `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, and `msix-manifest`.
- Security limitation identified for the next stage: the envelope is a frozen dataclass but can still be forged/replaced; `data_classification` currently originates from caller-supplied `ModelRouteRequest`. Registry pinning does not authenticate envelope provenance and cannot prevent a caller from downgrading PRIVATE to PUBLIC. The bridge remains test-only and is not a production-safe inference API.
- No real provider transport, SDK, HTTP/network, API onboarding, Runtime integration, automatic fallback, Worker or IPC was enabled.


## Inference envelope provenance design recorded

- Added `docs/INFERENCE_ENVELOPE_PROVENANCE_DESIGN.md` after identifying that frozen dataclasses and registry revision checks do not authenticate envelope contents or caller-supplied classification.
- The design separates two requirements: (1) Core-derived classification from trusted intake provenance with conservative PRIVATE defaults, and (2) process-local HMAC authenticity covering every security-relevant envelope field.
- The bridge must verify authenticity before audit reservation, permit consumption or native secret access, while pinning the registry snapshot for the entire call.
- HMAC does not make caller-selected classification trustworthy; the design explicitly requires an independently Core-owned classification source. Python module privacy is not treated as an in-process sandbox.
- Implementation and tests are not yet complete. Fake-only bridge remains disconnected from Runtime and all real provider/network execution remains disabled.


## 2026-12-20 — Core inference envelope authenticity V0.1 verified

- Added process-local `InferenceEnvelopeAuthority`: random 256-bit key, HMAC-SHA-256, canonical JSON, constant-time tag comparison. The tag binds request identity/provider/model/deadline/output bound, route/provider config revision, schema ID, data classification, exact message sources/content, input byte count and ProviderRegistry revision.
- `build_inference_envelope` now requires the Core authority and signs only after constructing the bounded envelope. The authoritative classification is conservative: user input, assistant history and retrieved context are PRIVATE by default; a caller's PUBLIC/INTERNAL choice cannot lower that classification. Explicit LOCAL_ONLY is retained as a stricter classification.
- The Core runtime owns the authority. The orchestrator verifies the issued envelope before adapter invocation; structured response validation and the credentialed fake bridge also require the same authority and reject altered or foreign-authority envelopes.
- Tamper tests cover classification downgrade, message content, route/config revision, altered request fields, and a different authority. The credentialed bridge tests assert rejection before audit reservation, native secret read or adapter invocation.
- Runtime inference audit records the classification derived by the Core envelope, not the caller's requested value.
- Final head `e53c7dc57f4a604650f634982777e8c1b736844b` passed all five GitHub Actions jobs in run #1209 (`50599424297`): `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, and `msix-manifest`.
- Scope limits: the HMAC key is ephemeral and process-local; envelopes are not persisted. Python underscore methods/module boundaries are not a sandbox against arbitrary malicious code already executing inside Core. Classification currently defaults all accepted prompt sources to PRIVATE; no public-source provenance path exists yet. The bridge remains fake-only; no real provider transport, SDK, HTTP/network or external model request was enabled.


## 2026-12-20 — Full envelope tamper matrix verified

- Expanded the authentication matrix to mutate request ID, deadline, output limit, route provider/model/config revision, schema ID, classification, message source/content, input byte count and registry revision. Each mutation fails HMAC verification.
- The credentialed fake bridge additionally proves these altered envelopes are rejected before audit reservation, native credential read or adapter invocation.
- Explicitly tested that caller labels PUBLIC and INTERNAL cannot downgrade user/history/retrieved inputs from PRIVATE; LOCAL_ONLY remains an allowed stricter elevation.
- Final head `14e825c2d08839f82ce65706bd21f241e9790754` passed all five GitHub Actions jobs in run #1215 (`50599582591`): `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, and `msix-manifest`.


## Private inference egress approval — design recorded

- Added `docs/PRIVATE_INFERENCE_EGRESS_APPROVAL_DESIGN.md` to solve the cloud-routing constraint without weakening classification.
- The chosen direction is a separate authenticated owner approval for one exact PRIVATE payload and one exact provider/model/config/registry revision. PRIVATE remains PRIVATE; LOCAL_ONLY is never eligible for cloud, and approval does not authorize model-proposed tools.
- The design requires a complete byte-accurate preview, one-shot consumption, expiry/revocation, atomic dispatch intent + audit, no fallback, and metadata-only audit.
- This is documentation only. No cloud SDK, HTTP/network call, provider credential onboarding or real model request has been implemented.


## 2026-12-20 — Owner principal key-revision binding (CI pending)

- `AuthenticatedPrincipal` now carries the enrolled Ed25519 public-key fingerprint as an opaque identity revision. This is suitable for the current single-key, immutable identity model; no key rotation is supported.
- Successful challenge redemption returns the fingerprint from the same database row whose public key was used to verify the signature.
- Privileged owner review now rechecks active status and exact fingerprint inside its `BEGIN IMMEDIATE` transaction immediately before accepting the owner decision. Revocation or key-revision mismatch fails closed.
- Removed the earlier pre-transaction-only authorization check; the decisive check is performed under the write transaction to avoid a revocation race.
- Added a regression test that issues a principal, revokes the owner, and verifies the still-unexpired principal is rejected immediately.
- GitHub Actions run #1225 (`50599986979`) is queued at the time of this update. Do not treat this change as verified until the latest-head run completes successfully.


## Owner principal revocation hardening — initial boundary

- [x] Authenticated principals now carry the exact enrolled public-key fingerprint explicitly, in addition to the identity revision binding.
- [x] Add `OwnerAuthenticationService.require_current_owner()`: each privileged caller can re-read the live owner row and fail closed on missing, revoked, mismatched, or unavailable identity state.
- [x] Extend the regression test to issue a principal, validate it while active, revoke the owner row, and prove the same principal is rejected immediately.
- [ ] Close the check/use race for each privileged mutation by repeating the live identity check inside the same `BEGIN IMMEDIATE` transaction that commits the approval/dispatch/audit effect. The service-level live check alone is not atomic.
- [ ] Run the complete five-job GitHub Actions matrix on the final code head before treating this gate as verified.


## Owner principal live revocation + transaction boundary — CI verified

- [x] Bind `AuthenticatedPrincipal` to the exact enrolled public-key fingerprint returned by successful challenge redemption.
- [x] Make live repository-backed owner status/fingerprint validation mandatory; callers cannot pass an asserted revision.
- [x] The privileged owner-review repository operation performs `BEGIN IMMEDIATE` before live principal validation, then writes the immutable review and audit in the same transaction. A concurrent revocation writer cannot pass the SQLite write lock between validation and commit.
- [x] Remove pre-transaction-only authorization as the decisive check; owner status is checked under the protected write transaction.
- [x] Fix regression fixtures and direct authorization tests to use repository-backed validation.
- [x] GitHub Actions run #1238 (`50600206839`), head `bae3fc92adfb34dde9ebdae63a6342ebeeb32d98`, passed all five jobs: `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, `msix-manifest`.
- [ ] Before private egress implementation, audit each new privileged operation so preview/approval/consumption each revalidate the owner inside the same transaction as their durable state change and audit.
- Scope note: this verifies the existing privileged owner-review path; it does not yet implement private inference egress preview, approval, dispatch intent, or network access.


## 2026-12-20 — Live owner revocation and transactional authorization verified

- `AuthenticatedPrincipal` now carries both `key_fingerprint` and `identity_revision`, bound to the exact enrolled Ed25519 public key used during challenge redemption. In the current single-key immutable identity model, the fingerprint is the revision token; key rotation is not implemented.
- `OwnerAuthenticationService.require_current_owner()` performs a live repository lookup and rejects missing, revoked, mismatched or unavailable identity state even while the five-minute principal has not expired.
- The lower-level `require_active_owner()` no longer accepts a caller-asserted revision string. It requires the trusted repository and reads current status/fingerprint itself.
- Privileged owner review repeats this live check inside its own `BEGIN IMMEDIATE` transaction immediately before writing the review and audit, closing the check/use race for that mutation.
- Regression tests cover successful principal issuance, live validation, revocation after issuance, immediate rejection, expired principals, forged principals and the transactional owner-review path.
- Final head `bae3fc92adfb34dde9ebdae63a6342ebeeb32d98` passed all five GitHub Actions jobs in run #1238 (`50600206839`): `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, and `msix-manifest`.
- Scope: this verifies the existing owner-review mutation and the owner-auth primitives. Every future privileged mutation (including private egress preview/approval/consumption) must repeat the same repository-backed check inside its own write transaction. No real cloud egress, network, provider SDK or model API was enabled.


## Private egress preview contract V0.1 recorded

- Added `docs/PRIVATE_EGRESS_PREVIEW_CONTRACT.md`.
- Clarified that a PRIVATE inference envelope remains locally routed; the cloud destination is a separate preview candidate and never rewrites the signed route or authorizes dispatch.
- Defined exact-content preview, canonical payload digest, provider/model/endpoint/config/registry pinning, owner binding, ephemeral raw content, metadata-only durable audit, expiry/revocation and no-retry rules.
- Identified a blocking gap: there is no verified provider data-handling declaration registry. Until retention/training/region/subprocessor evidence is verified, cloud approval must remain disabled even if a preview can be displayed.
- Documentation only. No preview API, persistence, approval, credential read, adapter call or network transport has been implemented.


## 2026-12-20 — Private egress candidate preview V0.1 verified (diagnostic only)

- Added `jarvis_core/private_egress_preview.py` and tests.
- Added `InferenceEnvelopeAuthority.canonical_bytes()`, which returns canonical bytes only after verifying the envelope HMAC.
- Candidate construction pins the current ProviderRegistry snapshot, requires the signed source envelope to remain PRIVATE and locally routed, validates the exact current source provider/config revision, and resolves one enabled CLOUD target supporting the same model.
- The candidate binds request/schema/deadline/output bounds, source and target provider IDs, target endpoint class/config revision, registry revision, exact messages, canonical envelope bytes, payload SHA-256 and preview binding SHA-256.
- LOCAL_ONLY is hard-denied. Tampered/foreign envelopes, stale registry, missing/disabled provider, unsupported model, non-cloud target and expired deadline are rejected.
- This is diagnostic-only: it does not persist, require owner approval, read credentials, call an adapter, create a dispatch intent or access the network. It deliberately marks approval ineligible because provider data-handling evidence and verified endpoint identity are not available, and owner-bound durable preview/audit is not implemented.
- Final head `53d541080f0dcbddc3b5ae59b77d7c3a80ca1193` passed all five GitHub Actions jobs in run #1253 (`50600529128`): `test`, `windows-native`, `package-wheel`, `windows-package-smoke`, and `msix-manifest`.


## Provider endpoint identity primitives V0.1 — CI pending

- Added `jarvis_core/provider_endpoint_identity.py`: immutable HTTPS endpoint identity, provider/endpoint revision binding, IDNA hostname canonicalization, conservative path validation, canonical identity digest and exact-digest trust-snapshot check.
- Added offline tests for HTTPS-only policy, userinfo/query/fragment/IP literal rejection, ambiguous host/path rejection, IDNA, port validation, immutability, revision digest changes and exact trust digest matching.
- The trust snapshot is Core-injected and currently empty; syntactic validity is not provider ownership. No real endpoint is configured or verified.
- No DNS, sockets, HTTP, SDK, credential access or network calls.
- Commits: `7c5a2fdd`, `901852d6`, `6fc7d5d4`, `9409b7c0`. Actions #1254-#1257 were queued/in progress at documentation time; do not treat this code as verified until final-head CI completes.
- Added `docs/PROVIDER_ENDPOINT_IDENTITY_DESIGN.md` and `docs/PROVIDER_HANDLING_EVIDENCE_DESIGN.md` describing the endpoint trust and provider data-handling evidence gates. All provider handling claims remain UNKNOWN.


## Provider data-handling evidence model V0.1 — CI pending

- Added jarvis_core/provider_handling_evidence.py and offline tests. Immutable evidence records bind provider/service/product/account-plan/region scope, effective interval, exact source artifact digest, publisher/signer metadata, verifier/trust-root revision and claim-level source locators.
- Evidence records carry no self-asserted trust status. A Core-injected immutable trust snapshot determines VERIFIED/CONTRADICTED/CONFLICTED/REVOKED; missing membership is UNKNOWN and out-of-interval evidence is EXPIRED. Missing dimensions remain UNKNOWN even if other dimensions verify.
- Snapshot states are mutually exclusive; exact evidence digest binds every field. No provider claim has been inserted or verified; trust snapshots remain empty.
- No scraping, web fetch, LLM attestation, network, credential access or model request.
- Endpoint identity final-head code verification: Actions #1257 (50600624494) passed all five jobs on 9409b7c0. Documentation runs #1260/#1261 passed; #1262 remains in progress. Evidence model runs #1264/#1265 and latest hardening run are pending at this update.


## Provider evidence model CI update

- Provider endpoint identity V0.1 final code head 9409b7c0d23ce69cc924ee603f70274d9286f44a passed all five Actions jobs in #1257 (50600624494).
- Provider handling evidence model and test head 621c5c5530efe730a7eb3a013acafc925d50f59b passed all five Actions jobs in #1265 (50600760759).
- Follow-up type-hardening code head c667f78398e1033190b6790caf2f1b080d463c53 is in Actions #1266; latest known test job passed, but remaining jobs/run completion were still pending. Documentation head #1267 is queued.
- Both trust snapshots remain empty; neither syntactically valid endpoints nor imported evidence are considered trusted by default.


- Final follow-up: type-hardening head c667f78398e1033190b6790caf2f1b080d463c53 passed all five Actions jobs in #1266 (50600778057). The docs-only head #1267 remains in progress; no code verification is pending for the evidence model.


## Provider evidence source authenticity V0.1 — CI pending

- Added `jarvis_core/provider_source_authenticity.py` and `tests/test_provider_source_authenticity.py`.
- Offline Ed25519 signature verification binds the exact canonical evidence statement to a Core-injected publisher trust record: publisher/provider/service/product/account-plan scope, signer fingerprint, trust-root revision, validity interval and revocation state.
- Explicit results distinguish authenticated signature, invalid signature, untrusted signer/scope, revoked key, expired key and stale trust snapshot.
- Critical boundary: a valid signature authenticates bytes under a key already in the trusted snapshot only. It does not prove real-world publisher ownership, truth/applicability of claims or operational compliance. It does not populate ProviderEvidenceTrustSnapshot or change any claim from UNKNOWN to VERIFIED.
- Trust snapshot remains empty; no provider keys, URLs or claims are enrolled. No network, source fetch, credential access, model call or dispatch.
- Actions for verifier code/tests and docs are pending; verify the final code head before marking complete.


## Publisher trust verifier hardening + enrollment design

- Source authenticity verifier and its initial test suite passed all five Actions jobs in #1273 (`50600957969`); source authenticity test suite passed all five jobs in #1274 (`50600973521`); design docs #1275, #1276 and #1277 also passed all five jobs.
- Hardened signature verification to require the evidence record's `trust_root_revision` to equal the exact publisher key record revision, not merely be less than the snapshot's maximum revision. Added regression test for mismatch.
- Added `docs/PROVIDER_PUBLISHER_TRUST_ENROLLMENT_DESIGN.md`: two-channel independent publisher key provenance + trusted local owner confirmation, proposal-digest binding, one-time confirmation, transaction-scoped owner revalidation, CAS trust-root revision, irreversible revocation and audit atomicity.
- The hardening commit and this documentation update are pending CI. No publisher key enrolled; no trust snapshot, endpoint trust or claim-review trust has been populated. No UI, network, credential read or provider call.


## Provider source artifact integrity V0.1 — CI pending

- Added `jarvis_core/provider_evidence_artifact.py` and tests. It accepts caller-supplied bytes only, enforces a hard 5 MiB maximum, exact media-type match and SHA-256 equality with the evidence record, then returns an immutable evidence-bound integrity receipt.
- `exact_bytes_match` is strictly byte integrity, not source authenticity, publisher identity, document completeness, claim truth or claim approval. It never changes claim trust status.
- No network/source retrieval, document parsing, provider key enrollment, credential access, model request or dispatch.
- Publisher verifier hardening commits require exact evidence-to-key trust-root revision equality; regression test added. Runs #1278/#1279 were still running at last check; enrollment design run #1280 queued. Artifact code/test/docs runs are pending.


## Provider evidence review projection V0.1 — CI pending

- Previous provider artifact integrity code/tests/docs and publisher trust enrollment design are now verified: #1280-#1287 all completed successfully (five-job matrix per run).
- Added `jarvis_core/provider_evidence_review.py` and tests. It combines three independent gates: exact source artifact bytes, exact publisher signature authentication, and explicit per-claim review membership.
- A claim is projected VERIFIED only when all three gates match the exact evidence/claim digests. Missing or mismatched inputs yield UNKNOWN; CONTRADICTED/CONFLICTED/REVOKED remain distinct. Each claim is evaluated independently.
- Added `docs/PROVIDER_EVIDENCE_REVIEW_PROJECTION_DESIGN.md`. This is a pure diagnostic projection only; no durable review mutation, owner UI or owner-review workflow exists. Current review snapshot remains empty; no claim is VERIFIED.
- Latest projection code/tests/design and status docs are awaiting Actions.


## Durable provider claim review design — design gate

- Added `docs/PROVIDER_DURABLE_CLAIM_REVIEW_DESIGN.md` describing append-only per-claim owner decisions, exact evidence/claim/source/publisher binding, idempotency, supersession, revocation, CAS revision and transaction-scoped live owner validation with atomic metadata-only audit.
- Migration 013 and write API are deliberately not implemented: trusted complete-source review UI, independent publisher key enrollment and source-origin acquisition are not yet available. Accepting owner decisions through a model summary or untrusted prompt would be unsafe.
- Review projection code/tests/design are under Actions #1288–#1290; last observed: #1288/#1289 core tests passed while Windows jobs were still running; #1290 queued/in progress. Final matrix not yet confirmed.



## 2026-12-20 — Provider evidence review + read-only viewer bundle

- Durable provider claim-review design head passed all five GitHub Actions jobs in run #1293 (`50601586857`): `test`, `windows-native`, `msix-manifest`, `windows-package-smoke`, and `package-wheel`.
- Added `jarvis_core/provider_evidence_viewer.py`, tests and `docs/PROVIDER_EVIDENCE_VIEWER_DESIGN.md`.
- The V0.1 builder returns an immutable presentation bundle containing the exact original artifact bytes (without decoding or truncation), canonical evidence bytes, recomputed artifact-integrity receipt, scope/effective-period/publisher metadata, optional signature result and the existing per-claim review projection.
- Artifact bytes must be immutable `bytes`; existing 5 MiB hard limit and exact digest/media-type check are reused. Tampered or oversized bytes fail closed. Missing signature keeps claim status UNKNOWN.
- This is a data contract only, not a graphical viewer or trusted approval UI. No HTML rendering, document parser, source acquisition, network, owner mutation, credentials, model call or egress dispatch.
- Future renderer requirements documented: inert text-node rendering, no active HTML/scripts/macros/remote resources, no automatic source navigation, exact raw source distinct from separately hashed extraction, strict parser resource limits.
- Pure DTO/projection inputs remain caller-constructible within the Core Python process; production integration must use Core-owned verifiers and protected stores. No publisher keys or owner claim decisions are enrolled; no claim is currently trusted by this bundle alone.
- New viewer code/tests/docs commits: `1904df19`, `dde996b5`, `c7fba407`. Their Actions verification is pending; do not report them as passed until the final-head matrix completes.


## 2026-12-20 — Strict provider evidence text view

- Confirmed viewer bundle implementation runs #1296, #1297 and #1298 all completed with all five jobs successful. #1300 (progress-only status commit) also completed all five jobs successfully. #1299 remained in progress at the time of check; it contains the intermediate NEXT_STEPS-only commit, superseded by later commits.
- Added `jarvis_core/provider_evidence_text.py`, `tests/test_provider_evidence_text.py`, and `docs/PROVIDER_EVIDENCE_TEXT_VIEW_DESIGN.md`.
- Supports only immutable `bytes`, exact `text/plain`, strict UTF-8, exact round-trip preservation, no normalization/trimming/truncation, NUL rejection, and a hard 5 MiB limit. Bidi and non-printing controls are flagged rather than silently removed.
- Integrated optional derived text into `ProviderEvidenceViewerBundle` only for `text/plain`; all other media types remain opaque original bytes.
- No HTML/PDF/JSON/office parser, OCR, decompression, browser/HTML renderer, source fetch, network, approval mutation, credentials, model or provider call was added.
- New implementation/test/design commits: `76652105`, `dd95ef9a`, `793b62b8`, `16c2ffb0`, `7c648a89`, plus viewer-doc update. New final-head Actions verification is pending.


### CI correction — provider evidence text-view integration

- GitHub Actions #1304 and #1305 exposed a wiring regression: `text_view` was accidentally passed to the claim projection function instead of the viewer bundle constructor. The test job failed; this was not hidden or treated as passed.
- Corrected `jarvis_core/provider_evidence_viewer.py` so text_view is attached only to `ProviderEvidenceViewerBundle`; the independent claim projection receives only its declared inputs.
- Fix commit: `1eee7d4d`. A fresh final-head Actions matrix is pending.


## 2026-12-20 — Provider evidence text view CI verified; source-origin acquisition design

- Corrected the text-view integration regression in provider_evidence_viewer.py; the text view is attached to the viewer bundle, not passed as an unsupported claim-projection argument.
- Final-head Actions #1310 (50602116534) completed successfully: all five jobs passed — test, windows-native, msix-manifest, windows-package-smoke and package-wheel. The preceding implementation-head run #1309 (50602107763) also passed all five jobs.
- Added docs/PROVIDER_SOURCE_ORIGIN_ACQUISITION_DESIGN.md. It specifies independent provider-origin trust, strict HTTPS URL/path rules, DNS rebinding and prohibited-IP defenses, redirect policy, bounded response/time limits, exact-byte capture, digest matching, audit reservation and fail-closed behavior.
- This is a design document only. No DNS, sockets, HTTP client, browser navigation, scraping, redirect following or source retrieval was added or authorized.
- Provider origin and publisher trust snapshots remain empty; no provider key/origin is enrolled and no claim is VERIFIED.
- Next implementation gate is offline-only immutable origin policy and URL/path canonicalization, followed by offline IP classification and fake-only transport protocol tests. Real network acquisition remains disabled pending independent provenance, trusted local owner confirmation, durable audit, adversarial tests and separate explicit owner approval.


## 2026-12-20 — Offline provider source locator implementation (CI pending)

- Added jarvis_core/provider_source_locator.py, tests/test_provider_source_locator.py and docs/PROVIDER_SOURCE_LOCATOR_DESIGN.md.
- The immutable locator binds provider ID, endpoint ID/revision, exact endpoint identity digest, canonical HTTPS URL/path and locator SHA-256. It rejects userinfo, query/fragment, controls, backslashes, IP literals, origin/port mismatch, ambiguous paths and path-prefix lookalikes.
- This is offline validation only. It does not establish provider ownership, consult or mutate trust, resolve DNS, classify actual destinations, open sockets, fetch bytes, follow redirects or use an HTTP client.
- The source locator code, tests and design are committed; the new final-head Actions matrix is pending. Do not report this module as verified until all five jobs pass.


## 2026-12-20 — Offline destination IP classification (CI pending)

- Added jarvis_core/provider_destination_address.py, tests/test_provider_destination_address.py and docs/PROVIDER_DESTINATION_ADDRESS_DESIGN.md.
- The pure offline classifier accepts strict IPv4/IPv6 literals or standard ipaddress objects and returns an immutable canonical record only for globally routable addresses. It rejects private, loopback, link-local, multicast, unspecified, reserved, IPv4-mapped IPv6, hostnames, zone identifiers and non-canonical input.
- This is classification only, not DNS resolution, URL authorization, provider ownership, socket pinning or network access. No production resolver or HTTP client exists.
- The module, tests and design are committed. The final-head Actions matrix is pending; do not report these additions as verified until all five jobs pass.


## 2026-12-20 — Offline provider source locator and destination IP policy CI verified; DNS policy pending

- The source locator and destination-address implementation head (Actions #1316, run 50602418940) completed successfully across all five jobs: test, package-wheel, msix-manifest, windows-native and windows-package-smoke.
- Added jarvis_core/provider_dns_policy.py, tests/test_provider_dns_policy.py and docs/PROVIDER_DNS_ANSWER_POLICY_DESIGN.md.
- DNS policy defines an injected resolver Protocol only; there is no system resolver. It requires a complete bounded tuple of unique A/AAAA literals, validates every address, and rejects the entire set if any member is unsafe or malformed. It binds the immutable result to exact provider endpoint identity/revision and source locator digest.
- Resolver exceptions are sanitized. The result is not a socket pin and does not stop DNS rebinding by itself; a future transport would have to pin the validated address while preserving TLS hostname verification and HTTP authority.
- DNS policy implementation, tests and docs are committed; its final-head Actions matrix is pending. No DNS lookup, socket, TLS connection, HTTP client, network fetch, credential use, provider call or dispatch has been added.
- Provider endpoint/publisher trust snapshots remain empty; no provider origin/key is enrolled and no claim is VERIFIED.


## 2026-12-20 — Fake-only DNS policy and offline connection pin plan (CI pending)

- Offline source locator and destination-address implementation head passed Actions #1316 (run 50602418940), all five jobs.
- Added jarvis_core/provider_dns_policy.py with an injected resolver Protocol only. Complete bounded A/AAAA tuples are checked as a whole; any unsafe/malformed address rejects the entire set. The immutable snapshot binds exact endpoint identity/revision and locator digest. No system resolver is included.
- Added jarvis_core/provider_connection_pin.py, tests and design. The immutable pin plan binds endpoint, locator and validated DNS snapshot, selects only an address present in that snapshot, and preserves canonical hostname for TLS SNI/certificate validation and HTTP authority.
- Added only an injected connector Protocol and fake connector test. There is no production connector, DNS lookup, socket, TLS handshake, HTTP request or network access. A plan is not a capability and cannot alone prevent a future transport from ignoring it.
- DNS policy and connection-pin final-head Actions are pending (#1320/#1321 at last check); do not mark these modules verified until the final matrix passes.
- Provider origin/publisher trust snapshots remain empty; no origin/key is enrolled and no claim is VERIFIED.


## 2026-12-20 — DNS and connection pin CI verified; TLS/HTTP request plan added (CI pending)

- Offline DNS answer-set policy run #1320 (50602727013) completed all five jobs successfully.
- Offline connection pin plan run #1321 (50602752292) completed all five jobs successfully.
- Expanded endpoint method allowlist to GET, HEAD and POST. Methods remain explicit per endpoint identity; existing POST-only identities are unchanged. Added tests for GET/HEAD policy.
- Added jarvis_core/provider_http_request_plan.py, tests/test_provider_http_request_plan.py and docs/PROVIDER_HTTP_REQUEST_PLAN_DESIGN.md.
- Request plan binds exact endpoint identity, source locator and pinned destination; allows only explicitly authorized GET/HEAD; fixes exact path and headers; forbids body, cookies, credentials, proxy and redirects; requests identity encoding; caps response at 5 MiB and carries 5/10/20-second connect/read/total deadlines.
- This is a plan only. No TLS handshake, socket, HTTP client, DNS lookup, redirects, credentials, source download, provider API or dispatch exists. Future transport must independently enforce every field and cannot be assumed safe merely because this plan is immutable.
- New endpoint-method and HTTP-plan final-head Actions matrix is pending; do not report it verified until all five jobs pass.
- Provider endpoint/publisher trust snapshots remain empty; no origin/key is enrolled and no claim is VERIFIED.


## 2026-12-20 — HTTP request target hardening and offline response validation (CI pending)

- DNS policy run #1320 and connection-pin plan run #1321 both passed all five Actions jobs.
- Initial HTTP request-plan run #1324 exposed one failing adversarial test: the immutable plan constructor accepted a network-path request target beginning with `//`. Fixed in commit 06f6eb863e86068db5290b743c3fe93acaac273c by rejecting `//` targets. The original run is correctly recorded as failed; the fix is awaiting CI rerun.
- Added jarvis_core/provider_http_response.py, tests/test_provider_http_response.py and docs/PROVIDER_HTTP_RESPONSE_VALIDATION_DESIGN.md.
- The offline response validator requires HTTP 200, unique safe headers, exact media type, identity content encoding, consistent optional Content-Length, non-empty body <= 5 MiB and exact expected SHA-256. It rejects redirects, cookies, Location/auth challenges and transfer-encoding.
- TLS metadata checks require TLS 1.2/1.3, exact SNI hostname and positive chain/hostname flags, but these are explicitly caller-supplied transport claims, not cryptographic proof. No publisher or claim trust is conferred.
- No DNS, socket, TLS handshake, HTTP client, download, credential access, provider API or dispatch is implemented. Latest request/response code and docs Actions verification is pending.


## HTTP response CI correction

- Request-target hardening commit 06f6eb863e86068db5290b743c3fe93acaac273c passed all five Actions jobs.
- The first response-validator Actions run #1326 had one test error: the test created an intentionally invalid TLS evidence DTO before entering its expected-exception assertion. Production validation correctly rejected the TLSv1.1 DTO at construction. Corrected the test to assert invalid DTO construction directly and separately test hostname mismatch.
- Corrected response test commit 08cf17c7a2ab3b20b1699157a09e44ce7e51fe55; final-head CI rerun pending.


## 2026-12-20 — HTTP response validation verified; acquisition audit V0.1 added (CI pending)

- Corrected HTTP response validator Actions run #1327 (`50603051280`) completed all five jobs successfully: test, Windows-native, MSIX manifest, Windows package smoke and package wheel.
- Added `jarvis_core/provider_acquisition_audit.py`, `tests/test_provider_acquisition_audit.py` and `docs/PROVIDER_ACQUISITION_AUDIT_DESIGN.md`.
- Authorization requires exact endpoint identity trust, exact evidence digest in VERIFIED trust snapshot and active validity, plus provider/endpoint/revision/digest binding across evidence, source locator and request plan. Trust snapshot revisions and expected source digest/media type are pinned.
- Audit ledger atomically reserves bounded capacity before a future transport call, rejects idempotency replay, consumes reservations once, and commits only a response receipt matching the exact expected source digest/media type and endpoint/locator bindings.
- Events contain metadata/digests only. They never store URLs, source text, response bodies, credentials, prompts, exception text or raw certificate bytes.
- V0.1 ledger is process-local, not crash-durable and not integrated with Runtime or any transport. It cannot authorize real network activity. Production must first add a durable SQLite intent/outcome ledger and crash recovery semantics.
- Endpoint and publisher trust snapshots in the actual project remain empty; no provider source is currently authorized and no claim is VERIFIED. Acquisition audit CI pending.


## 2026-12-20 — Acquisition audit V0.1 verified; durable SQLite design prepared

- Provider acquisition audit module, tests and design completed all five Actions jobs in runs #1328, #1329 and #1330. The latest status documentation head run #1331 also completed all five jobs successfully.
- Inspected the current migration runner, schema versions 001–012, package migration resources, SQLite transaction conventions, provider config store and live owner identity validation boundary.
- Added docs/PROVIDER_DURABLE_ACQUISITION_LEDGER_DESIGN.md: migration 013 proposal, unique request/idempotency keys, immutable binding columns, append-only audit events, BEGIN IMMEDIATE intent-before-transport transaction, terminal result transaction, bounded capacity and explicit interrupted-intent recovery.
- Durable migration/repository are not yet implemented. No transport, DNS, TLS, HTTP, download or provider request exists. Unresolved intent must never be automatically replayed after crash.
- Endpoint/publisher trust snapshots remain empty; no origin is enrolled and no claim is VERIFIED.


## Durable provider acquisition ledger V0.1 — implementation added, CI pending

- [x] Add migration 013 to both packaged migration resources and source-checkout database migrations.
- [x] Add `SQLiteProviderAcquisitionStore` with atomic `BEGIN IMMEDIATE` reservation + metadata audit, exact receipt binding, terminal transitions, explicit interrupted reconciliation and bounded retained history.
- [x] Add offline SQLite tests for rollback, idempotency, capacity, receipt mismatch, immutability, append-only audit and restart-style unresolved-intent handling.
- [x] Verify final-head GitHub Actions run `50603938519`: test, Windows-native, MSIX manifest, Windows package smoke and package wheel all passed.
- [x] Add a concurrent-reservation regression test; final-head run `50604040019` passed all five jobs.
- No transport, DNS, TLS, HTTP, source retrieval, credential access, provider SDK, model call or dispatch is integrated. Endpoint and publisher trust snapshots remain empty; no provider claim is VERIFIED.


## Fake-only provider acquisition bridge V0.1 — implementation added, CI pending

- [x] Add a test-only bridge that binds `ProviderAcquisitionAuthorization` to the exact request plan and durable SQLite intent.
- [x] Require the exact built-in single-use fake transport; durable reservation + audit must commit before fake exchange.
- [x] Validate captured fixture response with existing strict response validator; commit exact artifact receipt or fixed metadata-only failure.
- [x] Keep terminal-commit uncertainty unresolved; never retry an exchange or infer success after commit failure.
- [x] Final-head Actions run `50604283427` passed all five jobs (test, Windows-native, MSIX manifest, package smoke and wheel).
- This is not a production acquisition path. No Runtime integration, live trust revalidation, owner approval UI, DNS, sockets, TLS, HTTP client, source download, credentials, provider SDK, model call or network access.

## Provider acquisition recovery projection V0.1 — implementation added, CI pending

- [x] Add a bounded immutable read-only projection of unresolved reserved intents.
- [x] Expose only request/provider/endpoint/evidence revision/method/time/status metadata; omit idempotency keys, digests, URLs, source bytes and transport details.
- [x] Add tests for read-only behavior, immutability, truncation and fail-closed limits.
- [x] Final-head Actions run `50604422162` passed all five jobs.
- No Runtime startup integration, automatic reconciliation, retry, transport, network, credentials or provider calls.


## Owner-bound acquisition reconciliation — design gate only

- [x] Specify explicit owner-confirmed `mark_interrupted` semantics, one-use proposal binding, live owner revalidation inside `BEGIN IMMEDIATE`, append-only owner-decision audit and no automatic replay.
- [ ] Trusted local owner UI and independent confirmation channel do not exist; do not implement migration 014 or mutation API until these prerequisites are available and separately reviewed.
- [ ] No manual mark-completed path; recovered success requires a separate exact-byte receipt verifier.


## Read-only acquisition recovery CLI V0.1 — implementation added, CI pending

- [x] Add explicit `jarvis-core acquisition-recovery --database PATH [--limit 1..256]`.
- [x] Validate trusted migration history, open SQLite read-only/query-only and emit only allowlisted recovery metadata.
- [x] Exit 0 for clear, 4 for unresolved intents, 3 for diagnostic failure; no Runtime startup, services, mutation, retry or transport.
- [x] Add CLI tests for empty and unresolved states, sensitive-field omission, database byte/mtime preservation and limit validation.
- [ ] Verify final-head five-job Actions matrix.


## Read-only acquisition recovery CLI V0.1 — CI verified

- [x] Final-head GitHub Actions run `50604817983`: test, Windows-native, MSIX manifest, Windows package smoke and package wheel all passed.
- CLI command `jarvis-core acquisition-recovery --database PATH [--limit 1..256]` validates schema history and reports unresolved acquisition intents without starting services.
- Tests verify clear/unresolved exit codes, no sensitive metadata, no DB byte/mtime changes and invalid limit rejection.
- Existing Runtime `diagnose` command and report schema remain unchanged; no reconciliation mutation, transport or network access.


## Core approval authentication boundary V0.1 — implementation added, CI pending

- [x] Harden `SQLiteTaskRepository.decide_approval`: a Core-authenticated `AuthenticatedPrincipal` is mandatory; caller-supplied actor IDs are no longer accepted as identity proof.
- [x] Revalidate the active enrolled owner row, key fingerprint and principal expiry inside the same `BEGIN IMMEDIATE` transaction as the approval decision and audit.
- [x] Preserve exact Action Snapshot verification, approved/rejected/expired one-way transitions and atomic metadata audit.
- [x] Add cryptographic Ed25519 owner-auth test fixtures and coverage for missing principal and revoked owner.
- [ ] Verify final-head five-job Actions matrix.
- No graphical approval center, remote approval, delegation, automatic approval or production worker activation.


## Core approval authentication boundary V0.1 — CI verified

- [x] `SQLiteTaskRepository.decide_approval` now requires a Core-authenticated owner principal; arbitrary `actor_id` strings are not accepted as identity proof.
- [x] Inside the same `BEGIN IMMEDIATE` transaction, Core revalidates principal expiry, active owner status and exact enrolled key fingerprint before changing the approval.
- [x] Decision audit actor must match the authenticated owner; Action Snapshot integrity and approval/audit exact binding remain enforced.
- [x] Tests cover cryptographic Ed25519 challenge redemption, approved/rejected/expired decisions, absent principal, revoked owner, and existing atomicity regressions.
- [x] Final-head GitHub Actions run `50605537581`: all five jobs passed (test, Windows-native, MSIX manifest, Windows package smoke, package wheel).
- No graphical approval inbox, remote approval, delegated approver, multi-owner quorum or automatic approval has been implemented.


## Read-only Approval Inbox Projection V0.1 — design completed

- Added `docs/APPROVAL_INBOX_PROJECTION_DESIGN.md` for a bounded, deterministic, immutable read-only view over existing approval tickets and Action Snapshots.
- Projection is metadata-only: ticket/task/step, skill/version, operation/target, snapshot/manifest digests, privacy/risk/reversibility, status and expiry. Raw parameters, data-scope, prompts, credentials, signatures and capability tokens are excluded.
- Every Action Snapshot digest and exact approval binding must be revalidated; corruption fails closed. Expiry is a display-only derived state in this read path; no status mutation or audit write.
- No migration, GUI, new decision API, capability issuance, dispatch, Worker, network or provider execution.
- Next implementation requires immutable DTOs, bounded repository query, exact snapshot verification, side-effect-free tests and final five-job Actions verification.


## Read-only Approval Inbox Projection V0.1 — implementation added, CI pending

- Added `jarvis_core/approval_inbox.py` with frozen `ApprovalInboxItem` / `ApprovalInboxSnapshot` DTOs and a bounded (1..256) read-only projection over existing approvals and Action Snapshots.
- Uses the repository's authoritative `_verify_bound_approval_snapshot` for every ticket with a snapshot; additionally checks the snapshot manifest digest against the persisted snapshot row. Missing/tampered snapshots fail closed.
- Exposes only allowlisted metadata and digests; raw snapshot JSON, parameters, data scope, prompts, credentials and capability tokens are never returned. Legacy tickets are visibly marked `legacy_unbound`.
- Expiry is derived for display only; a pending row can display `expired` while persisted status remains `pending`. No mutation, audit write, capability issuance or dispatch.
- Added `tests/test_approval_inbox.py` for immutability, metadata minimization, expiry side-effect behavior, bounds/status filters, deterministic risk ordering, has-more and verifier invocation.
- Actions verification pending; this is a repository implementation, not a graphical or trusted owner UI.


## Read-only Approval Inbox and CLI — 2026-12-20

- Approval Inbox V0.1 implementation and adversarial tests are on the default branch. Final projection/test commit Actions run `50606578402` passed all five jobs.
- Added `jarvis-core approval-inbox --database PATH [--limit 1..256] [--all]` as a separate diagnostic command. Default output includes pending tickets only; `--all` includes terminal states.
- CLI opens the existing database in SQLite read-only URI mode, enforces `query_only`, reuses the Core repository snapshot verifier, and serializes only the immutable allowlisted inbox DTO. It makes no approval decision, audit write, capability issuance, service startup, or dispatch.
- CLI implementation commits: `74653d1fe9ba705b7524d2c760957f243cceadbd` and `1ef59a1b92f2b689dedfa68e0b8323af922a3c78`. CLI code/test Actions runs `50607721500` and `50607726146` each completed all five jobs successfully. The code and CLI tests are CI-verified.
- Added `docs/TRUSTED_LOCAL_APPROVAL_CENTER_DESIGN.md`: design only. It requires a separate human-readable review envelope and an independently authenticated owner confirmation before any decision UI. The current digest-only inbox is not a complete action preview.
- Design-doc Actions run `50607766726` was still in progress at this status update.
- No graphical UI, decision button, local server, IPC bridge, authenticator integration, worker, shell, network, provider SDK, or real model egress is enabled.


## Trusted Approval Center and Human-readable Review Envelope — 2026-12-20

- Trusted local Approval Center design: `docs/TRUSTED_LOCAL_APPROVAL_CENTER_DESIGN.md`.
- Human-readable review envelope design: `docs/HUMAN_READABLE_APPROVAL_REVIEW_ENVELOPE_DESIGN.md`.
- Critical storage finding: Action Snapshot and approval rows persist only parameter/data-scope digests, not the original values. The current DB cannot reconstruct a faithful human preview from these hashes. Never infer, ask a model to summarize, or silently treat the digest as an action preview.
- Future implementation must capture a safe typed preview projection at the same Core-controlled boundary that canonicalizes and hashes the exact action inputs. Prefer persisting only the safe preview projection; do not add plaintext raw parameters/data-scope to SQLite by default.
- Review envelope must be immutable, bounded, canonical, digest-bound to approval + snapshot + expiry, and fail closed on unsupported/unknown/secret/decision-critical redacted fields. Model/skill-provided labels remain inert untrusted text; fixed operation labels come from a Core-owned catalogue.
- Existing owner-authenticated decision transaction does not yet bind a human review digest or independent user-presence proof. Those require separate changes and a selected authenticator threat model.
- CI: approval-inbox CLI code runs `50607721500` and `50607726146` both passed all five jobs; local approval center design run `50607766726`, status docs runs `50607804095` and `50607810072`, and subsequent tracking-doc runs `50607829201` and `50607834345` each passed all five jobs.
- No UI, review envelope runtime builder, migration, owner confirmation extension, IPC, worker, shell, network, provider SDK or real model egress is implemented.


## First Safe Preview Fixture — 2026-12-20

- Added `docs/FIRST_SAFE_PREVIEW_SCHEMA_FIXTURE_V0.1.md`, a design-only, inert `jarvis.test.echo` fixture: one exact bounded message string, empty data scope, no side effects, no production skill registration or dispatch.
- The fixture defines strict Unicode/control/bidi/size validation, fixed Core-owned labels, inert text rendering, exact envelope bindings and fail-closed conditions.
- Important integration finding: `evaluate_action` currently derives `data_scope_digest` from declared permissions + network/external-service handling + privacy, while `create_action_snapshot` hashes the supplied `data_scope` object directly. These are not necessarily the same canonical value. Before production preview integration, define one Core-owned digest payload and prove policy/snapshot equality; do not trust a caller-supplied digest.
- This is documentation only. No code, schema, migration, UI, approval mutation, worker or execution capability was added.


## Canonical Action Input — 2026-12-20

- Confirmed the two preceding tracking-document heads: Actions run `50608252364` (CURRENT_STATUS update) and `50608257599` (NEXT_STEPS update) each completed all five jobs successfully.
- Added `docs/CANONICAL_ACTION_INPUT_DESIGN.md` documenting the exact digest mismatch: policy hashes a Core-derived data-scope object containing permissions, network/external-transfer flags, external service identifiers and privacy; Action Snapshot currently hashes its caller-supplied `data_scope` argument directly.
- Defined a single immutable Core-owned canonical action-input contract and migration/acceptance gates for policy, snapshots and future safe preview.
- Design only at this stage: no code, schema, migration, preview persistence, UI, approval mutation or execution path changed. Before signature migration, inventory production call sites and snapshot persistence/verification paths.
- The new design-document commit is `042b3c75effdc793434d4de4a0d2e8de3c478af4`; its Actions verification is pending.


## Canonical Action Input — initial implementation

- Added `jarvis_core/canonical_action_input.py` with frozen `CanonicalActionInput`, deterministic finite-JSON canonicalization and a Core-derived data-scope payload builder.
- Refactored `policy.evaluate_action` to use the shared builder after its existing manifest-permission scope equality check. Existing policy exports `canonical_json` and `sha256_digest` by importing the shared implementations, preserving current import compatibility.
- Added policy tests for mapping/permission/service ordering, Unicode, meaningful list-order preservation, non-finite rejection and strict boolean data-handling flags.
- Commits: module `ee67d5ad45e91b458bded3e01537f09746f97581`; policy integration `432afb93b5e4e2c37a0a9d9ec77b26e3e132bbbc`; tests `ef0aa9ba9b312e98f6a11406ea1cc64628dfc799`.
- Important: Action Snapshot still independently hashes raw `data_scope`; parity is NOT yet fixed. No snapshot signature, persistence schema, preview, approval flow or execution authority changed. The new implementation's Actions run is pending.


## Canonical Action Input and Snapshot binding — implementation in CI

- Refactored `create_action_snapshot` to require a Core `CanonicalActionInput`; it no longer accepts separate raw `parameters` and `data_scope` values and independently hashes them.
- Snapshot construction now verifies canonical JSON and both SHA-256 digests before binding them into the immutable snapshot.
- Added a direct policy-to-snapshot parity test: both parameter and data-scope digests must match for the same manifest, privacy selection and action parameters.
- Added tests that reject arbitrary caller-shaped digest objects and tampered canonical input.
- Latest code commits: snapshot binding `49d5e5125f9eb0e5c78c719697b15fa09768eee1`; snapshot tests `a5c4ddb791d0efef123bb9d94554badc5804aff1`; policy/snapshot parity `29caf8e020773af72484f2d45fafdc6f4c1d5c7e`; canonical input integrity verifier `755cbbb86e534bad54f1f52fc1c3794e498ab605`; snapshot verifier integration `cd1ab91508a0896b75111eb2d59339cdc8c2885b`; tamper test `05789b842d63892075783c02b5bc44bdd7aa397d`.
- Actions runs for these code commits are being queued/executed. No test pass is claimed yet.
- Important integration limitation: this change updates the snapshot constructor contract, but repository-wide production call-site inventory still needs completion. Do not treat an absent code-search result as proof that no external callers exist.
- No preview persistence, schema migration, UI, owner decision mutation, worker, shell, IPC, network, provider SDK or real model egress was added.


## Canonical Action Snapshot migration — CI feedback and compatibility update

- Initial Actions runs exposed an un-migrated SQLite test fixture still calling the old `parameters=` / `data_scope=` snapshot constructor. The failure was in test setup, not in a runtime dispatch path.
- Migrated `tests/test_sqlite_store.py::snapshot_fixture` to build its canonical input from the fixture manifest's permissions and data-handling facts, then pass that exact object into snapshot construction.
- Tightened canonical scope verification: exact fields, strict booleans, allowed privacy values, sorted unique permission entries and sorted unique external service identifiers.
- Added an adversarial test proving a forged canonical object with a recomputed digest but non-boolean network flag is rejected.
- Fix commits: SQLite fixture `1b9a83e41dd8361b8a8a7bd86f289cb67651fdad`; strict scope validator `b4cbfa4815f9cf5e877d563667ca87ceb9d840a2`; adversarial test `820129271dcbba99f2cedb0ddc225b081f16940e`.
- Earlier Actions runs `50609166612` through `50609251339` failed because that old test fixture had not yet been migrated. The fix-head Actions verification is pending; do not mark the migration verified until all five jobs pass.


## Canonical Action Input — verification checkpoint

- The SQLite fixture migration head `1b9a83e41dd8361b8a8a7bd86f289cb67651fdad` passed all five GitHub Actions jobs in run `50609308717`.
- Strict canonical-scope validation commit `b4cbfa4815f9cf5e877d563667ca87ceb9d840a2` and adversarial test commit `820129271dcbba99f2cedb0ddc225b081f16940e`: their latest observed test jobs passed; the remaining Windows/package jobs were still running at this checkpoint.
- The earlier failures are resolved at the SQLite fixture level; do not treat the newest strict-validation code head as fully CI-verified until its five-job matrix completes.
- The code search connector did not return indexed call-site matches, so production call-site inventory remains explicitly open; the visible SQLite test fixture was migrated. No assumption of zero external callers is made.


## Safe Preview Projection V0.1 — implementation in CI

- The canonical action-input + strict scope validator code head `820129271dcbba99f2cedb0ddc225b081f16940e` passed all five GitHub Actions jobs in run `50609351944`.
- Added `jarvis_core/safe_preview.py`: immutable in-memory `SafePreviewProjection` for the exact fixture-only `jarvis.test.echo` operation. It verifies canonical input and snapshot integrity, requires digest parity, fixed target/catalogue labels, local-only/L1/reversible/allowed metadata, zero resource/network/external scope, exact one-field message schema and strict Unicode/byte/secret-like checks.
- Added `tests/test_safe_preview.py` for deterministic exact display, bounds, control/bidi rejection, secret-like rejection, snapshot/digest binding, non-empty scope, unknown fields, projection tampering and fixed labels.
- Added `docs/SAFE_PREVIEW_PROJECTION_V0.1.md`; updated the fixture and canonical-input design docs.
- Safe preview code/test commits: `465ace9d225023961894e85fb1332d4eee7f4e33`, `8b25a29b056b441b9a926beb7c5bfb33cb0e274f`, `ad4167feca550fefff13da04d03c9a6ff39c6e1c`, `c3647a7933bfe5cca643abaf518c0dcc28933351`. Documentation commits: `a8b4af3bb0d53e0740646fdd4eb06d1d81719db7`, `1f902bd33c76f67cb2437c1b72cf7d13864e02c5`.
- This is only an ephemeral test projection. No approval ID/expiry, owner review, persistence, UI, IPC, audit write, capability, Outbox, dispatch, Worker, shell, network or model call exists in this feature. The fixture is not a production skill or allowlisted operation.
- Safe preview code and tests have not yet passed Actions at this status update. No local test run is claimed.


## Safe Preview CI feedback and correction

- Initial safe-preview tests correctly caught that changing the preview message to a different UTF-8 byte length triggers the earlier byte-count consistency guard before the final digest mismatch check. The test was incorrectly expecting the later error.
- Corrected the tamper test to change the message while preserving the exact byte length, so it isolates digest tampering.
- Tightened the projection verifier to require lowercase SHA-256 hex digests and a strict integer byte count (rejecting Python's bool-as-int behavior); added an adversarial test.
- Fix commits: same-byte-length tamper test `16610e74e6ec0f15599e49f52cf14a8b4a5c876d`; strict metadata verifier `cc63b803725cf4893ffe130c4fb4b4f10ae7b46c`; boolean byte-count test `029d85d680dbdfca376171d813afbfe1a50e25a1`.
- Earlier preview Actions runs failed only on that tamper-test expectation. The latest corrected code head is pending its five-job Actions matrix.


## Safe Preview Projection V0.1 — final CI verification

- Latest strict safe-preview code head `029d85d680dbdfca376171d813afbfe1a50e25a1` completed GitHub Actions run `50609697235`; all five jobs passed: Linux tests, Windows package smoke, Windows native tests, MSIX manifest validation and wheel/package verification.
- This verifies the fixture-only, in-memory `jarvis.test.echo` projection and its adversarial tests. It does not verify a production approval preview or any execution path.
- The projection is not persisted and is not associated with an approval ID or expiry. No approval decision, owner challenge, UI, IPC, capability, Outbox, Worker, shell, network or model call was added.
- Repository-wide production call-site inventory for `create_action_snapshot` remains open: indexed code search did not return reliable matches, so no claim of zero external callers is made. The visible SQLite test fixture was migrated and the CI matrix passes.
- Next safe milestone: implement a fixture-only, read-only Approval Review Envelope that joins an existing pending approval to its exact persisted Action Snapshot and a caller-provided Core-built canonical input; regenerate the safe preview in memory, verify every approval/snapshot/digest/expiry binding, and return immutable metadata. It must not write to SQLite or decide the approval. Do not persist raw parameters or broaden beyond the exact echo fixture.


## Approval Review Envelope V0.1 — fixture implementation in CI

- Added `jarvis_core/approval_review.py` with an immutable, digest-bound, read-only review envelope for exactly the `jarvis.test.echo` fixture.
- The builder requires an existing pending, unexpired, snapshot-bound approval; invokes the repository's authoritative snapshot verifier; reconstructs and verifies the Action Snapshot; checks approval columns plus persisted snapshot-row identity; and requires the exact local-only/no-resource/no-network echo fixture with `approval_required` policy.
- The exact transient Core-supplied `CanonicalActionInput` must match the persisted parameter and data-scope digests. The helper never attempts to reconstruct data from hashes or asks a model to summarize them.
- Reuses the safe preview projection with `approval_required` accepted for this review path while preserving the original `allowed` fixture use.
- Added `tests/test_approval_review.py` for valid immutable output/no writes, missing/legacy/expired/non-pending approvals, snapshot corruption, approval binding mismatch, persisted row identity mismatch, canonical-input mismatch, envelope/preview tampering and naive timestamps.
- Added `docs/APPROVAL_REVIEW_ENVELOPE_V0.1.md` documenting scope and limits.
- Code head at this checkpoint: `ed97a09cc0ee2245dd30ccac29a67be9cd755fe7`; Actions run `50610241391` was still in progress when recorded. Do not mark the envelope implementation CI-verified until all five jobs pass on the latest code head.
- No preview persistence, owner decision mutation, review-digest challenge, independent user-presence proof, UI, IPC, capability, Outbox, Worker, shell, network, credential or model call was added.


## Approval Review Envelope V0.1 — CI verified

- Latest implementation/test head `ed97a09cc0ee2245dd30ccac29a67be9cd755fe7` passed all five GitHub Actions jobs in run `50610249465`: Linux tests, Windows native tests, Windows package smoke, MSIX manifest validation and wheel/package verification.
- This verifies only the fixture-only read-only `jarvis.test.echo` review envelope and its adversarial tests; it does not establish generic approval review support or any execution path.
- The review helper remains transient and read-only. It does not persist preview content or raw action data, mutate approval state, write audit, issue capabilities, create Outbox entries, dispatch, start a Worker, invoke shell/IPC/UI/network, access credentials or call a model.
- Owner decision still does not bind the review digest or independent user-presence proof. No decision controls are authorized by this milestone.


## Review-bound owner decision challenge — design only

- Inspected the current owner-authentication boundary: `AuthenticatedPrincipal` is short-lived; the generic Ed25519 owner challenge binds owner/challenge/nonce/timestamps but not an approval, snapshot, review digest or intended decision.
- Inspected `decide_approval`: it correctly revalidates the live owner key inside `BEGIN IMMEDIATE` and atomically updates approval + audit, but it does not yet bind a human review digest or transaction-specific signature.
- Added `docs/APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md`: a separate versioned one-time challenge scoped to owner/key fingerprint, approval, snapshot, review digest and exact intended decision; issue/redeem must preserve live owner checks and atomic decision+audit.
- Critical distinction recorded: Ed25519 key possession is not proof the owner saw the exact action. An independent user-presence authenticator and trusted-display threat model must be selected before decision controls are considered.
- Design only: no migration, challenge API, signature path, approval mutation, UI, IPC, capability or execution path was added.


## Approval authenticator threat model V0.1 — design only

- Added `docs/APPROVAL_AUTHENTICATOR_THREAT_MODEL_V0.1.md`.
- Compared Windows Hello/platform WebAuthn, generic FIDO2 touch/PIN keys, an independent second device with trusted transaction display, and app PIN/password confirmation.
- Finding: Windows Hello user verification and ordinary FIDO2 touch establish local user verification/key operation, not that the owner saw the exact action. A host-controlled display can still be substituted.
- Provisional security direction: do not select Windows Hello, generic security-key touch, or an app PIN as the sole informed-approval mechanism. Investigate an independent second device that verifies and displays the exact Core-authenticated review transaction. No such device is currently assumed available or selected.
- If an independent trusted display cannot be provided, the product must state the weaker guarantee honestly and must not claim informed review for high-impact actions.
- Design only. No authenticator SDK, WebAuthn/FIDO2 integration, mobile app, QR protocol, network, UI, migration, approval mutation, IPC, capability or execution was added.

## Action Snapshot call-site inventory — source scan complete

- Retrieved the complete default-branch `main` Git tree; GitHub reported `truncated=false`. The tree contains 172 Python files: 85 under `jarvis_core/`, 82 under `tests/` and 5 under `scripts/`.
- Inspected the Python source/test/script files in batches and searched for `create_action_snapshot(`, `persist_action_snapshot` and direct `ActionSnapshot(` construction.
- Production definitions found: `create_action_snapshot` in `jarvis_core/action_snapshot.py`; `SQLiteRepository.persist_action_snapshot` in `jarvis_core/sqlite_store.py`.
- Production reconstruction found: `ActionSnapshot(**stored)` in `jarvis_core/approval_review.py`; this reconstructs a persisted snapshot for verification and is not a new snapshot creation call.
- All observed `create_action_snapshot(` invocations are in tests: `tests/test_action_snapshot.py`, `tests/test_policy.py`, `tests/test_sqlite_store.py`, `tests/test_approval_review.py` and `tests/test_safe_preview.py`.
- All observed `persist_action_snapshot(` invocations are in `tests/test_sqlite_store.py`. No production caller of either creation or persistence method was found in the scanned Python source tree.
- The implementation requires a `CanonicalActionInput` and verifies it before snapshot construction. Test fixtures build this canonical input before creating snapshots.
- Scope limitation: this is a complete textual scan of the 172 Python files in the retrieved tree, not a proof about dynamically generated code, runtime monkey-patching, external consumers or non-Python callers. GitHub code search itself remained unindexed/inconclusive and was not used as evidence.
- No code behavior changed in this inventory. The authenticator threat model remains documentation-only.


## Approval decision API and public-surface inventory — source scan complete

- Scanned all 172 Python files in the complete default-branch tree for `decide_approval(`, direct `UPDATE approvals` statements, approval-row creation and lifecycle operations.
- The only decision method definition is `SQLiteRepository.decide_approval` in `jarvis_core/sqlite_store.py`; observed direct call sites are tests in `tests/test_sqlite_store.py`. No current in-repository Core, Runtime or CLI production caller was found.
- Direct approval-row updates in `tests/test_approval_review.py` and `tests/test_database_schema.py` are adversarial fixture/tamper/schema tests, not production decision routes.
- Separately inspected package exports, `__main__`, the `pyproject.toml` console entry point, `runtime.py` and `runtime_composition.py`. No approval-decision CLI/Runtime route or non-Python integration was found in the repository.
- The legacy public repository method remains callable by external Python consumers and future code. It validates the live owner principal under `BEGIN IMMEDIATE` and atomically writes decision + audit, but does not bind a review digest, transaction-specific one-time challenge or independent user-presence proof. It is therefore still a bypass relative to the intended informed-review security boundary.
- `consume_approval_and_prepare_invocation` is a separate post-approval lifecycle operation; it requires an already approved, unexpired approval bound to an immutable Action Snapshot. It is not a decision API and must remain downstream of the secured decision boundary.
- No code behavior changed. Do not implement challenge migration or approval decision controls until the independent trusted-display/user-presence device question is resolved. If that security guarantee cannot be provided, high-impact approval decisions remain disabled.
- Scope limitation: complete textual scan of the 172 Python files in the retrieved tree; external consumers, dynamically generated code and runtime monkey-patching cannot be ruled out.

## Documentation CI checkpoint — 2026-12-20

- Latest documentation commits `23517e89601971aa2bd1e4e737576515b9e3c827`, `aa04fb52c90864148b1a1a4f45669e4aedf534d1` and `06f662863fb2974c7ff8c38550bc467217551c6a` each have a completed successful GitHub Actions run: `50611651034`, `50611635382` and `50611560609`.
- These are documentation/inventory commits; successful CI does not imply the legacy approval decision path has been closed or that an authenticator has been integrated.


## Legacy approval decision API fail-closed hardening — CI verified 2026-12-20

- Changed `SQLiteRepository.decide_approval` to an unconditional, immediate `StorageError("APPROVAL_REVIEW_AUTH_REQUIRED", ...)`.
- The legacy method preserves its signature temporarily for deterministic compatibility diagnostics, but it does not inspect arguments, read or mutate approval rows, start a transaction, validate an owner principal, or append audit records.
- The method docstring explains the security reason: owner-key authentication alone does not prove that the owner reviewed the exact human-readable approval envelope. A future route must bind a one-time challenge to the review digest and independent user presence.
- Updated `tests/test_sqlite_store.py`: valid, missing and revoked principals, rejection attempts and expired approvals all prove that the pending state and audit row count remain unchanged after the legacy call.
- Downstream consumption/outbox tests now use explicit SQL state setup confined to test fixtures only; no packaged Core decision API is exposed by this fixture.
- Post-approval consumption semantics are unchanged and continue to require an already-approved, unexpired approval bound to the immutable Action Snapshot.
- Code commit: `a56302ff688c0a61522e84486bf34dc5c8f830bb`; regression tests commit: `005e580bf15abc37294ecd063d8bbc95adce65d0`.
- GitHub Actions run `50612669673` completed successfully across all five jobs: isolated tests, Windows native, Windows package smoke, package wheel and MSIX manifest.
- The independent trusted-display/user-presence device remains unselected. No replacement decision API, challenge migration, approval UI, IPC, capability, Outbox, Worker, shell, network or real model egress was added.


## Approval Review Envelope timestamp contract hardening — implementation complete, CI pending

- In `jarvis_core/approval_review.py`, review generation is rejected when `generated_at < approval.created_at`, both at build time and envelope verification time.
- The envelope verifier now maps malformed, missing and timezone-naive timestamp values to stable `CoreValidationError("APPROVAL_REVIEW_TIMESTAMP_INVALID", ...)` rather than leaking the builder/storage-layer `StorageError` contract. Builder-side timestamp failures remain `StorageError`.
- Added regression coverage for each of the three timestamp fields (`created_at`, `expires_at`, `generated_at`) with malformed and timezone-naive values, plus the before-creation boundary.
- Code commit: `d80cd916d8cf428f6a531e2a4045f8cec4223829`; test commit: `f802c91286829a94dcff6633d990f5cafaa0fd51`.
- GitHub Actions run `50613144103`: Linux isolated tests, Windows native tests, Wheel/Package and MSIX manifest passed; Windows package smoke was still running at last inspection. Do not mark this change fully CI-verified until that fifth job succeeds.
- Updated `docs/APPROVAL_REVIEW_ENVELOPE_V0.1.md` to state that `review_digest` is an unkeyed checksum only: it is not a signature, does not prove Core provenance or trusted display, and can be recomputed by an actor who replaces both envelope and digest.
- No approval decision API, user-presence proof, trusted-display device, UI, IPC, capability, Outbox, Worker, shell, network, credentials or real model call was added.


## Approval Review timestamp hardening — CI verified

- Actions run `50613144103` completed successfully: all five jobs passed (Linux isolated tests, Windows native, Wheel/Package, MSIX manifest, Windows package smoke).
- Timestamp validation code commit `d80cd916d8cf428f6a531e2a4045f8cec4223829`; regression test commit `f802c91286829a94dcff6633d990f5cafaa0fd51`.
- The verifier normalizes malformed/missing/naive timestamp errors; generation cannot precede approval creation. The review digest remains an unkeyed checksum, not a signature or trusted-display proof.
- The subsequent read-snapshot transaction change is separate and pending Actions run `50613458067`; do not include it in the completed CI claim.


## Approval Review SQLite read-snapshot consistency — CI verified

- Actions run `50613458067` completed successfully: all five jobs passed (Linux isolated tests, Windows native, Wheel/Package, MSIX manifest, Windows package smoke).
- Builder now owns an explicit deferred SQLite read transaction for the complete approval row + persisted snapshot verification + binding checks + safe-preview construction. It commits on success and rolls back on exception.
- If the connection is already in a transaction, builder fails with `APPROVAL_REVIEW_TRANSACTION_ACTIVE`; it does not take over caller transaction ownership.
- Code commit `b57aba689835408a8feb1a807e7e03abd66ee45f`; tests commit `c86104e505fae5cff2f16ea4b53ebf025f7e9623`.
- This guarantees one consistent database snapshot while building the projection. It does not make a generated envelope current indefinitely and does not authorize a decision.


## 2026-12-20 最新进展：Approval Review stale-check CI 全绿
- GitHub Actions run `50613664883` 的五个 jobs 全部成功：Linux tests、Windows native、wheel/package、MSIX manifest、Windows package smoke。
- 本轮覆盖 `verify_echo_approval_review_is_current`：对既有 Review Envelope 重新读取当前审批与 Snapshot，并比较完整 payload 和 review digest；审批状态、expiry 或 snapshot identity 变化均拒绝为 stale。
- 此检查只提供只读、点时一致性判断，不是授权，也不能消除检查返回后立即发生的竞态。未来决策仍必须在同一个 `BEGIN IMMEDIATE` 事务中重新验证 Review、owner 身份、一次性挑战并原子写入审批决策与 Audit。
- 当前审批决策 API `SQLiteRepository.decide_approval` 已 fail-closed；owner key 本身不证明用户看到了精确动作。独立可信显示认证器尚未选定，因此不恢复任何审批变更入口。
- 当前没有新增 UI、IPC、挑战表、能力签发、Outbox、Worker、网络或真实动作执行。


## 2026-12-20 审批决策事务预审（设计更新）
- 源码复核了 `issue_owner_auth_challenge`、`redeem_owner_auth_challenge`、`AuthenticatedPrincipal`、`require_active_owner` 和 fail-closed 的 `decide_approval`。
- 现有通用 owner challenge 在 `BEGIN IMMEDIATE` 内校验当前 owner、一次性消费 challenge 并写 Audit；但签名 payload 只绑定 owner/challenge/nonce/时间，不绑定 approval、snapshot、review digest、意图决策或 owner key fingerprint，不能复用为审批挑战。
- 未来决策必须在同一 `BEGIN IMMEDIATE` 中重建精确 Review、重验当前 owner key、验证独立认证器的精确交易响应、消费挑战、更新 approval 和写 Audit；任一失败整体回滚。
- 新增可信时间问题：当前 repository 接收调用方传入的 `now`。时区校验不等于可信时钟；生产挑战需要 Core-owned clock、回拨处理和失效关闭规则。
- 仅更新设计文档 `docs/APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md`；未添加 schema、认证器、决策 API、UI、IPC 或执行能力。


## 2026-12-20 Core-owned time-source design checkpoint
- Source review found security-sensitive repository methods accept caller-provided `now`; timezone-aware parsing alone does not establish trusted time. Runtime also contains direct wall-clock reads, while Approval Review accepts an explicit `now` for deterministic construction.
- Added design-only `docs/CORE_OWNED_TIME_SOURCE_DESIGN_V0.1.md`: pair UTC wall time with monotonic elapsed time, centralize clock ownership in Runtime composition, latch rollback/discontinuity as unhealthy, and fail closed for approval challenge issue/redemption.
- Explicit limitation: local UTC + monotonic clocks and a SQLite high-water mark can detect accidental rollback, but cannot prove time against an administrator/kernel attacker or an attacker who can roll back all local state. Stronger assurance requires a separately selected trusted time authority.
- No code, migration, external time service, network, approval mutation or execution capability added.


## 2026-12-20 CoreClock primitive V0.1 — CI pending
- 新增 `jarvis_core/core_clock.py`：配对 UTC wall time 与 monotonic nanoseconds；校验时区感知时间和 monotonic 类型；检测 wall/monotonic 差值超容差、时钟回拨/前跳及 monotonic 不推进；异常状态进程内锁存；`require_healthy` 失效关闭。
- 新增 `tests/test_core_clock.py`：覆盖 UTC 标准化、naive 时间、回拨、前跳、小幅调整、monotonic 不推进、健康状态锁存、非法配置和非法 monotonic 值。
- 代码提交 `e2d528138885ec9a263ebd7de31f5989b8f45b2e`；测试提交 `aec055a48ee854b00e2c17721f1faf945585355e`。
- 当前仅为隔离的基础设施原语，尚未接入 Runtime、Owner Authentication、Approval Review 或任何授权流程；不解决跨进程重启的时钟回拨，也不是抵御管理员/kernel 攻击的可信时间源。
- 等待 GitHub Actions 五项矩阵验证；不得把提交视为测试通过。


## CoreClock V0.1 — CI 完整通过（2026-12-20）
- `jarvis_core/core_clock.py` 与 `tests/test_core_clock.py` 已提交；UTC wall clock + monotonic clock 配对检测，回拨/前跳/单调时钟不前进均触发进程内锁定的 unhealthy 状态。
- GitHub Actions run `50614275555` 与 `50614278503` 的五个 jobs 均已完成且成功：Linux tests、Windows native、MSIX manifest、package-wheel、Windows package smoke。
- 这只验证 CoreClock 独立模块；尚未接入 Runtime、Owner Auth、Credential、Approval Review 或数据库事务。时钟健康状态目前不跨重启持久化，也不防管理员/内核或数据库回滚攻击。


## CoreClock 调用点首轮盘点（2026-12-20，未完成）
- 已确认独立 CoreClock CI 完整通过（Actions `50614275555`、`50614278503` 均五个 jobs success）。
- 首轮检查 `runtime.py`：只读 Approval Inbox CLI 在生成展示快照时直接调用 `datetime.now(timezone.utc)`；这是展示时间，但应统一由 CoreClock 提供。
- `runtime_composition.py`：Inference audit `event_timestamp` 直接调用系统 wall clock；`run_inference` 同时接受调用方传入 `now` 和 `received_at`，后续需核实这些字段是否被信任、是否影响 deadline/安全决策。
- `sqlite_store.py`：模块级 `utc_now()` 直接读取系统 wall clock，目前用于 Migration 创建时间，以及 `recover_interrupted_tasks(now=None)` 的默认恢复时间。安全操作大多显式接收 `now`，必须逐个追踪调用方，不能仅替换 helper 就视为完成。
- `owner_auth.py`：principal 有效期、挑战签发/兑换和 live-owner 校验均接收调用方 `now`；`owner_identity.py` 解析传入时间并计算 challenge expiry。安全决策时间目前不是 CoreClock 强制注入。
- `credential_boundary.py`、`credential_resolver.py`、`credential_invocation.py`：permit 签发/消费与凭证审计操作接收调用方 `now`；需要追踪真实 Core 调用路径，并确保时间来自 CoreClock，而非模型/适配器/任意调用者。
- `approval_review.py`、`inference_request_builder.py`、`private_egress_preview.py`、`provider_acquisition_audit.py`、`provider_source_authenticity.py` 也接收 `now` 并用于 expiry/deadline/freshness 判断。
- 当前只完成高风险模块首轮抽样，不是全仓 exhaustive inventory；尚未修改这些调用点。CoreClock 尚未成为权威时间源，不能宣称时钟统一或安全时间已解决。


## CoreClock 调用点盘点第二轮（2026-12-20）
- 已核验上一轮文档提交 Actions run `50614836515`：Linux tests、Windows native、MSIX manifest、package-wheel、Windows package smoke 五个 jobs 全部 success。
- 新发现两处高风险隐式系统时钟回退：`jarvis_core/policy.py:evaluate_action` 的 `now` 可省略，审批验证会回退 `datetime.now(timezone.utc)`；`jarvis_core/provenance.py:verify_release_signature` 的 `now` 也可省略，并以系统 wall clock 判定 publisher trust root 有效期。这两处都属于授权/信任有效期判断，必须列为 CoreClock 接入优先级高项；本轮仅记录，未修改。
- `jarvis_core/operational_log.py:build_operational_event` 缺省时间直接读取系统时钟，当前看是日志时间戳，不是授权判定；应改为由 Runtime 提供统一事件时间，或明确标记为非安全时间。
- `jarvis_core/task_coordinator.py` 使用注入的 `self._clock()` 为任务 claim/pause/resume/priority 等持久化操作提供时间，是较好的 Core-owned seam；仍需核实构造器默认值是否安全以及所有 Runtime 组装路径是否都注入同一个 CoreClock。
- `jarvis_core/provider_handling_evidence.py`、`provider_acquisition_audit.py`、`provider_source_authenticity.py`、`approval_review.py`、`credential_boundary.py`、`owner_identity.py` 等均使用显式 `now` 参数计算证据/审批/凭证/挑战有效期；模块本身不读取系统时钟，但必须由可信 Core 调用方供时，不能接受模型/adapter/user 传入时间。
- `jarvis_core/runtime_composition.py:run_inference` 接收 `now` 与 `received_at` 并将其传入 Inference Builder；自身审计事件时间另行读取系统时钟。需要将 request receipt time 定义为 Core 接收时刻，禁止调用方伪造。
- `jarvis_core/sqlite_store.py:utc_now()` 直接读取系统时钟，用于 Migration applied_at；`recover_interrupted_tasks(now=None)` 默认回退到 `utc_now()`。恢复时间影响审计/状态记录，仍应统一供时，但优先级低于授权有效期。
- `jarvis_core/approval_inbox.py` 接收 `now` 并只用于展示过期状态；`jarvis_core/runtime.py` 的 CLI 调用处直接取系统时间。该路径是只读展示，不会改变审批状态或执行权限，但应统一时钟以避免 UI 时间不一致。
- `jarvis_core/provenance.py`、`jarvis_core/policy.py` 的可选 `now` 回退是当前发现的两处必须先消除隐式 wall-clock 依赖的风险点。尚未完成全仓所有生产文件与构造器调用路径的 exhaustive inventory；本记录明确为第二轮，不代表全仓完成。


## CoreClock 运行时接入计划 V0.1（设计文档）
- 新增 `docs/CORE_CLOCK_RUNTIME_INTEGRATION_PLAN_V0.1.md`，commit `6b5a38d15b9f814130ef6edf78c2d31c6acc99d7`。
- 第三轮确认：`TaskCoordinator.__init__` 默认 `clock=utc_now`；`CoreRuntimeComposition.create_task_coordinator` 构造时未显式注入 clock，因此实际 Runtime 路径仍会落回 SQLite Store 的系统 wall clock。当前 RuntimeComposition 没有 CoreClock ownership。
- 设计计划提出单个 Runtime-owned CoreClock、一次安全操作固定一份 reading、移除 Policy/Publisher Trust 的隐式 wall-clock fallback，并分阶段接入 Owner Auth、Approval、Credential、Inference/Egress、Provider Evidence/Acquisition，最后统一日志与展示时间。
- 这是设计计划，不是实现；没有修改任何运行时代码或授权行为。审批决定 API 仍保持 fail-closed。


## CoreClock Runtime Integration Phase 1 — implementation submitted (2026-12-20)
- Added one CoreClock instance owned by each CoreRuntimeComposition; the same object is reused for that Runtime lifetime.
- Added a required core_clock readiness check. Startup reads the clock and requires HEALTHY; clock unavailable or discontinuity causes readiness degradation rather than fallback to system time.
- create_task_coordinator now injects Runtime's _read_core_utc callback instead of allowing TaskCoordinator to fall back to sqlite_store.utc_now.
- The injected callback obtains one CoreClock reading and checks health before returning its UTC timestamp; a later clock anomaly fails the task operation closed.
- Added Runtime composition tests for clock ownership, readiness inclusion and TaskCoordinator clock injection.
- Code commit: a284eafb5f4baaa67b7fa5a843bab36bf8e902b4; test commits: a29f43c3d30440f95f9bb29488b334fad69ae83f and df6aaecf7926da70df7d6739a298db416449f22e.
- CI for these latest code/test commits has not yet been checked; do not call this phase CI-verified until all five jobs pass.
- Scope remains limited: Policy and Publisher Trust implicit time fallbacks, Owner Auth, Credential, Approval Review, inference/evidence/acquisition and storage timestamps are not yet migrated. No trusted external time source is added; CoreClock still cannot defend against host administrator/kernel manipulation or DB rollback.

- Initial CI run 50615346005 exposed one expected diagnostic-contract test update: CLI readiness now correctly reports the additional core_clock check. Updated tests/test_runtime.py in commit 99dd87bf3d13b3ad6499374eafe863fc7a43d272; the corrected commit's CI is pending. This was a test expectation mismatch, not a runtime test failure in the new clock injection itself.

- Windows CI run 50615405960 then exposed a second test-only issue: wall-clock discontinuity detection correctly latched unhealthy when long-running Windows CI elapsed between clock reads. Production fail-closed behavior was retained. Added a private CoreRuntimeComposition clock injection seam for trusted deterministic tests and switched restart/task-coordinator tests to a stable paired clock (code commit 823bd2015af66efb7a1a61ec3cf2071ebbc1b692; test commit 306be5d8b126aab1d9c42523ec26b358e399beeb). The corrected five-job run 50615530191 is in progress.

## CoreClock Runtime Phase 1 + security-time API hardening (2026-12-20)
- RuntimeComposition now owns one CoreClock, gates readiness on clock health, and injects Core-owned UTC time into TaskCoordinator. Code/test CI runs 50615115741 and 50615130993 passed all five jobs.
- Policy approval validation no longer falls back to datetime.now; an approval-bearing call without an explicit timezone-aware timestamp fails closed with POLICY_TRUSTED_TIME_REQUIRED / POLICY_TRUSTED_TIME_INVALID.
- Publisher trust-root validity no longer falls back to system wall time; signature verification requires an explicit timezone-aware timestamp and fails closed with PROVENANCE_TRUSTED_TIME_REQUIRED / PROVENANCE_TIME_INVALID.
- Added deterministic tests for missing trusted time and updated provenance signature tests to supply a fixed timestamp.
- Latest code/test commits: 5819cdc5f49d33ebc533d5d4e52e570b9ac4e5cc, f6c6d3cbef2165c7a3a706bb7b5caedfe1d43293, d2337af14d1316ff2abe0b8f757cd0d200c36aff, a60cfe95a84b4120b7d72e665f80d89f10ef1afd. Five-job CI for this hardening is pending; do not call it verified until complete.
- Scope: this hardens helper APIs but does not yet prove production callers supply the Runtime-owned CoreClock. The full production caller graph still needs inspection and migration. No worker, approval decision, IPC, shell, network or real model egress enabled.


## CoreClock 安全时间接线 Phase 2 — 进展（2026-12-20）
- Policy 与 Provenance 的显式可信时间要求及 Artifact Inspection 包装层改造，最终测试提交 `a0020a7f86d300e60705be9e6bbbef6188cf922f` 对应 Actions run `50617460405`（#1566）五个 jobs 全部 success。此前中间提交 #1562/#1565 的测试失败已由后续测试修正覆盖；以 #1566 为当前验证结果。
- `verify_and_inspect_skill_archive` 现在要求 timezone-aware `now`，并在缺失/无效时以稳定的 `ARTIFACT_TRUSTED_TIME_REQUIRED` 失败；签名测试统一使用固定 UTC 时间。
- 继续追踪发现 `SQLiteTaskRepository.ingest_verified_skill_artifact` 是仓库内唯一生产签名验证调用链：它从调用方接收 `now`，在 ZIP inspection 前及 `BEGIN IMMEDIATE` 内重验时复用同一时间值。该值目前尚未由 Runtime CoreClock 强制产生；需要新增 Core-owned ingestion facade/接口接线，不能把 Repository 的参数视为可信时间证明。
- `evaluate_action` 目前仍是 Policy helper；本轮抽查的生产 Runtime/Repository 路径未发现生产调用。其缺少时间时已 fail-closed，但全仓调用者图仍需进一步确认。
- 发现 `CoreRuntimeComposition.run_inference` 仍接收调用者提供的 `now` / `received_at`，且审计时间另取系统 wall clock。已移除这两个外部时间参数，改为在 READY 门禁后读取同一份 Runtime-owned CoreClock UTC 时间，同时用于 Inference Builder 的 `now`、`received_at` 和 Runtime inference audit timestamp。对应代码 commit `d91a667894639dbc6188e7f3ed4d270d5b159722`，测试 commit `06a28d92329de64eac0d6a533def6a27ba605d53`。
- Inference 时间接线 Actions run `50617810231`（#1567）已排队，尚未验证；不能标记通过。
- 本轮仍未完成全仓 exhaustive call graph。Owner Auth、Credential、Approval Review、Private Egress、Provider Evidence/Acquisition 的显式时间参数仍需由 Core-owned facade 固定供时；CLI inbox 展示与 Runtime audit 还有独立系统时钟读取待迁移。
- 未启用 Worker、IPC、shell、外网、真实 Provider SDK/API、模型请求或审批决策。


## CoreClock Phase 2 — Inference CI 完成、制品入口接线提交（2026-12-20）
- Runtime inference 时间接线代码/测试的最终文档提交对应 Actions #1569（run `50617853937`），五个 jobs 全部 success。
- 后续 docs 提交对应 Actions #1570（run `50617858948`），五个 jobs 全部 success。
- 新增 `CoreRuntimeComposition.ingest_verified_skill_artifact`：仅 READY 状态可调用；接口不接收 `now`；Core 从 Runtime-owned CoreClock 读取一次 UTC 时间，覆盖审计 timestamp，并将同一时间传入 Repository，使 Archive Inspection、事务内 trust-root revalidation、registry/provenance/audit 时间一致。
- 对应 Runtime 代码 commit `f2ab5e2750922bde3f1e7d9c2b90d05b2c7bc67b`，测试 commit `f1bcc7036955873fb329f2c66dfd82e0f0ceb4b3`。该 facade 的五 job CI 尚未确认。
- 底层 Repository primitive 仍保留显式 `now` 参数；生产调用应只经 Runtime facade。仍需检查所有调用点并收紧低层调用面。
- Owner Auth、Credential、Approval Review、Private Egress、Provider Evidence/Acquisition 时间入口仍待接线；全仓系统时钟扫描尚未 exhaustive。
- 未启用 Worker、IPC、shell、外网、真实 Provider SDK/API、模型请求或审批决策。


## Artifact ingestion facade CI 修正记录（2026-12-20）
- 首次五 job CI run `50618089101`（#1572）中，Linux test 与 Windows native 均因测试期望时间字符串格式不一致失败；实际 CoreClock 输出含固定六位微秒（`2026-12-20T00:00:00.000000Z`），不是生产逻辑失败。
- 已修正测试断言以匹配 CoreClock 的标准输出格式，测试提交 `c70f0d0c8a19767a9eb8e487a0ebfa1e72eb3925`。对应 Actions run `50618181133`（#1575）正在运行，尚未完成五项验证。


## CoreClock Artifact Ingestion CI — verified; Owner Auth facade submitted（2026-12-20）
- Artifact ingestion facade 的修正提交 `c70f0d0c8a19767a9eb8e487a0ebfa1e72eb3925` 对应 Actions #1575（run `50618181133`）五个 jobs 全部 success：Linux test、Windows native、MSIX manifest、package-wheel、Windows package smoke。
- #1572 的唯一失败是测试断言没有包含 CoreClock 的六位微秒格式；已修正，#1575 完整通过。
- 新增 Runtime-owned Owner Authentication seam：READY 后绑定单一 `OwnerAuthenticationService` 与 Core-owned `SQLiteTaskRepository`；challenge issue 与 challenge redeem 不接受调用方时间，均使用一次 Runtime CoreClock reading；审计 timestamp 同样由 Core 覆盖。代码 commit `72062aa2780d7c35dec9803493c59f333196aa1d`，测试 commit `bcf4e90242d9f99b6f21d13abca0c282b6fa6cb6`，CI 尚待确认。
- 此阶段只覆盖 Owner challenge issue/redeem 的时间来源。`require_current_owner` 仍必须在未来的特定受保护数据库事务内重验，不提供脱离事务的通用授权捷径；Owner Auth 仍不等同于对具体动作 review digest 的独立用户确认。


## Owner Authentication CoreClock facade — CI 状态（2026-12-20）
- Runtime Owner Auth facade 代码提交 `72062aa2780d7c35dec9803493c59f333196aa1d` 对应 Actions #1578（run `50618253893`）五个 jobs 全部 success。
- 测试提交 `bcf4e90242d9f99b6f21d13abca0c282b6fa6cb6` 对应 Actions #1579（run `50618267783`）：Linux test、Windows native、MSIX manifest、package-wheel 已 success；Windows package smoke 尚在运行。待五项全完成后才能把代码+测试整体标记为 CI verified。
- 新增 Runtime 只持有一个 OwnerAuthenticationService 的组装入口；challenge issue/redeem 都在 Runtime READY 后执行，CoreClock 时间替代外部时间，并覆盖 audit timestamp。尚未提供脱离事务的 owner-current 检查包装，也未将任何审批决定重新开放。

- 后续轮询确认 Actions #1579（run `50618267783`）Windows package smoke 也已 success；因此 Owner Auth facade 代码与测试五个 jobs 全部通过。验证覆盖 Linux test、Windows native、MSIX manifest、package-wheel、Windows package smoke。


## CoreClock Credential Invocation Runtime Facade (2026-12-20)
- Added Runtime-owned binding for one trusted `CoreCredentialInvoker`, configured only while Core is STOPPED.
- Added READY-gated `invoke_credential_operation`; Runtime reads exactly one healthy CoreClock UTC instant and supplies it to the invoker for permit consumption and metadata-only credential audit.
- Caller-supplied `now` is not accepted. Runtime maps failures to sanitized stable composition errors.
- The callback remains a trusted synchronous Core-only boundary; it must never be a model, plugin, CLI or provider-adapter callback. No credential is issued, provisioned or exposed by this facade.
- Test commit `67aa28fc658c292b3b1ef9171179f3f714d5a9d2`; code commit `e3e80a2e220f83accf8fdc2f50c69b7530f8651d`.
- CI first attempt exposed two integration omissions (Runtime field initialization and imports); both were corrected in follow-up commits. A second CI run exposed an inverted STOPPED-configuration test expectation; corrected. Latest validation is Actions run `50619308835`, queued/in progress at last inspection; do not call this verified until all five jobs pass.
- Permit issuance still requires its own Runtime-owned time facade; this change only centralizes invocation/consumption time.
- No real provider SDK, network, model request, worker, IPC, shell, approval decision or execution enabled.


## CoreClock Credential Permit Issuance Facade (2026-12-20)
- Added CoreCredentialInvoker.issue_permit: pins the confirmed binding, checks exact provider credential reference, derives expiry from the Core-supplied UTC instant, and limits permit TTL to 1..120 seconds.
- Added Runtime READY-only issue_credential_permit(provider_id, request_id, ttl_seconds): caller supplies only provider ID/request ID/short TTL; Runtime pins the ProviderRegistry snapshot, resolves the exact enabled metadata record, reads CoreClock once, and delegates permit issuance while registry and binding state are stable.
- Runtime no longer reaches into invoker private audit fields; CoreCredentialInvoker.audit_snapshot exposes only immutable metadata.
- Added unit tests for binding scope, TTL, expiry and Runtime registry/time sourcing. Test commit: 5b7850de8eac180ead58faf8a4390084098242b5; Runtime facade commit: 497010e42dc0d2422f212e1bded4e1a137f38501; test commit: b93f5d21e3f75df9ec74d6cfea9726b8eadc4a9d.
- CI status: latest implementation/test commits have not yet been confirmed by all five GitHub Actions jobs.
- Limitations: the invoker remains explicitly configured by trusted composition code; this does not add credential onboarding, native secret provisioning, provider SDK/HTTP, model egress or worker execution.


## CoreClock Credential Permit Issuance — CI verified (2026-12-20)
- Credential permit issue and Runtime facade implementation/tests are verified: Actions run 50619600751 and 50619613644 each passed all five jobs.
- Runtime only accepts provider_id/request_id/ttl_seconds, pins the live provider registry record, reads CoreClock once, and invokes the binding-pinned issuer. TTL is capped at 120 seconds; permit includes exact provider config and binding revisions.
- Runtime credential audit view now uses the invoker's immutable audit_snapshot property.


## Runtime CoreClock Approval Review Facade (2026-12-20)
- Added READY-only Runtime wrappers for the exact fixture-only echo review builder and stale-envelope checker. Both use the Runtime-bound SQLiteTaskRepository and one CoreClock UTC instant; callers cannot supply now.
- The wrappers preserve the review builder's own SQLite read transaction and the stale check's fresh read snapshot. They do not decide approvals, mutate tickets, issue capabilities or execute actions.
- Initial implementation and test CI runs 50619696956 and 50619715472 each passed all five jobs. Follow-up naming hardening makes the facade names explicitly echo-fixture-only and maps clock failures to RUNTIME_CLOCK_UNAVAILABLE. The rename exposed one stale test method call in Actions runs 50619775200/50619782376; that test reference has been corrected in commit 9697b065976562fa21955010ef6a595d852a1404, whose CI is queued.
- CanonicalActionInput remains a trusted transient Core input. The wrapper is not a public UI/CLI/model entry point; no raw parameters or data scope are reconstructed from digests.

- Follow-up source review caught a duplicate unreachable CoreClock exception clause in the builder and a missing explicit clock-error mapping in the stale-check wrapper. Corrected in commit 967d6dbb24ee80a908617746da92e8927ba62cfb; its Actions run is queued. The latest commit, not earlier green test runs, is the validation target.


## Core Action Source Provenance Design V0.1（2026-12-20）
- Runtime echo-review facade 修正提交 `d65185f2ec0af9395821b82d7097a071cc15d220` 对应 Actions run `50620572030`，五个 jobs 全部 success：Linux tests、Windows native、package-wheel、MSIX manifest、Windows package smoke。
- 新增 `docs/CORE_ACTION_SOURCE_PROVENANCE_DESIGN_V0.1.md`（commit `8d1c71bd500830bd2ce253f5419a76b35fed86bc`），明确 `task_steps.input_json` 只是可能包含模型规划内容的不可信 proposal，持久化不提升信任等级。
- 发现当前 `build_echo_approval_review` 接收 transient `CanonicalActionInput`；类型/摘要校验只能证明结构一致，不能证明输入由 Core 根据 task/step/session、已启用 manifest、权限 grants 和 Policy 自己构建。不得将它作为 UI/模型/插件/CLI 的公共入口。
- 设计先限定于无副作用的 echo fixture：未来 resolver 只接受 task_id/step_id，从同一 SQLite read snapshot 解析 task/step/session，并严格解析唯一 message 字段；拒绝重复 JSON key、NaN/Infinity、额外字段、错误状态和任何外部权限。Fixture 不进入生产 skill registry，不获得 dispatch 路由。
- 生产 Action Snapshot 路径仍未实现。通用生产 resolver 必须绑定 Core registry manifest digest、实时 session grants、Core operation catalogue、Policy、CoreClock，并在写事务中重验任务/步骤/manifest/grants，原子持久化 snapshot 与 audit。
- 本阶段只提交设计，不新增代码、migration、UI、approval decision、capability、Outbox、Worker、IPC、shell、network 或 model egress。


## 2026-12-20：Fixture-only Core Action Source Resolver V0.1

- 新增 `jarvis_core/action_source.py`：只接受 `task_id` / `step_id`，在独立 SQLite deferred read transaction 中一次性读取 task、request、session、step；要求 task 与 step 均为 ready、未取消、task version 有效，且 session/request 关联完整。
- `task_steps.input_json` 明确按不可信 proposal 解析：限制 UTF-8 输入大小和 JSON 深度；拒绝重复 JSON key、NaN/Infinity、格式错误、额外字段、无效 Unicode、控制字符、双向文本控制、疑似秘密内容及超长 message。
- Core 固定派生 `jarvis.test.echo@0.1`、`jarvis.test.echo` operation、`dry-run://echo` target；只生成一个 message 参数，data scope 固定为 local_only、无权限、无网络、无外部服务。Step JSON 不可提供或覆盖这些权威字段。
- 新增 Runtime READY-only facade；必须先绑定 Core-owned SQLiteTaskRepository，并通过 Runtime CoreClock 健康检查。调用者不能传入 CanonicalActionInput 或授权时间。
- 新增 adversarial tests 与 Runtime facade tests，覆盖重复键、非有限数、额外 authority 字段、错误状态/身份、输入限制、只读副作用及 Runtime gate。
- 该实现仍是 provenance plumbing fixture：不创建 Action Snapshot/approval，不做 Policy 授权，不签发 capability，不写 Outbox，不 dispatch，不执行，不启动 Worker/IPC，不访问网络或模型。
- 首轮 Actions 对早期测试 fixture 的转义错误如实失败；修正 newline/bidi 测试后，Actions run `50622109758` 的 Linux isolated test、package-wheel、MSIX manifest 已成功，Windows native 与 Windows package smoke 当时仍在运行。必须等待最后两个 jobs 全部完成后才能标记整体 CI verified。


## Fixture-only Core Action Source Resolver V0.1 — 最终 CI 状态

- Resolver、Runtime facade、adversarial tests 与公开的 fixture message validator 已提交。
- 首轮 CI 失败只涉及测试字符串转义（换行和 bidi 控制字符未真正进入解析后的 message）；按 Windows/Linux 两个平台日志修正后重新运行。
- Actions run `50622109758`（resolver + tests）五个 jobs 全部成功。
- 随后的 validator API cleanup Actions run `50622230438` 五个 jobs 全部成功：Linux tests、Windows native、package-wheel、Windows package smoke、MSIX manifest。
- 文档更新 Actions runs `50622184479`、`50622188492` 五个 jobs 全部成功。
- 当前实现仅完成 fixture proposal 的只读 provenance 解析与 Core facade。尚未从 resolver 自动构造 Safe Preview / Action Snapshot；未创建审批、capability、Outbox 或任何执行路径。


## 2026-12-20：Fixture source → ephemeral Safe Preview V0.1

- 新增 `build_echo_safe_preview_from_source`：仅接受 Core resolver 产生的 fixture source；重新验证 canonical input 与固定 skill/version/operation/target。
- 使用版本化、Core-owned fixture catalogue 计算稳定 SHA-256 digest；该 digest 仅标识测试 fixture catalogue，不是签名 publisher manifest，也不代表 production registry trust。
- 从 source 构造 transient ActionSnapshot，再构造 SafePreviewProjection；固定 `local_only`、L1、reversible、`approval_required`。这里的 `approval_required` 是保守的 preview-only fixture 标记，不是已创建审批或真实 Policy 授权结果。
- Runtime 新增 READY-only `build_echo_safe_preview_for_step(task_id, step_id)`；Runtime CoreClock 提供创建时间；Runtime 不再公开返回原始 `CanonicalActionInput` 的 source resolver facade。
- Preview 完全在内存中生成；没有 Snapshot 持久化、Approval 写入、Capability、Outbox、Dispatch、Worker、IPC、shell、网络或模型调用。
- adversarial tests 覆盖 forged operation/target、source input、Core catalogue digest、只读 DB 和 Runtime READY/CoreClock 门禁。
- Actions run `50622473775` 五个 jobs 全部成功：Linux tests、Windows native、package-wheel、Windows package smoke、MSIX manifest。
- 仍需单独设计 source/snapshot/approval 在同一 SQLite read snapshot 中的一致性；不能将当前 ephemeral preview 当作审批授权或执行准备。


## 2026-12-20：Source-bound Approval Review V0.1 — CI verified

- 新增 source-driven read-only review builder：只接受 approval_id/task_id/step_id，由 Core 在同一个 SQLite deferred read transaction 内解析当前 task/step/session、读取当前不可信 step proposal、核验 pending approval 和持久化 Action Snapshot，并重建 Safe Preview。
- 要求 task 为 ready 或 awaiting_approval、step 为 ready、未取消；step 的精确 skill/version 必须是 fixture；输入参数摘要必须与 persisted Action Snapshot 完全一致；approval/snapshot/task/step/session 全部绑定一致。
- Preview 的 manifest digest 必须匹配固定 Core fixture catalogue digest；不接受任意 step/approval 声明的 manifest/operation/target/permissions。
- 新增 source-bound stale-check：重新在单一 read snapshot 中解析 source + approval + snapshot；在原 envelope 的 generated_at 重建 digest，同时用当前 CoreClock 时间单独校验 expiry，避免时间自然前进导致合法 review 被误判 stale。
- Runtime 新增 READY-only source-bound review build/current-check facade；调用者不能传入 CanonicalActionInput 或 now。旧的 caller-supplied CanonicalActionInput review facade 已改为 fail-closed，返回 `RUNTIME_APPROVAL_SOURCE_REQUIRED`。
- 新增测试覆盖同一事务、source input 修改、task/step 状态、approval 状态、awaiting_approval、取消、过期、stale check 和只读副作用。
- Actions run `50622988599` 五个 jobs 全部成功：Linux tests、Windows native、package-wheel、Windows package smoke、MSIX manifest。
- 该阶段仍然只生成/核验 review envelope；没有批准/拒绝 API、review-bound challenge 消费、Capability、Outbox、Dispatch 或执行。


## Continuity and current hand-off (2026-12-20)
- Durable cross-conversation record: `docs/PROJECT_CONTINUITY.md`.
- Latest verified source-bound approval review CI: Actions run `50622988599`, five jobs successful.
- Current safe next focus: review-bound decision challenge and independent authenticator/trusted-display threat model. Approval decisions remain fail-closed; no real execution boundary is opened.


## Approval challenge protocol review (2026-12-20)
- Added `docs/APPROVAL_DECISION_CHALLENGE_PROTOCOL_REVIEW_V0.1.md` (design review only).
- Review identifies required state machine, exact challenge binding, atomic issue/redeem transaction boundaries, and adversarial cases.
- Implementation is blocked on independent trusted-display authenticator selection and production-grade review schema. No device is assumed.
- No approval decision API, migration, UI, IPC, capability, Outbox, worker, network or execution was enabled.
- Documentation CI for the continuity/status commits was still in progress at last check; verify before claiming completion.


## Trusted transaction display contract (2026-12-20)
- Added device-neutral design document `docs/TRUSTED_TRANSACTION_DISPLAY_CONTRACT_V0.1.md`.
- It defines the authenticated payload, minimum decision display, deliberate user action, response binding and device evaluation checklist.
- No device is selected or assumed available; approval decisions remain fail-closed.


## Production action preparation boundary review (2026-12-20)

- Added `docs/PRODUCTION_ACTION_PREPARATION_DESIGN_V0.1.md` after source review of fixture resolver, approval review, Action Snapshot, Policy, registry/provenance, owner skill review and session/grant schema.
- Production generalization is blocked on explicit session lifecycle, Core operation catalogue/input schema, typed resource scope handling, and complete Action Snapshot evidence bindings.
- Current sessions schema has no active/revoked lifecycle; last_active_at is telemetry only and is not an authorization lease.
- No production resolver, schema migration, approval decision, capability, Outbox, Worker, IPC, shell, network or execution was enabled.
- Prior continuity/status/display documentation runs `50623657687`, `50623643718`, `50623650812` completed with five jobs successful each. The new production-design commit CI is not yet verified.


## Core Session Lifecycle V0.1 design (2026-12-20)
- Added `docs/CORE_SESSION_LIFECYCLE_DESIGN_V0.1.md` (design only).
- Session schema gap documented: current table has no lifecycle state; proposed terminal close/revoke semantics atomically revoke active grants and invalidate dependent reviews.
- No expiry is inferred from last_active_at. No migration or runtime behavior changed.


## Core Operation Catalogue V0.1 design (2026-12-20)
- Added `docs/CORE_OPERATION_CATALOGUE_DESIGN_V0.1.md` (design only): Core-owned operation IDs, exact input schema, typed target resolver, manifest agreement, Core-authored preview labels and revision invalidation.
- Added `docs/CORE_SESSION_LIFECYCLE_DESIGN_V0.1.md` (design only): monotonic active → closed/revoked lifecycle, atomic grant revocation, same-transaction checks; expiry semantics intentionally unresolved.
- Added `docs/PRODUCTION_ACTION_PREPARATION_DESIGN_V0.1.md` (design only): production prepare transaction and required evidence binding.
- Actions run `50624017870` for production preparation design passed all five jobs. Session lifecycle and subsequent docs CI must still be checked.


## CI follow-up (2026-12-20)
- Production action preparation design: run `50624017870`, five jobs successful.
- Core Session Lifecycle design: run `50624093572`, five jobs successful.
- Core Operation Catalogue and latest continuity/status docs CI remain pending/in progress at last check.


## 2026-12-20 — 最新进展

- 新增 `docs/ACTION_SNAPSHOT_V0.2_EVIDENCE_BINDING_DESIGN.md`，定义 Action Snapshot V0.2 完整类型化证据绑定：任务/步骤/请求来源版本、Session 生命周期、Core Operation Catalogue、Manifest/Artifact/Provenance/Trust Root/Owner Review、Grant Set、Policy、CoreClock 与规范化动作摘要。
- 明确 V0.1 记录保持原样，不伪造回填证据；V0.2 需统一更新 verifier、Approval Inbox、Review Envelope、Challenge、未来 Dispatch freshness checks。
- 本次仅设计文档，无 migration/代码/真实执行授权。
- 文档 CI：#50624165853、#50624179836、#50624187198、#50624195398 均五个 jobs 全部 success。
- 下一步：检查迁移编号与全部 snapshot/approval 消费点，确定规范序列化和测试向量，再实现纯 V0.2 类型/verifier。


## 补充审查发现（2026-12-20）

- Migration 目录目前连续到 013，014 是当前下一个可用编号；真正实现前仍需再次核对。
- 已检查 snapshot、SQLite approval binding/consume、Approval Inbox、fixture-only Review/Source Resolver、Dispatcher 和相关测试入口。
- 发现 Approval Inbox 当前的 `verified` 仅代表 V0.1 checksum/binding 完整性，不等于生产来源/签名/信任链已验证。V0.2 必须拆分 integrity/profile/evidence 状态，不能继续混用一个 verified 标签。
- `consume_approval_and_prepare_invocation` 涉及 approval consumption、invocation、Outbox 与 capability，是必须纳入统一 V0.2 gate 的安全边界；目前未启用真实执行。
- 新发现已写入 Action Snapshot V0.2 设计文档第 13 节。


## 2026-12-20 — V0.2 序列化基础实现

- 新增 `jarvis_core/action_snapshot_v02_canonical.py`：实现 V0.2 域分离 SHA-256、确定性 UTF-8 JSON、NFC 校验、重复键/非有限数字/浮点数拒绝、深度/大小/数组边界，以及严格 canonical bytes 解析。
- 新增 `tests/test_action_snapshot_v02_canonical.py`，覆盖顺序一致性、重复键、NaN、浮点数、Unicode、schema 版本和摘要格式。
- 这是纯序列化基础，不是完整证据 Schema/Verifier；不包含权限、持久化或执行路径。


## 2026-12-20 — Action Snapshot V0.2 typed evidence schema

- GitHub Actions run #50624765197 已核验：五个 jobs（test、windows-native、package-wheel、msix-manifest、windows-package-smoke）全部 completed/success。
- 新增 `jarvis_core/action_snapshot_v02.py` 与 `tests/test_action_snapshot_v02_schema.py`。实现 exact envelope/section keys、source/session/catalogue/provenance/grants/policy/CoreClock 字段类型约束、digest/ID/revision/timestamp 校验及跨 section identity/privacy/decision consistency。
- 该层只做结构验证并返回 immutable typed envelope 与完整 canonical integrity digest；明确不是来源认证、信任链验证或执行授权。未新增 migration、生产 resolver、approval/dispatch/worker/IPC/network/execution。
- 新增 schema 代码与测试提交后，仍需核验其 Actions 全部 jobs；不把前一轮 canonical-only CI 当成本轮 schema CI。


## V0.2 typed evidence validator — follow-up

- jarvis_core/action_snapshot_v02.py 已进一步递归冻结 payload/evidence（mapping proxy + tuple），避免验证后嵌套数组仍可被调用方修改。
- 增加 grant-set digest 重算：按规范化 active grant records 重新计算域分离 digest，与声明 digest 不一致即拒绝；新增 mismatch 测试。
- schema 初始提交对应 Actions run #50624973391 五个 jobs 全部 success；后续 deep-freeze 与 grant digest 更新分别触发新 run，当前待完成核验。
- 当前仍是纯结构/完整性验证，不认证签名、publisher、trust root 或数据库实时状态。


## 2026-12-20 — V0.2 evidence digest and pure verifier

- 已核验 Actions run #50625152672：五个 jobs 全部 completed/success（对应此前 typed schema/deep-freeze/grant digest 基线）。
- 新增 evidence.section_digests 精确摘要表：每个 source/session/catalogue/provenance/grants/policy/clock 分区都按名称域分离重算 SHA-256，任何摘要不匹配或缺失/多余分区均拒绝。
- 新增 verify_action_snapshot_v02_bytes(raw)：先验证 canonical UTF-8 JSON 字节，再验证 typed schema、grant digest、section digests 和跨字段关系，返回递归不可变结果。
- 新增对应篡改测试；这些最新提交的 CI 尚未确认，不提前宣称通过。
- 该 verifier 仍只验证规范化完整性和结构，不验证签名、publisher/trust-root 真伪、live DB freshness 或授权。


## V0.2 source request identity binding

- Action envelope 增加 request_id，并要求与 Source evidence 的 request_id 精确一致；source/task/step 三元身份现在统一绑定，避免请求上下文被替换而 task/step ID 保持不变。
- 新增 request identity mismatch 测试。
- Actions #50625707177 已全部五 jobs success，覆盖 per-section digest 与纯 byte verifier 的前一提交；request_id binding 的新提交尚未取得独立 CI 结果。


## V0.2 preparation-time consistency checks

- Active grant records now require granted_at <= action.created_at and, when expires_at exists, expires_at > action.created_at; expired or future-issued grants are rejected from the active set.
- action.created_at must exactly equal the bound CoreClock wall_time_utc observation; added tests for grant time-window violations and clock timestamp mismatch.
- Latest relevant run #50625893142: test and msix-manifest completed success; windows-native, package-wheel and windows-package-smoke were still running at last check. It covers the byte verifier, request identity and grant-window changes up to its checkout commit, but not the newest CoreClock timestamp consistency change. Newest CI status remains unconfirmed.


## V0.2 temporal checks — CI confirmation and V0.1 inbox wording

- Actions run #50625933822 已五个 jobs 全部 completed/success，覆盖 grant 有效时间窗、CoreClock/action 时间一致性和相应测试。
- Actions run #50625957114（文档更新）五个 jobs 全部 success。
- 修正 Approval Inbox 对 V0.1 的过度表述：绑定/校验成功现在显示 `v01_integrity_verified`，并附带 `v01_integrity_only_not_provenance_verified` warning；不再用含混的 `verified` 让人误以为生产来源已认证。
- 新 inbox 标签及测试已提交，独立 CI 仍待确认。


## V0.2 live evidence availability audit

- 新增 `docs/ACTION_SNAPSHOT_V02_LIVE_EVIDENCE_AVAILABILITY.md`，逐表核对 migrations 001–013 与 Core source。
- 关键阻塞：sessions 缺少 lifecycle/status revision；task_steps 缺少 step_version；permission grants 缺少 revision/expiry；无持久化生产 operation catalogue、policy revision/config record；CoreClock 仅进程内；trust root 无显式 revision。现有 provenance/owner-review 表有数据字段，但仍须真正验证签名、live trust/revocation 和关联摘要。
- 因此当前不能实现可信的 production live evidence loader 或 production V0.2 preparation；禁止把 updated_at、row existence 或 digest 字符串冒充 revision/active state/authentication。
- 新审计只读、文档化；没有创建 Migration 014 或更改执行边界。


## V0.1 inbox correction and Migration 014 design gate

- Actions run #50626129516 已五个 jobs 全部 completed/success；此 run 覆盖 Approval Inbox 的 `v01_integrity_verified` / `v01_integrity_only_not_provenance_verified` 状态修正，以及 live evidence audit 文档。
- 新增 `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md`：明确旧 sessions/steps/grants/trust roots 采用 legacy_unknown/0，不虚构历史版本；新记录显式从 1 开始；定义 session lifecycle、proposal_revision、grant expiry/revision、trust-root revision、immutable operation catalogue 和 policy revision 的设计门槛。
- Migration 014 仍未创建或应用；设计文档提交触发 Actions #50626244490，当前 queued/in progress，待核验。



## 2026-12-20 — Migration 014 repository write-callsite audit
- Migration 014 remains design-only; no SQL migration has been created or applied.
- GitHub Actions run `50626244490` completed successfully: `test`, `windows-native`, `msix-manifest`, `package-wheel`, and `windows-package-smoke` all succeeded.
- Static source audit identified the production write surface: session rows and task-step proposals currently have no Core repository creation API; task-step writes found in Core are dispatch/recovery status transitions only. Session/task-step INSERTs are currently test fixtures.
- Grants have audited create/revoke APIs, but active-grant readers and dispatch revalidation currently filter revocation only; expiry/revision must be wired consistently.
- Trust-root enrollment is implemented with an append-only added event; no Core-owned trust-root revocation method was found in the audited source. Registry staging has two insertion paths; provenance and owner reviews are append-only.
- Updated `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md` with the detailed inventory and explicit audit boundary. Next gate: review repository public methods and callers, design missing session/task-step creation and trust-root revocation APIs, then finalize migration semantics before authoring SQL.


## 2026-12-20 — Core evidence repository API contracts
- Confirmed Actions run `50626609951` completed successfully across all five jobs.
- Expanded `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md` with proposed Core-only APIs for session creation/lifecycle, atomic request/task/step proposal creation and revisioned replacement, trust-root revocation, and grant expiry/revision semantics.
- Explicitly preserved legacy rows as revision zero/unknown; new Core-created evidence starts at revision one. No synthetic legacy lifecycle, expiry, provenance, or revision facts are inferred.
- Defined CAS, atomic audit/event, rollback, race, read-path parity, V0.1 byte-preservation, and no-external-calls-in-transaction test gates.
- No Migration 014 SQL or runtime API implementation has been created. Next: map each proposed API to current callers and fixtures; produce the migration/test matrix before SQL authoring.


## 2026-12-20 — Migration 014 test matrix
- Added a six-area migration/test matrix to `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md`: sessions, request/task/step proposals, permission grants, publisher trust roots/events, immutable operation catalogue, and immutable policy revisions.
- Specified revision-zero legacy treatment, revision-one new Core records, exact read-path/CAS/rollback/concurrency requirements, SQLite compatibility checks, and staged schema/API rollout.
- No SQL or runtime APIs have been implemented. V0.2 production preparation remains disabled pending live evidence loading and final transactional rechecks.
- Latest CI run for the preceding API-contract design commit `50626910899`: test and MSIX jobs passed; package-wheel, Windows-native, and Windows package smoke were still running at last check. The migration-matrix commit and subsequent continuity updates have their own CI runs queued/pending.


## 2026-12-20 — Migration 014 concrete repository/caller map
- Rechecked queued Actions runs #50626977446, #50626991771, #50626997677 and #50627002321: all five jobs in each run completed successfully.
- Completed a focused method-level review of `SQLiteTaskRepository` and related tests; details are in Section 11 of `docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md`.
- Exact grant-table SELECT sites in `sqlite_store.py`: `claim_next_outbox` dispatch-time permission revalidation and `get_active_session_permissions`. Both currently filter only `revoked_at IS NULL`; expiry/revision/legacy rules must be unified. Earlier “at least three” wording is narrowed to two direct SELECTs in this file; repository-wide callers still need a final scan.
- Exact trust-root methods: `add_skill_trust_root`, `get_skill_trust_root`, and `ingest_verified_skill_artifact`. Ingestion already re-reads and re-verifies the trust root inside `BEGIN IMMEDIATE`, but does not bind an explicit root revision or ordered revocation-event history. No Core-owned revoke method exists.
- Exact registry insertion paths: `stage_skill_manifest` and the staged-row branch of `ingest_verified_skill_artifact`. Owner reviews remain append-only. Session and step proposal creation APIs are absent; dispatch/recovery writes only workflow state and must not alter proposal revision.
- No Migration 014 SQL or runtime API implementation was created. Next gate: repository-wide direct-table/wrapper search, migration-runner SQLite compatibility review, and final transaction/rollback design before SQL authoring.


## 2026-12-20 — Migration runner / SQLite compatibility gate
- Reviewed production `apply_migrations`: contiguous version/checksum enforcement, per-migration `BEGIN IMMEDIATE`, statement-by-statement execution, and rollback of failed DDL + metadata.
- Confirmed rollback is failure atomicity, not a post-deployment downgrade path; a sequence of pending migrations commits each version separately.
- `connect_database` requires foreign keys and SQLite JSON1; package metadata requires Python >=3.12 but does not declare a minimum SQLite version.
- Existing tests cover checksum drift, version gaps, idempotence and failed-DDL rollback; Migration 014 must add tests through the production runner and record actual SQLite versions on supported CI runners.
- Added Section 12 to the Migration 014 design. No SQL or runtime changes were made.


## 2026-12-20 — SQLite runtime observability and caller audit
- Rechecked Actions #50627375798, #50627395511 and #50627401297: all five jobs in each run completed successfully.
- Reviewed the complete SQLiteTaskRepository public method list and the 1,755-line SQLite repository test module. The direct table writes in tests are fixture/trigger/race setup; production task-step mutations remain workflow state transitions, not proposal replacements.
- Reviewed CI workflow: Linux and Windows test jobs both use Python 3.12 and execute the full unittest suite. Updated the workflow to print exact Python and SQLite runtime versions on both test runners before running tests.
- The prior repository search endpoint did not return usable code-search results; therefore a complete repository-wide dynamic/direct-SQL absence claim is not made. The verified exact method map remains in Migration 014 design Section 11.
- Migration 014 SQL remains uncreated. Next gate: verify new CI reports SQLite versions, then use those measured versions to finalize compatible additive DDL and transaction tests.


## 2026-12-20 — Migration 014 additive schema candidate
- Rechecked Actions #50627567684, #50627588057 and #50627595341: all five jobs in each run completed successfully.
- Extracted actual Linux runtime from job logs: Python 3.12.16, SQLite 3.46.1.
- Found the first instrumentation change had only added the version step to the Linux test job. Corrected .github/workflows/tests.yml in commit 4069da23b88a188b36c6257d9db0f839808415e0 to also report Windows-native Python/SQLite. Windows version remains pending a new run.
- Added Section 13 to Migration 014 design: candidate additive columns, legacy revision-zero interpretation, immutable catalogue/policy revision tables, indexes, CAS/event/audit invariants and open decisions.
- No SQL or runtime schema changes. Next: verify both platform runtime reports, settle proposal-history/lifecycle/non-expiring-grant/registry-revision choices, then write production-runner migration tests before SQL.


## 2026-12-20 — Confirmed SQLite versions and snapshot immutability path
- Actions #50627758974 completed all five jobs successfully. Its full-test jobs measured Linux Python 3.12.16 / SQLite 3.46.1 and Windows Python 3.12.10 / SQLite 3.49.1.
- Updated Migration 014 Section 13 with both measured runtimes; treat these as CI compatibility targets, not an inferred minimum version.
- Reviewed every action_snapshots SQL reference in sqlite_store.py: one INSERT in persist_action_snapshot and remaining SELECTs; no repository UPDATE/DELETE path. Added Section 13.8 recommending DB-level immutability triggers, pending direct-SQL test/maintenance compatibility checks.
- Added proposed resolutions: current step proposal CAS plus durable immutable action snapshots (no separate history table initially); session states active/closed/expired; all new grants expire; registry revision increments on identity/state transitions; trust-root revision/event/audit atomicity.
- Docs CI #50627893186 and #50627923711 were still in progress at last check. Continuity docs commits #50627845605, #50627850597, #50627854870 completed successfully.
- No Migration 014 SQL or runtime schema changes have been made.


## 2026-12-20 — Migration 014 compatibility review deepened
- Added design Sections 14–16 after reading the production migration runner, actual SQLiteTaskRepository APIs, migration 003/006/007 schemas, and test fixtures.
- Critical compatibility correction: keep existing V0.1 grant readers/writers unchanged; add separate V0.2 revision/expiry evidence APIs. Do not globally filter legacy grants in claim_next_outbox or get_active_session_permissions.
- Another compatibility correction: do not add lifecycle columns to sessions. Existing fixtures use positional five-column INSERTs. Use session_lifecycle side table, backfill legacy_unknown/0, and an AFTER INSERT trigger for V0.1-created sessions; V0.2 session creation explicitly transitions to active/1.
- Existing trust-root events can include added and revoked rows per key. Keep historical event root_revision NULL and add a partial unique index only for new revisioned events; no fabricated historical revisions.
- Reviewed tests: no action_snapshots UPDATE/DELETE path; registry manifest-drift test intentionally mutates registry directly, so no blanket registry UPDATE trigger. Two registry write paths found: stage insert and artifact-ingest insert/bind update. Owner review is append-only/read-only against registry.
- Trust-root ingestion currently rechecks identity under BEGIN IMMEDIATE; V0.2 must additionally compare exact root_revision and revisioned event chain.
- No Migration 014 SQL or runtime API changes. Last CI: #50628231393 succeeded; #50628330678 was in progress at last check.


## 2026-12-20 — Migration 014 implemented and CI-verified
- Added canonical SQL database/014_v02_evidence_foundations.sql and byte-identical packaged resource jarvis_core/migrations/014_v02_evidence_foundations.sql.
- Migration adds session_lifecycle side table while preserving the original five-column sessions table and positional V0.1 inserts. Existing sessions and V0.1-created sessions default to legacy_unknown/revision 0.
- Added one-way lifecycle transition/revision triggers and matching append-only lifecycle event checks.
- Added legacy-zero revision columns for task proposals, grants, trust roots and skill registry; added nullable legacy-compatible grant expiry and nullable historical trust-root event revision with partial unique index.
- Added database-level action snapshot UPDATE/DELETE rejection and evidence indexes.
- Added migration tests for legacy compatibility, unchanged V0.1 permission projection, immutable snapshots, lifecycle rules, idempotency/contiguous versions, and full Migration 014 DDL + metadata rollback.
- GitHub Actions #50628888758: all five jobs succeeded (Linux tests, Windows-native tests, wheel/package checks, MSIX manifest).
- No V0.2 repository write/read APIs or production live-evidence preparation have been enabled. V0.1 permission readers/writers remain unchanged. Next work is implementing versioned Core repository APIs and atomic audit/CAS tests, then live evidence loaders/rechecks.
