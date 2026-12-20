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

### 2. Windows 物理路径安全（威胁模型与接口契约已完成）
- 新增 `docs/WINDOWS_SECURE_FILE_ACCESS_DESIGN.md`：授权根句柄、逐级相对打开、Reparse Point、TOCTOU、卷身份、大小写敏感目录、硬链接与 Windows CI 验收矩阵。
- 新增 `jarvis_core/secure_file_access.py`：原生后端 Protocol、能力探测要求、Root/Target handle identity 证据与 fail-closed 验证函数。
- 新增 `tests/test_secure_file_access.py`：后端能力缺失、根目录 reparse/network/case-sensitive、越卷、越根、写入、硬链接等拒绝测试。
- 当前模块不打开文件；它只定义可信 Windows 原生后端必须满足的契约。不能将模拟测试当作 Windows 内核安全验证。
- 已新增实验性 `jarvis_core/windows_native_probe.py`：动态探测 CreateFile3（Windows 11 24H2+），并提供只读 `FILE_FLAG_DISALLOW_PATH_REDIRECTS` 原语；仅用于 CI，不宣称 root-relative。
- `.github/workflows/tests.yml` 增加 `windows-2025` job，测试普通文件、最终 symlink 和中间 symlink。
- 新增实验性 `jarvis_core/windows_nt_relative_probe.py`：以已打开父目录句柄为 RootDirectory，逐组件调用 NtCreateFile + OBJ_DONT_REPARSE；现已覆盖目录与文件组件打开、句柄 FileId/Volume/Reparse 属性检查、拒绝硬链接，以及最大 1 MiB 的只读句柄读取。
- Microsoft Windows SDK 10.0.26100.0 用户态头文件将 OBJ_DONT_REPARSE 列为 OBJ_VALID_ATTRIBUTES；Microsoft Q&A 实测 Windows 11 build 26200 + 本地 NTFS 的 RootDirectory 相对调用成功拒绝最终/中间 reparse。文档说明仍不完全一致，且不构成跨系统保证。
- Windows 原生探针 CI run 50503738111：Linux 与 Windows 两个 job 成功，Windows 144 项测试通过。
- Windows CI run 50503879223 已通过 147 项 Windows 原生测试：根目录 symlink 被拒绝；根/子目录句柄保持打开时重命名均失败；文件/目录 symlink 与硬链接拒绝；受限读取通过。
- Windows CI run 50504699794 已通过 151 项 Windows 测试：覆盖 NTFS Junction 拒绝、并发 rename/symlink 替换、NTFS 卷能力门禁，以及攻击者预先持有 DELETE 句柄时 fail-closed。
- 下一步：增加 Volume Mount Point 与未知 Reparse Tag 测试；补充并发目录项创建/删除与恶意过滤驱动/文件系统差异审查。之后才进入 Core Policy/Approval/Capability 授权闭环。真实文件技能继续关闭。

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


## 2026-12-19 最新进展：Action Snapshot 首版
- 新增 `jarvis_core/action_snapshot.py`：冻结 task/step/session、skill/version、Manifest digest、operation、target、parameters digest、data-scope digest、privacy、risk、reversibility、policy decision 和 timestamp。
- Snapshot 由 Core 规范化 JSON 后计算 SHA-256；审批绑定覆盖全部关键字段，缺失/额外/篡改字段均拒绝。
- 新增 `tests/test_action_snapshot.py`，覆盖确定性、篡改、拒绝动作、审批绑定精确性和时间戳。
- 目前仍是纯函数，不持久化、不消费审批、不创建 invocation；下一步实现数据库 Action Snapshot 持久化及审批原子绑定。


## 最新进展：Snapshot 持久化与审批绑定
- 新增 Migration 004：`action_snapshots` 表；`approvals` 增加 nullable `snapshot_id` / `snapshot_digest`，保持旧数据兼容。
- `persist_action_snapshot` 验证不可变快照摘要、task/step/session 所有权，并与 Audit 同事务写入。
- `create_bound_approval` 只能引用已持久化快照，创建 pending 审批时自动填充目标、参数、数据范围摘要和 snapshot digest；Audit 同事务写入。
- `consume_approval` 对新式绑定票据重新核验快照记录与 digest；审计失败仍回滚。
- 新增事务测试：正常持久化与审批绑定、审计失败回滚、会话归属不匹配拒绝。
- 当前尚未把审批消费、Invocation 与 Outbox 合并成一个原子事务；也没有在 claim 前重新验证 registry、session grants、manifest digest 或签发 capability。

### 审批决策补充
- 新增 `decide_approval`：pending 审批必须由明确 actor 决定 approved/rejected；过期票据自动转 expired 并审计。
- 消费/决策时重算持久化快照摘要，并逐字段对比审批记录，防止仅靠保存的 digest 字符串而漏掉数据漂移。
- 当前还未将 `decide/consume + prepare_invocation + outbox` 组合成单一原子执行事务。

## 最新进展：审批消费与 Invocation/Outbox 原子事务
- 新增 `consume_approval_and_prepare_invocation`：同一 `BEGIN IMMEDIATE` 事务中验证审批状态/期限、快照 digest、task/step/skill/version、参数摘要、任务运行/取消状态和 step ready 状态。
- 在同一事务内把 approval 更新为 consumed，创建 prepared Invocation 和 pending Outbox，并追加 approval.consume 与 skill.invocation_prepared 审计记录。
- deadline 必须为带时区的未来时间，且不能晚于审批过期时间；执行输入的 SHA-256 必须等于快照参数摘要。
- 任何校验、唯一约束或审计失败都会回滚全部更改；此方法不调用执行器。
- 新增成功与参数篡改回滚测试；等待 CI 矩阵验证。

## 最新进展：一次性 Capability Token
- Migration 005 新增 `execution_capabilities`；数据库仅持久化 token hash，原始随机 token 只在签发成功时返回一次。
- 签发要求审批已 consumed、Invocation 为 prepared、Outbox 为 pending，且 input digest 与批准快照一致；权限字段逐项从 Snapshot 派生。
- 到期时间取 approval expiry 与 invocation deadline 的较早者。
- 兑换时重验 consumed approval、snapshot digest/内容、skill/version、operation、target、参数/数据范围摘要和 invocation input digest；只允许 issued → consumed 一次。
- 当前签发与审批消费/入队分属两个事务；崩溃后缺少 token 的 pending outbox 必须停住，不得猜测或自动重发。后续应合并签发步骤并实现 dispatcher 的强制 token gate。

## 最新：授权链合并为单事务
- 扩展 `consume_approval_and_prepare_invocation`：可选传入 capability_id 与 capability_audit，在原有事务内生成随机 bearer token、写入 token hash 和 snapshot 绑定，并记录 capability.issue 审计。
- 返回明文 token 仅发生在整个事务成功提交之后；事务回滚时 token 不返回，数据库也不留下审批消费、Invocation、Outbox 或 Capability 半成品。
- 新增完整事务成功测试和 Capability 审计绑定失败时的整体回滚测试；最新 CI 正在验证。


## 下一阶段：Dispatcher（设计已建立）
- 新增 `docs/DISPATCHER_DESIGN.md`，定义 Core / Dispatcher / Skill Worker 信任边界、Capability 一次性兑换、Outbox 原子领取、Registry 与 Session Grant 重新校验、stdio 传输、资源限制、ACK/Result 区分及崩溃恢复规则。
- 下一项代码工作：实现 capability-gated `claim_and_redeem`，将 Capability 消费、Outbox claim、Invocation dispatching、Step running 与审计合并为一个事务；禁止生产路径使用无凭证 claim。
- 随后接入 Registry/Session Grant revalidation，再做无 OS 访问的 fake dry-run worker。真实文件技能、Shell、鼠标键盘控制继续关闭。

- 已开始实现 Dispatcher 的安全领取门禁：生产默认无 token 拒绝 claim；有效一次性 Capability 在领取 Outbox 的同一事务内消费，Invocation/Step 状态和审计同步更新。仅旧仓库单元测试允许显式 test-only bypass。
- 下一步必须把 Registry 与 Session Permission grant 的实时重验并入该事务，并覆盖撤销/Manifest digest 漂移测试；之后才允许构建 fake dry-run worker。

## Dispatcher 门禁最新进展
- `claim_next_outbox` 生产路径要求一次性 Capability，并要求显式指定目标 `outbox_id`；无凭证在查询任务前即 fail-closed。
- claim 事务中重验 Registry 的 verified/enabled 状态、Manifest canonical SHA-256 与快照绑定；重查 session 当前 grants，确认其覆盖技能完整声明 scope，且 action target 落在声明 scope 内。
- Registry 或 grant 检查失败时整个 claim 回滚，Capability 不被消费。
- CI Run `50507995014`：Linux 180 项通过（15 项 Windows 专项跳过），Windows 180 项通过。
- 下一步：增加 Manifest digest 漂移/审批后禁用/并发兑换等针对性测试；设计可信的 Registry provenance verifier（不能由调用方传一个 `verified=true`）；然后才做无 OS 权限的 Fake Worker。

## Registry provenance trust model
- 新增 `docs/REGISTRY_PROVENANCE_DESIGN.md`：明确 Manifest publisher 字段不能作为身份凭证；签名、artifact digest、source/provenance、信任根、密钥轮换/撤销、隔离区解析、验证与 enable 分离、owner review 和运行时撤销门禁。
- 当前选择先形成安全契约，不仓促实现 `verified/enabled` 写入 API。签名格式、可信根配置、制品格式、安全解包、验证证明 schema 与用户审核 UI 仍需评审。未完成前 staged skill 继续不可执行。

- 新增审批后 Manifest digest 漂移拒绝测试：即使 Registry 状态仍显示 verified/enabled，只要当前 Manifest 内容与登记 digest 不符，claim 就 fail-closed；Capability 保持 issued、Outbox 保持 pending。CI Run `50508150442` 双平台成功：Linux 181 项通过（15 项 Windows 专项跳过），Windows 181 项通过。

## Provenance foundation complete; cryptographic verifier remains blocked
- 已提交 Migration 006、Provenance Draft 2020-12 schema、规范化证据校验 helper 与单元测试。
- CI Run `50510373354` 双平台成功：Linux 188 项通过（15 项 Windows 专项跳过），Windows 188 项通过。
- 现阶段只验证结构、Base64 编码/长度、SHA-256 指纹与 evidence digest；尚未执行 Ed25519 验签，也未验证 artifact bytes/source provenance。
- 下一步应先审查并固定签名消息的 canonicalization 与 trust-root lifecycle API，再引入成熟的 Ed25519 库并加入真实密钥对测试（有效签名、错误签名、错误 key、key revoked/expired、签名 statement digest/版本错配）。
- 然后实现隔离区 artifact ingestion 与安全归档检查；只有完整证据通过 Core verifier 后，才可在单事务内写入不可变 provenance record、审核事件，并把精确 skill version 置为 verified/disabled。显式 owner enable 是独立操作。
- 在这些步骤完成前，不实现生产 enable API、不把任意 Registry 行标为可信、不启动真实 Worker。

- Ed25519 cryptographic verification is now implemented with `cryptography`; canonical statement signature, publisher/key fingerprint, root status and validity interval are checked. Migration 007 prevents reactivation of revoked keys. CI Run `50510727459`: Linux 192 tests passed (15 Windows-only skips), Windows 192 tests passed.
- Next implementation boundary: quarantined artifact ingestion. First specify a strict package format and limits; hash exact bytes before parsing; reject archive traversal, duplicate paths, symlinks/reparse points, excessive file counts and expanded sizes; never import or execute package code during inspection. Compare extracted Manifest digest to the signed statement.
- After artifact verification is complete, add a Core-only provenance repository method that atomically writes immutable evidence + audit and changes the exact registry version to verified/disabled. Add explicit owner enable/revoke flows separately. No activation API before those checks and tests exist.

- 新增 `docs/ARTIFACT_QUARANTINE_DESIGN.md`：固定 `.jskill` ZIP + detached signature 的无循环摘要格式、验签/哈希/结构检查顺序、ZIP 功能白名单、路径规则、资源上限、Manifest 严格解析和 Windows 隔离目录限制。下一步实现只读 inspection parser，不解压到用户工作区、不导入/执行技能代码。

## Read-only artifact inspection complete
- `jarvis_core/artifact_inspection.py` now verifies the Ed25519 statement before inspecting exact package bytes, checks ZIP headers and bounded expansion without extracting, validates strict Manifest JSON/schema/digest, and binds skill/version/publisher identity.
- CI Run `50511550343`: Linux 212 passed (15 Windows-only skips); Windows 212 passed.
- Next: implement a Core-only in-memory ingestion orchestration API that takes immutable package bytes plus signed envelope and a trust-root lookup callback/repository result; revalidate current trust-root status/expiry, call verify+inspect, then atomically persist immutable inspection evidence and audit. Registry must remain disabled/unverified.
- The persistence method must derive all identity/digest fields from the verified inspection result and signed statement, not caller-supplied summaries. Audit failure rolls back evidence. Duplicate release IDs/digests must be idempotent or explicitly rejected.
- Do not implement disk extraction or filesystem quarantine until a production-ready Windows handle-relative/reparse-safe backend exists. Do not expose enable API or launch workers from inspection results alone.

## Core-owned artifact ingestion complete
- Trust roots can now be added and looked up through Core repository methods; key insertion, append-only trust event and audit are atomic.
- Verified artifact ingestion now stores immutable provenance evidence and binds it to a staged Registry entry in one transaction with mandatory audit.
- ZIP parsing is outside the SQLite write lock; the exact trust root is re-read and the signature revalidated inside the transaction to close revocation races.
- Successful ingestion means cryptographically verified + structurally inspected, not owner-approved or enabled. Registry lifecycle remains `staged`.
- CI Run `50512015659`: Linux 218 passed (15 Windows-only skips); Windows 218 passed.
- Next: design and implement an explicit owner-review record/state transition. It must bind reviewer, exact skill/version, manifest digest, artifact digest and provenance evidence digest; review and audit must commit atomically. Rejection must be terminal for that evidence and require a new release to retry. Approval must not itself enable or dispatch the skill.
- Do not build filesystem extraction or enable/dispatch until the Windows handle-safe storage backend and dispatch-time Registry/Manifest/Session-grant revalidation are production-ready.

## Immutable owner review complete
- Migration 008 and Core repository methods now persist one immutable approved/rejected review per exact provenance evidence digest.
- Review + mandatory audit are atomic. Database triggers prevent review alteration/deletion. Rejection or approval cannot be overwritten for that evidence.
- Approval leaves the skill `staged`; it does not enable or dispatch anything.
- CI Run `50512357134`: Linux 222 passed (15 Windows-only skips); Windows 222 passed.
- Next: design the Core owner identity and authorization boundary before any public review UI/API. The current method accepts `reviewer_id` from its caller and must only be called behind a trusted Core identity/role check. Define how the owner identity is provisioned, authenticated, revoked, and audited; avoid treating a caller-supplied string as authorization.
- After owner identity, implement a read-only review package/details projection so the owner can inspect Manifest permissions, data handling, entrypoint, dependency metadata, publisher, signature/provenance, and artifact digests before deciding. Keep approve/reject bound to the same immutable snapshot.
- A later activation phase must be separate and must re-check trust-root status, provenance, owner decision, Registry state, Manifest digest, and session grants at dispatch time. No enable/worker execution until the Windows secure file backend and dispatch revalidation are production-ready.

## Owner identity foundation complete; authentication workflow next

- Migration 009 and Ed25519 challenge primitives are in place. One active owner key is allowed; key material is immutable; revocation is irreversible; challenge records are one-time consumable.
- CI Run `50512907437`: Linux 230 passed (15 Windows-only skips); Windows 230 passed.
- Design details and explicit limitations: `docs/OWNER_IDENTITY_DESIGN.md`.
- Next implement repository-level challenge issuance and redemption in atomic transactions with mandatory audit. Re-read active owner identity and challenge row inside the transaction; verify canonical payload, nonce hash, audience/domain, exact issue/expiry, signature and unused status; consume the challenge on every terminal attempt; ensure audit failure prevents authentication success.
- Then create a short-lived Core-authenticated principal/session and integrate an owner-role gate into the owner-review API. Caller-supplied `reviewer_id` must never authorize an operation.
- Before exposing first-run enrollment, implement local-only bootstrap with one-time high-entropy secret stored as a hash, explicit local confirmation, expiry and audit. Add Windows Credential Manager/DPAPI key storage and recovery/rotation design.
- Do not enable skills or run workers yet. Filesystem extraction remains blocked until the Windows handle-relative secure backend is production-ready; dispatch-time Registry, trust-root, Manifest and session-grant revalidation is still required.

## Owner authentication repository layer complete

- Challenge issue and redemption are now atomic SQLite repository operations with mandatory audit. Invalid signatures and expired challenges are consumed once; replays fail closed; audit failure rolls back the transaction.
- CI Run `50513288569`: Linux 236 passed (15 Windows-only skips); Windows 236 passed.
- Next: implement an in-memory, short-lived Core-authenticated principal created only after successful repository redemption, with strict expiry and no bearer token persisted to SQLite. Then integrate an explicit owner-role authorization gate into privileged Core APIs, starting with skill owner review. Do not accept caller-supplied `reviewer_id` as authority.
- Continue to defer bootstrap/enrollment and private-key storage until a local-only first-run design and Windows Credential Manager/DPAPI adapter can be tested safely.
- Skills remain staged; no activation or dispatch is permitted by owner authentication alone.

## Owner principal and privileged review gate

- Added five-minute in-memory principal created after successful Ed25519 challenge redemption.
- Privileged owner review now derives identity from that principal, matches audit actor, and rechecks the current owner key status inside the review transaction. Revocation invalidates existing principals immediately.
- CI Run `50513755078`: Linux 241 passed (15 Windows-only skips); Windows 241 tests passed.
- Next: design and implement local-only first-run owner enrollment/bootstrap and Windows Credential Manager/DPAPI private-key storage, including recovery and key rotation. Do not create an unauthenticated remote enrollment endpoint.
- Then add authenticated Core request middleware and a user-facing review details/decision UI. Keep direct repository primitives private to the Core process.
- Skill activation remains a separate future action; owner review approval does not enable skills or allow dispatch.

- Additional hardening: challenges are not valid before their recorded issue time; regression test passed on both platforms in CI Run `50513875349`.

## Owner enrollment design completed; implementation next

- Designed local-only first-run enrollment and Windows Credential Manager key storage in `docs/OWNER_ENROLLMENT_AND_KEY_STORAGE_DESIGN.md`.
- No public/remote bootstrap endpoint. Preferred IPC is a current-user ACL-protected Windows named pipe. No plaintext private-key fallback.
- Next implementation sequence: (1) narrow OS key-vault protocol + fake test vault, (2) Windows Credential Manager adapter and Windows-only integration tests, (3) Core-only enrollment coordinator with explicit local desktop authorization and compensating cleanup across vault/SQLite, (4) first-run desktop confirmation UI, (5) separately reviewed recovery/rotation.
- Existing owner authentication only works for an already-enrolled public key. Do not claim first-run enrollment or a complete login experience.
- Hardened principal construction with an in-process seal; CI for this latest change is pending.

## Key-vault interface foundation complete

- Added the Core-only `KeyVault` protocol and in-memory test double. The fake is test-only and is not a production fallback.
- CI Run `50514716885`: Linux 245 passed (15 Windows-only skips); Windows 245 passed.
- Next: implement and test the Windows Credential Manager adapter (with a Windows-only integration test), then build a Core-only enrollment coordinator that stores the key first, verifies read-back, and registers only the public key with atomic DB/audit handling and compensating cleanup.
- Do not expose enrollment until the trusted local desktop/IPC boundary and explicit confirmation screen exist.

## Windows Credential Manager adapter complete

- Added native Windows Credential Manager adapter and cross-platform contract tests; Windows CI performs a real current-user credential write/read/delete round trip.
- CI Run `50515058601`: Linux and Windows jobs succeeded; 251 tests ran on each platform.
- Next: implement a Core-only enrollment coordinator that generates Ed25519 keys, writes the private key to the OS vault, reads it back and verifies the public-key fingerprint, then atomically registers only the public identity plus mandatory audit. If DB registration fails, perform compensating vault deletion and explicitly handle cleanup failure.
- Keep the coordinator inaccessible to plugins/models/workers and do not expose it until a trusted local desktop/IPC boundary and explicit confirmation exist.
- Then add first-run UI, recovery/rotation and authenticated app startup integration.

## Owner enrollment coordinator foundation complete

- Added atomic first-owner public identity + mandatory audit registration and a Core-internal coordinator that stores the private key in KeyVault, verifies read-back/public-key derivation, requires an injected local confirmation gate, and compensates by deleting the credential if enrollment fails.
- CI Run `50515382163`: Linux and Windows jobs succeeded; 258 tests on each platform.
- Next: implement the actual trusted local desktop boundary. Prefer a Windows named pipe with a restrictive current-user DACL and process/session checks; only the trusted desktop first-run screen may invoke the confirmation gate. Do not add a public or browser-callable enrollment endpoint.
- Then integrate the coordinator into first-run UI/startup and add a startup credential health check. Recovery and key rotation remain separate security-reviewed work.

## Current next step: complete trusted desktop IPC boundary

- Transport foundation is implemented and tested, but must not be exposed yet.
- Implement trusted launcher ownership of the desktop child process and retain its process handle; derive expected PID from that handle and monitor process lifetime to prevent PID-reuse assumptions.
- Add logon SID isolation to the DACL and use overlapped I/O with explicit connect/read/write deadlines and cancellation.
- Define a closed versioned IPC envelope and narrow operation allowlist; do not expose generic method dispatch.
- Only after the desktop shell can render explicit confirmation should IPC be connected to `OwnerEnrollmentCoordinator`.
- No remote enrollment, browser-origin enrollment, plugin enrollment or model-controlled confirmation.

## Current next step: trusted desktop launcher prerequisites

- Design is recorded in `docs/TRUSTED_DESKTOP_LAUNCHER_DESIGN.md`.
- Before writing a launcher, establish a signed desktop build and protected installation/update chain. A hash check followed by path-based CreateProcess is vulnerable to replacement between verification and launch.
- Then implement process creation with exact lpApplicationName, no shell, no caller arguments, bInheritHandles=FALSE, retained process handle and process-exit monitoring.
- Supply expected pipe PID only from PROCESS_INFORMATION.dwProcessId while retaining that process handle for the entire session. Never reconnect by PID alone.
- After that, add cancellable overlapped pipe I/O and a closed IPC request schema. No enrollment operation until a trusted UI and confirmation flow exist.


## Current next step: packaging prototype and manifest validation

- Architecture decision recorded in docs/WINDOWS_PACKAGING_SIGNING_UPDATE_DESIGN.md: MSIX packaged Win32 desktop app, full-trust/medium-integrity, per-user install, no elevated service.
- Next implement a non-installing packaging skeleton: versioned AppxManifest.xml, package identity placeholders, Core startupTask disabled by default, reviewed capability allowlist, and a Windows CI validation job using the Windows SDK MakeAppx/manifest validation tooling.
- Do not create or trust a self-signed certificate on the user's computer. Development signing should occur only in an isolated CI/VM test environment with a dedicated disposable certificate.
- Before any installable package, create a minimal Core and Desktop executable prototype and test package identity, package paths, Credential Manager, startup task, process creation and named-pipe IPC on a clean Windows VM.
- No production signing vendor/certificate should be selected until distribution route and eligibility are confirmed. No signing secret may enter the repository or pull-request workflow.


## Completed: verify the MSIX manifest CI gate

- Completed in CI run `50518777051`: Linux test, Windows native suite, and MSIX manifest gate all passed.
- Next, add a pinned manifest-schema validation mechanism and a package inventory contract. Only after real reviewed Core/Desktop binaries and logo assets exist should MakeAppx packaging be enabled.
- Keep identity/publisher placeholders, no capabilities, startup disabled, no signing secrets, and no installation on the user's machine.
- In parallel, define a minimal Core/Desktop executable prototype contract; do not create fake executable placeholders or claim an installable app exists.


## Next phase: minimal Core runtime contract

- The MSIX CI gate is green (run `50518777051`); do not spend further time repeating this check unless the manifest/workflow changes.
- Inspect and document the existing Python package, SQLite repository, migrations, and test conventions before adding a runnable entry point. Keep the Core independent of any single model provider and do not add an always-on local model.
- Define a minimal, safe CLI runtime: `--version`, `--health`, and explicit database-path selection; initialization must be opt-in, use a per-user data directory, and never enroll an owner or start IPC/desktop processes implicitly.
- Add lifecycle and configuration tests first. Health checks must be read-only and must not create files or mutate the database.
- Keep all real actions disabled: no skill dispatch, no network listener, no named-pipe server, no startup task, no installer, and no changes to the user's Windows machine.
- Only after the CLI contract and tests are stable, implement the smallest executable Core entry point and run the full Linux/Windows CI matrix.

## Current next step: validate the first Core runtime implementation

- Confirm the new runtime tests and complete Linux/Windows CI matrix pass; inspect logs and fix any platform-specific URI/path behavior.
- Review read-only SQLite URI behavior on Windows and Linux, especially paths with spaces and Windows drive letters.
- Only after health-check tests are green, design an explicit database initialization command with no owner enrollment or execution activation.
- Keep IPC, skills, model calls, desktop launch, startup tasks, and MSIX installation disabled until their separate trust gates are implemented.

 
## Current next step: validate explicit database initialization

- The read-only runtime health-check correction passed CI run `50519208876` on Linux, Windows, and the MSIX structural job.
- The explicit `init --database PATH` implementation and safety tests are now committed; wait for and inspect the CI run for the latest commit before proceeding.
- If CI passes, inspect initialization behavior on Windows paths (including spaces and drive-letter paths) and consider tightening all-migrations atomicity; the current migration runner commits each version independently, while initializer cleanup removes the newly created DB on failure when its file identity still matches.
- Next design Core lifecycle/readiness and structured security logging as separate, test-first components. Do not wire owner enrollment, skill execution, IPC, model calls, Desktop launch, startup tasks, or MSIX installation.


## Current next step: validate lifecycle foundation

- Explicit database initialization and its safety regression suite passed all three jobs in CI run `50519519293` (Linux, Windows-native, MSIX structural gate).
- Side-effect-free lifecycle model and eight tests are committed; inspect CI for the latest lifecycle commit before further changes.
- After CI passes, design structured security/event logging with redaction and bounded fields, then define a Core supervisor contract that composes health checks without starting privileged subsystems.
- Keep lifecycle model disconnected from owner enrollment, skill dispatch, IPC listeners, model calls, Desktop launch, startup tasks, and MSIX installation.


## Current next step: structured operational logging design

- The side-effect-free lifecycle foundation is implemented and validated: run `50519660007` passed Linux, Windows-native, and MSIX structural jobs; lifecycle tests also passed in run `50519671995`.
- Next define structured operational logging separately from immutable security audit records. Specify an allowlist of event fields, strict size bounds, secret/PII redaction, correlation IDs, and failure behavior before implementing a logger.
- Then design a Core supervisor that composes readiness checks but does not activate owner enrollment, skills, IPC, model calls, Desktop launch, background workers, startup tasks, or installation.


## Current next step: Core supervisor contract

- Operational event serialization is implemented as a pure, bounded JSON envelope; it has no output sink and does not replace append-only security audit records.
- Validate CI runs 50519915415 and 50519919384 before wiring any caller.
- Next design a side-effect-controlled Core supervisor that composes database health, policy/configuration and lifecycle readiness checks. It must report structured status without starting privileged subsystems or creating files implicitly.
- Keep owner enrollment, skills, IPC listeners, model calls, Desktop launch, background workers, startup tasks and MSIX installation disconnected.


## Current next step: trusted readiness adapters and diagnostic command

- CoreSupervisor now composes fixed, trusted readiness callables with lifecycle and bounded operational events; it is not a service manager and has no external side effects.
- First confirm the corrected supervisor test commit's full Linux/Windows/MSIX CI run is green.
- Then implement narrowly scoped, read-only Core-owned adapters for database health and local policy/configuration integrity, with explicit input paths/configuration and sanitized error codes. Keep adapters separate from the supervisor so tests can prove no implicit path discovery or writes.
- Add a diagnostic composition entry point only after those adapters are stable. It must remain opt-in and read-only.
- Do not connect owner enrollment, skills, plugins, model calls, IPC listeners, desktop launch, background workers, startup tasks or MSIX installation.


- Supervisor CI has exposed and prompted correction of two implementation/test issues. The current authoritative code commit is `7feb838b320ce39455ee019029fd410dd125d7ff`; verify run `50520233103` completes green before adding readiness adapters.


- The latest supervisor test correction is commit `44e3cca525c9d5df4cd58d7dd03dd43778bfce7d`, CI run `50520294269`. Hold readiness-adapter work until this run is fully green.


## Next: validate and compose readiness diagnostics

- Supervisor CI run `50520294269` is green: Linux isolated tests, Windows-native tests and the MSIX structural gate all completed successfully.
- Read-only adapters are now implemented in `jarvis_core/readiness.py`; the database adapter requires an explicit path and delegates only to read-only health, while policy readiness validates an explicitly supplied detached local policy snapshot.
- Next locate and inspect CI for commits `b66cfc33af6ce0ab6d0c99501d83477fc8aeaf90` and `4963f7ebf6d15e43ecacacad1e4a19caefd9c13b`. Fix any platform/test failures before proceeding.
- If green, add a diagnostic composition entry point only as an explicit opt-in command with required database and policy inputs. It must remain read-only and must not start services, owner enrollment, skills, plugins, model calls, IPC, desktop, workers, startup tasks or installation.


## Next: validate explicit diagnostics CLI

- Readiness-adapter phase is green: CI run `50520652185` passed Linux, Windows-native and MSIX structural jobs.
- Explicit `diagnose --database PATH --policy PATH` is implemented. It loads a bounded local JSON policy file, checks database health read-only, runs only Core-owned checks and outputs lifecycle status; it starts no services.
- Verify final diagnostics CI run `50520847810` (head commit `accfdde395eae0dfd76d58cb9e0067dbb2f9a58b`) across all three jobs. Fix any failures before adding features.
- After green, review the end-to-end command contract and error output, then plan the next safe layer: explicit config integrity/versioning and diagnostic report schema. Do not wire diagnostics into automatic startup or enable service activation, skills, plugins, model execution, IPC, desktop, workers, startup tasks or installation.


## Next: configuration integrity and report contract

- The explicit diagnostics CLI is CI-green in run 50520961278 across Linux, Windows-native and MSIX structural jobs.
- Next review the existing configuration/policy model and define a versioned, deterministic diagnostic report schema with stable check identifiers, status values, timestamps/correlation metadata and bounded error codes. Keep reports stdout-only for now; do not create persistent logs.
- Add explicit configuration schema/version validation only where supported by existing Core policy contracts; avoid inventing policy semantics or silently changing defaults.
- Continue to require explicit database and policy paths. No automatic startup, service activation, skills/plugins/models, IPC, desktop, workers, startup tasks or MSIX installation.


## Next: validate report schema, then inspect the next runtime boundary

- Diagnostic report schema v1 and CLI integration are implemented; verify CI for final report test commit d86fcd33451bd9adce9b373667e441c6d25d8be1 before proceeding.
- There is no dedicated config subsystem in the repository yet. Do not invent config persistence/defaults. Next inspect packaging/runtime resource boundaries, especially migration discovery currently tied to the source checkout's repository-root database directory.
- Design a package-resource contract for trusted SQL migrations before adding packaging integration. Keep current source-checkout behavior explicit and tests cross-platform.
- No service activation, model/plugin/skill execution, IPC, desktop, workers, startup tasks or installation.


- Diagnostic report schema v1 and CLI integration passed all three CI jobs in run 50521155991. Next proceed to review and design the migration-resource lookup contract for source checkout versus packaged runtime.


## Next: validate packaged migration resources and wheel

- Runtime migration discovery now uses `importlib.resources`; nine SQL resources have been copied into `jarvis_core/migrations/`, while the root `database/` copies remain for source-tree tooling.
- A parity test compares source and package-resource migration inventories and checksums. A setuptools `pyproject.toml` defines package data and the CLI entry point.
- A new CI job builds a wheel and verifies that every migration inside it is byte-identical to the canonical source-tree SQL.
- First inspect the latest Linux, Windows-native and wheel-build CI results. Fix any packaging or resource API failures before proceeding.
- If green, next validate an installed wheel in an isolated environment and inspect dependency/metadata behavior. Do not yet build/install MSIX, create Windows services/startup tasks, activate IPC, or enable skill/model execution.


## Next: validate installed wheel on Windows

- Linux CI run 50522019855 proves the wheel installs into an isolated target outside the checkout, includes all nine migrations and both canonical JSON schemas byte-for-byte, imports runtime/schema consumers, explicitly initializes a database, and passes read-only health validation.
- Next add the same installed-wheel smoke test on a clean Windows CI runner. This checks the pure-Python wheel, resource lookup, dependency installation and SQLite initialization under Windows path semantics without touching the user's computer.
- After Windows passes, validate source-distribution (sdist) contents and reproducible wheel construction from the sdist before considering MSIX executable packaging.
- Do not yet install MSIX, register startup tasks/services, activate IPC, or enable skill/model execution.


## Next: validate sdist completeness and rebuild from source distribution

- Windows installed-wheel smoke run `50522159656` is green: all five jobs passed, including Windows wheel build, isolated installation and runtime/database smoke test.
- Added `scripts/validate_sdist_resources.py` and updated the Linux packaging job to build both sdist and wheel, then verify that all nine canonical SQL migrations and both canonical JSON schemas are present and byte-identical inside the sdist.
- First inspect the CI run triggered by this change. Fix any archive-layout or packaging omissions before proceeding.
- Once sdist validation is green, add a stronger provenance check: build a wheel from the extracted sdist in a clean temporary directory, then run the existing wheel resource-parity and installed-wheel smoke validators against that rebuilt artifact. Keep Linux and Windows installed-wheel checks; do not proceed to MSIX installation, startup registration, IPC activation or skill/model execution.

- Sdist 的首轮失败已定位：setuptools 默认未把根 `database/` 和 `schemas/` 纳入源代码分发包。新增 `MANIFEST.in` 显式包含 canonical SQL/JSON 资源及 scripts/tests/docs；后续 run `50522452873` 的 sdist resource gate 和直接 wheel smoke 均通过。
- 已增加从 sdist 解包重建 wheel、校验资源字节一致性、隔离安装并执行 runtime smoke 的自动化步骤。当前最新提交 `070a1a675a8807d8882782d878f4536221463dc8` 的 CI 结果需要检查；不要把先前只覆盖 manifest 的 run 当成最终重建验证。


## Next: cross-platform source-distribution rebuild validation

- CI run `50522530683` is fully green across all five jobs. The Linux packaging job successfully validated sdist resource completeness, rebuilt a wheel from the extracted sdist, verified all nine SQL migrations and two JSON schemas byte-for-byte, installed the rebuilt wheel into an isolated target, and exercised runtime/database health.
- Extended the Windows package job to build both sdist and wheel and run the same sdist rebuild + isolated install smoke. Validate commit `76661f9ecbe451ffdf41f25a0d49dc90e4e38cc8` before claiming cross-platform sdist reproducibility.
- After this gate passes, review dependency metadata and build provenance, then define the smallest safe native process-supervision primitive. Do not launch arbitrary executables, create certificates, install packages on user devices, activate IPC, register startup tasks, or enable model/skill execution.


## Next: define a non-launching Windows process-handle supervision primitive

- Cross-platform sdist rebuild validation is complete: CI run `50522770914` passed all five jobs, including Linux and Windows rebuild-from-sdist, isolated installation, and runtime/database smoke.
- Before coding, review the current Win32 adapter conventions and trusted launcher contract. Implement only an owning process-handle/lifetime-monitor abstraction with injected native API seams; it must not create processes, accept executable paths, reopen processes by PID, or start IPC.
- Define explicit ownership and close-exactly-once semantics, bounded wait outcomes (signaled/timeout/failure), exit-code retrieval only after signal, and deterministic teardown when the process exits. Treat the retained kernel handle—not PID—as process identity.
- Add fake-adapter tests for ownership, duplicate close, timeout, signaled exit, API errors and cleanup; add Windows-native tests using a test-owned harmless child only if the design can guarantee no shell, no inherited handles, bounded runtime and reliable cleanup. Do not implement production launch until signed MSIX/package trust and protected installation gates exist.
- Keep named-pipe server, dispatcher, owner enrollment, startup tasks, desktop UI, model/skill execution and arbitrary process launch disabled.


## Current process-handle monitor validation
- The first non-launching monitor implementation and fake-adapter contract tests are committed (`3ef0d120177d726d7682981c20583a965ef3baec`, `ccf660216d1b4918719b09d12f2aeb13e7867733`). Inspect the resulting Linux and Windows CI before treating the primitive as validated.
- If green, add a Windows-native integration test only for a process handle acquired from a test-owned, bounded, non-shell child with inheritance disabled; otherwise keep the current no-launch boundary and add deeper adapter-level tests.
- Before production process creation, complete signed package trust, protected install validation, exact-path CreateProcessW, retained process/thread handle cleanup, and a full IPC session teardown design. No arbitrary executable launch.


## Process-handle monitor CI passed — next validation boundary
- CI run `50523306227` is fully green across all five jobs, including Linux and Windows full test suites and both sdist-rebuilt isolated package smoke paths.
- The monitor's fake-adapter contract is validated. Before any production launcher, the next narrow task is to strengthen the native adapter contract tests and review Win32 handle/error semantics; only then consider a Windows-CI-only integration test using a test-owned bounded child with no shell and no inherited handles.
- Any native integration test must use a fixed test-owned executable, a bounded wait, deterministic cleanup, and must never accept a user-supplied path. If those guarantees cannot be demonstrated, retain the no-launch boundary.
- Production CreateProcessW remains blocked on signed package trust, protected installation/update chain, exact-path launch policy, and full IPC session teardown. Do not activate IPC, enrollment, startup tasks, desktop UI, or skill/model execution.


## Next: validate Win32 process adapter bindings
- The monitor contract suite passed in run `50523306227`. The next test-only increment adds an injected Kernel32 function-table seam and fake-kernel tests for ctypes signatures and HANDLE/timeout/output-pointer marshaling.
- Validate CI run `50523548481` before adding any native child-process integration. The new tests must remain independent of actual process creation.
- If green, review the adapter's Win32 error paths and ownership transitions. Only then decide whether a bounded test-owned Windows child is justified; production launch remains blocked on signed package trust and protected installation.


## Next: validate Win32 adapter error paths
- CI run `50523548481` is fully green across all five jobs, including the fake-Kernel32 binding test on Linux and Windows.
- Additional fake-kernel tests now cover `WAIT_FAILED`, `GetExitCodeProcess` failure, `CloseHandle` failure, and last-error propagation. Validate the workflow triggered by commit `e196e04e6232b610b051b905b548fd978d071a8b` before any native child-process integration.
- If these pass, review concurrency/close semantics and only then decide whether a bounded, test-owned Windows child integration test adds value. Production process creation remains blocked on signed package trust and protected installation.


## Next: validate retained HANDLE ownership after failed cleanup
- CI run `50524152038` is fully green across all five jobs, including the concurrent wait/close ownership test.
- New commit `419483c06d6e9d967c0b57b71c176c07c46b24e4` adds coverage for wait API failure followed by cleanup CloseHandle failure; the test verifies ownership is retained and explicit close retry releases the HANDLE once.
- Validate CI run `50524275293` before making any launcher or process-creation changes.
- If green, continue auditing exit-code failure cleanup, unexpected wait status, STILL_ACTIVE inconsistency, idempotent close, and state transitions. Keep production launch disabled; no arbitrary executable path, IPC server, enrollment, or desktop startup.


## Next: validate explicit-only retry after final CloseHandle failure
- CI run `50524275293` is fully green across all five jobs, including the test for wait failure followed by cleanup CloseHandle failure and explicit retry.
- A code review identified and fixed a subtle double-close risk: final CloseHandle failure after a signaled wait is no longer caught by the wait/exit-query cleanup handler, so the monitor will not immediately retry CloseHandle implicitly.
- The new regression test in commit `8d77ab5d96d79eb79577b6d10cf87cf2de729a7d` asserts exactly one initial close attempt, retained ownership, and one explicit successful retry.
- Validate the CI workflow for the implementation/test commits before proceeding. Then continue auditing wait/exit/close state transitions and decide whether a bounded test-owned Windows child integration test is justified. Production launch, arbitrary executable paths, IPC server, enrollment, and desktop startup remain disabled.



## Next: validate process-monitor exit/handle state refinement
- Commits `46b25a1b78be916a5f241b20e265734f587647de`, `1a77fbe994037b8e97a1cf8444703f4e22ea876b`, and `67b6672d30149f82051ac5a07ee9a0873a03506e` add regression coverage for exit-query cleanup failure, reject waiting after the monitor leaves the owned-waitable state, and preserve `exited_handle_owned` across repeated explicit close failures.
- CI run `50524990372` (run 676) is queued. Inspect all five jobs and their steps/logs before treating the change as validated.
- If CI initializes normally, review test results and address concrete failures only. If all jobs again fail before steps appear, collect run/job metadata and treat it as an infrastructure-level blocker rather than changing application code without evidence.
- Next audit the complete state transition table and resource ownership contract. Keep real process creation, arbitrary executable launch, IPC server, owner enrollment, desktop startup, and skill/model execution disabled.



## Next: validate cached process-exit result and complete state-machine audit
- Latest code/test commits `325607ff7f61d13d462e4ce6d84d8e967f2b48f8` and `7f718ffc58d1747713695ec4ce979ad847ecc24f` preserve the observed exit code across CloseHandle failure and expose the cached EXITED result only after explicit HANDLE cleanup succeeds.
- CI workflow lookup has not yet returned a run for the latest test commit. Check again before claiming validation.
- Review all transitions: owned → timeout/owned; owned → exited; owned → exited_handle_owned → exited; owned → failed/closed or failed with retained ownership → closed. Confirm result caching, process_exited and ownership semantics agree in each path.
- Keep process creation, arbitrary executable launch, IPC server, enrollment, desktop startup and skill/model execution disabled.



## Next: validate explicit HANDLE ownership contract
- `handle_owned` now reports resource ownership independently of lifecycle state. In particular, `failed` does not by itself reveal whether best-effort cleanup released the HANDLE or left it retained for explicit retry.
- Tests assert this property for successful close, timeout, process exit, failed automatic cleanup, explicit retry and context-manager normal exit. Relevant commits: `50e8631b3409a4a065c3bec14251a1ff952a3f5f`, `e2376f023892fc7ff49933cada04ca52bda41518`, `657427648acc1e5c7a167752b6f3e1d26052079b`.
- Check for a workflow run on the latest test commit. If Actions again fails before steps/logs, retain the infrastructure blocker and do not change workflow or application code without evidence.
- Complete a transition-table review, then consider a Windows-CI-only bounded test-owned child integration only if no-shell/no-inheritance/reliable cleanup can be demonstrated. Production launch and IPC remain disabled.


## Next: resolve CI initialization blocker before validation claims
- Latest run `50525407239` has no exposed job steps or logs. Its failed-job rerun again failed for several jobs before steps; remaining jobs were still queued at the latest poll.
- Check the rerun to completion and inspect job metadata/log availability. Do not change application code or workflow configuration without concrete diagnostic evidence.
- After CI becomes operational, validate the new `handle_owned` property and its ownership assertions on Linux and Windows before any further native integration work.


## Next: validate constructor ownership and context-manager exception contract
- Latest implementation/test commits 5aeea4fab7a0fb0169724f3cc13ce92924038760 and b4e7c8f7fea73e9c47b5e170e5d55abd7c571860 ensure ownership transfers only after adapter/lock initialization succeeds and preserve a context-body exception while chaining failed cleanup.
- Run 50525506522 had all five jobs fail before exposing steps/logs. A retry was accepted; all five jobs were queued at the latest poll. Recheck the run before validation claims.
- Once CI initializes, validate the process monitor suite on Linux and Windows. Then review the remaining API contract (including initialization failure, exception chaining, state/ownership invariants) before considering any process-launch integration. Keep production launch, IPC server, enrollment and desktop startup disabled.

- Follow-up poll for run 50525506522: all five jobs completed as failure with null steps; fetching the test job log returned 404 BlobNotFound. Continue to treat this as an Actions/log-initialization blocker, not a proven application test failure.


## Next: validate the completed process-monitor transition matrix
- Transition audit and final unexited cleanup tests are committed as 41622949fa954b05855b636e793bc7c7a51795b0. The test explicitly covers close-after-timeout and repeated explicit cleanup failure before confirmed process exit.
- Workflow lookup for this commit returned no push or pull_request run. The prior known run 50525506522 completed all five jobs as failure before steps; logs were unavailable (404 BlobNotFound).
- Next obtain a real CI execution result for the latest test commit. Do not claim tests passed based on code inspection. If CI remains unavailable, inspect workflow configuration/repository Actions state through available GitHub metadata before changing YAML.
- Once validated, continue with the next narrow process-supervision boundary review. Do not introduce production process creation, arbitrary executable launch, IPC activation, owner enrollment, desktop startup or skill/model execution.

- Actions diagnosis update: tests.yml is active and includes push/main, pull_request/main and workflow_dispatch triggers. Run 50525948268 (run 705) was created for the latest docs commit, then all five jobs failed with null steps; test-job logs again returned 404 BlobNotFound. This rules out a disabled workflow/missing trigger, but does not reveal the underlying runner provisioning cause. Do not alter YAML without further evidence.


## Next: restore Actions execution, then validate process monitor
- Latest code/test commits add explicit diagnostics when best-effort CloseHandle fails during a wait/query error. The original API error remains primary; a stable note identifies cleanup failure and retained HANDLE ownership. Regression test covers explicit retry.
- Commits: `e6729b7623e2c17fd8c6eb387bbfc77231e0246a` (code), `86932fad75fa002af3aea11a5b1fcdcd2f00fc50` (test).
- CI run `50526133703`: at last poll, `windows-package-smoke`, `msix-manifest`, and `windows-native` had failed with no steps/logs, while `test` and `package-wheel` remained queued. Do not infer code/test failure or success; obtain logs/steps before classifying.
- The workflow is active and configured for push, pull_request and manual dispatch. Repeated null-step failures plus log 404 `BlobNotFound` indicate an Actions provisioning/logging blocker, but the root cause is not established. Do not make speculative workflow YAML changes.
- Keep production process creation, arbitrary executable launch, IPC, owner enrollment, desktop startup and skill/model execution disabled.

- Final poll update for run `50526133703`: all five jobs are now completed/failure, with null steps and null log URLs. No application-level test execution evidence is available; keep the code/test validation status pending.


## Next: verify final constructor ownership boundary and unblock Actions
- Constructor ownership transfer is now the final initialization operation: API adapter, lock and all state/result fields are prepared before `_handle` is assigned. Fault-injection test verifies a late initialization failure leaves HANDLE ownership with the caller.
- Commits: `6a1654091d038a82ee0c49a51a737fb2d0d2703e` (code), `11c23c05c53adeb57b8e418b396a3ae6ddc823de` (test).
- Runs `50526291745` and `50526302252` continue to fail before exposing steps/logs. At last poll, the first run's five jobs were completed/failure with null steps/log URLs; the second had three such failures and two queued. No test execution or pass is established.
- Continue investigating Actions provisioning/runner availability through GitHub-visible metadata; do not change workflow YAML speculatively. Keep all production launch, IPC, enrollment, desktop startup and skill/model execution disabled.

- Final poll of run `50526302252`: all five jobs completed/failure with null steps/log URLs. Keep test validation pending; do not classify this as a code-level test failure.


## Follow-up audit — monitor/launcher boundary
- Re-read `docs/TRUSTED_DESKTOP_LAUNCHER_DESIGN.md` against `jarvis_core/windows_process_monitor.py`. The current class remains a narrow HANDLE lifetime primitive only: it does not create/open processes, accept PIDs or paths, establish executable trust, or bind IPC. The design correctly requires the launcher to retain the exact CreateProcessW process HANDLE and derive the pipe client PID from that same PROCESS_INFORMATION result.
- No launcher integration is safe yet: the signed/protected installation and MSIX trust chain do not exist. Do not add a production process-creation path or accept caller-selected executable paths.
- Re-ran failed jobs for Actions run `50526365186` (attempt 2). All five jobs again completed as failure with `steps: null` and `logs_url: null`; direct log retrieval returned BlobNotFound. This reproduces the same pre-step failure pattern, not an application test failure. CI validation remains pending.


## Trusted launch coordinator — pure state model added
- Added `jarvis_core/trusted_launch.py`: a lock-protected, frozen-snapshot in-memory coordinator enforcing installation verification → executable verification → process creation → exact process HANDLE retention → IPC binding → active session, with explicit stop and fail-closed transitions.
- Added `tests/test_trusted_launch.py` for the successful lifecycle, skipped/duplicate/out-of-order events, invalid event types, strict non-sensitive failure codes, immutable snapshots, process-exit handling, and cleanup failure.
- This is orchestration state only. It performs no Authenticode/MSIX verification, CreateProcessW call, HANDLE operation, PID lookup, named-pipe operation, or cleanup side effect. Typed events are not cryptographic evidence and are not an OS security boundary; only trusted Core composition code may report them after real adapters succeed.
- No production launcher or IPC wiring is enabled. The signed/protected MSIX trust chain remains a prerequisite.
- GitHub Actions validation for the new commits must be checked before claiming the tests passed. The previously observed Actions runs failed before exposing job steps/logs; validation remains pending until a run actually executes the test jobs.


## Launch/IPC identity contract audit and state-machine correction
- Re-audited `windows_process_monitor.py` and `windows_named_pipe.py`. The monitor owns only the supplied process HANDLE and exposes exit/ownership facts; the pipe server currently accepts a plain positive integer PID. Therefore, the pipe constructor is not itself a trusted-launch boundary and must remain unreachable from models, plugins, skills, HTTP or other untrusted callers.
- Production composition must obtain `hProcess` and `dwProcessId` from the same successful `CreateProcessW` / `PROCESS_INFORMATION` result, transfer that exact process HANDLE to `WindowsProcessHandleMonitor`, and retain monitor ownership throughout the pipe session. Only then may Core pass the paired PID to the fixed-name pipe server. Never recover identity by reopening a PID, and tear down the pipe before releasing the process HANDLE.
- The current Python interfaces cannot cryptographically prove that a PID and HANDLE came from the same native creation result. Do not add a cosmetic wrapper or caller-constructible “trusted PID” token and mistake it for a security boundary. A future native launcher/composition boundary must own the pair and expose no arbitrary PID injection path.
- Audit found a state-machine defect: `EXECUTABLE_VERIFIED` was declared but had no legal transition, while installation verification incorrectly advanced directly to executable-trusted. Added a distinct `INSTALLATION_VERIFIED` state and now require two separate ordered gates: installation verified → executable verified → process created. Added the installation-verified state to the permitted early-stop set.
- Relevant commits: `b74765cc10531ba4aca2ba58c98e2faf39213ad0` (state correction), `31cfac67979ebaba1c624c0396d8ec870361980a` (test expectation).
- No real launcher, process creation, pipe activation, or enrollment wiring was introduced. CI validation remains pending until GitHub Actions exposes actual test steps and logs.


## Trusted process session ownership ledger added
- Added `jarvis_core/trusted_process_session.py`, a pure in-memory ledger for process creation, creator-held raw HANDLE, transfer to the process monitor, fixed-PID pipe binding, client connection, process exit, and teardown.
- The ledger distinguishes creator ownership from monitor ownership. Process creation records that the creator still owns the raw HANDLE; only after monitor construction succeeds does the monitor-ownership fact become true. If transfer fails, the creator can still record and perform its own cleanup. This closes an important gap where a created process could otherwise appear resource-free before HANDLE transfer.
- Pipe binding and client connection require the same recorded PID and a retained monitor-owned process HANDLE. Teardown is strictly ordered: stop session → close/disconnect pipe → release process HANDLE → complete. Completion is rejected while any resource ownership remains.
- Confirmed process exit moves directly to STOPPING while retaining both ownership facts until cleanup is explicitly recorded. Failure snapshots preserve outstanding resource ownership; cleanup can still be recorded after a failure.
- Added `tests/test_trusted_process_session.py` covering normal teardown, PID mismatch, Boolean PID rejection, process exit, creator-to-monitor HANDLE transfer, creator cleanup when transfer fails, idempotent stop, immutable snapshots, and refusal to complete with outstanding resources.
- This ledger is not a native trust boundary and does not perform process creation, HANDLE transfer/close, wait, named-pipe creation/connection, or PID verification. The native composition root must still prove that PID and HANDLE came from the same PROCESS_INFORMATION result. No production wiring was enabled.
- Commits: `f56efe852671c02c24cce61764d54446d2107b24` (initial ledger), `a62bfb7931620d5955a3d93d77408f2621aa20e7` (tests), `9181479a88b8c199a7aa3dd3bfa8a9e6a59f9ba8` / `fe186cae37c57ced351b60f4ce16e29ca1e7d66b` (exit and PID validation), `28f5532d4ddb9159604839371a5465f2915d0e24` / `23130a3e4936d71b8f39c9f35668a53b39e8f010` (explicit HANDLE ownership transfer).
- CI validation remains pending until Actions runs expose actual test steps and logs.


## Core Session Supervisor added
- Added `jarvis_core/supervisor_session.py` and `tests/test_supervisor_session.py`. The Core-owned supervisor coordinates the trusted launch state machine, process-session ownership ledger, and process HANDLE monitor for one already-created process.
- The supervisor accepts no executable path, creates no process or pipe, performs no trust verification, and dispatches no IPC messages. Trusted composition code must supply the monitor and pipe adapter only after native creation/binding operations succeed.
- Important lifecycle correction: the existing process monitor previously closed its HANDLE immediately when a wait observed process exit. That could violate the required pipe-before-HANDLE teardown order. Added opt-in `wait(..., release_on_exit=False, release_on_error=False)` so the supervisor can observe exit or a wait failure while retaining HANDLE ownership. Defaults preserve the existing auto-release behavior for existing callers.
- On confirmed process exit, the supervisor moves the session to STOPPING, closes the pipe first, then closes the process HANDLE, and only then completes both session and launch state machines. Pipe-close or HANDLE-close failures retain ownership facts and permit explicit cleanup retry. Cleanup is forbidden before OS-confirmed process exit; this supervisor does not terminate a still-running child or claim that closing a pipe requests shutdown.
- Added tests for timeout, exit ordering, pipe close failure/retry, HANDLE close failure/retry, observation failure preserving ownership, PID mismatch, exit before client activation, and exit before pipe creation.
- This remains Python orchestration, not an OS security boundary. It cannot prove PID/HANDLE same-origin; that proof still belongs to a future native CreateProcessW composition boundary. No production process launch, pipe activation, desktop startup, or enrollment was enabled.
- Commits: `dbaa17159e6198c991e9ecb540893aea1038a0bd` (monitor retention mode), `83c9e5769907d038f8b681b6032807c2edd635cb` (monitor tests), `eded60c2348ff5b54f72032d372e9d7de9b55b98` (deferred-release lock fix), `47b33fea0a51a7374022ad7b053f75e42e8aca2a` / `a329bcaba6ef87b29f66ce41b154350c080185ce` (supervisor and tests), `bb45eb1e1e889b93563ba9a1acdd684cf6788f1e` / `bd9a2250a6509566d8c3bd52fd2b76dc2a3a7ed6` (state alignment and edge cases).
- GitHub Actions validation must be checked separately; do not infer tests passed from successful commits.


## Core Runtime Composition Root added
- Added `jarvis_core/runtime_composition.py` and `tests/test_runtime_composition.py`.
- `CoreRuntimeComposition` is the explicit in-process composition root for the existing Core readiness supervisor, lifecycle, trusted launch coordinator, and trusted process-session supervisor factory. It accepts fixed readiness callables or constructs database/policy checks only from explicit caller-supplied paths.
- Core readiness and executable trust remain separate gates: successful DB/policy readiness leaves launch state STOPPED. A process-session supervisor can be created only after Core reaches READY and the separately owned launch coordinator reaches EXECUTABLE_TRUSTED. Only one session supervisor is created per composition instance.
- Core stop is refused while a created process-session supervisor still reports live/unreleased resources. Readiness-only stop/restart is supported. Lifecycle operations on the composition root are serialized with an internal re-entrant lock.
- The composition root does not discover paths, create a database, verify installation or executable signatures, create a process, bind a pipe, start services, launch the desktop, enroll an owner, or enable skills/models/tools. The launch coordinator remains an in-process orchestration object; native adapters must supply truthful results, and Python-level event sequencing is not a security boundary.
- Added tests for healthy and degraded readiness, explicit-path handling, invalid policy rejection, independent executable-trust gate, one-session rule, stop refusal with outstanding session ownership, and readiness-only restart.
- Commits: `65c23e0d4975c09a41965b46c6c4d3b0f93a439e` (composition root), `ea09a5549fda0d04a40338eb339f398c20aa3261` (tests), `55d6245d1ce0cfca7ccdccd4bbaf4a7472461105` (serialized lifecycle operations).
- GitHub Actions validation remains a separate gate; successful commits do not establish test success.

- Follow-up lifecycle hardening: Core shutdown now requires any created process-session supervisor to reach CLOSED, even if that session has not yet created a process. This prevents silently abandoning a reserved session object and leaving the launch coordinator in an intermediate trusted state. Commits: `bcef09d4e2784bdb2f8d9ccbd2b1cc004defacf4` / `25844f7478ab62eaa66e1a4b6ed97b12a0f51c7e`.

- Integration completed: the existing `jarvis-core diagnose` CLI now constructs and runs `CoreRuntimeComposition` instead of assembling readiness checks independently. It explicitly stops the in-memory readiness lifecycle after producing the report; no OS services are started. Commit: `39352fecdaf8330e4cb99453a5df535a0b022e08`.


## Static Core Module Dependency Registry added
- Added `jarvis_core/module_registry.py`: immutable trusted built-in module metadata, validated phases, deterministic topological ordering, and dependency-closed startup plans.
- Added `tests/test_module_registry.py` for ordering, dependency closure, phase inversion, missing/duplicate/self/cyclic dependencies, malformed metadata, unknown requests, and no dynamic registration.
- Initial built-in catalog separates required Core foundations (configuration, policy, owner identity, database, audit, lifecycle, task engine) from optional adapters (model router, skill runtime, desktop shell, voice interface). Optional modules are not activated by the registry.
- Integrated plan inspection into `CoreRuntimeComposition.module_startup_plan()`. This returns metadata only: it imports no module, executes no factory, starts no service, and does not change lifecycle state.
- This Core Module Dependency Registry is deliberately distinct from the persistent Skill Registry / Session Permission Store in `CORE_REGISTRY_AND_SESSION_PERMISSIONS.md`. No plugin/skill registration or activation API was added.
- Design details: `docs/CORE_MODULE_DEPENDENCY_REGISTRY.md`.
- Commits: `410963f66fb93cc953ef364179c2a44c89e48e89` (registry), `8f0e1dcef110f520a17e3de914fce6fd6976167f` (registry tests), `1d1c7d630c859330bd578aa91f555a6aaa3f927a` (runtime integration), `1617156e56c1f363522c14c28d85b6ff741cb295` (integration test), `979120e4836f0bc3797e5f363e97423a185445ab` (design document).
- GitHub Actions validation must be inspected independently; source commits are not test evidence.

- Default-plan hardening: calling `plan()` now includes required Core foundations only; optional model/skill/desktop/voice adapters require explicit opt-in by name. This prevents a generic startup-plan request from implicitly selecting optional capabilities. Commits: `617d57aac7c1732a280074917e6975f356a70ad7` / `85fae134699062996c68279aec600d989a314eef`.


## Strict Core Configuration added
- Added `jarvis_core/configuration.py`: immutable schema-v1 configuration for explicit database/policy paths, explicitly selected optional built-in modules, log level, and bounded worker/memory budget settings.
- Configuration rejects unknown fields, unsupported schema versions, missing paths, duplicate/unknown/non-optional module selections, invalid log levels, Boolean-as-integer values, and out-of-range resource limits. Direct dataclass construction also validates and refuses mutable module lists.
- Added `CoreRuntimeComposition.from_configuration()` to bind readiness checks to configured explicit paths and to use the configured optional module list for plan inspection.
- Resource limits are currently inert configuration values. No worker pool, memory governor, logging sink, model, skill, desktop, or voice service is started. No permission or capability is granted by configuration.
- Tests: `tests/test_configuration.py` and extended `tests/test_runtime_composition.py`.
- Commits: `ed9f56cf5aeec6028aecbfe43ae85411b11f889e` (configuration), `fff8816d8ccfb67a6e8c60f50e5a0f331e0518d4` (tests), `7b3abbbc3c8b813e3cdb15a91b9149ebb3c668dd` (runtime integration), `b9498580ab2406aaea5d44f181b044a3cfec5ea7` (integration test), `2e10851d786485626356a8b6f54d9f593c371a04` / `a553a4fffbb3e26d9fcacb99b216fbb9657e29e4` (constructor validation), `534e7780753acd21c38e60e306ac70d51050eaf5` (composition boundary validation), `6b86013ed401a15d21bb5ce73ccb3da9c5c313d8` (design update).

- Validation status: latest code commit `534e7780753acd21c38e60e306ac70d51050eaf5` triggered Actions Run `50527844805` (Run 773). All five jobs reported failure before exposing any steps or logs (`steps=null`, `logs_url=null`). This is not evidence of a test assertion failure; code validation remains pending until runner diagnostics are available. Earlier Runs 758/761 showed the same pre-step failure pattern.


## Core Module Lifecycle, Health, and Resource Admission added
- Added `jarvis_core/module_lifecycle.py`: explicit adapter injection for one validated plan, dependency-ordered startup, dependent blocking, independent-module isolation, reverse-order teardown, stable failure codes, and retryable cleanup after failed start/stop.
- A failed start is retained in teardown order because it may have partially acquired resources. Core shutdown invokes module teardown first and refuses readiness shutdown if any module cleanup remains incomplete.
- Added `jarvis_core/module_health.py`: caller-driven `check_once()` polling of currently running modules. It creates no timer or background thread. Unhealthy modules become FAILED and dependents become DEGRADED; unrelated modules remain available.
- Added `jarvis_core/resource_governor.py`: thread-safe worker-slot and declared-memory reservations with original-object leases, bounded by CoreConfiguration. This is admission accounting only: no actual CPU quota, OS memory enforcement, thread pool, or process termination.
- Integrated lazy ResourceGovernor construction, lifecycle-manager creation after Core READY, and polling monitor access into `CoreRuntimeComposition`. No dynamic import, plugin discovery, model activation, skill activation, desktop/voice startup, or automatic polling was introduced.
- Added tests: `tests/test_module_lifecycle.py`, `tests/test_module_health.py`, `tests/test_resource_governor.py`, and extended `tests/test_runtime_composition.py`.
- Main commits: `7d0c52752dd109f81fc500fcb7d604dfc3f4108c` (lifecycle), `a9ec4c472f7b5989754c129d54ee2541f11746d2` (lifecycle tests), `b56f6f21fdab59d9a667f283051b3d1e369cd100` (health), `1b2d10e7a8afe7d616be829d61859e74e9137679` (health tests), `df83a7f1a24edb1590696348b41d9fe49818d33b` (resource governor), `d0367d8000b589b1d1eb4a02d39815b289aebb47` (resource tests), `d97aaf5c701cd0cfb5ac35b504d1228a13ff73c2` (composition integration), `776ddfa181934e116606585cb766c9a176d9f9f4` (integration tests), `94daa4abf0bdfc42534995d6c43728d0057132d7` / `9ee2afe6a6ae65431d5e1e3e4bfc06e84f574298` (ordered shutdown), `09570225fc5a3a4ed9b47d8c104395a6453b890f` (identifier validation).
- Follow-up hardening commits: `67f555e78346df41fab6f109c4bc3fab23216b0a` / `c33fa95a97aed69fd9e0e5fb1892ba7eca3f623f` (failed-start teardown), `819972435ffc709ea297bca9277c9ba81600113d` (health-poll dependency race), `61a377482b4203ca7577cdf628631df7dad6298c` / `64467fbd63ba3c1723e74ac363a31558154b3ad2` (lease identity), `2da89d6545cea1172958ded8a1ecdab492590af3` / `dd63f4c92450126aef30fd8c6eb9a0e66a044561` (plan validation).
- CI validation is pending; inspect Actions on the latest commit. Earlier Actions runs have repeatedly failed before steps/logs are provisioned, which is not evidence of a test assertion failure.

- Design details: `docs/CORE_MODULE_DEPENDENCY_REGISTRY.md` (commit `695b01cd362e6b6d80bff8e045a84142a54b1902`).

- Failure-policy refinement: required module startup failure or health loss now marks the module runtime FAILED; optional-only failure remains DEGRADED. Both states retain reverse-order cleanup and prevent Core shutdown until resources are released. Test: `test_required_module_failure_fails_the_module_runtime`. Commit: `967f06ade9584efb70fc91fd7dd26e3c58bcf515` / `b12bb22329a244d066f796f76114bec123c569ce`; design note `0791f9e211da2fc11d16b846d6bbebc69ac224ad`.

- Latest Actions check: Run `50528293704` (Run 799), triggered by code commit `b12bb22329a244d066f796f76114bec123c569ce`, ended with all five jobs failed before any step was provisioned; each job has `steps=null` and `logs_url=null`. No test output is available, so validation remains pending and no assertion failure is inferred.


## Core Task Scheduler V0.1 added
- Added `jarvis_core/task_scheduler.py`: explicit priority/FIFO admission queue, bounded entry count, resource-aware worker/memory reservations, queued pause/resume, queued cancellation, active cancellation intent, and identity-bound claim release only after explicit stopped confirmation.
- Integrated one lazy Core-owned scheduler into `CoreRuntimeComposition`; it shares the existing ResourceGovernor and is available only while Core readiness is READY.
- Core shutdown now refuses to proceed while scheduler entries remain queued, paused, or active. This prevents silently dropping transient scheduler state.
- Added `tests/test_task_scheduler.py` and extended runtime composition tests for shared resource accounting, readiness gating, and shutdown drain.
- This V0.1 scheduler is intentionally an in-memory admission layer, not a durable queue or worker pool. SQLite remains the source of truth; Core must revalidate persisted task/step state and all existing Policy/Approval/Registry/Session-grant/Capability gates before invocation preparation. No task is automatically executed or replayed by the scheduler.
- It creates no background threads and does not invoke models, skills, plugins, subprocesses, shell, filesystem, network, or IPC.
- Main commits: `bc11e642b6b061965d34fbd1d94a3096e7bb0eed` (scheduler), `fb84071238ae4e79f2edb3d9fc20f557b485f0b5` (tests), `944a3236ffccf16609e4408183a1b32c36e9e21c` (Core composition), `717dc21fc445752073f60015a48d4b2cbae4d1e5` (composition tests), `c739a76e0a6977df260b366dd6339e930b90b1e1` (bounded total entries), `a7c64a7df1aeed907ac49c4831665666a8e130b8` / `f08c3b0d33d170609200797a6beff07e06ae8ad0` (shutdown drain gate).
- Design: `docs/CORE_TASK_SCHEDULER_DESIGN.md` (e6454bd0a886a03c214bdb09ba69c75094bbabc2).
- Next: implement a Core-owned Task Coordinator that reads durable ready tasks/steps from SQLite, hydrates scheduler candidates after restart, revalidates task version/status before claiming, and persists pause/cancel/priority decisions with mandatory event + audit transactions. Then add scheduler/dispatcher orchestration that calls the existing capability-gated outbox path only after durable revalidation. Do not add a real worker or automatic background execution yet.

- Latest Actions check for scheduler code commit `f08c3b0d33d170609200797a6beff07e06ae8ad0`: Run `50528559814` (Run 809) ended with all five jobs failed before steps/logs were provisioned (`steps=null`, `logs_url=null`). No test output was available; scheduler validation remains pending and this is not evidence of an assertion failure.


## Durable Task Coordinator V0.2 added
- Migration 010 adds `tasks.priority` (0–100, default 50) and `tasks.estimated_memory_mb` (0–4096 MB, default 256), plus a schedulable-task index. Source and packaged migration copies are byte-identical. SQLite test fixtures now apply the tenth migration.
- Added `SQLiteTaskRepository.list_schedulable_tasks()`: only non-cancelled READY tasks with at least one READY step are candidates; order is priority descending, then creation time and task ID.
- Added `claim_ready_task()`: within one `BEGIN IMMEDIATE` transaction it rechecks task status/version/cancel flag and ready-step existence, transitions READY → RUNNING, and appends task event + audit atomically. It returns the selected step and incremented version.
- Added atomic audited priority changes, durable pause/resume transitions, and safe resume checks that reject any running/verifying/interrupted/unknown step. Priority changes increment the task optimistic-lock version.
- Added `jarvis_core/task_coordinator.py`: restart hydration from SQLite, priority/version refresh, resource admission through the existing scheduler, transactional revalidation before claim, stale-candidate discard, and reservation release if durable claim/audit fails.
- Integrated one TaskCoordinator factory into `CoreRuntimeComposition`, available only after Core readiness and bound to the Core-owned TaskScheduler.
- Added `tests/test_task_coordinator.py`; extended scheduler and runtime-composition tests. Audit-failure tests assert that task state/event changes roll back and transient resource reservations are released.
- This is still not a worker or dispatcher: it does not create invocations, consume capabilities, claim outbox messages, execute skills/models, or auto-run in the background. The existing one-time capability-gated `claim_next_outbox()` remains the dispatch authorization boundary. Running tasks after restart remain quarantined for reconciliation.
- Main commits: `605118b3bb184ee155dc0309606e474fb6561040` / `87f42cf426e421a7fe425d691d238513455a8644` (migration copies), `9c677a9f7cee9e2fe43818f8e2981856bf542cbe` (SQLite durable query/claim), `25e96d48067677e9f14abd0a0dc8b737b5be091a` (scheduler version binding), `461216f388517a3eeb342edb27241304d2ac1236` (coordinator), `4968178712402c5d0d25ecdf51df372fd9d00492` / `87c2cd6577838cebbbfaaa2f6ca13c4a768f85be` (Core integration), `ef3e2cc91241078cd25cba19cc8261d549bcf401` / `315be592c4ef7e1fd6ad86abcd91457e9b4ae60c` / `13107894a12184054edd7b030402243dfdbe990a` / `46960896bc838176b3c321054de3f61ea795ea62` (durable pause/resume), `a640934e3505c17200d7f981e670631f9236ce99` / `c0e55ec5ba347f2a14e883fd43baaf4c6382dd41` / `228f69909b745074662ab1a495f787739d3dc4c4` (coordinator tests), `da37d8a0657a2289c9e560d80d61eee7b756a8ef` (scheduler tests).
- Design: `docs/CORE_TASK_SCHEDULER_DESIGN.md` (`f790e3ebe01dc85fa69057efc0be06cb083b9577`).
- Next: build the Core Dispatcher bridge around the existing capability-gated outbox path. It must accept only a durable coordinator claim, re-read the exact ready step and invocation snapshot, and never issue or redeem permissions itself. Then add explicit cancellation intent persistence and reconciliation workflows. No real worker activation until the dispatcher contract, cancellation/unknown-outcome handling, and native trusted launch boundary are proven.

- Latest Actions check for Task Coordinator test commit `228f69909b745074662ab1a495f787739d3dc4c4`: Run `50529063726` (Run 830) ended with all five jobs failed before any steps/logs were provisioned (`steps=null`, `logs_url=null`). No test output is available; this implementation remains unverified by CI and no code assertion failure is inferred.

- Retried failed jobs for Run `50529063726` once. The retry again ended with all five jobs failing before steps/logs were provisioned (`steps=null`, `logs_url=null`); the failure remains an Actions runner/job initialization issue with no test output. No CI pass is claimed.


## Core Dispatcher V0.2 implemented (worker remains disabled)
- Added `jarvis_core/dispatcher.py`. It requires the exact active coordinator lease object identity; forged/copied scheduler leases are rejected before any approval is consumed.
- Dispatcher verifies invocation task/step IDs against the coordinator claim, then supplies the claimed running task version to `consume_approval_and_prepare_invocation`. The repository now checks that version inside the approval/snapshot/step transaction.
- The existing atomic prepare transaction consumes the approved snapshot-bound approval, creates prepared Invocation + pending Outbox, issues a one-time capability hash and writes audits. The raw token remains only in memory.
- Dispatcher then redeems that token against the exact Outbox ID via the existing `claim_next_outbox` transaction, which rechecks Registry verification/enabled state, Manifest digest, active Session grants, snapshot and capability bindings; it consumes the token, marks Outbox claimed / Invocation dispatching / Step running, and audits the claim.
- Returns a recursively immutable minimal `DispatchEnvelope`. No process, pipe, subprocess, Skill Worker, thread or automatic retry is started.
- Integrated one dispatcher factory into `CoreRuntimeComposition`; it requires Core READY, an already-created coordinator, and the identical repository object.
- Added tests for end-to-end capability-gated dispatch, forged lease rejection, stale task-version rejection before approval consumption, and immutable request envelope; extended runtime composition lifecycle tests.
- Main commits: `95b4920e1520cfdb76a1481379b283393780a524` (task version binding), `afe3ca273cc312b320b3cf046946518bbebdbba1` (dispatcher), `9161579093035704866e6be65e1018fb757738f9` / `0e2a98affbf4e5922b348765c2729649ac8c2aad` (Core factory), `3d0618d0e4e3a8a85b02b523f6b56d978aa21708` / `b43cf3a45d8fd61b145b9d8cbdd6469fb0553586` (lease identity), `ff101ff2b1fe062d6d0badfcdd5dfc7181696658` / `fff642c1c1753f7952e56a5123b1bf1899129c78` (dispatcher trust + immutable envelope), `dab144fd0e2fa62604816988a94456632a89e771` / `31da7ad96d4100769febff917095da271fa4f86b` / `0c352c5e9f3bba9172feca58912327c88feae438` / `806a6f923c686170b4b2d87bd348b6398b53fe0c` (tests), `84e3b39067a5c2a13037ea2adb5e739e8dc46ce4` (runtime tests), `b43cf3a45d8fd61b145b9d8cbdd6469fb0553586` (state validation fix).
- Design detail: `docs/DISPATCHER_DESIGN.md`.
- Next: implement fake in-process dry-run worker with a strict request/result schema and no OS access. It must accept only a DispatchEnvelope, return a bounded deterministic result bound to invocation ID, skill/version and input digest, and never access SQLite or hold capability tokens. Add explicit ACK/result/timeout/unknown-outcome and crash-recovery tests before any real worker or subprocess.

- CI Run `50529479914` (Run 846), associated with Dispatcher tests, failed across all five jobs. One retry was requested; the latest job inspection again shows `steps=null` and `logs_url=null` for every job. No test process output was produced, so Dispatcher correctness remains unverified by CI. No CI pass is claimed.

- Dispatcher hardening follow-up: outbox claim tokens are now generated internally with `secrets.token_urlsafe(32)`. TaskCoordinator retains the exact issued CoordinatedTaskClaim object until confirmed stop; a copied/re-wrapped claim or modified running version is rejected before approval consumption. Added regression coverage for rewrapped claims.

- CI Run `50529658212` (Run 855), including the claim-identity hardening tests, failed on all five jobs. Retried once; all five again failed before any step was provisioned (`steps=null`, `logs_url=null`). This is consistent with the recent Actions runner initialization failures; it does not provide test diagnostics. No CI pass is claimed.

- Latest Actions Run `50529754964` (Run 860), after replacing fabricated test claims with actual TaskCoordinator-issued claims, again failed all five jobs before any steps/logs were provisioned. One retry was requested and produced the same no-step failures. This leaves the Dispatcher tests unexecuted in CI; code remains committed but not CI-verified.

- Additional binding hardening: CoreDispatcher now verifies that its SQLiteTaskRepository is the exact repository object already owned by TaskCoordinator; a second wrapper over the same connection is rejected. Added regression test.

- CI Run `50529832555` (Run 864), including repository-identity tests, again failed all five jobs with no provisioned steps or logs. The repeated pre-step failure means the test suite has not executed; no CI pass is claimed.


## Fake Dry-run Worker V0.1 added
- Added `jarvis_core/fake_worker.py`: accepts only the immutable Core `DispatchEnvelope`, validates the exact invocation request schema, invocation binding, timezone-aware deadline and canonical input digest.
- Emits separate transport ACK and dry-run result records bound to invocation ID and request digest. The result is explicitly `dry_run_not_executed`; input is never interpreted and no skill is invoked.
- Rejects duplicate invocation IDs within the worker instance. This in-memory guard is test-only, not durable idempotency.
- The worker has no SQLite, Capability token, filesystem, network, subprocess, shell, model or Skill Runtime dependency.
- Added `tests/test_fake_worker.py` for normal ACK/result binding, duplicate delivery, input digest tampering, expired deadline and invalid envelope.
- Added `docs/FAKE_WORKER_DESIGN.md` describing the boundary and limitations.
- Commits: `f358ed79e9c9697e34a93b9d8ed334e9fada98ff` (worker), `fa602df78d2ecaa7b6d3f06db8155f17776c8ffd` (tests), `a88d0ab231dbb2f7114827135c0edf43ec025734` (design).
- Not yet connected to Core Dispatcher automatically; no result is persisted and no task/step is marked successful. A crash after dispatch claim remains unknown and must not be replayed.


## Fake Worker Result Verifier V0.1 added
- Added `jarvis_core/result_verifier.py`: Core-side verification of Fake Worker ACK and DryRunResult against the exact DispatchEnvelope.
- Verifies invocation identity, request digest, input digest, Skill ID/version, ACK acceptance, timezone-aware timestamp ordering, deadline and exact `dry_run_not_executed` output marker.
- Rejects duplicate result submissions within this verifier instance and returns only `dry_run_verified_not_executed`.
- Explicitly does not mark tasks/steps successful, mutate SQLite, release worker resources, or provide execution authorization.
- Added `tests/test_result_verifier.py` covering valid dry-run receipt, invocation mismatch, skill version mismatch, forged success claims, duplicate submission and late result.
- Added `docs/RESULT_VERIFIER_DESIGN.md`.
- Commits: `93c0fc430d18c90745788e1c69b4d32bd95628b6` (verifier), `bd8b6f1535dec3f509add51545ac8eea8c43faab` (tests), `d7b1cdccf851adc05f6a33824c9c1bf1b7dff6da` (design).
- Remaining: durable authenticated ACK/result receipt, timeout supervision, crash/unknown-outcome reconciliation and idempotent persistence. No automatic retry or real worker activation.


## Durable Execution Receipt Ledger V0.1 added
- Added migration 011 in both trusted package migrations and the database source tree: `execution_receipts` stores one ACK and one result per invocation, canonical payload JSON, payload/request digests, receive timestamp and explicit verification status.
- Added `SQLiteTaskRepository.persist_worker_receipt`: checks the live dispatch claim token, invocation identity and digest of the exact persisted request; inserts receipt and mandatory audit atomically.
- Duplicate receipt kind, stale claim, mismatched request digest and mismatched invocation are rejected. New receipts remain `received`, never implicitly verified.
- Added tests in `tests/test_sqlite_store.py` for durable insert, uniqueness/idempotency and audit-failure rollback; migration 011 is included in its migration fixture.
- Added `docs/DURABLE_EXECUTION_RECEIPTS.md`.
- Commits: `860f3d2c4c25a10bf53557a4560941d76412e825` (database migration), `e6981376365b57b771a34319fe82bd59252211ca` (packaged migration), `701605835506a10ca87aaec8f620155f950aa97f` (repository API), `52c68782cc7c99485a8231c712bc3d27f3d23b57` (tests), `3b44779adde1b2c0283ad777c03ae578eebb075b` (design).
- This persists receipts only; it does not mark tasks/steps successful, mutate invocation/outbox states, authenticate a remote worker transport, or release resources. Explicit Core verification/status transition remains next.



## Receipt Verification Persistence V0.1 added
- Added `SQLiteTaskRepository.get_execution_receipt()`: parses the persisted payload and recomputes the canonical SHA-256 digest; corrupted/tampered payloads fail closed.
- Added `set_execution_receipt_verification()`: allows one-way `received` → `verified` / `rejected` / `unknown` decisions, with mandatory audit in the same transaction. Duplicate decisions and state regression are rejected.
- Added tests for successful one-way verification, duplicate/state-regression rejection, audit-failure rollback, and payload tampering detection.
- This is persistence only, not semantic verification. It does not mutate task/step/invocation/outbox state or release resources. The API must be called only by trusted Core verifier code.
- CI validation is pending; no test pass is claimed until Actions provisions actual steps and reports results.

- Receipt protocol hardening: result receipts now require a prior durable ACK for the same invocation/request digest with `accepted: true`; added regression coverage for out-of-order result rejection and valid ACK→result persistence. The latest test commit has not yet produced a discoverable Actions run; no CI pass is claimed.


## Core Durable Receipt Verification Bridge V0.1 added
- Added `jarvis_core/receipt_bridge.py`: accepts the Core-issued DispatchEnvelope and typed Fake Worker ACK/result, persists them, reloads canonical durable payloads, checks exact field sets, reconstructs typed records, and invokes the existing Core verifier.
- On successful semantic verification, both ACK and result receipt statuses are marked `verified` with mandatory audit. A semantic rejection marks pending receipts `rejected` when audit persistence succeeds; persistence/audit failures remain unresolved and fail closed.
- A non-accepted ACK is explicitly rejected and cannot be followed by a result. Forged invocation bindings and malformed durable schemas are rejected.
- Added `tests/test_receipt_bridge.py` for happy path, forged success rejection and invocation mismatch.
- This remains Fake Worker dry-run only. It never marks task/step success, changes invocation/outbox state, releases resources, or enables real execution. Remote transport authentication and crash/unknown-outcome reconciliation remain future work.
- CI has not yet reported a run for the bridge tests; no test pass is claimed.


## Execution Outcome Reconciliation V0.1（只读首版）
- 新增 jarvis_core/reconciliation.py：只读汇总 Invocation、Outbox、ACK 与 Result 的持久化状态，输出保守 outcome_state。
- 新增 SQLiteTaskRepository.list_execution_reconciliation()：关联读取 invocation/outbox/receipts，并在返回前重新计算每份 receipt 的 canonical SHA-256，发现损坏即 fail-closed。
- 明确区分 not_dispatched、dispatch_outcome_unknown、ack_received_result_missing、result_pending_verification、verified_dry_run_not_executed、rejected、unknown 与 manual_review_required。
- 所有快照固定 automatic_retry_allowed=false、state_mutated=false；ACK 缺失 Result、Worker 崩溃、Core 重启等不确定情形都不触发重派。只读快照不代表执行完成，也不释放资源。
- 新增 tests/test_execution_reconciliation.py，覆盖未派发、ACK 无 Result、待验证 Result、双回执 verified、unknown/rejected 和 claim 后无回执等分类。
- 修复 Receipt Bridge 的部分提交风险：新增 set_execution_receipts_verification()，在同一个 BEGIN IMMEDIATE 事务中校验整组回执均为 received、批量改状态并逐条写入 mandatory audit；任一失败全部回滚。Bridge 成功与语义拒绝路径均改用批量原子接口。
- 新增 docs/EXECUTION_OUTCOME_RECONCILIATION.md。
- 仍未实现自动恢复、自动重试、task/step 成功转换、真实 Worker、远端身份认证或 exactly-once 保证。下一步补充 SQLite 集成测试与重启恢复验证；任何 unknown 仍需显式人工/Core 决策。


- Receipt protocol integration hardening：发现 Worker/Verifier 使用带 sha256: 前缀的 canonical digest，而 migration 011 的 request_digest 列要求 64 位 hex。现已在持久化边界验证两种输入形式、统一存储无前缀 hex，并验证 typed payload 自身的 request_digest；ACK/Result 的数据库关联比较使用规范化值。没有修改已发布 migration 011 checksum。


## Crash Recovery Verification V0.1（首版已实现）
- Receipt Bridge 新增 resume_verification(invocation_id)：从 SQLite 只读快照恢复原始 invocation request、ACK 与 Result，不重新创建 invocation/outbox，不接触 Worker。
- SQLite reconciliation snapshot 现在返回 canonical invocation request；重新计算 request SHA-256，并验证 ACK/Result 的 request_digest 与该请求一致。Receipt payload 仍会先校验自身 canonical SHA-256、invocation_id 与可选 request_digest。
- 仅当 ACK 与 Result 同时存在且状态同为 received 时，才恢复语义验证并通过一个原子事务将两份回执标记 verified；若两份已 verified，则只读重建验证结果。
- 缺失 Result、状态不一致、rejected、unknown 均不做自动修复、不重派、不重放。
- 历史恢复只检查 Worker 的 ACK/Result 时间戳是否早于原始 deadline；Core 重启发生在 deadline 之后，不会单凭当前时间拒绝已在 deadline 前完成并持久化的回执。
- Verifier 对完全相同的 ACK/Result 对支持进程内幂等重复验证；同一 invocation 的不同回执对仍拒绝。跨重启的持久化状态以 SQLite 为准。
- 新增桥接测试覆盖恢复、已 verified 幂等读取、部分状态拒绝及 deadline 后恢复；新增 verifier 测试覆盖相同回执幂等与冲突回执拒绝。
- 已增加完整 SQLite→Receipt Bridge 恢复集成测试，以及 request/index 绑定篡改测试；测试尚未获得有效 CI 执行结果。
- 仍然不实现 Worker 重启/重派、真实执行、Exactly-once、task/step 完成或资源释放。下一步应先解决 GitHub Actions Job 在 runner steps 产生前统一失败的问题，再根据有效测试结果修正剩余问题。
- 恢复时间边界进一步收紧：恢复模式不仅验证 Worker 声称的 ACK/Result 时间早于 deadline，还验证 SQLite 中 Core 实际持久化的 ack_received_at/result_received_at 也早于 deadline。迟到后才落库的回执不会因 Worker 回填较早时间而通过。


## Core Recovery Coordinator V0.1（显式恢复协调器已实现）
- 新增 `jarvis_core/recovery_coordinator.py`：提供 Core-owned、显式调用、限量扫描的恢复入口，单次读取 digest-checked reconciliation snapshot。
- 只有 ACK 与 Result 同时存在且状态均为 `received` 时才调用 Receipt Bridge；双 `verified` 仅报告，不重复写入。
- 缺失回执、状态不一致、`rejected`、`unknown` 均隔离并保持原样；单条恢复失败记为 deferred，继续处理其他独立 Invocation；扫描失败则整批 fail-closed。
- 批次 limit 严格限制为 1..1024；要求 Coordinator 与 Bridge 持有同一个 Repository 对象。
- 新增 `tests/test_recovery_coordinator.py`，覆盖正常恢复、已验证跳过、缺失/部分/unknown/rejected 隔离、单条失败继续、扫描失败及 limit 校验。
- 新增 `docs/CORE_RECOVERY_COORDINATOR_DESIGN.md`。
- 此版本尚未接入 Runtime 自动启动，不启动线程、不启动 Worker、不重派、不重放、不更改 Task/Step/Invocation/Outbox 状态、不释放资源，也不提供 exactly-once。CI 仍需有效执行后才能确认测试结果。

## Startup Recovery Gate V0.1（启动就绪门已接入，可显式启用）
- `CoreRuntimeComposition.configure_startup_recovery(coordinator)` 可在首次 start 前安装强制 readiness check；检查同步发生在 Core READY 之前。
- 成功恢复/已验证的回执对可通过；无回执且 Outbox 未跨 dispatch boundary 的 invocation 不阻塞。
- claimed/delivered/unknown Outbox 缺少回执被明确分类为 `DISPATCH_OUTCOME_UNKNOWN`；缺失/部分/不一致/拒绝/unknown 回执及 deferred 验证均阻止 READY。
- 扫描或协调异常 fail-closed，异常细节不暴露；Core DEGRADED 时现有 scheduler、Task Coordinator、Dispatcher、模块和进程会话入口继续因 READY 检查而不可用。
- 更新 `jarvis_core/recovery_coordinator.py`、`jarvis_core/runtime_composition.py`；新增 Runtime Gate 测试及未知 dispatch 分类测试；新增 `docs/STARTUP_RECOVERY_GATE_DESIGN.md`。
- Gate 是 opt-in，必须首次启动前配置，不会隐式打开数据库或创建 Worker，也不重试/重派/改变任务状态。CI 尚待有效执行。

## Startup Recovery Gate — SQLite 端到端集成覆盖
- 在 `tests/test_sqlite_store.py` 增加真实 SQLite Repository → Receipt Bridge → Recovery Coordinator → Runtime 启动门集成场景。
- 完整 ACK/Result 以 `received` 持久化后，Runtime 启动前恢复验证并原子标记双回执 `verified`，随后进入 READY。
- 使用同一 SQLite Repository 重建 Bridge、Verifier、Coordinator 与 Runtime，第二次启动只报告 `already_verified`；审计记录数量不增加，证明重启恢复不会重复写入验证结果。
- 对真实 `claimed` Outbox 且没有任何回执的 Invocation，启动门分类为 `DISPATCH_OUTCOME_UNKNOWN`，Runtime 保持 DEGRADED，Scheduler 入口不可用，数据库中不生成回执。
- 集成测试仅使用内存 SQLite 和 Fake Worker 协议记录；不启动真实 Worker、进程、线程、IPC 或调度执行。
- 本次提交：`0662a31b1f058d08e5ed3ac2b6d8c320949829f0`。GitHub Actions 尚待检查；在 runner 实际执行测试步骤前，不宣称测试通过。
- CI 检查：Run #965（`50532917308`）的 `package-wheel`、`windows-native`、`test`、`windows-package-smoke`、`msix-manifest` 五个 jobs 均以 failure 结束，但每个 job 的 `steps=null` 且 `logs_url=null`；没有 runner step 或测试日志。因此这是 job/runner 初始化阶段失败，不能据此认定测试断言失败，也不能宣称测试通过。

## Public repository and CI recovery — 2026-12-20
- Repository visibility was changed to Public. Standard GitHub-hosted runners are now provisioned for the Ubuntu and Windows jobs; this is directly confirmed by Actions run #968 reaching actual runner steps after the earlier billing-gated pre-step failures.
- Run #968 is diagnostic, not green: the MSIX manifest job passed. The other jobs executed and exposed code/test maintenance issues, including missing pytest in the CI test dependency list and stale packaging/migration expectations (the project now ships 11 migrations). Additional failures remain under investigation; no full-suite pass is claimed.
- CI corrections committed: install pytest in both OS test jobs; update the installed-wheel smoke check to expect 11 migrations; update SQLite migration tests to account for migration 011 and use a true version gap.
- Run #971 is currently executing against these corrections. Its result must be checked before claiming CI recovery is complete.
- Public-repository safety note: .gitignore now excludes common local secrets, keys, databases, logs, backups, and generated state for future commits. This does not remove already-tracked files or sanitize historical commits. The earlier keyword scan was limited and is not a complete history or Actions-log secret audit.

- Next CI task: inspect Run #971. Fix remaining genuine test/runtime failures from logs, preserving the fail-closed execution and recovery boundaries. Do not weaken assertions merely to make CI green.


## First fully provisioned CI run after public visibility — Run #971
- GitHub-hosted Ubuntu and Windows runners now provision jobs and execute workflow steps; the earlier billing/pre-step block is no longer the observed failure mode.
- package-wheel passed, including sdist rebuild, packaged migration/schema verification, isolated wheel installation and installed-wheel smoke test. msix-manifest passed. windows-package-smoke completed its substantive build/rebuild/install/smoke steps successfully; cleanup was still finishing at the time of inspection.
- Both test jobs executed 486 tests and reported 6 failures plus 2 errors. The remaining diagnostics are concentrated in TaskCoordinator rollback/priority event validation, module lifecycle degraded-vs-failed state, and process-session/handle teardown test behavior. These are being investigated as code/test issues, not hidden by weakening assertions.
- No full CI pass is claimed. Keep real process/worker activation disabled until lifecycle and ownership failures are resolved and verified.


## 2026-12-20 — Current next milestone: Model Provider Routing V0.1

The latest verified CI baseline is GitHub Actions run #984 (`50572553078`): all five jobs passed; Linux 486/486 and Windows 486/486; wheel, Windows package smoke, and MSIX checks passed. Earlier Run #971 and pre-step provisioning failures are historical, not the current status.

Architecture review found no existing provider adapter/router or unified tool catalog under `jarvis_core/`. The design contract is recorded in `docs/MODEL_PROVIDER_ROUTING_DESIGN.md`.

### Implementation order
1. Add immutable provider/model metadata and strict validation (pure Python; no secrets or I/O).
2. Add Core-owned deterministic routing policy: capability/modality filtering, data-egress class, explicit preference, bounded fallback eligibility, and stable reason codes.
3. Add fake provider adapter and response validation for correlation, deadline, schema, and output bounds.
4. Add unit tests and update status/docs; require Linux and Windows CI before claiming completion.
5. Only later consider real provider adapters, each explicitly configured and backed by Core-owned credential references.

### Non-negotiable boundaries
- No API keys, OAuth, external requests, SDKs, or network calls in this milestone.
- No silent cloud fallback for local-only/private data.
- Provider/model output is untrusted; tool calls remain proposals validated by Core.
- Providers never receive SQLite, capability tokens, owner signing keys, or direct tool handles.
- No automatic model-driven tool execution and no real Worker/process/IPC activation.


## Provider Routing V0.1 — implementation in progress
- Design: `docs/MODEL_PROVIDER_ROUTING_DESIGN.md`.
- Implemented pure immutable provider metadata and deterministic selection in `jarvis_core/provider_routing.py`; no network or credentials are accessed.
- Added `tests/test_provider_routing.py`; coverage includes local-only/private egress constraints, disabled providers, required capabilities, deterministic preference/priority ordering, duplicate IDs and credential-reference validation.
- Latest code commit: `b72bb55b2474c32737945d2b86709bfedd21c6f0`. No push Actions run was discoverable at the time of writing; CI remains pending.
- Next: inspect Actions for the latest commit; correct any genuine test failures. Then add a fake adapter/typed response validator with correlation, deadline and output-size checks. Keep real providers, credential loading, network calls, and tool execution disabled.


## Fake Provider + response validation V0.1 (implementation added; CI pending)
- `jarvis_core/provider_inference.py` now defines immutable inference request/response records, a narrow adapter Protocol, a deterministic fake fixture adapter, and Core-side response validation.
- Validator enforces correlation IDs, timezone-aware timestamps, timestamp ordering, completion and delivery deadline, known finish reason, and UTF-8 output byte bound (per-request max capped at 1 MiB).
- The fake adapter has no network, credentials, tool handles, or execution capability.
- Provider routing tests now use `unittest.TestCase` because CI invokes `python -m unittest discover`; inference tests also use unittest discovery. Secret-like credential references are rejected.
- Latest code/test commit: `e3388b156b0077b7bf898548afce6eb93efe6e9e`. Actions returned no run at inspection; CI remains pending.
- Next: verify Actions actually discovers and runs both new test modules on Linux and Windows. Fix any failures without weakening security checks. Only after green CI, consider a Core-owned provider registry and an explicit request-building boundary. Do not enable network providers, secrets, or model-driven tools.


## Next milestone — Provider Registry V0.1 CI and request construction
- Provider Registry V0.1 is implemented in `jarvis_core/provider_registry.py`; tests are in `tests/test_provider_registry.py`.
- Registry operations are Core-owned, thread-safe and in-memory. Snapshots are immutable and sorted; provider config revisions and registry revisions advance on actual changes. No secrets, I/O, persistence, network, health checks or execution are involved.
- Previous provider routing + fake inference baseline is green: Actions Run #998 (`50573122646`), all five jobs successful.
- First verify the new registry commits through Linux and Windows Actions. Fix any genuine failures without weakening validation.
- After green CI, design a typed Core-owned inference request builder that derives provider/model selection and bounded request metadata from validated Core state. Keep prompt policy, data classification and egress checks in Core.
- Do not add real provider SDKs/HTTP/API keys/OAuth, silent fallback, model-driven tool execution, or real Worker/process/IPC activation in this phase.


## Provider Registry V0.1 — CI passed; next: Core request builder
- Registry tests passed in GitHub Actions Run #1000 (`50573247294`); associated registry code/design/status runs #999, #1001, #1002 and #1003 also completed successfully.
- The registry remains in-memory and metadata-only. Do not add persistence or credential resolution until a separate threat-modelled design exists.

## Core Inference Request Builder V0.1 — implementation in progress
- Implemented `jarvis_core/inference_request_builder.py` with tests and design notes.
- It uses a single immutable registry snapshot, deterministic route selection, future absolute deadline, bounded input/output budgets, strict schema ID syntax and closed-set untrusted message sources.
- It does not accept system/developer messages from the caller; all accepted message content remains untrusted.
- Verify the builder tests on Linux and Windows Actions before considering any adapter bridge.
- Next after green CI: define a separate Core-side structured response/schema validation contract. Only then consider a fake-only end-to-end provider pipeline. No real API, network, credentials, model-driven tools, or real Worker/process/IPC.


## Structured Response Validator V0.1 — implementation submitted
- Implemented `jarvis_core/structured_response_validator.py` with tests and a security contract.
- Validation covers request/provider/model correlation, deadline and output bounds, exact Core-selected schema ID, complete response finish reason, JSON object root, duplicate keys, required fields, primitive field types, undeclared fields, nested authority-shaped fields, and maximum nesting depth.
- JSON constants outside the standard are rejected; returned structures are recursively immutable.
- The validator returns data only. It never executes tool proposals or issues permissions/capabilities.
- Actions runs #1010–#1015 cover validator and hardening commits; check final results before claiming green CI.
- After green CI, add an end-to-end fake-only pipeline test: registry → bounded request builder → fake adapter → Core response validation. No network, credentials or tool execution.


## Fake inference pipeline — CI verification
- The first complete offline path is now covered by `tests/test_fake_inference_pipeline.py`: Core registry → bounded inference envelope → fake adapter → structured response validator.
- The adapter is given only an immutable inference request; it has no Core state, credentials, capabilities or tool handles.
- A CI SyntaxError in the validator JSON parser was diagnosed from Actions logs and corrected in commit `b34a74f8b838bba15a5d105ea97d46492a691bfc`.
- Verify the correction and pipeline tests on Linux and Windows. Fix any remaining failures without weakening the trust boundary.
- After CI is green, consider a Core-owned inference orchestration service that composes these already-tested primitives without granting providers tool execution authority. Do not enable real provider network access or model-driven execution.


## 2026-12-20 下一阶段：Inference Orchestrator 验证与接入准备

- [x] Provider Registry V0.1
- [x] Core Inference Request Builder V0.1
- [x] Structured Response Validator V0.1
- [x] Fake inference pipeline test
- [x] Core Inference Orchestrator V0.1（单次、同步、无回退）
- [ ] 等待 Orchestrator 最新提交的完整 GitHub Actions 结果；若失败，先按 Linux/Windows 日志修复并重跑。
- [ ] 将编排器接入 Core Runtime 的显式 API（仍只允许 Fake adapter），增加运行状态/取消/审计接口设计；先做接口和纯内存测试，不接真实网络。
- [ ] 为请求和响应增加明确的数据分类/脱敏审计摘要；不得记录 prompt、模型原始输出或 credential。
- [ ] 设计持久化 Provider 配置与健康状态的只读快照；凭据存储另行威胁建模。
- 暂不实现自动 fallback、真实 SDK/HTTP、API key/OAuth、流式输出、模型工具调用执行、真实 Worker 或桌面自动化。


## 2026-12-20 — Inference Runtime integration

- [x] Core Inference Orchestrator V0.1; CI run #1029 all five jobs passed.
- [x] CoreRuntimeComposition owns an in-memory ProviderRegistry.
- [x] Provider metadata can be registered only while Core is STOPPED; only immutable snapshots are exposed.
- [x] Runtime inference API requires Core READY and delegates to the bounded orchestrator.
- [x] Runtime tests cover fake adapter success, READY gate, stopped-only provider registration, and unknown provider fail-closed behavior.
- [ ] Wait for full Actions matrix on runtime integration commits; fix any failures before proceeding.
- [ ] Next: add an explicit inference audit event contract that stores only correlation/provider/model IDs, registry revision, schema ID, bounded timing/size metadata, and stable outcome codes—never prompts, raw model output, credentials, or capability tokens.
- [ ] Then design a persisted provider configuration snapshot with secret references kept outside provider metadata; no secret store implementation or real providers until separately threat-modeled.


## Next milestone — verify Inference Audit V0.1

- [ ] Check all Actions runs triggered by the audit module, runtime integration, tests and documentation commits.
- [ ] Inspect Linux and Windows logs for genuine failures; fix code or tests without weakening security assertions.
- [ ] Confirm full five-job CI success before marking the audit milestone complete.
- [ ] Next design topic after green CI: persisted provider configuration snapshots and provider health metadata, with credential storage kept separate and threat-modelled. Do not add real providers, secrets, network calls, retries/fallback, model-driven tools, or real Worker/process/IPC.


## Provider Health V0.1 — submitted; CI pending

- [x] Inference Audit V0.1: final corrected commit passed all five jobs in Actions run #1044.
- [x] Add immutable provider health observation records with explicit TTL/freshness semantics.
- [x] Reject stale observations so delayed reports cannot overwrite newer state.
- [x] Bound failure counts and stable outcome identifiers; exclude free-form exception text.
- [x] Add unit tests and a security/design contract.
- [ ] Verify the full five-job Actions matrix for Provider Health V0.1.
- [ ] After green CI, design durable provider configuration snapshots separately from credentials. Do not add secrets, real provider network calls, automatic health probes, retries/fallback, model-driven tools, or real Worker/process/IPC.


## 2026-12-20 — Provider Configuration Persistence V0.1
- [x] Provider Health V0.1 full CI matrix passed (Actions runs #1045–#1049).
- [x] Add Migration 012 for versioned provider configuration snapshots.
- [x] Add SQLite store with atomic replacement and optimistic revision check.
- [x] Exclude credential references and all secret material from persistence.
- [x] Add tests and persistence security contract.
- [ ] Verify the full five-job Actions matrix for migration, store and tests.
- [ ] Next after green CI: design audited, STOPPED-only Runtime synchronization and startup hydration. Keep credential resolution separate and disabled.


## Provider Configuration Persistence — verification gate
- [x] Diagnose migration-gap test after introducing Migration 012.
- [x] Correct contiguous migration test to reject version 14 after versions 1–13 are present.
- [x] Fix provider-row identity validation and add corruption-binding tests.
- [ ] Verify latest corrective commits through the full five-job Actions matrix.
- [ ] Only after green CI, proceed to Runtime hydration and STOPPED-only, audited registry synchronization.


## Next — verify Runtime provider configuration integration
1. Inspect all five Actions jobs for the provider registry/runtime/test commits; fix genuine failures without weakening checks.
2. Once green, review transactional consistency and add any missing regression tests.
3. Next security milestone: durable configuration audit semantics and explicit credential-reference resolution design. Keep credentials, real network providers, automatic fallback, model-driven tools, and real Worker/process/IPC disabled.


## Next — credential boundary verification and safe provisioning design
1. Verify the new credential-boundary module/tests across all five Actions jobs; fix any failures.
2. Review whether the broker should bind to an immutable route decision and inference request object before any integration.
3. Design an explicit user-approved credential provisioning flow and OS-backed secret storage threat model. Do not implement real vault access, OAuth, environment-variable scraping, SDKs or network calls until separately reviewed and approved.
4. Keep credentials out of persisted provider configuration, model prompts, adapter requests, audit logs and Git history.


## Next — credential provisioning verification and OS storage threat model
1. Verify the new provisioning registry/tests across all five Actions jobs.
2. Review trusted confirmation authority design: the verifier must be implemented by a trusted UI/approval path, never by a model or provider.
3. Produce a Windows secret-storage threat model covering DPAPI or Windows Credential Manager, user/session scope, ACLs, backup/restore, rotation and crash behavior. Do not implement secret storage before review.
4. Keep binding registry process-local and disconnected from Runtime until confirmation authority and secret resolver boundaries are approved.


## Credential security follow-up — design gate
- Require an atomic, single-use trusted confirmation consumption operation bound to provider ID and opaque credential reference. Reject reusable verification tokens.
- Review `docs/WINDOWS_PROVIDER_SECRET_STORAGE_THREAT_MODEL.md` before choosing Credential Manager or DPAPI CurrentUser. Do not implement either until the identity, recovery, ACL, memory and crash-handling decisions are settled.
- After the design review, implement a Windows-only storage adapter contract and isolated native tests. Keep secrets out of Python model/adapters, audit, logs and provider configuration SQLite.


## 2026-12-20 — Credential security design review gates
- [x] Verify credential provisioning's final one-time-confirmation implementation across the full five-job Actions matrix: runs #1092–#1095 all succeeded.
- [x] Record a platform choice for the first Windows secret store: Credential Manager generic credentials, current user/logon context only; no machine-wide scope.
- [x] Define a narrow native adapter contract, identity checks, bounded buffers, secret-redacted failures and Windows CI acceptance tests.
- [ ] Implement only the injected native adapter protocol and fake-based cross-platform contract tests; do not load Windows DLLs or access real secrets in this step.
- [ ] Add the actual Windows native adapter in a later isolated step, with Windows CI tests for write/read/delete, identity, size limits, buffer cleanup and rotation failure.
- [ ] After native tests, implement a Core-only resolver bound to provider/request/config revision/binding revision and one-shot permit. Never expose secret bytes or permits to models/adapters.
- [ ] Keep real secret onboarding and real provider network calls disabled until the complete native/resolver security review and a separate explicit user approval.


## Credential Manager contract prototype — next gate
- [x] Add a platform-guarded, injected-native-API contract wrapper; keep native DLL loading out of this module.
- [x] Pin current user SID/logon session and pass expected identity into each native operation for native-side revalidation.
- [x] Enforce bounded mutable secret buffers, stable error codes and redacted failures.
- [x] Add fake-based cross-platform contract tests; do not describe them as Windows native security tests.
- [ ] Verify the full Actions matrix and fix any failures.
- [ ] Only after green CI, implement the actual Windows CredWriteW/CredReadW/CredDeleteW binding with native allocation ownership and real Windows CI tests.
- [ ] Then design the Core-only resolver that consumes the one-shot permit and checks provider configuration and binding revisions before reading a secret.


## Next: finish native credential boundary validation
1. Verify all five Actions jobs for native implementation commits; inspect Windows-native logs and fix any ABI/ctypes issues before proceeding.
2. Add explicit native API size-boundary and cleanup checks where feasible, keeping CI fixtures non-secret and uniquely named.
3. Implement a Core-owned credential resolver that consumes the one-shot CredentialAccessPermit and verifies provider/config revision before reading; never expose the native adapter to models or provider adapters.
4. Bind provisioning confirmation, credential binding, native target, and provider configuration revision without persisting secret material.
5. Keep real provider invocation disabled until resolver, permit consumption, audit, and revocation/rotation tests are complete and separately reviewed.


## 2026-12-20 — Native Credential Manager boundary passed; next: Core-only credential resolver

- [x] Fix Windows TokenStatistics ctypes information-class shadowing.
- [x] Preserve the wrapper's generic exception contract for non-native adapters.
- [x] Verify final head through all five GitHub Actions jobs: run #1126 (`50596580559`) — all successful, including Windows-native integration tests.
- [ ] Design and implement a Core-only resolver that consumes a one-shot `CredentialAccessPermit`, verifies provider ID, provider-config revision, credential-binding revision, request ID and purpose before reading.
- [ ] Ensure the resolver returns secret bytes only to a tightly scoped Core-owned invocation boundary; never expose them to model adapters, prompts, audit, logs, SQLite provider configuration or tool proposals.
- [ ] Add tests for permit replay/expiry, provider/config/binding revision changes, revoked bindings, missing credentials, native identity mismatch, bounded read buffers and sanitized failures.
- [ ] Add explicit audit metadata without secret values or secret-derived identifiers.
- [ ] Keep real credential onboarding, Runtime activation, provider SDK/HTTP/network calls and real model requests disabled until resolver integration is fully tested and separately reviewed.


## Core Credential Resolver V0.1 — verify before integration

- [x] Add Core-only resolver using the one-shot permit, confirmed binding registry and Windows Credential Manager adapter.
- [x] Bind permits to the provisioning binding revision; require exact provider/config/request/reference match.
- [x] Add a short-lived context-managed lease with best-effort buffer wiping and stable redacted errors.
- [x] Add resolver tests for binding mismatch, revocation, request/config mismatch, missing native secret and lease cleanup.
- [ ] Inspect Actions runs #1129–#1132 and confirm all five jobs on the final head pass; fix genuine failures without weakening checks.
- [ ] Review concurrency semantics and ensure a failed native read consumes the permit (fresh approval required for retry).
- [ ] Only after green CI, consider a narrow Core-owned invocation seam and metadata-only audit event. Do not pass leases or secret bytes to provider/model adapters.
- [ ] Keep real provider network requests, API keys, onboarding UI, Runtime activation and rotation workflow disabled pending separate design/review.


## Core Credential Resolver V0.1 — verification complete

- [x] Final head passed all five GitHub Actions jobs in run #1134 (`50596800758`).
- [x] Verify Linux and Windows test jobs, Windows-native job, package-wheel and MSIX manifest jobs.
- [x] Record that intermediate failures #1130/#1131 were from earlier commits missing the subsequent permit schema change; final-head CI is green.
- [ ] Next: design a Core-owned invocation boundary that can use a credential lease without ever passing secret material to a provider/model adapter. Keep this as an interface/design exercise with fake in-memory transport only.
- [ ] Add metadata-only credential access audit receipt and tests for success/failure ordering, with no secret, raw reference, prompt or secret-derived values.
- [ ] Review lock ordering and revoke/rebind race semantics before any Runtime integration.
- [ ] Continue to keep real HTTP/SDK/network, real provider API keys, onboarding UI, rotation workflow and real model requests disabled until a separate security review and explicit approval.


## 2026-12-20 — Credential Access Audit V0.1 verified; next integration gate

- [x] 最终修正 head `3757f5370756bdee7f28b32787a023ebbc529d5d` 的 Actions run `50596960491` 五个 jobs 全部成功。
- [x] Audit ledger V0.1 的 metadata-only、bounded、append-only、secret-shaped identifier rejection 测试通过。
- [ ] 先设计并实现并发安全的 audit capacity reservation token：预留必须原子计数、单次提交/释放、TTL 或作用域清理语义明确；容量预留失败时不得读取 Credential Manager。
- [ ] 将 reservation → permit consume → native secret read → binding revalidation → audit commit 串成 Core-owned 安全路径；任何读取失败也要提交稳定失败结果，若审计提交失败则丢弃/清理 lease 并 fail closed。
- [ ] 评审 revoke/rebind 并发与 lease 生命周期；不要声称 Python bytearray 清零可保证内存擦除，也不要让 lease/secret bytes 离开 Core invocation seam。
- [ ] 仅在上述设计与测试通过后，考虑 Runtime integration；当前仍不启用真实 provider SDK/HTTP、网络请求、真实模型调用、自动 fallback 或 Worker/IPC。


## 2026-12-20 — Atomic credential audit and resolver integration verified

- [x] Implement atomic, single-use audit reservations with concurrent capacity accounting.
- [x] Integrate optional metadata-only audit into `CoreCredentialResolver`; reserve before native read and commit allowlisted outcomes.
- [x] Add resolver integration tests: successful read audited; audit capacity exhaustion blocks native read; binding mismatch audited without native read.
- [x] Final head `78e19c361a4b5ada381bf960a3feb6f0292baecf` passed all five Actions jobs in run #1148 (`50597321266`).
- [ ] Make audit injection mandatory at the Core-owned invocation facade; do not allow production code to construct an unaudited resolver path.
- [ ] Design a scoped credential invocation seam that never returns a lease to model/provider adapters and constrains the lease to one synchronous Core-owned operation.
- [ ] Resolve revocation semantics: document lock ordering and choose a linearization point for binding revoke versus active credential use; test revoke racing with read and with lease use.
- [ ] Add tests for native read failure audit outcomes and audit-commit failure wiping; preserve fail-closed behavior.
- [ ] Only after the invocation seam and race tests pass, consider Runtime integration. Keep actual provider SDK/HTTP/network, API onboarding, real model requests, automatic fallback and Worker/IPC disabled.


## Credential invocation seam design — ready for implementation review

- [x] Write `docs/CORE_CREDENTIAL_INVOCATION_SEAM_DESIGN.md` defining synchronous lease scope, binding-lock linearization, lock ordering, fail-closed behavior and concurrency acceptance tests.
- [ ] Implement a binding-registry guard that holds the current binding stable through one synchronous Core-owned operation.
- [ ] Refactor resolver lock ordering so no resolver lock is acquired before the binding lock; avoid lock inversion with revoke/rebind.
- [ ] Add a mandatory-audit Core invocation facade. It must not return a lease or borrowed secret view.
- [ ] Add deterministic barrier-based tests for revoke-first, invoke-first, native-read race, callback failure, audit failure and repeated concurrent revoke/rebind.
- [ ] Keep the facade disconnected from Runtime and real provider transport until the entire matrix passes.


## 2026-12-20 — Core-Owned Credential Invocation Seam V0.1 verified

- [x] Implement the binding-registry guard and prevent same-thread reentrant bind/revoke while guarded.
- [x] Implement mandatory-audit `CoreCredentialInvoker`; keep credential lease and borrowed view inside one synchronous Core-owned operation.
- [x] Add deterministic revoke/invoke/rebind, native-read, cleanup, audit-failure, permit-scope and concurrent deadlock regression tests.
- [x] Final head `da6c89c74738d144e03f38c4f07b05f45058f907` passed all five Actions jobs in run #1163 (`50597943485`).
- [ ] Review and build a fake-only Core inference invocation bridge that uses the new invoker without exposing credentials, permits, bindings, audit or store handles to provider/model adapters.
- [ ] Keep the bridge disconnected from Runtime and keep real provider SDK/HTTP/network and real model requests disabled. No external transport until a separate security design and explicit approval.
- [ ] Document legacy resolver `resolve()` as compatibility-only; ensure production call sites use the mandatory-audit facade.
- [ ] Revisit process-wide binding-lock serialization and Python best-effort buffer wiping before any real transport or Runtime activation.


## 2026-12-20 — Credentialed Fake Inference Bridge V0.1 verified

- [x] Implement offline-only `credentialed_fake_inference.py` using mandatory-audit `CoreCredentialInvoker`.
- [x] Restrict bridge to the exact built-in fake adapter; reject custom/real adapters before native secret read.
- [x] Keep secret view inside Core callback; fake adapter receives only bounded request metadata; validate response correlation, timing and output bounds.
- [x] Add regression tests for adapter rejection, request/provider mismatch, wrong-scope permit and invalid response.
- [x] Final head `4b5b1046a93b7405dbc3c74ee8ca405e8847579e` passed all five Actions jobs in run #1170 (`50598214913`).
- [ ] Replace the bridge's bare `InferenceRequest` input with a Core-built `CoreInferenceEnvelope`; verify provider ID, model ID, provider config revision and data-classification/egress policy before any credential access.
- [ ] Keep the fake-only adapter restriction and prove private/local-only data cannot route to cloud even if a caller supplies a forged or stale envelope.
- [ ] Review the end-to-end flow from ProviderRegistry snapshot → request builder → route decision → credential permit → invocation facade → response validator. Add stale-registry and mismatched-envelope tests.
- [ ] Keep bridge disconnected from Runtime. No SDK, HTTP, network, real model request, API onboarding, automatic fallback or Worker/IPC without separate security design and explicit approval.


## 2026-12-20 — Envelope and registry checks verified; next: provenance and classification integrity

- [x] Replace bare `InferenceRequest` with `CoreInferenceEnvelope` in the fake-only bridge.
- [x] Enforce provider/model/config-revision correlation and endpoint egress policy before credential access.
- [x] Require current registry revision and exact current provider record.
- [x] Pin one registry snapshot with `ProviderRegistry.guard()` for the full operation; add concurrent mutation regression test.
- [x] Final head `626db2b8085e636ae440ebd26e170a62f46e52` passed all five GitHub Actions jobs in run #1182 (`50598740552`).
- [ ] Design an authenticated envelope provenance mechanism covering every security-relevant field; tampering via direct construction or `dataclasses.replace` must fail before credential access.
- [ ] Remove caller-controlled data-classification authority. Derive classification from Core-trusted intake/provenance; use conservative defaults and make downgrade impossible.
- [ ] Add tamper tests for classification downgrade, message/source/content, request bounds, route/config revision, schema and registry revision.
- [ ] Keep the bridge fake-only and disconnected from Runtime. No SDK, HTTP, network, real model request, API onboarding, automatic fallback or Worker/IPC without separate security design and explicit approval.


## Inference envelope provenance design — documented; implementation next

- [x] Add `docs/INFERENCE_ENVELOPE_PROVENANCE_DESIGN.md` covering Core-derived classification, process-local envelope HMAC, canonical field binding, verification ordering, lock ordering and required tamper tests.
- [x] Explicitly reject the unsafe assumption that HMAC alone can legitimize caller-supplied classification; user/history/retrieved content defaults to PRIVATE until a trusted public provenance source exists.
- [ ] Implement Core-issued classified input and remove caller-controlled classification from the authoritative builder path.
- [ ] Implement process-local envelope authority and authenticate all security-relevant fields; bridge verifies before credential/audit access.
- [ ] Add dataclass-replacement/direct-construction tamper tests and assert no audit reservation, permit consumption, native read or adapter call on rejection.
- [ ] Run and verify the complete five-job Actions matrix before marking the security gate complete.
- [ ] Keep the bridge fake-only and disconnected from Runtime. No SDK, HTTP, network, real model request, API onboarding, automatic fallback or Worker/IPC.


## 2026-12-20 — Core inference envelope authenticity V0.1 verified

- [x] Implement process-local HMAC-SHA-256 envelope authority with canonical serialization and constant-time verification.
- [x] Bind all security-relevant envelope fields: request, route/config revision, schema, classification, message sources/content, input size and registry revision.
- [x] Make user/history/retrieved input PRIVATE by default; caller-supplied PUBLIC/INTERNAL cannot downgrade it. Preserve LOCAL_ONLY as a stricter choice.
- [x] Require the same Core-owned authority in orchestrator, structured response validator and credentialed fake bridge; verify before adapter invocation or credential access.
- [x] Add tamper and foreign-authority tests, including assertions that rejection causes no audit reservation, native secret read or adapter invocation.
- [x] Final head `e53c7dc57f4a604650f634982777e8c1b736844b` passed all five Actions jobs in run #1209 (`50599424297`).
- [ ] Expand tamper tests to cover every remaining field individually: request ID, deadline, output bound, schema ID, registry revision, message source, input byte count and route provider/model.
- [ ] Design a trusted public-source provenance registry before any input may be classified PUBLIC; no caller or model may assert public provenance directly.
- [ ] Review whether authority creation/rotation belongs exclusively to the runtime composition lifecycle; keep process-local envelopes non-persistent and reject them after restart.
- [ ] Keep real provider transport, SDK, HTTP/network, API onboarding, automatic fallback, Worker/process/IPC disabled until separately designed and explicitly approved.


## 2026-12-20 — Envelope tamper matrix complete

- [x] Expand tamper tests across request ID, deadline, output limit, route provider/model/config revision, schema ID, classification, message source/content, input byte count and registry revision.
- [x] Assert the credentialed fake bridge rejects tampering before audit reservation, native credential read and adapter invocation.
- [x] Prove caller-provided PUBLIC/INTERNAL labels cannot lower untrusted input below PRIVATE; preserve LOCAL_ONLY as a stricter classification.
- [x] Final head `14e825c2d08839f82ce65706bd21f241e9790754` passed all five Actions jobs in run #1215 (`50599582591`).
- [ ] Next design: one-shot, owner-approved private-data egress to a specific cloud provider without relabeling PRIVATE data as PUBLIC. Bind approval to exact payload digest, provider/model/config revision, registry revision, request bounds and deadline; no model approval or fallback.


## Private inference egress approval — design gate recorded

- [x] Add `docs/PRIVATE_INFERENCE_EGRESS_APPROVAL_DESIGN.md` defining one-shot owner approval for exact PRIVATE payload egress without changing classification.
- [x] Bind approval to exact payload and preview digests, owner identity/revision, provider/model/endpoint/config/registry revisions, schema, output bound, deadline and purpose.
- [x] Define fail-closed consumption, revocation/expiry, atomic dispatch intent + audit, no fallback and LOCAL_ONLY hard denial.
- [ ] Review and implement only the Core-side immutable approval record and preview digest contract with fake-only dispatch intent; no real network.
- [ ] Add authenticated owner approval integration using existing owner identity primitives; models/adapters must never approve.
- [ ] Keep provider trust/handling declaration verification separate; approval cannot make unverified provider claims trustworthy.
- [ ] Do not add cloud SDK, HTTP/network, real model calls, API onboarding, automatic fallback, Worker/process/IPC until this design is implemented, fully tested, separately reviewed and explicitly approved.


### Owner-auth prerequisite for private egress

- [x] Extend the short-lived authenticated principal to bind the enrolled owner key fingerprint and identity revision.
- [x] Implement live owner-key status/revision revalidation; future preview, approval and consumption mutations must invoke it inside their own write transaction.
- [x] Add a regression test that revokes the owner after principal issuance and rejects the same unexpired principal immediately.


## 2026-12-20 — Owner principal key-revision binding

- [x] Bind successful owner principals to the enrolled key fingerprint (opaque identity revision).
- [x] Return the fingerprint only after successful signature verification.
- [x] Revalidate active status and exact key fingerprint inside the privileged owner-review write transaction.
- [x] Add a regression test proving revocation invalidates an unexpired principal immediately.
- [x] Superseded by final GitHub Actions run #1238 (`50600206839`), all five jobs passed.
- [x] Review and harden the existing privileged owner-review write path with a repository-backed check inside its `BEGIN IMMEDIATE` transaction. Continue applying this pattern to every new privileged mutation.
- [x] Owner-auth boundary verified in Actions run #1238 (`50600206839`). Private egress approval is now the next implementation stage.


## 2026-12-20 — Owner principal revocation hardening (initial)

- [x] Explicitly bind the in-memory principal to `key_fingerprint` as well as the existing identity revision.
- [x] Add live status/fingerprint revalidation through `OwnerAuthenticationService.require_current_owner()`; revoked or missing owner rows fail closed before principal expiry.
- [x] Add regression coverage proving a principal that was valid before revocation is rejected after the owner row becomes revoked.
- [x] The owner-review write path revalidates owner status/fingerprint inside its own write transaction immediately before committing the effect and audit.
- [x] Final Actions matrix verified in run #1238 (`50600206839`), all five jobs passed. Apply the same transaction-scoped guard to private egress preview, approval, and consumption when implementing them.


## 2026-12-20 — Owner authorization boundary verified

- [x] Principal is bound to exact owner public-key fingerprint and short TTL.
- [x] Live owner status/fingerprint is read from the trusted repository; caller-supplied identity revisions are not accepted.
- [x] Existing privileged owner-review mutation validates the principal after acquiring `BEGIN IMMEDIATE` and commits review + audit atomically.
- [x] GitHub Actions #1238 (`50600206839`) passed all five jobs on head `bae3fc92adfb34dde9ebdae63a6342ebeeb32d98`.
- [ ] Begin the private egress preview contract: immutable byte-accurate preview, payload digest, exact destination/provider/model/config/registry binding, and a Core-generated preview identifier. Preview creation itself must use a live authenticated owner and durable audit.
- [ ] Then implement owner approval and one-shot fake-only dispatch intent in SQLite transactions, with revocation/expiry/replay/concurrency tests. No HTTP or provider SDK.
- [ ] Keep LOCAL_ONLY cloud egress impossible and PRIVATE classification unchanged.


## 2026-12-20 — Byte-accurate private egress preview contract

- [x] Add `docs/PRIVATE_INFERENCE_EGRESS_PREVIEW_CONTRACT.md` defining canonical exact payload bytes, digest/versioning, immutable preview binding, transaction-scoped owner validation, and required replay/concurrency/audit tests.
- [x] Record current blockers explicitly: provider registry has no Core-owned concrete endpoint identity/revision; provider-handling declarations have no verified provenance path; no trusted UI exists to display the complete payload for approval.
- [ ] Next implementation should be limited to Core-owned endpoint identity metadata and provider-handling evidence model/design. Do not invent endpoint URLs or privacy claims.
- [ ] After those trust inputs and trusted preview display boundary exist, implement durable preview + metadata-only audit. Then approval and fake-only one-shot dispatch intent.
- [ ] No credential reads, adapter calls, HTTP/SDK, or real provider requests.


## Private egress preview contract V0.1

- [x] Define separate local PRIVATE envelope and cloud preview candidate; preview cannot rewrite route or authorize dispatch.
- [x] Specify complete exact-content display and canonical payload digest requirements.
- [x] Bind target provider/model/endpoint/config/registry, owner key revision, request bounds, schema, deadline and purpose.
- [x] Require metadata-only durable storage and ephemeral raw payload; no prompt/message content in ordinary audit.
- [x] Identify provider data-handling evidence registry as a prerequisite; unknown provider handling means approval disabled.
- [x] Implement a Core-only, read-only preview candidate builder that verifies envelope authority and current registry snapshot, preserves PRIVATE classification/local source route, pins one CLOUD target, and hard-denies LOCAL_ONLY. It does not persist, read credentials or invoke adapters.
- [ ] Design and implement verified provider data-handling declarations and revocation/expiry semantics before allowing owner approval.
- [ ] Then add owner-bound durable preview record + metadata-only audit in one SQLite transaction, using the repository-backed owner guard inside that transaction.
- [ ] Keep approval, dispatch intent, real network, SDK, credential read and model API disabled until preview and provider-trust tests pass.


## Private egress candidate preview V0.1 verified

- [x] Add verified canonical envelope bytes and SHA-256 digest for preview binding.
- [x] Build a diagnostic-only cloud candidate from a signed PRIVATE local envelope without changing its route or classification.
- [x] Pin provider registry revision, source provider/config and exact target cloud provider/model/config.
- [x] Reject LOCAL_ONLY, tampered/foreign envelopes, stale registry, missing/disabled providers, unsupported model, non-cloud target and expired deadline.
- [x] Keep candidate approval-ineligible while provider handling and endpoint identity remain unverified and owner-bound durable preview/audit is absent.
- [x] Final head `53d541080f0dcbddc3b5ae59b77d7c3a80ca1193` passed all five Actions jobs in run #1253 (`50600529128`).
- [ ] Next: build a verified provider data-handling declaration registry with provenance, expiry, revocation and fail-closed review.
- [ ] Then persist owner-bound preview metadata and audit atomically, without storing raw payload/message content.


## Provider endpoint identity primitives — implementation started

- [x] Define immutable endpoint identity with provider/endpoint revision, HTTPS-only canonicalization, IDNA host normalization, path restrictions and identity digest.
- [x] Define exact-digest trust snapshot check; the current Core trust snapshot is empty, so no endpoint is verified.
- [x] Add offline adversarial tests for URL parsing, IDNA, IP literals, userinfo, query/fragment, path ambiguity, explicit ports, immutable revisions and trust digest binding.
- [x] Record endpoint identity and provider handling evidence requirements in dedicated design documents.
- [ ] Verify final-head Actions matrix for endpoint identity code; runs #1254-#1257 were pending/in progress when this note was written.
- [ ] Review and harden parser edge cases before integrating identity into the diagnostic preview candidate.
- [ ] Build a Core-owned endpoint catalog/provisioning trust root. Do not let callers create a verified trust snapshot or register arbitrary destinations.
- [ ] Build provider data-handling evidence provenance, human review, expiry and revocation. Every current claim remains UNKNOWN.
- [ ] Keep preview approval-ineligible until verified endpoint identity, evidence and trusted complete-payload UI are present.
- [ ] No DNS, sockets, HTTP, SDK, credentials, model calls, automatic fallback, workers or IPC.


## Provider handling evidence model — implementation started

- [x] Add immutable provider-handling evidence and claim records with exact source digest, service/product/account-plan/region scope, effective interval and source locator binding.
- [x] Add Core-injected exact-digest trust snapshot with mutually exclusive VERIFIED/CONTRADICTED/CONFLICTED/REVOKED states; absence is UNKNOWN and validity interval expiry is EXPIRED.
- [x] Ensure a missing claim dimension remains UNKNOWN even when other dimensions in the same evidence record are trusted.
- [x] Add offline tests for digest binding, trust states, expiry, conflicts, revocation, duplicate dimensions and malformed source/validity data.
- [ ] Verify final-head Actions for evidence model and latest type-hardening change; runs #1264/#1265 and subsequent run are pending.
- [ ] Keep trust snapshots empty until a Core-owned source-authenticity verifier and human review flow are implemented. Do not insert invented provider claims.
- [ ] Integrate exact endpoint identity and evidence trust snapshots into diagnostic candidate projection; candidate remains approval-ineligible until complete-payload trusted UI and owner-bound durable preview/audit exist.
- [ ] No source scraping, network, provider SDK, credentials, real model requests, fallback, workers or IPC.


## Provider evidence model verification update

- [x] Endpoint identity offline primitives passed all five Actions jobs in #1257 (50600624494).
- [x] Provider handling evidence record/trust-state model and tests passed all five Actions jobs in #1265 (50600760759).
- [ ] Confirm follow-up type-hardening head in Actions #1266 and documentation head #1267; do not mark these as passed until complete.
- [ ] Next design gate: define source-authenticity and owner-review semantics. A signed source proves bytes/key association, not truth or operational compliance; the term verified must not overstate what JARVIS can know.


- [x] Follow-up type-hardening head c667f78398e1033190b6790caf2f1b080d463c53 passed all five Actions jobs in #1266 (50600778057). Docs-only head #1267 remains in progress.


## Provider evidence source authenticity — implementation started

- [x] Add offline Ed25519 verifier for exact canonical provider evidence statements.
- [x] Bind publisher key to exact publisher/provider/service/product/account-plan scope, fingerprint, trust-root revision, validity and revocation.
- [x] Add tests for signature tampering, wrong scope, revoked/expired keys, stale trust snapshot and malformed signatures.
- [ ] Verify final-head GitHub Actions for source authenticity code/tests.
- [ ] Design owner-authenticated publisher key enrollment, independent out-of-band identity confirmation, trust-root rotation/revocation and atomic audit. No publisher key is currently trusted.
- [ ] Design exact source artifact acquisition/digest check; signature on structured evidence does not itself verify the referenced original document bytes.
- [ ] Keep claim review separate from signature authenticity. Never automatically elevate signed claims to VERIFIED.
- [ ] Integrate verified endpoint identity + reviewed evidence into diagnostic preview only after Core-owned trust state and durable transaction boundaries are implemented.


## Publisher trust enrollment next gate

- [x] Initial offline Ed25519 evidence-statement verifier passed Actions #1273; tests passed #1274; design/status docs passed #1275-#1277.
- [x] Require exact evidence-to-publisher trust-root revision equality; add regression test for mismatch.
- [x] Define owner-gated publisher trust enrollment with independent key provenance, trusted local confirmation, proposal digest binding, single-use confirmation, live owner validation inside transaction, CAS revision, immutable key scope and irreversible revocation.
- [ ] Verify final hardening code and enrollment design documentation in GitHub Actions.
- [ ] Do not implement trust-root mutation until trusted local UI and independently authenticated provider-key provenance channel exist.
- [ ] Next implementation after those prerequisites: durable proposal staging and audit-only state machine, then owner-confirmed atomic activation/revocation. Until then, trust snapshots remain empty.
- [ ] Keep source signature authenticity distinct from claim truth/applicability; no signed statement may automatically become VERIFIED.


## Provider source artifact integrity

- [x] Add offline exact-byte SHA-256 verifier for imported provider source artifacts.
- [x] Enforce hard 5 MiB limit, exact media-type binding, non-empty bytes and immutable receipt bound to evidence revision/digest.
- [x] Add tests for exact match, tampering, wrong media type, empty/oversized inputs and attempted limit escalation.
- [ ] Verify final-head Actions for trust-root revision hardening and artifact integrity implementation.
- [ ] Keep source acquisition separate: no URL fetch or parser until a Core-owned origin-authentication and bounded acquisition design exists.
- [ ] Keep artifact integrity, publisher signature authenticity and human claim review as three separate gates; none may auto-elevate another.
- [ ] Only after trusted local UI and independent publisher key provenance exist, implement owner-confirmed trust-root mutation.


## Provider evidence review projection

- [x] Prior artifact-integrity implementation and tests passed Actions #1283-#1285; status/next-step docs passed #1286-#1287.
- [x] Add pure per-claim projection combining exact source artifact integrity, publisher signature authentication and explicit claim-review snapshot membership.
- [x] Bind each claim decision to evidence digest, dimension, exact statement and source locator.
- [x] Ensure missing/mismatched gates yield UNKNOWN; explicit contradiction, conflict and revocation remain separate; one dimension cannot verify another.
- [ ] Verify the projection code, tests, design and final documentation heads in GitHub Actions.
- [ ] Next: design durable append-only owner review decisions, with live owner identity revalidation inside the same SQLite transaction as review + audit.
- [ ] Keep trusted source viewer, independent publisher key provenance and source acquisition as separate prerequisites. No current claim is VERIFIED.


## Durable provider claim review

- [x] Document append-only owner-bound per-claim decision model, exact claim/evidence binding, immutable history, supersession/revocation, idempotency, CAS and transaction-scoped owner validation + atomic audit.
- [ ] Verify projection code/test/design and current status docs in Actions #1288–#1292.
- [ ] Do not implement durable mutation until trusted complete-source UI, independent publisher key provenance and source-origin authentication exist.
- [ ] Once prerequisites are met, implement migration 013 and repository writes with `BEGIN IMMEDIATE`, live owner revalidation, latest-event CAS, single-use idempotency and atomic metadata-only audit.
- [ ] Current publisher trust snapshot and claim-review snapshot remain empty; no provider claim is verified.



## Provider evidence viewer bundle — next gate

- [x] Confirm durable provider claim-review design head passed all five Actions jobs in #1293 (`50601586857`).
- [x] Add read-only immutable viewer data bundle with exact original bytes, canonical evidence bytes, recomputed artifact receipt, publisher/scope/validity metadata, optional signature result and per-claim projection.
- [x] Enforce immutable bytes, existing 5 MiB maximum, exact digest/media-type match, no decoding/truncation, and fail-closed handling of tampering/oversize.
- [x] Document future UI rendering rules: inert text only, no scripts/active content/remote resources, no auto-navigation, extraction separate from original and separately hashed.
- [ ] Verify viewer implementation/tests/design and updated project status in the final-head five-job Actions matrix.
- [ ] Next design step: specify a safe, bounded source-inspection surface (raw-byte inspection plus explicitly derived text extraction) without choosing a frontend stack until the repository gains a UI framework.
- [ ] Do not add HTML/PDF parsing, browser navigation, source acquisition, network, owner-review mutation, publisher-key enrollment, credential access, provider calls or egress dispatch without their separate security designs and required trust prerequisites.
- [ ] Current publisher trust and owner claim-review snapshots remain empty; no provider claim is verified.


## Strict provider evidence text view — next gate

- [x] Confirm viewer bundle runs #1296–#1298 passed all five jobs; #1300 status update also passed all five jobs.
- [x] Add strict UTF-8 text/plain-only derived text view with exact byte round-trip, digest metadata, 5 MiB bound, NUL rejection and control/bidi warnings.
- [x] Integrate optional derived text only for text/plain; leave all other source formats opaque.
- [x] Document unsupported formats and inert-rendering requirements.
- [ ] Verify the new text-view module, tests, integration and updated status in the final-head five-job Actions matrix.
- [ ] Next: design source-origin acquisition separately (origin authentication, redirect/DNS/IP protections, response size/time limits and exact-byte capture) before any network retrieval. Do not enable network acquisition until this design and owner approval exist.
- [ ] No trusted publisher keys or durable owner claim decisions are enrolled; no claim is verified.


- [x] Inspect CI failures #1304/#1305: found viewer wiring regression; fixed by moving text_view from projection call to bundle construction (`1eee7d4d`).
- [ ] Re-run final-head five-job Actions matrix and confirm test, Windows-native, MSIX, package smoke and wheel jobs all pass before marking this stage complete.


## Provider source-origin acquisition — design gate

- [x] Confirm provider evidence text-view integration fix and final-head CI: Actions #1309 and #1310 each completed all five jobs successfully; #1310 is the latest status-doc head.
- [x] Add docs/PROVIDER_SOURCE_ORIGIN_ACQUISITION_DESIGN.md covering independent origin trust, HTTPS/URL canonicalization, DNS rebinding and IP-range defenses, redirect policy, bounded response/time limits, exact-byte capture, digest matching, audit and fail-closed behavior.
- [ ] Implement offline-only immutable origin-policy DTOs and strict URL/path canonicalization; no DNS or network.
- [ ] Add offline IP-address classification and fake-only resolver/transport protocol tests; do not add a production resolver or HTTP client.
- [ ] Design Core-owned acquisition coordinator with audit reservation, trust-snapshot pinning and hard streaming limits before any transport implementation.
- [ ] Do not enroll provider origins or enable real network acquisition until independent origin provenance, trusted local owner confirmation, durable audit, adversarial tests and separate explicit owner approval exist.
- [ ] Keep source signature authenticity, origin authentication, exact artifact-byte integrity and human claim review as independent gates. Current origin/publisher trust and claim-review snapshots remain empty; no claim is VERIFIED.

- [x] Add offline immutable provider source locator validation bound to exact endpoint identity digest and revision; enforce HTTPS, exact origin, strict canonical path and segment-boundary path scope. No DNS/network.
- [x] Add adversarial tests and docs/PROVIDER_SOURCE_LOCATOR_DESIGN.md; final-head Actions verification is pending.
- [ ] Confirm all five Actions jobs pass for the source locator implementation and documentation before marking it verified.
- [ ] Next: add offline IP-address classification (no DNS) and fake-only resolver/transport protocol contracts; no production resolver or HTTP client.

- [x] Add offline public-destination IP classification for explicit literals; reject non-global, special-use and IPv4-mapped IPv6 addresses. No DNS or sockets.
- [x] Add adversarial IPv4/IPv6 tests and docs/PROVIDER_DESTINATION_ADDRESS_DESIGN.md; final-head CI remains pending.
- [ ] Confirm the final Actions matrix for the source locator and destination-address modules before marking either verified.
- [ ] Next: define a fake-only DNS resolver protocol that returns complete A/AAAA answer sets; policy must reject the entire set if any answer is prohibited. No production resolver or socket connector.


## Offline DNS answer-set policy

- [x] Confirm source locator and destination-address code/docs final-head Actions #1316 (50602418940): all five jobs passed.
- [x] Add injected fake-only DNS resolver protocol and complete A/AAAA answer-set validation. Any prohibited/malformed address rejects the entire set; no partial filtering.
- [x] Bind immutable DNS validation snapshot to exact provider endpoint identity/revision and source locator digest; sanitize resolver errors.
- [x] Add adversarial tests and docs/PROVIDER_DNS_ANSWER_POLICY_DESIGN.md. Final-head Actions verification is pending.
- [ ] Confirm all five Actions jobs pass for DNS policy implementation before marking it verified.
- [ ] Next: design a fake-only connection-pinning contract that binds a validated DNS answer to one exact TLS hostname/SNI/HTTP authority and prevents a second DNS lookup. No sockets, TLS connection or HTTP client.


## Offline connection pin plan

- [x] Add immutable connection plan bound to exact endpoint identity/revision, source locator digest and validated DNS snapshot.
- [x] Require selected connect IP to be a member of the complete validated answer set; preserve canonical hostname for TLS SNI/certificate validation and HTTP authority.
- [x] Add injected connector Protocol and fake-only tests; no production connector, sockets, TLS or HTTP.
- [x] Document that a plan is not a capability and a future connector must prove it cannot re-resolve DNS or bypass the pinned IP.
- [ ] Confirm final-head Actions for DNS answer-set policy and connection pin plan; latest runs #1320/#1321 are pending at last check.
- [ ] Next: design a fake-only TLS/HTTP request contract with strict hostname verification, no cookies/credentials, no redirects and exact method/path binding. No TLS handshake or HTTP client.


## TLS/HTTP response validation

- [x] Inspect first HTTP request-plan CI run #1324: one adversarial test exposed acceptance of a network-path request target beginning with `//`; fixed the constructor to reject it.
- [x] Add offline immutable response validator for exact HTTP 200, unique safe headers, exact media type, identity content encoding, content-length consistency, hard 5 MiB bytes, and exact SHA-256.
- [x] Add TLS peer metadata checks for TLS 1.2/1.3, exact server name, certificate fingerprint format, chain/hostname result flags; these remain transport-reported claims, not cryptographic proof.
- [x] Add fake-only transport Protocol, adversarial tests and docs/PROVIDER_HTTP_RESPONSE_VALIDATION_DESIGN.md; no production TLS/HTTP transport.
- [x] Confirm request-target hardening commit 06f6eb863e86068db5290b743c3fe93acaac273c passed all five Actions jobs. Response-validator run exposed a test-fixture error (invalid TLS DTO construction occurred outside the expected exception assertion); corrected the test to assert constructor rejection explicitly.
- [ ] Confirm final-head Actions for the response validator, corrected tests and docs; CI rerun pending.
- [ ] Next: design Core-owned acquisition audit reservation and receipt transaction, including idempotency, bounded metadata-only audit, no body logging, and no network side effect before successful reservation. Keep real network disabled.


## Core-owned acquisition audit V0.1

- [x] Confirm corrected HTTP response validator Actions run #1327 completed all five jobs successfully.
- [x] Add exact acquisition authorization snapshot requiring trusted endpoint identity, VERIFIED evidence digest, active validity interval, exact locator and request-plan binding, and pinned trust revisions.
- [x] Add bounded process-local append-only audit ledger with atomic pre-transport capacity reservation, single-use commit/release, idempotency replay rejection, and receipt-to-authorization digest binding.
- [x] Keep events metadata-only: no URL, source text, body bytes, credentials, prompts, exception strings or raw certificates.
- [x] Add adversarial tests and docs/PROVIDER_ACQUISITION_AUDIT_DESIGN.md. CI verification pending.
- [ ] Confirm all five final-head Actions jobs pass.
- [ ] Next: design durable SQLite acquisition intent/outcome ledger with unique request/idempotency constraints, atomic transaction and crash recovery; no transport integration until durable intent exists and owner approval/trust enrollment prerequisites are met.


## Durable SQLite acquisition ledger design

- [x] Confirm acquisition audit V0.1 module, tests and design each passed all five Actions jobs (runs #1328–#1330); latest status-doc run #1331 also passed all five jobs.
- [x] Inspect existing migration runner, schema through version 012, Core-owned SQLite connection conventions, owner identity transaction boundary and provider config store.
- [x] Specify proposed migration 013, append-only audit events, unique idempotency, atomic BEGIN IMMEDIATE reservation/terminal commit, bounded capacity and explicit crash reconciliation in docs/PROVIDER_DURABLE_ACQUISITION_LEDGER_DESIGN.md.
- [ ] Implement migration 013 and SQLite repository with immutable identity fields, append-only events, terminal one-way state transitions and metadata-only persistence.
- [ ] Add crash-recovery, capacity, concurrency, rollback, idempotency and exact-receipt binding tests; update migration fixtures/package checks.
- [ ] Do not add any transport call. Startup must not replay unresolved acquisition intents.


## Durable provider acquisition ledger implementation

- [x] Add migration 013 and the SQLite-backed acquisition intent/event repository.
- [x] Add adversarial tests for atomic reservation/audit, exact receipt binding, idempotency, bounded capacity, terminal state immutability and explicit interrupted reconciliation.
- [x] Verify base implementation and migration/package integration: Actions run `50603938519` passed all five jobs. Initial test-trigger ordering and migration-count/gap fixtures were corrected.
- [x] Add concurrent reservation serialization coverage; final-head Actions run `50604040019` passed all five jobs.
- [ ] After CI passes, review the storage contract for startup integration. Keep real network disabled; next design should be a Core-owned coordinator that validates live trust snapshots and owner approval, reserves durably, and calls only a fake transport in tests.
- [ ] Do not add real DNS, sockets, TLS, HTTP, source acquisition, provider SDK calls, credentials or egress until the independent origin/publisher trust and trusted owner-approval prerequisites are met.


## Fake-only provider acquisition bridge

- [x] Design and implement a test-only durable-reservation-to-fake-response bridge.
- [x] Enforce exact authorization/request-plan digest binding and exact built-in fake transport type.
- [x] Test success, pre-reservation rejection, unresolved-intent blocking, transport failure, response rejection and terminal-audit failure without retry.
- [x] Verify final-head Actions run `50604283427`; all five jobs passed.
- [ ] Keep this bridge out of Runtime and user-facing tools. Next design gate is a read-only startup/recovery projection for unresolved acquisition intents, still without real transport. Production acquisition remains blocked until trusted origin/publisher enrollment and trusted owner approval UI exist.

## Provider acquisition recovery projection

- [x] Add read-only bounded snapshot for unresolved durable acquisition intents; no mutation or replay.
- [x] Test metadata minimization, immutable projection, truncation and limits.
- [x] Verify final-head Actions run `50604422162`; all five jobs passed.
- [ ] Design an explicit owner/Core reconciliation workflow. Do not wire source acquisition into Runtime or enable network while provider-origin trust and trusted owner approval prerequisites remain absent.


## Owner-bound acquisition reconciliation

- [x] Document the only permitted manual recovery decision as explicit `mark_interrupted`, bound to exact intent digest and live owner identity in one transaction.
- [ ] Do not implement the mutation API or migration 014 until a trusted local owner UI and independent confirmation channel exist.
- [ ] Next safe development: specify read-only recovery diagnostics integration boundaries; keep Runtime startup unchanged and all network acquisition disabled.


## Read-only acquisition recovery CLI

- [x] Expose the bounded recovery projection through a separate explicit CLI command; leave Runtime readiness and existing diagnostic report schema unchanged.
- [x] Verify output minimization and that database bytes/mtime remain unchanged in tests.
- [ ] Verify final-head five-job Actions matrix.
- [ ] After CI, continue designing owner-confirmation prerequisites; no reconciliation write API, real transport or provider activation.


## Read-only acquisition recovery CLI — verified

- [x] Final-head Actions run `50604817983` passed all five jobs.
- [x] CLI integration remains separate from Runtime readiness; database is opened read-only/query-only and output is allowlisted.
- Next: preserve the no-network boundary; continue owner-confirmation design and review the end-to-end provider acquisition threat model before any mutation API or production transport.


## Core approval authentication boundary

- [x] Require Core-authenticated owner principal for approval decisions; reject arbitrary actor ID as proof of user identity.
- [x] Re-read live owner status/fingerprint within the decision transaction to close revocation races.
- [x] Document scope and limitations in `docs/CORE_APPROVAL_AUTHENTICATION_DESIGN.md`.
- [ ] Verify final-head GitHub Actions matrix.
- [ ] Next: add a bounded read-only approval inbox/projection with exact Action Snapshot preview metadata; no UI or decision mutation beyond the authenticated API.


## Core approval authentication boundary — verified

- [x] Approval decisions now require Core-authenticated owner principal and transaction-scoped live owner revalidation.
- [x] Final-head GitHub Actions run `50605537581` passed all five jobs.
- [ ] Next: implement a bounded read-only approval inbox/projection exposing exact immutable Action Snapshot details and ticket status without permitting mutation; retain owner-authenticated decision API as the only decision path.
- [ ] Then design trusted local approval UI and safe preview rendering. Do not add remote/model-driven approvals or enable real Worker/network execution.


## Read-only Approval Inbox Projection

- [x] Inspect existing approval ticket creation, immutable Action Snapshot storage, owner-authenticated decision transaction and migration/package conventions.
- [x] Specify a bounded, deterministic, immutable read-only projection in `docs/APPROVAL_INBOX_PROJECTION_DESIGN.md`.
- [x] Keep raw parameters, data-scope, prompts, credentials and capabilities out of the projection; exact snapshot digest/binding verification is mandatory.
- [ ] Implement immutable projection DTOs and a read-only SQLite repository method; no expiry mutation or audit write.
- [ ] Add corruption, immutability, ordering, bounds, legacy-ticket and no-side-effect tests; verify all five Actions jobs.
- [ ] Only after this, design the trusted local preview surface. Keep owner-authenticated decision as the sole mutation path; no remote/model approval or execution activation.


## Read-only Approval Inbox Projection — implementation

- [x] Add immutable approval inbox DTOs and bounded read-only projection over existing approval/snapshot rows.
- [x] Reuse repository Action Snapshot binding verifier; validate manifest digest; fail closed for missing or corrupt bound snapshots.
- [x] Keep raw parameters/data-scope/prompt/credential/capability fields out; mark legacy unbound tickets clearly.
- [x] Derive expired display state without persisting status changes; no audit, capability or dispatch mutation.
- [x] Add tests for immutability, ordering, bounds, filters, legacy tickets, expiry and no writes.
- [ ] Verify final-head five-job Actions matrix; inspect failures before claiming completion.
- [ ] Next: add a read-only CLI diagnostic only if needed, then design trusted local inert preview UI. Owner-authenticated decision remains the only mutation route.


## Approval Inbox CLI and trusted local Approval Center design

- [x] Approval Inbox V0.1 projection, immutable DTOs, metadata minimization, expiry display-only behavior, legacy-ticket marking and no-write tests; run `50606578402` passed all five jobs.
- [x] Add a separate explicit `approval-inbox` diagnostic CLI with read-only SQLite/query-only access, pending-only default, bounded limit and optional `--all` terminal-ticket view.
- [x] Add CLI tests for explicit path, limit bounds, no service startup, no decisions and unchanged database bytes/mtime.
- [ ] CLI final-head Actions runs `50607721500` and `50607726146` both passed all five jobs.
- [x] Add `docs/TRUSTED_LOCAL_APPROVAL_CENTER_DESIGN.md`; Actions run `50607766726` was in progress at this update.
- [ ] Next: complete a human-readable immutable review-envelope design bound to the exact pending Action Snapshot. Current inbox exposes digests, not full parameters/data scope, so it is not enough to approve consequential actions.
- [ ] Separately threat-model an independent owner authenticator and authenticated local IPC. A UI click, same-origin callback, model/tool message or caller-supplied owner ID is never approval authority.
- [ ] Implement read-only UI only after review-envelope and IPC designs. Keep decision controls absent until fresh challenge/signature binding, replay prevention, owner revocation checks and existing atomic decision/audit path are integrated.
- [ ] Keep Worker, shell, network acquisition, provider SDK and real model egress disabled.


## Human-readable approval review envelope

- [x] Poll all five jobs for approval inbox CLI runs `50607721500` and `50607726146`: both passed.
- [x] Poll trusted local Approval Center design run `50607766726`: all five jobs passed.
- [x] Poll status/tracking docs runs `50607804095`, `50607810072`, `50607829201`, `50607834345`: all five jobs passed.
- [x] Document the exact persistence gap: current Action Snapshot and approval rows retain digests only, so the exact raw parameter/data-scope values cannot be reconstructed.
- [x] Design `docs/HUMAN_READABLE_APPROVAL_REVIEW_ENVELOPE_DESIGN.md`, including safe typed preview capture, canonical immutable envelope, secret policy, UI rendering contract, review pinning and adversarial test matrix.
- [ ] Next: inspect Core prepare/plan input flow and define the smallest typed safe-preview schema for the first mock-only operation(s). Preserve raw arguments as transient input; persist only safe preview projection + digest, with the projection bound to the same snapshot.
- [ ] Implement envelope builder/verifier only after that schema is reviewed; no UI and no approval mutation in this phase.
- [ ] Extend owner-auth challenge later to bind exact review digest + intended decision + fresh nonce, and select/threat-model an independent user-presence authenticator before any decision controls.
- [ ] Keep worker, shell, network acquisition, provider SDK and real model egress disabled.


## First safe preview schema

- [x] Inspect `evaluate_action`, `create_action_snapshot`, snapshot persistence and approval binding.
- [x] Record the current critical gap: raw parameter/data-scope values are not persisted; current approval records cannot reconstruct them.
- [x] Record digest-contract discrepancy: policy's data-scope digest includes manifest permissions/network/external services/privacy, while snapshot builder hashes its `data_scope` argument directly.
- [x] Define fixture-only `jarvis.test.echo` safe preview schema with exact bounded message, empty data scope, no side effects, fixed Core labels and inert rendering.
- [ ] Next: design a single Core-owned canonical action-input structure shared by policy evaluation, Action Snapshot creation and preview derivation. Ensure parameters and data-scope digests are byte-for-byte identical across all three.
- [ ] Add unit tests for canonical action input and digest parity before adding any persistence.
- [ ] Then add immutable safe preview projection persistence bound to snapshot, preferably storing only typed safe fields rather than plaintext raw action arguments.
- [ ] No production skill, UI, owner decision control, Worker, shell, network or model egress until these gates are complete.


## Canonical Action Input V0.1

- [x] Inspect the current policy and Action Snapshot digest implementations; confirm the data-scope digest definitions differ.
- [x] Add `docs/CANONICAL_ACTION_INPUT_DESIGN.md` specifying the shared immutable Core-owned canonical input, deterministic digest contract, security invariants and acceptance tests.
- [ ] Inventory all production/test call sites of `evaluate_action` and `create_action_snapshot`, plus snapshot persistence, decoding and approval-binding paths.
- [x] Add the pure `CanonicalActionInput` DTO/builder in `jarvis_core/canonical_action_input.py`; no caller-supplied digest is accepted.
- [x] Refactor policy digest generation to use the shared builder and add canonical ordering, Unicode, list-order and invalid-input tests. Action Snapshot integration and end-to-end digest parity remain pending.
- [ ] Run the full five-job GitHub Actions matrix and inspect every job before marking complete.
- [ ] Only after parity, add the fixture-only safe preview projection. No plaintext raw action persistence by default; no UI, decision mutation, worker, shell, IPC, network, provider SDK or real model egress.


## Canonical Action Input — snapshot integration

- [x] Add shared canonical input builder and refactor policy to use it.
- [x] Require `CanonicalActionInput` in Action Snapshot construction; remove independent raw parameter/data-scope digest computation.
- [x] Verify canonical JSON and digest integrity before snapshot binding.
- [x] Add direct policy-to-snapshot digest parity and canonical-input tamper tests.
- [x] Migrate the SQLite snapshot test fixture to the canonical input builder after CI identified its legacy constructor call.
- [x] Tighten canonical scope verification for exact shape, booleans, privacy, sorted unique permissions and external service identifiers.
- [ ] Complete repository-wide call-site inventory and resolve any remaining compatibility callers before considering the API migration complete.
- [x] Migrate the visible SQLite test fixture; fix-head run `50609308717` passed all five jobs.
- [ ] Poll strict-scope validation/adversarial-test heads `b4cbfa48` and `82012927`; require all five jobs to pass.
- [x] Add canonical data-scope structure and strict value validation; reject malformed booleans, unsorted/duplicate permission entries and malformed service identifiers.
- [ ] Only after full parity and call-site verification, design a minimal safe preview projection for fixture-only `jarvis.test.echo`. No raw action persistence by default.


## Safe Preview Projection V0.1

- [x] Canonical action-input/snapshot digest parity and strict scope validation; Actions run `50609351944` passed all five jobs.
- [x] Add an ephemeral immutable preview projection for fixture-only `jarvis.test.echo`, bound to exact canonical input and Action Snapshot.
- [x] Enforce fixed Core labels, fixed in-memory target, local-only/no-resource/no-network scope, exact one-field message schema, Unicode/control/bidi/byte-bound and conservative secret-like checks.
- [x] Add deterministic, tamper, binding, scope, unknown-field and no-execution contract tests.
- [x] Correct the tamper test to isolate digest mismatch and harden digest/byte-count type validation after Actions exposed the test-order issue.
- [ ] Verify the corrected safe-preview code head on all five GitHub Actions jobs; inspect failures before claiming completion.
- [ ] After verification, design a separate full Approval Review Envelope and safe persistence projection. Do not add approval mutation, owner review controls, UI, IPC, capability, Outbox, Worker, shell, network or real model egress.


## Safe Preview Projection V0.1 — verified

- [x] Strict safe-preview code head `029d85d680dbdfca376171d813afbfe1a50e25a1` passed all five jobs in Actions run `50609697235`.
- [x] Linux tests, Windows native tests, Windows package smoke, MSIX manifest validation and package/wheel checks all completed successfully.
- [x] Confirmed this remains an ephemeral, fixture-only `jarvis.test.echo` projection; no persistence, approval mutation, UI, IPC, capability or execution was introduced.
- [ ] Complete the repository-wide `create_action_snapshot` production call-site inventory; indexed code search is inconclusive and must not be treated as proof that no callers exist.
- [ ] Next: implement a fixture-only read-only Approval Review Envelope. It must load one exact pending approval and persisted snapshot, verify the repository binding, accept only Core-built canonical input for the exact echo fixture, regenerate the preview in memory, and bind approval ID, snapshot ID/digest, expiry, generated time and preview digest into an immutable envelope.
- [ ] Add adversarial tests for missing/legacy approval, non-pending status, expiry, snapshot corruption, approval-to-snapshot mismatch, canonical-input mismatch, tampered preview/envelope and no database writes/mtime changes. Keep the helper read-only.
- [ ] Do not persist raw parameters or data scope; do not add approval decisions, owner challenge, UI, IPC, capability, Outbox, Worker, shell, network, provider SDK or real model egress.


## Approval Review Envelope V0.1 — fixture implementation

- [x] Implement read-only fixture-only envelope for `jarvis.test.echo`, bound to one existing pending approval and persisted Action Snapshot.
- [x] Verify repository snapshot binding, Action Snapshot digest, approval fields, persisted row identity, canonical-input digests and exact expiry window.
- [x] Bind approval/status/task/step/snapshot/manifest/skill/timestamps/policy and complete safe preview into an immutable review digest.
- [x] Add adversarial tests for no-write behavior, legacy/missing/non-pending/expired approvals, corrupt or mismatched snapshots, canonical input mismatch, tampered preview/envelope and naive timestamps.
- [x] Document the implementation and explicit non-goals in `docs/APPROVAL_REVIEW_ENVELOPE_V0.1.md`.
- [ ] Poll the latest five-job Actions matrix for code head `ed97a09cc0ee2245dd30ccac29a67be9cd755fe7` and fix any failures before claiming verification.
- [ ] Complete repository-wide `create_action_snapshot` call-site inventory; indexed search is inconclusive.
- [ ] Next design: bind `review_digest` and intended decision to a fresh, one-time owner challenge, with owner-key revocation rechecked inside the existing decision transaction and a separately threat-modelled user-presence authenticator.
- [ ] Keep preview persistence, UI decision controls, IPC, capability, Outbox, Worker, shell, network, provider SDK and real model egress disabled.


## Approval Review Envelope V0.1 — verified

- [x] Latest code/test head `ed97a09cc0ee2245dd30ccac29a67be9cd755fe7` passed all five jobs in Actions run `50610249465`.
- [x] Linux tests, Windows native tests, Windows package smoke, MSIX manifest validation and package/wheel verification all succeeded.
- [x] Confirmed the implementation remains a read-only, transient, fixture-only `jarvis.test.echo` envelope; no approval mutation or execution authority was added.
- [ ] Complete repository-wide `create_action_snapshot` production call-site inventory; indexed search remains inconclusive.
- [ ] Next: design a separate owner review challenge that binds exact `approval_id`, `snapshot_digest`, `review_digest`, intended decision, fresh one-time nonce, expiry and current enrolled owner-key revision/fingerprint.
- [ ] The challenge must be consumed and owner identity revalidated inside the same `BEGIN IMMEDIATE` transaction as decision + audit; replay, stale review, changed decision and owner revocation must fail closed.
- [ ] Separately threat-model and select a user-presence authenticator before any approval decision controls or UI are considered.
- [ ] Keep preview persistence, UI decision controls, IPC, capability, Outbox, Worker, shell, network, provider SDK and real model egress disabled.


## Review-bound owner decision challenge — design checkpoint

- [x] Inspect current short-lived `AuthenticatedPrincipal`, generic owner challenge payload and live owner-key validation.
- [x] Inspect `decide_approval` transaction: current owner key is revalidated under `BEGIN IMMEDIATE`, but review digest and intended-decision signature are not bound.
- [x] Add `docs/APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md` for a separate versioned, one-time challenge bound to owner/key fingerprint, approval, snapshot, review digest and intended decision.
- [x] Explicitly distinguish key possession from informed user presence; no trusted-display guarantee is assumed.
- [x] Threat-model the authenticator candidates and document why ordinary Windows Hello/FIDO2 touch cannot prove informed review. Authenticator selection remains open pending confirmation of an available independent trusted-display device.
- [ ] Only after authenticator selection, design a separate challenge migration and atomic issue/redeem/decision repository operation. Keep generic owner-auth challenge semantics unchanged.
- [ ] Add replay, concurrency, owner-revocation, stale-review, decision-substitution and audit-rollback tests.
- [ ] Keep approval UI controls, IPC, capability, Outbox, Worker, shell, network and real model egress disabled.


## Approval authenticator threat model V0.1 — design checkpoint

- [x] Compare Windows Hello/platform WebAuthn, generic FIDO2 touch/PIN, independent trusted-display device and app PIN/password confirmation.
- [x] Record that key possession, biometric/PIN verification and generic security-key touch do not prove the owner saw the exact review content.
- [x] Record provisional direction: investigate an independent device that verifies and displays the exact Core-authenticated transaction; do not claim this is available or selected.
- [x] Keep approval decision controls disabled; no authenticator integration or execution path added.
- [ ] Confirm the intended deployment has an acceptable independent trusted-display device before selecting an authenticator protocol.
- [x] Complete textual scan of all 172 Python files in the default-branch tree (85 Core, 82 tests, 5 scripts). No production caller of `create_action_snapshot` or `persist_action_snapshot` found; all observed invocations are test fixtures. Scope limitations are recorded in `CURRENT_STATUS.md`.
- [ ] Once both gates are resolved, design the separate review-bound challenge migration and atomic issue/redeem/decision transaction. Preserve generic owner-auth semantics.
- [ ] Add replay, concurrency, owner-revocation, stale-review, decision-substitution and audit-rollback tests.
- [ ] Keep approval UI decision controls, IPC, capability, Outbox, Worker, shell, network and real model egress disabled.


## Additional approval security gate — close legacy decision bypass

- [x] Inspect the concrete `SQLiteRepository.decide_approval` implementation after the challenge design.
- [x] Identify that the existing public method can still decide an approval using only `AuthenticatedPrincipal`; it does not bind the review digest, intended-decision challenge or independent user-presence proof.
- [x] Record in `docs/APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md` that adding a new secure API is insufficient unless the legacy owner-auth-only decision route is removed or made fail-closed.
- [ ] Inventory every caller and alternate approval-state mutation path before refactoring.
- [ ] Refactor decision SQL into a private transaction helper that only accepts fully verified review-bound evidence; ensure there is no alternate public bypass.
- [ ] Add tests proving legacy direct calls cannot decide approvals and all decision + challenge + audit changes remain atomic.


## Approval decision API inventory

- [x] Scan Python source/tests for `decide_approval(`, direct `UPDATE approvals` and approval-row inserts.
- [x] Confirm the only method definition is `SQLiteRepository.decide_approval`; observed call sites are tests in `tests/test_sqlite_store.py`.
- [x] Classify direct approval-row SQL in `tests/test_approval_review.py` and `tests/test_database_schema.py` as adversarial/schema fixtures, not production routes.
- [x] Record that the public method remains a potential bypass for external/future callers even though no in-repo production caller was found.
- [ ] Inventory package exports and non-Python integrations before changing the public API.
- [ ] Replace the owner-only decision contract with the review-bound challenge/authenticator contract; do not leave a callable owner-only route.

- [x] Inspect package exports, `__main__`, CLI entry point and Runtime composition; no in-repo approval-decision CLI/runtime route or non-Python integration found. External Python consumers remain possible.


## Immediate approval fail-closed hardening — completed and CI verified

- [x] Complete the 172-file decision API, direct SQL, package export, CLI, Runtime and non-Python surface inventory; see `docs/CURRENT_STATUS.md`.
- [x] Confirm no in-repository production caller depends on the legacy owner-only `SQLiteRepository.decide_approval` method.
- [x] Make the legacy owner-only decision API fail closed immediately with stable code `APPROVAL_REVIEW_AUTH_REQUIRED`; it does not read or mutate the database, start a transaction, or append audit.
- [x] Replace tests that used the legacy API to manufacture approved fixtures with explicit test-only database fixtures; this SQL remains confined to tests.
- [x] Add regression tests proving calls with valid, invalid and revoked principals, rejection attempts and expired approvals all leave approval state and audit rows unchanged.
- [x] Keep post-approval consumption semantics unchanged: it still requires an already-approved, unexpired approval bound to the immutable Action Snapshot.
- [x] GitHub Actions run `50612669673` passed all five jobs on 2026-12-20; code and tests are commits `a56302ff688c0a61522e84486bf34dc5c8f830bb` and `005e580bf15abc37294ecd063d8bbc95adce65d0`.
- [ ] Do not add a replacement decision API until the independent trusted-display/user-presence device is selected and its threat model is accepted. The phone-as-separate-device question remains unanswered; do not infer consent from a generic “continue”.
- [ ] Keep approval UI decision controls, challenge migration, IPC, capability, Outbox, Worker, shell, network, provider SDK and real model egress disabled until their respective gates are met.


## Approval Review Envelope timestamp contract hardening

- [x] Reject review generation timestamps earlier than the persisted approval creation timestamp in both builder and verifier.
- [x] Normalize malformed, missing and timezone-naive timestamp failures in the envelope verifier to `CoreValidationError(APPROVAL_REVIEW_TIMESTAMP_INVALID)`.
- [x] Add regression tests for all three timestamp fields and the before-creation boundary.
- [ ] Confirm all five jobs in Actions run `50613144103` complete successfully; four passed and Windows package smoke remained in progress at last inspection.
- [x] Document that `review_digest` is an unkeyed checksum, not a signature, Core provenance proof, or evidence of trusted owner display.
- [ ] Next: review SQLite transaction/isolation semantics and read consistency of approval envelope construction; keep it read-only and avoid adding any decision route until a trusted-display/user-presence design is selected.


## Approval review read-snapshot consistency

- [x] Confirm the prior timestamp-contract hardening completed all five Actions jobs in run `50613144103`.
- [x] Wrap approval-row lookup, persisted snapshot verification, row/payload binding checks and safe-preview reconstruction in one explicit SQLite read transaction.
- [x] Reject an already-active caller transaction rather than silently joining it or committing/rolling it back on the caller's behalf.
- [x] Ensure the builder commits its own read transaction on success and rolls it back on any exception.
- [x] Add tests proving the authoritative snapshot verifier runs while the read transaction is active and that a caller-owned transaction is preserved.
- [ ] Verify all five jobs in Actions run `50613458067` before calling this change CI-verified.
- [ ] Continue reviewing WAL/read isolation, connection ownership, and stale-review semantics. A read snapshot only guarantees internally consistent review construction; it does not make the envelope current forever or authorize a decision.


## Approval review stale-envelope detection

- [x] Complete and verify the SQLite read-snapshot transaction change; Actions run `50613458067` passed all five jobs.
- [x] Add read-only `verify_echo_approval_review_is_current`: rebuilds the exact fixture review from a fresh SQLite snapshot and compares the complete payload and digest.
- [x] Fail closed with `APPROVAL_REVIEW_STALE` when the approval is no longer reviewable or approval/snapshot/review content differs.
- [x] Add tests for unchanged envelope acceptance, approval status change, expiry change and persisted snapshot identity change.
- [ ] Verify all five jobs in Actions run `50613664883` before calling stale-envelope detection CI-verified.
- [ ] Explicitly preserve the limitation: a successful freshness check is only a point-in-time read result; it cannot prevent a later race. A future decision transaction must re-read and bind all state atomically with challenge consumption and audit.


## 2026-12-20 最新进展：Review stale-check 已通过完整 CI
- Actions run `50613664883` 五个 jobs 全部成功（Linux tests、Windows native、wheel/package、MSIX manifest、Windows package smoke）。
- `verify_echo_approval_review_is_current` 已实现并验证：审批状态、过期时间或 Snapshot 身份发生变化时，旧 Review Envelope 被拒绝为 stale。
- 该方法只做只读点时检查，不授权、不消费审批，也不保证返回后状态不变。

## 下一项工作：审批决策边界的实现前审查
1. 保持公开的旧 `decide_approval` fail-closed；禁止仅凭 owner principal 或 owner ID 作出决策。
2. 在任何新代码前，完成独立可信显示认证器的可用平台/协议评估；当前没有选定第二设备，不得假设用户已有设备。
3. 进一步审查 SQLite 事务、owner live-row 验证、challenge 持久化和 audit rollback 的组合约束，形成可测试的事务状态机与故障矩阵。
4. 只有可信显示与用户在场机制被明确选定后，才设计新的 migration 和 review-bound challenge API。决策事务必须重建并核验完整 Review Envelope、重验 live owner key、验证精确 challenge/decision、一次性消费 challenge、更新 approval、写 Audit，全部位于同一 `BEGIN IMMEDIATE`。
5. 不在此阶段添加决策 UI、IPC、能力签发、Outbox、Worker 或任何真实执行路径。


## 审批决策事务预审 — 已完成源码检查
- [x] 复核通用 owner challenge 的签发/兑换事务、当前 owner row 重验、一次性消费和 audit rollback。
- [x] 确认通用 challenge 缺少 approval/snapshot/review digest/intended decision/key fingerprint 绑定，不能直接复用。
- [x] 将未来 decision 的单一 `BEGIN IMMEDIATE` 事务步骤写入 `docs/APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md`。
- [x] 记录 caller-supplied `now` 不是可信时钟；生产方案仍需 Core-owned clock 与时钟回拨处理。
- [ ] 继续进行可信显示认证器的可用平台与协议评估；在用户可用设备/部署条件未确认前不作设备假设、不做集成。
- [ ] 只有认证器与可信时间边界确定后，才进入独立 migration/API 设计与实现。


## Core-owned time-source design
- [x] Inventory representative direct wall-clock reads and caller-supplied `now` inputs in Runtime, Approval Review and Owner Authentication.
- [x] Define a paired UTC/monotonic Core clock contract, rollback latch, restart semantics, fail-closed policy and adversarial test matrix in `docs/CORE_OWNED_TIME_SOURCE_DESIGN_V0.1.md`.
- [ ] Inventory every production security-sensitive `now` call site before any API migration.
- [ ] Decide whether the deployment threat model accepts accidental-rollback detection only, or requires a separately trusted hardware/external time authority. Do not assume network time or external device availability.
- [ ] Only after the clock and authenticator gates are accepted, implement clock injection in Runtime composition and migrate security APIs in bounded, tested stages.


## CoreClock primitive V0.1
- [x] 新增隔离的 `jarvis_core/core_clock.py`，提供 UTC + monotonic 配对读数、进程内时钟异常锁存和 fail-closed 健康检查。
- [x] 新增 `tests/test_core_clock.py`，覆盖正常读数、时区、回拨、前跳、容差、monotonic 不推进及异常锁存。
- [ ] 检查本轮代码/测试提交对应的完整五项 GitHub Actions 结果；失败则修复并重跑。
- [ ] 在独立审查后再决定是否接入 Runtime；接入前完成所有安全敏感 `now` 参数调用点盘点，并保留显式测试时钟注入边界。
- [ ] 不将该原语宣称为跨重启可信时钟或抵御管理员/kernel 的安全时钟；持久化高水位与强可信时间源仍需单独设计。


## 下一步增量（2026-12-20）
1. CoreClock V0.1 已由 Actions runs `50614275555`、`50614278503` 五个 jobs 全部验证通过。
2. 先完成生产代码时间源与 `now` 参数的调用点盘点，分类为：安全决策时间、显示/审计时间、纯测试注入；检查是否存在模块各自读取系统时钟、调用方可伪造 `now` 或 wall-clock 单独判定过期。
3. 盘点完成前不把 CoreClock 接入审批/凭证/Owner Auth；随后单独设计跨模块迁移与事务边界。CoreClock unhealthy 必须 fail closed，不可自动降级为系统时间。
4. 审批决策仍保持 fail-closed；没有绑定精确 review digest 的一次性挑战与独立用户在场证明之前，不恢复批准/拒绝写 API。


## CoreClock 调用点盘点进展（首轮，未完成）
- CoreClock 两轮 Actions 五个 jobs 全部通过。
- 已抽查 Runtime、SQLite Store、Owner Auth/Identity、Credential、Approval Review、Inference Builder、Private Egress 与 Provider Evidence/Acquisition 模块。发现 Runtime/SQLite Store 仍有直接系统 wall-clock 读取；多处高风险 API 的 `now` 由调用方传入。
- 下一步必须继续追踪所有生产调用点和 `now` 的数据来源，区分展示/审计时间与安全授权时间；检查调用方是否可能来自不可信输入，以及跨事务是否使用同一时间快照。
- 在完整盘点和迁移设计前，不接入 CoreClock、不更改既有接口、不以 CoreClock 的单元测试替代调用链安全验证。


## CoreClock 盘点第二轮结论与优先级（2026-12-20）
1. **P0 安全决策时间**：移除 Policy 审批校验和 Publisher Trust Root 校验中 `now=None` 时回退系统 wall clock 的行为；CoreClock 不健康/不可用时 fail closed。
2. **P1 Core 调用链供时**：Owner Auth、Credential Permit/Invocation、Approval Review、Inference Deadline、Private Egress、Provider Evidence/Acquisition 的 `now` 必须只由 CoreClock 产生，并在单个安全事务/操作中固定一次 reading；模型、adapter、CLI 参数和外部插件不得提供。
3. **P2 Runtime/Storage 时间**：Runtime 审计时间、Operational Log、SQLite Migration/Recovery 时间、Approval Inbox 展示时间统一由 CoreClock 提供；展示时间不得用于授权判断。
4. 继续盘点 TaskCoordinator 构造器和 Runtime composition，确认注入的 `_clock` 是否有系统时间默认回退，及全部生产实例是否共用 Runtime-owned CoreClock。
5. 不在本轮直接接线；先完成全仓生产构造器/调用路径盘点和迁移方案，再按阶段实现并 CI 验证。


## CoreClock 下一步执行顺序（更新 2026-12-20）
1. CoreClock Runtime Integration Plan V0.1 已提交：`docs/CORE_CLOCK_RUNTIME_INTEGRATION_PLAN_V0.1.md`。
2. 第三轮确认 TaskCoordinator 的默认 clock 是 `sqlite_store.utc_now`，且 RuntimeComposition 未注入替代时钟；需要把这一真实组装路径纳入 P1/P2 接入设计。
3. 继续完成剩余生产模块的直接系统时钟读取与构造器调用路径盘点，尤其 provenance、policy、task coordinator、runtime composition；再冻结接口方案。
4. 实施时先接 Runtime-owned CoreClock 和 fail-closed readiness，再处理 Policy/Provenance 的隐式 fallback；后续安全模块逐个迁移，不能一次性大改。
5. 每阶段跑全套五 job CI；当前只有 CoreClock 独立模块和本轮文档对应提交完成/等待各自 CI，尚未实现运行时接线。


## CoreClock Runtime Integration Phase 1 (2026-12-20)
- [x] Add one Runtime-owned CoreClock instance and a required startup readiness check; unhealthy/unavailable clock degrades readiness.
- [x] Inject Runtime-owned UTC time into TaskCoordinator; remove its production Runtime path's implicit utc_now default.
- [x] Add tests for stable clock ownership, readiness event and TaskCoordinator injection.
- [ ] Poll CI for Runtime code commit a284eafb5f4baaa67b7fa5a843bab36bf8e902b4 and latest test commit df6aaecf7926da70df7d6739a298db416449f22e; fix failures before marking verified.
- [ ] Continue the production call-site inventory and identify all other Runtime-owned consumers before migrating Policy/Provenance security-time APIs.
- [ ] Keep all other security-sensitive now APIs unchanged until their full caller graph is inspected; do not add system-time fallback or caller-controlled authoritative time.
- [ ] Do not enable real workers, IPC, shell, network, provider SDK/model egress, approval decisions or execution.

## 下一步：CoreClock Phase 2
1. Poll latest five-job CI for policy/provenance code and test commits; fix any failures before marking verified.
2. Trace every production callsite of evaluate_action and verify_release_signature, then route trusted timestamps from Runtime-owned CoreClock rather than caller-controlled or implicit system time.
3. Continue the complete production time-source inventory, then migrate Owner Auth, Credential, Approval Review, Inference/Egress and provider evidence/acquisition one bounded stage at a time.
4. Preserve fail-closed approval decision API and keep real execution, workers, IPC, shell, external network and model egress disabled.


## CoreClock Phase 2 — 当前实施状态（2026-12-20）
- [x] Policy approval 与 Publisher Trust signature helper 移除隐式系统时钟 fallback；缺少显式 timezone-aware 时间时 fail closed。
- [x] Artifact Inspection 外层 API 要求显式 timezone-aware 时间；其固定时间测试已由 Actions #1566 五个 jobs 全部验证通过。
- [x] Runtime inference 不再接受调用者传入 `now` / `received_at`；单次 Runtime CoreClock reading 同时绑定请求接收时间与 inference audit timestamp。
- [ ] 等待 Actions #1567（run `50617810231`）验证 Runtime inference 时间接线及测试；如失败先读日志修复。
- [ ] 为 `ingest_verified_skill_artifact` 增加 Runtime/Core-owned facade，在一次调用中取得 CoreClock reading，并让 ZIP 检查及事务内 trust-root revalidation 复用该时间；不得让模型、CLI 或外部调用者指定授权时间。
- [ ] 继续追踪并接线 Owner Auth、Credential、Approval Review、Private Egress、Provider Evidence/Acquisition 的 Core-owned 时间入口；每个安全操作固定一次 reading，并在同一事务中复核有效期。
- [ ] 统一 Runtime audit 与 Approval Inbox CLI 展示时间；SQLite migration/recovery 与 operational log 时间列为后续低优先级。
- [ ] Policy `evaluate_action` 的全仓调用图仍待完整确认；不得仅凭 helper 单测声称已接入生产执行链。
- 安全限制不变：不启用真实 Worker、IPC、shell、网络、Provider SDK/模型 API、审批决定或执行。


## CoreClock Phase 2 — 更新（2026-12-20）
- [x] Runtime inference 移除调用者时间参数；Actions #1569 五个 jobs 全部通过。
- [x] 记录上述变更的文档 CI；Actions #1570 五个 jobs 全部通过。
- [x] 提交 Runtime-owned artifact ingestion facade：READY gate、单次 CoreClock reading、审计时间覆盖、同一时间传入 Repository。
- [ ] 检查并修复 Artifact ingestion facade 最新代码/测试 CI；提交分别为 `f2ab5e2750922bde3f1e7d9c2b90d05b2c7bc67b`、`f1bcc7036955873fb329f2c66dfd82e0f0ceb4b3`。
- [ ] 继续核查 Repository 低层 ingestion primitive 是否存在其他生产入口；确保生产调用只经 Runtime facade。
- [ ] 下一阶段按顺序接入 Owner Auth、Credential、Approval Review 的 Core-owned time provider；每个事务/授权操作固定一次 reading，事务内重新读取状态并校验。
- [ ] 再接 Private Egress、Provider Evidence/Acquisition，最后统一 CLI inbox、Runtime audit、SQLite migration/recovery 与 operational log 时间。
- 不启用真实 Worker、IPC、shell、网络、Provider SDK/模型 API、审批决定或执行。


## Artifact ingestion facade CI 修正（2026-12-20）
- [x] 修正 #1572 中的测试期望格式：CoreClock UTC 字符串包含六位微秒，测试不应错误期待无微秒格式。
- [ ] 等待 Actions #1575（run `50618181133`）五个 jobs 全部完成；如有失败读取日志并修复。


## CoreClock Artifact Ingestion / Owner Auth（2026-12-20）
- [x] Artifact ingestion facade CI #1575 五个 jobs 全部通过。
- [x] 提交 Runtime-owned Owner Auth service binding、challenge issue/redeem 的 CoreClock 时间接线及审计时间覆盖。
- [ ] 等待 Owner Auth facade 代码/测试 CI（代码 `72062aa2780d7c35dec9803493c59f333196aa1d`；测试 `bcf4e90242d9f99b6f21d13abca0c282b6fa6cb6`），失败时读取日志修复。
- [ ] 接着为 Credential Permit/Invocation 建立 Runtime-owned facade，确保同一调用时间和审计时间来自 CoreClock。
- [ ] 再接 Approval Review 的 build/stale-check 时间；审批决定仍保持 fail-closed，直到 review-bound challenge 与独立 user-presence 设计完成。


## Owner Auth facade CI follow-up（2026-12-20）
- [x] Owner Auth facade 代码提交 Actions #1578 五个 jobs 全部通过。
- [ ] 测试提交 Actions #1579 尚待 Windows package smoke 最终状态；四个其他 jobs 已通过。
- [ ] 五项完成后再将 Owner Auth 时间接线标记为整体 CI verified，并继续 Credential invocation seam。

- [x] Actions #1579 最后一个 Windows package smoke 已通过；Owner Auth facade 代码和测试五个 jobs 全部 success。


## 下一步：Credential / Approval CoreClock 接线（2026-12-20）
- [x] 建立 Runtime-owned CredentialInvoker 配置入口（STOPPED-only）与 READY-only 调用入口。
- [x] Credential invocation/permit consumption 和审计统一使用单次 CoreClock reading；拒绝调用者传入 now。
- [x] 根据首次 CI 失败日志修正 Runtime invoker 字段初始化和契约 imports。
- [x] 修正测试中对 STOPPED-only 配置入口的反向断言。
- [ ] 检查最新 Actions run `50619308835` 的五项结果；全部通过后再标记验证完成。
- [ ] 单独实现 Credential Permit issuance facade：Core 根据 Runtime Clock 计算短 TTL expiry，校验 provider registry 与当前 binding revision，不能让调用方提供 now/expires_at。
- [ ] 为 Credential audit 提供 Runtime-owned immutable snapshot API，并审查锁持有期间的调用与停机语义。
- [ ] 再接 Approval Review builder/stale-check 的 CoreClock 时间；保持审批决策 API fail-closed。
- 继续禁止真实 Provider SDK/HTTP、模型 API、Worker、IPC、shell、审批决定及执行。


## 下一步：Credential Permit issuance 与 Approval Review 时间接线（2026-12-20）
- [x] 增加 CoreCredentialInvoker 的 binding-pinned permit issuance，短 TTL 固定 1..120 秒，expiry 由 Core now 推导。
- [x] 增加 Runtime READY-only permit issuance：只接受 provider_id/request_id/ttl_seconds；ProviderRegistry snapshot 与 Binding guard 在签发期间固定；调用方不能提供 now/expires_at。
- [x] Runtime credential audit snapshot 改为 invoker 的公开只读属性，不再访问私有 _audit。
- [x] 增加 permit 签发与 Runtime CoreClock/Registry 测试。
- [ ] 检查代码、测试提交对应 Actions 五项 jobs，失败读取日志修复；未全部通过不得标记完成。
- [ ] 审查 CredentialInvoker 配置依赖是否可在 Runtime STOPPED 阶段构造并正确关联当前 ProviderRegistry；维持真实秘密不被返回。
- [ ] 接入 Approval Review build/stale-check：只能使用 Runtime CoreClock 时间、Runtime READY 状态及 Core-owned repository；保留只读事务和 stale 检查，决策 API 继续 fail-closed。
- 禁止真实 Provider SDK/HTTP、模型 API、Worker、IPC、shell、审批决定及执行。

- [x] Credential permit issuance implementation and tests passed all five CI jobs: 50619600751 and 50619613644.


## 下一阶段：Runtime Approval Review CoreClock 接线
- [x] Runtime READY-only echo-fixture review builder 与 stale-check wrappers，使用已绑定的 SQLiteTaskRepository 和单次 CoreClock reading。
- [x] 保留 Approval Review 内部 SQLite read transaction 与 stale snapshot 重建；不增加审批决定或写操作。
- [x] 从 Actions runs 50619775200、50619782376 日志定位重命名后一个测试仍调用旧方法名；已修正。
- [x] 修正提交 `d65185f2ec0af9395821b82d7097a071cc15d220` 对应 Actions run `50620572030` 五项 CI 全部通过；旧方法名测试引用已修正。
- [x] 完成 Action Snapshot/Approval Review 输入来源盘点：当前没有生产 `create_action_snapshot` / `persist_action_snapshot` caller；Runtime review wrapper 仍接收 transient CanonicalActionInput，不能当作来源证明。\n- [x] 新增 `docs/CORE_ACTION_SOURCE_PROVENANCE_DESIGN_V0.1.md`，定义 task step proposal → Core catalogue/schema → registry/grants → Policy/CoreClock → Action Snapshot 的可信来源链。\n- [ ] 实现 fixture-only read-only source resolver：仅 task_id/step_id 入参，从同一 SQLite read snapshot 解析 task/step/session；对 step input 严格拒绝重复 JSON key、NaN/Infinity、额外字段及无效 message；不写 DB、不创建 approval、不产生 capability。\n- [ ] 为 fixture resolver 增加 Runtime READY/CoreClock facade 和 adversarial tests；不得开放 CanonicalActionInput 由 UI/模型/CLI 注入。\n- [ ] 在 fixture provenance 通过后，再设计生产 operation catalogue 与原子 prepare transaction；必须在写事务中重验 task/step/version、manifest digest 和 grants。
- [ ] Approval decision API 继续 fail-closed；review-bound challenge 与独立可信显示/用户在场认证器仍未实现。

- [x] 修正 Review builder/stale-check 的 CoreClockError 归一化：builder 不再重复 except，stale-check 单独映射 RUNTIME_CLOCK_UNAVAILABLE。
- [ ] 等待最新提交 967d6dbb24ee80a908617746da92e8927ba62cfb 的五项 Actions。


## 2026-12-20：Fixture-only action-source resolver 实施跟进

- [x] 检查 Core Action Source Provenance design 的三项文档 Actions：`50620843586`、`50620871596`、`50620878648` 五个 jobs 全部成功。
- [x] 新增只读 fixture resolver、严格 proposal parser、Core 固定 action catalogue 和 Runtime READY/CoreClock facade。
- [x] 新增 source resolver adversarial tests 与 Runtime facade tests。
- [x] 根据首轮 CI 日志修正测试中 newline / bidi 控制字符的 Python 字符串转义。
- [ ] 等待最终修正提交 Actions run `50622109758` 的 Windows native 与 Windows package smoke；其余三个 jobs 已成功。全部五项通过后标记 CI verified。
- [ ] 对 resolver 完成独立代码审查，重点检查 SQLite read-snapshot、JSON parser、message validator 复用和异常边界；发现问题继续修复并重跑 CI。
- [ ] 随后把 resolved source 接到 fixture-only Safe Preview / Review 的 Core 内部调用链；仍不创建 approval、不签发 capability、不 dispatch、不执行。
- [ ] 生产 operation catalogue、manifest/grant/policy 原子 prepare transaction 继续单独设计；Approval decision API 保持 fail-closed。


## Fixture action-source resolver — CI 完成与下一阶段

- [x] Resolver + Runtime facade + adversarial tests：Actions run `50622109758` 五个 jobs 全部通过。
- [x] 将 message 校验从私有 helper 改为公开 Core fixture validator；Actions run `50622230438` 五个 jobs 全部通过。
- [x] 本轮 `CURRENT_STATUS.md` / `NEXT_STEPS.md` 文档提交的 Actions runs `50622184479`、`50622188492` 五个 jobs 全部通过。
- [ ] 下一步新增 fixture-only source → ephemeral Action Snapshot → Safe Preview 的 Core-owned builder；manifest digest 必须来自固定、版本化的 Core fixture catalogue，而不是 step JSON 或外部注册数据。
- [ ] Preview 仅用于展示/验证，固定 `approval_required`，不写数据库、不创建 approval、不签发 capability、不进入 Outbox。
- [ ] Runtime facade 只接受 task_id/step_id，CoreClock 提供时间，且不接受外部 CanonicalActionInput。
- [ ] 加入快照绑定、source tamper、过期/错误状态、无副作用和只读数据库验证；完整五 job CI 通过后再接入更高层 Review。
- [ ] 后续若要把 Safe Preview 与现有 Approval Review 组合，必须设计同一 SQLite read snapshot 下的 source/snapshot/approval 一致性；禁止两个独立读事务之间产生 TOCTOU 误判。
- [ ] Approval decision API 继续 fail-closed；真实执行、Worker、IPC、shell、外网、Provider SDK 和模型 API 继续关闭。


## Fixture-only Safe Preview V0.1 — CI verified（2026-12-20）

- [x] 从 Core resolver 的 fixture source 构造 ephemeral ActionSnapshot 和 SafePreviewProjection。
- [x] Preview manifest digest 来自固定 Core fixture catalogue；明确不是签名 publisher manifest / production registry 证据。
- [x] 固定 preview-only `approval_required`，不创建审批、不签发 capability、不写 Outbox、不 dispatch、不执行。
- [x] Runtime READY-only facade 仅接收 task_id/step_id，使用 Runtime CoreClock；不公开 CanonicalActionInput/source object。
- [x] 增加 source tamper、operation/target 伪造、只读数据库和 Runtime facade tests。
- [x] Actions run `50622473775` 五个 jobs 全部通过。
- [ ] 下一阶段审查并设计同一 SQLite read snapshot 内的 source + approval + snapshot 绑定；现有 Approval Review builder 自己管理独立只读事务，不可直接串联两个事务来声称一致。
- [ ] 在同一快照/一致性设计完成前，不提供 source-driven Approval Review 或审批决定。
- [ ] Approval decision API 继续 fail-closed；不启用 Worker、IPC、shell、外网、Provider SDK、真实模型 API 或执行。


## Source-bound Approval Review V0.1 — CI verified（2026-12-20）

- [x] 将 task/step/session proposal、approval row、persisted snapshot 和 safe preview 放入同一个 SQLite read transaction。
- [x] 对 task/step 状态、取消标记、精确 fixture skill/version、当前 input digest、snapshot/approval identity 做 fail-closed 校验。
- [x] Runtime READY-only build/current-check facade 使用单次 CoreClock reading；不接受 caller CanonicalActionInput 或 now。
- [x] 旧的 caller-supplied CanonicalActionInput approval review facade 已 fail closed。
- [x] 修正 review freshness 的时间比较：使用原 generated_at 重建 envelope digest，同时按当前 CoreClock 时间检查 expiry。
- [x] Actions run `50622988599` 五个 jobs 全部通过。
- [ ] 下一步仅进行 review-bound decision challenge 与独立可信显示/user-presence 认证器的设计审查；复核现有 `APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md` 和 `APPROVAL_AUTHENTICATOR_THREAT_MODEL_V0.1.md`，列出协议状态机、持久化/事务边界、重放/并发/撤销/恢复故障矩阵。
- [ ] 不假设用户已有第二设备、Windows Hello/FIDO2 或其他认证器；在具体设备与可信显示路径未确定前，不新增 challenge migration/decision API。
- [ ] 审批决策 API 继续 fail-closed；不签发 capability、不写 Outbox、不 dispatch、不启用 Worker/IPC/shell/network/provider SDK/model egress。


## Continuity record established (2026-12-20)
- [x] Added `docs/PROJECT_CONTINUITY.md` (commit `814740f137135d84a1c275f8cfd17ceec169f651`).
- [x] Verified source-bound approval review milestone: Actions run `50622988599`, all five jobs successful.
- [ ] Next: review the review-digest-bound one-time decision challenge and authenticator threat model; produce protocol/state-machine and adversarial failure matrix.
- [ ] No decision API, challenge migration, second-device assumption, or execution path until trusted display and user-presence requirements are resolved.


## Approval challenge protocol review (2026-12-20)
- [x] Added `docs/APPROVAL_DECISION_CHALLENGE_PROTOCOL_REVIEW_V0.1.md`: challenge state machine, exact binding, issue/redeem transaction shape, and adversarial failure matrix.
- [x] Confirmed implementation blockers: independent trusted display/authenticator and production review schema are unresolved; no device is assumed.
- [ ] Check documentation Actions for continuity/status/protocol-review commits; do not mark docs CI complete until every job succeeds.
- [ ] Next safe work: define a device-neutral authenticated transaction-display payload contract and authenticator evaluation checklist.
- [ ] Keep approval decisions fail-closed; no challenge migration/API, device enrollment, UI, IPC, capability, Outbox, worker, network or execution.


## Trusted transaction display contract (2026-12-20)
- [x] Added device-neutral `docs/TRUSTED_TRANSACTION_DISPLAY_CONTRACT_V0.1.md` with payload binding, display requirements, user-presence rules, response binding, failure behavior and device evaluation checklist.
- [ ] Check all documentation Actions runs for continuity, status, protocol review and display contract commits.
- [ ] Continue safe Core work that does not require selecting a device or opening approval decisions.
- [ ] Do not implement device enrollment, challenge migration/API, UI, IPC, capability, Outbox, worker or execution before the trusted-display selection gate is met.


## Production action preparation boundary review (2026-12-20)

- [x] Reviewed fixture action resolver, source-bound approval review, Action Snapshot, Policy, skill registry/provenance, owner skill review, and session/grant schema.
- [x] Added `docs/PRODUCTION_ACTION_PREPARATION_DESIGN_V0.1.md` describing the production prepare transaction and security gates.
- [x] Identified explicit session lifecycle as a prerequisite: current sessions table has no active/revoked/expiry state; last_active_at is not authorization.
- [ ] Next: define Session Lifecycle V0.1 (states, transitions, explicit close/revoke, expiry semantics, outstanding grant/preparation/approval invalidation, atomic audit).
- [ ] In parallel at design level, define Core Operation Catalogue + strict manifest input schema contract; no dynamic import/execute.
- [ ] Only after those designs, design the coherent Action Snapshot schema extension for artifact/provenance/owner-review/trust-root/grant/policy/source revisions.
- [ ] Keep production preparation, approval decisions, capabilities, Outbox, workers, IPC, shell, network and execution disabled until implementation gates and CI are complete.
- [ ] Verify Actions for commit `14000271fb0d05fdd692521a755f5936747bcca2`; do not claim CI passed until its run and all five jobs are visible.


## Core Session Lifecycle V0.1 design (2026-12-20)
- [x] Added `docs/CORE_SESSION_LIFECYCLE_DESIGN_V0.1.md` (design only).
- [x] Defined active → closed/revoked terminal transitions, no reopen, atomic grant revocation, same-transaction active checks, and stale review/challenge handling.
- [ ] Next: define Core Operation Catalogue V0.1 and strict manifest input-schema contract, including how operation/target are derived without trusting proposal authority fields.
- [ ] Decide expiry semantics explicitly before migration; do not infer from last_active_at.
- [ ] Then design coherent Action Snapshot evidence binding across manifest/artifact/provenance/owner review/trust root/grants/policy/source.
- [ ] No production prepare API, schema migration, approval decision, capability, Outbox, Worker, IPC, shell, network or execution until gates are satisfied.


## Core Operation Catalogue V0.1 design (2026-12-20)
- [x] Added `docs/CORE_OPERATION_CATALOGUE_DESIGN_V0.1.md` defining trusted operation entries, schema binding, target resolvers, policy cross-checks, preview rules and version invalidation.
- [ ] Next: define a coherent Action Snapshot V0.2 evidence-binding design covering catalogue revision, manifest/artifact/provenance/owner review/trust root, grant-set revision, policy digest and source versions.
- [ ] Reconcile snapshot design with approval binding, review envelope, inbox projection, capability and dispatch revalidation before any migration.
- [ ] Check CI for session lifecycle/docs and operation catalogue commits.
- [ ] No production prepare API, migration, approval decision, capability, Outbox, Worker, IPC, shell, network or execution.


## 2026-12-20 — Action Snapshot V0.2

- 已提交 `docs/ACTION_SNAPSHOT_V0.2_EVIDENCE_BINDING_DESIGN.md`（commit `0f716818ea28d3a05eecbad8d7d23b44eef21fb8`）。
- 设计覆盖来源版本/输入 digest、Session lifecycle、Catalogue、Manifest/Artifact/Provenance/Trust Root/Owner Review、Grant Set、Policy、CoreClock、规范序列化、legacy V0.1、各审批消费者同步升级及 freshness/race。
- 四个前序文档 CI run #50624165853/#50624179836/#50624187198/#50624195398 均五个 jobs success。
- 下一步先审查 migration 序列和所有 snapshot 消费方，再冻结 canonical serializer/test vectors；确认 migration 编号可用后才实现 V0.2。


### Snapshot V0.2 — 消费方审查补充
- 当前 migration 序列为 001–013，014 可作为候选下一编号（实施前重查）。
- 已确认消费者包括 action_snapshot、sqlite_store approval binding/consume、approval_inbox、approval_review、action_source、dispatcher/runtime 与相关测试。
- Approval Inbox 当前 `verified` 仅表示 V0.1 digest/binding 完整性，不是生产 provenance 验证；V0.2 需要拆分状态。
- `consume_approval_and_prepare_invocation` 是敏感的 approval/invocation/Outbox/capability 边界，必须纳入协调升级，不能单独绕过 V0.2。
- 细节见 `docs/ACTION_SNAPSHOT_V0.2_EVIDENCE_BINDING_DESIGN.md` 第 13 节。


### V0.2 canonical serializer
- 已实现纯 canonical JSON/域分离 digest 基础：`jarvis_core/action_snapshot_v02_canonical.py`，测试 `tests/test_action_snapshot_v02_canonical.py`。
- 仍需完成 exact typed evidence schema、字段/枚举/跨字段关系验证、完整快照 verifier 和 adversarial test vectors；当前不做 Migration 014。
- 等待并核验 CI 结果后再进入下一层实现。


### V0.2 typed evidence schema — implementation checkpoint
- Canonical serializer/test run #50624765197 已全部五个 jobs success。
- 已增加 `jarvis_core/action_snapshot_v02.py`：固定根/分区字段集合，类型、digest、identifier、revision、UTC timestamp、排序 grant IDs，以及 source/session/catalogue/provenance/policy/clock 的交叉一致性检查。
- 对外结果标注为 structural validation only；不能将其误称为已验证签名/真实来源或已授权快照。
- 已增加 adversarial tests；schema 提交后的 CI 仍待检查。
- 下一步：核验 schema CI；修正测试/类型问题后，再补 grant-set digest 重算与 evidence-specific sub-digests/full verifier。仍不做 Migration 014 或任何执行/审批开放。


### V0.2 typed schema hardening
- 验证结果现在递归不可变；grant-set digest 从规范化 grant records 重算并比对，增加 digest 篡改测试。
- 初始 schema commit 的 Actions #50624973391 五个 jobs 均 success；其后 deep-freeze、grant digest 与测试提交的 Actions 仍待核验。
- 下一步先检查新 CI；再补 source/evidence sub-digest contract 与 verifier 对 live record 的调用边界设计。任何结构验证都不能替代签名验证/实时授权复核。


### V0.2 section digest / pure byte verifier
- 已实现每个 evidence section 的独立域分离 digest，并在结构验证中逐项重算；section digest map 精确限定七个分区。
- 已增加 verify_action_snapshot_v02_bytes，把 canonical byte parsing 与 typed validation 串成纯 verifier；新增篡改/缺失/多余字段测试。
- Actions #50625152672 已验证此前基线五 jobs success；当前 per-section digest/byte-verifier 更新仍待独立 CI。
- 下一步：确认最新 Actions；补全字段级关联（action/catalogue/provenance、grant-set revision 与时间边界），随后定义 live evidence verifier 的只读接口和稳定错误分类。暂不做 migration 或 consumer 切换。


### V0.2 source identity closure
- Action payload 已纳入 request_id，并与 source evidence 的 request/task/step 三元组交叉核对；新增请求身份替换测试。
- Actions #50625707177 五 jobs success（section digest + byte verifier 前一提交）；最新 request_id 绑定更改仍待 CI。
- 下一步：核验最新 CI，再检查完整字段 contract 与设计文档一致性；之后才设计只读 live-evidence verifier，不切换数据库/审批消费者。


### V0.2 preparation-time temporal consistency
- Grant validity window is checked against action.created_at; CoreClock wall_time_utc must equal the action creation timestamp. Tests cover expired/future-issued grants and clock mismatch.
- Run #50625893142 was partially complete at last check: test + msix-manifest passed, three jobs still running. Newest clock consistency commit needs its own CI verification.
- Next: confirm newest CI, then review all field contracts against design and begin a read-only live-evidence verifier interface with no persistence or approval side effects.


### V0.1 inbox integrity semantics correction
- Approval Inbox 已将原来的 `verified` 改为 `v01_integrity_verified`，并明确 warning `v01_integrity_only_not_provenance_verified`；这只表示 V0.1 checksum/binding 通过，不是 publisher/provenance 认证。
- V0.2 temporal consistency run #50625933822 五 jobs success；文档 run #50625957114 五 jobs success。
- 最新 inbox label/test commit 仍待独立 CI。之后继续做 live evidence read-only verifier contract 和消费者分阶段迁移设计。


### V0.2 live evidence blockers
- 已完成 migrations 001–013 的只读字段可用性审计，详见 docs/ACTION_SNAPSHOT_V02_LIVE_EVIDENCE_AVAILABILITY.md。
- 生产 verifier/prepare 目前被真实 schema 缺口阻塞：session lifecycle/version、step_version、grant revision/expiry、生产 catalogue、policy config revision、trust-root revision 语义尚不存在；CoreClock 只在内存。
- 下一阶段应先定义这些基础数据模型与版本语义，再考虑 Migration 014；不能在缺少字段时先写 loader/constructor。


### Migration 014 preparation gate
- Migration 014 foundations 设计已写入 docs/MIGRATION_014_V02_EVIDENCE_FOUNDATIONS_DESIGN.md；目前仅设计，未创建 SQL。
- Legacy session/step/grant/trust-root 均标记 unknown/0，V0.2 不接受；不通过 migration 回填伪造 active/version。
- Actions #50626129516 五 jobs success，覆盖 inbox V0.1 integrity wording 修正。新 Migration 014 设计文档 CI #50626244490 待核验。
- 下一步先核验 CI，再逐个核对 session/task-step/grant/trust-root 所有写入调用点，制定 migration 与 repository API 的原子改造方案。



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

 
## 2026-12-20 — Migration 014 method-level audit follow-up
- Actions runs #50626977446, #50626991771, #50626997677 and #50627002321 each completed all five jobs successfully.
- Added Section 11 to the Migration 014 design with exact repository method names, SQL read/write locations, test fixture boundaries, and trust-root ingestion race behavior.
- The two direct grant-table readers found in `sqlite_store.py` are `claim_next_outbox` and `get_active_session_permissions`; both currently use revocation-only filtering. A repository-wide scan is still required before claiming there are no other readers.
- Next: scan all modules/migrations for direct references and repository wrappers; inspect migration runner/SQLite minimum version and transaction tests; then decide if the schema can be implemented safely in staged commits. Do not create Migration 014 SQL before that gate.

 
## 2026-12-20 — Migration runner review
- Added Section 12 to the Migration 014 design after reviewing `apply_migrations`, `connect_database`, migration SQL and tests.
- Runner guarantees are per-migration atomicity, checksums and contiguous versions; it has no downgrade path and commits earlier migrations even if a later pending migration fails.
- SQLite minimum version is not declared; only Python >=3.12 and runtime JSON1/foreign-key requirements are visible. Record runner SQLite versions before selecting schema syntax.
- Next: finish repository-wide direct-table/wrapper audit and CI runtime matrix; only then finalize an additive, staged Migration 014 plan. Use `apply_migrations` itself for rollback and compatibility tests.

 
## 2026-12-20 — SQLite CI runtime reporting
- Actions #50627375798, #50627395511 and #50627401297 all completed five jobs successfully.
- Reviewed the full repository method declaration list and SQLite store tests; direct SQL in tests is fixture/negative-test setup, not production repository API.
- CI now prints Python and SQLite runtime versions on both Linux and Windows full-test jobs, so Migration 014 syntax compatibility can be evidence-based.
- Repository-wide GitHub code-search returned no usable results; do not claim all direct SQL references have been exhaustively excluded. Continue with source-by-source caller review where needed.
- Next: verify the CI runtime output and assess whether additive migration DDL can be supported by both runner versions; add exact migration tests before SQL implementation.


## 2026-12-20 — Migration 014 schema candidate
- Three previous CI runs (#50627567684, #50627588057, #50627595341) all completed five jobs successfully.
- Linux runner measured Python 3.12.16 / SQLite 3.46.1. Windows-native report step was missing in the first workflow edit; fixed in commit 4069da23b88a188b36c6257d9db0f839808415e0; Windows version is not yet confirmed.
- Migration 014 Section 13 now documents candidate additive columns, legacy rows at revision 0, new Core-created rows at revision 1, immutable policy/catalogue revision tables, lookup indexes and transaction/CAS invariants.
- Open decisions remain on proposal history, session lifecycle vocabulary, non-expiring grant allowlist and registry revision semantics. No migration SQL has been authored.
- Next: inspect new Windows CI logs, finalize these decisions and design migration/rollback/concurrency tests through apply_migrations.


## 2026-12-20 — Runtime matrix and snapshot mutation audit
- Confirmed corrected CI #50627758974: all five jobs passed. Linux test runner is Python 3.12.16 / SQLite 3.46.1; Windows-native is Python 3.12.10 / SQLite 3.49.1.
- Migration 014 Section 13.6 now records both versions. They are CI compatibility targets, not a declared minimum SQLite version.
- Reviewed action_snapshots SQL in sqlite_store.py: one repository INSERT path, remaining references are SELECTs, and no UPDATE/DELETE repository path. Section 13.8 records the finding and proposed database immutability triggers; still check test/manual maintenance compatibility before SQL.
- Recommended design decisions are recorded in Section 13.7: proposal CAS plus durable snapshots, active/closed/expired lifecycle, mandatory expiry for new grants, explicit registry revision, trust-root revision events.
- No migration SQL has been created. Next: review exact DDL and tests, including old-row preservation, immutability triggers, rollback and two-connection CAS races.


## 2026-12-20 — V0.1 compatibility and migration contract audit
- Migration 014 design Sections 14–16 now explicitly preserve V0.1 grant behavior, session table shape, historical trust-root events, and registry tamper-test behavior.
- Keep sessions table unchanged; use session_lifecycle side table plus insert trigger to preserve positional five-column inserts. Existing sessions become legacy_unknown/0; V0.2 session creation explicitly activates revision 1.
- Preserve V0.1 grant APIs/readers; add separate V0.2 grant evidence API requiring revision>=1 and explicit unexpired CoreClock expiry. Do not silently invalidate existing grants.
- Trust-root event revision remains NULL for old events; partial unique index applies only to new revisioned events. Existing event history is not backfilled with invented revisions.
- Registry writers mapped: stage_skill_manifest insert and ingest_verified_skill_artifact insert/bind update. New path requires explicit revisions and CAS; no blanket UPDATE trigger because tests intentionally tamper manifest_json to verify digest-drift rejection.
- Action snapshot insert-only repository path confirmed; tests exercise insert/read and audit rollback only. New DB-level immutability triggers still require complete CI verification.
- No Migration 014 SQL has been authored. Next: finalize exact DDL/test fixture adjustments, then implement migration and tests together, followed by new V0.2 APIs. Production V0.2 prep remains disabled.


## 2026-12-20 — Migration 014 CI verified; next implementation phase
- Migration 014 exists in both canonical database source and packaged migration resources; byte-identical.
- Complete 001–014 chain passed GitHub Actions run #50628888758, all five jobs success on Linux/Windows and package validation.
- Added lifecycle side table and one-way transition/event integrity triggers without changing V0.1 sessions table shape.
- Added legacy revision-zero fields for task steps, grants, trust roots and skill registry; old trust-root event revisions remain NULL; grant expiry remains NULL for legacy rows.
- Added action snapshot DB immutability triggers. V0.1 grant readers/writers are intentionally unchanged.
- Added migration compatibility and rollback tests. No production V0.2 repository APIs yet.
- Next: implement isolated V0.2 APIs for lifecycle, proposal CAS, grants, trust-root and registry revisions, with exact audit binding, atomic rollback and two-connection concurrency tests. Do not enable production V0.2 action preparation until live evidence loaders and final commit-time rechecks exist.
