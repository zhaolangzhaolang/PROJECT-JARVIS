# 开发日志

## 2026-12-19 — 预先持有 DELETE 句柄的 fail-closed 验证
- 新增 Windows 测试：攻击者先用 CreateFileW 打开子目录并持有 DELETE access 句柄；Core 探针随后从父目录 RootDirectory 相对打开该子目录。
- 预期观察到 STATUS_SHARING_VIOLATION，探针拒绝打开；关闭攻击者句柄后，相对打开恢复成功。
- Windows CI run 50504803524：Linux 与 Windows job 均成功；Windows 151 项测试全部通过。
- 这覆盖了“攻击者在授权执行器打开前已持有 DELETE 句柄”的一个本地 NTFS 场景；其他句柄权限组合、文件系统和过滤驱动仍需审查。

## 2026-12-19 — 基于句柄的 NTFS 卷身份与能力门禁
- 新增 `inspect_volume(handle)`：调用 GetVolumeInformationByHandleW，从已打开对象句柄读取卷名、文件系统名、32-bit volume serial、最大组件长度和文件系统 flags。
- 初版 native reader 仅接受 NTFS，且必须报告 FILE_SUPPORTS_REPARSE_POINTS；查询失败、非 NTFS、卷序列号缺失或组件长度无效均 fail closed。SMB/网络共享不在本版支持范围。
- 新增纯函数测试拒绝 ReFS 和不报告 reparse 支持的 NTFS 能力对象；Windows CI 验证临时目录确实为 NTFS，根/子目录卷序列号一致。
- Microsoft Learn 文档确认 GetVolumeInformationByHandleW 可从指定文件句柄获取文件系统/卷信息。
- Windows CI run 50504556087：Linux 与 Windows job 均成功；Windows 150 项测试全部通过。

## 2026-12-19 — NTFS Junction 与并发目录项替换验证
- 新增 `mklink /J` 原生 NTFS Junction 测试；NtCreateFile + OBJ_DONT_REPARSE 返回 STATUS_REPARSE_POINT_ENCOUNTERED，未跟随 Junction。
- 并发压力测试显示：持有根目录句柄并不能冻结根目录中的子目录项；攻击线程仍可尝试 rename/symlink swap。成功打开的子目录句柄不共享 DELETE，可阻止打开后的重命名；打开竞争期间的 STATUS_SHARING_VIOLATION、STATUS_OBJECT_NAME_NOT_FOUND、STATUS_REPARSE_POINT_ENCOUNTERED 均按 fail-closed 处理。
- 测试改为在竞争期间验证每次成功读取都只返回授权目录标记内容；未把攻击者一定成功替换作为前提，避免把不确定调度误判为安全属性。
- Windows CI run 50504408170：Linux 与 Windows job 均成功；Windows 149 项测试全部通过。
- 仍需验证 Volume Mount Point、未知 Reparse Tag、文件系统类型与预先持有 DELETE 句柄等边界。

## 2026-12-19 — 并发目录替换压力测试
- 新增 Windows 并发测试：攻击线程循环 100 次尝试将授权根下的 child 目录重命名并替换为指向根外目录的 symlink；执行线程同时进行 25 次父句柄相对目录打开、文件打开与只读读取。
- 测试断言攻击线程没有一次成功替换，所有读取均严格返回授权目录中的标记内容，而不是根外文件内容。
- Windows CI run 50504009259：Linux 与 Windows job 均成功；Windows 148 项测试全部通过。
- 该结果仅覆盖 Windows 2025 runner 的本地临时文件系统与本测试竞争模式，不代表所有文件系统、过滤驱动或恶意预持有句柄场景均已证明安全。

## 2026-12-19 — 根目录准入与句柄重命名防护验证
- 新增 Windows 原生测试：授权根路径本身为目录 symlink 时，CreateFile3 + FILE_FLAG_DISALLOW_PATH_REDIRECTS 拒绝打开。
- 新增持有根目录句柄时尝试重命名根目录、持有子目录句柄时尝试重命名子目录的测试；Windows sharing violation 阻止两种重命名。
- Windows CI run 50503879223：Linux 与 Windows 两个 job 均成功；Windows 147 项测试全部通过。
- 这证明固定 runner 上的 no-share-delete 句柄策略能阻止这些重命名测试，但尚不能替代多线程高频替换压力测试，也未覆盖 junction、mount point、未知 reparse tag 和不同文件系统。

## 2026-12-19 — 只读文件句柄原语与硬链接拒绝
- 新增 `open_file_component_no_reparse`：相对于已打开父目录句柄，使用 NtCreateFile + OBJ_DONT_REPARSE + FILE_NON_DIRECTORY_FILE，只申请 FILE_READ_DATA / FILE_READ_ATTRIBUTES / SYNCHRONIZE。
- 新增 `inspect_file_handle`：从句柄读取属性、reparse tag、file ID、volume serial、link count 和 DeletePending；拒绝目录、reparse point、delete-pending 与 link count != 1 的硬链接文件。
- 新增 `read_file_handle`：只从同一已打开句柄读取，限制最大 1 MiB，不重新按路径打开。
- Windows CI run 50503738111：Linux 与 Windows job 均成功；Windows 144 项测试全部通过，包含正常读取、大小限制、文件 symlink 拒绝和硬链接拒绝。
- 仍未验证根目录 admission、并发目录替换/重命名、文件系统过滤驱动边界，也未接入 Core Policy/Approval/Capability；不构成生产文件技能。

## 2026-12-19 — 已打开目录句柄身份查询
- 在 NtCreateFile 实验探针中新增 `inspect_directory_handle`，通过 GetFileInformationByHandleEx 查询 FileAttributeTagInfo、FileStandardInfo、FileIdInfo。
- 对句柄本身检查 reparse 属性/tag、目录类型和 DeletePending，并返回 volume serial、128-bit file ID、link count 等证据。
- Windows CI 增加根/子目录 volume 相同、file ID 不同、目录属性与 reparse tag 检查。
- 首轮 CI 暴露缺失的 FileInformationClass 常量，已补齐；Windows CI run 50503567263 成功，141 项 Windows 测试全部通过。
- 该身份查询仍未接入 Core Policy/授权根验证，不能单独证明授权 containment。

## 2026-12-19 — NtCreateFile 相对句柄原语实验
- 新增 `jarvis_core/windows_nt_relative_probe.py`：以既有父目录句柄作为 OBJECT_ATTRIBUTES.RootDirectory，ObjectName 限制为单个目录组件，Attributes 使用 OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE，CreateDisposition=FILE_OPEN，CreateOptions=FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT。
- 新增 `tests/test_windows_nt_relative_probe.py`：Windows CI 验证普通子目录相对打开，以及最终 symlink/junction 组件以 STATUS_REPARSE_POINT_ENCOUNTERED 拒绝。
- Microsoft Windows SDK 10.0.26100.0 的用户态 winternl.h 将 OBJ_DONT_REPARSE 列为 OBJ_VALID_ATTRIBUTES；Microsoft Q&A 实测 Windows 11 build 26200 + 本地 NTFS 的用户态 NtCreateFile + RootDirectory 相对路径有效。NtCreateFile 页面参数说明仍较窄，需将结果限定为已测试配置。
- 此探针不核验返回句柄身份、不读取文件、不处理根目录授权 admission、目录替换竞态或硬链接；不是完整后端，真实文件技能保持关闭。
- 修正 Windows CreateFile3 测试中一处过期的中间 symlink 错误码断言。

## Windows CI 反馈 — CreateFile3 重定向拒绝码
- Windows 2025 runner 已成功加载并调用 CreateFile3；普通文件路径测试通过，最终 symlink 和中间 symlink 均被拒绝。
- 实际 GetLastError 返回 4395（ERROR_REPARSE_POINT_ENCOUNTERED），而 Microsoft CreateFile3 页面描述的错误名称为 ERROR_PATH_REDIRECTED。测试已调整为接受文档描述码或 Windows runner 实测码，同时保留原始错误值。
- Windows CI 曾另外暴露盘符根路径解析条件和路径过滤表达式语法问题，已逐项修正；最新代码再次触发完整 Windows + Linux CI，等待结果。
- 该实验仅证明 CreateFile3 对固定测试路径中的 symlink 拒绝行为；不证明 root-relative containment、目录替换竞态或完整文件执行安全。

## 2026-12-19 — NtCreateFile 相对句柄候选审查
- 研究 Microsoft OBJECT_ATTRIBUTES 与用户态 NtCreateFile 文档，发现 OBJ_DONT_REPARSE 的文档契约存在差异：OBJECT_ATTRIBUTES 定义该标志可在解析遇到 reparse 时返回 STATUS_REPARSE_POINT_ENCOUNTERED，但用户态 NtCreateFile 页面未明确列入允许 Attributes。
- Microsoft Q&A 技术验证报告描述 Windows 11 build 26200 + 本地 NTFS 下，RootDirectory 相对打开并使用 OBJ_DONT_REPARSE 时，最终/中间 junction 均被拒绝；此为特定配置实测，不是普遍兼容承诺。
- 设计文档增加逐组件 NtCreateFile + RootDirectory + OBJ_DONT_REPARSE 候选流程，并明确根句柄初始获取、share-delete 锁定、文件系统/过滤驱动差异和祖先替换仍需实测。
- 未将该候选实现为可信后端；真实文件技能保持关闭。

## 2026-12-19 — CreateFile3 no-redirect 原语与 Windows CI
- 核对 Microsoft Learn：CreateFile3 / FILE_FLAG_DISALLOW_PATH_REDIRECTS 的最低客户端为 Windows 11 24H2；运行时必须同时检查 build（26100+）和 kernel32 导出。
- 新增 `jarvis_core/windows_native_probe.py`：只读打开本地盘符路径、禁用路径重定向；拒绝 UNC、设备命名空间、ADS 和点段；句柄可上下文关闭。
- 明确该原语不是 root-handle-relative open，不能证明目标始终位于授权根目录，也不能独自解决所有祖先目录替换竞态；能力探测固定报告 `supports_root_relative_open=False`、`complete_secure_backend=False`。
- 新增 `tests/test_windows_native_probe.py`：跨平台能力边界测试，以及 Windows 上普通文件、最终 symlink、中间 symlink 的原生集成测试。
- CI 增加 `windows-2025` job；不支持 CreateFile3 的 runner 会显式 skip，不会被算作安全测试通过。
- 真实文件技能仍关闭，等待 Windows CI 结果及 root-handle-relative 安全打开实现。

## 2026-12-19 — Windows Secure File Access 设计与接口契约
- 新增 `docs/WINDOWS_SECURE_FILE_ACCESS_DESIGN.md`：威胁模型、授权根句柄锚定、逐级相对打开、Reparse Point / TOCTOU 防护、卷与文件身份、硬链接限制、Windows CI 验收矩阵。
- 研究 Microsoft Win32 文档后明确：不能把 FILE_FLAG_OPEN_REPARSE_POINT 当成整条路径所有中间组件的保护；CreateFile3 的 FILE_FLAG_DISALLOW_PATH_REDIRECTS 需要按目标 Windows build / 文件系统实测；NtCreateFile 相对 RootDirectory 能力也需单独审查。
- 新增 `jarvis_core/secure_file_access.py`：Windows backend Protocol、硬性能力探测、根句柄身份检查、目标句柄 ancestry / volume / reparse / read-only / hard-link 证据校验。
- 新增 `tests/test_secure_file_access.py`：能力不足、非 Windows、reparse 根、网络根、大小写敏感根、越卷、越根、写入、硬链接和未知身份均 fail closed。
- 当前接口不打开真实文件；没有实现 Windows native backend，真实文件技能仍关闭。
- GitHub Actions run 50502535460：133/133 项测试通过。

## 2026-12-19 — Typed Resource Scope 与权限边界
- 新增 `jarvis_core/resource_scope.py`：workspace URI、POSIX、Windows drive、UNC、HTTP(S) 资源身份规范化。
- 文件路径拒绝相对路径、`..`、NUL、ADS、Windows 保留设备名和末尾点/空格歧义；路径 containment 按组件计算，避免相似前缀越权。
- Policy 集成资源边界：目标必须在技能声明 scope 内；Session grant 必须覆盖技能声明的完整 scope；目标身份规范化后再写入审批摘要。
- URL 只接受 HTTP(S)，拒绝 userinfo 凭据、fragment 和解码后的路径穿越；规范化 host/IDNA/默认端口；query 排序后以 SHA-256 摘要表示，原始 query 值不进入审批/审计身份。
- 新增资源和 Policy 测试；最新 GitHub Actions run 50502253974：118/118 项测试通过。
- 安全限制：当前是词法规范化，不解析 symlink/junction/reparse point、mount point 或 TOCTOU；URL 也未执行 DNS 私网地址/重定向验证。真实执行器必须在打开/连接时再次实施物理安全检查。
- CI 过程中发现并修复 Windows reserved device regex 与 URL traversal 测试期望；最终完整测试通过。

## 2026-12-19 — Core Skill Registry 与 Session Permission Store
- 新增 `database/003_core_registry.sql`：技能注册表、Manifest digest、来源声明、验证状态/生命周期状态；会话权限 grant 表与撤销字段。
- 新增 `stage_skill_manifest`：校验 Manifest 并由 Core 计算摘要，所有注册强制进入 staged/pending_review，不能自动启用。
- 新增会话权限 grant/revoke/read API；重复活动授权被数据库唯一索引拒绝，授权/撤销与 Audit 同事务提交。
- 审计失败时注册或权限变更回滚；新增相关测试。
- GitHub Actions run 50501778058：97/97 项测试通过。
- 信任边界：Manifest publisher 字段只是声明；尚无签名/来源/制品验证器，也没有启用 API。权限 Repository 是 Core 内部接口，尚无用户确认 UI；Registry 目前不能向真实执行路径提供可执行技能。

## 2026-12-19 — Core Policy Engine 与 Outbox 安全门禁
- 新增 `jarvis_core/policy.py`：确定性策略决策、规范化 JSON、SHA-256 参数/数据范围摘要、权限和隐私检查、L1/L2/L3 风险分类。
- 默认拒绝第三方技能；若 Core 显式启用，也要求 stdio 隔离并逐次审批。
- local_only 禁止网络/外传，private 禁止向外部服务发送数据；通配符权限默认拒绝。
- 审批绑定精确 skill/operation/target/parameters/data-scope；Core 重新计算风险等级和可逆性，防止审批界面或调用方将风险降级。
- Outbox claim 查询增加 task running 与 cancel_requested=0 门禁；暂停或已请求取消的任务不能领取新执行项。
- 新增策略与状态门禁测试；GitHub Actions run 50501273256：92/92 项测试通过。
- 重要边界：Policy 仍未接入 prepare/claim 权威执行路径；审批 action snapshot 与 Capability token 尚未实现，目前不允许真实技能派发。



## 2026-12-19 — Durable Invocation / Execution Outbox
- 新增 `database/002_execution_outbox.sql`：持久化 invocation、输入摘要、幂等键、deadline、执行状态和 outbox 状态。
- 新增 `prepare_invocation`：先持久化 invocation + pending outbox + audit，再允许后续领取。
- 新增 `claim_next_outbox`：只领取任务仍 running 且未请求取消的 pending 项，事务内标记 dispatching/running 并审计。
- 新增 `acknowledge_dispatch`：仅记录 executor 已接收，不将其误认为执行成功。
- 重启恢复将 dispatching/accepted/running invocation 与 claimed outbox 标记 unknown，step 标记 unknown；不会自动重新派发。
- 新增 3 项 outbox/恢复测试；GitHub Actions run 50500745395：72/72 测试通过。
- 尚未实现真实 dispatcher、Policy/approval 重验、Capability token、执行器沙箱和 reconciliation。

## 2026-12-19 — 强制审计绑定与并发验证
- Task state transition 不再允许通过参数关闭审计；每次状态变化必须在同一事务写入 Audit Record。
- Transition audit 绑定 task_id、step_id、correlation_id，action 固定为 task.transition。
- Approval consumption audit 绑定 exact approval_id、task_id、step_id，action 固定为 approval.consume。
- 新增错误绑定测试；GitHub Actions run 50500491727：69/69 测试通过。

## 2026-12-19 — Restart recovery 与并发审批测试
- 新增 `SQLiteTaskRepository.recover_interrupted_tasks`：running/verifying task 转 paused，step running/verifying 转 interrupted，TaskEvent 与强制 Audit Record 同事务提交。
- 增加审计写入失败时整批恢复回滚的测试，CI run 50500311801 成功。
- 增加两个独立 SQLite 连接同时消费同一审批的竞争测试，run 50500336529 正在执行。
- 新增 `docs/RECOVERY_AND_RECONCILIATION.md`，规定未知外部副作用必须核对，不得自动重放。

## 2026-12-19 — SQLite 持久化与事务 Repository 首版
- 新增 `jarvis_core/sqlite_store.py`：连接安全配置、逐条 migration 执行、事务内 SHA-256 checksum、重复迁移与漂移检测。
- 新增 `SQLiteTaskRepository`：状态/version 条件更新、Task Event 追加、Audit Record 同事务提交。
- 新增审批票据原子消费：条件更新 approved + 未过期，Audit 写入失败则回滚消费。
- 新增 `tests/test_sqlite_store.py` 与 `docs/SQLITE_REPOSITORY.md`。
- 首次 CI 63 项测试中 62 项通过，1 项因测试期待 SQLite IntegrityError 而实际在更早的 Core validation 层正确拒绝重复 event_id；已调整测试，最新 run 50500080766 已成功，63/63 项测试通过。
- 尚未实现重启扫描/step reconciliation、多连接并发测试、Core Policy 自动强制审计和审批摘要规范化；未在用户 Windows 设备运行。

 2026-12-19 — Task Event / Audit 校验首版
- 新增 `jarvis_core/event_log.py`：校验 TaskEvent 的 task/step 归属、下一序号、event ID 唯一性和时间戳。
- 增加 Audit Record 字段/枚举/step 归属校验，以及需要审计但未确认提交时的 fail-closed 检查。
- 新增 `tests/test_event_log.py` 与 `docs/EVENT_AUDIT_RULES.md`。
- 最新代码测试 CI run 50499737026：53 项测试全部通过（Core validation 11、SQLite 5、协议 Schema 8、Task State Machine 18、Event/Audit 11）。
- 注意：这是纯函数校验，不代表已实现 SQLite 事务、审计持久化或不可篡改日志。

## 2026-12-19 — Task State Machine 首版
- 新增 `jarvis_core/task_state.py`，实现纯函数状态迁移、终态保护、乐观版本冲突检测、取消确认和重启恢复隔离。
- 执行中取消仅记录取消意图；必须等待执行器确认停止，并核对副作用后才能最终取消。
- running/verifying 在重启后转 paused 并要求 reconciliation；不自动重放。
- 恢复中的 paused 任务在副作用核对前不能恢复执行或完成取消。
- 新增 `tests/test_task_state.py` 与 `docs/TASK_STATE_MACHINE.md`。
- CI run 50499545893：42 项测试全部通过（Core validation 11、SQLite 5、协议 8、Task State Machine 18）。
- 本模块尚未连接 SQLite，不写事件/审计，不执行技能。

## 2026-12-19 — Core Validation Engine 首版
- 新增 `jarvis_core/__init__.py` 与 `jarvis_core/validation.py`。
- 实现 Request 校验：协议结构、session 归属、隐私一致、授权 scope 子集、预算和 deadline。
- 实现 Plan 校验：Request 关联、步骤预算、step ID 唯一、依赖引用、DAG 无环、技能注册/启用/版本、Manifest schema、权限 scope 和技能 input schema。
- 实现 SkillInvocation 校验：task/step/skill/version/input 与已验证步骤绑定，Core capability 引用校验和 deadline/技能超时校验。
- 实现 SkillResult 校验：invocation 关联、时间顺序、status/error 一致和只读技能副作用拒绝。
- 实现 ApprovalTicket 校验：task/step 归属、动作对象精确匹配、approved 状态和过期检查。
- 初版 CI 在 02af0c0 上成功，24 项测试全部通过（Core 11、SQLite 5、协议 8）。

## 2026-12-19 — 全协议 Schema 与测试覆盖
- 为八类协议对象增加有效样例和未知字段拒绝测试。
- 最新 CI run 50498767221 成功，13 项测试全部通过（SQLite 5、协议 8）。

## 2026-12-19 — CI 基础设施
- 新增 GitHub Actions 自动测试 workflow，Python 3.12 + jsonschema。
- 修复时间戳严格校验和 SQL 测试辅助函数处理尾随注释的问题。
- 首轮数据库测试 5 项通过；之后扩展为全协议对象覆盖。

## 2026-12-19 — 核心架构与协议设计
- 用户确认采用自研 JARVIS 核心、接入开源项目能力的路线。
- 定义 Core 控制循环、任务状态机、技能/模型边界、安全审批、持久化审计和资源治理。
- 定义 Request、Plan、Skill Manifest、Invocation/Result、Approval Ticket、Task Event 协议。
- 定义 SQLite 单机候选存储、备份、恢复、密钥安全和记忆删除原则。

## 2026-12-19 — 项目资料库初始化
- 创建 GitHub 私有仓库 zhaolangzhaolang/PROJECT-JARVIS。
- 创建 README 与首版项目文档，记录产品定位、硬件基线和安全要求。
- 明确当前阶段不安装软件、不修改用户 Windows 设备。


## 2026-12-19 — Action Snapshot 首版
- 新增 `jarvis_core/action_snapshot.py`：定义不可变 ActionSnapshot，绑定 task/step/session、skill/version、manifest digest、operation、target、参数摘要、数据范围摘要、隐私模式、风险、可逆性、策略决策与时间。
- 快照内容使用规范化 JSON + SHA-256；提供快照完整性验证与全字段审批绑定验证。
- 新增 `tests/test_action_snapshot.py`，覆盖确定性、拒绝决策、快照篡改、审批绑定字段变更/缺失/额外字段及时间戳验证。
- 当前仅为纯函数层；尚未持久化，尚未与 Approval、Invocation、Outbox 同事务绑定；不可派发真实技能。


## 2026-12-19 — Action Snapshot SQLite 持久化与审批绑定
- 新增 `database/004_action_snapshots.sql`：持久化不可变 Action Snapshot；approvals 增加 snapshot_id 与 snapshot_digest。
- 新增 `persist_action_snapshot`：验证快照摘要与 task/step/session 归属，Snapshot 与 Audit 同事务写入。
- 新增 `create_bound_approval`：只允许从已持久化快照创建 pending approval，自动绑定 snapshot digest、目标、参数和数据范围摘要；与 Audit 同事务提交。
- 扩展 `consume_approval`：消费绑定快照的审批时核验快照记录及摘要；旧版无快照票据兼容。
- 新增 SQLite 测试覆盖成功路径、审计失败回滚、session ownership mismatch。
- 尚未把审批消费与 Invocation/Outbox 创建合并为单一事务；尚未接入实时 Registry/Session Grant 重验或 Capability Token。

## 2026-12-19 — 显式审批决策与快照重验
- 新增 `decide_approval`：记录用户批准/拒绝；过期审批转 expired；所有决策和状态更新与 Audit 同事务。
- 在审批决策与消费时重算 Snapshot JSON 的 SHA-256，并对比审批行的 task/step/skill/operation/target/参数/数据范围字段。
- 新增批准、拒绝终态、过期处理测试；当前 CI 正在验证完整 Linux/Windows 测试矩阵。

## 2026-12-20 — Immutable skill owner review

- Added database migration 008 for immutable owner-review records bound to exact verified provenance evidence.
- Added Core repository APIs to record and read one owner decision per provenance ID. Review and mandatory audit commit atomically; duplicate decisions and mismatched artifact/evidence bindings fail closed.
- Approval and rejection remain review outcomes only; Registry stays staged and no activation path is exposed.
- CI Run 50512357134: Linux 222 tests passed (15 Windows-only skips); Windows 222 tests passed.
- Follow-up: implement authenticated Core owner identity/role authorization and read-only review details projection before any user-facing review workflow.

## 2026-12-20 — Core owner identity foundation

- Added migration 009 for a single active Ed25519 owner public-key identity and one-time authentication challenges.
- Added domain-separated canonical challenge generation, strict key/signature encoding checks, public-key fingerprinting and Ed25519 signature verification.
- Added irreversible owner-key revocation and immutable, one-time challenge consumption constraints.
- Added tests for signature validation, cross-challenge replay, malformed inputs, TTL/timezone, single-active-owner, immutable key material, revocation and challenge consumption.
- CI Run 50512907437: Linux 230 tests passed (15 Windows-only skips); Windows 230 tests passed.
- This is only the cryptographic/schema foundation. Enrollment, OS-backed private-key storage, challenge repository transactions, authenticated principal/session and owner authorization integration remain to be implemented.

## 2026-12-20 — Owner authentication repository transactions

- Implemented atomic owner challenge issue and redemption methods in the SQLite repository.
- Redemption verifies canonical challenge binding, audience/domain, nonce digest, active owner status, expiry, key fingerprint and Ed25519 signature inside a transaction.
- Successful, invalid and expired attempts are consumed once and audited atomically. Replay attempts fail closed. Audit failures roll back challenge insertion/consumption.
- CI Run 50513288569: Linux 236 tests passed (15 Windows-only skips); Windows 236 tests passed.
- Next: short-lived in-memory authenticated principal and Core authorization gate; enrollment/bootstrap and OS-backed private-key storage remain outstanding.

## 2026-12-20 — Short-lived owner principal and review authorization

- Added Core owner authentication service and five-minute in-memory principal, created only after successful challenge proof.
- Added privileged owner review entry point deriving reviewer ID from the principal and matching audit actor. The current owner key is rechecked inside the review transaction so revocation invalidates existing principals immediately.
- Made raw owner review persistence private; added tests for failed authentication, principal expiry, forged audit actor and owner key revocation.
- CI Run 50513755078: Linux 241 passed (15 Windows-only skips); Windows 241 tests passed.
- Next: local-only owner enrollment/bootstrap, Windows OS-backed private-key storage and recovery/rotation.

- Additional hardening: reject and consume attempts made before challenge `issued_at`; regression test passed on both platforms in CI Run `50513875349`.

## 2026-12-20 — Owner enrollment and key-storage threat model

- Added `docs/OWNER_ENROLLMENT_AND_KEY_STORAGE_DESIGN.md` covering first-run state transitions, local-only enrollment, remote/bootstrap transport rejection, Windows Credential Manager, DPAPI constraints, vault/DB compensation, recovery and key rotation.
- Explicitly deferred implementation until a trusted desktop/local IPC boundary exists; no remote bootstrap endpoint or fake local-origin flag will be added.
- Added an in-process seal to authenticated principals to reject ordinary directly constructed objects at privileged Core entry points. This is not process isolation.
- Latest principal-seal code/test CI is pending verification.

## 2026-12-20 — Owner key-vault abstraction

- Added `jarvis_core/key_vault.py` with a Core-only storage protocol and non-production in-memory test double.
- Added tests for key round-trip, invalid input, duplicate credentials, deletion and missing credentials.
- CI Run 50514716885: Linux 245 passed (15 Windows-only skips); Windows 245 passed.
- Next: Windows Credential Manager adapter and local enrollment coordinator; no production key storage exists yet.

## 2026-12-20 — Windows Credential Manager adapter

- Implemented native Windows Credential Manager access through ctypes (`CredWriteW`, `CredReadW`, `CredDeleteW`, `CredFree`) for current-user Generic Credentials.
- Bound credential target names to validated owner public-key fingerprints; store only raw 32-byte Ed25519 private keys; no plaintext fallback.
- Added fake-API contract tests and Windows runner integration test for real credential write/read/delete.
- CI Run 50515058601: Linux and Windows jobs succeeded; 251 tests ran on each platform.
- Next: Core-only enrollment coordinator with vault read-back verification and compensating cleanup around atomic public-identity/audit registration.

## 2026-12-20 — Core-internal owner enrollment coordinator

- Added transactional first-owner public-key registration with mandatory audit and permanent refusal when any prior identity exists.
- Added coordinator for Ed25519 key generation, OS-vault storage, read-back verification, public-key derivation, explicit injected local confirmation and compensating cleanup.
- Added tests for success, audit rollback, vault errors, declined confirmation, revoked prior owner and cleanup failure.
- CI Run 50515382163: Linux and Windows jobs succeeded; 258 tests on each platform.
- No actual desktop gate, IPC, UI or startup integration exists yet; coordinator remains internal only.

## 2026-12-20 — Windows named-pipe IPC transport foundation

- Added Windows named-pipe transport using explicit current-user + LocalSystem DACL, remote-client rejection, first-instance anti-squatting, single message-mode instance, 64 KiB limit and expected client PID verification.
- Added strict JSON decoding and disconnect-on-protocol-failure behavior.
- Added Windows native pipe creation/first-instance smoke test plus cross-platform fake API tests.
- Fixed native API binding after Windows CI exposed that token APIs were bound to the wrong DLL; also corrected the test fake to enforce the same size contract as the native implementation.
- CI Run 50515989175: Linux and Windows succeeded; 267 tests on each platform (17 Windows-only skips on Linux).
- This is not a live IPC service: no trusted launcher, process-handle monitor, logon SID isolation, overlapped I/O/deadlines, dispatcher, desktop UI or enrollment integration exists.

## 2026-12-20 — Named-pipe logon-session ACL and trusted launcher design

- Tightened the named-pipe DACL from account SID to the current logon-session SID plus LocalSystem. Added native token-groups alignment/bounds validation and Windows-native SID test.
- CI Run 50516950599: Linux and Windows succeeded; 268 tests per platform (18 Windows-only skips on Linux).
- Added trusted desktop launcher design. It explicitly blocks arbitrary-path launching until signed packaging and a protected installation/update chain exist; specifies exact-path CreateProcessW, no shell, no inherited handles, retained process handle and PID-reuse-safe monitoring.
- No launcher or desktop binary is implemented yet; this is a deliberate trust prerequisite rather than a claimed completed feature.


## 2026-12-20 — Windows packaging, signing and update architecture

- Researched current Microsoft documentation for Windows packaging models, MSIX integrity, packaged desktop startup tasks, and signing choices.
- Selected MSIX packaged Win32 desktop app at full-trust/medium-integrity as the preferred first production target; kept the design per-user and standard-integrity with no Windows service or hidden startup persistence.
- Defined process layout (Core startup task + supervised Desktop child), immutable package files, mutable LocalAppData state, Credential Manager private key storage, dev/CI/release signing separation, publisher pinning, SBOM and artifact digest gates, upgrade/repair/uninstall acceptance tests.
- Explicitly no certificate purchase, no signing secret, no MSIX manifest, no installer, no desktop executable and no installation performed.


## 2026-12-20 — MSIX manifest prototype and CI gate

- Added a non-installing MSIX manifest skeleton for future Core/Desktop executables. Package identity and publisher remain explicit placeholders; Core startup is disabled by default; no optional capabilities are declared.
- Added a fail-closed structural validator and a Windows CI job that runs it and checks Windows SDK MakeAppx availability.
- Added packaging documentation clarifying that executable/assets are absent and no package is installable.
- CI run `50518777051`: Linux `test`, Windows `windows-native`, and Windows `msix-manifest` jobs all completed successfully. The manifest job also confirmed Windows SDK MakeAppx availability.
- Scope limitation: no real MSIX package build, pinned Microsoft manifest-schema validation, signing, installation, or startup registration occurred. No changes were made to the user's Windows machine.

 
## 2026-12-20 — Explicit Core database initialization

- Added `initialize_database()` and the opt-in `init --database PATH` CLI command.
- Destination creation is exclusive; existing files and symlinks are refused, and the parent directory must already exist. Migration SQL is loaded from the trusted repository inventory and applied through the existing `Migration` / `apply_migrations` path.
- On failure, cleanup checks the created file's device/inode identity before unlinking, avoiding deletion of a replacement file.
- Added regression tests for successful initialization and health verification, no-overwrite behavior, missing parent, migration failure cleanup, and explicit CLI arguments.
- CI for the initialization commits is pending. No owner enrollment, key creation, skill activation, IPC service, Desktop process, or machine installation is part of this change.


## 2026-12-20 — Side-effect-free lifecycle foundation

- Added `CoreLifecycle`, `CoreState`, `LifecycleSnapshot`, and `LifecycleError` as a pure in-memory state model.
- Required readiness checks must all pass before `ready`; failed checks move the state to `degraded`, and successful rechecks permit readiness. Invalid state transitions fail closed.
- Snapshots return a copy of check results. The module performs no I/O and starts no services.
- Added eight focused lifecycle tests. CI is pending for the lifecycle commits.


- Lifecycle implementation validation: CI run `50519660007` completed successfully across Linux isolated tests, Windows-native suite, and MSIX structural gate. The separate lifecycle test commit passed run `50519671995`.


## 2026-12-20 — Bounded operational event serializer

- Added `jarvis_core/operational_log.py` as a side-effect-free JSON event envelope builder and serializer.
- Event metadata includes timestamp, severity, event name, component and correlation ID. Details use a closed allowlist and bounded token/duration values; arbitrary free-form text, user content, paths and secret-like fields are rejected.
- Serialized envelope is capped at 2048 UTF-8 bytes. Serializer revalidates caller-supplied/mutated records.
- Added eight focused tests for serialization, field privacy, limits, timestamp/severity/correlation validation and sink absence.
- Deliberately no logging handler or file/network sink is installed. Operational telemetry remains separate from append-only security audit records.
- CI runs 50519915415 (module commit) and 50519919384 (test commit) both completed successfully across Linux isolated tests, Windows-native tests, and the MSIX structural gate.


## 2026-12-20 — Trusted Core supervisor foundation

- Added a minimal Core supervisor that runs only explicitly injected trusted readiness callables, updates the in-memory lifecycle state, and returns structured operational events.
- A check is successful only when it returns the literal boolean `True`; false-like, non-boolean and exception outcomes fail closed. The supervisor continues through remaining checks and does not serialize exception text or traceback.
- Correlation ID and check names are validated before lifecycle mutation. Explicit stop is limited to the in-memory state transition.
- Added ten tests. An early test revision exposed an incorrect event-index assertion; corrected in commit `57874c16c660396d062105d7c7e0fbadb6094c08`. CI run `50520154027` was in progress at the time of this entry.
- No skill/plugin/model execution, subprocess, network, IPC, desktop, worker or persistent log sink was enabled.


- CI review caught a method-call defect in the readiness completion check (`snapshot` was referenced rather than invoked). Fixed in `7feb838b320ce39455ee019029fd410dd125d7ff`; authoritative CI run `50520233103` was still running at this entry. Earlier supervisor runs failed and are not treated as green.


- Follow-up run `50520233103` caught one remaining assertion indexing the startup event rather than the per-check event. Corrected in `44e3cca525c9d5df4cd58d7dd03dd43778bfce7d`; new CI run `50520294269` is pending. Do not mark supervisor phase complete until all jobs pass.


## 2026-12-20 — Explicit read-only readiness adapters

- Added Core-owned database and local policy readiness adapters. Database check binds to an explicit path and reuses the read-only runtime health function; policy check validates a detached JSON snapshot with a closed schema and rejects ambiguous allow/block operation settings.
- No implicit config discovery, database initialization, file writes, network calls, remote policy, logging sink or service activation.
- Added regression tests for read-only database invariance, missing-path fail-closed behavior, explicit path binding, policy validation/snapshot isolation and side-effect absence.
- Commits: implementation `b66cfc33af6ce0ab6d0c99501d83477fc8aeaf90`; tests `4963f7ebf6d15e43ecacacad1e4a19caefd9c13b`. CI run association is not yet visible through commit-run lookup; validation remains pending.


## 2026-12-20 — Explicit diagnostics composition

- Readiness adapters were validated by CI run `50520652185` (Linux, Windows-native and MSIX structural jobs all passed).
- Added explicit bounded policy JSON file loading and a `diagnose` CLI path requiring caller-supplied database and policy paths. The CLI composes only trusted Core checks, returns structured lifecycle status and does not start services or write to the database.
- Added regression coverage for duplicate keys, oversize policy files, symlink rejection, successful ready state, degraded missing database, explicit CLI inputs and read-only database invariance.
- Current validation run for the final diagnostics tests: `50520847810` (commit `accfdde395eae0dfd76d58cb9e0067dbb2f9a58b`), pending at log update.


- CI run 50520847810 found a Windows-only failure: the explicit policy file loader followed a symlink because Windows did not expose the expected no-follow behavior through the original checks.
- Hardened the loader to reject Windows symlink/reparse-point metadata and compare file identity across open. Final code commit: 0a026a87da5e4ff8fdff45f2f13718fed961536d.
- Final validation run 50520961278: all three jobs completed successfully (Linux isolated tests, Windows-native suite, MSIX structural gate). Diagnostics CLI phase is green.


## 2026-12-20 — Versioned diagnostic report

- Reviewed existing runtime, operational event and policy contracts. There is no separate persisted configuration subsystem in the current tree, so no speculative config manager or defaults were introduced.
- Added a versioned diagnostic report envelope and integrated it into the explicit diagnose CLI. Report serialization is bounded, validates exact fields, status/check consistency, stable reason codes, event correlation, event schema, and fixed read-only/no-service-activation assertions.
- Reports are emitted to stdout only. No file sink, background worker or audit substitution was introduced.
- Tests cover report construction, version rejection, malformed/mismatched events, correlation binding, size bounds and lifecycle state consistency. CI pending for final report test commit d86fcd33451bd9adce9b373667e441c6d25d8be1.


- Final report-schema validation run 50521155991 completed successfully across Linux isolated tests, Windows-native tests and MSIX structural gate. Diagnostic report schema v1 and CLI integration are CI-green.


## 2026-12-20 — Migration resources and Python wheel foundation

- Confirmed the repository had no existing `pyproject.toml`, `setup.cfg`, `setup.py` or `MANIFEST.in`; the current workflow runs tests directly from the checkout.
- Added package copies of the nine versioned SQL migrations and switched runtime migration discovery to the `importlib.resources` Traversable API. The default runtime path no longer depends on a Git checkout root.
- Added source/package inventory parity coverage, setuptools project metadata, explicit dependency declarations, a `jarvis-core` entry point and wheel package-data configuration.
- Added a CI wheel build and a validator that compares packaged SQL bytes against the repository's canonical `database/` files. This is a wheel-content gate only; MSIX, installer and desktop runtime remain out of scope.
- Final CI validation is pending.


## 2026-12-20 — Complete package resources and installed-wheel smoke test

- The first installed-wheel test failed safely and identified missing runtime schema assets: validation.py loaded the protocol JSON schema from the repository-level schemas/ directory. The same checkout-relative pattern existed in provenance and artifact inspection.
- Copied the canonical protocol and provenance schemas into jarvis_core/schemas/, switched all three consumers to importlib.resources, and added both JSON schemas to setuptools package data.
- Extended the wheel integrity validator to compare nine SQL migrations and two JSON schemas byte-for-byte against the canonical source-tree resources.
- Added an isolated smoke test that imports the installed runtime/schema modules outside the checkout, creates a temporary database using explicit initialization, and verifies it using read-only health.
- CI run 50522019855 passed all four jobs, including the installed-wheel smoke test. Next validate the same install/run flow on Windows, then test sdist completeness.


## 2026-12-20 — Windows installed-wheel smoke test passed; sdist gate added

- CI run `50522159656` 的五个 jobs 全部完成并成功：Linux isolated tests、Windows-native tests、MSIX structural validation、Linux wheel package smoke、Windows installed-wheel smoke。
- Windows job 成功构建 wheel、安装到独立 target，并从 checkout 外以 isolated Python 执行已安装 runtime/schema imports、显式数据库初始化及只读 health 检查。
- 新增 `scripts/validate_sdist_resources.py`，检查 sdist 是否包含根 `database/` 的九个 canonical SQL migrations 和根 `schemas/` 的两个 canonical JSON schemas，并逐字节比对。
- `.github/workflows/tests.yml` 的 Linux packaging job 现在同时构建 sdist + wheel，并在 wheel gate 前验证 sdist runtime resources。新 gate 的 CI 尚待完成；不提前宣称通过。

- 随后新增 `MANIFEST.in`，明确把根 `database/`、`schemas/`、scripts、tests 和 docs 纳入 sdist。第一次 sdist gate 因 setuptools 默认未收录根目录 canonical copies 而按预期失败；这确认了真实分发缺口。加入 manifest 后 run `50522452873` 的 sdist resource validation 和 wheel smoke steps 均成功。
- 将 `jarvis_core.migrations` 与 `jarvis_core.schemas` 明确声明为 Python 子包，消除 setuptools namespace/package discovery 歧义。另新增从 sdist 临时重建 wheel、验证资源 parity、隔离安装并运行 runtime smoke 的 CI 流程；最终验证待新 run 完成。


## 2026-12-20 — Source distribution rebuild validated on Linux

- CI run `50522530683` 的五个 jobs 全部成功，包括 Windows-native tests 和 Windows installed-wheel smoke。
- Linux package job 完成 sdist 内容校验、从 sdist 解包重建 wheel、资源逐字节 parity 检查、隔离安装及 runtime/database smoke。证明源分发包本身能够重建出可运行的 wheel，而不只是包含资源文件。
- 为避免平台差异仅在 Linux 被覆盖，进一步将 Windows package job 改为同时构建 sdist + wheel，并执行相同的 sdist 重建、隔离安装和 runtime smoke。该扩展提交 `76661f9ecbe451ffdf41f25a0d49dc90e4e38cc8` 等待 CI。


## 2026-12-20 — Cross-platform sdist rebuild gate completed
- CI run `50522770914` completed with all five jobs successful: isolated Linux tests, Linux package-wheel, Windows-native tests, MSIX structural validation, and Windows package smoke.
- Both Linux and Windows packaging jobs built an sdist and wheel, rebuilt a wheel from the extracted sdist, verified all nine SQL migrations and two JSON schemas byte-for-byte, installed the rebuilt wheel into an isolated target, and exercised runtime/database smoke outside the checkout.
- The Windows-native full suite also passed. The MSIX job remains a structural manifest/MakeAppx-availability check only; no MSIX package was built, signed, or installed.
- This validates the Python sdist/wheel distribution path across both CI platforms. No software was installed or run on the user's device.


## 2026-12-20 — Non-launching Windows process-handle monitor foundation
- Added `jarvis_core/windows_process_monitor.py`, an owning wrapper around an already-created process HANDLE with an injected API seam and a thin Win32 adapter.
- The module never accepts a PID or executable path, calls OpenProcess, creates a process, starts IPC, or launches a child. Its contract requires the caller to transfer a real process handle with synchronization/query rights.
- Waits are bounded to 0–60,000 ms. Exit status is queried only after `WAIT_OBJECT_0`; `STILL_ACTIVE` after a signaled wait is rejected as inconsistent. Timeout retains ownership; exit closes the handle; explicit close is idempotent. API errors fail closed and attempt cleanup; a failed close retains ownership for retry.
- Added fake-adapter tests for invalid handles/timeouts, timeout then exit, exit-code retrieval, close idempotency, unexpected wait values, API failures, inconsistent exit status and close retry.
- Commits: implementation `3ef0d120177d726d7682981c20583a965ef3baec`; tests `ccf660216d1b4918719b09d12f2aeb13e7867733`. CI validation is pending; no native child process is launched by these tests.


## 2026-12-20 — Process-handle monitor CI passed
- CI run `50523306227` completed with all five jobs successful: Linux tests, Linux package/sdist rebuild smoke, MSIX structural gate, Windows package/sdist rebuild smoke, and Windows-native full suite.
- The new fake-adapter process-monitor tests passed as part of both platform test suites. The package jobs also rebuilt wheels from sdist, checked all nine migrations and two schemas, installed in isolated targets, and exercised runtime/database smoke outside the checkout.
- This does not yet validate a real Windows child-process lifecycle, signed package trust, or production launcher. No child process was created by the monitor tests and no user device was modified.


## 2026-12-20 — Win32 adapter binding seam and fake-kernel tests
- Added an optional injected Kernel32-like function table to `_WindowsProcessApi` for deterministic tests. Normal production construction remains Windows-only and loads the real `Kernel32.dll`.
- Added a fake-kernel test that checks ctypes function signatures and argument/result marshaling for wait, exit-code retrieval, and handle close. It does not load Win32 libraries or create a child process.
- Commits: `c07d1beed40d0217c85f77b26e8a7ea8ae6589b1`, `8361c235e9255105c36804c9895646e575335abb`. CI run `50523548481` is queued; no validation claim until it completes.


## 2026-12-20 — Win32 adapter binding CI passed; native error paths expanded
- CI run `50523548481` completed with all five jobs successful. The injected fake-Kernel32 adapter test passed in both platform suites; packaging rebuild/install smoke also remained green.
- Added tests for `WAIT_FAILED`, false returns from `GetExitCodeProcess` and `CloseHandle`, and preservation of the Win32 last-error value. Cross-platform mocking was adjusted to work when `ctypes.get_last_error` is absent on non-Windows Python.
- Follow-up commits: `9c303f934d6e534d4eb9a89d030f2f0888bbf126`, `e196e04e6232b610b051b905b548fd978d071a8b`. The new failure-path tests await CI.


## 2026-12-20 — Process wait/close concurrency and cleanup retry
- CI run `50524152038` completed with all five jobs successful. This includes Linux isolated tests, Windows-native full suite, MSIX structural validation, and Linux/Windows sdist-rebuilt isolated package smoke.
- The concurrent ownership test confirms that a close call waits until an in-flight blocking wait releases the monitor lock; the HANDLE is closed once and the final state is closed.
- Added commit `419483c06d6e9d967c0b57b71c176c07c46b24e4` with a failure-path test: wait failure plus cleanup CloseHandle failure must retain ownership, and a later explicit close retry must release the handle exactly once.
- CI run `50524275293` (run 663) is queued. No real child process is created; production launcher remains out of scope.


## 2026-12-20 — Cleanup retry CI passed; CloseHandle failure path hardened
- CI run `50524275293` completed with all five jobs successful, including Linux tests, Windows-native full suite, MSIX structural gate, and both package/sdist isolated smoke jobs.
- The wait-failure + cleanup-close-failure test passed: failed cleanup preserves HANDLE ownership and explicit close retry releases it exactly once.
- Code review found that a CloseHandle failure after a signaled wait could flow into the generic exception cleanup and trigger an immediate second CloseHandle attempt. Refactored the wait/exit-query error path separately from the final close path. Final CloseHandle failure now raises `PROCESS_HANDLE_CLOSE_FAILED`, retains ownership, and does not implicitly retry.
- Implementation commit: `a84b13f420683e323b746612e23bf4befd361fb0`; regression test commit: `8d77ab5d96d79eb79577b6d10cf87cf2de729a7d`. Latest CI validation is pending.



## 2026-12-20 — Process monitor exit-state and repeated-close regression coverage
- Added a test for exit-code query failure followed by cleanup CloseHandle failure. It asserts that process exit remains unconfirmed, HANDLE ownership remains available for explicit cleanup retry, and a second wait is rejected.
- Added a test for repeated CloseHandle failure after a signaled process exit. Code review showed that a failed explicit retry changed the state from `exited_handle_owned` to generic `failed`, obscuring the already-confirmed exit state. The close path now retains `exited_handle_owned` until a retry successfully releases the HANDLE.
- Commits: `46b25a1b78be916a5f241b20e265734f587647de` (cleanup-query test), `1a77fbe994037b8e97a1cf8444703f4e22ea876b` (repeated-close test), `67b6672d30149f82051ac5a07ee9a0873a03506e` (state preservation).
- CI run `50524990372` (run 676) is queued; no validation claim until its jobs complete. Recent earlier runs failed before exposing any job steps/logs, which is consistent with a workflow initialization/runner issue but does not prove the root cause.
- The monitor remains non-launching: no process creation, PID reopening, arbitrary executable path, IPC activation, or user-device changes.



## 2026-12-20 — Cache confirmed process exit result across explicit HANDLE cleanup
- A signaled wait can successfully obtain an exit code but fail to close the HANDLE. After the caller explicitly retries close successfully, the prior implementation exposed state `exited` but still rejected `wait()`, because no result had been cached on the close-failure path.
- Added a separate observed exit-code field. The result becomes available after HANDLE ownership is successfully released; while ownership remains retained, `wait()` is still rejected and no implicit close retry occurs.
- Added regression assertions that the post-cleanup `wait()` returns the cached exit code and does not call the underlying wait or exit-code APIs again.
- Commits: `325607ff7f61d13d462e4ce6d84d8e967f2b48f8`, `7f718ffc58d1747713695ec4ce979ad847ecc24f`. CI run lookup returned no workflow for the latest test commit yet; validation is pending.



## 2026-12-20 — Make process HANDLE ownership explicit
- Added `WindowsProcessHandleMonitor.handle_owned`, a read-only property derived from whether the monitor still retains the HANDLE. This avoids inferring ownership from `state`: the `failed` state can occur both after successful cleanup and after failed cleanup with retained ownership.
- Expanded contract tests to assert ownership across timeout, successful exit, close failure, wait/exit-query failure, explicit cleanup retry and context-manager normal exit.
- Commits: `50e8631b3409a4a065c3bec14251a1ff952a3f5f` (property), `e2376f023892fc7ff49933cada04ca52bda41518` and `657427648acc1e5c7a167752b6f3e1d26052079b` (tests).
- Latest workflow lookup for the test commits returned no run. The most recent known run, `50524990372`, had all five jobs fail before steps were exposed and logs unavailable. No code/test pass is claimed.


## 2026-12-20 — CI rerun still does not reach job steps
- Run `50525407239` for commit `657427648acc1e5c7a167752b6f3e1d26052079b` initially reported all five jobs failed with no steps. The failed-job rerun was accepted; the latest poll showed three jobs already failed without steps while two remained queued.
- No downloadable logs were available. Do not infer a code regression from this result, and do not claim validation. Continue to treat GitHub Actions initialization as an unresolved blocker.


## 2026-12-20 — Clarify constructor ownership and context cleanup failures
- Reordered monitor construction so the Win32 adapter and lock are ready before the handle field is assigned. The HANDLE transfers to the monitor only after successful construction; a platform/adapter initialization exception leaves it with the caller.
- Updated context-manager exit behavior: when the body raises and cleanup also fails, the body exception remains primary and the sanitized monitor cleanup exception is chained as its cause (with the native close failure beneath it). Retained HANDLE ownership remains retryable.
- Added tests covering adapter initialization failure, context-body exception plus failed cleanup, and failed-state ownership reporting.
- Commits: 5aeea4fab7a0fb0169724f3cc13ce92924038760, b4e7c8f7fea73e9c47b5e170e5d55abd7c571860.
- Run 50525506522 again showed all five jobs failing without steps or logs. The retry was accepted and all five jobs were queued at the latest poll; no test pass is claimed.

- Follow-up poll confirmed all five rerun jobs completed as failure with no steps. The test-job log endpoint returned 404 BlobNotFound, so the retry yielded no actionable runner/test output.


## 2026-12-20 — Close the remaining unexited cleanup transition tests
- Reviewed the monitor transition table across owned, exited_handle_owned, exited, failed and closed, independently tracking process_exited and handle_owned.
- Added explicit assertions for closing after WAIT_TIMEOUT: handle ownership is released, process_exited remains false, state becomes closed, and subsequent wait is rejected.
- Added a repeated explicit CloseHandle failure test for a process not yet known to have exited: two failures preserve failed + handle_owned + process_exited false; the third successful cleanup moves to closed and releases ownership.
- Commit: 41622949fa954b05855b636e793bc7c7a51795b0. Push and pull_request workflow lookups returned no run. No local execution or CI pass is claimed.

- Checked the workflow definition and GitHub metadata: tests.yml is active, and push to main, pull_request to main, and workflow_dispatch triggers are configured. New docs commit 0efc2baaa50dd7e9a5675f3a94e01a32e373a394 triggered run 50525948268 (run 705), but all five jobs immediately completed failure with null steps. The test-job log request again returned 404 BlobNotFound. No evidence points to a workflow YAML syntax or disabled-workflow issue; the precise runner/provisioning cause remains unknown.


## 2026-12-20 — Preserve automatic cleanup failure diagnostics
- Reviewed the wait/exit-query exception path. If its best-effort CloseHandle also failed, the monitor retained ownership but discarded the cleanup failure signal, leaving callers to discover it only by separately inspecting `handle_owned`.
- Added a stable exception note to the primary exception when cleanup fails. The primary API failure remains the causal exception; no raw native cleanup detail is exposed in the stable note. The monitor remains in failed state with ownership retained for explicit retry.
- Added regression coverage for the primary-cause relationship, stable cleanup note, retained ownership and successful explicit retry.
- Commits: `e6729b7623e2c17fd8c6eb387bbfc77231e0246a`, `86932fad75fa002af3aea11a5b1fcdcd2f00fc50`. CI run `50526133703` had three jobs fail before steps and two queued at the latest poll; validation is pending.

- Final poll of run `50526133703` showed all five jobs completed as failure, each with `steps: null` and `logs_url: null`. The result remains an Actions pre-step/provisioning failure, not a demonstrated test assertion failure.


## 2026-12-20 — Make HANDLE ownership transfer the final constructor operation
- Tightened the constructor's ownership-transfer contract. API adapter creation, lock creation and all monitor state initialization now complete before `_handle` is assigned. This avoids a partially initialized monitor claiming ownership if a late initialization operation raises.
- Added a fault-injection regression test that fails during result-field initialization and proves the instance has no `_handle` at that point and does not close the caller-owned handle.
- Commits: `6a1654091d038a82ee0c49a51a737fb2d0d2703e` (code), `11c23c05c53adeb57b8e418b396a3ae6ddc823de` (test).
- Latest CI observations: run `50526291745` all five jobs failed with null steps/log URLs; run `50526302252` had three such failures and two jobs queued at last poll. This remains infrastructure-level evidence only; tests were not shown to execute.

- Final poll of run `50526302252`: all five jobs completed/failure with null steps and null log URLs. No application-level test execution evidence is available.
