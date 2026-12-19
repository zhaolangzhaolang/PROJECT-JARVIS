# Windows Secure File Access — 威胁模型与实现契约 V0.1

状态：设计阶段；尚无可用于真实文件访问的 Windows Executor。

## 1. 安全目标

所有文件访问必须以 Core 已批准的资源身份和授权根目录为起点。执行器不得重新解释模型提供的任意绝对路径，也不得在授权检查后再通过普通路径 API 重新打开目标。

首版只考虑只读打开。写入、创建、重命名、删除、ACL 修改、ADS、设备路径、卷设备、网络共享写入均不在首版能力范围。

## 2. 威胁模型

必须防御：
- 中间目录或最终文件被替换为 Symbolic Link、Junction 或其他 Reparse Point。
- 检查与打开之间的 TOCTOU 竞态。
- 目录重命名、替换、挂载点或卷边界变化。
- 大小写敏感目录与 Windows 默认大小写比较不一致。
- UNC / SMB 路径的远端服务器身份或连接状态不确定。
- 最终路径解析、文件 ID 或卷身份读取失败。
- 后端实现不支持所需的安全打开语义。

默认策略：
- 遇到任何无法识别的 Reparse Tag、文件系统、设备路径、卷切换或身份不确定，拒绝。
- 首版不访问 UNC/SMB、映射网络盘、Volume Mount Point、符号链接目标。
- 不提升管理员权限，不启用备份/恢复特权。
- 不把路径字符串 containment 当作物理安全证明。

## 3. CreateFile3 实测路径与能力边界

Microsoft 当前文档明确将 CreateFile3 的最低客户端列为 Windows 11 24H2；`FILE_FLAG_DISALLOW_PATH_REDIRECTS` 可使路径解析在遇到 reparse point / symbolic link 重定向时失败，文档列出的错误为 `ERROR_PATH_REDIRECTED`。当前 Windows 2025 CI 的实测错误码为 4395（`ERROR_REPARSE_POINT_ENCOUNTERED`），当前 Windows runner 实际返回 4395；测试断言该观察值，并保留原始 Win32 error 供审计。不能把“Windows 11”笼统视为支持，必须检查实际 build 与 kernel32 导出。Windows 11 24H2 对应 build 26100 起，但仍要动态检测 API 导出。

仓库新增 `jarvis_core/windows_native_probe.py`，仅作为实验性 Win32 原语：动态探测 CreateFile3、只接受本地盘符路径、只读打开、禁用路径重定向；不接受 UNC、设备命名空间、ADS 或点段。该模块不暴露给技能，也不声称是完整安全后端。

Windows CI 新增 `windows-2025` job，验证普通文件打开以及最终/中间 symlink 被拒绝。测试在受支持 runner 上运行；不支持的 runner 会显式 skip，不能计作安全测试通过。

**关键边界：** CreateFile3 接受完整路径，并非 root-handle-relative API。即使它拒绝路径解析期间的 reparse redirect，也不能单独证明目标始终位于某个已打开授权根目录下，也不能解决路径解析后祖先目录被移动的所有竞态。因此当前 primitive 的 `supports_root_relative_open=False`、`complete_secure_backend=False`；Core 能力门禁必须继续拒绝启用真实文件技能。

## 4. 为什么不能只用普通路径 API

FILE_FLAG_OPEN_REPARSE_POINT 会改变最终打开组件的 reparse 处理行为，但不能被当作对整条路径所有中间组件的自动保护。逐级打开、检查和保持句柄引用必须构成一个整体。

Microsoft 文档：
- CreateFile / FILE_FLAG_OPEN_REPARSE_POINT 与符号链接行为：https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
- Reparse Point Operations：https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-point-operations
- CreateFile3 的 FILE_FLAG_DISALLOW_PATH_REDIRECTS：https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-createfile3_extended_parameters
- NtCreateFile 的 RootDirectory 相对目录句柄语义与 FILE_OPEN_REPARSE_POINT：https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile

重要实现选择：
- 优先验证受支持 Windows 版本上的 CreateFile3 + FILE_FLAG_DISALLOW_PATH_REDIRECTS 能否满足首版要求，并在启动时做 API/文件系统能力探测。
- 不能假定该 API 在所有 Windows 11 设备/文件系统上均可用。
- 如果需要逐级相对句柄打开，必须单独审查 native API、结构体布局、错误码和稳定性；不能把未充分验证的 Nt API 直接包装成“安全”。
- FILE_FLAG_OPEN_REPARSE_POINT 仅作为最终组件检查的一个机制，不能单独构成整条路径的安全保证。
- 不允许静默降级到普通 CreateFile / pathlib / open()。

## 5. 句柄相对打开候选：NtCreateFile + OBJ_DONT_REPARSE

当前需要进一步验证的候选方案，是每次只打开一个相对路径组件：

1. 先用 CreateFile3 + FILE_FLAG_DISALLOW_PATH_REDIRECTS 打开本地授权根目录，保留句柄；不共享 DELETE，阻止根目录对象本身在持有句柄期间被重命名/删除。注意：根句柄并不会冻结根目录中的子目录项；攻击者仍可能在子组件打开前尝试重命名/替换目录项。
2. 对每个子目录，调用 NtCreateFile，ObjectAttributes.RootDirectory 指向上一级已验证目录句柄，ObjectName 仅包含单个组件，Attributes 使用 OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE。
3. 子目录句柄打开后立即检查 FileAttributeTagInfo、FileIdInfo、FileStandardInfo；拒绝 Reparse Point、非目录、跨卷、硬链接/身份异常；句柄保持打开且不共享 DELETE。
4. 最终文件同样相对父目录句柄打开，OBJ_DONT_REPARSE；检查最终句柄属性和身份后才允许读取。
5. 任何 NTSTATUS、信息类、句柄访问权或文件系统语义不确定时 fail closed。

重要文档差异：
- Microsoft 的 OBJECT_ATTRIBUTES 文档定义 OBJ_DONT_REPARSE (0x1000)：路径解析遇到任何 reparse point 时失败，并返回 STATUS_REPARSE_POINT_ENCOUNTERED。
- Microsoft Windows SDK 10.0.26100.0 的用户态 `winternl.h` 将 `OBJ_DONT_REPARSE` 列在 `OBJ_VALID_ATTRIBUTES` 中；但用户态 NtCreateFile 页面仍只在参数说明中列出 0 或 `OBJ_CASE_INSENSITIVE`，文档描述并未完全对齐。Microsoft Q&A 的技术答复/实测报告确认该组合在 Windows 11 build 26200 + 本地 NTFS 的用户态 `NtCreateFile` 中有效，包括 `RootDirectory` 相对路径及最终/中间 junction；这是特定配置兼容证据，不是跨版本/文件系统保证。
- 
- FILE_OPEN_REPARSE_POINT 与 OBJ_DONT_REPARSE 不同：前者是打开最终 reparse 对象本身，不是“遇到任何 reparse 就拒绝”的替代品。

仓库新增 `jarvis_core/windows_nt_relative_probe.py`，实现实验性目录/文件组件相对打开：以父目录句柄作为 RootDirectory，逐组件调用 NtCreateFile + OBJ_DONT_REPARSE。已打开句柄通过 GetFileInformationByHandleEx 查询 FileAttributeTagInfo、FileStandardInfo、FileIdInfo；文件句柄额外拒绝 link count 不为 1 的硬链接文件。文件打开只授予读取权限，`read_file_handle` 只从同一已验证句柄读取，单次最大 1 MiB。Windows CI run 50504408170 已验证多级目录相对打开、授权根目录 symlink 拒绝、最终/中间目录 symlink 拒绝、文件 symlink 拒绝、NTFS Junction 拒绝、硬链接拒绝、volume serial/file ID/reparse 属性检查、最大 1 MiB 受限读取，以及持有根/子目录句柄时对应对象重命名被阻止。并发测试中攻击线程持续尝试重命名/替换子目录；执行线程对 sharing violation、name not found、reparse rejection 均 fail closed，所有成功读取只返回授权目录标记内容。该测试只覆盖固定 Windows 2025 runner 与本地临时文件系统，不等于通用 TOCTOU 证明；仍未覆盖 Volume Mount Point/自定义 reparse tag 全矩阵、文件系统类型约束，也未接入 Policy/审批/Capability 或生产级取消/审计，不能用于真实技能。必须在 Windows CI 中按 build/filesystem 记录结果，并继续审查 RootDirectory 的访问权、句柄共享模式、祖先重命名竞态、最终文件硬链接、文件系统过滤驱动行为。真实文件技能继续关闭。

## 6. 目标打开流程

### A. 建立授权根目录句柄
1. Core 将已规范化的 workspace root 解析为本地受支持文件系统路径。
2. 后端以只读、共享策略受限、禁止重解析跳转的方式打开根目录。
3. 读取根目录的 volume identity、file ID、属性、最终路径和 reparse 状态。
4. 根目录必须是普通目录，不是 reparse point；拒绝网络共享和卷挂载点。
5. 保存打开的根目录句柄，并以该句柄而不是路径字符串作为后续锚点。

### B. 打开相对目标
1. 输入必须是相对根目录的分段列表；拒绝空段、'.'、'..'、分隔符注入、冒号、ADS、设备命名空间和绝对路径。
2. 后端必须提供经过验证的 root-handle-relative 安全打开原语。
3. 每一级目录打开后都在句柄上读取属性和 reparse tag；任何 reparse point 都拒绝。
4. 每一级句柄保持存活直到下一层打开完成，避免重新按绝对路径解析。子目录句柄同样不共享 DELETE，可阻止该子目录在成功打开后被重命名；打开竞争期间若遇到 sharing violation、name not found 或 reparse rejection，必须 fail closed，不能回退到路径 API。
5. 最终文件只以只读权限打开，禁止执行、写入、删除和截断。
6. 最终句柄上读取 volume ID、file ID、文件类型、reparse tag 和最终路径；确认与授权根一致且位于授权范围。
7. 将文件内容从已验证句柄读取；不得关闭句柄后重新按路径打开。

### C. 提交读取结果
- 记录规范化资源身份、根目录 file identity、目标 file identity、字节数、摘要、后端版本和验证结果。
- 不记录文件内容、敏感完整路径或个人信息，除非用户明确要求且数据策略允许。
- 读取期间发生身份变化、I/O 错误或句柄失效时，结果标记 unknown/failed；不得换路径重试。
- 关闭所有句柄；句柄清理失败也要记录安全事件。

## 7. 后端接口契约（待实现）

后端必须暴露等价能力，而不是要求 Core 自己拼接 Win32 调用：

- probe_capabilities()：报告 Windows build、API 能力、文件系统类型、是否支持路径重解析阻断、是否支持 root-relative 安全打开。
- open_root(root_ref, access="read")：返回不跟随 reparse point 的根句柄和稳定身份。
- open_beneath(root_handle, components, access="read")：原子/句柄相对地打开目标；中间组件和最终组件均不得发生 reparse 跳转。
- inspect_handle(handle)：从句柄获取 volume ID、file ID、类型、属性、reparse tag、最终路径。
- read_handle(handle, limit, deadline)：只读并受字节数/时间预算限制。
- close_handle(handle)：幂等关闭。

能力探测不满足全部硬性要求时，后端必须拒绝启动真实文件技能。能力字段不能由技能 Manifest 自我声明；必须由 Core 对本机已审查的后端实现探测。

## 8. 物理身份与路径规则

- 以 (volume_id, file_id) 作为已打开对象的身份，不以最终路径字符串作为唯一身份。
- 根目录句柄必须在整个访问期间保持打开。
- 首版拒绝 volume ID 与根目录不同的对象。
- 最终路径只作附加诊断/一致性校验，不代替句柄身份。
- 文件系统不支持稳定 file ID、API 返回不完整或身份查询失败时 fail closed。
- Windows 大小写敏感目录暂不支持；探测到目录启用大小写敏感语义时拒绝，避免当前词法 canonicalizer 的 casefold 与物理语义不一致。
- 硬链接不是 reparse point，单靠 reparse 检查无法证明文件没有目录外的其他名称。首版还必须通过句柄身份与授权边界设计明确决定是否拒绝硬链接；在验证方案完成前，不开放敏感文件读取。
- UNC、SMB、映射盘、设备命名空间、Volume Mount Point 暂不支持。

## 9. TOCTOU 验收矩阵

真实 Windows CI 必须在隔离临时目录中验证：
1. 普通子目录文件可读取。
2. 最终文件为 symlink 时拒绝。
3. 中间目录为 symlink 时拒绝。
4. Junction 指向授权根外时拒绝。
5. 任意未知 reparse tag 时拒绝。
6. 打开过程中并发替换中间目录时，不得访问根外对象。
7. 根目录被重命名/替换后，已有根句柄不会被误认为新路径对象。
8. volume mount point / 跨卷对象拒绝。
9. 大小写敏感目录拒绝。
10. 硬链接场景符合最终明确的策略；未决前默认拒绝。
11. 后端能力探测失败、API 缺失或文件系统不支持时拒绝。
12. 读取超限、超时、取消时正确关闭句柄且不继续读取。
13. 所有拒绝路径都不泄露文件内容或敏感路径。

这些测试必须运行在 Windows runner；Linux CI 的模拟测试不能替代 Windows 内核行为验证。

## 10. 交付门槛

此文档不是实现完成证明。真实只读文件技能上线前必须具备：
- 经审查的 Windows 后端实现及依赖锁定。
- Windows CI 上述测试通过。
- 代码签名/制品哈希和固定信任根。
- Core Policy / Registry / Session Grant / Approval / Capability 的完整集成。
- 只读、字节限制、超时、取消、审计和恢复闭环。
- 用户明确启用并授权具体目录。

在这些门槛全部满足前，真实文件访问维持关闭。
