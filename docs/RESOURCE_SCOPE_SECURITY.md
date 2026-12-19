# 资源身份规范化与权限边界 V0.1

## 目标
把技能声明的资源范围、当前会话授权范围和具体操作目标转换为可比较的规范身份。Core 不再使用字符串相等或字符串前缀作为文件路径授权判断。

## 当前实现
模块：`jarvis_core/resource_scope.py`

### 文件系统身份
支持：
- `workspace:/...` 虚拟工作区身份
- POSIX 绝对路径
- Windows 盘符绝对路径
- Windows UNC 路径

规范化规则：
- 统一路径分隔符。
- Windows 路径按大小写不敏感方式规范化。
- workspace URI 规范化为小写。
- 拒绝相对路径、NUL、`..`、Windows ADS（冒号流）、保留设备名、末尾点/空格歧义。
- 目录 containment 按路径组件计算，不使用字符串前缀。
- 不允许 POSIX、drive、UNC、workspace 资源类型混合匹配。

### URL 身份
- 只允许绝对 HTTP/HTTPS URL。
- 拒绝 URL userinfo 凭据与 fragment。
- host 转小写并做 IDNA 处理。
- 移除默认端口。
- 规范化路径点段，拒绝解码后的 `..`。
- 查询参数排序后只保留 SHA-256 摘要，不把原始 query 值写入审批身份/审计；不同 query 仍产生不同资源身份。
- URL 权限当前采用精确规范化身份匹配，不把一个 URL 前缀当成其下所有 URL 的授权。

### Policy 集成
- 目标必须落在技能 Manifest 声明的资源 scope 内。
- 当前 Session grant 必须覆盖技能声明的完整 scope；不能仅因为某个单次 target 落在较窄 grant 内就放行一个声明范围更大的技能。
- 未知资源类型按精确字符串比较。
- 无法规范化、越界或身份不匹配均 fail closed。
- Core 将规范化 target 写入 action snapshot 和 approval digest，避免同一资源因大小写/分隔符差异出现不同审批身份。

## 关键限制：词法规范化不等于物理文件安全
本模块不访问文件系统，也不解析：
- 符号链接 / junction / reparse point
- mount point
- 文件是否存在
- 竞态替换（TOCTOU）
- 实际卷的大小写敏感配置

因此真实 Windows Executor 将来必须在打开文件前重新验证物理路径：以已授权根目录句柄为锚点，逐级拒绝或安全处理 reparse point，尽量使用 handle-relative/no-follow 打开语义；不能先检查字符串路径再用普通路径 API 打开。若无法可靠验证，必须拒绝执行。

同理 URL canonicalization 不会验证 DNS 解析结果、私网/环回地址、DNS rebinding、HTTP 重定向或代理行为。真实网络技能必须在连接层执行目的地址策略，并逐跳重新验证重定向。

## 下一步
1. Windows 物理路径与 reparse-point 安全执行设计。
2. 将 Registry / Session Store 作为 Policy 唯一可信输入。
3. 固定 action snapshot 并把审批消费与 invocation/outbox 同事务绑定。
4. 再实现一次性 Capability Token。
5. 只在纯模拟执行器中完成端到端闭环后，才评估只读文件技能。
