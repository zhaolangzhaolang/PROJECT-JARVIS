# 下一步工作

## 当前优先级：P0 — SQLite 持久化与原子事件审计
1. 实现生产级 SQLite migration runner：逐条执行 SQL、在单一事务写入 migration checksum，验证中断回滚、重复迁移和 checksum 漂移。
2. 实现 SQLite Task Repository：状态条件更新与 version 乐观锁、任务事件追加、审计事件追加；状态变更与 Task Event 必须同事务。
3. 实现真正的 Audit fail-closed：审批消费、技能调用授权等受保护动作，必须与 Audit Record 同事务提交；任一步失败整体回滚。
4. 为 Task Event sequence 和 event_id 落实数据库唯一约束与并发竞争测试；纯函数校验不能代替数据库约束。
5. [隔离恢复首版已实现] running/verifying task 转 paused、运行中 step 标记 interrupted，并在同一事务写入恢复事件与审计；外部状态核对仍待实现。
6. 实现审批持久化原子消费：状态条件更新、过期检查、并发重复消费拒绝、审批消费与 audit event 同事务提交。
7. 为审批参数摘要、目标摘要和数据范围摘要建立 Core 侧规范化计算接口，不能信任调用方传入的 digest。
8. 将纯函数校验、状态机和事件审计接入 SQLite repository 与 dry-run task service；暂不调用真实技能。
9. 加入可重复资源基线测试，记录隔离环境冷启动、峰值内存和 CPU；不要将云端 runner 数据误当作用户电脑性能。
10. 完成后再选择一个纯模拟技能，演示 Request → Plan → Validate → Approval → Dry-run → Verify → Audit 的完整链路。
11. 任何用户 Windows 主机安装、运行、启动项或系统改动都须事先说明并取得明确同意。

## 已完成的基础与当前待办\n- SQLite Migration runner / Repository 首版已实现，详见 `docs/SQLITE_REPOSITORY.md`。\n- 新增测试 CI run 50500080766 已成功，63/63 项测试全部通过。\n\n## 已完成的纯函数基础
- Request、Plan、Manifest、Invocation、Result、Approval 校验。
- Task State Machine：状态迁移、终态保护、乐观版本、取消确认和重启恢复隔离。
- TaskEvent / Audit Record：字段与关联校验、事件序号、ID 唯一检查和 fail-closed 决策。
- 当前 GitHub Actions 最新代码测试 run 50499737026：53/53 项通过。
- 上述模块尚未连接 SQLite，不代表有真实任务执行或持久化审计能力。

## P1 dry-run 原型暂不包含
- 真实高影响 Windows 自动化。
- 多 Agent 并行自主执行。
- 常驻大型本地模型。
- 自动发送邮件/消息、付款、发布或删除重要数据。
- 全息 HUD、复杂语音唤醒和手机远程控制。

## 本阶段禁止事项
- 不在用户电脑安装候选软件或运行未经审查脚本。
- 不修改系统设置、启动项、防火墙或安全策略。
- 不申请不必要的管理员权限。
- 不让第三方 Agent 绕过 JARVIS Core 直接控制电脑。
- 不把 API Key、令牌或私人资料提交到仓库。

## 交接说明
新会话开始时，先读取 README.md、docs/CURRENT_STATUS.md、docs/NEXT_STEPS.md 和当前阶段设计文档。若聊天上下文与仓库记录冲突，先指出冲突并核实；不得默默覆盖已确认决定。
\n## 新增恢复设计\n- 见 `docs/RECOVERY_AND_RECONCILIATION.md`。\n- 下阶段优先做 Core Policy 强制审计、执行器 invocation/outbox 与恢复核验；不自动重放未知副作用。\n\n## 下一项安全强化\n- 为技能执行建立持久化 invocation/outbox 记录；写入派发意图后再调用执行器，崩溃后将未确认派发标为 unknown，不自动重放。\n- 在执行器具备幂等确认与只读核验接口前，不接入真实副作用技能。\n\n## 下一阶段：执行授权与安全派发（仍然 dry-run 优先）\n1. 将 Skill Manifest 与 invocation schema 绑定，Core Policy 在 prepare/claim 两个阶段独立核验权限。\n2. 把审批票据与 invocation 精确绑定，派发前重新检查有效期、参数摘要、目标摘要和数据范围摘要。\n3. 实现短期、单次、最小权限 Capability token；技能不能直接访问 SQLite 或自行扩权。\n4. 实现执行器隔离协议与 ACK/结果/取消状态回传；网络或进程中断统一进入 unknown 并触发 reconciliation。\n5. 先做纯模拟技能端到端测试，不连接真实 Windows 自动化。\n