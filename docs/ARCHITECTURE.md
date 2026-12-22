# 系统架构（提案）

## 总体结构
用户入口（语音/文字/未来手机）
→ JARVIS 核心编排器
→ 策略与权限检查
→ 技能适配层
→ 本地设备、浏览器、GitHub、外部 AI 模型和 Agent。

记忆、任务状态、配置和审计由 JARVIS 自有服务管理，不依赖某一个模型供应商。

## 逻辑组件
- Desktop Shell / HUD：桌面窗口、托盘、系统面板和交互。
- Core Orchestrator：意图解析、计划、步骤状态、重试策略和结果验证。
- Model Router：按任务、成本、延迟、隐私和可用性选择模型。
- Memory Service：结构化事实、项目资料、检索索引和生命周期管理。
- Task Service：任务队列、状态机、调度、取消、恢复。
- Policy Engine：工具权限、风险级别、审批与策略执行。
- Skill Runtime：隔离运行技能，定义统一输入/输出和超时。
- Audit Service：记录请求、审批、工具调用摘要、结果与错误。
- Voice Service：唤醒、STT、TTS、音频设备和隐私状态。
- Resource Governor：监控 CPU、RAM、GPU、磁盘，并按资源压力限制后台工作。

## 技术方向（尚未锁定）
- 桌面壳：Tauri 或成熟候选项目的桌面壳，需比较打包、后台托盘和 Windows 自动启动。
- UI：React + TypeScript 候选。
- 后端：Python 候选，需验证常驻内存、启动速度和进程管理。
- 数据：SQLite 优先；文件型知识库与索引可独立迁移。
- 本地通信：仅监听 localhost，使用随机/受保护凭据，避免无认证的本地控制端口。
- 模型：云端优先；本地模型为可选能力，不作为首版前提。

## 关键接口边界
- Model Adapter：统一 chat / structured output / tool-call 能力，不把供应商专属对象泄漏到核心。
- Skill Adapter：声明能力、权限、输入 schema、超时、幂等性和可验证结果。
- Approval API：审批绑定具体动作、参数摘要、目标资源和有效期，不能用一次泛化同意授权任意后续动作。
- Memory API：读写操作带来源、时间、可信度和用户可见性。
- Task API：任务可暂停、取消、恢复，状态持久化。
- Audit API：记录执行链和审批结果，不记录明文密钥。

## 设计约束
- 核心与技能分进程或采用等效隔离边界。
- 外部网页、文件、邮件、截图、语音内容均视为不可信输入。
- 不能仅依靠提示词保护工具；权限必须由代码层策略执行。
- 组件崩溃不得导致任务状态或审计记录静默丢失。
- 每个外部依赖都要有替代方案和移除路径。

## 待验证
1. Windows 11 下后台托盘、登录启动和休眠/唤醒行为。
2. Tauri + Python 与现有候选桌面架构的实际资源差异。
3. 本地语音唤醒的误唤醒率、延迟和隐私行为。
4. 技能隔离、超时、取消和进程回收。
5. 16 GB RAM 下与用户常用软件并行时的资源占用。


## Product and trust boundaries (aligned 2026-12-22)

See `docs/PRODUCT_STRATEGY.md` for the binding product strategy. P1–P4 are deliberately narrow:
- P1: one approved model adapter, text/session context and personality/privacy controls; no durable personal memory or skills.
- P2: bounded planner, Core validation, policy, fake skills, dry-run, verification and audit; no real mutation.
- P3: minimal owner-confirmed memory with provenance, correction, export and deletion; no indiscriminate ingestion.
- P4: narrow isolated skill runtime and one or two read-only skills; no shell, unrestricted filesystem or device control.

### Model provider and spend boundary

Cloud inference is preferred initially, but the provider is **not selected**. Compare at least two providers on quality, privacy/retention/training, cost, latency, rate limits and portability. No paid production call before explicit owner selection and an approved per-task/monthly spend cap. Credentials never enter Git, prompts, logs or ordinary database records.

### Personality and privacy

The character is configurable, warm and transparent about being AI; no claims of consciousness or emotional exclusivity. Sensors and ambient sources are off by default. Each source requires explicit purpose-bound opt-in, visible status and immediate stop. Only task-relevant context may be sent to cloud inference.

Models return suggestions and structured proposals. Core validates plans, owns storage and permissions, decides whether tools can run, and verifies results. Skills do not receive direct Core database access.
