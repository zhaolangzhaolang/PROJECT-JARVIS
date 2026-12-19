# JARVIS Core Runtime Contract (Prototype)

最后更新：2026-12-20  
状态：首版 CLI 已实现；不是可安装程序或完整桌面应用。

## 1. 目标与非目标

第一个运行时只证明 Core 能以可预测、可诊断的方式启动，并且不会在健康检查期间改变用户数据或打开执行通道。

首版只提供：
- `--version`：输出构建/源码版本信息并退出。
- `health --database PATH`：对显式指定的既有数据库做只读健康检查并退出。
- `init --database PATH`：仅在用户显式调用时创建新数据库并应用仓库可信迁移。
- 明确的数据库路径参数（例如 `--database PATH`），不隐式猜测、创建或迁移数据库。

首版不提供任务创建、模型调用、技能执行、审批 UI、网络 API、named-pipe 服务、桌面进程、登录启动或后台常驻。

## 2. 运行与配置

- 使用当前仓库已采用的 Python 3.12 标准库能力；测试入口沿用 `python -m unittest discover -s tests -v`。
- 在没有显式数据库路径时，`--health` 必须报告配置缺失并以非零状态退出，不得创建默认目录或空数据库。
- 路径必须由调用者显式提供；不接受来自模型、技能或远程请求的路径作为配置。
- 数据库初始化是单独的显式命令；目标必须不存在，父目录必须预先存在。当前 CLI 不自动选择 LocalAppData 路径，也不创建父目录。
- 生产数据目录最终采用 per-user LocalAppData 下的专用 JARVIS 目录；具体路径解析应在 Windows 专项设计与测试后实现，不在此契约中猜测用户名或目录。
- 配置、日志和数据库均不得包含私钥、Credential Manager secret 或完整敏感正文。

## 3. 只读健康检查

健康检查只允许：
1. 验证传入路径指向一个已存在的普通文件。
2. 以 SQLite URI 的只读模式打开数据库（禁止自动创建）。
3. 执行只读查询，确认 SQLite 可读、`schema_migrations` 存在且迁移版本连续、checksum 与仓库迁移文件匹配。
4. 关闭连接并输出结构化状态（stdout）；错误原因输出到 stderr。

健康检查禁止：
- 创建父目录、数据库文件、锁文件或日志文件。
- 执行 migration、写入时间戳、更新数据库 pragma 或修复数据。
- 打开网络连接、named pipe、子进程或模型适配器。
- 读取 Credential Manager、生成/注册 owner key 或启动 enrollment。
- 以“数据库不存在”作为创建新数据库的理由。

只读打开应使用 SQLite URI 的 `mode=ro`，并验证实际连接没有写事务；不得调用现有 `connect_database(path)` 作为健康检查入口，因为该函数面向 Core 写连接并设置连接 pragma。

## 4. 显式数据库初始化（首版已实现）

初始化不属于健康检查。未来显式初始化命令必须：
- 在目标路径不存在时才创建；若文件已存在则默认拒绝覆盖。
- 由调用者显式提供目标路径；父目录必须已经存在。
- 使用排他文件创建（目标已存在时拒绝，包括符号链接），不覆盖任何现有文件。
- 对 migration 版本、名称和 checksum 执行现有严格校验。
- 复用现有 `Migration` / `apply_migrations` 执行可信迁移；失败时尽力删除本次创建的数据库文件，且只删除文件身份仍匹配的目标。
- 不创建 owner identity，不进行 enrollment，不写入私钥，不启用技能或执行器。
- Linux/Windows CI 覆盖成功初始化、健康检查、拒绝覆盖、父目录缺失、迁移失败清理和 CLI 显式参数。

## 5. 退出码与可观测性

建议稳定退出码：
- `0`：请求成功。
- `2`：命令行参数或配置错误。
- `3`：数据库不存在、不可读或 schema 健康检查失败。
- `4`：内部错误。

输出必须避免秘密与私人正文。健康状态应区分配置错误、数据库不可读、迁移缺失/漂移和内部错误；不输出 SQL 参数、密钥或文件内容。

## 6. 测试验收

- `--version` 不访问文件系统、不打开数据库、不导入 Windows-only API。
- 缺少数据库路径时健康检查失败，且目标目录/文件仍不存在。
- 不存在的数据库路径健康检查失败，且不会创建文件。
- 有效数据库以只读方式打开并报告 schema 健康；检查前后数据库字节、mtime 和 migration 行数保持不变。
- 只读连接遇到损坏数据库、缺失 migration、版本跳跃或 checksum 漂移时失败关闭。
- 命令行解析不接受未知参数；错误退出码稳定。
- Linux 与 Windows CI 都运行跨平台契约测试；Windows-only native tests 继续单独执行。

## 7. 与现有安全组件的边界

现有 SQLite repository、owner authentication/enrollment、Credential Manager、named-pipe transport 和 Windows file probes 是独立基础组件。它们尚未组成完整应用服务。

在 trusted launcher、受保护安装路径、进程句柄监督、IPC 请求分派和桌面本地确认门禁完成前：
- 不把 owner enrollment coordinator 暴露给 CLI、IPC 或外部模块。
- 不启动 named-pipe server，不把 transport primitive 当成认证会话。
- 不允许 CLI 调用 skill dispatch 或 outbox claim。
- 不启用 MSIX startup task；不创建伪造 exe，不安装或修改用户 Windows 环境。

## 8. 实施顺序

1. 添加纯函数版本信息与 CLI 参数解析测试。
2. 实现只读 SQLite health probe，并用临时数据库测试无副作用。
3. 将迁移文件清单与 checksum 校验抽成可复用只读逻辑，避免健康检查和迁移执行器出现两套规则。
4. 再评估显式数据库初始化命令。
5. 通过完整 Linux/Windows CI 后，才进入 Core 服务生命周期与桌面 IPC 集成。

## 9. Core lifecycle state model (implemented, not wired to services)

`jarvis_core.lifecycle.CoreLifecycle` is a side-effect-free in-memory state model. It models `stopped → starting → ready/degraded → stopping → stopped` plus terminal `failed` and controlled restart from failed. Readiness requires every named required check to pass. Snapshots copy check state so callers cannot mutate internal state. This module starts no threads, listeners, workers, IPC, or desktop processes. It is a contract primitive, not yet the application service supervisor.

## 10. Operational event serialization (implemented, sink intentionally absent)

`jarvis_core.operational_log` provides a pure JSON event-envelope builder and serializer. The envelope contains timestamp, severity, event name, component, correlation ID and a bounded details map. Detail keys are allowlisted; free-form message/body/prompt/content/path fields and secret-like keys are rejected. Identifiers and durations have strict character/size/range bounds, timestamps must be timezone-aware, and the serialized UTF-8 envelope is capped at 2048 bytes.

This is diagnostic/operational telemetry only. It does not create logging handlers, files, network sinks, or background workers. It does not claim tamper resistance. Security audit records remain a separate append-only repository concern handled by `event_log.py` and SQLite transactions; operational logs must never be treated as an audit substitute. Callers must not pass user prompts, document contents, raw paths, SQL parameters, exception text, or credentials.


## 11. Core supervisor (implemented, trusted checks only)

`jarvis_core.supervisor.CoreSupervisor` composes a fixed mapping of explicitly injected, trusted in-process readiness checks with `CoreLifecycle`. It validates check names and correlation metadata before changing lifecycle state, runs each check once, treats any non-`True` result or exception as a failed check, and continues collecting the remaining check outcomes. Exception text and tracebacks are never copied into operational events. All required checks must pass before the state becomes `ready`; otherwise it remains `degraded`. Explicit `stop()` performs only the in-memory lifecycle transition.

The supervisor does not discover or execute plugins, skills, models, subprocesses, network calls, IPC, desktop processes, or background workers. Check callables are trusted code supplied by the Core composition root; never accept them from models, skills, plugins, or remote input. Returned event records are data only and have no configured sink. This is orchestration groundwork, not yet the production startup/shutdown manager.


## 12. Readiness adapters (implemented; explicit inputs and read-only)

`jarvis_core.readiness` provides Core-owned adapters for two narrow readiness domains. `database_readiness_check(path)` binds to one caller-supplied path and delegates only to the runtime's read-only `check_database`; it never selects a default path, initializes a database, or writes to it. Missing or unhealthy databases return `False`.

`policy_readiness_check(policy)` validates a detached JSON snapshot against a closed set of supported local Core policy settings. Unknown fields, invalid types, malformed/duplicate operation identifiers, allow/block conflicts, and non-JSON values are rejected. The adapter does not read configuration from disk, fetch remote policy, or execute policy actions. It only confirms the integrity of the explicitly supplied snapshot.

These adapters are intended to be supplied by trusted Core composition code to `CoreSupervisor`; do not expose arbitrary callback injection to plugins, skills, models, or remote callers. No diagnostic command or automatic startup wiring is added in this phase.


## 13. Explicit diagnostic command (implemented; CI pending)

The `diagnose` CLI command requires both `--database PATH` and `--policy PATH`. It reads the explicitly selected SQLite database through the existing read-only health adapter and loads a bounded (maximum 64 KiB), UTF-8 JSON policy file through a no-follow, regular-file-only reader. Duplicate JSON keys, non-finite values, unsupported policy fields and invalid policy settings fail closed.

The command composes only the Core-owned database and policy readiness adapters with `CoreSupervisor`. It emits a JSON lifecycle snapshot and sanitized operational events, returns exit code 0 for ready, 4 for degraded, and 3 for invalid/unavailable diagnostic inputs. It reports `read_only: true` and `services_started: false`. It does not initialize or mutate the database, write logs, start services, or activate skills, plugins, models, IPC, desktop processes or workers. This is an explicit diagnostic operation, not the Core service startup path.


## 14. Versioned diagnostic report (implemented; CI pending)

The diagnostic CLI now emits schema version 1 through `jarvis_core.diagnostic_report`. The report has an exact field set: schema version, UTC generation timestamp, correlation ID, readiness status, boolean check map, stable reason code, bounded operational events, and fixed `read_only=true` / `services_started=false` assertions.

The serializer revalidates exact fields, schema version, timestamp, correlation binding between report and events, status/check consistency, event envelopes and the 16 KiB total size cap. It rejects free-form failure text, unknown fields, unsupported versions, inconsistent readiness claims and any claim that services were started. Reports remain stdout-only; no persistent diagnostic file or logging sink is created.


## 15. Packaged migration resources (implemented; wheel gate pending)

Trusted SQL migrations are now duplicated into `jarvis_core/migrations/` as package resources. Runtime discovery uses `importlib.resources.files("jarvis_core")`, not a repository-root path, so the lookup contract works from a normal installed wheel as well as a source checkout. The existing top-level `database/` directory remains the canonical source-tree copy for repository tooling and tests; a parity test requires the package copy to match every source migration byte-for-byte.

The initial setuptools `pyproject.toml` declares the runtime dependencies, console entry point, and `jarvis_core/migrations/*.sql` package data. CI builds a wheel and runs `scripts/validate_wheel_resources.py` to confirm that all nine packaged migrations are present and byte-identical to the source-tree migrations. This validates wheel contents, not MSIX installation or a production desktop application.

The runtime migration reader uses the Traversable resource API (`iterdir`, `joinpath`, `read_text`) and does not assume that package resources are ordinary filesystem paths. Database health remains read-only; initialization remains explicit and continues to use only the trusted packaged SQL resources by default.


## 15. Packaged runtime resources (wheel smoke test validated)

The installed Python distribution must carry every runtime resource that code loads. Runtime SQL migration lookup now uses importlib.resources and the wheel includes all nine migrations under jarvis_core/migrations/. Protocol and provenance JSON schemas are also package resources under jarvis_core/schemas/; the validation, provenance and artifact-inspection modules no longer resolve schemas relative to a source-checkout root.

The canonical source-tree copies remain in database/ and schemas/. CI compares the packaged SQL and JSON resources byte-for-byte with those canonical copies. A separate smoke test installs the wheel into an isolated target directory, runs Python with isolated mode from a temporary working directory outside the checkout, imports the runtime and schema consumers, explicitly initializes a temporary SQLite database, and verifies it with the read-only health check.

CI run 50522019855 passed Linux tests, Windows-native tests, the MSIX structural gate, wheel construction, package-resource parity, isolated wheel installation and the installed-runtime smoke test. This is validation of a pure-Python wheel, not an MSIX installer or production desktop application.


## 16. Source distribution runtime resources (validation gate added)

The Linux packaging CI job now builds both the wheel and source distribution. Before validating the wheel, `scripts/validate_sdist_resources.py` opens the generated sdist and requires all nine canonical SQL migration files from the repository's `database/` directory and both canonical JSON schemas from `schemas/` to be present and byte-identical. This catches source-archive omissions that a wheel built directly from the checkout would not reveal.

The sdist gate has been added after the Linux and Windows installed-wheel smoke tests passed in CI run 50522159656. The new sdist gate itself is pending its first CI result. A successful resource check does not yet prove that a wheel rebuilt from the sdist is equivalent; that is the next packaging validation step. No MSIX package is built or installed by this contract.

The follow-on CI step now extracts the validated sdist into a temporary directory, rebuilds a wheel from that extracted source tree, re-runs the canonical SQL/JSON wheel parity check against the rebuilt artifact, installs it into an isolated target, and executes the installed-wheel runtime smoke test. This closes the gap between “sdist contains files” and “sdist can actually reproduce a working runtime wheel.” The new end-to-end step is awaiting CI validation.


## 17. Cross-platform source-distribution rebuild gate

The Linux package CI run 50522530683 completed the full source-distribution path successfully: validate canonical SQL/JSON resources in the sdist, extract it into a temporary directory, rebuild a wheel from that extracted tree, compare all packaged runtime resources byte-for-byte with canonical source files, install the rebuilt wheel into an isolated target, and run the installed runtime/database smoke test. The same run's Windows-native tests and direct Windows installed-wheel smoke also passed.

The Windows package job has now been extended to perform the sdist build and the same rebuild/install smoke, not merely build and install a wheel directly from the checkout. This is an additional cross-platform gate; its first CI result is pending. Passing Linux does not imply Windows sdist rebuild has passed. No MSIX executable/package is created or installed by these checks.
