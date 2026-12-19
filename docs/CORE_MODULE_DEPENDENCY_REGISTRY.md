# Core Module Dependency Registry

## Purpose
`jarvis_core.module_registry` describes the fixed, built-in Core module graph and computes deterministic startup plans. It is distinct from the persistent Skill Registry documented in `CORE_REGISTRY_AND_SESSION_PERMISSIONS.md`.

## Trust boundary
- The catalog is constructed by trusted Core code from immutable `CoreModuleSpec` values.
- There is no public register/unregister API, dynamic import, entry-point discovery, plugin loading, or factory invocation.
- Configuration and model output may request a subset of known optional built-ins; they cannot add modules, change dependency edges, alter required flags, or provide code.
- A startup plan is metadata only. It does not initialize or activate modules.

## Module metadata
Each spec has a stable module name, a lifecycle phase, a tuple of dependencies, and a required flag. Names and metadata are validated; duplicate names/dependencies, self-dependencies, missing dependencies, phase inversions, and cycles are rejected.

Phases are ordered:
1. configuration
2. security
3. storage
4. orchestration
5. adapter
6. interface

A module may depend only on modules in its own or an earlier phase. The registry uses deterministic topological ordering, with phase and module name as stable tie-breakers.

## Startup planning
- Required modules are always included.
- Requested optional modules are included only by explicit name.
- All direct and transitive dependencies are included automatically.
- Unknown and duplicate requests are rejected.
- The plan is immutable and ordered.
- No optional model router, skill runtime, desktop shell, or voice interface is activated by building a plan.

## Initial built-in catalog
Required: configuration, policy, owner identity, database, audit, lifecycle, task engine.

Optional: model router, skill runtime, desktop shell, voice interface.

This catalog is architectural metadata, not a claim that all listed implementations are complete or ready. Future implementation must separately supply trusted Core-owned adapters, readiness checks, lifecycle behavior, resource limits, and security review.

## Non-goals
This registry is not the Skill Registry, package verifier, permission store, dependency installer, service manager, plugin API, or process launcher. Third-party skills remain staged and cannot be activated through this registry.

## Core configuration
`jarvis_core.configuration.CoreConfiguration` provides a strict, immutable schema-v1 value object for explicit database/policy paths, optional built-in module names, log level, and bounded resource-budget settings. It rejects unknown keys, unsupported versions, missing paths, non-optional/unknown module names, duplicate selections, booleans masquerading as integers, and out-of-range resource limits. Direct dataclass construction is validated too, so mutable module lists cannot bypass the parser.

The configuration is inert: resource budgets are recorded but no worker pool, memory governor, logger, model, skill, desktop, or voice service is created. `CoreRuntimeComposition.from_configuration()` binds readiness checks to the explicit paths and uses the configured optional-module selection only to produce a metadata plan. Configuration does not grant capabilities or activate modules.

## Module lifecycle manager
`jarvis_core.module_lifecycle.ModuleLifecycleManager` executes only the adapter callables explicitly supplied by trusted Core composition code for one validated dependency-closed plan. The adapter set must match the plan exactly. Startup is dependency ordered; a failed dependency blocks its dependents, while independent modules can still start. A failure produces DEGRADED state rather than granting a false all-ready result.

A failed start is retained in teardown order because the adapter may have partially acquired resources. Shutdown runs in reverse startup order. A failed stop remains FAILED and keeps the manager DEGRADED so the Core can retry cleanup; Core readiness shutdown is refused until module teardown succeeds. Module callback exceptions and non-literal-True results fail closed and are represented by stable failure codes rather than exception text.

## Health monitor
`jarvis_core.module_health.ModuleHealthMonitor` is explicit polling only. It creates no thread or timer. A caller invokes `check_once()`; only currently RUNNING modules are probed. An unhealthy module is marked FAILED, and its dependent modules are degraded, while unrelated modules remain running. The caller remains responsible for scheduling polls and initiating orderly shutdown.

## Resource governor
`jarvis_core.resource_governor.ResourceGovernor` provides thread-safe in-memory admission reservations for worker slots and declared memory budgets. A lease must be released using the original lease object. Reservations cannot exceed the configured worker or memory budget.

This is not an OS resource governor: it does not measure actual process memory, enforce CPU quotas, kill tasks, create worker threads, or prevent native allocations. The configured memory value is an accounting budget, not a promise about Windows working-set usage. No background worker is started by creating the governor.

Required-module failure is distinguished from optional degradation: a failed/blocked required module makes the module runtime FAILED; optional-only failures leave it DEGRADED. A health failure in a required module, or degradation of a required dependent, also makes the module runtime FAILED. In either case, reverse-order teardown remains available and Core shutdown stays blocked until cleanup succeeds.
