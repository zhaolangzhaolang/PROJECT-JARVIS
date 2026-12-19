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
