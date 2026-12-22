# PROJECT JARVIS — Next Steps

## Highest priority: Build JARVIS First, Let JARVIS Grow

The complex nested Governance Decision Reconciliation / Lifecycle Audit / History / Comparison evidence chain is **DEFERRED** and is not required for the MVP. Do not expand or optimize it as the next workstream.

## Priority 1: dependency and safety audit before any deletion

Create a precise inventory of the deferred module and its boundaries:
1. Map all imports and runtime call sites, including indirect/dynamic references.
2. Map tests and distinguish module-specific behavior from shared Core safety guarantees.
3. Identify schemas, migrations, persisted records, compatibility obligations and any public APIs.
4. Trace whether it implements any required permission, approval, fail-closed, task-integrity or security-relevant audit behavior.
5. Classify each component as removable, replaceable by a minimal control, or retained.
6. Record a deletion plan and focused regression tests. **Do not delete code until this audit is complete.**

Preserve Core policy/permissions, explicit approvals, fail-closed behavior, task-state integrity, minimal security audit, isolation and rollback. Deferring the complex evidence chain does not mean weakening these controls.

## Priority 2: stabilize main with bounded changes

Use the current main CI evidence to identify concrete failures. Do not treat cancelled, timed-out or partial runs as passes. Keep fixes focused and do not revive the deferred architecture merely to satisfy its current implementation shape.

## Priority 3: deliver M1 — a usable conversational JARVIS

After the bounded safety inventory and CI work, prioritize:
- provider-neutral model adapter boundary and mock-backed tests;
- real model provider comparison and explicit owner approval of provider and spend cap before any paid call;
- text conversation with coherent session context;
- configurable JARVIS personality and transparent provider/error state;
- privacy disclosure and no direct model access to Core storage or tools.

M1 acceptance remains ten coherent turns, visible provider failures, no unapproved paid calls, and Core-owned control boundaries.

## Deferred

- Complex nested governance decision/history/comparison/audit evidence chain and its replay/bundle machinery; revisit only when a concrete product consumer exists, preferably as part of future controlled self-upgrade.
- New governance Inventory/Comparison/Decision/Bundle layers.
- Broad test-runner/diagnostic abstractions unless required to diagnose a concrete main failure.
- General skill marketplace, shell or unrestricted file access.
- Voice wake word, HUD, mobile remote control and always-on sensors.
- Automatic production Core source modification.

## Definition of done

Every change states which M1–M6 it advances or which concrete main blocker/security requirement it addresses, its P-phase, focused tests, actual CI result and known limitations.
