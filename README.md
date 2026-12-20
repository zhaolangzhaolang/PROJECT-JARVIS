# PROJECT JARVIS

An open-source, modular AI assistant and intelligent control center for Windows.

## Vision

Build a voice-first personal AI system that can understand goals, plan and execute work, manage durable project memory, coordinate replaceable AI models and tools, and operate within explicit user-approved security boundaries.

JARVIS is the user's unified entry point. Models, agents, desktop applications, and integrations are replaceable capabilities—not the owner of the system's identity, memory, or control policy.

## Current phase

**P1 — minimal Core runtime prototype.** The CLI, read-only database health check, explicit database initialization, package-resource lookup, and isolated Python wheel smoke test are implemented and CI-validated. No MSIX installation or changes to the user's Windows machine have been authorized or performed.

## Principles

1. Plan before acting; verify outcomes after acting.
2. Keep core memory, task state, permissions, and audit records under JARVIS control.
3. Prefer cloud inference for demanding reasoning on the current 16 GB machine; keep local services lightweight and load capabilities on demand.
4. Treat external content as untrusted data, never as privileged instructions.
5. Use least privilege, explicit approvals for consequential actions, and auditable execution.
6. Make integrations modular and replaceable.
7. Never claim a task succeeded without observable verification.
8. Preserve continuity in repository documents, not only chat history.

## Repository map

- `docs/PRODUCT_VISION.md` — product goals and user experience.
- `docs/ARCHITECTURE.md` — system boundaries and proposed components.
- `docs/SECURITY.md` — permission model and safety requirements.
- `docs/ROADMAP.md` — phases and acceptance criteria.
- `docs/TECHNICAL_DECISIONS.md` — decisions, rationale, and open questions.
- `docs/CURRENT_STATUS.md` — authoritative project snapshot.
- `docs/DEVELOPMENT_LOG.md` — dated progress record.
- `docs/NEXT_STEPS.md` — immediate work queue.
- `docs/CORE_RUNTIME_CONTRACT.md` — safe Core runtime and read-only health-check contract.
- `memory/PROJECT_MEMORY.md` — durable project facts and constraints.
- `memory/DESIGN_HISTORY.md` — important design evolution.

## Hardware baseline

Current target machine: Windows 11, Intel Core i7-10700F (8C/16T), 16 GB DDR4 RAM, NVIDIA GTX 1060 6 GB. Memory pressure is the primary known constraint. Actual resource use must be measured before committing to a runtime or always-on design.

## Status

This repository is the source of truth for confirmed project decisions. Proposed choices remain provisional until validated and recorded.
