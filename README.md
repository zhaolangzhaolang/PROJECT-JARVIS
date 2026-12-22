# PROJECT JARVIS

An open-source, modular AI assistant and intelligent control center for Windows.

## Vision

A private, owner-controlled intelligent agent that can communicate naturally, accompany its owner, understand context, solve problems, coordinate replaceable models and tools, and grow safely. Text is the initial interaction surface, not the final product. See [Product Strategy](docs/PRODUCT_STRATEGY.md).

## Highest-priority direction

**Build JARVIS First, Let JARVIS Grow.** Make a useful conversational JARVIS before expanding complex internal governance machinery. The nested governance decision/history/comparison/audit evidence chain is deferred. Do not delete its code before mapping dependencies, tests, schemas/migrations, persisted-data compatibility and essential security responsibilities. Core permissions, approvals, fail-closed policy and minimal audit remain mandatory.

## Current phase

**P0 — bounded stabilization.** Main CI is currently **FAILED** (run 50775438454). Complete a bounded dependency/safety inventory of the deferred module, stabilize main with focused fixes, and prioritize M1 conversational JARVIS. Do not add governance evidence layers. P0 is time-boxed to two focused engineering days. See [Current Status](docs/CURRENT_STATUS.md) and [Next Steps](docs/NEXT_STEPS.md).

## Principles

1. The owner controls identity, memory, task state, permissions and audit; models only propose.
2. Text is an initial surface, not the final product.
3. Personality is configurable and transparent; privacy and sensor access are opt-in.
4. Plan before acting; verify outcomes after acting.
5. Prefer cloud inference on the target 16 GB machine, but no paid provider is used before explicit provider and spend-cap approval.
6. Keep integrations modular, replaceable and least-privilege.
7. Never claim success without observable verification.
8. M1–M6 are the only product milestones; P0–P9 are engineering phases.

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
