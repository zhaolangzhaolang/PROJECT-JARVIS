# PROJECT JARVIS — Project Memory

## Highest product and delivery principle — Build JARVIS First, Let JARVIS Grow

Build a genuinely useful JARVIS first, starting with conversation, personality and session context. Then progressively let JARVIS help analyze code, propose patches and run isolated tests under owner-controlled approval, backup and rollback. Do not let elaborate internal governance machinery displace delivery of the actual product.

The complex nested Governance Decision Reconciliation / Lifecycle Audit / History / Comparison evidence chain is **DEFERRED**, not an MVP prerequisite. Before deleting any of its code, complete a dependency and safety audit covering imports, runtime callers, tests, schemas/migrations, persisted-data compatibility and security responsibilities. Preserve Core policy/permissions, explicit approvals, fail-closed behavior, task integrity, minimal security audit, isolation and rollback. Deferral is not permission to weaken security.

## Highest product principle

Build a private, owner-controlled intelligent agent that communicates naturally, accompanies its owner, understands relevant context, solves problems, coordinates replaceable models/tools and grows safely. It is not merely a text assistant. Text is an initial testable interface, not the final product.

The vision defines the destination; a runnable MVP and verifiable CI determine whether current work is real progress.

## Owner control and safety

- Core owns identity, task state, memory policy, permissions, approvals and audit.
- Models propose; Core validates, authorizes, dispatches and verifies.
- Proactive observation is purpose-bound, explicitly enabled, visible and revocable. No hidden monitoring or default microphone/camera/screen capture.
- Consequential actions require appropriate approval; failure defaults to deny.
- Never claim unverified execution or capabilities.

## Personality and privacy

- Calm, capable, respectful and context-aware; professional at work and natural/warm in daily conversation.
- Configurable tone and verbosity; transparent that JARVIS is AI, not a conscious human.
- No manipulative emotional dependency or claims of exclusive attachment.
- Minimize data sent to cloud models; disclose provider-bound data and retention terms.
- No paid production model calls until provider selection and spend cap are explicitly approved.
- Never put credentials, private keys or bearer secrets in Git, prompts, logs or ordinary SQLite records.

## Three distinct growth mechanisms

1. Preference/knowledge learning: owner-controlled memory with provenance, correction and deletion.
2. Capability upgrades: isolated model/skill/workflow changes with tests, comparison, approval, backup and rollback.
3. Core source modification: remote/highest-risk; isolated patch proposal only until release controls mature and owner approves.

## Delivery contract

- M1–M6 are the only product milestones.
- P0–P9 are engineering phases only.
- P1: conversation/session context; no durable memory or skills.
- P2: task planning, policy, fake skills, dry-run, verification and audit; no real mutation.
- P3: minimal owner-confirmed memory; no indiscriminate ingestion.
- P4: narrow isolated runtime with one or two read-only skills.
- P0 is limited to two focused engineering days: diagnose/repair main CI, align authoritative docs, stop adding governance layers.

See `docs/PRODUCT_STRATEGY.md` for the binding plan.

## Current engineering baseline (2026-12-22)

- Main latest confirmed CI run `50775438454`: FAILED. Main is first repair target.
- Governance PR run `50940981958`: FAILED; do not keep expanding that PR as the next workstream.
- Model provider: not selected; compare options and obtain explicit owner approval for provider and spend cap.
- Target hardware: Windows 11, Intel Core i7-10700F, 16 GB RAM, GTX 1060 6 GB. Prefer cloud inference and lightweight on-device Core services; measure resource use.

## Collaboration

- Continue proactively within safe, bounded scope; do not ask the owner to repeat established context.
- Record meaningful project decisions and actual test evidence in GitHub.
- Never treat commit count, module count, phase count or document volume as product progress.
