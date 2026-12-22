# Engineering Roadmap

This document defines **engineering phases P0–P9 only**. They are not product milestones. The only product milestones are M1–M6 in [PRODUCT_STRATEGY.md](PRODUCT_STRATEGY.md).

## Highest-priority direction — Build JARVIS First, Let JARVIS Grow

Build a useful JARVIS first, beginning with M1 conversation, personality and session context. Then progressively let JARVIS assist with code analysis, patch proposals and isolated testing under owner-controlled release gates.

The complex nested governance decision-reconciliation/lifecycle-audit/history/comparison evidence chain is **DEFERRED**. It is not a prerequisite for M1 or the active MVP. Do not add features to it or spend the next product cycle optimizing its nested evidence format. Before deleting any code, complete a dependency and safety audit covering imports, runtime callers, tests, schemas/migrations, stored-data compatibility and which permission/approval/audit controls it currently supplies. Keep or replace essential security behavior; do not remove Core policy, approvals, fail-closed checks or minimal audit.

## P0 — bounded stabilization (maximum two focused engineering days)

Only three deliverables:
1. Make main CI diagnosable and identify/fix the next concrete failure.
2. Align authoritative project/status documents.
3. Stop adding governance evidence layers; make only necessary fixes to unblock main.

Current baseline (2026-12-22): main's latest confirmed CI run **50775438454 is FAILED**. Packaging and MSIX jobs passed; the main test job failed; Windows-native was cancelled. Main is the first repair target. Do not continue spending the next cycle on the governance PR branch. P0 is time-boxed; unresolved failures become bounded, evidence-backed repair items, not an excuse for more architecture work.

## P1 — conversational foundation

One real model adapter after explicit provider and spend approval; text interaction; session context; configurable personality; privacy disclosure and honest failure handling.

Not included: durable personal memory, skills, background observation, voice wake word or desktop control.

Acceptance: ten coherent turns; provider failure is visible; no unapproved paid calls; model cannot access Core storage or tools directly.

## P2 — task planning and dry-run

Bounded request/plan model, Core validation, policy evaluation, fake skills, dry-run, result verification and audit/replay.

Not included: general skill marketplace, personal-memory system or real device mutation.

Acceptance: one reproducible request-to-plan-to-policy-to-dry-run-to-verified-result-to-audit flow.

## P3 — minimal owner-controlled memory

Only confirmed preferences, durable project facts and owner-confirmed goals. Include provenance, correction, inspection, export and deletion. Do not ingest all conversations/files automatically.

Acceptance: a new session retrieves a confirmed fact with provenance; correction and deletion work as specified.

## P4 — narrow skill runtime

Minimal versioned skill contract, isolation, scope enforcement, timeout, cancellation, bounded I/O and result verification. Start with one or two read-only skills.

Not included: shell, unrestricted filesystem, mouse/keyboard, automatic skill installation or multi-agent execution.

Acceptance: one real read-only task completes with verified output; unauthorized scope is rejected.

## P5 — voice interaction

Voice input/output, interruption, mute and explicit microphone privacy controls. No always-on microphone by default.

## P6 — bounded proactive assistance

Owner-configured reminders and scheduled read-only checks. No hidden monitoring; discovered issues do not authorize modifications.

## P7 — desktop and visual interaction

Minimal desktop surface first; permissioned visual/screen understanding later. UI cannot bypass Core.

## P8 — capability evolution

Quarantined model/skill/workflow upgrades, source/version validation, isolated tests, before/after comparison, owner approval, backup and rollback.

## P9 — Core self-improvement research

Remote/highest-risk track. Initially generate isolated patch proposals only. No automatic production Core modification or publication.

## Delivery rule

Each phase requires reproducible tests, known limitations, resource measurements where relevant, security review and a rollback path. Do not use phase labels or module counts as evidence of product completion.
