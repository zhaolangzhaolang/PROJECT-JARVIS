# PROJECT JARVIS — Product Strategy and Delivery Contract

Version: 1.0 | Adopted direction | 2026-12-22

## Highest-priority direction — Build JARVIS First, Let JARVIS Grow

This is the project's highest-priority product and delivery principle and overrides lower-level sequencing when they conflict:

**Build a genuinely usable JARVIS first; then progressively let JARVIS help analyze, develop, test and safely upgrade itself.** Do not spend the early product cycles perfecting elaborate internal governance/evidence machinery while the owner still has no useful JARVIS to talk to. The first visible product is a capable conversational JARVIS (M1), followed by real task capability and controlled growth—not another governance framework.

The immediate sequence is: (1) preserve the minimum security foundation; (2) complete a dependency and safety-boundary audit of the deferred complex governance module; (3) remove it from the active MVP/product path and defer it; (4) stabilize main CI with focused, evidence-based changes; (5) prioritize M1 conversation, personality and session context; (6) later let JARVIS propose code changes and run isolated tests, with owner approval, backup and rollback before release.

**Deferred capability:** the complex nested Governance Decision Reconciliation / Lifecycle Audit / History / Comparison evidence chain, including its multi-layer payload bundles, repeated full-history embedding, comparison/audit/decision/history nesting and associated replay machinery, is not an MVP or P0–P4 deliverable. It is deferred for possible redesign as a future capability-evolution/self-upgrade feature. Do not expand, optimize, or keep repairing it merely to preserve its current architecture.

**Safety is not deferred:** Core-owned permissions and policy enforcement, explicit approvals for consequential actions, fail-closed behavior, task state integrity, minimal security-relevant audit, secret handling, isolation boundaries, independent tests, and backup/rollback remain required. The complex evidence module must not be deleted until its imports, callers, tests, schema/migrations, persisted-data compatibility and security responsibilities have been mapped. Remove only what is proven unnecessary; retain or replace every essential safety control with a smaller, testable implementation.

## Product north star

Build a private, owner-controlled intelligent agent that communicates naturally, accompanies its owner over time, understands relevant context, solves real problems, coordinates replaceable models and tools, and grows safely. Text is an initial interaction surface, not the product boundary. The long-term product includes voice, visual interaction, bounded proactive assistance, tool orchestration and controlled capability evolution.

The vision defines the destination. A runnable MVP and verifiable CI determine whether today's work has actually advanced toward it.

## Non-negotiable principles

1. Core owns identity, task state, memory policy, permissions, approvals and audit. Models propose; Core validates and decides.
2. Every infrastructure component must support a named user-facing flow or concrete reliability/security requirement.
3. No ambient access, covert monitoring or implied consent. Proactive observation is explicitly configured, visible, purpose-bound and revocable.
4. Never claim a tool ran, a task completed, a memory persisted or an upgrade succeeded without observable evidence.
5. Minimize collected data; disclose what leaves the device; make retention controllable; keep secrets out of source control, prompts and logs.
6. Preference learning, capability upgrades and Core source changes are separate risk classes with separate gates.
7. No new governance Inventory/Comparison/Decision/Bundle layer without a concrete consumer and approved need.

## Personality and privacy

JARVIS should be calm, capable, respectful and context-aware: professional at work, natural and warm in daily conversation, with configurable tone and verbosity. It must be transparent that it is AI. It must not claim consciousness, human feelings, exclusive attachment or guaranteed availability; it must not manipulate dependency or discourage human relationships/professional help. Companionship means reliable, respectful interaction—not pretending to be human.

Microphone, camera, screen, location and ambient monitoring are off by default. Each source requires explicit, purpose-bound opt-in, visible active status and immediate stop. Send only task-relevant context to a model provider. Disclose provider-bound data categories and retention terms. Never send credentials, private keys or unrelated personal data to models. Retention, memory, export and deletion controls must be visible. Store provider credentials in an OS-appropriate secret store when implemented, never in Git, ordinary SQLite rows, prompts or logs.

## Model provider and cost decision

**Provider status: NOT SELECTED.** Cloud inference is preferred for the target 16 GB Windows machine, but no vendor is authorized by this document.

Before the first paid production call, compare at least two viable providers on conversation/planning quality, retention/training and regional privacy terms, input/output and modality pricing, rate limits, latency, uptime, API stability, portability and exit cost.

The owner must explicitly select one provider and approve a per-task budget policy, monthly hard cap, warning thresholds and cap behavior. At the cap, stop paid calls and explain; never silently switch to a more expensive provider. Until approved, use mocks, fixtures or explicitly approved free/test environments. Do not assume willingness to pay.

## Engineering phases and capability boundaries

P0–P9 are engineering phases only. They are not product milestones.

### P0 — bounded stabilization (maximum two focused engineering days)
Only three deliverables: (1) make main CI diagnosable and identify/fix the next concrete failure; (2) align authoritative product/status documents; (3) stop adding governance evidence layers and make only necessary fixes to unblock main. P0 is not a broad refactor or architecture redesign.

As of 2026-12-22, latest confirmed main CI run **50775438454 is FAILED**. Main is the first repair target. Do not spend the next cycle extending the governance PR branch. If the failure cannot be fixed within the timebox, record exact failing test, stack, evidence and bounded repair; do not silently extend P0.

### P1 — conversational foundation (supports M1)
In scope: one real model adapter after provider/spend approval; text interaction; session-scoped context; coherent turn handling; configurable personality; privacy disclosure; honest provider errors.
Out of scope: durable personal memory, vector knowledge base, skill execution, background observation, voice wake word, desktop control.
Acceptance: ten coherent turns; provider failures are visible; no unapproved paid calls; model cannot access Core storage or tools directly.

### P2 — task planning and dry-run (foundation for M3)
In scope: bounded request/plan model, Core validation, policy evaluation, approval simulation, deterministic fake skills, dry-run, result verification and audit/replay.
Out of scope: general skill marketplace/runtime, durable personal memory beyond task records, real file/shell/browser-account/device mutation.
Acceptance: one reproducible request→plan→policy→dry-run→verified result→audit flow; invalid/unauthorized actions fail closed.

### P3 — minimal owner-controlled memory (supports M2)
In scope: only owner-confirmed preferences, durable project facts and goals; provenance/source distinction; timestamps; correction; owner review before inferred facts become durable; inspect/export/delete.
Out of scope: indiscriminate transcript retention, automatic ingestion of all files/emails/screens, complex graph memory, autonomous memory agents or unbounded vector indexing.
Acceptance: new session retrieves a confirmed fact with provenance; correction takes effect; deletion follows documented scope; inference is not presented as owner-confirmed fact.

### P4 — narrow skill runtime (supports M3)
In scope: minimal versioned skill contract, Core-mediated invocation, isolation, scope enforcement, timeout/cancellation, bounded I/O, result verification; initially one or two read-only skills chosen for a real task.
Out of scope: arbitrary shell, unrestricted filesystem, mouse/keyboard control, autonomous third-party agents, broad marketplace or automatic installation.
Acceptance: one real read-only task completes with verified output; out-of-scope access is rejected; skill crash cannot corrupt Core state.

### P5 — voice interaction
Voice input/output, interruption, mute/privacy controls and resource measurement. No always-on microphone by default.

### P6 — bounded proactive assistance
Owner-configured reminders and scheduled read-only checks. No hidden monitoring; findings do not authorize modifications.

### P7 — desktop and visual interaction
Minimal desktop surface first; permissioned visual/screen understanding later. UI never bypasses Core.

### P8 — capability evolution
Quarantined model/skill/workflow upgrades, source/version validation, isolated tests, before/after comparison, owner approval, backup and rollback.

### P9 — Core self-improvement research
Highest-risk remote track. Initially generate isolated patch proposals only. No automatic production Core modification or publication.

## The only product milestones: M1–M6

Do not invent additional product milestone numbering.

- **M1 — JARVIS can converse:** ten coherent turns, configurable personality, transparent provider status and privacy boundary.
- **M2 — JARVIS remembers its owner:** owner-confirmed preferences/projects/goals retrieved, corrected, inspected and deleted with provenance.
- **M3 — JARVIS completes a real task:** plan, policy, approved read-only skill or dry-run, verified result and replayable audit.
- **M4 — JARVIS proactively helps within bounds:** owner-configured reminders/read-only checks, visible controls and no unauthorized writes.
- **M5 — JARVIS provides natural multimodal companionship:** usable voice and selected visual interaction with explicit sensor controls.
- **M6 — JARVIS grows safely:** one capability upgrade isolated, compared, approved, released and successfully rolled back in a test.

A milestone is complete only with reproducible acceptance evidence. Phase labels, module counts, commit counts and mock UI are not completion evidence.

## Three distinct growth mechanisms

1. **Preference/knowledge learning:** owner-controlled memory with provenance, correction and deletion; earliest growth capability.
2. **Capability upgrades:** model, skill or workflow versions changed through quarantine, tests, comparison, approval, backup and rollback.
3. **Core source modification:** highest-risk remote research; isolated patch proposal only until release controls mature and owner approves.

No mechanism inherits another's permissions.

## CI and per-change discipline

Main is the first repair target. Do not keep adding work to the governance PR while main is red. Cancelled, timed-out or partial runs are not passes. Reduce duplicate fixture construction and repeated verification before removing assertions. A shard beyond 45 minutes is abnormal: inspect last START/END, stack dumps and resource evidence; do not wait indefinitely or blindly rerun.

Every change must state which M1–M6 it advances or which concrete blocker it removes, which P-phase allows it, the smallest implementation, privacy/permission impact, reproducible tests, actual CI result and known limitations. If there is no clear answer, defer it.
