# JARVIS Dispatcher Design V0.1

## 1. Purpose and non-goals

The Dispatcher is the only component allowed to hand a validated, authorized single-step invocation to a Skill Worker. It is not an agent, planner, policy engine, or general-purpose shell. It must never accept free-form model instructions as executable commands.

V0.1 is a design contract only. No production Dispatcher or real Skill Worker is implemented by this document.

## 2. Trust boundaries

- Core owns task state, policy, approval, capability issuance, outbox, and audit.
- Dispatcher is a narrow transport coordinator. It cannot grant permissions or alter the approved action.
- Skill Worker receives one immutable invocation envelope and one short-lived capability for that exact action.
- Worker has no SQLite connection, no Core signing key, no general user credential store access, and no ability to mint capabilities.
- Model output, skill output, browser content, and worker stderr/stdout are untrusted data.
- The OS sandbox is a separate enforcement boundary; a capability token alone is not an OS sandbox.

## 3. Required dispatch gate

Before a worker process is started, Core must atomically verify:

1. Outbox is pending and Invocation is prepared.
2. Task is running and cancel_requested is false.
3. Step is ready and its skill/version/idempotency identity matches the Invocation.
4. Capability token hash matches exactly one issued capability for that Invocation.
5. Capability has not expired, been revoked, or been consumed.
6. Consumed approval remains bound to the same Snapshot.
7. Snapshot JSON digest and every capability binding field still match.
8. Invocation input digest equals Snapshot parameters digest.
9. Skill registry entry remains verified + enabled and its Manifest digest/version still match the approved Snapshot.
10. Session permission grants remain active and still cover the Manifest's full declared scope.
11. Audit storage is available and the dispatch claim audit can commit.

Any failure is fail-closed. No process is spawned.

The atomic claim operation must consume the one-time capability, mark Outbox claimed, Invocation dispatching, and Step running, and append the claim audit in one transaction. It returns only the minimum immutable invocation envelope required by the worker.

## 4. Process and transport model

- Start with one worker at a time; no parallel autonomous agents.
- Prefer a pinned executable and stdio JSON protocol; do not invoke a shell or concatenate user-controlled command strings.
- Worker executable, version, package digest, and launch policy come from a verified Registry record, not from the model.
- Pass one bounded request over stdin; accept one bounded response over stdout. Stderr is diagnostic and must be size-limited/redacted.
- Enforce a wall-clock deadline, bounded output size, bounded memory/CPU where supported, and explicit cancellation.
- The worker must not inherit unnecessary environment variables, handles, credentials, or writable directories.
- Network and filesystem access are denied by default at the OS boundary. A skill receives only the specific handles/resources needed for its action.
- No worker can access the Core database or modify task/approval/capability records.

## 5. Capability lifecycle

The approved execution bundle creates the Invocation, Outbox, Capability hash, and audit records in one SQLite transaction. The bearer token is returned once to the in-memory Core caller.

The next operation must be an atomic claim-and-redeem gate:
- hash the in-memory bearer token;
- revalidate Capability, Approval, Snapshot, Invocation, Registry and Session Grants;
- consume the Capability exactly once;
- claim Outbox and transition Invocation/Step;
- write audit and commit.

The raw token is never persisted or logged. If the process crashes before the atomic claim, the raw token is lost and the pending item is not dispatched. Recovery must not reconstruct or replay it. The item is quarantined for explicit reconciliation and, if necessary, a fresh approval. If the process crashes after claim or worker launch, execution outcome is unknown and must never be automatically replayed.

## 6. Acknowledgement and result protocol

- A worker launch is not success.
- A transport ACK means only that the worker accepted the request.
- A result must include invocation ID, skill/version, request digest, status, bounded output, evidence references, side-effect declaration, and timestamps.
- Core verifies response schema, invocation binding, deadline, evidence, and declared side effects before committing a step result.
- A malformed, missing, late, duplicate, or mismatched result is rejected or marked unknown; it is never treated as success.
- A worker that reports success without required evidence cannot complete the task.

## 7. Failure and recovery rules

| Failure point | Required state | Automatic retry |
| --- | --- | --- |
| Before atomic claim commit | pending / prepared, capability may be lost | No; reconcile/re-authorize |
| Claim committed, worker not confirmed | unknown after restart | No |
| Worker accepted, no verified result | unknown | No |
| Timeout or forced termination | unknown unless proven no side effect | No |
| Verified read-only result | verifying, then completed/failed | Only Core state transition |
| Audit unavailable | do not claim or launch | No |

Cancellation prevents new claims immediately. A running worker must acknowledge cancellation or be terminated; the final state remains unknown until possible side effects are reconciled.

## 8. Implementation sequence

1. Add claim-and-redeem as one SQLite transaction; prohibit the legacy uncredentialed claim path from production use.
2. Add Registry and Session Grant revalidation to that gate.
3. Add an in-process fake worker with no OS access; exercise only deterministic dry-run operations.
4. Add strict stdio framing, schema validation, size/time limits, and cancellation.
5. Add a subprocess sandbox prototype and verify its actual Windows enforcement.
6. Add result verification and crash/restart reconciliation tests.
7. Only after all above pass, consider one narrowly scoped read-only Windows Skill.

## 9. Explicitly out of scope

- General shell, PowerShell, arbitrary Python execution, unrestricted browser automation.
- Mouse/keyboard control or arbitrary filesystem writes.
- Email/message sending, payments, purchases, publishing, or deletion.
- Third-party skills without provenance verification and review.
- Multi-agent parallel execution.
- Treating the experimental Windows native file probes as a production sandbox.
## Current repository implementation status

`SQLiteTaskRepository.claim_next_outbox` now supports a capability-gated production path. When given the one-time bearer token, it verifies the consumed approval and immutable Snapshot binding, then consumes the capability, claims the outbox, transitions the invocation and step, and writes audit records in one transaction. A missing token is rejected by default. The uncredentialed compatibility path is explicitly gated by `allow_legacy_test_only=True` and is intended only for existing repository tests; production code must never use it.

Still missing from this gate: live revalidation of Registry verification/enabled status and Manifest digest, and active Session Permission grants. Until those checks are integrated and tested, no real worker may be launched.

## Live dispatch revalidation (implemented, CI green)

The capability-gated claim now requires an explicit `outbox_id`; it never chooses an arbitrary pending item for a supplied bearer token. Production calls without a capability fail before querying the outbox. Within the same `BEGIN IMMEDIATE` transaction, Core rechecks that the exact skill/version is still `verified` and `enabled`, recomputes the canonical Manifest digest and compares it with the immutable Action Snapshot, then loads current active Session Permission grants and verifies that each declared Manifest scope is fully covered and the action target is inside that scope. Any failure rolls back without consuming the Capability or changing the Outbox/Invocation/Step.

CI run `50507995014` passed on both platforms: Linux 180 tests passed (15 Windows-only tests skipped); Windows 180 tests passed.

Important limitation: the repository still has no trusted provenance-verification and activation workflow for moving a staged skill into `verified + enabled`. Do not manually flip registry flags in production or connect a real Worker until that trust workflow exists and is audited.


## Core Dispatcher V0.2 implementation

Added `jarvis_core/dispatcher.py` and a Core-owned factory in `CoreRuntimeComposition`. The dispatcher can be created only after the TaskCoordinator and must share the exact same SQLite repository instance. It accepts only a `CoordinatedTaskClaim` whose scheduler lease object identity is still active in that coordinator; copying or fabricating a lookalike lease is rejected.

The dispatcher checks that invocation task/step IDs equal the coordinator claim, then calls `consume_approval_and_prepare_invocation` with the claim's running task version. The repository checks that version inside the same transaction that validates the approved snapshot and step, consumes approval, creates Invocation + Outbox, issues the one-time Capability hash, and writes audits. The bearer token exists only in the dispatch call's memory.

It then calls `claim_next_outbox` for that exact Outbox ID. That existing transaction revalidates Capability, Approval, Snapshot, verified/enabled Registry Manifest digest, and current Session Permission grants; consumes the Capability; marks Outbox claimed, Invocation dispatching, Step running; and writes audit. A failure between prepare and claim loses the in-memory bearer token and leaves a non-replayable pending item for explicit reconciliation. No token reconstruction or automatic retry is permitted.

A successful call returns a recursively immutable `DispatchEnvelope` containing only outbox ID, invocation ID, claim token, and the exact invocation request. It does not launch a process, open a pipe, call a skill, or start a background worker. Worker transport and result verification remain future stages. The Core scheduler reservation remains active until the trusted process owner confirms stop; a dispatch claim is not proof of completion.

Dispatcher claim tokens are generated inside Core with cryptographically secure randomness; callers cannot choose them. Coordinator claims are registered by exact object identity, not merely by task ID or a copyable lease token. A rewrapped claim with a changed running version is rejected before approval consumption. The returned envelope is recursively immutable.

The dispatcher constructor also requires object identity with the repository already bound to its TaskCoordinator. A second repository wrapper—even if it happens to point at the same SQLite connection—is rejected so the claim and authorization gates cannot silently diverge across repository instances.
