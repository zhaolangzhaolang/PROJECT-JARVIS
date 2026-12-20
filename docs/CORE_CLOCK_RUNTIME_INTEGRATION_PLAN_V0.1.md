# CoreClock Runtime Integration Plan V0.1

**Status:** design plan only; no runtime integration or security behavior change is implemented.

## 1. Findings motivating this plan

The independent CoreClock V0.1 module has passed its five-job GitHub Actions matrix. Source inspection has found several existing time seams:

- `policy.evaluate_action` permits omitted `now` and falls back to `datetime.now(timezone.utc)` when validating an approval.
- `provenance.verify_release_signature` permits omitted `now` and falls back to the system wall clock when checking publisher trust-root validity.
- `TaskCoordinator` defaults its injected clock to SQLite Store's `utc_now`; RuntimeComposition currently constructs it without an explicit clock.
- `runtime_composition.run_inference` accepts caller-provided `now` and `received_at`, while independently reading system wall time for its audit event.
- `operational_log.build_operational_event` and `runtime.py` Approval Inbox diagnostics have display/audit timestamp fallbacks.
- `SQLiteTaskRepository.recover_interrupted_tasks` accepts optional caller time and falls back to `utc_now`.

Several security-sensitive modules accept explicit `now` values but do not read a clock themselves: Owner Auth/Identity, Credential Boundary/Resolver/Invocation, Approval Review, Inference Request Builder, Private Egress Preview, Provider Acquisition Audit, Provider Source Authenticity, and Provider Handling Evidence.

## 2. Runtime ownership

The future composition root should create exactly one CoreClock instance for each Runtime lifetime and own it privately. The same instance should be injected into every security-sensitive component and service.

No model, provider adapter, skill, plugin, CLI argument, user-supplied payload, or external callback may supply authoritative time to a security decision.

A trusted Core operation should take one clock reading at its boundary and pass that immutable reading through the whole operation. A transaction that validates owner identity, approval/review challenge, expiry, and writes the decision/audit must use one captured reading; it must not re-read wall time halfway through the transaction.

## 3. Clock API boundary

Prefer a small Core-owned interface exposing:

- `read()`: returns an immutable reading with UTC wall time, monotonic nanoseconds, and health.
- `require_healthy()`: rejects any reading after rollback/discontinuity has been latched.
- a single canonical UTC serialization helper.

Do not expose the raw wall-clock callable to consumers. Consumers receive a reading or canonical timestamp, not an arbitrary callable.

The initial CoreClock is process-local. Its health latch does not survive restart and it cannot authenticate the host clock against an administrator, kernel, hypervisor, database rollback, or malicious same-user process. This limitation must remain explicit.

## 4. Fail-closed migration order

1. **Composition root:** add CoreClock ownership to RuntimeComposition; create it before security services; prevent READY when clock initialization/health fails.
2. **Policy and publisher trust:** remove implicit system-clock fallbacks. Missing/unhealthy Core time must reject approval validation and trust-root validity checks.
3. **Owner Auth and approval:** issue/redeem challenges and validate principals/reviews using a single Core reading; future review-bound decision challenge must revalidate live owner state and atomically consume challenge, update decision, and write audit in one `BEGIN IMMEDIATE` transaction.
4. **Credential authorization:** permit issue/consume and credential invocation use the same Core reading per operation. Permit TTL is calculated by Core; adapters never supply time.
5. **Inference and egress:** Core stamps request receipt time, enforces deadline and private-egress expiry, and rejects caller-provided authoritative timestamps.
6. **Provider evidence/acquisition:** evidence freshness and acquisition authorization use Core time; no fallback to system time.
7. **Operational timestamps:** logs, inbox projections, migration metadata, and recovery records receive Core-generated timestamps. Display-only timestamps must never authorize an action.

Each phase needs focused unit tests, adversarial tests for omitted/naive/future/rollback timestamps, and the full five-job CI matrix. Do not combine all phases into one large refactor.

## 5. Compatibility and fail-closed behavior

- Legacy public helpers that accept caller-supplied `now` must not remain privileged authorization entry points.
- During migration, prefer an explicit error over silently falling back to `datetime.now`, `utc_now`, or caller input.
- If a trusted CoreClock reading is unavailable or unhealthy, approval, credential, owner-auth, egress, trust-root, and evidence-freshness decisions fail closed.
- Do not silently substitute monotonic time for UTC validity timestamps. Monotonic time is for detecting elapsed-time discontinuity within one process; persisted absolute validity intervals still require UTC wall time.
- Do not claim protection against host administrator/kernel time manipulation or durable database rollback.

## 6. Out of scope

This plan does not add trusted display, user-presence authentication, approval mutation APIs, worker processes, IPC, shell execution, network transport, provider SDKs, real model calls, or automatic fallback. It does not make the current approval decision API usable; that API remains fail-closed.
