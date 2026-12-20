# Core Action Source Provenance — Design V0.1

## Status

Design only. No production action-source resolver, task-input parser, Action Snapshot creation facade, approval creation path, schema migration, UI, worker, or execution path is added by this document.

The latest Runtime echo-review facade test correction is validated by GitHub Actions run `50620572030`: all five jobs passed (Linux isolated tests, Windows native tests, wheel/package, MSIX manifest, Windows package smoke).

## Problem

The repository has canonical input, policy evaluation, immutable Action Snapshot, safe preview, and read-only approval review components. However, source inventory found no production caller of `create_action_snapshot` or `persist_action_snapshot`; their observed creation/persistence call sites are tests.

The Runtime echo-review facade currently accepts a `CanonicalActionInput` object. That object is only structurally/digest verified. Its Python type does not prove that Core constructed it from the task, step, enabled skill manifest, session grants, or policy decision. Therefore it must not be treated as an authenticated action source or accepted from a UI, model, plugin, or CLI.

## Trust model

1. `task_steps.input_json` is a persisted proposal, not authority. Its origin may include model-generated planning output. Persistence does not make it trusted.
2. The task/step/session identity, task and step states, registered skill identity, verified manifest digest, active session grants, and policy configuration must be resolved by Core from authoritative stores.
3. Model-supplied operation names, target references, permissions, privacy classifications, risk levels, reversibility, policy decisions, manifest objects, digests, and approval state are never accepted as authoritative fields.
4. Core derives the operation from a versioned operation catalogue and validates the proposal against the exact operation schema.
5. Core evaluates policy using the resolved manifest, exact proposed parameters, live grants, Core-owned privacy/data-handling metadata, and a Runtime CoreClock timestamp.
6. Core constructs the canonical input and Action Snapshot only from that verified context. The caller receives a read-only result, not a way to choose authority-bearing fields.

## First bounded source: inert echo fixture

The existing `jarvis.test.echo` fixture is deliberately not a production skill and must not be registered or allowlisted as a real capability. It may be used only to test provenance plumbing.

A future fixture-only resolver may accept only task_id and step_id, then load the matching persisted task/step/session context in one SQLite read snapshot. It must require:

- exact fixed fixture skill ID `jarvis.test.echo` and version `0.1`;
- exact fixture operation `jarvis.test.echo` and target `dry-run://echo`, both supplied by the Core catalogue rather than the step JSON;
- a strict JSON object with exactly one `message` string field;
- duplicate JSON object keys, NaN/Infinity, invalid Unicode, unknown keys, malformed values, and oversized content rejected;
- zero resource permissions, no network, no external transfer, no external services, and `local_only` privacy;
- no trust in step-provided policy, risk, reversibility, labels, or digest fields;
- task/step/session identity and status checked against the same SQLite read snapshot;
- explicit confirmation that the fixture has no dispatch route, no external side effect, and no production skill registration.

This fixture path is for validating data provenance and safe review construction only. It is not a production operation and does not authorize creating a real approval or execution capability.

## Production resolver requirements

A production resolver cannot be generalized from the echo fixture by accepting arbitrary JSON. Before any production action can be snapshotted, Core must have:

- a trusted, versioned operation catalogue with exact parameter schemas and Core-authored review labels;
- a verified and enabled skill manifest resolved by exact skill/version from the Core registry, with manifest digest rechecked;
- a single read snapshot for task, step, request/session, manifest, and active grants, with stable row bindings;
- strict parsing of persisted step input as an untrusted proposal (duplicate-key rejection, finite JSON only, size/depth limits);
- Core-derived target normalization and data classification, with no caller downgrade;
- Core-owned policy configuration and one Runtime CoreClock reading;
- exact Policy-to-CanonicalActionInput digest parity;
- Action Snapshot creation and persistence bound to task/step/session/manifest in a transaction that revalidates relevant row versions and identities;
- mandatory metadata-only audit written atomically with the snapshot;
- fail-closed behavior for stale task/step state, changed manifest, revoked grants, unknown operation/schema, and any mismatch.

If the task or manifest changes between the read snapshot and write transaction, the prepare operation must abort and require a fresh evaluation. It must never silently reuse stale policy or grants.

## Approval boundary

The existing approval-review builder remains fixture-only and read-only. A future production review builder must reconstruct its display projection only from Core-owned safe typed preview data; hashes cannot recover raw parameters or data scope.

Approval decisions remain disabled. The legacy `decide_approval` API fails closed. Owner key authentication alone does not prove that a person saw the exact review. A replacement decision path still requires a review-digest-bound, one-time challenge and an independently trusted user-presence/display design.

## Explicit non-goals

This design does not add generic skill execution, arbitrary tool calls, real workers, IPC, shell, network, provider SDKs, model egress, credentials, UI, remote approval, approval decision mutation, capability issuance, Outbox dispatch, or execution.

## Implementation sequence

1. Implement a fixture-only, read-only Core source resolver that accepts task_id/step_id and returns a typed, immutable, explicitly untrusted-proposal-derived fixture input plus authoritative task/session identity.
2. Add adversarial tests for duplicate JSON keys, forged operation fields, mismatched task/step/session, stale statuses, invalid message content, and absence of side effects.
3. Integrate only through Runtime READY gate and CoreClock; remove external `CanonicalActionInput` injection from any future public review route.
4. Keep fixture resolution separate from production skill registry and dispatch.
5. Design the production operation catalogue and atomic prepare transaction only after the fixture provenance path is proven.
