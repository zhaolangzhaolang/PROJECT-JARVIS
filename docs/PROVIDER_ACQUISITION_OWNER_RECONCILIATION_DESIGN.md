# Provider Acquisition Owner Reconciliation Design V0.1

## Status

Design only. The durable acquisition ledger and read-only recovery projection are implemented and CI-verified. No owner reconciliation mutation API, trusted approval UI or Runtime startup gate is implemented.

## Problem

A `reserved` acquisition intent found after restart has an uncertain external outcome. The remote source request may never have been sent, may still have been in progress, or may have completed while the local process lost the response. Elapsed time, absence of a response, or a model's interpretation cannot establish success.

## Permitted V0.1 decision

The only proposed manual decision is `mark_interrupted`. It closes the local unresolved reservation as uncertain and permanently consumes its request and idempotency keys. It does not assert that transport failed, that the provider did not receive the request, or that a source was acquired.

A later acquisition must be a new attempt with a new request ID/idempotency key and freshly revalidated endpoint/evidence trust plus a separate owner approval. It must never be an automatic replay of the interrupted attempt.

No manual action may set an intent to `completed`. A future recovery-to-completed path would require a separate receipt verifier proving exact request/endpoint/evidence binding and exact artifact bytes.

## Trusted confirmation requirements

Before any mutation API is implemented, all of the following must exist:
- A trusted local owner UI with a protected origin and no model-controlled rendering/actions.
- A live enrolled owner principal with an exact public-key fingerprint, re-read inside the write transaction.
- An independent confirmation channel that cannot be triggered by provider response content, model output, browser page script or tool proposal.
- A short-lived, one-use confirmation bound to the exact request ID, immutable intent digest, expected current state `reserved`, decision `mark_interrupted`, owner fingerprint and expiry.
- A human-readable review surface showing provider/endpoint IDs and revisions, method, creation time, expected source digest/media type and the explicit uncertainty warning. It must state that this action does not prove remote failure or authorize retry.

## Proposed transaction

1. The trusted UI obtains the current unresolved projection and exact immutable intent digest from Core.
2. The owner explicitly confirms `mark_interrupted`; Core issues a one-use confirmation bound to that exact proposal.
3. Begin `BEGIN IMMEDIATE`.
4. Re-read the live owner identity and require the same active fingerprint and enrollment revision.
5. Consume the one-use confirmation atomically; reject replay, expiry, wrong owner, changed intent digest or non-reserved state.
6. Update the intent from `reserved` to `interrupted`, append the acquisition terminal event, append a separate owner-decision record and metadata-only security audit in the same transaction.
7. Commit. Any failure rolls back every mutation and leaves the intent unresolved.

A future migration should add an append-only owner reconciliation record with decision ID, request ID, exact intent digest, owner fingerprint, confirmation digest, decision, timestamp and outcome code. It must not store confirmation secrets or raw key material. Existing acquisition event rows remain append-only.

## Prohibited behavior

- No auto-retry, replay, timeout-based success/failure inference or deletion.
- No model-generated owner confirmation or model-controlled capability.
- No mark-completed action without independently verified exact response bytes.
- No transport, DNS, TLS, HTTP, provider SDK, credential, prompt or response-body persistence in the reconciliation flow.
- No mutation until trusted local UI and independent confirmation prerequisites are implemented and reviewed.

## Current gate

The project has no trusted local owner approval UI and no independent owner-confirmation channel for this operation. Therefore this document intentionally does not add migration 014 or a write API. The current read-only projection and reservation fail-closed behavior remain the only available operations.
