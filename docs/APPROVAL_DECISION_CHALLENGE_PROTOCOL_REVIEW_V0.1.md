# Approval Decision Challenge Protocol Review V0.1

## Status

Design review only, based on:
- `docs/APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md`
- `docs/APPROVAL_AUTHENTICATOR_THREAT_MODEL_V0.1.md`
- the fixture-only source-bound Approval Review V0.1 implementation (Actions run `50622988599`, five jobs successful).

No migration, challenge API, authenticator integration, UI, IPC, approval mutation, capability, Outbox, or execution path is added.

## Executive conclusion

The existing design has the right core invariants: exact review binding, separate challenge domain, one-time use, live owner revalidation, and atomic decision + audit. It is not ready for implementation because the trusted-display/user-presence mechanism is unresolved, and the current review envelope is fixture-only and transient.

Keep the public approval decision boundary fail-closed. Do not implement a challenge migration or decision API until the review payload can be independently displayed and verified by a selected authenticator, and the production review data model is defined.

## 1. Trust claims must remain separate

A future flow must distinguish three claims:

1. **Core review integrity:** Core reconstructed the exact review from authoritative task/step/session/approval/snapshot state.
2. **Owner-key authorization:** the currently enrolled owner key signed the exact challenge for one decision.
3. **Informed user presence:** the owner saw the decision-critical content on an independently trusted display and deliberately selected that decision.

A Core HMAC/digest can bind data but does not authenticate a display. An Ed25519 signature proves key use, not comprehension. A touch/PIN/biometric prompt on the desktop does not prove the same action was shown. Never collapse these claims into one boolean such as `authenticated=true`.

## 2. Proposed lifecycle and state machine

### Challenge states

- `issued`: persisted and eligible for redemption until expiry/revocation.
- `consumed_approved`: one successful approval decision committed.
- `consumed_rejected`: one successful rejection decision committed.
- `denied_terminal`: a terminal invalid-authenticator attempt was recorded, if the selected protocol defines such consumption semantics.
- `expired`: expiry recognized by Core; no decision.
- `revoked`: explicitly invalidated by Core/owner lifecycle.
- `superseded`: replaced by a new challenge after review or owner state changed.

Only `issued` can transition to a terminal state. No transition returns to `issued`. A retry after an ambiguous client/network result must query the authoritative challenge outcome; it must not submit a new signature blindly.

### High-level protocol

1. Core obtains a READY-state CoreClock reading and reconstructs the source-bound review from a consistent SQLite snapshot.
2. Core validates the authenticated owner principal and live owner identity.
3. Core prepares a bounded, versioned transaction-display payload. It includes only allowlisted review fields and exact intended decision; secret and raw internal fields remain excluded.
4. A selected independent authenticator verifies Core authenticity, renders the exact decision-critical fields on its own trusted display, and requires explicit owner action.
5. The authenticator returns a signed response bound to challenge ID, nonce, owner/key identity, approval/snapshot/review digests, intended decision, audience/domain and expiry.
6. Core begins `BEGIN IMMEDIATE`, reloads all authoritative rows, revalidates current owner and CoreClock health, reconstructs the review from the same write transaction, verifies the authenticator response, and atomically consumes the challenge + changes approval + appends mandatory audit.
7. Core returns a minimal immutable outcome. No capability, invocation, Outbox, dispatch, or execution is created.

The actual issue/redeem API must be designed around the chosen authenticator protocol; this document does not prescribe a transport or assume a second device exists.

## 3. Canonical binding requirements

The signed challenge/response must bind, at minimum:

- fixed schema version, protocol domain and audience;
- challenge ID and cryptographically random nonce;
- owner ID plus current public-key fingerprint and key revision;
- approval ID and intended decision (`approved` or `rejected`);
- Action Snapshot ID and digest;
- review schema version and exact review digest;
- issue time, expiry, and any authenticator/device identity required by enrollment policy.

Canonical encoding must be deterministic, bounded, strict UTF-8, reject duplicate keys and non-finite numbers, and use domain separation. Unknown fields/versions are rejected. Signature verification must use the exact canonical bytes; no reserialization ambiguity or caller-supplied digest-only proof.

The trusted display must render the same authenticated payload it verifies. It must not accept separate display text from the desktop. Decision-critical truncation, unsupported fields, or inability to display the full safe review makes the transaction non-reviewable.

## 4. Transaction boundaries

### Read/preview

The current Runtime review facade owns a separate read transaction. It is suitable for read-only display/freshness checks only. A future issue or redemption write operation must not call that facade and then open a separate write transaction.

### Issue

Before persisting a challenge, the Core must:
- enter the appropriate transaction and re-read live owner identity;
- re-read approval/snapshot and verify pending/unexpired state;
- rebuild source-bound review against that exact database snapshot;
- bind the challenge to the exact review and intended decision;
- write challenge metadata and mandatory audit atomically.

Challenge issuance must not mutate approval status or create execution records.

### Redeem

One `BEGIN IMMEDIATE` transaction must include:
- challenge lookup and one-time state check;
- live owner/key status and revision check;
- CoreClock health and expiry check;
- task/step/session/approval/snapshot reload and source-bound review reconstruction against the same transaction;
- independent authenticator response verification;
- exact intended decision check;
- challenge consumption, approval mutation, and mandatory audit.

Any failure rolls back the decision and audit. If a protocol intentionally records terminal invalid attempts, the exact rules must be specified so an attacker cannot force denial-of-service by submitting arbitrary invalid material. A second concurrent redemption must lose on the same transactional state transition.

## 5. Adversarial failure matrix

| Threat / condition | Required result |
|---|---|
| Displayed review differs from signed review payload | Authenticator refuses; no challenge response |
| Desktop supplies benign display text plus different digest | Rejected; display is generated from authenticated payload only |
| Different approval, snapshot, review digest, owner, key revision, or decision | Signature/binding verification fails |
| Duplicate JSON keys, unknown fields/version/domain, malformed UTF-8, NaN/Infinity, oversize payload | Reject before decision |
| Expired, future-issued, clock-unhealthy, or stale challenge | Fail closed; no approval mutation |
| Owner key revoked/re-enrolled after issue | Live row mismatch inside write transaction; reject |
| Approval already decided/expired or task/step/session changed | Reject based on transaction snapshot |
| Snapshot/review/source digest changed or corrupted | Reject; require a fresh review and challenge |
| Challenge replay | Exactly one committed transition; all later attempts rejected |
| Concurrent redemption | One winner; no duplicate audit/decision |
| Crash before transaction commit | No partial challenge consumption/approval decision/audit |
| Crash after commit but before response reaches client | Query stored outcome; never retry as a new decision |
| Audit insertion/commit failure | Roll back challenge consumption and approval mutation |
| Authenticator cancelled/disconnected/times out | No approval; outcome is pending/unknown until Core state is queried |
| Challenge for approve submitted as reject (or vice versa) | Reject; intended decision is immutable |
| Any decision attempt | Must not issue capability, create invocation/outbox, dispatch, or execute |

## 6. Remaining blockers and gates

1. **Trusted authenticator selection:** no second device or security key is assumed to exist. Confirm a real device/platform and its exact trusted-display capability before implementation.
2. **Trusted display protocol:** define Core-signed display payload, verification root/key rotation, rendering constraints, and how the authenticator proves it displayed the exact payload it signed.
3. **Production review schema:** current source-bound review is fixture-only. Production catalogue, manifest/grant/policy provenance, safe typed preview persistence, and source-bound production review are prerequisites.
4. **Owner/key lifecycle:** define authenticator enrollment, device identity, key rotation, lost-device recovery, revocation, and audit.
5. **Clock:** use Runtime CoreClock; unhealthy/rollback-suspected state must block issue and redemption. Caller-supplied `now` is not authoritative.
6. **Legacy closure:** keep `SQLiteTaskRepository.decide_approval` fail-closed. Inventory all approval-state mutation routes before any replacement is enabled.
7. **Transport/IPC:** do not design a remote approval endpoint or trust desktop-supplied payload. Transport must follow authenticator selection and separate threat review.
8. **Tests:** implement the entire matrix, including transaction rollback, race, crash/ambiguous response, owner revocation, display substitution, and audit atomicity, before enabling a decision route.

## 7. Decision

The current design is approved only as a design direction, not as an implementation specification. The next safe work is to define a vendor/device-neutral transaction display payload contract and an authenticator evaluation checklist. Do not choose or assume a device, and do not add schema/API code until the user has selected or confirmed an acceptable trusted-display path.

## Explicit non-goals

No device enrollment, mobile app, WebAuthn/FIDO2 SDK, QR/push flow, network transport, HTTP listener, UI, migration, decision API, capability issuance, Outbox, Worker, shell, provider/model egress, or action execution.
