# Core Approval Authentication Boundary V0.1

## Status

The existing approval ticket, immutable Action Snapshot, expiry, one-shot consumption, capability issuance, Outbox creation and audit transaction are retained. This change makes the decision mutation require a short-lived Core-authenticated owner principal and revalidates the enrolled public-key identity inside the same SQLite write transaction.

This is a persistence/security boundary, not yet a graphical approval center.

## Decision contract

- `SQLiteTaskRepository.decide_approval` requires an `AuthenticatedPrincipal`; a caller-supplied actor string is no longer accepted as proof of identity.
- The audit actor ID must equal the owner ID carried by that Core-created principal.
- The method begins `BEGIN IMMEDIATE`, then calls `require_active_owner` against the repository's live owner row before reading/changing the approval.
- Owner status must still be active; key fingerprint and identity revision must still match; principal must not be expired.
- Decision is only `approved` or `rejected`, for an existing pending ticket.
- Existing immutable Action Snapshot verification, exact approval/audit binding, expiry handling, and atomic audit write remain in the same transaction.
- Rejected, expired, revoked-owner and unauthenticated requests do not create an approved ticket.
- Concurrent decisions serialize through SQLite and only one transition from pending can commit.

## Trust boundary

The principal can only be produced by the Core owner-authentication service after a persisted one-time Ed25519 challenge is redeemed. The private key never enters JARVIS. A model, skill, provider response, plan or caller-supplied actor string cannot create a valid principal.

The current enrolled owner row is re-read within the same transaction as the approval decision, so a revoked or replaced identity cannot rely on an old unexpired principal.

## Audit

The existing `approval.decide` audit record binds approval ID, task/step, exact Action Snapshot reference, authenticated owner ID, decision and timestamp. The decision and audit commit atomically. No private key, signature, challenge nonce or bearer secret is added to approval audit.

## Scope and limitations

- No new GUI, browser-based approval surface, notification system or approval queue UI.
- No approval via model/tool/browser automation.
- No automatic approval, delegation, multi-owner quorum or remote approval.
- This does not prove that the physical person at the keyboard is the enrolled owner if the same-user environment or private-key storage is compromised.
- Owner private-key provisioning/storage and trusted local UI remain separate work.
- Existing challenge authentication and principal lifecycle are reused; no secrets are stored in Git.
- No real Worker, shell, external network, provider SDK or real model call is enabled.

## Required verification

Tests must prove valid approval and rejection, unauthenticated caller denial, audit actor mismatch denial, expired principal denial, revoked/replaced key denial, expiry handling, audit rollback, and one-winner concurrent decision behavior.


## Verification record

The owner-authenticated approval decision boundary and regression tests passed all five GitHub Actions jobs in run `50605537581`.
