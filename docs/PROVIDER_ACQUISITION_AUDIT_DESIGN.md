# Core-Owned Provider Acquisition Audit V0.1

## Status

Offline, process-local audit reservation and receipt binding only. This module does not execute DNS, TLS, HTTP, filesystem writes, provider API calls or model inference. It is not durable across process crashes and is not yet integrated into a Core runtime coordinator.

## Authorization prerequisites

`authorize_provider_acquisition` requires:
- Exact endpoint identity membership in a Core-supplied endpoint trust snapshot.
- Exact provider evidence digest membership in a Core-supplied evidence trust snapshot and an active validity interval.
- Exact provider/endpoint/revision/digest match across identity, locator and HTTP request plan.
- Evidence source URI equal to the canonical source locator.
- Expected source SHA-256 and media type from the reviewed evidence record.
- Exact trust snapshot revisions captured in the resulting immutable authorization DTO.

The current trust snapshots remain empty in the live project. Tests construct trusted snapshots only as isolated fixtures. No real acquisition is authorized in the current application.

## Reservation-before-transport rule

A future Core coordinator must reserve one audit slot before invoking any transport. Capacity counts committed events plus outstanding reservations atomically. If reservation fails, transport must not be called. Request IDs and idempotency keys are unique within the ledger lifetime; commit and release consume the reservation, and the idempotency key cannot be replayed.

## Commit semantics

- A successful event requires a response receipt exactly matching provider, endpoint revision, endpoint digest, locator digest, expected source digest, media type, HTTP 200 and bounded byte size.
- Failure/cancel events carry no artifact digest or byte count.
- Events contain metadata only: request/idempotency IDs, provider/endpoint/evidence identifiers and revisions, digests, outcome and timestamp.
- No URL, source text, response body, credentials, prompt, exception string or TLS raw certificate bytes are stored.
- Invalid commit attempts consume the reservation fail-closed; caller must not retry with the same reservation.

## Durability boundary and next gate

V0.1 is process-local. It protects against audit-capacity exhaustion within one running process but not process crash, power loss or cross-process replay. Before any real transport exists, this must be replaced or backed by a SQLite transactionally durable acquisition-intent/outcome ledger with unique idempotency constraints, crash recovery semantics, atomic reservation and owner/audit provenance. A network side effect must never happen before durable intent commits.

## Trust limitation

The DTOs and ledger are ordinary Python objects. They are not a sandbox against malicious code executing inside the Core process. Production integration must receive snapshots only from Core-owned verifiers/repositories, not arbitrary callers. Endpoint ownership, publisher signature, source artifact byte integrity and human claim review remain separate trust gates. No trust snapshot is populated by this module.
