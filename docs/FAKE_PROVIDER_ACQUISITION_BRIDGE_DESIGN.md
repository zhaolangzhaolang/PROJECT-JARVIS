# Fake-Only Provider Acquisition Bridge Design V0.1

## Status

Design for a test-only bridge. The durable SQLite acquisition ledger is implemented and its final-head five-job Actions matrix passed in run `50604040019`. This design does not authorize real provider source retrieval.

## Purpose

Exercise the critical ordering and binding between:
1. A Core-created `ProviderAcquisitionAuthorization`.
2. A fixed immutable `ProviderHttpRequestPlan`.
3. A durable SQLite reservation and `intent_reserved` audit event.
4. A single injected fake transport response.
5. The existing pure HTTP/TLS metadata and exact-byte validator.
6. A durable terminal receipt/event.

The bridge exists to test the end-to-end contract before any real transport is considered.

## Required ordering

- Validate exact authorization-to-request-plan binding before writing an intent.
- Persist the acquisition intent and reservation event atomically.
- Wait for `reserve()` to return after commit.
- Only then invoke the exact built-in fake transport, once.
- Validate the captured fake response against the pinned plan, expected media type and expected SHA-256.
- Persist the exact terminal receipt and audit event atomically.
- Return bytes only to the calling Core test harness; never put them in SQLite or audit events.

A process crash after reservation leaves a reserved intent. The bridge never retries it. A subsequent attempt is blocked until explicit interrupted reconciliation.

## Failure behavior

- Fake transport exception: persist a fixed `transport_failed` outcome with no artifact fields.
- Response validation failure: persist a fixed `response_rejected` outcome with no artifact fields.
- Terminal database commit failure: leave the intent unresolved; do not retry the transport or infer success.
- Never persist exception text, URL, response headers, body bytes, credentials or prompts.

## Hard boundary

The implementation must accept only the exact built-in `FakeProviderSourceTransport` type, not arbitrary transport implementations or subclasses. It must not use DNS, sockets, TLS, HTTP clients, redirects, proxies, credentials, provider SDKs, model APIs, Runtime startup or real network. The fake transport is fixture-driven and single-use.

The bridge does not revalidate live endpoint/publisher trust snapshots or owner approval. Those prerequisites are absent: production trust snapshots remain empty and no trusted owner approval UI exists. The bridge is not a production acquisition path and must not be wired into Runtime or exposed as a general tool.


## V0.1 implementation status

Implemented as `jarvis_core/fake_provider_acquisition_bridge.py` with offline tests:
- Requires exact built-in fake transport type and single-use fixture.
- Validates the complete authorization/request-plan binding before reservation.
- Calls the durable store's atomic reserve first; fake exchange occurs only after reserve returns.
- Validates the fake response with the existing strict HTTP response validator and commits the exact digest/media type/size receipt.
- Persists fixed metadata-only failure outcomes. If terminal commit fails after the fake exchange, leaves the intent unresolved and never retries.
- No Runtime integration, trust enrollment, owner approval UI, production transport, DNS, sockets, TLS, HTTP client, SDK, credential, model call or network access.

## Verification record

The bridge implementation, deterministic fake transport failure fixture, end-to-end tests and updated project status passed all five GitHub Actions jobs in run `50604283427`.

