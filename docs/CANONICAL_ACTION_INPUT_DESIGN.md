# Canonical Action Input V0.1 — design

Status: design and call-site inventory in progress. No runtime behavior, database schema, approval semantics, or execution authority is changed by this document.

## Problem confirmed

The current digest contract has two different definitions for the same logical action:

- `jarvis_core.policy.evaluate_action` hashes parameters with `sha256_digest(parameters)`.
- Policy derives its data-scope digest from a Core-built object containing sorted manifest permissions, `network_access`, `sends_data_to_external_services`, sorted `external_services`, and the selected privacy mode.
- `jarvis_core.action_snapshot.create_action_snapshot` independently hashes its `parameters` argument and hashes the supplied `data_scope` argument directly.

Therefore, when the snapshot caller supplies the permission-list-shaped `data_scope` used by existing tests, its digest is not the policy digest. The two components can produce a snapshot that is internally self-consistent but does not represent the exact data-scope identity policy evaluated. This must be fixed before safe preview is derived from a snapshot.

## V0.1 contract

Introduce one immutable Core-owned canonical action-input value, built only after the manifest and caller inputs have passed existing validation. It is the single source of truth for all three consumers:

1. Policy evaluation and approval action identity.
2. Action Snapshot construction and verification.
3. Safe preview projection construction.

The value should contain only:
- canonical parameters JSON and its SHA-256 digest;
- canonical data-scope payload and its SHA-256 digest;
- the Core-canonicalized target reference;
- the operation and resolved skill identity needed to bind the action.

The canonical data-scope payload must be built by Core from the validated manifest and privacy selection, not accepted as a caller-supplied digest or opaque precomputed mapping. Its V0.1 fields preserve today's policy semantics exactly:
`permissions`, `network_access`, `sends_data_to_external_services`, `external_services`, and `privacy`.
Permissions and external service identifiers are deterministically sorted. Existing policy validation that requested scope exactly matches manifest permissions remains mandatory.

## Canonical JSON requirements

Retain the current deterministic JSON representation unless adversarial tests identify a concrete ambiguity:
- UTF-8 encoding;
- sorted object keys;
- compact separators;
- non-ASCII preserved;
- NaN and Infinity rejected;
- unsupported Python objects rejected.

Add explicit tests for nested key-order invariance, list-order preservation, Unicode, non-finite values, unsupported values, and digest stability. Duplicate JSON object keys must be rejected at any untrusted JSON parsing boundary before this canonical value is constructed; Python mappings already cannot represent duplicate keys.

## Integration sequence

1. Add a pure canonical action-input module with frozen DTOs and one Core builder. No persistence or runtime integration.
2. Change policy to consume the builder's canonical values and keep its public decision shape stable.
3. Change snapshot construction to require the canonical action-input value, rather than independently accepting raw parameters and a separately shaped data-scope value. If compatibility is temporarily needed, keep it explicitly transitional and do not let it create an executable/approvable snapshot without digest parity.
4. Add parity tests proving policy action digests, snapshot fields, and preview binding use identical values for the same canonical input.
5. Only after parity is established, define the safe preview projection for the fixture-only `jarvis.test.echo` operation. Preview text is a display projection, never an authority source.

## Security invariants

- Never trust caller-supplied parameter or data-scope digests.
- Never allow a caller to downgrade privacy or omit manifest data-handling facts from the canonical scope.
- Never reconstruct raw parameters or scope from hashes.
- Never persist arbitrary raw parameters merely to make a preview possible.
- Unknown fields, malformed values, unsupported types, and any mismatch fail closed.
- The model, skill description, and any future preview text are inert untrusted display data.
- No UI, approval mutation, capability issuance, Worker, shell, IPC, network, provider SDK, or real model egress is introduced by this work.

## Call-site migration gate

Before changing the snapshot function signature, inventory every production and test call site of `evaluate_action` and `create_action_snapshot`, plus the repository's snapshot serialization/deserialization and binding verification paths. Migrate all production call sites atomically and preserve explicit compatibility behavior only where it cannot create a valid approval or dispatch path from mismatched digests.

## Acceptance tests

- One canonical input produces identical parameter and data-scope digests in policy and snapshot.
- Any change to parameters, permissions, network/external-transfer flags, external service list, privacy, target, operation, or resolved skill identity changes the appropriate bound identity.
- Input ordering changes that are semantically irrelevant (mapping keys and permission/service set ordering) do not change digests.
- Semantically meaningful list ordering is preserved where order is part of the input.
- Caller-supplied digest fields are ignored or rejected, never trusted.
- A snapshot built from a different canonical input cannot verify against the policy decision.
- Existing policy approval, snapshot integrity, repository persistence, inbox projection, and CLI tests remain green.
