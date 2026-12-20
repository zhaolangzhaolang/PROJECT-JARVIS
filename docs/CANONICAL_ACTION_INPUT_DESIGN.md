# Canonical Action Input V0.1 — design

Status: V0.1 implementation integrated into policy and Action Snapshot; GitHub Actions run `50609351944` passed all five jobs. Production call-site inventory remains open because repository code-search indexing returned no matches. No database schema, approval semantics, or execution authority changed.

## Problem confirmed

The current digest contract has two different definitions for the same logical action:

- `jarvis_core.policy.evaluate_action` hashes parameters with `sha256_digest(parameters)`.
- Policy derives its data-scope digest from a Core-built object containing sorted manifest permissions, `network_access`, `sends_data_to_external_services`, sorted `external_services`, and the selected privacy mode.
- `jarvis_core.action_snapshot.create_action_snapshot` previously independently hashed its `parameters` argument and supplied `data_scope`; this old behavior has been removed.

That discrepancy has been fixed: policy and snapshot now consume the same verified `CanonicalActionInput` object. The SQLite test fixture was migrated to build it from manifest permissions and data-handling facts. Direct policy-to-snapshot digest parity is tested.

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

1. [x] Add a pure canonical action-input module with frozen DTOs and one Core builder. No persistence or runtime integration.
2. [x] Change policy to consume the builder's canonical values and keep its public decision shape stable.
3. [x] Change snapshot construction to require the canonical action-input value; independent raw parameter/data-scope hashing was removed.
4. [x] Add parity tests proving policy action digests and snapshot fields are identical for the same canonical input.
5. Next: define an ephemeral, fixture-only safe preview projection for `jarvis.test.echo`. Preview text is a display projection, never an authority source.

## Security invariants

- Never trust caller-supplied parameter or data-scope digests.
- Never allow a caller to downgrade privacy or omit manifest data-handling facts from the canonical scope.
- Never reconstruct raw parameters or scope from hashes.
- Never persist arbitrary raw parameters merely to make a preview possible.
- Unknown fields, malformed values, unsupported types, and any mismatch fail closed.
- The model, skill description, and any future preview text are inert untrusted display data.
- No UI, approval mutation, capability issuance, Worker, shell, IPC, network, provider SDK, or real model egress is introduced by this work.

## Call-site migration gate

The snapshot constructor now requires `CanonicalActionInput`. The visible SQLite test fixture was migrated. The GitHub code-search connector returned no indexed call-site matches; this is not proof that no external consumers exist. Keep the API migration gate open until a complete source inventory is available.

## Acceptance tests

- One canonical input produces identical parameter and data-scope digests in policy and snapshot.
- Any change to parameters, permissions, network/external-transfer flags, external service list, privacy, target, operation, or resolved skill identity changes the appropriate bound identity.
- Input ordering changes that are semantically irrelevant (mapping keys and permission/service set ordering) do not change digests.
- Semantically meaningful list ordering is preserved where order is part of the input.
- Caller-supplied digest fields are ignored or rejected, never trusted.
- A snapshot built from a different canonical input cannot verify against the policy decision.
- Existing policy approval, snapshot integrity, repository persistence, inbox projection, and CLI tests remain green.
