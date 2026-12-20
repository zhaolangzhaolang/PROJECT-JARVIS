# First Safe Preview Schema — Fixture-only V0.1

## Status

Fixture contract plus implementation boundary. Canonical policy/snapshot digest parity is implemented and CI-verified. The first ephemeral preview projection is implemented in `jarvis_core/safe_preview.py`; its GitHub Actions verification is pending. It will not register a skill, create a production operation, add a migration, or enable execution.

## Why start with a fixture

The repository currently has no end-to-end prepare API that retains the original action parameters and safe display projection together. A generic renderer would risk treating arbitrary skill/model JSON as trusted. The first implementation should prove the typed envelope path with one inert fixture operation before adding real filesystem, browser, messaging, or account actions.

## Fixture operation identity

- Operation ID: `jarvis.test.echo`
- Core display label: `Display test message (no external effect)`
- Target ID: `dry-run://echo`
- Target display: `In-memory test sink`
- Side effects: none; no filesystem, network, external account, persistent store, or user-visible output.
- Purpose: test canonicalization, exact value display, digest binding and inert rendering only.
- This identifier is not a production skill permission and must not be added to a production allowlist.

## Canonical parameter schema

The only accepted parameter object is exactly:

```json
{
  "message": "string"
}
```

Rules:
- top-level object with exactly one key, `message`;
- value must be a Unicode string, valid scalar text, 1..256 UTF-8 bytes;
- reject NUL, control characters, bidi override/isolate controls, malformed surrogate sequences, and leading/trailing whitespace normalization ambiguity;
- no nested objects, arrays, numeric coercion, aliases, duplicate JSON keys, or unknown fields;
- preserve the exact accepted Unicode scalar sequence; do not silently trim, case-fold, normalize, or rewrite it;
- this fixture schema has no secret-bearing field. If secret-like content is detected by a conservative Core check, fail closed rather than masking it and pretending the preview is complete.

The review envelope shows the exact message string as inert escaped text, with byte/character bounds. It must not render markup, links, images, or controls from the message.

## Canonical data-scope schema

The fixture requires zero resource permission entries, no network access, no external transfer and no external services. Its canonical data-scope digest still uses the shared Core payload shape (`permissions=[]`, both data-handling flags `false`, `external_services=[]`, and `privacy=local_only`); do not hash a bare empty list or trust a supplied digest.

## Fixed Core-authored presentation

The UI label, target label and side-effect statement come from a versioned Core-owned catalogue. They are not accepted from a manifest display name, model response, task description, or skill-provided text.

The dynamic `message` is explicitly tagged as user-provided content and rendered inertly. It is not executable code or an instruction to the approval center.

## Envelope bindings

The fixture review envelope binds:
- operation ID and fixed catalogue revision;
- target ID;
- exact canonical message value;
- parameters digest computed using the repository canonical JSON algorithm;
- empty data-scope digest using one explicitly defined canonical representation;
- task/step/session, approval ID, snapshot ID and snapshot digest;
- Manifest digest and skill/version identity where present;
- privacy, risk, reversibility, policy decision and approval expiry;
- preview schema version and envelope digest.

Resolved in V0.1: `evaluate_action` and `create_action_snapshot` consume the same verified `CanonicalActionInput`. The shared builder derives data-scope identity from permissions + network/external-service handling + privacy. Policy-to-snapshot equality is covered by tests. The fixture preview must bind both exact digests from that same canonical object.

## Fail-closed conditions

Reject unsupported operation IDs, catalogue versions, unknown parameters, non-empty data scope, malformed text, oversized values, secret-like content, missing task/step/snapshot binding, mismatched policy/snapshot digests, expired/non-pending approvals, and any preview whose exact value cannot be recovered from the Core-owned prepare boundary.

## Required tests

- exact valid message round-trip and deterministic digest;
- one-byte-over-limit, empty, invalid Unicode, NUL/control/bidi and unknown-key rejection;
- duplicate JSON keys and non-finite JSON rejection at parser boundary;
- HTML/script/Markdown/URL/control payload remains inert display text;
- no data-scope or side-effect expansion;
- policy and Action Snapshot parameter/data-scope digest equality;
- tampering with each binding changes/rejects the envelope;
- preview generation performs no writes, audit, capability, Outbox claim, worker start or network call;
- a fixture operation cannot be dispatched to a real worker or promoted into a production registry entry.

## Explicit non-goals

No real skill, filesystem access, network, external communication, secret-bearing parameters, production permission, approval decision, capability issuance, UI, or Worker.


## Implementation boundary

The first code implementation may produce only an in-memory immutable preview projection from the exact canonical input and a matching fixture Action Snapshot. It must not persist preview data, create an approval, issue a capability, enqueue work, dispatch, render HTML, or start a Worker. The operation remains a test fixture and is not added to any production skill registry or allowlist.


## V0.1 implementation

See `docs/SAFE_PREVIEW_PROJECTION_V0.1.md`. The implementation is limited to an in-memory immutable projection for the fixed echo fixture. It is not a full Approval Review Envelope and has no approval, persistence, UI, owner decision, capability or execution path.
