# Safe Preview Projection V0.1 — implementation boundary

Status: implemented as a pure in-memory fixture helper; GitHub Actions verification pending.

## Delivered

- `jarvis_core/safe_preview.py` defines immutable `SafePreviewProjection`, `build_echo_safe_preview` and `verify_echo_safe_preview`.
- The builder accepts only the exact fixture operation `jarvis.test.echo`, target `dry-run://echo`, skill version `0.1`, local-only privacy, L1 risk, reversible behavior and an allowed policy snapshot.
- It verifies the canonical input and Action Snapshot, then requires byte-for-byte equality of parameter and data-scope digests.
- The canonical parameter object must contain exactly one `message` string. It is preserved exactly and bounded to 1..256 UTF-8 bytes.
- Rejects edge whitespace, malformed Unicode scalar text, C0/C1 control characters, explicit bidi controls and conservative secret-like patterns.
- Requires no resource permissions, no network, no external transfer and no external service identifiers.
- All operation/target labels are fixed Core constants. User message remains inert data.
- Projection digest binds the immutable fields, including exact message, snapshot digest and canonical action digests.

## Deliberate limits

This is not a human approval review envelope and does not create an approval. It has no approval ID, expiry, owner identity, review challenge, UI, local server, IPC, persistence, audit write, capability, Outbox, dispatch, worker, shell, network, or model call. It is not registered as a production skill or allowlisted operation. It cannot execute or emit the message.

The projection contains the exact fixture message in memory for test purposes. Do not generalize this pattern to real user actions or persist arbitrary raw parameters. A production preview requires a Core-owned typed schema, explicit field classification, independent owner review/authentication, and a separate threat model.

## Tests

`tests/test_safe_preview.py` covers exact round-trip/determinism, byte bounds, edge whitespace, controls/bidi, secret-like content, exact snapshot and digest binding, non-empty resource scope, unknown fields, projection tampering and fixed catalogue labels.
