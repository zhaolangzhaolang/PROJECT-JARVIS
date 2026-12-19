# JARVIS Skill Artifact Quarantine and Inspection Design V0.1

## 1. Scope

Define safe receipt and inspection before provenance verification. No package code is imported, executed, installed or enabled. Initial package is a ZIP-based .jskill bundle plus a detached signed release statement. The detached signature avoids a circular digest: artifact_digest covers exact ZIP bytes; the signature covers the release statement.

## 2. Bundle layout

```text
example.jskill
├── manifest.json
└── payload/
    ├── skill_entry.py
    ├── schemas/output.schema.json
    └── resources/...
```

The detached envelope contains the canonical SignedReleaseStatement and Ed25519 signature. The signer key ID is only a lookup hint; the signed key fingerprint is authoritative.

## 3. Verification order

1. Receive into a Core-owned quarantine area using an opaque generated filename; never use the supplied filename as a path.
2. Enforce upload size while streaming and hash the exact received bytes.
3. Validate the detached statement and verify its signature against an active, non-expired trust root.
4. Compare measured bytes with signed artifact_digest.
5. Inspect ZIP central-directory metadata without extracting.
6. Stream every accepted entry through bounded decompression; count actual expanded bytes and compare with metadata.
7. Read only bounded root manifest.json; reject invalid UTF-8, duplicate JSON keys and non-finite numbers.
8. Validate Manifest schema, canonicalize it and compare its SHA-256 with signed manifest_digest.
9. Persist inspection evidence and audit. A pass means structural/signature/digest checks passed, not policy approval or enablement.

Remote acquisition is separate and requires SSRF protections, host allowlists, redirect validation and streaming size limits.

## 4. ZIP allowlist

Accept only single-disk, unencrypted ZIP archives with stored or deflate compression and regular-file/directory entries. Reject symlinks, special files, unsupported compression, malformed archives, duplicate entries, local/central header disagreements, multi-disk archives, and unsupported ZIP64/data-descriptor features. Never trust central-directory sizes alone.

## 5. Path rules

- UTF-8 names, forward slashes only; reject backslashes, NUL and control characters.
- Relative paths only; reject empty, dot and dot-dot components, leading slash, drive/UNC prefixes, colon/ADS syntax.
- Reject components ending in dot/space and Windows reserved device names.
- Reject case-insensitive and Unicode NFC-normalized collisions; never silently rename entries.
- Bound depth and UTF-8 byte length.
- Only root manifest.json and payload/** are allowed; reject unexpected top-level entries.

## 6. Initial limits

| Limit | Initial maximum |
|---|---:|
| Compressed package | 32 MiB |
| Entry count | 256 |
| One expanded file | 16 MiB |
| Total expanded bytes | 64 MiB |
| Compression ratio | 100:1 per entry and aggregate |
| Manifest | 256 KiB |
| Path depth | 8 components |
| UTF-8 entry name | 240 bytes |

These are conservative product defaults. Enforce them during streaming, not after extraction. Tests must cover exact boundary and one-byte-over cases.

## 7. Manifest parsing

- Strict UTF-8; reject duplicate keys with an object-pairs hook.
- Reject NaN, Infinity and non-standard JSON constants.
- Validate against the pinned SkillManifest schema version.
- Canonical JSON: sorted keys, compact separators, UTF-8, allow_nan=false.
- Core computes the Manifest digest; never trust a digest supplied by the package.

## 8. Quarantine filesystem boundary

- Core-owned root, restrictive ACLs, random opaque names.
- Never extract into workspace, repository checkout, startup folders or executable search paths.
- Never follow symlinks/reparse points or overwrite existing paths.
- Failed inspections retain minimal audit metadata by default; remove quarantined bytes under a defined retention policy.
- Successful packages remain quarantined until explicit owner review and enablement.
- The Windows native secure-file backend is experimental; production extraction is blocked until handle-relative reparse-safe operations are complete.

## 9. Negative test matrix

Invalid signature; unknown/revoked/expired key; wrong publisher/fingerprint; changed artifact; changed Manifest; malformed/truncated ZIP; encrypted or unsupported entries; absolute/drive/UNC/backslash/ADS/traversal paths; symlink/special file; duplicate raw/case-fold/Unicode-normalized names; too many entries; oversized package/file/total expansion; extreme compression ratio; duplicate JSON keys; invalid UTF-8; NaN/Infinity; oversized Manifest; disk full; ACL failure; cleanup failure; concurrent name collisions.

## 10. Release gate

Stages remain separate: received → signature_valid → artifact_inspected → provenance_verified → owner_reviewed → enabled.

A successful inspection is not skill approval. Any mismatch, missing evidence, parser uncertainty, resource-limit breach or audit failure is fail-closed. Do not expose production activation or launch a Worker until the bounded parser, quarantine filesystem boundary and negative tests pass on Windows and Linux.

## 11. Read-only inspector implementation

Implemented in `jarvis_core/artifact_inspection.py`:

- Enforces the compressed package, entry count, per-file, aggregate expansion, compression-ratio, Manifest, path-depth and filename-byte limits.
- Rejects encrypted/data-descriptor/unsupported-compression/ZIP64/multi-disk entries, malformed extra fields, special files, duplicate/case-fold/Unicode-NFC paths, unsafe Windows names, traversal, unexpected layout and nested archive markers/extensions.
- Compares local and central ZIP header flags, compression method, CRC and sizes; streams every entry through bounded reads and checks actual expanded sizes/CRC.
- Parses Manifest with strict UTF-8, duplicate-key rejection and non-finite-number rejection, validates the pinned SkillManifest schema and recomputes its canonical digest.
- `verify_and_inspect_skill_archive` verifies the Ed25519 release statement first, checks exact artifact bytes and Manifest digest, then binds skill ID, version and publisher identity to the signed statement.
- It does not extract files, import package modules, execute code, access the network, or persist evidence.

CI Run `50511550343`: Linux 212 tests passed (15 Windows-only tests skipped); Windows 212 tests passed.

## 12. Explicit remaining quarantine gaps

This implementation is a pure in-memory inspection boundary, not the full quarantine service. It does not receive an untrusted network upload, create a Core-owned quarantine file, enforce Windows ACLs, persist an immutable provenance record, write audit events, or transition Registry state. The ZIP parser uses Python's standard-library `zipfile` reader with additional metadata checks; it is not a separately sandboxed parser process. The package is bounded to 32 MiB and should be inspected one at a time.

Do not treat a passing inspection as installation or activation. The next step is a Core-owned, size-bounded local ingestion API that accepts bytes only, binds the result to a verified signed statement, and atomically persists inspection evidence plus audit while leaving the Registry disabled/unverified. Filesystem-backed quarantine and production activation remain blocked until the Windows handle-safe storage backend is production-ready.

## 13. Core-owned provenance ingestion and atomic persistence

Implemented in `SQLiteTaskRepository`:

- `add_skill_trust_root` validates the pinned TrustRoot schema and Ed25519 public-key fingerprint, then inserts the trust root, append-only `trust_root.added` event, and mandatory audit in one transaction.
- `get_skill_trust_root` resolves a key by the exact publisher ID and fingerprint. Revoked roots are returned as revoked; they are not silently filtered out.
- `ingest_verified_skill_artifact` accepts immutable in-memory package bytes, signed statement, signature and Core-supplied verifier/actor metadata. It never extracts files, imports modules, runs code, or accesses the network.
- Bounded archive inspection and Ed25519 verification happen before the SQLite write lock. The method then starts `BEGIN IMMEDIATE`, re-reads the exact trust root and re-verifies the signature under the transaction. A concurrent revocation therefore cannot race the evidence commit, while decompression does not hold the DB write lock.
- The method rejects unknown/revoked/expired/mismatched keys, artifact or Manifest digest mismatch, skill identity mismatch, release replay, registry Manifest conflicts and non-staged registry states.
- For a new skill version, the method creates a staged registry row. It persists the signed statement, signature, signer key ID, artifact/Manifest digests, verifier identity/version, decision, findings and evidence digest in the immutable provenance table.
- Registry binding, provenance record and mandatory `skill.provenance.ingest` audit commit atomically. Audit failure rolls all three back.
- A successful ingestion sets `verification_status='verified'` but keeps `lifecycle_status='staged'`; `get_enabled_skill_manifest` still returns no skill. Owner review and a separate enable workflow are not implemented.

CI Run `50512015659`: Linux 218 tests passed (15 Windows-only tests skipped); Windows 218 tests passed.

## 14. Remaining boundary

This is Core-owned in-memory ingestion and database evidence persistence, not filesystem quarantine. No package bytes are written to disk, no ACL is established, no extraction occurs, and no worker can launch. The next milestone is owner-review state and immutable review decision persistence, still without activation. Production extraction remains blocked until the Windows handle-safe storage backend is production-ready.

## 15. Immutable owner review record

- Migration `008_skill_owner_reviews.sql` stores one review per provenance ID and binds it to skill/version, Manifest digest, artifact digest and provenance evidence digest.
- The review row is append-only at the database level (UPDATE/DELETE triggers reject mutation).
- `record_skill_owner_review` re-reads the Registry and provenance rows under `BEGIN IMMEDIATE`, rejects anything other than verified + staged evidence, checks exact audit target and atomically inserts review + audit.
- Approval and rejection are both terminal for that exact evidence. A new release/evidence is required for another review.
- Approval deliberately does not transition the Registry to enabled; no skill becomes executable from this API.
- CI Run `50512357134`: Linux 222 passed (15 Windows-only skips); Windows 222 passed.
- Security caveat: reviewer identity is currently a Core-supplied string. Authentication and role authorization must be implemented above this repository method before exposing a user-facing review endpoint.
