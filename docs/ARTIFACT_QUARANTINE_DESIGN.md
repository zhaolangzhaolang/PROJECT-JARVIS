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
