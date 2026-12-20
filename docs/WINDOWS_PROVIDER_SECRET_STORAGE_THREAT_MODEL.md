# Windows Provider Secret Storage — Threat Model V0.1

## Status
Design only. No secret storage or retrieval code is implemented. The prototype must continue to reject real secret material.

## Security objective
Persist a provider secret so that, on the same Windows user profile, only the intended JARVIS Core process can retrieve it after explicit user approval. Keep plaintext lifetime and exposure surface minimal. Never expose secret bytes to model prompts, provider adapters, plugins, logs, audit events, crash reports or repository files.

## Assets and trust boundaries
- Provider API keys, refresh tokens and client secrets: highest sensitivity.
- Opaque credential reference IDs: metadata, but still sensitive enough to avoid model context and logs.
- Trusted user-confirmation authority: outside model control and atomically consumes approvals.
- Core-only resolver: sole component allowed to decrypt; must not expose a general-purpose secret retrieval API to adapters.
- OS user profile, process identity, filesystem ACLs and Windows cryptographic services: platform trust dependencies.

## Threats
1. Accidental source control, diagnostics, telemetry, exception or audit leakage.
2. Another local Windows account reading credential blobs.
3. Malware running as the same user or code execution inside the JARVIS process.
4. Secret substitution, provider mix-up, stale approval replay or credential-reference tampering.
5. User profile deletion, password reset, device replacement or backup restore causing unrecoverable credentials.
6. Crash dumps, swap, immutable Python strings and copies extending plaintext lifetime.
7. Symlink/reparse/path replacement or permissive ACLs redirecting storage operations.

## Candidate platform primitives
- First evaluate Windows Credential Manager (CredWrite/CredRead) for per-user credential storage; Microsoft's password-handling guidance recommends it for new Windows development.
- Evaluate DPAPI CryptProtectData as an alternative or envelope-protection layer. Default user scope is preferred. Do not use CRYPTPROTECT_LOCAL_MACHINE for this single-user desktop design: Microsoft documents that it allows any user on that machine to decrypt the blob.
- CRYPTPROTECT_UI_FORBIDDEN is appropriate for non-interactive Core operations; do not rely on deprecated prompt-structure flows.
- DPAPI is not a defense against malware running as the same user or arbitrary code execution inside Core. Profile loss/reimage and administrative password reset can make data unrecoverable without a separately designed recovery mechanism.
- Never invent a custom encryption format or embed a static master key in the application, database, source tree or installer.

## Required design decisions before implementation
1. Compare Credential Manager versus DPAPI CurrentUser using an explicit threat model and Windows-version support matrix.
2. Define exact Windows identity binding: user SID, interactive logon, app identity, and whether service/elevated contexts are prohibited.
3. Define storage path and ACL policy; use handle-based, no-reparse file operations if a file-backed blob store is selected.
4. Define envelope metadata: format version, provider ID, credential kind, creation/update times and integrity binding. Do not place secret values in metadata.
5. Define atomic rotation/revocation and crash-safe replacement; old credential remains usable until new value is durably stored and verified, then it is revoked.
6. Define backup/restore and profile migration behavior. Default is fail-closed, never silently downgrade to plaintext or machine-wide protection.
7. Define memory handling: collect late, minimize copies, avoid long-lived immutable plaintext strings where feasible, clear native buffers with secure zeroing, disable secret-bearing crash diagnostics.
8. Define resolver contract: accepts a one-shot Core permit bound to provider ID, request ID, provider config revision, binding revision and purpose; returns secret bytes only to a tightly scoped Core-owned transport layer. The adapter/model must never receive the secret or permit.
9. Add Windows-only tests for cross-user denial, same-user success, tamper detection, missing profile, rotation interruption, ACL/path attacks, logging redaction and memory/error handling. Linux tests use fakes and must not claim OS security validation.

## Non-goals
- Protection from a fully compromised Windows user account or malicious code already executing with the Core process identity.
- Cross-device synchronization or cloud backup of secrets.
- Automatic provider login, OAuth consent, API-key generation or key rotation by a model.
- Real provider requests in the first storage milestone.

## Gate order
Threat-model review → platform primitive selection → Windows-only storage adapter contract → isolated Windows integration tests → Core-only resolver review → explicit user approval before real secret onboarding. Until every gate is complete, credential storage remains unimplemented.

## Microsoft references
- https://learn.microsoft.com/en-us/windows/desktop/SecBP/handling-passwords
- https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata
- https://learn.microsoft.com/en-us/windows/win32/SecCrypto/example-c-program-using-cryptprotectdata
- https://learn.microsoft.com/en-gb/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata
