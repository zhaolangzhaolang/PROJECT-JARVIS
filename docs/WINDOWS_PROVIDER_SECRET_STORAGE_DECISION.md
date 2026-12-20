# Windows Provider Secret Storage Decision Record V0.1

## Status
Proposed default for the first Windows desktop implementation. This is a design decision only; no native API, secret storage, import UI, resolver or real provider call is implemented.

## Decision
Use Windows Credential Manager generic credentials (`CRED_TYPE_GENERIC`) as the first storage backend, scoped to the current Windows user/logon context. Use `CredWriteW`, `CredReadW`, `CredDeleteW` and `CredFree` through a small native adapter. Do not build a custom encrypted file vault in V0.1.

Microsoft's current password-handling guidance prefers Windows Credential Manager for new Windows development, with DPAPI as the next local-storage option. Generic credential blobs are limited to 5 × 512 bytes (2,560 bytes); therefore the initial secret payload limit is 2,560 bytes, with a lower application limit of 2,048 bytes to leave room for safe future format evolution. The stored blob contains only the provider secret bytes; provider identity and version metadata stay in Core's non-secret store and are revalidated by Core.

## Why not standalone DPAPI first
DPAPI CurrentUser is a sound local protection primitive and adds authenticated integrity, but it does not provide storage, naming, lifecycle or deletion by itself. A file-backed DPAPI design would add filesystem ACL, reparse-point, atomic-replacement, backup and recovery complexity. It is a reasonable later alternative if Credential Manager's size or lifecycle constraints prove insufficient. Never use `CRYPTPROTECT_LOCAL_MACHINE` for this single-user desktop design.

## Security limits — explicit
- Credential Manager is user/logon-context scoped, not an application sandbox. Other code running as the same Windows user may be able to call `CredReadW`; this design does not protect against same-user malware, injected code, a compromised JARVIS process or an administrator.
- Do not claim that only the JARVIS executable can retrieve a generic credential.
- Do not run Core elevated or as a Windows service for this first design. Use the normal interactive user token; reject unexpected identity/session changes.
- The secret must never enter SQLite, provider metadata, model prompts, provider adapters, plugin interfaces, audit events, logs, crash diagnostics or Git.
- Core may retrieve secret bytes only inside a tightly scoped native transport boundary after validating a one-shot permit and current provider/binding revisions. The permit itself must never leave Core.
- No automatic credential export, cloud sync, backup or roaming. Profile loss or Windows credential-store loss requires the user to provision the credential again.
- Rotation is write-new → read-back/verify exact bytes in a bounded native buffer → atomically switch Core binding revision → delete old target. On any pre-switch failure, keep the old binding active; on uncertain post-switch failure, fail closed and require reconciliation.
- Revocation disables provider use first, invalidates outstanding permits/bindings, then deletes the Credential Manager target. Deletion failure is surfaced as a stable non-secret error and blocks provider use.

## Target naming and payload
- Target names use a fixed application namespace plus a non-secret stable provider ID, e.g. `PROJECT-JARVIS/Provider/<provider_id>`. Validate and length-bound provider IDs before constructing a target.
- Use generic credentials only; do not use domain-password credential types.
- Store raw secret bytes as an opaque blob, with no JSON envelope containing secret copies. Credential Manager already owns storage; do not add an application-managed master key.
- Application-side limit: 2,048 bytes. Reject empty, oversized and malformed inputs before native calls. Do not silently truncate or encode/decode secrets through lossy text conversions.

## Required implementation gates
1. Build a Windows-only adapter contract with injected native API functions so Linux tests can use fakes without importing Windows DLLs.
2. Windows CI tests: current-user write/read/delete, missing target, wrong target/provider isolation, size boundaries, native error redaction, read-buffer cleanup, rotation interruption and delete failure.
3. Verify the active user SID/logon context before each operation; do not accept caller-supplied identity as proof.
4. Keep native memory ownership explicit: copy into bounded Core-owned mutable buffers, call `CredFree` exactly once, zero temporary buffers in `finally` where possible, and never create secret-bearing exception text.
5. Add a Core-only resolver that validates provider ID, request ID, provider config revision, binding revision and one-shot purpose before reading. No general-purpose `get_secret` API.
6. Review the native boundary and threat model before enabling any real secret onboarding. Real model network calls remain a separate approval milestone.

## References
- Microsoft password handling and recommended order: https://learn.microsoft.com/en-us/windows/desktop/SecBP/handling-passwords
- Generic credential blob type and 2,560-byte limit: https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw
- CredRead current-token/logon-context semantics: https://learn.microsoft.com/en-us/windows/desktop/api/wincred/nf-wincred-credreadw
- CredWrite current-token/logon-context semantics: https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credwritea
- DPAPI CurrentUser and machine-scope distinction: https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata
