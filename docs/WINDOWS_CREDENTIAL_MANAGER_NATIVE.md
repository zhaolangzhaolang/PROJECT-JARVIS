# Windows Credential Manager Native Adapter V0.1

## Status
The native implementation uses Windows CredWriteW, CredReadW, CredDeleteW, and CredFree. It is Windows-only and lazily loads Advapi32. Windows CI adds real current-session API integration tests.

## Persistence and identity
- Generic credentials only.
- CRED_PERSIST_SESSION scopes entries to the current logon session; no intentional persistence across logoff.
- Identity is derived from the current process token: user SID plus token AuthenticationId (logon-session LUID).
- Identity is checked by the adapter and again immediately before each native operation.
- No machine-wide credential sharing, DPAPI fallback, environment variable, registry, or plaintext-file fallback.

## Data handling
- Mutable bytearray input, bounded to 2,048 bytes.
- Native writes use a ctypes view over the adapter-owned temporary bytearray; the wrapper wipes that copy in finally.
- Native reads copy at most 2,048 bytes from the CredReadW allocation and always release the native allocation exactly once with CredFree.
- Python/runtime copies cannot be guaranteed to be erased; this is best-effort memory hygiene, not a secure-memory guarantee.
- Native errors are converted by the outer adapter to stable codes; native text is not exposed.

## Limitations
- Not protection against malware running as the same Windows user or code injection into JARVIS.
- No provider credential resolver, authorization permit consumption, rotation workflow, or Core runtime integration.
- Windows CI validates API round-trip on its ephemeral runner, not the user's workstation or every Windows configuration.
- No real provider key or external model request is used.
