# Windows Credential Manager Adapter Contract V0.1

## Status
Interface contract only. No Windows DLL loading, native calls, secret storage, or real credential access is implemented.

## Boundary
The adapter is a Windows-only implementation behind a narrow Core-owned protocol. It must not be imported by model adapters or exposed through plugin/tool APIs. On non-Windows systems, construction must fail closed with a stable unsupported-platform code; tests use an injected fake native API.

## Required operations
- `write(target, secret_buffer)`: write one generic credential for the current interactive user.
- `read(target, max_bytes)`: return a bounded mutable byte buffer to the Core resolver; reject missing, empty or oversized blobs.
- `delete(target)`: delete the exact generic credential target; distinguish not-found from native failure without exposing native text.
- `current_identity()`: return OS-derived user SID and logon-session identity evidence. Never accept these values as caller-provided authorization.

## Invariants
- Fixed namespace `PROJECT-JARVIS/Provider/<provider_id>`; provider ID is strictly validated before target construction.
- Generic credential type only; no domain password types; current user/logon context only.
- Maximum secret length 2,048 bytes at the application boundary (native platform maximum is 2,560 bytes).
- No secret values in return objects except the short-lived mutable read buffer consumed by the Core resolver.
- No secret values in exceptions, logs, audit, metrics, telemetry, crash reports or test failure messages.
- Native returned allocations are released exactly once with `CredFree`; temporary buffers are zeroed in `finally` as far as the runtime permits.
- The adapter never receives model content, a capability token, an approval object or a provider adapter reference.
- The adapter does not decide whether a provider/request is authorized. Core validates the one-shot permit and provider/binding revisions before invoking it.
- No fallback to DPAPI, plaintext files, environment variables, registry values or another user's credential context.

## Failure codes
Expose only stable codes such as `CREDENTIAL_PLATFORM_UNSUPPORTED`, `CREDENTIAL_IDENTITY_UNAVAILABLE`, `CREDENTIAL_NOT_FOUND`, `CREDENTIAL_SIZE_INVALID`, `CREDENTIAL_NATIVE_OPERATION_FAILED` and `CREDENTIAL_BUFFER_INVALID`. Do not include native error strings or secret-derived details.

## Test contract
Windows CI must exercise actual native APIs for current-user write/read/delete, missing entries, target separation, size boundaries, identity changes, native allocation cleanup, rotation interruption and delete failure. Linux tests validate Core behavior against a fake only and must not be described as Windows security validation.


## Contract prototype submitted
- Added `jarvis_core/windows_credential_manager.py` as a platform-guarded wrapper around an injected native API protocol; it performs no Windows DLL loading or native calls.
- The wrapper pins the user SID/logon-session identity at construction, checks it before every operation and passes the expected identity into each native call so the eventual native implementation can re-check it at the actual Cred* boundary.
- Writes accept mutable bytearrays only, enforce the 2,048-byte limit and wipe the adapter-owned temporary copy in `finally`. Reads return a bounded mutable bytearray for the Core resolver to consume; malformed returned buffers are wiped. Native exception details are replaced with stable non-secret codes.
- Cross-platform fake tests validate the wrapper only. They are not Windows OS security tests. The actual CredWriteW/CredReadW/CredDeleteW implementation remains unimplemented.
