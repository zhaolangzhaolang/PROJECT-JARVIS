# Windows Named Pipe IPC Design and Implementation V0.1

Status: transport primitives implemented and CI-tested; not connected to a running Core service or desktop application. Not production-ready.

## 1. Purpose

Provide a local-only transport foundation between the JARVIS Core process and a future trusted Windows desktop shell. This channel is intended for narrow owner-facing local setup interactions. It is not a general remote API, a plugin interface, or a worker/skill transport.

The current implementation does not expose owner enrollment or dispatch any IPC operation.

## 2. Implemented transport controls

File: `jarvis_core/windows_named_pipe.py`

- Fixed pipe name: `\\.\pipe\JARVIS.Core.v1`; caller-supplied alternate names are rejected.
- Native Win32 `CreateNamedPipeW` through ctypes.
- Explicit protected DACL grants access only to the current Windows user SID and LocalSystem. No permissive default DACL is used.
- `PIPE_REJECT_REMOTE_CLIENTS` rejects remote pipe clients independently of the DACL.
- `FILE_FLAG_FIRST_PIPE_INSTANCE` prevents silently joining a pipe name that another process created first; creation fails closed if the name is already occupied.
- Single pipe instance, duplex message mode, blocking mode, bounded 64 KiB messages.
- After connection, `GetNamedPipeClientProcessId` must equal the expected PID supplied by the trusted launcher. A mismatch is disconnected and rejected.
- Read/write failures and oversized messages disconnect the client; the server instance accepts only one client.
- Native handles, token handles and allocated security descriptors are released through their corresponding Windows cleanup APIs.
- Strict UTF-8 JSON parser rejects duplicate object properties, NaN/Infinity, invalid UTF-8 and non-object top-level values.

## 3. Threat boundary

The DACL limits access to the current user and LocalSystem; remote clients are explicitly rejected. PID pinning narrows acceptance to the desktop process the trusted launcher expected.

PID pinning is not complete process authentication by itself. Before enabling this transport in the product, the launcher must:
- create the desktop child process itself;
- retain and monitor the child process handle for the entire IPC session;
- supply the PID from that process handle, not from a caller-controlled request;
- verify process liveness and avoid PID-reuse races;
- keep the Core listener and desktop launch sequence inside the trusted application boundary.

The current user DACL means other processes under the same Windows account can still attempt to connect and cause denial of service. A later hardening pass should consider adding the logon SID to the DACL to isolate terminal-service logon sessions, while retaining PID pinning.

## 4. Protocol boundary

The transport only carries bounded bytes. `parse_ipc_json_message` performs strict JSON decoding but does not authorize an operation.

Before any request dispatcher is added:
- define a versioned, closed IPC envelope schema;
- use a small explicit operation allowlist;
- bind every request to a short-lived Core-issued challenge;
- reject unknown fields, stale request IDs, replay and unexpected state transitions;
- ensure owner enrollment confirmation is rendered by the trusted desktop UI and is not accepted as a boolean supplied by a browser, model, plugin or skill;
- never send private-key bytes, bearer capabilities, SQLite connections or authenticated principal objects over this channel.

## 5. Important implementation gaps

- No Core service loop, client implementation, request dispatcher, desktop launcher or UI exists.
- The expected PID is an injected constructor parameter; there is no trusted launcher yet.
- Current operations are synchronous. `ConnectNamedPipe`, `ReadFile` and `WriteFile` may block. Production integration must use overlapped I/O or an equivalent cancellable design with explicit connection/read/write deadlines and shutdown cancellation.
- No process image signature verification or process-handle lifetime monitoring exists.
- Current DACL uses the current user SID plus LocalSystem; logon SID isolation is not implemented.
- Native CI smoke test verifies pipe creation, security descriptor construction and first-instance exclusion, not a full remote-client rejection or multi-process authenticated session.
- This transport is not yet wired to `OwnerEnrollmentCoordinator`; no enrollment endpoint is available.

## 6. Test evidence

- Cross-platform fake API tests cover fixed pipe naming, expected-PID pinning, client rejection, one-client behavior, bounded messages, disconnect on protocol failure and strict JSON parsing.
- Windows-native integration test creates the pipe with the explicit security descriptor and verifies first-instance exclusion.
- CI Run `50515989175`: Linux and Windows jobs succeeded; 267 tests ran on each platform. Linux skipped 17 Windows-only tests; the Windows job executed the native pipe smoke test.

## 7. Microsoft API references

- CreateNamedPipeW and PIPE_REJECT_REMOTE_CLIENTS: https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew
- Named Pipe Security and Access Rights: https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
- Named Pipes overview: https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes

## Logon-session DACL hardening

- Replaced the broad current-user SID ACE with the current logon-session SID (TokenGroups entry carrying SE_GROUP_LOGON_ID), plus LocalSystem. This narrows the pipe ACL across separate logon sessions belonging to the same Windows account.
- TokenGroups parsing honors native pointer alignment and validates the returned buffer length; missing/ambiguous logon SID fails closed.
- Added a Windows-native test that obtains and validates the current logon SID. CI Run `50516950599`: Linux and Windows succeeded; 268 tests on each platform (18 Windows-only skips on Linux).
- This does not authenticate the desktop executable or prevent same-session processes from attempting connection. A trusted launcher and process-handle pinning are still required.
