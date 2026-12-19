# Trusted Desktop Launcher and Process Supervision Design V0.1

Status: design only. No launcher executable, packaging pipeline, Authenticode verification, process supervisor or desktop application exists. The current pipe server accepts an injected expected PID and must not be enabled by an untrusted caller.

## 1. Goal

A trusted launcher must create the desktop process itself, retain the process handle returned by Windows, and provide the PID from that exact process creation result to the Core pipe server. This removes the current trust gap where a caller could supply an arbitrary PID.

The launcher is a narrow bootstrap component, not a general process automation tool. It launches exactly one pinned JARVIS desktop executable with no user-controlled command line.

## 2. Installation trust is a prerequisite

A process handle proves which process object was created; it does not prove that the executable was genuine. The executable must come from a protected installation.

Proposed production requirements:

- Install signed JARVIS binaries under a protected machine-wide directory (for example, Program Files), with modification restricted to Administrators/TrustedInstaller and read/execute for standard users.
- Do not treat a per-user writable directory, repository checkout, Downloads folder, temporary directory or user-provided path as a trusted desktop executable.
- Pin the expected Authenticode publisher identity and verify the executable signature before launch.
- Validate the install root and executable path; reject UNC paths, relative paths, reparse-point redirection and paths outside the pinned install root.
- Updates must be signed and installed by a privileged updater; do not update the executable in place from the running unprivileged Core process.
- A standalone SHA-256 check is not a complete trust mechanism because verifying a path and later launching it can create a time-of-check/time-of-use race. Protected installation ACLs and a trusted update chain are required.

Because the repository currently contains Python source rather than a signed desktop binary/package, these conditions cannot yet be satisfied. Do not implement a launcher that accepts an arbitrary executable path and calls it trusted.

## 3. Process creation contract

When the signed packaging/install chain exists, the native launcher should use CreateProcessW with:

- lpApplicationName set to the exact fully qualified executable path (never NULL).
- No caller-provided arguments; the first desktop shell should receive no command-line secrets or capabilities.
- bInheritHandles = FALSE; no handles are inherited.
- No ShellExecute, shell command, PowerShell, cmd.exe or PATH-based executable lookup.
- A minimal, explicitly constructed Unicode environment block and fixed working directory under the protected install root.
- A restrictive process/thread security descriptor where compatible with the desktop UI's needs.
- PROCESS_INFORMATION.hProcess retained for the full IPC session; the primary thread handle is closed after launch.
- The PID passed to the pipe server comes directly from PROCESS_INFORMATION.dwProcessId.

If a future child genuinely needs an inherited handle, use STARTUPINFOEX and PROC_THREAD_ATTRIBUTE_HANDLE_LIST to allow only explicitly reviewed handles. Default remains no inheritance.

## 4. Process supervision and PID lifetime

- Keep the original process handle open while the pipe session exists.
- Monitor process exit through the retained handle using WaitForSingleObject or a registered wait; query its exit status with GetExitCodeProcess.
- Never treat a PID alone as durable identity and never reopen a process by PID to recover identity after the original handle is lost.
- If the process exits, immediately close the IPC session and invalidate its expected PID.
- If the launcher restarts or loses the process handle, create a new child and a new pipe instance; do not adopt an existing process based only on its PID or image name.
- Shutdown should first request a graceful UI exit over a narrowly defined protocol. Forced termination is a last-resort policy decision, not the default cleanup behavior.
- The process handle is a lifetime anchor, not proof against code injection into the child. The protected binary, process mitigation policy and narrow IPC protocol remain important.

## 5. Pipe DACL and client verification

The named-pipe server now derives the current logon-session SID from the process token's TokenGroups and uses that SID plus LocalSystem in its protected DACL. This narrows access to the current interactive logon session instead of granting every logon session belonging to the same Windows account.

The server still independently:
- rejects remote clients;
- creates only the fixed first pipe instance;
- checks the connected client PID against the PID supplied by the trusted launcher;
- disconnects unexpected clients and protocol failures.

The logon SID is obtained from a group with SE_GROUP_LOGON_ID; failure or ambiguity must fail closed.

## 6. Required launch/session state machine

    NOT_STARTED
      -> VERIFY_INSTALLATION
      -> EXECUTABLE_TRUSTED
      -> CREATE_DESKTOP_PROCESS
      -> PROCESS_HANDLE_RETAINED
      -> CREATE_PIPE_FOR_EXACT_PID
      -> CONNECT_AND_VERIFY_PID
      -> SESSION_ACTIVE
      -> (CLIENT_EXIT | CORE_SHUTDOWN | PROTOCOL_FAILURE)
      -> CLOSE_PIPE_AND_HANDLES
      -> STOPPED

No IPC enrollment operation may be enabled before the session reaches SESSION_ACTIVE and the desktop UI has an independently trusted confirmation surface.

## 7. Required tests before production

- Refuse unsigned, wrong-publisher, expired/revoked signer and modified desktop binaries.
- Refuse executable paths outside the protected install root, UNC paths, reparse-point redirection and writable install directories.
- Prove the launcher passes the exact application path and no shell/arguments.
- Prove handle inheritance is disabled and no unintended handles appear in the child.
- Verify the PID is taken from the CreateProcess result and matches GetNamedPipeClientProcessId.
- Hold the process handle while the child exits; verify the monitor detects exit without reopening by PID.
- Simulate rapid process exit/PID reuse; a new process must never inherit the old session.
- Verify Core restart cannot adopt an existing same-name process or pipe.
- Verify the logon SID DACL blocks a second logon session for the same account.
- Verify graceful shutdown, timeout, cancellation and handle cleanup.

## 8. Microsoft API references

- CreateProcessW: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw
- Create processes and handle inheritance guidance: https://learn.microsoft.com/en-us/windows/win32/procthread/creating-processes
- GetTokenInformation: https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation
- TOKEN_GROUPS / SE_GROUP_LOGON_ID: https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-token_groups
- Process security and access rights: https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights


## Packaging trust prerequisite update

- Preferred first delivery target is MSIX packaged Win32 desktop app at full-trust/medium-integrity; the Core startup task launches Jarvis.Core.exe, which launches and supervises Jarvis.Desktop.exe from the protected package location.
- No elevated service, hidden persistence or arbitrary executable path. The package identity, Windows package integrity and protected install location form part of executable trust; Core still retains the UI process handle and binds IPC to that exact child.
- See docs/WINDOWS_PACKAGING_SIGNING_UPDATE_DESIGN.md for signing, data location, startup, update, release gates and acceptance tests.
