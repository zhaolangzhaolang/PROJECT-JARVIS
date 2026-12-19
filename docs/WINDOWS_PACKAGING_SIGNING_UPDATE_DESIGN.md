# Windows Desktop Packaging, Signing and Update Architecture V0.1

Status: architecture decision for the first Windows delivery. This is a design document, not a working installer. No desktop executable, MSIX manifest, package, signing identity or update service exists yet.

## 1. Decision

Adopt **MSIX packaged Win32 desktop application, full-trust / medium-integrity**, as the preferred first production packaging target. Keep packaging behind build/release interfaces so a Store submission or another signed installer can be adopted later without changing JARVIS Core protocols.

Why this fits JARVIS:
- Windows installs package contents into a protected package location and prevents normal runtime modification of installed files.
- Package integrity checks can block launch and trigger repair when package contents are tampered with.
- Package identity enables Windows integration points, including packaged desktop startup tasks.
- A packaged desktop process can run at medium integrity (full trust) when it needs normal desktop APIs. Do not claim this is an AppContainer sandbox.
- MSIX gives a consistent install/update/uninstall model and separates immutable application binaries from mutable user state.

The initial app is per-user. Do not install a Windows service or run Core elevated. JARVIS Core runs as the signed packaged user's process at standard-user integrity. Any future privileged operation requires a separate, explicit, narrowly scoped broker design and owner approval.

## 2. Process layout

Proposed package contents:

    JARVIS.msix
      Jarvis.Core.exe          # background coordinator / trusted launcher
      Jarvis.Desktop.exe       # user interface; child of Core
      Jarvis.NativeHost.dll    # reviewed native interop only
      runtime/                 # pinned runtime dependencies
      Assets/
      AppxManifest.xml

- The packaged startup task starts Jarvis.Core.exe after the user enables startup.
- Core owns SQLite, policy, approvals, audit, Credential Manager access and task lifecycle.
- Core starts the UI with CreateProcessW from the exact executable path inside the installed package, retains the process handle and binds the IPC session to that child PID.
- The UI receives no owner private key, bearer capability, database write handle or direct skill execution authority.
- UI communicates through the narrow local named-pipe protocol only.
- Core and UI are separate processes for fault isolation, but they share the same signed package publisher and package identity.
- Core must verify the expected package identity and executable location at startup. The package's protected install location and Windows package integrity enforcement are part of the trust chain; a path hash alone is not.

The initial package should use full-trust / medium integrity, not AppContainer, because the first version needs reviewed Windows desktop APIs, Credential Manager and controlled user-file access. This is not a sandbox. Skills/workers remain separately isolated and default-deny.

## 3. Mutable state and uninstall behavior

Never write runtime state into the MSIX install directory.

- SQLite DB, WAL, audit log, user preferences and non-secret artifacts: a dedicated per-user directory under LocalAppData, e.g. %LOCALAPPDATA%\\JARVIS\\.
- Private owner key: Windows Credential Manager, keyed by owner public-key fingerprint; never in package files, DB, backups, logs or UI process.
- Backups: separate encrypted backup location chosen by policy; test restore before release.
- Package upgrades must preserve user data. Package removal must not silently delete the only copy of user data. Provide an explicit export/backup step and document retention behavior.
- Do not store user workspaces or arbitrary user files inside the package's virtualized app data.
- Apply current-user ACLs to the JARVIS data directory; reject reparse-point redirection before security-sensitive file access.

The data directory layout and migration/backup contract must be implemented and tested before first user installation.

## 4. Startup and background behavior

Use the packaged desktop windows.startupTask extension for Jarvis.Core.exe, initially disabled unless the user explicitly enables startup in the app. The user remains in control through Windows Settings > Apps > Startup and Task Manager.

- First-run UI explains what starts at login and why; no hidden persistence.
- Core starts without showing a full window and exposes a tray/status surface only after UI implementation.
- Core has a bounded idle resource budget and no resident large local model.
- Startup failure is visible and recoverable; no endless restart loop.
- A user can disable startup and fully exit Core.
- Do not install a service, scheduled task, Run registry key or alternate persistence mechanism to bypass Windows startup controls.

## 5. Signing and trust

Separate three environments:

### Development
- Build unsigned binaries for unit tests.
- For local MSIX install tests, use a dedicated self-signed development certificate and explicitly trust it only on the test machine.
- Never reuse a development certificate for release.
- Never commit PFX/private keys or passwords to Git.

### CI verification
- Build on a pinned Windows runner and pinned toolchain.
- Run the complete Linux and Windows test suites.
- Validate AppxManifest schema, package identity, package file inventory, dependency inventory and version monotonicity.
- Produce SHA-256 digests and an SBOM for the exact release artifact.
- Test install, launch, upgrade, rollback/repair and uninstall in a clean Windows VM.
- Keep unsigned build artifacts clearly marked as non-installable/non-release.

### Release
Preferred public distribution: submit MSIX through Microsoft Store, where Microsoft signs the package after certification.
Alternative direct distribution: use a trusted production code-signing identity (for example Azure Artifact Signing where eligible, or a trusted OV code-signing CA). Eligibility, pricing and availability must be checked before choosing a vendor.
- Use OIDC/short-lived signing authorization where supported; otherwise use a protected signing service/HSM. No long-lived private signing key in GitHub repository or runner filesystem.
- Sign the final MSIX after all package contents are fixed; timestamp where supported.
- Verify the final signature, publisher identity, package identity and artifact digest after signing.
- Release only the exact artifact that passed verification. Do not rebuild after signing.
- Pin expected publisher identity in the release verification policy. Certificate rotation must be an explicit reviewed change; do not accept any generally trusted publisher.

## 6. Update and rollback policy

- Updates arrive only as signed MSIX packages from the approved release channel.
- Windows package deployment validates package signature/trust and package integrity.
- Core verifies version monotonicity and approved publisher/package identity before it treats a new package as eligible.
- Never self-update by overwriting a running executable or extracting an update into a writable directory.
- Preserve SQLite data through additive, transactional migrations with backup-before-migration and tested restore.
- If an update fails, rely on package deployment repair/rollback capabilities where available; never downgrade DB schema automatically without a tested migration path.
- A revoked signing identity blocks new updates and launches according to a documented recovery procedure; do not silently trust a replacement publisher.

## 7. Build pipeline gates

A release workflow must fail closed unless all gates pass:
1. Source revision is immutable and recorded.
2. Dependency versions are pinned/locked; no floating runtime downloads.
3. Linux and Windows tests pass.
4. Static checks and dependency/SBOM review pass.
5. Package manifest is schema-valid and requests only reviewed capabilities.
6. Package file inventory contains no private keys, test fixtures, debug tools, secrets or unreviewed executables.
7. All shipped executable code is included in the signed package and covered by its package integrity mechanism.
8. Signature and publisher identity verify.
9. Install/launch/upgrade/repair/uninstall smoke tests pass on a clean supported Windows VM.
10. Artifact digest, source revision, toolchain versions and signing identity are recorded in release provenance.

No signing secrets should be available to pull-request workflows. Only protected release branches/tags and authorized release jobs may request signing.

## 8. Security limitations and open decisions

- MSIX full-trust desktop apps run at normal medium integrity; packaging does not make the app a sandbox.
- A valid signature identifies a publisher and detects modification; it does not prove that signed code is bug-free or benign.
- Windows package integrity and protected install location are strong foundations, but runtime process injection and same-user compromise remain in scope.
- Package startup tasks are user-controlled and must not be bypassed.
- The initial design does not define a privileged service, automatic remote command channel, browser extension, auto-update daemon or skill execution sandbox.
- Decide final UI framework and packaging toolchain only after a minimal desktop shell prototype and compatibility tests.
- Confirm Microsoft Store publisher/account feasibility or direct-signing eligibility before spending money or selecting a signing vendor.

## 9. Acceptance tests before first install

- Install a development-signed MSIX on a clean Windows 11 VM only after explicit certificate trust.
- Verify package identity and exact installed executable paths.
- Verify package files are not writable by the standard user and tampering prevents launch/causes repair.
- Enable/disable startup via the supported user-controlled setting and verify behavior.
- Verify Core launches the UI with no shell, no user-controlled arguments and no inherited handles.
- Verify Core retains the child process handle and closes IPC when the UI exits.
- Verify UI cannot read Credential Manager owner private key or directly modify Core database.
- Verify package upgrade preserves DB, memory, owner key and user preferences.
- Verify uninstall/repair behavior and confirm user data backup/export remains available.
- Verify wrong publisher, altered package, downgraded version and unsigned update are rejected.

## 10. Microsoft references

- Packaging overview: https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/packaging/
- MSIX containerization and package integrity: https://learn.microsoft.com/en-us/windows/msix/msix-containerization-overview
- Packaged desktop app behavior: https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-behind-the-scenes
- Packaged desktop startup task: https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.startuptask
- MSIX signing overview: https://learn.microsoft.com/en-us/windows/msix/package/signing-package-overview
- Windows app code signing options: https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options
- SignTool and timestamping: https://learn.microsoft.com/en-us/windows/win32/seccrypto/using-signtool-to-sign-a-file