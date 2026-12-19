# MSIX packaging prototype

This directory is a **non-installing design/validation skeleton**, not a usable package.

- `AppxManifest.xml` defines two future packaged Win32 applications: `Jarvis.Core.exe` and `Jarvis.Desktop.exe`.
- Package identity and publisher are explicit placeholders. Do not replace them until the distribution route and publisher identity are approved.
- The Core startup task is disabled by default. The manifest declares no optional capabilities.
- Referenced executables and logo assets do not exist yet. No MSIX is built, signed, installed, or trusted by this prototype.
- The Windows CI job performs structural checks and confirms the Windows SDK MakeAppx tool is present. Actual MakeAppx packaging and schema validation must be added only when real reviewed binaries and assets exist.

Do not create or trust a development certificate on the user's computer. Any future install test must run in a disposable Windows VM with an isolated development certificate.
