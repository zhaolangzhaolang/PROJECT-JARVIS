"""Fail-closed structural checks for the non-installing MSIX manifest prototype."""
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

MANIFEST = Path(__file__).resolve().parents[1] / "packaging" / "msix" / "AppxManifest.xml"
NS = {
    "p": "http://schemas.microsoft.com/appx/manifest/foundation/windows10",
    "uap": "http://schemas.microsoft.com/appx/manifest/uap/windows10",
}
ALLOWED_CAPABILITIES = set()


def main() -> int:
    root = ET.parse(MANIFEST).getroot()
    if root.tag != f"{{{NS['p']}}}Package":
        raise SystemExit("Unexpected package root namespace")

    identity = root.find("p:Identity", NS)
    if identity is None:
        raise SystemExit("Package Identity is required")
    if identity.get("Name") != "PROJECTJARVIS_PLACEHOLDER":
        raise SystemExit("Unexpected package identity; review before changing")
    if identity.get("Publisher") != "CN=JARVIS-PUBLISHER-NOT-SELECTED":
        raise SystemExit("Publisher must remain an explicit unselected placeholder")
    if identity.get("Version") != "0.1.0.0":
        raise SystemExit("Prototype version must be four-part numeric")

    apps = root.findall("p:Applications/p:Application", NS)
    app_ids = {app.get("Id") for app in apps}
    if app_ids != {"JarvisCore", "JarvisDesktop"}:
        raise SystemExit(f"Unexpected application declarations: {app_ids}")

    core = next(app for app in apps if app.get("Id") == "JarvisCore")
    startup = core.findall("p:Extensions/uap:Extension", NS)
    matches = [
        ext.find("uap:StartupTask", NS)
        for ext in startup
        if ext.get("Category") == "windows.startupTask"
    ]
    if len(matches) != 1 or matches[0] is None:
        raise SystemExit("Core must declare exactly one packaged startup task")
    if matches[0].get("Enabled") != "false":
        raise SystemExit("Startup task must be disabled by default")

    capabilities = root.findall(f"{{{NS['p']}}}Capabilities/*")
    unexpected = [node.tag for node in capabilities]
    if unexpected:
        raise SystemExit(f"Capabilities require explicit review; found: {unexpected}")
    print("MSIX manifest structural validation passed (prototype only; not installable).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
