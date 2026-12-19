"""Rebuild, install and exercise a wheel built from the source distribution."""
from __future__ import annotations

import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDISTS = sorted((ROOT / "dist").glob("*.tar.gz"))
if len(SDISTS) != 1:
    raise SystemExit("expected exactly one source distribution in dist/")

with tempfile.TemporaryDirectory(prefix="jarvis-sdist-rebuild-") as temporary:
    work = Path(temporary)
    source_dir = work / "source"
    source_dir.mkdir()
    with tarfile.open(SDISTS[0], "r:gz") as archive:
        archive.extractall(source_dir, filter="data")

    roots = [path for path in source_dir.iterdir() if path.is_dir() and (path / "pyproject.toml").is_file()]
    if len(roots) != 1:
        raise SystemExit("source distribution must contain exactly one project root")
    project = roots[0]
    wheels = work / "wheels"
    wheels.mkdir()
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(wheels), str(project)],
        check=True,
    )
    built = sorted(wheels.glob("*.whl"))
    if len(built) != 1:
        raise SystemExit("expected exactly one wheel rebuilt from the sdist")

    subprocess.run(
        [sys.executable, str(ROOT / "scripts/validate_wheel_resources.py"), "--wheel", str(built[0])],
        cwd=ROOT,
        check=True,
    )
    site = work / "installed"
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--target", str(site), str(built[0])],
        check=True,
    )
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/validate_installed_wheel.py"), "--site", str(site)],
        cwd=ROOT,
        check=True,
    )

print(f"Successfully rebuilt and exercised {built[0].name} from {SDISTS[0].name}")
