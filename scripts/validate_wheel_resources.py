"""Verify that a built wheel contains byte-identical trusted SQL migrations."""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WHEELS = sorted((ROOT / "dist").glob("*.whl"))
if len(WHEELS) != 1:
    raise SystemExit("expected exactly one wheel in dist/")
wheel = WHEELS[0]
source_dir = ROOT / "database"
expected = {
    path.name: path.read_bytes()
    for path in source_dir.glob("[0-9][0-9][0-9]_*.sql")
}
if not expected:
    raise SystemExit("source migration inventory is empty")
with zipfile.ZipFile(wheel) as archive:
    packaged = {
        Path(name).name: archive.read(name)
        for name in archive.namelist()
        if name.startswith("jarvis_core/migrations/") and name.endswith(".sql")
    }
if packaged != expected:
    missing = sorted(set(expected) - set(packaged))
    extra = sorted(set(packaged) - set(expected))
    changed = sorted(name for name in set(expected) & set(packaged)
                     if expected[name] != packaged[name])
    raise SystemExit(
        f"wheel migration resources mismatch; missing={missing}, extra={extra}, changed={changed}"
    )
print(f"Verified {len(packaged)} byte-identical migration resources in {wheel.name}")
