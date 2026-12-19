"""Verify that a built wheel contains byte-identical trusted SQL migrations."""
from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--wheel", type=Path)
args = parser.parse_args()
WHEELS = [args.wheel.resolve()] if args.wheel else sorted((ROOT / "dist").glob("*.whl"))
if len(WHEELS) != 1 or not WHEELS[0].is_file():
    raise SystemExit("expected exactly one existing wheel (in dist/ or via --wheel)")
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
source_schemas = ROOT / "schemas"
expected_schemas = {
    path.name: path.read_bytes()
    for path in source_schemas.glob("*.json")
}
with zipfile.ZipFile(wheel) as archive:
    packaged_schemas = {
        Path(name).name: archive.read(name)
        for name in archive.namelist()
        if name.startswith("jarvis_core/schemas/") and name.endswith(".json")
    }
if not expected_schemas or packaged_schemas != expected_schemas:
    missing = sorted(set(expected_schemas) - set(packaged_schemas))
    extra = sorted(set(packaged_schemas) - set(expected_schemas))
    changed = sorted(name for name in set(expected_schemas) & set(packaged_schemas)
                     if expected_schemas[name] != packaged_schemas[name])
    raise SystemExit(
        f"wheel schema resources mismatch; missing={missing}, extra={extra}, changed={changed}"
    )
print(
    f"Verified {len(packaged)} byte-identical migrations and "
    f"{len(packaged_schemas)} byte-identical schemas in {wheel.name}"
)
