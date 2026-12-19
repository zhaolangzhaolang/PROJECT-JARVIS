"""Verify source-distribution runtime resources match canonical source files."""
from __future__ import annotations

import tarfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SDISTS = sorted((ROOT / "dist").glob("*.tar.gz"))
if len(SDISTS) != 1:
    raise SystemExit("expected exactly one source distribution in dist/")
sdist = SDISTS[0]

expected: dict[str, bytes] = {}
for folder, pattern in (("database", "[0-9][0-9][0-9]_*.sql"), ("schemas", "*.json")):
    for path in (ROOT / folder).glob(pattern):
        expected[f"{folder}/{path.name}"] = path.read_bytes()
if not expected:
    raise SystemExit("canonical runtime resource inventory is empty")

with tarfile.open(sdist, "r:gz") as archive:
    members = archive.getmembers()
    files: dict[str, tarfile.TarInfo] = {}
    for member in members:
        if not member.isfile():
            continue
        parts = PurePosixPath(member.name).parts
        if len(parts) < 2:
            continue
        relative = "/".join(parts[1:])
        if relative in expected:
            if relative in files:
                raise SystemExit(f"duplicate source-distribution member: {relative}")
            files[relative] = member

    missing = sorted(set(expected) - set(files))
    if missing:
        raise SystemExit(f"source distribution is missing canonical resources: {missing}")

    changed = []
    for relative, data in expected.items():
        stream = archive.extractfile(files[relative])
        if stream is None or stream.read() != data:
            changed.append(relative)
    if changed:
        raise SystemExit(f"source-distribution resources differ from canonical files: {changed}")

print(f"Verified {len(expected)} canonical runtime resources in {sdist.name}")
