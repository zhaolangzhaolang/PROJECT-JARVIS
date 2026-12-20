"""Exercise a wheel installation without importing the source checkout."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--site", required=True, type=Path)
args = parser.parse_args()
site = args.site.resolve()
if not site.is_dir():
    raise SystemExit("installed wheel target directory is missing")

probe = r"""
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from jarvis_core.runtime import VERSION, check_database, expected_migrations, initialize_database
from jarvis_core.validation import _SCHEMA as protocol_schema
from jarvis_core.provenance import SCHEMA as provenance_schema
import jarvis_core.artifact_inspection
assert "Request" in protocol_schema["$defs"]
assert "TrustRoot" in provenance_schema["$defs"]
migrations = expected_migrations()
assert len(migrations) == 12, f"expected 12 migrations, got {len(migrations)}"
assert VERSION == "0.1.0-dev", VERSION
database = Path(sys.argv[2]) / "jarvis-installed-wheel.db"
initialized = initialize_database(database)
assert initialized["migration_count"] == 12, initialized
health = check_database(database)
assert health["status"] == "healthy", health
assert health["read_only"] is True, health
print(f"installed-wheel-ok version={VERSION} migrations={len(migrations)}")
"""
with tempfile.TemporaryDirectory(prefix="jarvis-wheel-smoke-") as work:
    result = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(site), work],
        cwd=work,
        env={key: value for key, value in os.environ.items()
             if key not in {"PYTHONPATH", "PYTHONHOME"}},
        text=True,
        capture_output=True,
        check=False,
    )
if result.returncode:
    raise SystemExit(
        "isolated installed-wheel probe failed\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
print(result.stdout.strip())
