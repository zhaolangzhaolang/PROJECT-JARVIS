"""Read-only runtime diagnostics for the JARVIS Core prototype."""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path
from typing import Sequence

VERSION = "0.1.0-dev"
REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
MIGRATIONS_DIR = REPOSITORY_ROOT / "database"


class HealthError(RuntimeError):
    """A safe, user-displayable health-check failure."""


def expected_migrations(directory: Path = MIGRATIONS_DIR) -> list[tuple[int, str, str]]:
    """Return ordered (version, filename, sha256) metadata from trusted SQL files."""
    if not directory.is_dir():
        raise HealthError("trusted migration directory is unavailable")
    files = sorted(directory.glob("[0-9][0-9][0-9]_*.sql"))
    if not files:
        raise HealthError("no trusted migration files were found")
    result: list[tuple[int, str, str]] = []
    for path in files:
        try:
            version = int(path.name.split("_", 1)[0])
            data = path.read_bytes()
        except (OSError, ValueError) as exc:
            raise HealthError("trusted migration inventory is invalid") from exc
        if version < 1 or (result and version != result[-1][0] + 1):
            raise HealthError("trusted migration inventory has a version gap")
        result.append((version, path.name, hashlib.sha256(data).hexdigest()))
    return result


def check_database(path: str | Path, *, migrations_dir: Path = MIGRATIONS_DIR) -> dict[str, object]:
    """Check an existing SQLite database without creating or modifying it."""
    db_path = Path(path).expanduser()
    try:
        if db_path.is_symlink() or not db_path.exists() or not db_path.is_file():
            raise HealthError("database path must refer to an existing regular file")
        expected = expected_migrations(migrations_dir)
        uri = db_path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    except HealthError:
        raise
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise HealthError("database cannot be opened read-only") from exc

    try:
        conn.execute("PRAGMA query_only = ON")
        if conn.execute("PRAGMA query_only").fetchone()[0] != 1:
            raise HealthError("SQLite read-only mode could not be enforced")
        integrity = conn.execute("PRAGMA quick_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise HealthError("SQLite integrity check failed")
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
        ).fetchone()
        if exists is None:
            raise HealthError("schema_migrations table is missing")
        rows = conn.execute(
            "SELECT version, name, checksum FROM schema_migrations ORDER BY version"
        ).fetchall()
        actual = [(int(row[0]), str(row[1]), str(row[2])) for row in rows]
        if actual != expected:
            raise HealthError("database migration history is missing, unexpected, or differs from trusted source")
        return {
            "status": "healthy",
            "version": VERSION,
            "database": str(db_path.resolve()),
            "schema_version": expected[-1][0],
            "migration_count": len(expected),
            "read_only": True,
        }
    except sqlite3.Error as exc:
        raise HealthError("database schema could not be read") from exc
    finally:
        conn.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="jarvis-core", description="JARVIS Core diagnostic prototype")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("version", help="print Core version")
    health = commands.add_parser("health", help="read-only check of an existing database")
    health.add_argument("--database", required=True, metavar="PATH",
                        help="explicit path to an existing JARVIS SQLite database")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(json.dumps({"version": VERSION}, ensure_ascii=False))
        return 0
    if args.command == "health":
        try:
            result = check_database(args.database)
        except HealthError as exc:
            print(json.dumps({"status": "unhealthy", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 3
        print(json.dumps(result, ensure_ascii=False))
        return 0
    parser.error("unsupported command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
