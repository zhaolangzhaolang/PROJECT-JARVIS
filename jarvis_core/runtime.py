"""Read-only runtime diagnostics for the JARVIS Core prototype."""
from __future__ import annotations

import argparse
import hashlib
from importlib.resources import files as package_files
import json
import os
import sqlite3
import sys
import uuid
from pathlib import Path
from typing import Sequence
from jarvis_core.sqlite_store import Migration, apply_migrations, connect_database

VERSION = "0.1.0-dev"
MIGRATIONS_DIR = package_files("jarvis_core").joinpath("migrations")


class HealthError(RuntimeError):
    """A safe, user-displayable health-check failure."""


def expected_migrations(directory=MIGRATIONS_DIR) -> list[tuple[int, str, str]]:
    """Return ordered (version, filename, sha256) metadata from trusted SQL files."""
    if not directory.is_dir():
        raise HealthError("trusted migration directory is unavailable")
    files = sorted((item for item in directory.iterdir()
                    if item.is_file() and len(item.name) >= 8
                    and item.name[:3].isdigit() and item.name[3] == "_"
                    and item.name.endswith(".sql")), key=lambda item: item.name)
    if not files:
        raise HealthError("no trusted migration files were found")
    result: list[tuple[int, str, str]] = []
    for path in files:
        try:
            version = int(path.name.split("_", 1)[0])
            data = path.read_text(encoding="utf-8").encode("utf-8")
        except (OSError, ValueError) as exc:
            raise HealthError("trusted migration inventory is invalid") from exc
        if version < 1 or (result and version != result[-1][0] + 1):
            raise HealthError("trusted migration inventory has a version gap")
        result.append((version, path.name, hashlib.sha256(data).hexdigest()))
    return result


def check_database(path: str | Path, *, migrations_dir=MIGRATIONS_DIR) -> dict[str, object]:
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
        integrity = conn.execute("PRAGMA quick_check").fetchall()
        if not integrity or any(row[0] != "ok" for row in integrity):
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



def initialize_database(path: str | Path, *, migrations_dir=MIGRATIONS_DIR) -> dict[str, object]:
    """Explicitly create a new database and apply trusted migrations."""
    db_path = Path(path).expanduser()
    try:
        if not db_path.parent.is_dir():
            raise HealthError("database parent directory must already exist")
        if db_path.exists() or db_path.is_symlink():
            raise HealthError("database destination already exists; refusing to overwrite")
        metadata = expected_migrations(migrations_dir)
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(db_path), flags, 0o600)
        try:
            created_stat = os.fstat(fd)
            current_stat = db_path.stat()
            if (created_stat.st_dev, created_stat.st_ino) != (current_stat.st_dev, current_stat.st_ino):
                raise HealthError("database destination changed during creation")
        finally:
            os.close(fd)
    except HealthError:
        raise
    except (OSError, ValueError) as exc:
        raise HealthError("database destination could not be created safely") from exc

    conn = None
    try:
        conn = connect_database(str(db_path))
        migrations = [
            Migration(version, name, migrations_dir.joinpath(name).read_text(encoding="utf-8"))
            for version, name, _digest in metadata
        ]
        apply_migrations(conn, migrations)
        conn.close()
        conn = None
        return {
            "status": "initialized",
            "version": VERSION,
            "database": str(db_path.resolve()),
            "schema_version": metadata[-1][0],
            "migration_count": len(metadata),
        }
    except Exception as exc:
        if conn is not None:
            conn.close()
        try:
            current = db_path.stat()
            if (current.st_dev, current.st_ino) == (created_stat.st_dev, created_stat.st_ino):
                db_path.unlink()
                journal = Path(str(db_path) + "-journal")
                if journal.exists():
                    journal.unlink()
        except OSError:
            pass
        if isinstance(exc, HealthError):
            raise
        raise HealthError("database initialization failed; the newly created file was cleaned up when safe") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="jarvis-core", description="JARVIS Core diagnostic prototype")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="explicitly create a new database and apply trusted migrations")
    init.add_argument("--database", required=True, metavar="PATH",
                      help="explicit destination path; it must not already exist")
    health = commands.add_parser("health", help="read-only check of an existing database")
    health.add_argument("--database", required=True, metavar="PATH",
                        help="explicit path to an existing JARVIS SQLite database")
    diagnose = commands.add_parser(
        "diagnose", help="explicit, read-only Core readiness diagnostics; starts no services"
    )
    diagnose.add_argument("--database", required=True, metavar="PATH",
                          help="explicit path to an existing JARVIS SQLite database")
    diagnose.add_argument("--policy", required=True, metavar="PATH",
                          help="explicit path to a local JSON policy file (maximum 64 KiB)")
    recovery = commands.add_parser(
        "acquisition-recovery",
        help="read-only report of unresolved provider acquisition intents; starts no services",
    )
    recovery.add_argument("--database", required=True, metavar="PATH",
                          help="explicit path to an existing JARVIS SQLite database")
    recovery.add_argument("--limit", type=int, default=256,
                          help="maximum unresolved metadata items to display (1..256)")
    inbox = commands.add_parser(
        "approval-inbox", help="read-only metadata view of approval tickets; makes no decisions"
    )
    inbox.add_argument("--database", required=True, metavar="PATH",
                       help="explicit path to an existing JARVIS SQLite database")
    inbox.add_argument("--limit", type=int, default=50,
                       help="maximum approval items to display (1..256)")
    inbox.add_argument("--all", action="store_true",
                       help="include terminal tickets as well as pending approvals")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "init":
        try:
            result = initialize_database(args.database)
        except HealthError as exc:
            print(json.dumps({"status": "not_initialized", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 3
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if args.command == "approval-inbox":
        from dataclasses import asdict
        from datetime import datetime, timezone
        from jarvis_core.approval_inbox import (
            build_approval_inbox_snapshot,
        )
        from jarvis_core.sqlite_store import SQLiteTaskRepository
        if type(args.limit) is not int or not 1 <= args.limit <= 256:
            print(json.dumps({
                "status": "diagnostic_error",
                "error": "approval inbox limit must be between 1 and 256",
            }, ensure_ascii=False), file=sys.stderr)
            return 3
        conn = None
        try:
            check_database(args.database)
            db_path = Path(args.database).expanduser()
            if db_path.is_symlink() or not db_path.is_file():
                raise HealthError("database path must refer to an existing regular file")
            uri = db_path.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=2.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON")
            if conn.execute("PRAGMA query_only").fetchone()[0] != 1:
                raise HealthError("SQLite read-only mode could not be enforced")
            repository = SQLiteTaskRepository(conn)
            statuses = None if args.all else ("pending",)
            snapshot = build_approval_inbox_snapshot(
                repository,
                now=datetime.now(timezone.utc).isoformat(),
                limit=args.limit,
                statuses=statuses,
            )
            result = {
                "status": "items_available" if snapshot.items else "clear",
                "generated_at": snapshot.generated_at,
                "count": len(snapshot.items),
                "has_more": snapshot.has_more,
                "items": [asdict(item) for item in snapshot.items],
                "read_only": True,
                "decisions_made": False,
                "services_started": False,
            }
            encoded = json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        except (HealthError, OSError, sqlite3.Error, ValueError):
            print(json.dumps({
                "status": "diagnostic_error",
                "error": "database or approval inbox diagnostics are invalid or unavailable",
            }, ensure_ascii=False), file=sys.stderr)
            return 3
        finally:
            if conn is not None:
                conn.close()
        print(encoded)
        return 0
    if args.command == "acquisition-recovery":
        from jarvis_core.provider_acquisition_recovery import (
            ProviderAcquisitionRecoveryProjectionError,
            build_provider_acquisition_recovery_snapshot,
        )
        from jarvis_core.provider_acquisition_store import SQLiteProviderAcquisitionStore
        if type(args.limit) is not int or not 1 <= args.limit <= 256:
            print(json.dumps({
                "status": "diagnostic_error",
                "error": "recovery limit must be between 1 and 256",
            }, ensure_ascii=False), file=sys.stderr)
            return 3
        conn = None
        try:
            check_database(args.database)
            db_path = Path(args.database).expanduser()
            if db_path.is_symlink() or not db_path.is_file():
                raise HealthError("database path must refer to an existing regular file")
            uri = db_path.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=2.0)
            conn.execute("PRAGMA query_only = ON")
            if conn.execute("PRAGMA query_only").fetchone()[0] != 1:
                raise HealthError("SQLite read-only mode could not be enforced")
            snapshot = build_provider_acquisition_recovery_snapshot(
                SQLiteProviderAcquisitionStore(conn), limit=args.limit,
            )
            result = {
                "status": "attention_required" if snapshot.has_unresolved else "clear",
                "unresolved_count": snapshot.unresolved_count,
                "truncated": snapshot.truncated,
                "items": [
                    {
                        "request_id": item.request_id,
                        "provider_id": item.provider_id,
                        "endpoint_id": item.endpoint_id,
                        "endpoint_revision": item.endpoint_revision,
                        "evidence_id": item.evidence_id,
                        "evidence_revision": item.evidence_revision,
                        "method": item.method,
                        "created_at": item.created_at,
                        "state": item.status,
                    }
                    for item in snapshot.items
                ],
                "read_only": True,
                "services_started": False,
                "automatic_retry": False,
            }
            encoded = json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        except (HealthError, ProviderAcquisitionRecoveryProjectionError, OSError,
                sqlite3.Error, ValueError):
            print(json.dumps({
                "status": "diagnostic_error",
                "error": "database or recovery diagnostics are invalid or unavailable",
            }, ensure_ascii=False), file=sys.stderr)
            return 3
        finally:
            if conn is not None:
                conn.close()
        print(encoded)
        return 4 if result["status"] == "attention_required" else 0
    if args.command == "diagnose":
        from jarvis_core.runtime_composition import (
            CoreRuntimeComposition, RuntimeCompositionError,
        )
        from jarvis_core.diagnostic_report import (
            DiagnosticReportError, build_diagnostic_report, serialize_diagnostic_report,
        )
        try:
            runtime = CoreRuntimeComposition.from_explicit_paths(
                database_path=args.database, policy_path=args.policy,
            )
            correlation_id = "diagnostic_" + uuid.uuid4().hex[:24]
            result = runtime.start(correlation_id=correlation_id)
            report = build_diagnostic_report(
                result.snapshot, result.events, correlation_id=correlation_id,
            )
            encoded_report = serialize_diagnostic_report(report)
            runtime.stop()
        except (HealthError, RuntimeCompositionError, DiagnosticReportError, OSError, ValueError) as exc:
            print(json.dumps({
                "status": "diagnostic_error",
                "error": str(exc) if isinstance(exc, RuntimeCompositionError) else "diagnostic inputs are invalid or unavailable",
            }, ensure_ascii=False), file=sys.stderr)
            return 3
        print(encoded_report)
        return 0 if report["status"] == "ready" else 4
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
