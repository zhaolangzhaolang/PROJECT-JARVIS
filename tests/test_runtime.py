"""Tests for the safe, read-only JARVIS Core runtime prototype."""
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jarvis_core.runtime import HealthError, VERSION, check_database, expected_migrations, initialize_database, main
from jarvis_core.sqlite_store import Migration, apply_migrations
from jarvis_core.provider_acquisition_store import (
    ProviderAcquisitionIntent, SQLiteProviderAcquisitionStore,
)

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS_DIR = ROOT / "database"
MIGRATION_FILES = sorted(MIGRATIONS_DIR.glob("[0-9][0-9][0-9]_*.sql"))


def create_database(path: Path) -> None:
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        migrations = [
            Migration(int(file.name.split("_", 1)[0]), file.name,
                      file.read_text(encoding="utf-8"))
            for file in MIGRATION_FILES
        ]
        apply_migrations(conn, migrations)
    finally:
        conn.close()


class RuntimeTests(unittest.TestCase):
    def test_packaged_migrations_match_source_checkout_byte_for_byte(self):
        self.assertEqual(expected_migrations(), expected_migrations(MIGRATIONS_DIR))
        self.assertEqual(len(expected_migrations()), len(MIGRATION_FILES))

    def test_version_does_not_touch_filesystem_or_database(self):
        with patch("jarvis_core.runtime.check_database", side_effect=AssertionError):
            with self.assertRaises(SystemExit) as caught:
                main(["--version"])
            self.assertEqual(caught.exception.code, 0)

    def test_health_requires_explicit_database_path(self):
        with self.assertRaises(SystemExit) as caught:
            main(["health"])
        self.assertEqual(caught.exception.code, 2)

    def test_missing_database_is_not_created(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "missing" / "jarvis.db"
            with self.assertRaises(HealthError):
                check_database(path)
            self.assertFalse(path.exists())
            self.assertFalse(path.parent.exists())

    def test_healthy_database_is_checked_read_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "jarvis.db"
            create_database(path)
            before = (path.read_bytes(), path.stat().st_mtime_ns)
            result = check_database(path)
            after = (path.read_bytes(), path.stat().st_mtime_ns)
            self.assertEqual(result["status"], "healthy")
            self.assertTrue(result["read_only"])
            self.assertEqual(result["migration_count"], len(MIGRATION_FILES))
            self.assertEqual(before, after)

    def test_migration_checksum_drift_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "jarvis.db"
            create_database(path)
            conn = sqlite3.connect(path)
            conn.execute("UPDATE schema_migrations SET checksum=? WHERE version=1", ("0" * 64,))
            conn.commit()
            conn.close()
            with self.assertRaises(HealthError):
                check_database(path)

    def test_missing_migration_table_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "empty.db"
            sqlite3.connect(path).close()
            with self.assertRaises(HealthError):
                check_database(path)

    def test_symlink_is_rejected(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "target.db"
            create_database(target)
            link = Path(temp) / "link.db"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symlink creation is not permitted")
            with self.assertRaises(HealthError):
                check_database(link)


    def test_explicit_init_creates_and_verifies_database(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "new" / "jarvis.db"
            path.parent.mkdir()
            result = initialize_database(path)
            self.assertEqual(result["status"], "initialized")
            self.assertEqual(result["migration_count"], len(MIGRATION_FILES))
            self.assertTrue(path.is_file())
            health = check_database(path)
            self.assertEqual(health["status"], "healthy")

    def test_init_refuses_to_overwrite_existing_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "existing.db"
            path.write_bytes(b"keep-this-file")
            before = path.read_bytes()
            with self.assertRaises(HealthError):
                initialize_database(path)
            self.assertEqual(path.read_bytes(), before)

    def test_init_does_not_create_missing_parent_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "missing" / "jarvis.db"
            with self.assertRaises(HealthError):
                initialize_database(path)
            self.assertFalse(path.parent.exists())
            self.assertFalse(path.exists())

    def test_init_cleans_up_new_database_when_migration_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            migrations = root / "migrations"
            migrations.mkdir()
            (migrations / "001_broken.sql").write_text("CREATE TABLE broken(id);\nINVALID SQL;\n", encoding="utf-8")
            path = root / "jarvis.db"
            with self.assertRaises(HealthError):
                initialize_database(path, migrations_dir=migrations)
            self.assertFalse(path.exists())

    def test_init_cli_requires_explicit_database_path(self):
        with self.assertRaises(SystemExit) as caught:
            main(["init"])
        self.assertEqual(caught.exception.code, 2)

    def test_init_cli_creates_database(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "jarvis.db"
            self.assertEqual(main(["init", "--database", str(path)]), 0)
            self.assertTrue(path.is_file())

    def test_cli_health_returns_nonzero_for_missing_database(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "missing.db"
            self.assertEqual(main(["health", "--database", str(path)]), 3)
            self.assertFalse(path.exists())


    def test_diagnose_cli_is_explicit_read_only_and_starts_no_services(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = root / "jarvis.db"
            policy = root / "policy.json"
            initialize_database(database)
            policy.write_text('{"require_approval_for_all": true}', encoding="utf-8")
            before = (database.read_bytes(), database.stat().st_mtime_ns)
            output = io.StringIO()
            with patch("sys.stdout", output):
                code = main(["diagnose", "--database", str(database), "--policy", str(policy)])
            self.assertEqual(code, 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["status"], "ready")
            self.assertEqual(result["checks"], {"core_clock": True, "database": True, "policy": True})
            self.assertTrue(result["read_only"])
            self.assertFalse(result["services_started"])
            self.assertEqual(before, (database.read_bytes(), database.stat().st_mtime_ns))

    def test_diagnose_missing_database_degrades_without_creating_it(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = root / "missing.db"
            policy = root / "policy.json"
            policy.write_text("{}", encoding="utf-8")
            output = io.StringIO()
            with patch("sys.stdout", output):
                code = main(["diagnose", "--database", str(database), "--policy", str(policy)])
            self.assertEqual(code, 4)
            result = json.loads(output.getvalue())
            self.assertEqual(result["status"], "degraded")
            self.assertFalse(database.exists())
            self.assertFalse(result["services_started"])

    def test_diagnose_requires_explicit_database_and_policy_paths(self):
        with self.assertRaises(SystemExit) as caught:
            main(["diagnose", "--database", "jarvis.db"])
        self.assertEqual(caught.exception.code, 2)

    def test_diagnose_invalid_policy_file_fails_without_startup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = root / "missing.db"
            policy = root / "policy.json"
            policy.write_text('{"unknown": true}', encoding="utf-8")
            errors = io.StringIO()
            with patch("sys.stderr", errors):
                code = main(["diagnose", "--database", str(database), "--policy", str(policy)])
            self.assertEqual(code, 3)
            self.assertIn("diagnostic_error", errors.getvalue())
            self.assertFalse(database.exists())


    def test_acquisition_recovery_cli_reports_clear_read_only_state(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "jarvis.db"
            initialize_database(database)
            before = (database.read_bytes(), database.stat().st_mtime_ns)
            output = io.StringIO()
            with patch("sys.stdout", output):
                code = main(["acquisition-recovery", "--database", str(database)])
            self.assertEqual(code, 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["status"], "clear")
            self.assertEqual(result["unresolved_count"], 0)
            self.assertEqual(result["items"], [])
            self.assertTrue(result["read_only"])
            self.assertFalse(result["services_started"])
            self.assertFalse(result["automatic_retry"])
            self.assertEqual(before, (database.read_bytes(), database.stat().st_mtime_ns))

    def test_acquisition_recovery_cli_reports_unresolved_without_sensitive_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "jarvis.db"
            initialize_database(database)
            conn = sqlite3.connect(database, isolation_level=None)
            store = SQLiteProviderAcquisitionStore(conn)
            digest = "a" * 64
            ref = "sha256:" + digest
            store.reserve(ProviderAcquisitionIntent(
                request_id="cli_recovery_1", idempotency_key="secret-idempotency-value",
                provider_id="provider.test", endpoint_id="endpoint.test",
                endpoint_revision=1, endpoint_identity_digest=ref,
                endpoint_trust_revision=1, evidence_id="evidence.test",
                evidence_revision=1, evidence_digest=ref, evidence_trust_revision=1,
                source_locator_digest=ref, request_plan_digest=ref,
                expected_source_sha256=digest, expected_media_type="text/plain",
                method="GET", created_at="2026-12-20T12:00:00Z",
            ))
            conn.close()
            before = (database.read_bytes(), database.stat().st_mtime_ns)
            output = io.StringIO()
            with patch("sys.stdout", output):
                code = main(["acquisition-recovery", "--database", str(database)])
            self.assertEqual(code, 4)
            result = json.loads(output.getvalue())
            self.assertEqual(result["status"], "attention_required")
            self.assertEqual(result["unresolved_count"], 1)
            self.assertEqual(result["items"][0]["request_id"], "cli_recovery_1")
            self.assertEqual(result["items"][0]["state"], "reserved")
            encoded = output.getvalue()
            self.assertNotIn("secret-idempotency-value", encoded)
            self.assertNotIn(digest, encoded)
            self.assertNotIn("source_locator_digest", encoded)
            self.assertNotIn("url", result["items"][0])
            self.assertEqual(before, (database.read_bytes(), database.stat().st_mtime_ns))

    def test_acquisition_recovery_cli_requires_explicit_path_and_bounds_limit(self):
        with self.assertRaises(SystemExit) as caught:
            main(["acquisition-recovery"])
        self.assertEqual(caught.exception.code, 2)
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "jarvis.db"
            initialize_database(database)
            errors = io.StringIO()
            with patch("sys.stderr", errors):
                code = main([
                    "acquisition-recovery", "--database", str(database), "--limit", "257"
                ])
            self.assertEqual(code, 3)
            self.assertIn("diagnostic_error", errors.getvalue())


    def test_approval_inbox_cli_is_read_only_and_defaults_to_pending(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "jarvis.db"
            initialize_database(database)
            before = (database.read_bytes(), database.stat().st_mtime_ns)
            output = io.StringIO()
            with patch("sys.stdout", output):
                code = main(["approval-inbox", "--database", str(database)])
            self.assertEqual(code, 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["status"], "clear")
            self.assertEqual(result["count"], 0)
            self.assertEqual(result["items"], [])
            self.assertTrue(result["read_only"])
            self.assertFalse(result["decisions_made"])
            self.assertFalse(result["services_started"])
            self.assertEqual(before, (database.read_bytes(), database.stat().st_mtime_ns))

    def test_approval_inbox_cli_requires_explicit_path_and_bounds_limit(self):
        with self.assertRaises(SystemExit) as caught:
            main(["approval-inbox"])
        self.assertEqual(caught.exception.code, 2)
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "jarvis.db"
            initialize_database(database)
            errors = io.StringIO()
            with patch("sys.stderr", errors):
                code = main(["approval-inbox", "--database", str(database), "--limit", "257"])
            self.assertEqual(code, 3)
            self.assertIn("diagnostic_error", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
