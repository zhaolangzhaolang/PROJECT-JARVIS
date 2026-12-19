from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from jarvis_core.readiness import (
    ReadinessConfigurationError,
    database_readiness_check,
    policy_readiness_check,
    validate_policy_configuration,
)
from jarvis_core.runtime import initialize_database


class ReadinessAdapterTests(unittest.TestCase):
    def test_database_adapter_uses_explicit_read_only_health(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "jarvis.sqlite"
            initialize_database(db)
            before = db.read_bytes()
            mtime = db.stat().st_mtime_ns
            self.assertTrue(database_readiness_check(db)())
            self.assertEqual(db.read_bytes(), before)
            self.assertEqual(db.stat().st_mtime_ns, mtime)

    def test_database_adapter_missing_path_fails_closed_without_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "missing.sqlite"
            self.assertFalse(database_readiness_check(db)())
            self.assertFalse(db.exists())

    def test_database_adapter_does_not_discover_a_default_path(self):
        with tempfile.TemporaryDirectory() as directory:
            explicit = Path(directory) / "explicit.sqlite"
            called = []
            with mock.patch(
                "jarvis_core.readiness.check_database",
                side_effect=lambda path: called.append(path) or {
                    "status": "healthy", "read_only": True
                },
            ):
                self.assertTrue(database_readiness_check(explicit)())
            self.assertEqual(called, [explicit])

    def test_policy_snapshot_accepts_known_settings_and_detaches_input(self):
        source = {
            "require_approval_for_all": True,
            "blocked_operations": ["file.delete"],
        }
        check = policy_readiness_check(source)
        source["blocked_operations"].append("network.send")
        self.assertTrue(check())
        self.assertEqual(
            validate_policy_configuration({"require_approval_for_all": True}),
            {"require_approval_for_all": True},
        )

    def test_invalid_policy_configurations_are_rejected(self):
        invalid = (
            {"unknown_setting": True},
            {"allow_third_party": "yes"},
            {"allowed_operations": "file.read"},
            {"allowed_operations": ["bad operation"]},
            {"allowed_operations": ["file.read", "file.read"]},
            {
                "allowed_operations": ["file.read"],
                "blocked_operations": ["file.read"],
            },
            {"allow_l3_with_approval": float("nan")},
        )
        for policy in invalid:
            with self.subTest(policy=policy):
                with self.assertRaises(ReadinessConfigurationError):
                    validate_policy_configuration(policy)

    def test_policy_adapter_requires_explicit_mapping(self):
        with self.assertRaises(ReadinessConfigurationError):
            policy_readiness_check(None)  # type: ignore[arg-type]

    def test_policy_adapter_has_no_filesystem_side_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = set(root.iterdir())
            self.assertTrue(policy_readiness_check({"allow_third_party": False})())
            self.assertEqual(set(root.iterdir()), before)


if __name__ == "__main__":
    unittest.main()
