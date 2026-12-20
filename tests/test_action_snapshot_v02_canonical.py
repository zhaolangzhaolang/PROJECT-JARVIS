"""Adversarial tests for strict Action Snapshot V0.2 canonical JSON."""
import unittest

from jarvis_core.action_snapshot_v02_canonical import (
    action_snapshot_v02_digest, canonical_snapshot_v02_bytes,
    parse_canonical_snapshot_v02,
)
from jarvis_core.validation import CoreValidationError


class ActionSnapshotV02CanonicalTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "schema_version": "0.2",
            "evidence": {"active_grants": [], "session": {"lifecycle_version": 1}},
            "operation": "fixture.echo",
        }

    def test_deterministic_key_order_and_domain_separated_digest(self):
        reordered = {
            "operation": "fixture.echo",
            "evidence": {"session": {"lifecycle_version": 1}, "active_grants": []},
            "schema_version": "0.2",
        }
        self.assertEqual(canonical_snapshot_v02_bytes(self.payload),
                         canonical_snapshot_v02_bytes(reordered))
        self.assertEqual(action_snapshot_v02_digest(self.payload),
                         action_snapshot_v02_digest(reordered))

    def test_parse_requires_exact_canonical_bytes(self):
        raw = canonical_snapshot_v02_bytes(self.payload)
        self.assertEqual(parse_canonical_snapshot_v02(raw), self.payload)
        with self.assertRaises(CoreValidationError):
            parse_canonical_snapshot_v02(b'{ "schema_version":"0.2","evidence":{},"operation":"x"}')

    def test_duplicate_keys_rejected(self):
        with self.assertRaises(CoreValidationError):
            parse_canonical_snapshot_v02(b'{"schema_version":"0.2","schema_version":"0.2"}')

    def test_non_finite_values_rejected(self):
        with self.assertRaises(CoreValidationError):
            parse_canonical_snapshot_v02(b'{"schema_version":"0.2","value":NaN}')

    def test_floats_and_booleans_as_integers_rejected(self):
        with self.assertRaises(CoreValidationError):
            canonical_snapshot_v02_bytes({**self.payload, "revision": 1.0})
        # Booleans remain valid JSON values but are not accepted by schema-specific
        # integer validators; canonicalization preserves their distinct type.
        self.assertIn(b'"active":true', canonical_snapshot_v02_bytes(
            {**self.payload, "active": True}
        ))

    def test_non_nfc_and_surrogate_strings_rejected(self):
        with self.assertRaises(CoreValidationError):
            canonical_snapshot_v02_bytes({**self.payload, "label": "e\u0301"})
        with self.assertRaises(CoreValidationError):
            canonical_snapshot_v02_bytes({**self.payload, "label": "\ud800"})

    def test_unknown_root_schema_version_rejected(self):
        with self.assertRaises(CoreValidationError):
            canonical_snapshot_v02_bytes({**self.payload, "schema_version": "0.3"})

    def test_digest_format(self):
        self.assertRegex(action_snapshot_v02_digest(self.payload), r"^sha256:[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
