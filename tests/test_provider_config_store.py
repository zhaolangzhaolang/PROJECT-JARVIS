"""Tests for durable, non-secret provider configuration snapshots."""
import sqlite3
import unittest

from jarvis_core.provider_config_store import (
    ProviderConfigStoreError, SQLiteProviderConfigStore,
)
from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass


MIGRATION = """
CREATE TABLE provider_config_state (
 singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),
 revision INTEGER NOT NULL CHECK(revision>=0)
);
INSERT INTO provider_config_state VALUES(1,0);
CREATE TABLE model_provider_configs (
 provider_id TEXT PRIMARY KEY,
 config_json TEXT NOT NULL CHECK(json_valid(config_json)),
 config_revision INTEGER NOT NULL CHECK(config_revision>=1)
);
"""


class ProviderConfigStoreTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(MIGRATION)
        self.store = SQLiteProviderConfigStore(self.conn)

    def tearDown(self):
        self.conn.close()

    def provider(self, **changes):
        values = dict(
            provider_id="local_test",
            endpoint_class=ProviderEndpointClass.LOCAL,
            model_ids=("model_a",),
            capabilities=frozenset({"structured_output"}),
            modalities=frozenset({"text"}),
            credential_ref="vault_ref_1",
        )
        values.update(changes)
        return ModelProvider(**values)

    def test_empty_snapshot_and_round_trip_omit_credential_reference(self):
        self.assertEqual(self.store.load().revision, 0)
        saved = self.store.replace_snapshot((self.provider(),), expected_revision=0)
        loaded = self.store.load()
        self.assertEqual(saved.revision, 1)
        self.assertEqual(loaded.providers[0].provider_id, "local_test")
        self.assertIsNone(loaded.providers[0].credential_ref)
        raw = self.conn.execute("SELECT config_json FROM model_provider_configs").fetchone()[0]
        self.assertNotIn("vault_ref_1", raw)
        self.assertNotIn("credential", raw)


    def test_corrupt_provider_id_binding_fails_closed(self):
        self.store.replace_snapshot((self.provider(),), expected_revision=0)
        self.conn.execute(
            "UPDATE model_provider_configs SET provider_id='different_id'"
        )
        with self.assertRaises(ProviderConfigStoreError) as caught:
            self.store.load()
        self.assertEqual(caught.exception.code, "PROVIDER_CONFIG_ID_MISMATCH")

    def test_corrupt_provider_revision_binding_fails_closed(self):
        self.store.replace_snapshot((self.provider(),), expected_revision=0)
        self.conn.execute(
            "UPDATE model_provider_configs SET config_revision=99"
        )
        with self.assertRaises(ProviderConfigStoreError) as caught:
            self.store.load()
        self.assertEqual(caught.exception.code, "PROVIDER_CONFIG_REVISION_MISMATCH")

    def test_compare_and_swap_rejects_stale_revision_without_mutation(self):
        self.store.replace_snapshot((self.provider(),), expected_revision=0)
        with self.assertRaises(ProviderConfigStoreError) as caught:
            self.store.replace_snapshot((), expected_revision=0)
        self.assertEqual(caught.exception.code, "PROVIDER_CONFIG_REVISION_CONFLICT")
        self.assertEqual(self.store.load().revision, 1)
        self.assertEqual(len(self.store.load().providers), 1)

    def test_duplicate_provider_ids_rejected_before_transaction(self):
        with self.assertRaises(ProviderConfigStoreError) as caught:
            self.store.replace_snapshot((self.provider(), self.provider()), expected_revision=0)
        self.assertEqual(caught.exception.code, "PROVIDER_CONFIG_DUPLICATE_ID")

    def test_invalid_provider_shape_rejected(self):
        with self.assertRaises(ProviderConfigStoreError):
            self.store.replace_snapshot([self.provider()], expected_revision=0)

    def test_atomic_replace_rolls_back_on_insert_failure(self):
        self.store.replace_snapshot((self.provider(),), expected_revision=0)
        self.conn.execute("""
            CREATE TRIGGER reject_config BEFORE INSERT ON model_provider_configs
            BEGIN SELECT RAISE(ABORT, 'blocked'); END
        """)
        with self.assertRaises(ProviderConfigStoreError):
            self.store.replace_snapshot((self.provider(provider_id="second_local"),), expected_revision=1)
        self.assertEqual(self.store.load().revision, 1)
        self.assertEqual(len(self.store.load().providers), 1)
