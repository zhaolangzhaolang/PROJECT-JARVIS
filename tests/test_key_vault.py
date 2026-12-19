"""Tests for the owner private-key vault contract and in-memory test double."""
import unittest

from jarvis_core.key_vault import InMemoryKeyVault, KeyVault, KeyVaultError


class KeyVaultTests(unittest.TestCase):
    def test_fake_vault_round_trips_private_key_without_exposing_storage(self):
        vault = InMemoryKeyVault()
        self.assertIsInstance(vault, KeyVault)
        key = bytes(range(32))
        fingerprint = "sha256:" + "a" * 64
        vault.store_private_key(fingerprint, key)
        loaded = vault.load_private_key(fingerprint)
        self.assertEqual(loaded, key)
        self.assertIsNot(loaded, key)

    def test_fake_vault_rejects_invalid_key_and_duplicate_credential(self):
        vault = InMemoryKeyVault()
        fingerprint = "sha256:" + "b" * 64
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_PRIVATE_KEY_INVALID"):
            vault.store_private_key(fingerprint, b"too short")
        vault.store_private_key(fingerprint, b"x" * 32)
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_CREDENTIAL_EXISTS"):
            vault.store_private_key(fingerprint, b"y" * 32)

    def test_fake_vault_delete_and_missing_credential(self):
        vault = InMemoryKeyVault()
        fingerprint = "sha256:" + "c" * 64
        vault.store_private_key(fingerprint, b"z" * 32)
        vault.delete_private_key(fingerprint)
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_CREDENTIAL_NOT_FOUND"):
            vault.load_private_key(fingerprint)


if __name__ == "__main__":
    unittest.main()
