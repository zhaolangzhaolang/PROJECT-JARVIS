"""Cross-platform contract tests and Windows Credential Manager integration tests."""
import hashlib
import sys
import unittest

from jarvis_core.key_vault import KeyVaultError
from jarvis_core.windows_credential_vault import WindowsCredentialManagerKeyVault


class FakeCredentialApi:
    def __init__(self):
        self.items = {}
        self.persist_values = []
        self.fail_write = False

    def write(self, target, blob, persist):
        if self.fail_write:
            raise KeyVaultError("KEY_VAULT_API_FAILURE:write:5")
        self.items[target] = bytes(blob)
        self.persist_values.append(persist)

    def read(self, target):
        value = self.items.get(target)
        return None if value is None else bytes(value)

    def delete(self, target):
        self.items.pop(target, None)


class WindowsCredentialVaultContractTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeCredentialApi()
        self.vault = WindowsCredentialManagerKeyVault(api=self.api)
        self.fingerprint = "sha256:" + "d" * 64
        self.private_key = bytes(range(32))

    def test_round_trip_uses_fingerprint_scoped_target(self):
        self.vault.store_private_key(self.fingerprint, self.private_key)
        self.assertEqual(self.vault.load_private_key(self.fingerprint), self.private_key)
        self.assertEqual(
            list(self.api.items),
            ["JARVIS/owner-private-key/" + self.fingerprint],
        )
        self.assertEqual(self.api.persist_values, [2])

    def test_existing_same_key_is_idempotent_but_different_key_is_rejected(self):
        self.vault.store_private_key(self.fingerprint, self.private_key)
        self.vault.store_private_key(self.fingerprint, self.private_key)
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_CREDENTIAL_EXISTS"):
            self.vault.store_private_key(self.fingerprint, b"x" * 32)

    def test_invalid_fingerprint_and_key_are_rejected(self):
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_FINGERPRINT_INVALID"):
            self.vault.load_private_key("../owner")
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_PRIVATE_KEY_INVALID"):
            self.vault.store_private_key(self.fingerprint, b"short")

    def test_missing_corrupt_and_deleted_credentials_fail_closed(self):
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_CREDENTIAL_NOT_FOUND"):
            self.vault.load_private_key(self.fingerprint)
        self.api.items["JARVIS/owner-private-key/" + self.fingerprint] = b"bad"
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_CREDENTIAL_CORRUPT"):
            self.vault.load_private_key(self.fingerprint)
        self.vault.delete_private_key(self.fingerprint)
        self.assertNotIn("JARVIS/owner-private-key/" + self.fingerprint, self.api.items)

    def test_write_failure_does_not_create_fake_credential(self):
        self.api.fail_write = True
        with self.assertRaisesRegex(KeyVaultError, "KEY_VAULT_API_FAILURE"):
            self.vault.store_private_key(self.fingerprint, self.private_key)
        self.assertEqual(self.api.items, {})


@unittest.skipUnless(sys.platform == "win32", "Windows Credential Manager integration only")
class WindowsCredentialVaultIntegrationTests(unittest.TestCase):
    def test_real_current_user_credential_round_trip_and_cleanup(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization

        private = Ed25519PrivateKey.generate()
        private_bytes = private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_bytes = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        fingerprint = "sha256:" + hashlib.sha256(public_bytes).hexdigest()
        vault = WindowsCredentialManagerKeyVault()
        try:
            vault.store_private_key(fingerprint, private_bytes)
            self.assertEqual(vault.load_private_key(fingerprint), private_bytes)
        finally:
            vault.delete_private_key(fingerprint)


if __name__ == "__main__":
    unittest.main()
