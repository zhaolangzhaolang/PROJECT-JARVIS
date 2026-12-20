"""Windows-only integration tests against real current-session Cred*W APIs."""
import os
import unittest
import uuid
from jarvis_core.windows_credential_manager import WindowsCredentialManagerAdapter, CredentialStoreError
from jarvis_core.windows_credential_manager_native import WindowsCredentialManagerNativeApi

@unittest.skipUnless(os.name == "nt", "requires Windows Credential Manager")
class WindowsCredentialManagerNativeTests(unittest.TestCase):
    def setUp(self):
        self.native = WindowsCredentialManagerNativeApi()
        self.adapter = WindowsCredentialManagerAdapter(self.native)
        self.provider_id = "ci_" + uuid.uuid4().hex

    def tearDown(self):
        try:
            self.adapter.delete(self.provider_id)
        except CredentialStoreError:
            pass

    def test_real_current_session_write_read_delete(self):
        secret = bytearray(b"jarvis-ci-non-secret-fixture")
        self.adapter.write(self.provider_id, secret)
        loaded = self.adapter.read(self.provider_id)
        self.assertEqual(loaded, secret)
        for index in range(len(loaded)):
            loaded[index] = 0
        self.adapter.delete(self.provider_id)
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_NOT_FOUND"):
            self.adapter.read(self.provider_id)

    def test_native_identity_contains_sid_and_logon_session(self):
        identity = self.native.current_identity()
        self.assertTrue(identity.user_sid.startswith("S-1-"))
        self.assertTrue(identity.logon_session_id)
