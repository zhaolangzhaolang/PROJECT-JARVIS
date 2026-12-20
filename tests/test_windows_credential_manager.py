"""Cross-platform contract tests; the fake is not Windows native validation."""
import unittest

from jarvis_core.windows_credential_manager import (
    CredentialManagerNativeApi,
    CredentialStoreError,
    CredentialStoreIdentity,
    WindowsCredentialManagerAdapter,
)


class FakeCredentialManager:
    def __init__(self):
        self.identity = CredentialStoreIdentity("S-1-5-21-test", "logon-1")
        self.values = {}
        self.fail_write = False
        self.fail_read = False
        self.fail_delete = False
        self.last_write_buffer = None

    def current_identity(self):
        return self.identity

    def write_generic(self, target, secret, *, expected_identity):
        if self.current_identity() != expected_identity:
            raise OSError("identity changed")
        if self.fail_write:
            raise OSError("must never leak native error")
        self.last_write_buffer = secret
        self.values[target] = bytearray(secret)

    def read_generic(self, target, *, expected_identity):
        if self.current_identity() != expected_identity:
            raise OSError("identity changed")
        if self.fail_read:
            raise OSError("secret-bearing native details")
        value = self.values.get(target)
        return None if value is None else bytearray(value)

    def delete_generic(self, target, *, expected_identity):
        if self.current_identity() != expected_identity:
            raise OSError("identity changed")
        if self.fail_delete:
            raise OSError("native delete detail")
        if target not in self.values:
            raise KeyError(target)
        del self.values[target]


class WindowsCredentialManagerContractTests(unittest.TestCase):
    def setUp(self):
        self.native = FakeCredentialManager()
        self.adapter = WindowsCredentialManagerAdapter(self.native, platform_name="nt")

    def test_non_windows_platform_is_rejected(self):
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_PLATFORM_UNSUPPORTED"):
            WindowsCredentialManagerAdapter(self.native, platform_name="posix")

    def test_invalid_native_api_is_rejected(self):
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_NATIVE_API_INVALID"):
            WindowsCredentialManagerAdapter(object(), platform_name="nt")

    def test_write_read_delete_round_trip(self):
        secret = bytearray(b"example-secret")
        self.adapter.write("provider_a", secret)
        self.assertEqual(self.native.values["PROJECT-JARVIS/Provider/provider_a"], secret)
        self.assertEqual(self.native.last_write_buffer, bytearray(len(secret)))
        loaded = self.adapter.read("provider_a")
        self.assertEqual(loaded, secret)
        self.adapter.delete("provider_a")
        self.assertEqual(self.native.values, {})

    def test_provider_targets_are_isolated(self):
        self.adapter.write("provider_a", bytearray(b"alpha"))
        self.adapter.write("provider_b", bytearray(b"bravo"))
        self.assertEqual(self.adapter.read("provider_a"), bytearray(b"alpha"))
        self.assertEqual(self.adapter.read("provider_b"), bytearray(b"bravo"))

    def test_invalid_provider_id_is_rejected(self):
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_PROVIDER_ID_INVALID"):
            self.adapter.read("../provider")

    def test_empty_or_oversized_secret_is_rejected(self):
        for secret in (bytearray(), bytearray(2049)):
            with self.subTest(size=len(secret)):
                with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_SIZE_INVALID"):
                    self.adapter.write("provider_a", secret)

    def test_immutable_secret_input_is_rejected(self):
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_SIZE_INVALID"):
            self.adapter.write("provider_a", b"immutable")

    def test_missing_credential_has_stable_code(self):
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_NOT_FOUND"):
            self.adapter.read("provider_a")

    def test_identity_change_blocks_read_write_and_delete(self):
        self.adapter.write("provider_a", bytearray(b"secret"))
        self.native.identity = CredentialStoreIdentity("S-1-5-21-other", "logon-2")
        for operation in (
            lambda: self.adapter.read("provider_a"),
            lambda: self.adapter.write("provider_a", bytearray(b"new")),
            lambda: self.adapter.delete("provider_a"),
        ):
            with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_IDENTITY_CHANGED"):
                operation()

    def test_native_failures_are_redacted(self):
        self.native.fail_write = True
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_NATIVE_OPERATION_FAILED") as caught:
            self.adapter.write("provider_a", bytearray(b"secret"))
        self.assertNotIn("native error", str(caught.exception))
        self.native.fail_write = False
        self.native.fail_read = True
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_NATIVE_OPERATION_FAILED") as caught:
            self.adapter.read("provider_a")
        self.assertNotIn("secret-bearing", str(caught.exception))
        self.native.fail_read = False
        self.adapter.write("provider_a", bytearray(b"secret"))
        self.native.fail_delete = True
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_NATIVE_OPERATION_FAILED") as caught:
            self.adapter.delete("provider_a")
        self.assertNotIn("native delete", str(caught.exception))

    def test_delete_missing_has_distinct_stable_code(self):
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_NOT_FOUND"):
            self.adapter.delete("provider_a")

    def test_invalid_native_read_buffer_is_wiped(self):
        bad = bytearray(b"x" * 2049)
        class BadRead(FakeCredentialManager):
            def read_generic(inner_self, target, *, expected_identity):
                return bad
        adapter = WindowsCredentialManagerAdapter(BadRead(), platform_name="nt")
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_SIZE_INVALID"):
            adapter.read("provider_a")
        self.assertEqual(bad, bytearray(2049))

    def test_identity_unavailable_fails_closed(self):
        class BrokenIdentity(FakeCredentialManager):
            def current_identity(inner_self):
                raise OSError("private detail")
        with self.assertRaisesRegex(CredentialStoreError, "CREDENTIAL_IDENTITY_UNAVAILABLE"):
            WindowsCredentialManagerAdapter(BrokenIdentity(), platform_name="nt")


if __name__ == "__main__":
    unittest.main()
