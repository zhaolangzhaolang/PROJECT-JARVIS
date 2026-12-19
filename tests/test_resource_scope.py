"""Typed resource identity and permission containment tests."""
import unittest

from jarvis_core.resource_scope import (
    canonicalize_filesystem_ref, canonicalize_url, resource_is_within_scope,
)
from jarvis_core.validation import CoreValidationError


class ResourceScopeTests(unittest.TestCase):
    def test_workspace_paths_are_case_and_separator_normalized(self):
        self.assertEqual(
            canonicalize_filesystem_ref("workspace:/Reports\\2026"),
            "workspace:/reports/2026",
        )

    def test_windows_drive_paths_are_case_insensitive_and_normalized(self):
        self.assertEqual(
            canonicalize_filesystem_ref("D:\\Work\\Reports"),
            "d:\\work\\reports",
        )

    def test_unc_paths_are_canonicalized(self):
        self.assertEqual(
            canonicalize_filesystem_ref("\\\\SERVER\\Share\\Reports"),
            "\\\\server\\share\\reports",
        )

    def test_relative_path_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "RESOURCE_IDENTITY_INVALID"):
            canonicalize_filesystem_ref("Work\\Reports")

    def test_parent_traversal_is_rejected(self):
        for value in ("workspace:/reports/../private", "D:\\Work\\..\\Private", "/work/../private"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(CoreValidationError, "RESOURCE_IDENTITY_INVALID"):
                    canonicalize_filesystem_ref(value)

    def test_alternate_data_stream_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "RESOURCE_IDENTITY_INVALID"):
            canonicalize_filesystem_ref("C:\\Work\\file.txt:secret")

    def test_reserved_device_names_are_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "RESOURCE_IDENTITY_INVALID"):
            canonicalize_filesystem_ref("C:\\Work\\NUL.txt")

    def test_workspace_scope_contains_descendants_not_siblings(self):
        self.assertTrue(resource_is_within_scope(
            "filesystem.read", "workspace:/reports/2026/q4.csv", "workspace:/reports"))
        self.assertFalse(resource_is_within_scope(
            "filesystem.read", "workspace:/reports-old/q4.csv", "workspace:/reports"))

    def test_windows_scope_uses_path_components_not_string_prefix(self):
        self.assertTrue(resource_is_within_scope(
            "filesystem.read", "D:\\Work\\Reports\\q4.csv", "D:\\Work\\Reports"))
        self.assertFalse(resource_is_within_scope(
            "filesystem.read", "D:\\Work\\Reports-old\\q4.csv", "D:\\Work\\Reports"))

    def test_mixed_path_flavours_do_not_match(self):
        self.assertFalse(resource_is_within_scope(
            "filesystem.read", "D:\\Work\\file.txt", "/Work"))

    def test_url_normalizes_host_default_port_and_query_order(self):
        self.assertEqual(
            canonicalize_url("HTTPS://Example.COM:443/b?z=2&a=1"),
            "https://example.com/b?query_sha256=" + __import__("hashlib").sha256(b"a=1&z=2").hexdigest(),
        )

    def test_url_port_zero_is_preserved(self):
        self.assertTrue(canonicalize_url("http://example.com:0/").startswith("http://example.com:0/"))

    def test_url_encoded_parent_traversal_is_rejected(self):
        with self.assertRaisesRegex(CoreValidationError, "RESOURCE_IDENTITY_INVALID"):
            canonicalize_url("https://example.com/a/%2e%2e/private")

    def test_url_query_values_are_not_persisted_in_identity(self):
        identity=canonicalize_url("https://example.com/path?access_token=very-secret")
        self.assertNotIn("very-secret", identity)
        self.assertIn("query_sha256=", identity)

    def test_url_credentials_and_fragments_are_rejected(self):
        for value in ("https://user:pass@example.com/a", "https://example.com/a#fragment"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(CoreValidationError, "RESOURCE_IDENTITY_INVALID"):
                    canonicalize_url(value)

    def test_url_scope_requires_exact_canonical_identity(self):
        self.assertTrue(resource_is_within_scope(
            "network.https", "https://EXAMPLE.com:443/a?b=2&a=1",
            "https://example.com/a?a=1&b=2"))
        self.assertFalse(resource_is_within_scope(
            "network.https", "https://example.com/a/child",
            "https://example.com/a"))
