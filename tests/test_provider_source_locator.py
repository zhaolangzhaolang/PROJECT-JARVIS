import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.provider_endpoint_identity import ProviderEndpointIdentity
from jarvis_core.provider_source_locator import (
    ProviderSourceLocatorError,
    build_provider_source_locator,
)


def endpoint(url="https://docs.example.com/provider"):
    return ProviderEndpointIdentity.from_https_url(
        endpoint_id="provider-docs",
        provider_id="provider-main",
        endpoint_revision=3,
        url=url,
        tls_policy_id="tls-default",
        protocol_profile_id="evidence-source-v1",
        allowed_methods=frozenset({"POST"}),
    )


class ProviderSourceLocatorTests(unittest.TestCase):
    def test_same_origin_and_path_prefix_is_accepted(self):
        result = build_provider_source_locator(
            endpoint(), "https://DOCS.EXAMPLE.COM/provider/policy.pdf"
        )
        self.assertEqual(
            result.canonical_url,
            "https://docs.example.com/provider/policy.pdf",
        )
        self.assertEqual(result.path, "/provider/policy.pdf")
        self.assertEqual(result.endpoint_revision, 3)
        self.assertEqual(len(result.locator_sha256), 64)

    def test_default_port_is_canonicalized(self):
        result = build_provider_source_locator(
            endpoint(), "https://docs.example.com:443/provider/policy"
        )
        self.assertEqual(result.canonical_url, "https://docs.example.com/provider/policy")

    def test_locator_is_immutable(self):
        result = build_provider_source_locator(
            endpoint(), "https://docs.example.com/provider/policy"
        )
        with self.assertRaises(FrozenInstanceError):
            result.path = "/changed"

    def test_rejects_non_https_credentials_query_fragment_and_controls(self):
        for url in (
            "http://docs.example.com/provider/file",
            "https://user@docs.example.com/provider/file",
            "https://docs.example.com/provider/file?download=1",
            "https://docs.example.com/provider/file#page=1",
            "https://docs.example.com/provider/fi\nle",
        ):
            with self.subTest(url=url), self.assertRaises(ProviderSourceLocatorError):
                build_provider_source_locator(endpoint(), url)

    def test_rejects_other_origin_and_port(self):
        for url in (
            "https://evil.example.com/provider/file",
            "https://docs.example.com:8443/provider/file",
            "https://127.0.0.1/provider/file",
            "https://[::1]/provider/file",
        ):
            with self.subTest(url=url), self.assertRaises(ProviderSourceLocatorError):
                build_provider_source_locator(endpoint(), url)

    def test_path_prefix_requires_segment_boundary(self):
        for url in (
            "https://docs.example.com/provider-evil/file",
            "https://docs.example.com/other/file",
            "https://docs.example.com/provider/../secret",
            "https://docs.example.com/provider/%2e%2e/secret",
            "https://docs.example.com/provider/a%2fb",
            "https://docs.example.com//evil.example/path",
            "https://docs.example.com/provider\\secret",
        ):
            with self.subTest(url=url), self.assertRaises(ProviderSourceLocatorError):
                build_provider_source_locator(endpoint(), url)

    def test_digest_binds_endpoint_revision_and_exact_url(self):
        first = build_provider_source_locator(
            endpoint(), "https://docs.example.com/provider/policy"
        )
        second = build_provider_source_locator(
            endpoint("https://docs.example.com/provider-v2"),
            "https://docs.example.com/provider-v2/policy",
        )
        self.assertNotEqual(first.locator_sha256, second.locator_sha256)

    def test_requires_typed_endpoint_identity(self):
        with self.assertRaises(ProviderSourceLocatorError):
            build_provider_source_locator(object(), "https://docs.example.com/provider/file")


if __name__ == "__main__":
    unittest.main()
