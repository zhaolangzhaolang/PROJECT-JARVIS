import unittest
from dataclasses import FrozenInstanceError, replace

from jarvis_core.provider_endpoint_identity import (
    EndpointIdentityError,
    EndpointIdentityTrustSnapshot,
    ProviderEndpointIdentity,
    endpoint_identity_is_verified,
)


def identity(url="https://api.example.com/v1"):
    return ProviderEndpointIdentity.from_https_url(
        endpoint_id="endpoint-main",
        provider_id="provider-main",
        endpoint_revision=1,
        url=url,
        tls_policy_id="tls-default",
        protocol_profile_id="chat-json-v1",
    )


class ProviderEndpointIdentityTests(unittest.TestCase):
    def test_canonical_https_identity_and_default_port(self):
        item = identity("https://API.Example.COM:443/v1/")
        self.assertEqual(item.hostname, "api.example.com")
        self.assertEqual(item.port, 443)
        self.assertEqual(item.path_prefix, "/v1")
        self.assertEqual(item.canonical_url, "https://api.example.com/v1")
        self.assertEqual(len(item.identity_sha256), 64)

    def test_non_default_port_is_explicit(self):
        item = identity("https://api.example.com:8443/v1")
        self.assertEqual(item.port, 8443)
        self.assertEqual(item.canonical_url, "https://api.example.com:8443/v1")
        with self.assertRaises(EndpointIdentityError):
            identity("https://api.example.com:0/v1")

    def test_idna_hostname_is_canonicalized(self):
        item = identity("https://bücher.example/api")
        self.assertEqual(item.hostname, "xn--bcher-kva.example")

    def test_identity_is_immutable_and_revision_bound(self):
        item = identity()
        with self.assertRaises(FrozenInstanceError):
            item.endpoint_revision = 2
        revised = replace(item, endpoint_revision=2)
        self.assertNotEqual(item.identity_sha256, revised.identity_sha256)

    def test_rejects_non_https_and_credentials(self):
        for url in (
            "http://api.example.com/v1",
            "https://user:pass@api.example.com/v1",
            "https://api.example.com/v1?debug=1",
            "https://api.example.com/v1#fragment",
        ):
            with self.subTest(url=url), self.assertRaises(EndpointIdentityError):
                identity(url)

    def test_rejects_ip_literals_and_ambiguous_hosts(self):
        for url in (
            "https://127.0.0.1/v1",
            "https://[::1]/v1",
            "https://api.example.com./v1",
            "https://api%2eexample.com/v1",
            "https://api.example.com\n.evil/v1",
        ):
            with self.subTest(url=url), self.assertRaises(EndpointIdentityError):
                identity(url)

    def test_rejects_ambiguous_paths(self):
        for url in (
            "https://api.example.com/a/../b",
            "https://api.example.com/a/%2e%2e/b",
            "https://api.example.com/a%2fb",
            "https://api.example.com//other-host",
            "https://api.example.com/a\\b",
        ):
            with self.subTest(url=url), self.assertRaises(EndpointIdentityError):
                identity(url)

    def test_rejects_unsupported_method_and_invalid_revision(self):
        with self.assertRaisesRegex(EndpointIdentityError, "ENDPOINT_METHOD_NOT_ALLOWED"):
            ProviderEndpointIdentity(
                "endpoint-main", "provider-main", 1, "api.example.com", 443, "/",
                "tls-default", "chat-json-v1", frozenset({"DELETE"}),
            )
        with self.assertRaisesRegex(EndpointIdentityError, "INVALID_ENDPOINT_REVISION"):
            ProviderEndpointIdentity(
                "endpoint-main", "provider-main", 0, "api.example.com", 443, "/",
                "tls-default", "chat-json-v1",
            )

    def test_get_and_head_are_explicitly_supported_methods(self):
        get_identity = ProviderEndpointIdentity(
            "endpoint-main", "provider-main", 1, "api.example.com", 443, "/",
            "tls-default", "evidence-source-v1", frozenset({"GET"}),
        )
        head_identity = replace(get_identity, allowed_methods=frozenset({"HEAD"}))
        self.assertEqual(get_identity.allowed_methods, frozenset({"GET"}))
        self.assertEqual(head_identity.allowed_methods, frozenset({"HEAD"}))

    def test_verification_requires_exact_digest_in_core_snapshot(self):
        item = identity()
        empty = EndpointIdentityTrustSnapshot(1, frozenset())
        exact = EndpointIdentityTrustSnapshot(2, frozenset({item.identity_sha256}))
        self.assertFalse(endpoint_identity_is_verified(item, empty))
        self.assertTrue(endpoint_identity_is_verified(item, exact))
        self.assertFalse(endpoint_identity_is_verified(replace(item, endpoint_revision=2), exact))

    def test_empty_trust_is_default_unknown_and_bad_snapshot_rejected(self):
        item = identity()
        empty = EndpointIdentityTrustSnapshot(1, frozenset())
        self.assertFalse(endpoint_identity_is_verified(item, empty))
        with self.assertRaises(EndpointIdentityError):
            EndpointIdentityTrustSnapshot(0, frozenset())


if __name__ == "__main__":
    unittest.main()
