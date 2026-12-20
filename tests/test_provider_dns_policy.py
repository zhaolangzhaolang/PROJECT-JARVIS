import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.provider_endpoint_identity import ProviderEndpointIdentity
from jarvis_core.provider_source_locator import build_provider_source_locator
from jarvis_core.provider_dns_policy import (
    MAX_DNS_ANSWERS,
    ProviderDnsPolicyError,
    ProviderDnsResolutionSnapshot,
    resolve_and_validate_provider_dns,
    validate_provider_dns_answers,
)


def setup_identity_and_locator():
    identity = ProviderEndpointIdentity.from_https_url(
        endpoint_id="provider-docs",
        provider_id="provider-main",
        endpoint_revision=3,
        url="https://docs.example.com/provider",
        tls_policy_id="tls-default",
        protocol_profile_id="evidence-source-v1",
    )
    locator = build_provider_source_locator(
        identity, "https://docs.example.com/provider/policy"
    )
    return identity, locator


class FakeResolver:
    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def resolve_all(self, hostname):
        self.calls.append(hostname)
        if isinstance(self.answers, Exception):
            raise self.answers
        return self.answers


class ProviderDnsPolicyTests(unittest.TestCase):
    def test_accepts_complete_public_ipv4_ipv6_answer_set(self):
        identity, locator = setup_identity_and_locator()
        snapshot = validate_provider_dns_answers(
            identity, locator, ("8.8.8.8", "2001:4860:4860::8888")
        )
        self.assertEqual(snapshot.hostname, "docs.example.com")
        self.assertEqual(
            tuple(item.address for item in snapshot.addresses),
            ("8.8.8.8", "2001:4860:4860::8888"),
        )
        self.assertEqual(snapshot.locator_sha256, locator.locator_sha256)

    def test_rejects_entire_mixed_answer_set_instead_of_filtering(self):
        identity, locator = setup_identity_and_locator()
        for unsafe in ("127.0.0.1", "10.0.0.1", "169.254.1.1", "::1", "fc00::1"):
            with self.subTest(unsafe=unsafe), self.assertRaisesRegex(
                ProviderDnsPolicyError, "DNS_ANSWER_SET_REJECTED"
            ):
                validate_provider_dns_answers(
                    identity, locator, ("8.8.8.8", unsafe)
                )

    def test_rejects_empty_oversized_duplicate_and_non_tuple_sets(self):
        identity, locator = setup_identity_and_locator()
        bad_sets = (
            (),
            tuple("8.8.8.8" for _ in range(MAX_DNS_ANSWERS + 1)),
            ("8.8.8.8", "8.8.8.8"),
            ["8.8.8.8"],
        )
        for answers in bad_sets:
            with self.subTest(answers=answers), self.assertRaises(ProviderDnsPolicyError):
                validate_provider_dns_answers(identity, locator, answers)

    def test_rejects_locator_from_another_endpoint_revision(self):
        identity, locator = setup_identity_and_locator()
        other = ProviderEndpointIdentity.from_https_url(
            endpoint_id="provider-docs",
            provider_id="provider-main",
            endpoint_revision=4,
            url="https://docs.example.com/provider",
            tls_policy_id="tls-default",
            protocol_profile_id="evidence-source-v1",
        )
        with self.assertRaisesRegex(ProviderDnsPolicyError, "SOURCE_LOCATOR_ENDPOINT_MISMATCH"):
            validate_provider_dns_answers(other, locator, ("8.8.8.8",))

    def test_fake_resolver_protocol_receives_only_canonical_hostname(self):
        identity, locator = setup_identity_and_locator()
        resolver = FakeResolver(("8.8.8.8", "1.1.1.1"))
        snapshot = resolve_and_validate_provider_dns(identity, locator, resolver)
        self.assertEqual(resolver.calls, ["docs.example.com"])
        self.assertEqual(len(snapshot.addresses), 2)

    def test_fake_resolver_failure_is_sanitized(self):
        identity, locator = setup_identity_and_locator()
        resolver = FakeResolver(RuntimeError("secret internal resolver details"))
        with self.assertRaisesRegex(ProviderDnsPolicyError, "DNS_RESOLUTION_FAILED") as caught:
            resolve_and_validate_provider_dns(identity, locator, resolver)
        self.assertNotIn("secret", str(caught.exception))

    def test_rejects_non_protocol_resolver(self):
        identity, locator = setup_identity_and_locator()
        with self.assertRaisesRegex(ProviderDnsPolicyError, "DNS_RESOLVER_PROTOCOL_REQUIRED"):
            resolve_and_validate_provider_dns(identity, locator, object())

    def test_snapshot_is_immutable_and_bound_to_endpoint(self):
        identity, locator = setup_identity_and_locator()
        snapshot = validate_provider_dns_answers(identity, locator, ("8.8.8.8",))
        with self.assertRaises(FrozenInstanceError):
            snapshot.hostname = "evil.example"
        self.assertEqual(snapshot.endpoint_identity_sha256, identity.identity_sha256)

    def test_snapshot_rejects_invalid_direct_construction(self):
        with self.assertRaises(ProviderDnsPolicyError):
            ProviderDnsResolutionSnapshot(
                "provider-main", "provider-docs", 3, "x" * 64, "y" * 64,
                "docs.example.com", (),
            )


if __name__ == "__main__":
    unittest.main()
