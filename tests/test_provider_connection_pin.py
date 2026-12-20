import unittest
from dataclasses import FrozenInstanceError, replace

from jarvis_core.provider_endpoint_identity import ProviderEndpointIdentity
from jarvis_core.provider_source_locator import build_provider_source_locator
from jarvis_core.provider_dns_policy import validate_provider_dns_answers
from jarvis_core.provider_connection_pin import (
    ProviderConnectionPin,
    ProviderConnectionPinError,
    build_provider_connection_pin,
)


def setup_all(port_url="https://docs.example.com/provider"):
    identity = ProviderEndpointIdentity.from_https_url(
        endpoint_id="provider-docs",
        provider_id="provider-main",
        endpoint_revision=3,
        url=port_url,
        tls_policy_id="tls-default",
        protocol_profile_id="evidence-source-v1",
    )
    locator = build_provider_source_locator(
        identity, identity.canonical_url + "/policy"
    )
    dns = validate_provider_dns_answers(identity, locator, ("8.8.8.8", "1.1.1.1"))
    return identity, locator, dns


class ProviderConnectionPinTests(unittest.TestCase):
    def test_pin_uses_validated_ip_but_preserves_tls_and_http_hostname(self):
        identity, locator, dns = setup_all()
        pin = build_provider_connection_pin(identity, locator, dns, "8.8.8.8")
        self.assertEqual(pin.connect_address, "8.8.8.8")
        self.assertEqual(pin.tls_server_name, "docs.example.com")
        self.assertEqual(pin.http_authority, "docs.example.com")
        self.assertEqual(pin.port, 443)
        self.assertEqual(pin.scheme, "https")

    def test_non_default_port_is_preserved_in_authority(self):
        identity, locator, dns = setup_all("https://docs.example.com:8443/provider")
        pin = build_provider_connection_pin(identity, locator, dns, "1.1.1.1")
        self.assertEqual(pin.port, 8443)
        self.assertEqual(pin.http_authority, "docs.example.com:8443")

    def test_rejects_address_not_in_complete_validated_snapshot(self):
        identity, locator, dns = setup_all()
        with self.assertRaisesRegex(ProviderConnectionPinError, "ADDRESS_NOT_IN_VALIDATED_DNS_SET"):
            build_provider_connection_pin(identity, locator, dns, "9.9.9.9")

    def test_rejects_mismatched_locator_or_dns_snapshot(self):
        identity, locator, dns = setup_all()
        other_identity, _, _ = setup_all("https://other.example.com/provider")
        with self.assertRaises(ProviderConnectionPinError):
            build_provider_connection_pin(other_identity, locator, dns, "8.8.8.8")
        with self.assertRaises(ProviderConnectionPinError):
            build_provider_connection_pin(identity, locator, replace(dns, locator_sha256="f" * 64), "8.8.8.8")

    def test_plan_is_immutable(self):
        identity, locator, dns = setup_all()
        pin = build_provider_connection_pin(identity, locator, dns, "8.8.8.8")
        with self.assertRaises(FrozenInstanceError):
            pin.connect_address = "1.1.1.1"

    def test_direct_construction_rejects_authority_and_tls_mismatch(self):
        identity, locator, dns = setup_all()
        pin = build_provider_connection_pin(identity, locator, dns, "8.8.8.8")
        with self.assertRaisesRegex(ProviderConnectionPinError, "TLS_HOSTNAME_BINDING_MISMATCH"):
            replace(pin, tls_server_name="evil.example")
        with self.assertRaisesRegex(ProviderConnectionPinError, "HTTP_AUTHORITY_BINDING_MISMATCH"):
            replace(pin, http_authority="evil.example")

    def test_connector_protocol_is_only_a_contract(self):
        class FakeConnector:
            def connect_pinned(self, pin):
                return pin.connect_address, pin.tls_server_name, pin.http_authority

        from jarvis_core.provider_connection_pin import PinnedConnectorProtocol
        identity, locator, dns = setup_all()
        pin = build_provider_connection_pin(identity, locator, dns, "8.8.8.8")
        connector = FakeConnector()
        self.assertIsInstance(connector, PinnedConnectorProtocol)
        self.assertEqual(
            connector.connect_pinned(pin),
            ("8.8.8.8", "docs.example.com", "docs.example.com"),
        )


if __name__ == "__main__":
    unittest.main()
