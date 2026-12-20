import ipaddress
import unittest
from dataclasses import FrozenInstanceError

from jarvis_core.provider_destination_address import (
    ProviderDestinationAddressError,
    PublicDestinationAddress,
    classify_public_destination_address,
)


class ProviderDestinationAddressTests(unittest.TestCase):
    def test_accepts_public_ipv4_and_ipv6(self):
        v4 = classify_public_destination_address("8.8.8.8")
        self.assertEqual(v4, PublicDestinationAddress("8.8.8.8", 4))
        v6 = classify_public_destination_address("2001:4860:4860::8888")
        self.assertEqual(v6, PublicDestinationAddress("2001:4860:4860::8888", 6))

    def test_accepts_ipaddress_objects(self):
        result = classify_public_destination_address(ipaddress.ip_address("1.1.1.1"))
        self.assertEqual(result.address, "1.1.1.1")

    def test_rejects_non_global_ipv4_ranges(self):
        values = (
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1",
            "169.254.1.1", "172.16.0.1", "192.0.2.1", "192.168.1.1",
            "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
            "240.0.0.1", "255.255.255.255",
        )
        for value in values:
            with self.subTest(value=value), self.assertRaises(ProviderDestinationAddressError):
                classify_public_destination_address(value)

    def test_rejects_non_global_ipv6_ranges(self):
        values = (
            "::", "::1", "fe80::1", "fc00::1", "ff02::1",
            "2001:db8::1", "2001:10::1",
        )
        for value in values:
            with self.subTest(value=value), self.assertRaises(ProviderDestinationAddressError):
                classify_public_destination_address(value)

    def test_rejects_ipv4_mapped_ipv6_even_if_embedded_address_is_public(self):
        with self.assertRaisesRegex(ProviderDestinationAddressError, "IPV4_MAPPED_ADDRESS_DENIED"):
            classify_public_destination_address("::ffff:8.8.8.8")

    def test_rejects_hostnames_zones_whitespace_and_invalid_types(self):
        for value in ("example.com", "8.8.8.8%eth0", " 8.8.8.8", "", True, 123, None):
            with self.subTest(value=value), self.assertRaises(ProviderDestinationAddressError):
                classify_public_destination_address(value)

    def test_result_is_immutable_and_canonical(self):
        result = classify_public_destination_address("2001:4860:4860::8888")
        with self.assertRaises(FrozenInstanceError):
            result.address = "8.8.8.8"
        with self.assertRaises(ProviderDestinationAddressError):
            PublicDestinationAddress("2001:4860:4860:0:0:0:0:8888", 6)

    def test_does_not_accept_noncanonical_ipv4_forms(self):
        for value in ("008.008.008.008", "8.8.8", "0x08080808"):
            with self.subTest(value=value), self.assertRaises(ProviderDestinationAddressError):
                classify_public_destination_address(value)


if __name__ == "__main__":
    unittest.main()
