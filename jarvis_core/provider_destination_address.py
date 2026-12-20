"""Offline IP-address classification for future provider acquisition.

This module does not resolve hostnames, open sockets or authorize a network
connection. It only rejects address literals that are not globally routable.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress


class ProviderDestinationAddressError(ValueError):
    """Stable destination address policy error."""


@dataclass(frozen=True, slots=True)
class PublicDestinationAddress:
    """Canonical globally-routable IP literal; not a connection capability."""

    address: str
    version: int

    def __post_init__(self) -> None:
        if not isinstance(self.address, str):
            raise ProviderDestinationAddressError("INVALID_DESTINATION_ADDRESS")
        try:
            parsed = ipaddress.ip_address(self.address)
        except ValueError:
            raise ProviderDestinationAddressError("INVALID_DESTINATION_ADDRESS") from None
        if parsed.compressed != self.address or parsed.version != self.version:
            raise ProviderDestinationAddressError("NON_CANONICAL_DESTINATION_ADDRESS")
        _require_global(parsed)


def _require_global(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        raise ProviderDestinationAddressError("IPV4_MAPPED_ADDRESS_DENIED")
    if (
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        raise ProviderDestinationAddressError("NON_GLOBAL_DESTINATION_DENIED")


def classify_public_destination_address(
    value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> PublicDestinationAddress:
    """Return canonical globally-routable address or fail closed; no DNS/I/O."""
    if isinstance(value, bool):
        raise ProviderDestinationAddressError("INVALID_DESTINATION_ADDRESS")
    if isinstance(value, str):
        if not value or "%" in value or value != value.strip():
            raise ProviderDestinationAddressError("INVALID_DESTINATION_ADDRESS")
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError:
            raise ProviderDestinationAddressError("INVALID_DESTINATION_ADDRESS") from None
    elif isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        parsed = value
    else:
        raise ProviderDestinationAddressError("INVALID_DESTINATION_ADDRESS")
    _require_global(parsed)
    return PublicDestinationAddress(parsed.compressed, parsed.version)
