"""Offline connection-pinning plan for future provider source acquisition.

This module constructs immutable connection parameters only. It does not open
sockets, perform TLS, send HTTP, or expose a connection capability.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from jarvis_core.provider_dns_policy import ProviderDnsResolutionSnapshot
from jarvis_core.provider_endpoint_identity import ProviderEndpointIdentity
from jarvis_core.provider_source_locator import ProviderSourceLocator


class ProviderConnectionPinError(ValueError):
    """Stable connection pin policy error."""


@dataclass(frozen=True, slots=True)
class ProviderConnectionPin:
    """Exact destination plan preserving hostname identity while pinning IP."""

    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_sha256: str
    locator_sha256: str
    hostname: str
    port: int
    connect_address: str
    address_version: int
    tls_server_name: str
    http_authority: str
    scheme: str = "https"

    def __post_init__(self) -> None:
        if self.scheme != "https":
            raise ProviderConnectionPinError("HTTPS_REQUIRED")
        if self.hostname != self.tls_server_name:
            raise ProviderConnectionPinError("TLS_HOSTNAME_BINDING_MISMATCH")
        if self.port != 443 and self.http_authority != f"{self.hostname}:{self.port}":
            raise ProviderConnectionPinError("HTTP_AUTHORITY_BINDING_MISMATCH")
        if self.port == 443 and self.http_authority != self.hostname:
            raise ProviderConnectionPinError("HTTP_AUTHORITY_BINDING_MISMATCH")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ProviderConnectionPinError("INVALID_CONNECTION_PORT")
        if self.address_version not in (4, 6):
            raise ProviderConnectionPinError("INVALID_ADDRESS_VERSION")
        for digest in (self.endpoint_identity_sha256, self.locator_sha256):
            if not isinstance(digest, str) or len(digest) != 64:
                raise ProviderConnectionPinError("INVALID_CONNECTION_BINDING_DIGEST")


@runtime_checkable
class PinnedConnectorProtocol(Protocol):
    """Future injected connector contract; no production connector is supplied."""

    def connect_pinned(self, pin: ProviderConnectionPin) -> object:
        """Connect only to pin.connect_address while retaining TLS hostname."""
        ...


def build_provider_connection_pin(
    identity: ProviderEndpointIdentity,
    locator: ProviderSourceLocator,
    dns_snapshot: ProviderDnsResolutionSnapshot,
    connect_address: str,
) -> ProviderConnectionPin:
    """Build a pin only for an address in the exact validated answer snapshot."""
    if not isinstance(identity, ProviderEndpointIdentity):
        raise ProviderConnectionPinError("ENDPOINT_IDENTITY_REQUIRED")
    if not isinstance(locator, ProviderSourceLocator):
        raise ProviderConnectionPinError("SOURCE_LOCATOR_REQUIRED")
    if not isinstance(dns_snapshot, ProviderDnsResolutionSnapshot):
        raise ProviderConnectionPinError("DNS_SNAPSHOT_REQUIRED")
    if (
        locator.provider_id != identity.provider_id
        or locator.endpoint_id != identity.endpoint_id
        or locator.endpoint_revision != identity.endpoint_revision
        or locator.endpoint_identity_sha256 != identity.identity_sha256
    ):
        raise ProviderConnectionPinError("SOURCE_LOCATOR_ENDPOINT_MISMATCH")
    if (
        dns_snapshot.provider_id != identity.provider_id
        or dns_snapshot.endpoint_id != identity.endpoint_id
        or dns_snapshot.endpoint_revision != identity.endpoint_revision
        or dns_snapshot.endpoint_identity_sha256 != identity.identity_sha256
        or dns_snapshot.locator_sha256 != locator.locator_sha256
        or dns_snapshot.hostname != identity.hostname
    ):
        raise ProviderConnectionPinError("DNS_SNAPSHOT_BINDING_MISMATCH")
    matches = tuple(item for item in dns_snapshot.addresses if item.address == connect_address)
    if len(matches) != 1:
        raise ProviderConnectionPinError("ADDRESS_NOT_IN_VALIDATED_DNS_SET")
    authority = identity.hostname if identity.port == 443 else f"{identity.hostname}:{identity.port}"
    return ProviderConnectionPin(
        provider_id=identity.provider_id,
        endpoint_id=identity.endpoint_id,
        endpoint_revision=identity.endpoint_revision,
        endpoint_identity_sha256=identity.identity_sha256,
        locator_sha256=locator.locator_sha256,
        hostname=identity.hostname,
        port=identity.port,
        connect_address=matches[0].address,
        address_version=matches[0].version,
        tls_server_name=identity.hostname,
        http_authority=authority,
    )
