"""Offline DNS answer-set policy for future provider source acquisition.

There is deliberately no system resolver implementation in this module.
Callers supply a complete A/AAAA answer tuple; every address must pass policy.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from jarvis_core.provider_destination_address import (
    PublicDestinationAddress,
    classify_public_destination_address,
)
from jarvis_core.provider_endpoint_identity import ProviderEndpointIdentity
from jarvis_core.provider_source_locator import ProviderSourceLocator


MAX_DNS_ANSWERS = 16


class ProviderDnsPolicyError(ValueError):
    """Stable DNS answer-set policy error."""


@runtime_checkable
class DnsResolverProtocol(Protocol):
    """Injected resolver contract only; no production resolver is provided."""

    def resolve_all(self, hostname: str) -> tuple[str, ...]:
        """Return the complete A and AAAA answer set, or raise on failure."""
        ...


@dataclass(frozen=True, slots=True)
class ProviderDnsResolutionSnapshot:
    """Immutable validated answer set; not a socket or connection capability."""

    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_sha256: str
    locator_sha256: str
    hostname: str
    addresses: tuple[PublicDestinationAddress, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, str) or not self.provider_id:
            raise ProviderDnsPolicyError("INVALID_DNS_PROVIDER_ID")
        if not isinstance(self.endpoint_id, str) or not self.endpoint_id:
            raise ProviderDnsPolicyError("INVALID_DNS_ENDPOINT_ID")
        if type(self.endpoint_revision) is not int or self.endpoint_revision < 1:
            raise ProviderDnsPolicyError("INVALID_DNS_ENDPOINT_REVISION")
        for digest in (self.endpoint_identity_sha256, self.locator_sha256):
            if not isinstance(digest, str) or len(digest) != 64:
                raise ProviderDnsPolicyError("INVALID_DNS_BINDING_DIGEST")
        if not isinstance(self.hostname, str) or not self.hostname:
            raise ProviderDnsPolicyError("INVALID_DNS_HOSTNAME")
        if not isinstance(self.addresses, tuple) or not 1 <= len(self.addresses) <= MAX_DNS_ANSWERS:
            raise ProviderDnsPolicyError("INVALID_DNS_ANSWER_COUNT")
        if any(not isinstance(item, PublicDestinationAddress) for item in self.addresses):
            raise ProviderDnsPolicyError("INVALID_DNS_ADDRESS_RECORD")
        if len({item.address for item in self.addresses}) != len(self.addresses):
            raise ProviderDnsPolicyError("DUPLICATE_DNS_ANSWER")


def validate_provider_dns_answers(
    identity: ProviderEndpointIdentity,
    locator: ProviderSourceLocator,
    answers: tuple[str, ...],
) -> ProviderDnsResolutionSnapshot:
    """Validate every supplied A/AAAA answer; any bad member rejects all."""
    if not isinstance(identity, ProviderEndpointIdentity):
        raise ProviderDnsPolicyError("ENDPOINT_IDENTITY_REQUIRED")
    if not isinstance(locator, ProviderSourceLocator):
        raise ProviderDnsPolicyError("SOURCE_LOCATOR_REQUIRED")
    if (
        locator.provider_id != identity.provider_id
        or locator.endpoint_id != identity.endpoint_id
        or locator.endpoint_revision != identity.endpoint_revision
        or locator.endpoint_identity_sha256 != identity.identity_sha256
    ):
        raise ProviderDnsPolicyError("SOURCE_LOCATOR_ENDPOINT_MISMATCH")
    if not isinstance(answers, tuple) or not 1 <= len(answers) <= MAX_DNS_ANSWERS:
        raise ProviderDnsPolicyError("INVALID_DNS_ANSWER_COUNT")
    if any(not isinstance(item, str) for item in answers):
        raise ProviderDnsPolicyError("INVALID_DNS_ANSWER_TYPE")

    # Validate the entire set before producing a snapshot. No partial filtering.
    try:
        validated = tuple(classify_public_destination_address(item) for item in answers)
    except ValueError:
        raise ProviderDnsPolicyError("DNS_ANSWER_SET_REJECTED") from None
    if len({item.address for item in validated}) != len(validated):
        raise ProviderDnsPolicyError("DUPLICATE_DNS_ANSWER")

    return ProviderDnsResolutionSnapshot(
        provider_id=identity.provider_id,
        endpoint_id=identity.endpoint_id,
        endpoint_revision=identity.endpoint_revision,
        endpoint_identity_sha256=identity.identity_sha256,
        locator_sha256=locator.locator_sha256,
        hostname=identity.hostname,
        addresses=validated,
    )


def resolve_and_validate_provider_dns(
    identity: ProviderEndpointIdentity,
    locator: ProviderSourceLocator,
    resolver: DnsResolverProtocol,
) -> ProviderDnsResolutionSnapshot:
    """Use an injected resolver contract; no system resolver is bundled."""
    if not isinstance(resolver, DnsResolverProtocol):
        raise ProviderDnsPolicyError("DNS_RESOLVER_PROTOCOL_REQUIRED")
    try:
        answers = resolver.resolve_all(identity.hostname)
    except Exception:
        raise ProviderDnsPolicyError("DNS_RESOLUTION_FAILED") from None
    return validate_provider_dns_answers(identity, locator, answers)
