"""Offline-only provider source locator validation.

No DNS, sockets, HTTP client, redirects, filesystem access or network I/O.
A valid locator is syntactically within an endpoint identity; it is not proof
that the endpoint belongs to the named provider.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from urllib.parse import urlsplit

from jarvis_core.provider_endpoint_identity import (
    EndpointIdentityError,
    ProviderEndpointIdentity,
    _canonical_hostname,
    _canonical_path,
)


class ProviderSourceLocatorError(ValueError):
    """Stable source-locator validation error."""


@dataclass(frozen=True, slots=True)
class ProviderSourceLocator:
    """Exact HTTPS locator pinned to one endpoint identity digest."""

    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_sha256: str
    canonical_url: str
    path: str
    locator_sha256: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", self.provider_id):
            raise ProviderSourceLocatorError("INVALID_SOURCE_PROVIDER_ID")
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", self.endpoint_id):
            raise ProviderSourceLocatorError("INVALID_SOURCE_ENDPOINT_ID")
        if type(self.endpoint_revision) is not int or self.endpoint_revision < 1:
            raise ProviderSourceLocatorError("INVALID_SOURCE_ENDPOINT_REVISION")
        for value in (self.endpoint_identity_sha256, self.locator_sha256):
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                raise ProviderSourceLocatorError("INVALID_SOURCE_LOCATOR_DIGEST")
        if not isinstance(self.path, str) or not self.path.startswith("/"):
            raise ProviderSourceLocatorError("INVALID_SOURCE_PATH")
        if not isinstance(self.canonical_url, str) or not self.canonical_url.startswith("https://"):
            raise ProviderSourceLocatorError("INVALID_SOURCE_URL")


def build_provider_source_locator(
    identity: ProviderEndpointIdentity,
    source_url: str,
) -> ProviderSourceLocator:
    """Validate an exact source URL against an endpoint; performs no I/O."""
    if not isinstance(identity, ProviderEndpointIdentity):
        raise ProviderSourceLocatorError("ENDPOINT_IDENTITY_REQUIRED")
    if (
        not isinstance(source_url, str)
        or not source_url
        or len(source_url) > 2048
        or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in source_url)
        or "\\" in source_url
    ):
        raise ProviderSourceLocatorError("INVALID_SOURCE_URL")
    try:
        parsed = urlsplit(source_url)
        if parsed.scheme.lower() != "https":
            raise ProviderSourceLocatorError("SOURCE_REQUIRES_HTTPS")
        if parsed.username is not None or parsed.password is not None:
            raise ProviderSourceLocatorError("SOURCE_USERINFO_DENIED")
        if parsed.query or parsed.fragment:
            raise ProviderSourceLocatorError("SOURCE_QUERY_OR_FRAGMENT_DENIED")
        if not parsed.hostname:
            raise ProviderSourceLocatorError("INVALID_SOURCE_HOST")
        host = _canonical_hostname(parsed.hostname)
        port = parsed.port if parsed.port is not None else 443
        path = _canonical_path(parsed.path or "/")
    except EndpointIdentityError as exc:
        raise ProviderSourceLocatorError(str(exc)) from None
    except ValueError:
        raise ProviderSourceLocatorError("INVALID_SOURCE_URL") from None

    if host != identity.hostname or port != identity.port:
        raise ProviderSourceLocatorError("SOURCE_ORIGIN_MISMATCH")
    prefix = identity.path_prefix.rstrip("/") or "/"
    if prefix != "/" and not (path == prefix or path.startswith(prefix + "/")):
        raise ProviderSourceLocatorError("SOURCE_PATH_OUTSIDE_ENDPOINT")
    if prefix == "/" and not path.startswith("/"):
        raise ProviderSourceLocatorError("SOURCE_PATH_OUTSIDE_ENDPOINT")

    authority = host if port == 443 else f"{host}:{port}"
    canonical_url = f"https://{authority}{path}"
    endpoint_digest = identity.identity_sha256
    canonical = (
        f"provider={identity.provider_id}\n"
        f"endpoint={identity.endpoint_id}\n"
        f"revision={identity.endpoint_revision}\n"
        f"endpoint_digest={endpoint_digest}\n"
        f"url={canonical_url}"
    ).encode("utf-8")
    return ProviderSourceLocator(
        provider_id=identity.provider_id,
        endpoint_id=identity.endpoint_id,
        endpoint_revision=identity.endpoint_revision,
        endpoint_identity_sha256=endpoint_digest,
        canonical_url=canonical_url,
        path=path,
        locator_sha256=hashlib.sha256(canonical).hexdigest(),
    )
