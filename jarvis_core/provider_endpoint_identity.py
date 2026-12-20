"""Core-owned immutable identity primitives for cloud provider endpoints.

This module performs no DNS lookup or network I/O. Syntactic validity is not
proof that an endpoint belongs to a provider; verification requires a separate
Core-owned trust snapshot.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit


_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
_ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST"})


class EndpointIdentityError(ValueError):
    """Stable endpoint identity validation error."""


def _canonical_hostname(hostname: str) -> str:
    if not isinstance(hostname, str) or not hostname or len(hostname) > 253:
        raise EndpointIdentityError("INVALID_ENDPOINT_HOST")
    if hostname.endswith(".") or "%" in hostname or "\\" in hostname:
        raise EndpointIdentityError("AMBIGUOUS_ENDPOINT_HOST")
    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise EndpointIdentityError("INVALID_ENDPOINT_HOST") from None
    if len(ascii_host) > 253 or any(
        not _LABEL_RE.fullmatch(label) or len(label) > 63
        for label in ascii_host.split(".")
    ):
        raise EndpointIdentityError("INVALID_ENDPOINT_HOST")
    try:
        ipaddress.ip_address(ascii_host)
    except ValueError:
        pass
    else:
        raise EndpointIdentityError("IP_LITERAL_ENDPOINT_DENIED")
    return ascii_host


def _canonical_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        return "/"
    if not path.startswith("/") or path.startswith("//"):
        raise EndpointIdentityError("INVALID_ENDPOINT_PATH")
    if "%" in path or "\\" in path or any(ord(ch) < 0x20 for ch in path):
        raise EndpointIdentityError("AMBIGUOUS_ENDPOINT_PATH")
    segments = path.split("/")[1:]
    if segments and segments[-1] == "":
        segments = segments[:-1]
    if any(
        segment in {".", ".."} or not _PATH_SEGMENT_RE.fullmatch(segment)
        for segment in segments
    ):
        raise EndpointIdentityError("INVALID_ENDPOINT_PATH")
    return "/" + "/".join(segments) if segments else "/"


@dataclass(frozen=True, slots=True)
class ProviderEndpointIdentity:
    """One immutable HTTPS destination; not proof of provider ownership."""

    endpoint_id: str
    provider_id: str
    endpoint_revision: int
    hostname: str
    port: int
    path_prefix: str
    tls_policy_id: str
    protocol_profile_id: str
    allowed_methods: frozenset[str] = frozenset({"POST"})

    def __post_init__(self) -> None:
        if not isinstance(self.endpoint_id, str) or not _ID_RE.fullmatch(self.endpoint_id):
            raise EndpointIdentityError("INVALID_ENDPOINT_ID")
        if not isinstance(self.provider_id, str) or not _ID_RE.fullmatch(self.provider_id):
            raise EndpointIdentityError("INVALID_PROVIDER_ID")
        if type(self.endpoint_revision) is not int or self.endpoint_revision < 1:
            raise EndpointIdentityError("INVALID_ENDPOINT_REVISION")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise EndpointIdentityError("INVALID_ENDPOINT_PORT")
        if not isinstance(self.tls_policy_id, str) or not _ID_RE.fullmatch(self.tls_policy_id):
            raise EndpointIdentityError("INVALID_TLS_POLICY_ID")
        if not isinstance(self.protocol_profile_id, str) or not _ID_RE.fullmatch(self.protocol_profile_id):
            raise EndpointIdentityError("INVALID_PROTOCOL_PROFILE_ID")
        if not isinstance(self.allowed_methods, frozenset) or not self.allowed_methods:
            raise EndpointIdentityError("INVALID_ENDPOINT_METHODS")
        if not self.allowed_methods <= _ALLOWED_METHODS:
            raise EndpointIdentityError("ENDPOINT_METHOD_NOT_ALLOWED")
        object.__setattr__(self, "hostname", _canonical_hostname(self.hostname))
        object.__setattr__(self, "path_prefix", _canonical_path(self.path_prefix))

    @classmethod
    def from_https_url(
        cls,
        *,
        endpoint_id: str,
        provider_id: str,
        endpoint_revision: int,
        url: str,
        tls_policy_id: str,
        protocol_profile_id: str,
        allowed_methods: frozenset[str] = frozenset({"POST"}),
    ) -> "ProviderEndpointIdentity":
        if (
            not isinstance(url, str)
            or not url
            or len(url) > 2048
            or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in url)
        ):
            raise EndpointIdentityError("INVALID_ENDPOINT_URL")
        try:
            parsed = urlsplit(url)
            if parsed.scheme.lower() != "https":
                raise EndpointIdentityError("CLOUD_ENDPOINT_REQUIRES_HTTPS")
            if parsed.username is not None or parsed.password is not None:
                raise EndpointIdentityError("ENDPOINT_USERINFO_DENIED")
            if parsed.query or parsed.fragment:
                raise EndpointIdentityError("ENDPOINT_QUERY_OR_FRAGMENT_DENIED")
            if not parsed.hostname:
                raise EndpointIdentityError("INVALID_ENDPOINT_HOST")
            port = parsed.port if parsed.port is not None else 443
        except ValueError:
            raise EndpointIdentityError("INVALID_ENDPOINT_URL") from None
        return cls(
            endpoint_id=endpoint_id,
            provider_id=provider_id,
            endpoint_revision=endpoint_revision,
            hostname=parsed.hostname,
            port=port,
            path_prefix=parsed.path or "/",
            tls_policy_id=tls_policy_id,
            protocol_profile_id=protocol_profile_id,
            allowed_methods=allowed_methods,
        )

    def canonical_bytes(self) -> bytes:
        value = {
            "version": 1,
            "endpoint_id": self.endpoint_id,
            "provider_id": self.provider_id,
            "endpoint_revision": self.endpoint_revision,
            "scheme": "https",
            "hostname": self.hostname,
            "port": self.port,
            "path_prefix": self.path_prefix,
            "tls_policy_id": self.tls_policy_id,
            "protocol_profile_id": self.protocol_profile_id,
            "allowed_methods": sorted(self.allowed_methods),
        }
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")

    @property
    def identity_sha256(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    @property
    def canonical_url(self) -> str:
        authority = self.hostname if self.port == 443 else f"{self.hostname}:{self.port}"
        return f"https://{authority}{self.path_prefix}"


@dataclass(frozen=True, slots=True)
class EndpointIdentityTrustSnapshot:
    """Core-injected trust snapshot of exact endpoint identity digests."""

    revision: int
    verified_identity_digests: frozenset[str]

    def __post_init__(self) -> None:
        if type(self.revision) is not int or self.revision < 1:
            raise EndpointIdentityError("INVALID_ENDPOINT_TRUST_REVISION")
        if not isinstance(self.verified_identity_digests, frozenset):
            raise EndpointIdentityError("INVALID_ENDPOINT_TRUST_SNAPSHOT")
        if any(
            not isinstance(item, str) or not re.fullmatch(r"[0-9a-f]{64}", item)
            for item in self.verified_identity_digests
        ):
            raise EndpointIdentityError("INVALID_ENDPOINT_TRUST_DIGEST")


def endpoint_identity_is_verified(
    identity: ProviderEndpointIdentity,
    trust: EndpointIdentityTrustSnapshot,
) -> bool:
    """Check exact identity membership; does not establish trust in the snapshot."""
    if not isinstance(identity, ProviderEndpointIdentity):
        raise EndpointIdentityError("ENDPOINT_IDENTITY_REQUIRED")
    if not isinstance(trust, EndpointIdentityTrustSnapshot):
        raise EndpointIdentityError("ENDPOINT_TRUST_SNAPSHOT_REQUIRED")
    return identity.identity_sha256 in trust.verified_identity_digests
