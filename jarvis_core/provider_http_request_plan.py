"""Offline TLS/HTTP request plan for provider evidence acquisition.

The immutable plan is not a transport capability. No TLS handshake, socket,
HTTP client, redirect processing, cookie jar, proxy or network I/O is present.
"""
from __future__ import annotations

from dataclasses import dataclass

from jarvis_core.provider_connection_pin import ProviderConnectionPin
from jarvis_core.provider_endpoint_identity import ProviderEndpointIdentity
from jarvis_core.provider_source_locator import ProviderSourceLocator


MAX_RESPONSE_BYTES = 5 * 1024 * 1024
CONNECT_TIMEOUT_SECONDS = 5
READ_TIMEOUT_SECONDS = 10
TOTAL_TIMEOUT_SECONDS = 20


class ProviderHttpRequestPlanError(ValueError):
    """Stable request-plan validation error."""


@dataclass(frozen=True, slots=True)
class ProviderHttpRequestPlan:
    """Core-defined request metadata with no caller-controlled headers/body."""

    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_sha256: str
    locator_sha256: str
    connect_address: str
    port: int
    tls_server_name: str
    tls_policy_id: str
    http_authority: str
    method: str
    request_target: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    follow_redirects: bool
    allow_cookies: bool
    forward_credentials: bool
    use_proxy: bool
    content_encoding: str
    max_response_bytes: int
    connect_timeout_seconds: int
    read_timeout_seconds: int
    total_timeout_seconds: int
    protocol_profile_id: str

    def __post_init__(self) -> None:
        if self.method not in {"GET", "HEAD"}:
            raise ProviderHttpRequestPlanError("SOURCE_METHOD_NOT_ALLOWED")
        if not self.request_target.startswith("/") or self.request_target.startswith("//") or any(
            char in self.request_target for char in ("?", "#", "\\", "\r", "\n")
        ):
            raise ProviderHttpRequestPlanError("INVALID_HTTP_REQUEST_TARGET")
        if self.body != b"":
            raise ProviderHttpRequestPlanError("SOURCE_REQUEST_BODY_DENIED")
        if self.follow_redirects or self.allow_cookies or self.forward_credentials or self.use_proxy:
            raise ProviderHttpRequestPlanError("UNSAFE_HTTP_FEATURE_ENABLED")
        if self.content_encoding != "identity":
            raise ProviderHttpRequestPlanError("UNSUPPORTED_REQUEST_ENCODING")
        if self.max_response_bytes != MAX_RESPONSE_BYTES:
            raise ProviderHttpRequestPlanError("INVALID_RESPONSE_SIZE_LIMIT")
        if (
            self.connect_timeout_seconds != CONNECT_TIMEOUT_SECONDS
            or self.read_timeout_seconds != READ_TIMEOUT_SECONDS
            or self.total_timeout_seconds != TOTAL_TIMEOUT_SECONDS
        ):
            raise ProviderHttpRequestPlanError("INVALID_HTTP_TIMEOUT_POLICY")
        if self.tls_server_name == "" or self.http_authority == "":
            raise ProviderHttpRequestPlanError("INVALID_TLS_HTTP_AUTHORITY")
        expected_headers = (
            ("Host", self.http_authority),
            ("Accept", "application/octet-stream"),
            ("Accept-Encoding", "identity"),
            ("Connection", "close"),
        )
        if self.headers != expected_headers:
            raise ProviderHttpRequestPlanError("HTTP_HEADERS_NOT_CORE_CANONICAL")


def build_provider_http_request_plan(
    identity: ProviderEndpointIdentity,
    locator: ProviderSourceLocator,
    pin: ProviderConnectionPin,
    *,
    method: str = "GET",
) -> ProviderHttpRequestPlan:
    """Build a fixed safe source request; performs no transport operation."""
    if not isinstance(identity, ProviderEndpointIdentity):
        raise ProviderHttpRequestPlanError("ENDPOINT_IDENTITY_REQUIRED")
    if not isinstance(locator, ProviderSourceLocator):
        raise ProviderHttpRequestPlanError("SOURCE_LOCATOR_REQUIRED")
    if not isinstance(pin, ProviderConnectionPin):
        raise ProviderHttpRequestPlanError("CONNECTION_PIN_REQUIRED")
    if method not in {"GET", "HEAD"} or method not in identity.allowed_methods:
        raise ProviderHttpRequestPlanError("SOURCE_METHOD_NOT_ALLOWED")
    if (
        locator.provider_id != identity.provider_id
        or locator.endpoint_id != identity.endpoint_id
        or locator.endpoint_revision != identity.endpoint_revision
        or locator.endpoint_identity_sha256 != identity.identity_sha256
        or pin.provider_id != identity.provider_id
        or pin.endpoint_id != identity.endpoint_id
        or pin.endpoint_revision != identity.endpoint_revision
        or pin.endpoint_identity_sha256 != identity.identity_sha256
        or pin.locator_sha256 != locator.locator_sha256
        or pin.hostname != identity.hostname
        or pin.port != identity.port
        or pin.tls_server_name != identity.hostname
    ):
        raise ProviderHttpRequestPlanError("REQUEST_BINDING_MISMATCH")
    prefix = identity.path_prefix.rstrip("/") or "/"
    path = locator.path
    if prefix != "/" and not (path == prefix or path.startswith(prefix + "/")):
        raise ProviderHttpRequestPlanError("REQUEST_PATH_OUTSIDE_ENDPOINT")
    authority = identity.hostname if identity.port == 443 else f"{identity.hostname}:{identity.port}"
    if pin.http_authority != authority:
        raise ProviderHttpRequestPlanError("HTTP_AUTHORITY_BINDING_MISMATCH")
    return ProviderHttpRequestPlan(
        provider_id=identity.provider_id,
        endpoint_id=identity.endpoint_id,
        endpoint_revision=identity.endpoint_revision,
        endpoint_identity_sha256=identity.identity_sha256,
        locator_sha256=locator.locator_sha256,
        connect_address=pin.connect_address,
        port=identity.port,
        tls_server_name=identity.hostname,
        tls_policy_id=identity.tls_policy_id,
        http_authority=authority,
        method=method,
        request_target=path,
        headers=(
            ("Host", authority),
            ("Accept", "application/octet-stream"),
            ("Accept-Encoding", "identity"),
            ("Connection", "close"),
        ),
        body=b"",
        follow_redirects=False,
        allow_cookies=False,
        forward_credentials=False,
        use_proxy=False,
        content_encoding="identity",
        max_response_bytes=MAX_RESPONSE_BYTES,
        connect_timeout_seconds=CONNECT_TIMEOUT_SECONDS,
        read_timeout_seconds=READ_TIMEOUT_SECONDS,
        total_timeout_seconds=TOTAL_TIMEOUT_SECONDS,
        protocol_profile_id=identity.protocol_profile_id,
    )
