"""Offline provider TLS/HTTP response validation over injected metadata.

No TLS handshake, socket, HTTP client, streaming transport or network I/O is
implemented. TLS fields are claims from an injected transport, not proof.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Protocol, runtime_checkable

from jarvis_core.provider_http_request_plan import (
    MAX_RESPONSE_BYTES,
    ProviderHttpRequestPlan,
)


class ProviderHttpResponseError(ValueError):
    """Stable provider response validation error."""


@dataclass(frozen=True, slots=True)
class TlsPeerVerificationEvidence:
    """Transport-reported TLS checks; not independently authenticated here."""

    server_name: str
    tls_version: str
    certificate_sha256: str
    chain_valid: bool
    hostname_matched: bool

    def __post_init__(self) -> None:
        if not isinstance(self.server_name, str) or not self.server_name:
            raise ProviderHttpResponseError("TLS_SERVER_NAME_REQUIRED")
        if self.tls_version not in {"TLSv1.2", "TLSv1.3"}:
            raise ProviderHttpResponseError("TLS_VERSION_REJECTED")
        if not isinstance(self.certificate_sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", self.certificate_sha256
        ):
            raise ProviderHttpResponseError("TLS_CERTIFICATE_FINGERPRINT_INVALID")
        if self.chain_valid is not True or self.hostname_matched is not True:
            raise ProviderHttpResponseError("TLS_PEER_VERIFICATION_FAILED")


@dataclass(frozen=True, slots=True)
class ProviderTransportResponse:
    """Untrusted transport result supplied to the pure response validator."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    tls_evidence: TlsPeerVerificationEvidence


@dataclass(frozen=True, slots=True)
class ProviderHttpResponseReceipt:
    """Bounded metadata receipt; does not confer publisher or claim trust."""

    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    endpoint_identity_sha256: str
    locator_sha256: str
    status_code: int
    media_type: str
    body_size_bytes: int
    body_sha256: str
    tls_server_name: str
    tls_version: str
    certificate_sha256: str
    response_status: str = "http_response_policy_accepted"


@runtime_checkable
class ProviderTlsHttpTransportProtocol(Protocol):
    """Future injected transport contract; no production implementation."""

    def exchange(self, plan: ProviderHttpRequestPlan) -> ProviderTransportResponse:
        """Perform one pinned TLS/HTTP exchange and return bounded response."""
        ...


def validate_provider_http_response(
    plan: ProviderHttpRequestPlan,
    response: ProviderTransportResponse,
    *,
    expected_media_type: str,
    expected_sha256: str,
) -> ProviderHttpResponseReceipt:
    """Validate one already-captured response; performs no I/O."""
    if not isinstance(plan, ProviderHttpRequestPlan):
        raise ProviderHttpResponseError("HTTP_REQUEST_PLAN_REQUIRED")
    if not isinstance(response, ProviderTransportResponse):
        raise ProviderHttpResponseError("HTTP_TRANSPORT_RESPONSE_REQUIRED")
    if (
        not isinstance(expected_media_type, str)
        or not re.fullmatch(r"[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+", expected_media_type)
        or expected_media_type != expected_media_type.lower()
    ):
        raise ProviderHttpResponseError("EXPECTED_MEDIA_TYPE_INVALID")
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ProviderHttpResponseError("EXPECTED_SOURCE_DIGEST_INVALID")
    if type(response.status_code) is not int or response.status_code != 200:
        raise ProviderHttpResponseError("HTTP_STATUS_REJECTED")
    if not isinstance(response.headers, tuple):
        raise ProviderHttpResponseError("HTTP_HEADERS_INVALID")
    selected: dict[str, str] = {}
    for pair in response.headers:
        if (
            not isinstance(pair, tuple)
            or len(pair) != 2
            or not isinstance(pair[0], str)
            or not isinstance(pair[1], str)
            or not pair[0]
            or any(ord(char) < 0x21 or ord(char) > 0x7E for char in pair[0])
            or any(char in pair[1] for char in ("\r", "\n", "\x00"))
        ):
            raise ProviderHttpResponseError("HTTP_HEADERS_INVALID")
        key = pair[0].lower()
        if key in selected:
            raise ProviderHttpResponseError("HTTP_DUPLICATE_HEADER")
        if key in {"set-cookie", "set-cookie2", "location", "www-authenticate", "proxy-authenticate"}:
            raise ProviderHttpResponseError("HTTP_UNSAFE_RESPONSE_HEADER")
        selected[key] = pair[1].strip()

    media_type = selected.get("content-type")
    if media_type != expected_media_type:
        raise ProviderHttpResponseError("HTTP_MEDIA_TYPE_MISMATCH")
    encoding = selected.get("content-encoding", "identity").lower()
    if encoding != "identity":
        raise ProviderHttpResponseError("HTTP_CONTENT_ENCODING_REJECTED")
    if "transfer-encoding" in selected:
        raise ProviderHttpResponseError("HTTP_TRANSFER_ENCODING_REJECTED")
    content_length = selected.get("content-length")
    if content_length is not None:
        if not re.fullmatch(r"0|[1-9][0-9]{0,7}", content_length):
            raise ProviderHttpResponseError("HTTP_CONTENT_LENGTH_INVALID")
    if not isinstance(response.body, bytes) or not response.body:
        raise ProviderHttpResponseError("HTTP_BODY_INVALID")
    if len(response.body) > min(plan.max_response_bytes, MAX_RESPONSE_BYTES):
        raise ProviderHttpResponseError("HTTP_BODY_TOO_LARGE")
    if content_length is not None and int(content_length) != len(response.body):
        raise ProviderHttpResponseError("HTTP_CONTENT_LENGTH_MISMATCH")
    tls = response.tls_evidence
    if not isinstance(tls, TlsPeerVerificationEvidence):
        raise ProviderHttpResponseError("TLS_EVIDENCE_REQUIRED")
    if tls.server_name != plan.tls_server_name:
        raise ProviderHttpResponseError("TLS_SERVER_NAME_MISMATCH")
    digest = hashlib.sha256(response.body).hexdigest()
    if digest != expected_sha256:
        raise ProviderHttpResponseError("HTTP_BODY_DIGEST_MISMATCH")
    return ProviderHttpResponseReceipt(
        provider_id=plan.provider_id,
        endpoint_id=plan.endpoint_id,
        endpoint_revision=plan.endpoint_revision,
        endpoint_identity_sha256=plan.endpoint_identity_sha256,
        locator_sha256=plan.locator_sha256,
        status_code=response.status_code,
        media_type=media_type,
        body_size_bytes=len(response.body),
        body_sha256=digest,
        tls_server_name=tls.server_name,
        tls_version=tls.tls_version,
        certificate_sha256=tls.certificate_sha256,
    )
