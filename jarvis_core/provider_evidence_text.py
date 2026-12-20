"""Strict, bounded UTF-8 text view for provider evidence source artifacts.

Only text/plain is supported. Original bytes remain authoritative and are
never modified. No HTML, PDF, JSON parsing, OCR, decompression or execution.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import unicodedata


MAX_PROVIDER_EVIDENCE_TEXT_BYTES = 5 * 1024 * 1024
_BIDI_CONTROLS = frozenset({
    "\u061c", "\u200e", "\u200f", "\u202a", "\u202b",
    "\u202c", "\u202d", "\u202e", "\u2066", "\u2067",
    "\u2068", "\u2069",
})


class ProviderEvidenceTextError(ValueError):
    """Stable text-view validation failure."""


@dataclass(frozen=True, slots=True)
class ProviderEvidenceTextView:
    """Derived UTF-8 text, cryptographically bound to exact original bytes."""

    text: str
    source_sha256: str
    extracted_text_sha256: str
    source_size_bytes: int
    extracted_size_bytes: int
    line_count: int
    encoding: str
    contains_bidi_controls: bool
    contains_nonprinting_controls: bool


def build_provider_evidence_text_view(
    artifact_bytes: bytes,
    *,
    media_type: str,
    max_bytes: int = MAX_PROVIDER_EVIDENCE_TEXT_BYTES,
) -> ProviderEvidenceTextView:
    """Decode only strict UTF-8 text/plain, preserving all code points exactly."""
    if not isinstance(artifact_bytes, bytes):
        raise ProviderEvidenceTextError("SOURCE_ARTIFACT_BYTES_REQUIRED")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_PROVIDER_EVIDENCE_TEXT_BYTES:
        raise ProviderEvidenceTextError("SOURCE_TEXT_LIMIT_INVALID")
    if not artifact_bytes or len(artifact_bytes) > max_bytes:
        raise ProviderEvidenceTextError("SOURCE_TEXT_SIZE_INVALID")
    if not isinstance(media_type, str) or media_type.strip().lower() != "text/plain":
        raise ProviderEvidenceTextError("SOURCE_TEXT_MEDIA_TYPE_UNSUPPORTED")
    try:
        text = artifact_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ProviderEvidenceTextError("SOURCE_TEXT_UTF8_INVALID") from None
    if "\x00" in text:
        raise ProviderEvidenceTextError("SOURCE_TEXT_NUL_FORBIDDEN")
    if text.encode("utf-8", errors="strict") != artifact_bytes:
        raise ProviderEvidenceTextError("SOURCE_TEXT_ROUNDTRIP_MISMATCH")

    bidi = any(char in _BIDI_CONTROLS for char in text)
    nonprinting = any(
        unicodedata.category(char) == "Cc" and char not in "\t\n\r"
        for char in text
    )
    return ProviderEvidenceTextView(
        text=text,
        source_sha256=hashlib.sha256(artifact_bytes).hexdigest(),
        extracted_text_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        source_size_bytes=len(artifact_bytes),
        extracted_size_bytes=len(text.encode("utf-8")),
        line_count=text.count("\n") + (1 if text else 0),
        encoding="utf-8",
        contains_bidi_controls=bidi,
        contains_nonprinting_controls=nonprinting,
    )
