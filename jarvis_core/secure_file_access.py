"""Fail-closed contract for a future Windows handle-based file backend.

This module does not open files. It validates backend capability claims and
handle metadata returned by a separately audited native implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, Sequence

from jarvis_core.validation import CoreValidationError


def _fail(code: str, message: str) -> None:
    raise CoreValidationError(code, message)


@dataclass(frozen=True)
class SecureBackendCapabilities:
    platform: str
    backend_version: str
    supports_root_relative_open: bool
    blocks_reparse_traversal_for_all_components: bool
    supports_reparse_tag_inspection: bool
    supports_stable_file_id: bool
    supports_stable_volume_id: bool
    supports_case_sensitivity_probe: bool
    supports_atomic_open_beneath: bool
    supports_read_only_handles: bool
    supports_network_path_detection: bool
    supports_link_count_inspection: bool


@dataclass(frozen=True)
class HandleIdentity:
    volume_id: str
    file_id: str
    is_directory: bool
    is_reparse_point: bool
    is_network_resource: bool
    is_case_sensitive_directory: bool
    link_count: int | None
    final_path: str


@dataclass(frozen=True)
class OpenedFileEvidence:
    identity: HandleIdentity
    ancestor_file_ids: tuple[str, ...]
    opened_relative_to_root_handle: bool
    reparse_traversal_blocked: bool
    access_mode: str


class WindowsSecureFileBackend(Protocol):
    """Native adapter contract. Implementations are not trusted until reviewed."""

    def probe_capabilities(self) -> SecureBackendCapabilities: ...

    def open_root(self, root_ref: str, *, access_mode: str) -> Any: ...

    def inspect_handle(self, handle: Any) -> HandleIdentity: ...

    def open_beneath(
        self, root_handle: Any, components: Sequence[str], *, access_mode: str
    ) -> tuple[Any, OpenedFileEvidence]: ...

    def read_handle(self, handle: Any, *, byte_limit: int, deadline: float) -> bytes: ...

    def close_handle(self, handle: Any) -> None: ...


def validate_backend_capabilities(capabilities: SecureBackendCapabilities) -> None:
    required = (
        "supports_root_relative_open",
        "blocks_reparse_traversal_for_all_components",
        "supports_reparse_tag_inspection",
        "supports_stable_file_id",
        "supports_stable_volume_id",
        "supports_case_sensitivity_probe",
        "supports_atomic_open_beneath",
        "supports_read_only_handles",
        "supports_network_path_detection",
        "supports_link_count_inspection",
    )
    if capabilities.platform.casefold() != "windows":
        _fail("SECURE_BACKEND_UNSUPPORTED", "Secure file backend must run on Windows.")
    missing = [name for name in required if getattr(capabilities, name) is not True]
    if missing:
        _fail(
            "SECURE_BACKEND_UNSUPPORTED",
            "Required native security capabilities are missing: " + ", ".join(missing),
        )
    if not capabilities.backend_version:
        _fail("SECURE_BACKEND_UNSUPPORTED", "Backend version must be identified.")


def validate_root_identity(identity: HandleIdentity) -> None:
    if not identity.volume_id or not identity.file_id or not identity.final_path:
        _fail("SECURE_ROOT_IDENTITY_UNKNOWN", "Root handle identity is incomplete.")
    if not identity.is_directory:
        _fail("SECURE_ROOT_NOT_DIRECTORY", "Authorized root handle is not a directory.")
    if identity.is_reparse_point:
        _fail("SECURE_ROOT_REPARSE_POINT", "Authorized root cannot be a reparse point.")
    if identity.is_network_resource:
        _fail("SECURE_ROOT_NETWORK_UNSUPPORTED", "Network roots are disabled in the first release.")
    if identity.is_case_sensitive_directory:
        _fail("SECURE_ROOT_CASE_MODE_UNSUPPORTED", "Case-sensitive directories are not supported.")
    if identity.link_count is None or identity.link_count != 1:
        _fail("SECURE_ROOT_LINK_IDENTITY_UNKNOWN", "Root link count is unknown or ambiguous.")


def validate_opened_file(
    root: HandleIdentity,
    evidence: OpenedFileEvidence,
) -> None:
    identity = evidence.identity
    if evidence.access_mode != "read" or evidence.access_mode != "read":
        _fail("SECURE_ACCESS_MODE_DENIED", "Only read-only access is supported.")
    if not evidence.opened_relative_to_root_handle:
        _fail("SECURE_OPEN_NOT_ROOT_RELATIVE", "Target was not opened relative to the authorized root handle.")
    if not evidence.reparse_traversal_blocked or identity.is_reparse_point:
        _fail("SECURE_REPARSE_TRAVERSAL", "Reparse traversal was not conclusively blocked.")
    if identity.is_directory:
        _fail("SECURE_TARGET_NOT_FILE", "Only regular file targets are supported.")
    if identity.is_network_resource or identity.is_case_sensitive_directory:
        _fail("SECURE_TARGET_UNSUPPORTED", "Target filesystem semantics are unsupported.")
    if not identity.volume_id or not identity.file_id or not identity.final_path:
        _fail("SECURE_TARGET_IDENTITY_UNKNOWN", "Target handle identity is incomplete.")
    if identity.volume_id != root.volume_id:
        _fail("SECURE_CROSS_VOLUME_DENIED", "Target is not on the authorized root volume.")
    if root.file_id not in evidence.ancestor_file_ids:
        _fail("SECURE_TARGET_OUTSIDE_ROOT", "Handle ancestry does not contain the authorized root.")
    if identity.link_count is None or identity.link_count != 1:
        _fail("SECURE_HARDLINK_UNSUPPORTED", "Hard-link identity is unknown or ambiguous.")
