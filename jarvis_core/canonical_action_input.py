"""Shared Core-owned canonical action-input digest contract."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from jarvis_core.validation import CoreValidationError


def canonical_json(value: Any) -> str:
    """Serialize finite JSON data deterministically as compact Unicode JSON."""
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CoreValidationError(
            "POLICY_INPUT_INVALID", "Policy input must be finite JSON data."
        ) from exc


def sha256_digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CanonicalActionInput:
    """Immutable digest contract shared by policy, snapshots and safe preview.

    Canonical JSON strings are retained only as transient Core-owned values;
    callers must not persist raw parameter JSON merely to construct a preview.
    """
    parameters_json: str
    parameters_digest: str
    data_scope_json: str
    data_scope_digest: str


def verify_canonical_action_input(value: CanonicalActionInput) -> None:
    """Verify canonical JSON and both digests before snapshot binding."""
    if not isinstance(value, CanonicalActionInput):
        raise CoreValidationError("CANONICAL_ACTION_INPUT_INVALID", "Expected Core canonical action input.")
    try:
        parameters = json.loads(value.parameters_json)
        scope = json.loads(value.data_scope_json)
    except (TypeError, ValueError) as exc:
        raise CoreValidationError(
            "CANONICAL_ACTION_INPUT_INVALID", "Canonical action input JSON is malformed."
        ) from exc
    if (canonical_json(parameters) != value.parameters_json
            or canonical_json(scope) != value.data_scope_json
            or sha256_digest(parameters) != value.parameters_digest
            or sha256_digest(scope) != value.data_scope_digest):
        raise CoreValidationError(
            "CANONICAL_ACTION_INPUT_INVALID", "Canonical action input digest verification failed."
        )
    required_scope_fields = {
        "permissions", "network_access", "sends_data_to_external_services",
        "external_services", "privacy",
    }
    if not isinstance(scope, dict) or set(scope) != required_scope_fields:
        raise CoreValidationError(
            "CANONICAL_ACTION_INPUT_INVALID", "Canonical data-scope shape is invalid."
        )
    if (type(scope["network_access"]) is not bool
            or type(scope["sends_data_to_external_services"]) is not bool
            or scope["privacy"] not in {"standard", "private", "local_only"}):
        raise CoreValidationError(
            "CANONICAL_ACTION_INPUT_INVALID", "Canonical data-handling values are invalid."
        )
    permissions = scope["permissions"]
    services = scope["external_services"]
    if not isinstance(permissions, list) or not isinstance(services, list):
        raise CoreValidationError(
            "CANONICAL_ACTION_INPUT_INVALID", "Canonical permission/service collections are invalid."
        )
    if any(
        not isinstance(item, dict) or set(item) != {"type", "scope"}
        or not isinstance(item["type"], str) or not item["type"]
        or not isinstance(item["scope"], str) or not item["scope"]
        for item in permissions
    ):
        raise CoreValidationError(
            "CANONICAL_ACTION_INPUT_INVALID", "Canonical permission entry is invalid."
        )
    permission_keys = [(item["type"], item["scope"]) for item in permissions]
    if permission_keys != sorted(set(permission_keys)):
        raise CoreValidationError(
            "CANONICAL_ACTION_INPUT_INVALID", "Canonical permissions must be sorted and unique."
        )
    if (any(not isinstance(item, str) or not item for item in services)
            or services != sorted(set(services))):
        raise CoreValidationError(
            "CANONICAL_ACTION_INPUT_INVALID", "Canonical external services must be sorted and unique."
        )


def build_canonical_action_input(
    *,
    parameters: Any,
    permissions: Sequence[Mapping[str, str]],
    network_access: bool,
    sends_data_to_external_services: bool,
    external_services: Sequence[str],
    privacy: str,
) -> CanonicalActionInput:
    """Build exact parameter and policy-derived data-scope identities.

    This function is called only after manifest and requested-scope validation.
    It derives the scope payload from Core-resolved manifest facts; no caller
    supplied digest or precomputed scope payload is accepted.
    """
    if privacy not in {"standard", "private", "local_only"}:
        raise CoreValidationError("POLICY_CONTEXT_INVALID", "Unknown privacy mode.")
    if type(network_access) is not bool or type(sends_data_to_external_services) is not bool:
        raise CoreValidationError("POLICY_INPUT_INVALID", "Data handling flags must be booleans.")
    normalized_permissions = []
    for item in permissions:
        if not isinstance(item, Mapping) or set(item) != {"type", "scope"}:
            raise CoreValidationError("POLICY_INPUT_INVALID", "Permissions must contain exact type and scope fields.")
        permission_type, scope = item["type"], item["scope"]
        if not isinstance(permission_type, str) or not permission_type:
            raise CoreValidationError("POLICY_INPUT_INVALID", "Permission type is invalid.")
        if not isinstance(scope, str) or not scope:
            raise CoreValidationError("POLICY_INPUT_INVALID", "Permission scope is invalid.")
        normalized_permissions.append({"type": permission_type, "scope": scope})
    normalized_permissions.sort(key=lambda item: (item["type"], item["scope"]))
    normalized_services = []
    for service in external_services:
        if not isinstance(service, str) or not service:
            raise CoreValidationError("POLICY_INPUT_INVALID", "External service identity is invalid.")
        normalized_services.append(service)
    normalized_services.sort()
    scope_payload = {
        "permissions": normalized_permissions,
        "network_access": network_access,
        "sends_data_to_external_services": sends_data_to_external_services,
        "external_services": normalized_services,
        "privacy": privacy,
    }
    parameters_json = canonical_json(parameters)
    data_scope_json = canonical_json(scope_payload)
    return CanonicalActionInput(
        parameters_json=parameters_json,
        parameters_digest="sha256:" + hashlib.sha256(parameters_json.encode("utf-8")).hexdigest(),
        data_scope_json=data_scope_json,
        data_scope_digest="sha256:" + hashlib.sha256(data_scope_json.encode("utf-8")).hexdigest(),
    )
