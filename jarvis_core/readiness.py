"""Read-only, Core-owned readiness adapters.

Adapters accept explicit inputs and expose only boolean outcomes to the supervisor.
They perform no discovery, persistence, logging, or service activation.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any
from pathlib import Path

from jarvis_core.policy import canonical_json
from jarvis_core.runtime import HealthError, check_database


ReadinessCheck = Callable[[], bool]
_OPERATION = re.compile(r"^[a-z][a-z0-9_.:-]{0,79}$")
_ALLOWED_POLICY_KEYS = frozenset({
    "allow_third_party",
    "allow_wildcard_scopes",
    "allow_l3_with_approval",
    "require_approval_for_all",
    "allowed_operations",
    "blocked_operations",
})
_BOOLEAN_POLICY_KEYS = frozenset({
    "allow_third_party",
    "allow_wildcard_scopes",
    "allow_l3_with_approval",
    "require_approval_for_all",
})


class ReadinessConfigurationError(ValueError):
    """A safe, stable error for invalid local readiness configuration."""


def validate_policy_configuration(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and return a detached JSON-compatible policy snapshot."""
    if not isinstance(policy, Mapping):
        raise ReadinessConfigurationError("policy configuration must be an object")
    try:
        # Canonical serialization rejects custom/non-JSON values and non-finite numbers.
        detached = __import__("json").loads(canonical_json(dict(policy)))
    except Exception as exc:
        raise ReadinessConfigurationError("policy configuration is not valid JSON data") from exc
    if not isinstance(detached, dict) or set(detached) - _ALLOWED_POLICY_KEYS:
        raise ReadinessConfigurationError("policy configuration contains unsupported fields")
    for key in _BOOLEAN_POLICY_KEYS:
        if key in detached and type(detached[key]) is not bool:
            raise ReadinessConfigurationError("policy boolean setting has an invalid type")
    for key in ("allowed_operations", "blocked_operations"):
        if key in detached:
            values = detached[key]
            if (not isinstance(values, list)
                    or any(not isinstance(item, str) or not _OPERATION.fullmatch(item)
                           for item in values)
                    or len(values) != len(set(values))):
                raise ReadinessConfigurationError("policy operation list is invalid")
    allowed = set(detached.get("allowed_operations", []))
    blocked = set(detached.get("blocked_operations", []))
    if allowed & blocked:
        raise ReadinessConfigurationError("policy operation allowlist conflicts with blocklist")
    return detached


def database_readiness_check(path: str | Path) -> ReadinessCheck:
    """Build a read-only DB check bound to one explicit path."""
    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise ValueError("an explicit database path is required")
    explicit_path = Path(path)

    def check() -> bool:
        try:
            result = check_database(explicit_path)
            return result.get("status") == "healthy" and result.get("read_only") is True
        except (HealthError, OSError, ValueError):
            return False

    return check


def policy_readiness_check(policy: Mapping[str, Any]) -> ReadinessCheck:
    """Build a check over a detached, validated snapshot of local Core policy."""
    snapshot = validate_policy_configuration(policy)
    canonical_snapshot = canonical_json(snapshot)

    def check() -> bool:
        # The captured snapshot is immutable-by-ownership; revalidation guards this
        # adapter if a mutable nested value is ever accidentally exposed internally.
        try:
            return canonical_json(snapshot) == canonical_snapshot
        except Exception:
            return False

    return check
