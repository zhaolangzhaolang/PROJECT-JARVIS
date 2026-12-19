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



def load_policy_configuration(path: str | Path) -> dict[str, Any]:
    """Load a bounded JSON policy file from one explicit, non-symlink regular file."""
    import json
    import os
    import stat

    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise ReadinessConfigurationError("an explicit policy file path is required")
    file_path = Path(path).expanduser()
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        before_open = file_path.lstat()
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if file_path.is_symlink() or stat.S_ISLNK(before_open.st_mode) or (
            reparse_flag and getattr(before_open, "st_file_attributes", 0) & reparse_flag
        ) or getattr(before_open, "st_reparse_tag", 0):
            raise ReadinessConfigurationError("policy file must not be a symbolic link or reparse point")
        fd = os.open(str(file_path), flags)
    except ReadinessConfigurationError:
        raise
    except (OSError, ValueError) as exc:
        raise ReadinessConfigurationError("policy file cannot be opened safely") from exc
    try:
        metadata = os.fstat(fd)
        after_open = file_path.lstat()
        if (metadata.st_dev, metadata.st_ino) != (before_open.st_dev, before_open.st_ino) or (
            metadata.st_dev, metadata.st_ino
        ) != (after_open.st_dev, after_open.st_ino):
            raise ReadinessConfigurationError("policy file changed while being opened")
        if file_path.is_symlink() or stat.S_ISLNK(after_open.st_mode) or (
            reparse_flag and getattr(after_open, "st_file_attributes", 0) & reparse_flag
        ) or getattr(after_open, "st_reparse_tag", 0) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 65536:
            raise ReadinessConfigurationError("policy file must be a regular file no larger than 64 KiB")
        chunks = bytearray()
        while len(chunks) <= 65536:
            chunk = os.read(fd, min(8192, 65537 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > 65536:
            raise ReadinessConfigurationError("policy file exceeds the 64 KiB limit")
    finally:
        os.close(fd)

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ReadinessConfigurationError("policy JSON contains duplicate keys")
            result[key] = value
        return result

    try:
        parsed = json.loads(
            bytes(chunks).decode("utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=lambda _value: (_ for _ in ()).throw(
                ReadinessConfigurationError("policy JSON contains a non-finite number")
            ),
        )
    except ReadinessConfigurationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ReadinessConfigurationError("policy file is not valid UTF-8 JSON") from exc
    return validate_policy_configuration(parsed)
