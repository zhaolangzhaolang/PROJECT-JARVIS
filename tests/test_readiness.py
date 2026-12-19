from __future__ import annotations

import json
import sqlite3

import pytest

from jarvis_core.readiness import (
    ReadinessConfigurationError,
    database_readiness_check,
    policy_readiness_check,
    validate_policy_configuration,
)
from jarvis_core.runtime import initialize_database


def test_database_adapter_uses_explicit_read_only_health(tmp_path):
    db = tmp_path / "jarvis.sqlite"
    initialize_database(db)
    before = db.read_bytes()
    mtime = db.stat().st_mtime_ns
    check = database_readiness_check(db)
    assert check() is True
    assert db.read_bytes() == before
    assert db.stat().st_mtime_ns == mtime


def test_database_adapter_missing_path_fails_closed_without_creation(tmp_path):
    db = tmp_path / "missing.sqlite"
    assert database_readiness_check(db)() is False
    assert not db.exists()


def test_database_adapter_does_not_discover_a_default_path(monkeypatch, tmp_path):
    from jarvis_core import readiness
    called = []
    monkeypatch.setattr(readiness, "check_database", lambda path: called.append(path) or {"status": "healthy", "read_only": True})
    assert database_readiness_check(tmp_path / "explicit.sqlite")() is True
    assert called == [tmp_path / "explicit.sqlite"]


def test_policy_snapshot_accepts_known_settings_and_detaches_input():
    source = {"require_approval_for_all": True, "blocked_operations": ["file.delete"]}
    check = policy_readiness_check(source)
    source["blocked_operations"].append("network.send")
    assert check() is True
    assert validate_policy_configuration({"require_approval_for_all": True}) == {
        "require_approval_for_all": True
    }


@pytest.mark.parametrize("policy", [
    {"unknown_setting": True},
    {"allow_third_party": "yes"},
    {"allowed_operations": "file.read"},
    {"allowed_operations": ["bad operation"]},
    {"allowed_operations": ["file.read", "file.read"]},
    {"allowed_operations": ["file.read"], "blocked_operations": ["file.read"]},
    {"allow_l3_with_approval": float("nan")},
])
def test_invalid_policy_configuration_fails_closed(policy):
    with pytest.raises(ReadinessConfigurationError):
        validate_policy_configuration(policy)


def test_policy_adapter_requires_explicit_mapping():
    with pytest.raises(ReadinessConfigurationError):
        policy_readiness_check(None)  # type: ignore[arg-type]


def test_policy_adapter_has_no_filesystem_side_effects(tmp_path):
    before = set(tmp_path.iterdir())
    assert policy_readiness_check({"allow_third_party": False})() is True
    assert set(tmp_path.iterdir()) == before
