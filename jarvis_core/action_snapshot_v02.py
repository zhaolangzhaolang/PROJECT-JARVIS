"""Exact structural contract for Action Snapshot V0.2 evidence.

Grant-set digests are recomputed over canonical typed records before acceptance. Active grants must also be valid at the snapshot preparation instant; action creation time is bound to the CoreClock observation.

Validation is structural only: it does not authenticate records, establish trust,
or authorize review, approval, dispatch, persistence, or execution.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping

from jarvis_core.validation import CoreValidationError
from jarvis_core.action_snapshot_v02_canonical import (
    action_snapshot_v02_digest, parse_canonical_snapshot_v02,
)

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")

# Exact keys intentionally make partial/unknown evidence profiles fail closed.
_FIELDS = {
    "source": {"request_id", "task_id", "task_version", "step_id", "step_version",
               "step_input_digest", "resolver_id", "resolver_version"},
    "session": {"session_id", "lifecycle_version", "status", "privacy_mode"},
    "catalogue": {"schema_version", "revision", "digest", "operation_id",
                  "entry_digest", "input_schema_digest", "target_resolver_id",
                  "target_resolver_version", "preview_renderer_id", "preview_renderer_version"},
    "provenance": {"skill_id", "skill_version", "manifest_digest", "artifact_digest",
                   "provenance_record_id", "provenance_evidence_digest",
                   "publisher_key_fingerprint", "trust_root_id", "trust_root_revision",
                   "trust_evidence_digest", "owner_review_id", "owner_review_digest",
                   "owner_review_decision"},
    "grants": {"revision", "digest", "active_grants"},
    "policy": {"schema_version", "revision", "config_digest", "engine_id",
               "engine_version", "decision", "reason_codes"},
    "clock": {"clock_id", "epoch_id", "wall_time_utc", "health", "observation_sequence"},
}
_GRANT_FIELDS = {"grant_id", "revision", "permission_type", "scope_digest", "granted_at", "expires_at"}


def _fail(message: str) -> None:
    raise CoreValidationError("ACTION_SNAPSHOT_V02_SCHEMA_INVALID", message)


def _exact_object(value: Any, fields: set[str], label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        _fail(f"{label} must contain exactly the defined fields.")
    return value


def _identifier(value: Any, label: str) -> None:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        _fail(f"{label} is not a valid bounded identifier.")


def _revision(value: Any, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value < 2**63:
        _fail(f"{label} must be a positive signed 64-bit integer.")


def _digest(value: Any, label: str) -> None:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        _fail(f"{label} must be a lowercase SHA-256 digest.")


def _timestamp(value: Any, label: str, *, nullable: bool = False) -> datetime | None:
    if nullable and value is None:
        return None
    if not isinstance(value, str):
        _fail(f"{label} must be a timezone-aware UTC timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        _fail(f"{label} must be a valid ISO-8601 timestamp.")
    if parsed.tzinfo is None or parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        _fail(f"{label} must use UTC.")
    return parsed


@dataclass(frozen=True)
class ActionSnapshotV02Evidence:
    """Immutable, structurally validated evidence sections (not authenticated)."""
    sections: Mapping[str, Mapping[str, Any]]

    def section(self, name: str) -> Mapping[str, Any]:
        return self.sections[name]


@dataclass(frozen=True)
class ActionSnapshotV02:
    """Canonical integrity-checked envelope; not a trusted or authorized snapshot."""
    payload: Mapping[str, Any]
    snapshot_digest: str
    evidence: ActionSnapshotV02Evidence


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def validate_action_snapshot_v02(payload: Mapping[str, Any]) -> ActionSnapshotV02:
    """Validate exact envelope shape, typed fields and internal cross-references."""
    if not isinstance(payload, Mapping) or set(payload) != {"schema_version", "action", "evidence"}:
        _fail("Snapshot envelope must contain exactly schema_version, action and evidence.")
    if payload.get("schema_version") != "0.2":
        _fail("Unsupported Action Snapshot schema version.")
    action = _exact_object(payload["action"], {
        "request_id", "task_id", "step_id", "session_id", "skill_id", "skill_version",
        "manifest_digest", "operation_id", "target_ref", "parameters_digest",
        "data_scope_digest", "privacy_mode", "risk_level", "reversibility",
        "policy_decision", "created_at",
    }, "action")
    evidence_raw = _exact_object(payload["evidence"], set(_FIELDS) | {"section_digests"}, "evidence")
    sections: dict[str, Mapping[str, Any]] = {}
    for name, fields in _FIELDS.items():
        sections[name] = _exact_object(evidence_raw[name], fields, name)
    declared_section_digests = _exact_object(
        evidence_raw["section_digests"], set(_FIELDS), "evidence.section_digests"
    )
    for name, section in sections.items():
        _digest(declared_section_digests[name], f"section_digests.{name}")
        computed = action_snapshot_v02_digest({
            "schema_version": "0.2", "section": name, "record": section,
        })
        if declared_section_digests[name] != computed:
            _fail(f"{name} evidence digest does not match its canonical record.")

    for key in ("request_id", "task_id", "step_id", "session_id", "skill_id", "skill_version",
                "operation_id", "target_ref"):
        _identifier(action[key], f"action.{key}")
    for key in ("manifest_digest", "parameters_digest", "data_scope_digest"):
        _digest(action[key], f"action.{key}")
    if action["privacy_mode"] not in {"standard", "private", "local_only"}:
        _fail("Unknown action privacy mode.")
    if action["risk_level"] not in {"L1", "L2", "L3"}:
        _fail("Unknown action risk level.")
    if action["reversibility"] not in {"reversible", "irreversible", "unknown"}:
        _fail("Unknown action reversibility.")
    if action["policy_decision"] not in {"allowed", "approval_required"}:
        _fail("Denied or unknown policy decisions cannot be snapshotted.")
    action_created_at = _timestamp(action["created_at"], "action.created_at")

    src, ses, cat, prov, grants, policy, clock = (sections[n] for n in _FIELDS)
    for key in ("request_id", "task_id", "step_id", "resolver_id", "resolver_version"):
        _identifier(src[key], f"source.{key}")
    for key in ("task_version", "step_version"):
        _revision(src[key], f"source.{key}")
    _digest(src["step_input_digest"], "source.step_input_digest")
    if (src["request_id"], src["task_id"], src["step_id"]) != (
        action["request_id"], action["task_id"], action["step_id"]
    ):
        _fail("Source request/task/step identity differs from action.")
    _identifier(ses["session_id"], "session.session_id")
    _revision(ses["lifecycle_version"], "session.lifecycle_version")
    if ses["status"] != "active":
        _fail("Only active sessions are structurally eligible.")
    if ses["privacy_mode"] not in {"standard", "private", "local_only"} or ses["privacy_mode"] != action["privacy_mode"]:
        _fail("Session privacy does not match action privacy.")
    if ses["session_id"] != action["session_id"]:
        _fail("Session identity differs from action.")

    for key in ("schema_version", "operation_id", "target_resolver_id",
                "target_resolver_version", "preview_renderer_id", "preview_renderer_version"):
        _identifier(cat[key], f"catalogue.{key}")
    for key in ("revision",):
        _revision(cat[key], f"catalogue.{key}")
    for key in ("digest", "entry_digest", "input_schema_digest"):
        _digest(cat[key], f"catalogue.{key}")
    if cat["operation_id"] != action["operation_id"]:
        _fail("Catalogue operation differs from action.")

    for key in ("skill_id", "skill_version", "provenance_record_id", "publisher_key_fingerprint",
                "trust_root_id", "owner_review_id"):
        _identifier(prov[key], f"provenance.{key}")
    for key in ("manifest_digest", "artifact_digest", "provenance_evidence_digest",
                "trust_evidence_digest", "owner_review_digest"):
        _digest(prov[key], f"provenance.{key}")
    _revision(prov["trust_root_revision"], "provenance.trust_root_revision")
    if prov["owner_review_decision"] != "approved":
        _fail("Owner skill review must be approved.")
    if (prov["skill_id"], prov["skill_version"], prov["manifest_digest"]) != (
        action["skill_id"], action["skill_version"], action["manifest_digest"]
    ):
        _fail("Provenance skill/manifest identity differs from action.")

    _revision(grants["revision"], "grants.revision")
    _digest(grants["digest"], "grants.digest")
    if not isinstance(grants["active_grants"], list) or len(grants["active_grants"]) > 256:
        _fail("Active grants must be a bounded array.")
    grant_ids: list[str] = []
    for item in grants["active_grants"]:
        grant = _exact_object(item, _GRANT_FIELDS, "active grant")
        _identifier(grant["grant_id"], "grant.grant_id")
        _revision(grant["revision"], "grant.revision")
        _identifier(grant["permission_type"], "grant.permission_type")
        _digest(grant["scope_digest"], "grant.scope_digest")
        granted_at = _timestamp(grant["granted_at"], "grant.granted_at")
        expires_at = _timestamp(grant["expires_at"], "grant.expires_at", nullable=True)
        if granted_at > action_created_at:
            _fail("An active grant cannot be granted after snapshot preparation.")
        if expires_at is not None and expires_at <= action_created_at:
            _fail("An expired grant cannot appear in the active grant set.")
        grant_ids.append(grant["grant_id"])
    if grant_ids != sorted(set(grant_ids)):
        _fail("Active grants must be sorted by unique grant_id.")
    computed_grant_digest = action_snapshot_v02_digest({
        "schema_version": "0.2",
        "active_grants": grants["active_grants"],
    })
    if grants["digest"] != computed_grant_digest:
        _fail("Grant-set digest does not match the canonical active grant records.")

    _identifier(policy["schema_version"], "policy.schema_version")
    _revision(policy["revision"], "policy.revision")
    _digest(policy["config_digest"], "policy.config_digest")
    _identifier(policy["engine_id"], "policy.engine_id")
    _identifier(policy["engine_version"], "policy.engine_version")
    if policy["decision"] != action["policy_decision"]:
        _fail("Policy evidence decision differs from action.")
    reasons = policy["reason_codes"]
    if not isinstance(reasons, list) or len(reasons) > 64 or any(
        not isinstance(x, str) or not _ID.fullmatch(x) for x in reasons
    ) or reasons != sorted(set(reasons)):
        _fail("Policy reason codes must be bounded, valid, sorted and unique.")

    for key in ("clock_id", "epoch_id"):
        _identifier(clock[key], f"clock.{key}")
    clock_wall_time = _timestamp(clock["wall_time_utc"], "clock.wall_time_utc")
    if clock_wall_time != action_created_at:
        _fail("Action creation time must match the bound CoreClock wall-time observation.")
    if clock["health"] != "healthy":
        _fail("CoreClock must be healthy at preparation.")
    _revision(clock["observation_sequence"], "clock.observation_sequence")

    # Recursively freeze mappings and arrays; digest remains integrity only.
    digest = action_snapshot_v02_digest(payload)
    frozen_payload = _freeze(dict(payload))
    frozen_evidence = frozen_payload["evidence"]
    return ActionSnapshotV02(frozen_payload, digest, ActionSnapshotV02Evidence(
        MappingProxyType({name: frozen_evidence[name] for name in _FIELDS})
    ))


def verify_action_snapshot_v02_bytes(raw: bytes) -> ActionSnapshotV02:
    """Verify canonical bytes and typed evidence integrity; never authenticates authority."""
    payload = parse_canonical_snapshot_v02(raw)
    return validate_action_snapshot_v02(payload)
