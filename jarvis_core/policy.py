"""Deterministic, Core-owned policy evaluation.

Policy decisions are never accepted from models or skills. This module is pure:
it validates a registered manifest, derives canonical action digests, checks
permissions/privacy, and determines whether approval is required.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from jarvis_core.resource_scope import canonicalize_resource_ref, resource_is_within_scope
from jarvis_core.validation import (
    CoreValidationError, _parse_timestamp, validate_approval, validate_object,
)


@dataclass(frozen=True)
class PolicyDecision:
    decision: str  # allowed | approval_required | denied
    risk_level: str  # L1 | L2 | L3
    reasons: tuple[str, ...]
    action: Mapping[str, str]
    target_digest: str
    reversibility: str


def canonical_json(value: Any) -> str:
    """Serialize JSON data deterministically; reject non-JSON and non-finite values."""
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CoreValidationError("POLICY_INPUT_INVALID", "Policy input must be finite JSON data.") from exc


def sha256_digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _permission_granted(
    required: Mapping[str, str],
    granted: Sequence[Mapping[str, str]],
    *,
    target_ref: str,
    allow_wildcard: bool,
) -> bool:
    permission_type = required["type"]
    try:
        if not resource_is_within_scope(permission_type, target_ref, required["scope"]):
            return False
        for item in granted:
            if item.get("type") != permission_type:
                continue
            scope = item.get("scope")
            if allow_wildcard and scope == "*":
                return True
            if isinstance(scope, str) and resource_is_within_scope(
                permission_type, required["scope"], scope
            ):
                return True
        return False
    except CoreValidationError:
        return False


def evaluate_action(
    *,
    manifest: Mapping[str, Any],
    operation: str,
    target_ref: str,
    parameters: Any,
    data_scope: Sequence[Mapping[str, str]],
    granted_permissions: Sequence[Mapping[str, str]],
    privacy: str,
    policy: Mapping[str, Any],
    approval: Mapping[str, Any] | None = None,
    task_id: str | None = None,
    step_id: str | None = None,
    now: datetime | None = None,
) -> PolicyDecision:
    """Evaluate one exact action using Core policy; fail closed on malformed context."""
    try:
        validate_object("SkillManifest", manifest)
    except CoreValidationError:
        raise
    if not operation or not target_ref or privacy not in {"standard", "private", "local_only"}:
        raise CoreValidationError("POLICY_CONTEXT_INVALID", "Operation, target and valid privacy mode are required.")
    if manifest["behavior"]["read_only"] and manifest["behavior"]["has_side_effects"]:
        raise CoreValidationError("POLICY_MANIFEST_INVALID", "Read-only skill cannot declare side effects.")
    if manifest["publisher"]["kind"] == "third_party":
        if not policy.get("allow_third_party", False):
            return PolicyDecision("denied", "L3", ("third_party_skill_not_enabled",), {}, "", "unknown")
        if manifest["entrypoint"]["transport"] != "stdio":
            return PolicyDecision("denied", "L3", ("third_party_skill_requires_isolated_stdio",), {}, "", "unknown")

    reasons: list[str] = []
    if operation in set(policy.get("blocked_operations", [])):
        return PolicyDecision("denied", "L3", ("operation_blocked_by_core_policy",), {}, "", "unknown")
    allowed_operations = policy.get("allowed_operations")
    if allowed_operations is not None and operation not in set(allowed_operations):
        return PolicyDecision("denied", "L3", ("operation_not_allowlisted_by_core_policy",), {}, "", "unknown")
    required_permissions = manifest["permissions"]
    declared_scope = sorted(
        ({"type": p["type"], "scope": p["scope"]} for p in required_permissions),
        key=lambda p: (p["type"], p["scope"]),
    )
    requested_scope = sorted(
        ({"type": p["type"], "scope": p["scope"]} for p in data_scope),
        key=lambda p: (p["type"], p["scope"]),
    )
    if requested_scope != declared_scope:
        raise CoreValidationError(
            "POLICY_DATA_SCOPE_MISMATCH",
            "Action data scope must exactly match the registered manifest permissions.",
        )
    for required in required_permissions:
        if not _permission_granted(
            required, granted_permissions, target_ref=target_ref,
            allow_wildcard=bool(policy.get("allow_wildcard_scopes", False)),
        ):
            return PolicyDecision(
                "denied", "L3", (f"permission_missing:{required['type']}:{required['scope']}",),
                {}, "", "unknown",
            )

    data_handling = manifest["data_handling"]
    if privacy == "local_only" and (
        data_handling["network_access"] or data_handling["sends_data_to_external_services"]
    ):
        return PolicyDecision("denied", "L3", ("local_only_network_or_external_transfer",), {}, "", "unknown")
    if privacy == "private" and data_handling["sends_data_to_external_services"]:
        return PolicyDecision("denied", "L3", ("private_data_external_transfer",), {}, "", "unknown")

    reversibility = (
        "reversible" if manifest["behavior"]["reversible"]
        else "irreversible"
    )
    read_only = manifest["behavior"]["read_only"] and not manifest["behavior"]["has_side_effects"]
    external_transfer = data_handling["sends_data_to_external_services"]
    if read_only and not data_handling["network_access"] and not external_transfer:
        risk = "L1"
    elif manifest["behavior"]["reversible"] and manifest["behavior"]["idempotent"] and not external_transfer:
        risk = "L2"
    else:
        risk = "L3"

    if manifest["behavior"]["has_side_effects"]:
        reasons.append("skill_has_side_effects")
    if not manifest["behavior"]["reversible"]:
        reasons.append("action_not_reversible")
    if not manifest["behavior"]["idempotent"]:
        reasons.append("action_not_idempotent")
    if data_handling["network_access"]:
        reasons.append("skill_uses_network")
    if external_transfer:
        reasons.append("data_sent_to_external_service")
    if manifest["publisher"]["kind"] == "third_party":
        reasons.append("third_party_publisher")

    target_permission_types = [p["type"] for p in required_permissions
                               if p["type"].startswith(("filesystem.", "network."))]
    canonical_target = target_ref
    if target_permission_types:
        canonical_forms = {
            canonicalize_resource_ref(permission_type, target_ref)
            for permission_type in target_permission_types
        }
        if len(canonical_forms) != 1:
            raise CoreValidationError("POLICY_TARGET_AMBIGUOUS",
                                      "Conflicting canonical target identities.")
        canonical_target = next(iter(canonical_forms))
    parameters_digest = sha256_digest(parameters)
    data_scope_digest = sha256_digest({
        "permissions": declared_scope,
        "network_access": data_handling["network_access"],
        "sends_data_to_external_services": external_transfer,
        "external_services": sorted(data_handling.get("external_services", [])),
        "privacy": privacy,
    })
    target_digest = sha256_digest({"target_ref": canonical_target})
    action = {
        "skill_id": manifest["skill_id"],
        "operation": operation,
        "target_ref": canonical_target,
        "parameters_digest": parameters_digest,
        "data_scope_digest": data_scope_digest,
    }

    approval_required = (
        risk in {"L2", "L3"}
        or manifest["publisher"]["kind"] == "third_party"
        or bool(policy.get("require_approval_for_all", False))
    )
    if risk == "L3" and not policy.get("allow_l3_with_approval", False):
        return PolicyDecision("denied", risk, tuple(reasons + ["L3_requires_explicit_policy_enablement"]),
                              action, target_digest, reversibility)
    if not approval_required:
        return PolicyDecision("allowed", risk, tuple(reasons or ["read_only_local_action"]),
                              action, target_digest, reversibility)
    if approval is None:
        return PolicyDecision("approval_required", risk, tuple(reasons + ["user_approval_required"]),
                              action, target_digest, reversibility)
    if not task_id or not step_id:
        raise CoreValidationError("POLICY_APPROVAL_CONTEXT_MISSING", "Approval evaluation requires task and step IDs.")
    risk_assessment = approval.get("risk_assessment", {})
    if (risk_assessment.get("level") != risk
            or risk_assessment.get("reversibility") != reversibility):
        return PolicyDecision("denied", risk, tuple(reasons + ["approval_risk_assessment_mismatch"]),
                              action, target_digest, reversibility)
    try:
        validate_approval(
            approval, task_id=task_id, step_id=step_id,
            expected_action=action, now=now or datetime.now(timezone.utc),
        )
    except CoreValidationError as exc:
        return PolicyDecision("denied", risk, tuple(reasons + [exc.code]),
                              action, target_digest, reversibility)
    return PolicyDecision("allowed", risk, tuple(reasons + ["exact_action_approval_valid"]),
                          action, target_digest, reversibility)
