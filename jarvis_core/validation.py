"""Fail-closed semantic validation for JARVIS protocol objects.

This module validates structure with the checked-in Draft 2020-12 schema,
then applies Core-owned cross-object invariants. It performs no I/O and
never executes skills.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib.resources import files as package_files
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker, ValidationError as SchemaError


SCHEMA_PATH = package_files("jarvis_core").joinpath("schemas", "protocol-v0.1.schema.json")
_SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
_FORMAT_CHECKER = FormatChecker()


@dataclass(frozen=True)
class CoreValidationError(ValueError):
    code: str
    message: str

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


def _fail(code: str, message: str) -> None:
    raise CoreValidationError(code, message)


def _parse_timestamp(value: str, code: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        _fail(code, "Timestamp must be a valid ISO-8601 date-time.")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        _fail(code, "Timestamp must include a timezone.")
    return parsed.astimezone(timezone.utc)


def validate_object(name: str, instance: Mapping[str, Any]) -> None:
    """Validate one protocol object against its canonical JSON Schema."""
    if name not in _SCHEMA["$defs"] or name in {"Id", "Timestamp", "Privacy"}:
        _fail("SCHEMA_DEFINITION_UNKNOWN", f"Unknown protocol definition: {name}")
    validator = Draft202012Validator(
        {"$schema": _SCHEMA["$schema"], "$defs": _SCHEMA["$defs"],
         "$ref": f"#/$defs/{name}"},
        format_checker=_FORMAT_CHECKER,
    )
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        _fail("SCHEMA_INVALID", f"{name}: {first.message}")


def validate_request(
    request: Mapping[str, Any],
    *,
    session: Mapping[str, Any],
    policy: Mapping[str, Any],
    now: datetime | None = None,
) -> None:
    """Validate request/session identity, privacy, scope and resource budgets."""
    validate_object("Request", request)
    if request["session_id"] != session.get("session_id"):
        _fail("REQUEST_SESSION_MISMATCH", "Request does not belong to the active session.")
    if request["constraints"]["privacy"] != session.get("privacy"):
        _fail("REQUEST_PRIVACY_MISMATCH", "A request cannot weaken or change session privacy.")
    requested = set(request["constraints"]["allowed_scopes"])
    granted = set(session.get("granted_scopes", []))
    policy_scopes = set(policy.get("allowed_scopes", granted))
    if not requested.issubset(granted & policy_scopes):
        _fail("REQUEST_SCOPE_ESCALATION", "Requested scopes exceed session or policy grants.")
    if request["constraints"]["max_steps"] > int(policy.get("max_steps", 100)):
        _fail("REQUEST_BUDGET_EXCEEDED", "Requested step budget exceeds Core policy.")
    if request["constraints"]["max_runtime_seconds"] > int(policy.get("max_runtime_seconds", 86400)):
        _fail("REQUEST_BUDGET_EXCEEDED", "Requested runtime exceeds Core policy.")
    received_at = now or datetime.now(timezone.utc)
    deadline = request["constraints"]["deadline"]
    if deadline is not None and _parse_timestamp(deadline, "REQUEST_DEADLINE_INVALID") <= received_at:
        _fail("REQUEST_DEADLINE_INVALID", "Request deadline must be in the future.")


def _manifest_key(skill_id: str, version: str) -> str:
    return f"{skill_id}@{version}"


def validate_plan(
    plan: Mapping[str, Any],
    *,
    request: Mapping[str, Any],
    skills: Mapping[str, Mapping[str, Any]],
    policy: Mapping[str, Any],
) -> None:
    """Validate plan linkage, dependency DAG, registered skills and permissions."""
    validate_object("Plan", plan)
    if plan["request_id"] != request["request_id"]:
        _fail("PLAN_REQUEST_MISMATCH", "Plan references a different request.")
    steps = plan["steps"]
    limits = min(int(request["constraints"]["max_steps"]), int(policy.get("max_steps", 100)))
    if len(steps) > limits:
        _fail("PLAN_STEP_LIMIT_EXCEEDED", "Plan contains more steps than permitted.")

    by_id: dict[str, Mapping[str, Any]] = {}
    for step in steps:
        step_id = step["step_id"]
        if step_id in by_id:
            _fail("PLAN_STEP_ID_DUPLICATE", f"Duplicate step id: {step_id}")
        by_id[step_id] = step

    for step in steps:
        for dependency in step["depends_on"]:
            if dependency == step["step_id"] or dependency not in by_id:
                _fail("PLAN_DEPENDENCY_INVALID", f"Invalid dependency {dependency}.")
    # Kahn's algorithm: reject cycles before any execution can be scheduled.
    remaining = {sid: set(step["depends_on"]) for sid, step in by_id.items()}
    ready = [sid for sid, deps in remaining.items() if not deps]
    visited = 0
    while ready:
        current = ready.pop()
        visited += 1
        for sid, deps in remaining.items():
            if current in deps:
                deps.remove(current)
                if not deps:
                    ready.append(sid)
    if visited != len(remaining):
        _fail("PLAN_DEPENDENCY_CYCLE", "Plan dependency graph contains a cycle.")

    allowed_scopes = set(request["constraints"]["allowed_scopes"])
    for step in steps:
        key = _manifest_key(step["skill_id"], step["skill_version"])
        manifest = skills.get(key)
        if manifest is None or not manifest.get("enabled", False):
            _fail("SKILL_NOT_REGISTERED", f"Skill is not registered and enabled: {key}")
        # "enabled" is Core registry metadata, not part of the signed manifest contract.
        manifest_contract = {k: v for k, v in manifest.items() if k != "enabled"}
        validate_object("SkillManifest", manifest_contract)
        if manifest.get("skill_id") != step["skill_id"] or manifest.get("skill_version") != step["skill_version"]:
            _fail("SKILL_VERSION_MISMATCH", f"Manifest identity mismatch for {key}.")
        behavior = manifest["behavior"]
        if behavior["read_only"] and behavior["has_side_effects"]:
            _fail("SKILL_MANIFEST_INCONSISTENT", f"Read-only skill {key} declares side effects.")
        if step["expected_effect"] == "read_only" and not behavior["read_only"]:
            _fail("PLAN_EFFECT_UNDERESTATED", f"Step {step['step_id']} understates skill effects.")
        for permission in manifest["permissions"]:
            if permission["type"] not in allowed_scopes:
                _fail("REQUEST_SCOPE_ESCALATION", f"Request lacks permission {permission['type']}.")
        try:
            Draft202012Validator(manifest["input_schema"]).validate(step["input"])
        except SchemaError as exc:
            _fail("SKILL_INPUT_INVALID", f"Input rejected by {key}: {exc.message}")


def validate_invocation(
    invocation: Mapping[str, Any],
    *,
    task_id: str,
    step: Mapping[str, Any],
    manifest: Mapping[str, Any],
    capability: Mapping[str, Any],
    task_deadline: str | None = None,
    now: datetime | None = None,
) -> None:
    """Ensure a single invocation exactly matches Core's approved step and capability."""
    validate_object("SkillInvocation", invocation)
    expected = {
        "task_id": task_id,
        "step_id": step["step_id"],
        "skill_id": step["skill_id"],
        "skill_version": step["skill_version"],
    }
    for field, value in expected.items():
        if invocation[field] != value:
            _fail("INVOCATION_BINDING_MISMATCH", f"Invocation {field} does not match the active step.")
    if invocation["input"] != step["input"]:
        _fail("INVOCATION_BINDING_MISMATCH", "Invocation input differs from the validated plan step.")
    if manifest["skill_id"] != step["skill_id"] or manifest["skill_version"] != step["skill_version"]:
        _fail("SKILL_VERSION_MISMATCH", "Invocation manifest does not match the planned skill.")
    if invocation["capability_token_ref"] != capability.get("token_ref"):
        _fail("CAPABILITY_SCOPE_DENIED", "Capability reference was not issued by Core.")
    for field in ("task_id", "step_id", "skill_id", "operation", "target_ref"):
        if field in capability and field in invocation and invocation[field] != capability[field]:
            _fail("CAPABILITY_SCOPE_DENIED", f"Capability is not valid for {field}.")
    deadline = _parse_timestamp(invocation["deadline"], "INVOCATION_DEADLINE_INVALID")
    current = now or datetime.now(timezone.utc)
    if deadline <= current:
        _fail("INVOCATION_DEADLINE_INVALID", "Invocation deadline has expired.")
    timeout = int(manifest["behavior"]["max_timeout_seconds"])
    if (deadline - current).total_seconds() > timeout:
        _fail("INVOCATION_DEADLINE_INVALID", "Invocation deadline exceeds skill timeout.")
    if task_deadline and deadline > _parse_timestamp(task_deadline, "INVOCATION_DEADLINE_INVALID"):
        _fail("INVOCATION_DEADLINE_INVALID", "Invocation exceeds task deadline.")


def validate_result(
    result: Mapping[str, Any],
    *,
    invocation: Mapping[str, Any],
    manifest: Mapping[str, Any],
) -> None:
    """Validate result correlation, time ordering and declared side effects."""
    validate_object("SkillResult", result)
    if result["invocation_id"] != invocation["invocation_id"]:
        _fail("RESULT_INVOCATION_MISMATCH", "Result belongs to another invocation.")
    started = _parse_timestamp(result["started_at"], "RESULT_TIME_INVALID")
    finished = _parse_timestamp(result["finished_at"], "RESULT_TIME_INVALID")
    if finished < started:
        _fail("RESULT_TIME_INVALID", "Result finish time precedes start time.")
    status = result["status"]
    if status == "success" and result["error"] is not None:
        _fail("RESULT_STATUS_ERROR_MISMATCH", "Successful result cannot contain an error.")
    if status in {"failure", "timeout", "cancelled", "unknown"} and result["error"] is None:
        _fail("RESULT_STATUS_ERROR_MISMATCH", "Non-success result must include an error.")
    if result["side_effects"] and manifest["behavior"]["read_only"]:
        _fail("RESULT_SIDE_EFFECT_UNDECLARED", "Read-only skill reported side effects.")



def validate_approval(
    ticket: Mapping[str, Any],
    *,
    task_id: str,
    step_id: str,
    expected_action: Mapping[str, Any],
    now: datetime | None = None,
) -> None:
    """Validate that an approval is current and bound to the exact action."""
    validate_object("ApprovalTicket", ticket)
    if ticket["task_id"] != task_id or ticket["step_id"] != step_id:
        _fail("APPROVAL_BINDING_MISMATCH", "Approval belongs to another task or step.")
    if dict(ticket["action"]) != dict(expected_action):
        _fail("APPROVAL_BINDING_MISMATCH", "Approved action differs from the action about to execute.")
    if ticket["status"] != "approved":
        _fail("APPROVAL_NOT_GRANTED", "Approval ticket is not in approved state.")
    current = now or datetime.now(timezone.utc)
    if _parse_timestamp(ticket["expires_at"], "APPROVAL_EXPIRED") <= current:
        _fail("APPROVAL_EXPIRED", "Approval ticket has expired.")
