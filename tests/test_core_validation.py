"""Semantic validation tests for JARVIS Core; no skills are executed."""
import unittest
from datetime import datetime, timezone

from jarvis_core.validation import (
    CoreValidationError, validate_invocation, validate_plan,
    validate_request, validate_result, validate_approval,
)


NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


def request():
    return {
        "schema_version": "0.1", "request_id": "request_0001",
        "session_id": "session_0001", "source": "desktop_text",
        "user_goal": "Read a selected file",
        "constraints": {"allowed_scopes": ["files:read"], "deadline": None,
                        "privacy": "standard", "max_steps": 5,
                        "max_runtime_seconds": 120},
        "attachments": [], "created_at": "2026-12-19T11:59:00Z",
    }


def step(step_id="step_0001", deps=None):
    return {
        "step_id": step_id, "description": "Read selected file",
        "skill_id": "files.read", "skill_version": "0.1",
        "input": {"path_ref": "artifact_0001"},
        "depends_on": deps or [], "expected_effect": "read_only",
        "verification": {"type": "state_check"},
    }


def manifest():
    return {
        "manifest_version": "0.1", "skill_id": "files.read",
        "skill_version": "0.1", "provider": "jarvis-core",
        "description": "Read a selected file",
        "entrypoint": {"transport": "in_process", "protocol_version": "0.1"},
        "input_schema": {"type": "object", "required": ["path_ref"],
                         "properties": {"path_ref": {"type": "string"}},
                         "additionalProperties": False},
        "output_schema_ref": "schemas/file-result.json",
        "permissions": [{"type": "files:read", "scope": "user-selected"}],
        "behavior": {"read_only": True, "has_side_effects": False,
                     "reversible": True, "supports_cancel": True,
                     "idempotent": True, "max_timeout_seconds": 30,
                     "max_concurrency": 1},
        "data_handling": {"network_access": False,
                          "sends_data_to_external_services": False,
                          "external_services": []},
        "verification_methods": ["result_schema_valid"],
        "publisher": {"kind": "builtin", "identity": "PROJECT-JARVIS"},
        "enabled": True,
    }


class CoreValidationTests(unittest.TestCase):
    def test_request_rejects_scope_escalation(self):
        req = request()
        req["constraints"]["allowed_scopes"] = ["files:write"]
        with self.assertRaisesRegex(CoreValidationError, "REQUEST_SCOPE_ESCALATION"):
            validate_request(req, session={"session_id": "session_0001",
                "privacy": "standard", "granted_scopes": ["files:read"]},
                policy={"allowed_scopes": ["files:read"]}, now=NOW)

    def test_request_rejects_privacy_downgrade(self):
        req = request()
        req["constraints"]["privacy"] = "private"
        with self.assertRaisesRegex(CoreValidationError, "REQUEST_PRIVACY_MISMATCH"):
            validate_request(req, session={"session_id": "session_0001",
                "privacy": "local_only", "granted_scopes": ["files:read"]},
                policy={"allowed_scopes": ["files:read"]}, now=NOW)

    def test_plan_rejects_cycle(self):
        plan = {"schema_version": "0.1", "plan_id": "plan_0001",
                "request_id": "request_0001", "summary": "cycle",
                "steps": [step("step_0001", ["step_0002"]),
                          step("step_0002", ["step_0001"])]}
        with self.assertRaisesRegex(CoreValidationError, "PLAN_DEPENDENCY_CYCLE"):
            validate_plan(plan, request=request(),
                skills={"files.read@0.1": manifest()}, policy={"max_steps": 5})

    def test_plan_rejects_unregistered_skill(self):
        plan = {"schema_version": "0.1", "plan_id": "plan_0001",
                "request_id": "request_0001", "summary": "read",
                "steps": [step()]}
        with self.assertRaisesRegex(CoreValidationError, "SKILL_NOT_REGISTERED"):
            validate_plan(plan, request=request(), skills={}, policy={"max_steps": 5})

    def test_plan_rejects_invalid_skill_input(self):
        bad_manifest = manifest()
        bad_manifest["input_schema"]["required"] = ["missing"]
        plan = {"schema_version": "0.1", "plan_id": "plan_0001",
                "request_id": "request_0001", "summary": "read",
                "steps": [step()]}
        with self.assertRaisesRegex(CoreValidationError, "SKILL_INPUT_INVALID"):
            validate_plan(plan, request=request(),
                skills={"files.read@0.1": bad_manifest}, policy={"max_steps": 5})

    def test_invocation_must_match_plan_step(self):
        inv = {"schema_version": "0.1", "invocation_id": "invoke_0001",
               "task_id": "task_0001", "step_id": "step_0001",
               "skill_id": "files.read", "skill_version": "0.1",
               "input": {"path_ref": "other_file"},
               "capability_token_ref": "capability_0001",
               "idempotency_key": "idempotency_0001",
               "deadline": "2026-12-19T12:00:20Z", "trace_id": "trace_0001"}
        with self.assertRaisesRegex(CoreValidationError, "INVOCATION_BINDING_MISMATCH"):
            validate_invocation(inv, task_id="task_0001", step=step(),
                manifest=manifest(), capability={"token_ref": "capability_0001"},
                now=NOW)

    def test_result_rejects_mismatched_invocation(self):
        result = {"schema_version": "0.1", "invocation_id": "invoke_other",
                  "status": "success", "output": {}, "evidence": [],
                  "side_effects": [], "error": None,
                  "started_at": "2026-12-19T12:00:01Z",
                  "finished_at": "2026-12-19T12:00:02Z"}
        invocation = {"invocation_id": "invoke_0001"}
        with self.assertRaisesRegex(CoreValidationError, "RESULT_INVOCATION_MISMATCH"):
            validate_result(result, invocation=invocation, manifest=manifest())

    def test_result_rejects_side_effect_from_read_only_skill(self):
        result = {"schema_version": "0.1", "invocation_id": "invoke_0001",
                  "status": "success", "output": {}, "evidence": [],
                  "side_effects": [{"kind": "file_write"}], "error": None,
                  "started_at": "2026-12-19T12:00:01Z",
                  "finished_at": "2026-12-19T12:00:02Z"}
        with self.assertRaisesRegex(CoreValidationError, "RESULT_SIDE_EFFECT_UNDECLARED"):
            validate_result(result, invocation={"invocation_id": "invoke_0001"},
                            manifest=manifest())


    def test_plan_accepts_valid_registered_skill(self):
        plan = {"schema_version": "0.1", "plan_id": "plan_0001",
                "request_id": "request_0001", "summary": "read",
                "steps": [step()]}
        validate_plan(plan, request=request(),
            skills={"files.read@0.1": manifest()}, policy={"max_steps": 5})

    def test_approval_rejects_changed_target(self):
        ticket = {
            "schema_version": "0.1", "approval_id": "approval_0001",
            "task_id": "task_0001", "step_id": "step_0001",
            "action": {"skill_id": "files.write", "operation": "write",
                       "target_ref": "file:approved.txt",
                       "parameters_digest": "sha256:" + "a" * 64,
                       "data_scope_digest": "sha256:" + "b" * 64},
            "risk_assessment": {"level": "L2", "reasons": ["file write"],
                                "reversibility": "reversible"},
            "display": {"title": "Write file", "summary": "Write approved file",
                        "target_label": "approved.txt"},
            "expires_at": "2026-12-19T12:05:00Z", "status": "approved"}
        changed = dict(ticket["action"])
        changed["target_ref"] = "file:other.txt"
        with self.assertRaisesRegex(CoreValidationError, "APPROVAL_BINDING_MISMATCH"):
            validate_approval(ticket, task_id="task_0001", step_id="step_0001",
                              expected_action=changed, now=NOW)

    def test_approval_rejects_expired_ticket(self):
        ticket = {
            "schema_version": "0.1", "approval_id": "approval_0001",
            "task_id": "task_0001", "step_id": "step_0001",
            "action": {"skill_id": "files.write", "operation": "write",
                       "target_ref": "file:approved.txt",
                       "parameters_digest": "sha256:" + "a" * 64,
                       "data_scope_digest": "sha256:" + "b" * 64},
            "risk_assessment": {"level": "L2", "reasons": ["file write"],
                                "reversibility": "reversible"},
            "display": {"title": "Write file", "summary": "Write approved file",
                        "target_label": "approved.txt"},
            "expires_at": "2026-12-19T11:59:00Z", "status": "approved"}
        with self.assertRaisesRegex(CoreValidationError, "APPROVAL_EXPIRED"):
            validate_approval(ticket, task_id="task_0001", step_id="step_0001",
                              expected_action=ticket["action"], now=NOW)


if __name__ == "__main__":
    unittest.main()
