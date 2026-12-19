"""Contract tests for the JARVIS V0.1 JSON protocol schema.

Run from the repository root with: python -m unittest discover -s tests
Dependency: jsonschema (Draft 2020-12 support).
"""
import copy
import json
import unittest
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "protocol-v0.1.schema.json"


def strict_format_checker():
    checker = FormatChecker()

    @checker.checks("date-time")
    def is_valid_datetime(value):
        if not isinstance(value, str):
            return True
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.tzinfo is not None and parsed.utcoffset() is not None
        except ValueError:
            return False

    return checker


class ProtocolSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(cls.schema)
        cls.format_checker = strict_format_checker()
        cls.validators = {
            name: Draft202012Validator(
                {"$schema": cls.schema["$schema"], "$defs": cls.schema["$defs"],
                 "$ref": f"#/$defs/{name}"},
                format_checker=cls.format_checker,
            )
            for name in (
                "Request", "Plan", "PlanStep", "SkillManifest",
                "SkillInvocation", "SkillResult", "ApprovalTicket", "TaskEvent",
            )
        }

    def valid_request(self):
        return {
            "schema_version": "0.1",
            "request_id": "request_0001",
            "session_id": "session_0001",
            "source": "desktop_text",
            "user_goal": "Summarize a local document",
            "constraints": {
                "allowed_scopes": ["files:read"],
                "deadline": None,
                "privacy": "standard",
                "max_steps": 5,
                "max_runtime_seconds": 120,
            },
            "attachments": [],
            "created_at": "2026-12-19T12:00:00Z",
        }

    def valid_examples(self):
        step = {
            "step_id": "step_0001",
            "description": "Read a permitted local file",
            "skill_id": "files.read",
            "skill_version": "0.1",
            "input": {"path_ref": "artifact_0001"},
            "depends_on": [],
            "expected_effect": "read_only",
            "verification": {"type": "state_check"},
        }
        return {
            "Request": self.valid_request(),
            "Plan": {
                "schema_version": "0.1", "plan_id": "plan_0001",
                "request_id": "request_0001", "summary": "Read one file",
                "steps": [step],
            },
            "PlanStep": step,
            "SkillManifest": {
                "manifest_version": "0.1", "skill_id": "files.read",
                "skill_version": "0.1", "provider": "jarvis-core",
                "description": "Read a file from an explicitly granted scope",
                "entrypoint": {"transport": "in_process", "protocol_version": "0.1"},
                "input_schema": {"type": "object"}, "output_schema_ref": "schemas/file-result.json",
                "permissions": [{"type": "files:read", "scope": "user-selected"}],
                "behavior": {
                    "read_only": True, "has_side_effects": False, "reversible": True,
                    "supports_cancel": True, "idempotent": True,
                    "max_timeout_seconds": 30, "max_concurrency": 1,
                },
                "data_handling": {
                    "network_access": False, "sends_data_to_external_services": False,
                    "external_services": [],
                },
                "verification_methods": ["result_schema_valid"],
                "publisher": {"kind": "builtin", "identity": "PROJECT-JARVIS"},
            },
            "SkillInvocation": {
                "schema_version": "0.1", "invocation_id": "invoke_0001",
                "task_id": "task_0001", "step_id": "step_0001",
                "skill_id": "files.read", "skill_version": "0.1",
                "input": {"path_ref": "artifact_0001"},
                "capability_token_ref": "capability_0001",
                "idempotency_key": "idempotency_0001",
                "deadline": "2026-12-19T12:02:00Z", "trace_id": "trace_0001",
            },
            "SkillResult": {
                "schema_version": "0.1", "invocation_id": "invoke_0001",
                "status": "success", "output": {"text": "example"},
                "evidence": [], "side_effects": [], "error": None,
                "started_at": "2026-12-19T12:00:00Z",
                "finished_at": "2026-12-19T12:00:01Z",
            },
            "ApprovalTicket": {
                "schema_version": "0.1", "approval_id": "approval_0001",
                "task_id": "task_0001", "step_id": "step_0001",
                "action": {
                    "skill_id": "files.write", "operation": "write",
                    "target_ref": "file:report.txt",
                    "parameters_digest": "sha256:" + "a" * 64,
                    "data_scope_digest": "sha256:" + "b" * 64,
                },
                "risk_assessment": {
                    "level": "L2", "reasons": ["local file modification"],
                    "reversibility": "reversible",
                },
                "display": {
                    "title": "Write report", "summary": "Create the requested report",
                    "target_label": "report.txt",
                },
                "expires_at": "2026-12-19T12:05:00Z", "status": "pending",
            },
            "TaskEvent": {
                "schema_version": "0.1", "event_id": "event_0001",
                "task_id": "task_0001", "step_id": "step_0001",
                "sequence": 1, "event_type": "task.created",
                "actor": {"type": "core", "id": "core"},
                "timestamp": "2026-12-19T12:00:00Z",
                "payload": {"source": "test"}, "correlation_id": "trace_0001",
            },
        }

    def test_all_eight_protocol_definitions_exist(self):
        self.assertEqual(set(self.validators), {
            "Request", "Plan", "PlanStep", "SkillManifest",
            "SkillInvocation", "SkillResult", "ApprovalTicket", "TaskEvent",
        })

    def test_valid_examples_for_all_eight_protocol_objects(self):
        examples = self.valid_examples()
        self.assertEqual(set(examples), set(self.validators))
        for name, example in examples.items():
            with self.subTest(protocol_object=name):
                self.validators[name].validate(example)

    def test_all_eight_protocol_objects_reject_unknown_properties(self):
        for name, example in self.valid_examples().items():
            invalid = copy.deepcopy(example)
            invalid["unexpected_property"] = True
            with self.subTest(protocol_object=name):
                with self.assertRaises(ValidationError):
                    self.validators[name].validate(invalid)

    def test_missing_required_field_is_rejected(self):
        request = self.valid_request()
        del request["attachments"]
        with self.assertRaises(ValidationError):
            self.validators["Request"].validate(request)

    def test_invalid_enum_is_rejected(self):
        request = self.valid_request()
        request["constraints"]["privacy"] = "unrestricted"
        with self.assertRaises(ValidationError):
            self.validators["Request"].validate(request)

    def test_invalid_timestamp_format_is_rejected(self):
        request = self.valid_request()
        request["created_at"] = "not-a-timestamp"
        with self.assertRaises(ValidationError):
            self.validators["Request"].validate(request)

    def test_invalid_calendar_timestamp_is_rejected(self):
        request = self.valid_request()
        request["created_at"] = "2026-99-99T12:00:00Z"
        with self.assertRaises(ValidationError):
            self.validators["Request"].validate(request)

    def test_timestamp_without_timezone_is_rejected(self):
        request = self.valid_request()
        request["created_at"] = "2026-12-19T12:00:00"
        with self.assertRaises(ValidationError):
            self.validators["Request"].validate(request)


if __name__ == "__main__":
    unittest.main()
