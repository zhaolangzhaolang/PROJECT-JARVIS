"""Contract tests for the JARVIS V0.1 JSON protocol schema.

Run from the repository root with: python -m unittest discover -s tests
Dependency: jsonschema (Draft 2020-12 support).
"""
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
        request_schema = {
            "$schema": cls.schema["$schema"],
            "$defs": cls.schema["$defs"],
            "$ref": "#/$defs/Request",
        }
        cls.validator = Draft202012Validator(
            request_schema, format_checker=strict_format_checker()
        )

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

    def test_all_eight_protocol_definitions_exist(self):
        expected = {
            "Request", "Plan", "PlanStep", "SkillManifest",
            "SkillInvocation", "SkillResult", "ApprovalTicket", "TaskEvent",
        }
        self.assertEqual(set(self.schema["$defs"]) - {"Id", "Timestamp", "Privacy"}, expected)

    def test_valid_request(self):
        self.validator.validate(self.valid_request())

    def test_missing_required_field_is_rejected(self):
        request = self.valid_request()
        del request["attachments"]
        with self.assertRaises(ValidationError):
            self.validator.validate(request)

    def test_unknown_property_is_rejected(self):
        request = self.valid_request()
        request["unexpected"] = True
        with self.assertRaises(ValidationError):
            self.validator.validate(request)

    def test_invalid_enum_is_rejected(self):
        request = self.valid_request()
        request["constraints"]["privacy"] = "unrestricted"
        with self.assertRaises(ValidationError):
            self.validator.validate(request)

    def test_invalid_timestamp_format_is_rejected(self):
        request = self.valid_request()
        request["created_at"] = "not-a-timestamp"
        with self.assertRaises(ValidationError):
            self.validator.validate(request)

    def test_invalid_calendar_timestamp_is_rejected(self):
        request = self.valid_request()
        request["created_at"] = "2026-99-99T12:00:00Z"
        with self.assertRaises(ValidationError):
            self.validator.validate(request)

    def test_timestamp_without_timezone_is_rejected(self):
        request = self.valid_request()
        request["created_at"] = "2026-12-19T12:00:00"
        with self.assertRaises(ValidationError):
            self.validator.validate(request)


if __name__ == "__main__":
    unittest.main()
