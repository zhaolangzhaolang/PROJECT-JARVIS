"""Contract tests for the JARVIS V0.1 JSON protocol schema.

Run from the repository root with: python -m unittest discover -s tests
Dependency: jsonschema (Draft 2020-12 support).
"""
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "protocol-v0.1.schema.json"


class ProtocolSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(cls.schema)
        cls.validator = Draft202012Validator({\"$defs\": cls.schema[\"$defs\"], \"$ref\": \"#/$defs/Request\"}, format_checker=FormatChecker())

    def test_valid_request(self):
        request = {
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
                "max_runtime_seconds": 120
            },
            "attachments": [],
            "created_at": "2026-12-19T12:00:00Z"
        }
        self.validator.validate(request)

    def test_missing_required_field_is_rejected(self):
        request = {
            "schema_version": "0.1",
            "request_id": "request_0001",
            "session_id": "session_0001",
            "source": "desktop_text",
            "user_goal": "Test",
            "constraints": {
                "allowed_scopes": [],
                "deadline": None,
                "privacy": "standard",
                "max_steps": 1,
                "max_runtime_seconds": 30
            },
            "created_at": "2026-12-19T12:00:00Z"
        }
        with self.assertRaises(ValidationError):
            self.validator.validate({"$ref": "#/$defs/Request", **request})

    def test_unknown_property_is_rejected(self):
        request = {
            "schema_version": "0.1",
            "request_id": "request_0001",
            "session_id": "session_0001",
            "source": "desktop_text",
            "user_goal": "Test",
            "constraints": {
                "allowed_scopes": [],
                "deadline": None,
                "privacy": "standard",
                "max_steps": 1,
                "max_runtime_seconds": 30
            },
            "attachments": [],
            "created_at": "2026-12-19T12:00:00Z",
            "unexpected": True
        }
        with self.assertRaises(Exception):
            self.validator.validate({"$ref": "#/$defs/Request", **request})


if __name__ == "__main__":
    unittest.main()
