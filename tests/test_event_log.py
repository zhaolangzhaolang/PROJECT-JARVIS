"""Tests for task event and security audit validation."""
import unittest

from jarvis_core.event_log import (
    require_audit_commit, validate_audit_record, validate_task_event,
)
from jarvis_core.validation import CoreValidationError


def task_event(**overrides):
    value = {
        "schema_version": "0.1", "event_id": "event_0001",
        "task_id": "task_0001", "step_id": "step_0001",
        "sequence": 1, "event_type": "task.created",
        "actor": {"type": "core", "id": "jarvis-core"},
        "timestamp": "2026-12-19T12:00:00Z",
        "payload": {"status": "queued"}, "correlation_id": "trace_0001",
    }
    value.update(overrides)
    return value


def audit_record(**overrides):
    value = {
        "audit_id": "audit_0001", "task_id": "task_0001",
        "step_id": "step_0001", "actor_type": "core",
        "actor_id": "jarvis-core", "action": "skill.invoke",
        "target_ref": "file:selected.txt", "policy_decision": "allowed",
        "approval_ref": None, "result": "success", "error_code": None,
        "timestamp": "2026-12-19T12:00:00Z", "correlation_id": "trace_0001",
    }
    value.update(overrides)
    return value


class EventLogTests(unittest.TestCase):
    def test_valid_task_event_is_accepted(self):
        validate_task_event(task_event(), task_id="task_0001",
                            expected_sequence=1, step_ids=["step_0001"])

    def test_task_event_rejects_wrong_task(self):
        with self.assertRaisesRegex(CoreValidationError, "EVENT_TASK_MISMATCH"):
            validate_task_event(task_event(task_id="task_0002"),
                                task_id="task_0001", expected_sequence=1,
                                step_ids=["step_0001"])

    def test_task_event_requires_exact_next_sequence(self):
        with self.assertRaisesRegex(CoreValidationError, "EVENT_SEQUENCE_INVALID"):
            validate_task_event(task_event(sequence=3), task_id="task_0001",
                                expected_sequence=2, step_ids=["step_0001"])

    def test_task_event_rejects_duplicate_id(self):
        with self.assertRaisesRegex(CoreValidationError, "EVENT_ID_DUPLICATE"):
            validate_task_event(task_event(), task_id="task_0001",
                                expected_sequence=1, step_ids=["step_0001"],
                                existing_event_ids=["event_0001"])

    def test_task_event_rejects_foreign_step(self):
        with self.assertRaisesRegex(CoreValidationError, "EVENT_STEP_MISMATCH"):
            validate_task_event(task_event(), task_id="task_0001",
                                expected_sequence=1, step_ids=["step_other"])

    def test_valid_audit_record_is_accepted(self):
        validate_audit_record(audit_record(),
                              step_ids_by_task={"task_0001": ["step_0001"]})

    def test_audit_record_rejects_step_without_task(self):
        with self.assertRaisesRegex(CoreValidationError, "AUDIT_STEP_MISMATCH"):
            validate_audit_record(audit_record(task_id=None))

    def test_audit_record_rejects_foreign_step(self):
        with self.assertRaisesRegex(CoreValidationError, "AUDIT_STEP_MISMATCH"):
            validate_audit_record(audit_record(),
                                  step_ids_by_task={"task_0001": ["step_other"]})

    def test_audit_record_rejects_unknown_policy_decision(self):
        with self.assertRaisesRegex(CoreValidationError, "AUDIT_RECORD_INVALID"):
            validate_audit_record(audit_record(policy_decision="approved_by_model"))

    def test_required_audit_failure_blocks_protected_action(self):
        with self.assertRaisesRegex(CoreValidationError, "AUDIT_WRITE_FAILED"):
            require_audit_commit(audit_required=True, audit_committed=False)

    def test_non_required_audit_does_not_block(self):
        require_audit_commit(audit_required=False, audit_committed=False)


if __name__ == "__main__":
    unittest.main()
