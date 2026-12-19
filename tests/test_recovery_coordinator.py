from unittest.mock import Mock

import pytest

from jarvis_core.recovery_coordinator import (
    CoreRecoveryCoordinator, RecoveryCoordinatorError,
)
from jarvis_core.receipt_bridge import ReceiptBridgeError
from jarvis_core.sqlite_store import StorageError


def row(invocation_id, ack="received", result="received", ack_id="a", result_id="r"):
    return {
        "invocation_id": invocation_id,
        "ack_receipt_id": ack_id,
        "result_receipt_id": result_id,
        "ack_verification_status": ack,
        "result_verification_status": result,
    }


class Repository:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []
        self.fail = False

    def list_execution_reconciliation(self, *, limit=256):
        self.calls.append(limit)
        if self.fail:
            raise StorageError("DB_UNAVAILABLE", "scan failed")
        return self.rows


class Bridge:
    def __init__(self, repository, failures=None):
        self._repository = repository
        self.failures = failures or {}
        self.calls = []

    def resume_verification(self, *, invocation_id):
        self.calls.append(invocation_id)
        if invocation_id in self.failures:
            raise ReceiptBridgeError(self.failures[invocation_id])


def coordinator(rows, failures=None):
    repository = Repository(rows)
    bridge = Bridge(repository, failures)
    return repository, bridge, CoreRecoveryCoordinator(repository, bridge)


def test_complete_received_pair_is_resumed_and_reported():
    repository, bridge, recovery = coordinator([row("one")])
    report = recovery.recover_pending_verifications()
    assert bridge.calls == ["one"]
    assert report.scanned_count == 1
    assert report.verified_invocation_ids == ("one",)
    assert report.already_verified_invocation_ids == ()


def test_already_verified_pair_is_reported_without_bridge_call():
    _, bridge, recovery = coordinator([row("one", "verified", "verified")])
    report = recovery.recover_pending_verifications()
    assert bridge.calls == []
    assert report.already_verified_invocation_ids == ("one",)


@pytest.mark.parametrize(("item", "reason"), [
    (row("missing-result", ack_id="a", result_id=None, result=None), "RESULT_MISSING"),
    (row("partial", ack="received", result="verified"), "RECEIPT_STATUS_MISMATCH"),
    (row("unknown", ack="unknown", result="unknown"), "UNKNOWN_EVIDENCE"),
    (row("rejected", ack="rejected", result="rejected"), "REJECTED_EVIDENCE"),
    (row("ack-missing", ack_id=None), "ACK_MISSING"),
])
def test_incomplete_or_non_resumable_evidence_is_quarantined(item, reason):
    _, bridge, recovery = coordinator([item])
    report = recovery.recover_pending_verifications()
    assert bridge.calls == []
    assert report.quarantined_invocations[0].reason == reason


def test_one_bridge_failure_is_deferred_and_later_invocation_continues():
    _, bridge, recovery = coordinator(
        [row("bad"), row("good")], {"bad": "RECEIPT_BRIDGE_RECOVERY_SEMANTIC_REJECTED"}
    )
    report = recovery.recover_pending_verifications()
    assert bridge.calls == ["bad", "good"]
    assert report.deferred_invocations[0].invocation_id == "bad"
    assert report.verified_invocation_ids == ("good",)


def test_claimed_dispatch_without_receipts_is_classified_as_unknown():
    _, bridge, recovery = coordinator([{
        "invocation_id": "in-flight", "ack_receipt_id": None,
        "result_receipt_id": None, "ack_verification_status": None,
        "result_verification_status": None, "outbox_status": "claimed",
    }])
    report = recovery.recover_pending_verifications()
    assert bridge.calls == []
    assert report.quarantined_invocations[0].reason == "DISPATCH_OUTCOME_UNKNOWN"


def test_repository_scan_failure_fails_closed():
    repository, bridge, recovery = coordinator([row("one")])
    repository.fail = True
    with pytest.raises(RecoveryCoordinatorError, match="SCAN_FAILED"):
        recovery.recover_pending_verifications()
    assert bridge.calls == []


@pytest.mark.parametrize("limit", [0, 1025, True, 1.5, "10", None])
def test_invalid_limit_is_rejected(limit):
    _, _, recovery = coordinator([])
    with pytest.raises(RecoveryCoordinatorError, match="LIMIT_INVALID"):
        recovery.recover_pending_verifications(limit=limit)


def test_repository_and_bridge_must_share_repository_identity():
    repository = Repository([])
    bridge = Bridge(Repository([]))
    with pytest.raises(RecoveryCoordinatorError, match="IDENTITY_MISMATCH"):
        CoreRecoveryCoordinator(repository, bridge)
