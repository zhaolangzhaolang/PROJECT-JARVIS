from jarvis_core.reconciliation import ExecutionOutcomeReconciler


class Repository:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    def list_execution_reconciliation(self, **kwargs):
        self.calls.append(kwargs)
        return self.rows


def row(invocation_status="dispatching", outbox_status="claimed", ack=None, result=None):
    return {
        "invocation_id": "inv-1",
        "invocation_status": invocation_status,
        "outbox_status": outbox_status,
        "ack_verification_status": ack,
        "result_verification_status": result,
    }


def test_pending_prepared_invocation_is_not_dispatched_and_never_auto_retried():
    result = ExecutionOutcomeReconciler(
        Repository([row("prepared", "pending")])
    ).snapshot()[0]
    assert result["outcome_state"] == "not_dispatched"
    assert result["automatic_retry_allowed"] is False
    assert result["state_mutated"] is False


def test_ack_without_result_remains_unresolved_and_is_not_retried():
    result = ExecutionOutcomeReconciler(
        Repository([row(ack="verified")])
    ).snapshot()[0]
    assert result["outcome_state"] == "ack_received_result_missing"
    assert result["automatic_retry_allowed"] is False


def test_persisted_result_can_be_classified_as_pending_verification():
    result = ExecutionOutcomeReconciler(
        Repository([row(ack="received", result="received")])
    ).snapshot()[0]
    assert result["outcome_state"] == "result_pending_verification"


def test_only_both_verified_receipts_yield_verified_dry_run_label():
    result = ExecutionOutcomeReconciler(
        Repository([row(ack="verified", result="verified")])
    ).snapshot()[0]
    assert result["outcome_state"] == "verified_dry_run_not_executed"


def test_unknown_and_rejected_receipts_are_never_replayed():
    results = ExecutionOutcomeReconciler(Repository([
        row(ack="unknown"), row(ack="rejected"),
    ])).snapshot()
    assert [item["outcome_state"] for item in results] == ["unknown", "rejected"]
    assert all(item["automatic_retry_allowed"] is False for item in results)


def test_claim_without_receipt_is_unknown_after_dispatch_boundary():
    result = ExecutionOutcomeReconciler(
        Repository([row("dispatching", "claimed")])
    ).snapshot()[0]
    assert result["outcome_state"] == "dispatch_outcome_unknown"


def test_explicit_interrupted_or_unknown_outbox_is_quarantined():
    results = ExecutionOutcomeReconciler(Repository([
        row("interrupted", "claimed"),
        row("dispatching", "unknown"),
    ])).snapshot()
    assert [item["outcome_state"] for item in results] == ["unknown", "unknown"]
    assert all(item["automatic_retry_allowed"] is False for item in results)


def test_result_without_ack_requires_manual_review():
    result = ExecutionOutcomeReconciler(
        Repository([row(result="received")])
    ).snapshot()[0]
    assert result["outcome_state"] == "manual_review_required"
