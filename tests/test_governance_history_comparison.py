import unittest
from unittest.mock import patch

from jarvis_core.governance_history_bundle import build_governance_history_bundle
from jarvis_core.governance_history_comparison import (
    IDENTICAL, LEFT_AHEAD, DIVERGENT, INCOMPARABLE,
    compare_governance_history_bundles,
)
from jarvis_core.provenance import canonical_json, sha256_digest


def _digest(value):
    return "sha256:" + sha256_digest(canonical_json(value).encode("utf-8"))


def _history(states, stream="review-a", source_prefix=b"source"):
    history = []
    sources = {}
    previous = None
    for generation, state in enumerate(states, 1):
        report_body = {
            "format": "jarvis-recovery-evidence-inventory-governance",
            "schema_version": "0.1",
            "overall_state": state,
        }
        report = {**report_body, "governance_digest": _digest(report_body)}
        event_body = {
            "format": "jarvis-inventory-evidence-governance-event",
            "schema_version": "0.1",
            "stream_id": stream,
            "generation": generation,
            "previous_event_digest": previous,
            "governance_digest": report["governance_digest"],
            "overall_state": state,
            "created_at": f"2026-12-21T20:0{generation}:00+00:00",
        }
        event = {**event_body, "event_digest": _digest(event_body)}
        previous = event["event_digest"]
        history.append({"event": event, "report": report})
        sources[generation] = [source_prefix + str(generation).encode()]
    return build_governance_history_bundle(history, sources)


class GovernanceHistoryComparisonTests(unittest.TestCase):
    def setUp(self):
        self.patcher = patch(
            "jarvis_core.governance_history_bundle."
            "verify_inventory_recovery_evidence_governance",
            return_value=True,
        )
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def test_identical_histories(self):
        left = _history(["ACCEPTED_FOR_REVIEW", "REVIEW_REQUIRED"])
        right = _history(["ACCEPTED_FOR_REVIEW", "REVIEW_REQUIRED"])
        report = compare_governance_history_bundles(left, right)
        self.assertEqual(report["disposition"], IDENTICAL)

    def test_left_ahead_when_right_is_prefix(self):
        left = _history(["ACCEPTED_FOR_REVIEW", "REVIEW_REQUIRED"])
        right = _history(["ACCEPTED_FOR_REVIEW"])
        report = compare_governance_history_bundles(left, right)
        self.assertEqual(report["disposition"], LEFT_AHEAD)
        self.assertEqual(report["stream_comparisons"][0]["common_prefix_generations"], 1)

    def test_same_generation_fork_is_divergent(self):
        left = _history(["ACCEPTED_FOR_REVIEW", "REVIEW_REQUIRED"])
        right = _history(["ACCEPTED_FOR_REVIEW", "QUARANTINED"])
        report = compare_governance_history_bundles(left, right)
        self.assertEqual(report["disposition"], DIVERGENT)

    def test_different_streams_are_incomparable(self):
        left = _history(["ACCEPTED_FOR_REVIEW"], stream="review-a")
        right = _history(["ACCEPTED_FOR_REVIEW"], stream="review-b")
        report = compare_governance_history_bundles(left, right)
        self.assertEqual(report["disposition"], INCOMPARABLE)


    def test_source_payload_change_is_detected(self):
        left = _history(["ACCEPTED_FOR_REVIEW"])
        right = _history(["ACCEPTED_FOR_REVIEW"], source_prefix=b"other-source")
        report = compare_governance_history_bundles(left, right)
        self.assertEqual(report["disposition"], DIVERGENT)

    def test_invalid_bundle_is_rejected(self):
        with self.assertRaises(ValueError):
            compare_governance_history_bundles(b"{}", b"{}")


if __name__ == "__main__":
    unittest.main()
