"""Read-only comparison of portable governance history bundles."""
from __future__ import annotations

import hashlib

from jarvis_core.governance_history_bundle import (
    verify_governance_history_bundle,
)

IDENTICAL = "IDENTICAL"
LEFT_AHEAD = "LEFT_AHEAD"
RIGHT_AHEAD = "RIGHT_AHEAD"
DIVERGENT = "DIVERGENT"
INCOMPARABLE = "INCOMPARABLE"


class GovernanceHistoryComparisonError(ValueError):
    """Portable governance histories cannot be compared safely."""


def _stream_projection(report: dict) -> dict:
    streams = {}
    for entry in report["verified_entries"]:
        stream_id = entry["stream_id"]
        streams.setdefault(stream_id, []).append({
            "generation": entry["generation"],
            "event_digest": entry["event_digest"],
            "governance_digest": entry["governance_digest"],
            "source_payload_digests": entry["source_payload_digests"],
        })
    for entries in streams.values():
        entries.sort(key=lambda item: item["generation"])
    return streams


def _compare_stream(left: list[dict], right: list[dict]) -> dict:
    common = min(len(left), len(right))
    prefix = 0
    while prefix < common and left[prefix] == right[prefix]:
        prefix += 1
    if prefix == len(left) == len(right):
        disposition = IDENTICAL
    elif prefix == len(left):
        disposition = RIGHT_AHEAD
    elif prefix == len(right):
        disposition = LEFT_AHEAD
    else:
        disposition = DIVERGENT
    return {
        "disposition": disposition,
        "left_generation": len(left),
        "right_generation": len(right),
        "common_prefix_generations": prefix,
        "left_head_event_digest": None if not left else left[-1]["event_digest"],
        "right_head_event_digest": None if not right else right[-1]["event_digest"],
    }


def compare_governance_history_bundles(left_payload: bytes, right_payload: bytes) -> dict:
    """Verify both portable bundles, then compare their per-stream event chains."""
    try:
        left_report = verify_governance_history_bundle(left_payload)
        right_report = verify_governance_history_bundle(right_payload)
    except (TypeError, ValueError) as exc:
        raise GovernanceHistoryComparisonError(
            "one or both governance history bundles failed verification"
        ) from exc
    left_streams = _stream_projection(left_report)
    right_streams = _stream_projection(right_report)
    stream_ids = sorted(set(left_streams) | set(right_streams))
    comparisons = []
    for stream_id in stream_ids:
        left = left_streams.get(stream_id)
        right = right_streams.get(stream_id)
        if left is None or right is None:
            comparisons.append({
                "stream_id": stream_id,
                "disposition": INCOMPARABLE,
                "left_generation": 0 if left is None else len(left),
                "right_generation": 0 if right is None else len(right),
                "common_prefix_generations": 0,
                "left_head_event_digest": None if not left else left[-1]["event_digest"],
                "right_head_event_digest": None if not right else right[-1]["event_digest"],
            })
        else:
            comparisons.append({
                "stream_id": stream_id,
                **_compare_stream(left, right),
            })
    dispositions = {item["disposition"] for item in comparisons}
    if not comparisons or dispositions == {IDENTICAL}:
        overall = IDENTICAL
    elif DIVERGENT in dispositions:
        overall = DIVERGENT
    elif INCOMPARABLE in dispositions:
        overall = INCOMPARABLE
    elif LEFT_AHEAD in dispositions and RIGHT_AHEAD in dispositions:
        overall = DIVERGENT
    elif LEFT_AHEAD in dispositions:
        overall = LEFT_AHEAD
    elif RIGHT_AHEAD in dispositions:
        overall = RIGHT_AHEAD
    else:
        overall = IDENTICAL
    return {
        "format": "jarvis-inventory-evidence-governance-history-comparison",
        "schema_version": "0.1",
        "disposition": overall,
        "left_bundle_digest": "sha256:" + hashlib.sha256(left_payload).hexdigest(),
        "right_bundle_digest": "sha256:" + hashlib.sha256(right_payload).hexdigest(),
        "stream_comparisons": comparisons,
        "external_custody_authenticated": False,
        "freshness_established": False,
        "history_completeness_established": False,
        "automatic_source_selection": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "comparison is limited to the streams and generations present in the supplied bundles",
            "equal prefixes do not establish that either history is complete or current",
            "unkeyed bundle digests do not authenticate source custody or prevent whole-bundle replacement",
            "the comparator does not select a preferred history, mutate stores, restore data, or execute actions",
        ],
    }
