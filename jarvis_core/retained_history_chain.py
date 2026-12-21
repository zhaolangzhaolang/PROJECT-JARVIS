"""Local hash-chain helpers for detecting partial retained-history edits.

This is an integrity aid only. A party able to rewrite the complete local
store can recompute the chain; callers need an independent pinned head for
completeness and rollback protection.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from jarvis_core.provenance import canonical_json


_UNPINNED_HEAD = object()


class RetainedHistoryChainError(ValueError):
    """A retained-history chain is malformed or internally inconsistent."""


def _digest(value: dict[str, Any]) -> str:
    encoded = canonical_json(value).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def build_retained_history_chain(payloads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Wrap payload snapshots in a deterministic, sequence-bound local chain."""
    if not isinstance(payloads, list):
        raise RetainedHistoryChainError("payloads must be a list")
    result = []
    previous_digest = None
    for sequence, payload in enumerate(payloads, start=1):
        if not isinstance(payload, dict):
            raise RetainedHistoryChainError("each payload must be an object")
        try:
            # Round-trip through canonical JSON to detach caller-owned objects
            # and reject values outside the canonical JSON data model.
            detached = json.loads(canonical_json(payload))
            body = {
                "sequence": sequence,
                "previous_entry_digest": previous_digest,
                "payload": detached,
            }
            entry = {**body, "entry_digest": _digest(body)}
        except (TypeError, ValueError) as exc:
            raise RetainedHistoryChainError("payload is not canonical JSON") from exc
        result.append(entry)
        previous_digest = entry["entry_digest"]
    return result


def retained_history_chain_head(chain: list[dict[str, Any]]) -> str | None:
    """Return the final entry digest, or None for an empty chain."""
    if not isinstance(chain, list):
        raise RetainedHistoryChainError("chain must be a list")
    if not chain:
        return None
    last = chain[-1]
    if not isinstance(last, dict):
        raise RetainedHistoryChainError("invalid final chain entry")
    return last.get("entry_digest")


def verify_retained_history_chain(
    chain: list[dict[str, Any]], *, expected_head_digest: str | None | object = _UNPINNED_HEAD
) -> bool:
    """Verify structure and, when supplied, an independently pinned head.

    Passing ``expected_head_digest=None`` explicitly pins an empty chain;
    omitting the argument performs structural verification without a pin.
    """
    if not isinstance(chain, list):
        raise RetainedHistoryChainError("chain must be a list")
    previous_digest = None
    for expected_sequence, entry in enumerate(chain, start=1):
        if not isinstance(entry, dict) or set(entry) != {
            "sequence", "previous_entry_digest", "payload", "entry_digest"
        }:
            raise RetainedHistoryChainError("invalid chain entry fields")
        sequence = entry["sequence"]
        if type(sequence) is not int or sequence != expected_sequence:
            raise RetainedHistoryChainError("chain sequence is not contiguous")
        if entry["previous_entry_digest"] != previous_digest:
            raise RetainedHistoryChainError("previous entry digest mismatch")
        if not isinstance(entry["payload"], dict):
            raise RetainedHistoryChainError("chain payload must be an object")
        digest = entry["entry_digest"]
        if not isinstance(digest, str) or len(digest) != 71 or not digest.startswith("sha256:"):
            raise RetainedHistoryChainError("invalid entry digest")
        if any(char not in "0123456789abcdef" for char in digest[7:]):
            raise RetainedHistoryChainError("invalid entry digest")
        body = {
            "sequence": sequence,
            "previous_entry_digest": previous_digest,
            "payload": entry["payload"],
        }
        if _digest(body) != digest:
            raise RetainedHistoryChainError("entry digest mismatch")
        previous_digest = digest
    if expected_head_digest is not _UNPINNED_HEAD:
        if expected_head_digest is not None and (
            not isinstance(expected_head_digest, str)
            or len(expected_head_digest) != 71
            or not expected_head_digest.startswith("sha256:")
            or any(char not in "0123456789abcdef" for char in expected_head_digest[7:])
        ):
            raise RetainedHistoryChainError("invalid pinned head digest")
        if expected_head_digest != previous_digest:
            raise RetainedHistoryChainError("chain head does not match pinned head")
    return True
