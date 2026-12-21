"""Read-only audit of governance checkpoint candidates against an anchor snapshot.

The audit never advances the anchor. Anchor snapshots are caller-supplied and
must be independently authenticated by the caller; the in-memory adapter is
TEST ONLY and is not a production trust boundary.
"""
from __future__ import annotations

import base64
import binascii

from jarvis_core.checkpoint_anchor import CheckpointAnchor
from jarvis_core.governance_checkpoint import (
    GovernanceCheckpointError,
    verify_signed_governance_checkpoint,
)

CONSISTENT_WITH_SUPPLIED_ANCHOR = "CONSISTENT_WITH_SUPPLIED_ANCHOR"
ANCHOR_MISMATCH = "ANCHOR_MISMATCH"
INVALID_CHECKPOINT = "INVALID_CHECKPOINT"
INSUFFICIENT_ANCHOR = "INSUFFICIENT_ANCHOR"


class GovernanceAnchorAuditError(ValueError):
    """Invalid anchor audit input."""


def _validate_anchor(anchor: CheckpointAnchor) -> None:
    if not isinstance(anchor, CheckpointAnchor):
        raise GovernanceAnchorAuditError("anchor must be a CheckpointAnchor snapshot")
    try:
        raw = base64.b64decode(anchor.public_key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise GovernanceAnchorAuditError("anchor public key is invalid Base64") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != anchor.public_key_b64:
        raise GovernanceAnchorAuditError("anchor public key must be canonical Ed25519 bytes")


def audit_governance_checkpoint_against_anchor(
    checkpoint: dict,
    anchor: CheckpointAnchor | None,
    *,
    expected_scope_id: str,
    history_bundle_payload: bytes,
    peer_anchor: CheckpointAnchor | None = None,
) -> dict:
    """Audit a signed candidate against supplied current/peer anchor snapshots.

    A peer snapshot comparison is diagnostic only. Neither snapshot provenance
    nor freshness is authenticated here. A successful result is not permission
    to advance an anchor.
    """
    if anchor is None:
        return {
            "format": "jarvis-governance-anchor-audit",
            "schema_version": "0.1",
            "disposition": INSUFFICIENT_ANCHOR,
            "checkpoint_verified": False,
            "anchor_advanced": False,
            "limitations": ["no anchor snapshot was supplied"],
        }
    _validate_anchor(anchor)
    peer_comparison = None
    if peer_anchor is not None:
        _validate_anchor(peer_anchor)
        same = (
            anchor.generation == peer_anchor.generation
            and anchor.key_id == peer_anchor.key_id
            and anchor.public_key_b64 == peer_anchor.public_key_b64
            and anchor.checkpoint_digest == peer_anchor.checkpoint_digest
        )
        peer_comparison = "MATCH" if same else "CONFLICT"

    try:
        verified = verify_signed_governance_checkpoint(
            checkpoint,
            trusted_public_key_b64=anchor.public_key_b64,
            expected_key_id=anchor.key_id,
            expected_previous_checkpoint_digest=anchor.checkpoint_digest,
            expected_scope_id=expected_scope_id,
            history_bundle_payload=history_bundle_payload,
        )
    except (TypeError, ValueError) as exc:
        message = str(exc)
        disposition = (
            ANCHOR_MISMATCH
            if "independently retained head" in message
            or "scope mismatch" in message
            else INVALID_CHECKPOINT
        )
        return {
            "format": "jarvis-governance-anchor-audit",
            "schema_version": "0.1",
            "disposition": disposition,
            "checkpoint_verified": False,
            "anchor_generation": anchor.generation,
            "anchor_key_id": anchor.key_id,
            "retained_checkpoint_digest": anchor.checkpoint_digest,
            "peer_anchor_comparison": peer_comparison,
            "anchor_advanced": False,
            "source_selected": False,
            "recovery_authorized": False,
            "limitations": [
                "anchor snapshot provenance and freshness are not authenticated",
                "audit is read-only and does not change the retained anchor",
            ],
        }

    return {
        "format": "jarvis-governance-anchor-audit",
        "schema_version": "0.1",
        "disposition": (
            ANCHOR_MISMATCH if peer_comparison == "CONFLICT"
            else CONSISTENT_WITH_SUPPLIED_ANCHOR
        ),
        "checkpoint_verified": True,
        "candidate_checkpoint_id": verified["statement"]["checkpoint_id"],
        "candidate_checkpoint_digest": verified["checkpoint_digest"],
        "candidate_previous_checkpoint_digest": verified["statement"]["previous_checkpoint_digest"],
        "anchor_generation": anchor.generation,
        "anchor_key_id": anchor.key_id,
        "retained_checkpoint_digest": anchor.checkpoint_digest,
        "peer_anchor_comparison": peer_comparison,
        "anchor_advanced": False,
        "source_selected": False,
        "recovery_authorized": False,
        "limitations": [
            "successful verification is relative only to the supplied anchor snapshot",
            "anchor provenance, freshness, independent retention, and rollback resistance are not established",
            "peer snapshot comparison does not authenticate either peer or select an authoritative copy",
            "this audit does not advance the anchor or authorize recovery",
        ],
    }
