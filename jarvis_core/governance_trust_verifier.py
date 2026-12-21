"""Read-only governance trust verification across history and signed checkpoints.

This module composes existing offline verifiers. It never advances an anchor,
contacts a provider, mutates storage, selects a source, or authorizes recovery.
"""
from __future__ import annotations

from jarvis_core.governance_checkpoint import (
    verify_signed_governance_checkpoint,
)
from jarvis_core.governance_history_bundle import (
    verify_governance_history_bundle,
)
from jarvis_core.governance_history_comparison import (
    compare_governance_history_bundles,
)

TRUSTED = "TRUSTED_RELATIVE_TO_SUPPLIED_PIN"
INSUFFICIENT_TRUST = "INSUFFICIENT_TRUST"
INVALID_EVIDENCE = "INVALID_EVIDENCE"
HISTORY_DIVERGENCE = "HISTORY_DIVERGENCE"


class GovernanceTrustVerificationError(ValueError):
    """Raised when trust-verification inputs are malformed."""


def verify_governance_trust_evidence(
    history_bundle_payload: bytes,
    *,
    signed_checkpoint: dict | None = None,
    trusted_public_key_b64: str | None = None,
    expected_key_id: str | None = None,
    expected_scope_id: str | None = None,
    expected_previous_checkpoint_digest: str | None = None,
    comparison_history_bundle_payload: bytes | None = None,
) -> dict:
    """Verify supplied history, optional signed checkpoint, and optional peer history.

    A successful checkpoint result is relative only to the caller-supplied
    public-key pin, scope, and previous digest. Those inputs are not
    independently authenticated by this read-only function.
    """
    try:
        history = verify_governance_history_bundle(history_bundle_payload)
    except (TypeError, ValueError) as exc:
        raise GovernanceTrustVerificationError("governance history is invalid") from exc

    checkpoint_result = None
    if signed_checkpoint is None:
        disposition = INSUFFICIENT_TRUST
        checkpoint_verified = False
    else:
        if not all(isinstance(value, str) and value.strip() for value in (
            trusted_public_key_b64, expected_key_id, expected_scope_id,
        )):
            raise GovernanceTrustVerificationError(
                "a trusted public-key pin, key ID, and scope are required"
            )
        try:
            checkpoint_result = verify_signed_governance_checkpoint(
                signed_checkpoint,
                trusted_public_key_b64=trusted_public_key_b64,
                expected_key_id=expected_key_id,
                expected_previous_checkpoint_digest=expected_previous_checkpoint_digest,
                expected_scope_id=expected_scope_id,
                history_bundle_payload=history_bundle_payload,
            )
        except (TypeError, ValueError) as exc:
            raise GovernanceTrustVerificationError(
                "signed checkpoint verification failed"
            ) from exc
        checkpoint_verified = True
        disposition = TRUSTED

    comparison = None
    if comparison_history_bundle_payload is not None:
        try:
            comparison = compare_governance_history_bundles(
                history_bundle_payload, comparison_history_bundle_payload
            )
        except (TypeError, ValueError) as exc:
            raise GovernanceTrustVerificationError(
                "comparison history is invalid"
            ) from exc
        if comparison["disposition"] in {"DIVERGENT", "INCOMPARABLE"}:
            disposition = HISTORY_DIVERGENCE

    return {
        "format": "jarvis-governance-trust-verification",
        "schema_version": "0.1",
        "disposition": disposition,
        "history_bundle_digest": "sha256:" + __import__("hashlib").sha256(
            history_bundle_payload
        ).hexdigest(),
        "history_verified": True,
        "event_chains_verified": history["event_chains_verified"],
        "source_report_replay_verified": history["source_report_replay_verified"],
        "checkpoint_verified": checkpoint_verified,
        "checkpoint_digest": None if checkpoint_result is None else checkpoint_result["checkpoint_digest"],
        "checkpoint_scope_id": None if checkpoint_result is None else checkpoint_result["statement"]["scope_id"],
        "comparison": comparison,
        "caller_supplied_pin_authenticated_by_this_module": False,
        "trusted_time_established": False,
        "history_completeness_established": False,
        "anchor_advanced": False,
        "source_selected": False,
        "recovery_authorized": False,
        "recovery_executed": False,
        "limitations": [
            "checkpoint trust is relative only to caller-supplied public key, scope, and prior digest",
            "the verifier does not authenticate how the caller obtained or retained those trust inputs",
            "a signed checkpoint does not prove trusted time or complete history",
            "peer comparison diagnoses supplied evidence only and does not select an authoritative source",
            "no provider, anchor store, database mutation, restore, authorization, or execution is performed",
        ],
    }
