"""Read-only private cloud egress candidate preview; never dispatches or authorizes.

This module deliberately stops before owner approval, credential access and
provider transport. Provider data-handling evidence is not yet verified, so
all returned candidates are diagnostic-only and approval-ineligible.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta, timezone
import hashlib
import json
import uuid

from .inference_request_builder import (
    CoreInferenceEnvelope, InferenceEnvelopeAuthority,
)
from .provider_inference import _parse_timestamp
from .provider_registry import ProviderRegistry, ProviderRegistrySnapshot
from .provider_routing import ProviderEndpointClass


PREVIEW_VERSION = 1
PREVIEW_TTL_SECONDS = 120


class PrivateEgressPreviewError(ValueError):
    """Stable, non-sensitive private egress preview failure."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class PrivateEgressCandidate:
    """Immutable preview projection pinned to one envelope and cloud provider."""

    preview_id: str
    created_at: str
    expires_at: str
    request_id: str
    source_provider_id: str
    target_provider_id: str
    endpoint_class: str
    endpoint_identity_status: str
    model_id: str
    provider_config_revision: int
    registry_revision: int
    schema_id: str
    data_classification: str
    deadline: str
    max_output_bytes: int
    messages: tuple[tuple[str, str], ...]
    canonical_envelope_bytes: bytes
    payload_sha256: str
    preview_sha256: str
    provider_handling_status: str
    approval_eligible: bool
    approval_blockers: tuple[str, ...]


def _canonical_json(value: dict) -> bytes:
    try:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise PrivateEgressPreviewError("PREVIEW_CANONICALIZATION_FAILED") from None


def build_private_egress_candidate(
    *,
    envelope: CoreInferenceEnvelope,
    authority: InferenceEnvelopeAuthority,
    registry: ProviderRegistry,
    target_provider_id: str,
    now: str,
) -> PrivateEgressCandidate:
    """Build a diagnostic-only PRIVATE-to-CLOUD candidate without side effects.

    The signed inference envelope remains locally routed. This function only
    pins a separate cloud destination for human review. It does not read
    credentials, persist anything, call an adapter or authorize dispatch.
    """
    if not isinstance(envelope, CoreInferenceEnvelope):
        raise PrivateEgressPreviewError("INFERENCE_ENVELOPE_REQUIRED")
    if not isinstance(authority, InferenceEnvelopeAuthority) or not authority.verify(envelope):
        raise PrivateEgressPreviewError("INFERENCE_ENVELOPE_AUTHENTICITY_FAILED")
    if not isinstance(registry, ProviderRegistry):
        raise PrivateEgressPreviewError("PROVIDER_REGISTRY_REQUIRED")
    if envelope.data_classification == "local_only":
        raise PrivateEgressPreviewError("LOCAL_ONLY_CLOUD_EGRESS_DENIED")
    if envelope.data_classification != "private":
        raise PrivateEgressPreviewError("PRIVATE_CLASSIFICATION_REQUIRED")

    try:
        now_at = _parse_timestamp(now, "now")
        deadline_at = _parse_timestamp(envelope.request.deadline, "deadline")
    except Exception:
        raise PrivateEgressPreviewError("PREVIEW_TIME_INVALID") from None
    if deadline_at <= now_at:
        raise PrivateEgressPreviewError("PREVIEW_DEADLINE_EXPIRED")

    with registry.guard() as snapshot:
        if snapshot.revision != envelope.registry_revision:
            raise PrivateEgressPreviewError("PROVIDER_REGISTRY_STALE")
        providers = {item.provider_id: item for item in snapshot.providers}
        source = providers.get(envelope.route.provider_id)
        target = providers.get(target_provider_id)
        if source is None or target is None:
            raise PrivateEgressPreviewError("PREVIEW_PROVIDER_NOT_REGISTERED")
        if (envelope.route.provider_id != envelope.request.provider_id
                or envelope.route.model_id != envelope.request.model_id
                or envelope.route.config_revision != source.config_revision
                or not source.enabled
                or source.endpoint_class not in {
                    ProviderEndpointClass.LOCAL, ProviderEndpointClass.TEST,
                }):
            raise PrivateEgressPreviewError("SOURCE_ROUTE_BINDING_MISMATCH")
        if not target.enabled:
            raise PrivateEgressPreviewError("TARGET_PROVIDER_DISABLED")
        if target.endpoint_class is not ProviderEndpointClass.CLOUD:
            raise PrivateEgressPreviewError("TARGET_ENDPOINT_NOT_CLOUD")
        if envelope.request.model_id not in target.model_ids:
            raise PrivateEgressPreviewError("TARGET_MODEL_NOT_SUPPORTED")

        payload = authority.canonical_bytes(envelope)
        payload_digest = hashlib.sha256(payload).hexdigest()
        created = now_at.astimezone(timezone.utc)
        expires = min(
            deadline_at,
            created + timedelta(seconds=PREVIEW_TTL_SECONDS),
        )
        created_at = created.isoformat().replace("+00:00", "Z")
        expires_at = expires.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        preview_id = str(uuid.uuid4())
        messages = tuple((item.source, item.content) for item in envelope.messages)
        preview_binding = {
            "version": PREVIEW_VERSION,
            "preview_id": preview_id,
            "created_at": created_at,
            "expires_at": expires_at,
            "request_id": envelope.request.request_id,
            "source_provider_id": source.provider_id,
            "source_config_revision": source.config_revision,
            "target_provider_id": target.provider_id,
            "endpoint_class": target.endpoint_class.value,
            "endpoint_identity_status": "not_configured",
            "model_id": envelope.request.model_id,
            "provider_config_revision": target.config_revision,
            "registry_revision": snapshot.revision,
            "schema_id": envelope.schema_id,
            "data_classification": envelope.data_classification,
            "deadline": envelope.request.deadline,
            "max_output_bytes": envelope.request.max_output_bytes,
            "payload_sha256": payload_digest,
        }
        preview_digest = hashlib.sha256(_canonical_json(preview_binding)).hexdigest()
        return PrivateEgressCandidate(
            preview_id=preview_id,
            created_at=created_at,
            expires_at=expires_at,
            request_id=envelope.request.request_id,
            source_provider_id=source.provider_id,
            target_provider_id=target.provider_id,
            endpoint_class=target.endpoint_class.value,
            endpoint_identity_status="not_configured",
            model_id=envelope.request.model_id,
            provider_config_revision=target.config_revision,
            registry_revision=snapshot.revision,
            schema_id=envelope.schema_id,
            data_classification=envelope.data_classification,
            deadline=envelope.request.deadline,
            max_output_bytes=envelope.request.max_output_bytes,
            messages=messages,
            canonical_envelope_bytes=payload,
            payload_sha256=payload_digest,
            preview_sha256=preview_digest,
            provider_handling_status="unverified",
            approval_eligible=False,
            approval_blockers=(
                "PROVIDER_HANDLING_UNVERIFIED",
                "PROVIDER_ENDPOINT_IDENTITY_NOT_CONFIGURED",
                "OWNER_BOUND_DURABLE_PREVIEW_NOT_IMPLEMENTED",
            ),
        )
