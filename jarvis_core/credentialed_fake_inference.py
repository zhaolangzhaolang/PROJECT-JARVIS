"""Credential-gated fake inference bridge; deliberately no real transport.

This bridge proves the Core boundary only: the credential is held inside the
Core invoker callback, while the adapter receives only an ordinary bounded
InferenceRequest. Only the exact built-in FakeProviderAdapter is accepted.
"""
from __future__ import annotations

from .credential_invocation import CoreCredentialInvoker, CredentialInvocationError
from .credential_boundary import CredentialAccessPermit
from .inference_request_builder import CoreInferenceEnvelope, InferenceEnvelopeAuthority
from .provider_inference import (
    FakeProviderAdapter,
    InferenceRequest,
    InferenceResponse,
    ProviderResponseError,
    validate_response,
)
from .provider_registry import ProviderRegistry
from .provider_routing import DataClassification, ModelProvider, ProviderEndpointClass


class CredentialedFakeInferenceError(RuntimeError):
    """Stable failure from the offline credentialed inference bridge."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _invoke_credentialed_fake_inference_locked(
    *,
    invoker: CoreCredentialInvoker,
    provider: ModelProvider,
    registry: ProviderRegistry,
    permit: CredentialAccessPermit,
    envelope: CoreInferenceEnvelope,
    authority: InferenceEnvelopeAuthority,
    adapter: FakeProviderAdapter,
    now: str,
    received_at: str,
    registry_snapshot,
) -> InferenceResponse:
    """Consume a credential in Core, but never pass it to the fake adapter.

    This is a test-only integration seam, not a provider transport. It accepts
    only the exact built-in fake adapter class, verifies request/provider
    correlation before consuming a permit, and returns a Core-validated
    response. The adapter receives only the non-secret InferenceRequest.
    """
    if not isinstance(invoker, CoreCredentialInvoker):
        raise CredentialedFakeInferenceError("CREDENTIAL_INVOKER_INVALID")
    if not isinstance(provider, ModelProvider) or not provider.enabled:
        raise CredentialedFakeInferenceError("CREDENTIAL_PROVIDER_INVALID")
    if not isinstance(registry, ProviderRegistry):
        raise CredentialedFakeInferenceError("PROVIDER_REGISTRY_INVALID")
    if provider.credential_ref is None:
        raise CredentialedFakeInferenceError("CREDENTIAL_REFERENCE_UNAVAILABLE")
    if not isinstance(envelope, CoreInferenceEnvelope):
        raise CredentialedFakeInferenceError("INFERENCE_ENVELOPE_INVALID")
    if not isinstance(authority, InferenceEnvelopeAuthority) or not authority.verify(envelope):
        raise CredentialedFakeInferenceError("INFERENCE_ENVELOPE_AUTHENTICITY_FAILED")
    current_provider = next(
        (item for item in registry_snapshot.providers if item.provider_id == provider.provider_id),
        None,
    )
    if current_provider is None:
        raise CredentialedFakeInferenceError("PROVIDER_NOT_REGISTERED")
    if (
        envelope.registry_revision != registry_snapshot.revision
        or current_provider != provider
    ):
        raise CredentialedFakeInferenceError("PROVIDER_REGISTRY_STALE")
    request = envelope.request
    if not isinstance(request, InferenceRequest):
        raise CredentialedFakeInferenceError("INFERENCE_REQUEST_INVALID")
    if (
        request.provider_id != provider.provider_id
        or request.model_id not in provider.model_ids
        or envelope.route.provider_id != provider.provider_id
        or envelope.route.model_id != request.model_id
        or envelope.route.config_revision != provider.config_revision
    ):
        raise CredentialedFakeInferenceError("INFERENCE_ENVELOPE_SCOPE_MISMATCH")
    try:
        classification = DataClassification(envelope.data_classification)
    except (TypeError, ValueError):
        raise CredentialedFakeInferenceError("DATA_CLASSIFICATION_INVALID") from None
    allowed = {
        DataClassification.PUBLIC: {
            ProviderEndpointClass.CLOUD, ProviderEndpointClass.LOCAL, ProviderEndpointClass.TEST
        },
        DataClassification.INTERNAL: {
            ProviderEndpointClass.CLOUD, ProviderEndpointClass.LOCAL, ProviderEndpointClass.TEST
        },
        DataClassification.PRIVATE: {
            ProviderEndpointClass.LOCAL, ProviderEndpointClass.TEST
        },
        DataClassification.LOCAL_ONLY: {ProviderEndpointClass.LOCAL},
    }
    if provider.endpoint_class not in allowed[classification]:
        raise CredentialedFakeInferenceError("DATA_EGRESS_POLICY_DENIED")
    if type(adapter) is not FakeProviderAdapter:
        raise CredentialedFakeInferenceError("REAL_OR_CUSTOM_ADAPTER_DISABLED")

    def core_operation(secret_view: memoryview) -> tuple[str, str, str, str, str, str, str]:
        if len(secret_view) == 0:
            raise CredentialInvocationError("CREDENTIAL_EMPTY")
        # The fake adapter sees request metadata only; secret_view is not passed.
        response = adapter.invoke(request)
        if not isinstance(response, InferenceResponse):
            raise CredentialInvocationError("FAKE_RESPONSE_INVALID")
        return (
            response.request_id,
            response.provider_id,
            response.model_id,
            response.content,
            response.finish_reason,
            response.started_at,
            response.completed_at,
        )

    try:
        fields = invoker.invoke(
            provider,
            permit,
            request_id=request.request_id,
            now=now,
            operation=core_operation,
        )
    except CredentialInvocationError:
        raise CredentialedFakeInferenceError("CREDENTIALED_INFERENCE_FAILED") from None

    response = InferenceResponse(*fields)
    try:
        return validate_response(request, response, received_at=received_at)
    except ProviderResponseError:
        raise CredentialedFakeInferenceError("FAKE_RESPONSE_VALIDATION_FAILED") from None


def invoke_credentialed_fake_inference(
    *,
    invoker: CoreCredentialInvoker,
    provider: ModelProvider,
    registry: ProviderRegistry,
    permit: CredentialAccessPermit,
    envelope: CoreInferenceEnvelope,
    authority: InferenceEnvelopeAuthority,
    adapter: FakeProviderAdapter,
    now: str,
    received_at: str,
) -> InferenceResponse:
    """Run fake inference against a registry revision pinned for the full call."""
    if not isinstance(registry, ProviderRegistry):
        raise CredentialedFakeInferenceError("PROVIDER_REGISTRY_INVALID")
    with registry.guard() as snapshot:
        return _invoke_credentialed_fake_inference_locked(
            invoker=invoker,
            provider=provider,
            registry=registry,
            permit=permit,
            envelope=envelope,
            authority=authority,
            adapter=adapter,
            now=now,
            received_at=received_at,
            registry_snapshot=snapshot,
        )
