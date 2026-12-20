"""Credential-gated fake inference bridge; deliberately no real transport.

This bridge proves the Core boundary only: the credential is held inside the
Core invoker callback, while the adapter receives only an ordinary bounded
InferenceRequest. Only the exact built-in FakeProviderAdapter is accepted.
"""
from __future__ import annotations

from .credential_invocation import CoreCredentialInvoker, CredentialInvocationError
from .credential_boundary import CredentialAccessPermit
from .provider_inference import (
    FakeProviderAdapter,
    InferenceRequest,
    InferenceResponse,
    ProviderResponseError,
    validate_response,
)
from .provider_routing import ModelProvider


class CredentialedFakeInferenceError(RuntimeError):
    """Stable failure from the offline credentialed inference bridge."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def invoke_credentialed_fake_inference(
    *,
    invoker: CoreCredentialInvoker,
    provider: ModelProvider,
    permit: CredentialAccessPermit,
    request: InferenceRequest,
    adapter: FakeProviderAdapter,
    now: str,
    received_at: str,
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
    if provider.credential_ref is None:
        raise CredentialedFakeInferenceError("CREDENTIAL_REFERENCE_UNAVAILABLE")
    if not isinstance(request, InferenceRequest):
        raise CredentialedFakeInferenceError("INFERENCE_REQUEST_INVALID")
    if (request.provider_id, request.model_id) != (
        provider.provider_id,
        request.model_id,
    ) or request.model_id not in provider.model_ids:
        raise CredentialedFakeInferenceError("INFERENCE_REQUEST_SCOPE_MISMATCH")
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
