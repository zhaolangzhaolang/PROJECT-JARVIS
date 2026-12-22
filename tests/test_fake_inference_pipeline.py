import unittest

from jarvis_core.inference_request_builder import (
    InferenceEnvelopeAuthority, UntrustedInferenceMessage, build_inference_envelope,
)
from jarvis_core.provider_inference import FakeProviderAdapter, InferenceResponse
from jarvis_core.provider_registry import ProviderRegistry
from jarvis_core.provider_routing import (
    DataClassification, ModelProvider, ModelRouteRequest, ProviderEndpointClass,
)
from jarvis_core.structured_response_validator import (
    ResponseField, StructuredResponseError, StructuredResponseSchema,
    validate_structured_response,
)


class FakeInferencePipelineTests(unittest.TestCase):
    def setUp(self):
        provider = ModelProvider(
            "fake-local", ProviderEndpointClass.TEST, ("model-main",),
            frozenset({"structured_output"}), frozenset({"text"}),
        )
        self.registry = ProviderRegistry((provider,))
        self.authority = InferenceEnvelopeAuthority()
        self.route_request = ModelRouteRequest(
            "model-main", "text", frozenset({"structured_output"}),
            DataClassification.PUBLIC,
        )
        self.schema = StructuredResponseSchema(
            "jarvis.reply.v1",
            (ResponseField("answer", "string"),),
        )

    def build_envelope(self):
        return build_inference_envelope(
            registry=self.registry,
            authority=self.authority,
            route_request=self.route_request,
            request_id="pipeline-001",
            deadline="2026-12-20T12:00:00Z",
            max_output_bytes=1024,
            schema_id="jarvis.reply.v1",
            messages=(UntrustedInferenceMessage("user", "Please say hello."),),
            now="2026-12-20T11:59:00Z",
        )

    def test_registry_builder_fake_adapter_validator_pipeline(self):
        envelope = self.build_envelope()
        fixture = InferenceResponse(
            request_id=envelope.request.request_id,
            provider_id=envelope.request.provider_id,
            model_id=envelope.request.model_id,
            content='{"answer":"Hello from the fake provider."}',
            finish_reason="stop",
            started_at="2026-12-20T11:59:01Z",
            completed_at="2026-12-20T11:59:02Z",
        )
        adapter = FakeProviderAdapter(fixture)

        # The adapter receives only the bounded inference request, not Core
        # state, the registry, credentials, capabilities, or tool handles.
        raw = adapter.invoke(envelope.request)
        validated = validate_structured_response(
            envelope, raw, self.schema,
            authority=self.authority,
            received_at="2026-12-20T11:59:03Z",
        )

        self.assertEqual(adapter.calls, 1)
        self.assertEqual(adapter.last_request.messages, envelope.request.messages)
        self.assertEqual(adapter.last_request.messages[0].source, "user")
        self.assertEqual(adapter.last_request.messages[0].content, "Please say hello.")
        self.assertEqual(validated.request_id, "pipeline-001")
        self.assertEqual(validated.provider_id, "fake-local")
        self.assertEqual(validated.data["answer"], "Hello from the fake provider.")

    def test_model_output_cannot_turn_tool_proposal_into_authority(self):
        envelope = self.build_envelope()
        fixture = InferenceResponse(
            "pipeline-001", "fake-local", "model-main",
            '{"answer":"hello","tool_calls":[{"name":"delete_file"}]}',
            "stop", "2026-12-20T11:59:01Z", "2026-12-20T11:59:02Z",
        )
        adapter = FakeProviderAdapter(fixture)
        with self.assertRaisesRegex(StructuredResponseError, "AUTHORITY_FIELD"):
            validate_structured_response(
                envelope, adapter.invoke(envelope.request), self.schema,
                authority=self.authority,
                received_at="2026-12-20T11:59:03Z",
            )
        self.assertEqual(adapter.calls, 1)


if __name__ == "__main__":
    unittest.main()
