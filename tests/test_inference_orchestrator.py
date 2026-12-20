import unittest

from jarvis_core.inference_orchestrator import (
    InferenceOrchestrationError, orchestrate_inference,
)
from jarvis_core.inference_request_builder import InferenceEnvelopeAuthority, UntrustedInferenceMessage
from jarvis_core.provider_inference import FakeProviderAdapter, InferenceResponse
from jarvis_core.provider_registry import ProviderRegistry
from jarvis_core.provider_routing import (
    DataClassification, ModelProvider, ModelRouteRequest, ProviderEndpointClass,
)
from jarvis_core.structured_response_validator import (
    ResponseField, StructuredResponseError, StructuredResponseSchema,
)


class InferenceOrchestratorTests(unittest.TestCase):
    def setUp(self):
        self.authority = InferenceEnvelopeAuthority()
        self.registry = ProviderRegistry(( 
            ModelProvider(
                "cloud-a", ProviderEndpointClass.CLOUD, ("model-main",),
                frozenset({"structured_output"}), frozenset({"text"}), priority=1,
            ),
            ModelProvider(
                "local-a", ProviderEndpointClass.LOCAL, ("model-main",),
                frozenset({"structured_output"}), frozenset({"text"}), priority=5,
            ),
        ))
        self.route = ModelRouteRequest(
            "model-main", "text", frozenset({"structured_output"}),
            DataClassification.PUBLIC,
        )
        self.private_route = ModelRouteRequest(
            "model-main", "text", frozenset({"structured_output"}),
            DataClassification.PRIVATE,
        )
        self.schema = StructuredResponseSchema(
            "jarvis.reply.v1", (ResponseField("answer", "string"),)
        )
        self.messages = (UntrustedInferenceMessage("user", "Say hello."),)
        self.times = dict(
            request_id="orch-001",
            deadline="2026-12-20T12:00:00Z",
            max_output_bytes=1024,
            schema=self.schema,
            messages=self.messages,
            now="2026-12-20T11:59:00Z",
            received_at="2026-12-20T11:59:03Z",
        )

    def adapter(self, provider_id, content='{"answer":"hello"}'):
        response = InferenceResponse(
            "orch-001", provider_id, "model-main", content, "stop",
            "2026-12-20T11:59:01Z", "2026-12-20T11:59:02Z",
        )
        return FakeProviderAdapter(response)

    def test_routes_invokes_only_selected_adapter_and_returns_validated_data(self):
        cloud = self.adapter("cloud-a")
        local = self.adapter("local-a")
        result = orchestrate_inference(
            registry=self.registry, authority=self.authority,
                 authority=self.authority, adapters={"cloud-a": cloud, "local-a": local},
            route_request=self.route, **self.times,
        )
        self.assertEqual(result.envelope.route.provider_id, "local-a")
        self.assertEqual(result.validated_response.data["answer"], "hello")
        self.assertEqual(cloud.calls, 0)
        self.assertEqual(local.calls, 1)

    def test_private_data_routes_to_local_adapter_without_cloud_fallback(self):
        cloud = self.adapter("cloud-a")
        local = self.adapter("local-a")
        result = orchestrate_inference(
            registry=self.registry, authority=self.authority,
                 authority=self.authority, adapters={"cloud-a": cloud, "local-a": local},
            route_request=self.private_route, **self.times,
        )
        self.assertEqual(result.envelope.route.provider_id, "local-a")
        self.assertEqual(cloud.calls, 0)
        self.assertEqual(local.calls, 1)

    def test_missing_selected_adapter_fails_without_fallback(self):
        cloud = self.adapter("cloud-a")
        with self.assertRaisesRegex(InferenceOrchestrationError, "ADAPTER_UNAVAILABLE"):
            orchestrate_inference(
                registry=self.registry, authority=self.authority,
                adapters={"cloud-a": self.adapter("cloud-a")},
                route_request=self.route, **self.times,
            )
        self.assertEqual(cloud.calls, 0)

    def test_invalid_route_or_request_does_not_invoke_any_adapter(self):
        adapter = self.adapter("cloud-a")
        with self.assertRaises(LookupError):
            orchestrate_inference(
                registry=self.registry, authority=self.authority,
                adapters={"cloud-a": adapter},
                route_request=ModelRouteRequest(
                    "model-main", "text", frozenset({"audio_output"}),
                    DataClassification.PUBLIC,
                ), **self.times,
            )
        self.assertEqual(adapter.calls, 0)

    def test_invalid_model_output_is_rejected_after_single_invocation(self):
        adapter = self.adapter("local-a", '{"answer":"hello","tool_calls":[]}')
        with self.assertRaisesRegex(StructuredResponseError, "AUTHORITY_FIELD"):
            orchestrate_inference(
                registry=self.registry, authority=self.authority,
                adapters={"local-a": adapter},
                route_request=self.route, **self.times,
            )
        self.assertEqual(adapter.calls, 1)

    def test_adapter_exception_is_sanitized_and_not_retried(self):
        class BrokenAdapter:
            calls = 0
            def invoke(self, request):
                self.calls += 1
                raise RuntimeError("secret-token-must-not-escape")

        adapter = BrokenAdapter()
        with self.assertRaises(InferenceOrchestrationError) as caught:
            orchestrate_inference(
                registry=self.registry, authority=self.authority,
                adapters={"local-a": adapter},
                route_request=self.route, **self.times,
            )
        self.assertEqual(str(caught.exception), "PROVIDER_INVOCATION_FAILED")
        self.assertEqual(adapter.calls, 1)

    def test_invalid_selected_adapter_is_rejected_without_invocation(self):
        with self.assertRaisesRegex(InferenceOrchestrationError, "ADAPTER_INVALID"):
            orchestrate_inference(
                registry=self.registry, authority=self.authority,
                adapters={"local-a": object()},
                route_request=self.route, **self.times,
            )


if __name__ == "__main__":
    unittest.main()
