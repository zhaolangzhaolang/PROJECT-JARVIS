import unittest
from dataclasses import replace

from jarvis_core.provider_inference import (
    FakeProviderAdapter, InferenceRequest, InferenceResponse,
    ProviderResponseError, validate_response,
)


class ProviderInferenceTests(unittest.TestCase):
    def setUp(self):
        self.request = InferenceRequest(
            "req-1", "fake-local", "model-main",
            "2026-12-20T10:00:00Z", 64,
        )
        self.response = InferenceResponse(
            "req-1", "fake-local", "model-main", "hello", "stop",
            "2026-12-20T09:59:00Z", "2026-12-20T09:59:30Z",
        )

    def test_fake_adapter_returns_fixture_without_side_effects(self):
        adapter = FakeProviderAdapter(self.response)
        returned = adapter.invoke(self.request)
        self.assertEqual(returned, self.response)
        self.assertEqual(adapter.calls, 1)

    def test_valid_response_passes(self):
        self.assertEqual(validate_response(
            self.request, self.response, received_at="2026-12-20T09:59:40Z"
        ), self.response)

    def test_request_provider_and_model_correlation_are_enforced(self):
        for field, value in (("request_id", "other"), ("provider_id", "other"),
                             ("model_id", "other")):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ProviderResponseError, "CORRELATION"):
                    validate_response(self.request, replace(self.response, **{field: value}),
                                      received_at="2026-12-20T09:59:40Z")

    def test_late_completion_or_late_delivery_is_rejected(self):
        late = replace(self.response, completed_at="2026-12-20T10:00:01Z")
        with self.assertRaisesRegex(ProviderResponseError, "DEADLINE"):
            validate_response(self.request, late, received_at="2026-12-20T10:00:02Z")
        with self.assertRaisesRegex(ProviderResponseError, "DEADLINE"):
            validate_response(self.request, self.response, received_at="2026-12-20T10:00:01Z")

    def test_output_is_bounded_by_utf8_bytes(self):
        oversized = replace(self.response, content="你" * 22)
        with self.assertRaisesRegex(ProviderResponseError, "TOO_LARGE"):
            validate_response(self.request, oversized, received_at="2026-12-20T09:59:40Z")

    def test_naive_timestamps_are_rejected(self):
        naive = replace(self.response, completed_at="2026-12-20T09:59:30")
        with self.assertRaisesRegex(ProviderResponseError, "TIMEZONE_REQUIRED"):
            validate_response(self.request, naive, received_at="2026-12-20T09:59:40Z")

    def test_invalid_finish_reason_and_time_order_are_rejected(self):
        with self.assertRaisesRegex(ProviderResponseError, "FINISH_REASON"):
            validate_response(self.request, replace(self.response, finish_reason="execute_tool"),
                              received_at="2026-12-20T09:59:40Z")
        reversed_times = replace(self.response, started_at="2026-12-20T09:59:31Z")
        with self.assertRaisesRegex(ProviderResponseError, "TIME_ORDER"):
            validate_response(self.request, reversed_times, received_at="2026-12-20T09:59:40Z")

    def test_inference_message_sources_and_content_are_validated(self):
        from jarvis_core.provider_inference import InferenceMessage
        for source in ("system", [], None):
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    InferenceMessage(source, "content")
        with self.assertRaisesRegex(ValueError, "must be text"):
            InferenceMessage("user", object())

    def test_request_limits_are_validated(self):
        with self.assertRaises(ValueError):
            InferenceRequest("req", "provider", "model", "2026-12-20T10:00:00Z", 0)


if __name__ == "__main__":
    unittest.main()
