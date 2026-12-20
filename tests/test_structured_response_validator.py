import unittest

from jarvis_core.inference_request_builder import (
    InferenceEnvelopeAuthority, UntrustedInferenceMessage, build_inference_envelope,
)
from jarvis_core.provider_registry import ProviderRegistry
from jarvis_core.provider_routing import (
    DataClassification, ModelProvider, ModelRouteRequest, ProviderEndpointClass,
)
from jarvis_core.provider_inference import InferenceResponse
from jarvis_core.structured_response_validator import (
    ResponseField, StructuredResponseError, StructuredResponseSchema,
    validate_structured_response,
)


class StructuredResponseValidatorTests(unittest.TestCase):
    def setUp(self):
        provider = ModelProvider(
            "test-provider", ProviderEndpointClass.TEST, ("test-model",),
            frozenset({"structured_output"}), frozenset({"text"}),
        )
        self.registry = ProviderRegistry((provider,))
        self.authority = InferenceEnvelopeAuthority()
        self.envelope = build_inference_envelope(
            registry=self.registry,
            authority=self.authority,
            route_request=ModelRouteRequest(
                "test-model", "text", frozenset({"structured_output"}),
                DataClassification.PUBLIC,
            ),
            request_id="req-001",
            deadline="2026-12-20T12:00:00Z",
            max_output_bytes=4096,
            schema_id="jarvis.reply.v1",
            messages=(UntrustedInferenceMessage("user", "Hello"),),
            now="2026-12-20T11:59:00Z",
        )
        self.schema = StructuredResponseSchema(
            "jarvis.reply.v1",
            (ResponseField("answer", "string"), ResponseField("confidence", "number", False)),
        )

    def response(self, content, *, finish="stop", request_id="req-001"):
        return InferenceResponse(
            request_id, "test-provider", "test-model", content, finish,
            "2026-12-20T11:59:01Z", "2026-12-20T11:59:02Z",
        )

    def validate(self, content, **kwargs):
        return validate_structured_response(
            self.envelope, self.response(content, **kwargs), self.schema,
            authority=self.authority,
            received_at="2026-12-20T11:59:03Z",
        )

    def test_valid_schema_returns_immutable_data(self):
        result = self.validate('{"answer":"Hello","confidence":0.9}')
        self.assertEqual(result.data["answer"], "Hello")
        with self.assertRaises(TypeError):
            result.data["answer"] = "changed"

    def test_invalid_json_root_and_missing_fields_rejected(self):
        for content, reason in (
            ('["not","object"]', "JSON_ROOT"),
            ('{"confidence":0.4}', "REQUIRED_FIELD"),
            ('not json', "INVALID_JSON"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(StructuredResponseError, reason):
                    self.validate(content)

    def test_undeclared_fields_and_wrong_types_rejected(self):
        with self.assertRaisesRegex(StructuredResponseError, "UNDECLARED_FIELD"):
            self.validate('{"answer":"ok","extra":1}')
        with self.assertRaisesRegex(StructuredResponseError, "FIELD_TYPE"):
            self.validate('{"answer":true}')

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaisesRegex(StructuredResponseError, "DUPLICATE_JSON"):
            self.validate('{"answer":"one","answer":"two"}')

    def test_authority_fields_rejected_at_any_depth(self):
        for content in (
            '{"answer":"ok","tool_calls":[]}',
            '{"answer":"ok","metadata":{"capability":"root"}}',
            '{"answer":"ok","approval":true}',
        ):
            with self.subTest(content=content):
                with self.assertRaisesRegex(StructuredResponseError, "AUTHORITY_FIELD"):
                    self.validate(content)

    def test_incomplete_or_mismatched_response_rejected(self):
        with self.assertRaisesRegex(StructuredResponseError, "NOT_COMPLETE"):
            self.validate('{"answer":"ok"}', finish="length")
        with self.assertRaisesRegex(StructuredResponseError, "INFERENCE_RESPONSE_REJECTED"):
            self.validate('{"answer":"ok"}', request_id="other")

    def test_schema_id_must_match_envelope(self):
        wrong = StructuredResponseSchema("other.schema", (ResponseField("answer", "string"),))
        with self.assertRaisesRegex(StructuredResponseError, "SCHEMA_ID_MISMATCH"):
            validate_structured_response(
                self.envelope, self.response('{"answer":"ok"}'), wrong,
                authority=self.authority,
                received_at="2026-12-20T11:59:03Z",
            )

    def test_nonstandard_json_constants_are_rejected(self):
        with self.assertRaisesRegex(StructuredResponseError, "NONSTANDARD_JSON"):
            self.validate('{"answer":"ok","confidence":NaN}')

    def test_nested_result_is_deeply_immutable(self):
        schema = StructuredResponseSchema(
            "jarvis.reply.v1", (ResponseField("answer", "object"),)
        )
        result = validate_structured_response(
            self.envelope,
            self.response('{"answer":{"items":[1,2]}}'),
            schema,
            authority=self.authority,
            received_at="2026-12-20T11:59:03Z",
        )
        with self.assertRaises(TypeError):
            result.data["answer"]["new"] = "value"
        self.assertEqual(result.data["answer"]["items"], (1, 2))

    def test_depth_is_bounded(self):
        nested = '{"answer":{"a":{"b":{"c":1}}}}'
        schema = StructuredResponseSchema(
            "jarvis.reply.v1", (ResponseField("answer", "object"),)
        )
        with self.assertRaisesRegex(StructuredResponseError, "DEPTH_LIMIT"):
            validate_structured_response(
                self.envelope, self.response(nested), schema,
                authority=self.authority,
                received_at="2026-12-20T11:59:03Z", max_json_depth=2,
            )


if __name__ == "__main__":
    unittest.main()
