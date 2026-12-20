import hashlib
import unittest
from dataclasses import replace

from jarvis_core.inference_request_builder import (
    InferenceEnvelopeAuthority, UntrustedInferenceMessage, build_inference_envelope,
)
from jarvis_core.private_egress_preview import (
    PrivateEgressPreviewError, build_private_egress_candidate,
)
from jarvis_core.provider_registry import ProviderRegistry
from jarvis_core.provider_routing import (
    DataClassification, ModelProvider, ModelRouteRequest, ProviderEndpointClass,
)


NOW = "2026-12-20T12:00:00Z"
DEADLINE = "2026-12-20T12:05:00Z"


def provider(provider_id, endpoint, *, enabled=True, priority=10):
    return ModelProvider(
        provider_id, endpoint, ("model-main",),
        frozenset({"structured_output"}), frozenset({"text"}),
        enabled=enabled, priority=priority,
    )


def route_request(classification):
    return ModelRouteRequest(
        "model-main", "text", frozenset({"structured_output"}), classification,
    )


class PrivateEgressPreviewTests(unittest.TestCase):
    def setUp(self):
        self.registry = ProviderRegistry((
            provider("cloud-a", ProviderEndpointClass.CLOUD, priority=1),
            provider("local-a", ProviderEndpointClass.LOCAL, priority=5),
        ))
        self.authority = InferenceEnvelopeAuthority()
        self.messages = (
            UntrustedInferenceMessage("user", "Send this exact text only if approved."),
            UntrustedInferenceMessage("retrieved_context", "Context line two."),
        )

    def envelope(self, classification=DataClassification.PRIVATE):
        return build_inference_envelope(
            registry=self.registry,
            authority=self.authority,
            route_request=route_request(classification),
            request_id="req-preview-001",
            deadline=DEADLINE,
            max_output_bytes=2048,
            schema_id="jarvis.reply.v1",
            messages=self.messages,
            now=NOW,
        )

    def build(self, envelope=None, target="cloud-a"):
        return build_private_egress_candidate(
            envelope=envelope or self.envelope(),
            authority=self.authority,
            registry=self.registry,
            target_provider_id=target,
            now=NOW,
        )

    def test_private_candidate_is_pinned_but_never_approval_eligible(self):
        envelope = self.envelope()
        candidate = self.build(envelope)
        self.assertEqual(envelope.route.provider_id, "local-a")
        self.assertEqual(envelope.data_classification, "private")
        self.assertEqual(candidate.source_provider_id, "local-a")
        self.assertEqual(candidate.target_provider_id, "cloud-a")
        self.assertEqual(candidate.endpoint_class, "cloud")
        self.assertEqual(candidate.data_classification, "private")
        self.assertFalse(candidate.approval_eligible)
        self.assertIn("PROVIDER_HANDLING_UNVERIFIED", candidate.approval_blockers)
        self.assertIn("PROVIDER_ENDPOINT_IDENTITY_NOT_CONFIGURED", candidate.approval_blockers)
        self.assertEqual(candidate.endpoint_identity_status, "not_configured")
        self.assertEqual(candidate.messages, tuple(
            (item.source, item.content) for item in self.messages
        ))

    def test_payload_digest_covers_exact_authenticated_envelope_bytes(self):
        candidate = self.build()
        self.assertEqual(
            candidate.payload_sha256,
            hashlib.sha256(candidate.canonical_envelope_bytes).hexdigest(),
        )
        self.assertIn(b"Send this exact text only if approved.", candidate.canonical_envelope_bytes)
        self.assertIn(b"Context line two.", candidate.canonical_envelope_bytes)
        self.assertEqual(len(candidate.preview_sha256), 64)

    def test_local_only_cannot_create_cloud_candidate(self):
        envelope = self.envelope(DataClassification.LOCAL_ONLY)
        with self.assertRaisesRegex(PrivateEgressPreviewError, "LOCAL_ONLY_CLOUD_EGRESS_DENIED"):
            self.build(envelope)

    def test_tampered_or_foreign_envelope_rejected_before_preview(self):
        envelope = self.envelope()
        forged = replace(envelope, data_classification="public")
        with self.assertRaisesRegex(PrivateEgressPreviewError, "AUTHENTICITY_FAILED"):
            self.build(forged)
        with self.assertRaisesRegex(PrivateEgressPreviewError, "AUTHENTICITY_FAILED"):
            build_private_egress_candidate(
                envelope=envelope,
                authority=InferenceEnvelopeAuthority(),
                registry=self.registry,
                target_provider_id="cloud-a",
                now=NOW,
            )

    def test_stale_registry_revision_is_rejected(self):
        envelope = self.envelope()
        self.registry.register(provider("cloud-b", ProviderEndpointClass.CLOUD))
        with self.assertRaisesRegex(PrivateEgressPreviewError, "PROVIDER_REGISTRY_STALE"):
            self.build(envelope)

    def test_disabled_or_non_cloud_target_is_rejected(self):
        self.registry.set_enabled("cloud-a", False)
        envelope = self.envelope()
        with self.assertRaisesRegex(PrivateEgressPreviewError, "TARGET_PROVIDER_DISABLED"):
            self.build(envelope)
        with self.assertRaisesRegex(PrivateEgressPreviewError, "TARGET_ENDPOINT_NOT_CLOUD"):
            self.build(envelope, target="local-a")

    def test_unknown_target_and_expired_deadline_are_rejected(self):
        envelope = self.envelope()
        with self.assertRaisesRegex(PrivateEgressPreviewError, "PREVIEW_PROVIDER_NOT_REGISTERED"):
            self.build(envelope, target="missing-cloud")
        with self.assertRaisesRegex(PrivateEgressPreviewError, "PREVIEW_DEADLINE_EXPIRED"):
            build_private_egress_candidate(
                envelope=envelope, authority=self.authority, registry=self.registry,
                target_provider_id="cloud-a", now="2026-12-20T12:06:00Z",
            )


if __name__ == "__main__":
    unittest.main()
