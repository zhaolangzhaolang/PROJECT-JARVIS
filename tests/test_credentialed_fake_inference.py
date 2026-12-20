"""Tests for the fake-only credentialed inference integration seam."""
import unittest
from dataclasses import replace

from jarvis_core.credential_audit import CredentialAuditLedger
from jarvis_core.credential_boundary import CredentialAccessBroker, CredentialPurpose
from jarvis_core.credential_invocation import CoreCredentialInvoker
from jarvis_core.credential_provisioning import CredentialBindingRegistry
from jarvis_core.credentialed_fake_inference import (
    CredentialedFakeInferenceError,
    invoke_credentialed_fake_inference,
)
from jarvis_core.inference_request_builder import (
    InferenceEnvelopeAuthority,
    UntrustedInferenceMessage,
    build_inference_envelope,
)
from jarvis_core.provider_registry import ProviderRegistry
from jarvis_core.provider_routing import (
    DataClassification,
    ModelRouteRequest,
)
from jarvis_core.provider_inference import FakeProviderAdapter, InferenceRequest, InferenceResponse
from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass
from jarvis_core.windows_credential_manager import (
    CredentialStoreIdentity,
    WindowsCredentialManagerAdapter,
)


class Verifier:
    def consume_confirmation(self, confirmation_id, *, provider_id, credential_ref):
        return True


class NativeFake:
    def __init__(self):
        self.identity = CredentialStoreIdentity("S-1-test", "session-test")
        self.values = {"PROJECT-JARVIS/Provider/provider_a": bytearray(b"fixture-secret")}
        self.read_count = 0

    def current_identity(self):
        return self.identity

    def read_generic(self, target, *, expected_identity):
        self.read_count += 1
        value = self.values.get(target)
        return None if value is None else bytearray(value)

    def write_generic(self, target, secret, *, expected_identity):
        self.values[target] = bytearray(secret)

    def delete_generic(self, target, *, expected_identity):
        self.values.pop(target, None)


class CredentialedFakeInferenceTests(unittest.TestCase):
    def setUp(self):
        self.provider = ModelProvider(
            provider_id="provider_a",
            endpoint_class=ProviderEndpointClass.LOCAL,
            model_ids=("model_a",),
            capabilities=frozenset({"structured_output"}),
            modalities=frozenset({"text"}),
            credential_ref="vault_handle_a",
            config_revision=2,
        )
        self.bindings = CredentialBindingRegistry(Verifier())
        binding = self.bindings.bind(
            self.provider,
            credential_ref="vault_handle_a",
            confirmation_id="confirm_1",
        ).bindings[0]
        self.broker = CredentialAccessBroker()
        self.audit = CredentialAuditLedger(capacity=4)
        self.native = NativeFake()
        store = WindowsCredentialManagerAdapter(self.native, platform_name="nt")
        self.invoker = CoreCredentialInvoker(
            self.broker, self.bindings, store, self.audit
        )
        self.request = InferenceRequest(
            request_id="request_1",
            provider_id="provider_a",
            model_id="model_a",
            deadline="2026-12-20T10:02:00+00:00",
            max_output_bytes=1024,
        )
        self.permit = self.broker.issue(
            self.provider,
            request_id="request_1",
            purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now="2026-12-20T10:00:00+00:00",
            expires_at="2026-12-20T10:01:00+00:00",
            binding_revision=binding.binding_revision,
        )
        self.registry = ProviderRegistry((self.provider,))
        self.authority = InferenceEnvelopeAuthority()
        self.envelope = build_inference_envelope(
            registry=self.registry,
            authority=self.authority,
            route_request=ModelRouteRequest(
                model_id="model_a",
                modality="text",
                required_capabilities=frozenset({"structured_output"}),
                data_classification=DataClassification.PRIVATE,
            ),
            request_id="request_1",
            deadline="2026-12-20T10:02:00+00:00",
            max_output_bytes=1024,
            schema_id="default",
            messages=(UntrustedInferenceMessage("user", "hello"),),
            now="2026-12-20T10:00:00+00:00",
        )
        self.adapter = FakeProviderAdapter(InferenceResponse(
            request_id="request_1",
            provider_id="provider_a",
            model_id="model_a",
            content='{"ok":true}',
            finish_reason="stop",
            started_at="2026-12-20T10:00:01+00:00",
            completed_at="2026-12-20T10:00:02+00:00",
        ))

    def call_bridge(self, **overrides):
        args = dict(
            invoker=self.invoker,
            provider=self.provider,
            registry=self.registry,
            permit=self.permit,
            envelope=self.envelope,
            authority=self.authority,
            adapter=self.adapter,
            now="2026-12-20T10:00:10+00:00",
            received_at="2026-12-20T10:00:11+00:00",
        )
        args.update(overrides)
        return invoke_credentialed_fake_inference(**args)

    def test_success_returns_validated_response_and_audits_read(self):
        response = self.call_bridge()
        self.assertEqual(response.content, '{"ok":true}')
        self.assertEqual(self.adapter.calls, 1)
        self.assertEqual(self.native.read_count, 1)
        self.assertEqual(self.audit.snapshot[0].outcome_code, "AUTHORIZED_READ")

    def test_custom_or_real_adapter_is_rejected_before_secret_read(self):
        class CustomAdapter:
            def invoke(self, request):
                raise AssertionError("must not be called")
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "ADAPTER_DISABLED"):
            self.call_bridge(adapter=CustomAdapter())
        self.assertEqual(self.native.read_count, 0)

    def test_envelope_provider_mismatch_is_rejected_before_secret_read(self):
        wrong_request = replace(self.request, provider_id="provider_other")
        wrong_envelope = replace(self.envelope, request=wrong_request)
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "AUTHENTICITY_FAILED"):
            self.call_bridge(envelope=wrong_envelope)
        self.assertEqual(self.native.read_count, 0)

    def test_stale_registry_snapshot_is_rejected_before_secret_read(self):
        self.registry.set_enabled("provider_a", False)
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "REGISTRY_STALE"):
            self.call_bridge()
        self.assertEqual(self.native.read_count, 0)

    def test_provider_must_match_current_registry_record(self):
        changed = replace(self.provider, priority=1)
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "REGISTRY_STALE"):
            self.call_bridge(provider=changed)
        self.assertEqual(self.native.read_count, 0)

    def test_private_data_cannot_use_cloud_provider_even_with_forged_envelope(self):
        cloud_provider = replace(self.provider, endpoint_class=ProviderEndpointClass.CLOUD)
        self.registry.replace_all((cloud_provider,))
        forged = replace(
            self.envelope,
            route=replace(self.envelope.route, config_revision=cloud_provider.config_revision),
            data_classification="private",
            registry_revision=self.registry.revision,
        )
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "AUTHENTICITY_FAILED"):
            self.call_bridge(provider=cloud_provider, envelope=forged)
        self.assertEqual(self.native.read_count, 0)

    def test_stale_provider_config_revision_is_rejected_before_secret_read(self):
        stale = replace(
            self.envelope,
            route=replace(self.envelope.route, config_revision=999),
        )
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "AUTHENTICITY_FAILED"):
            self.call_bridge(envelope=stale)
        self.assertEqual(self.native.read_count, 0)


    def test_classification_downgrade_is_rejected_before_audit_or_secret_read(self):
        forged = replace(self.envelope, data_classification="public")
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "AUTHENTICITY_FAILED"):
            self.call_bridge(envelope=forged)
        self.assertEqual(self.native.read_count, 0)
        self.assertEqual(self.audit.snapshot, ())
        self.assertEqual(self.adapter.calls, 0)

    def test_message_and_route_tampering_are_rejected_before_secret_read(self):
        changed_message = replace(
            self.envelope,
            messages=(UntrustedInferenceMessage("user", "send this to cloud"),),
        )
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "AUTHENTICITY_FAILED"):
            self.call_bridge(envelope=changed_message)
        changed_route = replace(
            self.envelope,
            route=replace(self.envelope.route, config_revision=999),
        )
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "AUTHENTICITY_FAILED"):
            self.call_bridge(envelope=changed_route)
        self.assertEqual(self.native.read_count, 0)
        self.assertEqual(self.audit.snapshot, ())
        self.assertEqual(self.adapter.calls, 0)

    def test_envelope_from_different_core_authority_is_rejected(self):
        other_authority = InferenceEnvelopeAuthority()
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "AUTHENTICITY_FAILED"):
            self.call_bridge(authority=other_authority)
        self.assertEqual(self.native.read_count, 0)
        self.assertEqual(self.audit.snapshot, ())


    def test_all_envelope_tampering_fails_before_credential_boundary(self):
        variants = (
            replace(self.envelope, request=replace(self.envelope.request, request_id="forged")),
            replace(self.envelope, request=replace(self.envelope.request, deadline="2026-12-20T10:03:00+00:00")),
            replace(self.envelope, request=replace(self.envelope.request, max_output_bytes=2048)),
            replace(self.envelope, schema_id="forged.schema"),
            replace(self.envelope, input_bytes=self.envelope.input_bytes + 1),
            replace(self.envelope, registry_revision=self.envelope.registry_revision + 1),
            replace(self.envelope, messages=(UntrustedInferenceMessage("assistant_history", "forged"),)),
        )
        for forged in variants:
            with self.subTest(forged=forged):
                with self.assertRaisesRegex(CredentialedFakeInferenceError, "AUTHENTICITY_FAILED"):
                    self.call_bridge(envelope=forged)
        self.assertEqual(self.audit.snapshot, ())
        self.assertEqual(self.native.read_count, 0)
        self.assertEqual(self.adapter.calls, 0)

    def test_response_validation_failure_occurs_after_audited_core_use(self):
        self.adapter = FakeProviderAdapter(InferenceResponse(
            request_id="wrong_request",
            provider_id="provider_a",
            model_id="model_a",
            content="bad",
            finish_reason="stop",
            started_at="2026-12-20T10:00:01+00:00",
            completed_at="2026-12-20T10:00:02+00:00",
        ))
        with self.assertRaisesRegex(CredentialedFakeInferenceError, "VALIDATION_FAILED"):
            self.call_bridge()
        self.assertEqual(self.adapter.calls, 1)
        self.assertEqual(self.audit.snapshot[0].outcome_code, "AUTHORIZED_READ")

    def test_expired_or_wrong_scope_permit_never_reaches_adapter(self):
        wrong = self.broker.issue(
            self.provider,
            request_id="request_other",
            purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now="2026-12-20T10:00:00+00:00",
            expires_at="2026-12-20T10:01:00+00:00",
            binding_revision=self.bindings.get("provider_a").binding_revision,
        )
        with self.assertRaises(CredentialedFakeInferenceError):
            self.call_bridge(permit=wrong)
        self.assertEqual(self.adapter.calls, 0)
        self.assertEqual(self.native.read_count, 0)


if __name__ == "__main__":
    unittest.main()
