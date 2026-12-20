"""Tests for the Core-only credential resolver and bounded secret lease."""
import unittest

from jarvis_core.credential_audit import CredentialAuditError, CredentialAuditLedger, CredentialAuditOperation
from jarvis_core.credential_boundary import CredentialAccessBroker, CredentialPurpose
from jarvis_core.credential_provisioning import CredentialBindingRegistry
from jarvis_core.credential_resolver import CoreCredentialResolver, CredentialResolverError
from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass
from jarvis_core.windows_credential_manager import (
    CredentialStoreIdentity, WindowsCredentialManagerAdapter,
)


class Verifier:
    def consume_confirmation(self, confirmation_id, *, provider_id, credential_ref):
        return True


class FakeStore:
    def __init__(self):
        self.identity = CredentialStoreIdentity("S-1-test", "session-1")
        self.values = {"PROJECT-JARVIS/Provider/provider_a": bytearray(b"test-secret")}
        self.read_count = 0

    def current_identity(self):
        return self.identity

    def write_generic(self, target, secret, *, expected_identity):
        self.values[target] = bytearray(secret)

    def read_generic(self, target, *, expected_identity):
        self.read_count += 1
        value = self.values.get(target)
        return None if value is None else bytearray(value)

    def delete_generic(self, target, *, expected_identity):
        self.values.pop(target, None)


def provider(**changes):
    values = dict(
        provider_id="provider_a",
        endpoint_class=ProviderEndpointClass.LOCAL,
        model_ids=("model_a",),
        capabilities=frozenset({"structured_output"}),
        modalities=frozenset({"text"}),
        credential_ref="vault_handle_a",
        config_revision=4,
    )
    values.update(changes)
    return ModelProvider(**values)


class CoreCredentialResolverTests(unittest.TestCase):
    def setUp(self):
        self.provider = provider()
        self.bindings = CredentialBindingRegistry(Verifier())
        self.binding = self.bindings.bind(
            self.provider, credential_ref="vault_handle_a", confirmation_id="confirm_1"
        ).bindings[0]
        self.broker = CredentialAccessBroker()
        self.store = WindowsCredentialManagerAdapter(FakeStore(), platform_name="nt")
        self.resolver = CoreCredentialResolver(self.broker, self.bindings, self.store)

    def permit(self, provider_value=None, binding_revision=None, request_id="request_1"):
        item = provider_value or self.provider
        return self.broker.issue(
            item, request_id=request_id, purpose=CredentialPurpose.PROVIDER_INFERENCE,
            now="2026-12-20T10:00:00+00:00",
            expires_at="2026-12-20T10:01:00+00:00",
            binding_revision=self.binding.binding_revision if binding_revision is None else binding_revision,
        )

    def test_resolves_with_matching_one_shot_permit_and_wipes_on_close(self):
        permit = self.permit()
        with self.resolver.resolve(
            self.provider, permit, request_id="request_1",
            now="2026-12-20T10:00:10+00:00",
        ) as lease:
            self.assertEqual(bytes(lease.core_bytes()), b"test-secret")
        self.assertTrue(lease.closed)
        self.assertEqual(lease._value, bytearray(len(b"test-secret")))
        with self.assertRaisesRegex(CredentialResolverError, "LEASE_CLOSED"):
            lease.core_bytes()

    def test_rejects_wrong_binding_revision_before_consuming_permit(self):
        permit = self.permit(binding_revision=self.binding.binding_revision + 1)
        with self.assertRaisesRegex(CredentialResolverError, "BINDING_SCOPE_MISMATCH"):
            self.resolver.resolve(
                self.provider, permit, request_id="request_1",
                now="2026-12-20T10:00:10+00:00",
            )
        self.assertEqual(self.broker.outstanding_count, 1)

    def test_revoked_binding_blocks_resolution(self):
        permit = self.permit()
        self.bindings.revoke("provider_a")
        with self.assertRaisesRegex(CredentialResolverError, "BINDING_UNAVAILABLE"):
            self.resolver.resolve(
                self.provider, permit, request_id="request_1",
                now="2026-12-20T10:00:10+00:00",
            )

    def test_provider_config_revision_mismatch_blocks_resolution(self):
        permit = self.permit()
        changed = provider(config_revision=5)
        with self.assertRaisesRegex(CredentialResolverError, "BINDING_SCOPE_MISMATCH"):
            self.resolver.resolve(
                changed, permit, request_id="request_1",
                now="2026-12-20T10:00:10+00:00",
            )

    def test_request_mismatch_blocks_resolution(self):
        permit = self.permit()
        with self.assertRaisesRegex(CredentialResolverError, "BINDING_SCOPE_MISMATCH"):
            self.resolver.resolve(
                self.provider, permit, request_id="request_2",
                now="2026-12-20T10:00:10+00:00",
            )

    def test_audit_reservation_is_committed_for_successful_read(self):
        ledger = CredentialAuditLedger(capacity=1)
        fake = FakeStore()
        store = WindowsCredentialManagerAdapter(fake, platform_name="nt")
        resolver = CoreCredentialResolver(self.broker, self.bindings, store, ledger)
        permit = self.permit()
        with resolver.resolve(
            self.provider, permit, request_id="request_1",
            now="2026-12-20T10:00:10+00:00",
        ) as lease:
            self.assertEqual(bytes(lease.core_bytes()), b"test-secret")
        self.assertEqual(fake.read_count, 1)
        self.assertEqual(len(ledger.snapshot), 1)
        self.assertEqual(ledger.snapshot[0].outcome_code, "AUTHORIZED_READ")
        self.assertEqual(ledger.outstanding_reservations, 0)

    def test_audit_capacity_exhaustion_blocks_native_secret_read(self):
        ledger = CredentialAuditLedger(capacity=1)
        ledger.append(
            request_id="prior_request", provider_id="provider_a",
            provider_config_revision=4, binding_revision=self.binding.binding_revision,
            operation=CredentialAuditOperation.READ,
            event_timestamp="2026-12-20T09:00:00+00:00",
            outcome_code="AUTHORIZED_READ",
        )
        fake = FakeStore()
        store = WindowsCredentialManagerAdapter(fake, platform_name="nt")
        resolver = CoreCredentialResolver(self.broker, self.bindings, store, ledger)
        permit = self.permit()
        with self.assertRaisesRegex(CredentialAuditError, "CAPACITY_EXHAUSTED"):
            resolver.resolve(
                self.provider, permit, request_id="request_1",
                now="2026-12-20T10:00:10+00:00",
            )
        self.assertEqual(fake.read_count, 0)
        self.assertEqual(self.broker.outstanding_count, 1)

    def test_binding_mismatch_is_audited_without_native_read(self):
        ledger = CredentialAuditLedger(capacity=2)
        fake = FakeStore()
        store = WindowsCredentialManagerAdapter(fake, platform_name="nt")
        resolver = CoreCredentialResolver(self.broker, self.bindings, store, ledger)
        permit = self.permit(binding_revision=self.binding.binding_revision + 1)
        with self.assertRaisesRegex(CredentialResolverError, "BINDING_SCOPE_MISMATCH"):
            resolver.resolve(
                self.provider, permit, request_id="request_1",
                now="2026-12-20T10:00:10+00:00",
            )
        self.assertEqual(fake.read_count, 0)
        self.assertEqual(ledger.snapshot[0].outcome_code, "SCOPE_MISMATCH")

    def test_native_store_missing_secret_is_sanitized(self):
        fake = FakeStore()
        fake.values.clear()
        store = WindowsCredentialManagerAdapter(fake, platform_name="nt")
        resolver = CoreCredentialResolver(self.broker, self.bindings, store)
        permit = self.permit()
        with self.assertRaisesRegex(CredentialResolverError, "CREDENTIAL_NOT_FOUND"):
            resolver.resolve(
                self.provider, permit, request_id="request_1",
                now="2026-12-20T10:00:10+00:00",
            )


if __name__ == "__main__":
    unittest.main()
