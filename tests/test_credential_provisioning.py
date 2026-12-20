"""Tests for confirmed, non-secret credential reference provisioning."""
import unittest

from jarvis_core.credential_provisioning import (
    CredentialBindingRegistry, CredentialProvisioningError,
)
from jarvis_core.provider_routing import ModelProvider, ProviderEndpointClass


class Verifier:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.calls = []
        self.used = set()

    def consume_confirmation(self, confirmation_id, *, provider_id, credential_ref):
        self.calls.append((confirmation_id, provider_id, credential_ref))
        if confirmation_id in self.used:
            return False
        if self.allowed:
            self.used.add(confirmation_id)
        return self.allowed


def provider(**changes):
    values = dict(
        provider_id="provider_a",
        endpoint_class=ProviderEndpointClass.LOCAL,
        model_ids=("model_a",),
        capabilities=frozenset({"structured_output"}),
        modalities=frozenset({"text"}),
    )
    values.update(changes)
    return ModelProvider(**values)


class CredentialProvisioningTests(unittest.TestCase):
    def test_binding_requires_external_confirmation_and_stores_reference_only(self):
        verifier = Verifier()
        registry = CredentialBindingRegistry(verifier)
        result = registry.bind(
            provider(), credential_ref="vault_handle_a", confirmation_id="confirm_1"
        )
        self.assertEqual(result.revision, 1)
        self.assertEqual(result.bindings[0].credential_ref, "vault_handle_a")
        self.assertEqual(verifier.calls, [("confirm_1", "provider_a", "vault_handle_a")])
        self.assertNotIn("secret", repr(result))

    def test_denied_or_unavailable_confirmation_fails_closed(self):
        registry = CredentialBindingRegistry(Verifier(False))
        with self.assertRaisesRegex(CredentialProvisioningError, "CONFIRMATION_REQUIRED"):
            registry.bind(
                provider(), credential_ref="vault_handle_a", confirmation_id="confirm_1"
            )

        class Broken:
            def consume_confirmation(self, *args, **kwargs):
                raise RuntimeError("sensitive detail")

        broken = CredentialBindingRegistry(Broken())
        with self.assertRaisesRegex(CredentialProvisioningError, "CONFIRMATION_UNAVAILABLE"):
            broken.bind(
                provider(), credential_ref="vault_handle_a", confirmation_id="confirm_1"
            )

    def test_confirmation_is_single_use(self):
        verifier = Verifier()
        registry = CredentialBindingRegistry(verifier)
        registry.bind(
            provider(), credential_ref="vault_handle_a", confirmation_id="confirm_1"
        )
        with self.assertRaisesRegex(CredentialProvisioningError, "CONFIRMATION_REQUIRED"):
            registry.bind(
                provider(), credential_ref="vault_handle_b", confirmation_id="confirm_1"
            )

    def test_secret_like_values_and_disabled_providers_rejected(self):
        registry = CredentialBindingRegistry(Verifier())
        with self.assertRaisesRegex(CredentialProvisioningError, "REFERENCE_INVALID"):
            registry.bind(
                provider(), credential_ref="sk-live-secret", confirmation_id="confirm_1"
            )
        with self.assertRaisesRegex(CredentialProvisioningError, "NOT_ELIGIBLE"):
            registry.bind(
                provider(enabled=False), credential_ref="vault_handle_a",
                confirmation_id="confirm_1",
            )

    def test_rebind_requires_new_confirmation_and_revoke_is_auditable_by_revision(self):
        registry = CredentialBindingRegistry(Verifier())
        first = registry.bind(
            provider(), credential_ref="vault_handle_a", confirmation_id="confirm_1"
        )
        second = registry.bind(
            provider(), credential_ref="vault_handle_b", confirmation_id="confirm_2"
        )
        self.assertEqual(second.revision, first.revision + 1)
        revoked = registry.revoke("provider_a")
        self.assertEqual(revoked.revision, second.revision + 1)
        self.assertEqual(revoked.bindings, ())
        with self.assertRaisesRegex(CredentialProvisioningError, "NOT_FOUND"):
            registry.revoke("provider_a")

    def test_binding_capacity_is_bounded(self):
        registry = CredentialBindingRegistry(Verifier(), max_bindings=1)
        registry.bind(
            provider(), credential_ref="vault_handle_a", confirmation_id="confirm_1"
        )
        other = provider(provider_id="provider_b")
        with self.assertRaisesRegex(CredentialProvisioningError, "CAPACITY_EXHAUSTED"):
            registry.bind(
                other, credential_ref="vault_handle_b", confirmation_id="confirm_2"
            )


if __name__ == "__main__":
    unittest.main()
