import unittest

from jarvis_core.provider_routing import (
    DataClassification, ModelProvider, ModelRouteRequest,
    ProviderEndpointClass, select_provider,
)


def provider(provider_id, endpoint, *, priority=100, enabled=True,
             capabilities=frozenset({"structured_output"}), modalities=frozenset({"text"})):
    return ModelProvider(provider_id, endpoint, ("model-main",), capabilities,
                         modalities, enabled=enabled, priority=priority)


def request(classification=DataClassification.PUBLIC, preferred=()):
    return ModelRouteRequest("model-main", "text", frozenset({"structured_output"}),
                             classification, preferred)


class ProviderRoutingTests(unittest.TestCase):
    def test_preferred_provider_precedes_priority(self):
        providers = [provider("cloud-a", ProviderEndpointClass.CLOUD, priority=1),
                     provider("local-b", ProviderEndpointClass.LOCAL, priority=50)]
        result = select_provider(providers, request(preferred=("local-b",)))
        self.assertEqual(result.provider_id, "local-b")
        self.assertEqual(result.reason_code, "PREFERRED_PROVIDER_SELECTED")

    def test_priority_then_id_is_deterministic(self):
        providers = [provider("local-z", ProviderEndpointClass.LOCAL, priority=5),
                     provider("local-a", ProviderEndpointClass.LOCAL, priority=5)]
        self.assertEqual(select_provider(providers, request()).provider_id, "local-a")

    def test_private_and_local_only_egress_restrictions(self):
        for classification, endpoint in (
            (DataClassification.PRIVATE, ProviderEndpointClass.CLOUD),
            (DataClassification.LOCAL_ONLY, ProviderEndpointClass.CLOUD),
            (DataClassification.LOCAL_ONLY, ProviderEndpointClass.TEST),
        ):
            with self.subTest(classification=classification, endpoint=endpoint):
                with self.assertRaisesRegex(LookupError, "NO_ELIGIBLE_PROVIDER"):
                    select_provider([provider("candidate", endpoint)], request(classification))

    def test_disabled_and_capability_mismatch_are_rejected(self):
        for candidate in (provider("off", ProviderEndpointClass.LOCAL, enabled=False),
                          provider("weak", ProviderEndpointClass.LOCAL, capabilities=frozenset())):
            with self.assertRaises(LookupError):
                select_provider([candidate], request())

    def test_duplicate_provider_ids_are_rejected(self):
        candidate = provider("same", ProviderEndpointClass.LOCAL)
        with self.assertRaisesRegex(ValueError, "duplicate provider_id"):
            select_provider([candidate, candidate], request())

    def test_unknown_capability_and_secret_like_credential_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "capability"):
            provider("bad", ProviderEndpointClass.LOCAL, capabilities=frozenset({"shell"}))
        with self.assertRaisesRegex(ValueError, "credential_ref"):
            ModelProvider("cloud", ProviderEndpointClass.CLOUD, ("model-main",),
                          frozenset(), frozenset({"text"}), credential_ref="sk-secret-value")

    def test_metadata_is_immutable(self):
        candidate = provider("local", ProviderEndpointClass.LOCAL)
        with self.assertRaises((AttributeError, TypeError)):
            candidate.enabled = False


if __name__ == "__main__":
    unittest.main()
