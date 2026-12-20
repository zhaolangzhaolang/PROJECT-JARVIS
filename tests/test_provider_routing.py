import pytest

from jarvis_core.provider_routing import (
    DataClassification,
    ModelProvider,
    ModelRouteRequest,
    ProviderEndpointClass,
    select_provider,
)


def provider(provider_id, endpoint, *, priority=100, enabled=True,
             capabilities=frozenset({"structured_output"}), modalities=frozenset({"text"})):
    return ModelProvider(
        provider_id=provider_id,
        endpoint_class=endpoint,
        model_ids=("model-main",),
        capabilities=capabilities,
        modalities=modalities,
        enabled=enabled,
        priority=priority,
    )


def request(classification=DataClassification.PUBLIC, preferred=()):
    return ModelRouteRequest(
        model_id="model-main",
        modality="text",
        required_capabilities=frozenset({"structured_output"}),
        data_classification=classification,
        preferred_provider_ids=preferred,
    )


def test_selects_preferred_eligible_provider_before_priority():
    providers = [
        provider("cloud-a", ProviderEndpointClass.CLOUD, priority=1),
        provider("local-b", ProviderEndpointClass.LOCAL, priority=50),
    ]
    result = select_provider(providers, request(preferred=("local-b",)))
    assert result.provider_id == "local-b"
    assert result.reason_code == "PREFERRED_PROVIDER_SELECTED"


def test_priority_and_provider_id_make_selection_deterministic():
    providers = [
        provider("local-z", ProviderEndpointClass.LOCAL, priority=5),
        provider("local-a", ProviderEndpointClass.LOCAL, priority=5),
        provider("local-b", ProviderEndpointClass.LOCAL, priority=8),
    ]
    assert select_provider(providers, request()).provider_id == "local-a"


@pytest.mark.parametrize("classification, endpoint", [
    (DataClassification.PRIVATE, ProviderEndpointClass.CLOUD),
    (DataClassification.LOCAL_ONLY, ProviderEndpointClass.CLOUD),
    (DataClassification.LOCAL_ONLY, ProviderEndpointClass.TEST),
])
def test_rejects_provider_that_violates_egress_classification(classification, endpoint):
    with pytest.raises(LookupError, match="NO_ELIGIBLE_PROVIDER"):
        select_provider([provider("candidate", endpoint)], request(classification))


def test_disabled_provider_is_never_selected():
    with pytest.raises(LookupError, match="NO_ELIGIBLE_PROVIDER"):
        select_provider([provider("disabled", ProviderEndpointClass.LOCAL, enabled=False)], request())


def test_capability_and_modality_must_match():
    candidate = provider("candidate", ProviderEndpointClass.LOCAL, capabilities=frozenset())
    with pytest.raises(LookupError, match="NO_ELIGIBLE_PROVIDER"):
        select_provider([candidate], request())


def test_duplicate_provider_ids_are_rejected():
    candidate = provider("same", ProviderEndpointClass.LOCAL)
    with pytest.raises(ValueError, match="duplicate provider_id"):
        select_provider([candidate, candidate], request())


def test_unknown_capability_and_secret_value_are_rejected():
    with pytest.raises(ValueError, match="unknown or invalid provider capability"):
        provider("bad", ProviderEndpointClass.LOCAL, capabilities=frozenset({"shell"}))
    with pytest.raises(ValueError, match="credential_ref"):
        ModelProvider(
            provider_id="cloud",
            endpoint_class=ProviderEndpointClass.CLOUD,
            model_ids=("model-main",),
            capabilities=frozenset(),
            modalities=frozenset({"text"}),
            credential_ref="sk-secret-value",
        )


def test_provider_metadata_is_immutable():
    candidate = provider("local", ProviderEndpointClass.LOCAL)
    with pytest.raises((AttributeError, TypeError)):
        candidate.enabled = False
