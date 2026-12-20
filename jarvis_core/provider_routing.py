"""Core-owned, deterministic model-provider selection primitives.

This module performs no I/O and never invokes a provider. Provider output and
tool proposals remain untrusted; authorization belongs to other Core layers.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import re
from typing import Iterable


_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
KNOWN_CAPABILITIES = frozenset({
    "structured_output",
    "streaming",
    "tool_call_proposal",
    "vision",
    "audio_input",
    "audio_output",
})
KNOWN_MODALITIES = frozenset({"text", "image", "audio"})
_EGRESS_BY_CLASS = {
    "public": frozenset({"cloud", "local", "test"}),
    "internal": frozenset({"cloud", "local", "test"}),
    "private": frozenset({"local", "test"}),
    "local_only": frozenset({"local"}),
}


class ProviderEndpointClass(StrEnum):
    CLOUD = "cloud"
    LOCAL = "local"
    TEST = "test"


class DataClassification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    PRIVATE = "private"
    LOCAL_ONLY = "local_only"


@dataclass(frozen=True, slots=True)
class ModelProvider:
    provider_id: str
    endpoint_class: ProviderEndpointClass
    model_ids: tuple[str, ...]
    capabilities: frozenset[str]
    modalities: frozenset[str]
    enabled: bool = True
    priority: int = 100
    config_revision: int = 1
    credential_ref: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, str) or not _ID_RE.fullmatch(self.provider_id):
            raise ValueError("invalid provider_id")
        if not isinstance(self.endpoint_class, ProviderEndpointClass):
            raise ValueError("invalid endpoint_class")
        if not isinstance(self.model_ids, tuple) or not self.model_ids or any(
            not isinstance(item, str) or not _ID_RE.fullmatch(item)
            for item in self.model_ids
        ):
            raise ValueError("model_ids must contain valid identifiers")
        if len(set(self.model_ids)) != len(self.model_ids):
            raise ValueError("duplicate model_id")
        if not isinstance(self.capabilities, frozenset) or not self.capabilities <= KNOWN_CAPABILITIES:
            raise ValueError("unknown or invalid provider capability")
        if not isinstance(self.modalities, frozenset) or not self.modalities <= KNOWN_MODALITIES:
            raise ValueError("unknown or invalid provider modality")
        if not self.modalities:
            raise ValueError("at least one modality is required")
        if type(self.enabled) is not bool:
            raise ValueError("enabled must be boolean")
        if type(self.priority) is not int or self.priority < 0:
            raise ValueError("priority must be a non-negative integer")
        if type(self.config_revision) is not int or self.config_revision < 1:
            raise ValueError("config_revision must be a positive integer")
        if self.credential_ref is not None and (
            not isinstance(self.credential_ref, str)
            or not _ID_RE.fullmatch(self.credential_ref)
            or self.credential_ref.startswith(("sk-", "ghp_", "github_pat_", "AKIA"))
        ):
            raise ValueError("credential_ref must be an opaque reference identifier")


@dataclass(frozen=True, slots=True)
class ModelRouteRequest:
    model_id: str
    modality: str
    required_capabilities: frozenset[str]
    data_classification: DataClassification
    preferred_provider_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.model_id, str) or not _ID_RE.fullmatch(self.model_id):
            raise ValueError("invalid model_id")
        if self.modality not in KNOWN_MODALITIES:
            raise ValueError("unknown modality")
        if not isinstance(self.required_capabilities, frozenset) or not self.required_capabilities <= KNOWN_CAPABILITIES:
            raise ValueError("unknown or invalid required capability")
        if not isinstance(self.data_classification, DataClassification):
            raise ValueError("invalid data_classification")
        if any(not isinstance(item, str) or not _ID_RE.fullmatch(item)
               for item in self.preferred_provider_ids):
            raise ValueError("invalid preferred provider identifier")
        if len(set(self.preferred_provider_ids)) != len(self.preferred_provider_ids):
            raise ValueError("duplicate preferred provider identifier")


@dataclass(frozen=True, slots=True)
class RouteDecision:
    provider_id: str
    model_id: str
    reason_code: str
    config_revision: int


def select_provider(
    providers: Iterable[ModelProvider],
    request: ModelRouteRequest,
) -> RouteDecision:
    """Select one eligible provider deterministically; never performs fallback I/O."""
    provider_list = tuple(providers)
    if any(not isinstance(item, ModelProvider) for item in provider_list):
        raise ValueError("providers must contain ModelProvider records")
    ids = [item.provider_id for item in provider_list]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate provider_id")

    allowed_egress = _EGRESS_BY_CLASS[request.data_classification.value]
    preference = {provider_id: index for index, provider_id in enumerate(request.preferred_provider_ids)}
    eligible = [
        provider for provider in provider_list
        if provider.enabled
        and provider.endpoint_class.value in allowed_egress
        and request.model_id in provider.model_ids
        and request.modality in provider.modalities
        and request.required_capabilities <= provider.capabilities
    ]
    if not eligible:
        raise LookupError("NO_ELIGIBLE_PROVIDER")

    eligible.sort(key=lambda item: (
        preference.get(item.provider_id, len(preference)),
        item.priority,
        item.provider_id,
    ))
    selected = eligible[0]
    return RouteDecision(
        provider_id=selected.provider_id,
        model_id=request.model_id,
        reason_code="PREFERRED_PROVIDER_SELECTED" if selected.provider_id in preference
        else "HIGHEST_PRIORITY_ELIGIBLE_PROVIDER",
        config_revision=selected.config_revision,
    )
