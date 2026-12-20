"""Core-owned in-memory registry for immutable model provider metadata.

The registry performs no I/O, secret loading, health probing, or inference.
All returned values are immutable snapshots; routing remains a separate policy.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
from threading import RLock
from typing import Iterator

from .provider_routing import ModelProvider


@dataclass(frozen=True, slots=True)
class ProviderRegistrySnapshot:
    revision: int
    providers: tuple[ModelProvider, ...]


class ProviderRegistry:
    """Thread-safe registry with monotonic revisions and copy-on-write updates."""

    def __init__(self, providers: tuple[ModelProvider, ...] = ()) -> None:
        self._lock = RLock()
        self._providers: dict[str, ModelProvider] = {}
        self._revision = 0
        for provider in providers:
            self.register(provider)

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    def replace_all(self, providers: tuple[ModelProvider, ...]) -> ProviderRegistrySnapshot:
        """Atomically replace the complete metadata snapshot after strict validation."""
        if not isinstance(providers, tuple) or any(not isinstance(p, ModelProvider) for p in providers):
            raise TypeError("providers must be a tuple of ModelProvider")
        ids = [p.provider_id for p in providers]
        if len(ids) != len(set(ids)):
            raise ValueError("PROVIDER_DUPLICATE_ID")
        ordered = {p.provider_id: p for p in sorted(providers, key=lambda p: p.provider_id)}
        with self._lock:
            if self._providers != ordered:
                self._providers = ordered
                self._revision += 1
            return self._snapshot_locked()

    def register(self, provider: ModelProvider) -> ProviderRegistrySnapshot:
        if not isinstance(provider, ModelProvider):
            raise TypeError("provider must be a ModelProvider")
        with self._lock:
            if provider.provider_id in self._providers:
                raise ValueError("PROVIDER_ALREADY_REGISTERED")
            self._providers[provider.provider_id] = provider
            self._revision += 1
            return self._snapshot_locked()

    def replace(self, provider: ModelProvider) -> ProviderRegistrySnapshot:
        if not isinstance(provider, ModelProvider):
            raise TypeError("provider must be a ModelProvider")
        with self._lock:
            current = self._providers.get(provider.provider_id)
            if current is None:
                raise KeyError("PROVIDER_NOT_FOUND")
            updated = replace(provider, config_revision=current.config_revision + 1)
            self._providers[provider.provider_id] = updated
            self._revision += 1
            return self._snapshot_locked()

    def remove(self, provider_id: str) -> ProviderRegistrySnapshot:
        with self._lock:
            if provider_id not in self._providers:
                raise KeyError("PROVIDER_NOT_FOUND")
            del self._providers[provider_id]
            self._revision += 1
            return self._snapshot_locked()

    def set_enabled(self, provider_id: str, enabled: bool) -> ProviderRegistrySnapshot:
        if type(enabled) is not bool:
            raise ValueError("enabled must be boolean")
        with self._lock:
            current = self._providers.get(provider_id)
            if current is None:
                raise KeyError("PROVIDER_NOT_FOUND")
            if current.enabled != enabled:
                self._providers[provider_id] = replace(
                    current,
                    enabled=enabled,
                    config_revision=current.config_revision + 1,
                )
                self._revision += 1
            return self._snapshot_locked()

    def get(self, provider_id: str) -> ModelProvider:
        with self._lock:
            try:
                return self._providers[provider_id]
            except KeyError as exc:
                raise KeyError("PROVIDER_NOT_FOUND") from exc

    def list(self) -> tuple[ModelProvider, ...]:
        with self._lock:
            return tuple(self._providers[key] for key in sorted(self._providers))

    @contextmanager
    def guard(self) -> Iterator[ProviderRegistrySnapshot]:
        """Pin one registry revision while a Core-owned operation completes.

        Updates block until the guarded operation exits. Callers must keep the
        scope bounded and must not invoke external or untrusted callbacks.
        """
        with self._lock:
            yield self._snapshot_locked()

    def snapshot(self) -> ProviderRegistrySnapshot:
        with self._lock:
            return self._snapshot_locked()

    def _snapshot_locked(self) -> ProviderRegistrySnapshot:
        return ProviderRegistrySnapshot(
            revision=self._revision,
            providers=tuple(self._providers[key] for key in sorted(self._providers)),
        )
