"""Durable, non-secret provider configuration snapshots.

Credential values and credential references are deliberately not persisted here.
Writes replace the complete snapshot using an expected-revision compare-and-swap.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, replace

from .provider_routing import ModelProvider, ProviderEndpointClass


class ProviderConfigStoreError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class PersistedProviderSnapshot:
    revision: int
    providers: tuple[ModelProvider, ...]


def _encode(provider: ModelProvider) -> str:
    # Never serialize credential_ref, even though it is only an opaque handle.
    payload = {
        "provider_id": provider.provider_id,
        "endpoint_class": provider.endpoint_class.value,
        "model_ids": list(provider.model_ids),
        "capabilities": sorted(provider.capabilities),
        "modalities": sorted(provider.modalities),
        "enabled": provider.enabled,
        "priority": provider.priority,
        "config_revision": provider.config_revision,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _decode(raw: str) -> ModelProvider:
    try:
        value = json.loads(raw)
        if not isinstance(value, dict) or set(value) != {
            "provider_id", "endpoint_class", "model_ids", "capabilities",
            "modalities", "enabled", "priority", "config_revision",
        }:
            raise ValueError
        if not isinstance(value["model_ids"], list) or not isinstance(value["capabilities"], list) or not isinstance(value["modalities"], list):
            raise ValueError
        return ModelProvider(
            provider_id=value["provider_id"],
            endpoint_class=ProviderEndpointClass(value["endpoint_class"]),
            model_ids=tuple(value["model_ids"]),
            capabilities=frozenset(value["capabilities"]),
            modalities=frozenset(value["modalities"]),
            enabled=value["enabled"],
            priority=value["priority"],
            config_revision=value["config_revision"],
            credential_ref=None,
        )
    except (TypeError, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise ProviderConfigStoreError("PROVIDER_CONFIG_CORRUPT") from exc


class SQLiteProviderConfigStore:
    """Core-owned SQLite snapshot store; caller owns the connection lifecycle."""

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn
        self._conn.row_factory = sqlite3.Row

    def load(self) -> PersistedProviderSnapshot:
        try:
            row = self._conn.execute(
                "SELECT revision FROM provider_config_state WHERE singleton_id=1"
            ).fetchone()
            if row is None:
                raise ProviderConfigStoreError("PROVIDER_CONFIG_STATE_MISSING")
            records = self._conn.execute(
                "SELECT provider_id, config_json, config_revision FROM model_provider_configs ORDER BY provider_id"
            ).fetchall()
            providers = tuple(_decode(item["config_json"]) for item in records)
            if any(p.provider_id != item["provider_id"] for p, item in zip(providers, records)):
                raise ProviderConfigStoreError("PROVIDER_CONFIG_ID_MISMATCH")
            if any(p.config_revision != item["config_revision"] for p, item in zip(providers, records)):
                raise ProviderConfigStoreError("PROVIDER_CONFIG_REVISION_MISMATCH")
            return PersistedProviderSnapshot(row["revision"], providers)
        except sqlite3.DatabaseError as exc:
            raise ProviderConfigStoreError("PROVIDER_CONFIG_STORAGE_ERROR") from exc

    def replace_snapshot(
        self, providers: tuple[ModelProvider, ...], *, expected_revision: int
    ) -> PersistedProviderSnapshot:
        if type(expected_revision) is not int or expected_revision < 0:
            raise ProviderConfigStoreError("PROVIDER_CONFIG_REVISION_INVALID")
        if not isinstance(providers, tuple) or any(not isinstance(p, ModelProvider) for p in providers):
            raise ProviderConfigStoreError("PROVIDER_CONFIG_INVALID")
        ids = [p.provider_id for p in providers]
        if len(ids) != len(set(ids)):
            raise ProviderConfigStoreError("PROVIDER_CONFIG_DUPLICATE_ID")
        ordered = tuple(sorted(providers, key=lambda p: p.provider_id))
        encoded = [(p.provider_id, _encode(p), p.config_revision) for p in ordered]
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT revision FROM provider_config_state WHERE singleton_id=1"
            ).fetchone()
            if row is None:
                raise ProviderConfigStoreError("PROVIDER_CONFIG_STATE_MISSING")
            if row["revision"] != expected_revision:
                raise ProviderConfigStoreError("PROVIDER_CONFIG_REVISION_CONFLICT")
            self._conn.execute("DELETE FROM model_provider_configs")
            self._conn.executemany(
                "INSERT INTO model_provider_configs(provider_id,config_json,config_revision) VALUES(?,?,?)",
                encoded,
            )
            new_revision = expected_revision + 1
            self._conn.execute(
                "UPDATE provider_config_state SET revision=? WHERE singleton_id=1",
                (new_revision,),
            )
            self._conn.commit()
            # Return the persisted representation, not caller-only credential handles.
            persisted = tuple(replace(provider, credential_ref=None) for provider in ordered)
            return PersistedProviderSnapshot(new_revision, persisted)
        except ProviderConfigStoreError:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise
        except sqlite3.DatabaseError as exc:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise ProviderConfigStoreError("PROVIDER_CONFIG_STORAGE_ERROR") from exc
