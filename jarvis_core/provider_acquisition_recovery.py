"""Read-only projection of unresolved durable provider acquisitions."""
from __future__ import annotations

from dataclasses import dataclass

from jarvis_core.provider_acquisition_store import SQLiteProviderAcquisitionStore


class ProviderAcquisitionRecoveryProjectionError(RuntimeError):
    """Stable diagnostic projection error."""


@dataclass(frozen=True, slots=True)
class ProviderAcquisitionRecoveryItem:
    request_id: str
    provider_id: str
    endpoint_id: str
    endpoint_revision: int
    evidence_id: str
    evidence_revision: int
    method: str
    created_at: str
    status: str = "reserved"

    def __post_init__(self) -> None:
        for value in (
            self.request_id, self.provider_id, self.endpoint_id,
            self.evidence_id, self.created_at,
        ):
            if not isinstance(value, str) or not value or value.strip() != value:
                raise ProviderAcquisitionRecoveryProjectionError("RECOVERY_ITEM_INVALID")
        if type(self.endpoint_revision) is not int or self.endpoint_revision < 1:
            raise ProviderAcquisitionRecoveryProjectionError("RECOVERY_ITEM_INVALID")
        if type(self.evidence_revision) is not int or self.evidence_revision < 1:
            raise ProviderAcquisitionRecoveryProjectionError("RECOVERY_ITEM_INVALID")
        if self.method not in {"GET", "HEAD"} or self.status != "reserved":
            raise ProviderAcquisitionRecoveryProjectionError("RECOVERY_ITEM_INVALID")


@dataclass(frozen=True, slots=True)
class ProviderAcquisitionRecoverySnapshot:
    items: tuple[ProviderAcquisitionRecoveryItem, ...]
    truncated: bool

    def __post_init__(self) -> None:
        if not isinstance(self.items, tuple) or any(
            type(item) is not ProviderAcquisitionRecoveryItem for item in self.items
        ):
            raise ProviderAcquisitionRecoveryProjectionError("RECOVERY_SNAPSHOT_INVALID")
        if type(self.truncated) is not bool:
            raise ProviderAcquisitionRecoveryProjectionError("RECOVERY_SNAPSHOT_INVALID")

    @property
    def unresolved_count(self) -> int:
        return len(self.items)

    @property
    def has_unresolved(self) -> bool:
        return bool(self.items)


def build_provider_acquisition_recovery_snapshot(
    store: SQLiteProviderAcquisitionStore,
    *,
    limit: int = 256,
) -> ProviderAcquisitionRecoverySnapshot:
    """Read at most limit+1 rows to produce a bounded projection and truncation flag."""
    if type(store) is not SQLiteProviderAcquisitionStore:
        raise ProviderAcquisitionRecoveryProjectionError("ACQUISITION_STORE_REQUIRED")
    if type(limit) is not int or not 1 <= limit <= 4095:
        raise ProviderAcquisitionRecoveryProjectionError("RECOVERY_LIMIT_INVALID")
    try:
        rows = store.list_unresolved(limit=limit + 1)
        truncated = len(rows) > limit
        selected = rows[:limit]
        items = tuple(
            ProviderAcquisitionRecoveryItem(
                request_id=row["request_id"],
                provider_id=row["provider_id"],
                endpoint_id=row["endpoint_id"],
                endpoint_revision=row["endpoint_revision"],
                evidence_id=row["evidence_id"],
                evidence_revision=row["evidence_revision"],
                method=row["method"],
                created_at=row["created_at"],
                status=row["status"],
            )
            for row in selected
        )
        return ProviderAcquisitionRecoverySnapshot(items=items, truncated=truncated)
    except Exception as exc:
        if isinstance(exc, ProviderAcquisitionRecoveryProjectionError):
            raise
        raise ProviderAcquisitionRecoveryProjectionError("RECOVERY_PROJECTION_UNAVAILABLE") from None
