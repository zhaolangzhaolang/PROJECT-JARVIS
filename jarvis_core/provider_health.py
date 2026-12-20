"""Core-owned provider health observations; no active probes or routing side effects."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import re
from threading import RLock


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_OUTCOME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


class ProviderHealthStatus(StrEnum):
    UNKNOWN = "unknown"
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


def _timestamp(value: str) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("INVALID_HEALTH_TIMESTAMP")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("INVALID_HEALTH_TIMESTAMP") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("HEALTH_TIMESTAMP_MUST_BE_TIMEZONE_AWARE")
    return parsed


@dataclass(frozen=True, slots=True)
class ProviderHealthRecord:
    provider_id: str
    status: ProviderHealthStatus
    observed_at: str
    valid_until: str
    consecutive_failures: int = 0
    last_outcome_code: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, str) or not _ID.fullmatch(self.provider_id):
            raise ValueError("INVALID_PROVIDER_ID")
        if not isinstance(self.status, ProviderHealthStatus):
            raise ValueError("INVALID_PROVIDER_HEALTH_STATUS")
        observed = _timestamp(self.observed_at)
        expires = _timestamp(self.valid_until)
        if expires <= observed:
            raise ValueError("HEALTH_EXPIRY_MUST_FOLLOW_OBSERVATION")
        if type(self.consecutive_failures) is not int or not 0 <= self.consecutive_failures <= 1_000_000:
            raise ValueError("INVALID_CONSECUTIVE_FAILURE_COUNT")
        if self.last_outcome_code is not None and (
            not isinstance(self.last_outcome_code, str)
            or not _OUTCOME.fullmatch(self.last_outcome_code)
        ):
            raise ValueError("INVALID_HEALTH_OUTCOME_CODE")

    def is_fresh(self, *, at: str) -> bool:
        return _timestamp(at) < _timestamp(self.valid_until)


@dataclass(frozen=True, slots=True)
class ProviderHealthSnapshot:
    revision: int
    records: tuple[ProviderHealthRecord, ...]


class ProviderHealthRegistry:
    """Thread-safe latest-observation store with stale-write protection."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._records: dict[str, ProviderHealthRecord] = {}
        self._revision = 0

    def record(self, observation: ProviderHealthRecord) -> ProviderHealthSnapshot:
        if not isinstance(observation, ProviderHealthRecord):
            raise TypeError("observation must be ProviderHealthRecord")
        with self._lock:
            current = self._records.get(observation.provider_id)
            if current is not None and (
                _timestamp(observation.observed_at) <= _timestamp(current.observed_at)
            ):
                raise ValueError("STALE_PROVIDER_HEALTH_OBSERVATION")
            self._records[observation.provider_id] = observation
            self._revision += 1
            return self._snapshot_locked()

    def get(self, provider_id: str) -> ProviderHealthRecord:
        with self._lock:
            try:
                return self._records[provider_id]
            except KeyError as exc:
                raise KeyError("PROVIDER_HEALTH_NOT_FOUND") from exc

    def snapshot(self) -> ProviderHealthSnapshot:
        with self._lock:
            return self._snapshot_locked()

    def _snapshot_locked(self) -> ProviderHealthSnapshot:
        return ProviderHealthSnapshot(
            revision=self._revision,
            records=tuple(self._records[key] for key in sorted(self._records)),
        )
