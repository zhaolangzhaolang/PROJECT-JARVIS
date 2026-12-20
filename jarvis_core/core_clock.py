"""Core-owned paired UTC/monotonic clock primitive; not a trusted time oracle."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import time
from threading import RLock
from typing import Callable


class CoreClockHealth(StrEnum):
    HEALTHY = "healthy"
    ROLLBACK_SUSPECTED = "rollback_suspected"
    UNAVAILABLE = "unavailable"


class CoreClockError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class CoreClockReading:
    utc_now: str
    monotonic_ns: int
    health: CoreClockHealth


def _utc_ns(value: datetime) -> int:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise CoreClockError("CLOCK_WALL_TIME_INVALID")
    normalized = value.astimezone(timezone.utc)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = normalized - epoch
    return ((delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds) * 1_000


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class CoreClock:
    """Pair UTC wall time with monotonic time and latch detected discontinuities.

    Optional source callables exist for deterministic tests and controlled Core
    composition only. They are not an untrusted runtime/user configuration API.
    This class detects local clock discontinuities; it cannot authenticate time
    against an administrator, kernel, hypervisor, or compromised host.
    """

    def __init__(
        self,
        *,
        adjustment_tolerance_ns: int = 5_000_000_000,
        _wall_source: Callable[[], datetime] | None = None,
        _monotonic_source: Callable[[], int] | None = None,
    ) -> None:
        if type(adjustment_tolerance_ns) is not int or not 0 <= adjustment_tolerance_ns <= 60_000_000_000:
            raise ValueError("CLOCK_TOLERANCE_INVALID")
        if _wall_source is not None and not callable(_wall_source):
            raise TypeError("CLOCK_WALL_SOURCE_INVALID")
        if _monotonic_source is not None and not callable(_monotonic_source):
            raise TypeError("CLOCK_MONOTONIC_SOURCE_INVALID")
        self._wall_source = _wall_source or (lambda: datetime.now(timezone.utc))
        self._monotonic_source = _monotonic_source or time.monotonic_ns
        self._tolerance_ns = adjustment_tolerance_ns
        self._lock = RLock()
        self._health = CoreClockHealth.HEALTHY
        self._last_wall_ns: int | None = None
        self._last_monotonic_ns: int | None = None

    @property
    def health(self) -> CoreClockHealth:
        with self._lock:
            return self._health

    def read(self) -> CoreClockReading:
        with self._lock:
            if self._health is CoreClockHealth.UNAVAILABLE:
                raise CoreClockError("CLOCK_UNAVAILABLE")
            try:
                wall = self._wall_source()
                wall_ns = _utc_ns(wall)
                monotonic_ns = self._monotonic_source()
                if type(monotonic_ns) is not int or monotonic_ns < 0:
                    raise CoreClockError("CLOCK_MONOTONIC_INVALID")
            except Exception as exc:
                self._health = CoreClockHealth.UNAVAILABLE
                if isinstance(exc, CoreClockError):
                    raise
                raise CoreClockError("CLOCK_UNAVAILABLE") from exc

            if self._last_wall_ns is not None and self._last_monotonic_ns is not None:
                monotonic_delta = monotonic_ns - self._last_monotonic_ns
                wall_delta = wall_ns - self._last_wall_ns
                if monotonic_delta <= 0 or abs(wall_delta - monotonic_delta) > self._tolerance_ns:
                    self._health = CoreClockHealth.ROLLBACK_SUSPECTED

            self._last_wall_ns = wall_ns
            self._last_monotonic_ns = monotonic_ns
            return CoreClockReading(
                utc_now=_format_utc(wall),
                monotonic_ns=monotonic_ns,
                health=self._health,
            )

    def require_healthy(self) -> None:
        with self._lock:
            if self._health is not CoreClockHealth.HEALTHY:
                raise CoreClockError("CLOCK_NOT_HEALTHY")
