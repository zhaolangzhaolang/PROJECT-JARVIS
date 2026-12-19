"""Deterministic in-memory resource budget reservations for Core modules.

This is admission control, not an operating-system memory/CPU monitor. It
tracks only reservations explicitly requested by trusted Core code.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import threading


_MODULE_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class ResourceGovernorError(RuntimeError):
    """Stable resource budget contract error."""


@dataclass(frozen=True)
class ResourceLease:
    lease_id: int
    module_name: str
    memory_mb: int


@dataclass(frozen=True)
class ResourceGovernorSnapshot:
    max_workers: int
    max_memory_mb: int
    active_workers: int
    reserved_memory_mb: int
    leases: tuple[ResourceLease, ...]


class ResourceGovernor:
    """Bound concurrent Core work and declared memory reservations."""

    def __init__(self, *, max_workers: int, max_memory_mb: int) -> None:
        if type(max_workers) is not int or not 0 <= max_workers <= 4:
            raise ResourceGovernorError("RESOURCE_WORKER_LIMIT_INVALID")
        if type(max_memory_mb) is not int or not 256 <= max_memory_mb <= 4096:
            raise ResourceGovernorError("RESOURCE_MEMORY_LIMIT_INVALID")
        self._max_workers = max_workers
        self._max_memory_mb = max_memory_mb
        self._leases: dict[int, ResourceLease] = {}
        self._next_id = 1
        self._lock = threading.RLock()

    @property
    def snapshot(self) -> ResourceGovernorSnapshot:
        with self._lock:
            leases = tuple(self._leases.values())
            return ResourceGovernorSnapshot(
                max_workers=self._max_workers,
                max_memory_mb=self._max_memory_mb,
                active_workers=len(leases),
                reserved_memory_mb=sum(item.memory_mb for item in leases),
                leases=leases,
            )

    def reserve(self, module_name: str, *, memory_mb: int) -> ResourceLease:
        if not isinstance(module_name, str) or _MODULE_NAME.fullmatch(module_name) is None:
            raise ResourceGovernorError("RESOURCE_MODULE_NAME_INVALID")
        if type(memory_mb) is not int or memory_mb < 0:
            raise ResourceGovernorError("RESOURCE_MEMORY_REQUEST_INVALID")
        with self._lock:
            current_memory = sum(item.memory_mb for item in self._leases.values())
            if len(self._leases) >= self._max_workers:
                raise ResourceGovernorError("RESOURCE_WORKER_BUDGET_EXHAUSTED")
            if current_memory + memory_mb > self._max_memory_mb:
                raise ResourceGovernorError("RESOURCE_MEMORY_BUDGET_EXHAUSTED")
            lease = ResourceLease(self._next_id, module_name, memory_mb)
            self._next_id += 1
            self._leases[lease.lease_id] = lease
            return lease

    def release(self, lease: ResourceLease) -> ResourceGovernorSnapshot:
        if not isinstance(lease, ResourceLease):
            raise ResourceGovernorError("RESOURCE_LEASE_INVALID")
        with self._lock:
            current = self._leases.get(lease.lease_id)
            if current is not lease:
                raise ResourceGovernorError("RESOURCE_LEASE_NOT_OWNED")
            del self._leases[lease.lease_id]
            return self.snapshot
