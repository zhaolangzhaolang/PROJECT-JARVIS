"""Static, Core-owned module dependency registry.

The registry validates trusted built-in module metadata and produces a
deterministic startup plan. It never imports modules, invokes factories,
loads plugins, or activates services. Untrusted configuration cannot add
registry entries or change dependency edges.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import re
from typing import Iterable


class ModuleRegistryError(ValueError):
    """A built-in module catalog or requested plan violates its contract."""


class ModulePhase(IntEnum):
    CONFIGURATION = 0
    SECURITY = 1
    STORAGE = 2
    ORCHESTRATION = 3
    ADAPTER = 4
    INTERFACE = 5


@dataclass(frozen=True)
class CoreModuleSpec:
    name: str
    phase: ModulePhase
    dependencies: tuple[str, ...] = ()
    required: bool = True


@dataclass(frozen=True)
class ModuleStartupPlan:
    ordered_modules: tuple[CoreModuleSpec, ...]
    requested_modules: tuple[str, ...]


_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_MAX_MODULES = 64


class CoreModuleRegistry:
    """Immutable registry of explicitly supplied, trusted Core module specs."""

    def __init__(self, specs: Iterable[CoreModuleSpec]) -> None:
        try:
            catalog = tuple(specs)
        except TypeError as exc:
            raise ModuleRegistryError("MODULE_CATALOG_INVALID") from exc
        if not catalog or len(catalog) > _MAX_MODULES:
            raise ModuleRegistryError("MODULE_CATALOG_SIZE_INVALID")
        by_name: dict[str, CoreModuleSpec] = {}
        for spec in catalog:
            if not isinstance(spec, CoreModuleSpec):
                raise ModuleRegistryError("MODULE_SPEC_TYPE_INVALID")
            if not isinstance(spec.name, str) or _NAME.fullmatch(spec.name) is None:
                raise ModuleRegistryError("MODULE_NAME_INVALID")
            if spec.name in by_name:
                raise ModuleRegistryError("MODULE_NAME_DUPLICATE")
            if type(spec.phase) is not ModulePhase or type(spec.required) is not bool:
                raise ModuleRegistryError("MODULE_SPEC_METADATA_INVALID")
            if not isinstance(spec.dependencies, tuple):
                raise ModuleRegistryError("MODULE_DEPENDENCIES_INVALID")
            if any(not isinstance(dep, str) or _NAME.fullmatch(dep) is None
                   for dep in spec.dependencies):
                raise ModuleRegistryError("MODULE_DEPENDENCIES_INVALID")
            if len(set(spec.dependencies)) != len(spec.dependencies):
                raise ModuleRegistryError("MODULE_DEPENDENCY_DUPLICATE")
            if spec.name in spec.dependencies:
                raise ModuleRegistryError("MODULE_SELF_DEPENDENCY")
            by_name[spec.name] = spec

        for spec in catalog:
            for dependency in spec.dependencies:
                target = by_name.get(dependency)
                if target is None:
                    raise ModuleRegistryError("MODULE_DEPENDENCY_MISSING")
                if target.phase > spec.phase:
                    raise ModuleRegistryError("MODULE_PHASE_ORDER_INVALID")

        self._specs = by_name
        self._ordered_names = self._topological_order(by_name)

    @staticmethod
    def _topological_order(
        specs: dict[str, CoreModuleSpec],
    ) -> tuple[str, ...]:
        pending = {name: set(spec.dependencies) for name, spec in specs.items()}
        ordered: list[str] = []
        while pending:
            ready = sorted(
                (name for name, deps in pending.items() if not deps),
                key=lambda name: (int(specs[name].phase), name),
            )
            if not ready:
                raise ModuleRegistryError("MODULE_DEPENDENCY_CYCLE")
            for name in ready:
                ordered.append(name)
                del pending[name]
            for deps in pending.values():
                deps.difference_update(ready)
        return tuple(ordered)

    @property
    def names(self) -> tuple[str, ...]:
        """Return the deterministic immutable catalog names."""
        return self._ordered_names

    def get(self, name: str) -> CoreModuleSpec:
        if not isinstance(name, str) or name not in self._specs:
            raise ModuleRegistryError("MODULE_NOT_REGISTERED")
        return self._specs[name]

    def plan(self, requested_modules: Iterable[str] | None = None) -> ModuleStartupPlan:
        """Resolve a closed dependency plan without importing or starting anything.

        Required modules are always included. Every selected module's direct
        and transitive dependencies are included automatically.
        """
        if requested_modules is None:
            requested = {
                name for name, spec in self._specs.items() if spec.required
            }
        else:
            try:
                requested_items = tuple(requested_modules)
            except TypeError as exc:
                raise ModuleRegistryError("MODULE_PLAN_INVALID") from exc
            if any(not isinstance(name, str) for name in requested_items):
                raise ModuleRegistryError("MODULE_PLAN_INVALID")
            if len(set(requested_items)) != len(requested_items):
                raise ModuleRegistryError("MODULE_PLAN_DUPLICATE")
            requested = set(requested_items)
            unknown = requested - self._specs.keys()
            if unknown:
                raise ModuleRegistryError("MODULE_NOT_REGISTERED")
            requested.update(
                name for name, spec in self._specs.items() if spec.required
            )

        included = set(requested)
        frontier = list(requested)
        while frontier:
            current = frontier.pop()
            for dependency in self._specs[current].dependencies:
                if dependency not in included:
                    included.add(dependency)
                    frontier.append(dependency)

        ordered = tuple(
            self._specs[name] for name in self._ordered_names if name in included
        )
        return ModuleStartupPlan(
            ordered_modules=ordered,
            requested_modules=tuple(sorted(requested)),
        )


def default_core_module_registry() -> CoreModuleRegistry:
    """Return the fixed built-in catalog; optional adapters remain unactivated."""
    return CoreModuleRegistry((
        CoreModuleSpec("configuration", ModulePhase.CONFIGURATION),
        CoreModuleSpec("policy", ModulePhase.SECURITY, ("configuration",)),
        CoreModuleSpec("owner_identity", ModulePhase.SECURITY, ("configuration",)),
        CoreModuleSpec("database", ModulePhase.STORAGE, ("configuration",)),
        CoreModuleSpec("audit", ModulePhase.STORAGE, ("database",)),
        CoreModuleSpec("lifecycle", ModulePhase.ORCHESTRATION, ("policy", "database", "audit")),
        CoreModuleSpec("task_engine", ModulePhase.ORCHESTRATION, ("lifecycle", "policy", "audit")),
        CoreModuleSpec("model_router", ModulePhase.ADAPTER, ("policy", "audit"), required=False),
        CoreModuleSpec("skill_runtime", ModulePhase.ADAPTER, ("policy", "audit"), required=False),
        CoreModuleSpec("desktop_shell", ModulePhase.INTERFACE, ("lifecycle",), required=False),
        CoreModuleSpec("voice_interface", ModulePhase.INTERFACE, ("lifecycle", "policy"), required=False),
    ))
