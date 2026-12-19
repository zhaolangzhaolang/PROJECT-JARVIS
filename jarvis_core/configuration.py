"""Validated, inert configuration values for the JARVIS Core prototype.

Configuration selects explicit local paths and resource budgets. It cannot
register code, import modules, enable plugins, or grant permissions.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from jarvis_core.module_registry import default_core_module_registry


class CoreConfigurationError(ValueError):
    """A Core configuration value violates the supported schema."""


@dataclass(frozen=True)
class CoreConfiguration:
    schema_version: int
    database_path: str
    policy_path: str
    optional_modules: tuple[str, ...] = ()
    log_level: str = "INFO"
    max_background_workers: int = 1
    max_memory_mb: int = 2048

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise CoreConfigurationError("CORE_CONFIG_VERSION_UNSUPPORTED")
        if any(not isinstance(path, str) or not path.strip()
               for path in (self.database_path, self.policy_path)):
            raise CoreConfigurationError("CORE_CONFIG_EXPLICIT_PATH_REQUIRED")
        if not isinstance(self.optional_modules, tuple) or any(
            not isinstance(name, str) for name in self.optional_modules
        ):
            raise CoreConfigurationError("CORE_CONFIG_OPTIONAL_MODULES_INVALID")
        if len(set(self.optional_modules)) != len(self.optional_modules):
            raise CoreConfigurationError("CORE_CONFIG_OPTIONAL_MODULES_DUPLICATE")
        registry = default_core_module_registry()
        for name in self.optional_modules:
            try:
                spec = registry.get(name)
            except ValueError as exc:
                raise CoreConfigurationError("CORE_CONFIG_MODULE_NOT_ALLOWED") from exc
            if spec.required:
                raise CoreConfigurationError("CORE_CONFIG_MODULE_NOT_OPTIONAL")
        if not isinstance(self.log_level, str) or self.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise CoreConfigurationError("CORE_CONFIG_LOG_LEVEL_INVALID")
        if type(self.max_background_workers) is not int or not 0 <= self.max_background_workers <= 4:
            raise CoreConfigurationError("CORE_CONFIG_WORKER_LIMIT_INVALID")
        if type(self.max_memory_mb) is not int or not 256 <= self.max_memory_mb <= 4096:
            raise CoreConfigurationError("CORE_CONFIG_MEMORY_LIMIT_INVALID")

    @classmethod
    def from_mapping(cls, values: Mapping[str, Any]) -> "CoreConfiguration":
        if not isinstance(values, Mapping):
            raise CoreConfigurationError("CORE_CONFIG_OBJECT_REQUIRED")
        allowed = {
            "schema_version", "database_path", "policy_path",
            "optional_modules", "log_level", "max_background_workers",
            "max_memory_mb",
        }
        if set(values) - allowed:
            raise CoreConfigurationError("CORE_CONFIG_UNKNOWN_FIELD")
        version = values.get("schema_version", 1)
        if type(version) is not int or version != 1:
            raise CoreConfigurationError("CORE_CONFIG_VERSION_UNSUPPORTED")

        paths: dict[str, str] = {}
        for key in ("database_path", "policy_path"):
            value = values.get(key)
            if not isinstance(value, str) or not value.strip():
                raise CoreConfigurationError("CORE_CONFIG_EXPLICIT_PATH_REQUIRED")
            paths[key] = value

        modules = values.get("optional_modules", ())
        if not isinstance(modules, (list, tuple)) or any(
            not isinstance(name, str) for name in modules
        ):
            raise CoreConfigurationError("CORE_CONFIG_OPTIONAL_MODULES_INVALID")
        if len(set(modules)) != len(modules):
            raise CoreConfigurationError("CORE_CONFIG_OPTIONAL_MODULES_DUPLICATE")
        registry = default_core_module_registry()
        for name in modules:
            try:
                spec = registry.get(name)
            except ValueError as exc:
                raise CoreConfigurationError("CORE_CONFIG_MODULE_NOT_ALLOWED") from exc
            if spec.required:
                raise CoreConfigurationError("CORE_CONFIG_MODULE_NOT_OPTIONAL")

        level = values.get("log_level", "INFO")
        if not isinstance(level, str) or level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise CoreConfigurationError("CORE_CONFIG_LOG_LEVEL_INVALID")

        workers = values.get("max_background_workers", 1)
        if type(workers) is not int or not 0 <= workers <= 4:
            raise CoreConfigurationError("CORE_CONFIG_WORKER_LIMIT_INVALID")

        memory = values.get("max_memory_mb", 2048)
        if type(memory) is not int or not 256 <= memory <= 4096:
            raise CoreConfigurationError("CORE_CONFIG_MEMORY_LIMIT_INVALID")

        return cls(
            schema_version=version,
            database_path=paths["database_path"],
            policy_path=paths["policy_path"],
            optional_modules=tuple(modules),
            log_level=level,
            max_background_workers=workers,
            max_memory_mb=memory,
        )
