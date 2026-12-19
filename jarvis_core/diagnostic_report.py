"""Versioned, bounded diagnostic report contract.

Reports are in-memory/stdout data only. This module creates no files or sinks.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from jarvis_core.lifecycle import CoreState, LifecycleSnapshot
from jarvis_core.operational_log import serialize_operational_event

_SCHEMA_VERSION = 1
_CORRELATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_CHECK_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_MAX_EVENTS = 64
_MAX_REPORT_BYTES = 16_384


class DiagnosticReportError(ValueError):
    """A diagnostic report violates its public versioned contract."""


def _timestamp(value: datetime | None = None) -> str:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() is None:
        raise DiagnosticReportError("report timestamp must include a timezone")
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_diagnostic_report(
    snapshot: LifecycleSnapshot,
    events: Sequence[Mapping[str, Any]],
    *,
    correlation_id: str,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a stable report from a lifecycle snapshot and validated event records."""
    if not isinstance(snapshot, LifecycleSnapshot):
        raise DiagnosticReportError("a lifecycle snapshot is required")
    if snapshot.state not in (CoreState.READY, CoreState.DEGRADED):
        raise DiagnosticReportError("only completed readiness states can be reported")
    if not isinstance(correlation_id, str) or not _CORRELATION_RE.fullmatch(correlation_id):
        raise DiagnosticReportError("correlation identifier is invalid")
    if not isinstance(events, Sequence) or isinstance(events, (str, bytes)) or len(events) > _MAX_EVENTS:
        raise DiagnosticReportError("event list exceeds the report contract")
    checks: dict[str, bool] = {}
    for name, passed in snapshot.checks.items():
        if not isinstance(name, str) or not _CHECK_RE.fullmatch(name) or type(passed) is not bool:
            raise DiagnosticReportError("readiness check map is invalid")
        checks[name] = passed
    validated_events: list[dict[str, Any]] = []
    for event in events:
        try:
            validated_events.append(json.loads(serialize_operational_event(event)))
        except Exception as exc:
            raise DiagnosticReportError("event list contains an invalid operational event") from exc
    report = {
        "schema_version": _SCHEMA_VERSION,
        "generated_at": _timestamp(generated_at),
        "correlation_id": correlation_id,
        "status": snapshot.state.value,
        "checks": dict(sorted(checks.items())),
        "reason_code": "READINESS_FAILED" if snapshot.state == CoreState.DEGRADED else None,
        "events": validated_events,
        "read_only": True,
        "services_started": False,
    }
    serialize_diagnostic_report(report)
    return report


def serialize_diagnostic_report(report: Mapping[str, Any]) -> str:
    """Revalidate and serialize a report, enforcing exact fields and size bounds."""
    expected = {
        "schema_version", "generated_at", "correlation_id", "status",
        "checks", "reason_code", "events", "read_only", "services_started",
    }
    if not isinstance(report, Mapping) or set(report) != expected:
        raise DiagnosticReportError("report fields do not match schema version 1")
    if report["schema_version"] != _SCHEMA_VERSION or type(report["schema_version"]) is not int:
        raise DiagnosticReportError("unsupported diagnostic report schema version")
    if not isinstance(report["status"], str) or report["status"] not in {"ready", "degraded"}:
        raise DiagnosticReportError("diagnostic report status is invalid")
    if report["reason_code"] is not None and report["reason_code"] != "READINESS_FAILED":
        raise DiagnosticReportError("diagnostic report reason code is invalid")
    if type(report["read_only"]) is not bool or report["read_only"] is not True:
        raise DiagnosticReportError("diagnostic reports must be read-only")
    if type(report["services_started"]) is not bool or report["services_started"] is not False:
        raise DiagnosticReportError("diagnostic reports cannot claim service activation")
    if not isinstance(report["checks"], Mapping) or any(
        not isinstance(name, str) or not _CHECK_RE.fullmatch(name) or type(value) is not bool
        for name, value in report["checks"].items()
    ):
        raise DiagnosticReportError("diagnostic report checks are invalid")
    all_passed = all(report["checks"].values())
    if report["status"] == "ready" and (
        not all_passed or report["reason_code"] is not None
    ):
        raise DiagnosticReportError("ready report contains failed checks or a failure reason")
    if report["status"] == "degraded" and (
        all_passed or report["reason_code"] != "READINESS_FAILED"
    ):
        raise DiagnosticReportError("degraded report must identify at least one failed check")
    if not isinstance(report["events"], list) or len(report["events"]) > _MAX_EVENTS:
        raise DiagnosticReportError("diagnostic report events are invalid")
    if not isinstance(report["correlation_id"], str) or not _CORRELATION_RE.fullmatch(report["correlation_id"]):
        raise DiagnosticReportError("diagnostic report correlation identifier is invalid")
    if not isinstance(report["generated_at"], str) or len(report["generated_at"]) > 40:
        raise DiagnosticReportError("diagnostic report timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(report["generated_at"].replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError
    except (AttributeError, TypeError, ValueError) as exc:
        raise DiagnosticReportError("diagnostic report timestamp is invalid") from exc
    for event in report["events"]:
        try:
            normalized_event = json.loads(serialize_operational_event(event))
            if normalized_event["correlation_id"] != report["correlation_id"]:
                raise DiagnosticReportError("event correlation identifier differs from report")
        except DiagnosticReportError:
            raise
        except Exception as exc:
            raise DiagnosticReportError("diagnostic report contains an invalid event") from exc
    encoded = json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > _MAX_REPORT_BYTES:
        raise DiagnosticReportError("diagnostic report exceeds 16 KiB")
    return encoded
