# Inference Audit V0.1

## Purpose

Record a bounded, Core-owned audit event for each inference attempt made
through `CoreRuntimeComposition.run_inference`. The audit ledger is metadata
only; it is not a transcript store and is not durable across process restarts.

## Recorded fields

Each immutable event contains a monotonic sequence number, validated request /
provider / model / schema identifiers when available, provider registry
revision, data classification, the Core audit timestamp, bounded input and
validated-output byte counts when available, and a stable outcome code.

Failed routing or validation attempts may have no selected provider and no
byte counts. Provider exception text and arbitrary exception messages are
never recorded.

## Excluded data

The ledger does not accept or store prompt messages, raw model output,
structured response values, credentials or credential references, capability
tokens, approval data, tool proposals, or exception text. The audit event is
not passed to a provider adapter.

## Capacity and failure behavior

The in-memory ledger is append-only and has a hard configurable capacity
(default 4096, maximum 65536). Core checks capacity before invoking an adapter.
When full, new inference attempts are refused before provider invocation;
older audit evidence is never silently evicted. Snapshots are immutable
tuples of frozen events. The ledger has no clear/delete operation and no
persistence or external sink in this version.

## Boundaries

This version adds no database migration, network access, provider SDK,
credential resolution, retries, fallback, tool execution, worker process, or
IPC. It records metadata at the runtime boundary only. Audit events are not a
durable compliance log and will be lost when the runtime process exits.
