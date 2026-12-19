# Fake Dry-run Worker V0.1

## Boundary

`FakeDryRunWorker` is an in-process protocol test double. It accepts only the
Core-created immutable `DispatchEnvelope`. It has no SQLite repository, raw
Capability, filesystem, network, subprocess, shell, model, or Skill Runtime
dependency.

## Protocol

1. Validate the exact DispatchEnvelope and request schema.
2. Bind the request invocation ID to the envelope invocation ID.
3. Recompute the canonical input digest and request digest.
4. Reject an expired or timezone-naive deadline.
5. Emit a transport ACK and a separately typed dry-run result.
6. Reject duplicate invocation IDs within the worker instance.

The result status is always `dry_run_not_executed`. The worker does not interpret
input, invoke a skill, or claim that an action succeeded. Its output is a fixed
non-execution marker. ACK means only that the envelope passed validation.

## Limitations

- The in-memory duplicate set is not durable and is not a production deduplication
  mechanism.
- This version does not launch a process, enforce OS resource limits, implement
  transport timeouts, or commit results to SQLite.
- A process crash after Dispatcher claim remains an unknown outcome. Never replay
  the same claimed invocation automatically.
- Result verification and durable ACK/result transitions remain Core-owned work.
- No real Worker or skill activation is enabled by this module.
