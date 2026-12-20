# Provider Registry V0.1

## Purpose
Provide a Core-owned, in-memory source of truth for immutable provider metadata. Routing remains a separate deterministic policy and inference remains behind the narrow adapter contract.

## Contract
- Registration accepts only validated `ModelProvider` values and rejects duplicate IDs.
- Replacement preserves the provider ID and assigns the next provider `config_revision`; caller-supplied revisions are not trusted.
- Enable/disable changes are versioned. Repeating the current state is idempotent and does not advance revisions.
- Removal and unknown-ID lookups fail explicitly.
- Registry-wide revisions advance only when state changes.
- Lists and snapshots are stable, sorted by provider ID, immutable tuples.
- Updates are protected by a process-local reentrant lock.

## Security and limitations
- No persistence, credential resolution, network access, health checks, provider invocation, fallback execution, or model-driven tool calls.
- Credential references remain opaque identifiers; this registry never resolves them.
- Registry snapshots contain metadata only and confer no capability or execution authority.
- The registry is process-local; durable configuration and administrative approval are separate future work.
