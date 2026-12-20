# Provider Configuration Persistence V0.1

## Scope
Migration 012 and `SQLiteProviderConfigStore` persist an atomic, versioned snapshot of provider metadata. The store is Core-owned and accepts only immutable `ModelProvider` records.

## Persisted fields
Provider ID, endpoint class, model IDs, capabilities, modalities, enabled flag, priority and per-provider config revision. The global snapshot revision advances once per successful replacement. Writes require an expected revision (compare-and-swap), replace all rows in one `BEGIN IMMEDIATE` transaction, and roll back on conflict or storage failure.

## Deliberately excluded
No API keys, tokens, OAuth credentials, credential references, prompts, inference output, health observations or endpoint URLs are stored. A loaded provider always has `credential_ref=None`; future secret resolution must be a separately threat-modelled Core-owned service.

## Trust and failure behavior
Rows are parsed with strict field-set validation and reconstructed through `ModelProvider` validation. Unknown fields, invalid enum values, malformed JSON, ID mismatch or revision mismatch fail closed. No network, provider invocation, credential resolution, routing side effect, automatic fallback or tool execution occurs.

## Integration boundary
Runtime integration V0.1 is implemented: explicit pre-start store binding, readiness-time hydration, fail-closed startup, STOPPED-only compare-and-swap replacement and bounded metadata-only in-memory audit. Callers still apply migrations and own the SQLite connection.


## Core Runtime provider configuration integration V0.1

- `CoreRuntimeComposition.configure_provider_config_store(store)` installs an explicit SQLite-backed provider configuration readiness check before the first start.
- Startup loads the complete persisted snapshot and atomically hydrates the Core-owned in-memory registry before READY. Missing/corrupt storage fails closed and leaves Core DEGRADED.
- `replace_persisted_provider_configuration(providers, expected_revision=...)` is STOPPED-only, uses the store's compare-and-swap revision, then publishes the validated complete registry snapshot.
- When durable storage is configured, the legacy in-memory-only registration API is disabled so changes cannot silently bypass persistence.
- Added a bounded in-memory metadata-only configuration audit (sequence, action, revision, provider IDs); no prompt, credential reference, token, or secret is recorded.
- Registry gains atomic `replace_all` with duplicate/type validation and idempotent unchanged snapshots.
- The SQLite connection and migration lifecycle remain caller-owned; Runtime does not silently open files or apply migrations. Persisted credential references are deliberately absent and rehydrate as `None`.
- New runtime integration tests cover startup hydration, credential omission, corruption fail-closed, STOPPED-only updates, stale revision conflict, and legacy API bypass prevention. Full Actions verification is pending.
- Limits: audit is process-local/in-memory, not a durable compliance ledger; no credential resolver, real provider adapter, network, automatic fallback, or tool execution is enabled.
