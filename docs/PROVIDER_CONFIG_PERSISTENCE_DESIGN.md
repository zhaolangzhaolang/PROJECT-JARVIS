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
This is a storage primitive only. It is not yet wired into runtime startup or provider registry mutation; callers must apply an explicit migration and own the SQLite connection. Runtime hydration and audited STOPPED-only mutation are separate follow-up work.
