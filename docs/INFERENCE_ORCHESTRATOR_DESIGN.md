# Core Inference Orchestrator V0.1

The synchronous Core orchestrator composes the already-tested provider registry,
egress-aware router, bounded inference request builder, injected adapter
interface, and strict structured-response validator.

## Flow

1. Build an immutable inference envelope using a single registry snapshot.
2. Resolve only the adapter matching the Core-selected provider ID.
3. Invoke that adapter exactly once with the bounded `InferenceRequest`.
4. Validate response correlation, deadline, output byte budget, JSON structure,
   schema, and authority-shaped fields.
5. Return the immutable envelope and validated structured data.

## Safety and scope

- Provider adapters receive no registry, database, credentials, approvals,
  capabilities, or tool handles.
- Adapter exceptions are replaced with a stable error code so exception text
  cannot leak credentials or prompt material.
- No retry, fallback, streaming, persistence, background task, or real provider
  integration is implemented.
- A failed selected provider does not silently route private/local-only data
  elsewhere.
- Model output remains untrusted data. This orchestrator does not interpret
  proposals, issue permissions, or execute tools.
- The adapter mapping is a Core-owned dependency-injection boundary; only the
  selected adapter is invoked.

This is a synchronous composition layer, not a live model connection.
