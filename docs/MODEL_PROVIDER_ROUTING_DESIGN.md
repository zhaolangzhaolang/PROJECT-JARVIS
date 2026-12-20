# Model Provider Routing — Design V0.1

## Status
Design contract only. No provider adapter, network request, credential loading, model execution, or automatic fallback is enabled by this document.

## Goal
Give JARVIS Core one stable, replaceable interface for cloud and local model providers. A provider supplies inference capability; it never owns Core state, permissions, approvals, task scheduling, tool execution, or audit policy.

## Trust boundary
- Core owns provider registration, selection policy, request construction, timeout budget, retry policy, and audit metadata.
- A model response is untrusted data. It may contain a proposal or structured plan, never an authorization decision.
- Tool calls proposed by a model must return to Core for schema validation, policy evaluation, approval, capability issuance, and dispatch-time revalidation.
- Provider adapters receive only the minimum prompt/context required for the request. They never receive SQLite handles, capability bearer tokens, owner signing keys, or unrestricted tool handles.
- Provider output, tool output, retrieved documents, and remote error text are data, not privileged instructions.

## V0.1 contracts

### Provider identity
Each registered provider has:
- stable `provider_id` and adapter implementation identifier;
- explicit endpoint class (`cloud`, `local`, or `test`);
- declared model identifiers and supported modalities;
- declared capabilities (for example structured output, streaming, tool-call proposal, vision);
- credential reference identifier only (never a secret value);
- enabled/disabled state controlled by Core;
- configuration revision and optional health state.

Provider metadata is descriptive, not proof of trust. Unknown fields and unknown capability names are rejected rather than silently accepted.

### Inference request
A Core-created request contains:
- request ID and conversation/task correlation IDs;
- selected provider/model IDs;
- bounded messages and explicit untrusted-context markers;
- requested output format/schema identifier;
- sampling parameters constrained by Core;
- absolute deadline and maximum output budget;
- data classification and permitted egress class.

The adapter cannot widen the request's data classification or egress permission.

### Inference response
The adapter returns:
- matching request/provider/model IDs;
- response content or a typed provider error;
- finish reason and usage metadata when available;
- provider request ID when available;
- start/end timestamps.

Core verifies correlation IDs, response bounds, deadline, declared format and schema. Provider-reported usage/cost is informational until independently reconciled. A malformed, late, oversized, or mismatched response is rejected.

### Routing policy
Routing is deterministic and Core-owned:
1. Filter to enabled providers whose declared modality/capabilities and egress class satisfy the request.
2. Apply explicit user/Core preference and policy ordering.
3. Check provider health/circuit state and remaining deadline.
4. Select one provider and record the decision reason.
5. On failure, fallback is permitted only when the request policy explicitly lists eligible alternatives and the data classification permits sending the same context there.

No silent cloud fallback for local-only/private data. No fallback after an ambiguous provider outcome when doing so could duplicate a consequential operation; inference itself is non-executing, but duplicate cost/privacy exposure still matters. Retries are bounded and idempotency-aware.

### Timeouts, cancellation and health
- Every request has a Core deadline; adapter timeouts cannot extend it.
- Cancellation is cooperative and does not imply the remote provider stopped processing.
- A timeout/connection loss is recorded as an unknown provider outcome, not a successful empty response.
- Circuit-breaker state is advisory routing input, never a permission grant.
- Health checks must be explicit, bounded, and must not transmit user conversation data.

### Credentials and privacy
- Secrets are resolved by a Core-owned credential interface at invocation time; provider registry stores references only.
- Secrets are never serialized into provider metadata, prompts, exceptions, audit payloads, or logs.
- Provider egress is checked against request data classification before adapter invocation.
- Local-only requests cannot use cloud providers, including fallback.
- Credential absence, vault failure, or policy uncertainty fails closed.

### Tool calling
V0.1 treats tool calls as model-proposed structured data only. Core validates each proposal against the Tool Catalog and current policy. The provider adapter has no direct tool execution callback. A model cannot select its own permission level, approve itself, mint a capability, or bypass the Task Coordinator/Dispatcher.

## Explicitly out of scope
- Real provider SDKs or HTTP clients.
- API key entry, secret storage implementation, OAuth.
- Automatic model-driven tool execution.
- Streaming UI, voice, desktop UI, model downloads.
- Autonomous multi-agent delegation.
- Automatic provider fallback without an explicit routing policy.

## Acceptance criteria for implementation
1. Pure unit tests for metadata validation, capability filtering, data-egress restrictions and deterministic selection.
2. Fake adapter tests for timeout, malformed response, cancellation, provider mismatch and bounded output.
3. No network dependency in the default test suite.
4. No secrets in repository fixtures, logs, exceptions or audit records.
5. Every routing decision is reproducible from explicit Core inputs and has a stable audit reason code.
6. Existing approval, capability, dispatcher and recovery gates remain unchanged.

## Implementation sequence
1. Add immutable provider metadata and routing policy types (pure Python).
2. Add deterministic provider registry and selector with no I/O.
3. Add fake provider adapter and response validator.
4. Integrate with Runtime only after contract tests pass.
5. Add real provider adapters individually, behind explicit configuration and credential references.
