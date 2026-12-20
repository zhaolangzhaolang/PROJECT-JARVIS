# Core Inference Request Builder V0.1

## Purpose
Construct a bounded, typed inference envelope from a Core-owned provider registry and an explicit routing request. This is a pure construction boundary, not an invocation engine.

## Contract
- Selects against one immutable registry snapshot and records its revision.
- Uses the existing deterministic selector, including capability, modality, enabled-state and data-egress constraints.
- Requires a future timezone-aware deadline and a bounded output budget.
- Validates schema identifiers, message count, message types and aggregate UTF-8 input bytes.
- Only accepts explicitly untrusted message sources: user input, assistant history and retrieved context. It does not accept caller-supplied system/developer roles.
- Carries data classification and route decision into the envelope for downstream Core checks.

## Trust and execution boundary
- Message content remains untrusted, including retrieved context and prior assistant text.
- The builder does not invoke a provider, resolve credentials, perform network I/O, retry/fallback, execute tools, issue capabilities, or alter approval state.
- A future adapter bridge must revalidate the envelope and egress policy immediately before transmission; this envelope is not an authorization token.
- A schema ID is metadata only in this version; actual structured-output schema validation remains a later Core-side step.
