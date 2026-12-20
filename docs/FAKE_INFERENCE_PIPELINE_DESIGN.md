# Fake Inference Pipeline V0.1

This test-only composition verifies the first complete, offline model interaction path:

1. Core registers a fake provider in the in-memory ProviderRegistry.
2. Core builds a bounded request envelope from an egress-aware route request and untrusted user message.
3. A deterministic FakeProviderAdapter receives only the immutable inference request.
4. Core validates response correlation, deadline and output byte budget.
5. Core validates the JSON response against the schema ID selected in the envelope.

The adapter receives no registry, database, credentials, capability, approval state, or tool handles. The pipeline test does not transmit prompts, call external providers, persist tasks, or execute tools. Model-proposed actions remain untrusted data and authority-shaped response fields are rejected.
