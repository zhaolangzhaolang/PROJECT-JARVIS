# Startup Recovery Gate V0.1

A runtime may opt into a mandatory startup recovery gate by calling
`configure_startup_recovery(coordinator)` before its first `start()`. The
runtime rebuilds its fixed readiness supervisor with an additional trusted
`startup_recovery` check. The coordinator is explicitly supplied by Core;
the runtime does not open databases, discover paths, or construct workers.

The gate runs synchronously during startup, before Core can enter READY. A
successful scan with verified or already-verified pairs passes. Empty receipt
sets on non-dispatched/pending outbox entries are non-blocking. A claimed,
delivered, or unknown outbox without receipts is classified as
`DISPATCH_OUTCOME_UNKNOWN` and blocks readiness. Missing/partial receipt
pairs, mismatched statuses, rejected/unknown evidence, and deferred
verification also block readiness. A scan or unexpected coordinator failure
fails closed with a stable public error code; exception details are not exposed.

While degraded, Core-owned scheduler, task coordinator, dispatcher, module
manager, and process-session creation remain unavailable because they already
require Core READY. The gate does not automatically repair quarantined evidence
or retry execution. An operator/Core decision and a separately designed
resolution path are required.

The feature is opt-in in V0.1. Existing runtimes without a configured gate keep
their existing readiness behavior. Gate configuration is allowed only once and
only before startup. This synchronous scan may delay startup up to the bounded
repository scan/recovery work; no background thread is created.
