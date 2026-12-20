# Provider Health Metadata V0.1

## Purpose

Represent Core-owned observations about provider availability as immutable,
bounded metadata. This is an observation store only, not an active health
checker.

## Contract

- Status is one of `unknown`, `healthy`, `degraded`, or `unavailable`.
- Each record is bound to a validated provider ID and timezone-aware
  `observed_at` / `valid_until` timestamps; expiry must follow observation.
- Failure counts are bounded integers. Outcome codes use a stable uppercase
  identifier format and cannot contain free-form exception text.
- A record reports freshness explicitly at a caller-supplied time; expiration
  does not mutate the stored status.
- The registry is thread-safe, in-memory, and returns immutable sorted
  snapshots with monotonic revisions.
- An observation older than or equal to the current observation is rejected,
  preventing delayed reports from overwriting newer state.

## Security and limitations

No network probes, provider calls, credential access, persistence, background
tasks, or automatic state transitions are implemented. Health records do not
grant authority and are not yet consumed by routing or fallback policy.
Provider status must not be inferred from untrusted model output. A future
Core-owned observer may record results only after it has independently
validated the provider interaction. Persisted health history and provider
configuration snapshots require a separate schema and retention review.
