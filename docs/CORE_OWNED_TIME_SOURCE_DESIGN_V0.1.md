# Core-Owned Time Source — Design V0.1

## Status

Design only. No clock abstraction, schema migration, time-service integration, approval behavior, or runtime behavior is changed by this document.

## 1. Problem

Security-sensitive code currently accepts caller-provided `now: str` values. Timezone-aware parsing rejects naive timestamps but does not establish that the timestamp came from a trustworthy clock. A caller can supply a stale, future, or rolled-back time unless the Core boundary owns the time source.

The approval challenge lifecycle needs at least two different notions of time:

- **UTC wall time** for durable timestamps, audit records, and expiry across process restarts.
- **Monotonic elapsed time** for in-process timeout measurement and detecting wall-clock rollback during one process lifetime.

These clocks are not interchangeable.

## 2. Threat model and honest guarantees

In scope:
- accidental host clock changes;
- clock rollback during a running Core process;
- malformed or timezone-naive timestamps;
- caller/model-supplied timestamps;
- challenge expiry and replay decisions;
- restart behavior when durable state may contain a prior observed time.

Not fully solvable by an ordinary desktop process:
- Windows administrator, kernel, hypervisor or firmware compromise;
- an attacker able to alter both the host clock and all local durable state;
- a fully compromised Core process.

A Core-owned wrapper around `datetime.now()` is an API-boundary improvement, not a cryptographically trusted time oracle. Windows Time Service synchronization is useful operationally but does not prove the local clock is authentic against a privileged attacker. Secure time hardware or a remote authenticated time authority would introduce separate provisioning, availability, privacy and network trust decisions; none is assumed here.

## 3. Proposed Core clock contract

A future `CoreClock` should be injected only by Runtime composition and expose a narrow immutable reading:

- `utc_now()`: timezone-aware UTC instant;
- `monotonic_now()`: process-local monotonic counter;
- `reading()`: paired UTC + monotonic sample captured together;
- `health()`: immutable status such as `HEALTHY`, `ROLLBACK_SUSPECTED`, or `UNAVAILABLE`.

Callers must not pass an arbitrary `now` string into production security APIs. Tests may inject a deterministic fake clock through an explicitly test-only composition seam. Models, skills, plugins and UI must never select or override the clock.

The production implementation should use the platform UTC wall clock and a monotonic source (Python `time.monotonic_ns()` or equivalent). The source and conversion must be centralized; no scattered `datetime.now()` calls in security decisions.

## 4. Rollback and discontinuity policy

Within one process lifetime:

1. Capture a paired UTC/monotonic sample.
2. On each subsequent read, require monotonic time to advance.
3. Compare wall-clock progress against monotonic elapsed time with a documented tolerance for normal clock discipline.
4. If UTC moves backwards beyond tolerance, becomes unavailable, or jumps implausibly, latch the clock health to `ROLLBACK_SUSPECTED`.
5. Once latched, do not automatically recover merely because the wall clock later looks plausible. Require an explicit Core restart/recovery procedure and audit event; approval challenge issue/redemption must fail closed while unhealthy.

Across process restarts, monotonic counters cannot be compared. A durable UTC high-water mark can detect some rollback, but a local attacker able to roll back the SQLite database can roll back that mark too. Therefore this is only accidental rollback detection, not protection against a privileged local attacker. The design must not claim otherwise.

Expiry decisions should use UTC plus clock-health gating. Monotonic elapsed time should additionally bound in-process challenge lifetime after issuance. A challenge surviving restart must be revalidated against durable UTC expiry and the clock-health recovery policy; do not silently grant a fresh TTL on restart.

## 5. Security API changes required later

When implementation is authorized by the architecture gates:

- remove caller-controlled `now` from production owner-auth and approval-decision APIs, or make it an internal value obtainable only from the Core clock;
- keep test injection explicit and unavailable through public runtime/CLI surfaces;
- require healthy clock status before issuing or redeeming a review-bound challenge;
- persist a bounded clock high-water record and append audit for detected rollback/recovery, in the same transaction as state changes where applicable;
- reject future-issued, expired, or inconsistent challenges;
- never allow a model, skill, UI or plugin to submit its own timestamp as evidence.

The migration must be staged carefully because current owner-auth methods and many repository methods accept `now` for deterministic tests and compatibility. Do not perform a broad signature rewrite without a full call-site inventory.

## 6. Test matrix

- UTC timestamp is timezone-aware and normalized to UTC.
- monotonic source does not advance: clock becomes unhealthy.
- wall clock moves backward beyond tolerance: health latches unhealthy.
- small wall-clock correction within tolerance follows documented policy.
- wall clock jumps forward beyond configured bounds: challenge issue/redeem fails closed.
- clock source raises or returns malformed data: no approval mutation.
- fake clock can be injected in tests but not selected by untrusted runtime input.
- challenge expires across process restart; restart does not renew TTL.
- database high-water rollback limitation is documented and adversarially tested.
- unhealthy clock blocks challenge issue and redemption; approval and audit remain atomic.
- no network time service, remote NTP dependency, or external time API is introduced implicitly.

## 7. Decision

Adopt a Core-owned paired UTC/monotonic clock as the future internal API boundary, with rollback detection and fail-closed approval gating. Do not describe it as trusted against administrator/kernel compromise. Stronger time assurance requires a separately selected hardware-backed or authenticated external time authority and a new threat model.

This is a design recommendation only. No code, migration, external time service, network request, approval mutation or execution capability is added.
