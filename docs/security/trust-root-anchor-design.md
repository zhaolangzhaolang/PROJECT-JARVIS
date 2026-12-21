# Trust Root Evidence: Independent Anchor Design

**Status:** Design decision; implementation not authorized by this document.  
**Scope:** Migration 014 / Trust Root evidence V0.2.  
**Current safety posture:** Skills remain staged. This design does not authorize skill execution, network access, or system-level key operations.

## 1. Problem and threat model

The current Trust Root reader validates revision order, event identity, audit correlation, and a SHA-256 digest over each event's canonical `details`. SQLite append-only triggers prevent ordinary application updates and deletes.

These controls detect accidental corruption and many partial edits. They do **not** prove historical authenticity against an attacker who can rewrite the database, drop triggers, replace events and audits, and recompute all local digests. A digest stored beside the data it covers is not an independent trust anchor.

The intended additional property is: a verifier can detect that a previously anchored Trust Root history was rewritten, truncated, or forked, even if the local SQLite database is fully writable by the attacker.

Out of scope for this phase:
- Protecting a compromised running Core process or compromised owner endpoint.
- Proving wall-clock time without an independent trusted timestamp source.
- Automatically trusting a newly enrolled publisher.
- Activating, downloading, or executing a skill.

## 2. Candidate designs

### A. Core-signed checkpoint with independent copy — preferred first increment

Core periodically constructs a canonical checkpoint over the Trust Root event history and signs it with a dedicated Ed25519 evidence-signing key. The signed checkpoint is exported to a location independent of the SQLite database (for example, a user-controlled offline backup or separately protected store).

Advantages:
- Offline verification; no external service dependency.
- Clear separation between mutable operational database and independently retained evidence.
- Small initial implementation surface.

Requirements:
- The evidence-signing key must be distinct from publisher keys and owner-authentication challenge keys.
- Private key custody must be decided before implementation. It must not be committed to Git, stored in SQLite, logged, or exposed to model/skill code.
- Key creation, backup, rotation, revocation, and recovery must be explicit and tested.
- A checkpoint is useful only if its signed bytes are retained outside the database's attacker-controlled boundary.

### B. Hash chain only

Each revision commits to the previous event digest. This detects internal sequence edits when a trusted prior digest is available, but by itself does not stop an attacker from rebuilding the entire chain. It is useful as a structural improvement, not an independent anchor.

### C. Remote transparency service

A remote append-only log or timestamping service can provide stronger separation and cross-device consistency, but introduces network access, service identity, availability, privacy, and operational dependencies. Defer until offline evidence verification and local key custody are stable.

## 3. Proposed checkpoint envelope

The first version should be a deterministic, versioned object with at least:

- `schema_version`
- `checkpoint_id`
- `created_at` (Core-supplied; not claimed to be independently trusted time)
- `repository_instance_id` (random installation identity, not a user identifier)
- `trust_root_revision_heads` (sorted by stable key ID; include current revision and event digest)
- `previous_checkpoint_digest` (null only for the first checkpoint)
- `canonicalization` identifier
- `signing_key_id` and `signing_key_fingerprint`
- `signature_b64`

The signature covers the canonical encoding of every envelope field except `signature_b64`. The checkpoint digest is computed over the canonical signed envelope. Event digests should bind event type, key identity, revision, actor, occurrence time, evidence envelope, and the prior event digest; audit correlation remains a separately validated binding.

Canonicalization must reject non-finite numbers and ambiguous encodings. Verification must fail closed on unknown schema/canonicalization versions, duplicate or unsorted heads, invalid signatures, missing prior checkpoints, revision rollback, or a fork from a previously anchored head.

## 4. Verification model

A verifier should accept a checkpoint only when:
1. The envelope schema and canonical bytes are valid.
2. The signing key fingerprint matches a separately trusted key record.
3. The Ed25519 signature verifies.
4. The checkpoint links to the previously retained checkpoint, where one exists.
5. Each included Trust Root head is consistent with the event chain presented for verification.
6. No revision or event digest moves backward relative to the retained anchor.

A newly generated checkpoint must not silently replace an older retained checkpoint. A conflicting checkpoint is an integrity incident requiring explicit investigation.

## 5. Decisions required before implementation

1. **Key custody:** Which OS-backed secure storage abstraction is available on supported Windows/Linux environments, and what is the recovery story?
2. **Independent retention:** Where is the signed checkpoint copied so that database-only compromise cannot rewrite it?
3. **Lifecycle:** Who authorizes first enrollment, rotation, revocation, and recovery of the evidence-signing key?
4. **Multi-device:** Is one installation identity sufficient, or must checkpoints be verifiable across devices?
5. **Retention/privacy:** Which event fields belong in an exported checkpoint, and which should remain local?

Until these decisions are answered, do not generate or persist a production signing key and do not claim independent tamper resistance.

## 6. Acceptance tests for a future implementation

- Reject modified event details even when local digest fields are recomputed.
- Reject modified event identity, revision, actor, timestamp, and audit correlation.
- Reject a rewritten or truncated chain against a previously retained checkpoint.
- Reject a forked checkpoint and a checkpoint signed by an untrusted or revoked key.
- Reject malformed/non-canonical envelopes and unsupported versions.
- Verify checkpoints offline without loading or executing skills.
- Prove signing private key material never appears in SQLite, logs, Git history, or model/skill-visible payloads.
- Exercise key rotation and recovery without silently discarding prior trust anchors.

## 7. Current guarantees (do not overstate)

The current V0.2 evidence reader provides local consistency and tamper detection for covered fields, plus append-only protections under normal application operation. It does not provide independently anchored historical authenticity against an attacker with full database write access. The checkpoint design above is a proposal, not an implemented capability.

## 8. Platform key-custody research (design findings)

### Windows

- **CNG/KSP is the preferred integration boundary**, not direct access to key files. CNG separates cryptographic operations from key storage providers and exposes create/open/sign/export policy through NCrypt. The Microsoft Software KSP is software-backed; the Microsoft Platform Crypto Provider uses TPM-backed storage where supported. Provider selection and actual algorithm support must be probed at runtime. See [CNG Key Storage Providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers) and [CNG key storage and retrieval](https://learn.microsoft.com/en-us/windows/desktop/SecCNG/key-storage-and-retrieval).
- **TPM-backed Platform Crypto Provider is the preferred hardware-backed candidate** when the device has a usable TPM and the required signing algorithm is supported. Do not silently fall back to the Software KSP when a hardware-backed policy was requested.
- **DPAPI is protection for stored key material, not a signing key provider or a non-exportable key guarantee.** It can protect a wrapped software key at rest, but the application must decrypt/use key bytes and therefore has a different exposure profile from signing through a KSP. Microsoft describes DPAPI as protecting user/machine-scoped data at rest: [CNG overview](https://learn.microsoft.com/en-us/windows/win32/seccng).
- **Algorithm compatibility is unresolved.** The current project release-verification path uses Ed25519, while the documented built-in CNG KSP algorithm lists prominently specify ECDSA curves and RSA rather than guaranteeing Ed25519 support. A hardware provider must pass an explicit create/open/sign/verify capability test before it can be selected. Do not claim TPM + Ed25519 compatibility from the existence of TPM support alone.

### Linux

- **Freedesktop Secret Service is a useful secret-storage integration**, commonly backed by a desktop keyring/wallet in the user's login session. It supports collections/items, locked state, and prompts. It is a storage API for secret bytes, not by itself a hardware-backed asymmetric signing API or a non-exportable private-key interface. A client retrieving a secret receives secret material in its process; therefore a Secret Service adapter may protect a software key at rest but must not be described as HSM isolation. See [Secret Service API](https://specifications.freedesktop.org/secret-service/).
- The Secret Service specification does not mandate a particular access-control model, encryption-at-rest implementation, or master-password policy. Runtime presence, locked/unlocked state, prompt behavior, and service identity must be checked; headless/no-session environments must fail closed when policy requires protected storage.
- **TPM-backed signing is a separate provider path**, not a property of Secret Service. A future TPM2/PKCS#11 or platform-specific adapter must prove key generation/import policy, non-exportability, supported signature algorithm, authorization behavior, and recovery semantics on the actual device. No Linux TPM adapter is selected or implemented in this phase.

### Decision for the first implementation increment

1. Keep the provider contract algorithm-neutral at the orchestration boundary, but version the checkpoint envelope with an explicit signature algorithm identifier. The initial software test provider may use Ed25519.
2. Define provider capabilities explicitly: algorithm, hardware-backed status, private-key export policy, user-presence requirement, key identifier/fingerprint, and signing operation. Do not infer these from a provider name.
3. Separate **software secret-at-rest** from **hardware-backed non-exportable signing** as distinct assurance levels. Never silently downgrade between them.
4. Add an explicit user-visible setup decision before creating any persistent production key. Until then, only ephemeral test keys are permitted.
5. The verifier remains offline and uses a separately pinned public key. Public-key pinning and independent checkpoint retention remain separate requirements.

This research narrows candidate interfaces; it does not establish that the current target machine has a TPM, that Linux Secret Service is installed, or that either platform can perform Ed25519 signing through a hardware-backed provider.

## 9. Independent Anchor Store contract (design-only)

The current `CheckpointAnchorStore` Protocol and `InMemoryCheckpointAnchorStore` are a minimal orchestration contract and TEST ONLY adapter. They are not a production persistence mechanism. A future durable adapter must satisfy the following contract before it can be selected:

### Enrollment and public-key pinning
- Enrollment is a one-time, explicit trust decision. An empty store may be enrolled only through a separately authorized setup flow.
- The enrolled `key_id` and canonical public key are immutable within that anchor generation. Re-enrollment must not silently replace either value.
- The public key must be validated against the declared algorithm and fingerprint before it is pinned. A key identifier is not proof of key ownership.
- Rotation is a distinct, auditable transition that identifies the old and new key, the authorizing trust path, and the checkpoint boundary at which the new key becomes valid. The minimal V0.1 store API does not implement rotation.

### Atomic compare-and-swap
- Advancing a checkpoint is one atomic operation: compare the currently retained digest with `expected_digest`, then replace it with `new_digest`, or fail without mutation.
- Two writers racing from the same expected digest must not both succeed.
- A failed signature, wrong key, invalid chain link, stale expected digest, or storage error must leave the retained anchor unchanged.
- The store must not accept a checkpoint digest as proof of validity; orchestration verifies the signed checkpoint and chain before requesting advancement.

### Durability, recovery, and rollback resistance
- A production adapter must define its durability boundary, acknowledged-write semantics, crash consistency, backup format, and restore procedure.
- Restoring an older backup must not silently roll the trusted digest backward. Recovery must compare against an independent monotonic or separately retained record, or require an explicit, audited recovery ceremony.
- Replicas and multi-device writers require a defined consistency model. Eventual last-write-wins is insufficient for a security anchor; conflicting heads must be surfaced as an integrity conflict.
- Availability failures must fail closed for checkpoint advancement. A read-only or unavailable anchor must never be treated as an empty store.

### Retention and operational separation
- The retained checkpoint and pinned public-key record must remain outside the attacker-controlled SQLite boundary.
- Backup copies must preserve the signed checkpoint bytes and key provenance, and must be independently protected from the same administrative compromise as the primary database.
- Retention, deletion, device replacement, owner loss, key compromise, revocation, and recovery each need explicit policy and audit behavior.
- The adapter must expose stable, typed failure semantics without leaking private key material or secrets into logs.

### Acceptance tests for any future durable adapter
1. Concurrent CAS race: exactly one writer succeeds.
2. Crash before and after durable acknowledgement: recovery yields either the old or new committed state, never a torn state.
3. Stale backup restore: rollback is detected or requires the defined recovery ceremony.
4. Key substitution/re-enrollment: rejected absent explicit rotation authorization.
5. Anchor unavailable/read-only/corrupt: advancement fails without changing trust state.
6. Replica conflict: neither head is silently selected; conflict is surfaced.
7. Retention audit: deletion or replacement of the independent record is detectable.

These are adapter acceptance requirements, not claims about the current in-memory implementation. No durable adapter, key rotation flow, backup recovery mechanism, or multi-device consensus is implemented by this document.

## 10. Evidence-signing key lifecycle contract (design-only)

This section defines lifecycle invariants for a future implementation. It does not authorize persistent key creation, key import, rotation, revocation, or recovery operations.

### Lifecycle states

A future evidence-signing key record should distinguish at least:
- **Pending enrollment:** key material/provider exists only in a setup flow and is not trusted for checkpoint acceptance.
- **Trusted:** explicitly enrolled and pinned to a specific anchor generation.
- **Rotation pending:** a proposed successor exists, but the old key remains the active verifier until the transition is independently authorized and committed.
- **Retired:** no longer eligible to sign new checkpoints after the documented transition boundary; historical signatures remain verifiable when policy and evidence permit.
- **Revoked:** prohibited from authorizing new checkpoints from the effective revocation boundary. Revocation must not erase the public key, fingerprint, transition evidence, or historical checkpoints needed to verify earlier records.
- **Compromised:** trust is disputed; verification must surface the compromise interval and must not silently treat the key as merely retired.

A key identifier alone is never sufficient to move between these states. Every transition must be explicit, authenticated, versioned, and auditable.

### Rotation transition

A future rotation record should bind, at minimum:
- transition schema/version and unique transition ID;
- old and new key IDs, algorithms, and public-key fingerprints;
- the last checkpoint accepted under the old key;
- the first checkpoint eligible under the new key;
- the canonical transition statement and signatures required by the chosen authorization policy;
- authorization actor/context, occurrence time, and audit correlation;
- a reference to the independently retained prior anchor and the resulting anchor generation.

The transition must be verified before the anchor changes. A new key must not self-authorize its own trust. The policy must state whether the old key, an independent owner authorization key, or a separately protected recovery authority authorizes the transition. If the old key is suspected compromised, the normal old-key co-signing path is insufficient; a separately defined recovery ceremony is required.

### Revocation and historical verification

Revocation is prospective unless an independently established compromise interval requires stricter treatment. The record must preserve:
- the revoked key identity and fingerprint;
- effective checkpoint/revision boundary;
- reason category and authorizing authority;
- evidence and audit correlation for the revocation;
- whether prior checkpoints remain historically verifiable or are marked disputed.

A verifier must distinguish “signature was valid under a key trusted at that historical boundary” from “key is currently authorized to sign.” Current revocation must block new signing/acceptance after its effective boundary, but must not automatically delete or rewrite earlier evidence. If compromise timing is unknown, historical validity must be reported as uncertain rather than silently accepted or rejected.

### Recovery and loss scenarios

Recovery must not be implemented as delete-and-re-enroll. It requires an explicit ceremony that identifies the lost/compromised key, independently retained last checkpoint, recovery authority, replacement key fingerprint, and resulting anchor generation. The recovery process must preserve prior public-key records and signed transition evidence.

If the independent anchor is unavailable, corrupt, or has only a stale backup, the system must stop advancement and report a typed recovery-required state. It must not initialize a new empty anchor, trust a replacement key automatically, or select the newest local SQLite checkpoint as authoritative.

### Required lifecycle acceptance tests

1. A proposed successor cannot sign an accepted checkpoint before the rotation boundary.
2. A rotation with an invalid old-key/owner/recovery authorization is rejected without anchor mutation.
3. A valid rotation preserves the old key and transition proof for historical verification.
4. Revocation blocks new checkpoints at/after its effective boundary while preserving earlier evidence.
5. A revoked or compromised key cannot be silently re-enrolled as trusted.
6. Unknown compromise timing produces an explicit disputed/uncertain verification result.
7. Recovery from a stale backup cannot move the anchor backward or create a new empty trust generation.
8. Any failed lifecycle transition leaves the independently retained anchor unchanged.

These are design contracts only. The repository does not yet implement this lifecycle state machine, transition record, revocation policy, or recovery ceremony.

## 11. Rotation crash consistency and anchor handoff (design-only)

The current lifecycle helpers return immutable in-memory records only. The current
`CheckpointAnchorStore` contract pins one `key_id` and public key for its
generation, and `advance()` changes only the checkpoint digest. It cannot
atomically replace the pinned key. Therefore, a lifecycle result must not be
persisted or treated as committed independently of an anchor handoff.

### Required transition envelope

A future rotation transition must bind all of the following in one canonical,
versioned statement:

- transition ID and schema version;
- old and successor key IDs, algorithms, and public-key fingerprints;
- the exact prior anchor generation, pinned old key identity, and prior checkpoint digest;
- the signed transition checkpoint digest and its previous-checkpoint link;
- independently verified old-key authorization and successor-key possession proof references;
- the exact boundary rule: the transition checkpoint is accepted under the old key,
  and the first successor-signed checkpoint must extend that transition checkpoint;
- resulting anchor generation and audit correlation.

The successor key must not authorize its own enrollment merely by appearing in
the transition statement. The verifier must separately validate proof of
possession against the canonical transition context. The old-key authorization
and successor possession checks are distinct requirements.

### Prepare, commit, and recovery semantics

A production design must use a durable, recoverable transition protocol rather
than sequentially updating unrelated stores and calling the sequence atomic.

1. **Prepare:** Read and pin the current anchor generation and digest. Verify
   the old-key-signed transition checkpoint extends that exact digest. Verify
   successor possession and the selected independent authorization policy.
   Persist a durable pending-transition record without changing the active anchor.
2. **Anchor handoff:** Perform one atomic, generation-bound CAS operation that
   replaces the old key pin with the successor key pin and sets the retained
   digest to the transition checkpoint digest. The CAS must compare the old
   generation, old key identity/fingerprint, and old digest, and install the
   specified new generation. A generic digest-only `advance()` is insufficient.
3. **Finalize:** Persist the lifecycle result and mark the pending transition
   committed, retaining the old public key and transition evidence for history.
   The first successor-signed checkpoint must link to the transition checkpoint.
4. **Recover:** On restart, reconcile the pending record with the independently
   retained anchor generation. If the anchor still has the exact old generation,
   the transition was not handed off and may be safely retried or abandoned
   according to policy. If it has the exact new generation and transition
   digest, finalize idempotently. Any other generation, key pin, or digest is an
   integrity conflict and must fail closed for manual recovery.

The durable pending record and independent anchor need explicit crash semantics.
A process crash after anchor handoff but before local finalization must be
recoverable by the above reconciliation; it must not trigger re-enrollment,
rollback, or selection of a local SQLite head. The anchor's generation change
must itself be durable and acknowledged before finalization is considered.

### Required tests before implementation can be considered safe

- Old-key transition checkpoint with wrong prior digest is rejected without mutation.
- Successor proof of possession is checked independently and is bound to the transition ID.
- A stale anchor generation or substituted old/new fingerprint fails the handoff CAS.
- A competing writer cannot both advance the old generation and rotate it.
- Crash before handoff leaves old generation active and pending state recoverable.
- Crash after handoff but before finalization recovers by recognizing the exact new generation.
- Unknown or conflicting anchor state fails closed and never auto-enrolls.
- The first successor-signed checkpoint must extend the transition checkpoint and be verified with the successor pin.
- Historical verification retains the old public key and the signed transition proof.

These requirements are design-only. The repository currently has no durable
pending-transition journal, generation-bound key handoff API, production anchor
adapter, or crash-recovery coordinator. The in-memory lifecycle result and
single-key anchor adapter do not provide cross-store atomicity.

## 12. Anchor generation and key-handoff contract

The test adapter now models an explicit monotonically increasing `generation`
on the anchor record. Initial enrollment starts at generation 1. Ordinary
checkpoint advancement preserves the generation. A key handoff must compare
the complete prior tuple—generation, key ID, pinned public key, and checkpoint
digest—and install the successor key pin and transition checkpoint digest at
generation + 1 in one compare-and-swap operation.

This generation-bound operation is distinct from ordinary digest advancement.
It rejects stale generations, substituted old pins, same-key rotations,
malformed successor Ed25519 public keys, and invalid transition digests without
mutating the current anchor.

The current implementation is only an in-memory test adapter. It does not
verify old-key authorization, successor proof of possession, or the transition
checkpoint itself; those remain mandatory orchestration checks before invoking
the handoff. It is volatile and provides no crash durability, independent
retention, recovery, or production security guarantee. The generation field
and CAS behavior are a contract prototype, not an approved production adapter.

The generation-bound test contract additionally exercises concurrent writers:
- Two rotations using the same prior generation and anchor tuple must produce
  exactly one successful handoff; the losing writer observes a conflict.
- A rotation and an ordinary checkpoint advance racing from the same prior
  digest must not both succeed. The resulting anchor must be wholly one state:
  either the old key at the old generation with the advanced digest, or the
  successor key at the next generation with the transition digest.
- Failed or losing operations must not leave a mixed key/digest/generation
  tuple.

These are in-memory concurrency contract tests only. A production adapter must
prove equivalent atomicity across processes and crashes using its own durable
transaction/CAS mechanism; thread-level test success is not that proof.


## 13. Rotation handoff crash recovery (design and test-only coordinator)

A generation-bound anchor handoff is the rotation commit point. A process can stop after the anchor CAS succeeds but before its caller records or receives the paired lifecycle result. Recovery must therefore reconcile against the independent anchor rather than assume that a missing response means the CAS failed.

The test-only recovery coordinator applies an exact-tuple rule:

- **Prior tuple:** if generation, old key ID, old pinned public key, and prior checkpoint digest all exactly match the expected pre-handoff tuple, report `NOT_COMMITTED`. The caller may retry the normal CAS coordinator.
- **Successor tuple:** if generation is exactly prior generation + 1, and successor key ID, successor public key, and transition checkpoint digest all exactly match, reconstruct the deterministic paired lifecycle result and report `COMMITTED`. Do not perform another handoff.
- **Any other tuple:** fail closed. This includes unexpected generations, substituted pins, unrelated checkpoint digests, absent anchors, and ambiguous states. Do not choose a winner or silently re-enroll.

Recovery must re-establish the same external verification assertions as the original operation: old-key authorization, successor proof of possession, transition checkpoint signature/linkage, and rotation authorization. The booleans accepted by the current pure/test coordinator are caller assertions only; they are not cryptographic proofs or a durable pending journal.

The current implementation only tests this reconciliation rule with `InMemoryCheckpointAnchorStore`. It does not make lifecycle records durable, provide a crash-safe journal, or prove storage durability/acknowledgement semantics. A production design still needs an independently retained transition envelope, durable pending record, atomic anchor CAS, idempotent finalization, and adapter-level crash tests across actual process termination and restart.


## 14. Pending rotation journal contract (test-only)

The repository now contains a small journal contract prototype in
`jarvis_core/evidence_key_rotation_journal.py`. A pending record binds a
transition ID, old and successor key IDs/fingerprints, prior anchor generation
and checkpoint digest, transition checkpoint digest, and a journal state.
It deliberately stores no private key material, exported key bytes, or bearer
secrets.

The prototype state machine is:

- `PREPARED`: the transition intent is recorded before anchor handoff.
- `FINALIZED`: anchor handoff has been reconciled and lifecycle finalization
  has been recorded by the coordinating workflow.
- `ABORTED`: a prepared transition was abandoned before handoff.

Prepare with the same exact record is idempotent. Reusing a transition ID with
different contents is rejected. Finalize and abort are idempotent in their own
terminal state; a finalized record cannot be aborted and an aborted record
cannot be finalized.

The current `InMemoryEvidenceKeyRotationJournal` is TEST ONLY and volatile.
It demonstrates record validation and state-transition semantics, not durable
write acknowledgement, cross-process locking, atomicity with the independent
anchor, or crash recovery. It is not yet wired into the rotation coordinator.
A production implementation must persist PREPARED before anchor CAS, reconcile
the exact old/new anchor tuple after restart, and finalize idempotently only
after the independently retained anchor confirms the successor tuple. If
journal and anchor disagree, recovery must fail closed; neither side may be
silently overwritten. A future durable adapter must test process termination
at every boundary, duplicate/reordered requests, partial writes, stale backup
restore, and concurrent writers.


## 15. Journaled rotation workflow prototype

A test-only orchestration module now demonstrates the required ordering between
the pending journal and the independent anchor:

1. Construct and idempotently persist the exact `PREPARED` transition record.
2. Invoke the existing generation-bound anchor rotation coordinator.
3. Only after the coordinator confirms the exact successor anchor tuple, mark
   the journal `FINALIZED`.
4. If coordination raises, leave `PREPARED` intact. The caller must not infer
   that the anchor CAS failed; it must re-read the journal and reconcile the
   independent anchor using the exact prior/successor tuple recovery rule.
5. Recovery finalizes only when the exact successor tuple is observed. An exact
   prior tuple remains PREPARED and may be retried after all verification is
   re-established. Any other tuple leaves the journal pending and fails closed.

The workflow prototype is covered by tests for successful ordering, failure
before handoff, simulated crash after handoff, ambiguous anchor state, and
transition-ID conflict.

This is not yet a durable crash-safe implementation. Both current adapters are
in-memory and independently volatile; there is no atomic transaction spanning
them, no persistent journal acknowledgement, and no process-restart guarantee.
The workflow also relies on caller-supplied verification assertions. A
production implementation requires durable adapters, explicit write/flush
semantics, independently verifiable transition evidence, and crash/restart
fault-injection tests at every boundary.


## 16. Rotation journal event integrity (tamper-evident test contract)

The in-memory journal now records each PREPARED, FINALIZED, and ABORTED
transition as an ordered event. Each event binds its sequence, transition ID,
state, complete non-secret pending record, and previous event digest. The
journal verifies sequence continuity, hash-chain linkage, event digest, and
agreement between the event history and its materialized current-state map
before reads or state transitions.

Tests exercise event mutation, event deletion/reordering, and tampering with
the materialized record. These checks detect accidental or partial alteration
inside the current process-local representation.

A hash chain alone is not an independent trust anchor: an attacker able to
rewrite the entire journal and recompute every digest can create a new
self-consistent history. The current journal is also volatile, so it cannot
detect restoration of an older complete in-memory snapshot after process
restart. Production rollback detection requires independently retained
checkpoints or monotonic state outside the journal's storage/backup boundary,
plus authenticated event signatures and durable append/flush semantics.


## 17. Rotation journal head pinning contract (test-only)

The in-memory rotation journal exposes a verified local head consisting of
the event sequence and final event digest. A caller may compare that pair with
an independently retained expected head. The comparison fails closed when
the sequence or digest differs, and validates the expected pin's shape.

This is only a boundary for future integration. The journal does not retain
its own trusted copy of the expected head, and the current
`InMemoryCheckpointAnchorStore` pins a checkpoint/key tuple rather than a
journal head. Passing the journal's own freshly reported head back to
`verify_head` proves only internal consistency, not freshness or anti-rollback.

A production design must define an independently authenticated binding between
the journal head and the checkpoint anchor (or another separately retained
monotonic store), including atomicity/ordering across both stores, crash
recovery, retention, and multi-device conflict handling. Until that exists,
journal head comparison must not be described as cross-store consistency,
rollback resistance, or durable audit anchoring.


## 18. Journal-to-anchor consistency verifier (test contract)

The rotation workflow now exposes a read-only consistency check that compares
the latest journal event and materialized transition state with the currently
observed checkpoint anchor tuple.

- PREPARED and ABORTED transitions must still correspond to the exact prior
  anchor generation, old key ID, and prior checkpoint digest.
- FINALIZED transitions must correspond to generation + 1, the successor key
  ID, and the transition checkpoint digest.
- The latest event for the transition must match its materialized record and
  state; the journal's verified head sequence is returned as evidence.
- Missing stores, missing transitions, event-history errors, and tuple
  mismatches fail closed.

This is a read-only consistency check, not a cross-store atomic commit. It
cannot prove the public-key fingerprint from the anchor because the current
anchor record exposes the public key but the journal check currently compares
the key ID/generation/digest tuple. It also cannot prevent a race immediately
after the reads, detect a complete rollback of both volatile test adapters,
or establish independent freshness. Production integration must add a stable
authenticated journal-head pin to an independently retained anchor record (or
equivalent monotonic authority), define atomic update/recovery semantics, and
verify key fingerprints and transition proofs cryptographically before state
changes.


## 19. Independent rotation journal head pin (test contract)

A separate `RotationJournalPinStore` contract now models an independently
retained journal head: monotonically increasing event sequence plus the
corresponding SHA-256 digest. Enrollment is explicit and one-time. Advancement
uses compare-and-swap against the complete prior pin and rejects stale,
conflicting, repeated, or backward sequence updates. Verification compares the
journal's internally verified head with the separately supplied pin and fails
closed on mismatch.

The in-memory pin adapter is TEST ONLY. It is volatile and does not survive
restart; it cannot protect against rollback of its own state, coordinated
rollback of both stores, or an attacker controlling both stores. The new
contract specifies detection only when the independent pin remains trustworthy
and current.

Production requirements remain: a separately administered durable monotonic
store, authenticated pin updates, crash-safe ordering between journal append
and pin advancement, recovery for either side advancing first, and explicit
multi-device conflict semantics. No production pin provider or cross-store
transaction is implemented by this change.


## 20. Journal-first / independent-pin-second crash recovery

The safe ordering contract is append the journal event first, then advance the
independent head pin with compare-and-swap. A production journal append must
be durably committed before pin reconciliation begins. The new
`reconcile_rotation_journal_pin` helper models recovery after a crash between
those steps:

- If journal head equals the pin, recovery is already complete and is
  idempotent.
- If exactly one new event extends the pinned digest, recovery may CAS the pin
  forward to that event's sequence/digest.
- If the pin is ahead of the journal, the journal may have been rolled back;
  recovery fails closed.
- If more than one event is unpinned, or the new event does not directly
  extend the pinned digest, recovery is ambiguous and fails closed.
- A concurrent recovery that already advanced to the exact target is accepted
  after re-reading; other CAS conflicts remain failures.

This deliberately chooses journal-first ordering. The system must never
advance the independent pin before the corresponding journal event is
durably appended. A pin-ahead state is not auto-repaired by guessing or by
rewinding the pin. If a crash occurs after pin advancement, a retry observes
matching heads and is idempotent.

The current helper and adapters are TEST ONLY and in-memory. They do not
provide durable flush guarantees, cross-device coordination, signed pin
updates, or protection if both stores are rolled back together. Recovery only
adopts one precisely linked event; it does not infer the semantic correctness
of the transition itself. Cryptographic authorization, anchor state and
transition proofs must still be independently verified by the higher-level
rotation coordinator.


## 21. End-to-end rotation workflow with independent journal pin

The journaled rotation workflow accepts an optional independent
`RotationJournalPinStore`. When supplied, it performs the journal-first
protocol at both state boundaries:

1. Append PREPARED, then reconcile the independent pin to that event.
2. Verify and perform the generation-bound Anchor handoff.
3. Append FINALIZED, then reconcile the independent pin to that event.

Recovery first reconciles a possible single journal event that was appended
before a crash but not yet pinned. It then compares the PREPARED record with
the exact old/new key and Anchor tuple. If the handoff committed, recovery
appends FINALIZED and advances the pin; if the handoff did not commit, PREPARED
remains available for a safe retry. A pin-ahead or ambiguous state fails closed
before any rotation mutation.

End-to-end tests cover successful two-step pin advancement, recovery after
Anchor handoff, and rejection of a pin-ahead state without mutating the Anchor
or Journal.

The pin parameter remains optional for compatibility with earlier test
contracts. All adapters in this repository remain volatile in-memory test
implementations. This workflow is not crash-durable in production, and it
does not make the two stores atomic. Real deployment still requires durable
journal flush, independently durable monotonic pin storage, authenticated
verification inputs (not caller booleans), and crash-tested cross-store
recovery semantics.


## 22. Concurrent and repeated rotation requests

The journal's transition-ID uniqueness and immutable pending payload reject a
second request that reuses an ID with different key identities, fingerprints,
generation, or checkpoint boundary. An identical concurrent PREPARED request
may observe the same pending record, but the generation-bound Anchor CAS is
the final single-winner gate: only one caller can hand off the expected
generation and prior tuple. The loser must fail rather than overwrite the
winner. Once FINALIZED, another execute attempt with the same transition ID
cannot restart the handoff.

Tests exercise two simultaneous requests using the same transition ID and
assert one success, one rejection, one Anchor generation increment, exactly
two journal events, and a pin matching the final head. A repeated execution
after finalization is also rejected without additional journal or Anchor
mutation.

These are concurrency-contract tests over in-memory adapters. They do not
prove distributed locking, durable idempotency across process restarts, or
cross-device exactly-once execution. Production adapters must preserve
transition-ID uniqueness transactionally and retain the Anchor CAS as the
authoritative handoff boundary.


## 23. Production persistence adapter contract (design only)

The existing Python protocols define the minimum operations used by the
orchestrator; they do not, by themselves, guarantee durable acknowledgement,
cross-process serialization, or crash consistency. A production adapter must
meet the following stronger behavioral contract before it can be injected.

### 23.1 Rotation journal

- Every mutating call is linearizable across processes for a given transition
  ID and journal head.
- `prepare(record)` atomically enforces transition-ID uniqueness and exact
  payload equality. It must commit the PREPARED event, materialized state, and
  updated local head in one durable transaction before returning success.
- `finalize(id)` and `abort(id)` must atomically append exactly one terminal
  event and update materialized state. Repeating the same terminal operation
  returns the existing record without appending another event.
- A successful return means the adapter has crossed its documented durable
  commit boundary (including required fsync/transaction commit semantics).
  A timeout or lost response is an unknown outcome, never proof of failure.
- Event sequence allocation and previous-digest selection must be serialized;
  two processes cannot append different events at the same sequence.
- Reads must verify the complete event chain and materialized-state agreement,
  and report corruption rather than silently truncating or rebuilding history.

### 23.2 Independent journal-head pin

- The pin must be administered and retained outside the journal's storage,
  backup, and recovery boundary. A second table or file in the same database
  is not independent.
- Enrollment is explicit and one-time. Updates authenticate the authorized
  writer and use CAS over the complete prior sequence/digest pair.
- The pin store must provide durable monotonic advancement. It must never
  silently accept an older backup, reset, or re-enrollment as current state.
- A successful advance response means the new pin is durably committed.
  Lost responses are resolved by reading the exact pin; callers must not
  blindly retry with a guessed predecessor.
- Multi-device writers require a defined authority/consensus model. Last-write-
  wins is not acceptable for security state.

### 23.3 Checkpoint anchor

- The anchor must atomically CAS the complete tuple: generation, key ID,
  canonical public-key pin, and checkpoint digest.
- Key handoff and ordinary checkpoint advancement must serialize against the
  same generation/digest state, so only one competing transition wins.
- The adapter must authenticate callers and enforce its own authorization
  boundary; accepting caller-supplied `*_verified=True` values is insufficient.
- Anchor unavailability, corruption, stale generation, or ambiguous restore
  must fail closed. It must not be treated as an empty/un-enrolled anchor.

### 23.4 Required fault-injection acceptance matrix

A production adapter is not accepted based only on unit tests or thread races.
It must be tested with real process termination and restart at each boundary:

| Fault point | Required recovery behavior |
| --- | --- |
| Before PREPARED commit | No transition exists; safe to retry with same ID |
| After PREPARED commit, before pin | Reconcile exactly one journal event to pin |
| After PREPARED pin, before Anchor CAS | Exact prior Anchor tuple; retry only after re-verification |
| Anchor CAS committed, response lost | Exact successor tuple; do not repeat handoff |
| After Anchor CAS, before FINALIZED commit | Recover successor tuple and append FINALIZED once |
| FINALIZED committed, before pin | Reconcile exactly one event to pin |
| Pin committed, response lost | Exact matching pin is idempotent success |
| Pin ahead of journal | Fail closed; never rewind pin |
| Journal or pin restored from stale backup | Detect mismatch against independently retained monotonic state |
| Two processes race same transition | One handoff winner; loser reconciles exact durable state |
| Two devices submit conflicting histories | Apply explicit authority/consensus policy or fail closed |

The current repository does not implement these production adapters or pass
this process-restart acceptance matrix. This section is a normative design
contract only. The in-memory implementations remain TEST ONLY and must not be
selected as production providers.


## 24. SQLite persistence decision for the rotation journal (design decision)

### 24.1 Decision

SQLite is an acceptable first production candidate for the **rotation journal
only**, provided it is deployed as a dedicated journal database with the
transaction and durability requirements below. It is not an acceptable
implementation of the independent journal-head pin or checkpoint Anchor.
Keeping journal, pin, and Anchor in separate tables of one SQLite database
does not create independent trust or rollback boundaries.

The existing `SQLiteTaskRepository` remains responsible for operational task
state, events, and audit records. It must not be repurposed as the rotation
journal merely because it already exposes a SQLite connection. Rotation
journal lifecycle, retention, backup, and recovery have a distinct security
boundary and operational policy.

### 24.2 Required SQLite journal behavior

A future `SQLiteEvidenceKeyRotationJournal` adapter may use the standard
Python `sqlite3` module, with these constraints:

- Use a dedicated database file and a Core-owned connection. Never expose the
  connection or SQL execution to a model, Skill, plugin, or worker.
- Enable and verify foreign keys and a bounded busy timeout. Configure
  `PRAGMA synchronous=FULL`; select and document the journal mode explicitly.
  WAL may be used only with a documented WAL-checkpoint and backup procedure.
- Use `BEGIN IMMEDIATE` for every state-changing operation. In one transaction,
  append the immutable event, update the materialized transition record, and
  update the journal-local head. A unique constraint must enforce one
  transition record per transition ID.
- Serialize sequence allocation and previous-digest selection in that same
  transaction. Verify the full hash chain and materialized state before
  returning security-sensitive records.
- Treat a successful commit as the adapter's durable-ack boundary. If commit
  outcome is uncertain because the process or connection disappears, recovery
  must reopen the database, verify the event chain, and compare with the
  independent Pin. Never infer failure from a lost response.
- Reject schema mismatch, checksum mismatch, malformed records, duplicate
  event sequence, broken linkage, and inconsistent projections. Do not
  silently repair, truncate, re-enroll, or recreate missing history.
- Store identifiers, fingerprints, digests, timestamps, and signed public
  evidence only. Never store private keys, exported secret bytes, or bearer
  credentials.
- Database file permissions, parent-directory ownership, symlink handling,
  disk-full behavior, WAL/SHM handling, backup retention, and restore policy
  must be tested on each supported operating system.

### 24.3 Explicitly out of scope for SQLite

SQLite cannot make a second table, a second file on the same volume, or a
second backup job into a genuinely independent monotonic trust authority.
Therefore:

- The journal-head Pin must be held by a separately administered durable
  monotonic provider, not in the journal database or its backup boundary.
- The Checkpoint Anchor must be a separate trust provider with atomic
  generation/key/public-key/digest CAS semantics.
- A stale journal backup must be detected against the current independent Pin.
  Restoring both journal and Pin from the same stale backup remains outside
  the protection model and must be prevented by administration/retention
  controls.
- Multi-device writes are not solved by SQLite. A single-writer deployment
  may be the first supported topology; multi-device operation requires a
  separate authority/consensus design.

### 24.4 Deployment limits and acceptance gates

The first SQLite adapter target, if implemented, is a single Core process
with a local filesystem on a supported OS. Network filesystems, cloud-sync
folders, removable media, and concurrent multi-host access are excluded until
their locking, flush, and crash semantics are independently validated.

Before production use, acceptance must include real subprocess termination
and restart at every journal/pin/Anchor boundary, forced process kill during
commit, disk-full and permission failures, WAL recovery, stale-backup restore,
concurrent process writers, and Windows/Linux filesystem behavior. The
independent Pin and Anchor providers must pass their own durability and
monotonicity tests; passing SQLite journal tests alone is insufficient.

This is a technology decision and implementation contract, not an
implementation. No production SQLite rotation journal, independent Pin
provider, or production Anchor provider is currently enabled.



### 24.5 Implemented SQLite journal prototype status

A local SQLite implementation of the rotation-journal contract now exists in
`jarvis_core/sqlite_evidence_key_rotation_journal.py`. It uses a dedicated
database connection, verifies/enables foreign keys, configures a bounded busy
timeout, `synchronous=FULL`, and explicitly selects `journal_mode=DELETE`.
State changes use `BEGIN IMMEDIATE`; the immutable event, materialized
transition record, and local head are committed in one SQLite transaction.
Append-only triggers protect event rows during ordinary application
operation. Reads verify the event hash chain, canonical record encoding,
materialized projection, and head within one read snapshot.

The prototype is exercised by tests for close/reopen persistence, idempotent
prepare/finalize/abort behavior, conflicting transition IDs, concurrent
connections, tamper detection, append-only trigger behavior, and rollback
when an injected failure occurs during append. The existing journaled
rotation workflow is also tested with this SQLite adapter, including a
persisted PREPARED state, reopen/recovery after a pre-handoff failure, retry,
finalization, and a final reopen check. The current CI matrix passed for these
changes on Linux tests, Windows native tests, Windows package smoke, wheel
build, and MSIX manifest validation.

The test matrix additionally covers abrupt subprocess exit before commit
(rollback to the prior state), abrupt exit immediately after a successful
commit (committed state survives reopen), and two independent processes
preparing distinct transitions without lost updates. Write-lock timeout tests
for prepare, finalize, and abort verify stable adapter errors and fail-closed
behavior: no event, head, or materialized-record transition is committed while
the conflicting lock is held. The lock-timeout and process-level tests passed
in the cross-platform CI matrix. Initialization also performs a real metadata
write within its schema transaction, so an existing read-only database cannot
be mistaken for a writable journal merely because idempotent schema DDL
succeeded. A read-only initialization test verifies fail-closed behavior and
confirms that the previously committed journal head and record remain
unchanged. The full Linux/Windows CI matrix passed with this check.

A disk-full fault-injection test also raises SQLite's `database or disk is
full` error after the append path has written the event, materialized record,
and local head but before commit. It verifies transaction rollback and an
unchanged empty journal. This is an injected SQLite error-path test, not a
real filesystem-quota or physically exhausted-volume test; real disk-capacity
exhaustion remains a platform acceptance item.

The adapter now converts the supplied filesystem path to an expanded
absolute path at construction time. This prevents later operations—which
open fresh SQLite connections—from silently targeting a different database
if the process changes its current working directory. A regression test
constructs the adapter with a relative path, changes directories, then
verifies that writes and reads still address the original database. This is
path stability only; it does not prevent hostile replacement of the file or
its parent directory.

Initialization-path tests also cover a parent-path component that is a
regular file and a database path that is itself an existing directory; both
must fail with the normalized initialization error without modifying the
blocking path. A symlink-alias test verifies the current SQLite behavior:
when the platform permits creating symlinks, opening the database through an
alias resolves to the same journal as the target. This is compatibility
coverage, not a symlink-hardening guarantee. The adapter does not defend
against hostile path replacement or symlink/parent-directory TOCTOU races;
production deployment must control the journal path and its parent directory.
The symlink test skips when the host cannot create symlinks. These checks do
not constitute real OS ACL/chmod permission-denial or filesystem-quota tests.

This changes the status from design-only to **implemented local prototype**;
it does not satisfy the production acceptance gates above. In particular:

- The independent journal-head Pin and Checkpoint Anchor adapters remain
  in-memory TEST ONLY implementations. The workflow integration test's Pin
  is also in-memory; no independent durable Pin is available.
- SQLite cannot detect restoration of an older complete journal database
  unless a separately retained, current Pin detects the mismatch. It does not
  protect against coordinated rollback of both stores.
- No cross-device consistency, multi-host/network-filesystem support,
  production deployment authentication, OS-specific file/parent-directory
  permission enforcement, or production backup/restore ceremony is provided.
- The current test suite does not replace the required subprocess-kill and
  restart fault matrix, disk-full and permission fault testing, stale-backup
  restoration testing, or supported-platform filesystem validation.
- The adapter is not wired into production runtime and must not be selected
  as a production security provider.

Accordingly, the prototype demonstrates a durable local SQLite journal
commit/reopen path under the tested conditions, not production-grade rollback
resistance, independently durable recovery, or end-to-end crash safety.


24.6 Local SQLite journal-head Pin prototype

A separate local SQLite Pin adapter now exists in
`jarvis_core/sqlite_rotation_journal_pin.py`. It stores only the journal
head sequence and digest in a dedicated database file, separate from the
rotation Journal database. It uses a bounded busy timeout,
`synchronous=FULL`, `journal_mode=DELETE`, transactional one-time
enrollment, and `BEGIN IMMEDIATE` compare-and-swap advancement. It is
intended to provide a restart-persistent local CAS implementation of the
Pin protocol, not an independent security boundary.

The adapter is deliberately named and documented as a local persistence
prototype. A separate file on the same host or volume is not sufficient to
detect coordinated restoration of both databases, restoration of an older
Pin copy, privileged tampering, or storage-level rollback. The Pin must be
retained in a separately administered monotonic trust domain before it can
serve as an anti-rollback control. It is not wired into production runtime
and must not be represented as production rollback resistance.

The test matrix now covers one-time enrollment, close/reopen persistence,
compare-and-swap, stale-writer rejection, no mutation on conflict, and two
independent connections racing against the same expected Pin. Subprocess
tests also terminate immediately before an uncommitted Pin update and
immediately after a committed advancement; reopen verifies rollback to the
old Pin in the first case and persistence of the new Pin in the second.
Lock-timeout tests verify stable fail-closed errors for enrollment and
advancement, and a corrupt database file is rejected during initialization.

An end-to-end workflow test uses two separate SQLite files for Journal and
Pin, reopens both after a pre-handoff failure, recovers the PREPARED state,
retries the rotation, and verifies the FINALIZED Journal head and Pin agree
after another reopen. Additional recovery tests cover the Journal-committed /
Pin-not-yet-advanced interruption, including both PREPARED and FINALIZED
journal states. Recovery must reconcile exactly one unpinned event, preserve
the transition identity, and leave the Journal head and Pin equal after
reopen. Repeated recovery is idempotent; a FINALIZED Journal paired with the
prior Anchor fails closed rather than being silently repaired.

The workflow is also exercised with two independent SQLite Journal
connections and two independent SQLite Pin connections concurrently
recovering the same already-anchored transition. The expected result is one
PREPARED and one FINALIZED event, both callers observing COMMITTED, and the
reopened Pin matching the final Journal head. The underlying Pin adapter
tests separately cover cross-process CAS contention, pre-commit and
post-commit process termination, read-only initialization, injected
disk-full failure, invalid filesystem paths, and malformed persisted pin
records. The disk-full case is an injected SQLite error path, not a real
filesystem-quota test; the read-only test is not a substitute for real OS
ACL or chmod permission-denial validation.

The Pin reader now validates schema version, exact column names/types/primary-key
positions, and required nullability on every operation. It reads schema metadata,
singleton cardinality, and the pinned row in one explicit SQLite read transaction.
The reader rejects weakened singleton constraints that permit extra metadata or
Pin rows, and rejects a Pin row stored under an unexpected singleton identifier.
Regression tests cover schema drift, nullable columns, removed CHECK constraints,
duplicate metadata rows, and malformed singleton identifiers. These checks validate
observed logical row invariants; they do not make the SQLite schema immutable against
a privileged database editor.

These checks demonstrate local restart persistence and the tested recovery
paths only. They do not protect against coordinated restoration or privileged
rewriting of both files, and they do not turn the Pin into an independently
administered monotonic trust authority.

Remaining acceptance work includes stale-backup restoration exercises,
real OS ACL and filesystem durability validation, real filesystem-quota
testing, supported-platform crash/flush validation, and an independently
administered monotonic Pin provider. The local SQLite Pin is not wired into
production runtime and must not be represented as production rollback
resistance.

24.7 SQLite Journal runtime schema and append-only guard validation

The SQLite Journal adapter now validates its persisted schema during
initialization and whenever it verifies journal history. Validation checks
the expected columns, declared types, primary-key positions, and NOT NULL
properties of the metadata, projection, and event tables. It also requires
exactly one metadata singleton row and verifies that both append-only event
triggers are present before trusting the journal state.

The schema checks run inside the same SQLite transaction used to inspect the
event history, projection, and materialized head. This prevents the adapter
from accepting a schema shape that differs from the one assumed by its
reader. Regression tests cover both an already-open adapter encountering
runtime table-shape drift and a newly initialized adapter opening a database
with a weakened table definition. A further test removes an append-only
trigger while an adapter is open and verifies that subsequent history reads
fail closed.

These checks detect accidental or externally introduced schema/trigger
drift at the adapter boundary. They do not make SQLite schema objects
immutable against a privileged database editor, nor do they prevent an
attacker with full database rewrite capability from replacing the database
and recomputing its contents. The local Journal remains a persistence
prototype, not an independent anti-rollback trust boundary.


The trigger guard also compares the normalized SQL definition of each required trigger, rather than checking names alone. This rejects a trigger that still exists under the expected name but has been weakened to a no-op or a different operation. Tests cover both a weakened UPDATE trigger encountered by an existing adapter and a weakened DELETE trigger encountered during initialization. The cross-platform CI matrix passed after correcting whitespace normalization in the SQL-definition comparison. This remains a detection control at the adapter boundary, not protection against a privileged editor that can alter schema objects and replace the database outside the adapter.


24.8 Coordinated Journal and Pin backup restoration boundary

The local SQLite Journal and SQLite Pin are separate files, but separation
into two files on the same host does not create an independent monotonic
trust domain. A coordinated restoration of an older, mutually consistent
copy of both files restores both the Journal head and the Pin to the same
older state. The local verifier then observes a consistent pair and has no
remaining local fact with which to prove that later committed state once
existed.

A regression test now demonstrates this limitation explicitly: it snapshots
the Journal and Pin after enrollment, advances and pins a finalized event,
then restores both older database copies. Reopening both adapters and running
the local Pin verifier succeeds against the restored old pair. This is an
expected limitation test, not a claim that coordinated rollback is detected.

Consequently, the SQLite Pin detects a rewritten or rolled-back Journal only
while the independently retained Pin state itself remains current and
trustworthy. It cannot detect rollback of the Pin database, or coordinated
rollback of both files. Production anti-rollback requires a monotonic
reference outside the shared backup/restore and administrative boundary,
such as a separately administered remote or hardware-backed trust service,
with an authenticated freshness and recovery policy. No such provider is
currently implemented or enabled. Until then, the local adapters provide
restart persistence and consistency checks only, not production rollback
resistance.

24.9 External monotonic reference provider contract (design only)

The coordinated-backup test establishes the next architectural boundary: a
production anti-rollback reference must not share the Journal/Pin backup,
restore, host-administration, or filesystem trust domain. This section defines
the minimum contract for evaluating such a provider. It does not implement,
select, connect, or enable a remote service, hardware device, or cloud account.

The provider is an authenticated monotonic state authority, not a generic
key-value store. Its minimum logical record is scoped by a stable
repository-instance identifier and contains:

- a provider-owned monotonically increasing generation;
- the exact Journal head sequence and digest (or the exact checkpoint digest
  for the checkpoint-anchor use case);
- the pinned signing key ID and canonical public-key fingerprint where key
  pinning is part of the authority;
- a schema/record version and provider-issued update time or freshness token;
- an immutable operation identifier for idempotent retry and audit correlation.

The required operations are deliberately narrow:

1. Read the current record and return an authenticated response that binds the
   repository-instance identifier, generation, and complete record contents.
   An absent record must be distinguishable from an unavailable provider.
2. Enroll an absent record exactly once, only after an explicit owner trust
   decision. Enrollment must be atomic and must not silently replace an
   existing record.
3. Advance by compare-and-swap using the complete expected generation and
   expected record identity. The provider must atomically reject stale writers,
   generation reuse, and conflicting updates.
4. Where key rotation is supported, hand off the key pin and evidence head in
   one generation-bound operation. The provider stores the resulting pin; it
   does not decide that old-key authorization, successor-key possession, or
   transition-checkpoint signatures are valid. The trusted coordinator must
   verify those proofs before requesting the handoff.
5. Return a durable operation receipt so a caller recovering after a timeout
   can distinguish an already-committed exact operation from a conflicting
   operation. Retrying an identical operation ID and payload must be
   idempotent; reusing an ID with different content must fail.

Security and operational requirements:

- Provider authentication must be mutually authenticated or otherwise bound
  to a narrowly scoped owner/device identity. Authorization must restrict each
  identity to its repository-instance namespace and permitted operations.
- Responses must provide integrity and freshness. A cache, stale replica, or
  restored provider backup must not be accepted as current merely because its
  record is internally well-formed.
- The provider's own generation must be monotonic across its supported backup,
  restore, failover, and disaster-recovery procedures. If the provider cannot
  establish that property after recovery, reads and writes must fail closed
  until an independently authorized re-enrollment/recovery ceremony occurs.
- Replicas must use a documented consistency model that prevents stale reads
  from authorizing rollback or conflicting handoffs. Last-write-wins is not
  acceptable for security state.
- Unavailable, unauthorized, stale, malformed, or ambiguous responses must
  never be interpreted as an empty store or as permission to continue.
- The provider must expose auditable enrollment, advancement, rotation,
  recovery, and administrative actions, without logging private keys,
  bearer credentials, or other secrets.
- Retention, deletion, owner/device loss, credential rotation, compromise,
  provider migration, and disaster recovery must be specified before
  production use. Provider operators and backup administrators are part of
  the trust model and must be explicitly accounted for.

The application-side adapter must validate the provider response, repository
scope, generation transition, operation receipt, and expected prior state.
The adapter must not accept a provider-supplied boolean such as
`signature_verified` as a substitute for locally verifying the relevant
cryptographic evidence with the independently pinned public key. Provider
receipts establish the state mutation performed by the authority; they do not
establish the semantic validity of the checkpoint or rotation proofs.

Acceptance testing must include concurrent CAS writers, duplicate and
conflicting idempotency keys, timeout after provider commit, stale replica
reads, authorization failures, provider outage, malformed/tampered responses,
provider failover, backup restoration, and attempted generation rollback.
Tests must demonstrate that a provider recovery event cannot silently make an
older generation current. These are future acceptance criteria, not tests
already passed by this repository.

No external monotonic reference provider or production adapter is currently
implemented, configured, or enabled. The in-memory Pin/Anchor adapters remain
TEST ONLY; the local SQLite Journal and Pin remain persistence prototypes.
Until a separately administered provider satisfies the contract and its
recovery behavior is independently validated, PROJECT JARVIS must not claim
production anti-rollback resistance or coordinated-backup rollback detection.



24.10 Application-side provider contract skeleton (interface only)

The repository now contains `jarvis_core/monotonic_reference.py`, which
defines immutable `MonotonicReference` and `ReferenceReceipt` value objects,
stable failure categories, and a runtime-checkable
`MonotonicReferenceProvider` Protocol. The Protocol exposes only read,
explicit enrollment, and generation-bound compare-and-swap operations.

The value objects reject malformed repository/key identity, boolean or
non-positive generations, invalid sequence numbers, malformed SHA-256
digests, unsupported record versions, and receipts whose generation does
not advance exactly once. The contract tests exercise these structural
invariants and runtime Protocol conformance.

This is deliberately an application boundary skeleton, not a provider
adapter implementation. It does not authenticate transport, verify signed
freshness tokens, persist state, enforce remote authorization, implement
idempotency, or validate cryptographic checkpoint/rotation evidence. No
network client, credentials, external service, hardware API, or production
provider has been added. Those responsibilities remain explicit acceptance
requirements from section 24.9 and must be implemented and independently
tested before production use.


24.11 Local provider receipt binding validation

The application contract now includes `reference_record_digest()` and
`validate_reference_receipt()`. The digest covers every field of the
versioned reference record using the Core canonical JSON function. Receipt
validation binds the operation ID, repository-instance scope, prior and
resulting generations, and exact resulting record digest to the caller's
request.

Contract tests cover valid binding and rejection of mismatched operation IDs,
cross-repository scope, wrong prior generation, altered resulting records,
and result records that escape the requested repository scope.

This is local consistency validation, not provider authentication or
freshness proof. A structurally correct receipt can still be fabricated by an
untrusted party. Production use still requires authenticated transport,
freshness-bound authority responses, remote atomicity, durable idempotency,
and independent verification of checkpoint signatures and rotation proofs.

24.12 Local monotonic-reference read consistency validation

The application contract now includes `validate_reference_read()`. It checks
that a read result is scoped to the requested repository instance and compares
it with a previously observed local record when one is available. It rejects
a result whose generation moves backwards, rejects a missing record after a
record was previously observed, and rejects changed contents that reuse the
same generation. An explicitly absent record is represented by `None` only
when no prior observation exists; provider failures must remain typed errors
such as `ReferenceUnavailable`, never be converted into absence.

A higher-generation result is returned as a candidate observation. This local
comparison does not authenticate the provider, prove response freshness, or
establish that the result is the authority's current state. In particular, a
stale or restored provider could replay an internally valid higher-generation
record. The contract therefore does not treat a generation increase as an
anti-replay proof or as permission to advance a Journal Pin or Checkpoint
Anchor. Production use still requires an authenticated, freshness-bound
provider response and independently validated authority recovery semantics.

Contract tests cover explicit absence, disappearance after prior observation,
cross-repository scope, prior-observation scope, generation rollback,
same-generation content changes, identical same-generation reads, and a
higher-generation candidate. These are local validation tests only; no
provider, freshness token, network client, credential, or production
integration has been added.

24.13 Nonce-bound provider freshness proof verification

The application contract now includes
`build_reference_freshness_statement()` and
`verify_reference_freshness()`. A provider freshness statement binds the
repository-instance ID, reference generation, complete canonical record
digest, caller-supplied nonce, issue time, expiry time, and schema version.
The provider signs those exact canonical bytes under the dedicated
`JARVIS_EVIDENCE_MONOTONIC_REFERENCE_FRESHNESS` domain.

Verification requires the provider public key and key ID to be supplied from
an independently trusted configuration; the response envelope cannot choose
its own trust root. It verifies the Ed25519 signature using the existing
evidence-signature verifier, then checks exact statement shape, canonical
encoding, repository and record binding, nonce equality, timezone-aware
validity timestamps, and a bounded validity window (at most 300 seconds).
The default allowed window is 60 seconds. The caller must supply a
Core-owned, timezone-aware current time.

Contract tests use only the existing ephemeral TEST-ONLY Ed25519 signer and
cover a valid proof, wrong nonce, changed record, untrusted provider key,
expired proof, future issue time, overlong validity window, and naive
verification clock. No provider key is enrolled or persisted by these tests.

This verifier narrows replay opportunities but does not by itself provide a
complete production freshness authority. The caller must generate a fresh,
unpredictable nonce for each read and enforce single-use consumption; a
reused nonce can permit replay within the validity window. The verifier does
not authenticate transport, manage provider key lifecycle/revocation, persist
nonce state, prove that the provider's own generation survived backup or
disaster recovery, or establish multi-replica consistency. An authenticated
signature proves possession of the independently pinned provider key over
the response, not that the provider's underlying state is honestly monotonic.
No network client, credentials, production provider, or external service has
been added or enabled.


24.14 Signed present/absent monotonic-reference read responses

The application contract now includes
`build_reference_read_statement()` and
`verify_reference_read_response()`. A provider read statement has an explicit
`present` or `absent` status and binds the repository-instance ID, caller
nonce, issue/expiry timestamps, and schema version. A present response also
binds the exact record generation and canonical record digest. An absent
response must contain null record-generation and record-digest fields.

The caller must verify the signed envelope against an independently trusted
provider public key and key ID before treating an absent response as evidence
that the authority has not enrolled this repository. An unsigned transport
`None`, timeout, unavailable provider, malformed response, or invalid
signature is never equivalent to absence. A signed absence after this client
has previously observed a record is rejected as a conflict rather than
silently clearing local knowledge.

Tests use only the ephemeral TEST-ONLY Ed25519 signer and cover signed
absence, signed present records, prior-observation conflict, missing proof,
wrong nonce, untrusted provider key, scope mismatch, and malformed nonce.
This remains a local verification contract: it does not add a provider,
transport authentication, nonce persistence/single-use enforcement, provider
key lifecycle, disaster-recovery monotonicity, or replica consistency. The
caller must generate an unpredictable nonce per read and consume it once.
A valid signature proves that the pinned provider key signed the response; it
does not prove that the provider's internal state survived rollback or
disaster recovery.


24.15 Typed monotonic-reference response failures

The application contract now distinguishes provider response failures with
stable subclasses of `ReferenceRejected`: authentication/signature failure,
authorization rejection, malformed response, and freshness rejection.
`ReferenceUnavailable` remains separate for transport/provider outage, while
`ReferenceConflict` represents stale state or a generation/identity conflict.
Callers can therefore fail closed without treating outage, invalid proof,
authorization denial, malformed data, and an explicit signed absence as the
same condition.

The signed read verifier classifies invalid provider signatures as
authentication rejection, malformed signed statements as malformed-response
rejection, and nonce or validity-window failures as freshness rejection.
All specialized rejection types remain catchable through the common
`ReferenceRejected` base class for compatibility. Authorization and
availability categories are contract types for future adapters; no live
provider or transport has been implemented.

Tests verify the error inheritance and representative authentication,
freshness, and malformed-statement classifications. These are local contract
tests only and do not establish remote authentication, authorization, or
provider availability.


The signed-read verifier also enforces strict JSON field types: repository and
nonce are strings, status is an explicit string, present generations are
integers (not booleans), digests are strings, and timestamps are timezone-
bearing strings. A returned record must itself belong to the requested
repository scope; a valid provider signature cannot make a cross-repository
record acceptable.


24.16 Canonical operation binding and retry semantics (local contract)

The application contract now includes ReferenceOperationRequest,
build_enrollment_request(), build_compare_and_swap_request(), and
validate_reference_receipt_for_request(). Enrollment requests bind a single
generation-one record and have no prior record identity. CAS requests bind
the complete expected record digest, prior generation, repository scope,
and exact replacement record digest; replacements must advance generation
exactly once. Each request exposes a deterministic canonical request digest
including the operation ID.

The provider contract makes retry behavior explicit: the same operation ID
and identical canonical request digest must return the same durable result;
reusing an operation ID with different content must conflict. A timeout
means commit status is unknown, not failed. Recovery must query or retry the
same operation ID with the exact same request and must not mint a new
operation ID for the same intent. Enrollment must remain one-time and
atomic; CAS must be atomic against the complete expected record, not merely
a generation number.

Tests cover generation-one enrollment, exact CAS binding, repository and
generation mismatch, deterministic idempotency digests, changed-payload
detection at the request-digest layer, and receipt binding to the exact
requested result. These are local contract tests. The repository does not
yet implement a durable operation ledger, timeout-status query, remote
provider, transport authentication, or server-side idempotency enforcement.
A locally computed request digest does not prove that a provider persisted
it, and a receipt remains unauthenticated unless independently verified by
the future provider response protocol.


24.17 Operation status and timeout recovery state model (local contract)

The local application contract now defines ReferenceOperationStatus with four
states: NOT_SUBMITTED, COMMITTED, CONFLICT, and UNKNOWN. A
ReferenceOperationStatusResponse binds every lookup result to both the
original operation ID and canonical request digest. COMMITTED requires a
receipt and resulting record, and validation checks that both match the
original request. Non-committed states must not carry commit evidence.
Reusing an operation ID with a different request digest is a conflict.

Timeouts must be treated as UNKNOWN until an authenticated, fresh status
response resolves the outcome. UNKNOWN is not permission to create a new
operation ID. NOT_SUBMITTED may permit retry only with the same operation ID
and byte-for-byte equivalent canonical request. COMMITTED is accepted only
after the returned receipt and complete resulting record match the request.
CONFLICT is terminal for that exact request attempt and requires a fresh
higher-level decision; it must not be silently retried as a new operation.

These response dataclasses and validators perform local shape and binding
checks only. They do not authenticate the provider, prove response freshness,
or prove that NOT_SUBMITTED is authoritative. A future adapter must sign and
nonce-bind status responses, persist operation-ID/request-digest/result
mappings durably, and make lookup linearizable with enrollment and CAS.
No operation ledger, status-query transport, or production provider is
implemented by this change.


24.18 Signed operation-status responses and timeout recovery

The local contract now includes a dedicated
JARVIS_EVIDENCE_MONOTONIC_REFERENCE_OPERATION_STATUS signature domain.
A status statement binds the exact operation ID, canonical request digest,
repository-instance scope, status enum, and (for COMMITTED) digests of both
the receipt and resulting record. It also binds a caller-generated nonce and
a short timezone-aware issue/expiry window. The verifier requires an
independently pinned provider public key and key ID, verifies the Ed25519
signature, enforces canonical JSON and exact fields, checks request and
response binding, and then runs the existing local committed-receipt checks.

The status domain is separate from read freshness and therefore cannot be
replayed as a signed read response. Callers must generate an unpredictable
nonce for every lookup and enforce single-use consumption. Tests use only
the ephemeral TEST-ONLY signer and cover signed UNKNOWN and COMMITTED
responses, nonce mismatch, untrusted keys, expiry, and substitution of a
different local response.

This is a verification contract, not a production provider. It does not add
a network transport, provider authentication lifecycle, durable nonce
consumption, durable idempotency ledger, linearizable remote status query,
or proof that the provider's own state survives backup/restore rollback.


24.19 Local SQLite operation idempotency ledger (prototype)

A local `SQLiteMonotonicReferenceOperationLedger` prototype now records
caller-observed operation status responses under a unique operation ID. Each
entry binds the canonical request digest and full canonical request object to
the observed status. Reusing an operation ID with different request content
is rejected. Repeating the same observation is idempotent; an UNKNOWN
observation may be updated when a later verified response resolves it, while
COMMITTED and CONFLICT are terminal in this prototype. COMMITTED records
must pass the existing local receipt/result binding validator before they
are stored.

The adapter uses a separate SQLite file, explicit transactions, FULL
synchronous mode, DELETE journaling, and a schema check. The current
contract tests cover reopen durability, idempotent repeats, changed-request
conflicts, UNKNOWN-to-COMMITTED resolution, terminal-state protection, and
repository-scope binding. The ledger stores local observations only; it does
not call the external provider and does not make the remote operation atomic
with the local SQLite transaction.

A timeout or process crash between a remote provider commit and local ledger
persistence remains UNKNOWN until a fresh, authenticated provider status
response is verified. A missing local ledger row is not authoritative
NOT_SUBMITTED. The ledger cannot resist rollback or coordinated restoration
of its own SQLite file, is not an independent monotonic trust anchor, and
does not establish production durability across filesystems or devices.
No remote provider, transport, credentials, or external service is
implemented or enabled by this prototype.

Status transition rules are monotonic for the same canonical request:
NOT_SUBMITTED may advance to UNKNOWN when that exact request is subsequently
submitted or retried, and may advance directly to a verified terminal result.
UNKNOWN may remain UNKNOWN or advance to COMMITTED / CONFLICT, but must never
regress to NOT_SUBMITTED; an earlier uncertain submission cannot be erased by
a later absence claim. COMMITTED and CONFLICT remain terminal. These are local
ledger consistency checks only and do not authenticate a provider or turn the
SQLite file into an independent authority.


### 24.20 Verify-before-persist operation-status entry point

The SQLite operation ledger now exposes
`put_verified_response(request, response, signature_envelope, ...)` as a
convenience entry point that verifies a signed operation-status response
before persisting the resulting local observation. Verification uses the
caller-supplied provider public key and key ID, the dedicated operation-status
signature domain, the exact canonical request/response binding, a
caller-supplied nonce, and a bounded validity window. The method delegates
persistence only after verification succeeds.

Contract tests use the ephemeral Ed25519 test signer and confirm that valid
responses are persisted while wrong-nonce, expired, and untrusted-key
responses leave the ledger unchanged. This is test-only cryptographic
verification; no production provider key, key lifecycle, transport
authentication, remote provider, or durable nonce-consumption service is
implemented.

This method is not an unbypassable security boundary. The lower-level
`put()` method remains available for recording caller-observed local
responses and does not itself authenticate a provider signature. Callers
that require authenticated provider observations must consistently use the
verified entry point and enforce access to their own application interfaces.
The ledger remains a local observation store, not a remote authority or an
independent anti-rollback trust anchor. Callers remain responsible for
obtaining the trusted key from an independent source and generating and
consuming unpredictable single-use nonces.


The ledger now retains the canonical signature envelope alongside a verified
status observation in the same SQLite transaction. A caller can retrieve the
envelope after reopening the database and independently re-run signature,
request-binding, nonce, and time-window verification with an independently
trusted provider key and the original verification context. Unverified
observations have no retained signature envelope. A changed status replaces
the prior envelope because the old signature does not authenticate the new
status. This retention improves auditability but does not make the local
database tamper-proof: an attacker able to rewrite the SQLite file can alter
or remove both the observation and its envelope. Expired proofs remain
historical artifacts and must not be treated as fresh authorization.


The SQLite operation ledger also retains an ordered local history of signed
status observations. Each history entry binds the canonical response snapshot
to the exact signature envelope received for that observation. Repeated
verified observations are retained separately; an unverified local status
update does not erase earlier signed evidence, and the current-envelope
accessor returns no envelope when the current projection is not authenticated
by a retained current signature. History reads validate canonical structure,
request identity, response shape, and envelope fields. Cryptographic
re-verification still requires the caller to supply the original nonce,
verification time/window, and independently trusted provider key. This
history is mutable local SQLite data, not append-only tamper evidence and not
a substitute for an independently retained audit anchor.


History integrity checks reject duplicate JSON keys, non-canonical encodings,
malformed envelopes, invalid request/response bindings, and disagreement
between the current signed projection and the final retained history entry.
These checks detect inconsistent local records; they do not make the SQLite
file append-only or protect against a privileged rewrite of the complete file.
The added history column changes the prototype schema. Existing prototype
databases with the prior schema are rejected as schema mismatches; no
automatic migration is performed. Preserve/export any needed local evidence
before recreating a development ledger.




The operation ledger read APIs now share one row-integrity validation path.
`get()`, `get_verification_envelope()`, and
`get_verification_history()` validate the canonical request binding,
current response shape, retained history response bindings, allowed history
status transitions, and agreement between the current signed projection and
the final retained signed observation. The current response is also validated
when no current signature envelope exists, so an unverified local status
projection cannot bypass the common structural checks. These are local
consistency checks; they do not cryptographically re-verify historical
signatures or establish that any observation is fresh or authoritative.

A concurrent contract test now uses two ledger instances sharing one SQLite
file: one writer appends repeated signed observations while independent
readers call all three read APIs. It checks that each API observes a valid
row snapshot and that the final current envelope matches the final history
entry. This exercises SQLite transaction/snapshot behavior on the tested
platforms only. It does not establish cross-device consistency, resistance to
whole-file rollback, or production filesystem durability. Historical
cryptographic verification still requires the original nonce and time
context, plus an independently trusted provider public key; callers must
perform that verification before treating a retained entry as authenticated.




### Retained operation-status proof re-verification

A separate helper, `verify_retained_reference_operation_status_observation()`,
now re-verifies a retained operation-status observation using an
independently supplied provider public key and expected key ID. It verifies
the Ed25519 signature, dedicated signature domain, canonical statement,
operation/request/repository binding, response digest binding, nonce shape,
and bounded signed validity interval. It can therefore validate the
historical integrity of an expired signed observation without pretending that
the observation is still fresh.

This historical verifier deliberately does not compare the signed time window
with the current clock and does not establish nonce single-use. It must not be
used to authorize a current operation or to infer current provider state.
Callers must preserve nonce-consumption records separately and use
`verify_reference_operation_status_response()` with a fresh unpredictable
nonce and current time for live status decisions. The helper also does not
provide a production provider, key lifecycle, remote transport, or
independent anti-rollback storage. Tests cover expired historical proof
verification, response substitution rejection, and rejection of an
untrusted provider key.




### Batch audit of retained operation-status history

The monotonic-reference contract now includes a batch audit helper for a
caller-supplied retained operation-status history. It resolves each envelope's
key ID against an independently supplied trusted-provider-key map, reconstructs
the typed response, and invokes the historical signature verifier for every
entry. The deterministic report records the entry index, operation ID,
observed status, key ID, verification outcome, and rejection category. One
invalid entry does not hide the outcome of other entries.

The helper audits only the supplied snapshot. It does not prove that the
history is complete, that the SQLite file has not been rolled back, that
nonces were globally single-use, or that any observation represents current
provider state. The trusted key map and nonce-consumption history must be
maintained independently. Live authorization continues to require the
freshness verifier with a newly generated nonce and current time. Tests cover
mixed valid/invalid entries and unknown provider keys.


### Deterministic export of retained operation-status audit results

The batch audit API now has a companion
`export_retained_operation_status_audit_report()` helper. It emits a
deterministic schema-versioned summary containing the exact operation request
digest, a SHA-256 digest of the caller-supplied canonical history snapshot,
per-entry audit outcomes, aggregate counts, and a digest over the report body.
The export omits provider public-key material and raw signature envelopes;
the separately retained history remains the source material for independent
cryptographic re-verification.

The export helper checks report shape, item ordering, and aggregate counts
against the supplied history length. It does not itself re-run the batch
signature audit, so callers must use the report returned by the audit helper
for the same immutable history snapshot. The report digest is an integrity
checksum only: it is not signed, externally timestamped, anchored, or a proof
that the source history is complete or current. A privileged actor able to
rewrite the source history and regenerate the report can replace both. Tests
cover deterministic output, history-digest sensitivity, omission of raw
public-key material, and rejection of inconsistent report counts.




### Duplicate nonce detection in retained-history batch audits

The batch audit now detects nonce reuse within the exact history snapshot being
audited. It extracts the nonce only after independently verifying the
observation's signature and canonical request/response binding, then compares
SHA-256 fingerprints so the report does not expose raw nonce values. The first
valid observation using a nonce can pass; subsequent valid observations using
the same nonce are rejected as malformed for this batch audit.

This is a bounded consistency check over the supplied list only. It does not
prove global or cross-process single use, detect reuse in history omitted from
the snapshot, or provide durable nonce-consumption state. Live callers must
still generate unpredictable nonces and consume them in an independently
maintained single-use store. The batch audit remains a historical integrity
tool, not a freshness or authorization decision.


### Cross-record operation-status transition audit

The retained-history batch auditor now evaluates signed observations in their
supplied order after each observation independently passes signature and
request/response binding checks. It permits repeated observations of the same
state and the forward transitions NOT_SUBMITTED to UNKNOWN/COMMITTED/CONFLICT
and UNKNOWN to UNKNOWN/COMMITTED/CONFLICT. COMMITTED and CONFLICT are terminal:
only repeated observations of the same terminal state are accepted. A
regression or terminal-state change is rejected as a conflict.

This check applies only to the supplied ordered snapshot and one exact
ReferenceOperationRequest. It does not establish that the snapshot is complete,
that provider timestamps define a globally authoritative order, or that
omitted observations do not exist. Invalid entries do not advance the local
transition state. This remains historical consistency auditing, not live
provider authorization or a production monotonicity authority.



### Audit report projection binding

The deterministic audit-report exporter now checks each report item's
operation ID, observed status, and provider key ID against the corresponding
retained history entry's visible response/envelope projection. It also
requires strict non-negative integer aggregate counts, a boolean verification
flag, and mutually consistent verified/error fields. This prevents a report
object for one history snapshot from being reused to describe a modified
snapshot or a forged per-entry projection.

This is a structural consistency check, not a re-run of cryptographic
verification. The exporter still relies on the caller to pass the report
produced by the batch auditor for the same immutable snapshot; it does not
authenticate provider keys, prove history completeness, or anchor the report
against local database rollback. The report digest remains an unkeyed
integrity checksum. Tests cover changed-history reuse and forged item
projections.


### Exported audit report verification

A read-side verifier now checks an exported operation-status audit report against
the caller-supplied request and retained history snapshot. It validates the
exact report schema, canonical report digest, request and history digests,
item ordering and shape, per-entry operation/status/key projections, and
aggregate counts. Tests include a modified history, a forged item whose
unkeyed report digest has been recomputed, and a damaged report digest.

This verifier does not repeat provider signature/freshness verification; the
caller must separately run the retained-history cryptographic auditor with
independently trusted provider keys. Because the report digest is unkeyed and
the history is caller-supplied, this does not prove snapshot completeness,
authenticity, trusted time, or resistance to coordinated local rollback.

### SQLite retained-history audit round trip

An end-to-end contract test now writes multiple signed operation-status
observations to the SQLite ledger, closes and reopens the ledger, reads the
retained history, re-runs the batch cryptographic audit with an independently
supplied test trust key, exports the audit report, and verifies that report
against the reopened history. The test uses distinct nonces and a valid
NOT_SUBMITTED/UNKNOWN-to-COMMITTED forward progression (UNKNOWN to COMMITTED).

This verifies the implemented local persistence/read/audit/export path across
a process-style reopen. It does not simulate power-loss durability on every
filesystem, establish independent nonce consumption, prove that no earlier
history was deleted, or protect against coordinated restoration or rewriting
of the SQLite file. The ledger remains a local observation prototype rather
than an independent monotonic authority.


### Local retained-history completeness limitation

The SQLite operation ledger currently stores its signed observation history as
a canonical JSON list in one mutable row. Read validation checks the surviving
entries, request/response binding, allowed status transitions, and the current
signed projection against the final retained entry. It does not maintain an
independent sequence counter, externally pinned history head, or tamper-evident
per-entry chain. Consequently, deleting a middle entry while preserving the
remaining valid entries can go undetected by the local reader and batch
cryptographic auditor. A contract test records this limitation explicitly.

This is distinct from signature validity: every surviving entry can still
have a valid provider signature even when the supplied history is incomplete.
A hash chain stored only in the same SQLite file would help detect accidental
partial edits but would not resist an actor able to rewrite the whole file and
recompute the chain. Reliable completeness and rollback detection require an
independently retained monotonic sequence/head or external authority, with
its own authenticated freshness and recovery guarantees. None is implemented
or enabled by this local prototype. Restoring an older coordinated SQLite
copy is likewise not detectable from that copy alone.



### Local retained-history hash-chain helper

A standalone `jarvis_core.retained_history_chain` helper now provides a
canonical, sequence-bound SHA-256 chain for caller-supplied JSON-object
snapshots. Each entry contains a contiguous one-based sequence, the prior
entry digest, the payload, and a digest over the canonical entry body.
Verification rejects gaps, deletion, reordering, link changes, payload
changes, malformed fields, and non-canonical JSON values. Contract tests
cover deterministic construction and these rejection cases.

This helper is not yet integrated into the SQLite operation ledger and does
not change its schema. It is a local integrity aid: an actor able to rewrite
the complete chain can recompute every unkeyed digest, and a truncated prefix
can still verify as a valid standalone chain. Completeness and rollback
detection require the expected sequence/head to be retained independently
and authenticated. The helper is not a signature, trusted timestamp, external
monotonic authority, or production anti-rollback mechanism.


The local chain helper also exposes `retained_history_chain_head()` and an
optional `expected_head_digest` verification argument. If a caller retains
the expected final digest outside the mutable history store, verification
rejects a truncated prefix or a different chain head. This only provides the
guarantee of that external pin: the helper itself does not create, authenticate,
persist, or refresh the pin. A caller must obtain the expected head from an
independent trusted store and define its update/recovery protocol. Omitting
the expected head performs structural chain verification only.


### Read-only SQLite retained-history chain export

The local SQLite operation ledger now exposes
`export_verification_history_chain(request)`. It first reads the retained
history through the existing row-integrity checks, then deterministically
wraps each retained observation in the standalone sequence-bound hash chain.
The returned export contains schema version, operation ID, canonical request
digest, chain entries, and the resulting head digest. Contract tests confirm
that the export is stable across a SQLite close/reopen, that an externally
retained head detects truncation of the exported chain, and that deleting a
middle observation then rebuilding the chain produces a different head that
fails comparison with the independently retained original head.

This is a read-only export adapter: it adds no SQLite column, table, migration,
or write path, and does not change existing database compatibility. The
exported head is only a candidate for a caller-managed independent pin. If
the source SQLite history was already incomplete before export, rebuilding
the chain simply produces a chain over the surviving observations. Without
comparing against a previously retained head outside this SQLite database,
the export cannot establish history completeness or detect rollback. The
helper does not create, authenticate, persist, or update an external pin and
does not verify provider signatures; callers must independently retain and
authenticate the head and separately re-verify signed observations.

An explicitly supplied `expected_head_digest=None` now means that the caller
has pinned an empty chain; omitting the argument means no external pin was
provided. This distinction prevents an empty-chain pin from silently acting
as an unpinned structural check.


### Pure retained-history external pin advance planner

Added `plan_retained_history_pin_advance(reference, chain_export, operation_id)`
as a pure planning step between local SQLite export and a future external
provider adapter. The SQLite export now includes the repository instance ID.
The planner validates the export schema and scope, verifies the complete local
hash chain and its declared head, then checks that the externally pinned
sequence/digest is an exact prefix of the exported chain. It rejects a local
history that is behind the pin, a fork at the pinned sequence, a substituted
head, malformed chain data, and repository scope mismatch.

If the local chain already equals the external pin, the planner returns
`None`. If the local chain extends the pin, it returns the exact expected
reference, generation+1 replacement record, and canonical compare-and-swap
request bound to the supplied operation ID. It preserves the existing
operation-specific reference namespace and anchor key identity. The namespace
is deterministically derived from the source repository instance ID and the
operation ID, so independent per-operation histories cannot collide in one
repository-wide head sequence. The reference provider must store each derived
namespace as a separate monotonic record; it must not reuse one record for
multiple operation histories. The planner performs no provider
call, network access, credential handling, SQLite write, or external state
change.

This does not yet implement a complete crash-safe coordinator. The caller
must obtain a fresh provider-authenticated reference before planning, retain
the operation ID and exact request durably before submission, and use the same
ID/request to query or retry after timeout. A provider must enforce
idempotency and atomic CAS. A successful signed receipt/status must be
independently verified before the caller treats the external pin as advanced.
The planner does not verify provider signatures, freshness, local history
signature validity, or independent key trust; those remain separate required
checks. In particular, never accept a locally cached reference as a substitute
for a fresh authenticated read when authorizing a pin advance.



### Durable local operation intent journal prototype

Added `SQLiteReferenceOperationIntentJournal` as a separate local SQLite
store for the pre-submission phase of a future external monotonic-reference
operation. Before any provider call is permitted, the caller can persist the
operation ID, canonical request and digest, complete expected reference (or
explicit absence for enrollment), exact replacement reference, timezone-aware
creation timestamp, and local phase. The journal uses `BEGIN IMMEDIATE`,
`synchronous=FULL`, `journal_mode=DELETE`, schema validation, and a unique
operation ID. Repeating the same operation ID with the same exact request and
reference pair is idempotent; reusing it with changed content is rejected.

The initial local phases are `prepared` and `submission_attempted`.
`mark_submission_attempted` must commit before the caller sends the request.
After that marker is durable, a crash or timeout must be treated as an
unknown remote outcome: recovery must query or retry only the same operation
ID and exact request, never mint a replacement ID for the same intent. The
journal does not claim that submission actually reached the provider; the
phase is a conservative local workflow marker. It deliberately does not
store provider status as verified and does not replace the existing signed
status-response verification and observation ledger.

This is a local durability prototype, not a complete coordinator or an
independent trust boundary. It does not call a provider, authenticate a
provider, resolve an unknown remote outcome, atomically commit local evidence
with a remote operation, or protect against deletion, full-file rewriting,
coordinated rollback, or restoration of an older SQLite backup. A production
coordinator still needs authenticated status lookup, idempotent provider
semantics, durable nonce consumption, explicit recovery policy, and
independently retained anti-rollback state. No network or real external
operation is enabled by this change.


### Pure operation-intent recovery planner

Added `plan_reference_operation_recovery` as a pure decision layer over a
durable local intent. A `prepared` intent yields only
`mark_attempted_then_submit_exact_request`: the caller must durably transition
the journal to `submission_attempted` before any provider request is sent.
An attempted intent with no fresh signed status yields
`query_status_for_same_operation`. It never creates a new operation ID.

When a status response is supplied, the planner itself invokes the existing
provider status signature, nonce, freshness, request-binding, and response
validation routine using an independently supplied provider public key and
key ID. A verified `not_submitted` result permits retrying only the exact
request with the same operation ID; `unknown` requires same-operation status
reconciliation; `committed` is accepted only after verification; and
`conflict` stops automatic progress. Unsigned, stale, mismatched, or
incompletely verified responses are rejected.

The planner returns a decision only. It does not call a provider, mutate the
intent journal, consume or persist nonces, or update the observation ledger.
The caller must enforce nonce single-use and transport authentication, persist
the verified observation through the existing signed-status ledger, and
coordinate local evidence retention. The local phase remains a conservative
workflow marker, not proof that a request reached the provider. This does not
yet provide an end-to-end atomic remote/local commit or crash-safe executor.


### Verified status reconciliation and replay after local commit

Added `persist_verified_operation_observation` as a local-only reconciliation
boundary. It accepts only an intent already durably marked
`submission_attempted`, verifies the provider status signature, freshness,
nonce, key identity, and exact request binding through the existing recovery
verifier, then persists the response only through
`SQLiteMonotonicReferenceOperationLedger.put_verified_response`. It does not
use the ledger's unverified `put` method and makes no provider calls.

The critical crash window is after the observation-ledger transaction commits
but before the caller receives/records its acknowledgement. Replaying the same
response and exact signature envelope is now idempotent: the ledger does not
append a duplicate history entry for an identical retained envelope. A new
freshly signed observation can still be appended as a distinct observation.
The integration test closes and reopens the ledger, replays the same signed
observation, and confirms the retained history contains exactly one entry.
Tampered signatures and intents lacking the durable attempt marker are
rejected without writing an observation.

This narrows one local crash window but does not create a distributed
transaction between the intent journal and observation ledger. A process may
still crash between independently committed databases; recovery must re-query
the provider using the same operation ID and a fresh single-use nonce, then
reconcile the newly verified response. The local databases remain subject to
coordinated rollback/deletion and are not independent anti-rollback anchors.


### Read-only startup recovery scan across local stores

Added `scan_startup_operation_recovery(journal, ledger)` to enumerate durable
pending intents and correlate each exact request with its retained local
observation history. The scan is read-only: it does not update either SQLite
database, consume nonces, query a provider, submit or retry an operation, or
treat a cached observation as current remote state.

An intent with no retained observation is classified conservatively:
`prepared` requires the durable submission-attempt marker before any send;
`submission_attempted` requires status lookup using the same operation ID.
An intent with retained observations is classified for review rather than
automatic acceptance. The scan exposes the latest locally observed status
and history count, but those are local observations only.

When the caller supplies an independently sourced provider-key map, the scan
also runs the existing historical signature and request-binding audit over
the retained history. The result reports verified/rejected counts. Historical
verification does not establish freshness, global nonce single-use, history
completeness, trusted ordering, or current provider state. Without independent
key material, signature counts remain unavailable rather than being inferred
from a prior write call or a locally stored envelope.

The scan is an inventory and planning aid, not an executor or a complete
recovery coordinator. The caller must separately obtain a fresh authenticated
provider status with a new single-use nonce before taking a live recovery
decision. No provider transport, credential handling, automatic network
request, or real external operation is introduced.


### Pure monotonic-reference startup recovery coordinator

Added `coordinate_startup_recovery(journal, ledger)` as a read-only composition
of the startup inventory and per-intent recovery planner. It emits a
request-bound plan for PREPARED intents (durable attempt marker must precede
any future submission) and SUBMISSION_ATTEMPTED intents with no local
observations (status lookup must use the original operation ID). Existing
observations are never converted into executable actions: they are routed to
review, separated into historically verified, rejected, or unverified
evidence when an independent provider-key map is supplied.

The coordinator checks that every generated plan carries the exact stored
operation ID and request digest. Its `actionable_count` is only a count of
plans that a separately authorized executor could consider; it is not
permission to execute. The coordinator performs no network access, provider
status lookup, retry, journal mutation, ledger mutation, or nonce consumption.
A retained signature can be historically valid while expired; a fresh signed
status and a fresh single-use nonce remain mandatory before any live decision.

The new coordinator tests cover prepared and attempted intents, binding of
plans to the durable request, review routing for verified observations, and
the absence of any claim of signature verification when independent key
material is not supplied. This remains a local orchestration prototype, not
a production remote-operation recovery service.


### Canonical recovery-plan bundle integrity and current-snapshot validation

Added `jarvis_core/recovery_plan_bundle.py` with deterministic
`export_recovery_plan_bundle()` and strict `import_recovery_plan_bundle()`.
The format uses canonical UTF-8 JSON, duplicate-key rejection, exact field
sets, strict enum/type checks, a 1 MiB size limit, and a SHA-256 digest over
the bundle body. The exported plan preserves operation IDs, request digests,
dispositions, action types, and evidence-review counters. At this stage only
the coordinator's unverified local actions are serializable; a plan carrying
a verified provider response is rejected rather than silently flattening
that evidence.

`verify_recovery_plan_bundle_against_current()` compares an imported bundle
with a freshly recomputed local coordinator snapshot. This detects a stale
plan when the current intent phase or retained-observation inventory changes.
A successful comparison is only equality with the supplied current local
snapshot; it does not establish that either SQLite store is complete,
authentic, or rollback-resistant.

The embedded SHA-256 digest is an unkeyed corruption check, not a signature.
An editor able to rewrite the bundle can recompute it. The bundle has no
trusted timestamp, signer identity, external monotonic pin, or execution
authorization. Importing a bundle never executes it. Any future executor must
re-read current intent and evidence state, validate the original request
binding, independently authenticate fresh provider status where applicable,
and require its own explicit authorization boundary.

Tests cover deterministic round-trip, digest tampering, duplicate keys,
non-canonical JSON, unknown fields, unsupported format, and rejection of a
bundle whose intent phase changed after export.

## Recovery plan lifecycle: local registration and one-shot claim (prototype)

The recovery-plan bundle now has a separate local lifecycle store,
`SQLiteRecoveryPlanLifecycleStore`. Registering a canonical bundle creates a
stable lifecycle record keyed by its plan digest. Re-registering the identical
bundle is idempotent. A caller may compare-and-set a registered plan from
version 1 to either `consumed` or `invalidated`; both transitions increment
the version and append a hash-linked lifecycle event in the same SQLite
transaction. A consumed or invalidated plan is terminal, and concurrent
consumption attempts have at most one winner.

“Consumed” means only that the local plan snapshot has been claimed once. It
does not submit an operation, query a provider, execute a recovery action,
authorize a user, or prove that the source intent/evidence remains current.
The caller must recompute the current recovery plan and pass its current
digest; a mismatch is rejected. The lifecycle store is a local coordination
mechanism, not a security boundary: SQLite triggers and a local hash chain do
not resist full database-file rewrite, deletion, or restoration of an older
backup. Independent anti-rollback retention remains unresolved. No production
provider, executor, transport credentials, or automatic recovery behavior is
introduced by this prototype.

### Lifecycle event-history integrity checks

The lifecycle verifier now validates the complete retained event sequence, not
only individual event hashes. It requires exact canonical event fields,
contiguous sequence and state-version values, previous-digest linkage,
timezone-aware event timestamps, the initial registration event, permitted
terminal transition types, and agreement between the final event and the
current lifecycle row (state, version, and update timestamp). The verification
read uses one SQLite snapshot transaction.

Regression tests deliberately remove an event after dropping the ordinary
append-only trigger, alter an event payload, and make the lifecycle state row
disagree with its event history. These tests demonstrate detection of local
inconsistency, not resistance to a coordinated rewrite of all rows and
recomputed hashes. A fully rewritten SQLite file can still fabricate a
self-consistent history; an independently retained head is still required for
anti-rollback assurance.


### Recovery-plan lifecycle chain export and external-pin planning

The lifecycle store now exposes a read-only event-chain export. Export first
requires the complete local lifecycle verifier to pass, then returns the
plan/lifecycle identity, current state snapshot, deterministic sequence-bound
chain, and chain head. The external-pin planner validates the exported chain
and its final event against the lifecycle snapshot. It supports an explicit
initial enrollment plan when the caller has authenticated an absence response,
a no-op when the external pin already matches, and a generation-bound CAS plan
when local history extends the pin. The external namespace is derived from
the recovery plan digest so separate plan lifecycles cannot collide.

The planner rejects a pin from another scope, a pin ahead of local history, a
forked prefix, or a modified export. It returns only the expected/replacement
reference and canonical operation request. It does not contact a provider,
write either SQLite store, persist credentials or nonces, or execute a
lifecycle action. Passing no reference means only that the caller has
independently authenticated an explicit absence response; provider
unavailability or an unauthenticated missing result must never be treated as
absence.

This is an interface/planning prototype, not an implemented external pin
service. The caller must obtain a fresh authenticated reference (or signed
absence response), enforce single-use nonce and transport authentication,
persist and reuse the exact operation ID/request across retries, and verify
the provider's signed receipt/status. The lifecycle database and its local
hash chain remain vulnerable to coordinated rewrite, deletion, and old-backup
restoration. Anti-rollback assurance exists only to the extent that a genuinely
independent provider durably retains and authenticates the pinned head; no
such production provider is implemented or enabled here.


### Read-only recovery-plan lifecycle pin reconciliation

A read-only audit layer now compares a locally exported lifecycle event chain
with a caller-supplied independent monotonic reference. It distinguishes:
authenticated absence (enrollment may be planned), an unauthenticated/missing
reference (not evidence of absence), a matching head, local history extending
the pin (CAS candidate), local history behind the pin (possible truncation or
rollback), a forked/mismatched prefix, a scope mismatch, and an invalid local
export. It validates the full event sequence, native event-digest linkage,
allowed lifecycle transitions, timezone-aware timestamps, and agreement with
the state snapshot before comparing the external head.

The audit is read-only and returns classification data only. It does not
authenticate the provider reference, prove freshness, contact a remote
service, consume a nonce, write either local database, or execute/authorize a
CAS. The caller must independently authenticate the reference or signed
absence response and enforce nonce single-use. A local-history-ahead result
is only a candidate for a separately authorized CAS; a local-history-behind
or fork result must stop automatic progression and be reviewed. This layer
does not make SQLite rollback-resistant: its assurance depends on a genuinely
independent, durable, authenticated external pin, and no production provider
is implemented or enabled.


### Canonical recovery lifecycle evidence snapshot

Added `jarvis_core/recovery_lifecycle_evidence_snapshot.py` to assemble a
read-only evidence package containing the canonical recovery-plan bundle,
lifecycle identity/state/version/timestamps, the locally verified full event
chain and head, the caller-supplied external reference projection (if any),
the explicit absence-attestation flag, and the derived pin-audit report.
The snapshot is canonical UTF-8 JSON with duplicate-key rejection on import,
strict nested bundle validation, exact field sets, a 2 MiB size bound, and an
unkeyed SHA-256 corruption digest.

Import rechecks the embedded recovery-plan bundle, verifies that lifecycle
identity and state fields agree with the exported event history, and
recomputes the pin-audit projection from the supplied reference and absence
flag. A modified audit result therefore cannot be made internally consistent
merely by recomputing the outer digest. The importer still cannot authenticate
the external reference or prove that the caller's absence-attestation flag is
truthful; those claims must be verified before snapshot construction and
remain provenance assertions in this prototype.

`verify_recovery_lifecycle_snapshot_against_current()` rebuilds the snapshot
from the current lifecycle store and caller-supplied reference context, then
compares the resulting digest. It detects changed local lifecycle state,
event history, or supplied pin context relative to the snapshot. It does not
prove that the local SQLite store is complete or rollback-resistant, that an
external reference is fresh/authentic, or that a snapshot is authorized for
execution. The digest is unkeyed, not a signature or trusted timestamp. No
provider, network, nonce store, automatic recovery, or lifecycle execution is
implemented or enabled.


### Unified recovery lifecycle evidence verification engine

Added `jarvis_core/recovery_lifecycle_verifier.py` as a read-only entry point
for imported lifecycle evidence snapshots. It delegates strict snapshot
parsing and digest checks to the snapshot importer, which also validates the
embedded recovery-plan bundle, lifecycle/event-chain agreement, and recomputed
pin-audit projection. The engine then emits a typed disposition:

- `INVALID_EVIDENCE`: malformed or internally inconsistent package.
- `LOCAL_EVIDENCE_VALID_PIN_MATCHED`: local chain agrees with supplied pin.
- `LOCAL_EVIDENCE_VALID_PIN_ADVANCE_CANDIDATE`: local chain extends supplied pin.
- `LOCAL_EVIDENCE_VALID_ENROLLMENT_CANDIDATE`: caller asserted authenticated
  absence; a separate enrollment decision may be considered.
- `LOCAL_EVIDENCE_VALID_PIN_UNVERIFIED`: no authenticated absence or pin
  observation was supplied.
- `LOCAL_EVIDENCE_VALID_PIN_CONFLICT`: pin is ahead, forked, or scoped to a
  different lifecycle; automatic advancement must stop.

The report deliberately sets `pin_authenticated_by_engine=False` for every
outcome. A structurally consistent `MonotonicReference` is still caller-
supplied data: this engine does not verify a provider signature, transport
identity, nonce single-use, freshness, or authority. Even the
`ENROLLMENT_CANDIDATE` disposition only records the caller's
`absence_authenticated` assertion; it is not proof that the assertion is
true. The verifier performs no Provider call, database write, nonce
consumption, lifecycle transition, or recovery execution. A valid report is
not execution authorization and does not provide SQLite rollback resistance.


### Repeatable recovery lifecycle verification reports

Added `jarvis_core/recovery_lifecycle_verification_report.py` to turn a
lifecycle evidence snapshot into a deterministic, portable audit report. The
report embeds the exact source snapshot, its raw-input SHA-256 digest, the
typed verification disposition, plan/lifecycle identifiers and version,
pin-consistency classification, a fixed per-check result list, explicit
limitations, and an outer canonical report digest. No wall-clock timestamp or
random identifier is inserted, so identical evidence produces identical
report bytes.

The report distinguishes checks that passed from checks that were not
performed. Snapshot structure/digest, embedded recovery-plan bundle,
lifecycle/state binding, event-history integrity, and internal pin
classification are marked passed only when the unified verifier accepts the
snapshot. External pin authentication and execution authorization are always
`not_performed`; they are not silently treated as successful checks.
Malformed source evidence can still produce a deterministic failure report,
with downstream checks marked `not_performed`.

`verify_recovery_lifecycle_verification_report()` strictly parses canonical
JSON, rejects duplicate keys and unknown fields, verifies the report digest
and embedded evidence digest, reruns the unified verifier over the embedded
snapshot, and compares the complete verification projection and check list.
Thus changing a check result and merely recomputing the unkeyed outer digest
does not produce a valid report.

The report digest is unkeyed SHA-256, not a signature, trusted timestamp, or
proof of who generated the report. The embedded evidence remains subject to
the snapshot's stated limitations: provider identity, transport
authentication, freshness, nonce single-use, independent pin authority, and
SQLite anti-rollback are not established here. A valid report is not an
execution authorization. The module is read-only and does not call providers,
write stores, consume nonces, or execute recovery.


### End-to-end local recovery evidence verification pipeline

Added `jarvis_core/recovery_evidence_pipeline.py` to compose the existing
layers in an explicit read-only order. The caller supplies both the standalone
canonical recovery-plan bundle and the lifecycle evidence snapshot. The
pipeline independently imports the bundle, imports and validates the
snapshot, requires the embedded bundle bytes to exactly equal the standalone
input, and requires both artifacts to identify the same plan digest. It then
runs the unified lifecycle verifier, builds the deterministic audit report,
and invokes the report verifier over the report's embedded snapshot before
returning.

The result records completion of the bundle, snapshot, verification, report
generation, and report re-verification stages, along with plan, snapshot, and
report digests and the final typed disposition. A bundle from another plan is
rejected even if that bundle is itself structurally valid. The returned report
is the same canonical artifact that passed re-verification.

This pipeline is local orchestration only. It does not authenticate an
external pin or provider, establish trusted time, persist or consume nonces,
write lifecycle or operation stores, call a network service, authorize a
recovery action, or execute one. Its successful result means that the
provided local artifacts are mutually bound and pass the implemented
structural and consistency checks; it does not establish independent
anti-rollback protection or production trust.


## 25. Local recovery evidence archive prototype

The read-only recovery evidence pipeline now has an optional, separately
located SQLite archive prototype in `jarvis_core/sqlite_recovery_evidence_archive.py`.
The caller supplies the database path explicitly; there is no implicit default
archive location and no runtime auto-enablement.

The archive accepts only a pipeline result that it can reproduce by rerunning
the pipeline against the exact supplied bundle and snapshot bytes. It stores
those exact inputs, the deterministic verification report, their SHA-256
digests, the disposition, and a deterministic correlation ID derived from
the plan, bundle, snapshot, and report digests. A single SQLite transaction
inserts the complete record. Repeating the same evidence is idempotent;
digest/correlation collisions with different payloads are rejected.

On retrieval, the archive checks stored byte digests and recomputes the
correlation ID. `verify_archived` then replays the complete evidence pipeline
and re-verifies the report after the archive has been closed and reopened.
The table has append-only update/delete triggers and schema checks.

This is a **local persistence and replay prototype only**:
- SQLite `FULL` synchronous mode and a transaction do not protect against
  deletion, coordinated full-database rewrite, trigger removal, or restoration
  of an older database image.
- The unkeyed digests and deterministic correlation ID are integrity checks,
  not signatures, trusted timestamps, or independent anti-rollback anchors.
- The archive does not authenticate external pins/providers, manage nonces,
  contact a provider, execute recovery, or authorize any action.
- A valid archived report remains evidence of local verification only; it is
  not an execution permit.
- The archive is separate from the lifecycle store by explicit caller path,
  but separate SQLite files alone do not establish an independent trust domain.

Tests cover exact-input replay, process-style close/reopen verification,
idempotent insertion, mismatched result rejection, append-only trigger
behavior, and digest corruption detection when a trigger is deliberately
bypassed.


## 26. Read-only archive integrity audit and report

Added `jarvis_core/recovery_evidence_archive_audit.py` as a read-only audit
layer over the local recovery-evidence archive. It enumerates locally visible
correlation IDs, reads each record, checks stored payload digests through the
archive reader, and replays the complete Bundle/Snapshot/Report verification
pipeline. The deterministic report records each visible item, its digest
projection, replay disposition, counts, and explicit limitations.

Callers may optionally supply an expected correlation-ID inventory retained
outside the archive. The audit reports missing and unexpected IDs relative to
that inventory. This is the only current mechanism in this layer for detecting
omissions: without an independently retained inventory or pinned prior report,
a deleted local row is indistinguishable from a record that never existed.

The report has a canonical unkeyed digest. The verifier recomputes the current
audit and compares the complete report, so stale reports and locally modified
report projections are rejected. This does not authenticate the inventory,
provide trusted time, or protect against coordinated rewriting of the archive
and report.

The audit is strictly read-only. It does not call external providers, update
the archive, consume nonces, change lifecycle state, authorize recovery, or
execute any operation. Its results describe local evidence consistency only.


## 27. Deterministic archive history chain and external inventory contract

Added `jarvis_core/recovery_evidence_archive_chain.py`. It constructs a
read-only, deterministic SHA-256 hash chain over all currently visible archive
records, ordered by correlation ID. Each entry commits to a continuous
sequence number, previous entry digest, and the record's correlation ID,
plan/bundle/snapshot/report digests, disposition, and archived timestamp.
The exported chain also commits to its entry count and head.

The verifier checks exact schemas, contiguous sequence numbers, previous-link
continuity, unique sorted correlation IDs, every entry digest, the final head,
and the outer chain digest. Callers may additionally supply an independently
retained expected head and/or expected correlation-ID inventory. The
current-archive verifier rebuilds the chain from local rows and compares the
complete canonical representation.

Security boundary:
- A self-contained chain detects accidental or partial edits, but an attacker
  able to rewrite the whole SQLite archive can rebuild the entire chain.
- Truncation is detectable only when the caller supplies a previously retained
  expected head or an independently retained complete ID inventory.
- The chain is deterministic over the current archive set, not a trusted
  append-time chronology; correlation-ID ordering is intentional so rebuilds
  are reproducible.
- No external inventory provider, signature, trusted timestamp, key custody,
  nonce management, or remote service is implemented.
- Chain verification is read-only and never authorizes recovery execution.

The external inventory contract is caller-owned: the caller must preserve the
expected head and/or complete correlation-ID set outside the archive's
administrative and backup boundary, authenticate that retained material
independently, and pass it into verification. A missing inventory is not
interpreted as proof that the archive is complete.


## 28. External archive inventory envelope V0.1

Added `jarvis_core/recovery_evidence_archive_inventory.py` as a portable,
canonical inventory envelope for archive history. The envelope binds:
repository instance ID, caller-supplied timezone-aware creation time, chain
format/version, entry count, sorted correlation IDs, chain head digest, full
chain digest, and an unkeyed inventory digest.

The module supports:
- Building an inventory from a structurally verified archive chain.
- Strict validation with optional caller-supplied expected repository instance
  ID and independently retained inventory digest.
- Canonical UTF-8 JSON export/import with duplicate-key and non-finite-number
  rejection, exact fields, canonical byte equality, and a 1 MiB limit.
- Comparing a full chain to the inventory's scope, IDs, count, head, and chain
  digest.

Trust boundary:
- The inventory digest is unkeyed. It detects accidental alteration only
  relative to a separately retained expected digest; it is not a signature.
- A repository instance ID is a scope label, not proof of repository identity.
- The creation timestamp is caller-supplied metadata, not trusted time.
- Import validates syntax and internal consistency only. It does not authenticate
  who created the inventory or establish freshness.
- The caller must retain the inventory bytes or expected digest outside the
  archive's administrative/backup failure domain and authenticate that source
  independently before relying on it.
- No external service, key custody, signature, network transport, nonce
  lifecycle, automatic pinning, or recovery execution is implemented.


## 29. External inventory lifecycle V0.1

Added `jarvis_core/recovery_evidence_inventory_lifecycle.py` with pure local
verification primitives for an ordered inventory lifecycle history.

A lifecycle record binds repository instance scope, positive generation,
predecessor lifecycle digest, inventory digest, creation time, entry count,
correlation-ID inventory, archive head, and archive chain digest. The first
record is generation 1 and has no predecessor. A subsequent record must
increment generation exactly once, reference the prior lifecycle digest, keep
the same repository scope, use a non-decreasing timezone-aware creation time,
and retain every previously listed correlation ID.

The read-only history auditor checks the caller-supplied ordered records,
reports invalid records/transitions and a verified head, and does not mutate
inventory or archive state.

Security boundary:
- These lifecycle records and digests are unkeyed. A party able to rewrite the
  complete history can rebuild its digests.
- The auditor cannot prove that the supplied history is complete or globally
  ordered. A missing tail is detectable only if the caller independently
  retains the expected latest lifecycle digest/generation.
- The repository instance ID and creation time are caller-supplied metadata,
  not authenticated identity or trusted time.
- The lifecycle verifier does not provide storage, locking, CAS, signatures,
  provider transport, nonce consumption, or cross-device consistency.
- This is a pure verification layer, not an automatic inventory update or
  recovery authorization mechanism.


## 30. SQLite external inventory lifecycle store prototype

Added `jarvis_core/sqlite_recovery_evidence_inventory_lifecycle.py` as an
explicit-path local persistence adapter for lifecycle records.

The store supports one-time generation-1 enrollment, transactional
`BEGIN IMMEDIATE` generation advancement, expected-generation conflict
detection, ordered history reads, read-only lifecycle audit, and canonical
history export. It requests SQLite `synchronous=FULL` and `journal_mode=DELETE`,
validates the expected table/column/trigger schema, and installs append-only
UPDATE/DELETE triggers. Concurrent advances against the same expected
generation are serialized; at most one distinct transition can win.

The store validates each persisted record and the ordered lifecycle transitions
when history is read. A missing initial generation, generation gap, invalid
predecessor link, or malformed record causes the history read to fail. Callers
may additionally compare the audit result with an independently retained
expected lifecycle digest and generation.

Security and durability boundary:
- This is a local SQLite prototype, not an independent monotonic authority.
- SQLite triggers and local hash links do not prevent full-file rewrite,
  deletion, or restoration of an older database image.
- Exported history is canonical but unsigned and unauthenticated.
- No remote provider, transport authentication, key custody, nonce lifecycle,
  cross-device consistency, backup/restore anti-rollback, or automatic recovery
  is implemented.
- The adapter only records inventory lifecycle metadata; it does not create,
  modify, or archive evidence inventory records and does not authorize recovery.


The adapter also exposes `import_inventory_lifecycle_history(payload)` for
strict bounded UTF-8/canonical-JSON import. It rejects duplicate JSON keys,
non-finite numbers, unknown envelope fields, wrong repository scope, invalid
record transitions, and non-canonical serialization. Import returns the
validated ordered records only; it does not authenticate the exporter or
establish freshness. The caller must compare the imported head with an
independently retained expected digest/generation before relying on it.


## 31. External inventory lifecycle audit and recovery classification V0.1

Added `jarvis_core/recovery_evidence_inventory_recovery.py` as a pure,
read-only comparison engine for caller-supplied local and optional backup
lifecycle histories.

The audit validates each record and the ordered generation/predecessor chain,
checks repository scope, and compares the local/backup heads with a
caller-retained expected generation and lifecycle digest. It distinguishes:
- `HEALTHY`: local head exactly matches the expected reference.
- `LOCAL_BEHIND_EXPECTED`: local history is older than the retained reference;
  an independently validated backup may be shown as a review candidate.
- `LOCAL_AHEAD_EXPECTED`: local history is newer but not yet represented by
  the retained reference.
- `FORK_OR_REWRITE`: same-generation local digest differs from the reference.
- `SCOPE_MISMATCH`, `INVALID_LOCAL_HISTORY`,
  `INVALID_BACKUP_HISTORY`, and `REFERENCE_UNAVAILABLE`.

The report includes local and backup classifications, observed head/generation,
a conservative review recommendation, and explicit flags that no recovery was
executed and no external reference was authenticated by this engine.

This is classification only. It does not restore a backup, write either
database, advance an external reference, or authorize a recovery operation.
The caller must independently authenticate and freshness-check the retained
reference and validate any backup provenance. A locally valid hash chain does
not prove complete history, authorship, trusted time, or anti-rollback. If both
local and backup copies are restored or rewritten together, only an independent
retained reference can expose the discrepancy.


Backup comparison outcomes are explicitly distinguished as
`BACKUP_BEHIND_EXPECTED`, `BACKUP_AHEAD_EXPECTED`, and
`BACKUP_FORK_OR_REWRITE`, so a stale backup is not conflated with the local
database status. These labels remain diagnostic classifications only.


## 32. Inventory recovery decision bundle V0.1

Added `jarvis_core/recovery_evidence_inventory_decision_bundle.py` to package
the caller-supplied local lifecycle history, optional backup history, external
expected head/generation assertion, and deterministic recovery-audit projection
into one canonical decision bundle.

The bundle builder recomputes the audit from the embedded inputs. The verifier
recomputes that audit again, checks exact top-level and reference fields, and
validates an unkeyed SHA-256 bundle digest. Export uses canonical UTF-8 JSON;
import enforces a 2 MiB bound, strict UTF-8, duplicate-key rejection,
NaN/Infinity rejection, exact schema, audit replay, digest verification, and
byte-for-byte canonical serialization.

The bundle is portable review evidence, not an authenticated recovery
authorization:
- The embedded expected head and generation are caller assertions. This module
  does not authenticate their source or freshness.
- The bundle digest is unkeyed and can be recomputed by an editor.
- Embedded lifecycle histories remain subject to the limitations documented
  above; the bundle cannot prove that supplied histories are complete.
- Import verifies structure, internal consistency, and deterministic audit
  replay only. It does not contact a provider, consume a nonce, restore a
  database, mutate a lifecycle store, advance an external reference, or
  authorize execution.
- A consumer must independently authenticate the retained reference and
  independently assess backup provenance before any separately authorized
  recovery workflow.


## 33. Offline inventory recovery decision verifier V0.1

Added `jarvis_core/recovery_evidence_inventory_decision_verifier.py`.
`build_inventory_recovery_decision_verification_report(payload)` imports the
canonical decision bundle through its strict importer, replays its lifecycle
audit from the included local/backup histories and external-reference assertion,
and emits a deterministic verification report bound to the source bundle digest.

The report verifier rebuilds the expected report from the original bundle bytes
and requires exact equality. The report explicitly records that external
reference authentication, recovery authorization, and recovery execution were
not performed. Invalid/noncanonical bundle bytes fail closed with a typed
verification error.

This is offline consistency verification, not independent trust establishment:
- It can replay only the histories and assertions included in the supplied
  bundle; it cannot prove those histories are complete.
- It does not authenticate the external expected head/generation or establish
  freshness. The caller must independently authenticate and freshness-check
  that reference.
- Report and bundle digests are unkeyed and do not prove authorship, trusted
  time, or protection against whole-bundle replacement.
- It does not access a provider, consume a nonce, write a store, restore data,
  authorize recovery, or execute recovery.


## 34. Inventory recovery decision comparison V0.1

Added `jarvis_core/recovery_evidence_inventory_decision_comparison.py` as a
read-only comparison engine for two canonical decision bundles. Each input is
strictly imported and its embedded lifecycle audit is replayed before
comparison. Different repository instance scopes are classified as
`SCOPE_MISMATCH` and are not merged.

For matching scopes, the comparator validates each included ordered lifecycle
history and compares lifecycle digests generation-by-generation. It reports
`IDENTICAL`, `PROGRESSION`, `REGRESSION`, `DIVERGENCE`, or
`INVALID_EVIDENCE`, together with common-prefix length, observed generations,
and correlation-ID differences. Optional backup histories are compared
separately. External expected-head/generation assertions are compared for
equality and a mismatch is reported as `REFERENCE_CONFLICT`; equality is not
treated as authentication.

The deterministic report binds both source bundle digests and has an unkeyed
comparison digest. Its verifier recomputes the complete comparison from the
original two payloads and requires exact equality.

Security boundary:
- The comparator sees only the records supplied in each bundle. It cannot
  establish that either history is complete or that either bundle is the
  latest available copy.
- Unkeyed lifecycle and bundle digests do not authenticate authorship, trusted
  time, or protection against whole-history replacement.
- External reference assertions are compared, not authenticated or
  freshness-checked. The caller must independently establish their provenance.
- Backup history comparison does not establish backup custody or provenance.
- The comparator does not call a provider, consume nonces, write stores,
  restore data, advance references, authorize recovery, or execute actions.


## 35. Multi-source inventory recovery evidence reconciliation V0.1

Added `jarvis_core/recovery_evidence_inventory_reconciliation.py`. The
reconciler accepts at least two canonical decision-bundle payloads, strictly
imports each bundle, replays each embedded audit through the offline verifier,
and compares every pair. It produces a deterministic report containing source
bundle digests, per-source audit projections, pairwise comparison reports, and
a consolidated disposition.

Consolidated dispositions:
- `RECONCILED`: supplied histories compare identically.
- `REVIEW_REQUIRED`: histories differ by progression/regression and need
  provenance review.
- `QUARANTINE_REQUIRED`: a divergent/invalid history or external-reference
  assertion conflict requires isolation from automated recovery decisions.
- `INCOMPARABLE`: repository instance scopes differ.

The report explicitly records `source_selection=NOT_PERFORMED`,
`backup_preference=NOT_INFERRED`, `external_reference_authenticated=False`,
`recovery_authorized=False`, and `recovery_executed=False`. Its verifier
recomputes the entire reconciliation from the original ordered payload list
and requires exact equality.

This is evidence coordination only:
- Pairwise comparisons are over the supplied bundle set; missing bundles cannot
  be discovered without an independently retained inventory of expected
  sources.
- Equal external reference assertions do not authenticate the reference or
  prove freshness. The caller must independently authenticate the source.
- Backup histories are compared but backup custody/provenance is not proven.
- Unkeyed digests do not establish authorship, trusted time, or whole-set
  anti-rollback protection.
- The reconciler never selects a preferred source, mutates stores, restores
  data, advances an external reference, authorizes, or executes recovery.


## 36. Inventory recovery evidence governance V0.1

Added `jarvis_core/recovery_evidence_inventory_governance.py` as a read-only
governance classification layer over one or more canonical decision bundles.
Each bundle is strictly imported and its audit projection replayed. When
multiple bundles are supplied, the existing reconciliation engine is also
recomputed and its result contributes to the aggregate state.

Per-source governance states:
- `ACCEPTED_FOR_REVIEW`: the local history matches the supplied expected
  generation/head assertion. This is explicitly not cryptographic acceptance
  or a trusted status.
- `REVIEW_REQUIRED`: the local history is ahead of or behind the supplied
  assertion, or another review disposition applies.
- `QUARANTINED`: local history is invalid, out of scope, or conflicts with
  the supplied same-generation reference.
- `INSUFFICIENT_TRUST`: no usable expected reference is supplied, so freshness
  cannot be assessed.

Optional backup history receives its own diagnostic state. Aggregate policy
uses conservative precedence: quarantine, insufficient trust, review, then
accepted-for-review. Cross-repository sets are marked incomparable when no
higher-priority source integrity issue supersedes that classification.

The report includes explicit policy-action index lists, but these are
diagnostic routing suggestions only. It sets
`retention_policy=NO_AUTOMATIC_RETENTION_OR_DELETION` and
`supersession_policy=NO_AUTOMATIC_SUPERSESSION`; source records have empty
`supersedes` and `superseded_by` lists. The verifier rebuilds the complete
report from the original ordered payloads and requires exact equality.

Security boundary:
- `ACCEPTED_FOR_REVIEW` means only that the supplied local history matches a
  caller assertion. The assertion is not authenticated and freshness is not
  established by this module.
- The input set may be incomplete; absent sources cannot be discovered without
  an independently authenticated inventory of expected sources.
- All bundle/report digests remain unkeyed. They do not prove authorship,
  trusted time, backup custody, or anti-rollback.
- No automatic evidence promotion to trusted, retention, deletion,
  supersession, restore, authorization, provider call, or execution occurs.
- A separate policy authority and authenticated evidence custody contract
  would be required before these diagnostic states could drive enforcement.


## 37. SQLite inventory evidence governance history V0.1

Added `jarvis_core/sqlite_recovery_evidence_governance.py` as a local
persistence prototype for deterministic governance report snapshots. Each
stream has a generation sequence, previous-event digest, report digest,
governance state, and caller-supplied timezone-aware creation timestamp.
Appending uses `BEGIN IMMEDIATE`, generation compare-and-swap, SQLite
`synchronous=FULL`, `journal_mode=DELETE`, and append-only UPDATE/DELETE
triggers. History reads verify exact event fields, sequence continuity,
previous-event links, event digests, report digest, and event-to-report binding.

The store supports:
- Append a freshly recomputed governance report for supplied decision bundles.
- Separate named streams so independent evidence reviews do not share a
  generation counter.
- Generation-CAS to reject stale writers.
- Restart/reopen history reads and deterministic chain audit.
- Fail-closed history verification on malformed or inconsistent persisted rows.

Limitations:
- This is a local SQLite persistence prototype, not an independent trust
  anchor. Whole-file rewrite, deletion, coordinated rewrite, or restoration of
  an older database image can defeat its local append-only controls.
- Event timestamps are caller-supplied metadata, not trusted time.
- Stored governance reports can be checked for their internal unkeyed digest
  and event binding, but cannot be replayed against original decision bundle
  bytes unless the caller separately retains and supplies those bytes.
- Hashes are unkeyed and do not authenticate the operator or policy authority.
- No automatic retention, deletion, supersession, promotion, restore,
  authorization, provider access, or execution is implemented.
- A future production design needs authenticated policy identity, externally
  retained signed checkpoints, independent anti-rollback storage, and explicit
  retention/appeal rules before governance outcomes can enforce actions.


## 38. Portable governance history verification V0.1

Added `jarvis_core/governance_history_bundle.py` to package an ordered
governance event history together with the original decision-bundle payload
bytes associated with each generation. The portable format is canonical JSON,
strictly bounded, rejects duplicate keys/non-finite values, and carries an
unkeyed outer digest.

The offline verifier checks:
- Exact bundle and event schemas, canonical encoding, and outer digest.
- Per-stream generation continuity and previous-event digest linkage.
- Event digest and event-to-report state/digest binding.
- Replays each governance report against the exact source decision-bundle
  bytes included for that generation, using the existing governance verifier.

The result explicitly reports that external custody authentication, freshness,
and history completeness have not been established. It does not access SQLite
or an external provider, authenticate a checkpoint, select a preferred history,
restore data, authorize recovery, or execute any action.

This closes a local evidence gap only when the caller supplies the original
source bytes for every history generation. It cannot prove that the supplied
history is the complete or latest history: an attacker able to replace the
entire portable bundle can recompute its unkeyed digests. A future independent
signed checkpoint and authenticated retention boundary remain necessary for
rollback/fork detection.


## 39. Portable governance history comparison V0.1

Added `jarvis_core/governance_history_comparison.py` as a read-only comparator
for two portable governance history bundles. Both inputs are independently
verified first, including their event chains and replay of each governance
report against the original source decision-bundle bytes embedded in that
history.

The comparison is performed per stream and includes both event/report
digests and the digests of the original source payloads. It classifies each
stream as:
- `IDENTICAL`: all supplied generations match.
- `LEFT_AHEAD` / `RIGHT_AHEAD`: one supplied history is an exact prefix of
  the other.
- `DIVERGENT`: a generation differs, including a changed source evidence
  payload, or multiple streams imply conflicting directions.
- `INCOMPARABLE`: a stream exists in only one supplied bundle.

The report binds the exact input bundle bytes with unkeyed SHA-256 digests and
explicitly leaves external custody authentication, freshness, completeness,
source selection, recovery authorization, and execution false.

This comparison cannot establish which history is authoritative or latest.
A longer history is not automatically more trustworthy, and a common prefix
does not prove that either supplied bundle contains every generation. An
independent authenticated checkpoint/retention source is still required for
anti-rollback and fork decisions. The comparator does not select a source,
mutate stores, restore data, or execute recovery.


## 40. Signed governance history checkpoint V0.1

Added `jarvis_core/governance_checkpoint.py`. It builds a canonical checkpoint
statement only after the portable governance history bundle passes offline
verification and source-report replay. The signed statement binds:
- An explicit caller-supplied scope identifier and checkpoint identifier.
- A caller-supplied timezone-aware creation timestamp (not trusted time).
- The exact SHA-256 digest of the portable history bundle bytes.
- The final generation, event digest, and governance report digest for each
  stream in the verified history.
- The digest of the previously retained checkpoint, or null for first use.

The module signs under the dedicated
`JARVIS_EVIDENCE_GOVERNANCE_HISTORY_CHECKPOINT` domain. Verification requires
an externally supplied public-key pin, expected key ID, expected scope, prior
checkpoint digest, and the exact history bundle bytes. It re-verifies the
history bundle and checks both its exact byte digest and all stream heads
against the signed statement before considering anchor advancement.

The injected `CheckpointAnchorStore` is advanced only after successful
signature, scope, history, and chain validation. The current
`InMemoryCheckpointAnchorStore` remains TEST ONLY and volatile; this module
does not add a production anchor provider, durable external retention,
trusted timestamp, automatic key enrollment/rotation, or recovery execution.
A caller-controlled scope string is not proof of repository identity. The
signed checkpoint can establish integrity relative to the independently
provisioned key and retained anchor only when those trust inputs are managed
outside the local history/database failure domain. No production anti-rollback
or multi-device consistency claim is made.


## 41. Read-only governance trust verification V0.1

Added `jarvis_core/governance_trust_verifier.py` to compose the portable
history verifier, signed governance checkpoint verifier, and optional
multi-source history comparator into one deterministic diagnostic projection.

The verifier:
- Replays the supplied portable governance history and its original source
  decision-bundle payloads.
- Optionally verifies a signed checkpoint against caller-supplied public-key
  pin, key ID, scope, and expected previous checkpoint digest.
- Optionally compares a second independently supplied portable history.
- Reports `TRUSTED_RELATIVE_TO_SUPPLIED_PIN`,
  `INSUFFICIENT_TRUST`, or `HISTORY_DIVERGENCE` without treating a longer
  history as automatically authoritative.
- Explicitly reports that caller-supplied pin provenance is not authenticated
  by this module, trusted time and history completeness are not established,
  and no anchor advancement or source selection occurred.

This is a read-only composition layer. It does not read or mutate an anchor
store, call an external provider, establish key custody, advance a checkpoint,
select a preferred source, authorize recovery, restore data, or execute actions.
A successful result means only that the supplied history and checkpoint
cryptographically/structurally agree relative to the trust inputs supplied by
the caller. The caller remains responsible for independently authenticating
the public-key pin, scope identity, and retained prior checkpoint digest.


## 42. Read-only governance checkpoint Anchor audit V0.1

Added `jarvis_core/governance_anchor_audit.py` as a read-only diagnostic
for a proposed signed governance checkpoint against a caller-supplied
`CheckpointAnchor` snapshot.

The audit validates the anchor's canonical Ed25519 public-key encoding and
uses the existing signed-checkpoint verifier to check key identity, signature,
scope, history bundle binding, and linkage to the retained checkpoint digest.
It can optionally compare a second supplied anchor snapshot and report a
snapshot conflict without selecting either copy.

Dispositions distinguish:
- `CONSISTENT_WITH_SUPPLIED_ANCHOR`: candidate verifies relative to the
  supplied anchor and no supplied peer conflict was observed.
- `ANCHOR_MISMATCH`: the candidate does not extend the supplied retained head,
  scope differs, or a supplied peer snapshot conflicts.
- `INVALID_CHECKPOINT`: the signed candidate fails structural, signature, or
  evidence binding validation.
- `INSUFFICIENT_ANCHOR`: no anchor snapshot was supplied.

This is not an independent anchor service. The caller-supplied anchor and peer
snapshot are not authenticated or freshness-checked by this module. A matching
snapshot does not establish independent retention or rollback resistance.
The audit does not advance an anchor, choose an authoritative peer, authorize
recovery, restore data, or execute actions. The existing in-memory anchor
adapter remains TEST ONLY.


## 43. Portable Governance Trust Verification Report V0.1

Added `jarvis_core/governance_trust_report.py`. The report builder composes
the existing portable governance-history verifier, signed-checkpoint verifier,
and read-only Anchor audit. It embeds the exact original history bundle bytes,
optional peer-history bytes, signed checkpoint, caller-supplied Anchor
snapshots, and deterministic verification projections.

The offline report verifier:
- rejects duplicate JSON keys, non-finite values, unknown/missing fields,
  non-canonical JSON, oversized payloads, and digest mismatch;
- reconstructs the embedded Anchor snapshots and re-runs the underlying
  history, signature, scope, prior-head, and peer-snapshot checks;
- requires the rebuilt canonical report bytes to exactly match the imported
  report.

The outer report digest is an unkeyed SHA-256 integrity checksum. It is not a
signature, trusted timestamp, proof of author identity, or protection against
replacement of the complete report and all embedded inputs. The caller-
supplied Anchor and peer snapshots remain unauthenticated and freshness is not
established. The report does not advance an Anchor, select a source, authorize
recovery, restore data, call a provider, or execute actions.


## 44. Governance Trust Policy Engine V0.1

Added `jarvis_core/governance_trust_policy.py`. The policy engine accepts only
a portable Governance Trust Verification Report that successfully replays
through `verify_governance_trust_report`. It then maps the verified
projections to deterministic routing outcomes:

- `MANUAL_REVIEW_REQUIRED`: history and checkpoint are consistent relative
  to the supplied pin and the supplied Anchor audit is consistent.
- `INSUFFICIENT_TRUST`: required checkpoint/Anchor trust evidence is absent.
- `QUARANTINE_REQUIRED`: supplied histories or Anchor snapshots conflict,
  or the verified projection is otherwise inconsistent/unrecognized.

The portable policy decision embeds the exact report bytes, report digest,
verification projection, policy version, decision, limitations, and an
unkeyed decision digest. Its verifier strictly parses canonical JSON and
rebuilds the policy decision from the embedded report bytes.

These are routing recommendations only. `MANUAL_REVIEW_REQUIRED` is not
approval, `QUARANTINE_REQUIRED` does not move or delete evidence, and
`INSUFFICIENT_TRUST` does not initiate enrollment. The engine never selects
an authoritative source, advances an Anchor, authorizes recovery, restores
data, calls a provider, or executes an action. Caller-supplied Anchor
provenance/freshness and independent retention remain outside this module.
The unkeyed digest cannot authenticate authorship or prevent complete
replacement of the decision bundle.


## 45. Governance Trust Policy Lifecycle V0.1

Added `jarvis_core/sqlite_governance_policy_lifecycle.py`, a local SQLite ledger for verified governance policy decisions. Registration first replays the complete portable policy decision; the ledger stores its exact bytes and decision digest. Re-registering the same exact decision is idempotent.

The lifecycle starts in `pending_review`, or `quarantined` when the policy disposition explicitly requires quarantine. A human may record one terminal transition: `reviewed`, `quarantined`, or `dismissed`. Every transition requires an expected state version, timezone-aware caller timestamp, actor label, and non-empty review note. State changes and append-only hash-chain events are committed in one SQLite transaction.

The read-only audit verifies each event's canonical encoding, sequence, previous digest, event digest, state version, and final snapshot binding. The store does not infer approval from `reviewed`; it does not authorize or execute recovery, choose a source, mutate evidence, or advance an Anchor. Actor labels and timestamps are caller-supplied and unauthenticated. SQLite triggers and unkeyed hashes do not prevent whole-file replacement, deletion, or backup rollback; this is a local prototype, not an independent trust anchor or production retention service.


## 46. Governance Policy Lifecycle Evidence Export V0.1

Added `jarvis_core/governance_policy_lifecycle_bundle.py`. The exporter packages
the exact verified policy-decision bytes, current lifecycle snapshot, ordered
lifecycle events, event-chain head, and deterministic audit projection into a
canonical portable JSON bundle. The offline verifier replays the embedded
policy decision, checks lifecycle event sequence and hash linkage, validates
the initial registration and optional single terminal transition, and binds
the final event to the exported snapshot.

The importer rejects duplicate JSON keys, non-finite values, unknown or
missing fields, non-canonical encoding, oversized payloads, invalid embedded
policy decisions, and inconsistent event/snapshot bindings. This is a
read-only evidence export and verifier: it does not access SQLite during
verification, call a provider, advance an Anchor, select a source, authorize
recovery, restore data, or execute actions.

The bundle digest and event digests are unkeyed SHA-256 values. Exported
history represents only the locally visible records at export time; it does
not establish completeness, external custody, trusted time, actor identity,
or rollback resistance. The SQLite lifecycle store remains a local prototype.


## 47. Governance Policy Lifecycle Cross-Device Comparison V0.1

Added `jarvis_core/governance_policy_lifecycle_comparison.py`. The comparison
accepts two independently verified portable lifecycle bundles and replays
both before comparing their decision scope and event histories. Outcomes are
`IDENTICAL`, `LEFT_AHEAD`, `RIGHT_AHEAD`, `DIVERGENT`, or
`INCOMPARABLE`. The report binds the exact two input bundles and records the
common semantic event prefix.

A lifecycle database's generated `lifecycle_id` is device-local and is not
treated as the cross-device decision scope. For event-prefix comparison, the
verifier compares canonical event content excluding only that local identifier;
the original bundle bytes and their bundle digests remain embedded and bound.
The decision digest remains the required shared scope identifier. This permits
two devices that independently registered the same decision to compare their
review histories without pretending their local database identifiers match.

The report is deterministic and can be replayed offline. It does not select
the longer history as authoritative, merge histories, authenticate external
custody, establish trusted time or history completeness, advance an Anchor,
authorize recovery, restore data, call a provider, or execute actions. A
matching semantic prefix is only a comparison of the supplied evidence.


## 48. Governance Policy Lifecycle Governance Audit V0.1

Added `jarvis_core/governance_policy_lifecycle_audit.py`. The aggregate audit
accepts a bounded inventory of independently exported lifecycle bundles and
optional pairwise comparison reports. Every bundle and comparison is replayed;
each comparison must refer to exact bundle bytes present in the supplied
inventory. The audit reports one of:

- `CONSISTENT_WITH_SUPPLIED_EVIDENCE`: all supplied pairwise comparisons agree.
- `PROGRESSION_REQUIRES_REVIEW`: at least one supplied history extends another.
- `DIVERGENCE_REQUIRES_QUARANTINE`: supplied histories diverge.
- `INCOMPARABLE_EVIDENCE` or `INCOMPARABLE_SCOPE`: evidence cannot be compared
  within one decision scope.
- `INSUFFICIENT_COMPARISON_EVIDENCE`: no pairwise comparison was supplied.

The report includes lifecycle states and versions, local lifecycle identifiers,
comparison summaries, and whether a human review state is present in the
supplied evidence. A review state is only a locally recorded workflow fact;
actor labels and timestamps are not authenticated. The audit is deterministic,
portable, and offline-verifiable. It does not choose an authoritative device,
infer that a longer history is complete, merge histories, advance an Anchor,
authorize recovery, restore data, call a provider, or execute actions.

All report and event digests are unkeyed SHA-256. The result establishes
consistency only relative to the exact supplied bundles and comparisons; it
does not establish external custody, trusted time, or history completeness.


## 49. Portable Governance Policy Lifecycle Audit History V0.1

Added `jarvis_core/governance_policy_lifecycle_audit_history.py` for
versioned, portable retention of audit reports. A history bundle contains an
ordered sequence of exact audit-report bytes, per-entry generation, stream ID,
caller-supplied creation label, audit digest, previous-event digest, and event
digest. Import strictly validates canonical JSON, duplicate keys, sequence
continuity, hash linkage, embedded audit replay, and exact audit-digest binding.

This is an offline portable history format, not a durable local database or
independent retention service. The stream ID and timestamps are caller supplied.
Unkeyed hashes do not authenticate authorship, custody, trusted time, or
rollback resistance; deleting or replacing the complete bundle and recomputing
its hashes is not prevented. Completeness is not established beyond the exact
entries supplied. No provider, external Anchor, database mutation, source
selection, recovery authorization, or execution is performed.


## 50. SQLite Governance Policy Lifecycle Audit History Persistence V0.1

Added `jarvis_core/sqlite_governance_policy_lifecycle_audit_history.py`.
The local SQLite store persists complete, already-verified portable audit
history snapshots. Append uses `BEGIN IMMEDIATE`, SQLite `synchronous=FULL`,
DELETE journaling, a per-stream expected-generation CAS, and an exact
byte-semantic prefix check: a new snapshot must extend the previously stored
history by exactly one generation and preserve every prior event. The store
also appends a local event record with its own hash link in the same
transaction. Reads replay the portable history verifier and bind the snapshot
to the local event-chain head; close/reopen verification is covered by tests.

This is a local persistence prototype only. SQLite append-only triggers and
unkeyed event digests do not prevent a privileged actor from rewriting,
deleting, or restoring the complete database file. The store is not an
independent monotonic reference, external retention service, or trusted
timestamp source. It does not authenticate custody, establish history
completeness, select an authoritative device, authorize recovery, restore data,
call a provider, or execute actions.


## 51. Governance Audit History Cross-Device Reconciliation V0.1

Added `jarvis_core/governance_policy_lifecycle_audit_reconciliation.py`.
The reconciler verifies both portable audit-history bundles, replays every
embedded audit report, and compares generation-by-generation semantic audit
projections. Device-local stream IDs, exact bundle-byte digests, and history
event-chain digests are not treated as semantic identity; each input's own
history chain and embedded evidence must still independently verify. The
comparison binds the exact original input bytes in a canonical report and
supports `IDENTICAL`, `LEFT_AHEAD`, `RIGHT_AHEAD`, `DIVERGENT`, and
`INCOMPARABLE_SCOPE` outcomes.

A longer history is reported as ahead, not as authoritative or complete.
Divergent histories are reported for human review; no automatic winner is
selected. The reconciler is offline and read-only. It does not merge histories,
mutate either SQLite store, advance an external Anchor, restore data, authorize
recovery, call providers, or execute actions. Unkeyed digests do not establish
external custody, trusted time, or rollback resistance.


## 52. Governance Audit History Conflict Review Plan V0.1

Added `jarvis_core/governance_policy_lifecycle_audit_conflict_plan.py`.
The planner accepts only a reconciliation report that passes the existing
offline verifier, then replays its two embedded audit histories and produces
a canonical, portable review plan. It identifies scope mismatches, unpaired
generations, and generation-level semantic differences; each item carries a
review classification and a suggested human-review action. The plan embeds
the exact reconciliation bytes and can be independently replay-verified.

The output is a decision-support artifact, not a resolution. It never chooses
a device, merges histories, modifies a store, restores evidence, authorizes
recovery, calls a provider, or executes an action. Review recommendations do
not authenticate reviewer identity or establish trusted time. Unkeyed
digests and caller-supplied history remain insufficient for external custody,
completeness, and anti-rollback guarantees.


## 53. Governance Audit History Resolution Workflow V0.1

Added `jarvis_core/governance_audit_history_resolution_workflow.py`.
The workflow composes the existing offline audit-history verifier,
cross-device reconciliation, and conflict-review planner into one portable
artifact. It preserves both exact source histories, embeds the replayable
reconciliation and conflict plan, and exposes a deterministic workflow state.
Without a human review record the state is `PENDING_HUMAN_REVIEW`.

An optional human review record may capture a decision
(`ACKNOWLEDGE`, `REQUEST_MORE_EVIDENCE`, `KEEP_SEPARATE`, `ESCALATE`,
or `CLOSE_WITHOUT_RESOLUTION`), a reviewer label, a timezone-aware
caller-supplied timestamp, and a note. The record is evidence of supplied
text only: reviewer identity, review authority, and trusted time remain
unauthenticated. The offline verifier replays both histories, rebuilds the
reconciliation and conflict plan, validates the review record, and exact
compares the complete canonical workflow bytes.

This is a portable read-only review workflow, not an execution workflow.
It does not select an authoritative device, merge histories, modify stores,
restore evidence, advance Anchors, authorize recovery, or execute actions.
Unkeyed digests do not provide external custody, completeness, or anti-rollback
guarantees.


## 54. Governance Audit Resolution Review Lifecycle V0.1

Added `jarvis_core/sqlite_governance_audit_resolution_lifecycle.py`, a
local SQLite lifecycle ledger for verified portable audit-history resolution
workflows. Registration first replays the complete workflow and stores its
exact bytes under the verified workflow digest. Re-registering the same exact
workflow is idempotent.

Review decisions are appended with an expected-version compare-and-set:
`ACKNOWLEDGE`, `REQUEST_MORE_EVIDENCE`, `KEEP_SEPARATE`, `ESCALATE`,
and `CLOSE_WITHOUT_RESOLUTION`. The ledger maps these to explicit review
states, increments the version, and appends a hash-linked event in the same
SQLite transaction. A closed review lifecycle is terminal. Reads replay the
original workflow, verify the complete event sequence and hash links, and bind
the final event to the current snapshot. Tests cover idempotent registration,
stale-version rejection, multiple review events, close-terminal behavior, and
close/reopen audit verification.

This is a local persistence prototype. Reviewer labels and timestamps are
caller-supplied and unauthenticated; a recorded decision does not establish
reviewer identity, authority, or recovery approval. SQLite append-only triggers
and unkeyed hashes do not prevent whole-file rewrite, deletion, or backup
rollback. The store does not select an authoritative device, merge histories,
modify source evidence, advance an Anchor, authorize recovery, call providers,
or execute actions.


## 55. Portable Governance Audit Resolution Lifecycle Bundle V0.1

Added `jarvis_core/governance_audit_resolution_lifecycle_bundle.py`.
A lifecycle can now be exported with the exact original resolution workflow,
current lifecycle snapshot, and complete ordered review-event chain. The
offline verifier replays the embedded source workflow, validates event
schemas and sequence/hash links, checks terminal-close semantics, binds the
final event to the snapshot, verifies the bundle digest, and requires
canonical JSON. Verification does not require SQLite.

The bundle is portable evidence of the locally recorded review lifecycle,
not authenticated reviewer approval. Reviewer labels, caller timestamps,
external custody, trusted time, and history completeness remain unverified.
Unkeyed digests do not prevent whole-bundle replacement or rollback. The
exporter and verifier do not select authoritative devices, merge histories,
modify stores, advance Anchors, authorize recovery, or execute actions.


## 56. Governance Audit Resolution Lifecycle Cross-Device Comparison V0.1

Added `jarvis_core/governance_audit_resolution_lifecycle_comparison.py`.
The comparison accepts two independently verified portable lifecycle bundles,
replays both source workflows and event chains, then compares ordered review
events while excluding device-local lifecycle IDs from semantic equality.
The exact workflow digest defines comparison scope; differing workflow
digests are classified as `INCOMPARABLE_SCOPE`.

For a shared scope, outcomes are `IDENTICAL`, `LEFT_AHEAD`, `RIGHT_AHEAD`,
or `DIVERGENT`, with the common semantic event prefix. The deterministic
comparison embeds both exact input bundles and can be replayed offline.
Tests cover identical histories with different local IDs, progression,
divergence, scope mismatch, and tampering.

This is read-only comparison only. It does not select an authoritative device,
merge review histories, resolve conflicts, modify either store, authenticate
reviewer identity or trusted time, authorize recovery, or execute actions.


## 57. Governance Audit Resolution Lifecycle Governance Audit V0.1

Added `jarvis_core/governance_audit_resolution_lifecycle_audit.py`.
The aggregate audit accepts a bounded inventory of portable resolution-review
lifecycle bundles and optional pairwise comparison reports. It independently
replays each lifecycle bundle and comparison, and requires every comparison
to reference exact bundle digests present in the supplied inventory. It
summarizes lifecycle states, versions, comparison outcomes, and review needs.

Dispositions include `CONSISTENT_WITH_SUPPLIED_EVIDENCE`,
`PROGRESSION_REQUIRES_HUMAN_REVIEW`,
`DIVERGENCE_REQUIRES_HUMAN_REVIEW`,
`INCOMPARABLE_SCOPE`, `INCOMPARABLE_COMPARISON_EVIDENCE`, and
`INSUFFICIENT_COMPARISON_EVIDENCE`. The portable report embeds exact source
bundles and comparison bytes and is independently replay-verifiable offline.

The aggregate audit is diagnostic only. It does not treat a longer history
as authoritative or complete, select a device, merge histories, authenticate
reviewers or trusted time, establish external custody, authorize recovery,
or execute actions. Unkeyed digests do not provide anti-rollback protection.


## 58. Governance Audit Resolution Decision Record V0.1

Added `jarvis_core/governance_audit_resolution_decision.py` for a portable,
offline-verifiable record of a human decision over an aggregate resolution
lifecycle audit. The record embeds the exact audit bytes, binds the audit
digest and disposition, records a bounded reviewer label, timezone-aware
caller timestamp, decision category, and rationale, and computes a canonical
record digest. Verification replays the embedded aggregate audit and rebuilds
the complete decision record.

Supported decision categories are `ACKNOWLEDGE_FINDINGS`,
`REQUEST_MORE_EVIDENCE`, `RETAIN_BOTH_AND_ESCALATE`,
`KEEP_HISTORIES_SEPARATE`, and `CLOSE_REVIEW_WITHOUT_RESOLUTION`.
There is deliberately no decision that selects an authoritative device,
approves data restoration, or authorizes recovery.

The reviewer label and timestamp are supplied values, not authenticated
identity, authority, or trusted time. The unkeyed digest is not a signature
or external retention guarantee. The decision record does not merge
histories, modify evidence, advance an Anchor, authorize recovery, or execute
actions. It records a review decision only.


## 59. Portable Governance Audit Resolution Decision History V0.1

Added `jarvis_core/governance_audit_resolution_decision_history.py`. The
portable history format stores an ordered sequence of exact, independently
verified decision-record payloads. Each generation binds the decision-record
digest, caller-supplied creation timestamp, previous event digest, and its own
canonical event digest. The history head and complete bundle digest are
verified offline by replaying every embedded decision record and its
underlying aggregate audit evidence.

The verifier enforces exact schemas, canonical JSON, duplicate-key rejection,
non-finite-number rejection, generation continuity, hash-chain linkage,
decision payload binding, bounded entry count, and bounded total size. The
format is portable and read-only; it does not depend on SQLite or external
services.

Stream identifiers and timestamps remain caller supplied. Unkeyed hashes do
not authenticate authorship, reviewer identity, authority, external custody,
trusted time, or anti-rollback. The history proves only the exact ordered
entries supplied; a longer history is not necessarily authoritative or
complete. No source is selected, histories are not merged, and no recovery is
authorized or executed.


## 60. Governance Audit Resolution Decision History Cross-Device Comparison V0.1

Added `jarvis_core/governance_audit_resolution_decision_comparison.py`.
The comparison independently verifies both portable decision-history bundles,
then compares ordered semantic decision projections across distinct stream IDs.
The semantic projection includes the decision category, audit disposition,
evidence inventory counts, and rationale; device-local stream identifiers,
timestamps, and byte-level audit bundle differences do not alone create a
semantic conflict. Both exact source histories remain embedded and digest-bound.

Outcomes are `IDENTICAL`, `LEFT_AHEAD`, `RIGHT_AHEAD`, and `DIVERGENT`,
with the common semantic prefix. The comparison is deterministic, portable,
offline-verifiable, and read-only. It does not choose an authoritative history,
merge or rewrite records, authenticate reviewer identity or authority, establish
external custody or trusted time, authorize recovery, or execute actions.
A longer history is not necessarily authoritative or complete.


## 61. Governance Audit Resolution Decision History Reconciliation V0.1

Added `jarvis_core/governance_audit_resolution_decision_reconciliation.py`.
The reconciler accepts between two and 32 portable decision histories, verifies
each complete history, requires distinct stream identifiers, and constructs
and re-verifies every pairwise comparison. The report embeds the exact source
history bytes and exact pairwise comparison reports, with deterministic
ordering, per-source digest bindings, and an overall digest.

Overall dispositions are `CONSISTENT_WITH_SUPPLIED_HISTORIES`,
`PROGRESSION_REQUIRES_HUMAN_REVIEW`, and
`DIVERGENCE_REQUIRES_HUMAN_REVIEW`. A consistent result means only that the
supplied pairwise semantic comparisons agree; it is not proof of completeness,
authority, reviewer identity, or external custody. The reconciler is offline
and read-only: it does not select an authoritative device, merge or rewrite
histories, authorize recovery, or execute actions. The portable report uses
unkeyed digests and caller-supplied source metadata, so it does not establish
trusted time or anti-rollback.


## 62. Governance Decision Reconciliation Review Lifecycle V0.1

Added `jarvis_core/sqlite_governance_decision_reconciliation_lifecycle.py`.
The local SQLite prototype registers only a successfully replay-verified portable
decision reconciliation. Registration is idempotent for the exact reconciliation
bytes. A review transition uses an expected-state-version compare-and-set and
writes the new snapshot and append-only hash-linked event in one
`BEGIN IMMEDIATE` transaction. Review outcomes are acknowledge reconciliation,
request more evidence, keep histories separate, escalate, or close without
resolution. Closure is terminal.

The store verifies the embedded reconciliation before reads and replays its
local event chain, including sequence, previous digest, canonical event body,
and final snapshot binding. It uses SQLite FULL synchronous mode and DELETE
journaling as a local durability prototype. It does not authenticate reviewer
identity, authority, or timestamps; a recorded acknowledgement is not approval
to select a source or recover data. Local SQLite, triggers, and unkeyed hashes
do not protect against whole-file rewrite, deletion, or backup rollback.
No provider, external anchor, merge, restore, recovery authorization, or
execution is implemented.


## 63. Portable Governance Decision Reconciliation Review Lifecycle Bundle V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_bundle.py`.
The exporter packages the exact portable reconciliation bytes, lifecycle
snapshot, and ordered local review-event chain. The offline verifier replays
the embedded reconciliation, verifies the event sequence and previous-digest
links, validates registration/review transitions and terminal closure, binds
the final event to the snapshot, and checks the canonical bundle digest.

This is an evidence portability and replay format, not an independent trust
anchor. Reviewer identity, authority, and trusted time remain unauthenticated;
external custody, history completeness, and anti-rollback are not established.
The verifier uses no SQLite, provider, or external service and performs no
merge, source selection, restore, recovery authorization, or execution.


## 64. Governance Decision Reconciliation Review Lifecycle Cross-Device Comparison V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_comparison.py`.
The comparator independently verifies both portable lifecycle bundles and
compares their ordered semantic review events only when they bind the exact
same reconciliation digest. Device-local lifecycle identifiers are retained
as source metadata but excluded from semantic equality.

Outcomes are `IDENTICAL`, `LEFT_AHEAD`, `RIGHT_AHEAD`, `DIVERGENT`, and
`INCOMPARABLE_SCOPE`. The report embeds both exact bundle payloads and can be
replayed offline. It is read-only: it does not merge histories, select an
authoritative device, modify source records, authorize recovery, or execute
actions. Reviewer identity, trusted time, external custody, completeness, and
anti-rollback remain unestablished.


## 65. Governance Decision Reconciliation Lifecycle Governance Audit V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_audit.py`.
The read-only auditor accepts a bounded inventory of portable lifecycle
bundles and pairwise comparison reports. It replays every bundle and
comparison, requires each comparison to reference exact bundle digests in the
inventory, rejects duplicate pairs, and requires complete pairwise coverage
before it can report consistency.

Dispositions include `CONSISTENT_WITH_SUPPLIED_EVIDENCE`,
`PROGRESSION_REQUIRES_HUMAN_REVIEW`,
`DIVERGENCE_REQUIRES_HUMAN_REVIEW`, `INCOMPARABLE_SCOPE`,
`INCOMPARABLE_COMPARISON_EVIDENCE`, and
`INSUFFICIENT_COMPARISON_EVIDENCE`. The portable report embeds the exact
source bytes and is rebuilt by the offline verifier. Consistency is relative
only to the supplied evidence; it does not establish history completeness,
external custody, trusted time, reviewer identity, or authoritative device.
No history is merged or modified, no source is selected, and no recovery is
authorized or executed.


## 66. Governance Decision Reconciliation Lifecycle Audit History V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history.py`.
The portable history builder accepts an ordered list of exact governance audit
report bytes, verifies each report before inclusion, and creates a bounded,
generation-numbered event chain. Every event binds its audit digest, exact
base64 payload, caller-supplied timezone-aware timestamp, prior event digest,
and stream identifier. The history head and complete canonical bundle receive
unkeyed SHA-256 digests.

The offline verifier rejects duplicate JSON keys, non-finite values,
non-canonical encoding, malformed generations, broken previous-digest links,
invalid embedded audit reports, and audit-payload digest mismatches. It
replays each embedded audit report and returns the verified generation
projection.

This is a portable evidence-history format, not a trusted timestamp or
independent monotonic anchor. Stream identity and timestamps are caller
supplied; external custody, completeness, authorship, and anti-rollback are
not established. A longer history is not presumed authoritative. No database,
provider, device selection, merge, restore, recovery authorization, or
execution is involved.


## 67. Governance Decision Reconciliation Lifecycle Audit History Cross-Device Comparison V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_comparison.py`.
The comparator independently verifies both portable audit-history bundles and
replays every embedded audit report. It derives generation-level semantic
projections from reconciliation scope, lifecycle states and versions,
pairwise dispositions, and comparison-prefix lengths. Device-local stream IDs,
timestamps, lifecycle IDs, and raw local bundle digests are not treated as
semantic identity.

Outcomes are `IDENTICAL`, `LEFT_AHEAD`, `RIGHT_AHEAD`, `DIVERGENT`, and
`INCOMPARABLE_SCOPE`. The report embeds both exact source history payloads
and is rebuilt by the offline verifier. It is read-only and does not select an
authoritative history, merge or modify records, or authorize or execute
recovery. A longer history is not presumed authoritative; external custody,
trusted time, completeness, and anti-rollback remain unestablished.


## 68. SQLite Governance Decision Reconciliation Lifecycle Audit History Persistence V0.1

Added `jarvis_core/sqlite_governance_decision_reconciliation_lifecycle_audit_history.py`.
The local SQLite store accepts only a fully replay-verified portable audit
history. Each append must add exactly one generation and preserve the exact
previous portable event prefix. A per-stream expected-generation CAS, snapshot
update, and local store-event append are committed in one `BEGIN IMMEDIATE`
transaction. The store uses SQLite `synchronous=FULL`, DELETE journaling,
integrity checks, and append-only UPDATE/DELETE triggers for its event table.

Read APIs replay the portable history, bind the snapshot to the local event
head, and verify the complete local event sequence after close/reopen. This
remains a local durability prototype: an actor able to replace, delete, or
restore the entire SQLite file can defeat the local chain and triggers.
Unkeyed hashes and append-only triggers are not an independent anti-rollback
anchor. Caller timestamps are not trusted time. The store does not provide
external custody, select authoritative devices, merge histories, or authorize
or execute recovery.


## 69. Governance Decision Reconciliation Audit History Governance Audit V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_audit.py`.
The offline governance auditor accepts a bounded inventory of portable
decision-reconciliation lifecycle audit histories and pairwise cross-device
history comparisons. It replays every history and comparison, requires each
comparison to reference the exact history bytes in the supplied inventory,
rejects duplicate pairs, and requires complete pairwise coverage before it
reports consistency.

Dispositions include `CONSISTENT_WITH_SUPPLIED_EVIDENCE`,
`PROGRESSION_REQUIRES_HUMAN_REVIEW`,
`DIVERGENCE_REQUIRES_HUMAN_REVIEW`,
`INCOMPARABLE_COMPARISON_EVIDENCE`, and
`INSUFFICIENT_COMPARISON_EVIDENCE`. The portable report embeds the exact
source history and comparison payloads and is independently replay-verifiable
offline. Consistency is relative only to the supplied evidence; it does not
establish history completeness, external custody, trusted time, authorship,
or an authoritative device.

The auditor is read-only. It does not select an authoritative history, merge
or modify records, restore data, advance an Anchor, call providers, authorize
recovery, or execute actions. Unkeyed digests do not provide anti-rollback
protection, and a longer history is not presumed authoritative.


## 70. Governance Decision Reconciliation Audit History Decision Record V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision.py`.
The module creates a portable decision record over a verified
Governance Decision Reconciliation Audit History Governance Audit. It embeds
the exact audit bytes, binds the audit digest, disposition, history and
comparison counts, and records a bounded decision category, reviewer label,
timezone-aware caller timestamp, and rationale. The offline verifier replays
the embedded governance audit, rebuilds every binding, rejects duplicate JSON
keys and non-finite values, and requires canonical JSON.

Supported decisions are `ACKNOWLEDGE_FINDINGS`,
`REQUEST_MORE_EVIDENCE`, `RETAIN_BOTH_AND_ESCALATE`,
`KEEP_HISTORIES_SEPARATE`, and `CLOSE_REVIEW_WITHOUT_RESOLUTION`.
There is deliberately no decision category that selects an authoritative
history, approves restoration, or grants execution authority.

Reviewer labels and timestamps are supplied values, not authenticated
identity, decision authority, or trusted time. The record digest is an
unkeyed integrity checksum, not a signature or external retention guarantee.
The decision captures review text only: it does not merge or modify histories,
advance an Anchor, call providers, authorize recovery, or execute actions.


## 71. Governance Decision Reconciliation Audit History Decision History V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_history.py`.
The portable history builder accepts an ordered sequence of exact,
independently verified audit-history governance decision records. Each
generation binds its decision-record digest, exact base64 payload,
caller-supplied timezone-aware timestamp, previous event digest, and
canonical event digest. The history head and complete bundle receive
unkeyed SHA-256 digests.

The offline verifier replays every embedded decision record and its complete
governance audit, checks exact schemas, duplicate-key and non-finite-value
rejection, generation continuity, event-chain linkage, decision payload
binding, history head, and canonical JSON. Entry count and total payload size
are bounded.

Stream identifiers and timestamps remain caller supplied. Decision records
contain unauthenticated reviewer labels and authority claims; the history
does not authenticate authorship, decision authority, external custody,
trusted time, completeness, or anti-rollback. A longer history is not
necessarily authoritative. The format is read-only and does not select a
history, merge records, advance an Anchor, authorize recovery, or execute
actions.


## 72. Governance Decision Reconciliation Audit History Decision History Cross-Device Comparison V0.1

Added `jarvis_core/governance_decision_reconciliation_lifecycle_audit_history_decision_comparison.py`.
The comparator independently verifies both portable decision histories and
replays every embedded decision record and governance audit. It compares
ordered semantic decision projections across distinct stream identifiers.
The projection includes decision category, audit disposition, evidence
inventory counts, missing-pair count, and rationale; device-local stream IDs,
timestamps, reviewer labels, and byte-level audit differences do not alone
create semantic divergence.

Outcomes are `IDENTICAL`, `LEFT_AHEAD`, `RIGHT_AHEAD`, and
`DIVERGENT`, with a common semantic prefix. The deterministic report embeds
both exact source histories and is replay-verifiable offline. This is
read-only comparison: it does not select an authoritative history, merge or
rewrite records, authenticate reviewer identity or authority, establish
external custody or trusted time, authorize recovery, or execute actions.
A longer history is not necessarily authoritative or complete.
