# Core Owner Identity and Authentication Design

Status: cryptographic foundation, Windows key-vault adapter and Core-internal enrollment coordinator implemented; trusted desktop IPC, runtime request middleware, recovery and rotation remain incomplete.

## 1. Security objective

JARVIS must distinguish the human owner from a caller that merely supplies an owner ID. A string such as `reviewer_id="owner"` is an audit label, not proof of identity and not authorization.

The owner identity boundary must be enforced inside the trusted Core service. Models, skills, workers, browser content and remote plugins never receive owner authority.

## 2. Selected first version

Use one active local owner identity backed by an Ed25519 public/private key pair.

- SQLite stores only the public key, its Core-computed SHA-256 fingerprint, identity status and lifecycle timestamps.
- The private key is never stored in SQLite, project files, logs, Git or skill processes.
- On Windows, private-key protection must use Windows Credential Manager / DPAPI (or another reviewed OS-backed vault). The exact storage adapter remains to be implemented and tested on the user's Windows host.
- The database permits only one active owner key at a time. Revocation is irreversible. A replacement key is a new identity and requires a deliberate local recovery/enrollment procedure.
- The first owner enrollment must happen through a trusted local first-run/bootstrap flow, not an unauthenticated HTTP endpoint. Bootstrap material must be generated locally, shown once, stored only as a hash, expire, and be consumed once. The bootstrap service and UX are not implemented yet.

## 3. Authentication protocol

1. Core confirms that the requested owner identity exists and is active.
2. Core generates a cryptographically random 32-byte nonce and a unique challenge ID.
3. Challenge payload is canonical JSON with a fixed domain and audience:
   - `domain = JARVIS_OWNER_AUTH_CHALLENGE`
   - `audience = jarvis-core-owner-auth-v1`
   - owner ID, challenge ID, nonce, issue time and expiry.
4. The owner device signs the exact payload bytes with its Ed25519 private key.
5. Core verifies the signature against the enrolled public key and recomputes the public-key fingerprint.
6. Core consumes the challenge exactly once in a database transaction. Expired, already consumed, revoked-owner, mismatched or invalid challenges fail closed.
7. A successful proof may create a short-lived in-memory authenticated principal in the Core process. A future persistent session/token design must use opaque random tokens, store only hashes, enforce expiry/revocation, and never treat a caller-provided owner ID as authentication.

Challenge TTL is capped at 180 seconds. Payloads are domain-separated to prevent signatures from being reused for other JARVIS protocols or audiences.

## 4. Schema and code foundation now present

- `database/009_owner_identity.sql`
  - `core_owner_identities`: immutable public-key identity; one active identity; revocation cannot be reversed; rows cannot be deleted.
  - `owner_auth_challenges`: canonical challenge record, nonce hash, expiry and one-time consumption outcome. Challenge content is immutable; only the first consumption transition is permitted.
- `jarvis_core/owner_identity.py`
  - strict canonical Base64 and length checks;
  - SHA-256 public-key fingerprint;
  - bounded, timezone-aware challenge creation;
  - canonical, domain-separated challenge payload;
  - Ed25519 signature verification.
- `tests/test_owner_identity.py`
  - signature success and cross-challenge replay rejection;
  - fingerprint mismatch;
  - malformed key/signature;
  - bounded TTL and timezone validation;
  - single-active-owner schema;
  - immutable key material and irreversible revocation;
  - one-time challenge consumption.

## 5. Explicitly not implemented

This foundation is not yet a complete login or access-control system.

- No owner enrollment/bootstrap service or user-facing setup flow.
- No Windows Credential Manager / DPAPI private-key adapter.
- No repository API to persist, consume and audit authentication challenges.
- No authenticated principal/session object or request middleware.
- No role/permission authorization gate integrated with `record_skill_owner_review`.
- No recovery or key-rotation workflow.
- No user-facing review screen.

Until these exist, the owner-review repository method remains an internal storage primitive and must not be exposed as a public endpoint or treated as proof of owner authorization.

## 6. Required security tests before exposing owner actions

- Bootstrap is available only on first-run local setup; token is high entropy, hashed at rest, one-time and short-lived.
- Two concurrent bootstrap or challenge redemption attempts cannot both succeed.
- Invalid signature, expired challenge, revoked identity, wrong audience/domain and replay all fail closed and are audited.
- Challenge is consumed on every terminal attempt so invalid signatures cannot be tried repeatedly against the same nonce.
- Audit failure prevents authenticated session creation.
- Owner key rotation/revocation invalidates active sessions.
- Remote clients cannot reach bootstrap-only operations.
- No private key, bootstrap token, raw challenge nonce or bearer token appears in logs or audit payloads.

## 7. Next implementation step

Implement the repository-level challenge issue/redeem transaction and mandatory audit, then a short-lived authenticated principal in the Core service. Only after those tests pass should the review API accept a Core-authenticated owner principal.

## 8. Repository transaction layer implemented

- `SQLiteTaskRepository.issue_owner_auth_challenge` verifies an active enrolled owner, persists a random challenge, and writes mandatory audit in one `BEGIN IMMEDIATE` transaction. The Core-generated challenge ID is inserted into the audit target by the repository; the caller cannot predict or choose it.
- `SQLiteTaskRepository.redeem_owner_auth_challenge` re-reads challenge and owner state under the write transaction, verifies canonical JSON, fixed audience/domain, nonce hash, owner/challenge/time binding, active identity, expiry, public-key fingerprint and Ed25519 signature.
- Valid, invalid-signature and expired attempts consume the challenge exactly once and append a matching audit record in the same transaction. A consumed challenge cannot be replayed.
- Audit failure rolls back challenge insertion or consumption. A revoked owner cannot receive a new challenge.
- CI Run `50513288569`: Linux 236 tests passed (15 Windows-only skips); Windows 236 tests passed.
- The repository returns an authentication result, not yet a reusable authenticated session/principal. No endpoint or skill is authorized by this result automatically.

## 9. Short-lived Core principal and privileged review gate

- Added `jarvis_core/owner_auth.py`: `OwnerAuthenticationService` wraps repository challenge issue/redemption. It creates an in-memory immutable `AuthenticatedPrincipal` only after the repository reports successful signature verification.
- Principal lifetime is five minutes. It contains owner ID, in-memory session ID, authentication time and expiry; it is not stored in SQLite and is not passed to models, skills or workers.
- Added `record_skill_owner_review_as_owner` as the privileged repository entry point. It requires a live principal, derives reviewer identity from that principal (not a caller-supplied reviewer string), requires the audit actor to match, and rechecks the active owner identity inside the same write transaction as the review.
- Raw persistence was made a private repository primitive. Revoking the owner key invalidates an existing principal for privileged review immediately, even before its five-minute expiry.
- Tests cover successful principal creation, no principal on invalid signature, expiry, forged audit actor and key revocation invalidating a principal.
- CI Run `50513755078`: Linux 242 tests passed (15 Windows-only skips); Windows 242 tests passed.
- Trust boundary: the principal is an in-process Core object. Do not expose constructors or repository internals to untrusted plugins, models, workers, or remote callers. No network/API session middleware exists yet.

## 10. Challenge time-window hardening

- Redemption now rejects a challenge before its recorded `issued_at` time. A premature attempt is terminally consumed as rejected and audited, rather than leaving a reusable nonce.
- Added a regression test for pre-issuance redemption. Regression test passed on Linux and Windows in CI Run `50513875349`.

## 11. Enrollment and Windows key-storage design

- Added `docs/OWNER_ENROLLMENT_AND_KEY_STORAGE_DESIGN.md` as a threat-modelled design for local-only first-run enrollment, Windows Credential Manager storage, explicit local confirmation, compensating cleanup, and recovery/rotation.
- Bootstrap is explicitly not a remote registration endpoint. Preferred future transport is a current-user ACL-protected Windows named pipe; loopback HTTP is not trusted merely because it is local.
- Private key material must never enter SQLite, audit, logs, model context, skills or workers. Core stores only the public key and fingerprint.
- This is design only. No enrollment service, UI, Credential Manager adapter or recovery flow has been implemented.
- Hardened `AuthenticatedPrincipal` with an in-process seal: ordinary caller-constructed dataclass instances do not pass `require_active_owner`. This is a defense against accidental construction, not an OS/process security boundary; untrusted code must not run inside the Core trust boundary.
- The owner principal/review changes and documentation CI runs `50513981540` and adjacent runs succeeded. Principal-seal change is newer and its CI must be checked before claiming it passes.

## 12. Key-vault abstraction foundation

- Added `jarvis_core/key_vault.py`: Core-only `KeyVault` protocol and explicitly non-production `InMemoryKeyVault` test double.
- CI Run `50514716885`: Linux 245 passed (15 Windows-only skips); Windows 245 passed.
- This does not store production keys. Windows Credential Manager integration and local enrollment remain outstanding.

## 13. Windows Credential Manager implementation

- Added `jarvis_core/windows_credential_vault.py` using native Credential Manager APIs through ctypes. Current-user Generic Credential, target bound to public-key fingerprint, no plaintext fallback.
- Added cross-platform adapter contract tests and real Windows-runner write/read/delete integration coverage.
- CI Run `50515058601`: Linux and Windows jobs succeeded; 251 tests on each platform.
- The adapter is not yet connected to first-run enrollment or application startup. No enrollment UI, recovery or key rotation exists.

## 14. First-owner enrollment coordinator

- Added atomic repository registration of the first public owner key plus mandatory audit. Any prior identity row, including revoked, closes enrollment permanently.
- Added Core-internal enrollment coordinator: generate Ed25519 key, store in KeyVault, read back and re-derive public key, request local fingerprint confirmation, then register public identity.
- Failure before DB commit triggers compensating vault deletion; cleanup failure is surfaced explicitly.
- CI Run `50515382163`: Linux and Windows jobs succeeded; 258 tests on each platform.
- No trusted desktop gate, named-pipe IPC, UI or startup integration exists. This is not yet an operational first-run setup flow.

## 15. Windows named-pipe IPC transport foundation

- Added fixed-name Windows named-pipe server primitives with current-user + LocalSystem DACL, remote-client rejection, first-instance anti-squatting, single message-mode instance, bounded messages and expected PID verification.
- Added strict UTF-8 JSON parsing and cross-platform transport contract tests; Windows CI exercises native pipe creation and first-instance exclusion.
- CI Run `50515989175`: Linux and Windows succeeded; 267 tests per platform.
- No desktop launcher, authenticated process handle pinning, request dispatcher, overlapped I/O, deadlines, UI or enrollment integration exists. The transport remains a tested foundation only.
