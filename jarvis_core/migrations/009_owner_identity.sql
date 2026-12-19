-- Version 009: Core owner public-key identities and replay-resistant auth challenges.
-- Private keys are never stored in SQLite. They must remain in OS-protected storage.
CREATE TABLE core_owner_identities (
    owner_id          TEXT PRIMARY KEY,
    algorithm         TEXT NOT NULL CHECK (algorithm='ed25519'),
    public_key_b64    TEXT NOT NULL CHECK (length(public_key_b64)=44),
    key_fingerprint   TEXT NOT NULL UNIQUE CHECK (
        length(key_fingerprint)=71 AND substr(key_fingerprint,1,7)='sha256:'
        AND substr(key_fingerprint,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    status            TEXT NOT NULL CHECK (status IN ('active','revoked')),
    created_at        TEXT NOT NULL,
    created_by        TEXT NOT NULL,
    revoked_at        TEXT,
    revoked_by        TEXT,
    CHECK ((status='active' AND revoked_at IS NULL AND revoked_by IS NULL)
        OR (status='revoked' AND revoked_at IS NOT NULL AND revoked_by IS NOT NULL))
);
CREATE UNIQUE INDEX idx_core_owner_single_active
    ON core_owner_identities(status) WHERE status='active';
CREATE TRIGGER trg_core_owner_identity_key_immutable
BEFORE UPDATE OF owner_id,algorithm,public_key_b64,key_fingerprint,created_at,created_by
ON core_owner_identities
BEGIN
    SELECT RAISE(ABORT, 'owner identity key material is immutable');
END;
CREATE TRIGGER trg_core_owner_identity_no_delete
BEFORE DELETE ON core_owner_identities
BEGIN
    SELECT RAISE(ABORT, 'owner identity records are retained');
END;

CREATE TRIGGER trg_core_owner_identity_no_reactivation
BEFORE UPDATE OF status ON core_owner_identities
WHEN OLD.status='revoked' OR NEW.status!='revoked'
BEGIN
    SELECT RAISE(ABORT, 'owner identity revocation is irreversible');
END;

CREATE TABLE owner_auth_challenges (
    challenge_id       TEXT PRIMARY KEY,
    owner_id           TEXT NOT NULL,
    nonce_sha256       TEXT NOT NULL CHECK (length(nonce_sha256)=64),
    challenge_json     TEXT NOT NULL CHECK (json_valid(challenge_json)),
    issued_at          TEXT NOT NULL,
    expires_at         TEXT NOT NULL,
    consumed_at        TEXT,
    outcome            TEXT CHECK (outcome IN ('authenticated','rejected','expired')),
    FOREIGN KEY (owner_id) REFERENCES core_owner_identities(owner_id) ON DELETE RESTRICT,
    CHECK ((consumed_at IS NULL AND outcome IS NULL)
        OR (consumed_at IS NOT NULL AND outcome IS NOT NULL))
);
CREATE INDEX idx_owner_auth_challenges_expiry
    ON owner_auth_challenges(owner_id, expires_at, consumed_at);
CREATE TRIGGER trg_owner_auth_challenge_immutable
BEFORE UPDATE ON owner_auth_challenges
WHEN NOT (
    OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL
    AND NEW.challenge_id=OLD.challenge_id
    AND NEW.owner_id=OLD.owner_id
    AND NEW.nonce_sha256=OLD.nonce_sha256
    AND NEW.challenge_json=OLD.challenge_json
    AND NEW.issued_at=OLD.issued_at
    AND NEW.expires_at=OLD.expires_at
)
BEGIN
    SELECT RAISE(ABORT, 'owner auth challenge immutable except one-time consumption');
END;
CREATE TRIGGER trg_owner_auth_challenge_no_delete
BEFORE DELETE ON owner_auth_challenges
BEGIN
    SELECT RAISE(ABORT, 'owner auth challenge history is retained');
END;
