-- Version 006: trusted skill provenance evidence and publisher trust roots.
-- Public verification keys only. Private signing keys must never enter this database.
-- Verification records are immutable; trust-root status changes require append-only events.
CREATE TABLE skill_trust_roots (
    key_id              TEXT PRIMARY KEY,
    publisher_id        TEXT NOT NULL,
    algorithm           TEXT NOT NULL CHECK (algorithm='ed25519'),
    public_key_b64      TEXT NOT NULL,
    key_fingerprint     TEXT NOT NULL UNIQUE CHECK (
        length(key_fingerprint)=71 AND substr(key_fingerprint,1,7)='sha256:'
        AND substr(key_fingerprint,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    status              TEXT NOT NULL CHECK (status IN ('trusted','revoked')),
    valid_from          TEXT NOT NULL,
    valid_until         TEXT,
    created_by          TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    revoked_by          TEXT,
    revoked_at          TEXT,
    CHECK ((status='trusted' AND revoked_by IS NULL AND revoked_at IS NULL)
        OR (status='revoked' AND revoked_by IS NOT NULL AND revoked_at IS NOT NULL))
);
CREATE TABLE skill_trust_root_events (
    event_id            TEXT PRIMARY KEY,
    key_id              TEXT NOT NULL,
    event_type          TEXT NOT NULL CHECK (event_type IN ('trust_root.added','trust_root.revoked')),
    actor_id            TEXT NOT NULL,
    occurred_at         TEXT NOT NULL,
    evidence_json       TEXT NOT NULL CHECK (json_valid(evidence_json)),
    FOREIGN KEY (key_id) REFERENCES skill_trust_roots(key_id) ON DELETE RESTRICT
);
CREATE INDEX idx_skill_trust_root_events_key ON skill_trust_root_events(key_id, occurred_at);
CREATE TRIGGER trg_skill_trust_root_identity_immutable
BEFORE UPDATE OF publisher_id, algorithm, public_key_b64, key_fingerprint, valid_from, created_by, created_at
ON skill_trust_roots
BEGIN
    SELECT RAISE(ABORT, 'trust root identity is immutable');
END;
CREATE TRIGGER trg_skill_trust_root_no_delete
BEFORE DELETE ON skill_trust_roots
BEGIN
    SELECT RAISE(ABORT, 'trust roots are retained for audit');
END;
CREATE TRIGGER trg_skill_trust_root_events_no_update
BEFORE UPDATE ON skill_trust_root_events
BEGIN
    SELECT RAISE(ABORT, 'trust root events are append-only');
END;
CREATE TRIGGER trg_skill_trust_root_events_no_delete
BEFORE DELETE ON skill_trust_root_events
BEGIN
    SELECT RAISE(ABORT, 'trust root events are append-only');
END;

CREATE TABLE skill_provenance_records (
    provenance_id           TEXT PRIMARY KEY,
    skill_id                TEXT NOT NULL,
    skill_version           TEXT NOT NULL,
    manifest_digest         TEXT NOT NULL CHECK (
        length(manifest_digest)=71 AND substr(manifest_digest,1,7)='sha256:'
        AND substr(manifest_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    artifact_digest         TEXT NOT NULL CHECK (
        length(artifact_digest)=71 AND substr(artifact_digest,1,7)='sha256:'
        AND substr(artifact_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    signature_algorithm    TEXT NOT NULL CHECK (signature_algorithm='ed25519'),
    signer_key_id           TEXT NOT NULL,
    signed_statement_json   TEXT NOT NULL CHECK (json_valid(signed_statement_json)),
    signature_b64           TEXT NOT NULL,
    release_id              TEXT NOT NULL,
    source_uri              TEXT,
    source_commit           TEXT,
    dependency_lock_digest  TEXT,
    attestation_digest      TEXT,
    verifier_id             TEXT NOT NULL,
    verifier_version        TEXT NOT NULL,
    decision                TEXT NOT NULL CHECK (decision IN ('verified','rejected')),
    findings_json           TEXT NOT NULL CHECK (json_valid(findings_json)),
    evidence_digest         TEXT NOT NULL CHECK (
        length(evidence_digest)=71 AND substr(evidence_digest,1,7)='sha256:'
        AND substr(evidence_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    verified_at             TEXT NOT NULL,
    created_at              TEXT NOT NULL,
    FOREIGN KEY (skill_id, skill_version)
        REFERENCES skill_registry(skill_id, skill_version) ON DELETE RESTRICT,
    FOREIGN KEY (signer_key_id) REFERENCES skill_trust_roots(key_id) ON DELETE RESTRICT,
    UNIQUE (skill_id, skill_version, artifact_digest, manifest_digest)
);
CREATE INDEX idx_skill_provenance_skill
    ON skill_provenance_records(skill_id, skill_version, decision);
CREATE TRIGGER trg_skill_provenance_no_update
BEFORE UPDATE ON skill_provenance_records
BEGIN
    SELECT RAISE(ABORT, 'provenance records are immutable');
END;
CREATE TRIGGER trg_skill_provenance_no_delete
BEFORE DELETE ON skill_provenance_records
BEGIN
    SELECT RAISE(ABORT, 'provenance records are retained for audit');
END;

ALTER TABLE skill_registry ADD COLUMN artifact_digest TEXT
    CHECK (artifact_digest IS NULL OR (
        length(artifact_digest)=71 AND substr(artifact_digest,1,7)='sha256:'
        AND substr(artifact_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ));
ALTER TABLE skill_registry ADD COLUMN provenance_id TEXT
    REFERENCES skill_provenance_records(provenance_id) ON DELETE RESTRICT;
