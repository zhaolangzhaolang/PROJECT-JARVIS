-- Version 003: Core-owned skill registry and session permission grants.
-- All registrations start staged/pending_review. Activation requires a later
-- trusted verifier workflow; no caller-supplied boolean can enable a skill.
CREATE TABLE skill_registry (
    skill_id             TEXT NOT NULL,
    skill_version        TEXT NOT NULL,
    manifest_json        TEXT NOT NULL CHECK (json_valid(manifest_json)),
    manifest_digest      TEXT NOT NULL CHECK (
        length(manifest_digest)=71 AND substr(manifest_digest,1,7)='sha256:'
        AND substr(manifest_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    publisher_kind       TEXT NOT NULL CHECK (publisher_kind IN ('builtin','first_party','third_party')),
    source_ref           TEXT NOT NULL,
    verification_status  TEXT NOT NULL CHECK (verification_status IN ('pending_review','verified','rejected')),
    lifecycle_status     TEXT NOT NULL CHECK (lifecycle_status IN ('staged','enabled','disabled','revoked')),
    created_by           TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    PRIMARY KEY (skill_id, skill_version),
    CHECK (lifecycle_status='staged' OR verification_status='verified')
);
CREATE INDEX idx_skill_registry_lifecycle
    ON skill_registry(skill_id, lifecycle_status, verification_status);

CREATE TABLE session_permission_grants (
    grant_id          TEXT PRIMARY KEY,
    session_id        TEXT NOT NULL,
    permission_type   TEXT NOT NULL,
    scope             TEXT NOT NULL,
    granted_by        TEXT NOT NULL,
    granted_at        TEXT NOT NULL,
    revoked_by        TEXT,
    revoked_at        TEXT,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE RESTRICT,
    CHECK ((revoked_by IS NULL AND revoked_at IS NULL)
        OR (revoked_by IS NOT NULL AND revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX idx_session_grants_active_unique
    ON session_permission_grants(session_id, permission_type, scope)
    WHERE revoked_at IS NULL;
CREATE INDEX idx_session_grants_session_active
    ON session_permission_grants(session_id, revoked_at);
