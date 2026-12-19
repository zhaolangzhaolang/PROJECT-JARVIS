-- Version 005: one-time, least-privilege execution capabilities.
-- Only token hashes are persisted; bearer token material is returned once by Core.
CREATE TABLE execution_capabilities (
    capability_id       TEXT PRIMARY KEY,
    invocation_id       TEXT NOT NULL UNIQUE,
    approval_id         TEXT NOT NULL,
    token_hash          TEXT NOT NULL UNIQUE CHECK (
        length(token_hash)=64 AND token_hash NOT GLOB '*[^0-9a-fA-F]*'
    ),
    snapshot_digest     TEXT NOT NULL CHECK (
        length(snapshot_digest)=71 AND substr(snapshot_digest,1,7)='sha256:'
        AND substr(snapshot_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    skill_id            TEXT NOT NULL,
    skill_version       TEXT NOT NULL,
    operation           TEXT NOT NULL,
    target_ref          TEXT NOT NULL,
    parameters_digest   TEXT NOT NULL,
    data_scope_digest   TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('issued','consumed','revoked','expired')),
    issued_at           TEXT NOT NULL,
    consumed_at         TEXT,
    FOREIGN KEY (invocation_id) REFERENCES skill_invocations(invocation_id) ON DELETE RESTRICT,
    FOREIGN KEY (approval_id) REFERENCES approvals(approval_id) ON DELETE RESTRICT,
    CHECK ((status='consumed' AND consumed_at IS NOT NULL)
        OR (status<>'consumed' AND consumed_at IS NULL))
);
CREATE INDEX idx_execution_capabilities_status_expiry
    ON execution_capabilities(status, expires_at);
