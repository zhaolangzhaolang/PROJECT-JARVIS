-- PROJECT JARVIS SQLite initial schema proposal
-- Version: 0.1 / Migration: 001
-- Status: design draft; execute only through the Core migration runner.
-- The migration runner owns the transaction and inserts schema_migrations
-- (version, name, checksum, applied_at) in that same transaction.
-- Apply each statement individually inside BEGIN IMMEDIATE; do not use executescript.
-- Core is the only component allowed to write these tables.

CREATE TABLE schema_migrations (
    version         INTEGER PRIMARY KEY CHECK (version > 0),
    name            TEXT NOT NULL,
    checksum        TEXT NOT NULL CHECK (length(checksum) = 64),
    applied_at      TEXT NOT NULL
);

CREATE TABLE sessions (
    session_id      TEXT PRIMARY KEY,
    source          TEXT NOT NULL CHECK (source IN ('desktop_text','desktop_voice','mobile','api')),
    privacy_mode    TEXT NOT NULL CHECK (privacy_mode IN ('standard','private','local_only')),
    created_at      TEXT NOT NULL,
    last_active_at  TEXT NOT NULL
);

CREATE TABLE requests (
    request_id          TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL,
    user_goal           TEXT NOT NULL CHECK (length(user_goal) BETWEEN 1 AND 20000),
    user_goal_ref       TEXT,
    constraints_json    TEXT NOT NULL CHECK (json_valid(constraints_json)),
    created_at          TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE RESTRICT
);

CREATE TABLE tasks (
    task_id          TEXT PRIMARY KEY,
    request_id       TEXT NOT NULL UNIQUE,
    status           TEXT NOT NULL CHECK (status IN (
        'queued','understanding','planning','awaiting_approval','ready',
        'running','verifying','paused','failed','cancelled','completed'
    )),
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    deadline         TEXT,
    version          INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK (cancel_requested IN (0,1)),
    FOREIGN KEY (request_id) REFERENCES requests(request_id) ON DELETE RESTRICT
);

CREATE TABLE task_steps (
    step_id             TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL,
    ordinal             INTEGER NOT NULL CHECK (ordinal >= 0),
    skill_id            TEXT NOT NULL,
    skill_version       TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN (
        'pending','ready','running','verifying','succeeded','failed',
        'paused','cancelled','unknown','interrupted'
    )),
    input_json          TEXT NOT NULL CHECK (json_valid(input_json)),
    result_json         TEXT CHECK (result_json IS NULL OR json_valid(result_json)),
    attempt_count       INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    idempotency_key     TEXT NOT NULL UNIQUE,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    UNIQUE (task_id, ordinal),
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE RESTRICT
);

CREATE INDEX idx_task_steps_task_status ON task_steps(task_id, status);

CREATE TABLE task_events (
    event_id         TEXT PRIMARY KEY,
    task_id          TEXT NOT NULL,
    step_id          TEXT,
    sequence         INTEGER NOT NULL CHECK (sequence > 0),
    event_type       TEXT NOT NULL,
    actor_type       TEXT NOT NULL CHECK (actor_type IN ('user','core','model','skill','system')),
    actor_id         TEXT NOT NULL,
    timestamp        TEXT NOT NULL,
    payload_json     TEXT NOT NULL CHECK (json_valid(payload_json)),
    correlation_id   TEXT NOT NULL,
    UNIQUE (task_id, sequence),
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE RESTRICT,
    FOREIGN KEY (step_id) REFERENCES task_steps(step_id) ON DELETE RESTRICT
);

CREATE INDEX idx_task_events_task_sequence ON task_events(task_id, sequence);

CREATE TABLE approvals (
    approval_id          TEXT PRIMARY KEY,
    task_id              TEXT NOT NULL,
    step_id              TEXT NOT NULL,
    skill_id             TEXT NOT NULL,
    operation            TEXT NOT NULL,
    target_ref           TEXT NOT NULL,
    target_digest        TEXT NOT NULL CHECK (length(target_digest) = 71 AND substr(target_digest,1,7) = 'sha256:' AND substr(target_digest,8) NOT GLOB '*[^0-9a-fA-F]*'),
    parameters_digest    TEXT NOT NULL CHECK (length(parameters_digest) = 71 AND substr(parameters_digest,1,7) = 'sha256:' AND substr(parameters_digest,8) NOT GLOB '*[^0-9a-fA-F]*'),
    data_scope_digest    TEXT NOT NULL CHECK (length(data_scope_digest) = 71 AND substr(data_scope_digest,1,7) = 'sha256:' AND substr(data_scope_digest,8) NOT GLOB '*[^0-9a-fA-F]*'),
    expires_at           TEXT NOT NULL,
    status               TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired','revoked','consumed')),
    approved_by          TEXT,
    approved_at          TEXT,
    consumed_at          TEXT,
    created_at           TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE RESTRICT,
    FOREIGN KEY (step_id) REFERENCES task_steps(step_id) ON DELETE RESTRICT,
    CHECK (
      (status IN ('approved','consumed') AND approved_by IS NOT NULL AND approved_at IS NOT NULL)
      OR (status NOT IN ('approved','consumed') AND approved_by IS NULL AND approved_at IS NULL)
    ),
    CHECK (
      (status = 'consumed' AND consumed_at IS NOT NULL)
      OR (status <> 'consumed' AND consumed_at IS NULL)
    )
);

CREATE INDEX idx_approvals_task_step ON approvals(task_id, step_id, status);

CREATE TABLE audit_events (
    audit_id           TEXT PRIMARY KEY,
    task_id            TEXT,
    step_id            TEXT,
    actor_type         TEXT NOT NULL,
    actor_id           TEXT NOT NULL,
    action             TEXT NOT NULL,
    target_ref         TEXT,
    policy_decision    TEXT NOT NULL CHECK (policy_decision IN ('allowed','denied','approval_required','not_applicable')),
    approval_ref       TEXT,
    result             TEXT NOT NULL,
    error_code         TEXT,
    timestamp          TEXT NOT NULL,
    correlation_id     TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE RESTRICT,
    FOREIGN KEY (step_id) REFERENCES task_steps(step_id) ON DELETE RESTRICT,
    FOREIGN KEY (approval_ref) REFERENCES approvals(approval_id) ON DELETE RESTRICT
);

CREATE INDEX idx_audit_events_task_time ON audit_events(task_id, timestamp);

CREATE TABLE artifacts (
    artifact_id       TEXT PRIMARY KEY,
    relative_path     TEXT NOT NULL UNIQUE,
    sha256            TEXT NOT NULL CHECK (length(sha256) = 64),
    size_bytes        INTEGER NOT NULL CHECK (size_bytes >= 0),
    media_type        TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    retention_class   TEXT NOT NULL
);

-- Runtime requirements:
-- 1. Set PRAGMA foreign_keys = ON on every connection and verify it returns 1.
-- 2. Verify json_valid is available before applying this migration.
-- 3. Migration runner computes SHA-256 over these exact file bytes, begins an
--    IMMEDIATE transaction, applies statements one by one, inserts migration
--    metadata, and commits. On any error it rolls back everything.
-- 4. Approval consumption: conditional UPDATE status='consumed', consumed_at=?
--    WHERE approval_id=? AND status='approved' AND expires_at>?; require rowcount=1.
--    The UPDATE and corresponding audit event must commit in one short transaction.
-- 5. Never hold a DB transaction open while calling a model, network service or skill.
-- 6. Do not auto-replay running/interrupted steps after restart; reconcile first.
-- 7. Append-only event/audit behavior must be enforced by Core APIs and tests;
--    defensive UPDATE/DELETE triggers require a separately defined retention policy.
