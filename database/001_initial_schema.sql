-- PROJECT JARVIS SQLite initial schema proposal
-- Version: 0.1 / Migration: 001
-- Status: design draft only; not yet executed against a database.
-- Core is the only component allowed to write these tables.

PRAGMA foreign_keys = ON;

BEGIN IMMEDIATE;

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
    target_digest        TEXT NOT NULL CHECK (length(target_digest) = 64),
    parameters_digest    TEXT NOT NULL CHECK (length(parameters_digest) = 64),
    data_scope_digest    TEXT NOT NULL CHECK (length(data_scope_digest) = 64),
    expires_at           TEXT NOT NULL,
    status               TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired','revoked','consumed')),
    consumed_at          TEXT,
    created_at           TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE RESTRICT,
    FOREIGN KEY (step_id) REFERENCES task_steps(step_id) ON DELETE RESTRICT,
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

-- Migration runner must insert the actual checksum and timestamp only after
-- the complete migration succeeds. Do not use this draft checksum as runtime data.
COMMIT;

-- Notes:
-- 1. SQLite JSON functions (json_valid) must be available in the selected build.
-- 2. Enable PRAGMA foreign_keys = ON for every connection, not only migration.
-- 3. Approval consumption must be a short transaction using a conditional UPDATE
--    from approved to consumed; exactly one caller may observe one changed row.
-- 4. Never hold a DB transaction open while calling a model, network service or skill.
-- 5. Do not auto-replay running/interrupted steps after restart; reconcile first.
-- 6. Append-only event/audit behavior must be enforced by Core APIs and tests;
--    production may add defensive UPDATE/DELETE triggers after retention policy is defined.
