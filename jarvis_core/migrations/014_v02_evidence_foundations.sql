-- Version 014: additive foundations for V0.2 live evidence.
-- Preserve V0.1 table shapes and reader semantics. Revision zero means legacy or
-- not yet upgraded; this migration does not grant V0.2 authority to existing rows.
-- New V0.2 APIs must explicitly write revision 1 and must bind all mutations,
-- events and audit records in one short Core-owned transaction.

-- Session lifecycle is kept in a side table so positional V0.1
-- INSERT INTO sessions VALUES(?,?,?,?,?) callers remain compatible.
CREATE TABLE session_lifecycle (
    session_id TEXT PRIMARY KEY
        REFERENCES sessions(session_id) ON DELETE RESTRICT,
    lifecycle_state TEXT NOT NULL
        CHECK (lifecycle_state IN ('legacy_unknown','active','closed','expired')),
    lifecycle_revision INTEGER NOT NULL DEFAULT 0
        CHECK (lifecycle_revision >= 0),
    observed_at TEXT
);
INSERT INTO session_lifecycle(session_id,lifecycle_state,lifecycle_revision,observed_at)
SELECT session_id,'legacy_unknown',0,NULL FROM sessions;

CREATE TABLE session_lifecycle_events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL
        REFERENCES sessions(session_id) ON DELETE RESTRICT,
    lifecycle_revision INTEGER NOT NULL CHECK (lifecycle_revision >= 1),
    from_state TEXT NOT NULL
        CHECK (from_state IN ('legacy_unknown','active','closed','expired')),
    to_state TEXT NOT NULL
        CHECK (to_state IN ('active','closed','expired')),
    actor_id TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 256),
    observed_at TEXT NOT NULL,
    evidence_json TEXT NOT NULL CHECK (json_valid(evidence_json)),
    UNIQUE(session_id,lifecycle_revision),
    CHECK (
        (from_state='legacy_unknown' AND to_state='active')
        OR (from_state='active' AND to_state IN ('closed','expired'))
    )
);
CREATE INDEX idx_session_lifecycle_events_session
    ON session_lifecycle_events(session_id,lifecycle_revision);
CREATE TRIGGER trg_sessions_create_legacy_lifecycle
AFTER INSERT ON sessions
BEGIN
    INSERT INTO session_lifecycle(session_id,lifecycle_state,lifecycle_revision,observed_at)
    VALUES(NEW.session_id,'legacy_unknown',0,NULL);
END;

CREATE TRIGGER trg_session_lifecycle_transition_one_way
BEFORE UPDATE ON session_lifecycle
WHEN NOT (
    NEW.session_id=OLD.session_id
    AND NEW.lifecycle_revision=OLD.lifecycle_revision+1
    AND NEW.observed_at IS NOT NULL
    AND (
        (OLD.lifecycle_state='legacy_unknown' AND NEW.lifecycle_state='active')
        OR (OLD.lifecycle_state='active' AND NEW.lifecycle_state IN ('closed','expired'))
    )
)
BEGIN SELECT RAISE(ABORT,'session lifecycle transition is invalid'); END;
CREATE TRIGGER trg_session_lifecycle_event_matches_state
BEFORE INSERT ON session_lifecycle_events
WHEN NOT EXISTS (
    SELECT 1 FROM session_lifecycle
    WHERE session_id=NEW.session_id
      AND lifecycle_state=NEW.to_state
      AND lifecycle_revision=NEW.lifecycle_revision
      AND observed_at=NEW.observed_at
)
BEGIN SELECT RAISE(ABORT,'session lifecycle event must match committed state'); END;

CREATE TRIGGER trg_session_lifecycle_events_no_update
BEFORE UPDATE ON session_lifecycle_events
BEGIN SELECT RAISE(ABORT,'session lifecycle events are append-only'); END;
CREATE TRIGGER trg_session_lifecycle_events_no_delete
BEFORE DELETE ON session_lifecycle_events
BEGIN SELECT RAISE(ABORT,'session lifecycle events are append-only'); END;
CREATE TRIGGER trg_session_lifecycle_no_delete
BEFORE DELETE ON session_lifecycle
BEGIN SELECT RAISE(ABORT,'session lifecycle evidence is retained'); END;

-- Revision zero preserves all existing V0.1 task-step proposals.
ALTER TABLE task_steps ADD COLUMN proposal_revision INTEGER NOT NULL DEFAULT 0
    CHECK (proposal_revision >= 0);

-- Keep existing V0.1 grant queries and writes unchanged. V0.2 readers must
-- independently require revision >= 1 and an explicit, unexpired expires_at.
ALTER TABLE session_permission_grants ADD COLUMN grant_revision INTEGER NOT NULL DEFAULT 0
    CHECK (grant_revision >= 0);
ALTER TABLE session_permission_grants ADD COLUMN expires_at TEXT;

-- Existing trust roots and their historical events remain revision zero/NULL.
ALTER TABLE skill_trust_roots ADD COLUMN root_revision INTEGER NOT NULL DEFAULT 0
    CHECK (root_revision >= 0);
ALTER TABLE skill_trust_root_events ADD COLUMN root_revision INTEGER
    CHECK (root_revision IS NULL OR root_revision >= 1);
CREATE UNIQUE INDEX idx_skill_trust_root_events_revision
    ON skill_trust_root_events(key_id,root_revision)
    WHERE root_revision IS NOT NULL;

-- Existing registry writers remain V0.1-compatible and therefore default to 0.
-- Versioned V0.2 write APIs must explicitly start new rows at revision 1 and
-- increment with expected-revision CAS for evidence/lifecycle changes.
ALTER TABLE skill_registry ADD COLUMN registry_revision INTEGER NOT NULL DEFAULT 0
    CHECK (registry_revision >= 0);

-- Snapshot rows are historical approval evidence; repository code is insert/read
-- only. Enforce that invariant at the database boundary as well.
CREATE TRIGGER trg_action_snapshots_no_update
BEFORE UPDATE ON action_snapshots
BEGIN SELECT RAISE(ABORT,'action snapshots are immutable'); END;
CREATE TRIGGER trg_action_snapshots_no_delete
BEFORE DELETE ON action_snapshots
BEGIN SELECT RAISE(ABORT,'action snapshots are retained for audit'); END;

CREATE INDEX idx_session_grants_v02_evidence
    ON session_permission_grants(session_id,grant_revision,expires_at,revoked_at);
CREATE INDEX idx_skill_registry_revision
    ON skill_registry(skill_id,skill_version,registry_revision);
