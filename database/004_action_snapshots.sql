-- Version 004: immutable action snapshots and exact approval binding.
-- Snapshot rows are Core-created records; the digest is recomputed before insert.
CREATE TABLE action_snapshots (
    snapshot_id       TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL,
    step_id           TEXT NOT NULL,
    session_id        TEXT NOT NULL,
    skill_id          TEXT NOT NULL,
    skill_version     TEXT NOT NULL,
    manifest_digest   TEXT NOT NULL CHECK (
        length(manifest_digest)=71 AND substr(manifest_digest,1,7)='sha256:'
        AND substr(manifest_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    snapshot_digest   TEXT NOT NULL UNIQUE CHECK (
        length(snapshot_digest)=71 AND substr(snapshot_digest,1,7)='sha256:'
        AND substr(snapshot_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    snapshot_json     TEXT NOT NULL CHECK (json_valid(snapshot_json)),
    created_at        TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE RESTRICT,
    FOREIGN KEY (step_id) REFERENCES task_steps(step_id) ON DELETE RESTRICT,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE RESTRICT
);
CREATE INDEX idx_action_snapshots_task_step ON action_snapshots(task_id, step_id);

ALTER TABLE approvals ADD COLUMN snapshot_id TEXT
    REFERENCES action_snapshots(snapshot_id) ON DELETE RESTRICT;
ALTER TABLE approvals ADD COLUMN snapshot_digest TEXT
    CHECK (snapshot_digest IS NULL OR (
        length(snapshot_digest)=71 AND substr(snapshot_digest,1,7)='sha256:'
        AND substr(snapshot_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ));
CREATE UNIQUE INDEX idx_approvals_snapshot_unique
    ON approvals(snapshot_id) WHERE snapshot_id IS NOT NULL;
