-- Version 002: durable skill invocation ledger and dispatch outbox.
-- Apply only through the Core migration runner.
CREATE TABLE skill_invocations (
    invocation_id       TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL,
    step_id             TEXT NOT NULL,
    skill_id            TEXT NOT NULL,
    skill_version       TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL UNIQUE,
    request_json        TEXT NOT NULL CHECK (json_valid(request_json)),
    input_digest        TEXT NOT NULL CHECK (
        length(input_digest)=71 AND substr(input_digest,1,7)='sha256:'
        AND substr(input_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    status              TEXT NOT NULL CHECK (status IN (
        'prepared','dispatching','accepted','running','succeeded','failed',
        'cancel_requested','cancelled','unknown','interrupted'
    )),
    executor_ref        TEXT,
    result_json         TEXT CHECK (result_json IS NULL OR json_valid(result_json)),
    error_code          TEXT,
    deadline            TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE RESTRICT,
    FOREIGN KEY (step_id) REFERENCES task_steps(step_id) ON DELETE RESTRICT
);
CREATE INDEX idx_skill_invocations_task_status
    ON skill_invocations(task_id, status);
CREATE INDEX idx_skill_invocations_step
    ON skill_invocations(step_id, created_at);

CREATE TABLE execution_outbox (
    outbox_id           TEXT PRIMARY KEY,
    invocation_id       TEXT NOT NULL UNIQUE,
    status              TEXT NOT NULL CHECK (status IN (
        'pending','claimed','delivered','unknown'
    )),
    attempts            INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    claim_token         TEXT,
    created_at          TEXT NOT NULL,
    claimed_at          TEXT,
    delivered_at        TEXT,
    FOREIGN KEY (invocation_id) REFERENCES skill_invocations(invocation_id) ON DELETE RESTRICT,
    CHECK (
        (status='pending' AND claim_token IS NULL AND claimed_at IS NULL AND delivered_at IS NULL)
        OR (status='claimed' AND claim_token IS NOT NULL AND claimed_at IS NOT NULL AND delivered_at IS NULL)
        OR (status='delivered' AND claim_token IS NOT NULL AND claimed_at IS NOT NULL AND delivered_at IS NOT NULL)
        OR (status='unknown' AND claim_token IS NOT NULL AND claimed_at IS NOT NULL)
    )
);
CREATE INDEX idx_execution_outbox_status_created
    ON execution_outbox(status, created_at);
