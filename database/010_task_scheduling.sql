-- Version 010: durable task scheduling priority and resource estimate.
-- Values are Core-owned admission hints; they do not grant execution permission.
ALTER TABLE tasks ADD COLUMN priority INTEGER NOT NULL DEFAULT 50
    CHECK (priority BETWEEN 0 AND 100);
ALTER TABLE tasks ADD COLUMN estimated_memory_mb INTEGER NOT NULL DEFAULT 256
    CHECK (estimated_memory_mb BETWEEN 0 AND 4096);
CREATE INDEX idx_tasks_schedulable
    ON tasks(status, cancel_requested, priority DESC, created_at, task_id);
