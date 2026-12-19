-- Version 011: durable, idempotent worker receipt ledger.
CREATE TABLE execution_receipts (
    receipt_id TEXT PRIMARY KEY,
    invocation_id TEXT NOT NULL REFERENCES skill_invocations(invocation_id),
    receipt_kind TEXT NOT NULL CHECK (receipt_kind IN ('ack','result')),
    request_digest TEXT NOT NULL CHECK (length(request_digest) = 64),
    payload_digest TEXT NOT NULL CHECK (length(payload_digest) = 64),
    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
    received_at TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'received'
        CHECK (verification_status IN ('received','verified','rejected','unknown')),
    UNIQUE(invocation_id, receipt_kind)
);
CREATE INDEX idx_execution_receipts_status
    ON execution_receipts(verification_status, received_at);
