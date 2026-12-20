-- Version 013: durable provider source-acquisition intents and append-only audit.
CREATE TABLE provider_acquisition_intents (
    request_id TEXT PRIMARY KEY CHECK (length(request_id) BETWEEN 1 AND 128),
    idempotency_key TEXT NOT NULL UNIQUE CHECK (length(idempotency_key) BETWEEN 1 AND 256),
    provider_id TEXT NOT NULL CHECK (length(provider_id) BETWEEN 1 AND 128),
    endpoint_id TEXT NOT NULL CHECK (length(endpoint_id) BETWEEN 1 AND 128),
    endpoint_revision INTEGER NOT NULL CHECK (endpoint_revision >= 1),
    endpoint_identity_digest TEXT NOT NULL CHECK (length(endpoint_identity_digest) = 71 AND substr(endpoint_identity_digest,1,7) = 'sha256:'),
    endpoint_trust_revision INTEGER NOT NULL CHECK (endpoint_trust_revision >= 1),
    evidence_id TEXT NOT NULL CHECK (length(evidence_id) BETWEEN 1 AND 128),
    evidence_revision INTEGER NOT NULL CHECK (evidence_revision >= 1),
    evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 71 AND substr(evidence_digest,1,7) = 'sha256:'),
    evidence_trust_revision INTEGER NOT NULL CHECK (evidence_trust_revision >= 1),
    source_locator_digest TEXT NOT NULL CHECK (length(source_locator_digest) = 71 AND substr(source_locator_digest,1,7) = 'sha256:'),
    request_plan_digest TEXT NOT NULL CHECK (length(request_plan_digest) = 71 AND substr(request_plan_digest,1,7) = 'sha256:'),
    expected_source_sha256 TEXT NOT NULL CHECK (length(expected_source_sha256) = 64),
    expected_media_type TEXT NOT NULL CHECK (length(expected_media_type) BETWEEN 1 AND 128),
    method TEXT NOT NULL CHECK (method IN ('GET','HEAD')),
    status TEXT NOT NULL CHECK (status IN ('reserved','completed','failed','cancelled','interrupted')),
    created_at TEXT NOT NULL,
    finished_at TEXT,
    outcome_code TEXT,
    artifact_sha256 TEXT CHECK (artifact_sha256 IS NULL OR length(artifact_sha256) = 64),
    artifact_size INTEGER CHECK (artifact_size IS NULL OR artifact_size BETWEEN 0 AND 5242880),
    CHECK (
        (status='reserved' AND finished_at IS NULL AND outcome_code IS NULL AND artifact_sha256 IS NULL AND artifact_size IS NULL)
        OR
        (status='completed' AND finished_at IS NOT NULL AND outcome_code='accepted' AND artifact_sha256 IS NOT NULL AND artifact_size IS NOT NULL)
        OR
        (status IN ('failed','cancelled','interrupted') AND finished_at IS NOT NULL AND outcome_code IS NOT NULL AND artifact_sha256 IS NULL AND artifact_size IS NULL)
    )
);

CREATE TABLE provider_acquisition_events (
    event_id TEXT PRIMARY KEY CHECK (length(event_id) BETWEEN 1 AND 128),
    request_id TEXT NOT NULL REFERENCES provider_acquisition_intents(request_id),
    event_type TEXT NOT NULL CHECK (event_type IN (
        'intent_reserved','acquisition_completed','acquisition_failed',
        'acquisition_cancelled','acquisition_interrupted'
    )),
    occurred_at TEXT NOT NULL,
    outcome_code TEXT NOT NULL,
    artifact_sha256 TEXT CHECK (artifact_sha256 IS NULL OR length(artifact_sha256) = 64),
    artifact_size INTEGER CHECK (artifact_size IS NULL OR artifact_size BETWEEN 0 AND 5242880),
    UNIQUE(request_id,event_type),
    CHECK (
        (event_type='intent_reserved' AND outcome_code='reserved' AND artifact_sha256 IS NULL AND artifact_size IS NULL)
        OR
        (event_type='acquisition_completed' AND outcome_code='accepted' AND artifact_sha256 IS NOT NULL AND artifact_size IS NOT NULL)
        OR
        (event_type IN ('acquisition_failed','acquisition_cancelled','acquisition_interrupted')
            AND artifact_sha256 IS NULL AND artifact_size IS NULL)
    )
);

CREATE TRIGGER provider_acquisition_intent_identity_immutable
BEFORE UPDATE OF request_id,idempotency_key,provider_id,endpoint_id,endpoint_revision,
 endpoint_identity_digest,endpoint_trust_revision,evidence_id,evidence_revision,
 evidence_digest,evidence_trust_revision,source_locator_digest,request_plan_digest,
 expected_source_sha256,expected_media_type,method,created_at
ON provider_acquisition_intents
BEGIN SELECT RAISE(ABORT,'provider acquisition identity is immutable'); END;

CREATE TRIGGER provider_acquisition_intent_state_transition
BEFORE UPDATE ON provider_acquisition_intents
WHEN NOT (
    OLD.status='reserved'
    AND NEW.status IN ('completed','failed','cancelled','interrupted')
    AND NEW.request_id=OLD.request_id
    AND NEW.idempotency_key=OLD.idempotency_key
    AND NEW.provider_id=OLD.provider_id
    AND NEW.endpoint_id=OLD.endpoint_id
    AND NEW.endpoint_revision=OLD.endpoint_revision
    AND NEW.endpoint_identity_digest=OLD.endpoint_identity_digest
    AND NEW.endpoint_trust_revision=OLD.endpoint_trust_revision
    AND NEW.evidence_id=OLD.evidence_id
    AND NEW.evidence_revision=OLD.evidence_revision
    AND NEW.evidence_digest=OLD.evidence_digest
    AND NEW.evidence_trust_revision=OLD.evidence_trust_revision
    AND NEW.source_locator_digest=OLD.source_locator_digest
    AND NEW.request_plan_digest=OLD.request_plan_digest
    AND NEW.expected_source_sha256=OLD.expected_source_sha256
    AND NEW.expected_media_type=OLD.expected_media_type
    AND NEW.method=OLD.method
    AND NEW.created_at=OLD.created_at
)
BEGIN SELECT RAISE(ABORT,'provider acquisition state transition is invalid'); END;

CREATE TRIGGER provider_acquisition_intent_no_delete
BEFORE DELETE ON provider_acquisition_intents
BEGIN SELECT RAISE(ABORT,'provider acquisition intents are retained for audit'); END;

CREATE TRIGGER provider_acquisition_event_no_update
BEFORE UPDATE ON provider_acquisition_events
BEGIN SELECT RAISE(ABORT,'provider acquisition events are append-only'); END;

CREATE TRIGGER provider_acquisition_event_no_delete
BEFORE DELETE ON provider_acquisition_events
BEGIN SELECT RAISE(ABORT,'provider acquisition events are append-only'); END;

CREATE TRIGGER provider_acquisition_reserved_event_required
BEFORE INSERT ON provider_acquisition_events
WHEN NEW.event_type='intent_reserved'
 AND NOT EXISTS (
    SELECT 1 FROM provider_acquisition_intents
    WHERE request_id=NEW.request_id AND status='reserved'
 )
BEGIN SELECT RAISE(ABORT,'reserved event requires reserved intent'); END;
