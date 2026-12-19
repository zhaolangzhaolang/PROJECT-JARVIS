-- Version 008: immutable owner review decisions bound to exact verified evidence.
CREATE TABLE skill_owner_reviews (
    review_id           TEXT PRIMARY KEY,
    provenance_id       TEXT NOT NULL UNIQUE,
    skill_id            TEXT NOT NULL,
    skill_version       TEXT NOT NULL,
    manifest_digest     TEXT NOT NULL CHECK (
        length(manifest_digest)=71 AND substr(manifest_digest,1,7)='sha256:'
        AND substr(manifest_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    artifact_digest     TEXT NOT NULL CHECK (
        length(artifact_digest)=71 AND substr(artifact_digest,1,7)='sha256:'
        AND substr(artifact_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    evidence_digest     TEXT NOT NULL CHECK (
        length(evidence_digest)=71 AND substr(evidence_digest,1,7)='sha256:'
        AND substr(evidence_digest,8) NOT GLOB '*[^0-9a-fA-F]*'
    ),
    reviewer_id         TEXT NOT NULL,
    decision            TEXT NOT NULL CHECK (decision IN ('approved','rejected')),
    reason              TEXT NOT NULL,
    reviewed_at         TEXT NOT NULL,
    FOREIGN KEY (provenance_id) REFERENCES skill_provenance_records(provenance_id) ON DELETE RESTRICT,
    FOREIGN KEY (skill_id, skill_version) REFERENCES skill_registry(skill_id, skill_version) ON DELETE RESTRICT
);
CREATE INDEX idx_skill_owner_reviews_skill
    ON skill_owner_reviews(skill_id, skill_version, reviewed_at);
CREATE TRIGGER trg_skill_owner_reviews_no_update
BEFORE UPDATE ON skill_owner_reviews
BEGIN
    SELECT RAISE(ABORT, 'owner review decisions are immutable');
END;
CREATE TRIGGER trg_skill_owner_reviews_no_delete
BEFORE DELETE ON skill_owner_reviews
BEGIN
    SELECT RAISE(ABORT, 'owner review decisions are retained for audit');
END;
