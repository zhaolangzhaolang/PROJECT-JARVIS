-- Version 007: make trust-root revocation irreversible and enforce encoded lengths.
-- A replacement key is a new trust-root record with a new key_id/fingerprint.
CREATE TRIGGER trg_skill_trust_root_revocation_one_way
BEFORE UPDATE OF status ON skill_trust_roots
WHEN OLD.status='revoked' AND NEW.status<>'revoked'
BEGIN
    SELECT RAISE(ABORT, 'revoked trust roots cannot be reactivated');
END;
CREATE TRIGGER trg_skill_trust_root_public_key_encoding
BEFORE INSERT ON skill_trust_roots
WHEN length(NEW.public_key_b64)<>44
  OR NEW.public_key_b64 GLOB '*[^A-Za-z0-9+/=]*'
BEGIN
    SELECT RAISE(ABORT, 'invalid encoded Ed25519 public key');
END;
CREATE TRIGGER trg_skill_provenance_signature_encoding
BEFORE INSERT ON skill_provenance_records
WHEN length(NEW.signature_b64)<>88
  OR NEW.signature_b64 GLOB '*[^A-Za-z0-9+/=]*'
BEGIN
    SELECT RAISE(ABORT, 'invalid encoded Ed25519 signature');
END;
