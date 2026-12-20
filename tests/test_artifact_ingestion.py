"""Transactional Core-owned skill artifact ingestion tests."""
import base64
import io
import json
import sqlite3
import unittest
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis_core.provenance import canonical_json, sha256_digest, signed_statement_bytes
from jarvis_core.owner_auth import AuthenticatedPrincipal, OwnerAuthorizationError, _PRINCIPAL_SEAL
from jarvis_core.owner_identity import owner_key_fingerprint
from jarvis_core.sqlite_store import (
    Migration, SQLiteTaskRepository, StorageError, apply_migrations,
)


ROOT=Path(__file__).resolve().parents[1]
MIGRATIONS=[
    Migration(i,(ROOT/"database"/f"{i:03d}_{name}.sql").name,
              (ROOT/"database"/f"{i:03d}_{name}.sql").read_text(encoding="utf-8"))
    for i,name in [
        (1,"initial_schema"),(2,"execution_outbox"),(3,"core_registry"),
        (4,"action_snapshots"),(5,"execution_capabilities"),
        (6,"skill_provenance"),(7,"trust_root_revocation"),(8,"skill_owner_reviews"),(9,"owner_identity"),
        (10,"task_scheduling"),(11,"execution_receipts"),
        (12,"provider_configurations"),(13,"provider_acquisition_ledger"),
        (14,"v02_evidence_foundations"),
    ]
]
NOW="2026-12-19T12:00:00Z"
MANIFEST={
    "manifest_version":"0.1","skill_id":"example.read","skill_version":"1.0.0",
    "provider":"JARVIS test fixture","description":"Read-only test skill",
    "entrypoint":{"transport":"stdio","protocol_version":"0.1"},
    "input_schema":{"type":"object"},"output_schema_ref":"payload/output.schema.json",
    "permissions":[],
    "behavior":{"read_only":True,"has_side_effects":False,"reversible":True,
        "supports_cancel":True,"idempotent":True,"max_timeout_seconds":10,"max_concurrency":1},
    "data_handling":{"network_access":False,"sends_data_to_external_services":False},
    "verification_methods":["result_schema_valid"],
    "publisher":{"kind":"third_party","identity":"publisher.example"},
}


def package_bytes():
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json",canonical_json(MANIFEST).encode("utf-8"))
        archive.writestr("payload/output.schema.json",b'{"type":"object"}')
        archive.writestr("payload/entry.py",b"# inert fixture; never imported")
    return stream.getvalue()


class ArtifactIngestionTests(unittest.TestCase):
    def setUp(self):
        self.conn=sqlite3.connect(":memory:",isolation_level=None)
        self.conn.row_factory=sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("SELECT json_valid('{}')")
        apply_migrations(self.conn,MIGRATIONS)
        self.repo=SQLiteTaskRepository(self.conn)
        self.private_key=Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.public_key=self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        self.fingerprint=sha256_digest(self.public_key)
        self.trust_root={
            "schema_version":"0.1","key_id":"publisher-key-1",
            "publisher_id":"publisher.example","algorithm":"ed25519",
            "public_key_b64":base64.b64encode(self.public_key).decode("ascii"),
            "key_fingerprint":self.fingerprint,
            "valid_from":"2026-12-19T00:00:00Z","valid_until":None,"status":"trusted",
        }
        self.repo.add_skill_trust_root(
            trust_root=self.trust_root,actor_id="owner",now=NOW,
            audit=self.audit("trust_root.add",
                f"trust-root:{self.trust_root['key_id']}:{self.fingerprint}","audit_root"),
        )
        self.package=package_bytes()
        self.statement={
            "statement_version":"0.1","skill_id":MANIFEST["skill_id"],
            "skill_version":MANIFEST["skill_version"],"release_id":"release-001",
            "manifest_digest":sha256_digest(canonical_json(MANIFEST).encode("utf-8")),
            "artifact_digest":sha256_digest(self.package),
            "publisher_id":"publisher.example","key_fingerprint":self.fingerprint,
            "source_uri":"https://publisher.example/releases/1.0.0",
            "source_commit":"abcdef123456","dependency_lock_digest":None,
            "build_attestation_digest":None,
        }
        self.signature=base64.b64encode(
            self.private_key.sign(signed_statement_bytes(self.statement))
        ).decode("ascii")

    def tearDown(self):
        self.conn.close()

    def audit(self,action,target,audit_id):
        return {
            "audit_id":audit_id,"task_id":None,"step_id":None,
            "actor_type":"core","actor_id":"owner","action":action,
            "target_ref":target,"policy_decision":"allowed",
            "approval_ref":None,"result":"success","error_code":None,
            "timestamp":NOW,"correlation_id":"trace_provenance",
        }

    def ingest(self):
        target=(f"skill:{self.statement['skill_id']}@{self.statement['skill_version']}"
                f"#artifact:{self.statement['artifact_digest']}")
        return self.repo.ingest_verified_skill_artifact(
            package=self.package,signed_statement=self.statement,
            signature_b64=self.signature,provenance_id="provenance-001",
            verifier_id="jarvis-core",verifier_version="0.1.0",
            actor_id="owner",now=NOW,
            audit=self.audit("skill.provenance.ingest",target,"audit_ingest"),
        )

    def test_verified_artifact_and_audit_commit_atomically_without_enabling(self):
        result=self.ingest()
        self.assertEqual(result["verification_status"],"verified")
        self.assertEqual(result["lifecycle_status"],"staged")
        registry=self.conn.execute(
            "SELECT verification_status,lifecycle_status,artifact_digest,provenance_id FROM skill_registry"
        ).fetchone()
        self.assertEqual(tuple(registry),(
            "verified","staged",self.statement["artifact_digest"],"provenance-001"))
        record=self.conn.execute(
            "SELECT decision,evidence_digest,signer_key_id FROM skill_provenance_records"
        ).fetchone()
        self.assertEqual(record["decision"],"verified")
        self.assertEqual(record["signer_key_id"],"publisher-key-1")
        self.assertTrue(record["evidence_digest"].startswith("sha256:"))
        self.assertIsNone(self.repo.get_enabled_skill_manifest(
            skill_id=MANIFEST["skill_id"],skill_version=MANIFEST["skill_version"]))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM audit_events").fetchone()[0],2)

    def test_audit_failure_rolls_back_registry_and_provenance(self):
        self.conn.execute("""CREATE TRIGGER reject_provenance_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.action='skill.provenance.ingest'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.ingest()
        self.assertEqual(self.conn.execute("SELECT count(*) FROM skill_registry").fetchone()[0],0)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM skill_provenance_records").fetchone()[0],0)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM audit_events").fetchone()[0],1)

    def _convert_fixture_root_to_v02(self, *, audit_result="success"):
        target=f"trust-root:{self.trust_root['key_id']}:{self.fingerprint}#r1"
        self.conn.execute(
            "UPDATE skill_trust_roots SET root_revision=1 WHERE key_id=?",
            (self.trust_root["key_id"],),
        )
        self.conn.execute(
            """INSERT INTO skill_trust_root_events
               (event_id,key_id,event_type,actor_id,occurred_at,evidence_json,root_revision)
               VALUES('v02_enrollment_event',?,'trust_root.added','owner',?,?,1)""",
            (self.trust_root["key_id"],NOW,canonical_json({
                "schema_version":"0.2","key_id":self.trust_root["key_id"],
                "key_fingerprint":self.fingerprint,"root_revision":1,
                "correlation_id":"trace_provenance",
                "details_digest":sha256_digest(canonical_json(self.trust_root).encode("utf-8")),
                "details":self.trust_root,
            })),
        )
        audit=self.audit("trust_root.add.v02",target,"audit_root_v02")
        audit["result"]=audit_result
        self.repo._insert_audit(audit)

    def test_v02_trust_root_enrollment_writer_persists_bound_evidence(self):
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        trust_root = {
            **self.trust_root,
            "key_id": "publisher-key-v02-writer",
            "public_key_b64": base64.b64encode(public_key).decode("ascii"),
            "key_fingerprint": sha256_digest(public_key),
        }
        target = (
            f"trust-root:{trust_root['key_id']}:{trust_root['key_fingerprint']}#r1"
        )
        audit = self.audit("trust_root.add.v02", target, "audit_root_v02_writer")
        audit["correlation_id"] = "trace_v02_enrollment_writer"
        result = self.repo.add_skill_trust_root_v02(
            trust_root=trust_root, actor_id="owner", now=NOW, audit=audit,
        )
        self.assertEqual(result["root_revision"], 1)
        evidence = self.repo.get_skill_trust_root_evidence_v02(
            key_id=trust_root["key_id"],
        )
        self.assertEqual(evidence["root_revision"], 1)
        self.assertEqual(evidence["events"][0]["evidence"], trust_root)
        stored = self.conn.execute(
            """SELECT evidence_json FROM skill_trust_root_events
               WHERE key_id=? AND root_revision=1""",
            (trust_root["key_id"],),
        ).fetchone()
        envelope = json.loads(stored["evidence_json"])
        self.assertEqual(envelope["correlation_id"], "trace_v02_enrollment_writer")
        self.assertEqual(envelope["root_revision"], 1)

    def test_v02_trust_root_enrollment_rolls_back_on_audit_insert_failure(self):
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        trust_root = {
            **self.trust_root,
            "key_id": "publisher-key-v02-rollback",
            "public_key_b64": base64.b64encode(public_key).decode("ascii"),
            "key_fingerprint": sha256_digest(public_key),
        }
        target = f"trust-root:{trust_root['key_id']}:{trust_root['key_fingerprint']}#r1"
        audit = self.audit("trust_root.add.v02", target, "audit_root_v02_rollback")
        audit["correlation_id"] = "trace_v02_enrollment_rollback"
        self.repo._insert_audit(audit)
        event_count = self.conn.execute(
            "SELECT count(*) FROM skill_trust_root_events WHERE key_id=?",
            (trust_root["key_id"],),
        ).fetchone()[0]
        audit_count = self.conn.execute(
            "SELECT count(*) FROM audit_events"
        ).fetchone()[0]

        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.add_skill_trust_root_v02(
                trust_root=trust_root, actor_id="owner", now=NOW, audit=audit,
            )

        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM skill_trust_roots WHERE key_id=?",
            (trust_root["key_id"],),
        ).fetchone())
        self.assertEqual(
            self.conn.execute(
                "SELECT count(*) FROM skill_trust_root_events WHERE key_id=?",
                (trust_root["key_id"],),
            ).fetchone()[0],
            event_count,
        )
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM audit_events").fetchone()[0],
            audit_count,
        )

    def test_v02_trust_root_reader_rejects_mismatched_enrollment_audit_correlation(self):
        self._convert_fixture_root_to_v02()
        row = self.conn.execute(
            """SELECT evidence_json FROM skill_trust_root_events
               WHERE key_id=? AND root_revision=1""",
            (self.trust_root["key_id"],),
        ).fetchone()
        evidence = json.loads(row["evidence_json"])
        evidence["correlation_id"] = "tampered-enrollment-correlation"
        self.conn.execute("DROP TRIGGER trg_skill_trust_root_events_no_update")
        self.conn.execute(
            """UPDATE skill_trust_root_events SET evidence_json=?
               WHERE key_id=? AND root_revision=1""",
            (canonical_json(evidence), self.trust_root["key_id"]),
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_ENROLLMENT_EVIDENCE_MISMATCH"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=self.trust_root["key_id"])

    def test_v02_trust_root_reader_rejects_tampered_enrollment_details(self):
        self._convert_fixture_root_to_v02()
        row = self.conn.execute(
            """SELECT evidence_json FROM skill_trust_root_events
               WHERE key_id=? AND root_revision=1""",
            (self.trust_root["key_id"],),
        ).fetchone()
        envelope = json.loads(row["evidence_json"])
        envelope["details"]["publisher_id"] = "attacker.example"
        self.conn.execute("DROP TRIGGER trg_skill_trust_root_events_no_update")
        self.conn.execute(
            """UPDATE skill_trust_root_events SET evidence_json=?
               WHERE key_id=? AND root_revision=1""",
            (canonical_json(envelope), self.trust_root["key_id"]),
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_ENROLLMENT_EVIDENCE_MISMATCH"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=self.trust_root["key_id"])

    def test_v02_trust_root_reader_rejects_tampered_revocation_details(self):
        self._revoke_v02_fixture_root()
        row = self.conn.execute(
            """SELECT evidence_json FROM skill_trust_root_events
               WHERE key_id=? AND root_revision=2""",
            (self.trust_root["key_id"],),
        ).fetchone()
        envelope = json.loads(row["evidence_json"])
        envelope["details"]["reason"] = "tampered"
        self.conn.execute("DROP TRIGGER trg_skill_trust_root_events_no_update")
        self.conn.execute(
            """UPDATE skill_trust_root_events SET evidence_json=?
               WHERE key_id=? AND root_revision=2""",
            (canonical_json(envelope), self.trust_root["key_id"]),
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_REVOCATION_EVIDENCE_MISMATCH"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=self.trust_root["key_id"])

    def test_v02_trust_root_reader_rejects_ambiguous_enrollment_audit(self):
        self._convert_fixture_root_to_v02()
        self.conn.execute(
            """INSERT INTO audit_events
               (audit_id,task_id,step_id,actor_type,actor_id,action,target_ref,
                policy_decision,approval_ref,result,error_code,timestamp,correlation_id)
               SELECT 'duplicate-enrollment-audit',task_id,step_id,actor_type,actor_id,action,target_ref,
                      policy_decision,approval_ref,result,error_code,timestamp,correlation_id
               FROM audit_events WHERE action='trust_root.add.v02'"""
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_AUDIT_CHAIN_AMBIGUOUS"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=self.trust_root["key_id"])

    def test_artifact_ingestion_accepts_complete_v02_trust_root_evidence(self):
        self._convert_fixture_root_to_v02()
        result=self.ingest()
        self.assertEqual(result["verification_status"],"verified")
        self.assertEqual(result["lifecycle_status"],"staged")

    def test_artifact_ingestion_rejects_incomplete_v02_trust_root_audit(self):
        self._convert_fixture_root_to_v02(audit_result="failed")
        with self.assertRaisesRegex(StorageError,"TRUST_ROOT_AUDIT_CHAIN_INCOMPLETE"):
            self.ingest()
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM skill_provenance_records").fetchone()[0],0
        )

    def test_revoked_trust_root_cannot_ingest(self):
        self.conn.execute(
            "UPDATE skill_trust_roots SET status='revoked',revoked_by='owner',revoked_at=? WHERE key_id=?",
            (NOW,self.trust_root["key_id"]),
        )
        with self.assertRaisesRegex(StorageError,"TRUST_ROOT_NOT_ACTIVE"):
            self.ingest()
        self.assertEqual(self.conn.execute("SELECT count(*) FROM skill_provenance_records").fetchone()[0],0)

    def test_artifact_byte_tampering_is_rejected_without_registry_write(self):
        self.package += b"tamper"
        with self.assertRaisesRegex(StorageError,"ARTIFACT_VERIFICATION_FAILED"):
            self.ingest()
        self.assertEqual(self.conn.execute("SELECT count(*) FROM skill_registry").fetchone()[0],0)

    def test_release_replay_is_rejected(self):
        self.ingest()
        with self.assertRaisesRegex(StorageError,"PROVENANCE_RELEASE_REPLAY"):
            self.ingest()
        self.assertEqual(self.conn.execute("SELECT count(*) FROM skill_provenance_records").fetchone()[0],1)


    def owner_review(self, decision="approved", reason="Reviewed exact release"):
        evidence=self.conn.execute(
            "SELECT skill_id,skill_version,manifest_digest,artifact_digest,evidence_digest "
            "FROM skill_provenance_records WHERE provenance_id='provenance-001'"
        ).fetchone()
        target=(f"skill:{evidence['skill_id']}@{evidence['skill_version']}"
                f"#manifest:{evidence['manifest_digest']}"
                f"#artifact:{evidence['artifact_digest']}"
                f"#provenance:provenance-001"
                f"#evidence:{evidence['evidence_digest']}")
        return self.repo._record_skill_owner_review(
            provenance_id="provenance-001",reviewer_id="owner",
            decision=decision,reason=reason,now=NOW,
            audit=self.audit("skill.owner_review",target,"audit_review_"+decision),
        )


    def test_privileged_owner_review_requires_live_authenticated_principal(self):
        self.ingest()
        owner_private=Ed25519PrivateKey.generate()
        owner_public=owner_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        owner_public_b64=base64.b64encode(owner_public).decode("ascii")
        self.conn.execute(
            """INSERT INTO core_owner_identities
               (owner_id,algorithm,public_key_b64,key_fingerprint,status,created_at,created_by)
               VALUES('owner','ed25519',?,?,'active',?,'test-bootstrap')""",
            (owner_public_b64,owner_key_fingerprint(owner_public_b64),NOW),
        )
        principal=AuthenticatedPrincipal(
            owner_id="owner",session_id="in_memory_session",
            authenticated_at=NOW,expires_at="2026-12-20T13:00:00Z",
            identity_revision=owner_key_fingerprint(owner_public_b64),
            key_fingerprint=owner_key_fingerprint(owner_public_b64), _seal=_PRINCIPAL_SEAL,
        )
        evidence=self.conn.execute(
            "SELECT skill_id,skill_version,manifest_digest,artifact_digest,evidence_digest "
            "FROM skill_provenance_records WHERE provenance_id='provenance-001'"
        ).fetchone()
        target=(f"skill:{evidence['skill_id']}@{evidence['skill_version']}"
                f"#manifest:{evidence['manifest_digest']}"
                f"#artifact:{evidence['artifact_digest']}"
                f"#provenance:provenance-001"
                f"#evidence:{evidence['evidence_digest']}")
        audit=self.audit("skill.owner_review",target,"audit_owner_gate")
        audit["actor_type"]="user"
        audit["actor_id"]="owner"
        result=self.repo.record_skill_owner_review_as_owner(
            principal=principal,provenance_id="provenance-001",
            decision="approved",reason="Owner verified release",
            now=NOW,audit=audit,
        )
        self.assertEqual(result["reviewer_id"],"owner")
        with self.assertRaisesRegex(OwnerAuthorizationError,"OWNER_PRINCIPAL_EXPIRED"):
            self.repo.record_skill_owner_review_as_owner(
                principal=principal,provenance_id="provenance-002",
                decision="approved",reason="Expired principal",
                now="2026-12-21T14:00:00Z",audit=audit,
            )
        self.assertIsNone(self.repo.get_skill_owner_review(provenance_id="provenance-002"))


    def test_owner_revocation_invalidates_existing_principal_for_review(self):
        self.ingest()
        owner_private=Ed25519PrivateKey.generate()
        owner_public=owner_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        owner_public_b64=base64.b64encode(owner_public).decode("ascii")
        self.conn.execute(
            """INSERT INTO core_owner_identities
               (owner_id,algorithm,public_key_b64,key_fingerprint,status,created_at,created_by)
               VALUES('owner','ed25519',?,?,'active',?,'test-bootstrap')""",
            (owner_public_b64,owner_key_fingerprint(owner_public_b64),NOW),
        )
        principal=AuthenticatedPrincipal(
            owner_id="owner",session_id="in_memory_session",
            authenticated_at=NOW,expires_at="2026-12-20T13:00:00Z",
            identity_revision=owner_key_fingerprint(owner_public_b64),
            key_fingerprint=owner_key_fingerprint(owner_public_b64), _seal=_PRINCIPAL_SEAL,
        )
        evidence=self.conn.execute(
            "SELECT skill_id,skill_version,manifest_digest,artifact_digest,evidence_digest "
            "FROM skill_provenance_records WHERE provenance_id='provenance-001'"
        ).fetchone()
        target=(f"skill:{evidence['skill_id']}@{evidence['skill_version']}"
                f"#manifest:{evidence['manifest_digest']}"
                f"#artifact:{evidence['artifact_digest']}"
                f"#provenance:provenance-001"
                f"#evidence:{evidence['evidence_digest']}")
        audit=self.audit("skill.owner_review",target,"audit_revoked_owner")
        audit["actor_type"]="user"
        audit["actor_id"]="owner"
        self.conn.execute(
            """UPDATE core_owner_identities SET status='revoked',
               revoked_at='2026-12-20T12:00:01Z',revoked_by='local-recovery'
               WHERE owner_id='owner'"""
        )
        with self.assertRaisesRegex(OwnerAuthorizationError,"OWNER_IDENTITY_NOT_ACTIVE"):
            self.repo.record_skill_owner_review_as_owner(
                principal=principal,provenance_id="provenance-001",
                decision="approved",reason="Revoked identity",
                now=NOW,audit=audit,
            )
        self.assertIsNone(self.repo.get_skill_owner_review(provenance_id="provenance-001"))

    def test_privileged_owner_review_rejects_forged_actor_label(self):
        self.ingest()
        principal=AuthenticatedPrincipal(
            owner_id="owner",session_id="in_memory_session",
            authenticated_at=NOW,expires_at="2026-12-20T13:00:00Z",
            identity_revision="sha256:" + "0" * 64,
            key_fingerprint="sha256:" + "0" * 64, _seal=_PRINCIPAL_SEAL,
        )
        audit=self.audit("skill.owner_review","not-the-bound-target","audit_forged_actor")
        audit["actor_type"]="user"
        audit["actor_id"]="someone-else"
        with self.assertRaisesRegex(StorageError,"OWNER_REVIEW_PRINCIPAL_AUDIT_MISMATCH"):
            self.repo.record_skill_owner_review_as_owner(
                principal=principal,provenance_id="provenance-001",
                decision="approved",reason="Forged actor",
                now=NOW,audit=audit,
            )

    def test_owner_approval_is_immutable_and_does_not_enable_skill(self):
        self.ingest()
        review=self.owner_review()
        self.assertEqual(review["decision"],"approved")
        self.assertEqual(review["lifecycle_status"],"staged")
        self.assertEqual(self.repo.get_skill_owner_review(
            provenance_id="provenance-001")["reviewer_id"],"owner")
        self.assertIsNone(self.repo.get_enabled_skill_manifest(
            skill_id=MANIFEST["skill_id"],skill_version=MANIFEST["skill_version"]))
        with self.assertRaisesRegex(StorageError,"OWNER_REVIEW_ALREADY_RECORDED"):
            self.owner_review("rejected","Try to reverse decision")
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='skill.owner_review'").fetchone()[0],1)

    def test_owner_rejection_is_terminal_for_exact_evidence(self):
        self.ingest()
        review=self.owner_review("rejected","Permissions are not acceptable")
        self.assertEqual(review["decision"],"rejected")
        self.assertEqual(self.repo.get_skill_owner_review(
            provenance_id="provenance-001")["decision"],"rejected")
        self.assertEqual(self.conn.execute(
            "SELECT lifecycle_status FROM skill_registry").fetchone()[0],"staged")
        with self.assertRaisesRegex(StorageError,"OWNER_REVIEW_ALREADY_RECORDED"):
            self.owner_review("approved","Attempt to override rejection")

    def test_owner_review_audit_failure_rolls_back_review(self):
        self.ingest()
        self.conn.execute("""CREATE TRIGGER reject_owner_review_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.action='skill.owner_review'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.owner_review()
        self.assertIsNone(self.repo.get_skill_owner_review(provenance_id="provenance-001"))
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='skill.owner_review'").fetchone()[0],0)

    def test_owner_review_rejects_audit_for_different_artifact(self):
        self.ingest()
        evidence=self.conn.execute(
            "SELECT skill_id,skill_version,manifest_digest,artifact_digest,evidence_digest "
            "FROM skill_provenance_records WHERE provenance_id='provenance-001'"
        ).fetchone()
        wrong=(f"skill:{evidence['skill_id']}@{evidence['skill_version']}"
               f"#manifest:{evidence['manifest_digest']}"
               f"#artifact:sha256:{'0'*64}"
               f"#provenance:provenance-001"
               f"#evidence:{evidence['evidence_digest']}")
        with self.assertRaisesRegex(StorageError,"OWNER_REVIEW_AUDIT_MISMATCH"):
            self.repo._record_skill_owner_review(
                provenance_id="provenance-001",reviewer_id="owner",
                decision="approved",reason="Wrong target",now=NOW,
                audit=self.audit("skill.owner_review",wrong,"audit_wrong_review"))
        self.assertIsNone(self.repo.get_skill_owner_review(provenance_id="provenance-001"))

    def test_trust_root_audit_failure_rolls_back_key_and_event(self):
        other_key=Ed25519PrivateKey.from_private_bytes(bytes(range(1,33)))
        other_public=other_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        other_fp=sha256_digest(other_public)
        root={**self.trust_root,"key_id":"publisher-key-2",
              "public_key_b64":base64.b64encode(other_public).decode("ascii"),
              "key_fingerprint":other_fp}
        self.conn.execute("""CREATE TRIGGER reject_root_audit BEFORE INSERT ON audit_events
            WHEN NEW.action='trust_root.add'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.add_skill_trust_root(
                trust_root=root,actor_id="owner",now=NOW,
                audit=self.audit("trust_root.add",f"trust-root:publisher-key-2:{other_fp}","audit_root_2"))
        self.assertIsNone(self.repo.get_skill_trust_root(
            publisher_id="publisher.example",key_fingerprint=other_fp))
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM skill_trust_root_events").fetchone()[0],1)


    def _revoke_v02_fixture_root(self, *, evidence=None):
        self._convert_fixture_root_to_v02()
        audit=self.audit(
            "trust_root.revoke.v02",
            f"trust-root:{self.trust_root['key_id']}:{self.fingerprint}#r2",
            "audit_root_revoke_v02",
        )
        audit["correlation_id"] = "trace_distinct_revocation"
        return self.repo.revoke_skill_trust_root_v02(
            key_id=self.trust_root["key_id"], expected_revision=1,
            revoked_by="owner", revoked_at="2026-12-19T13:00:00Z",
            evidence={"reason":"owner_revoked"} if evidence is None else evidence,
            audit={**audit,"timestamp":"2026-12-19T13:00:00Z"},
        )

    def test_v02_trust_root_revocation_rolls_back_on_audit_insert_failure(self):
        self._convert_fixture_root_to_v02()
        audit = self.audit(
            "trust_root.revoke.v02",
            f"trust-root:{self.trust_root['key_id']}:{self.fingerprint}#r2",
            "audit_root_revoke_rollback",
        )
        audit["correlation_id"] = "trace_distinct_revocation"
        audit["timestamp"] = "2026-12-19T13:00:00Z"
        self.repo._insert_audit(audit)
        event_count = self.conn.execute(
            "SELECT count(*) FROM skill_trust_root_events WHERE key_id=?",
            (self.trust_root["key_id"],),
        ).fetchone()[0]
        audit_count = self.conn.execute(
            "SELECT count(*) FROM audit_events"
        ).fetchone()[0]

        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.revoke_skill_trust_root_v02(
                key_id=self.trust_root["key_id"], expected_revision=1,
                revoked_by="owner", revoked_at="2026-12-19T13:00:00Z",
                evidence={"reason": "owner_revoked"}, audit=audit,
            )

        root = self.conn.execute(
            "SELECT status,root_revision,revoked_at FROM skill_trust_roots WHERE key_id=?",
            (self.trust_root["key_id"],),
        ).fetchone()
        self.assertEqual((root["status"], root["root_revision"], root["revoked_at"]),
                         ("trusted", 1, None))
        self.assertEqual(
            self.conn.execute(
                "SELECT count(*) FROM skill_trust_root_events WHERE key_id=?",
                (self.trust_root["key_id"],),
            ).fetchone()[0],
            event_count,
        )
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM audit_events").fetchone()[0],
            audit_count,
        )

    def test_v02_trust_root_revisions_use_their_own_audit_correlations(self):
        self._revoke_v02_fixture_root()
        evidence = self.repo.get_skill_trust_root_evidence_v02(
            key_id=self.trust_root["key_id"],
        )
        self.assertEqual(evidence["root_revision"], 2)
        enrollment = self.conn.execute(
            """SELECT evidence_json FROM skill_trust_root_events
               WHERE key_id=? AND root_revision=1""",
            (self.trust_root["key_id"],),
        ).fetchone()
        revocation = self.conn.execute(
            """SELECT evidence_json FROM skill_trust_root_events
               WHERE key_id=? AND root_revision=2""",
            (self.trust_root["key_id"],),
        ).fetchone()
        self.assertEqual(json.loads(enrollment["evidence_json"])["correlation_id"],
                         "trace_provenance")
        self.assertEqual(json.loads(revocation["evidence_json"])["correlation_id"],
                         "trace_distinct_revocation")

    def test_v02_trust_root_revocation_commits_complete_revision_two_chain(self):
        self.assertEqual(self._revoke_v02_fixture_root(),2)
        evidence=self.repo.get_skill_trust_root_evidence_v02(
            key_id=self.trust_root["key_id"])
        self.assertEqual(evidence["root_revision"],2)
        self.assertEqual(evidence["status"],"revoked")
        self.assertEqual(evidence["revoked_by"],"owner")
        self.assertEqual(evidence["revoked_at"],"2026-12-19T13:00:00Z")
        self.assertEqual(
            [event["event_type"] for event in evidence["events"]],
            ["trust_root.added","trust_root.revoked"],
        )
        self.assertEqual(evidence["events"][1]["evidence"],{"reason":"owner_revoked"})

    def test_v02_trust_root_revocation_rejects_stale_revision_and_replay(self):
        self._revoke_v02_fixture_root()
        audit=self.audit(
            "trust_root.revoke.v02",
            f"trust-root:{self.trust_root['key_id']}:{self.fingerprint}#r2",
            "audit_root_revoke_replay",
        )
        with self.assertRaisesRegex(StorageError,"TRUST_ROOT_REVISION_CONFLICT"):
            self.repo.revoke_skill_trust_root_v02(
                key_id=self.trust_root["key_id"],expected_revision=1,
                revoked_by="owner",revoked_at="2026-12-19T14:00:00Z",
                evidence={"reason":"replay"},audit={**audit,"timestamp":"2026-12-19T14:00:00Z"},
            )
        self.assertEqual(
            self.conn.execute("SELECT root_revision FROM skill_trust_roots WHERE key_id=?",
                              (self.trust_root["key_id"],)).fetchone()[0],2,
        )
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM skill_trust_root_events WHERE root_revision=2").fetchone()[0],1,
        )

    def test_v02_trust_root_revocation_audit_failure_rolls_back_state_and_event(self):
        self._convert_fixture_root_to_v02()
        self.conn.execute("""CREATE TRIGGER reject_root_revoke_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.action='trust_root.revoke.v02'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        audit=self.audit(
            "trust_root.revoke.v02",
            f"trust-root:{self.trust_root['key_id']}:{self.fingerprint}#r2",
            "audit_root_revoke_failure",
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.revoke_skill_trust_root_v02(
                key_id=self.trust_root["key_id"],expected_revision=1,
                revoked_by="owner",revoked_at="2026-12-19T13:00:00Z",
                evidence={"reason":"owner_revoked"},
                audit={**audit,"timestamp":"2026-12-19T13:00:00Z"},
            )
        root=self.conn.execute(
            "SELECT status,root_revision,revoked_by,revoked_at FROM skill_trust_roots WHERE key_id=?",
            (self.trust_root["key_id"],),
        ).fetchone()
        self.assertEqual(tuple(root),("trusted",1,None,None))
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM skill_trust_root_events WHERE root_revision=2").fetchone()[0],0,
        )
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM audit_events WHERE action='trust_root.revoke.v02'").fetchone()[0],0,
        )

    def test_v02_trust_root_reader_rejects_unbound_revocation_evidence(self):
        self._revoke_v02_fixture_root()
        self.conn.execute("DROP TRIGGER trg_skill_trust_root_events_no_update")
        self.conn.execute(
            """UPDATE skill_trust_root_events SET evidence_json='{}'
               WHERE key_id=? AND root_revision=2""",
            (self.trust_root["key_id"],),
        )
        with self.assertRaisesRegex(StorageError,"TRUST_ROOT_REVOCATION_EVIDENCE_MISMATCH"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=self.trust_root["key_id"])

    def test_v02_trust_root_reader_rejects_mismatched_revocation_identity(self):
        self._revoke_v02_fixture_root()
        row = self.conn.execute(
            """SELECT evidence_json FROM skill_trust_root_events
               WHERE key_id=? AND root_revision=2""",
            (self.trust_root["key_id"],),
        ).fetchone()
        evidence = json.loads(row["evidence_json"])
        evidence["key_fingerprint"] = "tampered-fingerprint"
        self.conn.execute("DROP TRIGGER trg_skill_trust_root_events_no_update")
        self.conn.execute(
            """UPDATE skill_trust_root_events SET evidence_json=?
               WHERE key_id=? AND root_revision=2""",
            (json.dumps(evidence), self.trust_root["key_id"]),
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_REVOCATION_EVIDENCE_MISMATCH"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=self.trust_root["key_id"])

    def test_v02_trust_root_reader_rejects_ambiguous_revocation_audit(self):
        self._revoke_v02_fixture_root()
        self.conn.execute(
            """INSERT INTO audit_events
               (audit_id,task_id,step_id,actor_type,actor_id,action,target_ref,
                policy_decision,approval_ref,result,error_code,timestamp,correlation_id)
               SELECT 'duplicate-revoke-audit',task_id,step_id,actor_type,actor_id,action,target_ref,
                      policy_decision,approval_ref,result,error_code,timestamp,correlation_id
               FROM audit_events WHERE action='trust_root.revoke.v02'"""
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_AUDIT_CHAIN_AMBIGUOUS"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=self.trust_root["key_id"])

    def test_v02_trust_root_reader_rejects_mismatched_revocation_audit_correlation(self):
        self._revoke_v02_fixture_root()
        row = self.conn.execute(
            """SELECT evidence_json FROM skill_trust_root_events
               WHERE key_id=? AND root_revision=2""",
            (self.trust_root["key_id"],),
        ).fetchone()
        evidence = json.loads(row["evidence_json"])
        evidence["correlation_id"] = "tampered-correlation"
        self.conn.execute("DROP TRIGGER trg_skill_trust_root_events_no_update")
        self.conn.execute(
            """UPDATE skill_trust_root_events SET evidence_json=?
               WHERE key_id=? AND root_revision=2""",
            (json.dumps(evidence), self.trust_root["key_id"]),
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_REVOCATION_EVIDENCE_MISMATCH"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=self.trust_root["key_id"])

    def test_v02_revoked_trust_root_cannot_ingest_artifact(self):
        self._revoke_v02_fixture_root()
        with self.assertRaisesRegex(StorageError,"TRUST_ROOT_NOT_ACTIVE"):
            self.ingest()
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM skill_provenance_records").fetchone()[0],0,
        )


if __name__=="__main__":
    unittest.main()
