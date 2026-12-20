"""Transactional SQLite repository and migration runner tests."""
import hashlib
import base64
import json
import sqlite3
import tempfile
from dataclasses import replace
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jarvis_core.owner_auth import OwnerAuthenticationService
from jarvis_core.validation import CoreValidationError

from jarvis_core.action_snapshot import create_action_snapshot
from jarvis_core.canonical_action_input import build_canonical_action_input
from jarvis_core.dispatcher import CoreDispatcher, CoreDispatcherError
from jarvis_core.receipt_bridge import CoreReceiptVerificationBridge
from jarvis_core.recovery_coordinator import CoreRecoveryCoordinator
from jarvis_core.runtime_composition import CoreRuntimeComposition, RuntimeCompositionError
from jarvis_core.lifecycle import CoreState
from jarvis_core.result_verifier import FakeWorkerResultVerifier
from jarvis_core.task_coordinator import TaskCoordinator
from jarvis_core.resource_governor import ResourceGovernor
from jarvis_core.task_scheduler import TaskScheduler
from jarvis_core.policy import sha256_digest
from jarvis_core.sqlite_store import (
    Migration, SQLiteTaskRepository, StorageError, apply_migrations, connect_database,
)
from jarvis_core.trust_root_snapshot import build_trust_root_checkpoint_statement, TrustRootSnapshotError
from jarvis_core.evidence_signing import EphemeralEd25519TestSigner, EvidenceSigningService
from jarvis_core.evidence_checkpoint import create_signed_checkpoint, verify_and_advance_checkpoint
from jarvis_core.checkpoint_anchor import InMemoryCheckpointAnchorStore
from jarvis_core.checkpoint_bundle import export_checkpoint_bundle, import_checkpoint_bundle

ROOT = Path(__file__).resolve().parents[1]
INITIAL = (ROOT / "database" / "001_initial_schema.sql").read_text(encoding="utf-8")
OUTBOX = (ROOT / "database" / "002_execution_outbox.sql").read_text(encoding="utf-8")
REGISTRY = (ROOT / "database" / "003_core_registry.sql").read_text(encoding="utf-8")
SNAPSHOTS = (ROOT / "database" / "004_action_snapshots.sql").read_text(encoding="utf-8")
CAPABILITIES = (ROOT / "database" / "005_execution_capabilities.sql").read_text(encoding="utf-8")
PROVENANCE = (ROOT / "database" / "006_skill_provenance.sql").read_text(encoding="utf-8")
REVOCATION = (ROOT / "database" / "007_trust_root_revocation.sql").read_text(encoding="utf-8")
OWNER_IDENTITY = (ROOT / "database" / "009_owner_identity.sql").read_text(encoding="utf-8")
SCHEDULING = (ROOT / "database" / "010_task_scheduling.sql").read_text(encoding="utf-8")
RECEIPTS = (ROOT / "database" / "011_execution_receipts.sql").read_text(encoding="utf-8")
PROVIDER_CONFIGS = (ROOT / "database" / "012_provider_configurations.sql").read_text(encoding="utf-8")
PROVIDER_ACQUISITION = (ROOT / "database" / "013_provider_acquisition_ledger.sql").read_text(encoding="utf-8")
MIGRATION_014 = (ROOT / "database" / "014_v02_evidence_foundations.sql").read_text(encoding="utf-8")
OWNER_REVIEWS = (ROOT / "database" / "008_skill_owner_reviews.sql").read_text(encoding="utf-8")
NOW = "2026-12-19T12:00:00Z"


class SQLiteStoreTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("SELECT json_valid('{}')")
        apply_migrations(self.conn, [
            Migration(1, "001_initial_schema.sql", INITIAL),
            Migration(2, "002_execution_outbox.sql", OUTBOX),
            Migration(3, "003_core_registry.sql", REGISTRY),
            Migration(4, "004_action_snapshots.sql", SNAPSHOTS),
            Migration(5, "005_execution_capabilities.sql", CAPABILITIES),
            Migration(6, "006_skill_provenance.sql", PROVENANCE),
            Migration(7, "007_trust_root_revocation.sql", REVOCATION),
            Migration(8, "008_skill_owner_reviews.sql", OWNER_REVIEWS),
            Migration(9, "009_owner_identity.sql", OWNER_IDENTITY),
            Migration(10, "010_task_scheduling.sql", SCHEDULING),
            Migration(11, "011_execution_receipts.sql", RECEIPTS),
            Migration(12, "012_provider_configurations.sql", PROVIDER_CONFIGS),
            Migration(13, "013_provider_acquisition_ledger.sql", PROVIDER_ACQUISITION),
            Migration(14, "014_v02_evidence_foundations.sql", MIGRATION_014),
        ])
        self.seed()
        self.repo = SQLiteTaskRepository(self.conn)

    def tearDown(self):
        self.conn.close()

    def seed(self):
        self.conn.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                          ("session_0001","desktop_text","standard",NOW,NOW))
        self.conn.execute(
            "INSERT INTO requests(request_id,session_id,user_goal,constraints_json,created_at) VALUES(?,?,?,?,?)",
            ("request_0001","session_0001","Test","{}",NOW))
        self.conn.execute(
            "INSERT INTO tasks(task_id,request_id,status,created_at,updated_at,version) VALUES(?,?,?,?,?,?)",
            ("task_0001","request_0001","queued",NOW,NOW,1))

    def event(self, seq=1, event_id="event_0001", state="understanding"):
        return {"schema_version":"0.1","event_id":event_id,"task_id":"task_0001",
                "step_id":None,"sequence":seq,"event_type":"task.state_changed",
                "actor":{"type":"core","id":"jarvis-core"},"timestamp":NOW,
                "payload":{"to_state":state},"correlation_id":"trace_0001"}

    def audit(self, audit_id="audit_0001"):
        return {"audit_id":audit_id,"task_id":"task_0001","step_id":None,
                "actor_type":"core","actor_id":"jarvis-core","action":"task.transition",
                "target_ref":"task:task_0001","policy_decision":"allowed",
                "approval_ref":None,"result":"success","error_code":None,
                "timestamp":NOW,"correlation_id":"trace_0001"}


    def owner_principal(self, suffix="approval", now=NOW):
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        enrolled = self.repo.register_owner_identity(
            public_key_b64=base64.b64encode(public_key).decode("ascii"),
            created_at=now,
        )
        issue_audit = self.audit(f"owner_issue_{suffix}")
        issue_audit.update({
            "task_id": None, "step_id": None, "actor_type": "core",
            "actor_id": "jarvis-core", "action": "owner.auth.challenge.issue",
            "policy_decision": "allowed", "result": "success",
        })
        challenge = self.repo.issue_owner_auth_challenge(
            owner_id=enrolled["owner_id"], now=now, audit=issue_audit,
        )
        signature = private_key.sign(base64.b64decode(challenge["payload_b64"]))
        redeem_audit = self.audit(f"owner_redeem_{suffix}")
        redeem_audit.update({
            "task_id": None, "step_id": None, "actor_type": "core",
            "actor_id": "jarvis-core", "action": "owner.auth.challenge.redeem",
            "target_ref": f"owner:{enrolled['owner_id']}#challenge:{challenge['challenge_id']}",
            "policy_decision": "allowed", "result": "authenticated",
            "error_code": None,
        })
        return OwnerAuthenticationService(self.repo).authenticate(
            challenge_id=challenge["challenge_id"],
            signature_b64=base64.b64encode(signature).decode("ascii"),
            now=now, audit=redeem_audit,
        )

    def registry_manifest(self):
        return {
            "manifest_version":"0.1","skill_id":"demo.registry","skill_version":"1.0",
            "provider":"jarvis-core","description":"Registry test skill",
            "entrypoint":{"transport":"stdio","protocol_version":"0.1"},
            "input_schema":{"type":"object"},"output_schema_ref":"demo.output.v1",
            "permissions":[{"type":"filesystem.read","scope":"workspace:/reports"}],
            "behavior":{"read_only":True,"has_side_effects":False,"reversible":True,
                "supports_cancel":True,"idempotent":True,"max_timeout_seconds":30,"max_concurrency":1},
            "data_handling":{"network_access":False,"sends_data_to_external_services":False,
                "external_services":[]},
            "verification_methods":["result_schema"],
            "publisher":{"kind":"builtin","identity":"jarvis-core"},
        }

    def registry_audit(self, action, target, audit_id="audit_registry"):
        return {"audit_id":audit_id,"task_id":None,"step_id":None,
            "actor_type":"core","actor_id":"jarvis-core","action":action,
            "target_ref":target,"policy_decision":"not_applicable" if action in {"skill.registry.stage", "skill.registry.stage.v02"} else "allowed",
            "approval_ref":None,"result":"success","error_code":None,
            "timestamp":NOW,"correlation_id":"trace_registry"}

    def test_skill_registration_is_staged_and_never_auto_enabled(self):
        manifest=self.registry_manifest()
        digest=self.repo.stage_skill_manifest(
            manifest=manifest,source_ref="builtin://demo.registry",
            actor_id="jarvis-core",now=NOW,
            audit=self.registry_audit("skill.registry.stage","skill:demo.registry@1.0"))
        row=self.conn.execute(
            "SELECT verification_status,lifecycle_status,manifest_digest FROM skill_registry"
        ).fetchone()
        self.assertEqual(tuple(row),("pending_review","staged",digest))
        self.assertIsNone(self.repo.get_enabled_skill_manifest(
            skill_id="demo.registry",skill_version="1.0"))

    def test_skill_registry_audit_failure_rolls_back_staging(self):
        self.conn.execute("""CREATE TRIGGER reject_registry_audit BEFORE INSERT ON audit_events
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.stage_skill_manifest(
                manifest=self.registry_manifest(),source_ref="builtin://demo.registry",
                actor_id="jarvis-core",now=NOW,
                audit=self.registry_audit("skill.registry.stage","skill:demo.registry@1.0"))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM skill_registry").fetchone()[0],0)

    def test_session_permission_grant_and_revoke_are_audited(self):
        target="session:session_0001:filesystem.read:workspace:/reports"
        self.repo.grant_session_permission(
            grant_id="grant_0001",session_id="session_0001",
            permission_type="filesystem.read",scope="workspace:/reports",
            granted_by="jarvis-core",now=NOW,
            audit=self.registry_audit("session.permission.grant",target,"audit_grant"))
        self.assertEqual(self.repo.get_active_session_permissions(session_id="session_0001"),
            [{"type":"filesystem.read","scope":"workspace:/reports"}])
        self.repo.revoke_session_permission(
            grant_id="grant_0001",revoked_by="jarvis-core",now=NOW,
            audit=self.registry_audit("session.permission.revoke",target,"audit_revoke"))
        self.assertEqual(self.repo.get_active_session_permissions(session_id="session_0001"),[])
        self.assertEqual(self.conn.execute("SELECT count(*) FROM audit_events").fetchone()[0],2)

    def test_duplicate_active_session_grant_is_rejected(self):
        target="session:session_0001:filesystem.read:workspace:/reports"
        args={"session_id":"session_0001","permission_type":"filesystem.read",
            "scope":"workspace:/reports","granted_by":"jarvis-core","now":NOW}
        self.repo.grant_session_permission(
            grant_id="grant_0001",**args,
            audit=self.registry_audit("session.permission.grant",target,"audit_grant_1"))
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.grant_session_permission(
                grant_id="grant_0002",**args,
                audit=self.registry_audit("session.permission.grant",target,"audit_grant_2"))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM session_permission_grants").fetchone()[0],1)

    def test_grant_audit_failure_rolls_back_permission(self):
        self.conn.execute("""CREATE TRIGGER reject_grant_audit BEFORE INSERT ON audit_events
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        target="session:session_0001:filesystem.read:workspace:/reports"
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.grant_session_permission(
                grant_id="grant_0001",session_id="session_0001",
                permission_type="filesystem.read",scope="workspace:/reports",
                granted_by="jarvis-core",now=NOW,
                audit=self.registry_audit("session.permission.grant",target))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM session_permission_grants").fetchone()[0],0)

    def test_migration_applies_and_is_idempotent(self):
        apply_migrations(self.conn, [Migration(1,"001_initial_schema.sql",INITIAL)])
        self.assertEqual(self.conn.execute("SELECT count(*) FROM schema_migrations").fetchone()[0],14)

    def test_provenance_schema_adds_trust_roots_and_registry_binding(self):
        columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(skill_registry)")}
        self.assertIn("artifact_digest", columns)
        self.assertIn("provenance_id", columns)
        self.assertIsNotNone(self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='skill_provenance_records'"
        ).fetchone())
        self.assertIsNotNone(self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='skill_trust_roots'"
        ).fetchone())

    def test_trust_root_identity_and_provenance_evidence_are_immutable(self):
        self.conn.execute(
            """INSERT INTO skill_trust_roots
               (key_id,publisher_id,algorithm,public_key_b64,key_fingerprint,status,
                valid_from,created_by,created_at)
               VALUES(?,?,?,?,?,'trusted',?,?,?)""",
            ("root_test","publisher.test","ed25519","A"*43+"=","sha256:"+"a"*64,
             NOW,"owner",NOW))
        self.conn.execute(
            """INSERT INTO skill_trust_root_events
               (event_id,key_id,event_type,actor_id,occurred_at,evidence_json)
               VALUES(?,?,?,?,?,?)""",
            ("root_event_1","root_test","trust_root.added","owner",NOW,"{}"))
        with self.assertRaisesRegex(sqlite3.IntegrityError,"identity is immutable"):
            self.conn.execute("UPDATE skill_trust_roots SET public_key_b64=? WHERE key_id=?",
                              ("B"*43+"=","root_test"))
        with self.assertRaisesRegex(sqlite3.IntegrityError,"append-only"):
            self.conn.execute("DELETE FROM skill_trust_root_events WHERE event_id='root_event_1'")
        self.conn.execute(
            "UPDATE skill_trust_roots SET status='revoked',revoked_by='owner',revoked_at=? WHERE key_id='root_test'",
            (NOW,))
        with self.assertRaisesRegex(sqlite3.IntegrityError,"cannot be reactivated"):
            self.conn.execute(
                "UPDATE skill_trust_roots SET status='trusted',revoked_by=NULL,revoked_at=NULL WHERE key_id='root_test'")
        with self.assertRaisesRegex(sqlite3.IntegrityError,"retained for audit"):
            self.conn.execute("DELETE FROM skill_trust_roots WHERE key_id='root_test'")

    def test_checksum_drift_is_rejected(self):
        with self.assertRaisesRegex(StorageError,"MIGRATION_CHECKSUM_MISMATCH"):
            apply_migrations(self.conn,[Migration(1,"001_initial_schema.sql",INITIAL+"\n-- drift")])

    def test_migration_versions_must_be_contiguous(self):
        with self.assertRaisesRegex(StorageError, "MIGRATION_HISTORY_GAP"):
            apply_migrations(self.conn, [Migration(16, "016_gap.sql",
                "CREATE TABLE skipped_version(id INTEGER);")])
        self.assertIsNone(self.conn.execute(
            "SELECT name FROM sqlite_master WHERE name='skipped_version'").fetchone())

    def test_failed_migration_rolls_back_ddl(self):
        conn=sqlite3.connect(":memory:",isolation_level=None)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                apply_migrations(conn,[Migration(1,"bad.sql",
                    "CREATE TABLE transient(id INTEGER);\nINVALID SQL;\n")])
            self.assertEqual(conn.execute(
                "SELECT count(*) FROM sqlite_master WHERE name='transient'").fetchone()[0],0)
            self.assertIsNone(conn.execute(
                "SELECT name FROM sqlite_master WHERE name='schema_migrations'").fetchone())
        finally:
            conn.close()

    def invocation(self):
        return {
            "invocation_id":"invocation_0001","task_id":"task_0001",
            "step_id":"step_0001","skill_id":"demo","skill_version":"0.1",
            "idempotency_key":"idem_0001","input":{"mode":"dry_run","value":7},
            "deadline":"2099-01-01T00:00:00Z","correlation_id":"trace_invocation_0001",
        }

    def seed_ready_step_and_running_task(self):
        self.conn.execute("UPDATE tasks SET status='running', version=2 WHERE task_id='task_0001'")
        self.conn.execute(
            """INSERT INTO task_steps(step_id,task_id,ordinal,skill_id,skill_version,status,
               input_json,idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_0001","task_0001",0,"demo","0.1","ready","{}","idem_0001",NOW,NOW))

    def test_invocation_is_persisted_before_outbox_dispatch(self):
        self.seed_ready_step_and_running_task()
        digest=self.repo.prepare_invocation(
            invocation=self.invocation(),outbox_id="outbox_0001",now=NOW)
        self.assertTrue(digest.startswith("sha256:"))
        self.assertEqual(self.conn.execute(
            "SELECT status FROM skill_invocations").fetchone()[0],"prepared")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox").fetchone()[0],"pending")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM task_steps WHERE step_id='step_0001'").fetchone()[0],"ready")

    def test_outbox_claim_and_ack_are_durable_but_not_completion(self):
        self.seed_ready_step_and_running_task()
        self.repo.prepare_invocation(
            invocation=self.invocation(),outbox_id="outbox_0001",now=NOW)
        claimed=self.repo.claim_next_outbox(claim_token="claim_0001",now=NOW,allow_legacy_test_only=True)
        self.assertEqual(claimed["invocation_id"],"invocation_0001")
        self.assertEqual(claimed["request"]["input"],{"mode":"dry_run","value":7})
        self.assertEqual(self.conn.execute(
            "SELECT status FROM task_steps WHERE step_id='step_0001'").fetchone()[0],"running")
        self.repo.acknowledge_dispatch(
            invocation_id="invocation_0001",claim_token="claim_0001",
            executor_ref="executor-session-1",now=NOW)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM skill_invocations").fetchone()[0],"accepted")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox").fetchone()[0],"delivered")
        self.assertIsNone(self.conn.execute(
            "SELECT result_json FROM skill_invocations").fetchone()[0])

    def test_paused_task_outbox_is_not_claimed(self):
        self.seed_ready_step_and_running_task()
        self.repo.prepare_invocation(
            invocation=self.invocation(),outbox_id="outbox_0001",now=NOW)
        self.conn.execute("UPDATE tasks SET status='paused' WHERE task_id='task_0001'")
        self.assertIsNone(self.repo.claim_next_outbox(claim_token="claim_paused",now=NOW,allow_legacy_test_only=True))
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox").fetchone()[0],"pending")

    def test_cancel_requested_task_outbox_is_not_claimed(self):
        self.seed_ready_step_and_running_task()
        self.repo.prepare_invocation(
            invocation=self.invocation(),outbox_id="outbox_0001",now=NOW)
        self.conn.execute("UPDATE tasks SET cancel_requested=1 WHERE task_id='task_0001'")
        self.assertIsNone(self.repo.claim_next_outbox(claim_token="claim_cancel",now=NOW,allow_legacy_test_only=True))
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox").fetchone()[0],"pending")

    def test_restart_marks_unacknowledged_dispatch_unknown_and_never_requeues(self):
        self.seed_ready_step_and_running_task()
        self.repo.prepare_invocation(
            invocation=self.invocation(),outbox_id="outbox_0001",now=NOW)
        self.repo.claim_next_outbox(claim_token="claim_0001",now=NOW,allow_legacy_test_only=True)
        result=self.repo.recover_interrupted_tasks(now=NOW)
        self.assertEqual(result[0]["unknown_invocation_ids"],["invocation_0001"])
        self.assertEqual(self.conn.execute(
            "SELECT status FROM skill_invocations").fetchone()[0],"unknown")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox").fetchone()[0],"unknown")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM task_steps WHERE step_id='step_0001'").fetchone()[0],"unknown")
        self.assertIsNone(self.repo.claim_next_outbox(claim_token="claim_0002",now=NOW,allow_legacy_test_only=True))

    def test_restart_recovery_pauses_task_and_marks_step_interrupted(self):
        self.conn.execute("UPDATE tasks SET status='running', version=4 WHERE task_id='task_0001'")
        self.conn.execute(
            """INSERT INTO task_steps(step_id,task_id,ordinal,skill_id,skill_version,status,
               input_json,idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_running","task_0001",0,"demo","0.1","running","{}","idem_running",NOW,NOW))
        result=self.repo.recover_interrupted_tasks(now=NOW)
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]["state"],"paused")
        self.assertTrue(result[0]["recovery_required"])
        self.assertEqual(tuple(self.conn.execute(
            "SELECT status,version FROM tasks WHERE task_id='task_0001'").fetchone()),
            ("paused",5))
        self.assertEqual(self.conn.execute(
            "SELECT status FROM task_steps WHERE step_id='step_running'").fetchone()[0],
            "interrupted")
        self.assertEqual(self.conn.execute(
            "SELECT event_type FROM task_events").fetchone()[0],
            "task.recovered_after_restart")
        self.assertEqual(self.conn.execute(
            "SELECT action FROM audit_events").fetchone()[0],
            "task.recovery")
        self.assertEqual(self.repo.recover_interrupted_tasks(now=NOW), [])

    def test_restart_recovery_rolls_back_without_audit(self):
        self.conn.execute("UPDATE tasks SET status='verifying', version=2 WHERE task_id='task_0001'")
        self.conn.execute(
            """CREATE TRIGGER reject_recovery_audit BEFORE INSERT ON audit_events
               BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.recover_interrupted_tasks(now=NOW)
        self.assertEqual(tuple(self.conn.execute(
            "SELECT status,version FROM tasks WHERE task_id='task_0001'").fetchone()),
            ("verifying",2))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM task_events").fetchone()[0],0)

    def test_transition_and_event_commit_together(self):
        version=self.repo.transition(task_id="task_0001",target_state="understanding",
            expected_version=1,event=self.event(),audit=self.audit())
        self.assertEqual(version,2)
        self.assertEqual(tuple(self.conn.execute("SELECT status,version FROM tasks").fetchone()),
                         ("understanding",2))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM task_events").fetchone()[0],1)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM audit_events").fetchone()[0],1)

    def test_audit_failure_rolls_back_state_and_event(self):
        bad=self.audit()
        bad["policy_decision"]="model_says_yes"
        with self.assertRaises(Exception):
            self.repo.transition(task_id="task_0001",target_state="understanding",
                expected_version=1,event=self.event(),audit=bad)
        self.assertEqual(tuple(self.conn.execute("SELECT status,version FROM tasks").fetchone()),
                         ("queued",1))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM task_events").fetchone()[0],0)

    def test_transition_rejects_unbound_audit(self):
        bad=self.audit()
        bad["correlation_id"]="another_trace"
        with self.assertRaisesRegex(StorageError,"AUDIT_TRANSITION_MISMATCH"):
            self.repo.transition(task_id="task_0001",target_state="understanding",
                expected_version=1,event=self.event(),audit=bad)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM tasks WHERE task_id='task_0001'").fetchone()[0],"queued")

    def test_required_audit_missing_blocks_transition(self):
        with self.assertRaisesRegex(StorageError,"AUDIT_REQUIRED"):
            self.repo.transition(task_id="task_0001",target_state="understanding",
                expected_version=1,event=self.event())
        self.assertEqual(self.conn.execute("SELECT status FROM tasks").fetchone()[0],"queued")

    def test_duplicate_event_id_and_sequence_are_rejected(self):
        self.repo.append_event(self.event())
        with self.assertRaisesRegex(Exception, "EVENT_ID_DUPLICATE"):
            self.repo.append_event(self.event(seq=2))
        with self.assertRaises(Exception):
            self.repo.append_event(self.event(seq=1,event_id="event_0002"))

    def test_optimistic_version_conflict(self):
        self.repo.transition(task_id="task_0001",target_state="understanding",
            expected_version=1,event=self.event(),audit=self.audit())
        with self.assertRaisesRegex(Exception,"TASK_VERSION_CONFLICT"):
            self.repo.transition(task_id="task_0001",target_state="planning",
                expected_version=1,event=self.event(seq=2,state="planning"),
                audit=self.audit("audit_0002"))

    def file_skill_manifest(self):
        return {
            "manifest_version":"0.1","skill_id":"jarvis.files.read","skill_version":"0.1",
            "provider":"jarvis-core","description":"Read-only file skill test fixture",
            "entrypoint":{"transport":"stdio","protocol_version":"0.1"},
            "input_schema":{"type":"object"},"output_schema_ref":"files.read.output.v1",
            "permissions":[{"type":"filesystem.read","scope":"workspace:/reports"}],
            "behavior":{"read_only":True,"has_side_effects":False,"reversible":True,
                "supports_cancel":True,"idempotent":True,"max_timeout_seconds":30,"max_concurrency":1},
            "data_handling":{"network_access":False,"sends_data_to_external_services":False,
                "external_services":[]},
            "verification_methods":["result_schema"],
            "publisher":{"kind":"builtin","identity":"jarvis-core"},
        }

    def seed_dispatch_trust(self):
        manifest = self.file_skill_manifest()
        manifest_json = json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=False)
        digest = "sha256:" + hashlib.sha256(manifest_json.encode("utf-8")).hexdigest()
        self.conn.execute(
            """INSERT INTO skill_registry
               (skill_id,skill_version,manifest_json,manifest_digest,publisher_kind,source_ref,
                verification_status,lifecycle_status,created_by,created_at,updated_at)
               VALUES(?,?,?,?,?,?,'verified','enabled',?,?,?)""",
            ("jarvis.files.read","0.1",manifest_json,digest,"builtin",
             "test://verified-fixture","jarvis-test",NOW,NOW))
        self.conn.execute(
            """INSERT INTO session_permission_grants
               (grant_id,session_id,permission_type,scope,granted_by,granted_at)
               VALUES(?,?,?,?,?,?)""",
            ("grant_dispatch_fixture","session_0001","filesystem.read",
             "workspace:/reports","jarvis-test",NOW))
        return digest

    def snapshot_fixture(self):
        self.conn.execute(
            """INSERT INTO task_steps(step_id,task_id,ordinal,skill_id,skill_version,status,
               input_json,idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_snap_1","task_0001",0,"jarvis.files.read","0.1","ready","{}","idem_snap_1",NOW,NOW))
        manifest = self.file_skill_manifest()
        canonical_input = build_canonical_action_input(
            parameters={"limit":1024},
            permissions=manifest["permissions"],
            network_access=manifest["data_handling"]["network_access"],
            sends_data_to_external_services=manifest["data_handling"]["sends_data_to_external_services"],
            external_services=manifest["data_handling"]["external_services"],
            privacy="local_only",
        )
        return create_action_snapshot(
            task_id="task_0001", step_id="step_snap_1", session_id="session_0001",
            manifest=manifest, manifest_digest=sha256_digest(manifest), operation="read",
            target_ref="workspace:/reports/a.txt", canonical_input=canonical_input,
            privacy="local_only", risk_level="L1", reversibility="reversible",
            policy_decision="approval_required", created_at=NOW)

    def test_action_snapshot_persistence_and_bound_approval(self):
        from jarvis_core.policy import sha256_digest
        snapshot = self.snapshot_fixture()
        audit = self.audit("audit_snapshot")
        audit.update({"step_id":"step_snap_1","action":"action_snapshot.persist",
                      "target_ref":"action-snapshot:snapshot_1"})
        self.repo.persist_action_snapshot(snapshot=snapshot,snapshot_id="snapshot_1",audit=audit)
        stored = self.conn.execute(
            "SELECT snapshot_digest FROM action_snapshots WHERE snapshot_id='snapshot_1'"
        ).fetchone()[0]
        self.assertEqual(stored,snapshot.snapshot_digest)

        approval_audit = self.audit("audit_create_approval")
        approval_audit.update({"step_id":"step_snap_1","action":"approval.create",
                               "approval_ref":"approval_snap_1",
                               "target_ref":"action-snapshot:snapshot_1"})
        self.repo.create_bound_approval(
            approval_id="approval_snap_1",snapshot_id="snapshot_1",
            expires_at="2099-01-01T00:00:00Z",now=NOW,audit=approval_audit)
        row = self.conn.execute(
            "SELECT status,snapshot_digest,parameters_digest FROM approvals WHERE approval_id='approval_snap_1'"
        ).fetchone()
        self.assertEqual(row["status"],"pending")
        self.assertEqual(row["snapshot_digest"],snapshot.snapshot_digest)
        self.assertEqual(row["parameters_digest"],snapshot.parameters_digest)

        principal = self.owner_principal("snapshot")
        decision_audit = self.audit("audit_decide_snapshot")
        decision_audit.update({"step_id":"step_snap_1","action":"approval.decide",
                               "approval_ref":"approval_snap_1",
                               "target_ref":"action-snapshot:snapshot_1",
                               "actor_type":"user","actor_id":principal.owner_id,
                               "policy_decision":"approval_required","result":"approved"})
        audit_count_before = self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_AUTH_REQUIRED"):
            self.repo.decide_approval(
                approval_id="approval_snap_1",decision="approved",principal=principal,
                now=NOW,audit=decision_audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id='approval_snap_1'"
        ).fetchone()[0], "pending")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
                         audit_count_before)
        # Test-only fixture: downstream consumption is tested with a pre-approved row.
        self.conn.execute(
            "UPDATE approvals SET status='approved',approved_by='test-fixture',approved_at=? "
            "WHERE approval_id='approval_snap_1' AND status='pending'", (NOW,))
        consume_audit = self.audit("audit_consume_snapshot")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
                              "approval_ref":"approval_snap_1"})
        self.repo.consume_approval(approval_id="approval_snap_1",now=NOW,audit=consume_audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id='approval_snap_1'"
        ).fetchone()[0],"consumed")

    def _approved_snapshot_for_atomic_dispatch(self, suffix="atomic"):
        self.conn.execute("UPDATE tasks SET status='running' WHERE task_id='task_0001'")
        snapshot = self.snapshot_fixture()
        snapshot_id = f"snapshot_{suffix}"
        approval_id = f"approval_{suffix}"
        snap_audit = self.audit(f"audit_snapshot_{suffix}")
        snap_audit.update({"step_id":"step_snap_1","action":"action_snapshot.persist",
                           "target_ref":f"action-snapshot:{snapshot_id}"})
        self.repo.persist_action_snapshot(snapshot=snapshot,snapshot_id=snapshot_id,audit=snap_audit)
        create_audit = self.audit(f"audit_create_{suffix}")
        create_audit.update({"step_id":"step_snap_1","action":"approval.create",
                             "approval_ref":approval_id,"target_ref":f"action-snapshot:{snapshot_id}"})
        self.repo.create_bound_approval(approval_id=approval_id,snapshot_id=snapshot_id,
            expires_at="2099-01-01T00:00:00Z",now=NOW,audit=create_audit)
        # Test-only fixture: create the approved state needed by downstream
        # consumption/outbox tests without invoking a production decision API.
        changed = self.conn.execute(
            "UPDATE approvals SET status='approved',approved_by='test-fixture',approved_at=? "
            "WHERE approval_id=? AND status='pending'", (NOW, approval_id))
        self.assertEqual(changed.rowcount, 1)
        return approval_id

    def test_approval_consumption_and_outbox_preparation_are_atomic(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch()
        invocation = {
            "invocation_id":"inv_atomic_1","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        audit = self.audit("audit_atomic_consume")
        audit.update({"step_id":"step_snap_1","action":"approval.consume",
                      "approval_ref":approval_id,"target_ref":f"action-snapshot:snapshot_atomic",
                      "policy_decision":"approval_required"})
        digest = self.repo.consume_approval_and_prepare_invocation(
            approval_id=approval_id,invocation=invocation,outbox_id="outbox_atomic_1",
            now=NOW,consume_audit=audit)
        self.assertEqual(digest, "sha256:" + __import__("hashlib").sha256(
            b'{"limit":1024}').hexdigest())
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()[0], "consumed")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM skill_invocations WHERE invocation_id='inv_atomic_1'"
        ).fetchone()[0], "prepared")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox WHERE outbox_id='outbox_atomic_1'"
        ).fetchone()[0], "pending")

    def test_approval_invocation_outbox_and_capability_are_one_atomic_commit(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("all_in_one")
        invocation = {
            "invocation_id":"inv_all_in_one","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit("audit_all_in_one_consume")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_all_in_one",
            "policy_decision":"approval_required"})
        issue_audit = self.audit("audit_all_in_one_capability")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":"capability:cap_all_in_one"})
        result = self.repo.consume_approval_and_prepare_invocation(
            approval_id=approval_id,invocation=invocation,outbox_id="outbox_all_in_one",
            now=NOW,consume_audit=consume_audit,capability_id="cap_all_in_one",
            capability_audit=issue_audit)
        self.assertEqual(result["input_digest"], "sha256:" + __import__("hashlib").sha256(
            b'{"limit":1024}').hexdigest())
        self.assertTrue(result["capability_token"])
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()[0], "consumed")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM skill_invocations WHERE invocation_id='inv_all_in_one'"
        ).fetchone()[0], "prepared")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox WHERE outbox_id='outbox_all_in_one'"
        ).fetchone()[0], "pending")
        capability = self.conn.execute(
            "SELECT token_hash,status FROM execution_capabilities WHERE capability_id='cap_all_in_one'"
        ).fetchone()
        self.assertEqual(capability["status"], "issued")
        self.assertNotEqual(capability["token_hash"], result["capability_token"])

    def test_capability_audit_failure_rolls_back_entire_approval_execution_commit(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("all_rollback")
        invocation = {
            "invocation_id":"inv_all_rollback","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit("audit_all_rollback_consume")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_all_rollback",
            "policy_decision":"approval_required"})
        issue_audit = self.audit("audit_all_rollback_capability")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":"capability:cap_all_rollback"})
        issue_audit["correlation_id"] = "different_trace"
        with self.assertRaisesRegex(StorageError, "CAPABILITY_AUDIT_MISMATCH"):
            self.repo.consume_approval_and_prepare_invocation(
                approval_id=approval_id,invocation=invocation,outbox_id="outbox_all_rollback",
                now=NOW,consume_audit=consume_audit,capability_id="cap_all_rollback",
                capability_audit=issue_audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()[0], "approved")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM skill_invocations WHERE invocation_id='inv_all_rollback'"
        ).fetchone()[0], 0)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM execution_outbox WHERE outbox_id='outbox_all_rollback'"
        ).fetchone()[0], 0)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM execution_capabilities WHERE capability_id='cap_all_rollback'"
        ).fetchone()[0], 0)

    def test_outbox_claim_requires_and_atomically_consumes_capability(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("claim_gate")
        invocation = {
            "invocation_id":"inv_claim_gate","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit("audit_claim_gate_consume")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_claim_gate",
            "policy_decision":"approval_required"})
        issue_audit = self.audit("audit_claim_gate_issue")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":"capability:cap_claim_gate"})
        self.seed_dispatch_trust()
        bundle = self.repo.consume_approval_and_prepare_invocation(
            approval_id=approval_id,invocation=invocation,outbox_id="outbox_claim_gate",
            now=NOW,consume_audit=consume_audit,capability_id="cap_claim_gate",
            capability_audit=issue_audit)
        self.assertEqual(tuple(self.conn.execute(
            "SELECT status,cancel_requested FROM tasks WHERE task_id='task_0001'"
        ).fetchone()), ("running", 0))
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox WHERE outbox_id='outbox_claim_gate'"
        ).fetchone()[0], "pending")
        with self.assertRaisesRegex(StorageError, "CAPABILITY_REQUIRED"):
            self.repo.claim_next_outbox(claim_token="claim_without_cap",now=NOW)
        claimed = self.repo.claim_next_outbox(
            claim_token="claim_with_cap",now=NOW,outbox_id="outbox_claim_gate",
            capability_token=bundle["capability_token"])
        self.assertEqual(claimed["invocation_id"], "inv_claim_gate")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_capabilities WHERE capability_id='cap_claim_gate'"
        ).fetchone()[0], "consumed")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox WHERE outbox_id='outbox_claim_gate'"
        ).fetchone()[0], "claimed")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM skill_invocations WHERE invocation_id='inv_claim_gate'"
        ).fetchone()[0], "dispatching")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM task_steps WHERE step_id='step_snap_1'"
        ).fetchone()[0], "running")
        with self.assertRaisesRegex(StorageError, "CAPABILITY_REQUIRED"):
            self.repo.claim_next_outbox(claim_token="claim_again",now=NOW)

    def _dispatcher_fixture(self, suffix="dispatcher"):
        approval_id = self._approved_snapshot_for_atomic_dispatch(suffix)
        invocation = {
            "invocation_id":f"inv_{suffix}","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit(f"audit_{suffix}_consume")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":f"action-snapshot:snapshot_{suffix}",
            "policy_decision":"approval_required"})
        issue_audit = self.audit(f"audit_{suffix}_issue")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":f"capability:cap_{suffix}"})
        self.conn.execute("UPDATE tasks SET status='ready',version=1 WHERE task_id='task_0001'")
        scheduler = TaskScheduler(ResourceGovernor(max_workers=1, max_memory_mb=512))
        coordinator = TaskCoordinator(self.repo, scheduler, clock=lambda: NOW)
        claim = coordinator.claim_next(correlation_id="trace_scheduler_claim")
        self.assertIsNotNone(claim)
        self.assertEqual(claim.task_id, "task_0001")
        return approval_id, invocation, consume_audit, issue_audit, claim, coordinator

    def test_core_dispatcher_prepares_and_claims_exact_capability_gated_outbox(self):
        approval_id, invocation, consume_audit, issue_audit, claim, coordinator = self._dispatcher_fixture()
        self.seed_dispatch_trust()
        dispatcher = CoreDispatcher(self.repo, coordinator, clock=lambda: NOW)
        envelope = dispatcher.prepare_and_claim(
            coordinator_claim=claim, approval_id=approval_id, invocation=invocation,
            outbox_id="outbox_dispatcher", consume_audit=consume_audit, capability_id="cap_dispatcher",
            capability_audit=issue_audit,
        )
        self.assertEqual(envelope.outbox_id, "outbox_dispatcher")
        self.assertEqual(envelope.invocation_id, "inv_dispatcher")
        self.assertEqual(envelope.request["task_id"], "task_0001")
        self.assertEqual(envelope.request["step_id"], "step_snap_1")
        with self.assertRaises(TypeError):
            envelope.request["input"]["limit"] = 2048
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_capabilities WHERE capability_id='cap_dispatcher'"
        ).fetchone()[0], "consumed")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox WHERE outbox_id='outbox_dispatcher'"
        ).fetchone()[0], "claimed")

    def test_core_dispatcher_requires_same_repository_instance_as_coordinator(self):
        _, _, _, _, _, coordinator = self._dispatcher_fixture("repo_mismatch")
        other_repository = SQLiteTaskRepository(self.conn)
        with self.assertRaisesRegex(CoreDispatcherError, "DISPATCHER_REPOSITORY_COORDINATOR_MISMATCH"):
            CoreDispatcher(other_repository, coordinator, clock=lambda: NOW)

    def test_core_dispatcher_rejects_forged_scheduler_lease(self):
        approval_id, invocation, consume_audit, issue_audit, claim, coordinator = self._dispatcher_fixture("forged")
        dispatcher = CoreDispatcher(self.repo, coordinator, clock=lambda: NOW)
        forged_lease = replace(claim.scheduler_lease, claim_token="not-the-issued-lease")
        forged_claim = replace(claim, scheduler_lease=forged_lease)
        with self.assertRaisesRegex(CoreDispatcherError, "DISPATCHER_COORDINATOR_CLAIM_INVALID"):
            dispatcher.prepare_and_claim(
                coordinator_claim=forged_claim, approval_id=approval_id,
                invocation=invocation, outbox_id="outbox_forged", consume_audit=consume_audit,
                capability_id="cap_forged", capability_audit=issue_audit,
            )
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()[0], "approved")

    def test_core_dispatcher_rejects_rewrapped_coordinator_claim(self):
        approval_id, invocation, consume_audit, issue_audit, claim, coordinator = self._dispatcher_fixture("rewrapped")
        dispatcher = CoreDispatcher(self.repo, coordinator, clock=lambda: NOW)
        forged_claim = replace(claim, running_version=claim.running_version + 1)
        with self.assertRaisesRegex(CoreDispatcherError, "DISPATCHER_COORDINATOR_CLAIM_INVALID"):
            dispatcher.prepare_and_claim(
                coordinator_claim=forged_claim, approval_id=approval_id,
                invocation=invocation, outbox_id="outbox_rewrapped",
                consume_audit=consume_audit, capability_id="cap_rewrapped",
                capability_audit=issue_audit,
            )
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()[0], "approved")

    def test_core_dispatcher_rejects_coordinator_version_drift_before_consuming_approval(self):
        approval_id, invocation, consume_audit, issue_audit, claim, coordinator = self._dispatcher_fixture("version_drift")
        self.conn.execute("UPDATE tasks SET version=version+1 WHERE task_id='task_0001'")
        dispatcher = CoreDispatcher(self.repo, coordinator, clock=lambda: NOW)
        with self.assertRaisesRegex(CoreDispatcherError, "DISPATCHER_DURABLE_GATE_REJECTED"):
            dispatcher.prepare_and_claim(
                coordinator_claim=claim, approval_id=approval_id, invocation=invocation,
                outbox_id="outbox_version_drift", consume_audit=consume_audit, capability_id="cap_version_drift",
                capability_audit=issue_audit,
            )
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()[0], "approved")
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM skill_invocations"
        ).fetchone()[0], 0)

    def test_dispatch_rejects_unverified_or_disabled_skill_without_consuming_capability(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("registry_gate")
        invocation = {
            "invocation_id":"inv_registry_gate","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit("audit_registry_gate_consume")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_registry_gate",
            "policy_decision":"approval_required"})
        issue_audit = self.audit("audit_registry_gate_issue")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":"capability:cap_registry_gate"})
        bundle = self.repo.consume_approval_and_prepare_invocation(
            approval_id=approval_id,invocation=invocation,outbox_id="outbox_registry_gate",
            now=NOW,consume_audit=consume_audit,capability_id="cap_registry_gate",
            capability_audit=issue_audit)
        with self.assertRaisesRegex(StorageError, "SKILL_NOT_VERIFIED_ENABLED"):
            self.repo.claim_next_outbox(
                claim_token="claim_registry_gate",now=NOW,outbox_id="outbox_registry_gate",
                capability_token=bundle["capability_token"])
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_capabilities WHERE capability_id='cap_registry_gate'"
        ).fetchone()[0], "issued")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox WHERE outbox_id='outbox_registry_gate'"
        ).fetchone()[0], "pending")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM skill_invocations WHERE invocation_id='inv_registry_gate'"
        ).fetchone()[0], "prepared")

    def test_dispatch_rejects_revoked_session_scope_without_consuming_capability(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("grant_gate")
        invocation = {
            "invocation_id":"inv_grant_gate","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit("audit_grant_gate_consume")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_grant_gate",
            "policy_decision":"approval_required"})
        issue_audit = self.audit("audit_grant_gate_issue")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":"capability:cap_grant_gate"})
        bundle = self.repo.consume_approval_and_prepare_invocation(
            approval_id=approval_id,invocation=invocation,outbox_id="outbox_grant_gate",
            now=NOW,consume_audit=consume_audit,capability_id="cap_grant_gate",
            capability_audit=issue_audit)
        self.seed_dispatch_trust()
        self.conn.execute(
            "UPDATE session_permission_grants SET revoked_by='test',revoked_at=? WHERE grant_id='grant_dispatch_fixture'",
            (NOW,))
        with self.assertRaisesRegex(StorageError, "SESSION_PERMISSION_NOT_GRANTED"):
            self.repo.claim_next_outbox(
                claim_token="claim_grant_gate",now=NOW,outbox_id="outbox_grant_gate",
                capability_token=bundle["capability_token"])
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_capabilities WHERE capability_id='cap_grant_gate'"
        ).fetchone()[0], "issued")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox WHERE outbox_id='outbox_grant_gate'"
        ).fetchone()[0], "pending")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM skill_invocations WHERE invocation_id='inv_grant_gate'"
        ).fetchone()[0], "prepared")

    def test_dispatch_rejects_manifest_digest_drift_after_approval(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("manifest_drift")
        invocation = {
            "invocation_id":"inv_manifest_drift","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit("audit_manifest_drift_consume")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_manifest_drift",
            "policy_decision":"approval_required"})
        issue_audit = self.audit("audit_manifest_drift_issue")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":"capability:cap_manifest_drift"})
        bundle = self.repo.consume_approval_and_prepare_invocation(
            approval_id=approval_id,invocation=invocation,outbox_id="outbox_manifest_drift",
            now=NOW,consume_audit=consume_audit,capability_id="cap_manifest_drift",
            capability_audit=issue_audit)
        self.seed_dispatch_trust()
        self.conn.execute(
            "UPDATE skill_registry SET manifest_json=? WHERE skill_id='jarvis.files.read'",
            ('{"skill_id":"jarvis.files.read","skill_version":"0.1","permissions":[]}',))
        with self.assertRaisesRegex(StorageError, "SKILL_MANIFEST_MISMATCH"):
            self.repo.claim_next_outbox(
                claim_token="claim_manifest_drift",now=NOW,outbox_id="outbox_manifest_drift",
                capability_token=bundle["capability_token"])
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_capabilities WHERE capability_id='cap_manifest_drift'"
        ).fetchone()[0], "issued")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_outbox WHERE outbox_id='outbox_manifest_drift'"
        ).fetchone()[0], "pending")

    def test_capability_is_hashed_bound_and_single_use(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("cap")
        invocation = {
            "invocation_id":"inv_cap_1","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit("audit_cap_approval_consume")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_cap",
            "policy_decision":"approval_required"})
        self.repo.consume_approval_and_prepare_invocation(
            approval_id=approval_id,invocation=invocation,outbox_id="outbox_cap_1",
            now=NOW,consume_audit=consume_audit)
        issue_audit = self.audit("audit_cap_issue")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":"capability:cap_1"})
        token = self.repo.issue_execution_capability(
            capability_id="cap_1",approval_id=approval_id,invocation_id="inv_cap_1",
            now=NOW,audit=issue_audit)
        stored = self.conn.execute(
            "SELECT token_hash,status FROM execution_capabilities WHERE capability_id='cap_1'"
        ).fetchone()
        self.assertNotEqual(stored["token_hash"], token)
        self.assertEqual(stored["status"], "issued")
        redeem_audit = self.audit("audit_cap_consume")
        redeem_audit.update({"step_id":"step_snap_1","action":"capability.consume",
            "approval_ref":approval_id,"target_ref":"capability:cap_1"})
        self.repo.consume_execution_capability(
            token=token,invocation_id="inv_cap_1",now=NOW,audit=redeem_audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_capabilities WHERE capability_id='cap_1'"
        ).fetchone()[0], "consumed")
        with self.assertRaisesRegex(StorageError, "CAPABILITY_NOT_REDEEMABLE"):
            self.repo.consume_execution_capability(
                token=token,invocation_id="inv_cap_1",now=NOW,audit=redeem_audit)

    def test_capability_redemption_rejects_binding_tampering(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("cap_tamper")
        invocation = {
            "invocation_id":"inv_cap_tamper","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":1024},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        consume_audit = self.audit("audit_cap_tamper_approval")
        consume_audit.update({"step_id":"step_snap_1","action":"approval.consume",
            "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_cap_tamper",
            "policy_decision":"approval_required"})
        self.repo.consume_approval_and_prepare_invocation(
            approval_id=approval_id,invocation=invocation,outbox_id="outbox_cap_tamper",
            now=NOW,consume_audit=consume_audit)
        issue_audit = self.audit("audit_cap_tamper_issue")
        issue_audit.update({"step_id":"step_snap_1","action":"capability.issue",
            "approval_ref":approval_id,"target_ref":"capability:cap_tamper"})
        token = self.repo.issue_execution_capability(
            capability_id="cap_tamper",approval_id=approval_id,invocation_id="inv_cap_tamper",
            now=NOW,audit=issue_audit)
        self.conn.execute(
            "UPDATE execution_capabilities SET target_ref='workspace:/outside' WHERE capability_id='cap_tamper'"
        )
        redeem_audit = self.audit("audit_cap_tamper_redeem")
        redeem_audit.update({"step_id":"step_snap_1","action":"capability.consume",
            "approval_ref":approval_id,"target_ref":"capability:cap_tamper"})
        with self.assertRaisesRegex(StorageError, "CAPABILITY_SNAPSHOT_MISMATCH"):
            self.repo.consume_execution_capability(
                token=token,invocation_id="inv_cap_tamper",now=NOW,audit=redeem_audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM execution_capabilities WHERE capability_id='cap_tamper'"
        ).fetchone()[0], "issued")

    def test_atomic_dispatch_mismatch_does_not_consume_approval(self):
        approval_id = self._approved_snapshot_for_atomic_dispatch("mismatch")
        invocation = {
            "invocation_id":"inv_atomic_bad","task_id":"task_0001","step_id":"step_snap_1",
            "skill_id":"jarvis.files.read","skill_version":"0.1",
            "idempotency_key":"idem_snap_1","input":{"limit":2048},
            "deadline":"2098-12-31T00:00:00Z","correlation_id":"trace_0001",
        }
        audit = self.audit("audit_atomic_bad")
        audit.update({"step_id":"step_snap_1","action":"approval.consume",
                      "approval_ref":approval_id,"target_ref":"action-snapshot:snapshot_mismatch",
                      "policy_decision":"approval_required"})
        with self.assertRaisesRegex(StorageError, "INVOCATION_APPROVAL_MISMATCH"):
            self.repo.consume_approval_and_prepare_invocation(
                approval_id=approval_id,invocation=invocation,outbox_id="outbox_atomic_bad",
                now=NOW,consume_audit=audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()[0], "approved")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM skill_invocations"
        ).fetchone()[0], 0)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM execution_outbox"
        ).fetchone()[0], 0)

    def test_bound_approval_rejection_is_audited_and_terminal(self):
        snapshot = self.snapshot_fixture()
        snap_audit = self.audit("audit_snapshot_reject")
        snap_audit.update({"step_id":"step_snap_1","action":"action_snapshot.persist",
                           "target_ref":"action-snapshot:snapshot_reject"})
        self.repo.persist_action_snapshot(snapshot=snapshot,snapshot_id="snapshot_reject",audit=snap_audit)
        create_audit = self.audit("audit_create_reject")
        create_audit.update({"step_id":"step_snap_1","action":"approval.create",
                             "approval_ref":"approval_reject","target_ref":"action-snapshot:snapshot_reject"})
        self.repo.create_bound_approval(approval_id="approval_reject",snapshot_id="snapshot_reject",
            expires_at="2099-01-01T00:00:00Z",now=NOW,audit=create_audit)
        principal = self.owner_principal("reject")
        decision_audit = self.audit("audit_decide_reject")
        decision_audit.update({"step_id":"step_snap_1","action":"approval.decide",
            "approval_ref":"approval_reject","target_ref":"action-snapshot:snapshot_reject",
            "actor_type":"user","actor_id":principal.owner_id,"policy_decision":"approval_required","result":"rejected"})
        audit_count_before = self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_AUTH_REQUIRED"):
            self.repo.decide_approval(approval_id="approval_reject",decision="rejected",
                principal=principal,now=NOW,audit=decision_audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id='approval_reject'"
        ).fetchone()[0], "pending")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
                         audit_count_before)

    def test_expired_bound_approval_is_marked_expired_with_audit(self):
        snapshot = self.snapshot_fixture()
        snap_audit = self.audit("audit_snapshot_expired")
        snap_audit.update({"step_id":"step_snap_1","action":"action_snapshot.persist",
                           "target_ref":"action-snapshot:snapshot_expired"})
        self.repo.persist_action_snapshot(snapshot=snapshot,snapshot_id="snapshot_expired",audit=snap_audit)
        create_audit = self.audit("audit_create_expired")
        create_audit.update({"step_id":"step_snap_1","action":"approval.create",
                             "approval_ref":"approval_expired","target_ref":"action-snapshot:snapshot_expired"})
        self.repo.create_bound_approval(approval_id="approval_expired",snapshot_id="snapshot_expired",
            expires_at="2026-12-19T13:00:00Z",now=NOW,audit=create_audit)
        principal = self.owner_principal("expired", now="2026-12-19T13:59:00Z")
        decision_audit = self.audit("audit_decide_expired")
        decision_audit.update({"step_id":"step_snap_1","action":"approval.decide",
            "approval_ref":"approval_expired","target_ref":"action-snapshot:snapshot_expired",
            "actor_type":"user","actor_id":principal.owner_id,"policy_decision":"approval_required","result":"approved",
            "timestamp":"2026-12-19T14:00:00Z"})
        audit_count_before = self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        with self.assertRaisesRegex(StorageError, "APPROVAL_REVIEW_AUTH_REQUIRED"):
            self.repo.decide_approval(approval_id="approval_expired",decision="approved",
                principal=principal,now="2026-12-19T14:00:00Z",audit=decision_audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id='approval_expired'"
        ).fetchone()[0],"pending")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
                         audit_count_before)


    def test_approval_decision_requires_authenticated_owner_principal(self):
        snapshot = self.snapshot_fixture()
        snap_audit = self.audit("audit_snapshot_no_owner")
        snap_audit.update({"step_id":"step_snap_1","action":"action_snapshot.persist",
                           "target_ref":"action-snapshot:snapshot_no_owner"})
        self.repo.persist_action_snapshot(snapshot=snapshot,snapshot_id="snapshot_no_owner",audit=snap_audit)
        create_audit = self.audit("audit_create_no_owner")
        create_audit.update({"step_id":"step_snap_1","action":"approval.create",
                             "approval_ref":"approval_no_owner","target_ref":"action-snapshot:snapshot_no_owner"})
        self.repo.create_bound_approval(approval_id="approval_no_owner",snapshot_id="snapshot_no_owner",
            expires_at="2099-01-01T00:00:00Z",now=NOW,audit=create_audit)
        audit = self.audit("audit_decide_no_owner")
        audit.update({"step_id":"step_snap_1","action":"approval.decide",
            "approval_ref":"approval_no_owner","target_ref":"action-snapshot:snapshot_no_owner",
            "actor_type":"user","actor_id":"forged-user","policy_decision":"approval_required","result":"approved"})
        audit_count_before = self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        with self.assertRaisesRegex(StorageError,"APPROVAL_REVIEW_AUTH_REQUIRED"):
            self.repo.decide_approval(approval_id="approval_no_owner",decision="approved",
                                      principal=None,now=NOW,audit=audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id='approval_no_owner'"
        ).fetchone()[0],"pending")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
                         audit_count_before)

    def test_revoked_owner_cannot_decide_pending_approval(self):
        snapshot = self.snapshot_fixture()
        snap_audit = self.audit("audit_snapshot_revoked_owner")
        snap_audit.update({"step_id":"step_snap_1","action":"action_snapshot.persist",
                           "target_ref":"action-snapshot:snapshot_revoked_owner"})
        self.repo.persist_action_snapshot(snapshot=snapshot,snapshot_id="snapshot_revoked_owner",audit=snap_audit)
        create_audit = self.audit("audit_create_revoked_owner")
        create_audit.update({"step_id":"step_snap_1","action":"approval.create",
            "approval_ref":"approval_revoked_owner","target_ref":"action-snapshot:snapshot_revoked_owner"})
        self.repo.create_bound_approval(approval_id="approval_revoked_owner",snapshot_id="snapshot_revoked_owner",
            expires_at="2099-01-01T00:00:00Z",now=NOW,audit=create_audit)
        principal = self.owner_principal("revoked")
        self.conn.execute(
            "UPDATE core_owner_identities SET status='revoked',revoked_at=?,revoked_by=? WHERE owner_id=?",
            (NOW, "owner-revocation-test", principal.owner_id),
        )
        audit = self.audit("audit_decide_revoked_owner")
        audit.update({"step_id":"step_snap_1","action":"approval.decide",
            "approval_ref":"approval_revoked_owner","target_ref":"action-snapshot:snapshot_revoked_owner",
            "actor_type":"user","actor_id":principal.owner_id,
            "policy_decision":"approval_required","result":"approved"})
        audit_count_before = self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        with self.assertRaisesRegex(StorageError,"APPROVAL_REVIEW_AUTH_REQUIRED"):
            self.repo.decide_approval(approval_id="approval_revoked_owner",decision="approved",
                                      principal=principal,now=NOW,audit=audit)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id='approval_revoked_owner'"
        ).fetchone()[0],"pending")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
                         audit_count_before)

    def test_snapshot_persistence_rolls_back_when_audit_fails(self):
        snapshot = self.snapshot_fixture()
        audit = self.audit("audit_bad_snapshot")
        audit.update({"step_id":"step_snap_1","action":"action_snapshot.persist",
                      "target_ref":"action-snapshot:snapshot_1","policy_decision":"invalid"})
        with self.assertRaises(Exception):
            self.repo.persist_action_snapshot(snapshot=snapshot,snapshot_id="snapshot_1",audit=audit)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM action_snapshots").fetchone()[0],0)

    def test_snapshot_session_must_match_task_owner(self):
        snapshot = self.snapshot_fixture()
        from dataclasses import replace
        snapshot = replace(snapshot,session_id="session_other")
        # Recompute the digest after constructing a deliberately mismatched identity.
        from jarvis_core.policy import sha256_digest
        payload = snapshot.payload()
        snapshot = replace(snapshot,snapshot_digest=sha256_digest(payload))
        audit = self.audit("audit_wrong_session")
        audit.update({"step_id":"step_snap_1","action":"action_snapshot.persist",
                      "target_ref":"action-snapshot:snapshot_1"})
        with self.assertRaisesRegex(StorageError,"ACTION_SNAPSHOT_CONTEXT_MISMATCH"):
            self.repo.persist_action_snapshot(snapshot=snapshot,snapshot_id="snapshot_1",audit=audit)

    def test_approval_consumption_and_audit_are_atomic(self):
        self.conn.execute(
            "INSERT INTO task_steps(step_id,task_id,ordinal,skill_id,skill_version,status,input_json,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("step_0001","task_0001",0,"demo","0.1","pending","{}","idem_0001",NOW,NOW))
        digest="sha256:"+"a"*64
        self.conn.execute(
            """INSERT INTO approvals(approval_id,task_id,step_id,skill_id,operation,target_ref,
            target_digest,parameters_digest,data_scope_digest,expires_at,status,approved_by,
            approved_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("approval_0001","task_0001","step_0001","demo","dry_run","demo:target",
             digest,digest,digest,"2099-01-01T00:00:00Z","approved","user",NOW,NOW))
        audit=self.audit()
        audit.update({"audit_id":"audit_approval","step_id":"step_0001",
                      "action":"approval.consume","approval_ref":"approval_0001"})
        self.repo.consume_approval(approval_id="approval_0001",now=NOW,audit=audit)
        self.assertEqual(self.conn.execute("SELECT status FROM approvals").fetchone()[0],"consumed")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM audit_events").fetchone()[0],1)
        with self.assertRaisesRegex(StorageError,"APPROVAL_NOT_CONSUMABLE"):
            self.repo.consume_approval(approval_id="approval_0001",now=NOW,audit=audit)

    def test_two_connections_cannot_consume_same_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path=str(Path(directory) / "jarvis.db")
            setup=connect_database(db_path)
            apply_migrations(setup,[
                Migration(1,"001_initial_schema.sql",INITIAL),
                Migration(2,"002_execution_outbox.sql",OUTBOX),
                Migration(3,"003_core_registry.sql",REGISTRY),
                Migration(4,"004_action_snapshots.sql",SNAPSHOTS),
                Migration(5,"005_execution_capabilities.sql",CAPABILITIES),
            ])
            setup.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                          ("session_0001","desktop_text","standard",NOW,NOW))
            setup.execute(
                "INSERT INTO requests(request_id,session_id,user_goal,constraints_json,created_at) VALUES(?,?,?,?,?)",
                ("request_0001","session_0001","Test","{}",NOW))
            setup.execute(
                "INSERT INTO tasks(task_id,request_id,status,created_at,updated_at,version) VALUES(?,?,?,?,?,?)",
                ("task_0001","request_0001","ready",NOW,NOW,1))
            setup.execute(
                """INSERT INTO task_steps(step_id,task_id,ordinal,skill_id,skill_version,status,
                   input_json,idempotency_key,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                ("step_0001","task_0001",0,"demo","0.1","ready","{}","idem_0001",NOW,NOW))
            digest="sha256:"+"a"*64
            setup.execute(
                """INSERT INTO approvals(approval_id,task_id,step_id,skill_id,operation,target_ref,
                   target_digest,parameters_digest,data_scope_digest,expires_at,status,approved_by,
                   approved_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("approval_0001","task_0001","step_0001","demo","dry_run","demo:target",
                 digest,digest,digest,"2099-01-01T00:00:00Z","approved","user",NOW,NOW))
            setup.close()

            barrier=threading.Barrier(2)
            def consume(audit_id):
                conn=connect_database(db_path)
                try:
                    barrier.wait(timeout=3)
                    audit=self.audit(audit_id)
                    audit.update({"step_id":"step_0001","action":"approval.consume",
                                  "approval_ref":"approval_0001"})
                    SQLiteTaskRepository(conn).consume_approval(
                        approval_id="approval_0001",now=NOW,audit=audit)
                    return "success"
                except StorageError as exc:
                    return exc.code
                finally:
                    conn.close()

            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=2) as pool:
                results=list(pool.map(consume,["audit_race_1","audit_race_2"]))
            self.assertEqual(results.count("success"),1)
            self.assertEqual(results.count("APPROVAL_NOT_CONSUMABLE"),1)

            verify=connect_database(db_path)
            try:
                self.assertEqual(verify.execute(
                    "SELECT status FROM approvals WHERE approval_id='approval_0001'"
                ).fetchone()[0],"consumed")
                self.assertEqual(verify.execute("SELECT count(*) FROM audit_events").fetchone()[0],1)
            finally:
                verify.close()

    def test_approval_rejects_audit_for_wrong_step(self):
        self.conn.execute(
            """INSERT INTO task_steps(step_id,task_id,ordinal,skill_id,skill_version,status,
               input_json,idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_0001","task_0001",0,"demo","0.1","pending","{}","idem_0001",NOW,NOW))
        self.conn.execute(
            """INSERT INTO approvals(approval_id,task_id,step_id,skill_id,operation,target_ref,
               target_digest,parameters_digest,data_scope_digest,expires_at,status,approved_by,
               approved_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("approval_0001","task_0001","step_0001","demo","dry_run","demo:target",
             "sha256:"+"a"*64,"sha256:"+"a"*64,"sha256:"+"a"*64,
             "2099-01-01T00:00:00Z","approved","user",NOW,NOW))
        bad=self.audit()
        bad.update({"step_id":None,"action":"approval.consume",
                    "approval_ref":"approval_0001"})
        with self.assertRaisesRegex(StorageError,"APPROVAL_AUDIT_MISMATCH"):
            self.repo.consume_approval(approval_id="approval_0001",now=NOW,audit=bad)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM approvals WHERE approval_id='approval_0001'"
        ).fetchone()[0],"approved")

    def test_approval_audit_failure_rolls_back_consumption(self):
        self.conn.execute(
            "INSERT INTO task_steps(step_id,task_id,ordinal,skill_id,skill_version,status,input_json,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            ("step_0001","task_0001",0,"demo","0.1","pending","{}","idem_0001",NOW,NOW))
        digest="sha256:"+"a"*64
        self.conn.execute(
            """INSERT INTO approvals(approval_id,task_id,step_id,skill_id,operation,target_ref,
            target_digest,parameters_digest,data_scope_digest,expires_at,status,approved_by,
            approved_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("approval_0001","task_0001","step_0001","demo","dry_run","demo:target",
             digest,digest,digest,"2099-01-01T00:00:00Z","approved","user",NOW,NOW))
        bad=self.audit()
        bad.update({"action":"approval.consume","approval_ref":"approval_0001",
                    "policy_decision":"invalid"})
        with self.assertRaises(Exception):
            self.repo.consume_approval(approval_id="approval_0001",now=NOW,audit=bad)
        self.assertEqual(self.conn.execute("SELECT status FROM approvals").fetchone()[0],"approved")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM audit_events").fetchone()[0],0)


    def test_worker_receipts_are_durable_unique_and_audited_atomically(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_receipt","task_0001",0,"demo","1.0","running","{}",
             "idem_receipt",NOW,NOW))
        request = {
            "schema_version":"0.1", "invocation_id":"inv_receipt",
            "task_id":"task_0001", "step_id":"step_receipt",
            "skill_id":"demo", "skill_version":"1.0",
            "idempotency_key":"idem_receipt", "input":{},
            "input_digest":sha256_digest({}), "deadline":"2099-01-01T00:00:00Z",
            "correlation_id":"receipt_trace",
        }
        request_json=json.dumps(request,sort_keys=True,separators=(",",":"))
        self.conn.execute(
            """INSERT INTO skill_invocations
               (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                request_json,input_digest,status,deadline,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("inv_receipt","task_0001","step_receipt","demo","1.0",
             "idem_receipt",request_json,"sha256:"+"a"*64,"dispatching",
             request["deadline"],NOW,NOW))
        self.conn.execute(
            """INSERT INTO execution_outbox
               (outbox_id,invocation_id,status,attempts,claim_token,created_at,claimed_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("out_receipt","inv_receipt","claimed",1,"claim_receipt",NOW,NOW))
        payload={"invocation_id":"inv_receipt","accepted":True}
        digest=sha256_digest(request)
        receipt_id=self.repo.persist_worker_receipt(
            invocation_id="inv_receipt",claim_token="claim_receipt",
            receipt_kind="ack",payload=payload,request_digest=digest,now=NOW)
        row=self.conn.execute(
            "SELECT verification_status,payload_json,request_digest FROM execution_receipts WHERE receipt_id=?",
            (receipt_id,)).fetchone()
        self.assertEqual(row["verification_status"],"received")
        self.assertEqual(json.loads(row["payload_json"]),payload)
        self.assertEqual(row["request_digest"], digest.removeprefix("sha256:"))
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='worker.receipt.ack'"
        ).fetchone()[0],1)
        with self.assertRaisesRegex(StorageError,"DUPLICATE"):
            self.repo.persist_worker_receipt(
                invocation_id="inv_receipt",claim_token="claim_receipt",
                receipt_kind="ack",payload=payload,request_digest=digest,now=NOW)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM execution_receipts").fetchone()[0],1)

    def test_worker_receipt_audit_failure_rolls_back_receipt(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_receipt","task_0001",0,"demo","1.0","running","{}",
             "idem_receipt",NOW,NOW))
        request={"invocation_id":"inv_receipt","correlation_id":"receipt_trace"}
        self.conn.execute(
            """INSERT INTO skill_invocations
               (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                request_json,input_digest,status,deadline,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("inv_receipt","task_0001","step_receipt","demo","1.0",
             "idem_receipt",json.dumps(request),"sha256:"+"a"*64,"dispatching",
             "2099-01-01T00:00:00Z",NOW,NOW))
        self.conn.execute(
            """INSERT INTO execution_outbox
               (outbox_id,invocation_id,status,attempts,claim_token,created_at,claimed_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("out_receipt","inv_receipt","claimed",1,"claim_receipt",NOW,NOW))
        self.conn.execute("""CREATE TRIGGER reject_receipt_audit BEFORE INSERT ON audit_events
            WHEN NEW.action='worker.receipt.ack'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(Exception):
            self.repo.persist_worker_receipt(
                invocation_id="inv_receipt",claim_token="claim_receipt",
                receipt_kind="ack",payload={"invocation_id":"inv_receipt"},
                request_digest=sha256_digest(request),now=NOW)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM execution_receipts").fetchone()[0],0)


    def test_execution_receipt_verification_is_one_way_and_audited(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_receipt","task_0001",0,"demo","1.0","running","{}",
             "idem_receipt",NOW,NOW))
        request={"invocation_id":"inv_receipt","correlation_id":"receipt_trace"}
        self.conn.execute(
            """INSERT INTO skill_invocations
               (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                request_json,input_digest,status,deadline,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("inv_receipt","task_0001","step_receipt","demo","1.0",
             "idem_receipt",json.dumps(request),"sha256:"+"a"*64,"dispatching",
             "2099-01-01T00:00:00Z",NOW,NOW))
        self.conn.execute(
            """INSERT INTO execution_outbox
               (outbox_id,invocation_id,status,attempts,claim_token,created_at,claimed_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("out_receipt","inv_receipt","claimed",1,"claim_receipt",NOW,NOW))
        receipt_id=self.repo.persist_worker_receipt(
            invocation_id="inv_receipt",claim_token="claim_receipt",
            receipt_kind="ack",payload={"invocation_id":"inv_receipt","accepted":True},
            request_digest=sha256_digest(request),now=NOW)
        receipt=self.repo.get_execution_receipt(receipt_id=receipt_id)
        self.assertEqual(receipt["verification_status"],"received")
        self.assertEqual(receipt["payload"]["accepted"],True)
        self.repo.set_execution_receipt_verification(
            receipt_id=receipt_id,verification_status="verified",
            verifier_ref="fake-worker-result-verifier-v0.1",now=NOW)
        self.assertEqual(
            self.repo.get_execution_receipt(receipt_id=receipt_id)["verification_status"],
            "verified")
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='worker.receipt.verification' "
            "AND result='verified'").fetchone()[0],1)
        with self.assertRaisesRegex(StorageError,"STATE_CONFLICT"):
            self.repo.set_execution_receipt_verification(
                receipt_id=receipt_id,verification_status="rejected",
                verifier_ref="fake-worker-result-verifier-v0.1",now=NOW)

    def test_execution_receipt_verification_audit_failure_rolls_back_status(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_receipt","task_0001",0,"demo","1.0","running","{}",
             "idem_receipt",NOW,NOW))
        request={"invocation_id":"inv_receipt","correlation_id":"receipt_trace"}
        self.conn.execute(
            """INSERT INTO skill_invocations
               (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                request_json,input_digest,status,deadline,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("inv_receipt","task_0001","step_receipt","demo","1.0",
             "idem_receipt",json.dumps(request),"sha256:"+"a"*64,"dispatching",
             "2099-01-01T00:00:00Z",NOW,NOW))
        self.conn.execute(
            """INSERT INTO execution_outbox
               (outbox_id,invocation_id,status,attempts,claim_token,created_at,claimed_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("out_receipt","inv_receipt","claimed",1,"claim_receipt",NOW,NOW))
        receipt_id=self.repo.persist_worker_receipt(
            invocation_id="inv_receipt",claim_token="claim_receipt",
            receipt_kind="ack",payload={"invocation_id":"inv_receipt"},
            request_digest=sha256_digest(request),now=NOW)
        self.conn.execute("""CREATE TRIGGER reject_receipt_verification_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.action='worker.receipt.verification'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(Exception):
            self.repo.set_execution_receipt_verification(
                receipt_id=receipt_id,verification_status="verified",
                verifier_ref="fake-worker-result-verifier-v0.1",now=NOW)
        self.assertEqual(
            self.repo.get_execution_receipt(receipt_id=receipt_id)["verification_status"],
            "received")

    def test_execution_receipt_read_detects_payload_tampering(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_receipt","task_0001",0,"demo","1.0","running","{}",
             "idem_receipt",NOW,NOW))
        request={"invocation_id":"inv_receipt","correlation_id":"receipt_trace"}
        self.conn.execute(
            """INSERT INTO skill_invocations
               (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                request_json,input_digest,status,deadline,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("inv_receipt","task_0001","step_receipt","demo","1.0",
             "idem_receipt",json.dumps(request),"sha256:"+"a"*64,"dispatching",
             "2099-01-01T00:00:00Z",NOW,NOW))
        self.conn.execute(
            """INSERT INTO execution_outbox
               (outbox_id,invocation_id,status,attempts,claim_token,created_at,claimed_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("out_receipt","inv_receipt","claimed",1,"claim_receipt",NOW,NOW))
        receipt_id=self.repo.persist_worker_receipt(
            invocation_id="inv_receipt",claim_token="claim_receipt",
            receipt_kind="ack",payload={"invocation_id":"inv_receipt"},
            request_digest=sha256_digest(request),now=NOW)
        self.conn.execute(
            "UPDATE execution_receipts SET payload_json='{}' WHERE receipt_id=?",
            (receipt_id,))
        with self.assertRaisesRegex(StorageError,"DIGEST_MISMATCH"):
            self.repo.get_execution_receipt(receipt_id=receipt_id)


    def test_result_receipt_requires_matching_accepted_ack(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_receipt","task_0001",0,"demo","1.0","running","{}",
             "idem_receipt",NOW,NOW))
        request={"invocation_id":"inv_receipt","correlation_id":"receipt_trace"}
        self.conn.execute(
            """INSERT INTO skill_invocations
               (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                request_json,input_digest,status,deadline,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("inv_receipt","task_0001","step_receipt","demo","1.0",
             "idem_receipt",json.dumps(request),"sha256:"+"a"*64,"dispatching",
             "2099-01-01T00:00:00Z",NOW,NOW))
        self.conn.execute(
            """INSERT INTO execution_outbox
               (outbox_id,invocation_id,status,attempts,claim_token,created_at,claimed_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("out_receipt","inv_receipt","claimed",1,"claim_receipt",NOW,NOW))
        digest=sha256_digest(request)
        with self.assertRaisesRegex(StorageError,"ACK_REQUIRED"):
            self.repo.persist_worker_receipt(
                invocation_id="inv_receipt",claim_token="claim_receipt",
                receipt_kind="result",payload={"invocation_id":"inv_receipt"},
                request_digest=digest,now=NOW)
        self.repo.persist_worker_receipt(
            invocation_id="inv_receipt",claim_token="claim_receipt",
            receipt_kind="ack",payload={"invocation_id":"inv_receipt","accepted":True},
            request_digest=digest,now=NOW)
        result_id=self.repo.persist_worker_receipt(
            invocation_id="inv_receipt",claim_token="claim_receipt",
            receipt_kind="result",payload={"invocation_id":"inv_receipt","status":"dry_run_not_executed"},
            request_digest=digest,now=NOW)
        self.assertEqual(
            self.repo.get_execution_receipt(receipt_id=result_id)["receipt_kind"],
            "result")



    def _seed_ack_result_receipts(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_pair","task_0001",0,"demo","1.0","running","{}",
             "idem_pair",NOW,NOW))
        request = {
            "schema_version":"0.1", "invocation_id":"inv_pair",
            "task_id":"task_0001", "step_id":"step_pair",
            "skill_id":"demo", "skill_version":"1.0",
            "idempotency_key":"idem_pair", "input":{},
            "input_digest":sha256_digest({}), "deadline":"2099-01-01T00:00:00Z",
            "correlation_id":"pair_trace",
        }
        request_json=json.dumps(request,sort_keys=True,separators=(",",":"))
        self.conn.execute(
            """INSERT INTO skill_invocations
               (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                request_json,input_digest,status,deadline,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("inv_pair","task_0001","step_pair","demo","1.0","idem_pair",
             request_json,request["input_digest"],"dispatching",request["deadline"],NOW,NOW))
        self.conn.execute(
            """INSERT INTO execution_outbox
               (outbox_id,invocation_id,status,attempts,claim_token,created_at,claimed_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("out_pair","inv_pair","claimed",1,"claim_pair",NOW,NOW))
        digest=sha256_digest(request)
        ack_id=self.repo.persist_worker_receipt(
            invocation_id="inv_pair",claim_token="claim_pair",receipt_kind="ack",
            payload={
                "invocation_id":"inv_pair", "request_digest":digest,
                "accepted":True, "acknowledged_at":NOW,
            },
            request_digest=digest,now=NOW)
        result_id=self.repo.persist_worker_receipt(
            invocation_id="inv_pair",claim_token="claim_pair",receipt_kind="result",
            payload={
                "invocation_id":"inv_pair", "skill_id":"demo", "skill_version":"1.0",
                "request_digest":digest, "input_digest":request["input_digest"],
                "status":"dry_run_not_executed",
                "output":{"mode":"dry_run","executed":False}, "completed_at":NOW,
            },
            request_digest=digest,now=NOW)
        return ack_id, result_id

    def test_receipt_pair_verification_commits_both_statuses_and_audits(self):
        ack_id, result_id = self._seed_ack_result_receipts()
        self.repo.set_execution_receipts_verification(
            receipt_ids=(ack_id, result_id), verification_status="verified",
            verifier_ref="fake-worker-result-verifier-v0.1", now=NOW)
        statuses = self.conn.execute(
            "SELECT verification_status FROM execution_receipts ORDER BY receipt_kind"
        ).fetchall()
        self.assertEqual([row[0] for row in statuses], ["verified", "verified"])
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='worker.receipt.verification'"
        ).fetchone()[0], 2)

    def test_receipt_pair_audit_failure_rolls_back_every_status(self):
        ack_id, result_id = self._seed_ack_result_receipts()
        self.conn.execute(
            """CREATE TRIGGER reject_second_receipt_verification_audit
               BEFORE INSERT ON audit_events
               WHEN NEW.action='worker.receipt.verification'
                AND NEW.target_ref='receipt:%s'
               BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""" % result_id)
        with self.assertRaises(Exception):
            self.repo.set_execution_receipts_verification(
                receipt_ids=(ack_id, result_id), verification_status="verified",
                verifier_ref="fake-worker-result-verifier-v0.1", now=NOW)
        statuses = self.conn.execute(
            "SELECT verification_status FROM execution_receipts"
        ).fetchall()
        self.assertEqual([row[0] for row in statuses], ["received", "received"])
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='worker.receipt.verification'"
        ).fetchone()[0], 0)

    def test_execution_reconciliation_snapshot_is_read_only_and_digest_checked(self):
        self._seed_ack_result_receipts()
        before = self.conn.total_changes
        snapshot = self.repo.list_execution_reconciliation(limit=10)
        self.assertEqual(len(snapshot), 1)
        self.assertEqual(snapshot[0]["invocation_id"], "inv_pair")
        self.assertEqual(snapshot[0]["ack_payload"]["accepted"], True)
        self.assertEqual(snapshot[0]["result_payload"]["status"], "dry_run_not_executed")
        self.assertEqual(snapshot[0]["invocation_request"]["invocation_id"], "inv_pair")
        self.assertEqual(self.conn.total_changes, before)

    def test_execution_reconciliation_snapshot_rejects_tampered_receipt(self):
        self._seed_ack_result_receipts()
        self.conn.execute(
            "UPDATE execution_receipts SET payload_json='{}' WHERE receipt_kind='ack'")
        with self.assertRaisesRegex(StorageError, "DIGEST_MISMATCH"):
            self.repo.list_execution_reconciliation(limit=10)

    def test_execution_reconciliation_snapshot_rejects_request_index_mismatch(self):
        self._seed_ack_result_receipts()
        request = json.loads(self.conn.execute(
            "SELECT request_json FROM skill_invocations WHERE invocation_id='inv_pair'"
        ).fetchone()[0])
        request["task_id"] = "different-task"
        self.conn.execute(
            "UPDATE skill_invocations SET request_json=? WHERE invocation_id='inv_pair'",
            (json.dumps(request, sort_keys=True, separators=(",", ":")),),
        )
        with self.assertRaisesRegex(StorageError, "REQUEST_BINDING_INVALID"):
            self.repo.list_execution_reconciliation(limit=10)

    def test_receipt_bridge_recovers_complete_pair_from_real_sqlite_repository(self):
        self._seed_ack_result_receipts()
        bridge = CoreReceiptVerificationBridge(
            self.repo,
            FakeWorkerResultVerifier(clock=lambda: NOW),
            clock=lambda: NOW,
        )
        verified = bridge.resume_verification(invocation_id="inv_pair")
        self.assertEqual(verified.status, "dry_run_verified_not_executed")
        statuses = self.conn.execute(
            "SELECT verification_status FROM execution_receipts ORDER BY receipt_kind"
        ).fetchall()
        self.assertEqual([row[0] for row in statuses], ["verified", "verified"])
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='worker.receipt.verification'"
        ).fetchone()[0], 2)


    def _seed_claimed_invocation_without_receipts(self):
        request = {
            "schema_version":"0.1", "invocation_id":"inv_unknown",
            "task_id":"task_0001", "step_id":"step_unknown",
            "skill_id":"demo", "skill_version":"1.0",
            "idempotency_key":"idem_unknown", "input":{},
            "input_digest":sha256_digest({}), "deadline":"2099-01-01T00:00:00Z",
            "correlation_id":"unknown_trace",
        }
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_unknown","task_0001",0,"demo","1.0","running","{}",
             "idem_unknown",NOW,NOW))
        self.conn.execute(
            """INSERT INTO skill_invocations
               (invocation_id,task_id,step_id,skill_id,skill_version,idempotency_key,
                request_json,input_digest,status,deadline,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("inv_unknown","task_0001","step_unknown","demo","1.0","idem_unknown",
             json.dumps(request,sort_keys=True,separators=(",",":")),
             request["input_digest"],"dispatching",request["deadline"],NOW,NOW))
        self.conn.execute(
            """INSERT INTO execution_outbox
               (outbox_id,invocation_id,status,attempts,claim_token,created_at,claimed_at)
               VALUES(?,?,?,?,?,?,?)""",
            ("out_unknown","inv_unknown","claimed",1,"claim_unknown",NOW,NOW))

    def test_startup_recovery_gate_verifies_real_sqlite_receipts_and_survives_restart(self):
        self._seed_ack_result_receipts()
        bridge = CoreReceiptVerificationBridge(
            self.repo, FakeWorkerResultVerifier(clock=lambda: NOW), clock=lambda: NOW,
        )
        recovery = CoreRecoveryCoordinator(self.repo, bridge)
        first_runtime = CoreRuntimeComposition({"base": lambda: True})
        first_runtime.configure_startup_recovery(recovery)
        first_result = first_runtime.start(correlation_id="recovery_gate_first")
        self.assertEqual(first_result.snapshot.state, CoreState.READY)
        self.assertEqual(
            first_runtime.startup_recovery_report.verified_invocation_ids, ("inv_pair",)
        )
        self.assertEqual(
            [row[0] for row in self.conn.execute(
                "SELECT verification_status FROM execution_receipts ORDER BY receipt_kind"
            ).fetchall()],
            ["verified", "verified"],
        )
        audit_count = self.conn.execute(
            "SELECT count(*) FROM audit_events WHERE action='worker.receipt.verification'"
        ).fetchone()[0]
        first_runtime.stop()

        restarted_bridge = CoreReceiptVerificationBridge(
            self.repo, FakeWorkerResultVerifier(clock=lambda: NOW), clock=lambda: NOW,
        )
        restarted_recovery = CoreRecoveryCoordinator(self.repo, restarted_bridge)
        second_runtime = CoreRuntimeComposition({"base": lambda: True})
        second_runtime.configure_startup_recovery(restarted_recovery)
        second_result = second_runtime.start(correlation_id="recovery_gate_restart")
        self.assertEqual(second_result.snapshot.state, CoreState.READY)
        self.assertEqual(
            second_runtime.startup_recovery_report.already_verified_invocation_ids,
            ("inv_pair",),
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT count(*) FROM audit_events WHERE action='worker.receipt.verification'"
            ).fetchone()[0],
            audit_count,
        )

    def test_startup_recovery_gate_degrades_on_claimed_outbox_without_receipts(self):
        self._seed_claimed_invocation_without_receipts()
        bridge = CoreReceiptVerificationBridge(
            self.repo, FakeWorkerResultVerifier(clock=lambda: NOW), clock=lambda: NOW,
        )
        recovery = CoreRecoveryCoordinator(self.repo, bridge)
        runtime = CoreRuntimeComposition({"base": lambda: True})
        runtime.configure_startup_recovery(recovery)
        result = runtime.start(correlation_id="recovery_gate_unknown")
        self.assertEqual(result.snapshot.state, CoreState.DEGRADED)
        quarantined = runtime.startup_recovery_report.quarantined_invocations
        self.assertEqual(len(quarantined), 1)
        self.assertEqual(quarantined[0].reason, "DISPATCH_OUTCOME_UNKNOWN")
        with self.assertRaisesRegex(RuntimeCompositionError, "RUNTIME_CORE_NOT_READY"):
            _ = runtime.task_scheduler
        self.assertEqual(
            self.conn.execute(
                "SELECT count(*) FROM execution_receipts WHERE invocation_id='inv_unknown'"
            ).fetchone()[0],
            0,
        )


    def test_v02_migration_preserves_legacy_session_shape_and_marks_unknown(self):
        columns = [row[1] for row in self.conn.execute("PRAGMA table_info(sessions)")]
        self.assertEqual(columns, ["session_id", "source", "privacy_mode", "created_at", "last_active_at"])
        row = self.conn.execute(
            "SELECT lifecycle_state,lifecycle_revision,observed_at FROM session_lifecycle WHERE session_id=?",
            ("session_0001",),
        ).fetchone()
        self.assertEqual(tuple(row), ("legacy_unknown", 0, None))

        self.conn.execute(
            "INSERT INTO sessions VALUES(?,?,?,?,?)",
            ("session_0002", "desktop_text", "standard", NOW, NOW),
        )
        created = self.conn.execute(
            "SELECT lifecycle_state,lifecycle_revision,observed_at FROM session_lifecycle WHERE session_id=?",
            ("session_0002",),
        ).fetchone()
        self.assertEqual(tuple(created), ("legacy_unknown", 0, None))

    def test_v02_revision_columns_default_to_legacy_zero(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_v02_legacy", "task_0001", 0, "demo", "1.0", "pending",
             "{}", "idem_v02_legacy", NOW, NOW),
        )
        self.conn.execute(
            """INSERT INTO session_permission_grants
               (grant_id,session_id,permission_type,scope,granted_by,granted_at)
               VALUES(?,?,?,?,?,?)""",
            ("grant_v02_legacy", "session_0001", "filesystem.read", "workspace:/x",
             "owner", NOW),
        )
        step_revision = self.conn.execute(
            "SELECT proposal_revision FROM task_steps WHERE step_id='step_v02_legacy'"
        ).fetchone()[0]
        grant = self.conn.execute(
            "SELECT grant_revision,expires_at FROM session_permission_grants WHERE grant_id='grant_v02_legacy'"
        ).fetchone()
        self.assertEqual(step_revision, 0)
        self.assertEqual(tuple(grant), (0, None))
        # V0.1 permission projection intentionally retains its historical behavior.
        self.assertEqual(
            self.repo.get_active_session_permissions(session_id="session_0001"),
            [{"type": "filesystem.read", "scope": "workspace:/x"}],
        )

    def test_v02_action_snapshots_are_immutable_at_database_boundary(self):
        digest = "sha256:" + ("a" * 64)
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_snapshot_immutable", "task_0001", 0, "demo", "1.0", "pending",
             "{}", "idem_snapshot_immutable", NOW, NOW),
        )
        self.conn.execute(
            """INSERT INTO action_snapshots
               (snapshot_id,task_id,step_id,session_id,skill_id,skill_version,
                manifest_digest,snapshot_digest,snapshot_json,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("snapshot_immutable", "task_0001", "step_snapshot_immutable",
             "session_0001", "demo", "1.0", digest, digest, "{}", NOW),
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "action snapshots are immutable"):
            self.conn.execute(
                "UPDATE action_snapshots SET snapshot_json='{}' WHERE snapshot_id=?",
                ("snapshot_immutable",),
            )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "action snapshots are retained"):
            self.conn.execute(
                "DELETE FROM action_snapshots WHERE snapshot_id=?",
                ("snapshot_immutable",),
            )

    def test_v02_lifecycle_events_are_append_only_and_revisions_unique(self):
        self.conn.execute(
            """UPDATE session_lifecycle SET lifecycle_state=?,lifecycle_revision=?,observed_at=?
               WHERE session_id=?""",
            ("active", 1, NOW, "session_0001"),
        )
        self.conn.execute(
            """INSERT INTO session_lifecycle_events
               (event_id,session_id,lifecycle_revision,from_state,to_state,actor_id,observed_at,evidence_json)
               VALUES(?,?,?,?,?,?,?,?)""",
            ("lifecycle_event_1", "session_0001", 1, "legacy_unknown", "active",
             "core", NOW, "{}"),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                """INSERT INTO session_lifecycle_events
                   (event_id,session_id,lifecycle_revision,from_state,to_state,actor_id,observed_at,evidence_json)
                   VALUES(?,?,?,?,?,?,?,?)""",
                ("lifecycle_event_2", "session_0001", 1, "legacy_unknown", "active",
                 "core", NOW, "{}"),
            )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
            self.conn.execute(
                "UPDATE session_lifecycle_events SET actor_id='other' WHERE event_id=?",
                ("lifecycle_event_1",),
            )


    def test_v02_lifecycle_rejects_reactivation_and_revision_skips(self):
        with self.assertRaisesRegex(sqlite3.IntegrityError, "transition is invalid"):
            self.conn.execute(
                """UPDATE session_lifecycle SET lifecycle_state='active',
                   lifecycle_revision=2,observed_at=? WHERE session_id=?""",
                (NOW, "session_0001"),
            )
        self.conn.execute(
            """UPDATE session_lifecycle SET lifecycle_state='active',
               lifecycle_revision=1,observed_at=? WHERE session_id=?""",
            (NOW, "session_0001"),
        )
        self.conn.execute(
            """UPDATE session_lifecycle SET lifecycle_state='closed',
               lifecycle_revision=2,observed_at=? WHERE session_id=?""",
            (NOW, "session_0001"),
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "transition is invalid"):
            self.conn.execute(
                """UPDATE session_lifecycle SET lifecycle_state='active',
                   lifecycle_revision=3,observed_at=? WHERE session_id=?""",
                (NOW, "session_0001"),
            )


    def test_v02_migration_failure_rolls_back_schema_and_version_record(self):
        conn = sqlite3.connect(":memory:", isolation_level=None)
        conn.execute("PRAGMA foreign_keys=ON")
        migrations_1_to_13 = [
            Migration(1, "001_initial_schema.sql", INITIAL),
            Migration(2, "002_execution_outbox.sql", OUTBOX),
            Migration(3, "003_core_registry.sql", REGISTRY),
            Migration(4, "004_action_snapshots.sql", SNAPSHOTS),
            Migration(5, "005_execution_capabilities.sql", CAPABILITIES),
            Migration(6, "006_skill_provenance.sql", PROVENANCE),
            Migration(7, "007_trust_root_revocation.sql", REVOCATION),
            Migration(8, "008_skill_owner_reviews.sql", OWNER_REVIEWS),
            Migration(9, "009_owner_identity.sql", OWNER_IDENTITY),
            Migration(10, "010_task_scheduling.sql", SCHEDULING),
            Migration(11, "011_execution_receipts.sql", RECEIPTS),
            Migration(12, "012_provider_configurations.sql", PROVIDER_CONFIGS),
            Migration(13, "013_provider_acquisition_ledger.sql", PROVIDER_ACQUISITION),
        ]
        try:
            apply_migrations(conn, migrations_1_to_13)
            broken = MIGRATION_014 + "\nTHIS IS NOT VALID SQL;\n"
            with self.assertRaises(sqlite3.OperationalError):
                apply_migrations(conn, [
                    Migration(14, "014_v02_evidence_foundations.sql", broken),
                ])
            self.assertEqual(
                conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0],
                13,
            )
            self.assertIsNone(conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='session_lifecycle'"
            ).fetchone())
            columns = {row[1] for row in conn.execute("PRAGMA table_info(task_steps)")}
            self.assertNotIn("proposal_revision", columns)
        finally:
            conn.close()


    def lifecycle_audit(self, *, audit_id, session_id, target_state, revision, actor_id="jarvis-core"):
        audit = self.audit(audit_id)
        audit.update({
            "task_id": None,
            "step_id": None,
            "actor_type": "core",
            "actor_id": actor_id,
            "action": "session.lifecycle.transition",
            "target_ref": f"session:{session_id}#lifecycle:{target_state}:r{revision}",
            "policy_decision": "allowed",
            "result": "success",
            "timestamp": NOW,
            "correlation_id": "trace_session_lifecycle",
        })
        return audit

    def test_v02_session_lifecycle_transition_is_cas_bound_and_audited(self):
        initial = self.repo.get_session_lifecycle_evidence(session_id="session_0001")
        self.assertEqual(initial["lifecycle_state"], "legacy_unknown")
        self.assertEqual(initial["lifecycle_revision"], 0)
        activated = self.repo.transition_session_lifecycle(
            session_id="session_0001", expected_revision=0, target_state="active",
            actor_id="jarvis-core", observed_at=NOW, event_id="lifecycle_activate_1",
            evidence={"source": "core_session_create"},
            audit=self.lifecycle_audit(
                audit_id="audit_lifecycle_activate", session_id="session_0001",
                target_state="active", revision=1,
            ),
        )
        self.assertEqual(activated["lifecycle_state"], "active")
        self.assertEqual(activated["lifecycle_revision"], 1)
        with self.assertRaisesRegex(StorageError, "SESSION_LIFECYCLE_REVISION_CONFLICT"):
            self.repo.transition_session_lifecycle(
                session_id="session_0001", expected_revision=0, target_state="closed",
                actor_id="jarvis-core", observed_at=NOW, event_id="lifecycle_stale",
                evidence={}, audit=self.lifecycle_audit(
                    audit_id="audit_lifecycle_stale", session_id="session_0001",
                    target_state="closed", revision=1,
                ),
            )
        closed = self.repo.transition_session_lifecycle(
            session_id="session_0001", expected_revision=1, target_state="closed",
            actor_id="jarvis-core", observed_at=NOW, event_id="lifecycle_close_1",
            evidence={"reason": "owner_closed"},
            audit=self.lifecycle_audit(
                audit_id="audit_lifecycle_close", session_id="session_0001",
                target_state="closed", revision=2,
            ),
        )
        self.assertEqual(closed["lifecycle_revision"], 2)
        self.assertEqual(
            self.repo.get_session_lifecycle_evidence(session_id="session_0001")["lifecycle_state"],
            "closed",
        )
        with self.assertRaisesRegex(StorageError, "SESSION_LIFECYCLE_TRANSITION_INVALID"):
            self.repo.transition_session_lifecycle(
                session_id="session_0001", expected_revision=2, target_state="active",
                actor_id="jarvis-core", observed_at=NOW, event_id="lifecycle_reactivate",
                evidence={}, audit=self.lifecycle_audit(
                    audit_id="audit_lifecycle_reactivate", session_id="session_0001",
                    target_state="active", revision=3,
                ),
            )
        self.assertEqual(
            self.conn.execute(
                "SELECT count(*) FROM audit_events WHERE action='session.lifecycle.transition'"
            ).fetchone()[0],
            2,
        )

    def test_v02_session_lifecycle_event_failure_rolls_back_state_and_audit(self):
        self.repo.transition_session_lifecycle(
            session_id="session_0001", expected_revision=0, target_state="active",
            actor_id="jarvis-core", observed_at=NOW, event_id="lifecycle_duplicate_event",
            evidence={}, audit=self.lifecycle_audit(
                audit_id="audit_lifecycle_first", session_id="session_0001",
                target_state="active", revision=1,
            ),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.transition_session_lifecycle(
                session_id="session_0001", expected_revision=1, target_state="closed",
                actor_id="jarvis-core", observed_at=NOW, event_id="lifecycle_duplicate_event",
                evidence={}, audit=self.lifecycle_audit(
                    audit_id="audit_lifecycle_rolled_back", session_id="session_0001",
                    target_state="closed", revision=2,
                ),
            )
        current = self.repo.get_session_lifecycle_evidence(session_id="session_0001")
        self.assertEqual((current["lifecycle_state"], current["lifecycle_revision"]), ("active", 1))
        self.assertEqual(
            self.conn.execute(
                "SELECT count(*) FROM audit_events WHERE audit_id='audit_lifecycle_rolled_back'"
            ).fetchone()[0],
            0,
        )

    def test_v02_session_lifecycle_rejects_unbound_audit_and_nonfinite_evidence(self):
        audit = self.lifecycle_audit(
            audit_id="audit_lifecycle_wrong_target", session_id="session_0001",
            target_state="active", revision=1,
        )
        audit["target_ref"] = "session:another#lifecycle:active:r1"
        with self.assertRaisesRegex(StorageError, "SESSION_LIFECYCLE_AUDIT_MISMATCH"):
            self.repo.transition_session_lifecycle(
                session_id="session_0001", expected_revision=0, target_state="active",
                actor_id="jarvis-core", observed_at=NOW, event_id="lifecycle_bad_audit",
                evidence={}, audit=audit,
            )
        with self.assertRaisesRegex(StorageError, "SESSION_LIFECYCLE_EVIDENCE_INVALID"):
            self.repo.transition_session_lifecycle(
                session_id="session_0001", expected_revision=0, target_state="active",
                actor_id="jarvis-core", observed_at=NOW, event_id="lifecycle_nan",
                evidence={"bad": float("nan")},
                audit=self.lifecycle_audit(
                    audit_id="audit_lifecycle_nan", session_id="session_0001",
                    target_state="active", revision=1,
                ),
            )
        self.assertEqual(
            self.repo.get_session_lifecycle_evidence(session_id="session_0001")["lifecycle_revision"],
            0,
        )


    def test_v02_session_creation_activates_and_audits_atomically(self):
        created = self.repo.create_session_v02(
            session_id="session_v02_new", source="desktop_text", privacy_mode="private",
            created_at=NOW, observed_at=NOW, actor_id="jarvis-core",
            event_id="lifecycle_v02_new",
            evidence={"creation": "core"},
            audit=self.lifecycle_audit(
                audit_id="audit_v02_new", session_id="session_v02_new",
                target_state="active", revision=1,
            ),
        )
        self.assertEqual(created["lifecycle_state"], "active")
        self.assertEqual(created["lifecycle_revision"], 1)
        evidence = self.repo.get_session_lifecycle_evidence(session_id="session_v02_new")
        self.assertEqual(evidence["privacy_mode"], "private")
        self.assertEqual(evidence["lifecycle_state"], "active")
        self.assertEqual(evidence["lifecycle_revision"], 1)
        event = self.conn.execute(
            "SELECT from_state,to_state,lifecycle_revision FROM session_lifecycle_events WHERE event_id=?",
            ("lifecycle_v02_new",),
        ).fetchone()
        self.assertEqual(tuple(event), ("legacy_unknown", "active", 1))

    def test_v02_session_creation_rolls_back_session_event_and_audit_together(self):
        self.repo.create_session_v02(
            session_id="session_v02_first", source="api", privacy_mode="standard",
            created_at=NOW, observed_at=NOW, actor_id="jarvis-core",
            event_id="lifecycle_v02_shared", evidence={},
            audit=self.lifecycle_audit(
                audit_id="audit_v02_first", session_id="session_v02_first",
                target_state="active", revision=1,
            ),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.create_session_v02(
                session_id="session_v02_second", source="api", privacy_mode="standard",
                created_at=NOW, observed_at=NOW, actor_id="jarvis-core",
                event_id="lifecycle_v02_shared", evidence={},
                audit=self.lifecycle_audit(
                    audit_id="audit_v02_second", session_id="session_v02_second",
                    target_state="active", revision=1,
                ),
            )
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM sessions WHERE session_id='session_v02_second'"
        ).fetchone())
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM session_lifecycle WHERE session_id='session_v02_second'"
        ).fetchone())
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM audit_events WHERE audit_id='audit_v02_second'"
        ).fetchone())



    def grant_v02_audit(self, *, audit_id, session_id, permission_type, scope,
                        grant_id, action="session.permission.grant.v02", revision=1):
        audit = self.audit(audit_id)
        audit.update({
            "task_id": None,
            "step_id": None,
            "actor_type": "core",
            "actor_id": "jarvis-core",
            "action": action,
            "target_ref": (
                f"session:{session_id}:{permission_type}:{scope}#grant:{grant_id}:r{revision}"
            ),
            "policy_decision": "allowed",
            "result": "success",
            "timestamp": NOW,
            "correlation_id": "trace_v02_grant",
        })
        return audit

    def test_v02_expiring_grant_is_revisioned_and_revoke_uses_cas(self):
        self.repo.create_session_v02(
            session_id="session_grants_v02", source="api", privacy_mode="standard",
            created_at=NOW, observed_at=NOW, actor_id="jarvis-core",
            event_id="lifecycle_grants_v02", evidence={},
            audit=self.lifecycle_audit(
                audit_id="audit_session_grants_v02", session_id="session_grants_v02",
                target_state="active", revision=1,
            ),
        )
        grant = self.repo.grant_session_permission_v02(
            grant_id="grant_v02_read", session_id="session_grants_v02",
            permission_type="filesystem.read", scope="workspace:/reports",
            granted_by="jarvis-core", granted_at=NOW,
            expires_at="2026-12-19T13:00:00Z",
            audit=self.grant_v02_audit(
                audit_id="audit_grant_v02", session_id="session_grants_v02",
                permission_type="filesystem.read", scope="workspace:/reports",
                grant_id="grant_v02_read",
            ),
        )
        self.assertEqual(grant["grant_revision"], 1)
        self.assertEqual(
            self.repo.get_active_session_permissions_v02(
                session_id="session_grants_v02", observed_at=NOW,
            )[0]["grant_id"],
            "grant_v02_read",
        )
        # The V0.1 projection intentionally retains its old, revision-agnostic behavior.
        self.assertEqual(
            self.repo.get_active_session_permissions(session_id="session_grants_v02"),
            [{"type": "filesystem.read", "scope": "workspace:/reports"}],
        )
        with self.assertRaisesRegex(StorageError, "SESSION_GRANT_REVISION_INVALID"):
            self.repo.revoke_session_permission_v02(
                grant_id="grant_v02_read", expected_revision=0,
                revoked_by="jarvis-core", revoked_at=NOW,
                audit=self.grant_v02_audit(
                    audit_id="audit_grant_stale", session_id="session_grants_v02",
                    permission_type="filesystem.read", scope="workspace:/reports",
                    grant_id="grant_v02_read", action="session.permission.revoke.v02",
                    revision=1,
                ),
            )
        revision = self.repo.revoke_session_permission_v02(
            grant_id="grant_v02_read", expected_revision=1,
            revoked_by="jarvis-core", revoked_at=NOW,
            audit=self.grant_v02_audit(
                audit_id="audit_grant_revoke", session_id="session_grants_v02",
                permission_type="filesystem.read", scope="workspace:/reports",
                grant_id="grant_v02_read", action="session.permission.revoke.v02",
                revision=2,
            ),
        )
        self.assertEqual(revision, 2)
        self.assertEqual(
            self.repo.get_active_session_permissions_v02(
                session_id="session_grants_v02", observed_at=NOW,
            ),
            [],
        )
        row = self.conn.execute(
            "SELECT grant_revision,revoked_at FROM session_permission_grants WHERE grant_id=?",
            ("grant_v02_read",),
        ).fetchone()
        self.assertEqual(row["grant_revision"], 2)
        self.assertIsNotNone(row["revoked_at"])

    def test_v02_grant_reader_excludes_legacy_and_expired_grants(self):
        self.repo.create_session_v02(
            session_id="session_grants_filter", source="api", privacy_mode="standard",
            created_at=NOW, observed_at=NOW, actor_id="jarvis-core",
            event_id="lifecycle_grants_filter", evidence={},
            audit=self.lifecycle_audit(
                audit_id="audit_session_grants_filter", session_id="session_grants_filter",
                target_state="active", revision=1,
            ),
        )
        self.repo.grant_session_permission(
            grant_id="grant_legacy", session_id="session_grants_filter",
            permission_type="filesystem.read", scope="workspace:/legacy",
            granted_by="jarvis-core", now=NOW,
            audit={
                **self.grant_v02_audit(
                    audit_id="audit_legacy_grant", session_id="session_grants_filter",
                    permission_type="filesystem.read", scope="workspace:/legacy",
                    grant_id="grant_legacy",
                ),
                "action": "session.permission.grant",
                "target_ref": "session:session_grants_filter:filesystem.read:workspace:/legacy",
            },
        )
        self.repo.grant_session_permission_v02(
            grant_id="grant_expired_v02", session_id="session_grants_filter",
            permission_type="filesystem.write", scope="workspace:/expired",
            granted_by="jarvis-core", granted_at=NOW,
            expires_at="2026-12-19T13:00:00Z",
            audit=self.grant_v02_audit(
                audit_id="audit_expired_v02", session_id="session_grants_filter",
                permission_type="filesystem.write", scope="workspace:/expired",
                grant_id="grant_expired_v02",
            ),
        )
        # A forged revision-1 row without its exact Core audit is not V0.2 evidence.
        self.conn.execute(
            """INSERT INTO session_permission_grants
               (grant_id,session_id,permission_type,scope,granted_by,granted_at,
                grant_revision,expires_at)
               VALUES(?,?,?,?,?,?,1,?)""",
            ("grant_forged", "session_grants_filter", "filesystem.write",
             "workspace:/forged", "jarvis-core", NOW, "2099-01-01T00:00:00Z"),
        )
        self.assertEqual(
            self.repo.get_active_session_permissions_v02(
                session_id="session_grants_filter", observed_at="2026-12-19T14:00:00Z",
            ),
            [],
        )
        # Legacy V0.1 grant is still visible to the legacy reader.
        self.assertEqual(
            self.repo.get_active_session_permissions(session_id="session_grants_filter"),
            [{"type": "filesystem.read", "scope": "workspace:/legacy"},
             {"type": "filesystem.write", "scope": "workspace:/expired"},
             {"type": "filesystem.write", "scope": "workspace:/forged"}],
        )

    def test_v02_grant_audit_failure_rolls_back_grant_insert(self):
        self.repo.create_session_v02(
            session_id="session_grants_rollback", source="api", privacy_mode="standard",
            created_at=NOW, observed_at=NOW, actor_id="jarvis-core",
            event_id="lifecycle_grants_rollback", evidence={},
            audit=self.lifecycle_audit(
                audit_id="audit_session_grants_rollback", session_id="session_grants_rollback",
                target_state="active", revision=1,
            ),
        )
        first_audit = self.grant_v02_audit(
            audit_id="audit_grant_duplicate", session_id="session_grants_rollback",
            permission_type="filesystem.read", scope="workspace:/one",
            grant_id="grant_one",
        )
        self.repo.grant_session_permission_v02(
            grant_id="grant_one", session_id="session_grants_rollback",
            permission_type="filesystem.read", scope="workspace:/one",
            granted_by="jarvis-core", granted_at=NOW,
            expires_at="2026-12-19T13:00:00Z", audit=first_audit,
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.grant_session_permission_v02(
                grant_id="grant_two", session_id="session_grants_rollback",
                permission_type="filesystem.read", scope="workspace:/two",
                granted_by="jarvis-core", granted_at=NOW,
                expires_at="2026-12-19T13:00:00Z",
                audit=self.grant_v02_audit(
                    audit_id="audit_grant_duplicate", session_id="session_grants_rollback",
                    permission_type="filesystem.read", scope="workspace:/two",
                    grant_id="grant_two",
                ),
            )
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM session_permission_grants WHERE grant_id='grant_two'"
        ).fetchone())


    def test_v02_session_evidence_fails_closed_without_matching_event_and_audit(self):
        self.conn.execute(
            """UPDATE session_lifecycle SET lifecycle_state='active',
               lifecycle_revision=1,observed_at=? WHERE session_id=?""",
            (NOW, "session_0001"),
        )
        with self.assertRaisesRegex(StorageError, "SESSION_LIFECYCLE_EVENT_MISSING"):
            self.repo.get_session_lifecycle_evidence(session_id="session_0001")
        with self.assertRaisesRegex(StorageError, "SESSION_LIFECYCLE_EVENT_MISSING"):
            self.repo.get_active_session_permissions_v02(
                session_id="session_0001", observed_at=NOW,
            )


    def test_v02_grant_revoke_two_connection_race_commits_once(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "v02-grant-race.db"
            conn = connect_database(str(database))
            migrations = [
                Migration(1, "001_initial_schema.sql", INITIAL),
                Migration(2, "002_execution_outbox.sql", OUTBOX),
                Migration(3, "003_core_registry.sql", REGISTRY),
                Migration(4, "004_action_snapshots.sql", SNAPSHOTS),
                Migration(5, "005_execution_capabilities.sql", CAPABILITIES),
                Migration(6, "006_skill_provenance.sql", PROVENANCE),
                Migration(7, "007_trust_root_revocation.sql", REVOCATION),
                Migration(8, "008_skill_owner_reviews.sql", OWNER_REVIEWS),
                Migration(9, "009_owner_identity.sql", OWNER_IDENTITY),
                Migration(10, "010_task_scheduling.sql", SCHEDULING),
                Migration(11, "011_execution_receipts.sql", RECEIPTS),
                Migration(12, "012_provider_configurations.sql", PROVIDER_CONFIGS),
                Migration(13, "013_provider_acquisition_ledger.sql", PROVIDER_ACQUISITION),
                Migration(14, "014_v02_evidence_foundations.sql", MIGRATION_014),
            ]
            apply_migrations(conn, migrations)
            seed_repo = SQLiteTaskRepository(conn)
            seed_repo.create_session_v02(
                session_id="session_grant_race", source="api", privacy_mode="standard",
                created_at=NOW, observed_at=NOW, actor_id="jarvis-core",
                event_id="lifecycle_grant_race", evidence={},
                audit=self.lifecycle_audit(
                    audit_id="audit_session_grant_race", session_id="session_grant_race",
                    target_state="active", revision=1,
                ),
            )
            seed_repo.grant_session_permission_v02(
                grant_id="grant_race", session_id="session_grant_race",
                permission_type="filesystem.read", scope="workspace:/race",
                granted_by="jarvis-core", granted_at=NOW,
                expires_at="2026-12-19T13:00:00Z",
                audit=self.grant_v02_audit(
                    audit_id="audit_grant_race", session_id="session_grant_race",
                    permission_type="filesystem.read", scope="workspace:/race",
                    grant_id="grant_race",
                ),
            )
            conn.commit()
            conn.close()

            barrier = threading.Barrier(2)
            outcomes = []

            def revoke_from_independent_connection(index):
                local = connect_database(str(database))
                try:
                    repository = SQLiteTaskRepository(local)
                    barrier.wait(timeout=5)
                    try:
                        repository.revoke_session_permission_v02(
                            grant_id="grant_race", expected_revision=1,
                            revoked_by="jarvis-core", revoked_at=NOW,
                            audit=self.grant_v02_audit(
                                audit_id=f"audit_grant_race_revoke_{index}",
                                session_id="session_grant_race",
                                permission_type="filesystem.read",
                                scope="workspace:/race", grant_id="grant_race",
                                action="session.permission.revoke.v02", revision=2,
                            ),
                        )
                        outcomes.append("success")
                    except StorageError as exc:
                        outcomes.append(exc.code)
                finally:
                    local.close()

            workers = [
                threading.Thread(target=revoke_from_independent_connection, args=(index,))
                for index in (1, 2)
            ]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=10)
            self.assertTrue(all(not worker.is_alive() for worker in workers))
            self.assertEqual(outcomes.count("success"), 1)
            self.assertEqual(
                sum(outcome in {"SESSION_GRANT_NOT_ACTIVE", "SESSION_GRANT_REVISION_CONFLICT"}
                    for outcome in outcomes),
                1,
            )

            verify = connect_database(str(database))
            try:
                final = verify.execute(
                    "SELECT grant_revision,revoked_at FROM session_permission_grants WHERE grant_id='grant_race'"
                ).fetchone()
                self.assertEqual(final["grant_revision"], 2)
                self.assertIsNotNone(final["revoked_at"])
                self.assertEqual(
                    verify.execute(
                        "SELECT count(*) FROM audit_events WHERE action='session.permission.revoke.v02'"
                    ).fetchone()[0],
                    1,
                )
            finally:
                verify.close()



    def proposal_event_and_audit(self, *, event_id, audit_id, step_id, revision,
                                 proposal_digest, skill_id="demo.next", skill_version="2.0",
                                 input_value=None, idempotency_key="idem_next"):
        step = self.conn.execute(
            "SELECT task_id FROM task_steps WHERE step_id=?", (step_id,)
        ).fetchone()
        task_id = step["task_id"]
        correlation = "trace_proposal_v02"
        event = {
            "schema_version": "0.1",
            "event_id": event_id,
            "task_id": task_id,
            "step_id": step_id,
            "sequence": self.conn.execute(
                "SELECT COALESCE(MAX(sequence),0)+1 FROM task_events WHERE task_id=?",
                (task_id,),
            ).fetchone()[0],
            "event_type": "task.step.proposal_replaced",
            "actor": {"type": "core", "id": "jarvis-core"},
            "timestamp": NOW,
            "payload": {"proposal_revision": revision, "proposal_digest": proposal_digest},
            "correlation_id": correlation,
        }
        audit = self.audit(audit_id)
        audit.update({
            "task_id": task_id,
            "step_id": step_id,
            "actor_type": "core",
            "actor_id": "jarvis-core",
            "action": "task.step.proposal.replace.v02",
            "target_ref": f"task-step:{step_id}#proposal:r{revision}",
            "policy_decision": "allowed",
            "result": "success",
            "timestamp": NOW,
            "correlation_id": correlation,
        })
        return event, audit

    def test_v02_step_proposal_replacement_is_cas_bound_and_audited(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_proposal_v02", "task_0001", 0, "demo.old", "1.0", "pending",
             '{"old":true}', "idem_proposal_old", NOW, NOW),
        )
        before = self.repo.get_step_proposal_evidence(step_id="step_proposal_v02")
        self.assertEqual(before["proposal_revision"], 0)
        self.assertEqual(before["proposal_status"], "legacy_unversioned")
        new_input = {"path": "workspace:/reports/summary.txt", "mode": "read"}
        digest = sha256_digest({
            "skill_id": "demo.next", "skill_version": "2.0",
            "input": new_input, "idempotency_key": "idem_proposal_new",
        })
        event, audit = self.proposal_event_and_audit(
            event_id="event_proposal_v02", audit_id="audit_proposal_v02",
            step_id="step_proposal_v02", revision=1, proposal_digest=digest,
        )
        result = self.repo.replace_step_proposal_v02(
            step_id="step_proposal_v02", expected_revision=0,
            skill_id="demo.next", skill_version="2.0", input_value=new_input,
            idempotency_key="idem_proposal_new", updated_at=NOW,
            event=event, audit=audit,
        )
        self.assertEqual(result["proposal_revision"], 1)
        current = self.repo.get_step_proposal_evidence(step_id="step_proposal_v02")
        self.assertEqual(current["proposal_status"], "versioned")
        self.assertEqual(current["skill_id"], "demo.next")
        self.assertEqual(current["input"], new_input)
        self.assertEqual(current["proposal_digest"], digest)
        stale_event, stale_audit = self.proposal_event_and_audit(
            event_id="event_proposal_stale", audit_id="audit_proposal_stale",
            step_id="step_proposal_v02", revision=1, proposal_digest=digest,
        )
        with self.assertRaisesRegex(StorageError, "TASK_STEP_PROPOSAL_REVISION_CONFLICT"):
            self.repo.replace_step_proposal_v02(
                step_id="step_proposal_v02", expected_revision=0,
                skill_id="demo.other", skill_version="1.0", input_value={},
                idempotency_key="idem_proposal_stale", updated_at=NOW,
                event=stale_event, audit=stale_audit,
            )
        self.conn.execute(
            "UPDATE task_steps SET status='running' WHERE step_id='step_proposal_v02'"
        )
        next_input = {"path": "workspace:/reports/other.txt"}
        next_digest = sha256_digest({
            "skill_id": "demo.next", "skill_version": "2.0",
            "input": next_input, "idempotency_key": "idem_proposal_locked",
        })
        locked_event, locked_audit = self.proposal_event_and_audit(
            event_id="event_proposal_locked", audit_id="audit_proposal_locked",
            step_id="step_proposal_v02", revision=2, proposal_digest=next_digest,
        )
        with self.assertRaisesRegex(StorageError, "TASK_STEP_PROPOSAL_LOCKED"):
            self.repo.replace_step_proposal_v02(
                step_id="step_proposal_v02", expected_revision=1,
                skill_id="demo.next", skill_version="2.0", input_value=next_input,
                idempotency_key="idem_proposal_locked", updated_at=NOW,
                event=locked_event, audit=locked_audit,
            )

    def test_v02_step_proposal_event_failure_rolls_back_proposal_and_audit(self):
        self.conn.execute(
            """INSERT INTO task_steps
               (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                idempotency_key,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            ("step_proposal_rollback", "task_0001", 0, "demo.old", "1.0", "pending",
             "{}", "idem_proposal_rollback_old", NOW, NOW),
        )
        first_input = {"value": 1}
        first_digest = sha256_digest({
            "skill_id": "demo.next", "skill_version": "2.0",
            "input": first_input, "idempotency_key": "idem_proposal_rollback_1",
        })
        event, audit = self.proposal_event_and_audit(
            event_id="event_proposal_rollback_duplicate", audit_id="audit_proposal_rollback_1",
            step_id="step_proposal_rollback", revision=1, proposal_digest=first_digest,
        )
        self.repo.replace_step_proposal_v02(
            step_id="step_proposal_rollback", expected_revision=0,
            skill_id="demo.next", skill_version="2.0", input_value=first_input,
            idempotency_key="idem_proposal_rollback_1", updated_at=NOW,
            event=event, audit=audit,
        )
        second_input = {"value": 2}
        second_digest = sha256_digest({
            "skill_id": "demo.next", "skill_version": "2.0",
            "input": second_input, "idempotency_key": "idem_proposal_rollback_2",
        })
        duplicate_event, duplicate_audit = self.proposal_event_and_audit(
            event_id="event_proposal_rollback_duplicate", audit_id="audit_proposal_rollback_2",
            step_id="step_proposal_rollback", revision=2, proposal_digest=second_digest,
        )
        with self.assertRaisesRegex(CoreValidationError, "EVENT_ID_DUPLICATE"):
            self.repo.replace_step_proposal_v02(
                step_id="step_proposal_rollback", expected_revision=1,
                skill_id="demo.next", skill_version="2.0", input_value=second_input,
                idempotency_key="idem_proposal_rollback_2", updated_at=NOW,
                event=duplicate_event, audit=duplicate_audit,
            )
        current = self.repo.get_step_proposal_evidence(step_id="step_proposal_rollback")
        self.assertEqual(current["proposal_revision"], 1)
        self.assertEqual(current["input"], first_input)
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM audit_events WHERE audit_id='audit_proposal_rollback_2'"
        ).fetchone())



    def test_v02_step_proposal_two_connection_race_commits_one_revision(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "v02-proposal-race.db"
            conn = connect_database(str(database))
            migrations = [
                Migration(1, "001_initial_schema.sql", INITIAL),
                Migration(2, "002_execution_outbox.sql", OUTBOX),
                Migration(3, "003_core_registry.sql", REGISTRY),
                Migration(4, "004_action_snapshots.sql", SNAPSHOTS),
                Migration(5, "005_execution_capabilities.sql", CAPABILITIES),
                Migration(6, "006_skill_provenance.sql", PROVENANCE),
                Migration(7, "007_trust_root_revocation.sql", REVOCATION),
                Migration(8, "008_skill_owner_reviews.sql", OWNER_REVIEWS),
                Migration(9, "009_owner_identity.sql", OWNER_IDENTITY),
                Migration(10, "010_task_scheduling.sql", SCHEDULING),
                Migration(11, "011_execution_receipts.sql", RECEIPTS),
                Migration(12, "012_provider_configurations.sql", PROVIDER_CONFIGS),
                Migration(13, "013_provider_acquisition_ledger.sql", PROVIDER_ACQUISITION),
                Migration(14, "014_v02_evidence_foundations.sql", MIGRATION_014),
            ]
            apply_migrations(conn, migrations)
            conn.execute(
                "INSERT INTO sessions VALUES(?,?,?,?,?)",
                ("session_race", "desktop_text", "standard", NOW, NOW),
            )
            conn.execute(
                """INSERT INTO requests(request_id,session_id,user_goal,constraints_json,created_at)
                   VALUES(?,?,?,?,?)""",
                ("request_race", "session_race", "proposal race test", "{}", NOW),
            )
            conn.execute(
                """INSERT INTO tasks(task_id,request_id,status,created_at,updated_at,version)
                   VALUES(?,?,?,?,?,?)""",
                ("task_0001", "request_race", "queued", NOW, NOW, 1),
            )
            conn.execute(
                """INSERT INTO task_steps
                   (step_id,task_id,ordinal,skill_id,skill_version,status,input_json,
                    idempotency_key,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                ("step_proposal_race", "task_0001", 0, "demo.old", "1.0", "pending",
                 "{}", "idem_proposal_race_old", NOW, NOW),
            )
            conn.close()

            barrier = threading.Barrier(2)
            outcomes = []

            def replace_from_independent_connection(index):
                local = connect_database(str(database))
                try:
                    repository = SQLiteTaskRepository(local)
                    input_value = {"candidate": index}
                    idempotency_key = f"idem_proposal_race_{index}"
                    digest = sha256_digest({
                        "skill_id": "demo.race", "skill_version": "2.0",
                        "input": input_value, "idempotency_key": idempotency_key,
                    })
                    correlation = "trace_proposal_race"
                    event = {
                        "schema_version": "0.1",
                        "event_id": f"event_proposal_race_{index}",
                        "task_id": "task_0001",
                        "step_id": "step_proposal_race",
                        "sequence": 1,
                        "event_type": "task.step.proposal_replaced",
                        "actor": {"type": "core", "id": "jarvis-core"},
                        "timestamp": NOW,
                        "payload": {"proposal_revision": 1, "proposal_digest": digest},
                        "correlation_id": correlation,
                    }
                    audit = self.audit(f"audit_proposal_race_{index}")
                    audit.update({
                        "task_id": "task_0001",
                        "step_id": "step_proposal_race",
                        "actor_type": "core",
                        "actor_id": "jarvis-core",
                        "action": "task.step.proposal.replace.v02",
                        "target_ref": "task-step:step_proposal_race#proposal:r1",
                        "policy_decision": "allowed",
                        "result": "success",
                        "timestamp": NOW,
                        "correlation_id": correlation,
                    })
                    barrier.wait(timeout=5)
                    try:
                        repository.replace_step_proposal_v02(
                            step_id="step_proposal_race", expected_revision=0,
                            skill_id="demo.race", skill_version="2.0",
                            input_value=input_value, idempotency_key=idempotency_key,
                            updated_at=NOW, event=event, audit=audit,
                        )
                        outcomes.append("success")
                    except StorageError as exc:
                        outcomes.append(exc.code)
                finally:
                    local.close()

            workers = [
                threading.Thread(target=replace_from_independent_connection, args=(index,))
                for index in (1, 2)
            ]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=10)
            self.assertTrue(all(not worker.is_alive() for worker in workers))
            self.assertEqual(outcomes.count("success"), 1)
            self.assertEqual(outcomes.count("TASK_STEP_PROPOSAL_REVISION_CONFLICT"), 1)

            verify = connect_database(str(database))
            try:
                row = verify.execute(
                    "SELECT proposal_revision FROM task_steps WHERE step_id='step_proposal_race'"
                ).fetchone()
                self.assertEqual(row["proposal_revision"], 1)
                self.assertEqual(
                    verify.execute(
                        "SELECT count(*) FROM task_events WHERE event_type='task.step.proposal_replaced'"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    verify.execute(
                        "SELECT count(*) FROM audit_events WHERE action='task.step.proposal.replace.v02'"
                    ).fetchone()[0],
                    1,
                )
            finally:
                verify.close()



    def trust_root_v02_audit(self, *, action, target, audit_id):
        audit = self.audit(audit_id)
        audit.update({
            "task_id": None, "step_id": None, "actor_type": "core",
            "actor_id": "jarvis-core", "action": action,
            "target_ref": target, "policy_decision": "allowed",
            "timestamp": NOW, "correlation_id": "trace_trust_root_v02",
        })
        return audit

    def trust_root_v02_fixture(self, key_id="publisher-key-v02"):
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        public_b64 = base64.b64encode(public).decode("ascii")
        return {
            "schema_version": "0.1",
            "key_id": key_id,
            "publisher_id": "publisher.v02.example",
            "algorithm": "ed25519",
            "public_key_b64": public_b64,
            "key_fingerprint": "sha256:" + hashlib.sha256(public).hexdigest(),
            "valid_from": "2026-12-19T00:00:00Z",
            "valid_until": None,
            "status": "trusted",
        }

    def test_migration_014_snapshot_signed_bundle_offline_verification_pipeline(self):
        root = self.trust_root_v02_fixture("publisher-key-checkpoint-integration")
        target = f"trust-root:{root['key_id']}:{root['key_fingerprint']}#r1"
        self.repo.add_skill_trust_root_v02(
            trust_root=root, actor_id="jarvis-core", now=NOW,
            audit=self.trust_root_v02_audit(
                action="trust_root.add.v02", target=target,
                audit_id="audit_trust_root_checkpoint_integration",
            ),
        )

        statement = build_trust_root_checkpoint_statement(
            self.repo, checkpoint_id="integration-checkpoint-001",
            created_at=NOW, repository_instance_id="sqlite-test-instance",
            previous_checkpoint_digest=None,
        )
        self.assertEqual(len(statement["trust_root_revision_heads"]), 1)
        self.assertEqual(statement["trust_root_revision_heads"][0]["key_id"], root["key_id"])

        signer = EphemeralEd25519TestSigner(key_id="integration-checkpoint-test-key")
        checkpoint = create_signed_checkpoint(statement, EvidenceSigningService(signer))
        bundle = export_checkpoint_bundle(checkpoint)
        imported = import_checkpoint_bundle(bundle)

        anchor = InMemoryCheckpointAnchorStore()
        anchor.enroll(key_id=signer.key_id, public_key_b64=signer.public_key_b64)
        verified = verify_and_advance_checkpoint(imported, anchor)
        self.assertTrue(verified["checkpoint_digest"].startswith("sha256:"))
        self.assertEqual(anchor.read().checkpoint_digest, verified["checkpoint_digest"])

    def test_migration_014_snapshot_rejects_tampered_audit_without_checkpoint(self):
        root = self.trust_root_v02_fixture("publisher-key-tampered-snapshot")
        self.repo.add_skill_trust_root_v02(
            trust_root=root, actor_id="jarvis-core", now=NOW,
            audit=self.trust_root_v02_audit(
                action="trust_root.add.v02",
                target=f"trust-root:{root['key_id']}:{root['key_fingerprint']}#r1",
                audit_id="audit_trust_root_snapshot_tampered",
            ),
        )
        self.conn.execute(
            "UPDATE audit_events SET result='failed' WHERE audit_id=?",
            ("audit_trust_root_snapshot_tampered",),
        )
        with self.assertRaisesRegex(TrustRootSnapshotError, "evidence rejected"):
            build_trust_root_checkpoint_statement(
                self.repo, checkpoint_id="must-not-exist",
                created_at=NOW, repository_instance_id="sqlite-test-instance",
                previous_checkpoint_digest=None,
            )
        self.assertFalse(self.conn.in_transaction)

    def test_migration_014_snapshot_refuses_caller_owned_transaction(self):
        self.conn.execute("BEGIN")
        try:
            with self.assertRaisesRegex(TrustRootSnapshotError, "active transaction"):
                build_trust_root_checkpoint_statement(
                    self.repo, checkpoint_id="must-not-exist",
                    created_at=NOW, repository_instance_id="sqlite-test-instance",
                    previous_checkpoint_digest=None,
                )
            self.assertTrue(self.conn.in_transaction)
        finally:
            self.conn.rollback()

    def test_migration_014_snapshot_orders_multiple_roots_and_mixed_revisions(self):
        roots = [
            self.trust_root_v02_fixture("publisher-key-zeta"),
            self.trust_root_v02_fixture("publisher-key-alpha"),
        ]
        for index, root in enumerate(roots):
            target = f"trust-root:{root['key_id']}:{root['key_fingerprint']}#r1"
            self.repo.add_skill_trust_root_v02(
                trust_root=root, actor_id="jarvis-core", now=NOW,
                audit=self.trust_root_v02_audit(
                    action="trust_root.add.v02", target=target,
                    audit_id=f"audit_trust_root_multi_{index}",
                ),
            )
        alpha = roots[1]
        revoke_target = f"trust-root:{alpha['key_id']}:{alpha['key_fingerprint']}#r2"
        self.repo.revoke_skill_trust_root_v02(
            key_id=alpha["key_id"], expected_revision=1, revoked_by="jarvis-core",
            revoked_at="2026-12-19T13:00:00Z",
            evidence={"reason": "mixed revision snapshot test"},
            audit={
                **self.trust_root_v02_audit(
                    action="trust_root.revoke.v02", target=revoke_target,
                    audit_id="audit_trust_root_multi_revoke",
                ),
                "timestamp": "2026-12-19T13:00:00Z",
            },
        )

        statement = build_trust_root_checkpoint_statement(
            self.repo, checkpoint_id="multi-root-checkpoint",
            created_at=NOW, repository_instance_id="sqlite-test-instance",
            previous_checkpoint_digest=None,
        )
        heads = statement["trust_root_revision_heads"]
        self.assertEqual([head["key_id"] for head in heads], [
            "publisher-key-alpha", "publisher-key-zeta",
        ])
        self.assertEqual([head["revision"] for head in heads], [2, 1])
        self.assertTrue(all(head["event_digest"].startswith("sha256:") for head in heads))

    def test_v02_trust_root_enrollment_and_revocation_are_revisioned(self):
        root = self.trust_root_v02_fixture()
        target = f"trust-root:{root['key_id']}:{root['key_fingerprint']}#r1"
        created = self.repo.add_skill_trust_root_v02(
            trust_root=root, actor_id="jarvis-core", now=NOW,
            audit=self.trust_root_v02_audit(
                action="trust_root.add.v02", target=target, audit_id="audit_trust_root_add_v02",
            ),
        )
        self.assertEqual(created["root_revision"], 1)
        evidence = self.repo.get_skill_trust_root_evidence_v02(key_id=root["key_id"])
        self.assertEqual(evidence["root_revision"], 1)
        self.assertEqual([event["root_revision"] for event in evidence["events"]], [1])

        revoke_target = f"trust-root:{root['key_id']}:{root['key_fingerprint']}#r2"
        revision = self.repo.revoke_skill_trust_root_v02(
            key_id=root["key_id"], expected_revision=1, revoked_by="jarvis-core",
            revoked_at="2026-12-19T13:00:00Z",
            evidence={"reason": "test revocation"},
            audit={
                **self.trust_root_v02_audit(
                    action="trust_root.revoke.v02", target=revoke_target,
                    audit_id="audit_trust_root_revoke_v02",
                ),
                "timestamp": "2026-12-19T13:00:00Z",
            },
        )
        self.assertEqual(revision, 2)
        evidence = self.repo.get_skill_trust_root_evidence_v02(key_id=root["key_id"])
        self.assertEqual(evidence["status"], "revoked")
        self.assertEqual(evidence["root_revision"], 2)
        self.assertEqual([event["event_type"] for event in evidence["events"]],
                         ["trust_root.added", "trust_root.revoked"])
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_REVISION_INVALID"):
            self.repo.revoke_skill_trust_root_v02(
                key_id=root["key_id"], expected_revision=2, revoked_by="jarvis-core",
                revoked_at="2026-12-19T14:00:00Z", evidence={},
                audit=self.trust_root_v02_audit(
                    action="trust_root.revoke.v02", target=revoke_target,
                    audit_id="audit_trust_root_revoke_again",
                ),
            )

    def test_v02_trust_root_legacy_and_incomplete_audit_fail_closed(self):
        root = self.trust_root_v02_fixture("publisher-key-legacy")
        self.repo.add_skill_trust_root(
            trust_root=root, actor_id="jarvis-core", now=NOW,
            audit=self.trust_root_v02_audit(
                action="trust_root.add", target=f"trust-root:{root['key_id']}:{root['key_fingerprint']}",
                audit_id="audit_trust_root_legacy",
            ),
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_LEGACY_UNVERSIONED"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=root["key_id"])

    def test_v02_trust_root_evidence_rejects_unsuccessful_audit(self):
        root = self.trust_root_v02_fixture("publisher-key-bad-audit")
        self.repo.add_skill_trust_root_v02(
            trust_root=root, actor_id="jarvis-core", now=NOW,
            audit=self.trust_root_v02_audit(
                action="trust_root.add.v02",
                target=f"trust-root:{root['key_id']}:{root['key_fingerprint']}#r1",
                audit_id="audit_trust_root_bad_result",
            ),
        )
        self.conn.execute(
            "UPDATE audit_events SET result='failed' WHERE audit_id=?",
            ("audit_trust_root_bad_result",),
        )
        with self.assertRaisesRegex(StorageError, "TRUST_ROOT_AUDIT_CHAIN_INCOMPLETE"):
            self.repo.get_skill_trust_root_evidence_v02(key_id=root["key_id"])

    def test_v02_trust_root_audit_failure_rolls_back_enrollment(self):
        root = self.trust_root_v02_fixture("publisher-key-rollback")
        self.conn.execute("""CREATE TRIGGER reject_v02_trust_root_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.action='trust_root.add.v02'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.add_skill_trust_root_v02(
                trust_root=root, actor_id="jarvis-core", now=NOW,
                audit=self.trust_root_v02_audit(
                    action="trust_root.add.v02",
                    target=f"trust-root:{root['key_id']}:{root['key_fingerprint']}#r1",
                    audit_id="audit_trust_root_rollback",
                ),
            )
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM skill_trust_roots WHERE key_id=?", (root["key_id"],)
        ).fetchone())
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM skill_trust_root_events WHERE key_id=?", (root["key_id"],)
        ).fetchone())




    def test_v02_skill_registry_stage_is_revisioned_and_audited(self):
        manifest = self.registry_manifest()
        target = "skill:demo.registry@1.0#registry:r1"
        result = self.repo.stage_skill_manifest_v02(
            manifest=manifest, source_ref="builtin://demo.registry.v02",
            actor_id="jarvis-core", now=NOW,
            audit=self.registry_audit(
                "skill.registry.stage.v02", target, audit_id="audit_registry_stage_v02",
            ),
        )
        self.assertEqual(result["registry_revision"], 1)
        self.assertEqual(result["lifecycle_status"], "staged")
        self.assertEqual(result["verification_status"], "pending_review")
        evidence = self.repo.get_skill_registry_evidence_v02(
            skill_id="demo.registry", skill_version="1.0",
        )
        self.assertEqual(evidence["registry_revision"], 1)
        self.assertEqual(evidence["manifest"]["skill_id"], "demo.registry")
        self.assertIsNone(self.repo.get_enabled_skill_manifest(
            skill_id="demo.registry", skill_version="1.0",
        ))

    def test_v02_skill_registry_reader_rejects_non_success_audit(self):
        manifest = self.registry_manifest()
        self.repo.stage_skill_manifest_v02(
            manifest=manifest, source_ref="builtin://demo.registry.v02",
            actor_id="jarvis-core", now=NOW,
            audit=self.registry_audit(
                "skill.registry.stage.v02",
                "skill:demo.registry@1.0#registry:r1",
                audit_id="audit_registry_stage_v02_bad_result",
            ),
        )
        self.conn.execute(
            "UPDATE audit_events SET result='failed' WHERE audit_id=?",
            ("audit_registry_stage_v02_bad_result",),
        )
        with self.assertRaisesRegex(StorageError, "SKILL_REGISTRY_AUDIT_INCOMPLETE"):
            self.repo.get_skill_registry_evidence_v02(
                skill_id="demo.registry", skill_version="1.0",
            )

    def test_v02_skill_registry_reader_rejects_legacy_revision_zero(self):
        self.repo.stage_skill_manifest(
            manifest=self.registry_manifest(), source_ref="builtin://legacy",
            actor_id="jarvis-core", now=NOW,
            audit=self.registry_audit("skill.registry.stage", "skill:demo.registry@1.0"),
        )
        with self.assertRaisesRegex(StorageError, "SKILL_REGISTRY_LEGACY_OR_UNSUPPORTED_REVISION"):
            self.repo.get_skill_registry_evidence_v02(
                skill_id="demo.registry", skill_version="1.0",
            )

    def test_v02_skill_registry_audit_failure_rolls_back_staging(self):
        self.conn.execute("""CREATE TRIGGER reject_registry_v02_audit
            BEFORE INSERT ON audit_events
            WHEN NEW.action='skill.registry.stage.v02'
            BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.stage_skill_manifest_v02(
                manifest=self.registry_manifest(), source_ref="builtin://demo.registry.v02",
                actor_id="jarvis-core", now=NOW,
                audit=self.registry_audit(
                    "skill.registry.stage.v02",
                    "skill:demo.registry@1.0#registry:r1",
                    audit_id="audit_registry_stage_v02_rollback",
                ),
            )
        self.assertEqual(self.conn.execute("SELECT count(*) FROM skill_registry").fetchone()[0], 0)




if __name__ == "__main__":
    unittest.main()
