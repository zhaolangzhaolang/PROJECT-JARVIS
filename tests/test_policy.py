"""Deterministic Core policy and canonical action digest tests."""
import copy
import unittest
from datetime import datetime, timezone

from jarvis_core.policy import canonical_json, evaluate_action, sha256_digest
from jarvis_core.canonical_action_input import build_canonical_action_input
from jarvis_core.action_snapshot import create_action_snapshot
from jarvis_core.validation import CoreValidationError


NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


def manifest(*, read_only=True, side_effects=False, reversible=True, idempotent=True,
             network=False, external=False, publisher="builtin", transport="stdio"):
    return {
        "manifest_version":"0.1","skill_id":"demo.skill","skill_version":"0.1",
        "provider":"jarvis-core","description":"Test skill",
        "entrypoint":{"transport":transport,"protocol_version":"0.1"},
        "input_schema":{"type":"object"},"output_schema_ref":"demo.output.v1",
        "permissions":[{"type":"filesystem.read","scope":"workspace:/reports"}],
        "behavior":{"read_only":read_only,"has_side_effects":side_effects,
            "reversible":reversible,"supports_cancel":True,"idempotent":idempotent,
            "max_timeout_seconds":30,"max_concurrency":1},
        "data_handling":{"network_access":network,
            "sends_data_to_external_services":external,"external_services":["example.test"] if external else []},
        "verification_methods":["result_schema"],
        "publisher":{"kind":publisher,"identity":"test-publisher"},
    }


class PolicyTests(unittest.TestCase):
    def context(self, **kwargs):
        args = {
            "manifest":manifest(), "operation":"read", "target_ref":"workspace:/reports",
            "parameters":{"query":"quarterly"}, "data_scope":[{"type":"filesystem.read","scope":"workspace:/reports"}],
            "granted_permissions":[{"type":"filesystem.read","scope":"workspace:/reports"}],
            "privacy":"standard", "policy":{}, "now":NOW,
        }
        args.update(kwargs)
        return args

    def test_canonical_json_is_key_order_independent(self):
        self.assertEqual(canonical_json({"b":2,"a":1}), canonical_json({"a":1,"b":2}))
        self.assertEqual(sha256_digest({"b":2,"a":1}), sha256_digest({"a":1,"b":2}))

    def test_canonical_action_input_is_order_independent_for_scope_sets(self):
        first = build_canonical_action_input(
            parameters={"b": 2, "a": "良"},
            permissions=[
                {"type": "filesystem.read", "scope": "workspace:/b"},
                {"type": "filesystem.read", "scope": "workspace:/a"},
            ],
            network_access=False,
            sends_data_to_external_services=False,
            external_services=["z.example", "a.example"],
            privacy="standard",
        )
        second = build_canonical_action_input(
            parameters={"a": "良", "b": 2},
            permissions=[
                {"type": "filesystem.read", "scope": "workspace:/a"},
                {"type": "filesystem.read", "scope": "workspace:/b"},
            ],
            network_access=False,
            sends_data_to_external_services=False,
            external_services=["a.example", "z.example"],
            privacy="standard",
        )
        self.assertEqual(first, second)
        self.assertEqual(first.parameters_digest, sha256_digest({"a": "良", "b": 2}))
        self.assertEqual(first.data_scope_digest, "sha256:" + __import__("hashlib").sha256(
            first.data_scope_json.encode("utf-8")
        ).hexdigest())

    def test_canonical_action_input_preserves_parameter_list_order(self):
        common = dict(
            permissions=[], network_access=False,
            sends_data_to_external_services=False,
            external_services=[], privacy="standard",
        )
        first = build_canonical_action_input(parameters={"items": [1, 2]}, **common)
        second = build_canonical_action_input(parameters={"items": [2, 1]}, **common)
        self.assertNotEqual(first.parameters_digest, second.parameters_digest)

    def test_canonical_action_input_rejects_non_finite_and_bad_scope_flags(self):
        common = dict(
            permissions=[], network_access=False,
            sends_data_to_external_services=False,
            external_services=[], privacy="standard",
        )
        with self.assertRaisesRegex(CoreValidationError, "POLICY_INPUT_INVALID"):
            build_canonical_action_input(parameters={"x": float("inf")}, **common)
        with self.assertRaisesRegex(CoreValidationError, "POLICY_INPUT_INVALID"):
            build_canonical_action_input(parameters={}, **{**common, "network_access": 1})

    def test_policy_and_snapshot_share_exact_canonical_digests(self):
        args = self.context()
        decision = evaluate_action(**args)
        handling = args["manifest"]["data_handling"]
        canonical = build_canonical_action_input(
            parameters=args["parameters"],
            permissions=args["manifest"]["permissions"],
            network_access=handling["network_access"],
            sends_data_to_external_services=handling["sends_data_to_external_services"],
            external_services=handling["external_services"],
            privacy=args["privacy"],
        )
        snapshot = create_action_snapshot(
            task_id="task_1", step_id="step_1", session_id="session_1",
            manifest=args["manifest"], manifest_digest="sha256:" + "a" * 64,
            operation=args["operation"], target_ref=decision.action["target_ref"],
            canonical_input=canonical, privacy=args["privacy"],
            risk_level=decision.risk_level, reversibility=decision.reversibility,
            policy_decision=decision.decision, created_at="2026-12-19T12:00:00Z",
        )
        self.assertEqual(decision.action["parameters_digest"], snapshot.parameters_digest)
        self.assertEqual(decision.action["data_scope_digest"], snapshot.data_scope_digest)

    def test_non_finite_parameters_are_rejected(self):
        with self.assertRaisesRegex(CoreValidationError,"POLICY_INPUT_INVALID"):
            evaluate_action(**self.context(parameters={"value":float("nan")}))

    def test_read_only_local_action_is_allowed_without_approval(self):
        decision=evaluate_action(**self.context())
        self.assertEqual(decision.decision,"allowed")
        self.assertEqual(decision.risk_level,"L1")

    def test_data_scope_must_match_registered_manifest_permissions(self):
        with self.assertRaisesRegex(CoreValidationError,"POLICY_DATA_SCOPE_MISMATCH"):
            evaluate_action(**self.context(data_scope=[]))

    def test_core_blocked_operation_is_denied(self):
        decision=evaluate_action(**self.context(
            operation="delete",policy={"blocked_operations":["delete"]}))
        self.assertEqual(decision.decision,"denied")
        self.assertIn("operation_blocked_by_core_policy",decision.reasons)

    def test_third_party_read_only_still_requires_approval(self):
        args=self.context(
            manifest=manifest(publisher="third_party"),
            policy={"allow_third_party":True})
        decision=evaluate_action(**args)
        self.assertEqual(decision.decision,"approval_required")

    def test_missing_permission_is_denied(self):
        decision=evaluate_action(**self.context(granted_permissions=[]))
        self.assertEqual(decision.decision,"denied")
        self.assertIn("permission_missing",decision.reasons[0])

    def test_wildcard_permission_is_denied_by_default(self):
        decision=evaluate_action(**self.context(
            granted_permissions=[{"type":"filesystem.read","scope":"*"}]))
        self.assertEqual(decision.decision,"denied")

    def test_explicit_wildcard_policy_can_grant_scope(self):
        decision=evaluate_action(**self.context(
            granted_permissions=[{"type":"filesystem.read","scope":"*"}],
            policy={"allow_wildcard_scopes":True}))
        self.assertEqual(decision.decision,"allowed")

    def test_filesystem_scope_allows_descendant_target(self):
        decision=evaluate_action(**self.context(
            target_ref="workspace:/reports/2026/q4.csv"))
        self.assertEqual(decision.decision,"allowed")
        self.assertEqual(decision.action["target_ref"],"workspace:/reports/2026/q4.csv")

    def test_filesystem_scope_rejects_sibling_prefix_target(self):
        decision=evaluate_action(**self.context(
            target_ref="workspace:/reports-private/secrets.csv"))
        self.assertEqual(decision.decision,"denied")
        self.assertIn("permission_missing",decision.reasons[0])

    def test_session_grant_must_cover_entire_declared_skill_scope(self):
        decision=evaluate_action(**self.context(
            granted_permissions=[{"type":"filesystem.read","scope":"workspace:/reports/2026"}]))
        self.assertEqual(decision.decision,"denied")

    def test_broader_session_grant_can_cover_declared_skill_scope(self):
        decision=evaluate_action(**self.context(
            granted_permissions=[{"type":"filesystem.read","scope":"workspace:/"}]))
        self.assertEqual(decision.decision,"allowed")

    def test_traversal_target_fails_closed(self):
        decision=evaluate_action(**self.context(target_ref="workspace:/reports/../private"))
        self.assertEqual(decision.decision,"denied")

    def test_local_only_denies_network(self):
        decision=evaluate_action(**self.context(
            manifest=manifest(network=True),privacy="local_only"))
        self.assertEqual(decision.decision,"denied")

    def test_private_denies_external_data_transfer(self):
        decision=evaluate_action(**self.context(
            manifest=manifest(read_only=False,side_effects=True,external=True),
            privacy="private",policy={"allow_l3_with_approval":True}))
        self.assertEqual(decision.decision,"denied")

    def test_reversible_side_effect_requires_approval(self):
        decision=evaluate_action(**self.context(
            manifest=manifest(read_only=False,side_effects=True),
            operation="write",policy={}))
        self.assertEqual(decision.decision,"approval_required")
        self.assertEqual(decision.risk_level,"L2")

    def test_l3_denied_without_explicit_policy(self):
        decision=evaluate_action(**self.context(
            manifest=manifest(read_only=False,side_effects=True,reversible=False,idempotent=False),
            operation="delete",policy={}))
        self.assertEqual(decision.decision,"denied")
        self.assertIn("L3_requires_explicit_policy_enablement",decision.reasons)

    def test_third_party_skill_denied_by_default(self):
        decision=evaluate_action(**self.context(manifest=manifest(publisher="third_party")))
        self.assertEqual(decision.decision,"denied")

    def test_third_party_requires_stdio_even_when_enabled(self):
        decision=evaluate_action(**self.context(
            manifest=manifest(publisher="third_party",transport="in_process"),
            policy={"allow_third_party":True}))
        self.assertEqual(decision.decision,"denied")

    def test_approval_must_match_exact_action_digests(self):
        args=self.context(manifest=manifest(read_only=False,side_effects=True),operation="write")
        initial=evaluate_action(**args)
        approval={
            "schema_version":"0.1","approval_id":"approval_0001","task_id":"task_0001",
            "step_id":"step_0001","action":dict(initial.action),
            "risk_assessment":{"level":"L2","reasons":["side effect"],"reversibility":"reversible"},
            "display":{"title":"Write","summary":"Write one file","target_label":"workspace"},
            "expires_at":"2026-12-20T12:00:00Z","status":"approved",
        }
        args.update({"approval":approval,"task_id":"task_0001","step_id":"step_0001"})
        self.assertEqual(evaluate_action(**args).decision,"allowed")
        changed=copy.deepcopy(approval)
        changed["action"]["parameters_digest"]=sha256_digest({"different":True})
        args["approval"]=changed
        self.assertEqual(evaluate_action(**args).decision,"denied")

    def test_approval_risk_level_cannot_be_downgraded(self):
        args=self.context(manifest=manifest(read_only=False,side_effects=True),operation="write")
        initial=evaluate_action(**args)
        approval={
            "schema_version":"0.1","approval_id":"approval_0001","task_id":"task_0001",
            "step_id":"step_0001","action":dict(initial.action),
            "risk_assessment":{"level":"L1","reasons":[],"reversibility":"reversible"},
            "display":{"title":"Write","summary":"Write one file","target_label":"workspace"},
            "expires_at":"2026-12-20T12:00:00Z","status":"approved",
        }
        args.update({"approval":approval,"task_id":"task_0001","step_id":"step_0001"})
        decision=evaluate_action(**args)
        self.assertEqual(decision.decision,"denied")
        self.assertIn("approval_risk_assessment_mismatch",decision.reasons)

    def test_approval_validation_requires_explicit_trusted_time(self):
        args=self.context(manifest=manifest(read_only=False,side_effects=True),operation="write")
        initial=evaluate_action(**args)
        approval={
            "schema_version":"0.1","approval_id":"approval_0001","task_id":"task_0001",
            "step_id":"step_0001","action":dict(initial.action),
            "risk_assessment":{"level":"L2","reversibility":"reversible"},
            "approved_at":"2026-12-19T11:00:00Z","expires_at":"2026-12-19T13:00:00Z",
            "status":"approved",
        }
        args.update({"approval":approval,"task_id":"task_0001","step_id":"step_0001"})
        args.pop("now")
        with self.assertRaisesRegex(CoreValidationError,"POLICY_TRUSTED_TIME_REQUIRED"):
            evaluate_action(**args)

    def test_approval_expires(self):
        args=self.context(manifest=manifest(read_only=False,side_effects=True),operation="write")
        initial=evaluate_action(**args)
        approval={
            "schema_version":"0.1","approval_id":"approval_0001","task_id":"task_0001",
            "step_id":"step_0001","action":dict(initial.action),
            "risk_assessment":{"level":"L2","reasons":[],"reversibility":"reversible"},
            "display":{"title":"Write","summary":"Write one file","target_label":"workspace"},
            "expires_at":"2026-12-18T12:00:00Z","status":"approved",
        }
        args.update({"approval":approval,"task_id":"task_0001","step_id":"step_0001"})
        self.assertEqual(evaluate_action(**args).decision,"denied")

