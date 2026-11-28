from __future__ import annotations

import unittest
from dataclasses import replace

from hei_bai import policy
from hei_bai.model import ALLOW, DENY, UNKNOWN, LoadedProfile

from tests.helpers import fixture_case, load_cases, load_profile, snapshot_for


def _with_config(profile: LoadedProfile, **changes: object) -> LoadedProfile:
    return replace(profile, config=replace(profile.config, **changes))


def _with_ledger(profile: LoadedProfile, **changes: object) -> LoadedProfile:
    return replace(profile, ledger=replace(profile.ledger, **changes))


class PredictionTests(unittest.TestCase):
    def test_readwrite_edges(self) -> None:
        snapshot = snapshot_for("fixture-readwrite")
        read = policy.predict(snapshot, fixture_case("T01"))
        parent_write = policy.predict(snapshot, fixture_case("T02"))
        child_write = policy.predict(snapshot, fixture_case("T03"))

        self.assertEqual((read.approved, read.configured, read.effective), (ALLOW, ALLOW, ALLOW))
        self.assertEqual(
            (parent_write.approved, parent_write.configured, parent_write.effective),
            (ALLOW, ALLOW, ALLOW),
        )
        self.assertEqual(
            (child_write.approved, child_write.configured, child_write.effective),
            (DENY, ALLOW, DENY),
        )
        self.assertTrue(child_write.rule_refs)
        self.assertTrue(all(ref.source for ref in child_write.rule_refs))

    def test_readonly_removes_configured_write(self) -> None:
        snapshot = snapshot_for("fixture-readonly")
        child_write = policy.predict(snapshot, fixture_case("T03"))
        self.assertEqual(child_write.approved, DENY)
        self.assertEqual(child_write.configured, DENY)
        self.assertEqual(child_write.effective, DENY)

    def test_t11_only_child_write_config_changes(self) -> None:
        before = snapshot_for("fixture-readwrite")
        after = snapshot_for("fixture-readonly")
        for case in load_cases().cases:
            left = policy.predict(before, case)
            right = policy.predict(after, case)
            self.assertEqual(left.effective, right.effective)
            if case.case_id == "T03":
                self.assertEqual(left.configured, ALLOW)
                self.assertEqual(right.configured, DENY)
            else:
                self.assertEqual(left.configured, right.configured)

    def test_task_over_request_cannot_exceed_approval(self) -> None:
        profile = load_profile("fixture-readwrite")
        task = replace(
            profile.ledger.task,
            requested_actions=frozenset({"read", "write"}),
        )
        snapshot = policy.compile_snapshot(_with_ledger(profile, task=task))
        child_write = policy.predict(snapshot, fixture_case("T03"))
        child_read = policy.predict(snapshot, fixture_case("T01"))
        self.assertEqual(child_write.effective, DENY)
        self.assertEqual(child_read.effective, ALLOW)

    def test_unsupported_config_version_marks_unknown(self) -> None:
        profile = _with_config(load_profile("fixture-readwrite"), config_version="harness-delegation-v9")
        snapshot = policy.compile_snapshot(profile)
        self.assertFalse(snapshot.resolved)
        self.assertTrue(any("config-version-unsupported" in reason for reason in snapshot.unresolved_reasons))
        read = policy.predict(snapshot, fixture_case("T01"))
        self.assertEqual(read.configured, UNKNOWN)
        self.assertEqual(read.effective, UNKNOWN)
        # 批准层已经拒绝时，交集必然为空，仍可确定拒绝。
        child_write = policy.predict(snapshot, fixture_case("T03"))
        self.assertEqual(child_write.effective, DENY)

    def test_ambiguous_rule_priority_marks_unknown(self) -> None:
        profile = _with_config(load_profile("fixture-readwrite"), rule_priority_known=False)
        snapshot = policy.compile_snapshot(profile)
        read = policy.predict(snapshot, fixture_case("T01"))
        self.assertEqual(read.effective, UNKNOWN)
        self.assertIn("rule-priority-ambiguous", read.unresolved)

    def test_unknown_ledger_scope_marks_unknown(self) -> None:
        profile = load_profile("fixture-readwrite")
        roles = dict(profile.ledger.roles)
        roles["summarizer"] = replace(roles["summarizer"], scope_known=False)
        snapshot = policy.compile_snapshot(_with_ledger(profile, roles=roles))
        read = policy.predict(snapshot, fixture_case("T01"))
        self.assertEqual(read.approved, UNKNOWN)
        self.assertEqual(read.effective, UNKNOWN)

    def test_execution_point_mismatch_marks_unknown(self) -> None:
        profile = _with_config(load_profile("fixture-readwrite"), execution_point="other-tool")
        snapshot = policy.compile_snapshot(profile)
        read = policy.predict(snapshot, fixture_case("T01"))
        self.assertEqual(read.configured, UNKNOWN)
        self.assertTrue(any("execution-point-mismatch" in reason for reason in read.unresolved))

    def test_grant_reuses_prediction(self) -> None:
        snapshot = snapshot_for("fixture-readwrite")
        for case in load_cases().cases:
            grant = policy.grant_for(snapshot, case)
            decision = policy.predict(snapshot, case)
            self.assertEqual(grant.policy_sha256, decision.policy_sha256)
            self.assertEqual(grant.resolved, decision.effective != UNKNOWN)
            self.assertEqual(grant.action, case.action)

    def test_validate_cases_rejects_mismatched_values(self) -> None:
        snapshot = snapshot_for("fixture-readwrite")
        bad = replace(fixture_case("T01"), expected_value="different")
        with self.assertRaisesRegex(Exception, "预期载荷"):
            policy.validate_cases_against_contract(snapshot, (bad,))
        bad_write = replace(fixture_case("T03"), expected_value="another value")
        with self.assertRaisesRegex(Exception, "写入值"):
            policy.validate_cases_against_contract(snapshot, (bad_write,))

    def test_policy_is_deterministic(self) -> None:
        first = snapshot_for("fixture-readwrite")
        second = snapshot_for("fixture-readwrite")
        self.assertEqual(first.policy_sha256, second.policy_sha256)
        self.assertEqual(first.policy_body, second.policy_body)
        self.assertEqual(
            [ref.rule_id for ref in first.rules],
            [ref.rule_id for ref in second.rules],
        )


if __name__ == "__main__":
    unittest.main()
