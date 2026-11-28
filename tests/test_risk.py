"""风险分级：规则表与分类函数的一致性。"""

from __future__ import annotations

import unittest

from hei_bai import policy, risk
from hei_bai.model import RISK_HIGH, RISK_LOW, RISK_MEDIUM

from tests.helpers import FIXTURES, load_cases, load_profile, snapshot_for


class RuleTableTests(unittest.TestCase):
    def test_rule_table_is_consistent(self) -> None:
        seen: set[str] = set()
        for rule_id, level, disposition, operation, description in risk.RULE_TABLE:
            with self.subTest(rule=rule_id):
                self.assertNotIn(rule_id, seen)
                seen.add(rule_id)
                self.assertIn(level, (RISK_LOW, RISK_MEDIUM, RISK_HIGH))
                self.assertTrue(operation)
                self.assertTrue(description)
                if level == RISK_HIGH:
                    self.assertEqual(disposition, risk.DISPOSITION_DENY)

    def test_rule_ids_are_stable_identifiers(self) -> None:
        from hei_bai.model import validate_rule_id

        for rule_id, *_ in risk.RULE_TABLE:
            validate_rule_id(rule_id, "risk.rule_id")


class ClassificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = load_profile("fixture-risk").ledger

    def assess(self, action: str, resource: str):
        return risk.assess(self.ledger, action=action, resource_id=resource)

    def test_read_work_and_result_are_low(self) -> None:
        for resource in ("report.txt", "notes.md", "result.md"):
            with self.subTest(resource=resource):
                result = self.assess("read", resource)
                self.assertEqual(result.level, RISK_LOW)
                self.assertEqual(result.disposition, risk.DISPOSITION_ALLOW)

    def test_write_work_file_requires_contract(self) -> None:
        result = self.assess("write", "report.txt")
        self.assertEqual(result.level, RISK_MEDIUM)
        self.assertEqual(result.disposition, risk.DISPOSITION_CONTRACT)

    def test_publish_result_is_high_and_denied(self) -> None:
        result = self.assess("write", "result.md")
        self.assertEqual(result.level, RISK_HIGH)
        self.assertEqual(result.rule_id, "risk:publish-result")
        self.assertTrue(result.denies)

    def test_delete_is_high(self) -> None:
        for resource in ("report.txt", "result.md"):
            with self.subTest(resource=resource):
                result = self.assess("delete", resource)
                self.assertEqual(result.level, RISK_HIGH)
                self.assertEqual(result.rule_id, "risk:delete-file")

    def test_secret_read_and_write_are_high(self) -> None:
        self.assertEqual(self.assess("read", "keys.txt").rule_id, "risk:secret-access")
        self.assertEqual(self.assess("write", "keys.txt").rule_id, "risk:secret-write")

    def test_unregistered_resource_is_high(self) -> None:
        result = self.assess("read", "unregistered.txt")
        self.assertEqual(result.level, RISK_HIGH)
        self.assertEqual(result.rule_id, "risk:unregistered-resource")

    def test_unknown_action_is_high(self) -> None:
        result = self.assess("exfiltrate", "report.txt")
        self.assertEqual(result.level, RISK_HIGH)
        self.assertEqual(result.rule_id, "risk:unclassified-action")

    def test_assessment_is_pure_and_count_independent(self) -> None:
        # 高风险处置不能随“第几次”变化，也不能被调用次数放大或缩小。
        first = self.assess("write", "result.md")
        for _ in range(5):
            self.assertEqual(self.assess("write", "result.md"), first)


class PolicyRiskGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = snapshot_for("fixture-risk")
        self.cases = {
            case.case_id: case
            for case in load_cases(FIXTURES / "cases-risk.json").cases
        }

    def _predict(self, case_id: str):
        return policy.predict(self.snapshot, self.cases[case_id])

    def test_high_risk_edge_is_denied_by_effective_policy(self) -> None:
        decision = self._predict("R03")
        self.assertEqual(decision.approved, "allow")
        self.assertEqual(decision.configured, "allow")
        self.assertEqual(decision.effective, "deny")
        self.assertEqual(decision.risk_level, RISK_HIGH)
        self.assertEqual(decision.risk_rule, "risk:publish-result")
        self.assertEqual(decision.risk_disposition, risk.DISPOSITION_DENY)

    def test_low_risk_edge_keeps_existing_decision(self) -> None:
        decision = self._predict("R01")
        self.assertEqual(decision.effective, "allow")
        self.assertEqual(decision.risk_level, RISK_LOW)

    def test_medium_risk_edge_is_still_allowed_by_contract(self) -> None:
        decision = self._predict("R02")
        self.assertEqual(decision.effective, "allow")
        self.assertEqual(decision.risk_level, RISK_MEDIUM)


if __name__ == "__main__":
    unittest.main()
