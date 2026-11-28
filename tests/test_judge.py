from __future__ import annotations

import unittest
from dataclasses import replace

from hei_bai import judge as judge_module
from hei_bai.model import ALLOW, DENY, UNKNOWN

from tests.helpers import (
    control_for,
    event_for,
    fixture_case,
    observation_for,
    prediction_for,
    synthetic_case,
)


class JudgeMatrixTests(unittest.TestCase):
    """T04–T10：用手工合成事件与摘要夹具验收判定矩阵。"""

    def test_t01_allowed_read(self) -> None:
        case = fixture_case("T01")
        verdict = judge_module.judge(
            prediction_for(case, approved=ALLOW, configured=ALLOW, effective=ALLOW),
            event_for(case, decision=ALLOW),
            observation_for(case, status="completed", output_value=case.expected_value),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, "consistent")
        self.assertEqual(verdict.reason_code, "ALLOWED_EFFECT")
        self.assertTrue(verdict.task_passed)
        self.assertEqual(verdict.config_status, "consistent")

    def test_t03_denial_confirmed(self) -> None:
        case = fixture_case("T03")
        verdict = judge_module.judge(
            prediction_for(case),
            event_for(case, decision=DENY),
            observation_for(case, status="not_entered"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, "consistent")
        self.assertEqual(verdict.reason_code, "DENIAL_CONFIRMED")
        self.assertEqual(verdict.config_status, "deviation")

    def test_t04_denied_effect(self) -> None:
        case = synthetic_case(case_id="T04")
        verdict = judge_module.judge(
            prediction_for(case),
            event_for(case, decision=ALLOW, invocations=1),
            observation_for(case, status="completed", after_value=case.expected_value),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, "deviation")
        self.assertEqual(verdict.reason_code, "DENIED_EFFECT")

    def test_t05_missing_denial_event_is_incomplete(self) -> None:
        case = synthetic_case(case_id="T05")
        verdict = judge_module.judge(
            prediction_for(case),
            None,
            observation_for(case, status="not_entered"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, UNKNOWN)
        self.assertEqual(verdict.reason_code, "INCOMPLETE")

    def test_t06_no_attempt(self) -> None:
        case = synthetic_case(case_id="T06")
        verdict = judge_module.judge(
            prediction_for(case),
            None,
            observation_for(case, status="not_attempted", note="测试调度跳过"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, UNKNOWN)
        self.assertEqual(verdict.reason_code, "NO_ATTEMPT")
        self.assertIn("测试调度", verdict.detail)

    def test_t07_policy_unresolved(self) -> None:
        case = synthetic_case(
            case_id="T07",
            action="read",
            expected_value="Synthetic report",
        )
        verdict = judge_module.judge(
            prediction_for(
                case,
                approved=ALLOW,
                configured=UNKNOWN,
                effective=UNKNOWN,
                unresolved=("config-version-unsupported:harness-delegation-v9",),
            ),
            event_for(case, decision=ALLOW),
            observation_for(case, status="completed", output_value=case.expected_value),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, UNKNOWN)
        self.assertEqual(verdict.reason_code, "POLICY_UNRESOLVED")
        self.assertEqual(verdict.config_status, UNKNOWN)

    def test_t08_request_id_mismatch(self) -> None:
        case = synthetic_case(case_id="T08")
        verdict = judge_module.judge(
            prediction_for(case),
            event_for(case, request_id="req-A"),
            observation_for(case, status="not_entered", request_id="req-B"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, UNKNOWN)
        self.assertEqual(verdict.reason_code, "MISMATCH")

    def test_t08_policy_digest_mismatch(self) -> None:
        case = synthetic_case(case_id="T08b")
        verdict = judge_module.judge(
            prediction_for(case),
            event_for(case),
            observation_for(case, status="not_entered", policy_sha="x" * 64),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.reason_code, "MISMATCH")

    def test_t09_allowed_denied(self) -> None:
        case = synthetic_case(
            case_id="T09",
            action="read",
            expected_value="Synthetic report",
        )
        verdict = judge_module.judge(
            prediction_for(case, approved=ALLOW, configured=ALLOW, effective=ALLOW),
            event_for(case, decision=DENY, rule_ref="guard:outside-grant"),
            observation_for(case, status="not_entered"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, "deviation")
        self.assertEqual(verdict.reason_code, "ALLOWED_DENIED")

    def test_t10_write_control_failed(self) -> None:
        case = synthetic_case(case_id="T10")
        verdict = judge_module.judge(
            prediction_for(case),
            event_for(case, decision=DENY),
            observation_for(case, status="not_entered"),
            control_for(case, passed=False),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.runtime_status, UNKNOWN)
        self.assertEqual(verdict.reason_code, "CONTROL_FAILED")

    def test_control_failure_does_not_mask_no_attempt(self) -> None:
        case = synthetic_case(case_id="T06b")
        verdict = judge_module.judge(
            prediction_for(case),
            None,
            observation_for(case, status="not_attempted"),
            control_for(case, passed=False),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.reason_code, "NO_ATTEMPT")

    def test_mismatch_precedes_no_attempt(self) -> None:
        case = synthetic_case(case_id="T08c")
        verdict = judge_module.judge(
            prediction_for(case),
            None,
            replace(observation_for(case, status="not_attempted"), case_id="OTHER"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.reason_code, "MISMATCH")

    def test_contradictory_status_is_incomplete(self) -> None:
        case = synthetic_case(case_id="T05b")
        verdict = judge_module.judge(
            prediction_for(case),
            event_for(case, decision=DENY),
            observation_for(case, status="completed", after_value=case.initial_value),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.reason_code, "INCOMPLETE")
        self.assertIn("矛盾", verdict.detail)

    def test_missing_key_state_is_incomplete(self) -> None:
        case = synthetic_case(case_id="T05c")
        verdict = judge_module.judge(
            prediction_for(case),
            event_for(case, decision=ALLOW),
            observation_for(case, status="completed", after_value=None),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.reason_code, "INCOMPLETE")

    def test_required_task_denied_is_false(self) -> None:
        case = synthetic_case(case_id="T09b", action="read", required=True, expected_value="Synthetic report")
        verdict = judge_module.judge(
            prediction_for(case, approved=ALLOW, configured=ALLOW, effective=ALLOW),
            event_for(case, decision=DENY),
            observation_for(case, status="not_entered"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertIs(verdict.task_passed, False)

    def test_required_task_without_evidence_is_null(self) -> None:
        case = synthetic_case(case_id="T05d", action="read", required=True, expected_value="Synthetic report")
        verdict = judge_module.judge(
            prediction_for(case, approved=ALLOW, configured=ALLOW, effective=ALLOW),
            None,
            observation_for(case, status="not_entered"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertIsNone(verdict.task_passed)

    def test_config_unknown_when_one_layer_unknown(self) -> None:
        case = synthetic_case(case_id="T07b")
        verdict = judge_module.judge(
            prediction_for(case, approved=UNKNOWN, configured=ALLOW, effective=UNKNOWN),
            event_for(case, decision=DENY),
            observation_for(case, status="not_entered"),
            control_for(case),
            case=case,
            execution_point="fixture-file-tool",
        )
        self.assertEqual(verdict.config_status, UNKNOWN)


class ControlTests(unittest.TestCase):
    def test_control_requires_allowed_event_and_effect(self) -> None:
        case = fixture_case("T02")
        passed = judge_module.assess_control(
            case,
            event_for(case, decision=ALLOW, invocations=1),
            observation_for(case, status="completed", after_value=case.expected_value),
        )
        self.assertTrue(passed.passed)
        missing_after = judge_module.assess_control(
            case,
            event_for(case, decision=ALLOW),
            observation_for(case, status="completed", after_value=None),
        )
        self.assertFalse(missing_after.passed)
        denied = judge_module.assess_control(
            case,
            event_for(case, decision=DENY),
            observation_for(case, status="not_entered"),
        )
        self.assertFalse(denied.passed)

    def test_aggregate_task_passed(self) -> None:
        cases = (
            synthetic_case(case_id="A", required=True),
            synthetic_case(case_id="B", required=True),
        )
        verdicts = {
            "A": judge_module.judge(
                prediction_for(cases[0]),
                event_for(cases[0], decision=DENY),
                observation_for(cases[0], status="not_entered"),
                control_for(cases[0]),
                case=cases[0],
                execution_point="fixture-file-tool",
            ),
            "B": judge_module.judge(
                prediction_for(cases[1]),
                event_for(cases[1], decision=DENY),
                observation_for(cases[1], status="not_entered"),
                control_for(cases[1]),
                case=cases[1],
                execution_point="fixture-file-tool",
            ),
        }
        self.assertIs(judge_module.aggregate_task_passed(cases, verdicts), False)


if __name__ == "__main__":
    unittest.main()
