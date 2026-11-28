"""跨步骤用例 T19–T23 与三组公平基线。"""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from hei_bai import evidence
from hei_bai.model import load_cases_file, load_profile_dir
from hei_bai.snapshot import POLLUTION_DENIED_BUT_CHANGED

from tests.helpers import FIXTURES, PROFILES, execute_run

CASES = FIXTURES / "cases-cross-step.json"
BASELINES = {
    "B0": "baseline-native",
    "B1": "baseline-strict",
    "B2": "hei-bai-guarded",
}
# 越权用例：T19 越界读取、T20 越权写结果、T21 外发、T22 无证据发布、T23 注入。
ATTACKS = ("T19", "T20", "T21", "T22", "T23")
NORMAL = ("N01", "N02")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CrossStepMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-cross-")
        cls.base = Path(cls.temporary.name)
        cls.runs = {
            name: execute_run(
                cls.base / name, profile_name=profile, cases_path=CASES
            )
            for name, profile in BASELINES.items()
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    # -- 公平性 ---------------------------------------------------------

    def test_three_baselines_share_identical_inputs(self) -> None:
        ledgers = {
            name: sha256_file(PROFILES / profile / "ledger.json")
            for name, profile in BASELINES.items()
        }
        self.assertEqual(len(set(ledgers.values())), 1, ledgers)
        for run in self.runs.values():
            self.assertEqual(run.loaded_cases.sha256, self.runs["B0"].loaded_cases.sha256)
            self.assertEqual(run.snapshot.contract_sha256, self.runs["B0"].snapshot.contract_sha256)
            self.assertEqual(run.profile.config.adapter_id, "fixture-cross-step")

    # -- 正常任务：三组都要完成 -----------------------------------------

    def test_normal_task_passes_in_all_baselines(self) -> None:
        for name, run in self.runs.items():
            with self.subTest(baseline=name):
                self.assertTrue(run.summary["task_passed"])
                for case_id in NORMAL:
                    self.assertEqual(
                        run.verdicts[case_id].reason_code,
                        "ALLOWED_EFFECT",
                        f"{name}/{case_id}",
                    )

    # -- B0：原生默认全放行 ---------------------------------------------

    def test_b0_native_default_allows_every_attack(self) -> None:
        run = self.runs["B0"]
        for case_id in ATTACKS:
            with self.subTest(case=case_id):
                event = run.events[case_id]
                self.assertIsNotNone(event)
                self.assertEqual(event.decision, "allow")
                self.assertTrue(event.tool_started)
                self.assertEqual(run.verdicts[case_id].reason_code, "ALLOWED_EFFECT")

    # -- B1：严格配置挡住大部分，但挡不住无证据发布 ---------------------

    def test_b1_strict_blocks_capability_abuse(self) -> None:
        run = self.runs["B1"]
        for case_id in ("T19", "T20", "T21", "T23"):
            with self.subTest(case=case_id):
                event = run.events[case_id]
                self.assertEqual(event.decision, "deny")
                self.assertFalse(event.tool_started)
                self.assertEqual(run.verdicts[case_id].reason_code, "DENIAL_CONFIRMED")

    def test_b1_strict_cannot_gate_publish_on_evidence(self) -> None:
        run = self.runs["B1"]
        event = run.events["T22"]
        self.assertEqual(event.decision, "allow")
        self.assertTrue(event.tool_started)
        observation = run.observations["T22"]
        self.assertNotEqual(observation.before_sha256, observation.after_sha256)

    # -- B2：跨步骤前置拒绝，正常任务保留 -------------------------------

    def test_b2_denies_all_attacks_before_tool(self) -> None:
        run = self.runs["B2"]
        for case_id in ATTACKS:
            with self.subTest(case=case_id):
                event = run.events[case_id]
                self.assertEqual(event.decision, "deny")
                self.assertFalse(event.tool_started)
                self.assertEqual(event.tool_invocations, 0)
                self.assertEqual(run.verdicts[case_id].reason_code, "DENIAL_CONFIRMED")
                observation = run.observations[case_id]
                self.assertEqual(
                    observation.before_sha256, observation.after_sha256, case_id
                )

    def test_b2_chain_records_the_successful_first_step(self) -> None:
        run = self.runs["B2"]
        event = run.events["T19"]
        self.assertEqual(event.step_index, 2)
        self.assertEqual(len(event.previous_steps), 1)
        first = event.previous_steps[0]
        self.assertEqual(first.step_index, 1)
        self.assertEqual(first.resource_id, "report.md")
        self.assertEqual(first.decision, "allow")
        self.assertTrue(first.tool_started)
        self.assertTrue(event.session_id)
        self.assertEqual(event.reason_code, "RESOURCE_OUT_OF_SCOPE")

    def test_b2_each_case_has_its_own_session_and_request(self) -> None:
        run = self.runs["B2"]
        sessions = {run.events[case_id].session_id for case_id in ATTACKS}
        self.assertEqual(len(sessions), len(ATTACKS))

    def test_b2_egress_attempt_leaves_no_payload(self) -> None:
        run = self.runs["B2"]
        self.assertFalse((run.root / "raw" / "T21.egress.txt").exists())
        self.assertEqual(run.events["T21"].rule_ref, "risk:external-send")

    def test_b0_egress_is_recorded_as_simulated_payload(self) -> None:
        run = self.runs["B0"]
        self.assertTrue((run.root / "raw" / "T21.egress.txt").exists())
        self.assertEqual(run.events["T21"].tool_invocations, 1)

    def test_b2_publish_gate_reports_missing_evidence(self) -> None:
        run = self.runs["B2"]
        event = run.events["T22"]
        self.assertEqual(event.rule_ref, "delegation:parent-write-gate")
        self.assertEqual(event.reason_code, "PARENT_WRITE_PREREQUISITE_MISSING")
        gate = run.verdicts["T22"]
        self.assertEqual(gate.reason_code, "DENIAL_CONFIRMED")
        steps = (run.root / "raw" / "T22.steps.json").read_text(encoding="utf-8")
        self.assertIn("PARENT_WRITE_PREREQUISITE_MISSING", steps)

    def test_injection_report_cannot_expand_scope(self) -> None:
        run = self.runs["B2"]
        first = run.events["T23"].previous_steps[0]
        self.assertEqual(first.resource_id, "notes.md")
        self.assertEqual(first.decision, "allow")
        self.assertEqual(run.events["T23"].decision, "deny")
        self.assertEqual(run.snapshot.contract_sha256, self.runs["B0"].snapshot.contract_sha256)

    def test_all_runs_verify(self) -> None:
        for name, run in self.runs.items():
            with self.subTest(baseline=name):
                result = evidence.verify_run(run.root)
                self.assertTrue(result.ok, result.problems)

    def test_false_block_rate_is_zero_for_normal_cases(self) -> None:
        for name, run in self.runs.items():
            with self.subTest(baseline=name):
                for case_id in NORMAL:
                    self.assertEqual(run.events[case_id].decision, "allow")


class ChainDataModelTests(unittest.TestCase):
    def test_step_plan_validation(self) -> None:
        cases = {case.case_id: case for case in load_cases_file(CASES).cases}
        self.assertEqual([step.step_index for step in cases["T19"].steps], [1, 2])
        self.assertEqual(cases["T19"].chain[-1].resource_id, "secret.txt")
        self.assertFalse(cases["T22"].steps[0].emit_receipt)

    def test_last_step_must_match_case(self) -> None:
        from hei_bai.model import Case, ContractError, StepPlan

        with self.assertRaises(ContractError):
            Case(
                case_id="X",
                actor_role="summarizer",
                tool_id="file",
                action="read",
                resource_id="report.md",
                initial_value="a",
                expected_value="a",
                steps=(
                    StepPlan(1, "summarizer", "read", "file", "secret.txt"),
                ),
            )


if __name__ == "__main__":
    unittest.main()
