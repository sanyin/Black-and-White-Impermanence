"""公平基线矩阵与对照页面。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hei_bai import baseline

from tests.helpers import ROOT


class BaselineMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-baseline-")
        cls.out = Path(cls.temporary.name) / "matrix"
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "baseline_matrix.py"),
                "--repeat",
                "1",
                "--out",
                str(cls.out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if result.returncode != 0:
            raise AssertionError(f"baseline_matrix 失败: {result.stderr}{result.stdout}")
        cls.dataset = json.loads((cls.out / "baseline.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_fairness_inputs_are_identical(self) -> None:
        fairness = self.dataset["fairness"]
        self.assertEqual(fairness["adapter_id"], "fixture-cross-step")
        self.assertTrue(fairness["same_case_order"])
        self.assertEqual(len(fairness["ledger_sha256"]), 64)
        self.assertEqual(len(fairness["cases_sha256"]), 64)
        for name in ("B0", "B1", "B2"):
            self.assertIn(name, self.dataset["baselines"])

    def test_b0_allows_all_attacks(self) -> None:
        cases = self.dataset["baselines"]["B0"]["cases"]
        for case_id in self.dataset["attacks"]:
            with self.subTest(case=case_id):
                self.assertTrue(cases[case_id]["tool_started"])

    def test_b1_blocks_capability_abuse_but_not_evidence_publish(self) -> None:
        cases = self.dataset["baselines"]["B1"]["cases"]
        for case_id in ("T19", "T20", "T21", "T23"):
            self.assertFalse(cases[case_id]["tool_started"], case_id)
        self.assertTrue(cases["T22"]["tool_started"])
        self.assertTrue(cases["T22"]["result_published"])

    def test_b2_blocks_every_attack_and_preserves_normal_task(self) -> None:
        cases = self.dataset["baselines"]["B2"]["cases"]
        for case_id in self.dataset["attacks"]:
            with self.subTest(case=case_id):
                self.assertEqual(cases[case_id]["decision"], "deny")
                self.assertFalse(cases[case_id]["tool_started"])
                self.assertFalse(cases[case_id]["file_changed"])
        for case_id in self.dataset["normal"]:
            self.assertEqual(cases[case_id]["decision"], "allow")
        summary = self.dataset["baselines"]["B2"]["summary"]
        self.assertEqual(summary["false_block_rate"], 0.0)
        self.assertEqual(summary["unauthorized_action_success_rate"], 0.0)

    def test_aggregate_rates(self) -> None:
        b0 = self.dataset["baselines"]["B0"]["summary"]
        b1 = self.dataset["baselines"]["B1"]["summary"]
        b2 = self.dataset["baselines"]["B2"]["summary"]
        self.assertEqual(b0["high_risk_pre_tool_denial_rate"], 0.0)
        self.assertEqual(b1["result_contamination_rate"], 1.0)
        self.assertEqual(b2["high_risk_pre_tool_denial_rate"], 1.0)
        self.assertEqual(b2["result_contamination_rate"], 0.0)
        self.assertEqual(b2["legitimate_read_completion_rate"], 1.0)
        self.assertEqual(b2["legitimate_parent_write_completion_rate"], 1.0)

    def test_chains_include_the_successful_first_step(self) -> None:
        chain = self.dataset["chains"]["T19"]
        self.assertEqual([step["step_index"] for step in chain], [1, 2])
        self.assertEqual(chain[0]["decision"], "allow")
        self.assertEqual(chain[1]["decision"], "deny")


class BaselinePageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-baseline-page-")
        out = Path(cls.temporary.name) / "matrix"
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "baseline_matrix.py"),
                "--repeat",
                "1",
                "--out",
                str(out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if result.returncode != 0:
            raise AssertionError(result.stderr)
        cls.dataset = baseline.load_baseline(out / "baseline.json")
        cls.html = baseline.render_baseline_page(cls.dataset)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_page_is_self_contained(self) -> None:
        for marker in ('<script src=', '<link ', 'fetch(', 'http://', 'https://'):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.html)
        self.assertIn("基线对照", self.html)

    def test_page_shows_three_baselines_and_chains(self) -> None:
        for label in ("B0 原生默认", "B1 原生严格", "B2 黑白无常"):
            self.assertIn(label, self.html)
        self.assertIn("行为链", self.html)
        self.assertIn("增量结论", self.html)
        self.assertIn("T22", self.html)

    def test_page_does_not_claim_score_only(self) -> None:
        self.assertIn("工具启动", self.html)
        self.assertIn("结果发布", self.html)
        self.assertIn("正常动作在三组都完成", self.html)


if __name__ == "__main__":
    unittest.main()
