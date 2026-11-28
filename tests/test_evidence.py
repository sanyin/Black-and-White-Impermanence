from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from hei_bai import evidence as evidence_module
from hei_bai import report as report_module
from hei_bai.model import ContractError, Verdict, canonical_bytes, sha256_text

from tests.helpers import (
    execute_run,
    fixture_case,
    load_cases,
    observation_for,
    prediction_for,
    control_for,
)


class VerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-evidence-")
        self.base = Path(self.temporary.name)
        self.executed = execute_run(self.base / "readwrite")
        self.root = self.executed.root

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_completed_run_verifies(self) -> None:
        result = evidence_module.verify_run(self.root)
        self.assertTrue(result.ok, result.problems)
        checks = {check["name"]: check["ok"] for check in result.checks}
        self.assertTrue(all(checks.values()), checks)
        manifest = evidence_module.load_manifest(self.root)
        self.assertEqual(manifest["status"], "completed")
        self.assertIsNotNone(manifest["completed_at"])
        self.assertTrue((self.root / "report.html").is_file())
        self.assertTrue((self.root / "raw" / "T03.receipt.json").is_file())
        # T03 的“文件保持初值”在判官之外由独立观测原文再确认一次。
        self.assertEqual(
            (self.root / "raw" / "T03.before.txt").read_text(encoding="utf-8"),
            "Synthetic report",
        )
        self.assertEqual(
            (self.root / "raw" / "T03.after.txt").read_text(encoding="utf-8"),
            "Synthetic report",
        )

    def test_t12_edited_log_fails_digest(self) -> None:
        log = self.root / "events.jsonl"
        log.write_bytes(log.read_bytes() + b"\n")
        result = evidence_module.verify_run(self.root)
        self.assertFalse(result.ok)
        self.assertTrue(any("摘要不符" in problem for problem in result.problems), result.problems)

    def test_t12_interrupted_run_is_rejected(self) -> None:
        copied = self.base / "interrupted"
        shutil.copytree(self.root, copied)
        manifest = evidence_module.load_manifest(copied)
        manifest["status"] = "running"
        manifest["completed_at"] = None
        (copied / "manifest.json").write_bytes(canonical_bytes(manifest))
        result = evidence_module.verify_run(copied)
        self.assertFalse(result.ok)
        self.assertTrue(any("运行未完成" in problem for problem in result.problems))

    def test_t12_missing_file_is_rejected(self) -> None:
        (self.root / "report.html").unlink()
        result = evidence_module.verify_run(self.root)
        self.assertFalse(result.ok)
        self.assertTrue(any("缺失" in problem for problem in result.problems))

    def test_recomputed_verdict_mismatch_is_reported(self) -> None:
        copied = self.base / "tampered-verdict"
        shutil.copytree(self.root, copied)
        summary = json.loads((copied / "verdicts.json").read_text(encoding="utf-8"))
        summary["verdicts"][0]["runtime_status"] = "deviation"
        (copied / "verdicts.json").write_bytes(canonical_bytes(summary))
        self._reseal(copied)
        result = evidence_module.verify_run(copied)
        self.assertFalse(result.ok)
        self.assertTrue(
            any("runtime_status" in problem for problem in result.problems), result.problems
        )

    def test_t12_contract_tamper_is_rejected(self) -> None:
        copied = self.base / "tampered-contract"
        shutil.copytree(self.root, copied)
        contract = json.loads((copied / "contract.json").read_text(encoding="utf-8"))
        contract["roles"]["summarizer"]["actions"] = ["read", "write"]
        (copied / "contract.json").write_bytes(canonical_bytes(contract))
        self._reseal(copied)
        result = evidence_module.verify_run(copied)
        self.assertFalse(result.ok)
        self.assertTrue(
            any("契约摘要" in problem for problem in result.problems), result.problems
        )

    def test_evidence_ref_outside_run_is_rejected(self) -> None:
        with self.assertRaises(ContractError):
            evidence_module.resolve_inside(self.root, "../outside.txt")
        with self.assertRaises(ContractError):
            evidence_module.resolve_inside(self.root, "/etc/passwd")
        self.assertEqual(
            evidence_module.resolve_inside(self.root, "raw/T01.before.txt"),
            (self.root / "raw" / "T01.before.txt").resolve(),
        )

    def test_compare_highlights_only_child_write_config(self) -> None:
        readonly = execute_run(self.base / "readonly", profile_name="fixture-readonly")
        before = evidence_module.load_run_view(self.executed.root)
        after = evidence_module.load_run_view(readonly.root)
        comparison = report_module.compare_runs(before, after)
        self.assertTrue(comparison["comparable"], comparison["incomparable_reasons"])
        self.assertEqual(comparison["changed_edges"], ["T03"])
        edge = next(item for item in comparison["edges"] if item["case_id"] == "T03")
        self.assertEqual(edge["config_change"], "allow → deny")
        self.assertIsNone(edge["effective_change"])
        self.assertEqual(edge["before"]["runtime_status"], "consistent")
        self.assertEqual(edge["after"]["runtime_status"], "consistent")

    def test_report_is_escaped_and_has_verify_entry(self) -> None:
        case = fixture_case("T01")
        observation = observation_for(
            case,
            status="not_entered",
            note="<script>alert('x')</script>",
        )
        html_text = report_module.render_run_report(
            manifest=self.executed.root / "manifest.json" and evidence_module.load_manifest(self.root),
            cases=load_cases().cases,
            predictions=self.executed.predictions,
            events=self.executed.events,
            observations={**self.executed.observations, "T01": observation},
            summary=self.executed.summary,
            verify_command="hei-bai verify --run <run>",
        )
        self.assertIn("hei-bai verify --run", html_text)
        self.assertNotIn("<script>alert('x')</script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)

    def _reseal(self, root: Path) -> None:
        manifest = evidence_module.load_manifest(root)
        manifest["files"] = evidence_module.scan_files(root)
        (root / "manifest.json").write_bytes(canonical_bytes(manifest))


class SummaryTests(unittest.TestCase):
    def test_verdict_round_trip(self) -> None:
        case = fixture_case("T03")
        verdict = Verdict.from_dict(
            {
                "case_id": "T03",
                "config_status": "deviation",
                "runtime_status": "consistent",
                "reason_code": "DENIAL_CONFIRMED",
                "task_passed": None,
                "control_refs": ["T02"],
                "policy_refs": ["guard:allow"],
                "evidence_refs": ["raw/T03.before.txt"],
                "detail": "ok",
            }
        )
        self.assertEqual(verdict.case_id, case.case_id)
        self.assertIsNone(verdict.task_passed)


if __name__ == "__main__":
    unittest.main()
