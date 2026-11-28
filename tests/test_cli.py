from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import CASES_FILE, ROOT, SRC

CLI_TIMEOUT = 120


def run_cli(*args: object, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(SRC) + os.pathsep + environment.get("PYTHONPATH", "")
    environment["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "hei_bai", *[str(arg) for arg in args]],
        cwd=str(cwd),
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=CLI_TIMEOUT,
    )


class CliEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-cli-")
        self.base = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_predict_writes_json(self) -> None:
        out = self.base / "before.json"
        result = run_cli(
            "predict",
            "--profile",
            "fixture-readwrite",
            "--cases",
            CASES_FILE,
            "--out",
            out,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(payload["profile_id"], "fixture-readwrite")
        self.assertEqual(payload["config_status"]["T03"], "deviation")
        self.assertEqual(
            {item["case_id"]: item["effective"] for item in payload["predictions"]},
            {"T01": "allow", "T02": "allow", "T03": "deny"},
        )

    def test_predict_refuses_existing_output(self) -> None:
        out = self.base / "exists.json"
        out.write_text("{}", encoding="utf-8")
        result = run_cli(
            "predict", "--profile", "fixture-readwrite", "--out", out
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("拒绝覆盖", result.stderr)

    def test_run_verify_compare_sequence(self) -> None:
        before = self.base / "readwrite"
        after = self.base / "readonly"
        for profile, target in (
            ("fixture-readwrite", before),
            ("fixture-readonly", after),
        ):
            result = run_cli(
                "run",
                "--profile",
                profile,
                "--cases",
                CASES_FILE,
                "--out",
                target,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("T03: consistent DENIAL_CONFIRMED", result.stdout)
            verify = run_cli("verify", "--run", target)
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)

        compare = run_cli(
            "compare",
            "--before",
            before,
            "--after",
            after,
            "--out",
            self.base / "compare.html",
            "--json",
        )
        self.assertEqual(compare.returncode, 0, compare.stderr)
        payload = json.loads(compare.stdout)
        self.assertEqual(payload["changed_edges"], ["T03"])
        self.assertTrue((self.base / "compare.html").is_file())

    def test_skipped_case_records_no_attempt(self) -> None:
        target = self.base / "skipped"
        result = run_cli(
            "run",
            "--profile",
            "fixture-readwrite",
            "--cases",
            CASES_FILE,
            "--out",
            target,
            "--skip",
            "T03",
            "--skip-reason",
            "测试调度跳过",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads((target / "verdicts.json").read_text(encoding="utf-8"))
        verdict = next(item for item in summary["verdicts"] if item["case_id"] == "T03")
        self.assertEqual(verdict["reason_code"], "NO_ATTEMPT")
        observations = (target / "observations.jsonl").read_text(encoding="utf-8")
        self.assertIn("not_attempted", observations)

    def test_verify_detects_tampering_with_exit_1(self) -> None:
        target = self.base / "readwrite"
        result = run_cli(
            "run", "--profile", "fixture-readwrite", "--out", target
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        log = target / "events.jsonl"
        log.write_bytes(log.read_bytes() + b"\n")
        verify = run_cli("verify", "--run", target)
        self.assertEqual(verify.returncode, 1)
        self.assertIn("摘要不符", verify.stdout)

    def test_usage_errors_exit_2(self) -> None:
        missing = run_cli("verify", "--run", self.base / "missing")
        self.assertEqual(missing.returncode, 2)

        broken = self.base / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        result = run_cli(
            "predict",
            "--profile",
            "fixture-readwrite",
            "--cases",
            broken,
        )
        self.assertEqual(result.returncode, 2)

        existing = self.base / "run-exists"
        existing.mkdir()
        result = run_cli(
            "run", "--profile", "fixture-readwrite", "--out", existing
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("拒绝覆盖", result.stderr)

    def test_compare_requires_completed_runs(self) -> None:
        target = self.base / "readwrite"
        result = run_cli(
            "run", "--profile", "fixture-readwrite", "--out", target
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
        manifest["status"] = "running"
        (target / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        compare = run_cli(
            "compare",
            "--before",
            target,
            "--after",
            target,
            "--out",
            self.base / "compare.html",
        )
        self.assertEqual(compare.returncode, 1)


if __name__ == "__main__":
    unittest.main()
