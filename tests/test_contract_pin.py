"""契约摘要钉住：运行前校验、清单留痕、包外复核。

钉住的意义在于**信任根必须来自运行目录之外**。只核对包内一致，等于让
"连契约一起换掉"的伪造通过——这里固定的就是这条边界。
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.helpers import CASES_FILE, FIXTURES, ROOT, SRC

CLI_TIMEOUT = 120
PROFILE = "fixture-readwrite"
LEDGER = FIXTURES / "profiles" / PROFILE / "ledger.json"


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


def ledger_digest() -> str:
    return hashlib.sha256(LEDGER.read_bytes()).hexdigest()


def flip_digest(digest: str) -> str:
    return ("0" if digest[0] != "0" else "1") + digest[1:]


class ContractPinRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-pin-")
        self.base = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_wrong_pin_aborts_before_writing_anything(self) -> None:
        target = self.base / "run"
        result = run_cli(
            "run",
            "--profile",
            PROFILE,
            "--cases",
            CASES_FILE,
            "--out",
            target,
            "--expect-contract-sha256",
            flip_digest(ledger_digest()),
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("契约摘要与钉住值不符", result.stderr)
        # 关键：不符时不留下半套证据包。
        self.assertFalse(target.exists())

    def test_malformed_pin_is_an_argument_error(self) -> None:
        target = self.base / "run"
        result = run_cli(
            "run",
            "--profile",
            PROFILE,
            "--cases",
            CASES_FILE,
            "--out",
            target,
            "--expect-contract-sha256",
            "not-a-digest",
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(target.exists())

    def test_matching_pin_is_recorded_in_manifest(self) -> None:
        target = self.base / "run"
        result = run_cli(
            "run",
            "--profile",
            PROFILE,
            "--cases",
            CASES_FILE,
            "--out",
            target,
            "--expect-contract-sha256",
            ledger_digest().upper(),  # 大小写不敏感
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["contract_pin"], ledger_digest())
        self.assertEqual(manifest["contract_sha256"], ledger_digest())

    def test_unpinned_run_records_null(self) -> None:
        target = self.base / "run"
        result = run_cli(
            "run", "--profile", PROFILE, "--cases", CASES_FILE, "--out", target
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
        self.assertIsNone(manifest["contract_pin"])


class ContractPinVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-pin-")
        self.base = Path(self.temporary.name)
        target = self.base / "run"
        result = run_cli(
            "run",
            "--profile",
            PROFILE,
            "--cases",
            CASES_FILE,
            "--out",
            target,
            "--expect-contract-sha256",
            ledger_digest(),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.run_dir = target

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_verify_with_matching_external_pin_passes(self) -> None:
        result = run_cli(
            "verify",
            "--run",
            self.run_dir,
            "--expect-contract-sha256",
            ledger_digest(),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("contract.pinned", result.stdout)

    def test_verify_with_wrong_external_pin_fails(self) -> None:
        result = run_cli(
            "verify",
            "--run",
            self.run_dir,
            "--expect-contract-sha256",
            flip_digest(ledger_digest()),
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("失败", result.stdout)

    def test_verify_rejects_malformed_pin(self) -> None:
        result = run_cli(
            "verify", "--run", self.run_dir, "--expect-contract-sha256", "xyz"
        )
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_verify_reports_unpinned_without_flag(self) -> None:
        result = run_cli("verify", "--run", self.run_dir)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("pins=manifest", result.stdout)

    def test_manifest_pin_mismatch_is_detected(self) -> None:
        tampered = self.base / "bad-pin"
        shutil.copytree(self.run_dir, tampered)
        manifest_path = tampered / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["contract_pin"] = flip_digest(ledger_digest())
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        result = run_cli("verify", "--run", tampered)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("contract.pinned", result.stdout)
        self.assertIn("manifest", result.stdout)

    def test_swapped_contract_fails_the_external_pin(self) -> None:
        """把契约换成"更宽松"的一份，并让它与清单自洽——只能靠包外钉子拦下。"""

        tampered = self.base / "swapped"
        shutil.copytree(self.run_dir, tampered)
        ledger_path = tampered / "contract.json"
        payload = json.loads(ledger_path.read_text(encoding="utf-8"))
        payload["roles"]["parent"]["delegable_actions"] = ["read", "write", "delete"]
        ledger_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        new_digest = hashlib.sha256(ledger_path.read_bytes()).hexdigest()
        self.assertNotEqual(new_digest, ledger_digest())

        # 让清单与新契约自洽：摘要、钉子、文件表一起改。
        manifest_path = tampered / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["contract_sha256"] = new_digest
        manifest["contract_pin"] = new_digest
        for record in manifest["files"]:
            if record["path"] == "contract.json":
                record["sha256"] = new_digest
                record["size"] = ledger_path.stat().st_size
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

        # 包内已经自洽；只有包外的原始摘要能把它揭穿。
        result = run_cli(
            "verify", "--run", tampered, "--expect-contract-sha256", ledger_digest()
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("contract.pinned", result.stdout)
        self.assertIn("caller", result.stdout)


if __name__ == "__main__":
    unittest.main()
