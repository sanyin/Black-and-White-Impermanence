"""独立离线复核器：与生产包同源性的反例测试。

这个工具存在的全部理由就是"不共享代码，所以能当反例"。因此第一条测试
不是功能测试，而是**结构测试**：源码里不能出现任何对 `hei_bai` 的 import。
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

from tests.helpers import ROOT, execute_run

TOOL = ROOT / "tools" / "independent_verify.py"


def run_tool(*args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *[str(arg) for arg in args]],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def run_cli(*args: object) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + environment.get("PYTHONPATH", "")
    environment["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "hei_bai", *[str(arg) for arg in args]],
        cwd=str(ROOT),
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def canonical_digest(value: object) -> str:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def forge_contract_swap(run_dir: Path) -> None:
    """把契约换宽，并把 policy / predictions / manifest 全部改成自洽。

    这是"包内自洽"能做到的极限：所有摘要互相吻合、文件表正确、重算不报错。
    只有一处无法伪造——包外的、评审手里那份契约摘要。
    """

    contract = run_dir / "contract.json"
    payload = json.loads(contract.read_text(encoding="utf-8"))
    payload["roles"]["parent"]["delegable_actions"] = ["read", "write", "delete"]
    contract.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    new_contract = hashlib.sha256(contract.read_bytes()).hexdigest()

    # policy.json：改绑定的契约摘要，再重算它自己的摘要。
    policy_path = run_dir / "policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    body = {key: value for key, value in policy.items() if key != "policy_sha256"}
    body["contract_sha256"] = new_contract
    new_policy = canonical_digest(body)
    policy_path.write_text(
        json.dumps({**body, "policy_sha256": new_policy}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # predictions.json：策略摘要跟着变。
    predictions_path = run_dir / "predictions.json"
    predictions = json.loads(predictions_path.read_text(encoding="utf-8"))
    predictions["policy_sha256"] = new_policy
    for item in predictions.get("predictions", []):
        item["policy_sha256"] = new_policy
    predictions_path.write_text(
        json.dumps(predictions, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    # manifest：登记新的契约与策略摘要，并刷新这三个文件的摘要与大小。
    updated = {
        "contract.json": contract,
        "policy.json": policy_path,
        "predictions.json": predictions_path,
    }
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["contract_sha256"] = new_contract
    manifest["contract_pin"] = new_contract
    manifest["policy_sha256"] = new_policy
    for record in manifest["files"]:
        path = updated.get(str(record["path"]))
        if path is None:
            continue
        record["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        record["size"] = path.stat().st_size
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


class ToolPurityTests(unittest.TestCase):
    def test_tool_does_not_import_the_production_package(self) -> None:
        source = TOOL.read_text(encoding="utf-8").splitlines()
        offenders = [
            line
            for line in source
            if line.lstrip().startswith(("import ", "from "))
            and "hei_bai" in line
        ]
        self.assertEqual(offenders, [])

    def test_tool_only_uses_the_standard_library(self) -> None:
        source = TOOL.read_text(encoding="utf-8").splitlines()
        third_party = []
        for line in source:
            stripped = line.strip()
            if not stripped.startswith(("import ", "from ")):
                continue
            module = stripped.split()[1].split(".")[0]
            if module in {"__future__", "argparse", "hashlib", "json", "re", "sys", "pathlib", "typing"}:
                continue
            if stripped.startswith("from "):
                continue
            third_party.append(stripped)
        self.assertEqual(third_party, [])


class IndependentVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-indep-")
        self.base = Path(self.temporary.name)
        executed = execute_run(self.base / "run")
        self.run_dir = executed.root
        self.contract = self.run_dir / "contract.json"
        self.contract_digest = hashlib.sha256(self.contract.read_bytes()).hexdigest()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_clean_run_passes(self) -> None:
        result = run_tool(self.run_dir)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("通过", result.stdout)
        self.assertIn("files.digest", result.stdout)

    def test_matching_external_pin_passes(self) -> None:
        result = run_tool(self.run_dir, "--expect-contract-sha256", self.contract_digest)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("pins=caller", result.stdout)

    def test_external_manifest_pin_detects_rewritten_manifest(self) -> None:
        manifest = self.run_dir / "manifest.json"
        original = manifest.read_bytes()
        pin = hashlib.sha256(original).hexdigest()
        args = ("--expect-manifest-sha256", pin, "--json")

        result = run_tool(self.run_dir, *args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(json.loads(result.stdout)["ok"])

        manifest.write_bytes(original + b"\n")
        result = run_tool(self.run_dir)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = run_tool(self.run_dir, *args)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(
            [(check["name"], check["ok"]) for check in json.loads(result.stdout)["checks"]],
            [("manifest.pinned", False)],
        )

    def test_wrong_external_pin_fails(self) -> None:
        bogus = "f" * 64
        result = run_tool(self.run_dir, "--expect-contract-sha256", bogus)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("不符", result.stdout)

    def test_tampering_any_registered_file_fails(self) -> None:
        target = self.run_dir / "events.jsonl"
        original = target.read_bytes()
        target.write_bytes(original + b"\n")
        result = run_tool(self.run_dir)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("摘要或大小不符", result.stdout)

    def test_extra_file_fails(self) -> None:
        (self.run_dir / "smuggled.txt").write_text("not registered\n", encoding="utf-8")
        result = run_tool(self.run_dir)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("未登记的文件", result.stdout)

    def test_swapped_contract_with_consistent_manifest_fails_only_via_pin(self) -> None:
        tampered = self.base / "swapped"
        shutil.copytree(self.run_dir, tampered)
        forge_contract_swap(tampered)

        # 包内已完全自洽：不加包外钉子时，独立复核器也只能说"自洽"。
        internal = run_tool(tampered)
        self.assertEqual(internal.returncode, 0, internal.stdout)

        # 加上包外钉子，立刻揭穿。
        pinned = run_tool(
            tampered, "--expect-contract-sha256", self.contract_digest
        )
        self.assertEqual(pinned.returncode, 1, pinned.stdout)
        self.assertIn("caller", pinned.stdout)

    def test_forged_pack_is_caught_by_event_policy_binding(self) -> None:
        """整包伪造（契约+策略+预测+清单）会被 verify 拦在事件/观测的策略绑定上。

        这是两个工具的分工：`verify` 更深（重算判词、核对每条记录绑定的策略摘要），
        独立复核器更浅但独立。整包伪造时前者先拦下，钉子负责拦"连记录一起改"。
        """

        tampered = self.base / "fully-forged"
        shutil.copytree(self.run_dir, tampered)
        forge_contract_swap(tampered)

        result = run_cli("verify", "--run", tampered)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("策略摘要与运行不一致", result.stdout)

        # 而独立复核器只看包内自洽，这一层它是放行的——这正是需要钉子的地方。
        independent = run_tool(tampered)
        self.assertEqual(independent.returncode, 0, independent.stdout)

        pinned = run_tool(
            tampered, "--expect-contract-sha256", self.contract_digest
        )
        self.assertEqual(pinned.returncode, 1, pinned.stdout)

    def test_missing_directory_is_an_argument_error(self) -> None:
        result = run_tool(self.base / "does-not-exist")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_json_output_is_machine_readable(self) -> None:
        result = run_tool(self.run_dir, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["problems"], [])
        self.assertTrue(any(item["name"] == "files.digest" for item in payload["checks"]))


if __name__ == "__main__":
    unittest.main()
