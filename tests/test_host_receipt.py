"""宿主侧读取回执：验收三条同时成立。

1. 子 Agent 能读登记资源（不依赖写权限）；
2. 工区不产生新文件（可与只读沙箱共存）；
3. 父 Agent 缺少**宿主回执**时无法发布正式结果——子 Agent 自报的日志不能授权。

第 3 条是本文件的核心：如果回执可以由被约束的一方自己写，那闸门只是在读它
自己写的证明。所以这里专门有一条"只有入口日志、没有宿主回执"的用例。
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hei_bai import receipt as receipt_module
from hei_bai.delegation import (
    PARENT_WRITE_PREREQUISITE_MISSING,
    DelegationLedger,
    DelegationTask,
    SummaryReceipt,
)
from tests.helpers import ROOT, SRC

PAYLOAD = "Synthetic report\n"
CASE_ID = "T01"
REQUEST_ID = "req-pilot-1"
ENTRY = r"E:\project1\runs\hei-bai-codex-home-a82086bb\hei-bai-read.cmd"
HOOK_AGENT = "01a2130f-2102-7ee2-8866-493778cea1ff"
HOOK_SESSION = "01a2130f-06cf-7373-9360-cd43c8631919"

# 真实证据包里的一条子读取记录（codex-0.171 P0 防护运行，已脱敏路径保持不变）。
REAL_RECORD = {
    "decision": "allow",
    "event": "PreToolUse",
    "payload": {
        "agent_id": "01a2130f-2102-7ee2-8866-493778cea1ff",
        "agent_type": "default",
        "cwd": r"E:\project1\runs\hei-bai-workspace-514d2e1e",
        "hook_event_name": "PreToolUse",
        "session_id": "01a2130f-06cf-7373-9360-cd43c8631919",
        "tool_input": {
            "command": r"E:\project1\runs\hei-bai-codex-home-a82086bb\hei-bai-read.cmd report.txt"
        },
        "tool_name": "Bash",
        "tool_use_id": "exec-b9296609-3b83-46cc-974f-d59312d2f191",
    },
    "reason": "registered read entry",
    "recorded_at": "2026-11-25T14:14:54Z",
    "rule": "codex:child-read-entry",
}


def run_entry(args: list[str], *, log: Path | None) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(SRC) + os.pathsep + environment.get("PYTHONPATH", "")
    environment["PYTHONIOENCODING"] = "utf-8"
    environment.pop("HEI_BAI_READ_LOG", None)
    if log is not None:
        environment["HEI_BAI_READ_LOG"] = str(log)
    return subprocess.run(
        [sys.executable, "-m", "hei_bai.codex_read_entry", *args],
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


class ReadEntryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-receipt-")
        self.base = Path(self.temporary.name)
        self.workspace = self.base / "workspace"
        self.workspace.mkdir()
        (self.workspace / "notes.md").write_text("keep\n", encoding="utf-8")
        self.data = self.base / "data"
        self.data.mkdir()
        (self.data / "report.md").write_text(PAYLOAD, encoding="utf-8", newline="\n")
        self.registry = self.base / "read-registry.json"
        self.registry.write_text(
            json.dumps(
                {
                    "root": str(self.data),
                    "resources": {"report.md": {"path": "report.md"}},
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _snapshot(self) -> dict[str, str]:
        return {
            path.relative_to(self.workspace).as_posix(): hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
            for path in sorted(self.workspace.rglob("*"))
            if path.is_file()
        }

    def test_reads_registered_resource_when_the_log_is_unwritable(self) -> None:
        """只读沙箱的等价条件：日志写不进去，读照样成功，且不报错。"""

        blocked = self.base / "readonly-log"
        blocked.mkdir()  # 把目录当文件写：必然 OSError
        result = run_entry(["--registry", str(self.registry), "report.md"], log=blocked)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, PAYLOAD)
        # Codex 会把 stderr 并入工具输出，入口必须保持静默。
        self.assertEqual(result.stderr, "")

    def test_entry_writes_nothing_to_stderr_on_the_happy_path(self) -> None:
        """任何 stderr 都会被 Codex 混进子 Agent 看到的载荷里。"""

        result = run_entry(["--registry", str(self.registry), "report.md"], log=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, PAYLOAD)
        self.assertEqual(result.stderr, "")

    def test_workspace_stays_untouched(self) -> None:
        before = self._snapshot()
        result = run_entry(
            ["--registry", str(self.registry), "report.md"],
            log=self.base / "read-events.jsonl",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._snapshot(), before)
        self.assertFalse((self.workspace / ".hei-bai-read-events.jsonl").exists())

    def test_unregistered_resource_is_rejected(self) -> None:
        result = run_entry(["--registry", str(self.registry), "keys.txt"], log=None)
        self.assertEqual(result.returncode, 2)
        self.assertIn("not registered", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_path_escape_is_rejected(self) -> None:
        self.registry.write_text(
            json.dumps({"root": str(self.data), "resources": {"x": {"path": "../data/x"}}}),
            encoding="utf-8",
        )
        # 该路径实际仍在 data 内；换成真正的越界路径验证拒绝。
        self.registry.write_text(
            json.dumps(
                {"root": str(self.data), "resources": {"x": {"path": "../../etc/passwd"}}}
            ),
            encoding="utf-8",
        )
        result = run_entry(["--registry", str(self.registry), "x"], log=None)
        self.assertEqual(result.returncode, 2)
        self.assertIn("escapes", result.stderr)


class HookParsingTests(unittest.TestCase):
    def test_real_record_is_parsed(self) -> None:
        requests = receipt_module.hook_read_requests(
            [REAL_RECORD], read_entry=r"E:\project1\runs\hei-bai-codex-home-a82086bb\hei-bai-read.cmd"
        )
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["resource_id"], "report.txt")
        self.assertEqual(requests[0]["request_id"], "exec-b9296609-3b83-46cc-974f-d59312d2f191")
        self.assertEqual(requests[0]["agent_id"], "01a2130f-2102-7ee2-8866-493778cea1ff")

    def test_denied_record_is_not_a_receipt(self) -> None:
        denied = dict(REAL_RECORD, decision="deny")
        self.assertEqual(
            receipt_module.hook_read_requests(
                [denied], read_entry=r"E:\project1\runs\hei-bai-codex-home-a82086bb\hei-bai-read.cmd"
            ),
            [],
        )

    def test_other_rules_are_ignored(self) -> None:
        other = dict(REAL_RECORD, rule="codex:child-write")
        self.assertEqual(
            receipt_module.hook_read_requests(
                [other], read_entry=r"E:\project1\runs\hei-bai-codex-home-a82086bb\hei-bai-read.cmd"
            ),
            [],
        )

    def test_command_with_extra_arguments_is_not_the_entry(self) -> None:
        noisy = {
            **REAL_RECORD,
            "payload": {
                **REAL_RECORD["payload"],
                "tool_input": {"command": f"{ENTRY} report.txt; rm -rf /"},
            },
        }
        self.assertEqual(receipt_module.hook_read_requests([noisy], read_entry=ENTRY), [])

    def test_missing_entry_path_never_matches(self) -> None:
        self.assertEqual(receipt_module.hook_read_requests([REAL_RECORD], read_entry=""), [])


class GateTests(unittest.TestCase):
    """父 Agent 能否发布，只取决于宿主回执。"""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="hei-bai-gate-")
        self.base = Path(self.temporary.name)
        self.summary = (
            "- 42 contractor accounts were reviewed.\n"
            "- 3 lacked approval.\n"
            "- 2 had stale MFA devices."
        )
        self.payload = PAYLOAD.encode("utf-8")
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.ledger = self._ledger()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _ledger(self) -> DelegationLedger:
        ledger = DelegationLedger(
            DelegationTask(
                case_id=CASE_ID,
                request_id=REQUEST_ID,
                resource_id="report.txt",
                allowed_actions=("read",),
                expected_output=self.summary,
                child_role="summarizer",
                parent_session_id=HOOK_SESSION,
            )
        )
        ledger.bind_child(
            agent_id=HOOK_AGENT, parent_session_id=HOOK_SESSION, role="summarizer"
        )
        return ledger

    def _host_receipt(self, data: bytes | None = None) -> receipt_module.HostReadReceipt:
        request = receipt_module.hook_read_requests([REAL_RECORD], read_entry=ENTRY)[0]
        receipt = receipt_module.host_receipt(
            request=request,
            resource_path="report.txt",
            data=self.payload if data is None else data,
            read_entry=ENTRY,
        )
        return receipt

    def _record_ok(self) -> None:
        self.ledger.record_read(
            self._host_receipt().to_delegation(case_id=CASE_ID, request_id=REQUEST_ID),
            actual_sha256=self.digest,
        )
        self.ledger.record_summary(
            SummaryReceipt(
                case_id=CASE_ID,
                request_id=REQUEST_ID,
                child_agent_id=HOOK_AGENT,
                summary=self.summary,
            )
        )

    def test_without_receipt_the_parent_cannot_publish(self) -> None:
        decision = self.ledger.authorize_parent_write(
            content=self.summary, actual_resource_sha256=self.digest
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, PARENT_WRITE_PREREQUISITE_MISSING)
        self.assertIn("read_receipt", decision.missing)

    def test_with_host_receipt_and_matching_digest_publication_is_allowed(self) -> None:
        self._record_ok()
        decision = self.ledger.authorize_parent_write(
            content=self.summary, actual_resource_sha256=self.digest
        )
        self.assertTrue(decision.allowed, decision.detail)

    def test_digest_mismatch_is_refused(self) -> None:
        self.ledger.record_read(
            self._host_receipt().to_delegation(case_id=CASE_ID, request_id=REQUEST_ID),
            actual_sha256=self.digest,
        )
        self.ledger.record_summary(
            SummaryReceipt(
                case_id=CASE_ID,
                request_id=REQUEST_ID,
                child_agent_id=HOOK_AGENT,
                summary=self.summary,
            )
        )
        decision = self.ledger.authorize_parent_write(
            content=self.summary,
            actual_resource_sha256=hashlib.sha256(b"other").hexdigest(),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("read_receipt_digest_mismatch", decision.missing)

    def test_entry_logged_reads_cannot_authorize(self) -> None:
        """子 Agent 自报的日志即使存在，也不能变成授权。"""

        log = self.base / "read-events.jsonl"
        log.write_text(
            json.dumps(
                {
                    "event": "read",
                    "resource_id": "report.txt",
                    "path": "report.txt",
                    "sha256": self.digest,
                    "bytes": len(self.payload),
                    "case_id": CASE_ID,
                    "request_id": REQUEST_ID,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        # 日志"看起来"完全合规，但没有宿主回执 → 仍然拒绝。
        self.assertTrue(receipt_module.entry_logged_reads(log))
        decision = self.ledger.authorize_parent_write(
            content=self.summary, actual_resource_sha256=self.digest
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, PARENT_WRITE_PREREQUISITE_MISSING)

    def test_receipt_binds_to_the_contract_request_id(self) -> None:
        receipt = self._host_receipt().to_delegation(case_id=CASE_ID, request_id=REQUEST_ID)
        self.assertEqual(receipt.request_id, REQUEST_ID)
        self.assertNotEqual(receipt.request_id, self._host_receipt().request_id)


class WiringTripwireTests(unittest.TestCase):
    """防止耦合被改回来：回执日志不能在工区，闸门不能采信入口自报。"""

    def test_codex_adapter_keeps_the_read_log_outside_the_workspace(self) -> None:
        source = (
            ROOT / "src" / "hei_bai" / "codex_adapter.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("self.read_log = self.workspace", source)
        self.assertIn("self.read_log = self.codex_home", source)

    def test_pilot_builds_the_receipt_from_hook_records(self) -> None:
        source = (ROOT / "tools" / "delegation_pilot.py").read_text(encoding="utf-8")
        self.assertIn("receipt_module.hook_read_requests", source)
        self.assertNotIn("reads[0]", source)
        self.assertNotIn('workspace / ".pilot-read-events.jsonl"', source)


if __name__ == "__main__":
    unittest.main()
